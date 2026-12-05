package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"slices"
	"time"

	"github.com/ajadi/quipu3/internal/domain"
	"github.com/ajadi/quipu3/internal/scopepolicy"
)

// Private owner decisions preserve the exact recipe and its entire source
// closure. Approval additionally proves current applicability; withdrawal does
// not require stale experience to become fresh again.
func (s *Store) decideProcedure(parent context.Context, actor string, selector *scopepolicy.Selector, request domain.ProcedureDecision, admit scopepolicy.Admission, owner func(context.Context, string) error) (_ procedureReceipt, retErr error) {
	return s.decideProcedurePublished(parent, actor, selector, request, admit, owner, nil)
}

func (s *Store) decideProcedurePublished(parent context.Context, actor string, selector *scopepolicy.Selector, request domain.ProcedureDecision, admit scopepolicy.Admission, owner func(context.Context, string) error, publish func(context.Context, procedureReceipt) error) (_ procedureReceipt, retErr error) {
	var zero procedureReceipt
	if admit == nil || owner == nil {
		return zero, domain.Fail("policy_rejected", "procedure admission and trusted owner are required")
	}
	request, err := domain.NormalizeProcedureDecision(request)
	if err != nil {
		return zero, err
	}
	intent, fingerprint, err := knowledgeRequest(actor, selector, "decide_procedure", request)
	if err != nil {
		return zero, err
	}
	ctx, cancel := knowledgeContext(parent)
	defer cancel()
	authorize := func(work context.Context) error {
		if e := supersessionContextCurrent(parent); e != nil {
			return e
		}
		if e := supersessionContextCurrent(work); e != nil {
			return e
		}
		e := owner(work, actor)
		if current := supersessionContextCurrent(parent); current != nil {
			return current
		}
		if current := supersessionContextCurrent(work); current != nil {
			return current
		}
		return e
	}
	if err = s.erasureLock(ctx); err != nil {
		return zero, err
	}
	defer s.authority.Unlock()
	defer func() { s.recordAuthorizationDenial(retErr) }()
	if err = authorize(ctx); err != nil {
		return zero, err
	}
	tx, err := s.beginLeaseTransaction(ctx)
	if err != nil {
		return zero, err
	}
	defer tx.close()
	a := &selectionEventAccess{ctx: ctx}
	defer a.close()
	var head int
	var members, history string
	if err = tx.tx.QueryRowContext(a.ctx, `SELECT head_revision,memberships,history_sha256 FROM procedure_records WHERE candidate_id=?`, request.CandidateID).Scan(&head, &members, &history); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return zero, knowledgeNotFound()
		}
		return zero, err
	}
	// Historical source metadata and all endpoint GET grants precede hydration.
	if err = s.procedureReadAuthority(a, tx.tx, actor, selector, request.CandidateID, int64(head)); err != nil {
		return zero, err
	}
	snapshot, err := s.provenanceBaseSnapshot(a.ctx, tx.tx)
	if err != nil {
		return zero, err
	}
	issued, err := s.knowledgeAuthorityAt(a.ctx, tx.tx, actor, selector, knowledgeMetadata{id: request.CandidateID, members: members}, "write", false, snapshot, time.Now().UTC())
	if err != nil {
		return zero, err
	}
	if err = a.merge(tx.tx, issued); err != nil {
		return zero, err
	}
	if err = authorize(a.ctx); err != nil {
		return zero, err
	}
	if err = invalidationAccessCurrent(a.ctx, tx.tx, a.access); err != nil {
		return zero, err
	}
	if err = knowledgeFault("procedure_decision_before_payload"); err != nil {
		return zero, err
	}
	if err = invalidationAccessCurrent(a.ctx, tx.tx, a.access); err != nil {
		return zero, err
	}
	receipt := procedureReceipt{CandidateID: request.CandidateID, CommandID: request.CommandID}
	var priorID, priorFingerprint, raw string
	var stamp int64
	err = tx.tx.QueryRowContext(a.ctx, `SELECT candidate_id,revision,command_fingerprint,payload,recorded_at FROM procedure_commands WHERE principal=? AND command_id=?`, actor, request.CommandID).Scan(&priorID, &receipt.Revision, &priorFingerprint, &raw, &stamp)
	retry := err == nil
	var payload procedureCandidatePayload
	var proofs []procedureSourceProof
	var deps []erasureObjectKey
	var dependencyHash string
	if retry {
		if priorID != request.CandidateID || priorFingerprint != fingerprint || receipt.Revision != request.ExpectedRevision+1 || receipt.Revision > head {
			return zero, domain.Fail("conflict", "procedure command has different input")
		}
		if selectionEventDecode(raw, &payload) != nil || payload.Version != 1 || payload.State != request.State {
			return zero, knowledgeNotFound()
		}
		receipt.Verification = payload.Verification
		receipt.RecordedAt = time.UnixMicro(stamp).UTC()
	} else if errors.Is(err, sql.ErrNoRows) {
		if head != request.ExpectedRevision {
			return zero, domain.Fail("conflict", "procedure candidate has changed")
		}
		var digest string
		if err = tx.tx.QueryRowContext(a.ctx, `SELECT payload,payload_sha256 FROM procedure_versions WHERE candidate_id=? AND revision=?`, request.CandidateID, head).Scan(&raw, &digest); err != nil {
			return zero, err
		}
		if len(raw) > domain.MaxProcedureBytes || knowledgeHash([]byte(raw)) != digest || selectionEventDecode(raw, &payload) != nil || payload.Version != 1 {
			return zero, knowledgeNotFound()
		}
		if err = domain.ValidateProcedureTransition(payload.State, request.State, payload.Verification); err != nil {
			return zero, err
		}
		deps, err = procedureRetainedDependencies(a.ctx, tx.tx, request.CandidateID, head)
		if err != nil {
			return zero, err
		}
		deps, dependencyHash, err = procedureDependencyBinding(deps)
		if err != nil {
			return zero, err
		}
		if request.State == "approved" {
			env, e := s.procedureEnvironmentAuthority(a.ctx, tx.tx, actor, selector, payload.Body.Environment.Project, "get")
			if e != nil {
				return zero, e
			}
			if err = a.merge(tx.tx, knowledgeAccess{decisions: []*authorizedAccess{env}, expires: env.decision.ExpiresAt}); err != nil {
				return zero, err
			}
			if err = recheckProcedureEnvironment(a.ctx, tx.tx, payload.Body.Environment); err != nil {
				return zero, err
			}
			var fresh []erasureObjectKey
			for _, source := range payload.Body.Sources {
				proof, e := s.proveProcedureSource(a, tx.tx, actor, selector, payload.Body.Environment.Project, source)
				if e != nil {
					return zero, e
				}
				if proof.verification != "passed" {
					return zero, domain.Fail("conflict", "procedure verification did not pass")
				}
				proofs = append(proofs, proof)
				d, _, e := proof.dependencies()
				if e != nil {
					return zero, e
				}
				fresh = append(fresh, d...)
			}
			fresh, _, err = procedureDependencyBinding(fresh)
			if err != nil {
				return zero, err
			}
			if !slices.Equal(fresh, deps) {
				return zero, domain.Fail("conflict", "procedure verification basis changed")
			}
		}
		payload.State = request.State
	} else {
		return zero, err
	}
	work, err := tx.arm(a.access.expires)
	if err != nil {
		return zero, err
	}
	a.ctx = work
	check := func(q *sql.Tx) error {
		if e := authorize(a.ctx); e != nil {
			return e
		}
		if e := erasureIdentityAvailable(a.ctx, q, "procedure", request.CandidateID); e != nil {
			return e
		}
		if !retry && request.State == "approved" {
			if e := recheckProcedureEnvironment(a.ctx, q, payload.Body.Environment); e != nil {
				return e
			}
			for _, proof := range proofs {
				if e := proof.recheck(a, q); e != nil {
					return e
				}
			}
		}
		return invalidationAccessCurrent(a.ctx, q, a.access)
	}
	if !retry {
		data, e := json.Marshal(payload)
		if e != nil {
			return zero, e
		}
		if len(data) > domain.MaxProcedureBytes {
			return zero, knowledgeSaturated()
		}
		for _, candidate := range []json.RawMessage{intent, data} {
			if err = check(tx.tx); err != nil {
				return zero, err
			}
			if err = admitAuthorization(a.ctx, admit, candidate); err != nil {
				return zero, tx.contextError(err)
			}
			if err = check(tx.tx); err != nil {
				return zero, err
			}
		}
		receipt.Revision = head + 1
		receipt.Verification = payload.Verification
		receipt.RecordedAt = knowledgeNow()
		if receipt.RecordedAt.UnixMicro() <= 0 || receipt.RecordedAt.Year() > 9999 {
			return zero, knowledgeSaturated()
		}
		projection, err := erasureBasisPrepareProcedureEnvironment(a.ctx, admit, request.CandidateID, receipt.Revision, payload.Body.Environment)
		if err != nil {
			return zero, tx.contextError(err)
		}
		if _, err = tx.tx.ExecContext(a.ctx, `INSERT INTO procedure_versions VALUES(?,?,?,?,?)`, request.CandidateID, receipt.Revision, string(data), knowledgeHash(data), receipt.RecordedAt.UnixMicro()); err != nil {
			return zero, err
		}
		if err = projection.insert(a.ctx, tx.tx); err != nil {
			return zero, err
		}
		if _, err = tx.tx.ExecContext(a.ctx, `INSERT INTO procedure_commands VALUES(?,?,?,?,?,?,?)`, actor, request.CommandID, request.CandidateID, receipt.Revision, fingerprint, string(data), receipt.RecordedAt.UnixMicro()); err != nil {
			return zero, err
		}
		for _, dep := range deps {
			if _, err = tx.tx.ExecContext(a.ctx, `INSERT INTO procedure_dependencies VALUES(?,?,?,?,?)`, request.CandidateID, receipt.Revision, dep.Kind, dep.ID, dep.Revision); err != nil {
				return zero, err
			}
		}
		history = knowledgeHash([]byte(history + knowledgeHash(data) + fingerprint + dependencyHash))
		result, e := tx.tx.ExecContext(a.ctx, `UPDATE procedure_records SET head_revision=?,history_sha256=? WHERE candidate_id=? AND head_revision=?`, receipt.Revision, history, request.CandidateID, head)
		if e != nil {
			return zero, e
		}
		if count, e := result.RowsAffected(); e != nil || count != 1 {
			return zero, domain.Fail("conflict", "procedure candidate has changed")
		}
		if err = s.procedureCapacity(a.ctx, tx.tx, request.CandidateID, int64(receipt.Revision)); err != nil {
			return zero, err
		}
		if err = knowledgeFault("procedure_decision_before_commit"); err != nil {
			return zero, err
		}
		if err = check(tx.tx); err != nil {
			return zero, err
		}
		if err = tx.commit(); err != nil {
			return zero, err
		}
		if err = knowledgeFault("procedure_decision_after_commit"); err != nil {
			return zero, err
		}
	}
	if err = tx.close(); err != nil {
		return zero, err
	}
	if err = knowledgeFault("procedure_decision_after_close"); err != nil {
		return zero, err
	}
	ackContext, ackCancel := context.WithDeadline(ctx, a.access.expires)
	defer ackCancel()
	a.ctx = ackContext
	ack, err := s.db.BeginTx(a.ctx, nil)
	if err != nil {
		return zero, err
	}
	defer ack.Rollback()
	if err = check(ack); err != nil {
		return zero, err
	}
	if err = ack.Rollback(); err != nil {
		return zero, err
	}
	if err = knowledgeFault("procedure_decision_after_ack_close"); err != nil {
		return zero, err
	}
	if err = authorize(a.ctx); err != nil {
		return zero, err
	}
	if err = a.access.current(a.ctx, s.db, tx); err != nil {
		return zero, err
	}
	if err = s.procedurePublish(a, tx, authorize, "decision", func(work context.Context) error {
		if publish != nil {
			return publish(work, receipt)
		}
		return nil
	}); err != nil {
		return zero, err
	}
	if err = tx.check(); err != nil {
		return zero, err
	}
	return receipt, nil
}

func procedureRetainedDependencies(ctx context.Context, tx *sql.Tx, id string, revision int) ([]erasureObjectKey, error) {
	var deps []erasureObjectKey
	err := erasureRows(ctx, tx, `SELECT dependency_kind,dependency_id,dependency_revision FROM procedure_dependencies WHERE candidate_id=? AND revision=? ORDER BY dependency_kind,dependency_id,dependency_revision`, maxProcedureDependencies, func(rows *sql.Rows) error {
		var dep erasureObjectKey
		if err := rows.Scan(&dep.Kind, &dep.ID, &dep.Revision); err != nil {
			return err
		}
		deps = append(deps, dep)
		return nil
	}, id, revision)
	return deps, err
}
