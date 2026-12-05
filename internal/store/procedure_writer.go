package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"strings"
	"time"

	"github.com/ajadi/quipu3/internal/domain"
	"github.com/ajadi/quipu3/internal/scopepolicy"
)

type procedureCandidatePayload struct {
	Version      int                  `json:"version"`
	State        string               `json:"state"`
	Verification string               `json:"verification"`
	Body         domain.ProcedureBody `json:"body"`
}

type procedureReceipt struct {
	CandidateID  string    `json:"candidate_id"`
	CommandID    string    `json:"command_id"`
	Revision     int       `json:"revision"`
	Verification string    `json:"verification"`
	RecordedAt   time.Time `json:"recorded_at"`
}

// Private candidate admission. Qualification describes the retained experience,
// never whether arbitrary proposed steps are semantically safe or approved.
func (s *Store) saveProcedure(parent context.Context, actor string, selector *scopepolicy.Selector, request domain.ProcedureProposal, admit scopepolicy.Admission) (_ procedureReceipt, retErr error) {
	return s.saveProcedurePublished(parent, actor, selector, request, admit, nil, nil)
}

func (s *Store) saveProcedurePublished(parent context.Context, actor string, selector *scopepolicy.Selector, request domain.ProcedureProposal, admit scopepolicy.Admission, authority func(context.Context, string) error, publish func(context.Context, procedureReceipt) error) (_ procedureReceipt, retErr error) {
	var zero procedureReceipt
	if admit == nil {
		return zero, domain.Fail("policy_rejected", "procedure admission is required")
	}
	request, err := domain.NormalizeProcedureProposal(request)
	if err != nil {
		return zero, err
	}
	intent, fingerprint, err := knowledgeRequest(actor, selector, "save_procedure", request)
	if err != nil {
		return zero, err
	}
	ctx, cancel := knowledgeContext(parent)
	defer cancel()
	authorize := procedureAuthority(parent, actor, authority)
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
	members, _ := json.Marshal(request.Memberships)
	if err = erasureIdentityAvailable(ctx, tx.tx, "procedure", request.CandidateID); err != nil {
		return zero, err
	}
	// Never replace another object's restrictions with caller-selected memberships.
	snapshot, err := s.provenanceBaseSnapshot(ctx, tx.tx)
	if err != nil {
		return zero, err
	}
	object, err := provenanceObject(request.CandidateID, string(members))
	if err != nil {
		return zero, err
	}
	if prior, found := snapshot.Objects[request.CandidateID]; found && temporalFingerprint(prior) != temporalFingerprint(object) {
		return zero, knowledgeNotFound()
	}
	for _, op := range []string{"get", "write"} {
		issued, e := s.knowledgeAuthorityAt(a.ctx, tx.tx, actor, selector, knowledgeMetadata{id: request.CandidateID, members: string(members)}, op, false, snapshot, time.Now().UTC())
		if e != nil {
			return zero, e
		}
		if err = a.merge(tx.tx, issued); err != nil {
			return zero, err
		}
	}
	envAccess, err := s.procedureEnvironmentAuthority(a.ctx, tx.tx, actor, selector, request.Body.Environment.Project, "get")
	if err != nil {
		return zero, err
	}
	if err = a.merge(tx.tx, knowledgeAccess{decisions: []*authorizedAccess{envAccess}, expires: envAccess.decision.ExpiresAt}); err != nil {
		return zero, err
	}
	if err = recheckProcedureEnvironment(a.ctx, tx.tx, request.Body.Environment); err != nil {
		return zero, err
	}
	proofs := make([]procedureSourceProof, 0, len(request.Body.Sources))
	deps := []erasureObjectKey{}
	verification := "passed"
	for _, ref := range request.Body.Sources {
		proof, e := s.proveProcedureSource(a, tx.tx, actor, selector, request.Body.Environment.Project, ref)
		if e != nil {
			return zero, e
		}
		proofs = append(proofs, proof)
		if proof.verification == "failed" {
			verification = "failed"
		} else if proof.verification != "passed" && verification != "failed" {
			verification = "inconclusive"
		}
		d, _, e := proof.dependencies()
		if e != nil {
			return zero, e
		}
		deps = append(deps, d...)
	}
	deps, dependencyHash, err := procedureDependencyBinding(deps)
	if err != nil {
		return zero, err
	}
	check := func(q *sql.Tx) error {
		if e := authorize(a.ctx); e != nil {
			return e
		}
		if e := erasureIdentityAvailable(a.ctx, q, "procedure", request.CandidateID); e != nil {
			return e
		}
		if e := recheckProcedureEnvironment(a.ctx, q, request.Body.Environment); e != nil {
			return e
		}
		for _, proof := range proofs {
			if e := proof.recheck(a, q); e != nil {
				return e
			}
		}
		return invalidationAccessCurrent(a.ctx, q, a.access)
	}
	var head int
	var priorMembers, history string
	err = tx.tx.QueryRowContext(a.ctx, `SELECT head_revision,memberships,history_sha256 FROM procedure_records WHERE candidate_id=?`, request.CandidateID).Scan(&head, &priorMembers, &history)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return zero, err
	}
	if head > 0 && priorMembers != string(members) {
		return zero, knowledgeNotFound()
	}
	if head > 0 {
		if err = s.procedureReadAuthority(a, tx.tx, actor, selector, request.CandidateID, int64(head)); err != nil {
			return zero, err
		}
	}
	work, err := tx.arm(a.access.expires)
	if err != nil {
		return zero, err
	}
	a.ctx = work
	receipt := procedureReceipt{CandidateID: request.CandidateID, CommandID: request.CommandID}
	var storedID, priorFingerprint, raw string
	var stamp int64
	err = tx.tx.QueryRowContext(a.ctx, `SELECT candidate_id,revision,command_fingerprint,payload,recorded_at FROM procedure_commands WHERE principal=? AND command_id=?`, actor, request.CommandID).Scan(&storedID, &receipt.Revision, &priorFingerprint, &raw, &stamp)
	if err == nil {
		if storedID != request.CandidateID || priorFingerprint != fingerprint || receipt.Revision != request.ExpectedRevision+1 || receipt.Revision > head {
			return zero, domain.Fail("conflict", "procedure command has different input")
		}
		var retained procedureCandidatePayload
		if selectionEventDecode(raw, &retained) != nil || retained.Version != 1 || retained.State != "candidate" {
			return zero, knowledgeNotFound()
		}
		receipt.Verification = retained.Verification
		receipt.RecordedAt = time.UnixMicro(stamp).UTC()
		if err = check(tx.tx); err != nil {
			return zero, err
		}
	} else if errors.Is(err, sql.ErrNoRows) {
		if head != request.ExpectedRevision {
			return zero, domain.Fail("conflict", "procedure candidate has changed")
		}
		if head >= 32 {
			return zero, knowledgeSaturated()
		}
		if head > 0 {
			var state string
			if err = tx.tx.QueryRowContext(a.ctx, `SELECT json_extract(payload,'$.state') FROM procedure_versions WHERE candidate_id=? AND revision=?`, request.CandidateID, head).Scan(&state); err != nil {
				return zero, err
			}
			if state == "withdrawn" {
				return zero, domain.Fail("conflict", "withdrawn procedure cannot be revised")
			}
		}
		payload, e := json.Marshal(procedureCandidatePayload{1, "candidate", verification, request.Body})
		if e != nil {
			return zero, e
		}
		if len(payload) > domain.MaxProcedureBytes {
			return zero, knowledgeSaturated()
		}
		for _, data := range []json.RawMessage{intent, payload} {
			if err = check(tx.tx); err != nil {
				return zero, err
			}
			if err = admitAuthorization(a.ctx, admit, data); err != nil {
				return zero, tx.contextError(err)
			}
			if err = check(tx.tx); err != nil {
				return zero, err
			}
		}
		receipt.Revision = head + 1
		receipt.Verification = verification
		receipt.RecordedAt = knowledgeNow()
		if receipt.RecordedAt.UnixMicro() <= 0 || receipt.RecordedAt.Year() > 9999 {
			return zero, knowledgeSaturated()
		}
		projection, err := erasureBasisPrepareProcedureEnvironment(a.ctx, admit, request.CandidateID, receipt.Revision, request.Body.Environment)
		if err != nil {
			return zero, tx.contextError(err)
		}
		var scopeProjection cpScopePlan
		if head == 0 {
			scopeProjection, err = prepareCPScope(a.ctx, admit, erasureBasisCPProcedure, request.CandidateID, string(members))
			if err != nil {
				return zero, tx.contextError(err)
			}
		}
		if head == 0 {
			history = strings.Repeat("0", 64)
			if _, err = tx.tx.ExecContext(a.ctx, `INSERT INTO procedure_records VALUES(?,?,0,?,?)`, request.CandidateID, string(members), history, receipt.RecordedAt.UnixMicro()); err != nil {
				return zero, err
			}
			if err = scopeProjection.insert(a.ctx, tx.tx); err != nil {
				return zero, err
			}
		}
		if _, err = tx.tx.ExecContext(a.ctx, `INSERT INTO procedure_versions VALUES(?,?,?,?,?)`, request.CandidateID, receipt.Revision, string(payload), knowledgeHash(payload), receipt.RecordedAt.UnixMicro()); err != nil {
			return zero, err
		}
		if err = projection.insert(a.ctx, tx.tx); err != nil {
			return zero, err
		}
		if _, err = tx.tx.ExecContext(a.ctx, `INSERT INTO procedure_commands VALUES(?,?,?,?,?,?,?)`, actor, request.CommandID, request.CandidateID, receipt.Revision, fingerprint, string(payload), receipt.RecordedAt.UnixMicro()); err != nil {
			return zero, err
		}
		for _, dep := range deps {
			if _, err = tx.tx.ExecContext(a.ctx, `INSERT INTO procedure_dependencies VALUES(?,?,?,?,?)`, request.CandidateID, receipt.Revision, dep.Kind, dep.ID, dep.Revision); err != nil {
				return zero, err
			}
		}
		history = knowledgeHash([]byte(history + knowledgeHash(payload) + fingerprint + dependencyHash))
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
		if err = knowledgeFault("procedure_before_commit"); err != nil {
			return zero, err
		}
		if err = check(tx.tx); err != nil {
			return zero, err
		}
		if err = tx.commit(); err != nil {
			return zero, err
		}
		if err = knowledgeFault("procedure_after_commit"); err != nil {
			return zero, err
		}
	} else {
		return zero, err
	}
	if err = tx.close(); err != nil {
		return zero, err
	}
	if err = knowledgeFault("procedure_after_close"); err != nil {
		return zero, err
	}
	ackContext, ackCancel := context.WithDeadline(ctx, a.access.expires)
	defer ackCancel()
	a.ctx = ackContext
	ack, e := s.db.BeginTx(a.ctx, nil)
	if e != nil {
		return zero, e
	}
	defer ack.Rollback()
	if err = check(ack); err != nil {
		return zero, err
	}
	if err = ack.Rollback(); err != nil {
		return zero, err
	}
	if err = s.procedurePublish(a, tx, authorize, "proposal", func(work context.Context) error {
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

// Validate the real prospective source erasure closure, including old revisions.
// A capacity calculation is not an erasure authorization or durable receipt.
func (s *Store) procedureCapacity(ctx context.Context, tx *sql.Tx, id string, revision int64) error {
	snapshot, _, err := s.erasureAuthoritySnapshot(ctx, tx)
	if err != nil {
		return err
	}
	p := erasureSeeds{objects: map[erasureObjectKey]erasureObject{}, edges: map[erasureEdge]bool{}, authority: map[string]bool{}, snapshot: snapshot}
	rows, err := tx.QueryContext(ctx, `SELECT DISTINCT dependency_id FROM procedure_dependencies WHERE candidate_id=? AND dependency_kind='assertion' ORDER BY dependency_id LIMIT 4097`, id)
	if err != nil {
		return err
	}
	var roots []string
	for rows.Next() {
		var root string
		if err = rows.Scan(&root); err != nil {
			break
		}
		roots = append(roots, root)
	}
	err = errors.Join(err, rows.Err(), rows.Close())
	if err != nil {
		return err
	}
	if len(roots) == 0 || len(roots) > domain.ErasureMaxObjects {
		return erasureBound()
	}
	for _, root := range roots {
		var head int64
		if err = tx.QueryRowContext(ctx, `SELECT current_version FROM assertions WHERE assertion_id=?`, root).Scan(&head); err != nil {
			return err
		}
		if err = p.source(ctx, tx, domain.ErasureTarget{Kind: "source_root", ID: root, ExpectedRevision: head}); err != nil {
			return err
		}
	}
	if err = p.operationalCopies(ctx, tx); err != nil {
		return err
	}
	if _, err = p.procedureObject(ctx, tx, id, revision); err != nil {
		return err
	}
	if err = p.validateAuthority(ctx); err != nil {
		return err
	}
	_, _, err = p.closure()
	return err
}
