package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"slices"
	"time"

	"github.com/ajadi/quipu3/internal/domain"
	"github.com/ajadi/quipu3/internal/scopepolicy"
)

type procedureView struct {
	CandidateID string                    `json:"candidate_id"`
	Revision    int                       `json:"revision"`
	RecordedAt  time.Time                 `json:"recorded_at"`
	Candidate   procedureCandidatePayload `json:"candidate"`
}

// Collect complete historical disclosure authority using metadata only. Source
// freshness is deliberately separate: withdrawing a stale procedure must remain
// possible, but an inaccessible historical contributor cannot disclose text.
func (s *Store) procedureReadAuthority(a *selectionEventAccess, tx *sql.Tx, actor string, selector *scopepolicy.Selector, id string, revision int64) error {
	if err := erasureIdentityAvailable(a.ctx, tx, "procedure", id); err != nil {
		return err
	}
	snapshot, _, err := s.erasureAuthoritySnapshot(a.ctx, tx)
	if err != nil {
		return err
	}
	p := erasureSeeds{snapshot: snapshot, objects: map[erasureObjectKey]erasureObject{}, edges: map[erasureEdge]bool{}, authority: map[string]bool{}}
	if _, err = p.procedureObject(a.ctx, tx, id, revision); err != nil {
		return err
	}
	if err = p.validateAuthority(a.ctx); err != nil {
		return err
	}
	decision, err := resolvePacketAuthority(a.ctx, p.snapshot, actor, selector, "get", time.Now().UTC())
	if err != nil {
		return knowledgeNotFound()
	}
	for contributor := range p.authority {
		if !episodePermitted(p.snapshot, decision, p.snapshot.Objects[contributor]) {
			return knowledgeNotFound()
		}
	}
	return a.merge(tx, knowledgeAccess{decisions: []*authorizedAccess{{store: s, decision: decision}}, expires: decision.ExpiresAt})
}

// Private current-applicability read. A retained receipt, candidate state and
// structural validity never establish approval. Stale sources fail closed;
// history/lifecycle reads will use the separate metadata authority boundary.
func (s *Store) getProcedure(parent context.Context, actor string, selector *scopepolicy.Selector, id string, expected int) (_ procedureView, retErr error) {
	return s.getProcedurePublished(parent, actor, selector, id, expected, nil, nil)
}

func (s *Store) getProcedurePublished(parent context.Context, actor string, selector *scopepolicy.Selector, id string, expected int, authority func(context.Context, string) error, publish func(context.Context, procedureView) error) (_ procedureView, retErr error) {
	var zero procedureView
	if domain.ValidateID(id) != nil || expected < 1 || expected > 32 {
		return zero, domain.Invalid("invalid exact procedure revision")
	}
	// Validate authenticated identity and explicit selector before metadata lookup.
	if _, _, err := knowledgeRequest(actor, selector, "get_procedure", struct {
		ID       string `json:"candidate_id"`
		Revision int    `json:"revision"`
	}{id, expected}); err != nil {
		return zero, err
	}
	ctx, cancel := knowledgeContext(parent)
	defer cancel()
	authorize := procedureAuthority(parent, actor, authority)
	if err := s.erasureLock(ctx); err != nil {
		return zero, err
	}
	defer s.authority.Unlock()
	defer func() { s.recordAuthorizationDenial(retErr) }()
	if err := authorize(ctx); err != nil {
		return zero, err
	}
	tx, err := s.beginLeaseTransaction(ctx)
	if err != nil {
		return zero, err
	}
	defer tx.close()
	a := &selectionEventAccess{ctx: ctx}
	defer a.close()
	if err = s.procedureReadAuthority(a, tx.tx, actor, selector, id, int64(expected)); err != nil {
		return zero, err
	}
	work, err := tx.arm(a.access.expires)
	if err != nil {
		return zero, err
	}
	a.ctx = work
	if err = invalidationAccessCurrent(a.ctx, tx.tx, a.access); err != nil {
		return zero, err
	}
	if err = requireSoloStoredSupport(a.ctx, tx.tx, "procedure", id, int64(expected)); err != nil {
		return zero, err
	}
	if err = knowledgeFault("procedure_read_before_payload"); err != nil {
		return zero, err
	}
	if err = invalidationAccessCurrent(a.ctx, tx.tx, a.access); err != nil {
		return zero, err
	}
	var raw, digest string
	if err = authorize(a.ctx); err != nil {
		return zero, err
	}
	var stamp int64
	err = tx.tx.QueryRowContext(a.ctx, `SELECT payload,payload_sha256,recorded_at FROM procedure_versions WHERE candidate_id=? AND revision=?`, id, expected).Scan(&raw, &digest, &stamp)
	if err != nil {
		return zero, err
	}
	view := procedureView{CandidateID: id, Revision: expected, RecordedAt: time.UnixMicro(stamp).UTC()}
	if len(raw) > domain.MaxProcedureBytes || knowledgeHash([]byte(raw)) != digest || selectionEventDecode(raw, &view.Candidate) != nil || view.Candidate.Version != 1 || !slices.Contains([]string{"candidate", "approved", "review", "withdrawn"}, view.Candidate.State) {
		return zero, knowledgeNotFound()
	}
	var members string
	if view.Candidate.State == "withdrawn" {
		return zero, domain.Fail("conflict", "procedure is withdrawn")
	}
	if err = tx.tx.QueryRowContext(a.ctx, `SELECT memberships FROM procedure_records WHERE candidate_id=?`, id).Scan(&members); err != nil {
		return zero, err
	}
	var scopes []string
	if err = json.Unmarshal([]byte(members), &scopes); err != nil {
		return zero, knowledgeNotFound()
	}
	if _, err = domain.NormalizeProcedureProposal(domain.ProcedureProposal{Version: 1, CandidateID: id, CommandID: id, ExpectedRevision: expected - 1, Memberships: scopes, Body: view.Candidate.Body}); err != nil {
		return zero, knowledgeNotFound()
	}
	env, err := s.procedureEnvironmentAuthority(a.ctx, tx.tx, actor, selector, view.Candidate.Body.Environment.Project, "get")
	if err != nil {
		return zero, err
	}
	if err = a.merge(tx.tx, knowledgeAccess{decisions: []*authorizedAccess{env}, expires: env.decision.ExpiresAt}); err != nil {
		return zero, err
	}
	if err = recheckProcedureEnvironment(a.ctx, tx.tx, view.Candidate.Body.Environment); err != nil {
		return zero, err
	}
	var proofs []procedureSourceProof
	var deps []erasureObjectKey
	verification := "passed"
	for _, source := range view.Candidate.Body.Sources {
		proof, e := s.proveProcedureSource(a, tx.tx, actor, selector, view.Candidate.Body.Environment.Project, source)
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
	deps, _, err = procedureDependencyBinding(deps)
	if err != nil {
		return zero, err
	}
	var retained []erasureObjectKey
	err = erasureRows(a.ctx, tx.tx, `SELECT dependency_kind,dependency_id,dependency_revision FROM procedure_dependencies WHERE candidate_id=? AND revision=? ORDER BY dependency_kind,dependency_id,dependency_revision`, maxProcedureDependencies, func(rows *sql.Rows) error {
		var dep erasureObjectKey
		if e := rows.Scan(&dep.Kind, &dep.ID, &dep.Revision); e != nil {
			return e
		}
		retained = append(retained, dep)
		return nil
	}, id, expected)
	if err != nil {
		return zero, err
	}
	if !slices.Equal(deps, retained) || verification != view.Candidate.Verification {
		return zero, domain.Fail("conflict", "procedure verification basis changed")
	}
	if err = knowledgeFault("procedure_read_before_ack"); err != nil {
		return zero, err
	}
	if err = erasureIdentityAvailable(a.ctx, tx.tx, "procedure", id); err != nil {
		return zero, err
	}
	if err = recheckProcedureEnvironment(a.ctx, tx.tx, view.Candidate.Body.Environment); err != nil {
		return zero, err
	}
	for _, proof := range proofs {
		if err = proof.recheck(a, tx.tx); err != nil {
			return zero, err
		}
	}
	if err = invalidationAccessCurrent(a.ctx, tx.tx, a.access); err != nil {
		return zero, err
	}
	if err = requireSoloStoredSupport(a.ctx, tx.tx, "procedure", id, int64(expected)); err != nil {
		return zero, err
	}
	if err = tx.check(); err != nil {
		return zero, err
	}
	if err = tx.close(); err != nil {
		return zero, err
	}
	if err = knowledgeFault("procedure_read_after_close"); err != nil {
		return zero, err
	}
	if err = a.access.current(tx.parent, s.db, tx); err != nil {
		return zero, err
	}
	if err = s.procedurePublish(a, tx, authorize, "read", func(work context.Context) error {
		return s.publishSoloStoredSupport(work, "procedure", id, int64(expected), func(fresh *sql.Tx) error {
			if err := recheckProcedureEnvironment(work, fresh, view.Candidate.Body.Environment); err != nil {
				return err
			}
			live := &selectionEventAccess{ctx: work, access: a.access}
			for _, proof := range proofs {
				if err := proof.recheck(live, fresh); err != nil {
					return err
				}
			}
			return erasureIdentityAvailable(work, fresh, "procedure", id)
		}, func() error {
			if publish != nil {
				return publish(work, view)
			}
			return nil
		})
	}); err != nil {
		return zero, err
	}
	return view, nil
}
