package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"time"

	"github.com/ajadi/quipu3/internal/domain"
	"github.com/ajadi/quipu3/internal/scopepolicy"
)

var evidenceAssessmentFaultSeam func(string) error

func evidenceAssessmentFault(phase string) error {
	if evidenceAssessmentFaultSeam != nil {
		return evidenceAssessmentFaultSeam(phase)
	}
	return nil
}

type evidenceAssessmentRow struct {
	EvidenceID      string `json:"evidence_id"`
	EvidenceVersion int    `json:"evidence_version"`
	Actor           string `json:"actor"`
	CommandID       string `json:"command_id"`
	Fingerprint     string `json:"fingerprint"`
	Kind            string `json:"kind"`
	Metadata        string `json:"evidence_metadata"`
	MetadataHash    string `json:"metadata_hash"`
	Basis           string `json:"independent_of"`
	RefsHash        string `json:"refs_hash"`
	Recorded        int64  `json:"recorded_at"`
	BindingHash     string `json:"-"`
}

const evidenceAssessmentColumns = `evidence_id,evidence_version,actor,command_id,fingerprint,kind,evidence_metadata,metadata_hash,independent_of,refs_hash,recorded_at,binding_hash`

func (r evidenceAssessmentRow) binding() string {
	raw, _ := json.Marshal(struct {
		Capability string                `json:"capability"`
		Version    int                   `json:"version"`
		Row        evidenceAssessmentRow `json:"row"`
	}{"evidence-assessment/v1", 1, r})
	return knowledgeHash(raw)
}

func (r evidenceAssessmentRow) validate() (domain.EvidenceAssessment, error) {
	q := domain.EvidenceAssessment{Version: 1, CommandID: r.CommandID, EvidenceID: r.EvidenceID, EvidenceVersion: r.EvidenceVersion, Kind: r.Kind}
	if len(r.Basis) > domain.MaxEvidenceAssessmentBasisBytes || selectionEventDecode(r.Basis, &q.IndependentOf) != nil {
		return q, knowledgeNotFound()
	}
	normalized, err := domain.NormalizeEvidenceAssessment(q)
	raw, _ := json.Marshal(normalized.IndependentOf)
	if err != nil || string(raw) != r.Basis || !scopepolicy.Text(r.Actor) || len(r.Actor) > 256 || !selectionEventTime(r.Recorded) ||
		len(r.Metadata) > domain.MaxSelectionEventMetadata || !selectionHash(r.Fingerprint) || !selectionHash(r.MetadataHash) || !selectionHash(r.RefsHash) ||
		!selectionHash(r.BindingHash) || knowledgeHash([]byte(r.Metadata)) != r.MetadataHash || knowledgeHash([]byte(r.Basis)) != r.RefsHash || r.binding() != r.BindingHash {
		return q, knowledgeNotFound()
	}
	var m selectionEventMetadata
	if selectionEventDecode(r.Metadata, &m) != nil || m.validate() != nil || m.EvidenceID != r.EvidenceID || m.EvidenceVersion != r.EvidenceVersion || r.Recorded < m.Observed {
		return q, knowledgeNotFound()
	}
	return normalized, nil
}

func (r evidenceAssessmentRow) receipt(q domain.EvidenceAssessment) domain.EvidenceAssessmentReceipt {
	return domain.EvidenceAssessmentReceipt{EvidenceAssessment: q, AcceptedBy: r.Actor, RecordedAt: time.UnixMicro(r.Recorded).UTC()}
}

func evidenceAssessmentLoad(ctx context.Context, tx *sql.Tx, predicate string, args ...any) (evidenceAssessmentRow, bool, error) {
	var r evidenceAssessmentRow
	err := tx.QueryRowContext(ctx, "SELECT "+evidenceAssessmentColumns+" FROM evidence_assessments WHERE "+predicate, args...).Scan(&r.EvidenceID, &r.EvidenceVersion, &r.Actor, &r.CommandID, &r.Fingerprint, &r.Kind, &r.Metadata, &r.MetadataHash, &r.Basis, &r.RefsHash, &r.Recorded, &r.BindingHash)
	if current := supersessionContextCurrent(ctx); current != nil {
		return r, false, current
	}
	if errors.Is(err, sql.ErrNoRows) {
		return r, false, nil
	}
	return r, err == nil, err
}

func evidenceAssessmentWitnesses(ctx context.Context, tx *sql.Tx, q domain.EvidenceAssessment) error {
	rows, err := tx.QueryContext(ctx, `SELECT root_evidence_id,root_version FROM evidence_assessment_basis WHERE assessed_evidence_id=? ORDER BY root_evidence_id LIMIT 17`, q.EvidenceID)
	if err != nil {
		return err
	}
	defer rows.Close()
	i := 0
	for rows.Next() {
		var ref domain.EvidenceRootReference
		if err = rows.Scan(&ref.EvidenceID, &ref.EvidenceVersion); err != nil {
			return err
		}
		if i >= len(q.IndependentOf) || ref != q.IndependentOf[i] {
			return knowledgeNotFound()
		}
		i++
	}
	if err = rows.Err(); err != nil {
		return err
	}
	if i != len(q.IndependentOf) {
		return knowledgeNotFound()
	}
	return supersessionContextCurrent(ctx)
}

// Every root is a retained admitted Evidence object; no payload is selected.
func (s *Store) evidenceAssessmentProof(a *selectionEventAccess, tx *sql.Tx, actor string, selector *scopepolicy.Selector, q domain.EvidenceAssessment, write bool) (selectionEventMetadata, error) {
	var own selectionEventMetadata
	refs := append([]domain.EvidenceRootReference{{EvidenceID: q.EvidenceID, EvidenceVersion: q.EvidenceVersion}}, q.IndependentOf...)
	for i, ref := range refs {
		if err := invalidationAccessCurrent(a.ctx, tx, a.access); err != nil {
			return own, err
		}
		m, err := loadSelectionEventMetadata(a.ctx, tx, ref.EvidenceID)
		if err != nil || m.EvidenceVersion != ref.EvidenceVersion {
			if err == nil {
				err = knowledgeNotFound()
			}
			return own, err
		}
		ops := []string{"get"}
		if i == 0 && write {
			ops = append(ops, "write")
		}
		for _, op := range ops {
			issued, e := s.knowledgeAuthority(a.ctx, tx, actor, selector, knowledgeMetadata{id: ref.EvidenceID, members: m.Memberships}, op, false)
			if e != nil {
				return own, e
			}
			if e = a.merge(tx, issued); e != nil {
				return own, e
			}
		}
		var retelling bool
		err = tx.QueryRowContext(a.ctx, `SELECT EXISTS(SELECT 1 FROM selection_events WHERE evidence_id=?1) OR EXISTS(SELECT 1 FROM selection_event_roots WHERE event_evidence_id=?1)`, ref.EvidenceID).Scan(&retelling)
		if err != nil {
			return own, err
		}
		if retelling {
			return own, knowledgeNotFound()
		}
		if i == 0 {
			own = m
		}
	}
	return own, invalidationAccessCurrent(a.ctx, tx, a.access)
}

func (s *Store) evidenceAssessmentStoredProof(a *selectionEventAccess, tx *sql.Tx, actor string, selector *scopepolicy.Selector, r evidenceAssessmentRow, write bool) (domain.EvidenceAssessmentReceipt, error) {
	var zero domain.EvidenceAssessmentReceipt
	q, err := r.validate()
	if err != nil {
		return zero, err
	}
	m, err := s.evidenceAssessmentProof(a, tx, actor, selector, q, write)
	if err != nil {
		return zero, err
	}
	raw, _ := json.Marshal(m)
	if string(raw) != r.Metadata {
		return zero, knowledgeNotFound()
	}
	if err = evidenceAssessmentWitnesses(a.ctx, tx, q); err != nil {
		return zero, err
	}
	return r.receipt(q), nil
}

func (s *Store) AcceptEvidenceAssessment(parent context.Context, actor string, selector *scopepolicy.Selector, request domain.EvidenceAssessment, admit scopepolicy.Admission) (_ domain.EvidenceAssessmentReceipt, retErr error) {
	var zero domain.EvidenceAssessmentReceipt
	if admit == nil {
		return zero, domain.Fail("policy_rejected", "complete evidence assessment admission is required")
	}
	request, err := domain.NormalizeEvidenceAssessment(request)
	if err != nil {
		return zero, err
	}
	intent, fingerprint, err := knowledgeRequest(actor, selector, "accept_evidence_assessment", request)
	if err != nil {
		return zero, err
	}
	ctx, cancel := knowledgeContext(parent)
	defer cancel()
	a := selectionEventAccess{ctx: ctx}
	defer a.close()
	defer func() {
		retErr = knowledgeFailure(parent, ctx, a.access.expires, retErr)
		s.recordAuthorizationDenial(retErr)
	}()
	if err = supersessionContextCurrent(ctx); err != nil {
		return zero, err
	}
	s.authority.Lock()
	defer s.authority.Unlock()
	if err = supersessionContextCurrent(ctx); err != nil {
		return zero, err
	}
	tx, err := s.beginLeaseTransaction(ctx)
	if err != nil {
		return zero, err
	}
	defer tx.close()
	m, err := s.evidenceAssessmentProof(&a, tx.tx, actor, selector, request, true)
	if err != nil {
		return zero, err
	}
	if err = evidenceAssessmentFault("after_decision"); err != nil {
		return zero, err
	}
	r, found, err := evidenceAssessmentLoad(a.ctx, tx.tx, "actor=? AND command_id=?", actor, request.CommandID)
	if err != nil {
		return zero, err
	}
	if !found {
		r, found, err = evidenceAssessmentLoad(a.ctx, tx.tx, "evidence_id=?", request.EvidenceID)
	}
	if err != nil {
		return zero, err
	}
	var out domain.EvidenceAssessmentReceipt
	if found {
		out, err = s.evidenceAssessmentStoredProof(&a, tx.tx, actor, selector, r, true)
		if err != nil {
			return zero, err
		}
	}
	work, err := tx.arm(a.access.expires)
	if err != nil {
		return zero, err
	}
	if err = a.access.current(work, tx.tx, tx); err != nil {
		return zero, err
	}
	if found {
		if r.Actor != actor || r.CommandID != request.CommandID || r.Fingerprint != fingerprint {
			return zero, domain.Fail("conflict", "evidence assessment command changed")
		}
	} else {
		var own, all int
		if err = tx.tx.QueryRowContext(work, `SELECT (SELECT count(*) FROM evidence_assessments WHERE actor=?),(SELECT count(*) FROM evidence_assessments)`, actor).Scan(&own, &all); err != nil {
			return zero, tx.contextError(err)
		}
		if err = a.access.current(work, tx.tx, tx); err != nil {
			return zero, err
		}
		if own >= domain.MaxEvidenceAssessmentsPerActor || all >= domain.MaxEvidenceAssessmentsPerStore {
			return zero, knowledgeSaturated()
		}
		now := time.Now().UTC().Truncate(time.Microsecond)
		if !selectionEventTime(now.UnixMicro()) || now.UnixMicro() < m.Observed {
			return zero, knowledgeSaturated()
		}
		metadata, _ := json.Marshal(m)
		basis, _ := json.Marshal(request.IndependentOf)
		if len(metadata) > domain.MaxSelectionEventMetadata || len(basis) > domain.MaxEvidenceAssessmentBasisBytes {
			return zero, knowledgeSaturated()
		}
		r = evidenceAssessmentRow{EvidenceID: request.EvidenceID, EvidenceVersion: 1, Actor: actor, CommandID: request.CommandID, Fingerprint: fingerprint, Kind: request.Kind, Metadata: string(metadata), MetadataHash: knowledgeHash(metadata), Basis: string(basis), RefsHash: knowledgeHash(basis), Recorded: now.UnixMicro()}
		r.BindingHash = r.binding()
		q, e := r.validate()
		if e != nil {
			return zero, e
		}
		out = r.receipt(q)
		raw, e := json.Marshal(struct {
			Capability  string                           `json:"capability"`
			Intent      json.RawMessage                  `json:"intent"`
			Receipt     domain.EvidenceAssessmentReceipt `json:"receipt"`
			Metadata    evidenceAssessmentRow            `json:"metadata"`
			BindingHash string                           `json:"binding_hash"`
		}{"evidence-assessment/v1", intent, out, r, r.BindingHash})
		if e != nil || len(raw) > domain.MaxKnowledgeOutput {
			return zero, knowledgeSaturated()
		}
		for _, input := range []json.RawMessage{intent, raw} {
			if e = admitAuthorization(work, admit, input); e != nil {
				return zero, tx.contextError(e)
			}
			if e = a.access.current(work, tx.tx, tx); e != nil {
				return zero, e
			}
		}
		_, err = tx.tx.ExecContext(work, "INSERT INTO evidence_assessments ("+evidenceAssessmentColumns+") VALUES(?,?,?,?,?,?,?,?,?,?,?,?)", r.EvidenceID, r.EvidenceVersion, r.Actor, r.CommandID, r.Fingerprint, r.Kind, r.Metadata, r.MetadataHash, r.Basis, r.RefsHash, r.Recorded, r.BindingHash)
		if err != nil {
			return zero, tx.contextError(err)
		}
		if err = evidenceAssessmentWitnesses(work, tx.tx, q); err != nil {
			return zero, err
		}
		if err = evidenceAssessmentFault("before_commit"); err != nil {
			return zero, err
		}
		if err = a.access.current(work, tx.tx, tx); err != nil {
			return zero, err
		}
		if err = tx.commit(); err != nil {
			return zero, err
		}
		if err = evidenceAssessmentFault("after_commit"); err != nil {
			return zero, err
		}
	}
	if err = tx.close(); err != nil {
		return zero, err
	}
	if err = evidenceAssessmentFault("after_close"); err != nil {
		return zero, err
	}
	if err = a.access.current(tx.parent, s.db, tx); err != nil {
		return zero, err
	}
	return out, nil
}
