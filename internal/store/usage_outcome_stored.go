package store

import (
	"database/sql"
	"slices"

	"github.com/ajadi/quipu3/internal/domain"
	"github.com/ajadi/quipu3/internal/scopepolicy"
)

// Prove metadata authority before hydrating payload, then bind every retained witness.
func (s *Store) usageOutcomeStoredProof(a *selectionEventAccess, tx *sql.Tx, actor string, selector *scopepolicy.Selector, id, oldEvent, oldOutput, command string, write bool) (domain.UsageOutcomeReceipt, string, usageOutcomeProof, error) {
	var zero, out domain.UsageOutcomeReceipt
	var err error
	if err = erasureIdentityAvailable(a.ctx, tx, "usage_outcome", id); err != nil {
		return zero, "", usageOutcomeProof{}, err
	}
	bare := domain.UsageOutcome{Version: 1, CommandID: command, EvidenceID: oldEvent, EvidenceVersion: 1, OutputID: oldOutput, Stage: "delivered", PolicyRevision: domain.UsageFixedPolicy}
	if _, err = s.proveUsageOutcome(a, tx, actor, selector, bare, write); err != nil {
		return zero, "", usageOutcomeProof{}, err
	}
	var payload, hash, oldFingerprint, oldActor, oldCommand, knowledge, dependencyHash string
	var revision, recorded int64
	var dependencyCount int
	err = tx.QueryRowContext(a.ctx, `SELECT payload,payload_sha256,command_fingerprint,principal,command_id,knowledge_id,knowledge_revision,recorded_at,dependency_count,dependency_sha256 FROM usage_outcomes WHERE observation_id=?`, id).
		Scan(&payload, &hash, &oldFingerprint, &oldActor, &oldCommand, &knowledge, &revision, &recorded, &dependencyCount, &dependencyHash)
	if err != nil {
		return zero, "", usageOutcomeProof{}, err
	}
	if len(payload) > 24576 || !validSHA256(oldFingerprint) || knowledgeHash([]byte(payload)) != hash || selectionEventDecode(payload, &out) != nil {
		return zero, "", usageOutcomeProof{}, knowledgeNotFound()
	}
	normal, e := domain.NormalizeUsageOutcome(out.UsageOutcome)
	if e != nil || out.Actor != oldActor || out.CommandID != oldCommand || out.EvidenceID != oldEvent || out.OutputID != oldOutput || out.KnowledgeID != knowledge || int64(out.Revision) != revision || out.RecordedAt.UnixMicro() != recorded || recorded < 1 {
		return zero, "", usageOutcomeProof{}, knowledgeNotFound()
	}
	stored, e := s.proveUsageOutcome(a, tx, actor, selector, normal, write)
	if e != nil {
		return zero, "", usageOutcomeProof{}, e
	}
	deps, digest, e := stored.dependencies()
	if e != nil {
		return zero, "", usageOutcomeProof{}, e
	}
	if digest != dependencyHash || len(deps) != dependencyCount || stored.selection.KnowledgeID != knowledge || int64(stored.selection.Revision) != revision || recorded < stored.event.Observed {
		return zero, "", usageOutcomeProof{}, knowledgeNotFound()
	}
	var retained []erasureObjectKey
	e = erasureRows(a.ctx, tx, `SELECT dependency_kind,dependency_id,dependency_revision FROM usage_outcome_dependencies WHERE observation_id=? ORDER BY dependency_kind,dependency_id,dependency_revision`, 512, func(rows *sql.Rows) error {
		var d erasureObjectKey
		if e := rows.Scan(&d.Kind, &d.ID, &d.Revision); e != nil {
			return e
		}
		retained = append(retained, d)
		return nil
	}, id)
	if e != nil {
		return zero, "", usageOutcomeProof{}, e
	}
	if !slices.Equal(deps, retained) {
		return zero, "", usageOutcomeProof{}, knowledgeNotFound()
	}
	if err = stored.recheck(a, tx); err != nil {
		return zero, "", usageOutcomeProof{}, err
	}

	return out, oldFingerprint, stored, nil
}
