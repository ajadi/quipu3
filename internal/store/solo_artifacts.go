package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"

	"github.com/ajadi/quipu3/internal/domain"
)

// SOLO-09: withdraw.preview and explain name the external artifact references
// the store holds for the affected records, with a fixed statement that Quipu
// does not track or undo external work. The member is added only to the value
// being published, after the operation's own authority, proofs and retained
// receipt are final, so no retained preview, manifest, receipt or digest
// changes. A record without a supplied reference contributes nothing.

// soloTargetArtifact reads the supplied reference of one already authorized
// record: a memory's or relation's provenance.reference, or for an Assertion
// version the provenance and content references of its Evidence envelope.
// Erased records and other target kinds have none.
func soloTargetArtifact(ctx context.Context, tx *sql.Tx, target domain.SoloExactTarget) (*domain.SoloExternalArtifact, error) {
	switch target.Kind {
	case "atom", "relation":
		if erasureIdentityAvailable(ctx, tx, "atom", target.ID) != nil {
			return nil, ctx.Err()
		}
		var reference sql.NullString
		err := tx.QueryRowContext(ctx, `SELECT json_extract(provenance,'$.reference') FROM atoms WHERE id=?`, target.ID).Scan(&reference)
		if errors.Is(err, sql.ErrNoRows) || err == nil && (!reference.Valid || reference.String == "") {
			return nil, ctx.Err()
		}
		if err != nil {
			return nil, err
		}
		return &domain.SoloExternalArtifact{Target: target, ProvenanceReference: reference.String}, nil
	case "assertion":
		var evidence string
		err := tx.QueryRowContext(ctx, `SELECT evidence_id FROM assertion_versions WHERE assertion_id=? AND version=?`, target.ID, target.Revision).Scan(&evidence)
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ctx.Err()
		}
		if err != nil {
			return nil, err
		}
		ref, err := evidenceArtifactReference(ctx, tx, evidence)
		if err != nil || ref == nil {
			return nil, err
		}
		return &domain.SoloExternalArtifact{Target: target, ProvenanceReference: ref.ProvenanceReference, Content: ref.Content}, nil
	}
	return nil, ctx.Err()
}

// soloCollectArtifacts reads the references of targets, each once, in order.
func soloCollectArtifacts(ctx context.Context, tx *sql.Tx, targets []domain.SoloExactTarget) ([]domain.SoloExternalArtifact, error) {
	var found []domain.SoloExternalArtifact
	seen := map[domain.SoloExactTarget]bool{}
	for _, target := range targets {
		if seen[target] {
			continue
		}
		seen[target] = true
		ref, err := soloTargetArtifact(ctx, tx, target)
		if err != nil {
			return nil, err
		}
		if ref != nil {
			found = append(found, *ref)
		}
	}
	return found, ctx.Err()
}

// soloFitArtifacts attaches found through set while the whole published value
// stays within the Solo response bound; the rest are counted as omitted.
func soloFitArtifacts(found []domain.SoloExternalArtifact, set func(*domain.SoloExternalArtifacts), value func() any) error {
	if len(found) == 0 {
		return nil
	}
	artifacts := &domain.SoloExternalArtifacts{Statement: domain.SoloExternalArtifactsStatement, References: []domain.SoloExternalArtifact{}}
	set(artifacts)
	for i, ref := range found {
		artifacts.References = append(artifacts.References, ref)
		artifacts.Omitted = len(found) - i - 1
		raw, err := json.Marshal(value())
		if err != nil {
			return err
		}
		if len(raw) > domain.SoloOperationsMaxBytes {
			artifacts.References = artifacts.References[:len(artifacts.References)-1]
			artifacts.Omitted = len(found) - i
			break
		}
	}
	return nil
}

// soloPreviewArtifacts attaches the references of one published preview page,
// read in the publication transaction that re-proved the page's authority.
func soloPreviewArtifacts(ctx context.Context, tx *sql.Tx, result *SoloWithdrawPreviewReceipt) error {
	targets := make([]domain.SoloExactTarget, 0, len(result.Manifest))
	for _, effect := range result.Manifest {
		targets = append(targets, domain.SoloExactTarget{SoloTarget: effect.Target, Revision: effect.TargetRevision})
	}
	found, err := soloCollectArtifacts(ctx, tx, targets)
	if err != nil {
		return err
	}
	return soloFitArtifacts(found, func(a *domain.SoloExternalArtifacts) { result.ExternalArtifacts = a }, func() any { return result })
}

// soloExplanationArtifacts attaches the reference of the explained revision,
// taken from the already authorized image itself; nothing else is read.
func soloExplanationArtifacts(target domain.SoloExactTarget, result *domain.SoloExplanation) error {
	reference := result.Entry.Image.Provenance.Reference
	if result.Entry.State != nil || reference == "" {
		return nil
	}
	return soloFitArtifacts([]domain.SoloExternalArtifact{{Target: target, ProvenanceReference: reference}}, func(a *domain.SoloExternalArtifacts) { result.ExternalArtifacts = a }, func() any { return result })
}
