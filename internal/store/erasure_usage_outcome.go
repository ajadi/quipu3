package store

import (
	"context"
	"database/sql"
	"slices"

	"github.com/ajadi/quipu3/internal/domain"
	"github.com/ajadi/quipu3/internal/scopepolicy"
)

// Discovery never hydrates the observation, verification or receipt payload.
// The immutable projection binds its one scrubbed copy and complete witnesses.
type erasureUsageOutcomeBinding struct {
	ID, Principal, CommandID, EventID, OutputID, KnowledgeID string
	Revision                                                 int64
	Fingerprint, PayloadHash                                 string
	DependencyCount                                          int
	DependencyHash                                           string
	Recorded                                                 int64
}

func (p *erasureSeeds) usageOutcomeObject(ctx context.Context, tx *sql.Tx, id string) (erasureObjectKey, error) {
	key := erasureObjectKey{"usage_outcome", id, 1}
	if _, found := p.objects[key]; found {
		return key, nil
	}
	r, err := p.usageOutcomeAuthority(ctx, tx, id)
	if err != nil {
		return key, err
	}
	return p.addObject(key.Kind, key.ID, key.Revision, r)
}

// Authority discovery validates the retained binding without making an
// independent contributor a deletion object.
func (p *erasureSeeds) usageOutcomeAuthority(ctx context.Context, tx *sql.Tx, id string) (erasureUsageOutcomeBinding, error) {
	var r erasureUsageOutcomeBinding
	err := tx.QueryRowContext(ctx, `SELECT observation_id,principal,command_id,event_id,output_id,knowledge_id,
	 knowledge_revision,command_fingerprint,payload_sha256,dependency_count,dependency_sha256,recorded_at
	 FROM usage_outcomes WHERE observation_id=?`, id).Scan(&r.ID, &r.Principal, &r.CommandID, &r.EventID, &r.OutputID, &r.KnowledgeID,
		&r.Revision, &r.Fingerprint, &r.PayloadHash, &r.DependencyCount, &r.DependencyHash, &r.Recorded)
	if err != nil || r.ID != id || !scopepolicy.Text(r.Principal) || len(r.Principal) > 256 ||
		r.Recorded < 1 || !validSHA256(r.Fingerprint) || !validSHA256(r.PayloadHash) || !validSHA256(r.DependencyHash) {
		return r, erasureNotFound()
	}
	for _, value := range []string{r.ID, r.CommandID, r.EventID, r.OutputID, r.KnowledgeID} {
		if domain.ValidateID(value) != nil {
			return r, erasureNotFound()
		}
	}
	var deps []erasureObjectKey
	err = erasureRows(ctx, tx, `SELECT dependency_kind,dependency_id,dependency_revision FROM usage_outcome_dependencies
	 WHERE observation_id=? ORDER BY dependency_kind,dependency_id,dependency_revision`, 512, func(rows *sql.Rows) error {
		var d erasureObjectKey
		if e := rows.Scan(&d.Kind, &d.ID, &d.Revision); e != nil {
			return e
		}
		deps = append(deps, d)
		return nil
	}, id)
	if err != nil {
		return r, err
	}
	canonical, digest, err := usageOutcomeDependencyBinding(deps)
	if err != nil || len(deps) != r.DependencyCount || !slices.Equal(deps, canonical) || digest != r.DependencyHash {
		return r, erasureNotFound()
	}
	for _, required := range []erasureObjectKey{{"evidence", r.EventID, 1}, {"selection", r.OutputID, 1}, {"knowledge", r.KnowledgeID, r.Revision}} {
		if !slices.Contains(deps, required) {
			return r, erasureNotFound()
		}
	}
	selected, _, err := p.selectionMetadata(ctx, tx, r.OutputID)
	if err != nil || selected.KnowledgeID != r.KnowledgeID || int64(selected.Revision) != r.Revision || r.Recorded < selected.Recorded {
		return r, erasureNotFound()
	}
	event, err := loadSelectionEventMetadata(ctx, tx, r.EventID)
	if err != nil || event.Observed < selected.Recorded || r.Recorded < event.Observed {
		return r, erasureNotFound()
	}
	// Every retained contributor constrains erasure. Independent sources are
	// authority only: they must not become deletion targets through this copy.
	for _, d := range deps {
		switch d.Kind {
		case "selection":
			_, _, err = p.selectionMetadata(ctx, tx, d.ID)
		case "selection_event":
			err = p.operationalAuthority(ctx, tx, "evidence", d.ID, 1)
		default:
			err = p.operationalAuthority(ctx, tx, d.Kind, d.ID, d.Revision)
		}
		if err != nil {
			return r, err
		}
	}
	return r, nil
}

func (p *erasureSeeds) usageOutcomeCopies(ctx context.Context, tx *sql.Tx, from erasureObjectKey) error {
	if !slices.Contains([]string{"evidence", "assertion", "knowledge", "selection", "selection_event"}, from.Kind) {
		return nil
	}
	deps, err := erasureDependencies(ctx, tx, `SELECT observation_id,1 FROM usage_outcomes u WHERE
	 EXISTS(SELECT 1 FROM usage_outcome_dependencies d WHERE d.observation_id=u.observation_id
	 AND d.dependency_kind=?1 AND d.dependency_id=?2 AND d.dependency_revision=?3)
	 OR (?1 IN ('evidence','selection_event') AND u.event_id=?2)
	 OR (?1='selection' AND u.output_id=?2)
	 OR (?1='knowledge' AND u.knowledge_id=?2 AND u.knowledge_revision=?3) ORDER BY observation_id`, from.Kind, from.ID, from.Revision)
	if err != nil {
		return err
	}
	for _, dep := range deps {
		key, err := p.usageOutcomeObject(ctx, tx, dep.id)
		if err != nil {
			return err
		}
		if err = p.addEdge(from, key); err != nil {
			return err
		}
	}
	return supersessionContextCurrent(ctx)
}
