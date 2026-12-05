package store

import (
	"context"
	"database/sql"
	"encoding/json"

	"github.com/ajadi/quipu3/internal/domain"
	"github.com/ajadi/quipu3/internal/scopepolicy"
)

type usageOutcomeEvaluation struct {
	Policy    domain.UsagePolicyResult              `json:"policy"`
	Summaries map[string]domain.UsageOutcomeSummary `json:"summaries"`
}

// Private until the complete TASK-107 storage/transport/evaluation boundary is accepted.
// An unavailable observation fails the whole read rather than becoming zero utility.
func (s *Store) evaluateUsageOutcomes(parent context.Context, reader string, selector *scopepolicy.Selector, query domain.UsagePolicyQuery, publish func(context.Context, usageOutcomeEvaluation) error) (_ usageOutcomeEvaluation, retErr error) {
	return s.evaluateUsageOutcomesAuthorized(parent, reader, selector, query, publish, nil)
}

func (s *Store) deliverUsageOutcomeEvaluation(parent context.Context, reader string, selector *scopepolicy.Selector, query domain.UsagePolicyQuery, authority func(context.Context, string) error, sink func(context.Context, []byte) error) error {
	if authority == nil || sink == nil {
		return domain.Invalid("trusted authority and a usage evaluation publication sink are required")
	}
	_, err := s.evaluateUsageOutcomesAuthorized(parent, reader, selector, query, func(work context.Context, result usageOutcomeEvaluation) error {
		payload, err := json.Marshal(result)
		if err != nil || len(payload) > domain.MaxKnowledgeOutput {
			return knowledgeSaturated()
		}
		return sink(work, payload)
	}, authority)
	return err
}

func (s *Store) evaluateUsageOutcomesAuthorized(parent context.Context, reader string, selector *scopepolicy.Selector, query domain.UsagePolicyQuery, publish func(context.Context, usageOutcomeEvaluation) error, authority func(context.Context, string) error) (_ usageOutcomeEvaluation, retErr error) {
	var zero usageOutcomeEvaluation
	query, err := domain.NormalizeUsagePolicyQuery(query)
	if err != nil {
		return zero, err
	}
	if publish == nil {
		return zero, domain.Invalid("a usage publication sink is required")
	}
	if _, _, err = knowledgeRequest(reader, selector, "evaluate_usage_outcomes", query); err != nil {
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
	if err = s.erasureLock(ctx); err != nil {
		return zero, err
	}
	defer s.authority.Unlock()
	authorize := func(work context.Context) error {
		if err := supersessionContextCurrent(parent); err != nil {
			return err
		}
		if err := supersessionContextCurrent(work); err != nil {
			return err
		}
		if authority != nil {
			if err := authority(work, reader); err != nil {
				return err
			}
		}
		if err := supersessionContextCurrent(parent); err != nil {
			return err
		}
		return supersessionContextCurrent(work)
	}
	if err = authorize(ctx); err != nil {
		return zero, err
	}
	tx, err := s.beginLeaseTransaction(ctx)
	if err != nil {
		return zero, err
	}
	defer tx.close()
	result := usageOutcomeEvaluation{Summaries: map[string]domain.UsageOutcomeSummary{}}
	var snapshots []knowledgeEchoSnapshot
	var proofs []usageOutcomeProof
	total := 0
	for _, candidate := range query.Candidates {
		row, e := selectionLineageLoad(a.ctx, tx.tx, candidate.OutputID)
		if e != nil {
			return zero, e
		}
		refs, e := row.validate()
		if e != nil {
			return zero, e
		}
		m, e := loadKnowledgeMetadata(a.ctx, tx.tx, row.KnowledgeID, row.Revision)
		if e != nil || !selectionCoreBinding(row, m, refs) {
			return zero, knowledgeNotFound()
		}
		for _, id := range []string{m.id, row.OutputID} {
			point := m
			point.id = id
			issued, e := s.knowledgeAuthority(a.ctx, tx.tx, reader, selector, point, "get", false)
			if e != nil {
				return zero, e
			}
			if e = a.merge(tx.tx, issued); e != nil {
				return zero, e
			}
		}
		snapshot, e := s.loadKnowledgeEchoSources(&a, tx.tx, reader, selector, domain.KnowledgeSourceEchoQuery{Version: 1, KnowledgeID: row.KnowledgeID, ExpectedRevision: row.Revision}, func(string) error { return nil })
		if e != nil {
			return zero, e
		}
		snapshots = append(snapshots, snapshot)
		type identity struct{ id, event, output, command string }
		var observations []identity
		e = erasureRows(a.ctx, tx.tx, `SELECT observation_id,event_id,output_id,command_id FROM usage_outcomes WHERE output_id=? ORDER BY observation_id`, domain.MaxUsageOutcomesPerStore-total, func(rows *sql.Rows) error {
			var item identity
			if e := rows.Scan(&item.id, &item.event, &item.output, &item.command); e != nil {
				return e
			}
			observations = append(observations, item)
			return nil
		}, candidate.OutputID)
		if e != nil {
			return zero, e
		}
		total += len(observations)
		var summary domain.UsageOutcomeSummary
		for _, item := range observations {
			receipt, _, proof, e := s.usageOutcomeStoredProof(&a, tx.tx, reader, selector, item.id, item.event, item.output, item.command, false)
			if e != nil {
				return zero, e
			}
			proofs = append(proofs, proof)
			summary.Observe(receipt)
		}
		result.Summaries[candidate.OutputID] = summary
	}
	result.Policy, err = domain.ApplyUsagePolicy(query, result.Summaries)
	if err != nil {
		return zero, err
	}
	raw, err := json.Marshal(result)
	if err != nil || len(raw) > domain.MaxKnowledgeOutput {
		return zero, knowledgeSaturated()
	}
	work, err := tx.arm(a.access.expires)
	if err != nil {
		return zero, err
	}
	current := func() error {
		if err := authorize(work); err != nil {
			return err
		}
		for _, snapshot := range snapshots {
			for _, m := range snapshot.metadata {
				if e := knowledgeRecheckHeads(work, tx.tx, m); e != nil {
					return e
				}
			}
		}
		for _, proof := range proofs {
			if e := proof.recheck(&a, tx.tx); e != nil {
				return e
			}
		}
		return a.access.current(work, tx.tx, tx)
	}
	if err = current(); err != nil {
		return zero, err
	}
	if err = knowledgeFault("usage_outcome_before_publication"); err != nil {
		return zero, err
	}
	if err = current(); err != nil {
		return zero, err
	}
	if err = publish(work, result); err != nil {
		return zero, tx.contextError(err)
	}
	if err = current(); err != nil {
		return zero, err
	}
	if err = tx.close(); err != nil {
		return zero, err
	}
	if err = a.access.current(tx.parent, s.db, tx); err != nil {
		return zero, err
	}
	if err = authorize(a.ctx); err != nil {
		return zero, err
	}
	return result, nil
}
