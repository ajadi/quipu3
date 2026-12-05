package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"time"

	"github.com/ajadi/quipu3/internal/domain"
	"github.com/ajadi/quipu3/internal/scopepolicy"
)

// The caller owns the transaction and authority fence. CURRENT is the original
// handle's decision pair; historical evaluation cannot refresh its lease/grants.
func (a *supersessionLineageAccess) capturedUsing(ctx context.Context, tx *sql.Tx, relation string) (_ *capturedSupersessionAccess, retErr error) {
	parent := ctx
	cancels := []context.CancelFunc{}
	defer func() {
		for _, cancel := range cancels {
			cancel()
		}
	}()
	c := &capturedSupersessionAccess{store: a.store, snapshot: a.get.snapshot,
		decisions: []scopepolicy.Decision{a.get.decision, a.history.decision}}
	defer func() { retErr = supersessionLineageFailure(parent, ctx, c.expires(), retErr) }()
	if err := c.current(ctx, tx); err != nil {
		return nil, err
	}
	if !a.permits(relation) {
		return nil, supersessionGraphUnavailable()
	}
	var err error
	c.command, err = readSupersessionMetadata(tx.QueryRowContext(ctx, "SELECT "+supersessionMetadataColumns+" FROM supersession_commands WHERE relation_id=?", relation))
	if err != nil || verifySupersession(ctx, tx, c.snapshot, c.command) != nil {
		return nil, supersessionGraphUnavailable()
	}
	if err = c.verifyCompositionMetadata(ctx, tx, c.command); err != nil {
		return nil, supersessionGraphUnavailable()
	}
	capture, err := loadSupersessionCapturePrepared(ctx, tx, nil, c.command)
	if err != nil {
		return nil, supersessionGraphUnavailable()
	}
	c.capture = *capture
	raw, err := json.Marshal(capture)
	if err != nil {
		return nil, supersessionGraphUnavailable()
	}
	c.witness = string(raw)
	for _, closure := range [][]supersessionDisclosureCapture{capture.BeforeClosure, capture.ResultClosure} {
		original := capturedSnapshot(c.snapshot, closure)
		for _, op := range []string{"get", "history"} {
			d, err := original.Resolve(a.get.decision.Principal, &a.selector, op, a.get.decision.IssuedAt)
			if err != nil {
				return nil, supersessionGraphUnavailable()
			}
			c.decisions = append(c.decisions, d)
		}
		work, cancel := capturedBounded(ctx, c.expires())
		cancels = append(cancels, cancel)
		ctx = work
		if err = c.current(ctx, tx); err != nil {
			return nil, err
		}
		for _, object := range closure {
			for _, d := range []scopepolicy.Decision{c.decisions[0], c.decisions[1], c.decisions[len(c.decisions)-2], c.decisions[len(c.decisions)-1]} {
				if !supersessionPermission(d, object.ID) {
					return nil, supersessionGraphUnavailable()
				}
			}
		}
	}
	return c, nil
}

func (a *supersessionLineageAccess) historicalUsing(ctx context.Context, tx *sql.Tx, result *domain.SupersessionLineageResult) (_ map[string]*capturedSupersessionAccess, retErr error) {
	parent := ctx
	var expiry time.Time
	var cancels []context.CancelFunc
	defer func() {
		for _, cancel := range cancels {
			cancel()
		}
	}()
	defer func() { retErr = supersessionLineageFailure(parent, ctx, expiry, retErr) }()
	proofs := make(map[string]*capturedSupersessionAccess, len(result.Edges))
	proofBytes := 0
	for i := range result.Edges {
		edge := &result.Edges[i]
		c, err := a.capturedUsing(ctx, tx, edge.RelationID)
		if err != nil {
			return nil, err
		}
		proofBytes += len(c.witness)
		if proofBytes > supersessionLineageProofBytes {
			return nil, domain.Fail("not_available", "lineage response is unavailable")
		}
		if expiry.IsZero() || c.expires().Before(expiry) {
			expiry = c.expires()
		}
		work, cancel := capturedBounded(ctx, c.expires())
		cancels = append(cancels, cancel)
		ctx = work
		captured, err := c.readUsing(work, tx)
		if err != nil {
			if !time.Now().Before(c.expires()) {
				return nil, domain.Fail("policy_rejected", "authorization lease expired")
			}
			if current := c.current(ctx, tx); current != nil {
				return nil, current
			}
			if current := a.current(ctx, tx); current != nil {
				return nil, current
			}
			return nil, supersessionGraphUnavailable()
		}
		edge.History = &domain.SupersessionLineageHistoryReference{Version: domain.CapturedSupersessionVersion,
			RelationID: edge.RelationID, OldBeforeRevision: captured.Old.Before.Revision,
			OldResultRevision: captured.Old.Result.Revision, NewBeforeRevision: captured.New.Before.Revision,
			NewResultRevision: captured.New.Result.Revision, RelationRevision: captured.Relation.Revision}
		proofs[edge.RelationID] = c
	}
	result.HistoryState = "complete_retained_transitions"
	result.RetentionState = "not_applied"
	raw, err := json.Marshal(result)
	if err != nil || len(raw) > domain.SupersessionLineageMaxBytes {
		return nil, domain.Fail("not_available", "lineage response is unavailable")
	}
	if err := lineageProofsCurrent(ctx, tx, proofs); err != nil {
		return nil, err
	}
	return proofs, a.current(ctx, tx)
}

func lineageProofsCurrent(ctx context.Context, q epochQuerier, proofs map[string]*capturedSupersessionAccess) error {
	for _, c := range proofs {
		if err := c.current(ctx, q); err != nil {
			if !time.Now().Before(c.expires()) {
				return domain.Fail("policy_rejected", "authorization lease expired")
			}
			return err
		}
	}
	return nil
}

// Retain all successful historical reads on this handle, rather than replace a
// previous buffer's proof when the same capability is read again concurrently.
func (a *supersessionLineageAccess) remember(proofs map[string]*capturedSupersessionAccess) error {
	a.proofMu.Lock()
	defer a.proofMu.Unlock()
	if a.proofs == nil {
		a.proofs = make(map[string]*capturedSupersessionAccess)
	}
	count := len(a.proofs)
	proofBytes := 0
	for _, c := range a.proofs {
		proofBytes += len(c.witness)
	}
	for id, c := range proofs {
		if prior := a.proofs[id]; prior != nil {
			if prior.command != c.command || prior.witness != c.witness {
				return supersessionGraphUnavailable()
			}
		} else {
			count++
			proofBytes += len(c.witness)
		}
	}
	if count > domain.SupersessionLineageMaxEdges || proofBytes > supersessionLineageProofBytes {
		return domain.Fail("not_available", "lineage response is unavailable")
	}
	for id, c := range proofs {
		a.proofs[id] = c
	}
	return nil
}

func (a *supersessionLineageAccess) verifyHistoricalPublication(ctx context.Context, tx *sql.Tx) error {
	if err := a.verifyHistoricalProofs(ctx, tx); err != nil {
		return err
	}
	return a.current(ctx, tx)
}

func (a *supersessionLineageAccess) verifyHistoricalProofs(ctx context.Context, tx *sql.Tx) error {
	a.proofMu.Lock()
	proofs := make([]*capturedSupersessionAccess, 0, len(a.proofs))
	for _, c := range a.proofs {
		proofs = append(proofs, c)
	}
	a.proofMu.Unlock()
	for _, c := range proofs {
		work, cancel := capturedBounded(ctx, c.expires())
		err := c.verify(work, tx)
		cancel()
		if err != nil {
			return err
		}
	}
	return nil
}
