package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"sort"
	"sync"
	"time"

	"github.com/ajadi/quipu3/internal/domain"
	"github.com/ajadi/quipu3/internal/scopepolicy"
)

const (
	supersessionLineageTimeout    = 10 * time.Second
	supersessionLineageSidecars   = 20000
	supersessionLineageProofBytes = 8 << 20
)

func minTime(a, b time.Time) time.Time {
	if b.Before(a) {
		return b
	}
	return a
}

// No embedding: this capability cannot be asserted back into a mutable Access.
type supersessionLineageAccess struct {
	store        *Store
	get, history *authorizedAccess
	selector     scopepolicy.Selector
	proofMu      sync.Mutex
	proofs       map[string]*capturedSupersessionAccess
}

func (s *Store) PrepareSupersessionLineage(parent context.Context, principal string, selector *scopepolicy.Selector) (_ domain.SupersessionLineageReadAccess, retErr error) {
	deadline := time.Now().Add(supersessionLineageTimeout)
	if caller, ok := parent.Deadline(); ok {
		deadline = minTime(deadline, caller)
	}
	ctx, cancel := context.WithDeadline(parent, deadline)
	defer cancel()
	var expiry time.Time
	defer func() {
		retErr = supersessionLineageFailure(parent, ctx, expiry, retErr)
		s.recordAuthorizationDenial(retErr)
	}()
	if err := supersessionContextCurrent(ctx); err != nil {
		return nil, err
	}
	if err := (&capturedSupersessionAccess{store: s}).lock(ctx); err != nil {
		return nil, err
	}
	defer s.authority.RUnlock()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	snapshot, _, err := s.authorizationSnapshot(ctx, tx)
	if err != nil {
		return nil, err
	}
	issued := time.Now().UTC()
	get, err := snapshot.Resolve(principal, selector, "get", issued)
	if err != nil {
		return nil, err
	}
	history, err := snapshot.Resolve(principal, selector, "history", issued)
	if err != nil {
		return nil, err
	}
	frozen := *selector
	frozen.RelatedScopes = append([]string(nil), selector.RelatedScopes...)
	a := &supersessionLineageAccess{store: s, get: &authorizedAccess{store: s, decision: get, snapshot: snapshot}, history: &authorizedAccess{store: s, decision: history, snapshot: snapshot}, selector: frozen}
	expiry = a.expires()
	work, done := a.bounded(ctx)
	defer done()
	if err = a.current(work, tx); err != nil {
		return nil, err
	}
	if err = tx.Commit(); err != nil {
		return nil, err
	}
	// The transaction is closed before using the single-connection db pool.
	if err = a.current(work, s.db); err != nil {
		return nil, err
	}
	return a, nil
}

func (a *supersessionLineageAccess) expires() time.Time {
	expiry := minTime(a.get.decision.ExpiresAt, a.history.decision.ExpiresAt)
	a.proofMu.Lock()
	defer a.proofMu.Unlock()
	for _, proof := range a.proofs {
		expiry = minTime(expiry, proof.expires())
	}
	return expiry
}

func (a *supersessionLineageAccess) bounded(parent context.Context) (context.Context, context.CancelFunc) {
	deadline := minTime(time.Now().Add(supersessionLineageTimeout), a.expires())
	if caller, ok := parent.Deadline(); ok {
		deadline = minTime(deadline, caller)
	}
	// Equality forces a fresh timer even if an earlier parent's Err delivery lags.
	return context.WithDeadline(parent, deadline)
}

func supersessionLineageFailure(parent, work context.Context, expiry time.Time, err error) error {
	if err == nil {
		return nil
	}
	if current := supersessionContextCurrent(parent); current != nil {
		return current
	}
	if !expiry.IsZero() && !time.Now().Before(expiry) {
		return domain.Fail("policy_rejected", "authorization lease expired")
	}
	if errors.Is(err, context.DeadlineExceeded) || supersessionContextCurrent(work) != nil {
		return domain.Fail("not_available", "lineage execution is unavailable")
	}
	return err
}

func (a *supersessionLineageAccess) workCurrent(ctx context.Context) error {
	if err := supersessionContextCurrent(ctx); err != nil {
		return err
	}
	if !time.Now().Before(a.expires()) {
		return domain.Fail("policy_rejected", "authorization lease expired")
	}
	return nil
}

func (a *supersessionLineageAccess) current(ctx context.Context, q epochQuerier) error {
	if err := a.workCurrent(ctx); err != nil {
		return err
	}
	for _, original := range []*authorizedAccess{a.get, a.history} {
		err := original.currentUsing(ctx, q)
		if current := a.workCurrent(ctx); current != nil {
			return current
		}
		if err != nil {
			return err
		}
	}
	return nil
}

func (a *supersessionLineageAccess) permits(id string) bool {
	return supersessionPermission(a.get.decision, id) && supersessionPermission(a.history.decision, id)
}

func (a *supersessionLineageAccess) Read(parent context.Context, query domain.SupersessionLineageQuery) (_ domain.SupersessionLineageResult, retErr error) {
	zero := domain.SupersessionLineageResult{}
	ctx, cancel := a.bounded(parent)
	cancels := []context.CancelFunc{cancel}
	defer func() {
		for _, done := range cancels {
			done()
		}
	}()
	expiry := a.expires()
	defer func() {
		retErr = supersessionLineageFailure(parent, ctx, minTime(expiry, a.expires()), retErr)
		a.store.recordAuthorizationDenial(retErr)
	}()
	query, err := domain.NormalizeSupersessionLineage(query)
	if err != nil {
		return zero, err
	}
	if err = (&capturedSupersessionAccess{store: a.store}).lock(ctx); err != nil {
		return zero, err
	}
	defer a.store.authority.RUnlock()
	if err = a.current(ctx, a.store.db); err != nil {
		return zero, err
	}
	if !a.permits(query.RootID) {
		return zero, domain.Fail("not_found", "object not found")
	}
	tx, err := a.store.db.BeginTx(ctx, nil)
	if err != nil {
		return zero, err
	}
	defer tx.Rollback()
	result, err := a.graph(ctx, tx, query.RootID)
	if err != nil {
		return zero, err
	}
	var proofs map[string]*capturedSupersessionAccess
	if query.Mode == "historical" {
		proofs, err = a.historicalUsing(ctx, tx, &result)
		if err != nil {
			return zero, err
		}
		for _, proof := range proofs {
			expiry = minTime(expiry, proof.expires())
		}
		work, done := capturedBounded(ctx, expiry)
		cancels = append(cancels, done)
		ctx = work
	}
	if err = a.current(ctx, tx); err != nil {
		return zero, err
	}
	if err = lineageProofsCurrent(ctx, tx, proofs); err != nil {
		return zero, err
	}
	if err = tx.Commit(); err != nil {
		return zero, err
	}
	if err = a.current(ctx, a.store.db); err != nil {
		return zero, err
	}
	if err = lineageProofsCurrent(ctx, a.store.db, proofs); err != nil {
		return zero, err
	}
	if err = a.remember(proofs); err != nil {
		return zero, err
	}
	if err = a.current(ctx, a.store.db); err != nil {
		return zero, err
	}
	return result, nil
}

func (a *supersessionLineageAccess) Publish(parent context.Context, sink func(context.Context) error) (retErr error) {
	if sink == nil {
		return domain.Invalid("a publication sink is required")
	}
	ctx, cancel := a.bounded(parent)
	defer cancel()
	defer func() {
		retErr = supersessionLineageFailure(parent, ctx, a.expires(), retErr)
		a.store.recordAuthorizationDenial(retErr)
	}()
	if err := (&capturedSupersessionAccess{store: a.store}).lock(ctx); err != nil {
		return err
	}
	defer a.store.authority.RUnlock()
	if err := a.current(ctx, a.store.db); err != nil {
		return err
	}
	tx, err := a.store.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err = a.verifyHistoricalPublication(ctx, tx); err != nil {
		return err
	}
	if err = tx.Commit(); err != nil {
		return err
	}
	if err = a.current(ctx, a.store.db); err != nil {
		return err
	}
	publication, done := a.bounded(ctx)
	defer done()
	if err := a.current(publication, a.store.db); err != nil {
		return err
	}
	if err := sink(publication); err != nil {
		return err
	}
	return a.current(publication, a.store.db)
}

var _ domain.SupersessionLineageReadAccess = (*supersessionLineageAccess)(nil)

func (a *supersessionLineageAccess) sidecars(ctx context.Context, tx *sql.Tx) (map[string][]string, error) {
	rows, err := tx.QueryContext(ctx, "SELECT atom_id,other_atom_id,relation_id FROM supersession_participant_events ORDER BY event_id LIMIT ?", supersessionLineageSidecars+1)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	index := map[string][]string{}
	count := 0
	for rows.Next() {
		if err := a.workCurrent(ctx); err != nil {
			return nil, err
		}
		var atom, other, relation string
		if err := rows.Scan(&atom, &other, &relation); err != nil {
			return nil, err
		}
		count++
		if count > supersessionLineageSidecars || domain.ValidateID(atom) != nil || domain.ValidateID(other) != nil || atom == other || domain.ValidateID(relation) != nil {
			return nil, supersessionGraphUnavailable()
		}
		index[atom] = append(index[atom], relation)
		index[other] = append(index[other], relation)
	}
	return index, rows.Err()
}

// Collect complete topology before interpreting event bindings or proving a DAG.
// Command/sidecar witnesses prevent retagged or missing edges from disappearing.
func (a *supersessionLineageAccess) collect(ctx context.Context, tx *sql.Tx, root string, sidecars map[string][]string) (map[string]bool, []string, error) {
	adjacent := map[string][]string{}
	for id, object := range a.get.snapshot.Objects {
		if err := a.workCurrent(ctx); err != nil {
			return nil, nil, err
		}
		if object.Guard.RelationType == "supersedes" {
			for _, endpoint := range object.Guard.Endpoints {
				adjacent[endpoint] = append(adjacent[endpoint], id)
			}
		}
	}
	type visit struct {
		id    string
		depth int
	}
	nodes, edges := map[string]bool{root: true}, map[string]bool{}
	queue := []visit{{root, 0}}
	for len(queue) != 0 {
		v := queue[0]
		queue = queue[1:]
		if err := a.workCurrent(ctx); err != nil {
			return nil, nil, err
		}
		if !a.permits(v.id) {
			return nil, nil, supersessionGraphUnavailable()
		}
		candidates := map[string]bool{}
		for _, id := range adjacent[v.id] {
			candidates[id] = true
		}
		for _, id := range sidecars[v.id] {
			candidates[id] = true
		}
		rows, err := tx.QueryContext(ctx, "SELECT relation_id,old_id,new_id FROM supersession_commands WHERE old_id=? OR new_id=? ORDER BY relation_id LIMIT ?", v.id, v.id, domain.SupersessionLineageMaxEdges+1)
		if err != nil {
			return nil, nil, err
		}
		count := 0
		for rows.Next() {
			var relation, old, newID string
			if err = rows.Scan(&relation, &old, &newID); err != nil {
				break
			}
			count++
			if count > domain.SupersessionLineageMaxEdges || !supersessionEndpoints(a.get.snapshot.Objects[relation].Guard, old, newID) {
				err = supersessionGraphUnavailable()
				break
			}
			candidates[relation] = true
		}
		if err == nil {
			err = rows.Err()
		}
		rows.Close()
		if current := a.workCurrent(ctx); current != nil {
			return nil, nil, current
		}
		if err != nil {
			return nil, nil, err
		}
		ids := make([]string, 0, len(candidates))
		for id := range candidates {
			ids = append(ids, id)
		}
		sort.Strings(ids)
		for _, id := range ids {
			guard := a.get.snapshot.Objects[id].Guard
			if domain.ValidateID(id) != nil || !a.permits(id) || guard.RelationType != "supersedes" || len(guard.Endpoints) != 2 || guard.Endpoints[0] == guard.Endpoints[1] || guard.Endpoints[0] != v.id && guard.Endpoints[1] != v.id {
				return nil, nil, supersessionGraphUnavailable()
			}
			if edges[id] {
				continue
			}
			if len(edges) >= domain.SupersessionLineageMaxEdges {
				return nil, nil, supersessionGraphUnavailable()
			}
			edges[id] = true
			for _, endpoint := range guard.Endpoints {
				if !nodes[endpoint] {
					if domain.ValidateID(endpoint) != nil || len(nodes) >= domain.SupersessionLineageMaxNodes || v.depth+1 > domain.SupersessionLineageMaxDepth {
						return nil, nil, supersessionGraphUnavailable()
					}
					nodes[endpoint] = true
					queue = append(queue, visit{endpoint, v.depth + 1})
				}
			}
		}
	}
	ids := make([]string, 0, len(edges))
	for id := range edges {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	return nodes, ids, nil
}

func (a *supersessionLineageAccess) participantState(ctx context.Context, tx *sql.Tx, id string) (string, error) {
	if err := a.workCurrent(ctx); err != nil {
		return "", err
	}
	var revision int64
	var status string
	if err := tx.QueryRowContext(ctx, "SELECT revision,status FROM atoms WHERE id=? AND authorization_model='scope-policy-v1'", id).Scan(&revision, &status); err != nil || revision != a.get.snapshot.Objects[id].Revision {
		return "", supersessionGraphUnavailable()
	}
	// Recognize intact contradiction envelopes separately; no request/body loads.
	var orphan bool
	err := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM events e WHERE e.atom_id=?
        AND (e.kind='superseded' OR e.kind='updated' AND e.command_id<>e.id)
        AND NOT EXISTS(SELECT 1 FROM supersession_commands c WHERE c.correlation_id=e.command_id AND
            (e.kind='superseded' AND c.old_id=e.atom_id AND c.old_event=e.id OR
             e.kind='updated' AND c.new_id=e.atom_id AND c.new_event=e.id))
        AND NOT EXISTS(SELECT 1 FROM contradiction_commands c WHERE e.kind='updated'
            AND c.correlation_id=e.command_id AND c.recorded_at=e.occurred_at AND
            (c.left_id=e.atom_id AND c.left_event=e.id AND c.left_revision=e.atom_revision OR
             c.right_id=e.atom_id AND c.right_event=e.id AND c.right_revision=e.atom_revision)))`, id).Scan(&orphan)
	if current := a.workCurrent(ctx); current != nil {
		return "", current
	}
	if err != nil || orphan {
		return "", supersessionGraphUnavailable()
	}
	return status, nil
}

func (a *supersessionLineageAccess) graph(ctx context.Context, tx *sql.Tx, root string) (domain.SupersessionLineageResult, error) {
	zero := domain.SupersessionLineageResult{}
	sidecars, err := a.sidecars(ctx, tx)
	if err != nil {
		return zero, err
	}
	nodes, edges, err := a.collect(ctx, tx, root, sidecars)
	if err != nil {
		return zero, err
	}
	result := domain.SupersessionLineageResult{Version: 1, RootID: root, GraphState: "complete_current", HistoryState: "current_only", Nodes: []domain.SupersessionLineageNode{}, Edges: []domain.SupersessionLineageEdge{}}
	states := map[string]string{}
	for id := range nodes {
		status, err := a.participantState(ctx, tx, id)
		if err != nil {
			return zero, err
		}
		states[id] = status
		result.Nodes = append(result.Nodes, domain.SupersessionLineageNode{ID: id, CurrentRevision: a.get.snapshot.Objects[id].Revision})
	}
	sort.Slice(result.Nodes, func(i, j int) bool { return result.Nodes[i].ID < result.Nodes[j].ID })
	directed := map[string][]string{}
	rootRole := false
	for _, id := range edges {
		if err := a.workCurrent(ctx); err != nil {
			return zero, err
		}
		c, err := readSupersessionMetadata(tx.QueryRowContext(ctx, "SELECT "+supersessionMetadataColumns+" FROM supersession_commands WHERE relation_id=?", id))
		if err != nil {
			return zero, supersessionGraphUnavailable()
		}
		r := c.Receipt
		if !nodes[r.OldID] || !nodes[r.NewID] || !a.permits(r.OldID) || !a.permits(r.NewID) || len(directed[r.OldID]) != 0 {
			return zero, supersessionGraphUnavailable()
		}
		if _, _, err = compositionVerifySupersessionMetadata(ctx, tx, compositionSupersessionKey{principal: c.Principal, commandID: c.Receipt.CommandID}); err != nil {
			if currentErr := a.current(ctx, tx); currentErr != nil {
				return zero, currentErr
			}
			return zero, supersessionGraphUnavailable()
		}
		if err = verifySupersession(ctx, tx, a.get.snapshot, c); err != nil {
			return zero, supersessionGraphUnavailable()
		}
		if err = a.workCurrent(ctx); err != nil {
			return zero, err
		}
		old, newID := a.get.snapshot.Objects[r.OldID], a.get.snapshot.Objects[r.NewID]
		if old.Revision < r.OldRevision || newID.Revision < r.NewRevision || old.Revision == r.OldRevision && states[r.OldID] != "superseded" || newID.Revision == r.NewRevision && states[r.NewID] != "active" {
			return zero, supersessionGraphUnavailable()
		}
		basis := "current"
		if old.Revision != r.OldRevision || newID.Revision != r.NewRevision {
			basis = "basis_revised"
		}
		directed[r.OldID] = []string{r.NewID}
		rootRole = rootRole || root == r.OldID || root == r.NewID
		result.Edges = append(result.Edges, domain.SupersessionLineageEdge{RelationID: id, CurrentRelationRevision: a.get.snapshot.Objects[id].Revision, CommandID: r.CommandID, CorrelationID: r.CorrelationID, OldID: r.OldID, OldRevision: r.OldRevision, NewID: r.NewID, NewRevision: r.NewRevision, RecordedAt: time.UnixMicro(c.Recorded).UTC(), BasisState: basis})
	}
	for id, status := range states {
		if status == "superseded" && len(directed[id]) != 1 {
			return zero, supersessionGraphUnavailable()
		}
	}
	if !rootRole && a.get.snapshot.Objects[root].Guard.RelationType != "" {
		return zero, domain.Invalid("lineage requires a participant root")
	}
	if err := supersessionDirectedProof(ctx, nodes, directed); err != nil {
		return zero, err
	}
	encoded, err := json.Marshal(result)
	if err != nil || len(encoded) > domain.SupersessionLineageMaxBytes {
		return zero, domain.Fail("not_available", "lineage response is unavailable")
	}
	if err := a.workCurrent(ctx); err != nil {
		return zero, err
	}
	return result, nil
}
