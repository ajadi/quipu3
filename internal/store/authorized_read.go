package store

import (
	"context"
	"encoding/json"
	"slices"
	"sort"
	"time"

	"github.com/ajadi/quipu3/internal/domain"
	"github.com/ajadi/quipu3/internal/scopepolicy"
)

func (a *authorizedAccess) render(atom domain.Atom, score float64) scopepolicy.Record {
	p := a.decision.Permissions[atom.ID]
	labels := make([]string, 0, len(p.Witnesses))
	for _, w := range p.Witnesses {
		labels = append(labels, w.Scope)
	}
	atom.Scope = domain.Scope{}
	// Raw provenance is not independently labelled. It is safe to return only
	// when the source closure is visible; promotion never publishes hidden IDs.
	if p.ProvenanceState != "available" {
		atom.Provenance = domain.Provenance{}
		atom.Value.Actor = ""
		atom.Value.Evidence = ""
	}
	guard := a.snapshot.Objects[atom.ID].Guard
	return scopepolicy.Record{Atom: atom, Memberships: labels, ProvenanceState: p.ProvenanceState, Endpoints: slices.Clone(guard.Endpoints), RelationType: guard.RelationType, Score: score}
}

func (a *authorizedAccess) Read(ctx context.Context, q scopepolicy.Query) (_ scopepolicy.Result, retErr error) {
	defer func() { a.store.recordAuthorizationDenial(retErr) }()
	zero := scopepolicy.Result{Records: []scopepolicy.Record{}}
	if err := a.store.lockClientReadAuthority(ctx); err != nil {
		return zero, err
	}
	defer a.store.authority.RUnlock()
	if err := a.current(ctx); err != nil {
		return zero, err
	}
	if q.Expansion != nil {
		if a.decision.Operation != "graph_expand" || q.Graph != nil || len(q.IDs) != 0 || q.Text != "" || q.Limit != 0 || q.MemoryClass != "" || q.Kind != "" || q.SessionID != "" || len(q.Tags) != 0 || q.Generation != nil || len(q.Vector) != 0 || q.Union {
			return zero, domain.Invalid("graph expansion requires an exclusive graph read query")
		}
		expansion, err := domain.NormalizeGraphExpansion(*q.Expansion)
		if err != nil {
			return zero, err
		}
		q.Expansion = &expansion
	}
	if q.Graph != nil {
		if a.decision.Operation != "relation_read" && a.decision.Operation != "graph_expand" {
			return zero, domain.Invalid("graph cutoffs require a graph read operation")
		}
		window, err := domain.NormalizeGraphWindow(*q.Graph)
		if err != nil {
			return zero, err
		}
		q.Graph = &window
	}
	if q.Limit == 0 {
		q.Limit = 20
	}
	if q.Limit < 1 || q.Limit > 100 || len(q.IDs) > 100 {
		return zero, domain.Invalid("query exceeds result bound")
	}
	seen := map[string]bool{}
	for _, id := range q.IDs {
		if domain.ValidateID(id) != nil || seen[id] {
			return zero, domain.Invalid("invalid object IDs")
		}
		seen[id] = true
	}
	var result scopepolicy.Result
	var err error
	switch a.decision.Operation {
	case "search":
		if len(q.IDs) != 0 {
			return zero, domain.Invalid("search does not accept object IDs")
		}
		result, err = a.search(ctx, q)
	case "get", "relation_read", "history", "promote":
		if len(q.IDs) != 1 {
			return zero, domain.Invalid("one object ID is required")
		}
		if _, ok := a.decision.Permissions[q.IDs[0]]; !ok {
			if a.decision.Operation == "promote" {
				zero.ProposalOnly = true
				return zero, nil
			}
			return zero, domain.Fail("not_found", "object not found")
		}
		if a.decision.Operation == "relation_read" && len(a.snapshot.Objects[q.IDs[0]].Guard.Endpoints) != 2 {
			return zero, domain.Fail("not_found", "relation not found")
		}
		result, err = a.readIDsAt(ctx, q.IDs, a.decision.Operation == "history", q.Graph, q.Limit)
		if err == nil && q.Graph != nil && result.Count == 0 {
			return zero, domain.Fail("not_found", "relation not found")
		}
	case "candidate":
		if len(q.IDs) != 2 {
			return zero, domain.Invalid("candidate comparison requires two distinct IDs")
		}
		for _, id := range q.IDs {
			if _, ok := a.decision.Permissions[id]; !ok {
				return zero, domain.Fail("not_found", "candidate not found")
			}
		}
		result, err = a.readIDs(ctx, q.IDs, false)
	case "graph_expand":
		if q.Expansion != nil {
			result, err = a.expandGraph(ctx, *q.Expansion)
			break
		}
		if len(q.IDs) != 1 {
			return zero, domain.Invalid("graph expansion requires one root")
		}
		root := q.IDs[0]
		if _, ok := a.decision.Permissions[root]; !ok {
			return zero, nil
		}
		ids := []string{}
		for id, o := range a.snapshot.Objects {
			if _, ok := a.decision.Permissions[id]; ok && len(o.Guard.Endpoints) == 2 && slices.Contains(o.Guard.Endpoints, root) {
				ids = append(ids, id)
			}
		}
		sort.Strings(ids)
		if q.Graph != nil && len(ids) > scopepolicy.MaxGraphRelations {
			return zero, domain.Fail("policy_unavailable", "graph relations exceed bounded read")
		}
		result, err = a.readIDsAt(ctx, ids, false, q.Graph, q.Limit)
	case "stats":
		if len(q.IDs) != 0 {
			return zero, domain.Invalid("stats does not accept object IDs")
		}
		result = zero
		result.Count = len(a.decision.Permissions)
	case "context_packet", "delivery", "queued_context":
		if len(q.IDs) == 0 {
			return zero, domain.Invalid("explicit object IDs are required")
		}
		ids := []string{}
		for _, id := range q.IDs {
			if _, ok := a.decision.Permissions[id]; ok {
				ids = append(ids, id)
			}
		}
		if len(ids) > q.Limit {
			ids = ids[:q.Limit]
		}
		result, err = a.readIDs(ctx, ids, false)
	default:
		return zero, domain.Fail("policy_rejected", "this access handle cannot read")
	}
	if err != nil {
		return zero, err
	}
	for i := range result.Records {
		if err = a.relationBasis(ctx, &result.Records[i]); err != nil {
			return zero, err
		}
	}
	for i := range result.History {
		if err = a.relationBasis(ctx, &result.History[i].Record); err != nil {
			return zero, err
		}
	}
	if err = a.current(ctx); err != nil {
		return zero, err
	}
	return result, nil
}

func (a *authorizedAccess) readIDs(ctx context.Context, ids []string, history bool) (result scopepolicy.Result, retErr error) {
	return a.readIDsAt(ctx, ids, history, nil, 0)
}

func (a *authorizedAccess) readIDsAt(ctx context.Context, ids []string, history bool, window *domain.GraphWindow, limit int) (result scopepolicy.Result, retErr error) {
	result = scopepolicy.Result{Records: []scopepolicy.Record{}}
	tx, err := a.store.db.BeginTx(ctx, nil)
	if err != nil {
		return result, err
	}
	defer tx.Rollback()
	parentCtx := ctx
	work, cancel, check, err := a.store.temporalMetadataContext(parentCtx, tx, a.decision)
	if err != nil {
		return scopepolicy.Result{}, err
	}
	defer cancel()
	finished := false
	defer func() {
		var fenceErr error
		if finished {
			fenceErr = a.current(parentCtx)
		} else {
			fenceErr = check(nil)
		}
		if fenceErr != nil {
			result, retErr = scopepolicy.Result{}, fenceErr
		}
	}()
	ctx = work
	var projection *graphProjection
	if window != nil {
		projection = &graphProjection{window: *window, cache: map[string]graphMetadata{}}
	}
	for _, id := range ids {
		if !history {
			withdrawn, supportErr := a.soloAtomSupportWithdrawn(ctx, tx, id)
			if supportErr != nil {
				return scopepolicy.Result{}, supportErr
			}
			if withdrawn {
				continue
			}
		}
		var graph *scopepolicy.GraphView
		if projection != nil {
			var eligible bool
			graph, eligible, err = a.preflightGraph(ctx, tx, id, projection)
			if err != nil {
				return scopepolicy.Result{}, err
			}
			if !eligible {
				continue
			}
		}
		if !history {
			a.retainSoloAtomSupport(id)
		}
		if err = a.preflightCompositionRelation(ctx, tx, id); err != nil {
			return scopepolicy.Result{}, err
		}
		type historyHeader struct {
			item        scopepolicy.Historical
			correlation string
		}
		var headers []historyHeader
		if history {
			var revision int64
			if err = tx.QueryRowContext(ctx, "SELECT revision FROM atoms WHERE id=? AND authorization_model='scope-policy-v1'", id).Scan(&revision); err != nil {
				return scopepolicy.Result{}, err
			}
			rows, e := tx.QueryContext(ctx, "SELECT id,kind,occurred_at,command_id FROM events WHERE atom_id=? AND atom_revision=? ORDER BY occurred_at,id LIMIT 101", id, revision)
			if e != nil {
				return scopepolicy.Result{}, e
			}
			for rows.Next() {
				var header historyHeader
				var occurred int64
				if e = rows.Scan(&header.item.ID, &header.item.Kind, &occurred, &header.correlation); e != nil {
					rows.Close()
					return scopepolicy.Result{}, e
				}
				header.item.OccurredAt = time.UnixMicro(occurred).UTC()
				headers = append(headers, header)
			}
			e = rows.Err()
			rows.Close()
			if e != nil {
				return scopepolicy.Result{}, e
			}
			eligible := headers[:0]
			for _, header := range headers {
				allowed, guardErr := a.preflightSupersessionHistory(ctx, tx, &header.item, domain.Atom{ID: id, Revision: revision}, header.correlation)
				if guardErr != nil {
					return scopepolicy.Result{}, guardErr
				}
				if allowed {
					eligible = append(eligible, header)
				}
			}
			headers = eligible
		}
		if err = a.currentUsing(ctx, tx); err != nil {
			return scopepolicy.Result{}, err
		}
		// IDs arrive only from the private decision's permitted set. The marker is
		// additionally checked in SQL to keep target/legacy storage disjoint.
		atom, e := scanAtom(tx.QueryRowContext(ctx, "SELECT "+atomColumns+" FROM atoms a JOIN scopes sc ON sc.scope_key=a.scope_key WHERE a.id=? AND a.authorization_model='scope-policy-v1'", id))
		if e != nil {
			return scopepolicy.Result{}, e
		}
		if e = check(nil); e != nil {
			return scopepolicy.Result{}, e
		}
		atom.Tags, e = membershipStrings(ctx, tx, "SELECT tag FROM atom_tags WHERE atom_id=? ORDER BY tag", id)
		if e != nil {
			return scopepolicy.Result{}, e
		}
		if e = check(nil); e != nil {
			return scopepolicy.Result{}, e
		}
		atom.Value, e = readValueProfile(ctx, tx, id)
		if e != nil {
			return scopepolicy.Result{}, e
		}
		if e = check(nil); e != nil {
			return scopepolicy.Result{}, e
		}
		record := a.render(atom, 0)
		record.Graph = graph
		result.Records = append(result.Records, record)
		if history {
			for _, header := range headers {
				item, correlation := header.item, header.correlation
				var payload string
				if e = a.currentUsing(ctx, tx); e != nil {
					return scopepolicy.Result{}, e
				}
				if e = tx.QueryRowContext(ctx, "SELECT payload FROM events WHERE id=? AND atom_id=? AND atom_revision=?", item.ID, id, atom.Revision).Scan(&payload); e != nil {
					return scopepolicy.Result{}, e
				}
				if e = check(nil); e != nil {
					return scopepolicy.Result{}, e
				}
				var past domain.Atom
				if json.Unmarshal([]byte(payload), &past) != nil || past.ID != id {
					return scopepolicy.Result{}, domain.Fail("policy_unavailable", "historical payload is unavailable")
				}
				if past.Value.Version == 0 {
					past.Value = domain.LegacyUnknownValueProfile()
				}
				// Each historical version requires its own source fingerprint/guard.
				// This first boundary only releases the guarded current version; future
				// lifecycle writers must persist per-version guards before widening it.
				if past.Revision != atom.Revision {
					continue
				}
				item.Record = a.render(past, 0)
				if item.Kind == "contradicted" {
					allowed, guardErr := a.contradictionHistory(ctx, tx, &item, past, correlation)
					if guardErr != nil {
						return scopepolicy.Result{}, guardErr
					}
					if !allowed {
						continue
					}
				}
				allowed, guardErr := a.supersessionHistory(ctx, tx, &item, past, correlation)
				if guardErr != nil {
					return scopepolicy.Result{}, guardErr
				}
				if !allowed {
					continue
				}
				result.History = append(result.History, item)
			}
			if len(result.History) > 100 {
				return scopepolicy.Result{}, domain.Fail("policy_unavailable", "history exceeds bounded read")
			}
		}
		if limit > 0 && len(result.Records) >= limit {
			break
		}
	}
	result.Count = len(result.Records)
	if err = a.currentUsing(ctx, tx); err != nil {
		return scopepolicy.Result{}, err
	}
	finished = true
	if err = tx.Commit(); err != nil {
		return scopepolicy.Result{}, err
	}
	return result, nil
}

var _ scopepolicy.Access = (*authorizedAccess)(nil)
