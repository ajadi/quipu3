package store

import (
	"context"
	"encoding/json"
	"time"

	"github.com/ajadi/quipu3/internal/consolidation"
	"github.com/ajadi/quipu3/internal/domain"
	"github.com/ajadi/quipu3/internal/maintenance"
	"github.com/ajadi/quipu3/internal/scopepolicy"
)

// CollectConsolidation scans at most 128 current source metadata rows per tick.
// Immutable version rowids provide a process cursor, never a client authority.
// Hidden objects are skipped before hydration. Correction appends a new version.
func (s *Store) CollectConsolidation(parent context.Context, principal string, c consolidation.Trigger, after int64, registry *maintenance.Registry) (consolidation.Request, int64, error) {
	var zero consolidation.Request
	if consolidation.ValidateTrigger(c) != nil || !c.Enabled || after < 0 || registry == nil {
		return zero, after, domain.Invalid("invalid consolidation collection")
	}
	ctx, cancel := knowledgeContext(parent)
	defer cancel()
	s.authority.RLock()
	defer s.authority.RUnlock()
	g, err := s.beginLeaseTransaction(ctx)
	if err != nil {
		return zero, after, err
	}
	defer g.close()
	snapshot, _, err := s.authorizationSnapshot(ctx, g.tx)
	if err != nil {
		return zero, after, err
	}
	base := snapshot
	base.Objects = map[string]scopepolicy.Object{}
	decision, err := base.Resolve(principal, c.Selector, "write", time.Now().UTC())
	if err != nil {
		return zero, after, err
	}
	read, err := base.Resolve(principal, c.Selector, "get", time.Now().UTC())
	if err != nil {
		return zero, after, err
	}
	allowed := []string{}
	for scope := range decision.Grants {
		if _, ok := read.Grants[scope]; ok {
			allowed = append(allowed, scope)
		}
	}
	if len(allowed) == 0 {
		return zero, after, maintenanceUnavailable()
	}
	rawAllowed, _ := json.Marshal(allowed)
	rows, err := g.tx.QueryContext(ctx, `SELECT v.rowid,a.assertion_id,a.current_version,e.memberships FROM assertions a JOIN assertion_versions v ON v.assertion_id=a.assertion_id AND v.version=a.current_version JOIN evidence_records e ON e.evidence_id=v.evidence_id JOIN intake_events i ON i.receipt_id=v.evidence_id WHERE v.rowid>? AND i.event_type IN ('client.note/1','client.note/2','conversation.turn/1','git.commit/1','worker.result/1') AND NOT EXISTS (SELECT 1 FROM json_each(e.memberships) m WHERE m.value NOT IN (SELECT value FROM json_each(?))) ORDER BY v.rowid LIMIT 128`, after, string(rawAllowed))
	if err != nil {
		return zero, after, err
	}
	type entry struct {
		cursor      int64
		source      consolidation.Source
		memberships string
	}
	entries := []entry{}
	for rows.Next() {
		var e entry
		e.source.Kind = "assertion"
		if err = rows.Scan(&e.cursor, &e.source.ID, &e.source.Version, &e.memberships); err != nil {
			break
		}
		entries = append(entries, e)
	}
	scanErr := rows.Err()
	rows.Close()
	if err != nil {
		return zero, after, err
	}
	if scanErr != nil {
		return zero, after, scanErr
	}
	sources := []consolidation.Source{}
	next := after
	for _, e := range entries {
		members, err := knowledgeScopes(e.memberships)
		if err != nil {
			return zero, after, err
		}
		r := maintenance.Request{Selector: c.Selector, Scopes: members, Sources: []maintenance.Source{{Kind: "assertion", ID: e.source.ID, Revision: int64(e.source.Version)}}}
		_, err = s.maintenanceAuthorityWithSnapshot(ctx, g.tx, principal, r, "write", "get", time.Now().UTC(), &snapshot)
		if err != nil && !maintenanceStaleAuthority(err) {
			return zero, after, err
		}
		next = e.cursor
		if err != nil {
			continue
		}
		sources = append(sources, e.source)
		if len(sources) == c.MaxSources {
			break
		}
	}
	if read.ExpiresAt.Before(decision.ExpiresAt) {
		decision.ExpiresAt = read.ExpiresAt
	}
	if len(sources) == 0 {
		ctx, err = g.arm(decision.ExpiresAt)
		if err != nil {
			return zero, after, err
		}
		access := &authorizedAccess{store: s, decision: decision}
		if err = access.currentUsing(ctx, g.tx); err != nil {
			return zero, after, err
		}
		return zero, next, g.check()
	}
	identity, _ := json.Marshal(struct {
		ID, Revision string
		Handler      consolidation.HandlerRef
		Selector     *scopepolicy.Selector
		Sources      []consolidation.Source
	}{c.ID, c.ConfigurationRevision, c.Handler, c.Selector, sources})
	r := consolidation.Request{Operation: consolidation.Operation, ID: "tick:" + knowledgeHash(identity), Groups: []consolidation.Group{{ID: "events", Sources: sources}}, Handler: c.Handler, ConfigurationRevision: c.ConfigurationRevision}
	input, final, err := s.consolidationAuthority(ctx, g.tx, principal, c.Selector, r, registry, true, "write")
	if err != nil {
		return zero, after, err
	}
	ctx, err = g.arm(final.ExpiresAt)
	if err != nil {
		return zero, after, err
	}
	if err = s.consolidationOriginals(ctx, g.tx, &input); err != nil {
		return zero, after, err
	}
	access := &authorizedAccess{store: s, decision: final}
	if err = access.currentUsing(ctx, g.tx); err != nil {
		return zero, after, err
	}
	return input.Request, next, g.check()
}
