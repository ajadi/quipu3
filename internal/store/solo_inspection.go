package store

import (
	"bytes"
	"cmp"
	"context"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"slices"
	"strconv"
	"time"

	"github.com/ajadi/quipu3/internal/domain"
	"github.com/ajadi/quipu3/internal/scopepolicy"
)

// Retained JSON may expand a legal 64KiB atom through escaping and metadata.
// Larger envelopes are unsupported; bound input before loading/decoding it.
const soloInspectionEventMaxBytes = 1 << 20

// A position cursor is an opaque encoding of immutable SQL anchors, not an
// authentication credential. Every page authenticates its caller and sources.
type soloInspectionCursor struct {
	Version   int    `json:"version"`
	Operation string `json:"operation"`
	// Identity binds the complete caller/selector/target without copying an
	// arbitrarily long selector into the bounded public continuation token.
	Identity  string            `json:"identity"`
	Core      string            `json:"-"`
	Target    domain.SoloTarget `json:"-"`
	High      int64             `json:"high"`
	HighEvent string            `json:"high_event"`
	Next      int64             `json:"next"`
	NextEvent string            `json:"next_event"`
	From      int64             `json:"from,omitempty"`
	To        int64             `json:"to,omitempty"`
	Offset    int               `json:"offset,omitempty"`
}

func soloInspectionLimit(limit int) (int, error) {
	if limit == 0 {
		return 32, nil
	}
	if limit < 1 || limit > 64 {
		return 0, domain.Invalid("inspection page limit must be between 1 and 64")
	}
	return limit, nil
}

func soloInspectionEncode(c soloInspectionCursor) string {
	raw, _ := json.Marshal(c)
	return base64.RawURLEncoding.EncodeToString(raw)
}

func soloInspectionDecode(raw string) (soloInspectionCursor, error) {
	var c soloInspectionCursor
	if len(raw) == 0 || len(raw) > 2048 {
		return c, domain.Invalid("invalid inspection cursor")
	}
	b, err := base64.RawURLEncoding.DecodeString(raw)
	if err != nil || soloCompensationDecode(b, &c) != nil || c.Version != 1 || soloInspectionEncode(c) != raw {
		return c, domain.Invalid("invalid inspection cursor")
	}
	return c, nil
}

func soloInspectionIdentity(core string, owner soloIntakeAdmission, target domain.SoloTarget) string {
	// This versioned typed digest is a binding, not a credential. Every page
	// still resolves current authority and authenticates both retained anchors.
	raw, _ := json.Marshal(struct {
		Version   int                  `json:"version"`
		Core      string               `json:"core"`
		Principal string               `json:"principal"`
		Binding   string               `json:"binding"`
		Selector  scopepolicy.Selector `json:"selector"`
		Target    domain.SoloTarget    `json:"target"`
	}{1, core, owner.principal, owner.binding, owner.selector, target})
	return soloDigest(raw)
}

// Inspection is read-only but reserves the writer through the synchronous
// sink. This prevents a policy writer racing between proof and disclosure.
// Sinks are synchronous and must not reenter Store methods.
func (s *Store) soloInspection(ctx context.Context, principal, token string, selector scopepolicy.Selector, run func(context.Context, *sql.Tx, soloIntakeAdmission, *leaseTransaction) (any, error), sink func(any, time.Time) error) (result any, err error) {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	s.authority.RLock()
	defer s.authority.RUnlock()
	g, err := s.beginLeaseTransaction(ctx)
	if err != nil {
		return nil, err
	}
	defer func() {
		err = leaseCleanupError(err, g.close())
		if err != nil {
			result = nil
		}
	}()
	// The reserved transaction pins these scalar bounds through all subsequent
	// current and historical policy snapshots in this request.
	if err = soloOwnerControlBounds(ctx, g.tx); err != nil {
		return nil, err
	}
	snapshot, _, err := s.authorizationSnapshot(ctx, g.tx)
	if err != nil {
		return nil, err
	}
	owner := soloIntakeAdmission{principal: principal, selector: selector, kind: "local"}
	if token != "" {
		grant, e := s.validClientGrant(ctx, g.tx, token, selector.CurrentProject, "read", time.Now().UTC())
		if e != nil {
			return nil, e
		}
		owner.kind = "client"
		owner.principal = grant.Owner
		owner.binding = grant.ID
		owner.grant = grant
		owner.token = token
	}
	var d scopepolicy.Decision
	if owner.kind == "client" {
		d, err = snapshot.ResolveProjectOnly(owner.principal, &selector, "get", time.Now().UTC())
	} else {
		d, err = snapshot.Resolve(owner.principal, &selector, "get", time.Now().UTC())
	}
	if err != nil {
		return nil, err
	}
	expires := d.ExpiresAt
	if owner.kind == "client" && time.UnixMicro(owner.grant.Expires).Before(expires) {
		expires = time.UnixMicro(owner.grant.Expires)
	}
	work, err := g.arm(expires)
	if err != nil {
		return nil, err
	}
	result, err = run(work, g.tx, owner, g)
	if err != nil {
		return nil, err
	}
	// Enforce the public continuation bound on output too. Damaged retained
	// anchor identifiers must fail closed rather than produce an unusable page.
	var cursor string
	switch page := result.(type) {
	case domain.SoloHistoryPage:
		cursor = page.NextCursor
	case domain.SoloDiffPage:
		cursor = page.NextCursor
	}
	if len(cursor) > 2048 {
		return nil, domain.Fail("incomplete", "inspection cursor exceeds its byte budget")
	}
	raw, err := json.Marshal(result)
	if err != nil {
		return nil, err
	}
	if len(raw) > domain.SoloOperationsMaxBytes {
		return nil, domain.Fail("incomplete", "inspection result exceeds its byte budget")
	}
	if err = g.check(); err != nil {
		return nil, err
	}
	if sink != nil {
		if err = sink(result, g.expires); err != nil {
			return nil, err
		}
	}
	if err = g.check(); err != nil {
		return nil, err
	}
	if err = g.commit(); err != nil {
		return nil, err
	}
	return result, nil
}

func soloInspectionAtom(target domain.SoloTarget) error {
	if err := target.Validate(); err != nil {
		return err
	}
	if target.Kind != "atom" && target.Kind != "relation" && target.Kind != "state" {
		return domain.Fail("not_available", "exact inspection for this namespace is unavailable")
	}
	return nil
}

func (s *Store) soloInspectionPosition(ctx context.Context, tx *sql.Tx, owner soloIntakeAdmission, target domain.SoloTarget, operation, raw string, from, to int64) (soloInspectionCursor, error) {
	var c soloInspectionCursor
	if err := soloInspectionAtom(target); err != nil {
		return c, err
	}
	var core string
	if err := tx.QueryRowContext(ctx, "SELECT core_id FROM core_metadata").Scan(&core); err != nil {
		return c, err
	}
	if raw != "" {
		var err error
		c, err = soloInspectionDecode(raw)
		if err != nil {
			return c, err
		}
		if c.Identity != soloInspectionIdentity(core, owner, target) || c.Operation != operation || c.From != from || c.To != to || c.Next < 1 || c.Next > c.High || (operation != "diff" && c.Offset != 0) {
			return c, domain.Invalid("inspection cursor binding differs")
		}
		var anchors bool
		if target.Kind == "state" {
			err = tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM state_effects WHERE project_scope=? AND kind=? AND entity_id=? AND receipt_id=? AND revision=? AND outcome='accepted') AND EXISTS(SELECT 1 FROM state_effects WHERE project_scope=? AND kind=? AND entity_id=? AND receipt_id=? AND revision=? AND outcome='accepted')`, target.ProjectScope, target.StateKind, target.EntityID, c.HighEvent, c.High, target.ProjectScope, target.StateKind, target.EntityID, c.NextEvent, c.Next).Scan(&anchors)
		} else {
			err = tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM events WHERE atom_id=? AND id=? AND atom_revision=?) AND EXISTS(SELECT 1 FROM events WHERE atom_id=? AND id=? AND atom_revision=?)`, target.ID, c.HighEvent, c.High, target.ID, c.NextEvent, c.Next).Scan(&anchors)
		}
		if err != nil {
			return c, err
		}
		if !anchors {
			return c, domain.Fail("not_available", "inspection cursor anchors are unavailable")
		}
		c.Core, c.Target = core, target
		return c, nil
	}
	c = soloInspectionCursor{Version: 1, Operation: operation, Identity: soloInspectionIdentity(core, owner, target), Core: core, Target: target, From: from, To: to, Next: 1}
	var err error
	if target.Kind == "state" {
		err = tx.QueryRowContext(ctx, `SELECT receipt_id,revision FROM state_effects WHERE project_scope=? AND kind=? AND entity_id=? AND outcome='accepted' ORDER BY revision DESC LIMIT 1`, target.ProjectScope, target.StateKind, target.EntityID).Scan(&c.HighEvent, &c.High)
	} else {
		err = tx.QueryRowContext(ctx, `SELECT id,atom_revision FROM events WHERE atom_id=? ORDER BY atom_revision DESC LIMIT 1`, target.ID).Scan(&c.HighEvent, &c.High)
	}
	if err == sql.ErrNoRows {
		return c, domain.Fail("not_available", "retained atom history is unavailable")
	}
	return c, err
}

func (s *Store) soloInspectionImage(ctx context.Context, tx *sql.Tx, owner soloIntakeAdmission, g *leaseTransaction, target domain.SoloTarget, revision int64, history bool) (domain.SoloHistoryEntry, soloHistoricalAuthority, error) {
	var entry domain.SoloHistoryEntry
	var a soloHistoricalAuthority
	if target.Kind == "state" {
		return s.soloInspectionState(ctx, tx, owner, g, target, revision, history)
	}
	var event string
	if err := tx.QueryRowContext(ctx, "SELECT id FROM events WHERE atom_id=? AND atom_revision=?", target.ID, revision).Scan(&event); err != nil {
		return entry, a, domain.Fail("not_available", "exact retained revision is unavailable")
	}
	a, err := s.soloHistoricalAuthority(ctx, tx, "event", event, target.ID, revision)
	if err != nil {
		return entry, a, err
	}
	ops := []string{"get"}
	if history {
		ops = append(ops, "history")
	}
	expires, err := s.soloHistoricalReadAuthority(ctx, tx, owner, a, ops...)
	if err != nil {
		return entry, a, err
	}
	if err = g.narrowExpiry(expires); err != nil {
		return entry, a, err
	}
	if err = erasureIdentityAvailable(ctx, tx, "atom_event", event); err != nil {
		return entry, a, err
	}
	var envelopeBytes int64
	if err = tx.QueryRowContext(ctx, "SELECT length(CAST(payload AS BLOB)) FROM events WHERE id=? AND atom_id=? AND atom_revision=?", event, target.ID, revision).Scan(&envelopeBytes); err != nil {
		return entry, a, domain.Fail("not_available", "exact retained revision image is unavailable")
	}
	if envelopeBytes < 1 || envelopeBytes > soloInspectionEventMaxBytes {
		return entry, a, domain.Fail("backpressure", "inspection event exceeds its input byte budget")
	}
	e, err := soloCompensationEvent(ctx, tx, target.ID, revision)
	if err != nil {
		return entry, a, domain.Fail("not_available", "exact retained revision image is unavailable")
	}
	if e.id != event {
		return entry, a, domain.Fail("integrity_failure", "historical event identity differs")
	}
	if (target.Kind == "relation") != (e.atom.Kind == "relationship") {
		return entry, a, domain.Invalid("inspection target namespace differs")
	}
	return domain.SoloHistoryEntry{EventID: e.id, Kind: e.kind, Image: e.atom}, a, g.check()
}

func soloInspectionNext(ctx context.Context, tx *sql.Tx, target domain.SoloTarget, revision int64) (string, error) {
	var id string
	var err error
	if target.Kind == "state" {
		err = tx.QueryRowContext(ctx, `SELECT receipt_id FROM state_effects WHERE project_scope=? AND kind=? AND entity_id=? AND revision=? AND outcome='accepted'`, target.ProjectScope, target.StateKind, target.EntityID, revision).Scan(&id)
	} else {
		err = tx.QueryRowContext(ctx, `SELECT id FROM events WHERE atom_id=? AND atom_revision=?`, target.ID, revision).Scan(&id)
	}
	return id, err
}

// Checkpoint reads hydrate a complete project seed. Authorize every retained
// seed/effect in that project first, not merely the requested entity. Mixed
// compensation manifests use the explicit serving caller and operations.
func (s *Store) soloInspectionState(ctx context.Context, tx *sql.Tx, owner soloIntakeAdmission, g *leaseTransaction, target domain.SoloTarget, revision int64, history bool) (domain.SoloHistoryEntry, soloHistoricalAuthority, error) {
	var entry domain.SoloHistoryEntry
	var a soloHistoricalAuthority
	ops := []string{"get"}
	if history {
		ops = append(ops, "history")
	}
	ctx = withSoloStateReadAuthority(ctx, s, tx, owner, g.narrowExpiry, ops...)
	retained := map[soloRetainedSource]bool{}
	ctx = withSoloStateSourceObserver(ctx, func(sources []soloRetainedSource) error {
		for _, source := range sources {
			retained[source] = true
			if len(retained) > 256 {
				return domain.Fail("incomplete", "state inspection source metadata exceeds bound")
			}
		}
		return nil
	})
	var sequence int64
	if err := tx.QueryRowContext(ctx, `SELECT sequence FROM state_effects WHERE project_scope=? AND kind=? AND entity_id=? AND revision=? AND outcome='accepted'`, target.ProjectScope, target.StateKind, target.EntityID, revision).Scan(&sequence); err != nil {
		return entry, a, domain.Fail("not_available", "exact retained state revision is unavailable")
	}
	_, horizon, err := stateCheckpoint(ctx, tx)
	if err != nil {
		return entry, a, stateRetentionUnavailable()
	}
	snapshot, _, err := s.authorizationSnapshot(ctx, tx)
	if err != nil {
		return entry, a, err
	}
	p := erasureSeeds{snapshot: snapshot, objects: map[erasureObjectKey]erasureObject{}, edges: map[erasureEdge]bool{}, authority: map[string]bool{}}
	var metadata []erasureStateMetadata
	err = erasureRows(ctx, tx, `SELECT sequence,receipt_id,project_scope,kind,entity_id,revision,outcome,fingerprint,decided_at FROM state_effects WHERE project_scope=? AND outcome='accepted' AND ((sequence>? AND sequence<=?) OR sequence IN (SELECT source_sequence FROM state_retention_views WHERE horizon_sequence=? AND project_scope=?)) ORDER BY sequence`, stateRetentionEvents+stateRetentionEntities, func(rows *sql.Rows) error {
		var m erasureStateMetadata
		if e := rows.Scan(&m.Sequence, &m.Receipt, &m.Project, &m.Kind, &m.Entity, &m.Revision, &m.Outcome, &m.Fingerprint, &m.Decided); e != nil {
			return e
		}
		metadata = append(metadata, m)
		return nil
	}, target.ProjectScope, horizon, sequence, horizon, target.ProjectScope)
	if err != nil {
		return entry, a, err
	}
	found := false
	for _, m := range metadata {
		if err = p.operationalStateAuthority(ctx, tx, m); err != nil {
			return entry, a, err
		}
		if err = erasureIdentityAvailable(ctx, tx, "state_effect", m.Receipt); err != nil {
			return entry, a, err
		}
		if err = erasureIdentityAvailable(ctx, tx, "evidence", m.Receipt); err != nil {
			return entry, a, err
		}
		var kind string
		if err = tx.QueryRowContext(ctx, `SELECT event_type FROM intake_events WHERE receipt_id=?`, m.Receipt).Scan(&kind); err != nil {
			return entry, a, err
		}
		if kind == "state.compensation/1" {
			if err = soloStateCompensationReadPreflight(ctx, tx, m.Receipt); err != nil {
				return entry, a, err
			}
		}
		if m.Kind == target.StateKind && m.Entity == target.EntityID && m.Revision == revision {
			found = true
			entry.EventID = m.Receipt
			entry.Kind = kind
		}
	}
	if !found {
		return entry, a, domain.Fail("not_available", "exact retained state revision is unavailable")
	}
	if err = p.validateAuthority(ctx); err != nil {
		return entry, a, err
	}
	for _, op := range ops {
		var d scopepolicy.Decision
		if owner.kind == "client" {
			d, err = p.snapshot.ResolveProjectOnly(owner.principal, &owner.selector, op, time.Now().UTC())
		} else {
			d, err = p.snapshot.Resolve(owner.principal, &owner.selector, op, time.Now().UTC())
		}
		if err != nil {
			return entry, a, err
		}
		if _, ok := d.Grants[target.ProjectScope]; !ok {
			return entry, a, erasureNotFound()
		}
		for id := range p.authority {
			if !episodePermitted(p.snapshot, d, p.snapshot.Objects[id]) {
				return entry, a, erasureNotFound()
			}
		}
		if err = g.narrowExpiry(d.ExpiresAt); err != nil {
			return entry, a, err
		}
	}
	// A retained checkpoint may hold this exact entity image from an earlier
	// sequence. Read its horizon seed, then require the exact requested source
	// sequence and revision below; never substitute a newer entity image.
	view, err := readStateView(ctx, tx, target.ProjectScope, target.StateKind, target.EntityID, max(sequence, horizon), time.Now().UTC(), g.check)
	if err != nil {
		return entry, a, err
	}
	if view.Revision != revision || view.SourceSequence != sequence {
		return entry, a, domain.Fail("not_available", "state revision image differs")
	}
	// Staleness belongs to a current observation. The immutable history image
	// records presence/absence and retains its original timestamp unchanged.
	if view.Availability == "stale" {
		view.Availability = "current"
	}
	entry.State = &domain.SoloInspectionState{Availability: view.Availability, ProjectScope: view.ProjectScope, Kind: view.Kind, EntityID: view.EntityID, Revision: view.Revision, Status: view.Status, Detail: view.Detail, SourceSequence: view.SourceSequence, ObservedAt: view.ObservedAt}
	root := domain.SoloExactTarget{SoloTarget: target, Revision: revision}
	entry.Evidence = []domain.SoloInspectionEvidence{{Target: root, State: "available"}}
	sources := make([]soloRetainedSource, 0, len(retained))
	for source := range retained {
		sources = append(sources, source)
	}
	slices.SortFunc(sources, func(a, b soloRetainedSource) int {
		if n := cmp.Compare(a.TargetRefID, b.TargetRefID); n != 0 {
			return n
		}
		if n := cmp.Compare(a.Revision, b.Revision); n != 0 {
			return n
		}
		return cmp.Compare(a.Role, b.Role)
	})
	seen := map[domain.SoloExactTarget]bool{root: true}
	for _, source := range sources {
		exact := domain.SoloExactTarget{SoloTarget: source.Target, Revision: source.Revision}
		if !seen[exact] {
			entry.Sources = append(entry.Sources, exact)
			entry.Evidence = append(entry.Evidence, domain.SoloInspectionEvidence{Target: exact, State: "available"})
			seen[exact] = true
		}
		if exact != root {
			entry.Edges = append(entry.Edges, domain.SoloProvenanceEdge{From: root, To: exact, Role: source.Role})
		}
	}
	return entry, a, g.check()
}

func (s *Store) HistorySolo(ctx context.Context, principal string, selector scopepolicy.Selector, args domain.SoloHistoryArguments, sink func(domain.SoloHistoryPage, time.Time) error) (domain.SoloHistoryPage, error) {
	return s.historySolo(ctx, principal, "", selector, args, sink)
}
func (s *Store) HistorySoloClient(ctx context.Context, token string, selector scopepolicy.Selector, args domain.SoloHistoryArguments, sink func(domain.SoloHistoryPage, time.Time) error) (domain.SoloHistoryPage, error) {
	return s.historySolo(ctx, "", token, selector, args, sink)
}
func (s *Store) historySolo(ctx context.Context, principal, token string, selector scopepolicy.Selector, args domain.SoloHistoryArguments, sink func(domain.SoloHistoryPage, time.Time) error) (domain.SoloHistoryPage, error) {
	limit, err := soloInspectionLimit(args.Limit)
	if err != nil {
		return domain.SoloHistoryPage{}, err
	}
	result, err := s.soloInspection(ctx, principal, token, selector, func(ctx context.Context, tx *sql.Tx, o soloIntakeAdmission, g *leaseTransaction) (any, error) {
		c, err := s.soloInspectionPosition(ctx, tx, o, args.Target, "history", args.Cursor, 0, 0)
		if err != nil {
			return nil, err
		}
		// The high-water identity is disclosed in every witness, so its full
		// retained closure must be authorized even on an earlier page.
		if _, _, err = s.soloInspectionImage(ctx, tx, o, g, args.Target, c.High, true); err != nil {
			return nil, err
		}
		page := domain.SoloHistoryPage{Witness: domain.SoloInspectionWitness{CoreID: c.Core, Target: c.Target, HighWaterRevision: c.High, HighWaterEventID: c.HighEvent}, Entries: []domain.SoloHistoryEntry{}, Coverage: "complete"}
		for n := c.Next; n <= c.High; n++ {
			entry, _, e := s.soloInspectionImage(ctx, tx, o, g, args.Target, n, true)
			if e != nil {
				return nil, e
			}
			page.Entries = append(page.Entries, entry)
			raw, _ := json.Marshal(page)
			if len(raw) > domain.SoloOperationsMaxBytes-8192 {
				page.Entries = page.Entries[:len(page.Entries)-1]
				if len(page.Entries) == 0 {
					return nil, domain.Fail("incomplete", "one retained image exceeds the inspection byte budget")
				}
				c.Next = n
				c.NextEvent = entry.EventID
				page.NextCursor = soloInspectionEncode(c)
				page.Coverage = "partial"
				break
			}
			if len(page.Entries) == limit && n < c.High {
				c.Next = n + 1
				// The cursor discloses the next immutable event identity. Its
				// authority can differ from both this page and the high-water image.
				next, _, e := s.soloInspectionImage(ctx, tx, o, g, args.Target, c.Next, true)
				if e != nil {
					return nil, e
				}
				c.NextEvent = next.EventID
				page.NextCursor = soloInspectionEncode(c)
				page.Coverage = "partial"
				break
			}
		}
		return page, nil
	}, func(v any, d time.Time) error {
		if sink != nil {
			return sink(v.(domain.SoloHistoryPage), d)
		}
		return nil
	})
	if err != nil {
		return domain.SoloHistoryPage{}, err
	}
	return result.(domain.SoloHistoryPage), nil
}

func (s *Store) ExplainSolo(ctx context.Context, principal string, selector scopepolicy.Selector, args domain.SoloExplainArguments, sink func(domain.SoloExplanation, time.Time) error) (domain.SoloExplanation, error) {
	return s.explainSolo(ctx, principal, "", selector, args, sink)
}
func (s *Store) ExplainSoloClient(ctx context.Context, token string, selector scopepolicy.Selector, args domain.SoloExplainArguments, sink func(domain.SoloExplanation, time.Time) error) (domain.SoloExplanation, error) {
	return s.explainSolo(ctx, "", token, selector, args, sink)
}
func (s *Store) explainSolo(ctx context.Context, principal, token string, selector scopepolicy.Selector, args domain.SoloExplainArguments, sink func(domain.SoloExplanation, time.Time) error) (domain.SoloExplanation, error) {
	if args.Revision < 0 {
		return domain.SoloExplanation{}, domain.Invalid("revision cannot be negative")
	}
	result, err := s.soloInspection(ctx, principal, token, selector, func(ctx context.Context, tx *sql.Tx, o soloIntakeAdmission, g *leaseTransaction) (any, error) {
		c, e := s.soloInspectionPosition(ctx, tx, o, args.Target, "explain", "", 0, 0)
		if e != nil {
			return nil, e
		}
		revision := args.Revision
		if revision == 0 {
			revision = c.High
		}
		if revision > c.High {
			return nil, domain.Fail("not_available", "revision is unavailable")
		}
		entry, a, e := s.soloInspectionImage(ctx, tx, o, g, args.Target, revision, args.Revision != 0)
		if e != nil {
			return nil, e
		}
		sources, edges, evidence := soloInspectionProvenance(a)
		if entry.State != nil {
			sources, edges, evidence = entry.Sources, entry.Edges, entry.Evidence
		}
		applicability, e := soloInspectionApplicability(ctx, tx, args.Target, revision, a)
		if e != nil {
			return nil, e
		}
		if entry.State != nil && applicability == "applicable" {
			for _, edge := range edges {
				if edge.Role != "support" {
					continue
				}
				withdrawn, err := soloSupportWithdrawn(ctx, tx, edge.To.SoloTarget, edge.To.Revision)
				if err != nil {
					return nil, err
				}
				if withdrawn {
					applicability = "withdrawn"
					break
				}
			}
		}
		receipts, e := s.soloInspectionReceipts(ctx, tx, o, g, domain.SoloExactTarget{SoloTarget: args.Target, Revision: revision}, sources, args.Revision != 0)
		if e != nil {
			return nil, e
		}
		explanation := domain.SoloExplanation{Witness: domain.SoloInspectionWitness{CoreID: c.Core, Target: c.Target, HighWaterRevision: revision, HighWaterEventID: entry.EventID}, Entry: entry, Sources: sources, Edges: edges, Evidence: evidence, Applicability: applicability, Receipts: receipts, Coverage: "complete"}
		return explanation, soloExplanationArtifacts(domain.SoloExactTarget{SoloTarget: args.Target, Revision: revision}, &explanation)
	}, func(v any, d time.Time) error {
		if sink != nil {
			return sink(v.(domain.SoloExplanation), d)
		}
		return nil
	})
	if err != nil {
		return domain.SoloExplanation{}, err
	}
	return result.(domain.SoloExplanation), nil
}

// A barrier may have a much larger mixed manifest than this image. Authenticate
// that complete immutable command under the current serving caller before
// publishing even its identity/status. The source-free header grants no read.
func (s *Store) soloInspectionReceipts(ctx context.Context, tx *sql.Tx, owner soloIntakeAdmission, g *leaseTransaction, target domain.SoloExactTarget, sources []domain.SoloExactTarget, history bool) ([]domain.SoloInspectionReceipt, error) {
	ops := []string{"get"}
	if history {
		ops = append(ops, "history")
	}
	ctx = withSoloStateReadAuthority(ctx, s, tx, owner, g.narrowExpiry, ops...)
	proof := soloStateCompensationProof{ctx: ctx, tx: tx, remaining: stateRetentionEvents}
	receipts := []domain.SoloInspectionReceipt{}
	targets := append([]domain.SoloExactTarget{target}, sources...)
	seen := map[domain.SoloExactTarget]bool{}
	for _, exact := range targets {
		if seen[exact] {
			continue
		}
		seen[exact] = true
		rows, err := tx.QueryContext(ctx, `SELECT b.command_id,b.reason_payload_id,b.target_ref_id,c.preview_id,c.core_id,c.principal,c.project_scope,c.policy_epoch FROM solo_support_barriers b JOIN solo_targets t ON t.target_ref_id=b.target_ref_id JOIN solo_commands c ON c.command_id=b.command_id WHERE t.target_kind=? AND coalesce(t.target_id,'')=? AND coalesce(t.project_scope,'')=? AND coalesce(t.state_kind,'')=? AND coalesce(t.entity_id,'')=? AND b.revision=? ORDER BY b.command_id LIMIT 65`, exact.Kind, exact.ID, exact.ProjectScope, exact.StateKind, exact.EntityID, exact.Revision)
		if err != nil {
			return nil, err
		}
		type binding struct {
			command, reason, ref, preview, core, principal, project string
			epoch                                                   int64
		}
		var bindings []binding
		for rows.Next() {
			var b binding
			if err = rows.Scan(&b.command, &b.reason, &b.ref, &b.preview, &b.core, &b.principal, &b.project, &b.epoch); err != nil {
				break
			}
			bindings = append(bindings, b)
		}
		if err == nil {
			err = rows.Err()
		}
		rows.Close()
		if err != nil {
			return nil, err
		}
		if len(receipts)+len(bindings) > 64 {
			return nil, domain.Fail("incomplete", "inspection receipt metadata exceeds bound")
		}
		for _, b := range bindings {
			if err = soloSupportProof(ctx, tx, b.command, b.reason, b.ref, exact.Revision); err != nil {
				return nil, err
			}
			if err = proof.command(b.command, b.preview, b.core, b.principal, b.project, b.epoch); err != nil {
				return nil, err
			}
			// reason is not necessarily a command-step payload. Its own closure
			// must also authorize before exposing the retained barrier identity.
			if err = proof.authorizePayload(b.reason); err != nil {
				return nil, err
			}
			var state string
			if err = tx.QueryRowContext(ctx, `SELECT state FROM solo_command_steps WHERE command_id=? ORDER BY step DESC LIMIT 1`, b.command).Scan(&state); err != nil {
				return nil, err
			}
			receipts = append(receipts, domain.SoloInspectionReceipt{Kind: "withdrawal", ID: b.command, Target: exact, State: state})
		}
	}
	if target.Kind == "state" {
		_, horizon, err := stateCheckpoint(ctx, tx)
		if err != nil {
			return nil, err
		}
		if horizon > 0 {
			bindings, err := stateRetentionManifest(ctx, tx, horizon)
			if err != nil {
				return nil, err
			}
			for _, b := range bindings {
				if b.Project == target.ProjectScope && b.Kind == target.StateKind && b.Entity == target.EntityID && b.Revision == target.Revision {
					if len(receipts) == 64 {
						return nil, domain.Fail("incomplete", "inspection receipt metadata exceeds bound")
					}
					receipts = append(receipts, domain.SoloInspectionReceipt{Kind: "state_retention", ID: strconv.FormatInt(horizon, 10), Target: target, State: "retained", Horizon: horizon})
				}
			}
		}
	}
	return receipts, g.check()
}

// These projections use only the already authorized immutable image closure.
// Reference-only edges remain visible privacy dependencies but do not make an
// otherwise applicable object depend on withdrawn causal support.
func soloInspectionProvenance(a soloHistoricalAuthority) ([]domain.SoloExactTarget, []domain.SoloProvenanceEdge, []domain.SoloInspectionEvidence) {
	objects := make(map[string]scopepolicy.Object, len(a.Objects))
	for _, o := range a.Objects {
		objects[o.ID] = o
	}
	sources := []domain.SoloExactTarget{}
	edges := []domain.SoloProvenanceEdge{}
	evidence := []domain.SoloInspectionEvidence{}
	exact := func(o scopepolicy.Object) domain.SoloExactTarget {
		return domain.SoloExactTarget{SoloTarget: soloAtomSupportTarget(o), Revision: o.Revision}
	}
	for _, o := range a.Objects {
		t := exact(o)
		if o.ID != a.Atom {
			sources = append(sources, t)
		}
		evidence = append(evidence, domain.SoloInspectionEvidence{Target: t, State: o.Guard.EvidenceState})
		for _, source := range o.Guard.Sources {
			edges = append(edges, domain.SoloProvenanceEdge{From: t, To: exact(objects[source.ID]), Role: source.Role})
		}
		for _, id := range o.Guard.Endpoints {
			edges = append(edges, domain.SoloProvenanceEdge{From: t, To: exact(objects[id]), Role: "endpoint"})
		}
	}
	slices.SortFunc(edges, func(a, b domain.SoloProvenanceEdge) int {
		if n := cmp.Compare(a.From.ID, b.From.ID); n != 0 {
			return n
		}
		if n := cmp.Compare(a.To.ID, b.To.ID); n != 0 {
			return n
		}
		return cmp.Compare(a.Role, b.Role)
	})
	return sources, edges, evidence
}

func soloInspectionApplicability(ctx context.Context, tx *sql.Tx, target domain.SoloTarget, revision int64, a soloHistoricalAuthority) (string, error) {
	withdrawn, err := soloSupportWithdrawn(ctx, tx, target, revision)
	if err != nil {
		return "", err
	}
	if withdrawn {
		return "withdrawn", nil
	}
	if target.Kind == "state" {
		return "applicable", nil
	}
	objects := make(map[string]scopepolicy.Object, len(a.Objects))
	for _, o := range a.Objects {
		objects[o.ID] = o
	}
	queue := []string{target.ID}
	seen := map[string]bool{}
	for len(queue) > 0 {
		id := queue[0]
		queue = queue[1:]
		if seen[id] {
			continue
		}
		seen[id] = true
		o, ok := objects[id]
		if !ok {
			return "", domain.Fail("integrity_failure", "historical support closure is incomplete")
		}
		withdrawn, err = soloSupportWithdrawn(ctx, tx, soloAtomSupportTarget(o), o.Revision)
		if err != nil {
			return "", err
		}
		if withdrawn {
			return "withdrawn", nil
		}
		for _, source := range o.Guard.Sources {
			if source.Role != "reference-only" {
				queue = append(queue, source.ID)
			}
		}
		queue = append(queue, o.Guard.Endpoints...)
	}
	return "applicable", nil
}

func (s *Store) DiffSolo(ctx context.Context, principal string, selector scopepolicy.Selector, args domain.SoloDiffArguments, sink func(domain.SoloDiffPage, time.Time) error) (domain.SoloDiffPage, error) {
	return s.diffSolo(ctx, principal, "", selector, args, sink)
}
func (s *Store) DiffSoloClient(ctx context.Context, token string, selector scopepolicy.Selector, args domain.SoloDiffArguments, sink func(domain.SoloDiffPage, time.Time) error) (domain.SoloDiffPage, error) {
	return s.diffSolo(ctx, "", token, selector, args, sink)
}
func (s *Store) diffSolo(ctx context.Context, principal, token string, selector scopepolicy.Selector, args domain.SoloDiffArguments, sink func(domain.SoloDiffPage, time.Time) error) (domain.SoloDiffPage, error) {
	limit, err := soloInspectionLimit(args.Limit)
	if err != nil {
		return domain.SoloDiffPage{}, err
	}
	if args.FromRevision < 1 || args.ToRevision < 1 {
		return domain.SoloDiffPage{}, domain.Invalid("diff requires exact positive revisions")
	}
	result, err := s.soloInspection(ctx, principal, token, selector, func(ctx context.Context, tx *sql.Tx, o soloIntakeAdmission, g *leaseTransaction) (any, error) {
		c, e := s.soloInspectionPosition(ctx, tx, o, args.Target, "diff", args.Cursor, args.FromRevision, args.ToRevision)
		if e != nil {
			return nil, e
		}
		if args.FromRevision > c.High || args.ToRevision > c.High {
			return nil, domain.Fail("not_available", "diff revision is unavailable")
		}
		// The high-water witness discloses an exact retained event too. Its
		// authority must be checked even when neither endpoint is the latest.
		if c.High != args.FromRevision && c.High != args.ToRevision {
			if _, _, e = s.soloInspectionImage(ctx, tx, o, g, args.Target, c.High, true); e != nil {
				return nil, e
			}
		}
		left, leftAuthority, e := s.soloInspectionImage(ctx, tx, o, g, args.Target, args.FromRevision, true)
		if e != nil {
			return nil, e
		}
		right, rightAuthority, e := s.soloInspectionImage(ctx, tx, o, g, args.Target, args.ToRevision, true)
		if e != nil {
			return nil, e
		}
		var before, after map[string]json.RawMessage
		b, _ := json.Marshal(left.Image)
		a, _ := json.Marshal(right.Image)
		prefix := "atom."
		if args.Target.Kind == "state" {
			b, _ = json.Marshal(left.State)
			a, _ = json.Marshal(right.State)
			prefix = "state."
		}
		_ = json.Unmarshal(b, &before)
		_ = json.Unmarshal(a, &after)
		keys := []string{}
		for key := range before {
			if !bytes.Equal(before[key], after[key]) {
				keys = append(keys, key)
			}
		}
		for key := range after {
			if _, ok := before[key]; !ok {
				keys = append(keys, key)
			}
		}
		slices.Sort(keys)
		// Diff pages use the same immutable endpoint anchors. Next is a field
		// ordinal; it is checked against the regenerated exact difference set.
		start := c.Offset
		if start < 0 || start > len(keys) {
			return nil, domain.Invalid("diff cursor position differs")
		}
		page := domain.SoloDiffPage{Witness: domain.SoloInspectionWitness{CoreID: c.Core, Target: c.Target, HighWaterRevision: c.High, HighWaterEventID: c.HighEvent}, FromRevision: args.FromRevision, ToRevision: args.ToRevision, Changes: []domain.SoloFieldDifference{}, Coverage: "complete"}
		_, _, page.BeforeEvidence = soloInspectionProvenance(leftAuthority)
		_, _, page.AfterEvidence = soloInspectionProvenance(rightAuthority)
		if args.Target.Kind == "state" {
			page.BeforeEvidence, page.AfterEvidence = left.Evidence, right.Evidence
		}
		for n := start; n < len(keys); n++ {
			key := keys[n]
			bv, av := before[key], after[key]
			if bv == nil {
				bv = json.RawMessage("null")
			}
			if av == nil {
				av = json.RawMessage("null")
			}
			page.Changes = append(page.Changes, domain.SoloFieldDifference{Field: prefix + key, Before: bv, After: av})
			raw, _ := json.Marshal(page)
			if len(raw) > domain.SoloOperationsMaxBytes-8192 {
				page.Changes = page.Changes[:len(page.Changes)-1]
				if len(page.Changes) == 0 {
					return nil, domain.Fail("incomplete", "one difference exceeds inspection byte budget")
				}
				c.Offset = n
				c.Next = args.FromRevision
				c.NextEvent = left.EventID
				page.NextCursor = soloInspectionEncode(c)
				page.Coverage = "partial"
				break
			}
			if len(page.Changes) == limit && n+1 < len(keys) {
				c.Offset = n + 1
				c.Next = args.FromRevision
				c.NextEvent = left.EventID
				page.NextCursor = soloInspectionEncode(c)
				page.Coverage = "partial"
				break
			}
		}
		return page, nil
	}, func(v any, d time.Time) error {
		if sink != nil {
			return sink(v.(domain.SoloDiffPage), d)
		}
		return nil
	})
	if err != nil {
		return domain.SoloDiffPage{}, err
	}
	return result.(domain.SoloDiffPage), nil
}
