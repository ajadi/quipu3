package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"
	"unicode"

	"github.com/ajadi/quipu3/internal/domain"
	"github.com/ajadi/quipu3/internal/memoryquery"
	"github.com/ajadi/quipu3/internal/scopepolicy"
)

// Scan heads, not arbitrary historical versions. The normal path validates the
// single-project immutable evidence shape using metadata only. Exceptional
// histories use the same lifecycle/withdrawal proof as general Memory queries.
// The erasure predicate precedes all envelope hydration. Columns: assertion,
// version, evidence, the single-project original shape, whether a Solo target
// history exists (canonical = shape without one), owner confirmation and its
// time, and when the host admitted the current version's report. All are
// metadata; no note or interpretation text is read here.
const reportedNoteHeads = `SELECT a.assertion_id, a.current_version, v.evidence_id,
	CASE WHEN v.supporting_roots=json_array(json_object('evidence_id',v.evidence_id,'version',1))
	  AND v.opposing_roots='[]' AND founding.evidence_version=1 AND live.evidence_version=1
	  AND founding.memberships=json_array(c.project_scope) AND live.memberships=founding.memberships
	  AND e.payload_state='original'
	  AND NOT EXISTS(SELECT 1 FROM source_lifecycle_receipts r WHERE r.assertion_id=a.assertion_id AND r.assertion_version=v.version)
	  AND NOT EXISTS(SELECT 1 FROM source_retention_receipts r WHERE r.assertion_id=a.assertion_id AND r.assertion_version=v.version)
	THEN 1 ELSE 0 END,
	EXISTS(SELECT 1 FROM solo_targets t WHERE t.target_kind='assertion' AND t.target_id=a.assertion_id),
	` + reportedOwnerConfirmed + `, v.accepted_at, e.observed_at
	FROM assertions a
	JOIN assertion_versions v ON v.assertion_id=a.assertion_id AND v.version=a.current_version
	JOIN intake_events e ON e.receipt_id=v.evidence_id
	JOIN client_attribution c ON c.receipt_id=e.receipt_id
	LEFT JOIN evidence_records founding ON founding.evidence_id=a.assertion_id
	LEFT JOIN evidence_records live ON live.evidence_id=v.evidence_id
	WHERE c.owner_principal=? AND c.project_scope=? AND e.event_type='client.note/2'
	AND e.source_namespace='client:'||c.grant_id AND a.source_namespace=e.source_namespace` + erasureIntakeAvailableSQL

// Both arms use durable indexes; an old evidence version is not a
// current result merely because it names a current assertion.
const reportedExactHeads = reportedNoteHeads + ` AND a.assertion_id IN
            (SELECT ? UNION SELECT assertion_id FROM assertion_versions WHERE evidence_id=?)
            AND (a.assertion_id=? OR v.evidence_id=?) ORDER BY a.assertion_id`

// reportedOwnerConfirmed holds when the current Assertion version was accepted
// by the server's owner, the principal that issued the reporting grant. Core
// acceptance needs an interpreted proposal and, on the Solo path, trusted
// owner authority; a client grant cannot accept (reviseAssertionSoloUsing).
// Nothing here infers confirmation from recency, frequency or similarity.
const reportedOwnerConfirmed = `(v.status='accepted' AND v.accepted_by=c.owner_principal)`

type reportedNoteHead struct {
	id, evidence string
	version      int
	// shaped: the single-project original evidence shape. canonical: shaped
	// and without any Solo target history.
	shaped, canonical bool
	// confirmed: the current version is accepted by the server's owner, at
	// acceptedAt (UTC microseconds).
	confirmed  bool
	acceptedAt sql.NullInt64
	// reportedAt: when the host admitted the intake event that is the current
	// version's evidence (intake_events.observed_at, UTC microseconds, the
	// host's clock, not the device's claimed occurred_at).
	reportedAt int64
}

func scanReportedNoteHead(rows *sql.Rows) (reportedNoteHead, error) {
	var head reportedNoteHead
	var targeted bool
	err := rows.Scan(&head.id, &head.version, &head.evidence, &head.shaped, &targeted, &head.confirmed, &head.acceptedAt, &head.reportedAt)
	head.canonical = head.shaped && !targeted
	return head, err
}

// semanticEligible names the heads the RAM index embeds and search may score:
// every head of the single-project original shape (canonical heads are
// shaped). A shaped head with Solo revision history (an owner confirmation, a
// pending recheck proposal, or a device correction of a confirmed note) is
// not canonical, so the index and search both prove its withdrawal,
// retraction, retention and expiry, and search its authorization, before its
// text is read or any vector is looked up (ReportedNoteIndexPage, matchPage).
// Neither confirmation nor its absence removes a note from search by meaning.
func (h reportedNoteHead) semanticEligible() bool { return h.shaped }

// reportedItem is one memory.query/v1 item of the reported-notes route. It
// encodes as memoryquery.Item followed by additive fields: match, the stage
// that selected the item; reported_at, when the host admitted the report of
// the returned version; and the optional valid time, confirmation, recheck
// mark and acquisition. A reader that knows only memoryquery.Item ignores
// them all.
type reportedItem struct {
	memoryquery.Item
	// Match is matchExact, matchText or matchMeaning. It reports how the item
	// was selected, never its truth or relevance, and it changes neither
	// selection nor order.
	Match        string                `json:"match"`
	ReportedAt   string                `json:"reported_at,omitempty"`
	ValidAt      string                `json:"valid_at,omitempty"`
	Confirmation *reportedConfirmation `json:"confirmation,omitempty"`
	// Recheck is present only when the returned version carries a well-formed
	// recheck-by tag (reportedRecheck); it never changes selection or order.
	Recheck     *domain.RecheckMark `json:"recheck,omitempty"`
	Acquisition *domain.Acquisition `json:"acquisition,omitempty"`
}

// The stage that selected a reported item, in response order: the exact
// note or receipt ID; the note text or one of its tags containing the query
// text, ignoring case; or the nearest-meaning fill, which has no relevance
// cutoff and is not a match. For a query that is not the ID of a note the
// grant may read (a found ID answers with that note alone), while stop_reason
// is not budget_exhausted, the matchText items are every current note the
// grant may read whose text or a tag contains the query text.
const (
	matchExact   = "exact"
	matchText    = "text"
	matchMeaning = "meaning"
)

// reportedTimeLayout is RFC 3339 in UTC with exactly six fractional digits,
// the stored microsecond precision, so every timestamp has the same width.
const reportedTimeLayout = "2006-01-02T15:04:05.000000Z07:00"

// reportedConfirmation is the owner's explicit acceptance of the note: when
// it was last confirmed and the statement the owner accepted. The note text
// and its source stay the evidence. It never ages out; a time-sensitive fact
// is rechecked by confirming it again, which keeps every earlier version.
type reportedConfirmation struct {
	ConfirmedBy string `json:"confirmed_by"`
	ConfirmedAt string `json:"confirmed_at"`
	Statement   string `json:"statement"`
}

// reportedResponse is memoryquery.Response with reportedItem items.
type reportedResponse struct {
	Operation    string         `json:"operation"`
	QueryID      string         `json:"query_id"`
	Items        []reportedItem `json:"items"`
	Completeness string         `json:"completeness"`
	StopReason   string         `json:"stop_reason"`
}

// Encode applies the serialized-output ceiling exactly as
// memoryquery.Response.Encode does.
func (r reportedResponse) Encode() ([]byte, error) {
	for {
		payload, err := json.Marshal(r)
		if err != nil {
			return nil, err
		}
		if len(payload) <= memoryquery.MaxOutputBytes {
			return payload, nil
		}
		if len(r.Items) == 0 {
			return nil, domain.Fail("not_available", "Memory response envelope exceeds bound")
		}
		r.Items = r.Items[:len(r.Items)-1]
		r.Completeness, r.StopReason = "incomplete", "budget_exhausted"
	}
}

// reportedNoteItem builds the item of an authorized head whose payload was
// already hydrated, selected by the stage match. The accepted statement is
// read only now, after the head passed membership and both operations.
func reportedNoteItem(ctx context.Context, tx *sql.Tx, head reportedNoteHead, payload string, labels []string, match string) (reportedItem, error) {
	witnesses := slices.Clone(labels)
	slices.Sort(witnesses)
	item := reportedItem{Item: memoryquery.Item{Source: memoryquery.Source{Kind: "assertion", ID: head.id, Version: head.version}, Text: payload, WitnessLabels: slices.Compact(witnesses), Category: "evidence"}, Match: match}
	if head.reportedAt > 0 {
		item.ReportedAt = time.UnixMicro(head.reportedAt).UTC().Format(reportedTimeLayout)
	}
	item.Recheck = reportedRecheck(payload)
	if err := reportedEvidenceMembers(ctx, tx, head, &item); err != nil {
		return item, err
	}
	if !head.confirmed || !head.acceptedAt.Valid {
		return item, nil
	}
	var statement string
	if err := tx.QueryRowContext(ctx, `SELECT interpretation FROM assertion_versions
        WHERE assertion_id=? AND version=? AND status='accepted'`, head.id, head.version).Scan(&statement); err != nil {
		return item, err
	}
	item.Confirmation = &reportedConfirmation{ConfirmedBy: "owner", ConfirmedAt: time.UnixMicro(head.acceptedAt.Int64).UTC().Format(reportedTimeLayout), Statement: statement}
	return item, nil
}

const (
	reportPageSize        = 128
	reportMetadataCeiling = 131072
	reportLexicalBytes    = 64 << 20
)

// Mirror strings.ToLower, including letters whose simple fold differs from
// their lowercase class (for example, capital dotted I). Construct only the
// finite set of case mappings in the Go version used by this binary.
var reportedLowerClasses = sync.OnceValue(func() map[rune][]rune {
	classes := make(map[rune][]rune)
	for _, cr := range unicode.CaseRanges {
		for c := rune(cr.Lo); c <= rune(cr.Hi); c++ {
			if lower := unicode.ToLower(c); lower != c {
				classes[lower] = append(classes[lower], c)
			}
		}
	}
	return classes
})

// SQLite GLOB is case-sensitive. Escape its operators and use literal
// character classes to implement Unicode lowercase substring matching.
func reportedTextPattern(query string) string {
	var p strings.Builder
	p.WriteByte('*')
	for _, r := range strings.ToLower(strings.TrimSpace(query)) {
		if others := reportedLowerClasses()[r]; len(others) > 0 {
			p.WriteByte('[')
			p.WriteRune(r)
			for _, other := range others {
				p.WriteRune(other)
			}
			p.WriteByte(']')
		} else {
			switch r {
			case '[', '*', '?':
				p.WriteByte('[')
				p.WriteRune(r)
				p.WriteByte(']')
			default:
				p.WriteRune(r)
			}
		}
	}
	p.WriteByte('*')
	return p.String()
}

type reportedSearch struct {
	response       reportedResponse
	remainingBytes int
	pattern        string
	limit          int
	// scanned counts head rows across every scan of one query, so splitting
	// the text stage into passes keeps the single metadata ceiling.
	scanned int
	// semantic is nil unless a query vector was supplied and the query is not
	// an exact ID. Then candidates collects authorized, budget-charged heads
	// that have a vector, and lexical records the heads already returned.
	semantic   *notesSemantic
	lexical    map[string]bool
	candidates []semanticCandidate
	trace      *reportedSearchTrace
}

type semanticCandidate struct {
	head   reportedNoteHead
	labels []string
	score  float64
	// vector is the note's unit vector, kept for the same-subject test of
	// confirmedSubjectOrder; it is never serialized.
	vector []float32
}

// confirmedSubjectOrder reorders the nearest-meaning window, which is already
// chosen and ordered by similarity to the query, so that an owner-confirmed
// note comes directly before the first higher-ranked unconfirmed note it
// shares a subject with. Two notes share a subject for this query only when
// they are closer to each other than either is to the query (dot products of
// unit vectors; no constant, threshold or weight). Every other note keeps its
// similarity position: a confirmed note about another subject never moves,
// confirmed notes never reorder among themselves, and no note enters or
// leaves the window. Recency and frequency play no part.
func confirmedSubjectOrder(window []semanticCandidate) []semanticCandidate {
	out := make([]semanticCandidate, 0, len(window))
	placed := make([]bool, len(window))
	for i, u := range window {
		if placed[i] {
			continue
		}
		if !u.head.confirmed {
			for j := i + 1; j < len(window); j++ {
				c := window[j]
				if placed[j] || !c.head.confirmed || len(c.vector) != len(u.vector) {
					continue
				}
				if pair := dot(c.vector, u.vector); pair > c.score && pair > u.score {
					out, placed[j] = append(out, c), true
				}
			}
		}
		out, placed[i] = append(out, u), true
	}
	return out
}

func reportedNotesQuery(ctx context.Context, tx *sql.Tx, client *clientNotesQuery, selector scopepolicy.Selector, snapshot scopepolicy.Snapshot, access knowledgeAccess, request memoryquery.Request) ([]byte, error) {
	search := reportedSearch{
		response:       reportedResponse{Operation: memoryquery.Operation, QueryID: request.QueryID, Items: []reportedItem{}, Completeness: "incomplete", StopReason: "insufficient_evidence"},
		remainingBytes: reportLexicalBytes, pattern: reportedTextPattern(request.Text),
		limit: min(request.Budget.Results, request.Budget.Candidates), trace: client.trace,
	}
	// An ID-shaped query is an exact lookup; it never gains nearest neighbours.
	if client.semantic != nil && domain.ValidateID(request.Text) != nil {
		search.semantic, search.lexical = client.semantic, map[string]bool{}
	}
	if domain.ValidateID(request.Text) == nil {
		if err := search.scan(ctx, tx, client, selector, snapshot, access, true, reportedExactHeads,
			client.grant.Owner, client.project, request.Text, request.Text, request.Text, request.Text); err != nil {
			return nil, err
		}
		if len(search.response.Items) != 0 {
			// The recorded criterion is delivery of the addressed visible
			// source(s), not inference about the truth of the reported note.
			if search.response.StopReason != "budget_exhausted" {
				search.response.Completeness, search.response.StopReason = "complete", "exact_sufficient"
			}
			return search.encode()
		}
	}
	// The substring stage has no relevance order of its own (assertion-ID order
	// is arbitrary), so owner-confirmed matches come first and unconfirmed ones
	// follow, each in the old order. Only notes that match the text take part:
	// confirmation never adds a result, and a store without confirmed notes
	// answers exactly as before. In the nearest-meaning fill below, similarity
	// alone chooses the notes; a confirmed note moves only ahead of an
	// unconfirmed note of the same subject, never ahead of another subject.
	for _, pass := range []string{" AND " + reportedOwnerConfirmed, " AND NOT " + reportedOwnerConfirmed} {
		if search.response.StopReason == "budget_exhausted" {
			break
		}
		if err := search.scan(ctx, tx, client, selector, snapshot, access, false,
			reportedNoteHeads+pass+" ORDER BY a.assertion_id LIMIT ?", client.grant.Owner, client.project, reportMetadataCeiling+1); err != nil {
			return nil, err
		}
	}
	if err := search.fill(ctx, tx); err != nil {
		return nil, err
	}
	return search.encode()
}

// fill appends the nearest authorized non-lexical heads after every exact and
// lexical item, so those remain an unchanged prefix. No similarity threshold
// is applied. The fill stops before the first item that would push the
// serialized response past memoryquery.MaxOutputBytes, so Response.Encode
// never drops an item or rewrites Completeness and StopReason because of the
// fill: both keep their lexical values.
func (s *reportedSearch) fill(ctx context.Context, tx *sql.Tx) error {
	if s.semantic == nil || len(s.response.Items) >= s.limit || len(s.candidates) == 0 {
		return nil
	}
	encoded, err := json.Marshal(s.response)
	if err != nil {
		return err
	}
	// JSON arrays join elements with one comma, so the encoded size grows by
	// exactly the item plus a separator after the first element.
	size := len(encoded)
	if size > memoryquery.MaxOutputBytes {
		return nil
	}
	// Candidates arrive in text-stage pass order (owner-confirmed heads, then
	// the rest, each in assertion-ID order); the stable sort keeps that order
	// only among exactly equal scores.
	sort.SliceStable(s.candidates, func(i, j int) bool { return s.candidates[i].score > s.candidates[j].score })
	if s.trace != nil {
		for _, candidate := range s.candidates {
			s.trace.DenseRanked.add(candidate.head.id)
		}
	}
	// Similarity alone chooses the window of notes the fill returns; only
	// their order may change, for a confirmed note and an unconfirmed note of
	// the same subject (confirmedSubjectOrder). Later candidates stay in
	// similarity order and serve only when a window note cannot be hydrated.
	room := s.limit - len(s.response.Items)
	window := make([]semanticCandidate, 0, room)
	var rest []semanticCandidate
	for _, candidate := range s.candidates {
		if s.lexical[candidate.head.id] {
			continue
		}
		if len(window) < room {
			window = append(window, candidate)
		} else {
			rest = append(rest, candidate)
		}
	}
	order := append(confirmedSubjectOrder(window), rest...)
	if s.trace != nil {
		for _, item := range s.response.Items {
			s.trace.Merged.add(item.Source.ID)
		}
		for _, candidate := range order {
			s.trace.Merged.add(candidate.head.id)
		}
	}
	for _, candidate := range order {
		if len(s.response.Items) == s.limit {
			break
		}
		if s.lexical[candidate.head.id] {
			continue
		}
		var payload string
		if err := tx.QueryRowContext(ctx, `SELECT json_extract(envelope,'$.payload') FROM intake_events
            WHERE receipt_id=? AND payload_state='original'`, candidate.head.evidence).Scan(&payload); errors.Is(err, sql.ErrNoRows) {
			continue
		} else if err != nil {
			return err
		}
		item, err := reportedNoteItem(ctx, tx, candidate.head, payload, candidate.labels, matchMeaning)
		if err != nil {
			return err
		}
		raw, err := json.Marshal(item)
		if err != nil {
			return err
		}
		grown := size + len(raw)
		if len(s.response.Items) != 0 {
			grown++
		}
		if grown > memoryquery.MaxOutputBytes {
			if s.trace != nil {
				s.trace.ContextBlockedID = candidate.head.id
			}
			break
		}
		size = grown
		s.response.Items = append(s.response.Items, item)
	}
	return nil
}

func dot(a, b []float32) float64 {
	var sum float64
	for i := range a {
		sum += float64(a[i]) * float64(b[i])
	}
	return sum
}

func (s *reportedSearch) scan(ctx context.Context, tx *sql.Tx, client *clientNotesQuery, selector scopepolicy.Selector, snapshot scopepolicy.Snapshot, access knowledgeAccess, exact bool, query string, args ...any) error {
	rows, err := tx.QueryContext(ctx, query, args...)
	if err != nil {
		return err
	}
	defer rows.Close()
	page := make([]reportedNoteHead, 0, reportPageSize)
	for rows.Next() {
		s.scanned++
		if s.scanned > reportMetadataCeiling {
			return domain.NotAvailable("reported notes metadata ceiling")
		}
		head, err := scanReportedNoteHead(rows)
		if err != nil {
			return err
		}
		page = append(page, head)
		if len(page) == reportPageSize {
			if err := s.matchPage(ctx, tx, client, selector, snapshot, access, page, exact); err != nil {
				return err
			}
			if s.response.StopReason == "budget_exhausted" {
				return nil
			}
			page = page[:0]
		}
	}
	if err := rows.Err(); err != nil {
		return err
	}
	if len(page) != 0 {
		return s.matchPage(ctx, tx, client, selector, snapshot, access, page, exact)
	}
	return nil
}

func (s *reportedSearch) matchPage(ctx context.Context, tx *sql.Tx, client *clientNotesQuery, selector scopepolicy.Selector, snapshot scopepolicy.Snapshot, access knowledgeAccess, page []reportedNoteHead, exact bool) error {
	snapshot.Objects = make(map[string]scopepolicy.Object, len(page)*2)
	canonicalScopes, err := json.Marshal([]string{client.project})
	if err != nil {
		return err
	}
	visible := make([]reportedNoteHead, 0, len(page))
	for _, head := range page {
		founding, scopes := string(canonicalScopes), string(canonicalScopes)
		if !head.canonical {
			info, err := knowledgeLoadSource(ctx, tx, domain.KnowledgeSource{AssertionID: head.id, Version: head.version, Role: "substantive"})
			if err != nil {
				return err
			}
			if info.withdrawn || info.retracted || info.retention != nil || info.lifecycle != nil && info.lifecycle.Operation == "expire" {
				continue
			}
			founding, scopes = info.founding, info.scopes
		}
		for _, root := range []struct{ id, scopes string }{{head.id, founding}, {head.evidence, scopes}} {
			object, err := provenanceObject(root.id, root.scopes)
			if err != nil {
				return err
			}
			snapshot.Objects[root.id] = object
		}
		visible = append(visible, head)
	}
	// Resolve the actual membership and both operations, including object denies,
	// for every head and its selected evidence before fetching *any* note text.
	labels := make(map[string][]string, len(visible))
	for _, original := range access.decisions {
		decision, err := snapshot.ResolveProjectOnly(client.grant.Owner, &selector, original.decision.Operation, original.decision.IssuedAt)
		if err != nil {
			return err
		}
		allowed := visible[:0]
		for _, head := range visible {
			a, b := decision.Permissions[head.id], decision.Permissions[head.evidence]
			if a.ProvenanceState != "available" || b.ProvenanceState != "available" || len(a.Witnesses) == 0 || len(b.Witnesses) == 0 {
				continue
			}
			allowed = append(allowed, head)
			if original.decision.Operation == "get" {
				for _, w := range a.Witnesses {
					labels[head.id] = append(labels[head.id], w.Scope)
				}
				for _, w := range b.Witnesses {
					labels[head.id] = append(labels[head.id], w.Scope)
				}
			}
		}
		visible = allowed
	}
	if len(visible) == 0 {
		return nil
	}
	ids := make([]string, len(visible))
	for i, head := range visible {
		ids[i] = head.evidence
	}
	if !exact {
		// SQLite can read octet_length(column) from the record header without
		// loading the text. Charge only authorized records before probing them.
		encoded, err := json.Marshal(ids)
		if err != nil {
			return err
		}
		lengths, err := tx.QueryContext(ctx, `SELECT octet_length(e.envelope)
          FROM json_each(?) positions CROSS JOIN intake_events e ON e.receipt_id=positions.value
          ORDER BY positions.key`, string(encoded))
		if err != nil {
			return err
		}
		n := 0
		for lengths.Next() {
			var size int
			if err := lengths.Scan(&size); err != nil {
				lengths.Close()
				return err
			}
			if size > s.remainingBytes {
				s.response.StopReason = "budget_exhausted"
				break
			}
			s.remainingBytes -= size
			n++
		}
		if err := lengths.Err(); err != nil {
			lengths.Close()
			return err
		}
		if err := lengths.Close(); err != nil {
			return err
		}
		ids = ids[:n]
		if s.semantic != nil {
			// Only heads that passed membership, both operations and the
			// cumulative byte budget may be scored; vectors of every other
			// note are never read. Like the index, only heads of the original
			// shape take part, so a stale vector of a since redacted or
			// retained head is never consulted; a non-canonical head reached
			// this point only after its withdrawal, retraction, retention and
			// expiry were re-proved above.
			for _, head := range visible[:n] {
				if !head.semanticEligible() {
					continue
				}
				if vector, ok := s.semantic.lookup(client.grant.Owner, client.project, head.evidence); ok && len(vector) == len(s.semantic.query) {
					s.candidates = append(s.candidates, semanticCandidate{head: head, labels: labels[head.id], score: dot(s.semantic.query, vector), vector: vector})
					if s.trace != nil {
						s.trace.DenseScored.add(head.id)
					}
				}
			}
		}
	}
	encoded, err := json.Marshal(ids)
	if err != nil {
		return err
	}
	const positions = `SELECT positions.key FROM json_each(?) positions
        CROSS JOIN intake_events e ON e.receipt_id=positions.value WHERE e.payload_state='original'`
	query := positions
	args := []any{string(encoded)}
	if !exact {
		// Only positions of matching rows cross the lexical filter. Hydrate a
		// whole payload only after its membership and cumulative result budget.
		// The query is matched against the note text and each tag, the content
		// a reporter wrote, never against the payload's JSON syntax: key names
		// and the claimed statement_kind would otherwise make every note a
		// text match (external beta acceptance, 2026-11-28).
		query += ` AND (json_extract(e.envelope,'$.payload.text') GLOB ? OR EXISTS(SELECT 1
	          FROM json_each(e.envelope,'$.payload.tags') tag WHERE tag.type='text' AND tag.value GLOB ?))`
		args = append(args, s.pattern, s.pattern)
	}
	query += " ORDER BY positions.key LIMIT ?"
	args = append(args, s.limit-len(s.response.Items)+1)
	match := matchText
	if exact {
		match = matchExact
	}
	rows, err := tx.QueryContext(ctx, query, args...)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var position int
		if err := rows.Scan(&position); err != nil {
			return err
		}
		head := visible[position]
		if s.trace != nil && !exact {
			s.trace.Lexical.add(head.id)
		}
		if len(s.response.Items) == s.limit {
			s.response.StopReason = "budget_exhausted"
			break
		}
		var payload string
		if err := tx.QueryRowContext(ctx, `SELECT json_extract(envelope,'$.payload') FROM intake_events
            WHERE receipt_id=? AND payload_state='original'`, head.evidence).Scan(&payload); err != nil {
			return err
		}
		item, err := reportedNoteItem(ctx, tx, head, payload, labels[head.id], match)
		if err != nil {
			return err
		}
		s.response.Items = append(s.response.Items, item)
		if s.lexical != nil {
			s.lexical[head.id] = true
		}
	}
	return rows.Err()
}
