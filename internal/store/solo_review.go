package store

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"time"

	"github.com/ajadi/quipu3/internal/domain"
	"github.com/ajadi/quipu3/internal/intake"
	"github.com/ajadi/quipu3/internal/scopepolicy"
)

// Owner review listing (SOLO-08). Read-only: it computes open issues from
// existing data and writes nothing, so integrity, withdrawal and erasure are
// unaffected. Ordinary memories and notes are never listed; only
//   - conflict: explicit contradiction relations whose relation and both
//     endpoints are active, grouped into connected components;
//   - stale_derivative: the latest accepted Knowledge revision when a bound
//     source or parent changed (the read-time staleness of DeliverKnowledge);
//   - protected_change: a proposed Knowledge derivation or proposed Assertion
//     interpretation whose protected-condition report is not empty;
//   - role_downgrade: a proposed derivation that lowered a role;
//   - recheck_due: an active memory or a current reported note whose earliest
//     well-formed recheck-by tag date has passed (domain.RecheckOverdue). A note
//     the owner expired or retracted, or that was withdrawn, is not current
//     (soloReviewSourceEnded) and raises no issue of any class.
//
// Every subject is authorized individually, as explain does: atoms through the
// caller's get decision with available provenance, Knowledge through the full
// all-source closure, notes through the exact source version. An unreadable
// subject removes its issue (a conflict edge is dropped before grouping), so a
// hidden record never shapes a listed group. The order is categorical and
// documented (soloReviewRank, compareSoloReviewKey); no weight, similarity or
// model is used. Consequence is the existing protected-condition marker: a
// negation or exception in a subject text or a negation or exception change in
// a proposal's report (critical). Applicability comes from the explicit
// applies:/except: tags (domain.ConditionsSeparate): a conflict group whose
// declared pairs all exclude each other is listed after the live ones.

const soloReviewVersion = "solo-review/v1"

type soloReviewCursor struct {
	Version   int     `json:"v"`
	Rank      int     `json:"rank"`
	Separated bool    `json:"separated,omitempty"`
	Critical  bool    `json:"critical"`
	Weighted  bool    `json:"weighted"`
	Weight    float64 `json:"weight"`
	Issue     string  `json:"issue"`
}

type soloReviewItem struct {
	issue  domain.SoloReviewIssue
	rank   int
	access *knowledgeAccess
}

func soloReviewIssueID(class string, subjects []domain.SoloReviewSubject) string {
	raw, _ := json.Marshal(struct {
		Version  string                     `json:"version"`
		Class    string                     `json:"class"`
		Subjects []domain.SoloReviewSubject `json:"subjects"`
	}{soloReviewVersion, class, subjects})
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

func sortSoloReviewSubjects(subjects []domain.SoloReviewSubject) {
	slices.SortFunc(subjects, func(a, b domain.SoloReviewSubject) int {
		if n := strings.Compare(a.Kind, b.Kind); n != 0 {
			return n
		}
		if n := strings.Compare(a.ID, b.ID); n != 0 {
			return n
		}
		return int(a.Revision - b.Revision)
	})
}

// soloReviewRank is the fixed class order: conflicts touching an owner item,
// other conflicts, stale derivatives, protected changes, role downgrades,
// recheck-due items.
func soloReviewRank(issue domain.SoloReviewIssue) int {
	switch issue.Class {
	case domain.SoloReviewConflict:
		if issue.OwnerItem {
			return 0
		}
		return 1
	case domain.SoloReviewStaleDerivative:
		return 2
	case domain.SoloReviewProtectedChange:
		return 3
	case domain.SoloReviewRoleDowngrade:
		return 4
	}
	return 5
}

func soloReviewKey(i soloReviewItem) soloReviewCursor {
	c := soloReviewCursor{Version: 1, Rank: i.rank, Separated: i.issue.Applicability == domain.SoloApplicabilitySeparated, Critical: i.issue.CriticalConstraint, Issue: i.issue.IssueID}
	if i.issue.Importance != nil {
		c.Weighted, c.Weight = true, *i.issue.Importance
	}
	return c
}

// compareSoloReviewKey orders by rank, then live before separated conflict
// groups, then critical constraints first, then explicit importance (present
// before absent, higher first), then issue ID.
func compareSoloReviewKey(a, b soloReviewCursor) int {
	switch {
	case a.Rank != b.Rank:
		return a.Rank - b.Rank
	case a.Separated != b.Separated:
		if b.Separated {
			return -1
		}
		return 1
	case a.Critical != b.Critical:
		if a.Critical {
			return -1
		}
		return 1
	case a.Weighted != b.Weighted:
		if a.Weighted {
			return -1
		}
		return 1
	case a.Weight != b.Weight:
		if a.Weight > b.Weight {
			return -1
		}
		return 1
	}
	return strings.Compare(a.Issue, b.Issue)
}

func decodeSoloReviewCursor(raw string) (*soloReviewCursor, error) {
	if raw == "" {
		return nil, nil
	}
	b, err := base64.RawURLEncoding.DecodeString(raw)
	var c soloReviewCursor
	if err != nil || domain.DecodeExactJSON(b, &c, 1024) != nil || c.Version != 1 || c.Rank < 0 || c.Rank > 5 || !domain.ValidSoloIssueID(c.Issue) {
		return nil, domain.Invalid("invalid review cursor")
	}
	return &c, nil
}

// soloReviewScanLimit is domain.MaxSoloReviewScanned; tests lower it.
var soloReviewScanLimit = domain.MaxSoloReviewScanned

// soloReviewScan counts examined subjects against the hard scan bound. The
// candidate sources run in a fixed order; begin names the classes the current
// source can raise, and a source that finds the bound spent records them as
// truncated, so a page says which classes may be incomplete.
type soloReviewScan struct {
	examined  int
	stopped   bool
	classes   []string
	truncated map[string]bool
}

func (s *soloReviewScan) begin(classes ...string) { s.classes = classes }

func (s *soloReviewScan) take() bool {
	if s.examined >= soloReviewScanLimit {
		s.overflow()
		return false
	}
	s.examined++
	return true
}

// overflow records that the current source has candidates it did not examine.
func (s *soloReviewScan) overflow() {
	s.stopped = true
	if s.truncated == nil {
		s.truncated = map[string]bool{}
	}
	for _, class := range s.classes {
		s.truncated[class] = true
	}
}

// truncatedClasses lists the incomplete classes in listing order.
func (s *soloReviewScan) truncatedClasses() []string {
	var out []string
	for _, class := range []string{domain.SoloReviewConflict, domain.SoloReviewStaleDerivative, domain.SoloReviewProtectedChange, domain.SoloReviewRoleDowngrade, domain.SoloReviewRecheckDue} {
		if s.truncated[class] {
			out = append(out, class)
		}
	}
	return out
}

// soloReviewSourceEnded reports a reported note version that notes search no
// longer returns as current: withdrawn, retracted, retained as a receipt, or
// expired by the owner (the same predicate as the shared notes search). An
// ended note raises no recheck or interpretation issue; a device correction is
// a new version and a new subject.
func soloReviewSourceEnded(info knowledgeSource) bool {
	return info.withdrawn || info.retracted || info.retention != nil || info.lifecycle != nil && info.lifecycle.Operation == "expire"
}

// soloReviewSkip reports an error that only makes one subject unlistable
// (hidden, damaged or unavailable). Cancellation and storage faults stop.
func soloReviewSkip(ctx context.Context, err error) bool {
	if err == nil || ctx.Err() != nil {
		return false
	}
	var e *domain.Error
	return errors.As(err, &e) && (e.Code == "not_found" || e.Code == "not_available" || e.Code == "policy_rejected" || e.Code == "integrity_failure")
}

func soloReviewIDs(ctx context.Context, tx *sql.Tx, query string, limit int, args ...any) ([]string, error) {
	rows, err := tx.QueryContext(ctx, query, append(args, limit)...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var ids []string
	for rows.Next() {
		var id string
		if err = rows.Scan(&id); err != nil {
			return nil, err
		}
		ids = append(ids, id)
	}
	return ids, rows.Err()
}

// ReviewSolo publishes one page of open review issues for the caller. The
// caller (the API) has already required trusted owner authority.
func (s *Store) ReviewSolo(parent context.Context, principal string, selector scopepolicy.Selector, args domain.SoloReviewArguments, publish func(domain.SoloReviewPage, time.Time) error) (retErr error) {
	if publish == nil || !scopepolicy.Text(principal) || args.Limit < 1 || args.Limit > 64 {
		return domain.Invalid("review requires a trusted principal, a bounded page and a sink")
	}
	seen, err := domain.NormalizeSoloReviewSeen(args.Seen)
	if err != nil {
		return err
	}
	after, err := decodeSoloReviewCursor(args.Cursor)
	if err != nil {
		return err
	}
	ctx, cancel := knowledgeContext(parent)
	defer cancel()
	defer func() { s.recordAuthorizationDenial(retErr) }()
	if err = s.lockClientReadAuthority(ctx); err != nil {
		return err
	}
	defer s.authority.RUnlock()
	transaction, err := s.beginLeaseTransaction(ctx)
	if err != nil {
		return err
	}
	defer transaction.close()
	tx := transaction.tx
	snapshot, _, err := s.authorizationSnapshot(ctx, tx)
	if err != nil {
		return err
	}
	now := time.Now().UTC()
	read, err := snapshot.Resolve(principal, &selector, "get", now)
	if err != nil {
		return err
	}
	atoms := &authorizedAccess{store: s, snapshot: snapshot, decision: read}
	work, err := transaction.arm(read.ExpiresAt)
	if err != nil {
		return err
	}
	if err = atoms.currentUsing(work, tx); err != nil {
		return err
	}
	scan := &soloReviewScan{}
	var items []soloReviewItem
	add := func(issue domain.SoloReviewIssue, access *knowledgeAccess) {
		sortSoloReviewSubjects(issue.Subjects)
		issue.IssueID = soloReviewIssueID(issue.Class, issue.Subjects)
		items = append(items, soloReviewItem{issue: issue, rank: soloReviewRank(issue), access: access})
	}
	if err = s.soloReviewConflicts(work, tx, read, scan, add); err != nil {
		return transaction.contextError(err)
	}
	if err = s.soloReviewKnowledge(work, transaction, principal, &selector, scan, add); err != nil {
		return transaction.contextError(err)
	}
	if err = s.soloReviewInterpretations(work, tx, principal, &selector, scan, add); err != nil {
		return transaction.contextError(err)
	}
	if err = s.soloReviewRecheck(work, tx, principal, &selector, read, now, scan, add); err != nil {
		return transaction.contextError(err)
	}
	slices.SortFunc(items, func(a, b soloReviewItem) int { return compareSoloReviewKey(soloReviewKey(a), soloReviewKey(b)) })
	page := domain.SoloReviewPage{Issues: []domain.SoloReviewIssue{}, Coverage: "complete"}
	if scan.stopped {
		page.Coverage, page.StopReason, page.Truncated = "partial", "backpressure", scan.truncatedClasses()
	}
	var used []*knowledgeAccess
	var last soloReviewCursor
	stop := func() {
		raw, _ := json.Marshal(last)
		page.NextCursor = base64.RawURLEncoding.EncodeToString(raw)
		page.Coverage = "partial"
	}
	for _, item := range items {
		if _, omitted := slices.BinarySearch(seen, item.issue.IssueID); omitted {
			page.OmittedSeen++ // counted on every page, including after a full one
			continue
		}
		if after != nil && compareSoloReviewKey(soloReviewKey(item), *after) <= 0 || page.NextCursor != "" {
			continue
		}
		if len(page.Issues) == args.Limit {
			stop()
			continue
		}
		page.Issues = append(page.Issues, item.issue)
		if raw, _ := json.Marshal(page); len(raw) > domain.SoloOperationsMaxBytes-8192 {
			page.Issues = page.Issues[:len(page.Issues)-1]
			if len(page.Issues) == 0 {
				return domain.Fail("incomplete", "one review issue exceeds the page byte budget")
			}
			stop()
			continue
		}
		last = soloReviewKey(item)
		if item.access != nil {
			used = append(used, item.access)
		}
	}
	// Recheck every disclosed Knowledge closure and the atom decision at the
	// publication boundary, then publish while the read lease is held.
	for _, access := range used {
		if err = transaction.narrowExpiry(access.expires); err != nil {
			return err
		}
		if err = access.current(work, tx, transaction); err != nil {
			return err
		}
	}
	if err = atoms.currentUsing(work, tx); err != nil {
		return err
	}
	if err = transaction.check(); err != nil {
		return err
	}
	return publish(page, transaction.expires)
}

func (s *Store) soloReviewConflicts(ctx context.Context, tx *sql.Tx, read scopepolicy.Decision, scan *soloReviewScan, add func(domain.SoloReviewIssue, *knowledgeAccess)) error {
	scan.begin(domain.SoloReviewConflict)
	rows, err := tx.QueryContext(ctx, `SELECT relation_id,left_id,right_id FROM contradiction_commands ORDER BY relation_id LIMIT ?`, soloReviewScanLimit+1)
	if err != nil {
		return err
	}
	type edge struct{ relation, left, right string }
	var edges []edge
	for rows.Next() {
		var e edge
		if err = rows.Scan(&e.relation, &e.left, &e.right); err != nil {
			rows.Close()
			return err
		}
		edges = append(edges, e)
	}
	err = rows.Err()
	rows.Close()
	if err != nil {
		return err
	}
	cache := map[string]*domain.Atom{}
	active := func(id string) (*domain.Atom, error) {
		if a, ok := cache[id]; ok {
			return a, nil
		}
		cache[id] = nil
		if !contradictionPermission(read, id) || erasureIdentityAvailable(ctx, tx, "atom", id) != nil {
			return nil, supersessionContextCurrent(ctx)
		}
		a, err := contradictionAtom(ctx, tx, id)
		if soloReviewSkip(ctx, err) || err == nil && a.Status != "active" {
			return nil, nil
		}
		if err != nil {
			return nil, err
		}
		cache[id] = &a
		return &a, nil
	}
	parent := map[string]string{}
	var find func(string) string
	find = func(id string) string {
		if parent[id] == id {
			return id
		}
		parent[id] = find(parent[id])
		return parent[id]
	}
	var kept []edge
	for _, e := range edges {
		if !scan.take() {
			break
		}
		var atoms [3]*domain.Atom
		for i, id := range []string{e.relation, e.left, e.right} {
			if atoms[i], err = active(id); err != nil {
				return err
			}
		}
		if atoms[0] == nil || atoms[1] == nil || atoms[2] == nil {
			continue
		}
		kept = append(kept, e)
		for _, id := range []string{e.left, e.right} {
			if _, ok := parent[id]; !ok {
				parent[id] = id
			}
		}
		parent[find(e.left)] = find(e.right)
	}
	groups := map[string]*domain.SoloReviewIssue{}
	live := map[string]bool{}
	var order []string
	for _, e := range kept {
		root := find(e.left)
		g := groups[root]
		if g == nil {
			g = &domain.SoloReviewIssue{Class: domain.SoloReviewConflict}
			groups[root] = g
			order = append(order, root)
		}
		// One declared pair whose explicit conditions can hold together keeps
		// the whole group live; only a group of separated pairs is marked.
		if !domain.ConditionsSeparate(cache[e.left].Tags, cache[e.right].Tags) {
			live[root] = true
		}
		for _, id := range []string{e.relation, e.left, e.right} {
			a := cache[id]
			kind := "atom"
			if id == e.relation {
				kind = "relation"
			}
			subject := domain.SoloReviewSubject{Kind: kind, ID: id, Revision: a.Revision}
			if slices.Contains(g.Subjects, subject) {
				continue
			}
			g.Subjects = append(g.Subjects, subject)
			if kind == "relation" {
				continue
			}
			if a.Provenance.Author == "user" || a.Value.Authority == "authenticated_caller" {
				g.OwnerItem = true
			}
			if domain.CriticalConstraintText(a.Content) {
				g.CriticalConstraint = true
			}
			if a.Value.ImportanceOrigin == "caller_asserted" && (g.Importance == nil || a.Importance > *g.Importance) {
				importance := a.Importance
				g.Importance = &importance
			}
		}
	}
	for _, root := range order {
		if !live[root] {
			groups[root].Applicability = domain.SoloApplicabilitySeparated
		}
		add(*groups[root], nil)
	}
	if len(edges) > soloReviewScanLimit {
		scan.overflow()
	}
	return supersessionContextCurrent(ctx)
}

func (s *Store) soloReviewKnowledge(ctx context.Context, transaction *leaseTransaction, principal string, selector *scopepolicy.Selector, scan *soloReviewScan, add func(domain.SoloReviewIssue, *knowledgeAccess)) error {
	scan.begin(domain.SoloReviewStaleDerivative, domain.SoloReviewProtectedChange, domain.SoloReviewRoleDowngrade)
	tx := transaction.tx
	ids, err := soloReviewIDs(ctx, tx, `SELECT knowledge_id FROM knowledge_heads ORDER BY knowledge_id LIMIT ?`, soloReviewScanLimit+1)
	if err != nil {
		return err
	}
	open := func(id string, revision int) (knowledgeMetadata, *knowledgeAccess, error) {
		m, err := loadKnowledgeMetadata(ctx, tx, id, revision)
		if err != nil {
			return m, nil, err
		}
		access, err := s.knowledgeAuthority(ctx, tx, principal, selector, m, "get", m.revision != m.head)
		if err != nil {
			return m, nil, err
		}
		if err = transaction.narrowExpiry(access.expires); err != nil {
			return m, nil, err
		}
		return m, &access, access.current(ctx, tx, transaction)
	}
	for _, id := range ids {
		if !scan.take() {
			return nil
		}
		head, access, err := open(id, 0)
		if soloReviewSkip(ctx, err) {
			continue
		}
		if err != nil {
			return err
		}
		if head.status == "proposed" && knowledgeSourcesCurrent(head) {
			body, _, err := knowledgeLoadBody(ctx, transaction, *access, head)
			if err != nil {
				return err
			}
			downgrades, changes, err := knowledgeReviewFlags(ctx, tx, head, body)
			if err != nil {
				return err
			}
			critical := domain.CriticalConstraintText(body.Content)
			subject := []domain.SoloReviewSubject{{Kind: "knowledge", ID: id, Revision: int64(head.revision)}}
			if len(changes) > 0 {
				// A dropped negation or exception leaves no marker in the new
				// text, so the report itself counts as the constraint changing.
				add(domain.SoloReviewIssue{Class: domain.SoloReviewProtectedChange, CriticalConstraint: critical || domain.ChangesCriticalConstraint(changes), Subjects: slices.Clone(subject), ProtectedClasses: domain.ProtectedClasses(changes)}, access)
			}
			if len(downgrades) > 0 {
				add(domain.SoloReviewIssue{Class: domain.SoloReviewRoleDowngrade, CriticalConstraint: critical, Subjects: slices.Clone(subject), RoleDowngrades: downgrades}, access)
			}
		}
		// The latest accepted revision, which a newer proposal does not replace.
		accepted, acceptedAccess := head, access
		if head.status != "accepted" {
			var revision sql.NullInt64
			if err = tx.QueryRowContext(ctx, `SELECT max(revision) FROM knowledge_versions WHERE knowledge_id=? AND status='accepted'`, id).Scan(&revision); err != nil {
				return err
			}
			if !revision.Valid {
				continue
			}
			accepted, acceptedAccess, err = open(id, int(revision.Int64))
			if soloReviewSkip(ctx, err) {
				continue
			}
			if err != nil {
				return err
			}
		}
		if knowledgeSourcesCurrent(accepted) {
			continue
		}
		body, _, err := knowledgeLoadBody(ctx, transaction, *acceptedAccess, accepted)
		if err != nil {
			return err
		}
		issue := domain.SoloReviewIssue{Class: domain.SoloReviewStaleDerivative, CriticalConstraint: domain.CriticalConstraintText(body.Content), Subjects: []domain.SoloReviewSubject{{Kind: "knowledge", ID: id, Revision: int64(accepted.revision)}}}
		// The changed bindings are part of the issue: a further change is a new issue.
		for _, info := range accepted.sources {
			if info.current != info.ref.Version {
				issue.Subjects = append(issue.Subjects, domain.SoloReviewSubject{Kind: "assertion", ID: info.ref.AssertionID, Revision: int64(info.current)})
			}
		}
		for _, ancestor := range accepted.ancestors {
			issue.Subjects = append(issue.Subjects, domain.SoloReviewSubject{Kind: "knowledge", ID: ancestor.id, Revision: int64(ancestor.head)})
		}
		add(issue, acceptedAccess)
	}
	if len(ids) > soloReviewScanLimit {
		scan.overflow()
	}
	return supersessionContextCurrent(ctx)
}

// soloReviewInterpretations lists current proposed Assertion interpretations
// whose report against their note is not empty.
func (s *Store) soloReviewInterpretations(ctx context.Context, tx *sql.Tx, principal string, selector *scopepolicy.Selector, scan *soloReviewScan, add func(domain.SoloReviewIssue, *knowledgeAccess)) error {
	scan.begin(domain.SoloReviewProtectedChange)
	ids, err := soloReviewIDs(ctx, tx, `SELECT a.assertion_id FROM assertions a JOIN assertion_versions v ON v.assertion_id=a.assertion_id AND v.version=a.current_version WHERE v.status='proposed' AND v.interpretation<>'' ORDER BY a.assertion_id LIMIT ?`, soloReviewScanLimit+1)
	if err != nil {
		return err
	}
	for _, id := range ids {
		if !scan.take() {
			return nil
		}
		var version int
		if err = tx.QueryRowContext(ctx, `SELECT current_version FROM assertions WHERE assertion_id=?`, id).Scan(&version); err != nil {
			return err
		}
		info, access, err := s.invalidationSourceAccess(ctx, tx, principal, selector, domain.KnowledgeSource{AssertionID: id, Version: version, Role: "unknown"})
		if soloReviewSkip(ctx, err) {
			continue
		} else if err != nil {
			return err
		}
		if soloReviewSourceEnded(info) {
			continue
		}
		changes, err := soloAssertionProtected(ctx, tx, id, version)
		if err != nil {
			return err
		}
		if len(changes) == 0 {
			continue
		}
		note, _, interpretation, _, err := assertionVersionText(ctx, tx, id, version)
		if err != nil {
			return err
		}
		add(domain.SoloReviewIssue{Class: domain.SoloReviewProtectedChange, CriticalConstraint: domain.CriticalConstraintText(note+"\n"+interpretation) || domain.ChangesCriticalConstraint(changes), Subjects: []domain.SoloReviewSubject{{Kind: "assertion", ID: id, Revision: int64(version)}}, ProtectedClasses: domain.ProtectedClasses(changes)}, &access)
	}
	if len(ids) > soloReviewScanLimit {
		scan.overflow()
	}
	return supersessionContextCurrent(ctx)
}

// soloReviewRecheck lists active memories and current reported notes whose
// earliest well-formed recheck-by tag has passed.
func (s *Store) soloReviewRecheck(ctx context.Context, tx *sql.Tx, principal string, selector *scopepolicy.Selector, read scopepolicy.Decision, now time.Time, scan *soloReviewScan, add func(domain.SoloReviewIssue, *knowledgeAccess)) error {
	scan.begin(domain.SoloReviewRecheckDue)
	ids, err := soloReviewIDs(ctx, tx, `SELECT DISTINCT t.atom_id FROM atom_tags t JOIN atoms a ON a.id=t.atom_id WHERE t.tag LIKE 'recheck-by:%' AND a.status='active' AND a.authorization_model='scope-policy-v1' ORDER BY t.atom_id LIMIT ?`, soloReviewScanLimit+1)
	if err != nil {
		return err
	}
	for _, id := range ids {
		if !scan.take() {
			return nil
		}
		if !contradictionPermission(read, id) || erasureIdentityAvailable(ctx, tx, "atom", id) != nil {
			if err = supersessionContextCurrent(ctx); err != nil {
				return err
			}
			continue
		}
		a, err := contradictionAtom(ctx, tx, id)
		if soloReviewSkip(ctx, err) {
			continue
		}
		if err != nil {
			return err
		}
		day, due := domain.RecheckOverdue(a.Tags, now)
		if !due || a.Status != "active" {
			continue
		}
		kind := "atom"
		if a.Kind == "relationship" {
			kind = "relation"
		}
		issue := domain.SoloReviewIssue{Class: domain.SoloReviewRecheckDue, CriticalConstraint: domain.CriticalConstraintText(a.Content), Subjects: []domain.SoloReviewSubject{{Kind: kind, ID: id, Revision: a.Revision}}, RecheckBy: day.Format(time.DateOnly)}
		if a.Value.ImportanceOrigin == "caller_asserted" {
			importance := a.Importance
			issue.Importance = &importance
		}
		add(issue, nil)
	}
	if len(ids) > soloReviewScanLimit {
		scan.overflow()
		return nil
	}
	rows, err := tx.QueryContext(ctx, `SELECT a.assertion_id,a.current_version,i.envelope FROM assertions a JOIN assertion_versions v ON v.assertion_id=a.assertion_id AND v.version=a.current_version JOIN intake_events i ON i.receipt_id=v.evidence_id WHERE i.event_type IN ('client.note/1','client.note/2') AND instr(i.envelope,'recheck-by:')>0 ORDER BY a.assertion_id LIMIT ?`, soloReviewScanLimit+1)
	if err != nil {
		return err
	}
	type note struct {
		id       string
		version  int
		envelope string
	}
	var notes []note
	for rows.Next() {
		var n note
		if err = rows.Scan(&n.id, &n.version, &n.envelope); err != nil {
			rows.Close()
			return err
		}
		notes = append(notes, n)
	}
	err = rows.Err()
	rows.Close()
	if err != nil {
		return err
	}
	for _, n := range notes {
		if !scan.take() {
			return nil
		}
		// Authorize before the envelope is interpreted.
		info, access, err := s.invalidationSourceAccess(ctx, tx, principal, selector, domain.KnowledgeSource{AssertionID: n.id, Version: n.version, Role: "unknown"})
		if soloReviewSkip(ctx, err) {
			continue
		} else if err != nil {
			return err
		}
		// An ended note is not current: nothing is left to recheck.
		if soloReviewSourceEnded(info) {
			continue
		}
		text, _, interpretation, ok, err := assertionVersionText(ctx, tx, n.id, n.version)
		if err != nil {
			return err
		}
		var envelope intake.Envelope
		var payload struct {
			Tags []string `json:"tags"`
		}
		if !ok || json.Unmarshal([]byte(n.envelope), &envelope) != nil || json.Unmarshal(envelope.Payload, &payload) != nil {
			continue
		}
		day, due := domain.RecheckOverdue(payload.Tags, now)
		if !due {
			continue
		}
		add(domain.SoloReviewIssue{Class: domain.SoloReviewRecheckDue, CriticalConstraint: domain.CriticalConstraintText(text + "\n" + interpretation), Subjects: []domain.SoloReviewSubject{{Kind: "assertion", ID: n.id, Revision: int64(n.version)}}, RecheckBy: day.Format(time.DateOnly)}, &access)
	}
	if len(notes) > soloReviewScanLimit {
		scan.overflow()
	}
	return supersessionContextCurrent(ctx)
}
