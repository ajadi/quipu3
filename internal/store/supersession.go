package store

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"maps"
	"time"

	"github.com/ajadi/quipu3/internal/domain"
	"github.com/ajadi/quipu3/internal/scopepolicy"
)

var supersessionMaxCommands = 10000
var supersessionClockSeam func() time.Time
var supersessionCommitSeam func(string) error

type supersessionCommand struct {
	Principal, Fingerprint, Request string
	Receipt                         domain.SupersessionReceipt
	OldEvent, NewEvent, EdgeEvent   string
	Recorded                        int64
	Sequence                        int64
}

const supersessionColumns = `principal,command_id,fingerprint,request,relation_id,correlation_id,old_id,old_revision,new_id,new_revision,old_event,new_event,relation_event,recorded_at,change_sequence`

func readSupersession(row *sql.Row) (supersessionCommand, error) {
	return readSupersessionPrepared(row, nil)
}

func readSupersessionPrepared(row scanner, p *compositionPreparation) (c supersessionCommand, retErr error) {
	defer func() {
		if err := p.checkUnarmed(); err != nil {
			c = supersessionCommand{}
			retErr = err
		}
	}()
	r := &c.Receipt
	err := row.Scan(&c.Principal, &r.CommandID, &c.Fingerprint, &c.Request, &r.RelationID, &r.CorrelationID, &r.OldID, &r.OldRevision, &r.NewID, &r.NewRevision, &c.OldEvent, &c.NewEvent, &c.EdgeEvent, &c.Recorded, &c.Sequence)
	if err != nil {
		return c, err
	}
	var request domain.SupersessionCommand
	if json.Unmarshal([]byte(c.Request), &request) != nil {
		return c, domain.Fail("policy_unavailable", "supersession receipt is unavailable")
	}
	normalized, err := domain.NormalizeSupersession(request)
	if err != nil {
		return c, domain.Fail("policy_unavailable", "supersession receipt is unavailable")
	}
	raw, _ := json.Marshal(normalized)
	sum := sha256.Sum256(raw)
	if string(raw) != c.Request || hex.EncodeToString(sum[:]) != c.Fingerprint || request.CommandID != r.CommandID || request.OldID != r.OldID || request.NewID != r.NewID || request.OldRevision+1 != r.OldRevision || request.NewRevision+1 != r.NewRevision {
		return c, domain.Fail("policy_unavailable", "supersession receipt binding is unavailable")
	}
	seen := map[string]bool{}
	for _, id := range []string{r.RelationID, r.CorrelationID, c.OldEvent, c.NewEvent, c.EdgeEvent} {
		if domain.ValidateID(id) != nil || seen[id] || id == r.OldID || id == r.NewID {
			return c, domain.Fail("policy_unavailable", "supersession identity binding is unavailable")
		}
		seen[id] = true
	}
	if !scopepolicy.Text(c.Principal) || c.Sequence < 1 {
		return c, domain.Fail("policy_unavailable", "supersession command binding is unavailable")
	}
	r.Version = domain.SupersessionVersion
	return c, nil
}

func supersessionFault(stage string) error {
	if supersessionCommitSeam != nil {
		return supersessionCommitSeam(stage)
	}
	return nil
}

func supersessionPermission(d scopepolicy.Decision, ids ...string) bool {
	for _, id := range ids {
		p, ok := d.Permissions[id]
		if !ok || len(p.Witnesses) == 0 || p.ProvenanceState != "available" {
			return false
		}
	}
	return true
}

func supersessionAtom(ctx context.Context, tx *sql.Tx, id string) (domain.Atom, error) {
	return supersessionAtomPrepared(ctx, tx, nil, id)
}

func supersessionAtomPrepared(ctx context.Context, tx *sql.Tx, p *compositionPreparation, id string) (atom domain.Atom, retErr error) {
	defer func() {
		if err := p.checkUnarmed(); err != nil {
			atom = domain.Atom{}
			retErr = err
		}
	}()
	var err error
	atom, err = scanAtom(compositionQueryRow(ctx, tx, p, "SELECT "+atomColumns+" FROM atoms a JOIN scopes sc ON sc.scope_key=a.scope_key WHERE a.id=? AND a.authorization_model='scope-policy-v1'", id))
	if errors.Is(err, sql.ErrNoRows) {
		return atom, domain.Fail("not_found", "supersession participant is unavailable")
	}
	if err != nil {
		return atom, err
	}
	atom.Tags, err = membershipStringsPrepared(ctx, tx, p, "SELECT tag FROM atom_tags WHERE atom_id=? ORDER BY tag", id)
	if err == nil {
		atom.Value, err = readValueProfilePrepared(ctx, tx, p, id)
	}
	return atom, err
}

func (s *Store) Supersede(ctx context.Context, principal string, selector *scopepolicy.Selector, request domain.SupersessionCommand, admit scopepolicy.Admission) (domain.SupersessionReceipt, error) {
	return s.supersede(ctx, principal, selector, request, admit, false)
}

func (s *Store) supersede(ctx context.Context, principal string, selector *scopepolicy.Selector, request domain.SupersessionCommand, admit scopepolicy.Admission, capture bool) (domain.SupersessionReceipt, error) {
	return s.supersedeMemory(ctx, principal, selector, request, admit, capture, nil)
}
func (s *Store) supersedeMemory(ctx context.Context, principal string, selector *scopepolicy.Selector, request domain.SupersessionCommand, admit scopepolicy.Admission, capture bool, hooks *memoryTransactionHooks) (domain.SupersessionReceipt, error) {
	return s.supersedeWithSolo(ctx, principal, selector, request, admit, capture, hooks, nil)
}

func (s *Store) supersedeWithSolo(ctx context.Context, principal string, selector *scopepolicy.Selector, request domain.SupersessionCommand, admit scopepolicy.Admission, capture bool, hooks *memoryTransactionHooks, solo *supersessionSoloHooks) (_ domain.SupersessionReceipt, retErr error) {
	defer func() { s.recordAuthorizationDenial(retErr) }()
	var zero domain.SupersessionReceipt
	request, err := domain.NormalizeSupersession(request)
	if err != nil {
		return zero, err
	}
	if !scopepolicy.Text(principal) || admit == nil {
		return zero, domain.Invalid("supersession requires trusted principal and admission")
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	s.authority.Lock()
	defer s.authority.Unlock()
	transaction, err := s.beginLeaseTransaction(ctx)
	if err != nil {
		return zero, err
	}
	defer transaction.close()
	defer func() {
		// Work-context cancellation from source expiry must keep its policy
		// classification; an unarmed authorization denial stays unchanged.
		if transaction.ctx != nil {
			retErr = transaction.contextError(retErr)
		}
	}()
	return s.supersedeTransaction(ctx, transaction, principal, selector, request, admit, capture, hooks, solo, true)
}

// supersedeTransaction retains the caller's physical commit lease. A borrowed
// transaction is never committed or closed by the canonical writer.
func (s *Store) supersedeTransaction(ctx context.Context, transaction *leaseTransaction, principal string, selector *scopepolicy.Selector, request domain.SupersessionCommand, admit scopepolicy.Admission, capture bool, hooks *memoryTransactionHooks, solo *supersessionSoloHooks, commit bool) (domain.SupersessionReceipt, error) {
	var zero domain.SupersessionReceipt
	request, err := domain.NormalizeSupersession(request)
	if err != nil {
		return zero, err
	}
	if transaction == nil || transaction.store != s || transaction.closed || !scopepolicy.Text(principal) || admit == nil {
		return zero, domain.Invalid("supersession requires trusted transaction and admission")
	}
	rawRequest, _ := json.Marshal(request)
	sum := sha256.Sum256(rawRequest)
	fingerprint := hex.EncodeToString(sum[:])
	tx := transaction.tx
	if hooks != nil {
		if err = hooks.prepare(ctx, tx); err != nil {
			return zero, err
		}
	}
	if solo != nil {
		if err = solo.prepare(ctx, tx); err != nil {
			return zero, err
		}
	}
	snapshot, _, err := s.authorizationSnapshot(ctx, tx)
	if err != nil {
		return zero, err
	}
	decision, err := resolveSoloSupersession(snapshot, principal, selector, "relation_write", solo)
	if err != nil {
		return zero, err
	}
	readDecision, err := resolveSoloSupersession(snapshot, principal, selector, "get", solo)
	if err != nil {
		return zero, err
	}
	decisions := []scopepolicy.Decision{decision, readDecision}
	// Endpoint authority precedes receipt lookup and revision/existence errors.
	if !supersessionPermission(decision, request.OldID, request.NewID) || !supersessionPermission(readDecision, request.OldID, request.NewID) {
		return zero, domain.Fail("not_found", "supersession participant is unavailable")
	}
	// Bind all subsequent SQL work to the original issued authority, before
	// metadata traversal or any complete head/request hydration can wait.
	issuedExpiry := supersessionExpiry(decisions)
	if solo != nil && solo.lease.Before(issuedExpiry) {
		issuedExpiry = solo.lease
	}
	if transaction.ctx == nil {
		ctx, err = transaction.arm(issuedExpiry)
	} else {
		expires := issuedExpiry
		if expires.Before(transaction.expires) {
			transaction.expires = expires
		}
		ctx = transaction.ctx
		err = transaction.check()
	}
	if err != nil {
		return zero, err
	}
	// An earlier caller Deadline may have a lagging Err timer. A timer at the
	// exact effective deadline also bounds SQL work inside a protected query.
	if deadline, ok := ctx.Deadline(); ok {
		var cancelProtected context.CancelFunc
		ctx, cancelProtected = context.WithDeadline(ctx, deadline)
		defer cancelProtected()
	}
	stored, err := readSupersessionMetadata(tx.QueryRowContext(ctx, "SELECT "+supersessionMetadataColumns+" FROM supersession_commands WHERE principal=? AND command_id=?", principal, request.CommandID))
	if err == nil {
		r := stored.Receipt
		if !supersessionPermission(decision, r.RelationID, r.OldID, r.NewID) || !supersessionPermission(readDecision, r.RelationID, r.OldID, r.NewID) {
			return zero, domain.Fail("not_found", "supersession receipt is unavailable")
		}
		_, managed, metadataErr := compositionVerifySupersessionMetadata(ctx, tx, compositionSupersessionKey{principal: principal, commandID: request.CommandID})
		if currentErr := s.supersessionWorkCurrent(ctx, tx, decisions, transaction); currentErr != nil {
			return zero, currentErr
		}
		if metadataErr != nil {
			return zero, metadataErr
		}
		if managed {
			return zero, domain.Fail("policy_unavailable", "composition supersession requires its joint command")
		}
		if err = verifySupersession(ctx, tx, snapshot, stored); err != nil {
			return zero, err
		}
		if err = s.supersessionWorkCurrent(ctx, tx, decisions, transaction); err != nil {
			return zero, err
		}
		stored, err = readSupersession(tx.QueryRowContext(ctx, "SELECT "+supersessionColumns+" FROM supersession_commands WHERE principal=? AND command_id=?", principal, request.CommandID))
		if err != nil || stored.Receipt != r {
			return zero, domain.Fail("policy_unavailable", "supersession request binding is unavailable")
		}
		if stored.Fingerprint != fingerprint {
			return zero, domain.Fail("conflict", "command identity has different input")
		}
		var historyVersion sql.NullInt64
		if err = tx.QueryRowContext(ctx, `SELECT history_record_version FROM supersession_commands WHERE principal=? AND command_id=?`, principal, request.CommandID).Scan(&historyVersion); err != nil {
			return zero, err
		}
		if historyVersion.Valid && historyVersion.Int64 != 1 {
			return zero, supersessionCaptureUnavailable()
		}
		if capture || historyVersion.Valid {
			if err = verifySupersessionCapture(ctx, tx, stored); err != nil {
				return zero, err
			}
		}
		if solo != nil {
			if err = solo.replay(ctx, tx, r); err != nil {
				return zero, err
			}
		}
		if err = admitAuthorization(ctx, admit, struct {
			Principal string                     `json:"principal"`
			Request   domain.SupersessionCommand `json:"request"`
			Receipt   domain.SupersessionReceipt `json:"receipt"`
		}{principal, request, r}); err != nil {
			return zero, err
		}
		if err = s.supersessionCurrent(ctx, tx, decisions); err != nil {
			return zero, err
		}
		if hooks != nil {
			if err = hooks.finalize(ctx, tx); err != nil {
				return zero, err
			}
		}
		if !commit {
			if err = transaction.check(); err != nil {
				return zero, err
			}
			r.Duplicate = true
			return r, nil
		}
		if err = transaction.commit(); err != nil {
			return zero, err
		}
		if err = transaction.close(); err != nil {
			return zero, err
		}
		if err = s.supersessionCurrent(transaction.parent, s.db, decisions); err != nil {
			return zero, err
		}
		if err = transaction.check(); err != nil {
			return zero, err
		}
		r.Duplicate = true
		return r, nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return zero, err
	}
	// A lost child must not turn a retained joint command into fresh work.
	// Requested endpoint authority has already been resolved above.
	_, managed, metadataErr := compositionVerifySupersessionMetadata(ctx, tx, compositionSupersessionKey{principal: principal, commandID: request.CommandID})
	if currentErr := s.supersessionWorkCurrent(ctx, tx, decisions, transaction); currentErr != nil {
		return zero, currentErr
	}
	if metadataErr != nil {
		return zero, metadataErr
	}
	if managed {
		return zero, domain.Fail("policy_unavailable", "composition supersession requires its joint command")
	}
	if err = decision.InitialMemberships(request.Memberships); err != nil {
		return zero, err
	}
	var count int
	if err = tx.QueryRowContext(ctx, "SELECT count(*) FROM (SELECT 1 FROM supersession_commands LIMIT ?)", supersessionMaxCommands).Scan(&count); err != nil {
		return zero, err
	}
	if count >= supersessionMaxCommands {
		return zero, domain.Fail("not_available", "supersession receipt quota reached")
	}
	if err = s.supersessionGraph(ctx, tx, snapshot, readDecision, request.OldID, request.NewID); err != nil {
		return zero, err
	}
	var outgoing int
	if err = tx.QueryRowContext(ctx, "SELECT count(*) FROM supersession_commands WHERE old_id=?", request.OldID).Scan(&outgoing); err != nil {
		return zero, err
	}
	if outgoing != 0 {
		return zero, domain.Fail("conflict", "participant already has a replacement")
	}
	if err = s.supersessionWorkCurrent(ctx, tx, decisions, transaction); err != nil {
		return zero, err
	}
	old, err := supersessionAtom(ctx, tx, request.OldID)
	if err != nil {
		return zero, err
	}
	if err = s.supersessionWorkCurrent(ctx, tx, decisions, transaction); err != nil {
		return zero, err
	}
	new, err := supersessionAtom(ctx, tx, request.NewID)
	if err != nil {
		return zero, err
	}
	if old.Revision != request.OldRevision || new.Revision != request.NewRevision || old.Status != "active" || new.Status != "active" {
		return zero, domain.Fail("conflict", "participant revision or active state changed")
	}
	now := time.Now().UTC().Truncate(time.Microsecond)
	if supersessionClockSeam != nil {
		now = supersessionClockSeam().UTC().Truncate(time.Microsecond)
	}
	if now.Before(old.UpdatedAt) || now.Before(new.UpdatedAt) || now.Year() < 1 || now.Year() > 9999 {
		return zero, domain.Fail("conflict", "server time precedes participant state")
	}
	beforeOld, beforeNew := old, new
	prepared, err := prepareSupersession(principal, request, snapshot, old, new, now)
	if err != nil {
		return zero, err
	}
	old, new = prepared.old, prepared.new
	edge, post := prepared.edge, prepared.post
	correlation, oldEvent, newEvent, edgeEvent := prepared.correlation, prepared.oldEvent, prepared.newEvent, prepared.edgeEvent
	resultDecision, err := resolveSoloSupersession(post, principal, selector, "relation_write", solo)
	if err != nil || !supersessionPermission(resultDecision, edge.ID, old.ID, new.ID) {
		return zero, domain.Fail("policy_rejected", "resulting supersession is unavailable")
	}
	resultRead, err := resolveSoloSupersession(post, principal, selector, "get", solo)
	if err != nil || !supersessionPermission(resultRead, edge.ID, old.ID, new.ID) {
		return zero, domain.Fail("policy_rejected", "resulting supersession is unavailable")
	}
	decisions = append(decisions, resultDecision, resultRead)
	// The original context remains armed; a shorter complete post-decision
	// clips work and physical admission without extending any issued lease.
	expires := supersessionExpiry(decisions)
	if expires.Before(transaction.expires) {
		transaction.expires = expires
		var cancelPost context.CancelFunc
		ctx, cancelPost = context.WithDeadline(ctx, expires)
		defer cancelPost()
	}
	if err = s.supersessionWorkCurrent(ctx, tx, decisions, transaction); err != nil {
		return zero, err
	}
	r := domain.SupersessionReceipt{Version: domain.SupersessionVersion, CommandID: request.CommandID, CorrelationID: correlation, RelationID: edge.ID, OldID: old.ID, OldRevision: old.Revision, NewID: new.ID, NewRevision: new.Revision}
	var sequence int64
	if err = tx.QueryRowContext(ctx, "SELECT coalesce(max(change_sequence),0)+1 FROM supersession_commands").Scan(&sequence); err != nil {
		return zero, err
	}
	if solo != nil {
		if err = solo.prepared(ctx, tx, snapshot, prepared); err != nil {
			return zero, err
		}
	}
	if err = admitSupersessionResult(ctx, admit, principal, request, fingerprint, r, prepared, sequence); err != nil {
		return zero, err
	}
	historyCapture, err := buildSupersessionCaptureLimit(ctx, tx, nil, principal, r, sequence, snapshot, post, beforeOld, beforeNew, old, new, edge, oldEvent, newEvent, edgeEvent, !capture)
	if err != nil {
		return zero, err
	}
	if capture {
		if err = admitAuthorization(ctx, admit, historyCapture); err != nil {
			return zero, err
		}
	} else {
		historyCapture.normalized = true
		historyCapture.RequestFingerprint = fingerprint
		if err = admitSupersessionCaptureRecords(ctx, admit, historyCapture); err != nil {
			return zero, err
		}
	}
	if err = s.supersessionCurrent(ctx, tx, decisions); err != nil {
		return zero, err
	}
	if err = supersessionFault("before_commit"); err != nil {
		return zero, err
	}
	if err = persistSupersessionResult(ctx, tx, principal, request, fingerprint, rawRequest, r, prepared, sequence, historyCapture); err != nil {
		return zero, err
	}
	if solo != nil {
		if err = solo.mutated(ctx, tx); err != nil {
			return zero, err
		}
	}
	if hooks != nil && hooks.mutated != nil {
		if err = hooks.mutated(ctx, tx); err != nil {
			return zero, err
		}
	}
	var capturedEpoch int64
	if err = tx.QueryRowContext(ctx, "SELECT epoch FROM policy_state WHERE singleton=1").Scan(&capturedEpoch); err != nil {
		return zero, err
	}
	for _, event := range []string{oldEvent, newEvent, edgeEvent} {
		if err = s.captureSoloEventAuthority(ctx, tx, event, func(candidate any) error {
			return admitAuthorization(ctx, admit, candidate)
		}); err != nil {
			return zero, err
		}
	}
	// Only this command can advance the epoch while authority is held. Existing
	// head, guard and membership triggers advance it more than once; retain the
	// original issued decision/expiry and bind its fence to that resulting epoch.
	var epoch int64
	if err = tx.QueryRowContext(ctx, "SELECT epoch FROM policy_state WHERE singleton=1").Scan(&epoch); err != nil {
		return zero, err
	}
	if epoch != capturedEpoch {
		return zero, domain.Fail("policy_rejected", "authorization changed; resolve again")
	}
	for i := range decisions {
		decisions[i].Epoch = epoch
	}
	if err = s.supersessionCurrent(ctx, tx, decisions); err != nil {
		return zero, err
	}
	if hooks != nil {
		if err = hooks.finalize(ctx, tx); err != nil {
			return zero, err
		}
	}
	if solo != nil {
		if err = solo.finalize(ctx, tx, r); err != nil {
			return zero, err
		}
	}
	if !commit {
		if err = transaction.check(); err != nil {
			return zero, err
		}
		return r, nil
	}

	if err = transaction.commit(); err != nil {
		return zero, err
	}
	if err = supersessionFault("after_commit"); err != nil {
		return zero, err
	}
	if err = transaction.close(); err != nil {
		return zero, err
	}
	if err = s.supersessionCurrent(transaction.parent, s.db, decisions); err != nil {
		return zero, err
	}
	if err = transaction.check(); err != nil {
		return zero, err
	}
	return r, nil
}

func supersessionExpiry(decisions []scopepolicy.Decision) time.Time {
	expires := decisions[0].ExpiresAt
	for _, d := range decisions[1:] {
		if d.ExpiresAt.Before(expires) {
			expires = d.ExpiresAt
		}
	}
	return expires
}

func (s *Store) supersessionCurrent(ctx context.Context, q epochQuerier, decisions []scopepolicy.Decision) error {
	for _, d := range decisions {
		if err := (&authorizedAccess{store: s, decision: d}).currentUsing(ctx, q); err != nil {
			return err
		}
	}
	return nil
}

func supersessionContextCurrent(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if deadline, ok := ctx.Deadline(); ok && !time.Now().Before(deadline) {
		return context.DeadlineExceeded
	}
	return nil
}

func (s *Store) supersessionWorkCurrent(ctx context.Context, q epochQuerier, decisions []scopepolicy.Decision, transaction *leaseTransaction) error {
	if err := transaction.check(); err != nil {
		return err
	}
	if err := supersessionContextCurrent(ctx); err != nil {
		return err
	}
	if err := s.supersessionCurrent(ctx, q, decisions); err != nil {
		return err
	}
	return transaction.check()
}

// supersessionPrepared contains only prospective values. Preparing it performs
// no SQL, admission, lease arming or transaction commit.
type supersessionPrepared struct {
	old, new, edge                             domain.Atom
	guard                                      scopepolicy.Guard
	post                                       scopepolicy.Snapshot
	memberships                                []membershipCandidate
	correlation, oldEvent, newEvent, edgeEvent string
}

func prepareSupersession(principal string, request domain.SupersessionCommand, snapshot scopepolicy.Snapshot, old, new domain.Atom, now time.Time) (supersessionPrepared, error) {
	var err error
	old.Revision++
	new.Revision++
	old.Status = "superseded"
	old.UpdatedAt, new.UpdatedAt = now, now
	ids := make([]string, 5)
	for i := range ids {
		ids[i], err = newIntakeID()
		if err != nil {
			return supersessionPrepared{}, err
		}
	}
	edgeID, correlation, oldEvent, newEvent, edgeEvent := ids[0], ids[1], ids[2], ids[3], ids[4]
	// Provenance author is the frozen source-category enum, not a principal ID.
	// Trusted actor attribution stays in the value profile and command record.
	w, err := domain.NormalizeWrite(domain.WriteRequest{Scope: domain.Scope{Mode: "global"}, Content: request.Reason, MemoryClass: "semantic", Kind: "relationship", Provenance: domain.Provenance{Author: "unknown", SourceAct: "assertion", Reference: request.Evidence}})
	if err != nil {
		return supersessionPrepared{}, err
	}
	edge := domain.Atom{ID: edgeID, Scope: w.Scope, Content: w.Content, MemoryClass: w.MemoryClass, Kind: w.Kind, Tags: w.Tags, Importance: *w.Importance, Provenance: w.Provenance, Value: domain.NewValueProfile(w.Value, "core_default", "authenticated_caller", principal, request.Evidence), CreatedAt: now, UpdatedAt: now, Status: "active", Revision: 1}
	guard := scopepolicy.Guard{EvidenceState: "available", RelationType: "supersedes", Endpoints: []string{old.ID, new.ID}}
	post := snapshot
	post.Objects = maps.Clone(snapshot.Objects)
	for _, atom := range []domain.Atom{old, new} {
		object := post.Objects[atom.ID]
		object.Revision = atom.Revision
		post.Objects[atom.ID] = object
	}
	if _, err = post.ResolveDependencies(nil, guard.Endpoints); err != nil {
		return supersessionPrepared{}, domain.Fail("policy_rejected", "resulting participant dependencies are unavailable")
	}
	object := scopepolicy.Object{ID: edge.ID, Revision: 1, Guard: guard}
	memberships := make([]membershipCandidate, 0, len(request.Memberships))
	for _, scope := range request.Memberships {
		object.Memberships = append(object.Memberships, scopepolicy.Membership{Scope: scope, Revision: 1})
		memberships = append(memberships, membershipCandidate{edge.ID, scope, true, 1, principal, request.Reason, scopepolicy.Version, now.UnixMicro(), "insert"})
	}
	post.Objects[edge.ID] = object
	return supersessionPrepared{old: old, new: new, edge: edge, guard: guard, post: post,
		memberships: memberships, correlation: correlation, oldEvent: oldEvent,
		newEvent: newEvent, edgeEvent: edgeEvent}, nil
}

// admitSupersessionResult preserves the three complete ordinary-v1 envelopes.
func admitSupersessionResult(ctx context.Context, admit scopepolicy.Admission, principal string, request domain.SupersessionCommand, fingerprint string, r domain.SupersessionReceipt, prepared supersessionPrepared, sequence int64) error {
	old, new, edge := prepared.old, prepared.new, prepared.edge
	oldEvent, newEvent, edgeEvent := prepared.oldEvent, prepared.newEvent, prepared.edgeEvent
	guard, memberships := prepared.guard, prepared.memberships
	var err error
	for _, participant := range []struct {
		Atom    domain.Atom `json:"atom"`
		EventID string      `json:"event_id"`
		OtherID string      `json:"other_atom_id"`
		Kind    string      `json:"event_kind"`
		Role    string      `json:"role"`
	}{{old, oldEvent, new.ID, "superseded", "old"}, {new, newEvent, old.ID, "updated", "new"}} {
		if err = admitAuthorization(ctx, admit, struct {
			Participant    any                        `json:"participant"`
			Actor          string                     `json:"actor"`
			CommandID      string                     `json:"command_id"`
			Receipt        domain.SupersessionReceipt `json:"receipt"`
			EventKind      string                     `json:"event_kind"`
			PayloadVersion int                        `json:"payload_version"`
		}{participant, principal, request.CommandID, r, participant.Kind, 1}); err != nil {
			return err
		}
	}
	if err = admitAuthorization(ctx, admit, struct {
		Atom           domain.Atom                `json:"atom"`
		Guard          scopepolicy.Guard          `json:"guard"`
		Memberships    []membershipCandidate      `json:"memberships"`
		Principal      string                     `json:"principal"`
		Request        domain.SupersessionCommand `json:"request"`
		Fingerprint    string                     `json:"fingerprint"`
		Receipt        domain.SupersessionReceipt `json:"receipt"`
		EventID        string                     `json:"event_id"`
		EventKind      string                     `json:"event_kind"`
		PayloadVersion int                        `json:"payload_version"`
		PolicyVersion  string                     `json:"policy_version"`
		GuardRevision  int                        `json:"guard_revision"`
		ChangeSequence int64                      `json:"change_sequence"`
	}{edge, guard, memberships, principal, request, fingerprint, r, edgeEvent, "created", 1, scopepolicy.Version, 1, sequence}); err != nil {
		return err
	}
	return nil
}

// persistSupersessionResult writes an already authorized/admitted preparation
// using the caller's transaction. It neither arms nor commits that transaction.
func persistSupersessionResult(ctx context.Context, tx *sql.Tx, principal string, request domain.SupersessionCommand, fingerprint string, rawRequest []byte, r domain.SupersessionReceipt, prepared supersessionPrepared, sequence int64, historyCapture *supersessionCapture) error {
	return persistSupersessionResultMarked(ctx, tx, principal, request, fingerprint, rawRequest, r, prepared, sequence, historyCapture, nil)
}

// A marked child must be born in the joint caller's already admitted, armed
// transaction. This private seam does not supply the caller's SQL fences.
func persistSupersessionResultMarked(ctx context.Context, tx *sql.Tx, principal string, request domain.SupersessionCommand, fingerprint string, rawRequest []byte, r domain.SupersessionReceipt, prepared supersessionPrepared, sequence int64, historyCapture *supersessionCapture, compositionBinding *string) error {
	return persistSupersessionResultArmed(ctx, tx, principal, request, fingerprint, rawRequest, r, prepared, sequence, historyCapture, compositionBinding, nil)
}

func persistSupersessionResultArmed(ctx context.Context, tx *sql.Tx, principal string, request domain.SupersessionCommand, fingerprint string, rawRequest []byte, r domain.SupersessionReceipt, prepared supersessionPrepared, sequence int64, historyCapture *supersessionCapture, compositionBinding *string, owner *compositionPersistence) error {
	bindingID := ""
	if compositionBinding != nil {
		bindingID = *compositionBinding
		if err := domain.ValidateID(bindingID); err != nil {
			return err
		}
	}
	old, new, edge := prepared.old, prepared.new, prepared.edge
	guard := prepared.guard
	correlation, oldEvent, newEvent, edgeEvent := prepared.correlation, prepared.oldEvent, prepared.newEvent, prepared.edgeEvent
	now := old.UpdatedAt
	var err error
	for i, atom := range []domain.Atom{old, new} {
		changed, e := compositionExec(ctx, tx, owner, 1, true, "UPDATE atoms SET revision=?,updated_at=?,status=? WHERE id=? AND revision=? AND status='active' AND authorization_model='scope-policy-v1'", atom.Revision, now.UnixMicro(), atom.Status, atom.ID, atom.Revision-1)
		if e != nil {
			return e
		}
		n, e := changed.RowsAffected()
		if e != nil || n != 1 {
			return domain.Fail("conflict", "participant revision changed")
		}
		stage := "after_old"
		if i == 1 {
			stage = "after_new"
		}
		if err = supersessionFault(stage); err != nil {
			return err
		}
	}
	provenance, _ := json.Marshal(edge.Provenance)
	rawGuard, _ := json.Marshal(guard)
	if _, err = compositionExec(ctx, tx, owner, 0, false, "INSERT INTO scopes(scope_key,mode,project_id) VALUES('global','global','') ON CONFLICT(scope_key) DO NOTHING"); err != nil {
		return err
	}
	if _, err = compositionExec(ctx, tx, owner, 0, false, `INSERT INTO atoms(id,scope_key,session_id,memory_class,kind,content,created_at,updated_at,confidence,importance,provenance,status,revision,authorization_model) VALUES(?,'global','',?,?,?, ?,?,NULL,?,?,'active',1,'scope-policy-v1')`, edge.ID, edge.MemoryClass, edge.Kind, edge.Content, now.UnixMicro(), now.UnixMicro(), edge.Importance, string(provenance)); err != nil {
		return err
	}
	if err = insertValueProfileArmed(ctx, tx, edge, owner); err != nil {
		return err
	}
	if _, err = compositionExec(ctx, tx, owner, 1, true, "INSERT INTO object_guards(atom_id,revision,guard) VALUES(?,1,?)", edge.ID, string(rawGuard)); err != nil {
		return err
	}
	for _, scope := range request.Memberships {
		if _, err = compositionExec(ctx, tx, owner, 1, true, `INSERT INTO atom_memberships(atom_id,scope_id,active,revision,actor,reason,policy_version,changed_at) VALUES(?,?,1,1,?,?,?,?)`, edge.ID, scope, principal, request.Reason, scopepolicy.Version, now.UnixMicro()); err != nil {
			return err
		}
	}
	for i, atom := range []domain.Atom{old, new, edge} {
		kind, event := "superseded", oldEvent
		if i == 1 {
			event = newEvent
			kind = "updated"
		} else if i == 2 {
			kind, event = "created", edgeEvent
		}
		payload, _ := json.Marshal(atom)
		if _, err = compositionExec(ctx, tx, owner, 0, false, `INSERT INTO events(id,command_id,scope_key,atom_id,atom_revision,kind,occurred_at,payload_version,payload) VALUES(?,?,?,?,?,?,?,1,?)`, event, correlation, atom.Scope.Key(), atom.ID, atom.Revision, kind, now.UnixMicro(), string(payload)); err != nil {
			return err
		}
	}
	if compositionBinding == nil {
		var historyVersion any
		if historyCapture != nil && historyCapture.normalized {
			historyVersion = 1
		}
		if _, err = compositionExec(ctx, tx, owner, 0, false, `INSERT INTO supersession_commands(`+supersessionColumns+`,policy_version,history_record_version) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`, principal, request.CommandID, fingerprint, string(rawRequest), edge.ID, correlation, old.ID, old.Revision, new.ID, new.Revision, oldEvent, newEvent, edgeEvent, now.UnixMicro(), sequence, scopepolicy.Version, historyVersion); err != nil {
			return err
		}
	} else {
		if _, err = compositionExec(ctx, tx, owner, 0, false, `INSERT INTO supersession_commands(`+supersessionColumns+`,policy_version,composition_binding_id) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`, principal, request.CommandID, fingerprint, string(rawRequest), edge.ID, correlation, old.ID, old.Revision, new.ID, new.Revision, oldEvent, newEvent, edgeEvent, now.UnixMicro(), sequence, scopepolicy.Version, bindingID); err != nil {
			return err
		}
	}
	for _, binding := range []struct{ event, atom, other, role string }{{oldEvent, old.ID, new.ID, "old"}, {newEvent, new.ID, old.ID, "new"}} {
		if _, err = compositionExec(ctx, tx, owner, 0, false, "INSERT INTO supersession_participant_events(event_id,principal,command_id,atom_id,other_atom_id,relation_id,role) VALUES(?,?,?,?,?,?,?)", binding.event, principal, request.CommandID, binding.atom, binding.other, edge.ID, binding.role); err != nil {
			return err
		}
	}
	if historyCapture != nil {
		if err = insertSupersessionCaptureArmed(ctx, tx, historyCapture, owner); err != nil {
			return err
		}
	}
	return nil
}
