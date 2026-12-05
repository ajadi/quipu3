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

var contradictionMaxCommands = 10000
var contradictionClockSeam func() time.Time
var contradictionCommitSeam func(string) error

type contradictionCommand struct {
	Principal, Fingerprint, Request  string
	Receipt                          domain.ContradictionReceipt
	LeftEvent, RightEvent, EdgeEvent string
	Recorded                         int64
}

const contradictionColumns = `principal,command_id,fingerprint,request,relation_id,correlation_id,left_id,left_revision,right_id,right_revision,left_event,right_event,relation_event,recorded_at`

func readContradiction(row scanner) (contradictionCommand, error) {
	var c contradictionCommand
	r := &c.Receipt
	err := row.Scan(&c.Principal, &r.CommandID, &c.Fingerprint, &c.Request, &r.RelationID, &r.CorrelationID, &r.LeftID, &r.LeftRevision, &r.RightID, &r.RightRevision, &c.LeftEvent, &c.RightEvent, &c.EdgeEvent, &c.Recorded)
	if err != nil {
		return c, err
	}
	var request domain.ContradictionCommand
	if json.Unmarshal([]byte(c.Request), &request) != nil {
		return c, domain.Fail("policy_unavailable", "contradiction receipt is unavailable")
	}
	normalized, err := domain.NormalizeContradiction(request)
	if err != nil {
		return c, domain.Fail("policy_unavailable", "contradiction receipt is unavailable")
	}
	raw, _ := json.Marshal(normalized)
	sum := sha256.Sum256(raw)
	if string(raw) != c.Request || hex.EncodeToString(sum[:]) != c.Fingerprint || request.CommandID != r.CommandID || request.LeftID != r.LeftID || request.RightID != r.RightID || request.LeftRevision+1 != r.LeftRevision || request.RightRevision+1 != r.RightRevision {
		return c, domain.Fail("policy_unavailable", "contradiction receipt binding is unavailable")
	}
	return c, nil
}

func contradictionFault(stage string) error {
	if contradictionCommitSeam != nil {
		return contradictionCommitSeam(stage)
	}
	return nil
}

func contradictionPermission(d scopepolicy.Decision, ids ...string) bool {
	for _, id := range ids {
		p, ok := d.Permissions[id]
		if !ok || len(p.Witnesses) == 0 || p.ProvenanceState != "available" {
			return false
		}
	}
	return true
}

func contradictionAtom(ctx context.Context, tx *sql.Tx, id string) (domain.Atom, error) {
	atom, err := scanAtom(tx.QueryRowContext(ctx, "SELECT "+atomColumns+" FROM atoms a JOIN scopes sc ON sc.scope_key=a.scope_key WHERE a.id=? AND a.authorization_model='scope-policy-v1'", id))
	if errors.Is(err, sql.ErrNoRows) {
		return atom, domain.Fail("not_found", "contradiction participant is unavailable")
	}
	if err != nil {
		return atom, err
	}
	atom.Tags, err = membershipStrings(ctx, tx, "SELECT tag FROM atom_tags WHERE atom_id=? ORDER BY tag", id)
	if err == nil {
		atom.Value, err = readValueProfile(ctx, tx, id)
	}
	return atom, err
}

func (s *Store) Contradict(ctx context.Context, principal string, selector *scopepolicy.Selector, request domain.ContradictionCommand, admit scopepolicy.Admission) (domain.ContradictionReceipt, error) {
	return s.contradictMemory(ctx, principal, selector, request, admit, nil)
}
func (s *Store) contradictMemory(ctx context.Context, principal string, selector *scopepolicy.Selector, request domain.ContradictionCommand, admit scopepolicy.Admission, hooks *memoryTransactionHooks) (_ domain.ContradictionReceipt, retErr error) {
	defer func() { s.recordAuthorizationDenial(retErr) }()
	var zero domain.ContradictionReceipt
	request, err := domain.NormalizeContradiction(request)
	if err != nil {
		return zero, err
	}
	if !scopepolicy.Text(principal) || admit == nil {
		return zero, domain.Invalid("contradiction requires trusted principal and admission")
	}
	rawRequest, _ := json.Marshal(request)
	sum := sha256.Sum256(rawRequest)
	fingerprint := hex.EncodeToString(sum[:])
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
	tx := transaction.tx
	if hooks != nil {
		if err = hooks.prepare(ctx, tx); err != nil {
			return zero, err
		}
	}
	snapshot, _, err := s.authorizationSnapshot(ctx, tx)
	if err != nil {
		return zero, err
	}
	decision, err := snapshot.Resolve(principal, selector, "relation_write", time.Now().UTC())
	if err != nil {
		return zero, err
	}
	// Endpoint authority precedes receipt lookup and revision/existence errors.
	if !contradictionPermission(decision, request.LeftID, request.RightID) {
		return zero, domain.Fail("not_found", "contradiction participant is unavailable")
	}
	stored, err := readContradiction(tx.QueryRowContext(ctx, "SELECT "+contradictionColumns+" FROM contradiction_commands WHERE principal=? AND command_id=?", principal, request.CommandID))
	if err == nil {
		r := stored.Receipt
		if !contradictionPermission(decision, r.RelationID, r.LeftID, r.RightID) {
			return zero, domain.Fail("not_found", "contradiction receipt is unavailable")
		}
		if stored.Fingerprint != fingerprint {
			return zero, domain.Fail("conflict", "command identity has different input")
		}
		ctx, err = transaction.arm(decision.ExpiresAt)
		if err != nil {
			return zero, err
		}
		if err = admitAuthorization(ctx, admit, struct {
			Principal string                      `json:"principal"`
			Request   domain.ContradictionCommand `json:"request"`
			Receipt   domain.ContradictionReceipt `json:"receipt"`
		}{principal, request, r}); err != nil {
			return zero, err
		}
		if err = (&authorizedAccess{store: s, decision: decision}).currentUsing(ctx, tx); err != nil {
			return zero, err
		}
		if hooks != nil {
			if err = hooks.finalize(ctx, tx); err != nil {
				return zero, err
			}
		}
		if err = transaction.commit(); err != nil {
			return zero, err
		}
		if err = transaction.close(); err != nil {
			return zero, err
		}
		if err = (&authorizedAccess{store: s, decision: decision}).current(transaction.parent); err != nil {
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
	if err = decision.InitialMemberships(request.Memberships); err != nil {
		return zero, err
	}
	var count int
	if err = tx.QueryRowContext(ctx, "SELECT count(*) FROM (SELECT 1 FROM contradiction_commands LIMIT ?)", contradictionMaxCommands).Scan(&count); err != nil {
		return zero, err
	}
	if count >= contradictionMaxCommands {
		return zero, domain.Fail("not_available", "contradiction receipt quota reached")
	}
	left, err := contradictionAtom(ctx, tx, request.LeftID)
	if err != nil {
		return zero, err
	}
	right, err := contradictionAtom(ctx, tx, request.RightID)
	if err != nil {
		return zero, err
	}
	if left.Revision != request.LeftRevision || right.Revision != request.RightRevision || left.Status != "active" || right.Status != "active" {
		return zero, domain.Fail("conflict", "participant revision or active state changed")
	}
	now := time.Now().UTC().Truncate(time.Microsecond)
	if contradictionClockSeam != nil {
		now = contradictionClockSeam().UTC().Truncate(time.Microsecond)
	}
	if now.Before(left.UpdatedAt) || now.Before(right.UpdatedAt) || now.Year() < 1 || now.Year() > 9999 {
		return zero, domain.Fail("conflict", "server time precedes participant state")
	}
	left.Revision++
	right.Revision++
	left.UpdatedAt, right.UpdatedAt = now, now
	ids := make([]string, 5)
	for i := range ids {
		ids[i], err = newIntakeID()
		if err != nil {
			return zero, err
		}
	}
	edgeID, correlation, leftEvent, rightEvent, edgeEvent := ids[0], ids[1], ids[2], ids[3], ids[4]
	// Provenance author is the frozen source-category enum, not a principal ID.
	// Trusted actor attribution stays in the value profile and command record.
	w, err := domain.NormalizeWrite(domain.WriteRequest{Scope: domain.Scope{Mode: "global"}, Content: request.Reason, MemoryClass: "semantic", Kind: "relationship", Provenance: domain.Provenance{Author: "unknown", SourceAct: "assertion", Reference: request.Evidence}})
	if err != nil {
		return zero, err
	}
	edge := domain.Atom{ID: edgeID, Scope: w.Scope, Content: w.Content, MemoryClass: w.MemoryClass, Kind: w.Kind, Tags: w.Tags, Importance: *w.Importance, Provenance: w.Provenance, Value: domain.NewValueProfile(w.Value, "core_default", "authenticated_caller", principal, request.Evidence), CreatedAt: now, UpdatedAt: now, Status: "active", Revision: 1}
	guard := scopepolicy.Guard{EvidenceState: "available", RelationType: "contradicts", Endpoints: []string{left.ID, right.ID}}
	post := snapshot
	post.Objects = maps.Clone(snapshot.Objects)
	for _, atom := range []domain.Atom{left, right} {
		object := post.Objects[atom.ID]
		object.Revision = atom.Revision
		post.Objects[atom.ID] = object
	}
	if _, err = post.ResolveDependencies(nil, guard.Endpoints); err != nil {
		return zero, domain.Fail("policy_rejected", "resulting participant dependencies are unavailable")
	}
	object := scopepolicy.Object{ID: edge.ID, Revision: 1, Guard: guard}
	memberships := make([]membershipCandidate, 0, len(request.Memberships))
	for _, scope := range request.Memberships {
		object.Memberships = append(object.Memberships, scopepolicy.Membership{Scope: scope, Revision: 1})
		memberships = append(memberships, membershipCandidate{edge.ID, scope, true, 1, principal, request.Reason, scopepolicy.Version, now.UnixMicro(), "insert"})
	}
	post.Objects[edge.ID] = object
	resultDecision, err := post.Resolve(principal, selector, "relation_write", time.Now().UTC())
	if err != nil || !contradictionPermission(resultDecision, edge.ID, left.ID, right.ID) {
		return zero, domain.Fail("policy_rejected", "resulting contradiction is unavailable")
	}
	if resultDecision.ExpiresAt.Before(decision.ExpiresAt) {
		decision.ExpiresAt = resultDecision.ExpiresAt
	}
	ctx, err = transaction.arm(decision.ExpiresAt)
	if err != nil {
		return zero, err
	}
	r := domain.ContradictionReceipt{CommandID: request.CommandID, CorrelationID: correlation, RelationID: edge.ID, LeftID: left.ID, LeftRevision: left.Revision, RightID: right.ID, RightRevision: right.Revision}
	for _, participant := range []struct {
		Atom    domain.Atom `json:"atom"`
		EventID string      `json:"event_id"`
		OtherID string      `json:"other_atom_id"`
	}{{left, leftEvent, right.ID}, {right, rightEvent, left.ID}} {
		if err = admitAuthorization(ctx, admit, struct {
			Participant    any                         `json:"participant"`
			Actor          string                      `json:"actor"`
			Receipt        domain.ContradictionReceipt `json:"receipt"`
			EventKind      string                      `json:"event_kind"`
			PayloadVersion int                         `json:"payload_version"`
		}{participant, principal, r, "contradicted", 1}); err != nil {
			return zero, err
		}
	}
	if err = admitAuthorization(ctx, admit, struct {
		Atom           domain.Atom                 `json:"atom"`
		Guard          scopepolicy.Guard           `json:"guard"`
		Memberships    []membershipCandidate       `json:"memberships"`
		Principal      string                      `json:"principal"`
		Request        domain.ContradictionCommand `json:"request"`
		Fingerprint    string                      `json:"fingerprint"`
		Receipt        domain.ContradictionReceipt `json:"receipt"`
		EventID        string                      `json:"event_id"`
		EventKind      string                      `json:"event_kind"`
		PayloadVersion int                         `json:"payload_version"`
		PolicyVersion  string                      `json:"policy_version"`
		GuardRevision  int                         `json:"guard_revision"`
	}{edge, guard, memberships, principal, request, fingerprint, r, edgeEvent, "created", 1, scopepolicy.Version, 1}); err != nil {
		return zero, err
	}
	if err = (&authorizedAccess{store: s, decision: decision}).currentUsing(ctx, tx); err != nil {
		return zero, err
	}
	if err = contradictionFault("before_commit"); err != nil {
		return zero, err
	}
	for i, atom := range []domain.Atom{left, right} {
		changed, e := tx.ExecContext(ctx, "UPDATE atoms SET revision=?,updated_at=? WHERE id=? AND revision=? AND authorization_model='scope-policy-v1'", atom.Revision, now.UnixMicro(), atom.ID, atom.Revision-1)
		if e != nil {
			return zero, e
		}
		n, e := changed.RowsAffected()
		if e != nil || n != 1 {
			return zero, domain.Fail("conflict", "participant revision changed")
		}
		stage := "after_left"
		if i == 1 {
			stage = "after_right"
		}
		if err = contradictionFault(stage); err != nil {
			return zero, err
		}
	}
	provenance, _ := json.Marshal(edge.Provenance)
	rawGuard, _ := json.Marshal(guard)
	if _, err = tx.ExecContext(ctx, "INSERT INTO scopes(scope_key,mode,project_id) VALUES('global','global','') ON CONFLICT(scope_key) DO NOTHING"); err != nil {
		return zero, err
	}
	if _, err = tx.ExecContext(ctx, `INSERT INTO atoms(id,scope_key,session_id,memory_class,kind,content,created_at,updated_at,confidence,importance,provenance,status,revision,authorization_model) VALUES(?,'global','',?,?,?, ?,?,NULL,?,?,'active',1,'scope-policy-v1')`, edge.ID, edge.MemoryClass, edge.Kind, edge.Content, now.UnixMicro(), now.UnixMicro(), edge.Importance, string(provenance)); err != nil {
		return zero, err
	}
	if err = insertValueProfile(ctx, tx, edge); err != nil {
		return zero, err
	}
	if _, err = tx.ExecContext(ctx, "INSERT INTO object_guards(atom_id,revision,guard) VALUES(?,1,?)", edge.ID, string(rawGuard)); err != nil {
		return zero, err
	}
	for _, scope := range request.Memberships {
		if _, err = tx.ExecContext(ctx, `INSERT INTO atom_memberships(atom_id,scope_id,active,revision,actor,reason,policy_version,changed_at) VALUES(?,?,1,1,?,?,?,?)`, edge.ID, scope, principal, request.Reason, scopepolicy.Version, now.UnixMicro()); err != nil {
			return zero, err
		}
	}
	for i, atom := range []domain.Atom{left, right, edge} {
		kind, event := "contradicted", leftEvent
		if i == 1 {
			event = rightEvent
		} else if i == 2 {
			kind, event = "created", edgeEvent
		}
		payload, _ := json.Marshal(atom)
		if _, err = tx.ExecContext(ctx, `INSERT INTO events(id,command_id,scope_key,atom_id,atom_revision,kind,occurred_at,payload_version,payload) VALUES(?,?,?,?,?,?,?,1,?)`, event, correlation, atom.Scope.Key(), atom.ID, atom.Revision, kind, now.UnixMicro(), string(payload)); err != nil {
			return zero, err
		}
	}
	if _, err = tx.ExecContext(ctx, `INSERT INTO contradiction_commands(`+contradictionColumns+`,policy_version) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`, principal, request.CommandID, fingerprint, string(rawRequest), edge.ID, correlation, left.ID, left.Revision, right.ID, right.Revision, leftEvent, rightEvent, edgeEvent, now.UnixMicro(), scopepolicy.Version); err != nil {
		return zero, err
	}
	for _, binding := range []struct{ event, atom, other string }{{leftEvent, left.ID, right.ID}, {rightEvent, right.ID, left.ID}} {
		if _, err = tx.ExecContext(ctx, "INSERT INTO contradiction_participant_events(event_id,principal,command_id,atom_id,other_atom_id,relation_id) VALUES(?,?,?,?,?,?)", binding.event, principal, request.CommandID, binding.atom, binding.other, edge.ID); err != nil {
			return zero, err
		}
	}
	// Only this command can advance the epoch while authority is held. Existing
	// head, guard and membership triggers advance it more than once; retain the
	// original issued decision/expiry and bind its fence to that resulting epoch.
	if hooks != nil && hooks.mutated != nil {
		if err = hooks.mutated(ctx, tx); err != nil {
			return zero, err
		}
	}
	var capturedEpoch int64
	if err = tx.QueryRowContext(ctx, "SELECT epoch FROM policy_state WHERE singleton=1").Scan(&capturedEpoch); err != nil {
		return zero, err
	}
	for _, event := range []string{leftEvent, rightEvent, edgeEvent} {
		if err = s.captureSoloEventAuthority(ctx, tx, event, func(candidate any) error {
			return admitAuthorization(ctx, admit, candidate)
		}); err != nil {
			return zero, err
		}
	}
	if err = tx.QueryRowContext(ctx, "SELECT epoch FROM policy_state WHERE singleton=1").Scan(&decision.Epoch); err != nil {
		return zero, err
	}
	if decision.Epoch != capturedEpoch {
		return zero, domain.Fail("policy_rejected", "authorization changed; resolve again")
	}
	if err = (&authorizedAccess{store: s, decision: decision}).currentUsing(ctx, tx); err != nil {
		return zero, err
	}
	if hooks != nil {
		if err = hooks.finalize(ctx, tx); err != nil {
			return zero, err
		}
	}
	if err = transaction.commit(); err != nil {
		return zero, err
	}
	if err = contradictionFault("after_commit"); err != nil {
		return zero, err
	}
	if err = transaction.close(); err != nil {
		return zero, err
	}
	if err = (&authorizedAccess{store: s, decision: decision}).current(transaction.parent); err != nil {
		return zero, err
	}
	if err = transaction.check(); err != nil {
		return zero, err
	}
	return r, nil
}
