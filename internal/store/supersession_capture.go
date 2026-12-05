package store

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"reflect"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/ajadi/quipu3/internal/domain"
	"github.com/ajadi/quipu3/internal/scopepolicy"
)

type supersessionBeforeFields struct {
	Revision  int64     `json:"revision"`
	Status    string    `json:"status"`
	UpdatedAt time.Time `json:"updated_at"`
}

type supersessionParticipantCapture struct {
	Role             string                   `json:"role"`
	AtomID           string                   `json:"atom_id"`
	EventID          string                   `json:"event_id"`
	ResultSHA256     string                   `json:"result_sha256"`
	ProjectionSHA256 string                   `json:"projection_sha256"`
	BeforeSHA256     string                   `json:"before_sha256"`
	Before           supersessionBeforeFields `json:"before"`
}

type supersessionDisclosureCapture struct {
	ID            string                   `json:"id"`
	Revision      int64                    `json:"revision"`
	Memberships   []scopepolicy.Membership `json:"memberships"`
	Guard         scopepolicy.Guard        `json:"guard"`
	GuardRevision int64                    `json:"guard_revision"`
}

// Private metadata, never a history body or a permission token.
type supersessionCapture struct {
	normalized         bool
	RequestFingerprint string                          `json:"request_fingerprint,omitempty"`
	Version            int                             `json:"version"`
	Principal          string                          `json:"principal"`
	Receipt            domain.SupersessionReceipt      `json:"receipt"`
	Sequence           int64                           `json:"change_sequence"`
	Old                supersessionParticipantCapture  `json:"old"`
	New                supersessionParticipantCapture  `json:"new"`
	EdgeEvent          string                          `json:"edge_event"`
	EdgeSHA256         string                          `json:"edge_sha256"`
	BeforeClosure      []supersessionDisclosureCapture `json:"before_closure"`
	ResultClosure      []supersessionDisclosureCapture `json:"result_closure"`
}

func (s *Store) SupersedeWithCapturedHistory(ctx context.Context, principal string, selector *scopepolicy.Selector, request domain.SupersessionCommand, admit scopepolicy.Admission) (domain.SupersessionCaptureReceipt, error) {
	r, err := s.supersede(ctx, principal, selector, request, admit, true)
	if err != nil {
		return domain.SupersessionCaptureReceipt{}, err
	}
	return domain.SupersessionCaptureReceipt{Version: domain.SupersessionCaptureVersion, Supersession: r}, nil
}

func supersessionCaptureUnavailable() error {
	return domain.Fail("policy_unavailable", "supersession history capture is unavailable")
}

func supersessionCaptureDigest(raw []byte) string {
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

// The partition is deliberately explicit. A new Atom field cannot silently
// become part of a historical reconstruction guarantee.
func supersessionCapturePartition(atomType reflect.Type) error {
	fields := strings.Fields("id scope content memory_class kind session_id tags confidence importance value provenance created_at updated_at valid_from valid_until access_count last_accessed status revision")
	if atomType.Kind() != reflect.Struct || atomType.NumField() != len(fields) {
		return supersessionCaptureUnavailable()
	}
	seen := map[string]bool{}
	for i := 0; i < atomType.NumField(); i++ {
		field := atomType.Field(i)
		name := strings.Split(field.Tag.Get("json"), ",")[0]
		if field.PkgPath != "" || field.Anonymous || !slices.Contains(fields, name) || seen[name] {
			return supersessionCaptureUnavailable()
		}
		seen[name] = true
	}
	return nil
}

func supersessionCaptureProjection(atom domain.Atom) ([]byte, error) {
	if err := supersessionCapturePartition(reflect.TypeFor[domain.Atom]()); err != nil {
		return nil, err
	}
	raw, err := json.Marshal(atom)
	if err != nil {
		return nil, supersessionCaptureUnavailable()
	}
	var fields map[string]json.RawMessage
	if json.Unmarshal(raw, &fields) != nil {
		return nil, supersessionCaptureUnavailable()
	}
	for _, name := range []string{"revision", "status", "updated_at"} {
		delete(fields, name)
	}
	return json.Marshal(fields)
}

func captureSupersessionParticipant(role, event string, before, result domain.Atom) (supersessionParticipantCapture, error) {
	var zero supersessionParticipantCapture
	a, err := supersessionCaptureProjection(before)
	if err != nil {
		return zero, err
	}
	b, err := supersessionCaptureProjection(result)
	if err != nil || !bytes.Equal(a, b) || before.Revision+1 != result.Revision || before.Status != "active" {
		return zero, supersessionCaptureUnavailable()
	}
	beforeRaw, err := json.Marshal(before)
	if err != nil {
		return zero, supersessionCaptureUnavailable()
	}
	resultRaw, err := json.Marshal(result)
	if err != nil {
		return zero, supersessionCaptureUnavailable()
	}
	w := supersessionParticipantCapture{role, before.ID, event, supersessionCaptureDigest(resultRaw), supersessionCaptureDigest(a), supersessionCaptureDigest(beforeRaw), supersessionBeforeFields{before.Revision, before.Status, before.UpdatedAt}}
	if _, err = reconstructSupersessionBefore(w, resultRaw); err != nil {
		return zero, err
	}
	return w, nil
}

// Internal integrity check only. A future read capability must authorize both
// closures before loading its result payload and before publishing any body.
func reconstructSupersessionBefore(w supersessionParticipantCapture, resultRaw []byte) (domain.Atom, error) {
	var zero domain.Atom
	if supersessionCaptureDigest(resultRaw) != w.ResultSHA256 {
		return zero, supersessionCaptureUnavailable()
	}
	var result domain.Atom
	decoder := json.NewDecoder(bytes.NewReader(resultRaw))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&result) != nil || result.ID != w.AtomID || result.Revision != w.Before.Revision+1 {
		return zero, supersessionCaptureUnavailable()
	}
	canonical, err := json.Marshal(result)
	if err != nil || !bytes.Equal(canonical, resultRaw) {
		return zero, supersessionCaptureUnavailable()
	}
	projection, err := supersessionCaptureProjection(result)
	if err != nil || supersessionCaptureDigest(projection) != w.ProjectionSHA256 {
		return zero, supersessionCaptureUnavailable()
	}
	result.Revision, result.Status, result.UpdatedAt = w.Before.Revision, w.Before.Status, w.Before.UpdatedAt
	raw, err := json.Marshal(result)
	if err != nil || supersessionCaptureDigest(raw) != w.BeforeSHA256 {
		return zero, supersessionCaptureUnavailable()
	}
	return result, nil
}

func captureSupersessionClosure(ctx context.Context, tx *sql.Tx, snapshot scopepolicy.Snapshot, roots []string, plannedEdge string) ([]supersessionDisclosureCapture, error) {
	return captureSupersessionClosurePrepared(ctx, tx, nil, snapshot, roots, plannedEdge)
}

func captureSupersessionClosurePrepared(ctx context.Context, tx *sql.Tx, p *compositionPreparation, snapshot scopepolicy.Snapshot, roots []string, plannedEdge string) (result []supersessionDisclosureCapture, retErr error) {
	return captureSupersessionClosureLimit(ctx, tx, p, snapshot, roots, plannedEdge, 256, 1)
}

func captureSupersessionClosureLimit(ctx context.Context, tx *sql.Tx, p *compositionPreparation, snapshot scopepolicy.Snapshot, roots []string, plannedEdge string, maxObjects, rootDepth int) (result []supersessionDisclosureCapture, retErr error) {
	defer func() {
		if err := p.checkUnarmed(); err != nil {
			result, retErr = nil, err
		}
	}()
	objects := map[string]supersessionDisclosureCapture{}
	visiting, deepest := map[string]bool{}, map[string]int{}
	var walk func(string, int) error
	walk = func(id string, depth int) error {
		if visiting[id] || depth > 32 {
			return supersessionCaptureUnavailable()
		}
		if previous, ok := deepest[id]; ok {
			if previous >= depth {
				return nil
			}
		} else if len(deepest) >= maxObjects {
			return supersessionCaptureUnavailable()
		}
		deepest[id] = depth
		o, ok := snapshot.Objects[id]
		if !ok || domain.ValidateID(id) != nil || o.ID != id || o.Revision < 1 || o.Guard.EvidenceState == "erased" || o.Guard.Validate(snapshot.Scopes) != nil || len(o.Memberships) == 0 || len(o.Memberships) > scopepolicy.MaxEntries {
			return supersessionCaptureUnavailable()
		}
		seen := map[string]bool{}
		for _, m := range o.Memberships {
			if !snapshot.Scopes[m.Scope] || m.Revision < 1 || seen[m.Scope] {
				return supersessionCaptureUnavailable()
			}
			seen[m.Scope] = true
		}
		guardRevision := int64(1)
		if id != plannedEdge {
			var rawGuard string
			if err := compositionQueryRow(ctx, tx, p, "SELECT revision,guard FROM object_guards WHERE atom_id=?", id).Scan(&guardRevision, &rawGuard); err != nil {
				return supersessionCaptureUnavailable()
			}
			var actual scopepolicy.Guard
			if guardRevision < 1 || json.Unmarshal([]byte(rawGuard), &actual) != nil || !reflect.DeepEqual(actual, o.Guard) {
				return supersessionCaptureUnavailable()
			}
		}
		visiting[id] = true
		for _, source := range o.Guard.Sources {
			if snapshot.Objects[source.ID].Revision != source.Revision {
				return supersessionCaptureUnavailable()
			}
			if err := walk(source.ID, depth+1); err != nil {
				return err
			}
		}
		for _, endpoint := range o.Guard.Endpoints {
			if err := walk(endpoint, depth+1); err != nil {
				return err
			}
		}
		delete(visiting, id)
		o.Memberships = slices.Clone(o.Memberships)
		sort.Slice(o.Memberships, func(i, j int) bool { return o.Memberships[i].Scope < o.Memberships[j].Scope })
		o.Guard.Sources = slices.Clone(o.Guard.Sources)
		sort.Slice(o.Guard.Sources, func(i, j int) bool { return o.Guard.Sources[i].ID < o.Guard.Sources[j].ID })
		o.Guard.Restrictions = slices.Clone(o.Guard.Restrictions)
		slices.Sort(o.Guard.Restrictions)
		o.Guard.Endpoints = slices.Clone(o.Guard.Endpoints)
		slices.Sort(o.Guard.Endpoints)
		objects[id] = supersessionDisclosureCapture{id, o.Revision, o.Memberships, o.Guard, guardRevision}
		return nil
	}
	for _, root := range roots {
		if err := walk(root, rootDepth); err != nil {
			return nil, err
		}
	}
	result = make([]supersessionDisclosureCapture, 0, len(objects))
	for _, o := range objects {
		result = append(result, o)
	}
	sort.Slice(result, func(i, j int) bool { return result[i].ID < result[j].ID })
	return result, nil
}

func buildSupersessionCapture(ctx context.Context, tx *sql.Tx, principal string, receipt domain.SupersessionReceipt, sequence int64, before, result scopepolicy.Snapshot, beforeOld, beforeNew, old, new, edge domain.Atom, oldEvent, newEvent, edgeEvent string) (*supersessionCapture, error) {
	return buildSupersessionCapturePrepared(ctx, tx, nil, principal, receipt, sequence, before, result, beforeOld, beforeNew, old, new, edge, oldEvent, newEvent, edgeEvent)
}

func buildSupersessionCapturePrepared(ctx context.Context, tx *sql.Tx, p *compositionPreparation, principal string, receipt domain.SupersessionReceipt, sequence int64, before, result scopepolicy.Snapshot, beforeOld, beforeNew, old, new, edge domain.Atom, oldEvent, newEvent, edgeEvent string) (capture *supersessionCapture, retErr error) {
	return buildSupersessionCaptureLimit(ctx, tx, p, principal, receipt, sequence, before, result, beforeOld, beforeNew, old, new, edge, oldEvent, newEvent, edgeEvent, false)
}

func buildSupersessionCaptureLimit(ctx context.Context, tx *sql.Tx, p *compositionPreparation, principal string, receipt domain.SupersessionReceipt, sequence int64, before, result scopepolicy.Snapshot, beforeOld, beforeNew, old, new, edge domain.Atom, oldEvent, newEvent, edgeEvent string, normalized bool) (capture *supersessionCapture, retErr error) {
	defer func() {
		if err := p.checkUnarmed(); err != nil {
			capture, retErr = nil, err
		}
	}()
	w := &supersessionCapture{Version: domain.SupersessionCaptureVersion, Principal: principal, Receipt: receipt, Sequence: sequence, EdgeEvent: edgeEvent}
	w.normalized = normalized
	maxObjects, rootDepth := 256, 1
	if normalized {
		maxObjects, rootDepth = scopepolicy.MaxEntries, 0
	}
	var err error
	if w.Old, err = captureSupersessionParticipant("old", oldEvent, beforeOld, old); err != nil {
		return nil, err
	}
	if w.New, err = captureSupersessionParticipant("new", newEvent, beforeNew, new); err != nil {
		return nil, err
	}
	raw, err := json.Marshal(edge)
	if err != nil {
		return nil, supersessionCaptureUnavailable()
	}
	w.EdgeSHA256 = supersessionCaptureDigest(raw)
	if w.BeforeClosure, err = captureSupersessionClosureLimit(ctx, tx, p, before, []string{old.ID, new.ID}, "", maxObjects, rootDepth); err != nil {
		return nil, err
	}
	if w.ResultClosure, err = captureSupersessionClosureLimit(ctx, tx, p, result, []string{old.ID, new.ID, edge.ID}, edge.ID, maxObjects, rootDepth); err != nil {
		return nil, err
	}
	return w, nil
}

func insertSupersessionCapture(ctx context.Context, tx *sql.Tx, w *supersessionCapture) error {
	return insertSupersessionCaptureArmed(ctx, tx, w, nil)
}

func insertSupersessionCaptureArmed(ctx context.Context, tx *sql.Tx, w *supersessionCapture, owner *compositionPersistence) error {
	if w.normalized {
		if owner != nil {
			return supersessionCaptureUnavailable()
		}
		return insertSupersessionCaptureRecords(ctx, tx, w)
	}
	raw, err := json.Marshal(w)
	if err != nil || len(raw) > domain.MaxContentBytes {
		return supersessionCaptureUnavailable()
	}
	_, err = compositionExec(ctx, tx, owner, 0, false, `INSERT INTO supersession_history_captures(principal,command_id,capture_version,old_event,new_event,relation_event,witness,witness_sha256) VALUES(?,?,?,?,?,?,?,?)`, w.Principal, w.Receipt.CommandID, w.Version, w.Old.EventID, w.New.EventID, w.EdgeEvent, string(raw), supersessionCaptureDigest(raw))
	return err
}

// Receipt recovery reads admitted authority metadata only, after the ordinary
// current whole-command and fingerprint checks. It never hydrates an event body.
func verifySupersessionCapture(ctx context.Context, tx *sql.Tx, command supersessionCommand) error {
	return verifySupersessionCapturePrepared(ctx, tx, nil, command)
}

// The caller establishes current authority before retained metadata is read.
// A successful integrity check neither grants authority nor arms the owner.
func verifySupersessionCapturePrepared(ctx context.Context, tx *sql.Tx, p *compositionPreparation, command supersessionCommand) error {
	_, err := loadSupersessionCapturePrepared(ctx, tx, p, command)
	return err
}

// Return validated metadata only; the ordinary error-only wrapper retains the
// same single SELECT and nil-preparation behavior. This confers no authority.
func loadSupersessionCapturePrepared(ctx context.Context, tx *sql.Tx, p *compositionPreparation, command supersessionCommand) (capture *supersessionCapture, retErr error) {
	defer func() {
		if err := p.checkUnarmed(); err != nil {
			retErr = err
		}
		if retErr != nil {
			capture = nil
		}
	}()
	if p == nil {
		var marker sql.NullInt64
		var hasV1 bool
		if tx.QueryRowContext(ctx, `SELECT history_record_version,EXISTS(SELECT 1 FROM supersession_history_captures h WHERE h.principal=c.principal AND h.command_id=c.command_id) FROM supersession_commands c WHERE principal=? AND command_id=?`, command.Principal, command.Receipt.CommandID).Scan(&marker, &hasV1) != nil {
			return nil, supersessionCaptureUnavailable()
		}
		if marker.Valid {
			if marker.Int64 != 1 || hasV1 {
				return nil, supersessionCaptureUnavailable()
			}
			w, err := loadSupersessionCaptureRecords(ctx, tx, command)
			if err != nil {
				return nil, err
			}
			return validateSupersessionCaptureWitness(w, command)
		}
	}
	var raw, digest, oldEvent, newEvent, edgeEvent string
	var version int
	err := compositionQueryRow(ctx, tx, p, `SELECT capture_version,old_event,new_event,relation_event,witness,witness_sha256 FROM supersession_history_captures WHERE principal=? AND command_id=?`, command.Principal, command.Receipt.CommandID).Scan(&version, &oldEvent, &newEvent, &edgeEvent, &raw, &digest)

	if err != nil || version != domain.SupersessionCaptureVersion || len(raw) > domain.MaxContentBytes || supersessionCaptureDigest([]byte(raw)) != digest || oldEvent != command.OldEvent || newEvent != command.NewEvent || edgeEvent != command.EdgeEvent {
		return nil, supersessionCaptureUnavailable()
	}
	var w supersessionCapture
	decoder := json.NewDecoder(strings.NewReader(raw))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&w) != nil {
		return nil, supersessionCaptureUnavailable()
	}
	canonical, err := json.Marshal(w)
	if err != nil || string(canonical) != raw {
		return nil, supersessionCaptureUnavailable()
	}
	return validateSupersessionCaptureWitness(&w, command)
}

func validateSupersessionCaptureWitness(w *supersessionCapture, command supersessionCommand) (*supersessionCapture, error) {
	maxObjects, rootDepth := 256, 1
	if w.normalized {
		maxObjects, rootDepth = scopepolicy.MaxEntries, 0
	}
	if w.Version != domain.SupersessionCaptureVersion || w.Principal != command.Principal || w.Receipt != command.Receipt || w.Sequence != command.Sequence || w.EdgeEvent != command.EdgeEvent || w.Old.Role != "old" || w.New.Role != "new" || w.Old.AtomID != command.Receipt.OldID || w.New.AtomID != command.Receipt.NewID || w.Old.EventID != command.OldEvent || w.New.EventID != command.NewEvent || w.Old.Before.Revision != command.Receipt.OldRevision-1 || w.New.Before.Revision != command.Receipt.NewRevision-1 || w.Old.Before.Status != "active" || w.New.Before.Status != "active" || len(w.BeforeClosure) < 2 || len(w.BeforeClosure) > maxObjects || len(w.ResultClosure) < 3 || len(w.ResultClosure) > maxObjects {
		return nil, supersessionCaptureUnavailable()
	}
	for _, hash := range []string{w.Old.ResultSHA256, w.Old.ProjectionSHA256, w.Old.BeforeSHA256, w.New.ResultSHA256, w.New.ProjectionSHA256, w.New.BeforeSHA256, w.EdgeSHA256} {
		decoded, err := hex.DecodeString(hash)
		if err != nil || len(decoded) != sha256.Size || hash != strings.ToLower(hash) {
			return nil, supersessionCaptureUnavailable()
		}
	}
	if err := validateSupersessionCapturedClosureLimit(w.BeforeClosure, map[string]int64{w.Old.AtomID: w.Old.Before.Revision, w.New.AtomID: w.New.Before.Revision}, maxObjects, rootDepth); err != nil {
		return nil, err
	}
	if err := validateSupersessionCapturedClosureLimit(w.ResultClosure, map[string]int64{w.Old.AtomID: w.Receipt.OldRevision, w.New.AtomID: w.Receipt.NewRevision, w.Receipt.RelationID: 1}, maxObjects, rootDepth); err != nil {
		return nil, err
	}
	return w, nil
}

// Validate retained metadata without consulting newer guards or event bodies.
// This is an integrity check, never a historical authorization decision.
func validateSupersessionCapturedClosure(closure []supersessionDisclosureCapture, roots map[string]int64) error {
	return validateSupersessionCapturedClosureLimit(closure, roots, 256, 1)
}

func validateSupersessionCapturedClosureLimit(closure []supersessionDisclosureCapture, roots map[string]int64, maxObjects, rootDepth int) error {
	if len(closure) < len(roots) || len(closure) > maxObjects {
		return supersessionCaptureUnavailable()
	}
	objects := map[string]supersessionDisclosureCapture{}
	scopes := map[string]bool{}
	for i, o := range closure {
		if domain.ValidateID(o.ID) != nil || o.Revision < 1 || o.GuardRevision < 1 || i > 0 && closure[i-1].ID >= o.ID || len(o.Memberships) == 0 || len(o.Memberships) > scopepolicy.MaxEntries {
			return supersessionCaptureUnavailable()
		}
		for j, m := range o.Memberships {
			if !scopepolicy.ScopeID(m.Scope) || m.Revision < 1 || j > 0 && o.Memberships[j-1].Scope >= m.Scope {
				return supersessionCaptureUnavailable()
			}
			scopes[m.Scope] = true
		}
		for j, scope := range o.Guard.Restrictions {
			if !scopepolicy.ScopeID(scope) || j > 0 && o.Guard.Restrictions[j-1] >= scope {
				return supersessionCaptureUnavailable()
			}
			scopes[scope] = true
		}
		if !slices.IsSorted(o.Guard.Endpoints) {
			return supersessionCaptureUnavailable()
		}
		for j, source := range o.Guard.Sources {
			if j > 0 && o.Guard.Sources[j-1].ID >= source.ID {
				return supersessionCaptureUnavailable()
			}
		}
		objects[o.ID] = o
	}
	visiting, deepest := map[string]bool{}, map[string]int{}
	var walk func(string, int) error
	walk = func(id string, depth int) error {
		if visiting[id] || depth > 32 {
			return supersessionCaptureUnavailable()
		}
		if previous, visited := deepest[id]; visited && previous >= depth {
			return nil
		}
		o, ok := objects[id]
		if !ok || o.Guard.EvidenceState == "erased" || o.Guard.Validate(scopes) != nil {
			return supersessionCaptureUnavailable()
		}
		deepest[id], visiting[id] = depth, true
		for _, source := range o.Guard.Sources {
			if objects[source.ID].Revision != source.Revision {
				return supersessionCaptureUnavailable()
			}
			if err := walk(source.ID, depth+1); err != nil {
				return err
			}
		}
		for _, endpoint := range o.Guard.Endpoints {
			if err := walk(endpoint, depth+1); err != nil {
				return err
			}
		}
		delete(visiting, id)
		return nil
	}
	for id, revision := range roots {
		if objects[id].Revision != revision {
			return supersessionCaptureUnavailable()
		}
		if err := walk(id, rootDepth); err != nil {
			return err
		}
	}
	if len(deepest) != len(objects) {
		return supersessionCaptureUnavailable()
	}
	return nil
}
