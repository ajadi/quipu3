package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"sort"
	"strconv"
	"time"

	"github.com/ajadi/quipu3/internal/domain"
	"github.com/ajadi/quipu3/internal/intake"
	"github.com/ajadi/quipu3/internal/scopepolicy"
)

const stateRetentionEntities = 256
const stateRetentionEvents = 10000

type stateKey struct{ project, kind, id string }
type stateRetentionBinding struct {
	Project  string `json:"project"`
	Kind     string `json:"kind"`
	Entity   string `json:"entity"`
	Revision int64  `json:"revision"`
	Sequence int64  `json:"sequence"`
	Hash     string `json:"hash"`
	Bytes    int    `json:"bytes"`
}
type stateRetentionPlan struct {
	horizon  int64
	views    []StateView
	bodies   [][]byte
	bindings []stateRetentionBinding
	bytes    int
	hash     string
	recorded int64
}

func stateRetentionUnavailable() error {
	return domain.Fail("not_available", "state retention checkpoint or retained history is unavailable")
}

// Resolve every affected project's metadata before hydrating any State body.
func (s *Store) stateRetentionAuthority(ctx context.Context, tx *sql.Tx, principal string, cursor int64) (knowledgeAccess, error) {
	var access knowledgeAccess
	snapshot, err := s.provenanceBaseSnapshot(ctx, tx)
	if err != nil {
		return access, err
	}
	bound := false
	for _, binding := range snapshot.Policy.Bindings {
		if binding.Principal == principal {
			if binding.Resolution != "bound" {
				return access, stateRetentionUnavailable()
			}
			bound = true
		}
	}
	if !bound {
		return access, stateRetentionUnavailable()
	}
	rows, err := tx.QueryContext(ctx, `SELECT DISTINCT a.project_scope FROM state_authority a JOIN intake_events e ON e.receipt_id=a.receipt_id WHERE e.rowid<=? ORDER BY a.project_scope LIMIT 257`, cursor)
	if err != nil {
		return access, err
	}
	var projects []string
	for rows.Next() {
		var project string
		if err = rows.Scan(&project); err != nil {
			break
		}
		projects = append(projects, project)
	}
	if err == nil {
		err = rows.Err()
	}
	rows.Close()
	if err != nil {
		return access, err
	}
	if len(projects) > stateRetentionEntities {
		return access, stateRetentionUnavailable()
	}
	for _, project := range projects {
		for _, operation := range []string{"get", "write"} {
			decision, e := snapshot.Resolve(principal, &scopepolicy.Selector{CurrentProject: project, Consumer: "state"}, operation, time.Now().UTC())
			if e != nil {
				return access, stateRetentionUnavailable()
			}
			if _, ok := decision.Grants[project]; !ok {
				return access, stateRetentionUnavailable()
			}
			if operation == "write" && decision.InitialMemberships([]string{project}) != nil {
				return access, stateRetentionUnavailable()
			}
			access.decisions = append(access.decisions, &authorizedAccess{store: s, decision: decision})
			if access.expires.IsZero() || decision.ExpiresAt.Before(access.expires) {
				access.expires = decision.ExpiresAt
			}
		}
	}
	return access, ctx.Err()
}

func stateRetentionManifest(ctx context.Context, tx *sql.Tx, horizon int64) ([]stateRetentionBinding, error) {
	if err := erasureIdentityAvailable(ctx, tx, "state_checkpoint", strconv.FormatInt(horizon, 10)); err != nil {
		return nil, err
	}
	var count, contentBytes int
	var hash string
	var recorded int64
	if horizon <= 0 || tx.QueryRowContext(ctx, `SELECT view_count,content_bytes,bindings_hash,recorded_at FROM state_retention_checkpoints WHERE horizon_sequence=?`, horizon).Scan(&count, &contentBytes, &hash, &recorded) != nil || count < 0 || count > stateRetentionEntities || contentBytes < 0 || contentBytes > domain.MaxContentBytes || recorded <= 0 {
		return nil, stateRetentionUnavailable()
	}
	rows, err := tx.QueryContext(ctx, `SELECT project_scope,kind,entity_id,revision,source_sequence,payload_hash FROM state_retention_views WHERE horizon_sequence=? ORDER BY project_scope,kind,entity_id LIMIT 257`, horizon)
	if err != nil {
		return nil, err
	}
	bindings := make([]stateRetentionBinding, 0, count)
	total := 0
	for rows.Next() {
		var b stateRetentionBinding
		if err = rows.Scan(&b.Project, &b.Kind, &b.Entity, &b.Revision, &b.Sequence, &b.Hash); err != nil {
			break
		}
		if !scopepolicy.Text(b.Project) || !stateKind(b.Kind) || !scopepolicy.Text(b.Entity) || b.Revision < 1 || b.Sequence < 1 || b.Sequence > horizon {
			err = stateRetentionUnavailable()
			break
		}
		if err = erasureStateAvailable(ctx, tx, b.Project, b.Kind, b.Entity); err != nil {
			break
		}
		if err = tx.QueryRowContext(ctx, `SELECT length(CAST(payload AS BLOB)) FROM state_retention_views WHERE horizon_sequence=? AND project_scope=? AND kind=? AND entity_id=?`, horizon, b.Project, b.Kind, b.Entity).Scan(&b.Bytes); err != nil {
			break
		}
		if b.Bytes < 1 || b.Bytes > domain.MaxContentBytes {
			err = stateRetentionUnavailable()
			break
		}
		bindings = append(bindings, b)
		total += b.Bytes
	}
	if err == nil {
		err = rows.Err()
	}
	rows.Close()
	if err != nil {
		return nil, err
	}
	raw, _ := json.Marshal(bindings)
	if len(bindings) != count || total != contentBytes || knowledgeHash(raw) != hash {
		return nil, stateRetentionUnavailable()
	}
	for _, b := range bindings {
		var valid bool
		err = tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM state_effects x JOIN intake_events e ON e.rowid=x.sequence JOIN state_authority a ON a.receipt_id=e.receipt_id WHERE x.sequence=? AND x.project_scope=? AND x.kind=? AND x.entity_id=? AND x.revision=? AND x.outcome='accepted' AND x.fingerprint=e.fingerprint AND a.fingerprint=e.fingerprint AND a.project_scope=x.project_scope AND a.policy_epoch>0 AND length(a.principal)>0) AND ?=(SELECT max(sequence) FROM state_effects WHERE project_scope=? AND kind=? AND entity_id=? AND outcome='accepted' AND sequence<=?)`, b.Sequence, b.Project, b.Kind, b.Entity, b.Revision, b.Sequence, b.Project, b.Kind, b.Entity, horizon).Scan(&valid)
		if err != nil || !valid {
			return nil, stateRetentionUnavailable()
		}
	}
	// A missing entire entity is also corruption, even if the remaining row hashes match.
	var entities int
	if err = tx.QueryRowContext(ctx, `SELECT count(*) FROM (SELECT project_scope,kind,entity_id FROM state_effects WHERE outcome='accepted' AND sequence<=? GROUP BY project_scope,kind,entity_id)`, horizon).Scan(&entities); err != nil || entities != count {
		return nil, stateRetentionUnavailable()
	}
	return bindings, nil
}

// Empty project means all projects; callers must already hold every grant.
func stateRetentionLoad(ctx context.Context, tx *sql.Tx, horizon int64, project string) (map[stateKey]StateView, error) {
	views := map[stateKey]StateView{}
	if horizon == 0 {
		return views, nil
	}
	bindings, err := stateRetentionManifest(ctx, tx, horizon)
	if err != nil {
		return nil, err
	}
	for _, b := range bindings {
		if project != "" && b.Project != project {
			continue
		}
		if err = erasureStateAvailable(ctx, tx, b.Project, b.Kind, b.Entity); err != nil {
			return nil, err
		}
		if err = sourceLifecycleFault("before_checkpoint_body"); err != nil {
			return nil, err
		}
		if err = authorizationContextError(ctx); err != nil {
			return nil, err
		}
		var seedEvent, seedReceipt string
		if tx.QueryRowContext(ctx, "SELECT event_type,receipt_id FROM intake_events WHERE rowid=?", b.Sequence).Scan(&seedEvent, &seedReceipt) != nil {
			return nil, stateRetentionUnavailable()
		}
		if seedEvent == "state.compensation/1" {
			if err = soloStateCompensationReadPreflight(ctx, tx, seedReceipt); err != nil {
				return nil, err
			}
		}
		var body string
		if tx.QueryRowContext(ctx, `SELECT payload FROM state_retention_views WHERE horizon_sequence=? AND project_scope=? AND kind=? AND entity_id=?`, horizon, b.Project, b.Kind, b.Entity).Scan(&body) != nil || len(body) != b.Bytes || knowledgeHash([]byte(body)) != b.Hash {
			return nil, stateRetentionUnavailable()
		}
		var view StateView
		if json.Unmarshal([]byte(body), &view) != nil || (view.Availability != "current" && view.Availability != "absent") || view.ProjectScope != b.Project || view.Kind != b.Kind || view.EntityID != b.Entity || view.Revision != b.Revision || view.SourceSequence != b.Sequence || view.ObservedAt.UnixMicro() <= 0 {
			return nil, stateRetentionUnavailable()
		}
		canonical, _ := json.Marshal(view)
		if string(canonical) != body {
			return nil, stateRetentionUnavailable()
		}
		var observed int64
		var eventType, receipt, fingerprint string
		if tx.QueryRowContext(ctx, "SELECT event_type,receipt_id,fingerprint,observed_at FROM intake_events WHERE rowid=?", b.Sequence).Scan(&eventType, &receipt, &fingerprint, &observed) != nil || observed != view.ObservedAt.UnixMicro() {
			return nil, stateRetentionUnavailable()
		}
		if eventType == "state.compensation/1" {
			// A checkpoint hash alone cannot authorize a reverse transition or
			// an absent head. Reauthenticate its immutable accepted receipt.
			if erasureIdentityAvailable(ctx, tx, "evidence", receipt) != nil || erasureIdentityAvailable(ctx, tx, "state_effect", receipt) != nil {
				return nil, stateRetentionUnavailable()
			}
			var envelope []byte
			if tx.QueryRowContext(ctx, "SELECT envelope FROM intake_events WHERE rowid=?", b.Sequence).Scan(&envelope) != nil {
				return nil, stateRetentionUnavailable()
			}
			parsed, parseErr := intake.Parse(envelope)
			proved, proofErr := soloStateCompensationReplay(ctx, tx, parsed, receipt, b.Sequence, observed, nil)
			provedBody, _ := json.Marshal(proved)
			if parseErr != nil || parsed.Fingerprint != fingerprint || proofErr != nil || string(provedBody) != body {
				return nil, stateRetentionUnavailable()
			}
		} else {
			payload, _ := json.Marshal(intake.StateChange{Kind: view.Kind, EntityID: view.EntityID, Revision: view.Revision, Status: view.Status, Detail: view.Detail})
			if view.Availability != "current" || eventType != "state.change/1" {
				return nil, stateRetentionUnavailable()
			}
			if _, err = intake.StatePayload(intake.Parsed{Envelope: intake.Envelope{EventType: "state.change/1", Payload: payload}}); err != nil {
				return nil, stateRetentionUnavailable()
			}
		}
		views[stateKey{b.Project, b.Kind, b.Entity}] = view
	}
	return views, nil
}

// Replay only the retained suffix, using immutable terminal outcomes, never today's grants.
func stateRetentionReplay(ctx context.Context, tx *sql.Tx, cursor, horizon int64, views map[stateKey]StateView) (map[stateKey]StateView, error) {
	if cursor < horizon || cursor-horizon > stateRetentionEvents {
		return nil, stateRetentionUnavailable()
	}
	if err := sourceLifecycleFault("before_state_replay_body"); err != nil {
		return nil, err
	}
	if err := authorizationContextError(ctx); err != nil {
		return nil, err
	}
	rows, err := tx.QueryContext(ctx, `SELECT e.rowid,e.receipt_id,e.event_type,e.fingerprint,e.observed_at,o.delivered_at,
	 x.outcome,x.project_scope,x.kind,x.entity_id,x.revision,x.fingerprint
	 FROM intake_events e JOIN intake_outbox o ON o.receipt_id=e.receipt_id AND o.consumer='state'
	 LEFT JOIN state_effects x ON x.sequence=e.rowid WHERE e.rowid>? AND e.rowid<=? ORDER BY e.rowid`, horizon, cursor)
	if err != nil {
		return nil, err
	}
	expected := horizon + 1
	for rows.Next() {
		var seq, observed int64
		var receipt, eventType, envelope, fingerprint string
		var delivered, revision sql.NullInt64
		var outcome, project, kind, id, effectFingerprint sql.NullString
		if err = rows.Scan(&seq, &receipt, &eventType, &fingerprint, &observed, &delivered, &outcome, &project, &kind, &id, &revision, &effectFingerprint); err != nil {
			break
		}
		if seq != expected || !delivered.Valid {
			err = stateRetentionUnavailable()
			break
		}
		expected++
		sealed := false
		for _, objectKind := range []string{"evidence", "state_effect"} {
			if err = erasureIdentityAvailable(ctx, tx, objectKind, receipt); err != nil {
				if erasureUnavailable(err) {
					sealed, err = true, nil
				}
				break
			}
		}
		if err != nil {
			break
		}
		if sealed {
			continue
		}
		if eventType != "state.change/1" && eventType != "state.compensation/1" {
			if outcome.Valid {
				err = stateRetentionUnavailable()
				break
			}
			continue
		}
		if !outcome.Valid || !project.Valid || !kind.Valid || !id.Valid || !revision.Valid || !effectFingerprint.Valid {
			err = stateRetentionUnavailable()
			break
		}
		if err = erasureStateAvailable(ctx, tx, project.String, kind.String, id.String); err != nil {
			if erasureUnavailable(err) {
				err = nil
				continue
			}
			break
		}
		if eventType == "state.compensation/1" {
			if err = soloStateCompensationReadPreflight(ctx, tx, receipt); err != nil {
				break
			}
		}
		if err = tx.QueryRowContext(ctx, "SELECT envelope FROM intake_events WHERE rowid=?", seq).Scan(&envelope); err != nil {
			break
		}
		parsed, e := intake.Parse([]byte(envelope))
		if e != nil || parsed.Fingerprint != fingerprint {
			err = stateRetentionUnavailable()
			break
		}
		if eventType == "state.compensation/1" {
			k := stateKey{project.String, kind.String, id.String}
			current := views[k]
			proved, proofErr := soloStateCompensationReplay(ctx, tx, parsed, receipt, seq, observed, &current)
			if proofErr != nil || outcome.String != "accepted" || parsed.ProjectScope() != project.String || proved.ProjectScope != k.project || proved.Kind != k.kind || proved.EntityID != k.id || proved.Revision != revision.Int64 || effectFingerprint.String != fingerprint {
				err = stateRetentionUnavailable()
				break
			}
			views[k] = proved
			if len(views) > stateRetentionEntities {
				err = stateRetentionUnavailable()
				break
			}
			continue
		}
		change, e := intake.StatePayload(parsed)
		if e != nil || !outcome.Valid || !project.Valid || !kind.Valid || !id.Valid || !revision.Valid || !effectFingerprint.Valid || project.String != parsed.ProjectScope() || kind.String != change.Kind || id.String != change.EntityID || revision.Int64 != change.Revision || effectFingerprint.String != fingerprint {
			err = stateRetentionUnavailable()
			break
		}
		var markerFingerprint, markerProject, markerPrincipal string
		var markerEpoch int64
		if e = tx.QueryRowContext(ctx, "SELECT fingerprint,project_scope,principal,policy_epoch FROM state_authority WHERE receipt_id=?", receipt).Scan(&markerFingerprint, &markerProject, &markerPrincipal, &markerEpoch); e != nil || markerFingerprint != fingerprint || markerProject != project.String || markerPrincipal == "" || markerEpoch < 1 {
			err = stateRetentionUnavailable()
			break
		}
		k := stateKey{project.String, kind.String, id.String}
		if outcome.String == "accepted" {
			if stateOutcome(change, views[k]) != "accepted" {
				err = stateRetentionUnavailable()
				break
			}
			views[k] = StateView{Availability: "current", ProjectScope: k.project, Kind: k.kind, EntityID: k.id, Revision: change.Revision, Status: change.Status, Detail: change.Detail, SourceSequence: seq, ObservedAt: time.UnixMicro(observed).UTC()}
			if len(views) > stateRetentionEntities {
				err = stateRetentionUnavailable()
				break
			}
		} else if outcome.String != "unauthorized" && outcome.String != "stale" && outcome.String != "conflict" && outcome.String != "out_of_order" {
			err = stateRetentionUnavailable()
			break
		}
	}
	if err == nil {
		err = rows.Err()
	}
	rows.Close()
	if err != nil {
		return nil, err
	}
	if expected != cursor+1 {
		return nil, stateRetentionUnavailable()
	}
	return views, nil
}

func stateRetentionOrdered(views map[stateKey]StateView) []StateView {
	ordered := make([]StateView, 0, len(views))
	for _, view := range views {
		ordered = append(ordered, view)
	}
	sort.Slice(ordered, func(i, j int) bool {
		a, b := ordered[i], ordered[j]
		if a.ProjectScope != b.ProjectScope {
			return a.ProjectScope < b.ProjectScope
		}
		if a.Kind != b.Kind {
			return a.Kind < b.Kind
		}
		return a.EntityID < b.EntityID
	})
	return ordered
}

func stateRetentionPrepare(ctx context.Context, tx *sql.Tx, cursor, horizon int64, admit scopepolicy.Admission) (stateRetentionPlan, error) {
	var plan stateRetentionPlan
	views, err := stateRetentionLoad(ctx, tx, horizon, "")
	if err != nil {
		return plan, err
	}
	views, err = stateRetentionReplay(ctx, tx, cursor, horizon, views)
	if err != nil {
		return plan, err
	}
	plan.horizon, plan.recorded, plan.views = cursor, knowledgeNow().UnixMicro(), stateRetentionOrdered(views)
	plan.bindings = make([]stateRetentionBinding, 0, len(views))
	if cursor <= 0 || plan.recorded <= 0 {
		return plan, stateRetentionUnavailable()
	}
	for _, view := range plan.views {
		body, _ := json.Marshal(view)
		plan.bytes += len(body)
		if plan.bytes > domain.MaxContentBytes {
			return plan, stateRetentionUnavailable()
		}
		plan.bodies = append(plan.bodies, body)
		plan.bindings = append(plan.bindings, stateRetentionBinding{view.ProjectScope, view.Kind, view.EntityID, view.Revision, view.SourceSequence, knowledgeHash(body), len(body)})
	}
	bindings, _ := json.Marshal(plan.bindings)
	plan.hash = knowledgeHash(bindings)
	for _, body := range plan.bodies {
		if err = admit(ctx, body); err != nil {
			return plan, err
		}
	}
	header, _ := json.Marshal(struct {
		Horizon  int64                   `json:"state_retention_horizon"`
		Bindings []stateRetentionBinding `json:"bindings"`
		Hash     string                  `json:"bindings_hash"`
		Bytes    int                     `json:"content_bytes"`
		Recorded int64                   `json:"recorded_at"`
	}{plan.horizon, plan.bindings, plan.hash, plan.bytes, plan.recorded})
	if len(header) > domain.MaxContentBytes {
		return plan, stateRetentionUnavailable()
	}
	if err = admit(ctx, header); err != nil {
		return plan, err
	}
	return plan, nil
}

func stateRetentionStore(ctx context.Context, tx *sql.Tx, plan stateRetentionPlan) error {
	if _, err := tx.ExecContext(ctx, "INSERT INTO state_retention_checkpoints VALUES(?,?,?,?,?)", plan.horizon, len(plan.views), plan.bytes, plan.hash, plan.recorded); err != nil {
		return err
	}
	for i, view := range plan.views {
		if _, err := tx.ExecContext(ctx, "INSERT INTO state_retention_views VALUES(?,?,?,?,?,?,?,?)", plan.horizon, view.ProjectScope, view.Kind, view.EntityID, view.Revision, view.SourceSequence, string(plan.bodies[i]), plan.bindings[i].Hash); err != nil {
			return err
		}
	}
	if _, err := tx.ExecContext(ctx, "UPDATE state_checkpoint SET horizon_sequence=?,updated_at=? WHERE singleton=1", plan.horizon, plan.recorded); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, "DELETE FROM state_retention_views WHERE horizon_sequence<?", plan.horizon); err != nil {
		return err
	}
	_, err := tx.ExecContext(ctx, "DELETE FROM state_retention_checkpoints WHERE horizon_sequence<?", plan.horizon)
	return err
}
