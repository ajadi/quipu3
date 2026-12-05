package store

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"slices"
	"time"

	"github.com/ajadi/quipu3/internal/domain"
	"github.com/ajadi/quipu3/internal/scopepolicy"
)

var errErasureBasisAtom = errors.New("invalid native Atom erasure basis")

// Capture is read-only discovery, not admission or historical authorization.
// Native content is not copied into authority storage by this adapter.
func captureErasureBasisAtomUsing(ctx context.Context, tx erasureBasisReader, family, nativeKey string) (erasureBasisSourceFact, error) {
	var zero erasureBasisSourceFact
	if err := ctx.Err(); err != nil {
		return zero, err
	}
	if tx == nil || !slices.Contains([]string{"atoms", "events", "atom_tags", "atom_value_profiles", "atom_memberships", "membership_events", "object_guards"}, family) {
		return zero, errErasureBasisAtom
	}
	p, err := decodeErasureBasisNativeKey(ctx, family, nativeKey)
	if err != nil {
		return zero, err
	}
	f := erasureBasisSourceFact{Family: family, NativeKey: nativeKey, Relations: []erasureBasisSourceRelation{}}
	var metadata any
	add := func(predicate, target string, revision int64, parts ...any) error {
		r, e := erasureBasisRelation(ctx, predicate, target, revision, parts...)
		if e == nil {
			f.Relations = append(f.Relations, r)
		}
		return e
	}
	switch family {
	case "atoms":
		id := p[0].(string)
		var m erasureBasisAtomMetadata
		m, err = erasureBasisAtomHead(ctx, tx, id)
		if err != nil {
			break
		}
		metadata, f.NativeRevision = m, m.Revision
		if m.Redaction != nil {
			err = add("redaction", "erasure_atom_redactions", 0, "atom", id, m.Revision)
		}
		if err == nil {
			err = add("physical_scope", "scopes", 0, m.Scope)
		}
		// Every retained revision and membership is discoverable. There is no
		// invented lifetime history cap; callers must page publication separately.
		if err == nil {
			err = erasureBasisAtomChildren(ctx, tx, id, &f)
		}
	case "events":
		var m erasureBasisAtomEventMetadata
		m, err = erasureBasisAtomEvent(ctx, tx, p[0].(string))
		metadata, f.NativeRevision = m, m.Revision
		if err == nil && m.Redaction != nil {
			err = add("redaction", "erasure_atom_redactions", 0, "atom_event", m.ID, m.Revision)
		}
		if err == nil {
			err = add("atom", "atoms", m.Revision, m.Atom)
		}
		if err == nil {
			err = add("physical_scope", "scopes", 0, m.Scope)
		}
	case "atom_tags":
		id, tag := p[0].(string), p[1].(string)
		var head erasureBasisAtomMetadata
		head, err = erasureBasisAtomHead(ctx, tx, id)
		if err == nil {
			err = erasureBasisBoundedRow(ctx, tx, `SELECT count(*),0 FROM atom_tags WHERE atom_id=? AND tag=?`, 0, id, tag)
		}
		if err == nil && tag == "" {
			err = errErasureBasisAtom
		}
		metadata = struct {
			Atom string `json:"atom_id"`
		}{id}
		if err == nil {
			err = add("atom", "atoms", head.Revision, id)
		}
	case "atom_value_profiles":
		id := p[0].(string)
		head, e := erasureBasisAtomHead(ctx, tx, id)
		if e != nil {
			err = e
			break
		}
		redaction, e := erasureBasisAtomRedaction(ctx, tx, "atom_profile", id, head.Revision)
		if e != nil {
			err = e
			break
		}
		if redaction != nil {
			metadata = struct {
				Atom      string                             `json:"atom_id"`
				Redaction *erasureBasisAtomRedactionMetadata `json:"redaction"`
			}{id, redaction}
			err = add("atom", "atoms", head.Revision, id)
			if err == nil {
				err = add("redaction", "erasure_atom_redactions", 0, "atom_profile", id, head.Revision)
			}
			break
		}
		var profile domain.ValueProfile
		var raw string
		err = erasureBasisBoundedRow(ctx, tx, `SELECT count(*),coalesce(max(length(CAST(profile AS BLOB))),0) FROM atom_value_profiles WHERE atom_id=?`, 8192, id)
		if err == nil {
			err = tx.QueryRowContext(ctx, `SELECT profile FROM atom_value_profiles WHERE atom_id=?`, id).Scan(&raw)
		}
		if err == nil {
			err = json.Unmarshal([]byte(raw), &profile)
		}
		if err == nil {
			err = profile.Validate()
		}
		// Actor and evidence are free-form native inputs; their bytes are not
		// reinterpreted as a durable authority identity.
		metadata = struct {
			Atom       string     `json:"atom_id"`
			Version    int        `json:"version"`
			Revision   int64      `json:"revision"`
			Origin     string     `json:"importance_origin"`
			Authority  string     `json:"authority"`
			Durability *string    `json:"durability,omitempty"`
			Utility    *float64   `json:"utility,omitempty"`
			Roots      *int64     `json:"recurrence_roots,omitempty"`
			Freshness  *time.Time `json:"freshness_observed_at,omitempty"`
			NativeHash string     `json:"native_profile_sha256"`
		}{id, profile.Version, profile.Revision, profile.ImportanceOrigin, profile.Authority, profile.Durability, profile.Utility, profile.RecurrenceRoots, profile.FreshnessObservedAt, knowledgeHash([]byte(raw))}
		f.NativeRevision = profile.Revision
		if err == nil {
			err = add("atom", "atoms", head.Revision, id)
		}
	case "object_guards":
		id := p[0].(string)
		var raw string
		var revision int64
		var guard scopepolicy.Guard
		err = erasureBasisBoundedRow(ctx, tx, `SELECT count(*),coalesce(max(length(CAST(guard AS BLOB))),0) FROM object_guards WHERE atom_id=?`, 65536, id)
		if err == nil {
			err = tx.QueryRowContext(ctx, `SELECT revision,guard FROM object_guards WHERE atom_id=?`, id).Scan(&revision, &raw)
		}
		if err == nil {
			err = json.Unmarshal([]byte(raw), &guard)
		}
		var head erasureBasisAtomMetadata
		if err == nil {
			head, err = erasureBasisAtomHead(ctx, tx, id)
		}
		if err == nil && (revision < 1 || head.Authorization != scopepolicy.Version) {
			err = errErasureBasisAtom
		}
		scopes := map[string]bool{}
		for _, scope := range guard.Restrictions {
			if err != nil {
				break
			}
			err = erasureBasisBoundedRow(ctx, tx, `SELECT count(*),0 FROM scope_registry WHERE scope_id=?`, 0, scope)
			scopes[scope] = err == nil
		}
		if err == nil {
			err = guard.Validate(scopes)
		}
		metadata = struct {
			Atom       string `json:"atom_id"`
			Revision   int64  `json:"revision"`
			Relation   string `json:"relation_type,omitempty"`
			Evidence   string `json:"evidence_state"`
			NativeHash string `json:"native_guard_sha256"`
		}{id, revision, guard.RelationType, guard.EvidenceState, knowledgeHash([]byte(raw))}
		f.NativeRevision = revision
		if err == nil {
			err = add("atom", "atoms", head.Revision, id)
		}
		for ordinal, endpoint := range guard.Endpoints {
			if err != nil {
				break
			}
			var h erasureBasisAtomMetadata
			h, err = erasureBasisAtomHead(ctx, tx, endpoint)
			if err == nil {
				err = add(fmt.Sprintf("endpoint:%d", ordinal), "atoms", h.Revision, endpoint)
			}
		}
		for _, source := range guard.Sources {
			if err != nil {
				break
			}
			var h erasureBasisAtomMetadata
			h, err = erasureBasisAtomHead(ctx, tx, source.ID)
			if err == nil && (source.Revision < 1 || source.Revision > h.Revision) {
				err = errErasureBasisAtom
			}
			if err == nil {
				var event string
				err = erasureBasisBoundedRow(ctx, tx, `SELECT count(*),coalesce(max(length(CAST(id AS BLOB))),0) FROM events WHERE atom_id=? AND atom_revision=?`, 36, source.ID, source.Revision)
				if err == nil {
					err = tx.QueryRowContext(ctx, `SELECT id FROM events WHERE atom_id=? AND atom_revision=?`, source.ID, source.Revision).Scan(&event)
				}
				if err == nil {
					_, err = erasureBasisAtomEvent(ctx, tx, event)
				}
				if err == nil {
					err = add("source:"+source.Role, "atoms", source.Revision, source.ID)
				}
			}
		}
		for _, scope := range guard.Restrictions {
			if err != nil {
				break
			}
			err = add("restriction", "scope_registry", 0, scope)
		}
	case "atom_memberships", "membership_events":
		var m erasureBasisAtomMembershipMetadata
		m, err = erasureBasisAtomMembership(ctx, tx, family, p)
		metadata, f.NativeRevision = m, m.Revision
		if err == nil {
			var h erasureBasisAtomMetadata
			h, err = erasureBasisAtomHead(ctx, tx, m.Atom)
			if err == nil {
				revision := h.Revision
				if family == "membership_events" {
					revision = 0
				}
				err = add("atom", "atoms", revision, m.Atom)
			}
		}
		if err == nil {
			err = add("scope", "scope_registry", 0, m.Scope)
		}
		if err == nil && family == "atom_memberships" {
			err = add("audit", "membership_events", m.Revision, m.Event)
		}
		if err == nil && family == "membership_events" && m.Revision > 1 {
			var previous int64
			err = tx.QueryRowContext(ctx, `SELECT event_id FROM membership_events WHERE atom_id=? AND scope_id=? AND revision=?`, m.Atom, m.Scope, m.Revision-1).Scan(&previous)
			if err == nil {
				err = add("previous", "membership_events", m.Revision-1, previous)
			}
		}
	}
	if err != nil {
		return zero, err
	}
	f.Metadata, err = json.Marshal(metadata)
	if err != nil {
		return zero, err
	}
	f.MetadataHash = knowledgeHash(f.Metadata)
	return f, ctx.Err()
}

type erasureBasisAtomMetadata struct {
	Redaction      *erasureBasisAtomRedactionMetadata `json:"redaction,omitempty"`
	ID             string                             `json:"id"`
	Scope          string                             `json:"scope_key"`
	Class          string                             `json:"memory_class"`
	Kind           string                             `json:"kind"`
	Status         string                             `json:"status"`
	Authorization  string                             `json:"authorization_model"`
	Revision       int64                              `json:"revision"`
	Created        int64                              `json:"created_at"`
	Updated        int64                              `json:"updated_at"`
	SessionHash    string                             `json:"session_sha256"`
	ContentHash    string                             `json:"content_sha256"`
	ProvenanceHash string                             `json:"provenance_sha256"`
	Confidence     *float64                           `json:"confidence"`
	Importance     float64                            `json:"importance"`
	ValidFrom      *int64                             `json:"valid_from"`
	ValidUntil     *int64                             `json:"valid_until"`
	AccessCount    int64                              `json:"access_count"`
	LastAccessed   *int64                             `json:"last_accessed"`
}

func erasureBasisAtomHead(ctx context.Context, tx erasureBasisReader, id string) (erasureBasisAtomMetadata, error) {
	var m erasureBasisAtomMetadata
	if domain.ValidateID(id) != nil {
		return m, errErasureBasisAtom
	}
	if err := erasureBasisBoundedRow(ctx, tx, `SELECT count(*),coalesce(max(max(length(CAST(scope_key AS BLOB)),length(CAST(memory_class AS BLOB)),length(CAST(kind AS BLOB)),length(CAST(status AS BLOB)),length(CAST(authorization_model AS BLOB)))),0) FROM atoms WHERE id=?`, 512, id); err != nil {
		return m, err
	}
	err := tx.QueryRowContext(ctx, `SELECT id,scope_key,memory_class,kind,status,authorization_model,revision,created_at,updated_at,confidence,importance,valid_from,valid_until,access_count,last_accessed FROM atoms WHERE id=?`, id).Scan(&m.ID, &m.Scope, &m.Class, &m.Kind, &m.Status, &m.Authorization, &m.Revision, &m.Created, &m.Updated, &m.Confidence, &m.Importance, &m.ValidFrom, &m.ValidUntil, &m.AccessCount, &m.LastAccessed)
	if err == nil && (m.Revision < 1 || m.Created <= 0 || m.Updated <= 0 || !slices.Contains(domain.Classes, m.Class) || !slices.Contains(domain.Kinds, m.Kind) || !slices.Contains([]string{"active", "superseded", "merged", "invalidated", "expired"}, m.Status) || !slices.Contains([]string{"legacy", scopepolicy.Version}, m.Authorization)) {
		err = errErasureBasisAtom
	}
	if err == nil && (math.IsNaN(m.Importance) || math.IsInf(m.Importance, 0) || m.Importance < 0 || m.Importance > 1 || m.Confidence != nil && (math.IsNaN(*m.Confidence) || math.IsInf(*m.Confidence, 0) || *m.Confidence < 0 || *m.Confidence > 1) || m.AccessCount < 0 || m.ValidFrom != nil && m.ValidUntil != nil && *m.ValidFrom >= *m.ValidUntil) {
		err = errErasureBasisAtom
	}
	var valid int
	if err == nil {
		err = tx.QueryRowContext(ctx, `SELECT length(content)>0 AND length(CAST(content AS BLOB))<=65536 AND json_valid(provenance) FROM atoms WHERE id=?`, id).Scan(&valid)
	}
	if err == nil && valid != 1 {
		err = errErasureBasisAtom
	}
	if err == nil {
		m.Redaction, err = erasureBasisAtomRedaction(ctx, tx, "atom", id, m.Revision)
	}
	if err == nil {
		err = erasureBasisBoundedRow(ctx, tx, `SELECT count(*),0 FROM scopes WHERE scope_key=?`, 0, m.Scope)
	}
	if err == nil {
		m.ContentHash, err = erasureBasisAtomBytesHash(ctx, tx, "atoms", "content", id)
	}
	if err == nil {
		m.ProvenanceHash, err = erasureBasisAtomBytesHash(ctx, tx, "atoms", "provenance", id)
	}
	if err == nil {
		m.SessionHash, err = erasureBasisAtomBytesHash(ctx, tx, "atoms", "session_id", id)
	}
	return m, err
}

type erasureBasisAtomEventMetadata struct {
	Redaction   *erasureBasisAtomRedactionMetadata `json:"redaction,omitempty"`
	ID          string                             `json:"id"`
	Command     string                             `json:"command_id"`
	Atom        string                             `json:"atom_id"`
	Scope       string                             `json:"scope_key"`
	Revision    int64                              `json:"atom_revision"`
	Kind        string                             `json:"kind"`
	Occurred    int64                              `json:"occurred_at"`
	Version     int                                `json:"payload_version"`
	PayloadHash string                             `json:"native_payload_sha256"`
}

func erasureBasisAtomEvent(ctx context.Context, tx erasureBasisReader, id string) (erasureBasisAtomEventMetadata, error) {
	var m erasureBasisAtomEventMetadata
	if domain.ValidateID(id) != nil {
		return m, errErasureBasisAtom
	}
	err := erasureBasisBoundedRow(ctx, tx, `SELECT count(*),coalesce(max(max(length(CAST(command_id AS BLOB)),length(CAST(atom_id AS BLOB)),length(CAST(scope_key AS BLOB)),length(CAST(kind AS BLOB)))),0) FROM events WHERE id=?`, 512, id)
	if err == nil {
		err = tx.QueryRowContext(ctx, `SELECT id,command_id,atom_id,scope_key,atom_revision,kind,occurred_at,payload_version FROM events WHERE id=?`, id).Scan(&m.ID, &m.Command, &m.Atom, &m.Scope, &m.Revision, &m.Kind, &m.Occurred, &m.Version)
	}
	if err == nil && (m.Revision < 1 || m.Occurred <= 0 || m.Version != 1 || !slices.Contains([]string{"created", "updated", "superseded", "contradicted", "merged", "invalidated", "expired", "adopted"}, m.Kind)) {
		err = errErasureBasisAtom
	}
	var head erasureBasisAtomMetadata
	if err == nil {
		head, err = erasureBasisAtomHead(ctx, tx, m.Atom)
	}
	if err == nil && (m.Scope != head.Scope || m.Revision > head.Revision) {
		err = errErasureBasisAtom
	}
	if err == nil {
		m.Redaction, err = erasureBasisAtomRedaction(ctx, tx, "atom_event", id, m.Revision)
	}
	// The retained event's own identity is authoritative for history. A later
	// valid live head does not replace its payload or historical revision.
	var matched int
	if err == nil && m.Redaction == nil {
		err = tx.QueryRowContext(ctx, `SELECT json_type(payload,'$.id')='text' AND json_extract(payload,'$.id')=atom_id AND json_type(payload,'$.revision')='integer' AND json_extract(payload,'$.revision')=atom_revision AND json_type(payload,'$.content')='text' AND length(json_extract(payload,'$.content'))>0 AND length(CAST(json_extract(payload,'$.content') AS BLOB))<=65536 AND json_type(payload,'$.provenance')='object' AND json_extract(payload,'$.memory_class') IN ('semantic','episodic','procedural') AND json_extract(payload,'$.status') IN ('active','superseded','merged','invalidated','expired') AND CASE json_extract(payload,'$.scope.mode') WHEN 'global' THEN scope_key='global' WHEN 'project' THEN scope_key='project:'||json_extract(payload,'$.scope.project_id') ELSE 0 END FROM events WHERE id=?`, id).Scan(&matched)
	}
	if err == nil && m.Redaction == nil && matched != 1 {
		err = errErasureBasisAtom
	}
	if err == nil && m.Redaction == nil && head.Redaction == nil && m.Revision == head.Revision {
		// Mutable read counters and independently revised Value profiles are not
		// event-head fields. Content/lifecycle/classification remain exact binds.
		err = tx.QueryRowContext(ctx, `SELECT json_extract(e.payload,'$.content')=a.content AND json_extract(e.payload,'$.memory_class')=a.memory_class AND json_extract(e.payload,'$.kind')=a.kind AND json_extract(e.payload,'$.status')=a.status AND json(json_extract(e.payload,'$.provenance'))=json(a.provenance) FROM events e JOIN atoms a ON a.id=e.atom_id WHERE e.id=?`, id).Scan(&matched)
		if err == nil && m.Redaction == nil && matched != 1 {
			err = errErasureBasisAtom
		}
	}
	if err == nil {
		m.PayloadHash, err = erasureBasisAtomBytesHash(ctx, tx, "events", "payload", id)
	}
	return m, err
}

func erasureBasisAtomChildren(ctx context.Context, tx erasureBasisReader, id string, f *erasureBasisSourceFact) error {
	var largest int
	if err := tx.QueryRowContext(ctx, `SELECT coalesce(max(length(CAST(id AS BLOB))),0) FROM events WHERE atom_id=?`, id).Scan(&largest); err != nil {
		return err
	}
	if largest > 36 {
		return errErasureBasisAtom
	}
	rows, err := tx.QueryContext(ctx, `SELECT id,atom_revision FROM events WHERE atom_id=? ORDER BY atom_revision`, id)
	if err != nil {
		return err
	}
	var previous int64
	for rows.Next() {
		var event string
		var revision int64
		if err = rows.Scan(&event, &revision); err != nil {
			break
		}
		if domain.ValidateID(event) != nil || revision != previous+1 {
			err = errErasureBasisAtom
			break
		}
		previous = revision
		r, e := erasureBasisRelation(ctx, "event", "events", revision, event)
		if e != nil {
			err = e
			break
		}
		f.Relations = append(f.Relations, r)
	}
	err = errors.Join(err, rows.Err(), rows.Close())
	if err != nil {
		return err
	}
	if previous != f.NativeRevision {
		return errErasureBasisAtom
	}
	for _, child := range []struct{ family, column, predicate string }{{"atom_tags", "tag", "tag"}, {"atom_memberships", "scope_id", "membership"}} {
		if err = tx.QueryRowContext(ctx, `SELECT coalesce(max(length(CAST(`+child.column+` AS BLOB))),0) FROM `+child.family+` WHERE atom_id=?`, id).Scan(&largest); err != nil {
			return err
		}
		if largest > erasureBasisNativeKeyBytes {
			return errErasureBasisAtom
		}
		query := `SELECT ` + child.column + `,0 FROM ` + child.family + ` WHERE atom_id=? ORDER BY ` + child.column
		if child.family == "atom_memberships" {
			query = `SELECT scope_id,revision FROM atom_memberships WHERE atom_id=? ORDER BY scope_id`
		}
		rows, err = tx.QueryContext(ctx, query, id)
		if err != nil {
			return err
		}
		for rows.Next() {
			var key string
			var revision int64
			if err = rows.Scan(&key, &revision); err != nil {
				break
			}
			r, e := erasureBasisRelation(ctx, child.predicate, child.family, revision, id, key)
			if e != nil {
				err = e
				break
			}
			f.Relations = append(f.Relations, r)
		}
		err = errors.Join(err, rows.Err(), rows.Close())
		if err != nil {
			return err
		}
	}
	for _, child := range []string{"object_guards", "atom_value_profiles"} {
		var revision int64
		query := `SELECT revision FROM object_guards WHERE atom_id=?`
		if child == "atom_value_profiles" {
			query = `SELECT coalesce(json_extract(profile,'$.revision'),0) FROM atom_value_profiles WHERE atom_id=?`
		}
		err = tx.QueryRowContext(ctx, query, id).Scan(&revision)
		if errors.Is(err, sql.ErrNoRows) && child == "object_guards" {
			var model string
			err = tx.QueryRowContext(ctx, `SELECT authorization_model FROM atoms WHERE id=?`, id).Scan(&model)
			if err == nil && model == "legacy" {
				continue
			}
		}
		if err != nil {
			return err
		}
		if child == "atom_value_profiles" {
			redaction, e := erasureBasisAtomRedaction(ctx, tx, "atom_profile", id, f.NativeRevision)
			if e != nil {
				return e
			}
			if redaction != nil {
				revision = 0
			} else if revision < 1 {
				return errErasureBasisAtom
			}
		} else if revision < 1 {
			return errErasureBasisAtom
		}
		r, e := erasureBasisRelation(ctx, child, child, revision, id)
		if e != nil {
			return e
		}
		f.Relations = append(f.Relations, r)
	}
	return nil
}

type erasureBasisAtomMembershipMetadata struct {
	Atom             string `json:"atom_id"`
	Scope            string `json:"scope_id"`
	Revision         int64  `json:"revision"`
	Action           string `json:"action"`
	Active           int    `json:"active"`
	Occurred         int64  `json:"occurred_at"`
	Event            int64  `json:"event_id"`
	NativeInputsHash string `json:"native_inputs_sha256"`
}

func erasureBasisAtomMembership(ctx context.Context, tx erasureBasisReader, family string, p []any) (erasureBasisAtomMembershipMetadata, error) {
	var m erasureBasisAtomMembershipMetadata
	var err error
	if family == "membership_events" {
		err = erasureBasisBoundedRow(ctx, tx, `SELECT count(*),coalesce(max(max(length(CAST(atom_id AS BLOB)),length(CAST(scope_id AS BLOB)),length(CAST(action AS BLOB)))),0) FROM membership_events WHERE event_id=?`, 512, p[0])
		if err == nil {
			err = tx.QueryRowContext(ctx, `SELECT atom_id,scope_id,revision,action,active,occurred_at,event_id FROM membership_events WHERE event_id=?`, p[0]).Scan(&m.Atom, &m.Scope, &m.Revision, &m.Action, &m.Active, &m.Occurred, &m.Event)
		}
	} else {
		err = erasureBasisBoundedRow(ctx, tx, `SELECT count(*),coalesce(max(max(length(CAST(atom_id AS BLOB)),length(CAST(scope_id AS BLOB)))),0) FROM atom_memberships WHERE atom_id=? AND scope_id=?`, 512, p[0], p[1])
		if err != nil {
			return m, err
		}
		err = tx.QueryRowContext(ctx, `SELECT m.atom_id,m.scope_id,m.revision,e.action,m.active,m.changed_at,e.event_id FROM atom_memberships m JOIN membership_events e ON e.atom_id=m.atom_id AND e.scope_id=m.scope_id AND e.revision=m.revision AND e.active=m.active AND e.actor=m.actor AND e.reason=m.reason AND e.policy_version=m.policy_version AND e.occurred_at=m.changed_at WHERE m.atom_id=? AND m.scope_id=?`, p[0], p[1]).Scan(&m.Atom, &m.Scope, &m.Revision, &m.Action, &m.Active, &m.Occurred, &m.Event)
	}
	if err == nil && (domain.ValidateID(m.Atom) != nil || !scopepolicy.ScopeID(m.Scope) || m.Revision < 1 || m.Event < 1 || m.Occurred <= 0 || (m.Active != 0 && m.Active != 1) || !slices.Contains([]string{"insert", "update", "delete"}, m.Action) || (m.Action == "insert" && m.Revision != 1) || (m.Action == "delete" && m.Active != 0)) {
		err = errErasureBasisAtom
	}
	if err == nil {
		err = erasureBasisBoundedRow(ctx, tx, `SELECT count(*),0 FROM scope_registry WHERE scope_id=?`, 0, m.Scope)
	}
	var valid int
	if err == nil {
		err = tx.QueryRowContext(ctx, `SELECT length(trim(actor))>0 AND length(trim(reason))>0 AND length(trim(policy_version))>0 FROM membership_events WHERE event_id=?`, m.Event).Scan(&valid)
	}
	if err == nil && valid != 1 {
		err = errErasureBasisAtom
	}
	if err == nil && m.Revision > 1 {
		err = erasureBasisBoundedRow(ctx, tx, `SELECT count(*),0 FROM membership_events WHERE atom_id=? AND scope_id=? AND revision=?`, 0, m.Atom, m.Scope, m.Revision-1)
	}
	if err == nil {
		m.NativeInputsHash, err = erasureBasisAtomBytesHash(ctx, tx, "membership_events", "json_array(actor,reason,policy_version)", m.Event)
	}
	return m, err
}

// Forward capture commitments bind exact existing native bytes. They are not
// invented original admission fingerprints. Each dependency allocation is 4KiB;
// no cumulative history/payload limit is imposed on legacy retained envelopes.
func erasureBasisAtomBytesHash(ctx context.Context, tx erasureBasisReader, family, column string, id any) (string, error) {
	if !(family == "atoms" && slices.Contains([]string{"content", "provenance", "session_id"}, column) || family == "events" && column == "payload" || family == "membership_events" && column == "json_array(actor,reason,policy_version)") {
		return "", errErasureBasisAtom
	}
	keyColumn := "id"
	if family == "membership_events" {
		keyColumn = "event_id"
	}
	var size int64
	err := tx.QueryRowContext(ctx, `SELECT length(CAST(`+column+` AS BLOB)) FROM `+family+` WHERE `+keyColumn+`=?`, id).Scan(&size)
	if err != nil {
		return "", err
	}
	if size < 0 {
		return "", errErasureBasisAtom
	}
	h := sha256.New()
	for offset := int64(0); offset < size; {
		if err = ctx.Err(); err != nil {
			return "", err
		}
		length := min(int64(4096), size-offset)
		var part []byte
		err = tx.QueryRowContext(ctx, `SELECT substr(CAST(`+column+` AS BLOB),?,?) FROM `+family+` WHERE `+keyColumn+`=?`, offset+1, length, id).Scan(&part)
		if err != nil {
			return "", err
		}
		if int64(len(part)) != length {
			return "", errErasureBasisAtom
		}
		_, _ = h.Write(part)
		offset += length
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// The immutable GC seal binds the marker to its exact native copy and original
// receipt/object identity. It does not reconstruct erased original payloads.
type erasureBasisAtomRedactionMetadata struct {
	Receipt      string `json:"receipt_id"`
	CopyRevision int64  `json:"copy_revision"`
	PayloadBytes int64  `json:"original_payload_bytes"`
	At           int64  `json:"redacted_at"`
}

func erasureBasisAtomRedaction(ctx context.Context, tx erasureBasisReader, kind, id string, revision int64) (*erasureBasisAtomRedactionMetadata, error) {
	var table, column, key, body string
	switch kind {
	case "atom":
		table, column, key = "atoms", "content", "id"
		body = "n.content=m.marker AND n.provenance=m.marker AND n.revision=m.copy_revision"
	case "atom_event":
		table, column, key = "events", "payload", "id"
		body = "n.payload=m.marker AND n.atom_revision=m.copy_revision"
	case "atom_profile":
		table, column, key = "atom_value_profiles", "profile", "atom_id"
		body = "n.profile=m.marker"
	default:
		return nil, errErasureBasisAtom
	}
	var count, marker int
	err := tx.QueryRowContext(ctx, `SELECT count(*) FROM erasure_atom_redactions WHERE copy_kind=? AND copy_id=? AND copy_revision=?`, kind, id, revision).Scan(&count)
	if err != nil {
		return nil, err
	}
	if count == 0 {
		err = tx.QueryRowContext(ctx, `SELECT CASE WHEN json_valid(`+column+`) THEN coalesce(json_extract(`+column+`,'$.type')='quipu.erasure-redaction/1',0) ELSE 0 END FROM `+table+` WHERE `+key+`=?`, id).Scan(&marker)
		if err == nil && marker != 0 {
			err = errErasureBasisAtom
		}
		return nil, err
	}
	if count != 1 {
		return nil, errErasureBasisAtom
	}
	// Bounds are checked before any seal strings are hydrated.
	err = erasureBasisBoundedRow(ctx, tx, `SELECT count(*),coalesce(max(max(length(CAST(receipt_id AS BLOB)),length(CAST(object_id AS BLOB)),length(CAST(copy_id AS BLOB)),length(CAST(marker AS BLOB)))),0) FROM erasure_atom_redactions WHERE copy_kind=? AND copy_id=? AND copy_revision=?`, 512, kind, id, revision)
	if err != nil {
		return nil, err
	}
	var valid int
	err = tx.QueryRowContext(ctx, `SELECT count(*) FROM erasure_atom_redactions m JOIN erasure_receipts r ON r.receipt_id=m.receipt_id JOIN erasure_objects o ON o.receipt_id=m.receipt_id AND o.object_kind=m.object_kind AND o.object_id=m.object_id AND o.object_revision=m.object_revision JOIN erasure_atom_copies c ON c.receipt_id=m.receipt_id AND c.object_kind=m.object_kind AND c.object_id=m.object_id AND c.object_revision=m.object_revision AND c.copy_kind=m.copy_kind AND c.copy_id=m.copy_id AND c.copy_revision=m.copy_revision JOIN `+table+` n ON n.`+key+`=m.copy_id WHERE m.copy_kind=? AND m.copy_id=? AND m.copy_revision=? AND m.payload_bytes BETWEEN 0 AND 131072 AND m.redacted_at>0 AND r.recorded_at<=m.redacted_at AND m.marker=json_object('type','quipu.erasure-redaction/1','receipt_id',m.receipt_id) AND `+body, kind, id, revision).Scan(&valid)
	if err != nil {
		return nil, err
	}
	if valid != 1 {
		return nil, errErasureBasisAtom
	}
	var m erasureBasisAtomRedactionMetadata
	err = tx.QueryRowContext(ctx, `SELECT receipt_id,copy_revision,payload_bytes,redacted_at FROM erasure_atom_redactions WHERE copy_kind=? AND copy_id=? AND copy_revision=?`, kind, id, revision).Scan(&m.Receipt, &m.CopyRevision, &m.PayloadBytes, &m.At)
	return &m, err
}

func captureErasureBasisAtom(ctx context.Context, tx *sql.Tx, family, nativeKey string) (erasureBasisSourceFact, error) {
	var reader erasureBasisReader
	if tx != nil {
		reader = erasureBasisSQLTx{tx: tx}
	}
	return captureErasureBasisAtomUsing(ctx, reader, family, nativeKey)
}
