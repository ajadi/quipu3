package store

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"reflect"
	"slices"

	"github.com/ajadi/quipu3/internal/domain"
)

// Field order is the retained session manifest's canonical wire order.
type soloIntegrityPendingEffectEntry struct {
	SessionID      string              `json:"session_id"`
	Ordinal        int64               `json:"ordinal"`
	AdmissionID    string              `json:"admission_id"`
	Consumer       string              `json:"consumer"`
	Kind           string              `json:"effect_kind"`
	Target         string              `json:"target_ref_id"`
	Revision       int64               `json:"target_revision"`
	OriginKind     string              `json:"origin_kind"`
	OriginID       string              `json:"origin_id"`
	OriginRevision int64               `json:"origin_revision"`
	Fields         string              `json:"exact_fields_payload_id"`
	Before         *string             `json:"before_payload_id"`
	After          string              `json:"after_payload_id"`
	BeforeDigest   *string             `json:"before_digest"`
	AfterDigest    string              `json:"after_digest"`
	Sources        []soloPayloadSource `json:"sources"`
	SourceCount    int64               `json:"source_count"`
	SourcesDigest  string              `json:"sources_digest"`
}

func soloIntegrityPendingEffect(ctx context.Context, conn *sql.Conn, session string, ordinal int64) (soloIntegrityPendingEffectEntry, bool, error) {
	var v soloIntegrityPendingEffectEntry
	var row, seal, count int64
	err := conn.QueryRowContext(ctx, `SELECT e.rowid,z.rowid,(SELECT count(*) FROM solo_effect_sources s WHERE s.session_id=e.session_id AND s.ordinal=e.ordinal) FROM solo_session_effects e JOIN solo_effect_seals z USING(session_id,ordinal) WHERE e.session_id=? AND e.ordinal=?`, session, ordinal).Scan(&row, &seal, &count)
	if err == sql.ErrNoRows {
		return v, false, nil
	}
	if err != nil || ordinal < 1 || count > 768 {
		return v, false, err
	}
	for _, r := range []struct {
		table string
		row   int64
	}{{"solo_session_effects", row}, {"solo_effect_seals", seal}} {
		ok, e := soloIntegrityPendingRowBounds(ctx, conn, r.table, r.row)
		if e != nil || !ok {
			return v, false, e
		}
	}
	err = conn.QueryRowContext(ctx, `SELECT e.session_id,e.ordinal,e.admission_id,e.consumer,e.effect_kind,e.target_ref_id,e.target_revision,e.origin_kind,e.origin_id,e.origin_revision,e.exact_fields_payload_id,e.before_payload_id,e.after_payload_id,e.before_digest,e.after_digest,z.source_count,z.sources_digest FROM solo_session_effects e JOIN solo_effect_seals z USING(session_id,ordinal) WHERE e.rowid=?`, row).Scan(&v.SessionID, &v.Ordinal, &v.AdmissionID, &v.Consumer, &v.Kind, &v.Target, &v.Revision, &v.OriginKind, &v.OriginID, &v.OriginRevision, &v.Fields, &v.Before, &v.After, &v.BeforeDigest, &v.AfterDigest, &v.SourceCount, &v.SourcesDigest)
	if err != nil || v.SourceCount != count || v.Revision < 1 || v.OriginRevision < 1 || !soloIntegrityPendingHash(v.AfterDigest) || !soloIntegrityPendingHash(v.SourcesDigest) {
		return v, false, err
	}
	ok, err := soloIntegrityPendingAdmission(ctx, conn, v.AdmissionID)
	if err != nil || !ok {
		return v, false, err
	}
	var core, principal, project string
	var epoch int64
	err = conn.QueryRowContext(ctx, `SELECT s.core_id,s.principal,s.project_scope,a.policy_epoch FROM solo_session_admissions a JOIN solo_sessions s USING(session_id) WHERE a.admission_id=? AND a.session_id=? AND a.origin_kind=? AND a.origin_id=?`, v.AdmissionID, session, v.OriginKind, v.OriginID).Scan(&core, &principal, &project, &epoch)
	if err == sql.ErrNoRows {
		return v, false, nil
	}
	if err != nil {
		return v, false, err
	}
	err = conn.QueryRowContext(ctx, `SELECT rowid FROM solo_session_consumers WHERE admission_id=? AND consumer=?`, v.AdmissionID, v.Consumer).Scan(&row)
	if err == sql.ErrNoRows {
		return v, false, nil
	}
	if err != nil {
		return v, false, err
	}
	ok, err = soloIntegrityPendingRowBounds(ctx, conn, "solo_session_consumers", row)
	if err != nil || !ok {
		return v, false, err
	}
	ok, err = soloIntegrityPendingConsumer(ctx, conn, "solo_session_consumers", row)
	if err != nil || !ok {
		return v, false, err
	}
	ok, err = soloIntegrityPendingTarget(ctx, conn, v.Target)
	if err != nil || !ok {
		return v, false, err
	}
	var target domain.SoloTarget
	err = conn.QueryRowContext(ctx, `SELECT target_kind,coalesce(target_id,''),coalesce(project_scope,''),coalesce(state_kind,''),coalesce(entity_id,'') FROM solo_targets WHERE target_ref_id=?`, v.Target).Scan(&target.Kind, &target.ID, &target.ProjectScope, &target.StateKind, &target.EntityID)
	if err != nil {
		return v, false, err
	}
	// Retained redaction cannot turn an unknown effect grammar into a proof.
	if (v.Kind == "create" && target.Kind != "atom") || (v.Kind == "edge" && target.Kind != "relation") || (v.Kind == "field" && target.Kind != "atom" && target.Kind != "relation" && target.Kind != "assertion") || (v.Kind == "state" && target.Kind != "state") || (v.Kind != "create" && v.Kind != "edge" && v.Kind != "field" && v.Kind != "state") {
		return v, false, nil
	}
	if v.Before == nil {
		if v.Kind != "create" || v.BeforeDigest != nil {
			return v, false, nil
		}
	} else if v.BeforeDigest == nil || !soloIntegrityPendingHash(*v.BeforeDigest) {
		return v, false, nil
	}
	ids := []string{v.Fields, v.After}
	if v.Before != nil {
		ids = append(ids, *v.Before)
	}
	payloads := make([]soloPayload, 0, 3)
	union := map[soloPayloadSource]bool{}
	for _, id := range ids {
		p, ss, valid, e := soloIntegrityPendingPayload(ctx, conn, id)
		if e != nil || !valid || p.Core != core || p.Principal != principal || p.Project != project || p.Epoch != epoch {
			return v, false, e
		}
		if id == v.After && p.Digest != v.AfterDigest || v.Before != nil && id == *v.Before && p.Digest != *v.BeforeDigest {
			return v, false, nil
		}
		payloads = append(payloads, p)
		for _, s := range ss {
			union[s] = true
		}
	}
	v.Sources, ok, err = soloIntegrityPendingSources(ctx, conn, `SELECT target_ref_id,revision,role FROM solo_effect_sources WHERE session_id=? AND ordinal=? ORDER BY target_ref_id,revision,role LIMIT 769`, 768, session, ordinal)
	if err != nil || !ok {
		return v, false, err
	}
	raw, _ := json.Marshal(v.Sources)
	if soloDigest(raw) != v.SourcesDigest || len(union) != len(v.Sources) {
		return v, false, nil
	}
	for _, s := range v.Sources {
		if !union[s] {
			return v, false, nil
		}
	}
	// Erasure retains authenticated metadata, without fabricating original bodies.
	for _, p := range payloads {
		if p.State != "present" {
			return v, true, nil
		}
	}
	var fields []string
	if !soloIntegrityPendingValue(payloads[0], &fields) || len(fields) == 0 {
		return v, false, nil
	}
	switch v.Kind {
	case "create", "edge", "field":
		if target.Kind == "assertion" && v.Kind == "field" {
			if len(payloads) != 3 {
				return v, false, nil
			}
			var before, after soloAssertionImage
			if !soloIntegrityPendingValue(payloads[1], &after) || !soloIntegrityPendingValue(payloads[2], &before) || before.AssertionID != target.ID || after.AssertionID != target.ID || int64(after.Version) != v.Revision || after.Version != before.Version+1 || !slices.Equal(fields, []string{"assertion.current_version", "assertion.version"}) {
				return v, false, nil
			}
			return v, true, nil
		}
		if target.Kind != "atom" && target.Kind != "relation" {
			return v, false, nil
		}
		var before, after soloAtomImage
		if !soloIntegrityPendingValue(payloads[1], &after) || !after.Present || after.Atom.ID != target.ID || after.Atom.Revision != v.Revision {
			return v, false, nil
		}
		if v.Before != nil && !soloIntegrityPendingValue(payloads[2], &before) {
			return v, false, nil
		}
		if v.Kind == "create" || v.Kind == "edge" {
			if v.Revision != 1 || !reflect.DeepEqual(before, soloAtomImage{}) || v.Kind == "create" && target.Kind != "atom" || v.Kind == "edge" && target.Kind != "relation" {
				return v, false, nil
			}
		} else if !before.Present || before.Atom.ID != target.ID || before.Atom.Revision+1 != after.Atom.Revision {
			return v, false, nil
		}
		expected, e := soloAtomFields(before, after)
		return v, e == nil && slices.Equal(expected, fields), e
	case "state":
		if target.Kind != "state" || len(payloads) != 3 {
			return v, false, nil
		}
		var before, after soloStateImage
		if !soloIntegrityPendingValue(payloads[1], &after) || !soloIntegrityPendingValue(payloads[2], &before) || after.Revision != v.Revision || after.Revision != before.Revision+1 || !slices.Equal(fields, []string{"revision", "status", "detail", "source_sequence", "updated_at"}) || after.Sequence <= 0 || after.UpdatedAt <= 0 {
			return v, false, nil
		}
		return v, true, nil
	default:
		return v, false, nil
	}
}

// Streaming the canonical array avoids an arbitrary lifetime effect cap.
func soloIntegrityPendingManifest(ctx context.Context, conn *sql.Conn, session string, count int64, digest string) (bool, error) {
	var actual, max int64
	err := conn.QueryRowContext(ctx, `SELECT count(*),coalesce(max(ordinal),0) FROM solo_session_effects WHERE session_id=?`, session).Scan(&actual, &max)
	if err != nil || count < 0 || actual != count || max != count || !soloIntegrityPendingHash(digest) {
		return false, err
	}
	h := sha256.New()
	h.Write([]byte(`{"version":"solo-session-effects/v1","effects":[`))
	bytes := len(`{"version":"solo-session-effects/v1","effects":[`) + 2
	for n := int64(1); n <= count; n++ {
		if err = ctx.Err(); err != nil {
			return false, err
		}
		entry, ok, e := soloIntegrityPendingEffect(ctx, conn, session, n)
		if e != nil || !ok {
			return false, e
		}
		raw, e := json.Marshal(entry)
		if e != nil {
			return false, e
		}
		if n > 1 {
			h.Write([]byte(","))
			bytes++
		}
		bytes += len(raw)
		if bytes > 256*1024 {
			return false, nil
		}
		h.Write(raw)
	}
	h.Write([]byte("]}"))
	return hex.EncodeToString(h.Sum(nil)) == digest, nil
}
