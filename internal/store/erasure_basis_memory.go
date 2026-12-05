package store

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"slices"

	"github.com/ajadi/quipu3/internal/domain"
	"github.com/ajadi/quipu3/internal/scopepolicy"
)

// Native capture only: no write authorization, publication or original issuance
// is manufactured here. Retained materialized edges survive operational GC.
type erasureBasisMemoryMetadata struct {
	Version                  int                          `json:"version"`
	Receipt                  string                       `json:"receipt_id"`
	Binding                  *erasureBasisMemoryBinding   `json:"binding,omitempty"`
	Applied                  int64                        `json:"applied_at,omitempty"`
	BodyHash                 string                       `json:"body_hash,omitempty"`
	BodyBytes                int64                        `json:"body_bytes,omitempty"`
	SourceHash               string                       `json:"source_references_hash,omitempty"`
	Redaction                *erasureBasisMemoryRedaction `json:"redaction,omitempty"`
	Kind                     string                       `json:"kind,omitempty"`
	Target                   string                       `json:"target_id,omitempty"`
	Revision                 int64                        `json:"revision,omitempty"`
	OutputProvenanceRedacted bool                         `json:"output_provenance_redacted,omitempty"`
}
type erasureBasisMemoryBinding struct {
	Principal             string                       `json:"principal"`
	Namespace             string                       `json:"source_namespace"`
	Fingerprint           string                       `json:"fingerprint"`
	Memberships           []string                     `json:"memberships"`
	Project               string                       `json:"current_project"`
	Epoch                 int64                        `json:"policy_epoch"`
	Grants                map[string]scopepolicy.Grant `json:"grants"`
	Configuration         string                       `json:"configuration_fingerprint"`
	ConfigurationRevision int64                        `json:"configuration_revision"`
	Admitted              int64                        `json:"admitted_at"`
}
type erasureBasisMemoryRedaction struct {
	Receipt string `json:"receipt_id"`
	Bytes   int64  `json:"original_bytes"`
	At      int64  `json:"redacted_at"`
}
type erasureBasisMemoryEdge struct {
	Kind, ID string
	Revision int64
	Output   bool
}

func captureErasureBasisMemoryUsing(ctx context.Context, tx erasureBasisReader, family, nativeKey string) (erasureBasisSourceFact, error) {
	var zero erasureBasisSourceFact
	if err := ctx.Err(); err != nil {
		return zero, err
	}
	if tx == nil || !slices.Contains([]string{"memory_ingest_bindings", "memory_policy_effects", "memory_policy_candidates", "memory_effect_references", "memory_effect_outputs"}, family) {
		return zero, errErasureBasisSource
	}
	parts, err := decodeErasureBasisNativeKey(ctx, family, nativeKey)
	if err != nil {
		return zero, err
	}
	id := parts[0].(string)
	if domain.ValidateID(id) != nil {
		return zero, errErasureBasisSource
	}
	f := erasureBasisSourceFact{Family: family, NativeKey: nativeKey, Relations: []erasureBasisSourceRelation{}}
	m := erasureBasisMemoryMetadata{Version: 1, Receipt: id}
	add := func(predicate, target string, revision int64, parts ...any) error {
		r, e := erasureBasisRelation(ctx, predicate, target, revision, parts...)
		if e == nil {
			f.Relations = append(f.Relations, r)
		}
		return e
	}
	receipt := id
	if family == "memory_policy_candidates" {
		err = erasureBasisBoundedRow(ctx, tx, `SELECT count(*),coalesce(max(length(receipt_id)),0) FROM memory_policy_candidates WHERE atom_id=?`, 36, id)
		if err == nil {
			err = tx.QueryRowContext(ctx, `SELECT receipt_id FROM memory_policy_candidates WHERE atom_id=?`, id).Scan(&receipt)
		}
		if err != nil || domain.ValidateID(receipt) != nil {
			if err == nil {
				err = errErasureBasisSource
			}
			return zero, err
		}
		m.Receipt = receipt
	}
	b, err := erasureBasisMemoryReadBinding(ctx, tx, receipt)
	if err != nil {
		return zero, err
	}
	m.Binding = &b
	if err = add("origin", "intake_events", 1, receipt); err != nil {
		return zero, err
	}
	if family != "memory_ingest_bindings" {
		if err = add("admission", "memory_ingest_bindings", 0, receipt); err != nil {
			return zero, err
		}
		var edges []erasureBasisMemoryEdge
		edges, m.Applied, err = erasureBasisMemoryEdges(ctx, tx, receipt)
		if err != nil {
			return zero, err
		}
		effectHash, effectBytes, effectRedaction, err := erasureBasisMemoryBody(ctx, tx, "memory_policy_effects", "receipt_id", "effect", "memory_effect", receipt)
		if err != nil {
			return zero, err
		}
		if effectRedaction == nil {
			var valid bool
			err = tx.QueryRowContext(ctx, `SELECT json_extract(effect,'$.receipt_id')=? AND json_extract(effect,'$.configuration_revision')=? AND json_extract(effect,'$.configuration_fingerprint')=? FROM memory_policy_effects WHERE receipt_id=?`, receipt, b.ConfigurationRevision, b.Configuration, receipt).Scan(&valid)
			if err == nil && !valid {
				err = errErasureBasisSource
			}
			if err == nil {
				err = erasureBasisMemoryReferenceEquation(ctx, tx, receipt)
			}
			if err == nil {
				m.OutputProvenanceRedacted, err = erasureBasisMemoryOutputEquation(ctx, tx, receipt)
			}
			if err != nil {
				return zero, err
			}
		}
		switch family {
		case "memory_policy_effects":
			m.BodyHash, m.BodyBytes, m.Redaction = effectHash, effectBytes, effectRedaction
			for _, e := range edges {
				if err != nil {
					break
				}
				err = add("reference", "memory_effect_references", 0, receipt, e.Kind, e.ID, e.Revision)
				if err == nil && e.Output {
					err = add("output", "memory_effect_outputs", 0, receipt, e.ID, e.Revision)
				}
			}
		case "memory_policy_candidates":
			m.BodyHash, m.BodyBytes, m.Redaction, err = erasureBasisMemoryBody(ctx, tx, "memory_policy_candidates", "atom_id", "candidate", "memory_candidate", id)
			if err == nil {
				m.SourceHash, _, err = erasureBasisMemoryHash(ctx, tx, `SELECT length(CAST(source_references AS BLOB)) FROM memory_policy_candidates WHERE atom_id=?`, `SELECT substr(CAST(source_references AS BLOB),?,8192) FROM memory_policy_candidates WHERE atom_id=?`, id)
			}
			if err == nil {
				err = erasureBasisMemoryCandidate(ctx, tx, id, receipt, edges, m.Redaction != nil)
			}
			if err == nil {
				err = add("effect", "memory_policy_effects", 0, receipt)
			}
			if err == nil {
				// The materialized output retains the original revision. A later
				// candidate head must not replace this immutable event identity.
				var revision int64
				for _, edge := range edges {
					if edge.Kind == "atom" && edge.ID == id && edge.Output {
						if revision != 0 {
							return zero, errErasureBasisSource
						}
						revision = edge.Revision
					}
				}
				if revision <= 0 {
					return zero, errErasureBasisSource
				}
				var event string
				err = tx.QueryRowContext(ctx, `SELECT id FROM events WHERE atom_id=? AND atom_revision=?`, id, revision).Scan(&event)
				if err == nil {
					err = add("candidate", "events", revision, event)
				}
			}
		case "memory_effect_references", "memory_effect_outputs":
			var kind, target string
			var rev int64
			if family == "memory_effect_references" {
				kind, target, rev = parts[1].(string), parts[2].(string), parts[3].(int64)
			} else {
				kind, target, rev = "atom", parts[1].(string), parts[2].(int64)
			}
			matched := false
			for _, e := range edges {
				if e.Kind == kind && e.ID == target && e.Revision == rev && (family == "memory_effect_references" || e.Output) {
					matched = true
				}
			}
			if !matched {
				return zero, errErasureBasisSource
			}
			m.Kind, m.Target, m.Revision = kind, target, rev
			err = add("effect", "memory_policy_effects", 0, receipt)
			if err == nil {
				err = erasureBasisMemoryTarget(ctx, tx, kind, target, rev)
			}
			if err == nil {
				if kind == "evidence" {
					err = add("source", "evidence_records", 1, target)
				} else {
					var event string
					err = tx.QueryRowContext(ctx, `SELECT id FROM events WHERE atom_id=? AND atom_revision=?`, target, rev).Scan(&event)
					if err == nil {
						err = add("source", "events", rev, event)
					}
				}
			}
			if err == nil && family == "memory_effect_outputs" {
				err = add("reference", "memory_effect_references", 0, receipt, "atom", target, rev)
			}
		}
		if err != nil {
			return zero, err
		}
	}
	if err != nil {
		return zero, err
	}
	if m.Redaction != nil {
		kind := "memory_effect"
		copyID := receipt
		if family == "memory_policy_candidates" {
			kind, copyID = "memory_candidate", id
		}
		if err = add("redaction", "erasure_operational_redactions", 0, kind, copyID, int64(1)); err != nil {
			return zero, err
		}
	}
	f.Metadata, err = json.Marshal(m)
	if err != nil {
		return zero, err
	}
	f.MetadataHash = knowledgeHash(f.Metadata)
	return f, nil
}

func erasureBasisMemoryReadBinding(ctx context.Context, tx erasureBasisReader, id string) (erasureBasisMemoryBinding, error) {
	var m erasureBasisMemoryBinding
	err := erasureBasisBoundedRow(ctx, tx, `SELECT count(*),coalesce(max(max(length(CAST(principal AS BLOB)),length(CAST(source_namespace AS BLOB)),length(CAST(current_project AS BLOB)),length(fingerprint),length(configuration_fingerprint))),0) FROM memory_ingest_bindings WHERE receipt_id=?`, 256, id)
	if err != nil {
		return m, err
	}
	err = tx.QueryRowContext(ctx, `SELECT principal,source_namespace,fingerprint,current_project,policy_epoch,configuration_fingerprint,configuration_revision,admitted_at FROM memory_ingest_bindings WHERE receipt_id=?`, id).Scan(&m.Principal, &m.Namespace, &m.Fingerprint, &m.Project, &m.Epoch, &m.Configuration, &m.ConfigurationRevision, &m.Admitted)
	if err != nil {
		return m, err
	}
	if !ValidIntakeNamespace(m.Namespace) || !validSHA256(m.Fingerprint) || !validSHA256(m.Configuration) || m.Epoch < 1 || m.ConfigurationRevision < 1 || m.Admitted <= 0 || !scopepolicy.Text(m.Principal) || !scopepolicy.ScopeID(m.Project) {
		return m, errErasureBasisSource
	}
	var count, max int
	err = tx.QueryRowContext(ctx, `SELECT count(*),coalesce(max(length(CAST(value AS BLOB))),0) FROM memory_ingest_bindings,json_each(memberships) WHERE receipt_id=? AND json_each.type='text'`, id).Scan(&count, &max)
	if err != nil {
		return m, err
	}
	if count < 1 || count > 16 || max > 128 {
		return m, errErasureBasisSource
	}
	rows, err := tx.QueryContext(ctx, `SELECT value FROM memory_ingest_bindings,json_each(memberships) WHERE receipt_id=? ORDER BY json_each.key`, id)
	if err != nil {
		return m, err
	}
	for rows.Next() {
		var s string
		if err = rows.Scan(&s); err != nil {
			break
		}
		m.Memberships = append(m.Memberships, s)
	}
	if err == nil {
		err = rows.Err()
	}
	rows.Close()
	if err != nil {
		return m, err
	}
	if !slices.IsSorted(m.Memberships) || len(slices.Compact(slices.Clone(m.Memberships))) != len(m.Memberships) {
		return m, errErasureBasisSource
	}
	// Native Grant is a closed typed authority output. Bounds are per producer
	// string input, not an arbitrary cap on the serialized JSON document.
	err = tx.QueryRowContext(ctx, `SELECT count(*),coalesce(max(max(length(CAST(j.key AS BLOB)),length(CAST(json_extract(j.value,'$.id') AS BLOB)),length(CAST(json_extract(j.value,'$.principal') AS BLOB)),length(CAST(json_extract(j.value,'$.scope') AS BLOB)),length(CAST(json_extract(j.value,'$.operation') AS BLOB)),length(CAST(json_extract(j.value,'$.policy_version') AS BLOB)),length(CAST(json_extract(j.value,'$.issued_at') AS BLOB)),length(CAST(json_extract(j.value,'$.expires_at') AS BLOB)))),0) FROM memory_ingest_bindings n,json_each(n.grants) j WHERE n.receipt_id=?`, id).Scan(&count, &max)
	if err != nil {
		return m, err
	}
	if count != len(m.Memberships) || max > 512 {
		return m, errErasureBasisSource
	}
	// Extract only the declared grant fields; untrusted extra JSON keys are not
	// hydrated and never become authority. Preserve issued/expiry UTC timestamps.
	rows, err = tx.QueryContext(ctx, `SELECT j.key,json_object('id',json_extract(j.value,'$.id'),'principal',json_extract(j.value,'$.principal'),'scope',json_extract(j.value,'$.scope'),'operation',json_extract(j.value,'$.operation'),'policy_version',json_extract(j.value,'$.policy_version'),'revision',json_extract(j.value,'$.revision'),'issued_at',json_extract(j.value,'$.issued_at'),'expires_at',json_extract(j.value,'$.expires_at'),'active',json(CASE WHEN json_extract(j.value,'$.active')=1 THEN 'true' ELSE 'false' END)) FROM memory_ingest_bindings n,json_each(n.grants) j WHERE n.receipt_id=? ORDER BY j.key`, id)
	if err != nil {
		return m, err
	}
	m.Grants = map[string]scopepolicy.Grant{}
	for rows.Next() {
		var s, raw string
		var g scopepolicy.Grant
		if err = rows.Scan(&s, &raw); err != nil {
			break
		}
		if json.Unmarshal([]byte(raw), &g) != nil || !slices.Contains(m.Memberships, s) || g.Principal != m.Principal || g.Scope != s || g.Revision < 1 || !scopepolicy.Text(g.ID) || g.Operation != "write" || g.PolicyVersion != scopepolicy.Version || !g.Active || g.IssuedAt.IsZero() || !g.ExpiresAt.After(g.IssuedAt) {
			err = errErasureBasisSource
			break
		}
		m.Grants[s] = g
	}
	if err == nil {
		err = rows.Err()
	}
	rows.Close()
	if err != nil {
		return m, err
	}
	intake, _, err := erasureBasisReadIntake(ctx, tx, id)
	var scopes []string
	if err == nil && (intake.Namespace != m.Namespace || intake.Fingerprint != m.Fingerprint || json.Unmarshal([]byte(intake.Scopes), &scopes) != nil || !slices.Equal(scopes, m.Memberships)) {
		err = errErasureBasisSource
	}
	return m, err
}

// Streaming preserves arbitrary producer-valid body size without a new lifetime
// quota. Each application hydration is at most 8192 bytes; cancellation is checked
// at every chunk. This is not a persisted worker cursor or a bounded CPU claim.
func erasureBasisMemoryHash(ctx context.Context, tx erasureBasisReader, sizeSQL, chunkSQL, id string) (string, int64, error) {
	var n int64
	if err := tx.QueryRowContext(ctx, sizeSQL, id).Scan(&n); err != nil {
		return "", 0, err
	}
	if n < 0 {
		return "", 0, errErasureBasisSource
	}
	h := sha256.New()
	for at := int64(1); at <= n; at += 8192 {
		if err := ctx.Err(); err != nil {
			return "", 0, err
		}
		var b []byte
		if err := tx.QueryRowContext(ctx, chunkSQL, at, id).Scan(&b); err != nil {
			return "", 0, err
		}
		want := int64(8192)
		if n-at+1 < want {
			want = n - at + 1
		}
		if int64(len(b)) != want {
			return "", 0, errErasureBasisSource
		}
		h.Write(b)
	}
	return hex.EncodeToString(h.Sum(nil)), n, nil
}

func erasureBasisMemoryBody(ctx context.Context, tx erasureBasisReader, table, key, body, kind, id string) (string, int64, *erasureBasisMemoryRedaction, error) {
	var count int
	err := tx.QueryRowContext(ctx, `SELECT count(*) FROM erasure_operational_redactions WHERE copy_kind=? AND copy_id=? AND copy_revision=1`, kind, id).Scan(&count)
	if err != nil {
		return "", 0, nil, err
	}
	if count == 0 {
		var marker bool
		err = tx.QueryRowContext(ctx, `SELECT coalesce(json_extract(`+body+`,'$.type')='quipu.erasure-redaction/1',0) FROM `+table+` WHERE `+key+`=?`, id).Scan(&marker)
		if err != nil {
			return "", 0, nil, err
		}
		if marker {
			return "", 0, nil, errErasureBasisSource
		}
		hash, n, e := erasureBasisMemoryHash(ctx, tx, `SELECT length(CAST(`+body+` AS BLOB)) FROM `+table+` WHERE `+key+`=?`, `SELECT substr(CAST(`+body+` AS BLOB),?,8192) FROM `+table+` WHERE `+key+`=?`, id)
		return hash, n, nil, e
	}
	if count != 1 {
		return "", 0, nil, errErasureBasisSource
	}
	err = erasureBasisBoundedRow(ctx, tx, `SELECT count(*),coalesce(max(max(length(receipt_id),length(object_id),length(copy_id),length(marker))),0) FROM erasure_operational_redactions WHERE copy_kind=? AND copy_id=? AND copy_revision=1`, 512, kind, id)
	if err != nil {
		return "", 0, nil, err
	}
	var matched int
	err = tx.QueryRowContext(ctx, `SELECT count(*) FROM erasure_operational_redactions z JOIN erasure_receipts r ON r.receipt_id=z.receipt_id JOIN erasure_objects o ON o.receipt_id=z.receipt_id AND o.object_kind=z.object_kind AND o.object_id=z.object_id AND o.object_revision=z.object_revision JOIN erasure_operational_copies c ON c.receipt_id=z.receipt_id AND c.object_kind=z.object_kind AND c.object_id=z.object_id AND c.object_revision=z.object_revision AND c.copy_kind=z.copy_kind AND c.copy_id=z.copy_id AND c.copy_revision=z.copy_revision JOIN `+table+` n ON n.`+key+`=z.copy_id WHERE z.copy_kind=? AND z.copy_id=? AND z.copy_revision=1 AND z.object_kind=z.copy_kind AND z.object_id=z.copy_id AND z.object_revision=1 AND z.payload_bytes BETWEEN 0 AND 131072 AND z.redacted_at>0 AND r.recorded_at<=z.redacted_at AND z.marker=json_object('type','quipu.erasure-redaction/1','receipt_id',z.receipt_id) AND n.`+body+`=z.marker`, kind, id).Scan(&matched)
	if err != nil {
		return "", 0, nil, err
	}
	if matched != 1 {
		return "", 0, nil, errErasureBasisSource
	}
	var m erasureBasisMemoryRedaction
	err = tx.QueryRowContext(ctx, `SELECT receipt_id,payload_bytes,redacted_at FROM erasure_operational_redactions WHERE copy_kind=? AND copy_id=? AND copy_revision=1`, kind, id).Scan(&m.Receipt, &m.Bytes, &m.At)
	return "", 0, &m, err
}

func erasureBasisMemoryEdges(ctx context.Context, tx erasureBasisReader, id string) ([]erasureBasisMemoryEdge, int64, error) {
	var at int64
	err := tx.QueryRowContext(ctx, `SELECT applied_at FROM memory_policy_effects WHERE receipt_id=?`, id).Scan(&at)
	if err != nil {
		return nil, 0, err
	}
	if at <= 0 {
		return nil, 0, errErasureBasisSource
	}
	var count, outputs, max int
	err = tx.QueryRowContext(ctx, `SELECT count(*),coalesce(max(max(length(kind),length(target_id))),0),(SELECT count(*) FROM memory_effect_outputs WHERE receipt_id=?) FROM memory_effect_references WHERE receipt_id=?`, id, id).Scan(&count, &max, &outputs)
	if err != nil {
		return nil, 0, err
	}
	if count < 1 || count > 256 || outputs > 256 || max > 36 {
		return nil, 0, errErasureBasisSource
	}
	var orphan bool
	err = tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM memory_effect_outputs o WHERE o.receipt_id=? AND NOT EXISTS(SELECT 1 FROM memory_effect_references r WHERE r.receipt_id=o.receipt_id AND r.kind='atom' AND r.target_id=o.atom_id AND r.revision=o.revision))`, id).Scan(&orphan)
	if err != nil {
		return nil, 0, err
	}
	if orphan {
		return nil, 0, errErasureBasisSource
	}
	rows, err := tx.QueryContext(ctx, `SELECT kind,target_id,revision,EXISTS(SELECT 1 FROM memory_effect_outputs o WHERE o.receipt_id=r.receipt_id AND r.kind='atom' AND o.atom_id=r.target_id AND o.revision=r.revision) FROM memory_effect_references r WHERE receipt_id=? ORDER BY kind,target_id,revision`, id)
	if err != nil {
		return nil, 0, err
	}
	edges := []erasureBasisMemoryEdge{}
	for rows.Next() {
		var e erasureBasisMemoryEdge
		if err = rows.Scan(&e.Kind, &e.ID, &e.Revision, &e.Output); err != nil {
			break
		}
		if domain.ValidateID(e.ID) != nil || e.Revision < 1 || (e.Kind != "atom" && e.Kind != "evidence") || (e.Kind == "evidence" && e.Revision != 1) {
			err = errErasureBasisSource
			break
		}
		edges = append(edges, e)
	}
	if err == nil {
		err = rows.Err()
	}
	rows.Close()
	if err != nil {
		return nil, 0, err
	}
	own := false
	for _, e := range edges {
		if e.Kind == "evidence" && e.ID == id && e.Revision == 1 {
			own = true
		}
		if err = erasureBasisMemoryTarget(ctx, tx, e.Kind, e.ID, e.Revision); err != nil {
			return nil, 0, err
		}
	}
	if !own {
		return nil, 0, errErasureBasisSource
	}
	return edges, at, nil
}

func erasureBasisMemoryTarget(ctx context.Context, tx erasureBasisReader, kind, id string, revision int64) error {
	if kind == "evidence" {
		_, _, err := erasureBasisReadEvidence(ctx, tx, id)
		return err
	}
	if err := erasureBasisBoundedRow(ctx, tx, `SELECT count(*),coalesce(max(length(e.id)),0) FROM events e JOIN atoms a ON a.id=e.atom_id WHERE e.atom_id=? AND e.atom_revision=? AND a.revision>=e.atom_revision`, 36, id, revision); err != nil {
		return err
	}
	var event string
	if err := tx.QueryRowContext(ctx, `SELECT id FROM events WHERE atom_id=? AND atom_revision=?`, id, revision).Scan(&event); err != nil {
		return err
	}
	key, err := encodeErasureBasisNativeKey(ctx, "events", []any{event})
	if err != nil {
		return err
	}
	_, err = captureErasureBasisAtomUsing(ctx, tx, "events", key)
	return err
}

func erasureBasisMemoryReferenceEquation(ctx context.Context, tx erasureBasisReader, id string) error {
	var mismatch bool
	err := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT kind,target_id,revision FROM memory_effect_reference_values WHERE receipt_id=? EXCEPT SELECT kind,target_id,revision FROM memory_effect_references WHERE receipt_id=?) OR EXISTS(SELECT kind,target_id,revision FROM memory_effect_references WHERE receipt_id=? EXCEPT SELECT kind,target_id,revision FROM memory_effect_reference_values WHERE receipt_id=?)`, id, id, id, id).Scan(&mismatch)
	if err == nil && mismatch {
		err = errErasureBasisSource
	}
	return err
}

// The native output view depends on creation provenance. Event GC removes that
// provenance, while immutable materialized outputs remain. Capture those as
// retained bindings, never as a reconstructed original creation claim.
func erasureBasisMemoryOutputEquation(ctx context.Context, tx erasureBasisReader, id string) (bool, error) {
	var redacted, invalid bool
	err := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM memory_policy_effects n,json_each(n.effect,'$.graph.entities') j JOIN events e ON e.atom_id=json_extract(j.value,'$.id') AND e.atom_revision=1 AND e.kind='created' AND e.payload_version=1 WHERE n.receipt_id=? AND EXISTS(SELECT 1 FROM erasure_atom_redactions z WHERE z.copy_kind='atom_event' AND z.copy_id=e.id AND z.copy_revision=1))`, id).Scan(&redacted)
	if err != nil {
		return false, err
	}
	// Original outputs must be present. Surplus retained rows require an exact
	// graph entity edge with a sealed creation event; Target validates its marker.
	err = tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT atom_id,revision FROM memory_effect_output_values WHERE receipt_id=? EXCEPT SELECT atom_id,revision FROM memory_effect_outputs WHERE receipt_id=?) OR EXISTS(SELECT 1 FROM memory_effect_outputs o WHERE o.receipt_id=? AND NOT EXISTS(SELECT 1 FROM memory_effect_output_values v WHERE v.receipt_id=o.receipt_id AND v.atom_id=o.atom_id AND v.revision=o.revision) AND NOT EXISTS(SELECT 1 FROM memory_policy_effects n,json_each(n.effect,'$.graph.entities') j JOIN events e ON e.atom_id=json_extract(j.value,'$.id') AND e.atom_revision=1 AND e.kind='created' AND e.payload_version=1 JOIN erasure_atom_redactions z ON z.copy_kind='atom_event' AND z.copy_id=e.id AND z.copy_revision=1 WHERE n.receipt_id=o.receipt_id AND json_extract(j.value,'$.id')=o.atom_id AND json_extract(j.value,'$.version')=o.revision))`, id, id, id).Scan(&invalid)
	if err == nil && invalid {
		err = errErasureBasisSource
	}
	return redacted, err
}

func erasureBasisMemoryCandidate(ctx context.Context, tx erasureBasisReader, id, receipt string, edges []erasureBasisMemoryEdge, redacted bool) error {
	// Source references are never scrubbed. At most 16 source Evidence references
	// are produced by memorySourceAuthority, each UUID / revision1.
	var count, max int
	err := tx.QueryRowContext(ctx, `SELECT count(*),coalesce(max(max(length(json_extract(j.value,'$.kind')),length(json_extract(j.value,'$.id')))),0) FROM memory_policy_candidates n,json_each(n.source_references) j WHERE n.atom_id=?`, id).Scan(&count, &max)
	if err != nil {
		return err
	}
	if count < 1 || count > 16 || max > 36 {
		return errErasureBasisSource
	}
	var invalid bool
	err = tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM memory_policy_candidates n,json_each(n.source_references) j WHERE n.atom_id=? AND (coalesce(json_extract(j.value,'$.kind'),'')!='evidence' OR coalesce(json_extract(j.value,'$.version'),0)!=1 OR NOT EXISTS(SELECT 1 FROM memory_effect_references r WHERE r.receipt_id=n.receipt_id AND r.kind='evidence' AND r.target_id=json_extract(j.value,'$.id') AND r.revision=1))) OR NOT EXISTS(SELECT 1 FROM memory_policy_candidates n,json_each(n.source_references) j WHERE n.atom_id=? AND json_extract(j.value,'$.id')=?)`, id, id, receipt).Scan(&invalid)
	if err != nil {
		return err
	}
	if invalid {
		return errErasureBasisSource
	}
	output := false
	for _, e := range edges {
		if e.Kind == "atom" && e.ID == id && e.Output {
			output = true
		}
	}
	if !output {
		return errErasureBasisSource
	}
	// Original candidate identity is deterministic even after either body is GC'd.
	var namespace, event string
	err = tx.QueryRowContext(ctx, `SELECT source_namespace,event_id FROM intake_events WHERE receipt_id=?`, receipt).Scan(&namespace, &event)
	if err != nil {
		return err
	}
	if MemoryCandidateID(namespace, event) != id {
		return errErasureBasisSource
	}
	var distinct int
	err = tx.QueryRowContext(ctx, `SELECT count(DISTINCT json_extract(j.value,'$.id')) FROM memory_policy_candidates n,json_each(n.source_references) j WHERE n.atom_id=?`, id).Scan(&distinct)
	if err != nil {
		return err
	}
	if distinct != count {
		return errErasureBasisSource
	}
	var erasedEffect bool
	err = tx.QueryRowContext(ctx, `SELECT coalesce(json_extract(effect,'$.type')='quipu.erasure-redaction/1',0) FROM memory_policy_effects WHERE receipt_id=?`, receipt).Scan(&erasedEffect)
	if err != nil {
		return err
	}
	if !erasedEffect {
		err = tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT json_extract(j.value,'$.kind'),json_extract(j.value,'$.id'),json_extract(j.value,'$.version') FROM memory_policy_candidates n,json_each(n.source_references) j WHERE n.atom_id=? EXCEPT SELECT json_extract(j.value,'$.kind'),json_extract(j.value,'$.id'),json_extract(j.value,'$.version') FROM memory_policy_effects n,json_each(n.effect,'$.sources') j WHERE n.receipt_id=?) OR EXISTS(SELECT json_extract(j.value,'$.kind'),json_extract(j.value,'$.id'),json_extract(j.value,'$.version') FROM memory_policy_effects n,json_each(n.effect,'$.sources') j WHERE n.receipt_id=? EXCEPT SELECT json_extract(j.value,'$.kind'),json_extract(j.value,'$.id'),json_extract(j.value,'$.version') FROM memory_policy_candidates n,json_each(n.source_references) j WHERE n.atom_id=?)`, id, receipt, receipt, id).Scan(&invalid)
		if err != nil {
			return err
		}
		if invalid {
			return errErasureBasisSource
		}
	} else {
		if _, _, _, err = erasureBasisMemoryBody(ctx, tx, "memory_policy_effects", "receipt_id", "effect", "memory_effect", receipt); err != nil {
			return err
		}
	}
	_ = redacted // Never decode an erased candidate as original semantic evidence.
	return nil
}

func captureErasureBasisMemory(ctx context.Context, tx *sql.Tx, family, nativeKey string) (erasureBasisSourceFact, error) {
	var reader erasureBasisReader
	if tx != nil {
		reader = erasureBasisSQLTx{tx: tx}
	}
	return captureErasureBasisMemoryUsing(ctx, reader, family, nativeKey)
}
