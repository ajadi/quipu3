package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"strings"
)

var errErasureBasisCutover = errors.New("invalid native cutover basis")

// Inert native capture: source declarations refer to the original inventory,
// never to a coincidentally equal current Atom. GC preserves original digests,
// not admission preimages. Publication must stream any unbounded run cohort.
type erasureBasisCutoverField struct {
	Name       string  `json:"name"`
	Text       *string `json:"text,omitempty"`
	Integer    *int64  `json:"integer,omitempty"`
	Null       bool    `json:"null,omitempty"`
	Commitment string  `json:"forward_sha256,omitempty"`
}
type erasureBasisCutoverMetadata struct {
	Fields            []erasureBasisCutoverField `json:"fields"`
	OriginalAvailable bool                       `json:"original_available"`
}
type erasureBasisCutoverSpec struct{ columns, keys string }

func erasureBasisCutoverSpecification(family string) (erasureBasisCutoverSpec, bool) {
	switch family {
	case "cutover_runs":
		return erasureBasisCutoverSpec{cutoverEvidenceColumns[family], "run_id"}, true
	case "cutover_origins":
		return erasureBasisCutoverSpec{cutoverEvidenceColumns[family], "origin_id"}, true
	case "cutover_inputs":
		return erasureBasisCutoverSpec{cutoverEvidenceColumns[family], "run_id,source_id"}, true
	case "cutover_receipts":
		return erasureBasisCutoverSpec{cutoverEvidenceColumns[family], "origin_id,table_name,local_key"}, true
	case "cutover_decisions":
		return erasureBasisCutoverSpec{cutoverEvidenceColumns[family], "run_id,source_id,kind,local_key"}, true
	case "cutover_commits":
		return erasureBasisCutoverSpec{cutoverEvidenceColumns[family], "run_id,sequence"}, true
	case "cutover_receipt_reference_sets":
		return erasureBasisCutoverSpec{"origin_id,table_name,local_key,payload_digest,source_refs", "origin_id,table_name,local_key"}, true
	case "cutover_receipt_references":
		return erasureBasisCutoverSpec{"origin_id,table_name,local_key,source_atom_id,source_atom_revision", "origin_id,table_name,local_key"}, true
	}
	return erasureBasisCutoverSpec{}, false
}
func erasureBasisCutoverRead(ctx context.Context, tx erasureBasisReader, family string, parts []any) (cutoverRow, error) {
	spec, ok := erasureBasisCutoverSpecification(family)
	if !ok {
		return cutoverRow{}, errErasureBasisCutover
	}
	keys := strings.Split(spec.keys, ",")
	if len(parts) != len(keys) {
		return cutoverRow{}, errErasureBasisCutover
	}
	where := make([]string, len(keys))
	for i, k := range keys {
		where[i] = k + "=?"
	}
	clause := strings.Join(where, " AND ")
	cols := strings.Split(spec.columns, ",")
	bounds := make([]string, 0, len(cols))
	for _, c := range cols {
		max := 65536
		switch c {
		case "actor", "reason":
			max = 8192
		case "file_manifest":
			max = 2048
		case "source_refs":
			max = 256
		}
		bounds = append(bounds, "length(CAST("+c+" AS BLOB))>"+erasureBasisCutoverDecimal(max))
	}
	if err := erasureBasisBoundedRow(ctx, tx, "SELECT count(*),coalesce(max(CASE WHEN "+strings.Join(bounds, " OR ")+" THEN 1 ELSE 0 END),0) FROM "+family+" WHERE "+clause, 0, parts...); err != nil {
		return cutoverRow{}, err
	}
	values := make([]any, len(cols))
	dest := make([]any, len(cols))
	for i := range values {
		dest[i] = &values[i]
	}
	if err := tx.QueryRowContext(ctx, "SELECT "+spec.columns+" FROM "+family+" WHERE "+clause, parts...).Scan(dest...); err != nil {
		return cutoverRow{}, err
	}
	row := cutoverRow{Table: family, Values: map[string]any{}}
	for i, c := range cols {
		v := values[i]
		if b, ok := v.([]byte); ok && c != "payload" {
			v = string(b)
		}
		row.Values[c] = v
	}
	if _, ok := row.Values["payload"]; ok {
		if _, blob := row.Values["payload"].([]byte); !blob {
			return cutoverRow{}, errErasureBasisCutover
		}
	}
	return row, nil
}
func erasureBasisCutoverDecimal(n int) string {
	switch n {
	case 8192:
		return "8192"
	case 2048:
		return "2048"
	case 256:
		return "256"
	default:
		return "65536"
	}
}
func erasureBasisCutoverAdd(ctx context.Context, f *erasureBasisSourceFact, predicate, family string, parts ...any) error {
	r, e := erasureBasisRelation(ctx, predicate, family, 0, parts...)
	if e == nil {
		f.Relations = append(f.Relations, r)
	}
	return e
}
func erasureBasisCutoverSeal(ctx context.Context, tx erasureBasisReader, row cutoverRow) (bool, error) {
	kind := "cutover_receipt"
	a, b, c, d := cutoverString(row, "origin_id"), cutoverString(row, "table_name"), cutoverString(row, "local_key"), ""
	if row.Table == "cutover_decisions" {
		kind = "cutover_decision"
		a, b, c, d = cutoverString(row, "run_id"), cutoverString(row, "source_id"), cutoverString(row, "kind"), cutoverString(row, "local_key")
	}
	id, idErr := erasureRetainedCopyID(kind, a, b, c, d)
	if idErr != nil {
		return false, idErr
	}
	var n, bad int64
	e := tx.QueryRowContext(ctx, `SELECT count(*),coalesce(max(CASE WHEN length(CAST(address_a AS BLOB))>65536 OR length(CAST(address_b AS BLOB))>65536 OR length(CAST(address_c AS BLOB))>65536 OR length(CAST(address_d AS BLOB))>65536 OR length(marker)>256 OR length(claim_marker)>256 OR length(receipt_id)>36 THEN 1 ELSE 0 END),0) FROM erasure_retained_redactions WHERE copy_kind=? AND copy_id=? AND copy_revision=1`, kind, id).Scan(&n, &bad)
	if e != nil {
		return false, e
	}
	if n == 0 {
		return false, nil
	}
	if n != 1 || bad != 0 {
		return false, errErasureBasisCutover
	}
	var valid bool
	e = tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM erasure_retained_redactions m JOIN erasure_receipts r ON r.receipt_id=m.receipt_id JOIN erasure_objects o ON o.receipt_id=m.receipt_id AND o.object_kind=m.object_kind AND o.object_id=m.object_id AND o.object_revision=m.object_revision WHERE m.copy_kind=? AND m.copy_id=? AND m.copy_revision=1 AND m.object_kind=m.copy_kind AND m.object_id=m.copy_id AND m.object_revision=1 AND m.address_a=? AND m.address_b=? AND m.address_c=? AND m.address_d=? AND m.payload_bytes BETWEEN 1 AND 65536 AND m.redacted_at>0 AND r.recorded_at>0 AND r.recorded_at<=m.redacted_at AND m.marker=json_object('type','quipu.erasure-redaction/1','receipt_id',m.receipt_id) AND m.claim_marker='quipu.erasure-redaction:'||m.receipt_id AND CAST(m.marker AS BLOB)=? AND (SELECT count(*) FROM erasure_receipts WHERE receipt_id=m.receipt_id)=1 AND (SELECT count(*) FROM erasure_objects WHERE receipt_id=m.receipt_id AND object_kind=m.object_kind AND object_id=m.object_id AND object_revision=1)=1 AND EXISTS(SELECT 1 FROM erasure_retained_copies x WHERE x.receipt_id=m.receipt_id AND x.object_kind=m.object_kind AND x.object_id=m.object_id AND x.object_revision=m.object_revision AND x.copy_kind=m.copy_kind AND x.copy_id=m.copy_id AND x.copy_revision=m.copy_revision AND x.address_a=m.address_a AND x.address_b=m.address_b AND x.address_c=m.address_c AND x.address_d=m.address_d))`, kind, id, a, b, c, d, row.Values["payload"]).Scan(&valid)
	if e != nil {
		return false, e
	}
	if !valid {
		return false, errErasureBasisCutover
	}
	return true, nil
}

// GC cannot make a marker a valid native payload. Validate the surviving typed
// envelope independently and keep unavailable original fields explicitly absent.
func erasureBasisCutoverValidateScrubbed(row cutoverRow) error {
	if !cutoverHashValid(cutoverString(row, "payload_digest")) || len(cutoverString(row, "local_key")) == 0 {
		return errErasureBasisCutover
	}
	if row.Table == "cutover_receipts" {
		if cutoverInt(row, "encoding_version") != 2 || !cutoverHashValid(cutoverString(row, "origin_id")) || cutoverLeafColumns[cutoverString(row, "table_name")] == "" {
			return errErasureBasisCutover
		}
	} else {
		if cutoverInt(row, "encoding_version") != 1 || !canonicalCutoverID(cutoverString(row, "run_id")) || !canonicalCutoverID(cutoverString(row, "source_id")) {
			return errErasureBasisCutover
		}
		kind := cutoverString(row, "kind")
		switch kind {
		case "scope", "generation", "deny_disposition":
			if row.Values["source_revision"] != nil || row.Values["target_revision"] != nil {
				return errErasureBasisCutover
			}
		case "object", "event", "adoption":
			for _, k := range []string{"source_revision", "target_revision"} {
				if row.Values[k] != nil {
					v, ok := row.Values[k].(int64)
					if !ok || v < 1 {
						return errErasureBasisCutover
					}
				}
			}
			if kind == "adoption" && (row.Values["source_revision"] == nil || row.Values["target_revision"] == nil) {
				return errErasureBasisCutover
			}
		default:
			return errErasureBasisCutover
		}
	}
	return nil
}
func erasureBasisCutoverReceipt(ctx context.Context, tx erasureBasisReader, parts []any) (cutoverRow, bool, error) {
	row, e := erasureBasisCutoverRead(ctx, tx, "cutover_receipts", parts)
	if e != nil {
		return row, false, e
	}
	scrub, e := erasureBasisCutoverSeal(ctx, tx, row)
	if e != nil {
		return row, false, e
	}
	origin, e := erasureBasisCutoverRead(ctx, tx, "cutover_origins", parts[:1])
	if e != nil {
		return row, false, e
	}
	if e = validateCutoverNativeRow(origin); e != nil {
		return row, false, e
	}
	if scrub {
		e = erasureBasisCutoverValidateScrubbed(row)
	} else {
		e = validateCutoverNativeRow(row)
		if e == nil {
			var leaf cutoverRow
			leaf, e = decodeCutoverLeaf(row.Values["payload"].([]byte))
			if e == nil {
				e = validateCutoverLeaf(leaf, int(cutoverInt(origin, "schema_version")))
			}
		}
	}
	return row, scrub, e
}
func erasureBasisCutoverReferences(ctx context.Context, tx erasureBasisReader, parts []any, receipt cutoverRow, scrub bool) (cutoverRow, error) {
	set, e := erasureBasisCutoverRead(ctx, tx, "cutover_receipt_reference_sets", parts)
	if e != nil {
		return set, e
	}
	raw := cutoverString(set, "source_refs")
	var refs []cutoverReceiptReference
	if e = decodeCutoverStrict([]byte(raw), &refs); e != nil {
		return set, e
	}
	encoded, e := json.Marshal(refs)
	if e != nil || string(encoded) != raw || len(refs) > 1 || cutoverString(set, "payload_digest") != cutoverString(receipt, "payload_digest") {
		return set, errErasureBasisCutover
	}
	if len(refs) == 1 && (!canonicalCutoverID(refs[0].ID) || (refs[0].Revision != nil && *refs[0].Revision < 1)) {
		return set, errErasureBasisCutover
	}
	// The owner manifest survives GC. Its cardinality and revision shape still
	// follow the native table decoder, even when the original leaf is gone.
	owner, versioned := false, false
	switch cutoverString(receipt, "table_name") {
	case "atoms", "events", "embedding_reindex_items":
		owner, versioned = true, true
	case "atom_tags", "atom_value_profiles", "atom_embeddings", "atom_vec_rows", "atom_memberships", "membership_events", "object_guards":
		owner = true
	}
	if owner != (len(refs) == 1) || (owner && versioned != (refs[0].Revision != nil)) {
		return set, errErasureBasisCutover
	}
	if !scrub {
		leaf, e := decodeCutoverLeaf(receipt.Values["payload"].([]byte))
		if e != nil {
			return set, e
		}
		want, e := cutoverReceiptOwner(leaf)
		if e != nil {
			return set, e
		}
		b, _ := json.Marshal(want)
		if string(b) != raw {
			return set, errErasureBasisCutover
		}
	}
	var n int64
	if e = tx.QueryRowContext(ctx, `SELECT count(*) FROM cutover_receipt_references WHERE origin_id=? AND table_name=? AND local_key=?`, parts...).Scan(&n); e != nil {
		return set, e
	}
	if n != int64(len(refs)) {
		return set, errErasureBasisCutover
	}
	if len(refs) == 1 {
		child, e := erasureBasisCutoverRead(ctx, tx, "cutover_receipt_references", parts)
		if e != nil {
			return set, e
		}
		if cutoverString(child, "source_atom_id") != refs[0].ID {
			return set, errErasureBasisCutover
		}
		v := child.Values["source_atom_revision"]
		if refs[0].Revision == nil {
			if v != nil {
				return set, errErasureBasisCutover
			}
		} else if v != *refs[0].Revision {
			return set, errErasureBasisCutover
		}
	}
	return set, nil
}
func captureErasureBasisCutoverUncheckedUsing(ctx context.Context, tx erasureBasisReader, family, nativeKey string) (erasureBasisSourceFact, error) {
	f := erasureBasisSourceFact{Family: family, NativeKey: nativeKey, Relations: []erasureBasisSourceRelation{}}
	if tx == nil {
		return f, errErasureBasisCutover
	}
	if e := ctx.Err(); e != nil {
		return f, e
	}
	parts, e := decodeErasureBasisNativeKey(ctx, family, nativeKey)
	if e != nil {
		return f, e
	}
	row, e := erasureBasisCutoverRead(ctx, tx, family, parts)
	if e != nil {
		return f, e
	}
	scrub := false
	add := func(p, fam string, k ...any) error { return erasureBasisCutoverAdd(ctx, &f, p, fam, k...) }
	parent := func(fam string, k []any) (cutoverRow, error) {
		r, e := erasureBasisCutoverRead(ctx, tx, fam, k)
		if e == nil {
			e = validateCutoverNativeRow(r)
		}
		return r, e
	}
	switch family {
	case "cutover_receipts", "cutover_receipt_reference_sets", "cutover_receipt_references":
		receipt, s, e := erasureBasisCutoverReceipt(ctx, tx, parts)
		if e != nil {
			return f, e
		}
		scrub = s
		set, e := erasureBasisCutoverReferences(ctx, tx, parts, receipt, scrub)
		if e != nil {
			return f, e
		}
		if family == "cutover_receipts" {
			row = receipt
			if e = add("original_origin", "cutover_origins", parts[0]); e != nil {
				return f, e
			}
			if e = add("ownership_set", "cutover_receipt_reference_sets", parts...); e != nil {
				return f, e
			}
		}
		if family == "cutover_receipt_reference_sets" {
			row = set
		}
		if family != "cutover_receipts" {
			if e = add("original_receipt", "cutover_receipts", parts...); e != nil {
				return f, e
			}
		}
		if family == "cutover_receipt_references" {
			if e = add("ownership_set", "cutover_receipt_reference_sets", parts...); e != nil {
				return f, e
			}
		}
		if scrub && family == "cutover_receipts" {
			id, idErr := erasureRetainedCopyID("cutover_receipt", parts[0].(string), parts[1].(string), parts[2].(string), "")
			if idErr != nil {
				return f, idErr
			}
			if e = add("first_redaction_seal", "erasure_retained_redactions", "cutover_receipt", id, int64(1)); e != nil {
				return f, e
			}
		}
	case "cutover_decisions":
		scrub, e = erasureBasisCutoverSeal(ctx, tx, row)
		if e != nil {
			return f, e
		}
		if scrub {
			e = erasureBasisCutoverValidateScrubbed(row)
		} else {
			e = validateCutoverNativeRow(row)
		}
		if e != nil {
			return f, e
		}
		if _, e = parent("cutover_inputs", parts[:2]); e != nil {
			return f, e
		}
		if e = add("declaring_input", "cutover_inputs", parts[0], parts[1]); e != nil {
			return f, e
		}
		if scrub {
			id, idErr := erasureRetainedCopyID("cutover_decision", parts[0].(string), parts[1].(string), parts[2].(string), parts[3].(string))
			if idErr != nil {
				return f, idErr
			}
			if e = add("first_redaction_seal", "erasure_retained_redactions", "cutover_decision", id, int64(1)); e != nil {
				return f, e
			}
		}
	case "cutover_inputs":
		if e = validateCutoverNativeRow(row); e != nil {
			return f, e
		}
		if _, e = parent("cutover_runs", parts[:1]); e != nil {
			return f, e
		}
		origin := cutoverString(row, "origin_id")
		if _, e = parent("cutover_origins", []any{origin}); e != nil {
			return f, e
		}
		if e = add("run", "cutover_runs", parts[0]); e != nil {
			return f, e
		}
		if e = add("original_origin", "cutover_origins", origin); e != nil {
			return f, e
		}
		if alias := cutoverString(row, "alias_source_id"); alias != "" {
			aliasRow, aliasErr := parent("cutover_inputs", []any{parts[0], alias})
			if aliasErr != nil {
				return f, aliasErr
			}
			if cutoverString(aliasRow, "origin_id") != origin || cutoverString(aliasRow, "alias_source_id") != "" {
				return f, errErasureBasisCutover
			}
			if alias == parts[1] {
				return f, errErasureBasisCutover
			}
			if e = add("alias_input", "cutover_inputs", parts[0], alias); e != nil {
				return f, e
			}
		}
	case "cutover_origins":
		if e = validateCutoverNativeRow(row); e != nil {
			return f, e
		}
		if history := cutoverString(row, "history_run_id"); history != "" {
			if _, e = parent("cutover_runs", []any{history}); e != nil {
				return f, e
			}
			if e = add("retained_history_run", "cutover_runs", history); e != nil {
				return f, e
			}
		}
	case "cutover_commits":
		if e = validateCutoverNativeRow(row); e != nil {
			return f, e
		}
		run, runErr := parent("cutover_runs", parts[:1])
		if runErr != nil {
			return f, runErr
		}
		if cutoverString(row, "manifest_digest") != cutoverString(run, "expected_manifest_digest") {
			return f, errErasureBasisCutover
		}
		if sequence := cutoverInt(row, "sequence"); sequence > 1 {
			previous, previousErr := parent("cutover_commits", []any{parts[0], sequence - 1})
			if previousErr != nil {
				return f, previousErr
			}
			if cutoverString(previous, "manifest_digest") != cutoverString(row, "manifest_digest") {
				return f, errErasureBasisCutover
			}
			if e = add("previous_commit", "cutover_commits", parts[0], sequence-1); e != nil {
				return f, e
			}
		}
		if e = add("run", "cutover_runs", parts[0]); e != nil {
			return f, e
		}
	case "cutover_runs":
		if e = validateCutoverNativeRow(row); e != nil {
			return f, e
		}
	default:
		return f, errErasureBasisCutover
	}
	spec, _ := erasureBasisCutoverSpecification(family)
	m := erasureBasisCutoverMetadata{Fields: []erasureBasisCutoverField{}, OriginalAvailable: !scrub}
	for _, name := range strings.Split(spec.columns, ",") {
		v := row.Values[name]
		field := erasureBasisCutoverField{Name: name}
		switch value := v.(type) {
		case nil:
			field.Null = true
		case int64:
			field.Integer = &value
		case string:
			if name == "actor" || name == "reason" {
				field.Commitment = knowledgeHash([]byte(value))
			} else {
				field.Text = &value
			}
		case []byte:
			field.Commitment = knowledgeHash(value)
		default:
			return f, errErasureBasisCutover
		}
		m.Fields = append(m.Fields, field)
	}
	f.Metadata, e = json.Marshal(m)
	if e == nil {
		f.MetadataHash = knowledgeHash(f.Metadata)
	}
	return f, e
}

func captureErasureBasisCutoverUsing(ctx context.Context, tx erasureBasisReader, family, nativeKey string) (erasureBasisSourceFact, error) {
	f, e := captureErasureBasisCutoverUncheckedUsing(ctx, tx, family, nativeKey)
	if e != nil {
		return erasureBasisSourceFact{}, e
	}
	return f, nil
}

func captureErasureBasisCutoverUnchecked(ctx context.Context, tx *sql.Tx, family, nativeKey string) (erasureBasisSourceFact, error) {
	var reader erasureBasisReader
	if tx != nil {
		reader = erasureBasisSQLTx{tx: tx}
	}
	return captureErasureBasisCutoverUncheckedUsing(ctx, reader, family, nativeKey)
}

func captureErasureBasisCutover(ctx context.Context, tx *sql.Tx, family, nativeKey string) (erasureBasisSourceFact, error) {
	var reader erasureBasisReader
	if tx != nil {
		reader = erasureBasisSQLTx{tx: tx}
	}
	return captureErasureBasisCutoverUsing(ctx, reader, family, nativeKey)
}
