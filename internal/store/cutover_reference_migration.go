package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"slices"

	"github.com/ajadi/quipu3/internal/domain"
)

type cutoverReceiptReference struct {
	ID       string `json:"id"`
	Revision *int64 `json:"revision"`
}

func cutoverReceiptOwner(row cutoverRow) ([]cutoverReceiptReference, error) {
	refs := []cutoverReceiptReference{}
	if !slices.Contains([]string{"atoms", "events", "atom_tags", "atom_value_profiles", "atom_embeddings", "atom_vec_rows", "embedding_reindex_items", "atom_memberships", "membership_events", "object_guards"}, row.Table) {
		return refs, nil
	}
	id := cutoverString(row, "atom_id")
	if row.Table == "atoms" {
		id = cutoverString(row, "id")
	}
	if !canonicalCutoverID(id) {
		return nil, cutoverReadError()
	}
	r := cutoverReceiptReference{ID: id}
	column := map[string]string{"atoms": "revision", "events": "atom_revision", "embedding_reindex_items": "source_revision"}[row.Table]
	if column != "" {
		revision, ok := row.Values[column].(int64)
		if !ok || revision < 1 {
			return nil, cutoverReadError()
		}
		r.Revision = &revision
	}
	return append(refs, r), nil
}

// Validate each legacy native leaf before publishing derived ownership. This
// shares the schema/ledger transaction and never rewrites historical bytes.
func validateCutoverReferenceMigration(ctx context.Context, tx *sql.Tx) error {
	rows, err := tx.QueryContext(ctx, `SELECT r.table_name,r.local_key,r.encoding_version,r.payload_digest,r.payload,o.schema_version
	 FROM cutover_receipts r LEFT JOIN cutover_origins o ON o.origin_id=r.origin_id ORDER BY r.origin_id,r.table_name,r.local_key`)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var table, key, digest string
		var encoding, version int
		var raw []byte
		if err = rows.Scan(&table, &key, &encoding, &digest, &raw, &version); err != nil {
			return err
		}
		row, e := decodeCutoverLeaf(raw)
		if e != nil || encoding != 2 || row.Table != table || validateCutoverLeaf(row, version) != nil || cutoverDigest(raw) != digest {
			return domain.Fail("incompatible_schema", "retained cutover receipt is invalid")
		}
		native, e := cutoverPlanLocalKey(row)
		refs, ownerErr := cutoverReceiptOwner(row)
		projection, _ := json.Marshal(refs)
		if e != nil || native != key || ownerErr != nil || len(projection) > 256 {
			return domain.Fail("incompatible_schema", "retained cutover receipt identity is invalid")
		}
		if err = ctx.Err(); err != nil {
			return err
		}
	}
	return rows.Err()
}
