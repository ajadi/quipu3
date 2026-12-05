package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"

	"github.com/ajadi/quipu3/internal/domain"
)

var errErasureBasisIdentity = errors.New("invalid native erasure identity basis")

type erasureBasisIdentityMetadata struct {
	Version   int    `json:"version"`
	Singleton int64  `json:"singleton,omitempty"`
	Core      string `json:"core_id,omitempty"`
	Migration int64  `json:"migration_version,omitempty"`
	Checksum  string `json:"checksum,omitempty"`
}

// Capture only immutable native identity/provenance. A migration checksum is
// not a content authority, schema admission, or original issuance capability.
func captureErasureBasisIdentityUsing(ctx context.Context, tx erasureBasisReader, family, nativeKey string) (erasureBasisSourceFact, error) {
	var zero erasureBasisSourceFact
	if err := ctx.Err(); err != nil {
		return zero, err
	}
	if tx == nil || (family != "core_metadata" && family != "schema_migrations") {
		return zero, errErasureBasisIdentity
	}
	parts, err := decodeErasureBasisNativeKey(ctx, family, nativeKey)
	if err != nil {
		return zero, err
	}
	f := erasureBasisSourceFact{Family: family, NativeKey: nativeKey, Relations: []erasureBasisSourceRelation{}}
	m := erasureBasisIdentityMetadata{Version: 1}
	id := parts[0].(int64)
	switch family {
	case "core_metadata":
		if id != 1 {
			return zero, errErasureBasisIdentity
		}
		var count, bytes int64
		err = tx.QueryRowContext(ctx, `SELECT count(*),coalesce(max(length(CAST(core_id AS BLOB))),0) FROM core_metadata`).Scan(&count, &bytes)
		if err == nil && (count != 1 || bytes != 36) {
			err = errErasureBasisIdentity
		}
		if err == nil {
			err = tx.QueryRowContext(ctx, `SELECT singleton,core_id FROM core_metadata WHERE singleton=1`).Scan(&m.Singleton, &m.Core)
		}
		if err == nil && (m.Singleton != 1 || domain.ValidateID(m.Core) != nil) {
			err = errErasureBasisIdentity
		}
	case "schema_migrations":
		if id < 1 || id > int64(len(migrations)) {
			return zero, errErasureBasisIdentity
		}
		var count, bytes int64
		err = tx.QueryRowContext(ctx, `SELECT count(*),coalesce(max(length(CAST(checksum AS BLOB))),0) FROM schema_migrations WHERE version=?`, id).Scan(&count, &bytes)
		if err == nil && (count != 1 || bytes != 64) {
			err = errErasureBasisIdentity
		}
		if err == nil {
			err = tx.QueryRowContext(ctx, `SELECT version,checksum FROM schema_migrations WHERE version=?`, id).Scan(&m.Migration, &m.Checksum)
		}
		if err == nil && (m.Migration != id || m.Checksum != migrations[id-1].checksum || int64(migrations[id-1].version) != id) {
			err = errErasureBasisIdentity
		}
	}
	if err != nil {
		return zero, err
	}
	if err = ctx.Err(); err != nil {
		return zero, err
	}
	f.Metadata, err = json.Marshal(m)
	if err != nil {
		return zero, err
	}
	f.MetadataHash = knowledgeHash(f.Metadata)
	return f, nil
}

func captureErasureBasisIdentity(ctx context.Context, tx *sql.Tx, family, nativeKey string) (erasureBasisSourceFact, error) {
	var reader erasureBasisReader
	if tx != nil {
		reader = erasureBasisSQLTx{tx: tx}
	}
	return captureErasureBasisIdentityUsing(ctx, reader, family, nativeKey)
}
