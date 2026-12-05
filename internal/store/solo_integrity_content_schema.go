package store

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"sort"

	"github.com/ajadi/quipu3/internal/domain"
)

// This descriptor authenticates only the catalog and migration provenance.
// It grants no right to read content and does not prove physical-byte coverage.
type soloIntegrityContentSchema struct {
	Version int
	Objects int
	Digest  string
}

// The caller retains an armed writer lease or its trusted sanitation read cutoff
// through the inventory. No proof is cached across transactions or mutations.
func (s *Store) soloIntegrityContentSchema(ctx context.Context, g *leaseTransaction) (result soloIntegrityContentSchema, err error) {
	if s == nil || g == nil || g.store != s || g.closed || g.ctx == nil || g.slot == nil || (g.parent.Value(leaseReadKey{}) != nil && g.sanitationCutoff == nil) {
		return result, domain.Fail("not_available", "schema inventory requires an armed source writer lease")
	}
	defer func() {
		err = soloIntegrityWorkError(ctx, err)
		if err != nil {
			result = soloIntegrityContentSchema{}
			if !soloIntegrityLapsed(err) {
				_ = g.close()
			}
		}
	}()
	work := ctx
	fence := func() error {
		if e := soloIntegrityContextError(work); e != nil {
			return e
		}
		if g.sanitationCutoff != nil {
			// Schema metadata is read both by sanitation, before the cutoff is
			// issued, and by every cursor after it: the read-unit fence covers
			// owner, session and generation either way.
			return g.sanitationCutoff.observe(work, nil, nil)
		}
		return g.check()
	}
	if err = fence(); err != nil {
		return result, err
	}
	var application, version, objects, bytes int
	if err = g.tx.QueryRowContext(work, "PRAGMA application_id").Scan(&application); err != nil {
		return result, err
	}
	if err = g.tx.QueryRowContext(work, "PRAGMA user_version").Scan(&version); err != nil {
		return result, err
	}
	if application != ApplicationID || version != SchemaVersion || version != len(migrations) {
		return result, domain.Fail("not_available", "unsupported physical source schema identity")
	}
	// Bound application metadata before materializing any catalog SQL. This
	// query evaluates no expressions or payload columns in source objects.
	if err = g.tx.QueryRowContext(work, `SELECT count(*),coalesce(sum(length(CAST(type AS BLOB))+length(CAST(name AS BLOB))+length(CAST(tbl_name AS BLOB))+length(CAST(coalesce(sql,'') AS BLOB))),0) FROM sqlite_schema`).Scan(&objects, &bytes); err != nil {
		return result, err
	}
	if objects > cutoverMaxSchemaObjects || bytes > 2<<20 {
		return result, domain.Fail("not_available", "physical source schema inventory exceeds its metadata budget")
	}
	if err = verifyCutoverSchemaMode(work, g.tx, version, true); err != nil {
		return result, err
	}
	if err = verifyCutoverLedger(work, g.tx, version); err != nil {
		return result, err
	}
	catalog, err := readCutoverSchema(work, g.tx)
	if err != nil {
		return result, err
	}
	names := make([]string, 0, len(catalog))
	for name := range catalog {
		names = append(names, name)
	}
	sort.Strings(names)
	hash := sha256.New()
	encoder := json.NewEncoder(hash)
	if err = encoder.Encode(version); err != nil {
		return result, err
	}
	for _, name := range names {
		// Encoding the bounded, already materialized catalog performs no source
		// reads or mutations. Check cancellation and expiry here; authenticate
		// the source generation again before exposing the completed digest.
		if err = soloIntegrityContextError(work); err != nil {
			return result, err
		}
		if err = g.check(); err != nil {
			return result, err
		}
		if err = encoder.Encode(struct {
			Name string
			cutoverSchemaObject
		}{name, catalog[name]}); err != nil {
			return result, err
		}
	}
	if err = fence(); err != nil {
		return result, err
	}
	return soloIntegrityContentSchema{Version: version, Objects: len(catalog), Digest: hex.EncodeToString(hash.Sum(nil))}, nil
}
