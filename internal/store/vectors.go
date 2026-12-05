package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/ajadi/quipu3/internal/domain"
	vec "github.com/asg017/sqlite-vec-go-bindings/cgo"
)

// Vectors live in two places: atom_embeddings is the durable record per generation;
// atom_vec_<generation> is a rebuildable index with one row per canonical atom.
// Membership authority is applied before ranking, never by a physical partition.
// Index rows are keyed by atom_vec_rows.vec_rowid, an explicit stable integer per
// (generation, atom): SQLite does not guarantee that the implicit atoms.rowid survives
// a VACUUM unchanged, and a delete frees it for reuse by an unrelated atom, so it must
// not be a durable foreign key — vectors would silently point at the wrong atoms.

func vecTable(generation int64) string { return fmt.Sprintf("atom_vec_%d", generation) }

// vecIndexVersion is the layout of atom_vec_<generation> this build reads and writes.
// 0 is the schema-v2 layout keyed by atoms.rowid; migration 003 back-fills the mapping
// but cannot rebuild the index tables, whose dimension is only known at runtime.
// 1 uses stable IDs with a physical-scope partition; 2 removes that partition.
const vecIndexVersion = 2

// sqlite-vec's K limit remains the saturation fixture boundary. Current reads
// rank eligible canonical embeddings exactly and do not issue capped KNN queries.
const sqliteVecMaxK = 4096

// indexTable is the only way to name a generation's index table, so no read or write
// path can reach a stale layout: a generation left at version 0 by the schema upgrade
// is rebuilt from the durable vectors first. It requires the caller's complete claim
// before naming or rebuilding an index. Callers must hold no transaction or open rows,
// because the rebuild needs the write lock on the single pooled connection.
func (s *Store) indexTable(ctx context.Context, claimed domain.EmbeddingGeneration) (string, error) {
	durable, err := activeGenerationForClaim(ctx, s.db, claimed)
	if err != nil {
		return "", err
	}
	var version int
	err = s.db.QueryRowContext(ctx, "SELECT vec_index_version FROM embedding_generations WHERE id=?", durable.ID).Scan(&version)
	if errors.Is(err, sql.ErrNoRows) {
		return "", domain.Fail("not_found", "embedding generation not found")
	}
	if err != nil {
		return "", err
	}
	if version < vecIndexVersion {
		if err = s.rebuildIndex(ctx, durable.ID, &claimed); err != nil {
			return "", err
		}
	}
	// A current layout marker cannot hide a missing/corrupt index. Preserve the
	// compatibility API's failure boundary even when exact ranking uses embeddings.
	rows, err := s.db.QueryContext(ctx, "SELECT rowid,embedding FROM "+vecTable(durable.ID)+" LIMIT 0")
	if err != nil {
		return "", err
	}
	if err = rows.Close(); err != nil {
		return "", err
	}
	return vecTable(durable.ID), nil
}

// rebuildStaleIndexes brings every generation left at an older index layout to the
// current one and reports which ones it rebuilt. Open calls it at the end of a
// successful upgrade, so the cost is paid together with the backup and named in the
// upgrade report instead of inside the first search or write; the lazy rebuild in
// indexTable stays as the safety net for stores upgraded by an earlier build or left
// stale by a failed attempt.
func (s *Store) rebuildStaleIndexes(ctx context.Context) ([]int64, error) {
	rows, err := s.db.QueryContext(ctx, "SELECT id FROM embedding_generations WHERE vec_index_version<? ORDER BY id", vecIndexVersion)
	if err != nil {
		return nil, err
	}
	var stale []int64
	for rows.Next() {
		var id int64
		if err = rows.Scan(&id); err != nil {
			rows.Close()
			return nil, err
		}
		stale = append(stale, id)
	}
	err = rows.Err()
	rows.Close()
	if err != nil {
		return nil, err
	}
	// The rebuild needs the write lock on the single pooled connection, so it runs
	// only after the generation list is fully read and closed.
	for _, id := range stale {
		if err = s.rebuildIndex(ctx, id, nil); err != nil {
			return nil, err
		}
	}
	return stale, nil
}

// rebuildIndex recreates one generation's index from atom_embeddings under the row
// mapping, in a single transaction: either the whole index and its recorded layout
// version move forward together or nothing does. Rechecking the version under the
// write lock keeps concurrent openers from rebuilding twice.
func (s *Store) rebuildIndex(ctx context.Context, generation int64, claimed *domain.EmbeddingGeneration) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if claimed != nil {
		if _, err = activeGenerationForClaim(ctx, tx, *claimed); err != nil {
			return err
		}
	}
	var version, dimensions int
	if err = tx.QueryRowContext(ctx, "SELECT vec_index_version, dimensions FROM embedding_generations WHERE id=?", generation).Scan(&version, &dimensions); err != nil {
		return err
	}
	if version >= vecIndexVersion {
		return nil
	}
	table := vecTable(generation)
	if _, err = tx.ExecContext(ctx, "DROP TABLE IF EXISTS "+table); err != nil {
		return err
	}
	if _, err = tx.ExecContext(ctx, fmt.Sprintf("CREATE VIRTUAL TABLE %s USING vec0(embedding FLOAT[%d] distance_metric=cosine)", table, dimensions)); err != nil {
		return err
	}
	// Stable mapping IDs survive the removal of physical scope partitions.
	if _, err = tx.ExecContext(ctx, "INSERT INTO "+table+"(rowid,embedding) SELECT m.vec_rowid, e.vector FROM atom_vec_rows m JOIN atom_embeddings e ON e.generation_id=m.generation_id AND e.atom_id=m.atom_id JOIN atoms a ON a.id=m.atom_id WHERE m.generation_id=? AND a.authorization_model='legacy' ORDER BY m.vec_rowid", generation); err != nil {
		return err
	}
	if _, err = tx.ExecContext(ctx, "UPDATE embedding_generations SET vec_index_version=? WHERE id=?", vecIndexVersion, generation); err != nil {
		return err
	}
	return tx.Commit()
}

// createVectorTable creates the sole sqlite-vec table for one generation. The caller
// has obtained the generation ID inside the transaction that owns the lifecycle
// transition, so this name never comes from an untrusted claim.
func createVectorTable(ctx context.Context, tx *sql.Tx, generation int64, dimensions int) error {
	_, err := tx.ExecContext(ctx, fmt.Sprintf("CREATE VIRTUAL TABLE %s USING vec0(embedding FLOAT[%d] distance_metric=cosine)", vecTable(generation), dimensions))
	return err
}

// RegisterGeneration records the initial active embedding identity and creates its
// index. Later replacement is an explicit reindex lifecycle below.
func (s *Store) RegisterGeneration(ctx context.Context, identity domain.EmbeddingIdentity) (domain.EmbeddingGeneration, error) {
	var g domain.EmbeddingGeneration
	if err := identity.Validate(); err != nil {
		return g, err
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return g, err
	}
	defer tx.Rollback()
	var active int
	if err = tx.QueryRowContext(ctx, "SELECT count(*) FROM embedding_generations WHERE status='active'").Scan(&active); err != nil {
		return g, err
	}
	if active > 0 {
		return g, domain.Fail("invalid_argument", "an active embedding generation already exists; generation switching is not implemented")
	}
	now := time.Now().UTC().Truncate(time.Microsecond)
	result, err := tx.ExecContext(ctx, "INSERT INTO embedding_generations(model_id,model_revision,dimensions,adapter_version,preparation,status,created_at,vec_index_version) VALUES(?,?,?,?,?,'active',?,?)", identity.ModelID, identity.ModelRevision, identity.Dimensions, identity.AdapterVersion, identity.Preparation, now.UnixMicro(), vecIndexVersion)
	if err != nil {
		return g, err
	}
	id, err := result.LastInsertId()
	if err != nil {
		return g, err
	}
	// Dimensions are part of the table definition, hence one index table per generation.
	if err = createVectorTable(ctx, tx, id, identity.Dimensions); err != nil {
		return g, err
	}
	if err = tx.Commit(); err != nil {
		return g, err
	}
	return domain.EmbeddingGeneration{ID: id, Identity: identity, Status: "active", CreatedAt: now}, nil
}

// ActiveGeneration returns the single active generation, or ok=false when none exists.
func (s *Store) ActiveGeneration(ctx context.Context) (domain.EmbeddingGeneration, bool, error) {
	var g domain.EmbeddingGeneration
	var created int64
	err := s.db.QueryRowContext(ctx, "SELECT id,model_id,model_revision,dimensions,adapter_version,preparation,status,created_at FROM embedding_generations WHERE status='active'").Scan(&g.ID, &g.Identity.ModelID, &g.Identity.ModelRevision, &g.Identity.Dimensions, &g.Identity.AdapterVersion, &g.Identity.Preparation, &g.Status, &created)
	if errors.Is(err, sql.ErrNoRows) {
		return g, false, nil
	}
	if err != nil {
		return g, false, err
	}
	g.CreatedAt = time.UnixMicro(created).UTC()
	return g, true, nil
}

// generationForClaim resolves a durable generation before a caller can use its ID.
// A generation ID alone is not an embedding capability: all five identity components
// must still name the row that owns the index and durable vectors. *sql.DB and *sql.Tx
// both implement this narrow query boundary, which lets a write repeat the authoritative
// check while it holds the transaction that changes vectors.
type generationQuerier interface {
	QueryRowContext(context.Context, string, ...any) *sql.Row
}

func generationForClaim(ctx context.Context, q generationQuerier, claimed domain.EmbeddingGeneration, status string) (domain.EmbeddingGeneration, error) {
	var durable domain.EmbeddingGeneration
	if claimed.ID < 1 {
		return durable, domain.Fail("invalid_argument", "embedding generation claim is invalid")
	}
	var created int64
	err := q.QueryRowContext(ctx, "SELECT model_id,model_revision,dimensions,adapter_version,preparation,status,created_at FROM embedding_generations WHERE id=?", claimed.ID).Scan(
		&durable.Identity.ModelID,
		&durable.Identity.ModelRevision,
		&durable.Identity.Dimensions,
		&durable.Identity.AdapterVersion,
		&durable.Identity.Preparation,
		&durable.Status,
		&created,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return durable, domain.Fail("invalid_argument", "embedding generation claim is invalid")
	}
	if err != nil {
		return durable, err
	}
	if durable.Status != status {
		return durable, domain.Fail("invalid_argument", "embedding generation is not "+status)
	}
	durable.ID = claimed.ID
	durable.CreatedAt = time.UnixMicro(created).UTC()
	if durable.Identity != claimed.Identity {
		return durable, domain.Fail("invalid_argument", "embedding generation identity does not match its durable record")
	}
	return durable, nil
}

func activeGenerationForClaim(ctx context.Context, q generationQuerier, claimed domain.EmbeddingGeneration) (domain.EmbeddingGeneration, error) {
	return generationForClaim(ctx, q, claimed, "active")
}

func buildingGenerationForClaim(ctx context.Context, q generationQuerier, claimed domain.EmbeddingGeneration) (domain.EmbeddingGeneration, error) {
	return generationForClaim(ctx, q, claimed, "building")
}

// buildingIndexTable validates the exact builder claim before naming its write-only
// index. Building generations are never readable through VectorSearch; they are
// created at the current layout and a mismatch means durable state is damaged rather
// than a signal to rebuild a table from a partial generation.
func (s *Store) buildingIndexTable(ctx context.Context, claimed domain.EmbeddingGeneration) (string, domain.EmbeddingGeneration, error) {
	durable, err := buildingGenerationForClaim(ctx, s.db, claimed)
	if err != nil {
		return "", durable, err
	}
	var version int
	if err = s.db.QueryRowContext(ctx, "SELECT vec_index_version FROM embedding_generations WHERE id=?", durable.ID).Scan(&version); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return "", durable, domain.Fail("not_found", "embedding generation not found")
		}
		return "", durable, err
	}
	if version != vecIndexVersion {
		return "", durable, domain.Fail("storage_error", "building embedding generation has an unsupported vector index layout")
	}
	return vecTable(durable.ID), durable, nil
}

// StartReindex creates one durable building generation, seeds its work list in atom
// ID order, and creates an empty, nonqueryable index. Calling it again with the same
// identity resumes that building generation; a different identity cannot take over a
// partially embedded corpus.
func (s *Store) StartReindex(ctx context.Context, identity domain.EmbeddingIdentity) (domain.EmbeddingGeneration, error) {
	var generation domain.EmbeddingGeneration
	if err := identity.Validate(); err != nil {
		return generation, err
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return generation, err
	}
	defer tx.Rollback()

	var active int
	if err = tx.QueryRowContext(ctx, "SELECT count(*) FROM embedding_generations WHERE status='active'").Scan(&active); err != nil {
		return generation, err
	}
	if active != 1 {
		return generation, domain.Fail("conflict", "reindex requires exactly one active embedding generation")
	}

	var created int64
	err = tx.QueryRowContext(ctx, "SELECT id,model_id,model_revision,dimensions,adapter_version,preparation,status,created_at FROM embedding_generations WHERE status='building'").Scan(
		&generation.ID,
		&generation.Identity.ModelID,
		&generation.Identity.ModelRevision,
		&generation.Identity.Dimensions,
		&generation.Identity.AdapterVersion,
		&generation.Identity.Preparation,
		&generation.Status,
		&created,
	)
	if err == nil {
		generation.CreatedAt = time.UnixMicro(created).UTC()
		if generation.Identity != identity {
			return domain.EmbeddingGeneration{}, domain.Fail("conflict", "a different embedding generation is already building")
		}
		return generation, nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return domain.EmbeddingGeneration{}, err
	}

	var used int
	if err = tx.QueryRowContext(ctx, "SELECT count(*) FROM embedding_generations WHERE model_id=? AND model_revision=? AND dimensions=? AND adapter_version=? AND preparation=?", identity.ModelID, identity.ModelRevision, identity.Dimensions, identity.AdapterVersion, identity.Preparation).Scan(&used); err != nil {
		return domain.EmbeddingGeneration{}, err
	}
	if used != 0 {
		return domain.EmbeddingGeneration{}, domain.Fail("invalid_argument", "embedding identity already has a durable generation")
	}

	now := time.Now().UTC().Truncate(time.Microsecond)
	result, err := tx.ExecContext(ctx, "INSERT INTO embedding_generations(model_id,model_revision,dimensions,adapter_version,preparation,status,created_at,vec_index_version) VALUES(?,?,?,?,?,'building',?,?)", identity.ModelID, identity.ModelRevision, identity.Dimensions, identity.AdapterVersion, identity.Preparation, now.UnixMicro(), vecIndexVersion)
	if err != nil {
		return domain.EmbeddingGeneration{}, err
	}
	id, err := result.LastInsertId()
	if err != nil {
		return domain.EmbeddingGeneration{}, err
	}
	if err = createVectorTable(ctx, tx, id, identity.Dimensions); err != nil {
		return domain.EmbeddingGeneration{}, err
	}
	if err = refreshReindexItems(ctx, tx, id); err != nil {
		return domain.EmbeddingGeneration{}, err
	}
	if err = tx.Commit(); err != nil {
		return domain.EmbeddingGeneration{}, err
	}
	return domain.EmbeddingGeneration{ID: id, Identity: identity, Status: "building", CreatedAt: now}, nil
}

// refreshReindexItems makes the durable work list reflect the current atoms. It
// carries no content: an atom revision change reopens just that item, and deletion is
// removed by the foreign key. It must run inside the same transaction as selecting a
// work item or activating a generation so neither operation can overlook a change.
func refreshReindexItems(ctx context.Context, tx *sql.Tx, generationID int64) error {
	if _, err := tx.ExecContext(ctx, "INSERT OR IGNORE INTO embedding_reindex_items(generation_id,atom_id,source_revision,completed_at) SELECT ?,id,revision,NULL FROM atoms WHERE authorization_model='legacy' ORDER BY id", generationID); err != nil {
		return err
	}
	_, err := tx.ExecContext(ctx, "UPDATE embedding_reindex_items SET source_revision=(SELECT revision FROM atoms WHERE atoms.id=embedding_reindex_items.atom_id), completed_at=NULL WHERE generation_id=? AND EXISTS(SELECT 1 FROM atoms WHERE atoms.id=embedding_reindex_items.atom_id AND authorization_model='legacy') AND source_revision<>(SELECT revision FROM atoms WHERE atoms.id=embedding_reindex_items.atom_id)", generationID)
	return err
}

// NextReindexItem returns the lexicographically smallest incomplete item under a
// complete building claim. A restart makes the same durable selection after already
// completed IDs; it cannot use a partial vector as a queryable result.
func (s *Store) NextReindexItem(ctx context.Context, claimed domain.EmbeddingGeneration) (domain.EmbeddingReindexItem, bool, error) {
	var item domain.EmbeddingReindexItem
	if _, err := buildingGenerationForClaim(ctx, s.db, claimed); err != nil {
		return item, false, err
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return item, false, err
	}
	defer tx.Rollback()
	if _, err = buildingGenerationForClaim(ctx, tx, claimed); err != nil {
		return item, false, err
	}
	if err = refreshReindexItems(ctx, tx, claimed.ID); err != nil {
		return item, false, err
	}
	err = tx.QueryRowContext(ctx, "SELECT i.atom_id,a.content,i.source_revision FROM embedding_reindex_items i JOIN atoms a ON a.id=i.atom_id WHERE i.generation_id=? AND a.authorization_model='legacy' AND i.completed_at IS NULL ORDER BY i.atom_id LIMIT 1", claimed.ID).Scan(&item.AtomID, &item.Content, &item.Revision)
	if errors.Is(err, sql.ErrNoRows) {
		if err = tx.Commit(); err != nil {
			return item, false, err
		}
		return item, false, nil
	}
	if err != nil {
		return item, false, err
	}
	if err = tx.Commit(); err != nil {
		return item, false, err
	}
	return item, true, nil
}

// PutReindexEmbedding records one vector only if the current source atom still has
// the exact revision issued to the worker. The durable vector, row mapping, vec index
// and completed marker move together; a stale result writes none of them.
func (s *Store) PutReindexEmbedding(ctx context.Context, claimed domain.EmbeddingGeneration, item domain.EmbeddingReindexItem, vector []float32) error {
	if err := domain.ValidateID(item.AtomID); err != nil {
		return err
	}
	if item.Revision < 1 {
		return domain.Invalid("reindex item revision must be positive")
	}
	table, durable, err := s.buildingIndexTable(ctx, claimed)
	if err != nil {
		return err
	}
	if err = domain.ValidateVector(vector, durable); err != nil {
		return err
	}
	blob, err := vec.SerializeFloat32(vector)
	if err != nil {
		return domain.Invalid("vector cannot be serialized")
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	durable, err = buildingGenerationForClaim(ctx, tx, claimed)
	if err != nil {
		return err
	}
	if err = domain.ValidateVector(vector, durable); err != nil {
		return err
	}
	var revision int64
	err = tx.QueryRowContext(ctx, "SELECT revision FROM atoms WHERE id=? AND authorization_model='legacy'", item.AtomID).Scan(&revision)
	if errors.Is(err, sql.ErrNoRows) {
		return domain.Fail("conflict", "reindex source atom no longer exists")
	}
	if err != nil {
		return err
	}
	if revision != item.Revision {
		return domain.Fail("conflict", "reindex source atom revision changed")
	}
	var workRevision int64
	err = tx.QueryRowContext(ctx, "SELECT source_revision FROM embedding_reindex_items WHERE generation_id=? AND atom_id=? AND completed_at IS NULL", durable.ID, item.AtomID).Scan(&workRevision)
	if errors.Is(err, sql.ErrNoRows) {
		return domain.Fail("conflict", "reindex item is not pending")
	}
	if err != nil {
		return err
	}
	if workRevision != item.Revision {
		return domain.Fail("conflict", "reindex item revision changed")
	}
	now := time.Now().UTC().UnixMicro()
	if _, err = tx.ExecContext(ctx, "INSERT INTO atom_embeddings(atom_id,generation_id,vector,created_at) VALUES(?,?,?,?) ON CONFLICT(atom_id,generation_id) DO UPDATE SET vector=excluded.vector, created_at=excluded.created_at", item.AtomID, durable.ID, blob, now); err != nil {
		return err
	}
	if _, err = tx.ExecContext(ctx, "INSERT INTO atom_vec_rows(generation_id,atom_id) VALUES(?,?) ON CONFLICT(generation_id,atom_id) DO NOTHING", durable.ID, item.AtomID); err != nil {
		return err
	}
	var vecRowID int64
	if err = tx.QueryRowContext(ctx, "SELECT vec_rowid FROM atom_vec_rows WHERE generation_id=? AND atom_id=?", durable.ID, item.AtomID).Scan(&vecRowID); err != nil {
		return err
	}
	if _, err = tx.ExecContext(ctx, "DELETE FROM "+table+" WHERE rowid=?", vecRowID); err != nil {
		return err
	}
	if _, err = tx.ExecContext(ctx, "INSERT INTO "+table+"(rowid,embedding) VALUES(?,?)", vecRowID, blob); err != nil {
		return err
	}
	result, err := tx.ExecContext(ctx, "UPDATE embedding_reindex_items SET completed_at=? WHERE generation_id=? AND atom_id=? AND source_revision=? AND completed_at IS NULL", now, durable.ID, item.AtomID, item.Revision)
	if err != nil {
		return err
	}
	changed, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if changed != 1 {
		return domain.Fail("conflict", "reindex item is no longer pending")
	}
	return tx.Commit()
}

// ActivateReindex atomically retires the old active generation and makes the fully
// built generation the sole active contract. Work is refreshed while holding the
// activation transaction, so a source update that raced the final worker leaves the
// building generation pending instead of exposing an incomplete current revision.
func (s *Store) ActivateReindex(ctx context.Context, claimed domain.EmbeddingGeneration) (domain.EmbeddingGeneration, error) {
	var activated domain.EmbeddingGeneration
	if _, err := buildingGenerationForClaim(ctx, s.db, claimed); err != nil {
		return activated, err
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return activated, err
	}
	defer tx.Rollback()
	durable, err := buildingGenerationForClaim(ctx, tx, claimed)
	if err != nil {
		return activated, err
	}
	if err = refreshReindexItems(ctx, tx, durable.ID); err != nil {
		return activated, err
	}
	var pending int
	if err = tx.QueryRowContext(ctx, "SELECT count(*) FROM embedding_reindex_items WHERE generation_id=? AND completed_at IS NULL", durable.ID).Scan(&pending); err != nil {
		return activated, err
	}
	if pending != 0 {
		return activated, domain.Fail("conflict", "reindex generation still has pending source atoms")
	}
	var active int
	if err = tx.QueryRowContext(ctx, "SELECT count(*) FROM embedding_generations WHERE status='active'").Scan(&active); err != nil {
		return activated, err
	}
	if active != 1 {
		return activated, domain.Fail("conflict", "reindex activation requires exactly one active embedding generation")
	}
	if _, err = tx.ExecContext(ctx, "UPDATE embedding_generations SET status='retired' WHERE status='active'"); err != nil {
		return activated, err
	}
	result, err := tx.ExecContext(ctx, "UPDATE embedding_generations SET status='active' WHERE id=? AND status='building'", durable.ID)
	if err != nil {
		return activated, err
	}
	changed, err := result.RowsAffected()
	if err != nil {
		return activated, err
	}
	if changed != 1 {
		return activated, domain.Fail("conflict", "reindex generation is no longer building")
	}
	if err = tx.Commit(); err != nil {
		return activated, err
	}
	durable.Status = "active"
	return durable, nil
}

// PutEmbedding stores or replaces the vector of one atom for a generation. The atom's
// scope key is taken from the atom itself, never from the caller.
func (s *Store) PutEmbedding(ctx context.Context, g domain.EmbeddingGeneration, atomID string, vector []float32) error {
	if err := domain.ValidateID(atomID); err != nil {
		return err
	}
	claimed := g
	durable, err := activeGenerationForClaim(ctx, s.db, claimed)
	if err != nil {
		return err
	}
	if err = domain.ValidateVector(vector, durable); err != nil {
		return err
	}
	blob, err := vec.SerializeFloat32(vector)
	if err != nil {
		return domain.Invalid("vector cannot be serialized")
	}
	// The generation is screened before the index is named, so an unknown, retired,
	// or forged generation cannot trigger a rebuild. The check inside the transaction
	// remains authoritative for the durable vector and index update.
	table, err := s.indexTable(ctx, claimed)
	if err != nil {
		return err
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	durable, err = activeGenerationForClaim(ctx, tx, claimed)
	if err != nil {
		return err
	}
	if err = domain.ValidateVector(vector, durable); err != nil {
		return err
	}
	var exists int
	if err = tx.QueryRowContext(ctx, "SELECT 1 FROM atoms WHERE id=? AND authorization_model='legacy'", atomID).Scan(&exists); errors.Is(err, sql.ErrNoRows) {
		return domain.Fail("not_found", "atom not found")
	} else if err != nil {
		return err
	}
	now := time.Now().UTC().UnixMicro()
	if _, err = tx.ExecContext(ctx, "INSERT INTO atom_embeddings(atom_id,generation_id,vector,created_at) VALUES(?,?,?,?) ON CONFLICT(atom_id,generation_id) DO UPDATE SET vector=excluded.vector, created_at=excluded.created_at", atomID, durable.ID, blob, now); err != nil {
		return err
	}
	// The index row keeps the atom's mapped vec_rowid, allocated once and reused by
	// every later re-embedding of that atom in this generation.
	if _, err = tx.ExecContext(ctx, "INSERT INTO atom_vec_rows(generation_id,atom_id) VALUES(?,?) ON CONFLICT(generation_id,atom_id) DO NOTHING", durable.ID, atomID); err != nil {
		return err
	}
	var vecRowID int64
	if err = tx.QueryRowContext(ctx, "SELECT vec_rowid FROM atom_vec_rows WHERE generation_id=? AND atom_id=?", durable.ID, atomID).Scan(&vecRowID); err != nil {
		return err
	}
	if _, err = tx.ExecContext(ctx, "DELETE FROM "+table+" WHERE rowid=?", vecRowID); err != nil {
		return err
	}
	if _, err = tx.ExecContext(ctx, "INSERT INTO "+table+"(rowid,embedding) VALUES(?,?)", vecRowID, blob); err != nil {
		return err
	}
	return tx.Commit()
}

// VectorSearch preserves v1 single-origin eligibility with exact canonical ranking.
// Layout 2 has no physical scope partition; all eligibility precedes LIMIT.
func (s *Store) VectorSearch(ctx context.Context, g domain.EmbeddingGeneration, r domain.SearchRequest, query []float32, now time.Time) ([]domain.SearchHit, error) {
	r, err := domain.NormalizeSearch(r)
	if err != nil {
		return nil, err
	}
	durable, err := activeGenerationForClaim(ctx, s.db, g)
	if err != nil {
		return nil, err
	}
	if err = domain.ValidateVector(query, durable); err != nil {
		return nil, err
	}
	blob, err := vec.SerializeFloat32(query)
	if err != nil {
		return nil, domain.Invalid("vector cannot be serialized")
	}
	_, err = s.indexTable(ctx, g)
	if err != nil {
		return nil, err
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	durable, err = activeGenerationForClaim(ctx, tx, g)
	if err != nil {
		return nil, err
	}
	if err = domain.ValidateVector(query, durable); err != nil {
		return nil, err
	}
	hits, err := exactFilteredVectorSearch(ctx, tx, durable.ID, r, blob, now)
	if err != nil {
		return nil, err
	}
	if err = tx.Commit(); err != nil {
		return nil, err
	}
	for i := range hits {
		if err = s.tags(ctx, &hits[i].Atom); err != nil {
			return nil, err
		}
	}
	return hits, nil
}

// exactFilteredVectorSearch keeps the historical single-origin predicates before LIMIT.
func exactFilteredVectorSearch(ctx context.Context, tx *sql.Tx, generationID int64, r domain.SearchRequest, query []byte, now time.Time) ([]domain.SearchHit, error) {
	stmt := "SELECT " + atomColumns + ", vec_distance_cosine(e.vector, ?) AS distance FROM atom_embeddings e JOIN atoms a ON a.id=e.atom_id JOIN scopes sc ON sc.scope_key=a.scope_key WHERE e.generation_id=? AND a.scope_key=? AND a.authorization_model='legacy' AND a.status='active' AND (a.valid_from IS NULL OR a.valid_from<=?) AND (a.valid_until IS NULL OR a.valid_until>?)"
	filters, filterArgs := structuredFilters(r)
	stmt += filters + " ORDER BY distance, a.id LIMIT ?"
	args := append([]any{query, generationID, r.Scope.Key(), now.UnixMicro(), now.UnixMicro()}, filterArgs...)
	args = append(args, r.Limit)
	rows, err := tx.QueryContext(ctx, stmt, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	hits := []domain.SearchHit{}
	for rows.Next() {
		var distance float64
		a, err := scanAtom(rows, &distance)
		if err != nil {
			return nil, err
		}
		hits = append(hits, domain.SearchHit{Atom: a, Score: distance})
	}
	if err = rows.Err(); err != nil {
		return nil, err
	}
	return hits, nil
}

// structuredFilters renders the class/kind/session/tag predicates shared by every
// candidate query so no retrieval path can forget one.
func structuredFilters(r domain.SearchRequest) (string, []any) {
	var b strings.Builder
	var args []any
	for _, filter := range []struct{ column, value string }{{"memory_class", r.MemoryClass}, {"kind", r.Kind}, {"session_id", r.SessionID}} {
		if filter.value != "" {
			b.WriteString(" AND a." + filter.column + "=?")
			args = append(args, filter.value)
		}
	}
	for _, tag := range r.Tags {
		b.WriteString(" AND EXISTS(SELECT 1 FROM atom_tags t WHERE t.atom_id=a.id AND t.tag=?)")
		args = append(args, tag)
	}
	return b.String(), args
}
