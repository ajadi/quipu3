package store

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/url"
	"os"
	"path/filepath"

	vec "github.com/asg017/sqlite-vec-go-bindings/cgo"
	"github.com/mattn/go-sqlite3"
)

// SoloIntegrityWorkerRequest is an internal executable composition seam. Only
// the server's admitted job may supply it; it is not a public request DTO.
type SoloIntegrityWorkerRequest struct {
	Artifact      string
	Bytes         int64
	SHA256        string
	CoreID        string
	SchemaVersion int
	Cursor        SoloIntegrityScanCursor
}

// This comparable value is omitted when inactive, preserving canonical v1 page
// bytes and digests. Version 1 replays one retained State event per worker step.
type SoloIntegrityPendingStateCursor struct {
	Version        uint8 `json:"version"`
	ReceiptRow     int64 `json:"receipt_row"`
	CutoffSequence int64 `json:"cutoff_sequence"`
	LastSequence   int64 `json:"last_sequence"`
	ImageSequence  int64 `json:"image_sequence"`
	Stage          uint8 `json:"stage"`
}

type SoloIntegrityScanCursor struct {
	Phase        string                          `json:"phase"`
	After        int64                           `json:"after"`
	Generation   int64                           `json:"generation,omitempty"`
	PendingState SoloIntegrityPendingStateCursor `json:"pending_state,omitzero"`
	Erasure      SoloIntegrityErasureCursor      `json:"erasure,omitzero"`
}

type SoloIntegrityFinding struct {
	Code string `json:"code"`
	Row  int64  `json:"row,omitempty"`
}

type SoloIntegrityWorkerResult struct {
	Findings    []SoloIntegrityFinding   `json:"findings"`
	Next        *SoloIntegrityScanCursor `json:"next,omitempty"`
	CheckedRows int                      `json:"checked_rows"`
	Completed   []string                 `json:"completed"`
	Pending     []string                 `json:"pending"`
}

var soloIntegrityPending = []string{"knowledge_lineage_withdrawal", "pending_work", "state_checkpoint_tail", "retention_erasure_receipts"}

func soloIntegrityScanFailure() error { return errors.New("integrity worker step failed") }

// RunSoloIntegrityWorker must run inside the confined trusted worker process.
// It never catches SQLite failures as successful findings. Its returned page is
// staged only after every read/close/context check succeeds; no global PASS is
// emitted while the remaining coverage is unimplemented.
func RunSoloIntegrityWorker(parent context.Context, gate io.Reader, request SoloIntegrityWorkerRequest) (result SoloIntegrityWorkerResult, err error) {
	defer func() {
		if err != nil {
			result = SoloIntegrityWorkerResult{}
		}
	}()
	var signal [1]byte
	if gate == nil {
		return result, soloIntegrityScanFailure()
	}
	if _, err = io.ReadFull(gate, signal[:]); err != nil || signal[0] != 1 {
		return result, soloIntegrityScanFailure()
	}
	ctx, cancel := context.WithCancel(parent)
	defer cancel()
	if err = ctx.Err(); err != nil {
		return result, err
	}
	if !filepath.IsAbs(request.Artifact) || request.Bytes <= 0 || request.Bytes > soloIntegritySnapshotLimit || len(request.SHA256) != 64 || request.CoreID == "" || request.SchemaVersion != SchemaVersion || request.Cursor.After < 0 {
		return result, soloIntegrityScanFailure()
	}
	if request.Cursor.Phase == "" {
		request.Cursor.Phase = "sqlite"
	}
	if !soloIntegrityErasureCursorValid(request.Cursor) || !soloIntegrityPendingStateCursorValid(request.Cursor) || request.Cursor.Generation < 0 || (request.Cursor.Phase != "sqlite" && request.Cursor.Phase != "atoms" && request.Cursor.Phase != "events" && request.Cursor.Phase != "embeddings" && request.Cursor.Phase != "vector_index" && request.Cursor.Phase != "fts" && request.Cursor.Phase != "intake" && request.Cursor.Phase != "assertions" && request.Cursor.Phase != "knowledge" && request.Cursor.Phase != "knowledge_inventory" && request.Cursor.Phase != "withdrawal_barriers" && request.Cursor.Phase != "outbox" && request.Cursor.Phase != "state_checkpoints" && request.Cursor.Phase != "state_tail" && request.Cursor.Phase != "state_erasure_copies" && request.Cursor.Phase != "reindex" && request.Cursor.Phase != "rebuild" && request.Cursor.Phase != "source_receipts" && request.Cursor.Phase != "erasure_receipts" && request.Cursor.Phase != "retention_erasure_inventory" && request.Cursor.Phase != "pending_work") {
		return result, soloIntegrityScanFailure()
	}
	file, err := os.Open(request.Artifact)
	if err != nil {
		return result, err
	}
	info, statErr := file.Stat()
	if statErr != nil || !info.Mode().IsRegular() || info.Size() != request.Bytes {
		file.Close()
		return result, soloIntegrityScanFailure()
	}
	hash := sha256.New()
	buffer := make([]byte, 65536)
	var copied int64
	for {
		if err = ctx.Err(); err != nil {
			break
		}
		var n int
		n, err = file.Read(buffer)
		if n > 0 {
			hash.Write(buffer[:n])
			copied += int64(n)
			if copied > request.Bytes {
				err = soloIntegrityScanFailure()
				break
			}
		}
		if err != nil {
			break
		}
	}
	closeErr := file.Close()
	if err != io.EOF || closeErr != nil || copied != request.Bytes || hex.EncodeToString(hash.Sum(nil)) != request.SHA256 {
		return result, soloIntegrityScanFailure()
	}
	registerVec.Do(vec.Auto)
	db, err := sql.Open("sqlite3", sqliteFileURI(request.Artifact, url.Values{"mode": {"ro"}, "immutable": {"1"}, "_busy_timeout": {"0"}}))
	if err != nil {
		return result, err
	}
	defer func() {
		if e := db.Close(); err == nil {
			err = e
		}
	}()
	db.SetMaxOpenConns(1)
	conn, err := db.Conn(ctx)
	if err != nil {
		return result, err
	}
	defer func() {
		if e := conn.Close(); err == nil {
			err = e
		}
	}()
	// An oversized SQLite value fails the step before a Go Scan can allocate
	// it. This is a backpressure boundary, never a corruption/PASS conversion.
	if err = conn.Raw(func(raw any) error {
		native, ok := raw.(*sqlite3.SQLiteConn)
		if !ok {
			return soloIntegrityScanFailure()
		}
		native.SetLimit(sqlite3.SQLITE_LIMIT_LENGTH, 131072)
		return nil
	}); err != nil {
		return result, err
	}
	if _, err = conn.ExecContext(ctx, "PRAGMA query_only=ON; PRAGMA cache_size=-4096; PRAGMA temp_store=MEMORY; PRAGMA trusted_schema=OFF"); err != nil {
		return result, err
	}
	var identity string
	var version, application int
	if err = conn.QueryRowContext(ctx, "PRAGMA application_id").Scan(&application); err != nil {
		return result, err
	}
	if err = conn.QueryRowContext(ctx, "PRAGMA user_version").Scan(&version); err != nil {
		return result, err
	}
	if application != ApplicationID || version != request.SchemaVersion {
		return result, soloIntegrityScanFailure()
	}
	// Bound catalog materialization before the verifier reads any source table.
	// Hash identity alone does not authenticate executable schema expressions.
	var catalogBytes, catalogObjects int64
	if err = conn.QueryRowContext(ctx, `SELECT count(*),coalesce(sum(length(CAST(type AS BLOB))+length(CAST(name AS BLOB))+length(CAST(tbl_name AS BLOB))+length(CAST(coalesce(sql,'') AS BLOB))),0) FROM sqlite_schema`).Scan(&catalogObjects, &catalogBytes); err != nil {
		return result, err
	}
	if catalogObjects > cutoverMaxSchemaObjects || catalogBytes > 2<<20 {
		return result, soloIntegrityScanFailure()
	}
	if err = verifyCutoverSchemaMode(ctx, conn, version, true); err != nil {
		return result, err
	}
	if err = verifyCutoverLedger(ctx, conn, version); err != nil {
		return result, err
	}
	if err = conn.QueryRowContext(ctx, "SELECT core_id FROM core_metadata WHERE singleton=1").Scan(&identity); err != nil {
		return result, err
	}
	if identity != request.CoreID {
		return result, soloIntegrityScanFailure()
	}
	result.Pending = append([]string(nil), soloIntegrityPending...)
	switch request.Cursor.Phase {
	case "sqlite":
		err = soloIntegrityScanSQLite(ctx, conn, &result)
	case "atoms":
		err = soloIntegrityScanAtoms(ctx, conn, request.Cursor.After, &result)
	case "events":
		err = soloIntegrityScanEvents(ctx, conn, request.Cursor.After, &result)
	case "embeddings":
		err = soloIntegrityScanEmbeddings(ctx, conn, request.Cursor.After, &result)
	case "vector_index":
		err = soloIntegrityScanVectorIndex(ctx, conn, request.Cursor, &result)
	case "fts":
		err = soloIntegrityScanFTS(ctx, conn, request.Cursor.After, &result)
	case "intake":
		err = soloIntegrityScanIntake(ctx, conn, request.Cursor.After, &result)
	case "assertions":
		err = soloIntegrityScanAssertions(ctx, conn, request.Cursor.After, &result)
	case "knowledge":
		err = soloIntegrityScanKnowledge(ctx, conn, request.Cursor.After, &result)
	case "knowledge_inventory":
		err = soloIntegrityScanPendingKnowledge(ctx, conn, request.Cursor, &result)
	case "withdrawal_barriers":
		err = soloIntegrityScanWithdrawalBarriers(ctx, conn, request.Cursor.After, &result)
	case "outbox":
		err = soloIntegrityScanOutbox(ctx, conn, request.Cursor.After, &result)
	case "state_checkpoints":
		err = soloIntegrityScanStateCheckpoints(ctx, conn, request.Cursor.After, &result)
	case "state_tail":
		if request.Cursor.After != 0 || request.Cursor.Generation != 0 {
			return result, soloIntegrityScanFailure()
		}
		err = soloIntegrityScanStateTail(ctx, conn, &result)
	case "state_erasure_copies":
		err = soloIntegrityScanStateErasureCopies(ctx, conn, request.Cursor.After, &result)
	case "reindex":
		err = soloIntegrityScanReindex(ctx, conn, request.Cursor.After, &result)
	case "rebuild":
		err = soloIntegrityScanRebuild(ctx, conn, request.Cursor.After, &result)
	case "erasure_receipts":
		err = soloIntegrityScanErasureManifest(ctx, conn, request.Cursor, &result)
	case "retention_erasure_inventory":
		err = soloIntegrityScanRetentionErasureInventory(ctx, conn, request.Cursor, &result)
	case "pending_work":
		err = soloIntegrityScanPendingWork(ctx, conn, request.Cursor, &result)
	case "source_receipts":
		err = soloIntegrityScanSourceReceipts(ctx, conn, request.Cursor, &result)
	}
	if err != nil {
		return result, err
	}
	if err = ctx.Err(); err != nil {
		return result, err
	}
	encoded, marshalErr := json.Marshal(result)
	if marshalErr != nil || len(encoded) > 65536 || len(result.Findings) > 64 {
		return result, soloIntegrityScanFailure()
	}
	return result, nil
}
