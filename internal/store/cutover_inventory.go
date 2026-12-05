package store

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/ajadi/quipu3/internal/domain"
	"github.com/ajadi/quipu3/internal/scopepolicy"
	vec "github.com/asg017/sqlite-vec-go-bindings/cgo"
	"github.com/mattn/go-sqlite3"
)

// The inventory is private until the apply protocol and trusted CLI/API owner
// boundary are implemented. Inspecting a source neither adopts it nor fences it.
const (
	cutoverInventoryFormat = 3
	cutoverMaxSourceBytes  = 128 << 20
	cutoverMaxExportBytes  = 64 << 20
	cutoverMaxRows         = 100000
)

type cutoverFile struct {
	Present bool   `json:"present"`
	Bytes   int64  `json:"bytes"`
	SHA256  string `json:"sha256"`
}

type cutoverRow struct {
	Table  string         `json:"table"`
	Values map[string]any `json:"values"`
	// Only the admission view decodes JSON TEXT. Retained values/fingerprints
	// preserve original event/audit bytes, including whitespace and escapes.
	admissionValues map[string]any
}

type cutoverInventory struct {
	Format      int
	SourceID    string
	CoreID      string
	Version     int
	Files       [3]cutoverFile // database, WAL, SHM; never source-local integer IDs
	Fingerprint string         // complete durable rows, independent of file layout
	Rows        []cutoverRow
}

type cutoverTable struct {
	name, order string
	version     int
}

// cutoverMaxSourceSchema and cutoverTargetSchema are the newest source schema
// cutover reads and the schema its target is built at. A new migration must
// extend cutover explicitly (sources, receipts and import), so both are fixed
// literals and a test requires them to equal SchemaVersion.
const (
	cutoverMaxSourceSchema = 88
	cutoverTargetSchema    = 88
)

// Cutover cannot yet carry admitted activity, provenance, maintenance work or
// projections or client grants. Source schemas add these tables from v10 through the
// current schema; the notes below classify the later ones.
//
// Schemas 65 through 84 add the erasure-basis chain and issuances (65) and the
// projections that mirror admitted activity (66, 79); each is activity. The
// guard (75) and policy-scope (81) projections, their pending queues and the
// seeded *_state singletons are derived from ordinary atoms, guards and policy
// revisions, so a fresh store already holds rows in them: they are rebuilt on
// the target, never exported and never activity. Every other migration through
// 84 adds indexes only.
//
// Schemas 85 and 86 add no table. 85 adds intake_outbox.note_disposition and
// an intake_events index; 86 adds client_grants.device_kind, the generated
// valid_until, an immutability trigger and an index. intake_events,
// intake_outbox and client_grants are activity since 10 and 14, so a source
// or target holding a reported note, its disposition or a device grant is
// refused exactly as before; the expected catalog of both schemas comes from
// migrations[:version].
//
// solo_historical_authority (64) and its projection erasure_basis_solo_authority_objects
// (73) are not listed: every ordinary authorized write captures an event-image row
// (captureSoloEventAuthority), so listing them refused every native source and every
// target that took a later edit. Payload-image rows exist only with Solo payloads,
// which stay listed. Imported objects get no historical authority (reads fail closed).
func cutoverActivityTables(version int) []string {
	if version >= 88 {
		return append(cutoverActivityTables(87), "knowledge_audit_retention")
	}
	if version >= 87 {
		// A transfer must never silently discard delivery or decision attribution.
		return append(cutoverActivityTables(86), "knowledge_audit_deliveries", "knowledge_audit_actions")
	}
	if version >= 79 {
		return append(cutoverActivityTables(78),
			"erasure_basis_working_context_scope_headers",
			"erasure_basis_working_context_scope_refs",
			"erasure_basis_working_context_scope_pending",
			"erasure_basis_procedure_scope_headers",
			"erasure_basis_procedure_scope_refs",
			"erasure_basis_procedure_scope_pending",
		)
	}
	if version >= 66 {
		return append(cutoverActivityTables(65), "erasure_basis_maintenance_sources", "erasure_basis_procedure_environment_sources")
	}
	if version >= 65 {
		return append(cutoverActivityTables(64),
			"erasure_basis_commits",
			"erasure_basis_facts",
			"erasure_basis_chunks",
			"erasure_basis_relations",
			"erasure_issuances",
			"erasure_issuance_components",
			"erasure_issuance_chunks",
		)
	}
	if version >= 64 {
		return cutoverActivityTables(63) // no new activity table: see above
	}
	if version >= 61 {
		return append(cutoverActivityTables(60),
			"solo_sessions",
			"solo_session_admissions",
			"solo_session_consumers",
			"solo_session_admission_seals",
			"solo_session_consumer_receipts",
			"solo_session_phases",
			"solo_targets",
			"solo_payloads",
			"solo_payload_sources",
			"solo_payload_seals",
			"solo_payload_redactions",
			"solo_commands",
			"solo_command_initial_steps",
			"solo_session_effects",
			"solo_effect_sources",
			"solo_effect_seals",
			"solo_previews",
			"solo_preview_effects",
			"solo_preview_seals",
			"solo_command_steps",
			"solo_compensation_receipts",
			"solo_support_barriers",
			"solo_integrity_jobs",
			"solo_integrity_steps",
			"solo_restore_dispositions",
		)
	}
	if version >= 60 {
		return append(cutoverActivityTables(59), "erasure_procedure_roots")
	}
	if version >= 58 {
		return append(cutoverActivityTables(57), "procedure_records", "procedure_versions", "procedure_commands", "procedure_dependencies", "erasure_procedure_redactions")
	}
	if version >= 57 {
		return append(cutoverActivityTables(56), "procedure_environment_heads", "procedure_environment_commands")
	}
	if version >= 56 {
		return append(cutoverActivityTables(55), "usage_outcomes", "usage_outcome_dependencies", "erasure_usage_outcome_redactions")
	}
	if version >= 55 {
		return append(cutoverActivityTables(54), "working_context_records", "working_context_versions", "working_context_commands", "working_context_dependencies", "erasure_working_context_roots", "erasure_working_context_redactions")
	}
	if version >= 54 {
		return append(cutoverActivityTables(53), "erasure_restore_audits", "erasure_restore_history", "erasure_restore_roots", "erasure_restore_closures")
	}
	if version >= 53 {
		return append(cutoverActivityTables(52), "erasure_fts_scrubs")
	}
	if version >= 52 {
		return append(cutoverActivityTables(51), "erasure_vector_scrubs")
	}
	if version >= 51 {
		return append(cutoverActivityTables(50), "erasure_retained_redactions")
	}
	if version >= 50 {
		return append(cutoverActivityTables(49), "erasure_history_redactions")
	}
	if version >= 49 {
		return append(cutoverActivityTables(48), "erasure_operational_redactions")
	}
	if version >= 48 {
		return append(cutoverActivityTables(47), "erasure_atom_redactions")
	}
	if version >= 47 {
		return append(cutoverActivityTables(46), "erasure_copy_redactions")
	}
	if version >= 46 {
		return append(cutoverActivityTables(45), "erasure_payload_redactions")
	}
	if version >= 45 {
		return append(cutoverActivityTables(44), "state_intake_identities")
	}
	if version >= 44 {
		return append(cutoverActivityTables(43), "knowledge_rebuild_reference_sets", "knowledge_rebuild_references")
	}
	if version >= 43 {
		return append(cutoverActivityTables(42), "erasure_authorities")
	}
	// Schema42 receipt ownership is derived from the six native evidence tables.
	// It is validated/rebuilt at intake, not exported or treated as new activity.
	if version >= 41 {
		return append(cutoverActivityTables(40), "consolidation_reference_sets", "consolidation_references")
	}
	if version >= 40 {
		return append(cutoverActivityTables(39), "supersession_history_references")
	}
	if version >= 39 {
		return append(cutoverActivityTables(38), "memory_effect_references", "memory_effect_outputs")
	}
	if version >= 38 {
		return append(cutoverActivityTables(37), "erasure_receipts", "erasure_source_roots", "erasure_atom_roots", "erasure_objects", "erasure_edges", "erasure_gc")
	}
	if version >= 37 {
		return append(cutoverActivityTables(36), "source_retention_receipts", "state_retention_checkpoints", "state_retention_views")
	}
	if version >= 36 {
		return append(cutoverActivityTables(35), "consolidation_selections", "consolidation_group_heads")
	}
	if version >= 35 {
		return append(cutoverActivityTables(34), "consolidation_plans")
	}
	if version >= 34 {
		return append(cutoverActivityTables(33), "representations", "representation_derivations")
	}
	if version >= 33 {
		return append(cutoverActivityTables(32), "evidence_assessments", "evidence_assessment_basis")
	}
	if version >= 32 {
		return append(cutoverActivityTables(31), "knowledge_rebuild_plans")
	}
	if version >= 31 {
		return append(cutoverActivityTables(30), "knowledge_lineage_frontier", "knowledge_lineage_sweep_commands", "knowledge_lineage_sweep_participants")
	}
	if version >= 30 {
		return append(cutoverActivityTables(29), "knowledge_lineage_barriers")
	}
	if version >= 29 {
		return append(cutoverActivityTables(28), "knowledge_parent_edges", "knowledge_parent_bindings")
	}
	if version >= 28 {
		return append(cutoverActivityTables(27), "source_lifecycle_receipts")
	}
	if version >= 27 {
		return append(cutoverActivityTables(26), "memory_ingest_bindings", "memory_policy_effects", "memory_policy_candidates")
	}
	if version >= 26 {
		return append(cutoverActivityTables(25), "supersession_history_record_sets", "supersession_history_records")
	}
	if version >= 25 {
		return append(cutoverActivityTables(24), "supersession_temporal_compositions", "supersession_temporal_roles", "supersession_temporal_notifications")
	}
	if version >= 24 {
		return append(cutoverActivityTables(23), "supersession_history_captures")
	}
	if version >= 23 {
		return append(cutoverActivityTables(22), "selection_events", "selection_event_roots")
	}
	if version >= 22 {
		return append(cutoverActivityTables(21), "knowledge_selections")
	}
	if version >= 21 {
		return append(cutoverActivityTables(20), "knowledge_dependency_barriers", "knowledge_current_dependencies", "knowledge_invalidation_projection", "knowledge_invalidation_commands", "knowledge_invalidation_participants")
	}
	if version >= 20 {
		return append(cutoverActivityTables(19), "knowledge_records", "knowledge_source_identities", "knowledge_versions", "knowledge_sources", "knowledge_heads", "knowledge_commands")
	}
	if version >= 19 {
		return append(cutoverActivityTables(18), "supersession_commands", "supersession_participant_events")
	}
	if version >= 18 {
		return append(cutoverActivityTables(17), "episodes", "episode_heads", "episode_commands", "episode_entries", "episode_sources", "episode_entry_sources")
	}
	if version >= 17 {
		return append(cutoverActivityTables(16), "contradiction_commands", "contradiction_participant_events")
	}
	if version >= 16 {
		return append(cutoverActivityTables(15), "temporal_assertions", "temporal_frames", "temporal_segments", "temporal_reviews")
	}
	if version >= 14 {
		return []string{"intake_events", "intake_outbox", "evidence_records", "assertions", "assertion_versions", "maintenance_jobs", "state_authority", "state_effects", "state_projection", "client_grants", "client_grant_events", "client_attribution"}
	}
	if version >= 13 {
		return []string{"intake_events", "intake_outbox", "evidence_records", "assertions", "assertion_versions", "maintenance_jobs", "state_authority", "state_effects", "state_projection"}
	}
	if version >= 12 {
		return []string{"intake_events", "intake_outbox", "evidence_records", "assertions", "assertion_versions", "maintenance_jobs"}
	}
	if version >= 11 {
		return []string{"intake_events", "intake_outbox", "evidence_records", "assertions", "assertion_versions"}
	}
	if version >= 10 {
		return []string{"intake_events", "intake_outbox"}
	}
	return nil
}

// Explicit allowlist: derived FTS/vec indexes are rebuilt from durable rows.
// Keep identity and audit rows even when they confer no target authority.
var cutoverTables = []cutoverTable{
	{"scopes", "scope_key", 4},
	{"atoms", "id", 4},
	{"atom_value_profiles", "atom_id", 15},
	{"atom_tags", "atom_id,tag", 4},
	{"events", "id", 4},
	{"embedding_generations", "id", 4},
	{"atom_embeddings", "generation_id,atom_id", 4},
	{"atom_vec_rows", "generation_id,atom_id", 4},
	{"embedding_reindex_items", "generation_id,atom_id", 5},
	{"core_metadata", "singleton", 6},
	{"project_registry", "project_id", 6},
	{"policy_state", "singleton", 7},
	{"scope_registry", "scope_id", 7},
	{"legacy_scope_bindings", "physical_scope", 7},
	{"atom_memberships", "atom_id,scope_id", 7},
	{"membership_events", "event_id", 7},
	{"authorization_config", "singleton", 8},
	{"authorization_events", "revision", 8},
	{"object_guards", "atom_id", 8},
	{"cutover_runs", "run_id", 9},
	{"cutover_origins", "origin_id", 9},
	{"cutover_inputs", "run_id,source_id", 9},
	{"cutover_receipts", "origin_id,table_name,local_key", 9},
	{"cutover_decisions", "run_id,source_id,kind,local_key", 9},
	{"cutover_commits", "run_id,sequence", 9},
}

func inspectCutoverSource(ctx context.Context, path, sourceID string, admission scopepolicy.Admission) (*cutoverInventory, error) {
	return inspectCutoverSourceFiles(ctx, path, sourceID, admission, copyCutoverFiles)
}

// The private copier permits the trusted authority boundary to read only its
// pinned, authorized descriptors. Ordinary inventory keeps its existing copier.
func inspectCutoverSourceFiles(ctx context.Context, path, sourceID string, admission scopepolicy.Admission, copyFiles func(context.Context, string, string) ([3]cutoverFile, error)) (*cutoverInventory, error) {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if domain.ValidateID(sourceID) != nil || !filepath.IsAbs(path) {
		return nil, domain.Invalid("absolute source path and stable source UUID are required")
	}
	if admission == nil || copyFiles == nil {
		return nil, domain.Fail("policy_rejected", "complete source admission is required")
	}
	// Raw copies are private recovery artifacts, not admitted semantic candidates.
	// No source SQLite connection is opened: even a read-only WAL connection can
	// alter the original SHM. Only these disposable copies are opened by SQLite.
	stage, err := os.MkdirTemp("", ".quipu-cutover-inventory-")
	if err != nil {
		return nil, cutoverReadError()
	}
	defer os.RemoveAll(stage)
	if err = secureSnapshotDirectory(stage); err != nil {
		return nil, cutoverReadError()
	}
	copyPath := filepath.Join(stage, "source.db")
	files, err := copyFiles(ctx, path, copyPath)
	if err != nil {
		return nil, err
	}
	registerVec.Do(vec.Auto)
	db, err := sql.Open("sqlite3", sqliteReadOnlyURI(copyPath))
	if err != nil {
		return nil, cutoverReadError()
	}
	defer db.Close()
	db.SetMaxOpenConns(1)
	conn, err := db.Conn(ctx)
	if err != nil {
		return nil, cutoverReadError()
	}
	defer conn.Close()
	if err = conn.Raw(func(driver any) error {
		sqlite, ok := driver.(*sqlite3.SQLiteConn)
		if !ok {
			return cutoverReadError()
		}
		sqlite.SetLimit(sqlite3.SQLITE_LIMIT_LENGTH, 1<<20)
		sqlite.SetLimit(sqlite3.SQLITE_LIMIT_SQL_LENGTH, 128<<10)
		return nil
	}); err != nil {
		return nil, cutoverReadError()
	}
	if _, err = conn.ExecContext(ctx, "PRAGMA trusted_schema=OFF; PRAGMA query_only=ON"); err != nil {
		return nil, cutoverReadError()
	}
	result := &cutoverInventory{Format: cutoverInventoryFormat, SourceID: sourceID, Files: files}
	var app int
	if conn.QueryRowContext(ctx, "PRAGMA application_id").Scan(&app) != nil || app != ApplicationID ||
		conn.QueryRowContext(ctx, "PRAGMA user_version").Scan(&result.Version) != nil || result.Version < 4 || result.Version > cutoverMaxSourceSchema {
		return nil, domain.Fail("incompatible_schema", fmt.Sprintf("cutover requires a recognized schema-v4 through v%d source", cutoverMaxSourceSchema))
	}
	if err = verifyCutoverSchema(ctx, conn, result.Version); err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, cutoverReadError()
	}
	if err = verifyCutoverLedger(ctx, conn, result.Version); err != nil {
		return nil, err
	}
	if result.Version >= 10 {
		// Admitted activity would be lost or merged without a mapping design.
		for _, table := range cutoverActivityTables(result.Version) {
			var rows int
			if conn.QueryRowContext(ctx, "SELECT count(*) FROM "+table).Scan(&rows) != nil {
				return nil, cutoverReadError()
			}
			if rows != 0 {
				return nil, domain.Fail("not_available", "cutover cannot yet carry intake activity or maintenance work")
			}
		}
		if result.Version >= 13 {
			var sequence, horizon int64
			if conn.QueryRowContext(ctx, "SELECT sequence,horizon_sequence FROM state_checkpoint WHERE singleton=1").Scan(&sequence, &horizon) != nil {
				return nil, cutoverReadError()
			}
			if sequence != 0 || horizon != 0 {
				return nil, domain.Fail("not_available", "cutover cannot yet carry state projections")
			}
		}
	}
	var integrity string
	if conn.QueryRowContext(ctx, "PRAGMA integrity_check(1)").Scan(&integrity) != nil || integrity != "ok" {
		return nil, cutoverReadError()
	}
	foreign, err := conn.QueryContext(ctx, "PRAGMA foreign_key_check")
	if err != nil {
		return nil, cutoverReadError()
	}
	violations := foreign.Next()
	err = foreign.Err()
	foreign.Close()
	if violations || err != nil {
		return nil, cutoverReadError()
	}
	if result.Version >= 6 {
		if conn.QueryRowContext(ctx, "SELECT core_id FROM core_metadata WHERE singleton=1").Scan(&result.CoreID) != nil || domain.ValidateID(result.CoreID) != nil {
			return nil, cutoverReadError()
		}
	}
	digest := sha256.New()
	fmt.Fprintf(digest, "quipu-cutover-inventory:%d\nschema:%d\n", result.Format, result.Version)
	var bytes int
	for _, table := range cutoverTables {
		if table.version > result.Version {
			continue
		}
		rows, readErr := readCutoverTable(ctx, conn, table, cutoverMaxRows-len(result.Rows))
		if readErr != nil {
			return nil, readErr
		}
		for _, row := range rows {
			encoded, encodeErr := encodeCutoverRow(row)
			if encodeErr != nil || len(encoded) > cutoverRowByteLimit(row) || bytes+len(encoded) > cutoverMaxExportBytes {
				return nil, domain.Invalid("source exceeds cutover inventory limits")
			}
			if err = admitCutoverEvidenceRow(ctx, row, admission); err != nil {
				return nil, err
			}
			bytes += len(encoded)
			digest.Write(encoded)
			digest.Write([]byte{'\n'})
			row.admissionValues = nil
			result.Rows = append(result.Rows, row)
		}
	}
	if err = ctx.Err(); err != nil {
		return nil, err
	}
	result.Fingerprint = fmt.Sprintf("%x", digest.Sum(nil))
	if _, err = validateCutoverEvidence(ctx, result.Rows, result.CoreID); err != nil {
		return nil, err
	}
	return result, nil
}

type cutoverQueryer interface {
	QueryContext(context.Context, string, ...any) (*sql.Rows, error)
	QueryRowContext(context.Context, string, ...any) *sql.Row
}

func readCutoverTable(ctx context.Context, conn cutoverQueryer, table cutoverTable, remaining int) ([]cutoverRow, error) {
	var objectType string
	if conn.QueryRowContext(ctx, "SELECT type FROM sqlite_master WHERE name=?", table.name).Scan(&objectType) != nil || objectType != "table" {
		return nil, cutoverReadError()
	}
	// Table/order come exclusively from cutoverTables, never from source text.
	rows, err := conn.QueryContext(ctx, "SELECT * FROM "+table.name+" ORDER BY "+table.order+" LIMIT ?", remaining+1)
	if err != nil {
		return nil, cutoverReadError()
	}
	defer rows.Close()
	columns, err := rows.Columns()
	if err != nil {
		return nil, cutoverReadError()
	}
	var result []cutoverRow
	var bytes int
	for rows.Next() {
		if len(result) >= remaining {
			return nil, domain.Invalid("source exceeds cutover row limit")
		}
		values, refs := make([]any, len(columns)), make([]any, len(columns))
		for i := range values {
			refs[i] = &values[i]
		}
		if rows.Scan(refs...) != nil {
			return nil, cutoverReadError()
		}
		row := cutoverRow{Table: table.name, Values: make(map[string]any, len(columns)), admissionValues: make(map[string]any, len(columns))}
		for i, name := range columns {
			if name == "content_folded" || name == "vec_index_version" {
				continue // generated/search-index representation
			}
			value := values[i]
			switch raw := value.(type) {
			case string:
				if len(raw) > domain.MaxContentBytes {
					return nil, domain.Invalid("source exceeds cutover value limit")
				}
				if !utf8.ValidString(raw) {
					return nil, cutoverReadError()
				}
			case []byte:
				if len(raw) > domain.MaxContentBytes {
					return nil, domain.Invalid("source exceeds cutover value limit")
				}
			}
			if _, binary := value.([]byte); binary && (table.name != "atom_embeddings" || name != "vector") && (!isCutoverEvidenceTable(table.name) || name != "payload") {
				return nil, cutoverReadError()
			}
			row.Values[name] = value
			if !isCutoverEvidenceTable(table.name) && (name == "payload" || name == "provenance" || name == "configuration" || name == "guard" || name == "profile") {
				text, ok := value.(string)
				if !ok || !json.Valid([]byte(text)) || !cutoverJSONSurrogatesValid(text) {
					return nil, cutoverReadError()
				}
				// Decode before admission: JSON escapes must not hide credentials.
				decoder := json.NewDecoder(strings.NewReader(text))
				decoder.UseNumber()
				value, err = cutoverJSON(decoder, 0)
				if err != nil {
					return nil, cutoverReadError()
				}
			}
			row.admissionValues[name] = value
		}
		encoded, err := encodeCutoverRow(row)
		if err != nil || len(encoded) > cutoverRowByteLimit(row) || bytes+len(encoded) > cutoverMaxExportBytes {
			return nil, domain.Invalid("source exceeds cutover inventory limits")
		}
		bytes += len(encoded)
		result = append(result, row)
	}
	if rows.Err() != nil {
		return nil, cutoverReadError()
	}
	return result, nil
}

// Called only after JSON syntax and UTF-8 validation. Go's decoder replaces
// unpaired surrogate escapes with U+FFFD; reject that lossy transformation so
// admission checks the source's actual content without replacement characters.
func cutoverJSONSurrogatesValid(text string) bool {
	for i := 0; i < len(text); i++ {
		if text[i] != '\\' {
			continue
		}
		i++
		if text[i] != 'u' {
			continue // Includes escaped backslashes: their following text is literal.
		}
		unit, err := strconv.ParseUint(text[i+1:i+5], 16, 16)
		if err != nil {
			return false
		}
		i += 4
		if unit >= 0xdc00 && unit <= 0xdfff {
			return false
		}
		if unit < 0xd800 || unit > 0xdbff {
			continue
		}
		if i+6 >= len(text) || text[i+1:i+3] != `\u` {
			return false
		}
		low, err := strconv.ParseUint(text[i+3:i+7], 16, 16)
		if err != nil || low < 0xdc00 || low > 0xdfff {
			return false
		}
		i += 6
	}
	return true
}

// Preserve integer precision and reject duplicate keys before policy sees a
// decoded document; otherwise a later key could conceal an earlier credential.
func cutoverJSON(decoder *json.Decoder, depth int) (any, error) {
	if depth > 64 {
		return nil, cutoverReadError()
	}
	token, err := decoder.Token()
	if err != nil {
		return nil, err
	}
	delim, container := token.(json.Delim)
	if !container {
		return token, nil
	}
	if delim == '{' {
		object := map[string]any{}
		for decoder.More() {
			keyToken, err := decoder.Token()
			key, ok := keyToken.(string)
			if err != nil || !ok {
				return nil, cutoverReadError()
			}
			if _, duplicate := object[key]; duplicate {
				return nil, cutoverReadError()
			}
			if object[key], err = cutoverJSON(decoder, depth+1); err != nil {
				return nil, err
			}
		}
		_, err = decoder.Token()
		return object, err
	}
	if delim != '[' {
		return nil, cutoverReadError()
	}
	array := []any{}
	for decoder.More() {
		item, err := cutoverJSON(decoder, depth+1)
		if err != nil {
			return nil, err
		}
		array = append(array, item)
	}
	_, err = decoder.Token()
	return array, err
}

// A matching second pass detects concurrent checkpoint/writer changes. This is
// an inventory stability check, not a durable fence or permission to apply.
func copyCutoverFiles(ctx context.Context, source, destination string) ([3]cutoverFile, error) {
	var result [3]cutoverFile
	if _, err := os.Lstat(source + "-journal"); !os.IsNotExist(err) {
		return result, domain.Fail("not_available", "source has a rollback journal or cannot be inspected")
	}
	remaining := int64(cutoverMaxSourceBytes)
	for i, suffix := range []string{"", "-wal", "-shm"} {
		data, info, err := readCutoverFile(ctx, source+suffix, remaining)
		if err != nil {
			return result, err
		}
		result[i] = info
		if !info.Present {
			if i == 0 {
				return result, cutoverReadError()
			}
			continue
		}
		remaining -= int64(len(data))
		if err = os.WriteFile(destination+suffix, data, 0600); err != nil {
			return result, cutoverReadError()
		}
		if err = secureSnapshotFile(destination + suffix); err != nil {
			return result, cutoverReadError()
		}
	}
	if err := cutoverInventoryCopyFault("after_first_pass"); err != nil {
		return result, err
	}
	for i, suffix := range []string{"", "-wal", "-shm"} {
		_, after, err := readCutoverFile(ctx, source+suffix, cutoverMaxSourceBytes)
		if err != nil {
			return result, err
		}
		if !reflect.DeepEqual(after, result[i]) {
			return result, domain.Fail("not_available", "source changed while taking its inventory")
		}
	}
	if _, err := os.Lstat(source + "-journal"); !os.IsNotExist(err) {
		return result, domain.Fail("not_available", "source has a rollback journal or cannot be inspected")
	}
	return result, nil
}

func readCutoverFile(ctx context.Context, path string, maxBytes int64) ([]byte, cutoverFile, error) {
	var result cutoverFile
	if err := supersessionContextCurrent(ctx); err != nil {
		return nil, result, err
	}
	file, release, err := openCutoverInventoryFile(path, maxBytes)
	if err != nil {
		return nil, result, err
	}
	if file == nil {
		return nil, result, nil
	}
	defer release()
	defer file.Close()
	if err = cutoverInventoryReadFault("after_open"); err != nil {
		return nil, result, err
	}
	if err = supersessionContextCurrent(ctx); err != nil {
		return nil, result, err
	}
	data, err := io.ReadAll(io.LimitReader(file, maxBytes+1))
	if err != nil || int64(len(data)) > maxBytes {
		return nil, result, cutoverReadError()
	}
	if err = cutoverInventoryReadFault("after_read"); err != nil {
		return nil, result, err
	}
	if err = supersessionContextCurrent(ctx); err != nil {
		return nil, result, err
	}
	result = cutoverFile{Present: true, Bytes: int64(len(data)), SHA256: fmt.Sprintf("%x", sha256.Sum256(data))}
	return data, result, nil
}

func cutoverReadError() error {
	return domain.Fail("incompatible_schema", "source inventory is unavailable or invalid")
}
