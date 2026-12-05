package store

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"slices"
	"strings"

	"github.com/ajadi/quipu3/internal/domain"
)

type cutoverEvidenceIndex struct {
	rows      map[string]cutoverRow
	runs      map[string]cutoverRow
	origins   map[string]cutoverRow
	inputs    map[string][]cutoverRow
	receipts  map[string][]cutoverRow
	decisions map[string][]cutoverRow
	commits   map[string][]cutoverRow
}

func cutoverNativeKey(row cutoverRow) (string, error) {
	key, err := cutoverPlanLocalKey(row)
	return row.Table + ":" + key, err
}

func cutoverOriginID(format, version int64, coreID, fingerprint string) string {
	return cutoverDigest([]byte(fmt.Sprintf("quipu-cutover-origin:1\n%d\n%d\n%s\n%s\n", format, version, coreID, fingerprint)))
}

func cutoverString(row cutoverRow, name string) string {
	value, _ := row.Values[name].(string)
	return value
}
func cutoverInt(row cutoverRow, name string) int64 {
	value, _ := row.Values[name].(int64)
	return value
}

func validateCutoverNativeRow(row cutoverRow) error {
	if !cutoverExactColumns(row, cutoverEvidenceColumns[row.Table]) {
		return cutoverReadError()
	}
	for name, value := range row.Values {
		if value == nil {
			if (row.Table == "cutover_origins" && (name == "core_id" || name == "history_run_id")) || (row.Table == "cutover_inputs" && name == "alias_source_id") || (row.Table == "cutover_decisions" && (name == "source_revision" || name == "target_revision")) {
				continue
			}
			return cutoverReadError()
		}
		switch name {
		case "format", "inventory_format", "schema_version", "encoding_version", "source_revision", "target_revision", "created_at", "committed_at", "sequence":
			if _, ok := value.(int64); !ok {
				return cutoverReadError()
			}
		case "payload":
			v, ok := value.([]byte)
			if !ok || len(v) == 0 || len(v) > domain.MaxContentBytes || cutoverDigest(v) != cutoverString(row, "payload_digest") {
				return cutoverReadError()
			}
		default:
			v, ok := value.(string)
			if !ok {
				return cutoverReadError()
			}
			switch name {
			case "run_id", "target_core_id", "core_id", "source_id", "alias_source_id", "history_run_id":
				if !canonicalCutoverID(v) {
					return cutoverReadError()
				}
			case "origin_id", "fingerprint", "plan_digest", "decision_digest", "expected_manifest_digest", "manifest_digest", "payload_digest":
				if !cutoverHashValid(v) {
					return cutoverReadError()
				}
			case "actor", "reason":
				if strings.TrimSpace(v) == "" || len(v) > 8192 {
					return cutoverReadError()
				}
			case "local_key":
				if len(v) == 0 || len(v) > domain.MaxContentBytes {
					return cutoverReadError()
				}
			}
		}
	}
	if _, err := encodeCutoverRow(row); err != nil {
		return err
	}
	switch row.Table {
	case "cutover_runs":
		if cutoverInt(row, "format") != 1 {
			return cutoverReadError()
		}
	case "cutover_origins":
		format, version := cutoverInt(row, "inventory_format"), cutoverInt(row, "schema_version")
		coreID, history := cutoverString(row, "core_id"), cutoverString(row, "history_run_id")
		if (format != 2 && format != 3) || version < 4 || version > cutoverMaxSourceSchema || (format == 2 && version >= 9) || (version < 6) != (coreID == "") || (history != "" && version < 9) || cutoverString(row, "origin_id") != cutoverOriginID(format, version, coreID, cutoverString(row, "fingerprint")) {
			return cutoverReadError()
		}
	case "cutover_inputs":
		var files [3]cutoverFile
		manifest := cutoverString(row, "file_manifest")
		if len(manifest) > 2048 || decodeCutoverStrict([]byte(manifest), &files) != nil || !files[0].Present {
			return cutoverReadError()
		}
		// Canonical form also excludes wrong-length arrays and omitted fields.
		encoded, err := json.Marshal(files)
		if err != nil || string(encoded) != manifest {
			return cutoverReadError()
		}
		var size int64
		for _, file := range files {
			if !file.Present {
				if file.Bytes != 0 || file.SHA256 != "" {
					return cutoverReadError()
				}
				continue
			}
			if file.Bytes < 0 || file.Bytes > cutoverMaxSourceBytes || !cutoverHashValid(file.SHA256) {
				return cutoverReadError()
			}
			size += file.Bytes
		}
		if size > cutoverMaxSourceBytes || cutoverString(row, "source_id") == cutoverString(row, "alias_source_id") {
			return cutoverReadError()
		}
	case "cutover_receipts":
		if cutoverInt(row, "encoding_version") != 2 {
			return cutoverReadError()
		}
		leaf, err := decodeCutoverLeaf(row.Values["payload"].([]byte))
		if err != nil {
			return err
		}
		key, err := cutoverPlanLocalKey(leaf)
		if err != nil || key != cutoverString(row, "local_key") || leaf.Table != cutoverString(row, "table_name") {
			return cutoverReadError()
		}
	case "cutover_decisions":
		if cutoverInt(row, "encoding_version") != 1 {
			return cutoverReadError()
		}
		return validateCutoverDecision(row)
	case "cutover_commits":
		if cutoverInt(row, "sequence") < 1 || !slices.Contains([]string{"checkpoint", "evidence_seal", "apply_seal"}, cutoverString(row, "kind")) {
			return cutoverReadError()
		}
	}
	return nil
}

func indexCutoverEvidence(ctx context.Context, rows []cutoverRow) (*cutoverEvidenceIndex, error) {
	index := &cutoverEvidenceIndex{rows: map[string]cutoverRow{}, runs: map[string]cutoverRow{}, origins: map[string]cutoverRow{}, inputs: map[string][]cutoverRow{}, receipts: map[string][]cutoverRow{}, decisions: map[string][]cutoverRow{}, commits: map[string][]cutoverRow{}}
	if len(rows) > cutoverMaxRows {
		return nil, cutoverReadError()
	}
	var total int
	for _, row := range rows {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		encoded, err := encodeCutoverRow(row)
		total += len(encoded)
		if err != nil || len(encoded) > cutoverRowByteLimit(row) || total > cutoverMaxExportBytes {
			return nil, cutoverReadError()
		}
		if !isCutoverEvidenceTable(row.Table) {
			continue
		}
		if err = validateCutoverNativeRow(row); err != nil {
			return nil, err
		}
		key, err := cutoverNativeKey(row)
		if err != nil {
			return nil, err
		}
		if _, exists := index.rows[key]; exists {
			return nil, cutoverReadError()
		}
		index.rows[key] = row
		run, origin := cutoverString(row, "run_id"), cutoverString(row, "origin_id")
		switch row.Table {
		case "cutover_runs":
			index.runs[run] = row
		case "cutover_origins":
			index.origins[origin] = row
		case "cutover_inputs":
			index.inputs[run] = append(index.inputs[run], row)
		case "cutover_receipts":
			index.receipts[origin] = append(index.receipts[origin], row)
		case "cutover_decisions":
			index.decisions[run] = append(index.decisions[run], row)
		case "cutover_commits":
			index.commits[run] = append(index.commits[run], row)
		}
	}
	if len(index.runs) > cutoverMaxHistoryRuns {
		return nil, domain.Invalid("cutover exceeds historical run limit")
	}
	return index, nil
}

// SQLite BINARY ordering for the admitted primary keys (TEXT and INTEGER).
func sortCutoverRows(rows []cutoverRow) error {
	ranks := map[string]int{}
	orders := map[string][]string{}
	for i, table := range cutoverTables {
		ranks[table.name] = i
		orders[table.name] = strings.Split(table.order, ",")
	}
	for _, row := range rows {
		if _, ok := ranks[row.Table]; !ok {
			return cutoverReadError()
		}
		for _, name := range orders[row.Table] {
			switch row.Values[name].(type) {
			case string, int64:
			default:
				return cutoverReadError()
			}
		}
	}
	slices.SortFunc(rows, func(a, b cutoverRow) int {
		if a.Table != b.Table {
			return ranks[a.Table] - ranks[b.Table]
		}
		for _, name := range orders[a.Table] {
			av, bv := a.Values[name], b.Values[name]
			if ai, ok := av.(int64); ok {
				bi, ok := bv.(int64)
				if !ok {
					return -1
				}
				if ai < bi {
					return -1
				}
				if ai > bi {
					return 1
				}
			} else {
				bs, ok := bv.(string)
				if !ok {
					return 1
				}
				if cmp := strings.Compare(av.(string), bs); cmp != 0 {
					return cmp
				}
			}
		}
		return 0
	})
	return nil
}

// Evidence and decision digests keep the inventory-format-3, schema-9 domain in
// which the evidence tables were introduced. They never follow later schema
// versions, so digests recorded by earlier runs stay verifiable after upgrades.
const (
	cutoverEvidenceDigestFormat = 3
	cutoverEvidenceDigestSchema = 9
)

func cutoverRowsFingerprint(ctx context.Context, format, version int, rows []cutoverRow) (string, error) {
	rows = slices.Clone(rows)
	if err := sortCutoverRows(rows); err != nil {
		return "", err
	}
	h := sha256.New()
	fmt.Fprintf(h, "quipu-cutover-inventory:%d\nschema:%d\n", format, version)
	for _, row := range rows {
		if err := ctx.Err(); err != nil {
			return "", err
		}
		encoded, err := encodeCutoverRow(row)
		if err != nil {
			return "", err
		}
		h.Write(encoded)
		h.Write([]byte{'\n'})
	}
	return fmt.Sprintf("%x", h.Sum(nil)), nil
}

// A run manifest binds its own metadata, direct observations, leaf receipts and
// decisions. Origins bind complete ancestor inventories; no payload nests them.
func (index *cutoverEvidenceIndex) manifest(ctx context.Context, runID string) (string, error) {
	run, exists := index.runs[runID]
	if !exists {
		return "", cutoverReadError()
	}
	values := make(map[string]any, len(run.Values))
	for k, v := range run.Values {
		values[k] = v
	}
	values["expected_manifest_digest"] = ""
	rows := []cutoverRow{{Table: run.Table, Values: values}}
	rows = append(rows, index.inputs[runID]...)
	rows = append(rows, index.decisions[runID]...)
	seen := map[string]bool{}
	for _, input := range index.inputs[runID] {
		origin := cutoverString(input, "origin_id")
		if seen[origin] {
			continue
		}
		seen[origin] = true
		value, ok := index.origins[origin]
		if !ok {
			return "", cutoverReadError()
		}
		rows = append(rows, value)
		rows = append(rows, index.receipts[origin]...)
	}
	if err := sortCutoverRows(rows); err != nil {
		return "", err
	}
	h := sha256.New()
	h.Write([]byte("quipu-cutover-evidence-manifest:1\n"))
	for _, row := range rows {
		if err := ctx.Err(); err != nil {
			return "", err
		}
		encoded, err := encodeCutoverRow(row)
		if err != nil {
			return "", err
		}
		h.Write(encoded)
		h.Write([]byte{'\n'})
	}
	return fmt.Sprintf("%x", h.Sum(nil)), nil
}

func (index *cutoverEvidenceIndex) closure(runID string) (map[string]bool, map[string]bool, error) {
	runs, origins, visiting := map[string]bool{}, map[string]bool{}, map[string]bool{}
	var visit func(string) error
	visit = func(id string) error {
		if visiting[id] {
			return cutoverReadError()
		}
		if runs[id] {
			return nil
		}
		if _, ok := index.runs[id]; !ok {
			return cutoverReadError()
		}
		visiting[id] = true
		if len(index.inputs[id]) < 1 || len(index.inputs[id]) > 16 {
			return cutoverReadError()
		}
		for _, input := range index.inputs[id] {
			originID := cutoverString(input, "origin_id")
			origin, ok := index.origins[originID]
			if !ok {
				return cutoverReadError()
			}
			origins[originID] = true
			if ancestor := cutoverString(origin, "history_run_id"); ancestor != "" {
				if err := visit(ancestor); err != nil {
					return err
				}
			}
		}
		visiting[id] = false
		runs[id] = true
		return nil
	}
	err := visit(runID)
	return runs, origins, err
}

func (index *cutoverEvidenceIndex) closureRows(runID string) ([]cutoverRow, error) {
	runs, origins, err := index.closure(runID)
	if err != nil {
		return nil, err
	}
	var rows []cutoverRow
	for _, row := range index.rows {
		if runs[cutoverString(row, "run_id")] || origins[cutoverString(row, "origin_id")] && (row.Table == "cutover_origins" || row.Table == "cutover_receipts") {
			rows = append(rows, row)
		}
	}
	return rows, nil
}

func validateCutoverEvidence(ctx context.Context, rows []cutoverRow, currentCoreID string) (string, error) {
	index, err := indexCutoverEvidence(ctx, rows)
	if err != nil {
		return "", err
	}
	if len(index.rows) == 0 {
		return "", nil
	}
	root, coreRuns := "", map[string]string{}
	for id, run := range index.runs {
		core := cutoverString(run, "target_core_id")
		if coreRuns[core] != "" {
			return "", cutoverReadError()
		}
		coreRuns[core] = id
		if core == currentCoreID {
			root = id
		}
	}
	if root == "" {
		return "", cutoverReadError()
	}
	reachable, origins, err := index.closure(root)
	if err != nil || len(reachable) != len(index.runs) || len(origins) != len(index.origins) {
		return "", cutoverReadError()
	}
	for _, row := range index.rows {
		if run := cutoverString(row, "run_id"); run != "" && !reachable[run] {
			return "", cutoverReadError()
		}
		if origin := cutoverString(row, "origin_id"); origin != "" && !origins[origin] {
			return "", cutoverReadError()
		}
	}
	for id, run := range index.runs {
		if err := ctx.Err(); err != nil {
			return "", err
		}
		inputIDs, representatives := map[string]cutoverRow{}, map[string]string{}
		ordered := slices.Clone(index.inputs[id])
		if err := sortCutoverRows(ordered); err != nil {
			return "", err
		}
		for _, input := range ordered {
			source, origin := cutoverString(input, "source_id"), cutoverString(input, "origin_id")
			if cutoverString(input, "alias_source_id") != representatives[origin] {
				return "", cutoverReadError()
			}
			if representatives[origin] == "" {
				representatives[origin] = source
			}
			inputIDs[source] = input
		}
		for _, decision := range index.decisions[id] {
			if _, ok := inputIDs[cutoverString(decision, "source_id")]; !ok {
				return "", cutoverReadError()
			}
		}
		decisionDigest, err := cutoverRowsFingerprint(ctx, cutoverEvidenceDigestFormat, cutoverEvidenceDigestSchema, index.decisions[id])
		if err != nil || decisionDigest != cutoverString(run, "decision_digest") {
			return "", cutoverReadError()
		}
		// No target identity can recur anywhere in its own source ancestry.
		runAncestors, originAncestors, err := index.closure(id)
		if err != nil {
			return "", err
		}
		for ancestor := range runAncestors {
			if ancestor != id && cutoverString(index.runs[ancestor], "target_core_id") == cutoverString(run, "target_core_id") {
				return "", cutoverReadError()
			}
		}
		for origin := range originAncestors {
			if cutoverString(index.origins[origin], "core_id") == cutoverString(run, "target_core_id") {
				return "", cutoverReadError()
			}
		}
		manifest, err := index.manifest(ctx, id)
		if err != nil || manifest != cutoverString(run, "expected_manifest_digest") {
			return "", cutoverReadError()
		}
		commits := slices.Clone(index.commits[id])
		if err := sortCutoverRows(commits); err != nil {
			return "", err
		}
		sealed, applied := false, false
		for i, commit := range commits {
			if cutoverInt(commit, "sequence") != int64(i+1) || cutoverString(commit, "manifest_digest") != manifest {
				return "", cutoverReadError()
			}
			switch cutoverString(commit, "kind") {
			case "checkpoint":
				if sealed {
					return "", cutoverReadError()
				}
			case "evidence_seal":
				if sealed {
					return "", cutoverReadError()
				}
				sealed = true
			case "apply_seal":
				if !sealed || applied {
					return "", cutoverReadError()
				}
				applied = true
			}
		}
		if !sealed {
			return "", cutoverReadError()
		}
	}
	// Reconstruct each original semantic fingerprint. Omitting even an orphaned
	// history row or one ancestral record invalidates the original observation.
	for _, origin := range index.origins {
		if err := ctx.Err(); err != nil {
			return "", err
		}
		version, format := int(cutoverInt(origin, "schema_version")), int(cutoverInt(origin, "inventory_format"))
		var original []cutoverRow
		for _, receipt := range index.receipts[cutoverString(origin, "origin_id")] {
			leaf, err := decodeCutoverLeaf(receipt.Values["payload"].([]byte))
			if err != nil || validateCutoverLeaf(leaf, version) != nil {
				return "", cutoverReadError()
			}
			original = append(original, leaf)
		}
		if history := cutoverString(origin, "history_run_id"); history != "" {
			if cutoverString(index.runs[history], "target_core_id") != cutoverString(origin, "core_id") {
				return "", cutoverReadError()
			}
			native, err := index.closureRows(history)
			if err != nil {
				return "", err
			}
			original = append(original, native...)
		}
		if err := validateCutoverCoreIdentity(&cutoverInventory{Version: version, CoreID: cutoverString(origin, "core_id"), Rows: original}); err != nil {
			return "", err
		}
		fingerprint, err := cutoverRowsFingerprint(ctx, format, version, original)
		if err != nil || fingerprint != cutoverString(origin, "fingerprint") {
			return "", cutoverReadError()
		}
	}
	return root, nil
}

func validateCutoverSharedEvidence(inputs []*cutoverInventory) error {
	seen := map[string]string{}
	for _, input := range inputs {
		for _, row := range input.Rows {
			if !isCutoverEvidenceTable(row.Table) {
				continue
			}
			key, err := cutoverNativeKey(row)
			if err != nil {
				return err
			}
			digest, err := cutoverPlanHash(row)
			if err != nil {
				return err
			}
			if before, exists := seen[key]; exists && before != digest {
				return domain.Fail("not_available", "conflicting ancestral cutover evidence")
			}
			seen[key] = digest
		}
	}
	return nil
}

func validateCutoverTargetCore(inputs []*cutoverInventory, target string) error {
	if !canonicalCutoverID(target) {
		return cutoverReadError()
	}
	for _, input := range inputs {
		if strings.EqualFold(input.CoreID, target) {
			return domain.Invalid("cutover requires a distinct target Core identity")
		}
		for _, row := range input.Rows {
			if (row.Table == "cutover_runs" && strings.EqualFold(cutoverString(row, "target_core_id"), target)) || (row.Table == "cutover_origins" && strings.EqualFold(cutoverString(row, "core_id"), target)) {
				return domain.Invalid("cutover target Core must differ from every ancestral Core")
			}
		}
	}
	return nil
}
