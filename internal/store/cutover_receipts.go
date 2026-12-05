package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"slices"
	"strings"

	"github.com/ajadi/quipu3/internal/domain"
	"github.com/ajadi/quipu3/internal/scopepolicy"
)

// Evidence-only preparation. A caller must separately validate authenticated
// source use, complete mapping/adoption/deny disposition, fencing and canonical
// import before an executable apply may be exposed.
type cutoverEvidenceRun struct {
	RunID, TargetCoreID, Actor, Reason string
	CreatedAt                          int64
}

type cutoverEvidenceDecision struct {
	SourceID, Kind, LocalKey, TargetKey string
	SourceRevision, TargetRevision      int64
	Payload                             cutoverDecisionPayload
}

func cloneCutoverRow(row cutoverRow) cutoverRow {
	copy := cutoverRow{Table: row.Table, Values: make(map[string]any, len(row.Values))}
	for name, value := range row.Values {
		if blob, ok := value.([]byte); ok {
			value = slices.Clone(blob)
		}
		copy.Values[name] = value
	}
	return copy
}

func buildCutoverEvidence(ctx context.Context, inputs []*cutoverInventory, run cutoverEvidenceRun, decisions []cutoverEvidenceDecision, admission scopepolicy.Admission) ([]cutoverRow, error) {
	if admission == nil {
		return nil, domain.Fail("policy_rejected", "cutover evidence admission is required")
	}
	plan, err := buildCutoverPlan(ctx, inputs)
	if err != nil {
		return nil, err
	}
	if err = validateCutoverTargetCore(inputs, run.TargetCoreID); err != nil {
		return nil, err
	}
	if !canonicalCutoverID(run.RunID) || !scopepolicy.Text(run.Actor) || !scopepolicy.Text(run.Reason) || len(run.Actor) > 8192 || len(run.Reason) > 8192 || len(decisions) > cutoverMaxRows {
		return nil, cutoverReadError()
	}
	planDigest, err := cutoverPlanHash(plan)
	if err != nil {
		return nil, err
	}
	unique := map[string]cutoverRow{}
	var retainedBytes int
	add := func(row cutoverRow) error {
		if !cutoverExactColumns(row, cutoverEvidenceColumns[row.Table]) {
			return cutoverReadError()
		}
		encoded, err := encodeCutoverRow(row)
		if err != nil || len(encoded) > cutoverRowByteLimit(row) {
			return cutoverReadError()
		}
		key, err := cutoverNativeKey(row)
		if err != nil {
			return err
		}
		if before, ok := unique[key]; ok {
			a, err := cutoverPlanHash(before)
			if err != nil {
				return err
			}
			b, err := cutoverPlanHash(row)
			if err != nil || a != b {
				return cutoverReadError()
			}
			return nil
		}
		if len(unique) >= cutoverMaxRows || retainedBytes+len(encoded) > cutoverMaxExportBytes {
			return cutoverReadError()
		}
		retainedBytes += len(encoded)
		unique[key] = cloneCutoverRow(row)
		return nil
	}
	ordered := slices.Clone(inputs)
	slices.SortFunc(ordered, func(a, b *cutoverInventory) int { return strings.Compare(a.SourceID, b.SourceID) })
	representatives := map[string]string{}
	for _, input := range ordered {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		history, err := validateCutoverEvidence(ctx, input.Rows, input.CoreID)
		if err != nil {
			return nil, err
		}
		originID := cutoverOriginID(int64(input.Format), int64(input.Version), input.CoreID, input.Fingerprint)
		var coreValue, historyValue, alias any
		if input.CoreID != "" {
			coreValue = input.CoreID
		}
		if history != "" {
			historyValue = history
		}
		if err = add(cutoverRow{Table: "cutover_origins", Values: map[string]any{"origin_id": originID, "inventory_format": int64(input.Format), "schema_version": int64(input.Version), "core_id": coreValue, "fingerprint": input.Fingerprint, "history_run_id": historyValue}}); err != nil {
			return nil, err
		}
		if representatives[originID] != "" {
			alias = representatives[originID]
		} else {
			representatives[originID] = input.SourceID
		}
		manifest, err := json.Marshal(input.Files)
		if err != nil {
			return nil, cutoverReadError()
		}
		if err = add(cutoverRow{Table: "cutover_inputs", Values: map[string]any{"run_id": run.RunID, "source_id": input.SourceID, "origin_id": originID, "alias_source_id": alias, "file_manifest": string(manifest)}}); err != nil {
			return nil, err
		}
		for _, row := range input.Rows {
			if err := ctx.Err(); err != nil {
				return nil, err
			}
			if isCutoverEvidenceTable(row.Table) {
				if err = add(row); err != nil {
					return nil, err
				}
				continue
			}
			payload, err := encodeCutoverLeafRow(row)
			if err != nil || len(payload) > domain.MaxContentBytes {
				return nil, cutoverReadError()
			}
			key, err := cutoverPlanLocalKey(row)
			if err != nil {
				return nil, err
			}
			if err = add(cutoverRow{Table: "cutover_receipts", Values: map[string]any{"origin_id": originID, "table_name": row.Table, "local_key": key, "encoding_version": int64(2), "payload_digest": cutoverDigest(payload), "payload": payload}}); err != nil {
				return nil, err
			}
		}
	}
	var decisionRows []cutoverRow
	for _, decision := range decisions {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if len(decision.LocalKey) > domain.MaxContentBytes || len(decision.TargetKey) > domain.MaxContentBytes || len(decision.SourceID) != 36 || len(decision.Kind) > 32 {
			return nil, cutoverReadError()
		}
		if err := boundCutoverDecisionPayload(decision.Payload); err != nil {
			return nil, err
		}
		payload, err := json.Marshal(decision.Payload)
		if err != nil {
			return nil, cutoverReadError()
		}
		var sourceRevision, targetRevision any
		if decision.SourceRevision != 0 {
			sourceRevision = decision.SourceRevision
		}
		if decision.TargetRevision != 0 {
			targetRevision = decision.TargetRevision
		}
		row := cutoverRow{Table: "cutover_decisions", Values: map[string]any{"run_id": run.RunID, "source_id": decision.SourceID, "kind": decision.Kind, "local_key": decision.LocalKey, "source_revision": sourceRevision, "target_key": decision.TargetKey, "target_revision": targetRevision, "encoding_version": int64(1), "payload_digest": cutoverDigest(payload), "payload": payload}}
		key, err := cutoverNativeKey(row)
		if err != nil {
			return nil, err
		}
		if _, exists := unique[key]; exists {
			return nil, cutoverReadError()
		}
		if err = add(row); err != nil {
			return nil, err
		}
		decisionRows = append(decisionRows, row)
	}
	if err = sortCutoverRows(decisionRows); err != nil {
		return nil, err
	}
	decisionDigest, err := cutoverRowsFingerprint(ctx, cutoverEvidenceDigestFormat, cutoverEvidenceDigestSchema, decisionRows)
	if err != nil {
		return nil, err
	}
	runRow := cutoverRow{Table: "cutover_runs", Values: map[string]any{"run_id": run.RunID, "format": int64(1), "target_core_id": run.TargetCoreID, "plan_digest": planDigest, "decision_digest": decisionDigest, "expected_manifest_digest": strings.Repeat("0", 64), "actor": run.Actor, "reason": run.Reason, "created_at": run.CreatedAt}}
	if err = add(runRow); err != nil {
		return nil, err
	}
	rows := make([]cutoverRow, 0, len(unique)+1)
	for _, row := range unique {
		rows = append(rows, row)
	}
	index, err := indexCutoverEvidence(ctx, rows)
	if err != nil {
		return nil, err
	}
	manifest, err := index.manifest(ctx, run.RunID)
	if err != nil {
		return nil, err
	}
	for _, row := range rows {
		if row.Table == "cutover_runs" && cutoverString(row, "run_id") == run.RunID {
			row.Values["expected_manifest_digest"] = manifest
		}
	}
	rows = append(rows, cutoverRow{Table: "cutover_commits", Values: map[string]any{"run_id": run.RunID, "sequence": int64(1), "kind": "evidence_seal", "manifest_digest": manifest, "committed_at": run.CreatedAt}})
	if err = sortCutoverRows(rows); err != nil {
		return nil, err
	}
	if _, err = validateCutoverEvidence(ctx, rows, run.TargetCoreID); err != nil {
		return nil, err
	}
	for _, row := range rows {
		if err = admitCutoverEvidenceRow(ctx, row, admission); err != nil {
			return nil, err
		}
	}
	return rows, ctx.Err()
}

// Writes only admitted immutable evidence into the caller's transaction. The
// savepoint makes a rejected batch leave no partial receipts even if the caller
// catches the error. Replays compare exact bytes and never touch canonical rows.
func writeCutoverEvidence(ctx context.Context, tx *sql.Tx, proposed []cutoverRow, admission scopepolicy.Admission) error {
	if tx == nil || admission == nil {
		return domain.Fail("policy_rejected", "transaction and cutover admission are required")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if len(proposed) > cutoverMaxRows {
		return cutoverReadError()
	}
	var admittedBytes int
	for _, row := range proposed {
		if err := ctx.Err(); err != nil {
			return err
		}
		if !cutoverExactColumns(row, cutoverEvidenceColumns[row.Table]) {
			return cutoverReadError()
		}
		encoded, err := encodeCutoverRow(row)
		if err != nil || len(encoded) > cutoverRowByteLimit(row) {
			return cutoverReadError()
		}
		admittedBytes += len(encoded)
		if admittedBytes > cutoverMaxExportBytes {
			return cutoverReadError()
		}
	}
	rows := make([]cutoverRow, len(proposed))
	for i, row := range proposed {
		if !isCutoverEvidenceTable(row.Table) {
			return cutoverReadError()
		}
		rows[i] = cloneCutoverRow(row)
	}
	var coreID string
	if tx.QueryRowContext(ctx, "SELECT core_id FROM core_metadata WHERE singleton=1").Scan(&coreID) != nil {
		return cutoverEvidenceWriteError(ctx)
	}
	if _, err := validateCutoverEvidence(ctx, rows, coreID); err != nil {
		return err
	}
	for _, row := range rows {
		if row.Table == "cutover_commits" && cutoverString(row, "kind") == "apply_seal" {
			// Only carry an ancestral apply seal; this helper cannot claim one for
			// the current target. Native history still has to validate completely.
			for _, run := range rows {
				if run.Table == "cutover_runs" && cutoverString(run, "run_id") == cutoverString(row, "run_id") && cutoverString(run, "target_core_id") == coreID {
					return cutoverReadError()
				}
			}
		}
		if err := admitCutoverEvidenceRow(ctx, row, admission); err != nil {
			return err
		}
	}
	existing := map[string]cutoverRow{}
	var current []cutoverRow
	var currentBytes int
	for _, table := range cutoverTables {
		if !isCutoverEvidenceTable(table.name) {
			continue
		}
		found, err := readCutoverTable(ctx, tx, table, cutoverMaxRows-len(current))
		if err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			return err
		}
		for _, row := range found {
			encoded, err := encodeCutoverRow(row)
			if err != nil {
				return err
			}
			currentBytes += len(encoded)
			if currentBytes > cutoverMaxExportBytes {
				return cutoverReadError()
			}
			key, err := cutoverNativeKey(row)
			if err != nil {
				return err
			}
			existing[key] = row
		}
		current = append(current, found...)
	}
	proposedKeys := map[string]bool{}
	for _, row := range rows {
		key, err := cutoverNativeKey(row)
		if err != nil {
			return err
		}
		proposedKeys[key] = true
		if before, exists := existing[key]; exists {
			a, err := cutoverPlanHash(before)
			if err != nil {
				return err
			}
			b, err := cutoverPlanHash(row)
			if err != nil || a != b {
				return cutoverReadError()
			}
		}
	}
	for key := range existing {
		if !proposedKeys[key] {
			return cutoverReadError()
		}
	}
	if _, err := tx.ExecContext(ctx, "SAVEPOINT cutover_evidence_batch"); err != nil {
		return cutoverEvidenceWriteError(ctx)
	}
	complete := false
	defer func() {
		if !complete {
			if _, err := tx.ExecContext(context.WithoutCancel(ctx), "ROLLBACK TO cutover_evidence_batch"); err != nil {
				// A failed savepoint rollback cannot leave an outer transaction
				// that a caller could accidentally commit with partial evidence.
				tx.Rollback()
				return
			}
			if _, err := tx.ExecContext(context.WithoutCancel(ctx), "RELEASE cutover_evidence_batch"); err != nil {
				tx.Rollback()
			}
		}
	}()
	if err := sortCutoverRows(rows); err != nil {
		return err
	}
	for _, row := range rows {
		key, err := cutoverNativeKey(row)
		if err != nil {
			return err
		}
		if _, exists := existing[key]; exists {
			continue
		}
		columns := strings.Split(cutoverEvidenceColumns[row.Table], ",")
		args := make([]any, len(columns))
		for i, name := range columns {
			args[i] = row.Values[name]
		}
		query := "INSERT INTO " + row.Table + "(" + strings.Join(columns, ",") + ") VALUES(" + strings.TrimSuffix(strings.Repeat("?,", len(columns)), ",") + ")"
		if _, err = tx.ExecContext(ctx, query, args...); err != nil {
			return cutoverEvidenceWriteError(ctx)
		}
	}
	if _, err := tx.ExecContext(ctx, "RELEASE cutover_evidence_batch"); err != nil {
		return cutoverEvidenceWriteError(ctx)
	}
	complete = true
	return nil
}

func cutoverEvidenceWriteError(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	return cutoverReadError()
}
