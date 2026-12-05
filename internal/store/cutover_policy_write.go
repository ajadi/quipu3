package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"time"
	"unicode/utf8"

	"github.com/ajadi/quipu3/internal/domain"
	"github.com/ajadi/quipu3/internal/scopepolicy"
)

// This frozen private candidate is neither a source-use grant nor permission to
// publish configuration. Native policy starts at revision 2 after the built-in
// fail-closed revision 1; every carried binding/deny starts at revision 1.
type cutoverPolicyWritePlan struct {
	run                          cutoverEvidenceRun
	adoptionDigest, policyDigest string
	configuration, digest        string
}

type cutoverPolicyWriteResult struct {
	RunID, TargetCoreID, PolicyDigest string
	Revision, Epoch                   int64
	Replayed                          bool
}

type cutoverPolicyImportResult struct {
	Import cutoverImportResult
	Policy cutoverPolicyWriteResult
}

func prepareCutoverPolicyWrite(ctx context.Context, run cutoverEvidenceRun, p *cutoverPolicyPlan, admission scopepolicy.Admission) (*cutoverPolicyWritePlan, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if p == nil || p.Adoption == nil || p.Adoption.Mapping == nil || admission == nil {
		return nil, domain.Fail("policy_rejected", "cutover policy preparation requires a complete plan and admission")
	}
	if run.TargetCoreID != p.Adoption.Mapping.Decisions.TargetCoreID || run.Actor != p.Decisions.Actor || run.Reason != p.Decisions.Reason || p.Decisions.AdoptionDigest != p.Adoption.Digest {
		return nil, cutoverPolicyWriteConflict()
	}
	// Bound all caller-controlled strings/counts before hashing or copying. The
	// original policy builder admits decisions and configuration separately.
	if !cutoverPolicyWriteBounded(p) {
		return nil, cutoverReadError()
	}
	digest, err := cutoverPlanHash(struct {
		Format         int
		AdoptionDigest string
		Decisions      cutoverPolicyDecisions
		Sources        []cutoverPolicySource
		Policy         scopepolicy.Configuration
	}{p.Format, p.Adoption.Digest, p.Decisions, p.Sources, p.Policy})
	if err != nil || p.Format != 1 || digest != p.Digest {
		return nil, cutoverPolicyWriteConflict()
	}
	scopes := map[string]bool{}
	if len(p.Adoption.Mapping.Scopes) > cutoverMaxRows {
		return nil, cutoverReadError()
	}
	for _, scope := range p.Adoption.Mapping.Scopes {
		if !scopepolicy.ScopeID(scope) {
			return nil, cutoverReadError()
		}
		scopes[scope] = true
	}
	encoded, err := json.Marshal(p.Policy)
	if err != nil || len(encoded) > domain.MaxContentBytes {
		return nil, cutoverReadError()
	}
	if err = cutoverPolicyWriteConfiguration(string(encoded), scopes); err != nil {
		return nil, err
	}
	w := &cutoverPolicyWritePlan{run: run, adoptionDigest: p.Adoption.Digest, policyDigest: digest, configuration: string(encoded)}
	if w.digest, err = cutoverPolicyWriteDigest(w); err != nil {
		return nil, err
	}
	// Everything retained in w is an immutable value before external callbacks.
	for _, row := range cutoverPolicyWriteRows(w, 0) {
		if err = admitCutoverEvidenceRow(ctx, row, admission); err != nil {
			return nil, err
		}
	}
	return w, ctx.Err()
}

func cutoverPolicyWriteBounded(p *cutoverPolicyPlan) bool {
	if len(p.Sources) > 16 || len(p.Decisions.Principals)+len(p.Decisions.Denies) > scopepolicy.MaxEntries || len(p.Policy.Bindings)+len(p.Policy.Denies) > scopepolicy.MaxEntries || len(p.Policy.Grants) != 0 || len(p.Policy.Promotions) != 0 {
		return false
	}
	budget := 0
	text := func(values ...string) bool {
		for _, value := range values {
			budget += len(value)
			if len(value) > 1024 || budget > domain.MaxContentBytes || !utf8.ValidString(value) {
				return false
			}
		}
		return true
	}
	if !text(p.Digest, p.Adoption.Digest, p.Decisions.AdoptionDigest, p.Decisions.Actor, p.Decisions.Reason) {
		return false
	}
	for _, d := range p.Decisions.Principals {
		if !text(d.SourceID, d.Principal, d.TargetPrincipal, d.TargetUserScope) {
			return false
		}
	}
	for _, d := range p.Decisions.Denies {
		if !text(d.SourceID, d.DenyID, d.TargetID) {
			return false
		}
	}
	for _, s := range p.Sources {
		if !text(s.SourceID, s.ConfigurationDigest, s.State) {
			return false
		}
	}
	budget = 0
	if !text(p.Policy.Version) {
		return false
	}
	for _, b := range p.Policy.Bindings {
		if !text(b.Principal, b.UserScope, b.Resolution) {
			return false
		}
	}
	for _, d := range p.Policy.Denies {
		if !text(d.ID, d.Kind, d.Subject, d.Principal, d.Operation) {
			return false
		}
	}
	return true
}

func cutoverPolicyWriteDigest(w *cutoverPolicyWritePlan) (string, error) {
	if w == nil || !canonicalCutoverID(w.run.RunID) || !canonicalCutoverID(w.run.TargetCoreID) || !scopepolicy.Text(w.run.Actor) || !scopepolicy.Text(w.run.Reason) || w.run.CreatedAt < 0 || !cutoverHashValid(w.adoptionDigest) || !cutoverHashValid(w.policyDigest) || len(w.configuration) > domain.MaxContentBytes || !utf8.ValidString(w.configuration) {
		return "", cutoverReadError()
	}
	return cutoverPlanHash(struct {
		Domain, AdoptionDigest, PolicyDigest, Configuration string
		Format                                              int
		Run                                                 cutoverEvidenceRun
	}{"quipu-cutover-native-policy", w.adoptionDigest, w.policyDigest, w.configuration, 1, w.run})
}

func cutoverPolicyWriteConfiguration(raw string, scopes map[string]bool) error {
	c, err := decodeCutoverPolicy(raw, scopes)
	if err != nil {
		return err
	}
	if len(c.Grants) != 0 || len(c.Promotions) != 0 {
		return cutoverPolicyWriteConflict()
	}
	for _, b := range c.Bindings {
		if b.Revision != 1 {
			return cutoverPolicyWriteConflict()
		}
	}
	for _, d := range c.Denies {
		if d.Revision != 1 || !d.Active || !canonicalCutoverID(d.ID) {
			return cutoverPolicyWriteConflict()
		}
	}
	return nil
}

func cutoverPolicyWriteRows(w *cutoverPolicyWritePlan, epoch int64) []cutoverRow {
	row := cutoverRow{Table: "authorization_config", Values: map[string]any{"singleton": int64(1), "revision": int64(2), "configuration": w.configuration, "actor": w.run.Actor, "reason": w.run.Reason, "changed_at": w.run.CreatedAt}}
	event := cloneCutoverRow(row)
	event.Table = "authorization_events"
	delete(event.Values, "singleton")
	rows := []cutoverRow{row, event}
	if epoch != 0 {
		rows = append(rows, cutoverRow{Table: "policy_state", Values: map[string]any{"singleton": int64(1), "epoch": epoch}})
	}
	return rows
}

// Mandatory composition boundary: an error rolls back BOTH native objects and
// policy even if the caller catches the error and commits its outer transaction.
// It does not bootstrap a schema, open a path, commit, fence or enable serving.
func importCutoverWithPolicy(ctx context.Context, tx *sql.Tx, proposed *cutoverImportPlan, policy *cutoverPolicyWritePlan, admission scopepolicy.Admission) (cutoverPolicyImportResult, error) {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	var zero cutoverPolicyImportResult
	if tx == nil || admission == nil {
		return zero, domain.Fail("policy_rejected", "atomic cutover requires a transaction and admission")
	}
	p, w, err := freezeCutoverPolicyImport(ctx, proposed, policy)
	if err != nil {
		return zero, err
	}
	if _, err = tx.ExecContext(ctx, "SAVEPOINT cutover_import_and_policy"); err != nil {
		return zero, cutoverEvidenceWriteError(ctx)
	}
	complete := false
	defer func() {
		if !complete {
			rollbackCutoverPolicySavepoint(ctx, tx, "cutover_import_and_policy")
		}
	}()
	// No external callback runs after the first canonical mutation. Import and
	// policy primitives authenticate schema/state again using the frozen copies.
	for _, rows := range [][]cutoverRow{p.rows, p.audit, p.evidence, cutoverPolicyWriteRows(w, cutoverPolicyImportEpoch(p)+1)} {
		for _, row := range rows {
			if err = admitCutoverEvidenceRow(ctx, row, admission); err != nil {
				return zero, err
			}
		}
	}
	i, err := importCutoverPlan(ctx, tx, p, cutoverImportAlreadyAdmitted)
	if err != nil {
		return zero, err
	}
	written, err := writeCutoverPolicy(ctx, tx, p, w, cutoverImportAlreadyAdmitted)
	if err != nil {
		return zero, err
	}
	if _, err = tx.ExecContext(ctx, "RELEASE cutover_import_and_policy"); err != nil {
		return zero, cutoverEvidenceWriteError(ctx)
	}
	complete = true
	return cutoverPolicyImportResult{Import: i, Policy: written}, nil
}

// Internal step for the atomic wrapper. A caller must not expose import and
// policy as separately committable public operations.
func writeCutoverPolicy(ctx context.Context, tx *sql.Tx, proposed *cutoverImportPlan, policy *cutoverPolicyWritePlan, admission scopepolicy.Admission) (cutoverPolicyWriteResult, error) {
	var zero cutoverPolicyWriteResult
	if tx == nil || admission == nil {
		return zero, domain.Fail("policy_rejected", "cutover policy write requires a transaction and admission")
	}
	p, w, err := freezeCutoverPolicyImport(ctx, proposed, policy)
	if err != nil {
		return zero, err
	}
	epoch := cutoverPolicyImportEpoch(p)
	replayed, actualEpoch, err := cutoverPolicyWriteState(ctx, tx, p, w, epoch)
	if err != nil {
		return zero, err
	}
	result := cutoverPolicyWriteResult{RunID: w.run.RunID, TargetCoreID: w.run.TargetCoreID, PolicyDigest: w.policyDigest, Revision: 2, Epoch: actualEpoch, Replayed: replayed}
	if replayed {
		return result, ctx.Err()
	}
	if _, err = tx.ExecContext(ctx, "SAVEPOINT cutover_native_policy"); err != nil {
		return zero, cutoverEvidenceWriteError(ctx)
	}
	complete := false
	defer func() {
		if !complete {
			rollbackCutoverPolicySavepoint(ctx, tx, "cutover_native_policy")
		}
	}()
	for _, row := range cutoverPolicyWriteRows(w, epoch+1) {
		if err = admitCutoverEvidenceRow(ctx, row, admission); err != nil {
			return zero, err
		}
	}
	if replayed, _, err = cutoverPolicyWriteState(ctx, tx, p, w, epoch); err != nil {
		return zero, err
	} else if replayed {
		return zero, cutoverPolicyWriteConflict()
	}
	changed, err := tx.ExecContext(ctx, "UPDATE authorization_config SET revision=2,configuration=?,actor=?,reason=?,changed_at=? WHERE singleton=1 AND revision=1", w.configuration, w.run.Actor, w.run.Reason, w.run.CreatedAt)
	if err != nil {
		return zero, cutoverEvidenceWriteError(ctx)
	}
	if count, err := changed.RowsAffected(); err != nil || count != 1 {
		return zero, cutoverPolicyWriteConflict()
	}
	if replayed, actualEpoch, err = cutoverPolicyWriteState(ctx, tx, p, w, epoch); err != nil {
		return zero, err
	} else if !replayed || actualEpoch != epoch+1 {
		return zero, cutoverPolicyWriteConflict()
	}
	if _, err = tx.ExecContext(ctx, "RELEASE cutover_native_policy"); err != nil {
		return zero, cutoverEvidenceWriteError(ctx)
	}
	complete = true
	result.Epoch = actualEpoch
	return result, ctx.Err()
}

func freezeCutoverPolicyImport(ctx context.Context, proposed *cutoverImportPlan, policy *cutoverPolicyWritePlan) (*cutoverImportPlan, *cutoverPolicyWritePlan, error) {
	if err := ctx.Err(); err != nil {
		return nil, nil, err
	}
	if proposed == nil || policy == nil {
		return nil, nil, cutoverPolicyWriteConflict()
	}
	digest, err := cutoverImportDigest(ctx, proposed)
	if err != nil {
		return nil, nil, err
	}
	w := *policy
	wd, err := cutoverPolicyWriteDigest(&w)
	if err != nil || wd != w.digest || digest != proposed.digest || proposed.run != w.run || proposed.adoptionDigest != w.adoptionDigest || proposed.policyDigest != w.policyDigest {
		return nil, nil, cutoverPolicyWriteConflict()
	}
	binding, err := cutoverImportBindingDigest(proposed)
	if err != nil {
		return nil, nil, err
	}
	bound := 0
	for _, row := range proposed.evidence {
		if row.Table == "cutover_runs" && cutoverString(row, "run_id") == w.run.RunID {
			bound++
			if cutoverString(row, "plan_digest") != binding || cutoverString(row, "target_core_id") != w.run.TargetCoreID || cutoverString(row, "actor") != w.run.Actor || cutoverString(row, "reason") != w.run.Reason || cutoverInt(row, "created_at") != w.run.CreatedAt {
				return nil, nil, cutoverPolicyWriteConflict()
			}
		}
	}
	if bound != 1 {
		return nil, nil, cutoverPolicyWriteConflict()
	}
	p := &cutoverImportPlan{run: proposed.run, sourcePlanDigest: proposed.sourcePlanDigest, adoptionDigest: proposed.adoptionDigest, policyDigest: proposed.policyDigest, digest: digest}
	for _, group := range []struct {
		from []cutoverRow
		to   *[]cutoverRow
	}{{proposed.rows, &p.rows}, {proposed.audit, &p.audit}, {proposed.evidence, &p.evidence}} {
		for _, row := range group.from {
			*group.to = append(*group.to, cloneCutoverRow(row))
		}
	}
	return p, &w, ctx.Err()
}

func cutoverPolicyImportEpoch(p *cutoverImportPlan) int64 {
	epoch := int64(2)
	for _, row := range p.audit {
		if row.Table == "policy_state" && cutoverInt(row, "epoch") > epoch {
			epoch = cutoverInt(row, "epoch")
		}
	}
	return epoch
}

func cutoverPolicyWriteState(ctx context.Context, tx *sql.Tx, p *cutoverImportPlan, w *cutoverPolicyWritePlan, importEpoch int64) (replayed bool, actualEpoch int64, returnErr error) {
	defer func() {
		if err := ctx.Err(); err != nil {
			returnErr = err
		}
	}()
	if importEpoch < 2 || importEpoch > cutoverMaxRows+2 {
		return false, 0, cutoverPolicyWriteConflict()
	}
	if err := cutoverImportSchema(ctx, tx, w.run.TargetCoreID); err != nil {
		return false, 0, err
	}
	evidence, err := cutoverImportReadEvidence(ctx, tx)
	if err != nil {
		return false, 0, err
	}
	if err = cutoverImportReplay(ctx, p, evidence); err != nil {
		return false, 0, err
	}
	rows, err := tx.QueryContext(ctx, "SELECT CASE WHEN length(CAST(scope_id AS BLOB))<=1024 THEN scope_id ELSE '' END FROM scope_registry LIMIT ?", cutoverMaxRows+1)
	if err != nil {
		return false, 0, cutoverEvidenceWriteError(ctx)
	}
	scopes := map[string]bool{}
	for rows.Next() {
		var s string
		if rows.Scan(&s) != nil || !scopepolicy.ScopeID(s) || len(scopes) >= cutoverMaxRows {
			rows.Close()
			return false, 0, cutoverPolicyWriteConflict()
		}
		scopes[s] = true
	}
	err = rows.Err()
	rows.Close()
	if err != nil {
		return false, 0, cutoverEvidenceWriteError(ctx)
	}
	if err = cutoverPolicyWriteConfiguration(w.configuration, scopes); err != nil {
		return false, 0, err
	}
	var revision, epoch int64
	if tx.QueryRowContext(ctx, "SELECT revision FROM authorization_config WHERE singleton=1").Scan(&revision) != nil || tx.QueryRowContext(ctx, "SELECT epoch FROM policy_state WHERE singleton=1").Scan(&epoch) != nil {
		return false, 0, cutoverEvidenceWriteError(ctx)
	}
	if revision != 1 && revision != 2 || revision == 1 && epoch != importEpoch || revision == 2 && epoch < importEpoch+1 {
		return false, 0, cutoverPolicyWriteConflict()
	}
	bootstrap := `{"version":"scope-policy-v1","bindings":[],"grants":[],"denies":[],"promotions":[]}`
	for _, table := range []string{"authorization_config", "authorization_events"} {
		var count int
		want := int64(1)
		if table == "authorization_events" {
			want = revision
		}
		if tx.QueryRowContext(ctx, "SELECT count(*) FROM "+table).Scan(&count) != nil || int64(count) != want {
			return false, 0, cutoverPolicyWriteConflict()
		}
		if revision == 1 || table == "authorization_events" {
			if tx.QueryRowContext(ctx, "SELECT count(*) FROM "+table+" WHERE revision=1 AND configuration=? AND actor='migration:008' AND reason='fail closed until owner configures policy' AND changed_at=0", bootstrap).Scan(&count) != nil || count != 1 {
				return false, 0, cutoverPolicyWriteConflict()
			}
		}
		if revision == 2 {
			if tx.QueryRowContext(ctx, "SELECT count(*) FROM "+table+" WHERE revision=2 AND configuration=? AND actor=? AND reason=? AND changed_at=?", w.configuration, w.run.Actor, w.run.Reason, w.run.CreatedAt).Scan(&count) != nil || count != 1 {
				return false, 0, cutoverPolicyWriteConflict()
			}
		}
	}
	return revision == 2, epoch, ctx.Err()
}

func rollbackCutoverPolicySavepoint(ctx context.Context, tx *sql.Tx, name string) {
	cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	if _, err := tx.ExecContext(cleanup, "ROLLBACK TO "+name); err != nil {
		tx.Rollback()
		return
	}
	if _, err := tx.ExecContext(cleanup, "RELEASE "+name); err != nil {
		tx.Rollback()
	}
}

func cutoverPolicyWriteConflict() error {
	return domain.Fail("conflict", "cutover native policy does not match the frozen import")
}
