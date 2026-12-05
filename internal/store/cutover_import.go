package store

import (
	"context"
	"encoding/json"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/ajadi/quipu3/internal/domain"
	"github.com/ajadi/quipu3/internal/scopepolicy"
)

// A private import plan is not owner/source-use authority, a deny disposition,
// a source fence, or retrieval readiness. Those gates belong to the coordinator.
// In particular, this primitive never installs grants or enables serving.
type cutoverImportPlan struct {
	run              cutoverEvidenceRun
	sourcePlanDigest string
	adoptionDigest   string
	policyDigest     string
	rows             []cutoverRow
	audit            []cutoverRow
	evidence         []cutoverRow
	digest           string
	result           cutoverImportResult
}

type cutoverImportResult struct {
	RunID, TargetCoreID, Digest string
	Objects, Generations        int
	Replayed                    bool
}

func buildCutoverImportPlan(ctx context.Context, inputs []*cutoverInventory, run cutoverEvidenceRun, mapping cutoverMappingDecisions, choices []cutoverAdoptionDecision, admission scopepolicy.Admission) (*cutoverImportPlan, error) {
	return buildCutoverImport(ctx, inputs, run, mapping, choices, nil, admission)
}

// Policy binding is preparation, not enforcement. The coordinator must use the
// atomic import/policy writer and satisfy fresh authority and source fence gates.
// Rebuild from explicit decisions; no caller-supplied derived policy is trusted.
func buildCutoverImportPlanWithPolicy(ctx context.Context, inputs []*cutoverInventory, run cutoverEvidenceRun, mapping cutoverMappingDecisions, choices []cutoverAdoptionDecision, policy *cutoverPolicyPlan, admission scopepolicy.Admission) (*cutoverImportPlan, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if policy == nil {
		return nil, domain.Invalid("cutover import requires an explicit policy plan")
	}
	return buildCutoverImport(ctx, inputs, run, mapping, choices, policy, admission)
}

func buildCutoverImport(ctx context.Context, inputs []*cutoverInventory, run cutoverEvidenceRun, mapping cutoverMappingDecisions, choices []cutoverAdoptionDecision, proposedPolicy *cutoverPolicyPlan, admission scopepolicy.Admission) (*cutoverImportPlan, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if admission == nil {
		return nil, domain.Fail("policy_rejected", "canonical import planning requires admission")
	}
	if run.TargetCoreID != mapping.TargetCoreID || run.Actor != mapping.Actor || run.Reason != mapping.Reason {
		return nil, domain.Invalid("cutover run and explicit mapping evidence disagree")
	}
	// Compose data validation without calling external policy between reads of
	// mutable caller inputs. Every resulting durable candidate is admitted below,
	// after all original fields, decisions and receipts have been frozen.
	adoption, err := buildCutoverAdoptionPlan(ctx, inputs, mapping, choices, cutoverImportAlreadyAdmitted)
	if err != nil {
		return nil, err
	}
	p := &cutoverImportPlan{run: run, adoptionDigest: adoption.Digest}
	m := adoption.Mapping
	p.sourcePlanDigest, err = cutoverPlanHash(m.Plan)
	if err != nil {
		return nil, err
	}
	var policyDecisions []cutoverEvidenceDecision
	if proposedPolicy != nil {
		policy, err := buildCutoverPolicyPlan(ctx, inputs, mapping, choices, proposedPolicy.Decisions, cutoverImportAlreadyAdmitted)
		if err != nil {
			return nil, err
		}
		if policy.Digest != proposedPolicy.Digest || policy.Adoption.Digest != adoption.Digest || policy.Decisions.Actor != run.Actor || policy.Decisions.Reason != run.Reason {
			return nil, domain.Invalid("cutover import and explicit policy evidence disagree")
		}
		p.policyDigest = policy.Digest
		policyDecisions, err = cutoverImportDenyReceipts(ctx, inputs, policy)
		if err != nil {
			return nil, err
		}
	}
	var retained int
	add := func(row cutoverRow, audit bool) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		encoded, err := encodeCutoverRow(row)
		if err != nil || len(encoded) > cutoverRowByteLimit(row) || retained+len(encoded) > cutoverMaxExportBytes || len(p.rows)+len(p.audit) >= cutoverMaxRows {
			return cutoverReadError()
		}
		retained += len(encoded)
		if audit {
			p.audit = append(p.audit, cloneCutoverRow(row))
		} else {
			p.rows = append(p.rows, cloneCutoverRow(row))
		}
		return nil
	}
	// Target objects use the same physical compatibility carrier as Create.
	// Only explicit canonical memberships and guards determine disclosure.
	if err = add(cutoverRow{Table: "scopes", Values: map[string]any{"scope_key": "global", "mode": "global", "project_id": ""}}, false); err != nil {
		return nil, err
	}
	if err = add(cutoverRow{Table: "legacy_scope_bindings", Values: map[string]any{"physical_scope": "global", "scope_id": "user:" + run.TargetCoreID}}, true); err != nil {
		return nil, err
	}
	decisions := policyDecisions
	decision := func(source, kind, local, target string, sourceRevision, targetRevision int64, payload cutoverDecisionPayload) {
		decisions = append(decisions, cutoverEvidenceDecision{source, kind, local, target, sourceRevision, targetRevision, payload})
	}
	base := cutoverDecisionPayload{Version: 1, Reason: m.Decisions.Reason}
	scopes := map[string]bool{"user:" + run.TargetCoreID: true}
	for _, s := range m.Decisions.Scopes {
		decision(s.SourceID, "scope", cutoverImportKey(s.Kind, s.LocalKey), s.TargetScope, 0, 0, base)
		if scopes[s.TargetScope] {
			continue
		}
		scopes[s.TargetScope] = true
		family, local, _ := strings.Cut(s.TargetScope, ":")
		if err = add(cutoverRow{Table: "scope_registry", Values: map[string]any{"scope_id": s.TargetScope, "family": family, "local_id": local}}, false); err != nil {
			return nil, err
		}
	}
	atoms := map[cutoverIDKey]cutoverRow{}
	valueProfiles := map[cutoverIDKey]cutoverRow{}
	sourceVersions := map[string]int{}
	tags := map[cutoverIDKey][]string{}
	events := map[cutoverIDKey]int64{}
	for _, input := range inputs {
		sourceVersions[input.SourceID] = input.Version
		for _, row := range input.Rows {
			if err := ctx.Err(); err != nil {
				return nil, err
			}
			switch row.Table {
			case "atoms":
				atoms[cutoverIDKey{input.SourceID, cutoverString(row, "id")}] = row
			case "atom_value_profiles":
				valueProfiles[cutoverIDKey{input.SourceID, cutoverString(row, "atom_id")}] = row
			case "atom_tags":
				key := cutoverIDKey{input.SourceID, cutoverString(row, "atom_id")}
				tags[key] = append(tags[key], cutoverString(row, "tag"))
			case "events":
				events[cutoverIDKey{input.SourceID, cutoverString(row, "id")}] = cutoverInt(row, "atom_revision")
			}
		}
	}
	for _, object := range m.Decisions.Objects {
		revision := cutoverInt(atoms[cutoverIDKey{object.SourceID, object.LocalID}], "revision")
		var targetRevision int64
		if revision > 0 {
			targetRevision = 1
		}
		decision(object.SourceID, "object", cutoverImportKey(object.LocalID), object.TargetID, revision, targetRevision, base)
	}
	mappedEvents := map[string]bool{}
	for _, event := range m.Decisions.Events {
		mappedEvents[event.TargetID] = true
		// Mapped historical IDs are receipts, not new target event revisions.
		decision(event.SourceID, "event", cutoverImportKey(event.LocalID), event.TargetID, events[cutoverIDKey{event.SourceID, event.LocalID}], 0, base)
	}
	seen := map[string]bool{}
	profiles := map[string]string{}
	for _, b := range adoption.Baselines {
		members := make([]cutoverReceiptMembership, len(b.Memberships))
		for i, member := range b.Memberships {
			members[i] = cutoverReceiptMembership{member.Scope, member.Active, member.SourceRevision, member.TargetRevision}
		}
		guard := b.Guard
		decision(b.SourceID, "adoption", cutoverImportKey(b.AtomID), b.TargetID, b.SourceRevision, b.TargetRevision, cutoverDecisionPayload{Version: 1, Reason: b.Reason, Basis: b.Basis, SourceModel: b.SourceModel, SourceGuardRevision: b.SourceGuardRevision, TargetGuardRevision: b.TargetGuardRevision, Memberships: &members, Guard: &guard})
		key := cutoverIDKey{b.SourceID, b.AtomID}
		value := valueProfiles[key]
		if value.Table == "" {
			if sourceVersions[b.SourceID] >= 15 {
				return nil, cutoverReadError()
			}
			profile, _ := json.Marshal(domain.LegacyUnknownValueProfile())
			value = cutoverRow{Table: "atom_value_profiles", Values: map[string]any{"atom_id": b.TargetID, "profile": string(profile)}}
		} else {
			value = cloneCutoverRow(value)
			value.Values["atom_id"] = b.TargetID
		}
		if !cutoverExactColumns(value, cutoverLeafColumns["atom_value_profiles"]) {
			return nil, cutoverReadError()
		}
		var profile domain.ValueProfile
		profileRaw := cutoverString(value, "profile")
		if json.Unmarshal([]byte(profileRaw), &profile) != nil || profile.Validate() != nil {
			return nil, cutoverReadError()
		}
		if seen[b.TargetID] {
			if profiles[b.TargetID] != profileRaw {
				return nil, cutoverReadError()
			}
			continue // Validated aliases agree on the adoption baseline and value profile.
		}
		seen[b.TargetID] = true
		profiles[b.TargetID] = profileRaw
		row := cloneCutoverRow(atoms[key])
		row.Values["id"], row.Values["scope_key"] = b.TargetID, "global"
		row.Values["revision"], row.Values["authorization_model"] = int64(1), scopepolicy.Version
		if !cutoverExactColumns(row, cutoverLeafColumns["atoms"]+",authorization_model") {
			return nil, cutoverReadError()
		}
		atomTags := slices.Clone(tags[key])
		slices.Sort(atomTags)
		payload, err := cutoverImportAtomPayload(row, atomTags, profile)
		if err != nil {
			return nil, err
		}
		if err = add(row, false); err != nil {
			return nil, err
		}
		if err = add(value, false); err != nil {
			return nil, err
		}
		for _, tag := range atomTags {
			if err = add(cutoverRow{Table: "atom_tags", Values: map[string]any{"atom_id": b.TargetID, "tag": tag}}, false); err != nil {
				return nil, err
			}
		}
		rawGuard, err := json.Marshal(b.Guard)
		if err != nil {
			return nil, err
		}
		if err = add(cutoverRow{Table: "object_guards", Values: map[string]any{"atom_id": b.TargetID, "revision": int64(1), "guard": string(rawGuard)}}, false); err != nil {
			return nil, err
		}
		for _, member := range b.Memberships {
			var active int64
			if member.Active {
				active = 1
			}
			if err = add(cutoverRow{Table: "atom_memberships", Values: map[string]any{"atom_id": b.TargetID, "scope_id": member.Scope, "active": active, "revision": int64(1), "actor": run.Actor, "reason": b.Reason, "policy_version": scopepolicy.Version, "changed_at": run.CreatedAt}}, false); err != nil {
				return nil, err
			}
		}
		eventID := cutoverImportEventID(run.RunID, b.TargetID)
		if mappedEvents[eventID] {
			return nil, domain.Invalid("adoption event collides with mapped history")
		}
		if err = add(cutoverRow{Table: "events", Values: map[string]any{"id": eventID, "command_id": run.RunID, "scope_key": "global", "atom_id": b.TargetID, "atom_revision": int64(1), "kind": "adopted", "occurred_at": run.CreatedAt, "payload_version": int64(1), "payload": string(payload)}}, false); err != nil {
			return nil, err
		}
		p.result.Objects++
	}
	generationRows := map[int64]cutoverRow{}
	for _, g := range m.Plan.Generations {
		mapped := m.Generations[cutoverGenerationKey{g.SourceID, g.LocalID}]
		payload := base
		payload.TargetStatus = mapped.TargetStatus
		decision(g.SourceID, "generation", cutoverImportKey(strconv.FormatInt(g.LocalID, 10)), strconv.FormatInt(mapped.TargetID, 10), 0, 0, payload)
		before, exists := generationRows[mapped.TargetID]
		if exists && cutoverInt(before, "created_at") <= g.CreatedAt {
			continue
		}
		generationRows[mapped.TargetID] = cutoverRow{Table: "embedding_generations", Values: map[string]any{"id": mapped.TargetID, "model_id": g.Identity.ModelID, "model_revision": g.Identity.ModelRevision, "dimensions": int64(g.Identity.Dimensions), "adapter_version": g.Identity.AdapterVersion, "preparation": g.Identity.Preparation, "status": mapped.TargetStatus, "created_at": g.CreatedAt}}
	}
	for _, row := range generationRows {
		if err = add(row, false); err != nil {
			return nil, err
		}
		p.result.Generations++
	}
	if err = sortCutoverRows(p.rows); err != nil {
		return nil, err
	}
	var auditID int64
	epoch := int64(2) // Bootstrap reserves one scope, advancing the initial epoch.
	for _, row := range p.rows {
		if row.Table == "scope_registry" || row.Table == "object_guards" || row.Table == "atom_memberships" {
			epoch++
			if err = add(cutoverRow{Table: "policy_state", Values: map[string]any{"singleton": int64(1), "epoch": epoch}}, true); err != nil {
				return nil, err
			}
		}
		if row.Table != "atom_memberships" {
			continue
		}
		auditID++
		audit := cloneCutoverRow(row)
		audit.Table = "membership_events"
		audit.Values["event_id"], audit.Values["action"] = auditID, "insert"
		audit.Values["occurred_at"] = audit.Values["changed_at"]
		delete(audit.Values, "changed_at")
		if err = add(audit, true); err != nil {
			return nil, err
		}
	}
	p.evidence, err = buildCutoverEvidence(ctx, inputs, run, decisions, cutoverImportAlreadyAdmitted)
	if err != nil {
		return nil, err
	}
	// The canonical plan commitment includes the explicit adoption and policy
	// choices, including principal mapping even when there are no active denies.
	// Evidence-only preparation retains its source-only plan commitment. The
	// reserved canonical checkpoint below distinguishes that weaker receipt.
	boundDigest, err := cutoverImportBindingDigest(p)
	if err != nil {
		return nil, err
	}
	for _, row := range p.evidence {
		if row.Table == "cutover_runs" && cutoverString(row, "run_id") == run.RunID {
			row.Values["plan_digest"] = boundDigest
		}
	}
	index, err := indexCutoverEvidence(ctx, p.evidence)
	if err != nil {
		return nil, err
	}
	manifest, err := index.manifest(ctx, run.RunID)
	if err != nil {
		return nil, err
	}
	for _, row := range p.evidence {
		if cutoverString(row, "run_id") != run.RunID {
			continue
		}
		if row.Table == "cutover_runs" {
			row.Values["expected_manifest_digest"] = manifest
		}
		if row.Table == "cutover_commits" {
			row.Values["manifest_digest"] = manifest
		}
	}
	// Reserved canonical-import receipt: checkpoint(1), evidence_seal(2),
	// atomically written with canonical rows. Evidence-only sealing at sequence 1
	// does not prove import. Only the coordinator may add an apply_seal later.
	for _, row := range p.evidence {
		if row.Table == "cutover_commits" && cutoverString(row, "run_id") == run.RunID {
			row.Values["sequence"] = int64(2)
			checkpoint := cloneCutoverRow(row)
			checkpoint.Values["sequence"], checkpoint.Values["kind"] = int64(1), "checkpoint"
			p.evidence = append(p.evidence, checkpoint)
			break
		}
	}
	if err = sortCutoverRows(p.evidence); err != nil {
		return nil, err
	}
	if _, err = validateCutoverEvidence(ctx, p.evidence, run.TargetCoreID); err != nil {
		return nil, err
	}
	if p.digest, err = cutoverImportDigest(ctx, p); err != nil {
		return nil, err
	}
	p.result.RunID, p.result.TargetCoreID, p.result.Digest = run.RunID, run.TargetCoreID, p.digest
	for _, rows := range [][]cutoverRow{p.rows, p.audit, p.evidence} {
		for _, row := range rows {
			if err = admitCutoverEvidenceRow(ctx, row, admission); err != nil {
				return nil, err
			}
		}
	}
	return p, ctx.Err()
}

// This callback is only for composing private validators or writing exact rows
// already admitted by importCutoverPlan. It is never an authority grant and must
// not replace the external final candidate admission at either entry point.
func cutoverImportAlreadyAdmitted(ctx context.Context, _ json.RawMessage) error { return ctx.Err() }

func cutoverImportKey(parts ...string) string {
	raw, _ := json.Marshal(parts)
	return string(raw)
}

func cutoverImportEventID(run, atom string) string {
	h := cutoverDigest([]byte("quipu-cutover-adopted:1\n" + run + "\n" + atom))
	// UUID version 8 identifies this private SHA-256 construction.
	return h[:8] + "-" + h[8:12] + "-8" + h[13:16] + "-a" + h[17:20] + "-" + h[20:32]
}

func cutoverImportDigest(ctx context.Context, p *cutoverImportPlan) (string, error) {
	var bytes, count int
	var parts []string
	for _, rows := range [][]cutoverRow{p.rows, p.audit, p.evidence} {
		count += len(rows)
		if count > cutoverMaxRows {
			return "", cutoverReadError()
		}
		for _, row := range rows {
			if err := ctx.Err(); err != nil {
				return "", err
			}
			raw, err := encodeCutoverRow(row)
			bytes += len(raw)
			if err != nil || len(raw) > cutoverRowByteLimit(row) || bytes > cutoverMaxExportBytes {
				return "", cutoverReadError()
			}
		}
		digest, err := cutoverRowsFingerprint(ctx, cutoverEvidenceDigestFormat, cutoverEvidenceDigestSchema, rows)
		if err != nil {
			return "", err
		}
		parts = append(parts, digest)
	}
	return cutoverPlanHash(struct {
		Run              cutoverEvidenceRun
		SourcePlanDigest string
		AdoptionDigest   string
		PolicyDigest     string
		Rows             []string
	}{p.run, p.sourcePlanDigest, p.adoptionDigest, p.policyDigest, parts})
}

func cutoverImportBindingDigest(p *cutoverImportPlan) (string, error) {
	if !cutoverHashValid(p.sourcePlanDigest) || !cutoverHashValid(p.adoptionDigest) || (p.policyDigest != "" && !cutoverHashValid(p.policyDigest)) {
		return "", cutoverReadError()
	}
	return cutoverPlanHash(struct {
		Domain           string
		Format           int
		SourcePlanDigest string
		AdoptionDigest   string
		PolicyDigest     string
	}{"quipu-cutover-canonical-plan", 1, p.sourcePlanDigest, p.adoptionDigest, p.policyDigest})
}

// Typed deny hashes identify current source policy entries. Exact source policy
// TEXT and its history are independently retained in native raw receipts.
func cutoverImportDenyReceipts(ctx context.Context, inputs []*cutoverInventory, policy *cutoverPolicyPlan) ([]cutoverEvidenceDecision, error) {
	m := policy.Adoption.Mapping
	scopes := map[string]map[string]bool{}
	for _, input := range m.Plan.Inputs {
		scopes[input.SourceID] = map[string]bool{}
	}
	for key := range m.Scopes {
		if key.Kind == "canonical" {
			scopes[key.SourceID][key.LocalKey] = true
		}
	}
	policies, _, err := cutoverCurrentPolicies(ctx, inputs, m.Plan, scopes)
	if err != nil {
		return nil, err
	}
	denies := map[cutoverIDKey]scopepolicy.Deny{}
	for source, configuration := range policies {
		for _, deny := range configuration.Denies {
			if deny.Active {
				denies[cutoverIDKey{source, deny.ID}] = deny
			}
		}
	}
	rows := make([]cutoverEvidenceDecision, 0, len(policy.Decisions.Denies))
	for _, choice := range policy.Decisions.Denies {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		deny, ok := denies[cutoverIDKey{choice.SourceID, choice.DenyID}]
		if !ok {
			return nil, cutoverReadError()
		}
		digest, err := cutoverPlanHash(deny)
		if err != nil {
			return nil, err
		}
		rows = append(rows, cutoverEvidenceDecision{SourceID: choice.SourceID, Kind: "deny_disposition", LocalKey: cutoverImportKey(choice.DenyID), TargetKey: choice.TargetID,
			Payload: cutoverDecisionPayload{Version: 1, Reason: policy.Decisions.Reason, Disposition: "carry", SourceDenyDigest: digest}})
	}
	return rows, nil
}

// Atom-compatible event payload retains unknown provenance keys. The canonical
// provenance column remains the exact source TEXT, including whitespace/escapes.
func cutoverImportAtomPayload(row cutoverRow, tags []string, profile domain.ValueProfile) ([]byte, error) {
	v := row.Values
	a := domain.Atom{ID: cutoverString(row, "id"), Scope: domain.Scope{Mode: "global"}, Content: cutoverString(row, "content"), MemoryClass: cutoverString(row, "memory_class"), Kind: cutoverString(row, "kind"), SessionID: cutoverString(row, "session_id"), Tags: tags, Status: cutoverString(row, "status"), Revision: 1, Value: profile}
	for _, name := range []string{"id", "scope_key", "session_id", "memory_class", "kind", "content", "provenance", "status", "authorization_model"} {
		if _, ok := v[name].(string); !ok {
			return nil, cutoverReadError()
		}
	}
	for _, name := range []string{"created_at", "updated_at", "access_count", "revision"} {
		if _, ok := v[name].(int64); !ok {
			return nil, cutoverReadError()
		}
	}
	a.CreatedAt, a.UpdatedAt = time.UnixMicro(v["created_at"].(int64)).UTC(), time.UnixMicro(v["updated_at"].(int64)).UTC()
	a.AccessCount = v["access_count"].(int64)
	for name, pointer := range map[string]**time.Time{"valid_from": &a.ValidFrom, "valid_until": &a.ValidUntil, "last_accessed": &a.LastAccessed} {
		if v[name] == nil {
			continue
		}
		n, ok := v[name].(int64)
		if !ok {
			return nil, cutoverReadError()
		}
		t := time.UnixMicro(n).UTC()
		*pointer = &t
	}
	number := func(value any) (float64, bool) {
		switch n := value.(type) {
		case float64:
			return n, true
		case int64:
			return float64(n), true
		}
		return 0, false
	}
	var ok bool
	if a.Importance, ok = number(v["importance"]); !ok {
		return nil, cutoverReadError()
	}
	if v["confidence"] != nil {
		n, ok := number(v["confidence"])
		if !ok {
			return nil, cutoverReadError()
		}
		a.Confidence = &n
	}
	provenance := v["provenance"].(string)
	if json.Unmarshal([]byte(provenance), &a.Provenance) != nil {
		return nil, domain.Invalid("source provenance is not readable as a current Atom")
	}
	if a.Tags == nil {
		a.Tags = []string{}
	}
	raw, err := json.Marshal(a)
	if err != nil {
		return nil, cutoverReadError()
	}
	var object map[string]json.RawMessage
	if json.Unmarshal(raw, &object) != nil {
		return nil, cutoverReadError()
	}
	object["provenance"] = json.RawMessage(provenance)
	raw, err = json.Marshal(object)
	if err != nil || len(raw) > domain.MaxContentBytes {
		return nil, cutoverReadError()
	}
	if _, err = cutoverAdmissionValues(cutoverRow{Table: "events", Values: map[string]any{"payload": string(raw)}}); err != nil {
		return nil, err
	}
	return raw, nil
}
