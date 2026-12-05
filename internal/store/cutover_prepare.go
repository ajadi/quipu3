package store

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"reflect"
	"slices"

	"github.com/ajadi/quipu3/internal/domain"
	"github.com/ajadi/quipu3/internal/scopepolicy"
)

// ProbeCutover observes metadata under the platform's verified local identity.
// It neither reads raw source/config bytes nor issues a grant. Administrators
// must authorize the returned inventory binding through the fixed local policy.
func ProbeCutover(ctx context.Context, req CutoverProbeRequest) (CutoverProbeResult, error) {
	if err := ctx.Err(); err != nil {
		return CutoverProbeResult{}, err
	}
	if req.Format != 1 {
		return CutoverProbeResult{}, cutoverPrepareInvalid()
	}
	spec, err := cutoverPrepareSpec(req.Target, req.Sources)
	if err != nil {
		return CutoverProbeResult{}, err
	}
	scope, err := prepareCutoverInventoryAuthority(ctx, spec)
	if err != nil {
		if ctx.Err() != nil {
			return CutoverProbeResult{}, ctx.Err()
		}
		return CutoverProbeResult{}, errCutoverAuthority
	}
	defer scope.Close()
	if err = ctx.Err(); err != nil {
		return CutoverProbeResult{}, err
	}
	return CutoverProbeResult{Format: 1, Operation: scope.request.Operation, BindingDigest: scope.request.BindingDigest}, nil
}

// PrepareCutover is read-only planning, including on Windows. Ready means the
// explicit decisions form complete plans; it does not mean an apply fence,
// destination capability, embedding model or durable journal has been acquired.
// No authority root, principal or grant can be selected in request JSON.
func PrepareCutover(ctx context.Context, req CutoverPrepareRequest, admit scopepolicy.Admission) (CutoverPreparation, error) {
	return prepareCutover(ctx, req, admit, localCutoverAuthoritySource(), prepareCutoverInventoryAuthority)
}

type cutoverPrepareAuthorityFunc func(context.Context, func(string, cutoverAuthorityPolicy) error) error

func (f cutoverPrepareAuthorityFunc) WithCurrent(ctx context.Context, use func(string, cutoverAuthorityPolicy) error) error {
	return f(ctx, use)
}

// The private injection seam is only for verified platform fixtures. Production
// always selects the fixed local adapter above. The real provider fence encloses
// inventory, every planner/admission callback and construction of the output.
func prepareCutover(ctx context.Context, proposed CutoverPrepareRequest, admission scopepolicy.Admission, authority cutoverAuthoritySource, open func(context.Context, cutoverInventoryAuthoritySpec) (*cutoverInventoryAuthorityScope, error)) (CutoverPreparation, error) {
	if err := ctx.Err(); err != nil {
		return CutoverPreparation{}, err
	}
	if admission == nil {
		return CutoverPreparation{}, domain.Fail("policy_rejected", "cutover preparation admission is required")
	}
	if authority == nil || open == nil {
		return CutoverPreparation{}, errCutoverAuthority
	}
	req, err := freezeCutoverPrepare(proposed)
	if err != nil {
		return CutoverPreparation{}, err
	}
	spec, _ := cutoverPrepareSpec(req.Target, req.Sources)
	scope, err := open(ctx, spec)
	if err != nil {
		if ctx.Err() != nil {
			return CutoverPreparation{}, ctx.Err()
		}
		return CutoverPreparation{}, errCutoverAuthority
	}
	defer scope.Close()
	if scope == nil {
		return CutoverPreparation{}, errCutoverAuthority
	}
	admit := cutoverPrepareAdmission(admission)
	var held cutoverAuthoritySource
	provider := cutoverPrepareAuthorityFunc(func(c context.Context, use func(string, cutoverAuthorityPolicy) error) error {
		return authority.WithCurrent(c, func(principal string, policy cutoverAuthorityPolicy) error {
			policy.Grants = slices.Clone(policy.Grants)
			held = cutoverPrepareAuthorityFunc(func(inner context.Context, action func(string, cutoverAuthorityPolicy) error) error {
				if inner.Err() != nil {
					return inner.Err()
				}
				return action(principal, policy)
			})
			defer func() { held = nil }()
			return use(principal, policy)
		})
	})
	var result CutoverPreparation
	err = withCutoverAuthority(ctx, provider, scope.request, func(actionCtx context.Context, receipt cutoverAuthorityReceipt) error {
		if err := admitCutoverPrepareRequest(actionCtx, req, admit); err != nil {
			return err
		}
		inputs, err := scope.Inspect(actionCtx, held, admit)
		if err != nil {
			return err
		}
		plan, err := buildCutoverPlan(actionCtx, inputs)
		if err != nil {
			return err
		}
		report, err := cutoverPrepareReport(actionCtx, req, inputs, plan)
		if err != nil {
			return err
		}
		if err = admitCutoverPrepareReport(actionCtx, report, admit); err != nil {
			return err
		}
		if req.ExpectedSourcePlanDigest != "" && req.ExpectedSourcePlanDigest != report.SourcePlanDigest {
			return cutoverPrepareInvalid()
		}
		result.Report = report
		if req.Decisions == nil {
			return actionCtx.Err()
		}
		bundle, err := buildCutoverReplay(actionCtx, req, receipt.Principal, scope.request.BindingDigest, inputs, report, admit)
		if err != nil {
			return err
		}
		result.Ready, result.Replay = true, bundle
		return actionCtx.Err()
	})
	if err != nil {
		if ctx.Err() != nil {
			return CutoverPreparation{}, ctx.Err()
		}
		if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) || errors.Is(err, errCutoverAuthority) {
			return CutoverPreparation{}, err
		}
		return CutoverPreparation{}, domain.Fail("not_available", "cutover preparation was refused")
	}
	return result, nil
}

// Every callback receives its own bytes. A policy is a check, never a rewrite.
// Context cancellation takes precedence over callback output and diagnostics.
func cutoverPrepareAdmission(admit scopepolicy.Admission) scopepolicy.Admission {
	return func(ctx context.Context, raw json.RawMessage) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		if len(raw) == 0 || len(raw) > domain.MaxContentBytes {
			return cutoverPrepareInvalid()
		}
		copy := bytes.Clone(raw)
		err := admit(ctx, copy)
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if err != nil || !bytes.Equal(copy, raw) {
			return domain.Fail("policy_rejected", "cutover preparation admission refused")
		}
		return nil
	}
}
func admitCutoverPrepareValue(ctx context.Context, value any, admit scopepolicy.Admission) error {
	raw, err := json.Marshal(value)
	if err != nil {
		return cutoverPrepareInvalid()
	}
	return admit(ctx, raw)
}

func admitCutoverPrepareRequest(ctx context.Context, req CutoverPrepareRequest, admit scopepolicy.Admission) error {
	for _, v := range []any{req.Run, req.Target, struct {
		Digest string `json:"expected_source_plan_digest"`
	}{req.ExpectedSourcePlanDigest}} {
		if err := admitCutoverPrepareValue(ctx, v, admit); err != nil {
			return err
		}
	}
	for _, s := range req.Sources {
		if err := admitCutoverPrepareValue(ctx, s, admit); err != nil {
			return err
		}
	}
	for _, c := range req.Configs {
		// The outer string alone is insufficient: it hides semantic JSON keys
		// and escaped values from an admission that checks decoded string tokens.
		if err := admit(ctx, json.RawMessage(c.Original)); err != nil {
			return err
		}
		if err := admitCutoverPrepareValue(ctx, c, admit); err != nil {
			return err
		}
	}
	if req.Decisions != nil {
		v := reflect.ValueOf(*req.Decisions)
		for i := 0; i < v.NumField(); i++ {
			for j := 0; j < v.Field(i).Len(); j++ {
				if err := admitCutoverPrepareValue(ctx, v.Field(i).Index(j).Interface(), admit); err != nil {
					return err
				}
			}
		}
	}
	return nil
}

func cutoverPrepareReport(ctx context.Context, req CutoverPrepareRequest, inputs []*cutoverInventory, plan *cutoverPlan) (CutoverPrepareReport, error) {
	r := CutoverPrepareReport{TargetSchema: plan.TargetSchema}
	var err error
	r.SourcePlanDigest, err = cutoverPlanHash(plan)
	if err != nil {
		return r, err
	}
	paths := map[string]string{}
	for _, s := range req.Sources {
		paths[s.SourceID] = s.Path
	}
	for _, p := range plan.Inputs {
		item := CutoverPrepareInput{SourceID: p.SourceID, CoreID: p.CoreID, Path: paths[p.SourceID], Fingerprint: p.Fingerprint, DuplicateOf: p.DuplicateOf, Schema: p.Schema, ExpectedRows: p.ExpectedRows}
		for i, f := range p.Files {
			item.Files[i] = CutoverPrepareFile(f)
		}
		r.Inputs = append(r.Inputs, item)
	}
	scopes := map[string]map[string]bool{}
	for _, s := range plan.Scopes {
		r.Required.Scopes = append(r.Required.Scopes, CutoverScopeRequirement{s.SourceID, s.Kind, s.LocalKey, s.State})
		if scopes[s.SourceID] == nil {
			scopes[s.SourceID] = map[string]bool{}
		}
		if s.Kind == "canonical" {
			scopes[s.SourceID][s.LocalKey] = true
		}
	}
	objects := map[cutoverIDKey]bool{}
	for _, input := range inputs {
		for _, row := range input.Rows {
			if err = ctx.Err(); err != nil {
				return r, err
			}
			id, _ := row.Values["atom_id"].(string)
			if row.Table == "atoms" {
				id, _ = row.Values["id"].(string)
			}
			if id != "" {
				objects[cutoverIDKey{input.SourceID, id}] = true
			}
		}
	}
	for key := range objects {
		r.Required.Objects = append(r.Required.Objects, CutoverIDRequirement{key.SourceID, key.LocalID})
	}
	for _, row := range plan.Rows {
		if row.Table == "events" {
			var ids []string
			if json.Unmarshal([]byte(row.LocalKey), &ids) != nil || len(ids) != 1 {
				return r, cutoverPrepareInvalid()
			}
			r.Required.Events = append(r.Required.Events, CutoverIDRequirement{row.SourceID, ids[0]})
		}
	}
	for _, g := range plan.Generations {
		r.Required.Generations = append(r.Required.Generations, CutoverGenerationRequirement{g.SourceID, g.LocalID, g.Identity, g.SourceStatus})
	}
	for _, a := range plan.Adoptions {
		r.Required.Adoptions = append(r.Required.Adoptions, CutoverAdoptionRequirement{a.SourceID, a.AtomID, a.SourceModel, a.EvidenceState, a.Revision, a.GuardRevision})
	}
	policies, _, err := cutoverCurrentPolicies(ctx, inputs, plan, scopes)
	if err != nil {
		return r, err
	}
	for source, p := range policies {
		for _, b := range p.Bindings {
			r.Required.Principals = append(r.Required.Principals, CutoverPrincipalRequirement{source, b.Principal})
		}
		for _, d := range p.Denies {
			if d.Active {
				r.Required.Denies = append(r.Required.Denies, CutoverDenyRequirement{source, d.ID})
			}
		}
	}
	for _, q := range plan.Quarantines {
		digest, e := cutoverPlanHash(q)
		if e != nil {
			return r, e
		}
		r.Required.Quarantines = append(r.Required.Quarantines, CutoverQuarantineRequirement{digest, q.Reason, q.Key, slices.Clone(q.Sources)})
	}
	cutoverPrepareSort(r.Required.Objects)
	cutoverPrepareSort(r.Required.Events)
	cutoverPrepareSort(r.Required.Principals)
	cutoverPrepareSort(r.Required.Denies)
	return r, nil
}

func admitCutoverPrepareReport(ctx context.Context, r CutoverPrepareReport, admit scopepolicy.Admission) error {
	if err := admitCutoverPrepareValue(ctx, struct {
		Digest string `json:"source_plan_digest"`
		Schema int    `json:"target_schema"`
	}{r.SourcePlanDigest, r.TargetSchema}, admit); err != nil {
		return err
	}
	for _, i := range r.Inputs {
		if err := admitCutoverPrepareValue(ctx, i, admit); err != nil {
			return err
		}
	}
	v := reflect.ValueOf(r.Required)
	for i := 0; i < v.NumField(); i++ {
		for j := 0; j < v.Field(i).Len(); j++ {
			if err := admitCutoverPrepareValue(ctx, v.Field(i).Index(j).Interface(), admit); err != nil {
				return err
			}
		}
	}
	return nil
}

type cutoverReplayPlans struct {
	bundle      *CutoverReplayBundle
	importPlan  *cutoverImportPlan
	policyWrite *cutoverPolicyWritePlan
	vectorPlan  *cutoverVectorPlan
	configPlan  *cutoverConfigPlan
}

func buildCutoverReplay(ctx context.Context, req CutoverPrepareRequest, actor, binding string, inputs []*cutoverInventory, report CutoverPrepareReport, admit scopepolicy.Admission) (*CutoverReplayBundle, error) {
	plans, err := buildCutoverReplayPlans(ctx, req, actor, binding, inputs, report, admit)
	if err != nil {
		return nil, err
	}
	return plans.bundle, nil
}

func buildCutoverReplayPlans(ctx context.Context, req CutoverPrepareRequest, actor, binding string, inputs []*cutoverInventory, report CutoverPrepareReport, admit scopepolicy.Admission) (cutoverReplayPlans, error) {
	d := req.Decisions
	m := cutoverMappingDecisions{PlanDigest: report.SourcePlanDigest, TargetCoreID: req.Target.CoreID, Actor: actor, Reason: req.Run.Reason, ResolvedQuarantines: slices.Clone(d.ResolvedQuarantines)}
	for _, v := range d.Scopes {
		m.Scopes = append(m.Scopes, cutoverScopeDecision(v))
	}
	for _, v := range d.Objects {
		m.Objects = append(m.Objects, cutoverIDDecision(v))
	}
	for _, v := range d.Events {
		m.Events = append(m.Events, cutoverIDDecision(v))
	}
	for _, v := range d.Generations {
		m.Generations = append(m.Generations, cutoverGenerationDecision(v))
	}
	var choices []cutoverAdoptionDecision
	for _, v := range d.Adoptions {
		a := cutoverAdoptionDecision{SourceID: v.SourceID, AtomID: v.AtomID, Reason: v.Reason}
		if l := v.Legacy; l != nil {
			a.Legacy = &cutoverLegacyAdoption{Basis: l.Basis, Guard: l.Guard}
			for _, x := range l.Memberships {
				a.Legacy.Memberships = append(a.Legacy.Memberships, cutoverAdoptionMembership(x))
			}
		}
		choices = append(choices, a)
	}
	a, err := buildCutoverAdoptionPlan(ctx, inputs, m, choices, admit)
	if err != nil {
		return cutoverReplayPlans{}, err
	}
	pd := cutoverPolicyDecisions{AdoptionDigest: a.Digest, Actor: actor, Reason: req.Run.Reason}
	for _, v := range d.Principals {
		pd.Principals = append(pd.Principals, cutoverPrincipalDecision(v))
	}
	for _, v := range d.Denies {
		pd.Denies = append(pd.Denies, cutoverDenyDecision(v))
	}
	p, err := buildCutoverPolicyPlan(ctx, inputs, m, choices, pd, admit)
	if err != nil {
		return cutoverReplayPlans{}, err
	}
	run := cutoverEvidenceRun{RunID: req.Run.ID, TargetCoreID: req.Target.CoreID, Actor: actor, Reason: req.Run.Reason, CreatedAt: req.Run.CreatedAt}
	i, err := buildCutoverImportPlanWithPolicy(ctx, inputs, run, m, choices, p, admit)
	if err != nil {
		return cutoverReplayPlans{}, err
	}
	w, err := prepareCutoverPolicyWrite(ctx, run, p, admit)
	if err != nil {
		return cutoverReplayPlans{}, err
	}
	v, err := buildCutoverVectorPlan(ctx, i, w, admit)
	if err != nil {
		return cutoverReplayPlans{}, err
	}
	var cr []cutoverConfigRequest
	for _, c := range req.Configs {
		cr = append(cr, cutoverConfigRequest{SourceID: c.SourceID, SourcePath: c.SourcePath, ConfigPath: c.ConfigPath, Raw: []byte(c.Original)})
	}
	c, err := buildCutoverConfigPlan(ctx, inputs, m, req.Target.Path, cr, admit)
	if err != nil {
		return cutoverReplayPlans{}, err
	}
	data := CutoverReplayData{Format: 1, Request: req, Actor: actor, InventoryBindingDigest: binding, Inputs: report.Inputs, Digests: CutoverReplayDigests{SourcePlan: report.SourcePlanDigest, Mapping: a.Mapping.DecisionDigest, Adoption: a.Digest, Policy: p.Digest, PolicyWrite: w.digest, Config: c.Digest, Import: i.digest, Vector: v.digest}}
	for _, x := range c.Entries {
		data.Configs = append(data.Configs, CutoverReplayConfig{SourceID: x.SourceID, SourcePath: x.SourcePath, SourceFingerprint: x.SourceFingerprint, ConfigPath: x.ConfigPath, Original: string(x.Original), Published: string(x.Published), BeforeDigest: x.BeforeDigest, AfterDigest: x.AfterDigest})
		if err = admit(ctx, x.Published); err != nil {
			return cutoverReplayPlans{}, err
		}
		if err = admitCutoverPrepareValue(ctx, data.Configs[len(data.Configs)-1], admit); err != nil {
			return cutoverReplayPlans{}, err
		}
	}
	for _, g := range v.generations {
		data.Generations = append(data.Generations, CutoverReplayGeneration(g))
		if err = admitCutoverPrepareValue(ctx, data.Generations[len(data.Generations)-1], admit); err != nil {
			return cutoverReplayPlans{}, err
		}
	}
	data.ReplayDigest, err = cutoverPlanHash(struct {
		Purpose string
		Data    CutoverReplayData
	}{"quipu-cutover-replay-v1", data})
	if err != nil {
		return cutoverReplayPlans{}, err
	}
	if err = admitCutoverPrepareValue(ctx, struct {
		Actor, InventoryBindingDigest, ReplayDigest string
		Digests                                     CutoverReplayDigests
	}{actor, binding, data.ReplayDigest, data.Digests}, admit); err != nil {
		return cutoverReplayPlans{}, err
	}
	raw, err := json.Marshal(data)
	if err != nil || len(raw) > cutoverPrepareMaxBytes {
		return cutoverReplayPlans{}, cutoverPrepareInvalid()
	}
	if err = ctx.Err(); err != nil {
		return cutoverReplayPlans{}, err
	}
	bundle := &CutoverReplayBundle{encoded: raw}
	if _, _, err = freezeCutoverReplayBundle(ctx, bundle); err != nil {
		return cutoverReplayPlans{}, err
	}
	return cutoverReplayPlans{bundle: bundle, importPlan: i, policyWrite: w, vectorPlan: v, configPlan: c}, nil
}
