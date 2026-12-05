package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"strings"
	"time"

	"github.com/ajadi/quipu3/internal/domain"
	"github.com/ajadi/quipu3/internal/scopepolicy"
)

// DeliverSearchPlan keeps the original search lease, transaction and authority
// fence through the actual sink. Planning is read-only and never invokes a model.
func (s *Store) DeliverSearchPlan(parent context.Context, principal string, selector *scopepolicy.Selector, q scopepolicy.Query, plan domain.SearchPlan, sink func(context.Context, []byte) error) (retErr error) {
	return s.deliverSearchPlan(parent, principal, selector, q, plan, nil, nil, sink)
}

// meaning is nil unless trusted composition configured a local embedding
// model; only then does the report carry its meaning stage.
func (s *Store) deliverSearchPlan(parent context.Context, principal string, selector *scopepolicy.Selector, q scopepolicy.Query, plan domain.SearchPlan, stateRequest *domain.KnowledgeStateRequest, meaning *domain.SearchMeaning, sink func(context.Context, []byte) error) (retErr error) {
	plan, err := domain.NormalizeSearchPlan(plan)
	if err != nil {
		return err
	}
	if sink == nil || q.Graph != nil || q.Expansion != nil || len(q.IDs) != 0 {
		return domain.Invalid("search plan requires an exclusive search query and sink")
	}
	request, err := domain.NormalizeSearch(domain.SearchRequest{Scope: domain.Scope{Mode: "global"}, Query: q.Text, Limit: q.Limit, MemoryClass: q.MemoryClass, Kind: q.Kind, SessionID: q.SessionID, Tags: q.Tags})
	if err != nil {
		return err
	}
	if q.Union && q.Generation == nil || q.Generation == nil && q.Vector != nil {
		return domain.Invalid("vector or union requires an embedding generation")
	}
	plan.Budgets.ContextBytes = min(plan.Budgets.ContextBytes, domain.MaxContentBytes)
	started := time.Now()
	asOf := knowledgeNow()
	s.authority.RLock()
	defer s.authority.RUnlock()
	tx, err := s.beginLeaseTransaction(parent)
	if err != nil {
		return err
	}
	defer tx.close()
	snapshot, _, err := s.authorizationSnapshot(parent, tx.tx)
	if err != nil {
		return err
	}
	issued := time.Now().UTC()
	decision, err := snapshot.Resolve(principal, selector, "search", issued)
	if err != nil {
		return err
	}
	a := &authorizedAccess{store: s, decision: decision, snapshot: snapshot}
	var graph *authorizedAccess
	expires := decision.ExpiresAt
	if plan.Need != "" {
		graphDecision, resolveErr := snapshot.Resolve(principal, selector, "graph_expand", issued)
		if resolveErr != nil {
			return resolveErr
		}
		graph = &authorizedAccess{store: s, decision: graphDecision, snapshot: snapshot}
		if graphDecision.ExpiresAt.Before(expires) {
			expires = graphDecision.ExpiresAt
		}
	}
	work, err := tx.arm(expires)
	if err != nil {
		return err
	}
	defer func() { s.recordAuthorizationDenial(retErr) }()
	stage, cancel := context.WithDeadline(work, started.Add(time.Duration(plan.Budgets.ElapsedMillis)*time.Millisecond))
	defer cancel()
	var states *knowledgeStatePreparation
	if stateRequest != nil {
		states = &knowledgeStatePreparation{store: s, transaction: tx, snapshot: snapshot, issued: issued, expires: expires, principal: principal, selector: selector}
	}
	current := func() error {
		if err := a.currentUsing(work, tx.tx); err != nil {
			return err
		}
		if graph != nil {
			if err := graph.currentUsing(work, tx.tx); err != nil {
				return err
			}
		}
		if states != nil {
			return states.current(work)
		}
		return nil
	}
	report := &domain.SearchPlanReport{Schema: plan.Schema, Need: plan.Need, Budgets: plan.Budgets, State: "complete", Stages: []domain.SearchPlanStage{}}
	result := scopepolicy.Result{Records: []scopepolicy.Record{}}
	execution := &searchExecution{limit: plan.Budgets.Candidates}
	if err = knowledgeFault("search_plan_before_search"); err != nil {
		return err
	}
	exact := false
	if q.Generation == nil && domain.ValidateID(strings.TrimSpace(request.Query)) == nil {
		result, exact, err = a.searchPlanExact(stage, tx.tx, request, asOf)
		if exact && q.Conditions.ExcludesTags(result.Records[0].Atom.Tags) {
			// An identity an explicit condition contradicts is not looked up
			// exactly; retrieval then holds it to the same condition.
			result, exact = scopepolicy.Result{Records: []scopepolicy.Record{}}, false
		}
		if exact {
			execution.ids = []string{result.Records[0].Atom.ID}
			report.Stages = append(report.Stages, domain.SearchPlanStage{Stage: "exact", Reason: "authorized_id"})
		}
	}
	if err == nil && !exact {
		report.Stages = append(report.Stages, domain.SearchPlanStage{Stage: "retrieval", Reason: "exact_unavailable"})
		result, err = a.searchUsing(stage, tx.tx, q, request, asOf, execution)
	}
	report.Used.Candidates = len(execution.ids)
	if meaning != nil {
		report.Meaning = execution.meaningReport(*meaning, q.Vector != nil)
		if q.Vector != nil {
			// The query was embedded once by trusted composition.
			report.Used.ModelCostUnits = 1
		}
	}
	if err := current(); err != nil {
		return err // parent cancellation or revoked/expired authority never becomes partial
	}
	if err != nil {
		var failure *domain.Error
		switch {
		case errors.Is(err, errSearchCandidateBudget):
			report.State, report.StopReason = "partial", "candidates"
		case errors.Is(err, context.DeadlineExceeded) && stage.Err() != nil:
			report.State, report.StopReason = "partial", "elapsed"
		case errors.As(err, &failure) && failure.Code == "not_available":
			report.State, report.StopReason = "partial", "retrieval_unavailable"
		default:
			return err
		}
		result = scopepolicy.Result{Records: []scopepolicy.Record{}}
	}
	if plan.Need != "" && report.State == "complete" {
		err = graph.composeSearchPlanGraph(stage, tx.tx, &result, report, execution.ids, asOf)
		if authorityErr := current(); authorityErr != nil {
			return authorityErr
		}
		if err != nil {
			if errors.Is(err, context.DeadlineExceeded) && stage.Err() != nil {
				report.State, report.StopReason = "partial", "elapsed"
			} else {
				return err
			}
		}
	}
	applyConditions(&result, q.Conditions, asOf)
	result.SearchPlan = report
	markSearchRecheck(&result, asOf)
	if states != nil {
		err = states.compose(stage, &result, *stateRequest)
		if authorityErr := current(); authorityErr != nil {
			return authorityErr
		}
		if err != nil {
			if errors.Is(err, context.DeadlineExceeded) && stage.Err() != nil {
				report.State, report.StopReason = "partial", "elapsed"
			} else {
				return err
			}
		}
		var cancelState context.CancelFunc
		work, cancelState = context.WithDeadline(work, states.expires)
		defer cancelState()
		if err = knowledgeFault("knowledge_state_before_publish"); err != nil {
			return err
		}
	}
	if err = knowledgeFault("search_plan_before_publish"); err != nil {
		return err
	}
	if err = current(); err != nil {
		return err
	}
	if err = tx.check(); err != nil {
		return err
	}
	report.Used.ElapsedMillis = int(time.Since(started).Milliseconds())
	if report.Used.ElapsedMillis >= plan.Budgets.ElapsedMillis {
		report.State, report.StopReason = "partial", "elapsed"
	}
	raw, err := fitSearchPlan(&result)
	if err != nil {
		return err
	}
	// Fitting is part of our preparation budget; the external sink is not.
	if elapsed := int(time.Since(started).Milliseconds()); elapsed != report.Used.ElapsedMillis {
		report.Used.ElapsedMillis = elapsed
		if elapsed >= plan.Budgets.ElapsedMillis {
			report.State, report.StopReason = "partial", "elapsed"
		}
		raw, err = fitSearchPlan(&result)
		if err != nil {
			return err
		}
	}
	if time.Since(started) >= time.Duration(plan.Budgets.ElapsedMillis)*time.Millisecond && report.StopReason != "elapsed" {
		report.Used.ElapsedMillis = int(time.Since(started).Milliseconds())
		report.State, report.StopReason = "partial", "elapsed"
		raw, err = fitSearchPlan(&result)
		if err != nil {
			return err
		}
	}
	if err = current(); err != nil {
		return err
	}
	if err = sink(work, raw); err != nil {
		return tx.contextError(err)
	}
	return current()
}

// Exact lookup does not read unrelated corpus content or use get permissions.
func (a *authorizedAccess) searchPlanExact(ctx context.Context, tx *sql.Tx, request domain.SearchRequest, now time.Time) (scopepolicy.Result, bool, error) {
	zero := scopepolicy.Result{Records: []scopepolicy.Record{}}
	id := strings.TrimSpace(request.Query)
	if _, allowed := a.decision.Permissions[id]; !allowed {
		return zero, false, nil
	}
	if err := a.currentUsing(ctx, tx); err != nil {
		return zero, false, err
	}
	filters, filterArgs := structuredFilters(request)
	args := []any{id, now.UnixMicro(), now.UnixMicro()}
	args = append(args, filterArgs...)
	var found string
	err := tx.QueryRowContext(ctx, "SELECT a.id FROM atoms a WHERE a.id=? AND a.authorization_model='scope-policy-v1' AND a.status='active' AND (a.valid_from IS NULL OR a.valid_from<=?) AND (a.valid_until IS NULL OR a.valid_until>?)"+filters, args...).Scan(&found)
	if err == sql.ErrNoRows {
		return zero, false, nil
	}
	if err != nil {
		return zero, false, err
	}
	if err = a.preflightCompositionRelation(ctx, tx, id); err != nil {
		return zero, false, err
	}
	hits, err := a.searchCompositionAtoms(ctx, tx, []rankedIdentity{{ID: id}}, map[string]domain.Atom{})
	if err != nil {
		return zero, false, err
	}
	zero.Records = append(zero.Records, a.render(hits[0].Atom, 0))
	zero.Count = 1
	return zero, true, nil
}

// Fit includes the report and JSON envelope. Iterating resolves the byte-count
// field's own digit width; only whole records are removed, never their contents.
func fitSearchPlan(result *scopepolicy.Result) ([]byte, error) {
	report := result.SearchPlan
	for {
		result.Count = len(result.Records)
		if err := refreshKnowledgeStateProjection(result); err != nil {
			return nil, err
		}
		var raw []byte
		var err error
		for i := 0; i < 4; i++ {
			raw, err = json.Marshal(result)
			if err != nil {
				return nil, err
			}
			if report.Used.ContextBytes == len(raw) {
				break
			}
			report.Used.ContextBytes = len(raw)
		}
		if len(raw) <= report.Budgets.ContextBytes {
			return raw, nil
		}
		if len(result.Records) == 0 {
			return nil, domain.Fail("not_available", "search plan envelope exceeds context budget")
		}
		result.Records = result.Records[:len(result.Records)-1]
		report.State, report.StopReason = "partial", "context_bytes"
	}
}
