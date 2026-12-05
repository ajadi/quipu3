package store

import (
	"context"
	"database/sql"
	"time"

	"github.com/ajadi/quipu3/internal/domain"
	"github.com/ajadi/quipu3/internal/scopepolicy"
)

type searchGraphAdmission struct {
	seen         map[string]bool
	limit, edges int
	asOf         time.Time
}

// Admit a whole edge/endpoint pair atomically; rejected identities consume no
// capacity and cannot trigger content hydration. Metadata preflight is separate.
func (a *searchGraphAdmission) admit(ids ...string) bool {
	if a == nil {
		return true
	}
	fresh := map[string]bool{}
	for _, id := range ids {
		if !a.seen[id] {
			fresh[id] = true
		}
	}
	if len(a.seen)+len(fresh) > a.limit {
		return false
	}
	for id := range fresh {
		a.seen[id] = true
	}
	return true
}

func (a *authorizedAccess) composeSearchPlanGraph(ctx context.Context, tx *sql.Tx, result *scopepolicy.Result, report *domain.SearchPlanReport, admitted []string, asOf time.Time) error {
	report.Stages = append(report.Stages, domain.SearchPlanStage{Stage: "graph", Reason: string(report.Need)})
	roots := []string{}
	for _, record := range result.Records {
		if _, allowed := a.decision.Permissions[record.Atom.ID]; allowed {
			roots = append(roots, record.Atom.ID)
		}
	}
	if len(roots) == 0 {
		report.State, report.StopReason = "partial", "graph_unavailable"
		return nil
	}
	if len(roots) > domain.MaxGraphRoots {
		roots = roots[:domain.MaxGraphRoots]
		report.State, report.StopReason = "partial", "graph_roots"
	}
	admission := &searchGraphAdmission{seen: map[string]bool{}, limit: report.Budgets.Candidates, asOf: asOf}
	for _, id := range admitted {
		admission.seen[id] = true
	}
	defer func() {
		report.Used.Candidates, report.Used.Edges = len(admission.seen), admission.edges
	}()
	q, err := domain.NormalizeGraphExpansion(domain.GraphExpansion{
		Roots: roots, Window: domain.GraphWindow{ValidAt: asOf, RecordedAt: asOf},
		Limits: domain.GraphLimits{Edges: report.Budgets.Edges},
	})
	if err != nil {
		return err
	}
	if err = knowledgeFault("search_plan_before_graph"); err != nil {
		return err
	}
	expanded, err := a.expandGraphBudgeted(ctx, tx, q, admission)
	if err != nil {
		return err
	}
	result.Expansion = expanded.Expansion
	result.Stages = append(result.Stages, expanded.Stages...)
	if !expanded.Expansion.Complete {
		report.State, report.StopReason = "partial", expanded.Expansion.StopReason
	} else if expanded.Count == 0 {
		report.State, report.StopReason = "partial", "graph_unavailable"
	}
	positions := map[string]int{}
	for i, record := range result.Records {
		positions[record.Atom.ID] = i
	}
	for _, record := range expanded.Records {
		if i, exists := positions[record.Atom.ID]; exists {
			result.Records[i] = record
		} else {
			positions[record.Atom.ID] = len(result.Records)
			result.Records = append(result.Records, record)
		}
	}
	result.Count = len(result.Records)
	return nil
}
