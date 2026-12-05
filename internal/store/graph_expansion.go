package store

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"slices"
	"sort"
	"time"

	"github.com/ajadi/quipu3/internal/domain"
	"github.com/ajadi/quipu3/internal/retrieval"
	"github.com/ajadi/quipu3/internal/scopepolicy"
)

type graphSelection struct {
	id   string
	path domain.GraphPath
	view *scopepolicy.GraphView
}

// graphPathView seals the full selected path without disclosing hidden evidence
// dependencies. Both inputs were preflighted under the same original lease.
func graphPathView(parent, step *scopepolicy.GraphView) *scopepolicy.GraphView {
	view := *step
	versions := map[string]scopepolicy.GraphVersion{}
	for _, input := range []*scopepolicy.GraphView{parent, step} {
		for _, version := range input.Versions {
			versions[version.ObjectID] = version
		}
	}
	view.Versions = make([]scopepolicy.GraphVersion, 0, len(versions))
	for _, version := range versions {
		view.Versions = append(view.Versions, version)
	}
	sort.Slice(view.Versions, func(i, j int) bool { return view.Versions[i].ObjectID < view.Versions[j].ObjectID })
	// Each sealed input already binds its window, policy and full evidence
	// closure. Fixed-size hex fingerprints make this ordered composition unique.
	digest := sha256.Sum256([]byte(parent.Fingerprint + ":" + step.Fingerprint))
	view.Fingerprint = hex.EncodeToString(digest[:])
	return &view
}

// expandGraph performs metadata-only BFS first, then hydrates the deduplicated
// eligible source. The caller retains the authority read fence through Read;
// Publish separately validates this same lease around the actual sink.
func (a *authorizedAccess) expandGraph(parent context.Context, q domain.GraphExpansion) (result scopepolicy.Result, retErr error) {
	tx, err := a.store.db.BeginTx(parent, nil)
	if err != nil {
		return scopepolicy.Result{}, err
	}
	defer tx.Rollback()
	result, err = a.expandGraphUsing(parent, tx, q)
	if err != nil {
		return scopepolicy.Result{}, err
	}
	if err = tx.Commit(); err != nil {
		return scopepolicy.Result{}, err
	}
	if err = a.current(parent); err != nil {
		return scopepolicy.Result{}, err
	}
	return result, nil
}

// expandGraphUsing lets Context Packet compose this existing authorized source
// under its reserved publication transaction, without a nested pool request.
func (a *authorizedAccess) expandGraphUsing(parent context.Context, tx *sql.Tx, q domain.GraphExpansion) (result scopepolicy.Result, retErr error) {
	return a.expandGraphBudgeted(parent, tx, q, nil)
}

// A non-nil admission shares the planner's candidate budget before hydration.
// Existing standalone and Context Packet expansion keep their original bounds.
func (a *authorizedAccess) expandGraphBudgeted(parent context.Context, tx *sql.Tx, q domain.GraphExpansion, admission *searchGraphAdmission) (result scopepolicy.Result, retErr error) {
	leaseWork, leaseCancel, check, err := a.store.temporalMetadataContext(parent, tx, a.decision)
	if err != nil {
		return scopepolicy.Result{}, err
	}
	defer leaseCancel()
	ctx, cancel := context.WithTimeout(leaseWork, 10*time.Second)
	defer cancel()
	defer func() {
		fenceErr := check(nil)
		if fenceErr == nil {
			fenceErr = ctx.Err()
		}
		if fenceErr != nil {
			result, retErr = scopepolicy.Result{}, fenceErr
		}
	}()
	projection := &graphProjection{window: q.Window, cache: map[string]graphMetadata{}}
	report := &domain.GraphExpansionReport{Schema: "graph-expansion-v1", Limits: q.Limits, Complete: true}
	selected := map[string]graphSelection{}
	nodes := map[string]bool{}
	queue := []graphSelection{}
	for _, id := range q.Roots {
		if _, allowed := a.decision.Permissions[id]; !allowed {
			continue
		}
		withdrawn, supportErr := a.soloAtomSupportWithdrawn(ctx, tx, id)
		if supportErr != nil {
			return scopepolicy.Result{}, supportErr
		}
		if withdrawn {
			continue
		}
		objects, err := a.snapshot.GraphObjectBasis(id)
		if err != nil {
			return scopepolicy.Result{}, err
		}
		view, eligible, err := a.preflightGraphObjects(ctx, tx, objects, projection)
		if err != nil {
			return scopepolicy.Result{}, err
		}
		if !eligible {
			continue
		}
		a.retainSoloAtomSupport(id)
		if !admission.admit(id) {
			report.Complete, report.StopReason = false, "candidates"
			break
		}
		root := graphSelection{id, domain.GraphPath{Root: id, Relations: []string{}}, view}
		selected[id], nodes[id] = root, true
		queue = append(queue, root)
	}
	// Policy snapshots are already bounded at construction. Build adjacency once
	// from the allow-set, including explicit endpoint checks; no hidden degree or
	// hidden neighbor contributes to traversal budgets or public completeness.
	adjacency := map[string][]string{}
	for id, object := range a.snapshot.Objects {
		if err = ctx.Err(); err != nil {
			return scopepolicy.Result{}, err
		}
		if _, allowed := a.decision.Permissions[id]; !allowed || len(object.Guard.Endpoints) != 2 {
			continue
		}
		left, right := object.Guard.Endpoints[0], object.Guard.Endpoints[1]
		if _, allowed := a.decision.Permissions[left]; !allowed {
			continue
		}
		if _, allowed := a.decision.Permissions[right]; !allowed {
			continue
		}
		withdrawn, supportErr := a.soloAtomSupportWithdrawn(ctx, tx, id)
		if supportErr != nil {
			return scopepolicy.Result{}, supportErr
		}
		if withdrawn {
			continue
		}
		adjacency[left] = append(adjacency[left], id)
		adjacency[right] = append(adjacency[right], id)
	}
	for id := range adjacency {
		sort.Strings(adjacency[id])
	}
	visited := map[string]bool{}
	stop := func(reason string) {
		report.Complete, report.StopReason = false, reason
	}
traversal:
	for cursor := 0; cursor < len(queue); cursor++ {
		current := queue[cursor]
		for _, edge := range adjacency[current.id] {
			if visited[edge] {
				continue
			}
			if current.path.Depth >= q.Limits.Depth {
				stop("depth")
				break traversal
			}
			if report.Work >= q.Limits.Work {
				stop("work")
				break traversal
			}
			visited[edge] = true
			report.Work++
			view, eligible, err := a.preflightGraph(ctx, tx, edge, projection)
			if err != nil {
				return scopepolicy.Result{}, err
			}
			if !eligible {
				continue
			}
			endpoints := a.snapshot.Objects[edge].Guard.Endpoints
			other := endpoints[0]
			if other == current.id {
				other = endpoints[1]
			}
			if !nodes[other] && len(nodes) >= q.Limits.Nodes {
				stop("nodes")
				break traversal
			}
			if report.Edges >= q.Limits.Edges {
				stop("edges")
				break traversal
			}
			if !admission.admit(edge, other) {
				stop("candidates")
				break traversal
			}
			path := domain.GraphPath{Root: current.path.Root, Depth: current.path.Depth + 1, Relations: append(slices.Clone(current.path.Relations), edge)}
			witness := graphPathView(current.view, view)
			if _, exists := selected[edge]; !exists {
				selected[edge] = graphSelection{edge, path, witness}
			}
			report.Edges++
			if admission != nil {
				admission.edges++
			}
			if !nodes[other] {
				next := graphSelection{other, path, witness}
				if previous, exists := selected[other]; !exists || next.path.Depth < previous.path.Depth {
					selected[other] = next
				}
				nodes[other] = true
				queue = append(queue, next)
			}
		}
	}
	report.Nodes = len(nodes)
	identities := make([]rankedIdentity, 0, len(selected))
	for id, selection := range selected {
		identities = append(identities, rankedIdentity{ID: id, Score: float64(selection.path.Depth)})
	}
	sort.Slice(identities, func(i, j int) bool {
		if identities[i].Score != identities[j].Score {
			return identities[i].Score < identities[j].Score
		}
		return identities[i].ID < identities[j].ID
	})
	for _, identity := range identities {
		if err = a.preflightCompositionRelation(ctx, tx, identity.ID); err != nil {
			return scopepolicy.Result{}, err
		}
	}
	hits, err := a.searchCompositionAtoms(ctx, tx, identities, map[string]domain.Atom{})
	if err != nil {
		return scopepolicy.Result{}, err
	}
	rankingNow := time.Now().UTC()
	if admission != nil {
		rankingNow = admission.asOf
	}
	ranked, err := retrieval.RankSources(ctx, retrieval.Query{
		Request: domain.SearchRequest{Scope: domain.Scope{Mode: "global"}, Query: "graph expansion", Limit: q.Limits.Nodes + q.Limits.Edges},
		Now:     rankingNow,
	}, retrieval.RankedSources{GraphEnabled: true, Graph: hits})
	if err != nil {
		return scopepolicy.Result{}, err
	}
	result = scopepolicy.Result{Expansion: report, Records: []scopepolicy.Record{}}
	for _, candidate := range ranked.Candidates {
		selection := selected[candidate.Atom.ID]
		record := a.render(candidate.Atom, candidate.Score)
		record.Graph, record.GraphPath = selection.view, &selection.path
		for _, contribution := range candidate.Contributions {
			record.Contributions = append(record.Contributions, scopepolicy.SearchContribution{Stage: contribution.Stage, Signal: contribution.Signal, Value: contribution.Value})
		}
		result.Records = append(result.Records, record)
	}
	for _, stage := range ranked.Stages {
		result.Stages = append(result.Stages, scopepolicy.SearchStage{Stage: stage.Stage, Status: stage.Status, Added: stage.Added, Kept: stage.Kept, Note: stage.Note})
	}
	result.Count = len(result.Records)
	if err = a.currentUsing(ctx, tx); err != nil {
		return scopepolicy.Result{}, err
	}
	return result, nil
}
