package retrieval

import (
	"context"
	"math"
	"reflect"
	"strings"

	"github.com/ajadi/quipu3/internal/domain"
)

// RankedSources contains provider-authorized eligible snapshots, in independent
// best-first source order. It grants no authority and performs no embedding.
type RankedSources struct {
	Exact                         []domain.Atom
	Lexical, Vector, Graph        []domain.SearchHit
	LexicalEnabled, VectorEnabled bool
	GraphEnabled                  bool
}

// RankSources applies the fixed production ranking tail to precomputed sources.
// The provider owns filtering, source coverage, snapshot/lease consistency and
// publication. It cannot choose a weight, denominator or fusion strategy.
func RankSources(ctx context.Context, query Query, sources RankedSources) (Result, error) {
	if err := ctx.Err(); err != nil {
		return Result{}, err
	}
	if len(sources.Exact) > 1 || !sources.LexicalEnabled && (len(sources.Lexical) != 0 || len(sources.Exact) != 0) || !sources.VectorEnabled && len(sources.Vector) != 0 || !sources.GraphEnabled && len(sources.Graph) != 0 {
		return Result{}, domain.Invalid("ranked source mode differs from supplied candidates")
	}
	seen := map[string]domain.Atom{}
	check := func(atom domain.Atom) error {
		if domain.ValidateID(atom.ID) != nil {
			return domain.Invalid("ranked source identity is invalid")
		}
		if previous, ok := seen[atom.ID]; ok && !reflect.DeepEqual(previous, atom) {
			return domain.Fail("not_available", "ranked source snapshots differ")
		}
		seen[atom.ID] = atom
		return nil
	}
	exact := []Candidate{}
	for _, atom := range sources.Exact {
		if atom.ID != strings.TrimSpace(query.Request.Query) {
			return Result{}, domain.Invalid("exact source identity differs from query")
		}
		if err := check(atom); err != nil {
			return Result{}, err
		}
		exact = append(exact, Candidate{Atom: atom, Contributions: []Contribution{{StageExact, SignalExactID, 1}}})
	}
	convert := func(hits []domain.SearchHit, stageName, signalName string) ([]Candidate, error) {
		result := make([]Candidate, 0, len(hits))
		for _, hit := range hits {
			if math.IsNaN(hit.Score) || math.IsInf(hit.Score, 0) {
				return nil, domain.Invalid("ranked source score is not finite")
			}
			if err := check(hit.Atom); err != nil {
				return nil, err
			}
			result = append(result, Candidate{Atom: hit.Atom, Contributions: []Contribution{{stageName, signalName, hit.Score}}})
		}
		return result, nil
	}
	lexical, err := convert(sources.Lexical, StageLexical, SignalBM25)
	if err != nil {
		return Result{}, err
	}
	vector, err := convert(sources.Vector, StageVector, SignalDistance)
	if err != nil {
		return Result{}, err
	}
	// A graph provider supplies hop depth in ascending order. Deduplication here
	// makes an accidental repeated path neither another vote nor another rank.
	graphHits := make([]domain.SearchHit, 0, len(sources.Graph))
	graphSeen := map[string]bool{}
	previousDepth := -1.0
	for _, hit := range sources.Graph {
		if math.IsNaN(hit.Score) || math.IsInf(hit.Score, 0) || hit.Score < 0 || hit.Score > domain.MaxGraphDepth || math.Trunc(hit.Score) != hit.Score || hit.Score < previousDepth {
			return Result{}, domain.Invalid("graph source requires ordered bounded hop depths")
		}
		previousDepth = hit.Score
		if err := check(hit.Atom); err != nil {
			return Result{}, err
		}
		if !graphSeen[hit.Atom.ID] {
			graphSeen[hit.Atom.ID] = true
			graphHits = append(graphHits, hit)
		}
	}
	graph, err := convert(graphHits, StageGraph, SignalGraphDistance)
	if err != nil {
		return Result{}, err
	}
	p := &Pipeline{stages: []stage{
		queryStage{},
		rankedSourceStage{StageExact, exact, sources.LexicalEnabled, "provider-authorized UUID match; all predicates applied before loading"},
		rankedSourceStage{StageLexical, lexical, sources.LexicalEnabled, "FTS5 BM25 over the complete bounded eligible corpus"},
		rankedSourceStage{StageVector, vector, sources.VectorEnabled, "validated precomputed query vector; no inference"},
		rankedSourceStage{StageGraph, graph, sources.GraphEnabled, "authorized temporal BFS; shortest paths deduplicated before fusion"},
		lexicalHeadFusionStage{k: lexicalHeadFusionK},
		rerankStage{},
		budgetStage{},
	}}
	return p.RunQuery(ctx, query)
}

type rankedSourceStage struct {
	stageName  string
	candidates []Candidate
	enabled    bool
	note       string
}

func (s rankedSourceStage) name() string { return s.stageName }
func (s rankedSourceStage) run(_ context.Context, _ *Query, candidates []Candidate) ([]Candidate, StageReport, error) {
	if !s.enabled {
		return candidates, StageReport{Status: StatusDisabled, Kept: len(candidates), Note: "source not requested"}, nil
	}
	candidates = append(candidates, s.candidates...)
	return candidates, StageReport{Status: StatusActive, Added: len(s.candidates), Kept: len(candidates), Note: s.note}, nil
}
