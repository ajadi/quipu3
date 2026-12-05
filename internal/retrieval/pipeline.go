// Package retrieval composes the staged retrieval pipeline over the scoped store.
//
// The stage order is fixed by New, not by callers. Stages without behavior yet
// (vector, graph) are reported as disabled; they never count as retrieval success.
// Each candidate keeps per-stage contributions so a later explanation surface can
// answer why an atom was returned.
package retrieval

import (
	"context"
	"errors"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/ajadi/quipu3/internal/domain"
	"github.com/ajadi/quipu3/internal/embed"
)

const (
	StageQuery   = "query"
	StageExact   = "exact"
	StageLexical = "lexical"
	StageVector  = "vector"
	StageGraph   = "graph"
	StageFusion  = "fusion"
	StageRerank  = "rerank"
	StageBudget  = "budget"

	StatusActive   = "active"
	StatusDisabled = "disabled"

	SignalExactID  = "id_match"
	SignalBM25     = "bm25"
	SignalDistance = "vector_distance"

	// SignalFusedScore is the reciprocal rank fusion score of fusionStage: the one
	// value rerankStage orders by, emitted as a contribution so an explanation surface
	// shows the ranking key beside the source signals it was computed from.
	SignalFusedScore = "fused_rrf"

	// SignalLexicalHeadTie marks the non-exact candidates in the first lexical
	// source-score tie group when TASK-126's test-only lexical-head candidate is
	// measured. It is a fusion contribution rather than a source score: the marker
	// makes the tier observable without replacing the preserved lexical, vector or
	// reciprocal-rank contributions.
	SignalLexicalHeadTie = "lexical_head_tie"

	// Intrinsic signals (REQ-015). Values are raw and untransformed: seconds stay
	// seconds and a stored 0..1 value is passed through. Normalization, decay
	// constants and coefficients are weights, and TASK-024 admits no weight without
	// measured evidence.
	SignalRecency           = "recency_age_seconds"
	SignalConfidence        = "confidence"
	SignalImportance        = "importance"
	SignalValidityRemaining = "validity_remaining_seconds"
	SignalValidityAge       = "validity_age_seconds"
	SignalAccessCount       = "access_count"   // declared, never emitted in M2
	SignalGraphDistance     = "graph_distance" // authorized graph source hop depth

	SignalAvailable   = "available"
	SignalPartial     = "partial"
	SignalConstant    = "constant"
	SignalUnavailable = "unavailable"
)

// Order is the canonical stage sequence (tz.md REQ-014).
var Order = []string{StageQuery, StageExact, StageLexical, StageVector, StageGraph, StageFusion, StageRerank, StageBudget}

// Source is the scoped read boundary the pipeline needs. Scope predicates and all
// structured filters are applied by the source before any limit.
//
// Ranked-order contract (read by fusionStage): Search returns its hits in its own
// ranked order, best first. Fusion fuses rankings, not scores, so this order — and not
// the scale or the direction of Hit.Score — is what a source contributes.
type Source interface {
	Get(context.Context, domain.Scope, string) (domain.Atom, error)
	Search(context.Context, domain.SearchRequest, time.Time) ([]domain.SearchHit, error)
}

// VectorSource is the optional nearest-neighbor boundary. A Source that does not
// implement it leaves the vector stage disabled. Hit.Score is the distance, and
// VectorSearch obeys the same ranked-order contract as Source.Search.
type VectorSource interface {
	ActiveGeneration(context.Context) (domain.EmbeddingGeneration, bool, error)
	VectorSearch(context.Context, domain.EmbeddingGeneration, domain.SearchRequest, []float32, time.Time) ([]domain.SearchHit, error)
}

type Contribution struct {
	Stage  string  `json:"stage"`
	Signal string  `json:"signal"`
	Value  float64 `json:"value"`
}

type Candidate struct {
	Atom          domain.Atom    `json:"atom"`
	Score         float64        `json:"score"`
	Contributions []Contribution `json:"contributions"`
}

// SignalStatus makes an absent signal explicit. A signal that is neither in the
// candidate's contributions nor in this list is a bug, not a zero: an absent
// contribution always means "not measured" and never means the value is zero.
type SignalStatus struct {
	Signal   string `json:"signal"`
	Status   string `json:"status"`
	Covered  int    `json:"covered"`  // candidates carrying a value
	Distinct int    `json:"distinct"` // distinct values among the covered candidates
	Total    int    `json:"total"`    // candidates considered
	Note     string `json:"note,omitempty"`
}

type StageReport struct {
	Stage   string         `json:"stage"`
	Status  string         `json:"status"`
	Added   int            `json:"added"`
	Kept    int            `json:"kept"`
	Note    string         `json:"note,omitempty"`
	Signals []SignalStatus `json:"signals,omitempty"`
	// Tokens is the token accounting of the budget stage; see TokenBudgetReport. Every
	// other stage, and a budget stage the caller gave no token budget, leaves it nil.
	Tokens *TokenBudgetReport `json:"tokens,omitempty"`
}

type Result struct {
	Candidates []Candidate   `json:"candidates"`
	Stages     []StageReport `json:"stages"`
}

// Query is the normalized request shared by all stages of one run.
type Query struct {
	Request domain.SearchRequest
	Now     time.Time
}

type stage interface {
	name() string
	run(context.Context, *Query, []Candidate) ([]Candidate, StageReport, error)
}

type Pipeline struct{ stages []stage }

// New composes the fixed stage order with the caller-selected embedding adapter and
// TASK-126's selected lexical-head ranking policy. The pipeline neither selects a
// default adapter nor closes adapter: its caller owns its lifecycle. A nil adapter
// leaves vector retrieval explicitly disabled.
func New(source Source, adapter embed.Adapter) *Pipeline {
	return newLexicalHeadPipeline(source, adapter, lexicalHeadFusionK)
}

// newPipeline composes the incumbent equal-source RRF stage order with a fixed
// denominator. TASK-126 reaches it only through its test-only incumbent label;
// neither composition creates a runtime setting or caller-controlled ranking behavior.
func newPipeline(source Source, adapter embed.Adapter, k int) *Pipeline {
	return pipelineWithFusion(source, adapter, fusionStage{k: k})
}

// newLexicalHeadPipeline composes TASK-126's selected fixed production policy. It
// keeps the same stages and source boundary as the incumbent; only fusion/rerank
// ordering differs. The private helper prevents callers from choosing a policy or k.
func newLexicalHeadPipeline(source Source, adapter embed.Adapter, k int) *Pipeline {
	return pipelineWithFusion(source, adapter, lexicalHeadFusionStage{k: k})
}

func pipelineWithFusion(source Source, adapter embed.Adapter, fusion stage) *Pipeline {
	var vectors stage = disabledStage{StageVector, "source has no vector index"}
	if vs, ok := source.(VectorSource); ok {
		vectors = vectorStage{source: vs, adapter: adapter}
	}
	return &Pipeline{stages: []stage{
		queryStage{},
		exactStage{source},
		lexicalStage{source},
		vectors,
		disabledStage{StageGraph, "Graph v2 expansion arrives in M6"},
		fusion,
		rerankStage{},
		budgetStage{},
	}}
}

// Stages returns the composed order; tests assert it equals Order.
func (p *Pipeline) Stages() []string {
	names := make([]string, len(p.stages))
	for i, s := range p.stages {
		names[i] = s.name()
	}
	return names
}

func (p *Pipeline) Run(ctx context.Context, r domain.SearchRequest, now time.Time) (Result, error) {
	return p.RunQuery(ctx, Query{Request: r, Now: now})
}

// RunQuery executes every stage in order with normalized execution state.
func (p *Pipeline) RunQuery(ctx context.Context, q Query) (Result, error) {
	q.Now = q.Now.UTC()
	result := Result{Candidates: []Candidate{}, Stages: make([]StageReport, 0, len(p.stages))}
	var candidates []Candidate
	for _, s := range p.stages {
		if err := ctx.Err(); err != nil {
			return Result{}, err
		}
		var report StageReport
		var err error
		candidates, report, err = s.run(ctx, &q, candidates)
		if err != nil {
			return Result{}, err
		}
		report.Stage = s.name()
		result.Stages = append(result.Stages, report)
	}
	if candidates != nil {
		result.Candidates = candidates
	}
	return result, nil
}

// eligible mirrors the source's search eligibility for candidates that arrive by
// another path (direct ID): active status, validity at the query instant and every
// structured filter. Scope equality is guaranteed by the scoped Get itself.
func eligible(a domain.Atom, r domain.SearchRequest, now time.Time) bool {
	if a.Status != "active" || a.Scope != r.Scope {
		return false
	}
	if a.ValidFrom != nil && a.ValidFrom.After(now) {
		return false
	}
	if a.ValidUntil != nil && !a.ValidUntil.After(now) {
		return false
	}
	if (r.MemoryClass != "" && a.MemoryClass != r.MemoryClass) || (r.Kind != "" && a.Kind != r.Kind) || (r.SessionID != "" && a.SessionID != r.SessionID) {
		return false
	}
	for _, tag := range r.Tags {
		if !slices.Contains(a.Tags, tag) {
			return false
		}
	}
	return true
}

type queryStage struct{}

func (queryStage) name() string { return StageQuery }
func (queryStage) run(_ context.Context, q *Query, c []Candidate) ([]Candidate, StageReport, error) {
	r, err := domain.NormalizeSearch(q.Request)
	if err != nil {
		return nil, StageReport{}, err
	}
	q.Request = r
	return c, StageReport{Status: StatusActive, Kept: len(c)}, nil
}

type exactStage struct{ source Source }

func (exactStage) name() string { return StageExact }
func (s exactStage) run(ctx context.Context, q *Query, c []Candidate) ([]Candidate, StageReport, error) {
	report := StageReport{Status: StatusActive, Note: "UUID match only; entity matches arrive with M6"}
	id := strings.TrimSpace(q.Request.Query)
	if domain.ValidateID(id) != nil {
		report.Kept = len(c)
		return c, report, nil
	}
	a, err := s.source.Get(ctx, q.Request.Scope, id)
	var e *domain.Error
	if errors.As(err, &e) && e.Code == "not_found" {
		report.Kept = len(c)
		return c, report, nil
	}
	if err != nil {
		return nil, StageReport{}, err
	}
	if !eligible(a, q.Request, q.Now) {
		report.Kept = len(c)
		return c, report, nil
	}
	c = append(c, Candidate{Atom: a, Contributions: []Contribution{{Stage: StageExact, Signal: SignalExactID, Value: 1}}})
	report.Added, report.Kept = 1, len(c)
	return c, report, nil
}

type lexicalStage struct{ source Source }

func (lexicalStage) name() string { return StageLexical }
func (s lexicalStage) run(ctx context.Context, q *Query, c []Candidate) ([]Candidate, StageReport, error) {
	hits, err := s.source.Search(ctx, q.Request, q.Now)
	if err != nil {
		return nil, StageReport{}, err
	}
	for _, hit := range hits {
		c = append(c, Candidate{Atom: hit.Atom, Contributions: []Contribution{{Stage: StageLexical, Signal: SignalBM25, Value: hit.Score}}})
	}
	return c, StageReport{Status: StatusActive, Added: len(hits), Kept: len(c), Note: "FTS5 bm25 over literal terms; filters precede the limit"}, nil
}

// vectorStage runs nearest-neighbor search through its caller-configured adapter.
// It refuses to infer or look up vectors unless that adapter exactly matches the
// active durable generation.
type vectorStage struct {
	source  VectorSource
	adapter embed.Adapter
}

func (vectorStage) name() string { return StageVector }
func (s vectorStage) run(ctx context.Context, q *Query, c []Candidate) ([]Candidate, StageReport, error) {
	g, ok, err := s.source.ActiveGeneration(ctx)
	if err != nil {
		return nil, StageReport{}, err
	}
	if !ok {
		return c, StageReport{Status: StatusDisabled, Kept: len(c), Note: "no active embedding generation"}, nil
	}
	if s.adapter == nil {
		return c, StageReport{Status: StatusDisabled, Kept: len(c), Note: "no configured embedding adapter"}, nil
	}
	if s.adapter.Identity() != g.Identity {
		return nil, StageReport{}, embed.NewError("not_available", "configured embedding adapter identity does not match active generation", nil)
	}
	vector, err := s.adapter.EmbedQuery(ctx, q.Request.Query)
	if err != nil {
		return nil, StageReport{}, err
	}
	hits, err := s.source.VectorSearch(ctx, g, q.Request, vector, q.Now)
	if err != nil {
		return nil, StageReport{}, err
	}
	for _, hit := range hits {
		c = append(c, Candidate{Atom: hit.Atom, Contributions: []Contribution{{Stage: StageVector, Signal: SignalDistance, Value: hit.Score}}})
	}
	return c, StageReport{Status: StatusActive, Added: len(hits), Kept: len(c), Note: "cosine distance in generation " + strconv.FormatInt(g.ID, 10) + "; scope partition, filters before k"}, nil
}

type disabledStage struct{ stageName, note string }

func (d disabledStage) name() string { return d.stageName }
func (d disabledStage) run(_ context.Context, _ *Query, c []Candidate) ([]Candidate, StageReport, error) {
	return c, StageReport{Status: StatusDisabled, Kept: len(c), Note: d.note}, nil
}

// intrinsicSignal is one REQ-015 signal that the atom itself carries. value reports
// ok=false when the atom holds no such datum; the signal then emits no contribution at
// all, because a zero would be indistinguishable from a measured zero.
type intrinsicSignal struct {
	name  string
	note  string
	value func(domain.Atom, time.Time) (float64, bool)
}

var intrinsicSignals = []intrinsicSignal{
	{SignalRecency, "seconds since created_at; raw, no decay constant", func(a domain.Atom, now time.Time) (float64, bool) {
		return now.Sub(a.CreatedAt).Seconds(), true
	}},
	{SignalConfidence, "emitted only when confidence is set; nil is unknown, never 0 and never 0.5", func(a domain.Atom, _ time.Time) (float64, bool) {
		if a.Confidence == nil {
			return 0, false
		}
		return *a.Confidence, true
	}},
	{SignalImportance, "NormalizeWrite defaults importance to 0.5 into a non-pointer field, so unset and explicit 0.5 are indistinguishable", func(a domain.Atom, _ time.Time) (float64, bool) {
		return a.Importance, true
	}},
	{SignalValidityRemaining, "seconds until valid_until; emitted only when valid_until is set", func(a domain.Atom, now time.Time) (float64, bool) {
		if a.ValidUntil == nil {
			return 0, false
		}
		return a.ValidUntil.Sub(now).Seconds(), true
	}},
	{SignalValidityAge, "seconds since valid_from; emitted only when valid_from is set", func(a domain.Atom, now time.Time) (float64, bool) {
		if a.ValidFrom == nil {
			return 0, false
		}
		return now.Sub(*a.ValidFrom).Seconds(), true
	}},
}

// Optional signals remain unavailable unless an actual provider emits them.
// Access telemetry is not written; graph distance is supplied only by expansion.
var unavailableSignals = []SignalStatus{
	{Signal: SignalAccessCount, Status: SignalUnavailable, Note: "access telemetry is not written in M2"},
	{Signal: SignalGraphDistance, Status: SignalUnavailable, Note: "graph source not supplied"},
}

// annotate appends the candidate's raw intrinsic signal contributions. It only observes:
// no contribution it adds is read by rank.
//
// Ordering constraint, binding and not stylistic: annotate runs after fuse and never
// before it. Its contributions are emitted under StageFusion and fuse derives the source
// set from the stages present in the contributions, so annotating first would make the
// intrinsic block a source of its own — one that ranks every candidate and therefore takes
// the larger part of every fused score. That is a weight on authored metadata, which
// ADR-012 section 4 forbids without measured evidence.
// TestFusionNeverScoresAnIntrinsicSignal pins the order.
func annotate(c *Candidate, q *Query) {
	for _, s := range intrinsicSignals {
		if v, ok := s.value(c.Atom, q.Now); ok {
			c.Contributions = append(c.Contributions, Contribution{Stage: StageFusion, Signal: s.name, Value: v})
		}
	}
}

// signalReport derives availability from what was actually emitted, so the report and
// the contributions cannot disagree.
func signalReport(c []Candidate) []SignalStatus {
	report := make([]SignalStatus, 0, len(intrinsicSignals)+len(unavailableSignals))
	for _, s := range intrinsicSignals {
		status := SignalStatus{Signal: s.name, Total: len(c), Note: s.note}
		var values []float64
		for _, candidate := range c {
			v, ok := signal(candidate, s.name)
			if !ok {
				continue
			}
			status.Covered++
			if !slices.Contains(values, v) {
				values = append(values, v)
			}
		}
		status.Distinct = len(values)
		// Variance is computed independently of coverage, because the two questions are
		// independent: "how many candidates carry a value" is coverage, "how many values
		// there are" is whether the signal can order anything at all. A signal with a
		// single distinct value cannot rank whatever its coverage, and a signal no
		// candidate carries is unavailable in this run rather than partially covered.
		switch {
		case status.Total == 0:
			status.Status, status.Note = SignalUnavailable, "no candidates in this run; "+s.note
		case status.Covered == 0:
			status.Status, status.Note = SignalUnavailable, "no candidate in this run carries the datum; "+s.note
		case status.Distinct <= 1:
			status.Status = SignalConstant
		case status.Covered < status.Total:
			status.Status = SignalPartial
		default:
			status.Status = SignalAvailable
		}
		report = append(report, status)
	}
	for _, s := range unavailableSignals {
		s.Total = len(c)
		if s.Signal == SignalGraphDistance {
			values := []float64{}
			for _, candidate := range c {
				if value, ok := signal(candidate, s.Signal); ok {
					s.Covered++
					if !slices.Contains(values, value) {
						values = append(values, value)
					}
				}
			}
			s.Distinct = len(values)
			if s.Covered > 0 {
				s.Note = "authorized shortest graph hop depth"
				switch {
				case s.Distinct <= 1:
					s.Status = SignalConstant
				case s.Covered < s.Total:
					s.Status = SignalPartial
				default:
					s.Status = SignalAvailable
				}
			}
		}
		report = append(report, s)
	}
	return report
}

// fusionK is the fixed denominator of the incumbent equal-source reciprocal-rank
// fusion control. TASK-126's selected lexical-head production policy has its own
// separately frozen denominator below. Neither is a runtime setting or a
// caller-controlled ranking policy.
//
// The implementation is intentionally tie-grouped: candidates scored identically by one
// source share a rank, whereas the TASK-126 control harness feeds each source's emitted order into
// this same production implementation. Tie grouping keeps a fused score independent of a
// source's own tiebreak; the test pins its resulting IDs and complete stage reports.
const (
	fusionK            = 60
	lexicalHeadFusionK = 10
)

// fuse merges the candidates of every source into one ranked list: one entry per atom,
// scored by reciprocal rank fusion over the sources that returned it,
// score(d) = sum over sources s of 1/(k + rank_s(d)), and ordered by rank below.
//
// RRF is the mechanism because it is rank-based and needs no score normalization. A raw
// bm25 value and a cosine distance live on incomparable scales — bm25 magnitudes move
// with the corpus and the query while a distance does not — so any linear mix of them
// would fit a coefficient to a scale that changes when the corpus grows, and TASK-024
// admits no weight without measured evidence. It was not measured to rank better: with
// one source it measured identically, which is the property proved below.
//
// Fusion therefore reads no scale and no direction from a source. A source's ranking is
// the order in which it returned its candidates (the Source contract); the only thing
// read from a value is whether it equals the previous one from the same source, which
// costs no scale. Candidates a source scored identically share one rank, so the fused
// score never depends on that source's own tiebreak, and with a single source the fused
// order is that source's order up to its ties: inside a tie group byRank re-breaks by
// ascending atom ID, which TestFusionIsDeterministicAndBreaksTiesByAtomID pins by handing
// one source the group [d, b, a] and reading back [a, b, d]. That is the same tiebreak the
// pre-fusion rerank applied to the same lists — store.Search orders by bm25(atom_fts),a.id
// and VectorSearch by v.distance,a.id — so the old order and the new one agree, which is
// why adopting RRF changes no lexical-only ranking.
//
// A source votes once per atom, whatever number of signals it emits for it and however
// many times it returns it: the first contribution a source makes to an atom is the ranked
// one, every further signal of the same source is an explanation, and a repeat of the same
// atom by the same source — two graph paths reaching one node (M6/TASK-050) — neither votes
// again nor consumes a rank of its own. Scoring contributions or entries instead would let a
// source that emits a score plus the value explaining it, or that reaches a node twice,
// advance its own ranks at twice the rate, which is a weight on that source in all but name.
//
// Source-agnostic by construction: the source set is the set of stages present in the
// contributions, so a third candidate source (graph expansion, M6) is fused by this code
// unchanged. It only has to emit its contributions and obey the ranked-order contract —
// no new argument, no new interface, no branch on a source's name anywhere below. The
// separately frozen TASK-126 candidate applies an additional post-fusion lexical tier in
// lexicalHeadFusionStage; it neither changes this generic source fusion nor admits a
// source-specific runtime setting.
// The returned count is the number of source rankings that were fused.
func fuse(c []Candidate) ([]Candidate, int) {
	return fuseWithK(c, fusionK)
}

// fuseWithK is the same tie-grouped RRF algorithm as fuse with an explicitly
// supplied denominator. The incumbent control uses fusionK through fuse and
// fusionStage; TASK-126's lexical-head production policy adds only a post-fusion tier.
func fuseWithK(c []Candidate, k int) ([]Candidate, int) {
	// ranking is one source's state while its list is walked in arrival order: how many
	// candidates it has returned, the rank of the last one and the value that earned it.
	type ranking struct {
		seen, rank int
		value      float64
		started    bool
	}
	sources := map[string]*ranking{}
	merged := make([]Candidate, 0, len(c))
	scores := make([]float64, 0, len(c))
	index := map[string]int{}
	// votedBy is the set of sources that have already ranked an atom, keyed by atom ID and
	// not by candidate entry, so neither a source's further signals for it nor a second
	// entry the same source returned for it votes again.
	votedBy := map[string][]string{}
	for _, candidate := range c {
		score := 0.0
		voted := votedBy[candidate.Atom.ID]
		for _, contribution := range candidate.Contributions {
			if slices.Contains(voted, contribution.Stage) {
				continue
			}
			voted = append(voted, contribution.Stage)
			source := sources[contribution.Stage]
			if source == nil {
				source = &ranking{}
				sources[contribution.Stage] = source
			}
			source.seen++
			if !source.started || contribution.Value != source.value {
				source.rank = source.seen
			}
			source.started, source.value = true, contribution.Value
			score += 1 / (float64(k) + float64(source.rank))
		}
		votedBy[candidate.Atom.ID] = voted
		if i, ok := index[candidate.Atom.ID]; ok {
			merged[i].Contributions = append(merged[i].Contributions, candidate.Contributions...)
			scores[i] += score
			continue
		}
		index[candidate.Atom.ID] = len(merged)
		merged = append(merged, candidate)
		scores = append(scores, score)
	}
	for i := range merged {
		merged[i].Contributions = append(merged[i].Contributions, Contribution{Stage: StageFusion, Signal: SignalFusedScore, Value: scores[i]})
	}
	slices.SortStableFunc(merged, byRank)
	return merged, len(sources)
}

// stageSignal returns a signal only when it came from the specified stage. Fusion
// ranking keys must not be mistaken for similarly named source explanations.
func stageSignal(c Candidate, stageName, signalName string) (float64, bool) {
	for _, contribution := range c.Contributions {
		if contribution.Stage == stageName && contribution.Signal == signalName {
			return contribution.Value, true
		}
	}
	return 0, false
}

// firstLexicalScore returns the score of the first lexical hit in the pipeline's
// source-arrival order. It intentionally makes no assumption about a score's numeric
// direction: TASK-126's lexical head is the exact existing-score tie group of this hit.
func firstLexicalScore(c []Candidate) (float64, bool) {
	for _, candidate := range c {
		if value, ok := stageSignal(candidate, StageLexical, SignalBM25); ok {
			return value, true
		}
	}
	return 0, false
}

// markLexicalHead adds TASK-126's observable tier marker after generic source fusion.
// Exact IDs keep their identity tier even when the same atom also appeared in the lexical
// first-score group. No source, contribution, scope predicate or fused score is removed.
func markLexicalHead(merged, sourceCandidates []Candidate) {
	firstScore, ok := firstLexicalScore(sourceCandidates)
	if !ok {
		return
	}
	for i := range merged {
		if _, exact := signal(merged[i], SignalExactID); exact {
			continue
		}
		if value, lexical := stageSignal(merged[i], StageLexical, SignalBM25); lexical && value == firstScore {
			merged[i].Contributions = append(merged[i].Contributions, Contribution{Stage: StageFusion, Signal: SignalLexicalHeadTie, Value: 1})
		}
	}
}

// rank is the ordering key of the fused list. Exact ID matches keep tier 0: an exact
// UUID match answers an identity question and not a relevance one, so no fused score
// may demote it. TASK-126's observable lexical-head marker occupies tier 1 in its
// selected production composition. Every remaining candidate is ordered by fused score.
func rank(c Candidate) (tier int, key float64) {
	if v, ok := signal(c, SignalExactID); ok {
		return 0, -v
	}
	if _, ok := stageSignal(c, StageFusion, SignalLexicalHeadTie); ok {
		return 1, 0
	}
	if v, ok := stageSignal(c, StageFusion, SignalFusedScore); ok {
		return 2, -v
	}
	return 3, 0
}

// byRank is the total order both fusionStage and rerankStage sort by, so the two can
// never disagree about the ranking. Candidates whose key is equal are ordered by atom
// ID, which makes the result independent of the arrival order inside a tie group and
// of any source's own tiebreak.
func byRank(a, b Candidate) int {
	tierA, keyA := rank(a)
	tierB, keyB := rank(b)
	if tierA != tierB {
		return tierA - tierB
	}
	if keyA != keyB {
		if keyA < keyB {
			return -1
		}
		return 1
	}
	return strings.Compare(a.Atom.ID, b.Atom.ID)
}

// fusionStage fuses the candidates that arrived from every source into one ranked list:
// one entry per atom, every source contribution kept, plus the fused score as its own
// contribution. Adding a source never changes this interface. It is also the first stage
// where each atom appears exactly once, so it is where the intrinsic signals are
// annotated: annotation here can never be duplicated by the merge.
type fusionStage struct{ k int }

func (fusionStage) name() string { return StageFusion }
func (s fusionStage) run(_ context.Context, q *Query, c []Candidate) ([]Candidate, StageReport, error) {
	k := s.k
	if k == 0 {
		k = fusionK
	}
	merged, sources := fuseWithK(c, k)
	merged, report := finishFusion(merged, q, k, sources, false)
	return merged, report, nil
}

// lexicalHeadFusionStage is TASK-126's bounded selected production composition.
// Generic RRF still reads every source contribution; the extra tier reads only the
// existing lexical stage's first returned score and remains unavailable to runtime callers.
type lexicalHeadFusionStage struct{ k int }

func (lexicalHeadFusionStage) name() string { return StageFusion }
func (s lexicalHeadFusionStage) run(_ context.Context, q *Query, c []Candidate) ([]Candidate, StageReport, error) {
	k := s.k
	if k == 0 {
		k = lexicalHeadFusionK
	}
	merged, sources := fuseWithK(c, k)
	markLexicalHead(merged, c)
	slices.SortStableFunc(merged, byRank)
	merged, report := finishFusion(merged, q, k, sources, true)
	return merged, report, nil
}

// finishFusion annotates only after candidate fusion and ranking, so intrinsic values
// never become source votes. It returns the complete output/report pair through the
// small wrapper below to keep both fusion compositions byte-identical where they share
// the incumbent policy.
func finishFusion(merged []Candidate, q *Query, k, sources int, lexicalHead bool) ([]Candidate, StageReport) {
	for i := range merged {
		annotate(&merged[i], q)
	}
	ranking := "ranked exact id first then fused score desc, then id asc"
	if lexicalHead {
		ranking = "ranked exact id first, then lexical first-score ties by id, then fused score desc, then id asc"
	}
	note := "reciprocal rank fusion, k=" + strconv.Itoa(k) + ", over " + strconv.Itoa(sources) +
		" source ranking(s); one candidate per atom, contributions concatenated, " + ranking + "; raw intrinsic signals annotated"
	return merged, StageReport{Status: StatusActive, Kept: len(merged), Note: note, Signals: signalReport(merged)}
}

func signal(c Candidate, name string) (float64, bool) {
	for _, contribution := range c.Contributions {
		if contribution.Signal == name {
			return contribution.Value, true
		}
	}
	return 0, false
}

// rerankStage carries no reranking model: M2 has none, and TASK-024 admits no weight
// without measured evidence. It re-applies byRank — the order fusionStage already
// produced, so over a fused list this is a stable no-op — and projects each candidate's
// primary source signal onto Score. Score stays per-signal and is not comparable across
// signals; the ranking key is the explicit fused_rrf contribution, except for the
// observable lexical_head_tie tier in TASK-126's selected production composition.
type rerankStage struct{}

func (rerankStage) name() string { return StageRerank }

func (rerankStage) run(_ context.Context, _ *Query, c []Candidate) ([]Candidate, StageReport, error) {
	for i := range c {
		if v, ok := signal(c[i], SignalBM25); ok {
			c[i].Score = v
		} else if v, ok := signal(c[i], SignalDistance); ok {
			c[i].Score = 1 - v
		} else if v, ok := signal(c[i], SignalExactID); ok {
			c[i].Score = v
		}
	}
	slices.SortStableFunc(c, byRank)
	note := "exact id first, then the fused rrf score desc, then id asc; no rerank model and no learned weights"
	if slices.ContainsFunc(c, func(candidate Candidate) bool {
		_, ok := stageSignal(candidate, StageFusion, SignalLexicalHeadTie)
		return ok
	}) {
		note = "exact id first, then lexical first-score ties by id, then the fused rrf score desc, then id asc; no rerank model and no learned weights"
	}
	return c, StageReport{Status: StatusActive, Kept: len(c), Note: note}, nil
}
