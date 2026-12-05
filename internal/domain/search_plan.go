package domain

// SearchPlanVersion is an opt-in contract. Existing searches have no plan.
const SearchPlanVersion = "search-plan-v1"

type SearchBudgets struct {
	Candidates     int   `json:"candidates"`
	ContextBytes   int   `json:"context_bytes"`
	Edges          int   `json:"edges"`
	ElapsedMillis  int   `json:"elapsed_millis"`
	ModelCostUnits int64 `json:"model_cost_units"`
}

// Need is a client-declared insufficiency, not a model confidence judgment.
type SearchPlan struct {
	Schema  string        `json:"schema"`
	Need    string        `json:"need,omitempty"`
	Budgets SearchBudgets `json:"budgets"`
}

type SearchPlanStage struct {
	Stage  string `json:"stage"`
	Reason string `json:"reason"`
}

// Complete describes execution of the chosen authorized plan only. It cannot
// establish that a fact is absent or that the result is universally complete.
// Executors fill counts only after authorization; hidden corpus is never counted.
type SearchPlanReport struct {
	Schema     string            `json:"schema"`
	Need       string            `json:"need,omitempty"`
	Budgets    SearchBudgets     `json:"budgets"`
	Used       SearchBudgets     `json:"used"`
	Stages     []SearchPlanStage `json:"stages"`
	State      string            `json:"state"`
	StopReason string            `json:"stop_reason,omitempty"`
	// Meaning reports the vector (meaning) stage of a server composed with a
	// local embedding model. It is absent when no model was configured, so
	// such responses keep their earlier bytes.
	Meaning *SearchMeaning `json:"meaning,omitempty"`
}

// Meaning stage states and reasons. "on": the query was embedded and every
// memory this search was authorized to consider has a vector; "partial": the
// query was embedded but some of them have none yet; "off": the search used
// words (and exact identities) only, for the named reason.
const (
	MeaningOn      = "on"
	MeaningPartial = "partial"
	MeaningOff     = "off"

	MeaningModelUnavailable    = "model_unavailable"
	MeaningModelLoading        = "model_loading"
	MeaningModelConfiguration  = "model_configuration_differs"
	MeaningExactID             = "exact_id"
	MeaningQueryNotEmbedded    = "query_not_embedded"
	MeaningEmbeddingInProgress = "embedding_in_progress"

	// MeaningConfigurationDiffers is the conflict message of a store whose
	// active embedding generation has another identity than the local model.
	MeaningConfigurationDiffers = "stored embeddings belong to a different model configuration"
)

// SearchMeaning is the meaning-stage report. Note is a plain-language reason.
// Coverage counts only memories this search was authorized to consider; it is
// present when the query was embedded and the vector stage ran.
type SearchMeaning struct {
	State    string                 `json:"state"`
	Reason   string                 `json:"reason,omitempty"`
	Note     string                 `json:"note,omitempty"`
	Coverage *SearchMeaningCoverage `json:"coverage,omitempty"`
}

type SearchMeaningCoverage struct {
	Embedded int `json:"embedded"`
	Eligible int `json:"eligible"`
}

func NormalizeSearchPlan(p SearchPlan) (SearchPlan, error) {
	if p.Schema != SearchPlanVersion {
		return p, Invalid("unsupported search plan version")
	}
	switch p.Need {
	case "", "missing_evidence", "conflict", "applicability":
	default:
		return p, Invalid("unsupported search need")
	}
	for _, bound := range []struct {
		value             *int
		fallback, maximum int
	}{
		{&p.Budgets.Candidates, 128, 4096},
		{&p.Budgets.ContextBytes, 65536, 1048576},
		{&p.Budgets.Edges, 16, MaxGraphEdges},
		{&p.Budgets.ElapsedMillis, 1000, 10000},
	} {
		if *bound.value < 0 || *bound.value > bound.maximum {
			return p, Invalid("search plan exceeds supported budget")
		}
		if *bound.value == 0 {
			*bound.value = bound.fallback
		}
	}
	if p.Budgets.ModelCostUnits < 0 || p.Budgets.ModelCostUnits > 1000000 {
		return p, Invalid("search plan exceeds supported model cost")
	}
	return p, nil
}
