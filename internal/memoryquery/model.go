// Package memoryquery defines the closed, versioned read-only Memory operation.
package memoryquery

import (
	"encoding/json"
	"regexp"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/ajadi/quipu3/internal/domain"
	"github.com/ajadi/quipu3/internal/scopepolicy"
)

const Operation = "memory.query/v1"
const MaxOutputBytes = 64 * 1024
const MaxInputBytes = 16 * 1024

var identifier = regexp.MustCompile(`^[A-Za-z0-9._:-]{1,128}$`)
var project = regexp.MustCompile(`^project:[A-Za-z0-9._:-]{1,128}$`)
var related = regexp.MustCompile(`^(project|domain):[A-Za-z0-9._:-]{1,128}$`)

type Selector struct {
	CurrentProject string   `json:"current_project"`
	RelatedScopes  []string `json:"related_scopes"`
}
type Budget struct {
	Results      int `json:"results"`
	Candidates   int `json:"candidates"`
	Milliseconds int `json:"milliseconds"`
	Expansions   int `json:"expansions"`
	ModelCalls   int `json:"model_calls"`
}
type Expansion struct {
	Reason string   `json:"reason"`
	Stages []string `json:"stages"`
}
type Request struct {
	Operation string     `json:"operation"`
	QueryID   string     `json:"query_id"`
	Selector  Selector   `json:"selector"`
	Text      string     `json:"text"`
	Budget    Budget     `json:"budget"`
	Expansion *Expansion `json:"expansion"`
}
type Source struct {
	Kind    string `json:"kind"`
	ID      string `json:"id"`
	Version int    `json:"version"`
}
type Item struct {
	Source        Source   `json:"source"`
	Text          string   `json:"text"`
	WitnessLabels []string `json:"witness_labels"`
	Category      string   `json:"category"`
}
type Response struct {
	Operation    string `json:"operation"`
	QueryID      string `json:"query_id"`
	Items        []Item `json:"items"`
	Completeness string `json:"completeness"`
	StopReason   string `json:"stop_reason"`
}

func Parse(raw []byte) (Request, error) {
	var request Request
	if err := domain.DecodeExactJSON(raw, &request, MaxInputBytes); err != nil {
		return request, err
	}
	return request, request.Validate()
}

func (s Selector) Validate() error {
	if !project.MatchString(s.CurrentProject) || s.RelatedScopes == nil || len(s.RelatedScopes) > 16 {
		return domain.Invalid("explicit bounded project selector is required")
	}
	seen := map[string]bool{s.CurrentProject: true}
	for _, scope := range s.RelatedScopes {
		if !related.MatchString(scope) || seen[scope] {
			return domain.Invalid("invalid related scope selection")
		}
		seen[scope] = true
	}
	return nil
}

func (r Request) Validate() error {
	if r.Operation != Operation || !identifier.MatchString(r.QueryID) || !utf8.ValidString(r.Text) || len(r.Text) > 4096 || strings.ContainsRune(r.Text, 0) {
		return domain.Invalid("invalid versioned Memory query")
	}
	if strings.TrimSpace(r.Text) == "" {
		return domain.Invalid("Memory query text must not be empty or whitespace")
	}
	if err := r.Selector.Validate(); err != nil {
		return err
	}
	b := r.Budget
	if b.Results < 1 || b.Results > 128 || b.Candidates < b.Results || b.Candidates > 1024 || b.Milliseconds < 1 || b.Milliseconds > 30000 || b.Expansions < 0 || b.Expansions > 4 || b.ModelCalls < 0 || b.ModelCalls > 4 {
		return domain.Invalid("invalid cumulative Memory query budget")
	}
	if r.Expansion != nil {
		e := r.Expansion
		if !slices.Contains([]string{"insufficient", "conflict", "applicability"}, e.Reason) || len(e.Stages) < 1 || len(e.Stages) > 4 {
			return domain.Invalid("invalid explicit Memory expansion")
		}
		seen := map[string]bool{}
		for _, stage := range e.Stages {
			if !slices.Contains([]string{"semantic", "episodes", "links", "analysis"}, stage) || seen[stage] {
				return domain.Invalid("invalid Memory expansion stage")
			}
			seen[stage] = true
		}
	}
	return nil
}

// AuthoritySelector supplies a fixed internal consumer, never request identity.
func (r Request) AuthoritySelector() scopepolicy.Selector {
	return scopepolicy.Selector{CurrentProject: r.Selector.CurrentProject, RelatedScopes: slices.Clone(r.Selector.RelatedScopes), Consumer: Operation}
}

// Encode applies the whole serialized-output ceiling, including escaping and
// metadata. Dropped whole items make resource exhaustion explicit.
func (r Response) Encode() ([]byte, error) {
	for {
		payload, err := json.Marshal(r)
		if err != nil {
			return nil, err
		}
		if len(payload) <= MaxOutputBytes {
			return payload, nil
		}
		if len(r.Items) == 0 {
			return nil, domain.Fail("not_available", "Memory response envelope exceeds bound")
		}
		r.Items = r.Items[:len(r.Items)-1]
		r.Completeness, r.StopReason = "incomplete", "budget_exhausted"
	}
}
