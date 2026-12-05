package retrieval

import (
	"slices"

	"github.com/ajadi/quipu3/internal/contextpolicy"
	"github.com/ajadi/quipu3/internal/domain"
)

// WorkingContextResume publishes current authorized content from a saved recipe.
// Refresh explicitly accepts a rebuilt binding; the token never grants access.
type WorkingContextResume struct {
	Version       string              `json:"version"`
	ContextID     string              `json:"context_id"`
	Entry         contextpolicy.Entry `json:"entry"`
	ExpectedToken string              `json:"expected_token,omitempty"`
	Refresh       bool                `json:"refresh"`
}

func NormalizeWorkingContextResume(request WorkingContextResume) (WorkingContextResume, error) {
	if request.Version != WorkingContextVersion || domain.ValidateID(request.ContextID) != nil || request.Entry.Text != "" || request.Entry.ResolvedPurpose() != "task" || request.Entry.Selector.TaskID == "" {
		return request, domain.Invalid("invalid working context resume identity or task")
	}
	if err := request.Entry.Validate(); err != nil {
		return request, err
	}
	if request.ExpectedToken != "" && !workingContextToken(request.ExpectedToken) || !request.Refresh && request.ExpectedToken == "" {
		return request, domain.Invalid("working context resume requires a token or explicit refresh")
	}
	request.Entry.Selector.RelatedScopes = slices.Clone(request.Entry.Selector.RelatedScopes)
	slices.Sort(request.Entry.Selector.RelatedScopes)
	request.Entry.Selector.RelatedScopes = slices.Compact(request.Entry.Selector.RelatedScopes)
	if request.Entry.Selector.RelatedScopes == nil {
		request.Entry.Selector.RelatedScopes = []string{}
	}
	return request, nil
}
