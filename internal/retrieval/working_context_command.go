package retrieval

import (
	"slices"

	"github.com/ajadi/quipu3/internal/contextpolicy"
	"github.com/ajadi/quipu3/internal/domain"
)

// WorkingContextCommand updates a declared recipe, never conversation history.
// ExpectedRevision is zero only when creating a new immutable context identity.
type WorkingContextCommand struct {
	Version          string              `json:"version"`
	CommandID        string              `json:"command_id"`
	ContextID        string              `json:"context_id"`
	ExpectedRevision int64               `json:"expected_revision"`
	Entry            contextpolicy.Entry `json:"entry"`
	Profile          ContextProfile      `json:"profile"`
}

func NormalizeWorkingContextCommand(command WorkingContextCommand) (WorkingContextCommand, error) {
	if command.Version != WorkingContextVersion || domain.ValidateID(command.CommandID) != nil || domain.ValidateID(command.ContextID) != nil || command.ExpectedRevision < 0 || command.ExpectedRevision >= 1024 {
		return command, domain.Invalid("invalid working context command identity or revision")
	}
	if command.Entry.Text != "" || command.Entry.ResolvedPurpose() != "task" || command.Entry.Selector.TaskID == "" {
		return command, domain.Invalid("working context requires an explicit task recipe without conversation text")
	}
	profile, err := NormalizeContextProfile(command.Entry, command.Profile)
	if err != nil {
		return command, err
	}
	command.Profile = profile
	command.Entry.Purpose = "task"
	command.Entry.Selector.RelatedScopes = slices.Clone(command.Entry.Selector.RelatedScopes)
	slices.Sort(command.Entry.Selector.RelatedScopes)
	command.Entry.Selector.RelatedScopes = slices.Compact(command.Entry.Selector.RelatedScopes)
	if command.Entry.Selector.RelatedScopes == nil {
		command.Entry.Selector.RelatedScopes = []string{}
	}
	// Budget belongs to the subsequent publication request, not a durable recipe.
	command.Entry.TokenBudget = nil
	return command, nil
}
