package contextpolicy

import (
	"unicode/utf8"

	"github.com/ajadi/quipu3/internal/domain"
	"github.com/ajadi/quipu3/internal/memoryquery"
	"github.com/ajadi/quipu3/internal/scopepolicy"
)

const EntryOperation = "context.prepare/v1"
const ByteBPEConsumer = "quipu.byte-bpe/v1"
const DefaultTokenBudget = 2000
const MaxTokenBudget = 65536

type EntrySelector struct {
	CurrentProject string   `json:"current_project"`
	RelatedScopes  []string `json:"related_scopes"`
	TaskID         string   `json:"task_id,omitempty"`
	SessionID      string   `json:"session_id,omitempty"`
}
type Entry struct {
	Operation   string        `json:"operation"`
	Selector    EntrySelector `json:"selector"`
	Consumer    string        `json:"consumer"`
	Text        string        `json:"text,omitempty"`
	Purpose     string        `json:"purpose,omitempty"`
	TokenBudget *int          `json:"token_budget,omitempty"`
}

func ParseEntry(raw []byte) (Entry, error) {
	var entry Entry
	if err := domain.DecodeExactJSON(raw, &entry, 16*1024); err != nil {
		return entry, err
	}
	return entry, entry.Validate()
}

func (e Entry) Validate() error {
	if e.Operation != EntryOperation || e.Consumer != ByteBPEConsumer || !utf8.ValidString(e.Text) || len(e.Text) > 4096 || e.Selector.TaskID != "" && !scopepolicy.Text(e.Selector.TaskID) || e.Selector.SessionID != "" && !scopepolicy.Text(e.Selector.SessionID) {
		return domain.Invalid("invalid context operation, consumer or attributes")
	}
	if err := (memoryquery.Selector{CurrentProject: e.Selector.CurrentProject, RelatedScopes: e.Selector.RelatedScopes}).Validate(); err != nil {
		return err
	}
	purpose := e.ResolvedPurpose()
	if purpose != "request" && purpose != "event" && purpose != "task" || purpose == "task" && e.Selector.TaskID == "" {
		return domain.Invalid("invalid context purpose or missing task")
	}
	if e.Budget() < 1 || e.Budget() > MaxTokenBudget {
		return domain.Invalid("invalid context token budget")
	}
	return nil
}
func (e Entry) Budget() int {
	if e.TokenBudget == nil {
		return DefaultTokenBudget
	}
	return *e.TokenBudget
}
func (e Entry) ResolvedPurpose() string {
	if e.Purpose == "" {
		return "request"
	}
	return e.Purpose
}
func (e Entry) AuthoritySelector() scopepolicy.Selector {
	return scopepolicy.Selector{CurrentProject: e.Selector.CurrentProject, RelatedScopes: append([]string{}, e.Selector.RelatedScopes...), TaskID: e.Selector.TaskID, SessionID: e.Selector.SessionID, Consumer: e.Consumer}
}

// CountSerialized counts the complete serialized UTF-8 envelope. For this
// explicitly declared unnormalized byte-BPE consumer, one byte per token is a
// conservative ceiling; it is not an exact or universal model tokenizer.
func CountSerialized(consumer string, payload []byte) (int, error) {
	if consumer != ByteBPEConsumer || !utf8.Valid(payload) {
		return 0, domain.Invalid("unsupported context counting profile")
	}
	return len(payload), nil
}
