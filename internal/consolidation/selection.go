package consolidation

import (
	"encoding/json"
	"slices"

	"github.com/ajadi/quipu3/internal/domain"
	"github.com/ajadi/quipu3/internal/maintenance"
)

const SelectionOperation = "memory.consolidation.select/v1"

// Reason is a caller's scheduling annotation, never a semantic conclusion.
type SelectionRequest struct {
	Operation             string     `json:"operation"`
	ID                    string     `json:"selection_id"`
	Groups                []Group    `json:"groups"`
	Handler               HandlerRef `json:"handler"`
	ConfigurationRevision string     `json:"configuration_revision"`
	Reason                string     `json:"reason"`
}

type PendingGroup struct {
	GroupID string `json:"group_id"`
	ID      string `json:"consolidation_id"`
	JobID   string `json:"job_id"`
}

// The receipt records the selection-time outcome. Live candidate/job/Knowledge
// outcomes remain behind their existing authorization and freshness boundaries.
type SelectionReceipt struct {
	Operation string         `json:"operation"`
	ID        string         `json:"selection_id"`
	Changed   []string       `json:"changed_groups"`
	Unchanged []string       `json:"unchanged_groups"`
	Pending   []PendingGroup `json:"pending_groups"`
	Plan      *Request       `json:"plan,omitempty"`
	JobID     string         `json:"job_id,omitempty"`
}

func (r SelectionRequest) Plan() Request {
	return Request{Operation: Operation, ID: r.ID, Groups: r.Groups, Handler: r.Handler, ConfigurationRevision: r.ConfigurationRevision}
}

func ValidateSelection(r SelectionRequest) error {
	if r.Operation != SelectionOperation || !slices.Contains([]string{"new_evidence", "correction", "conflict", "experience", "retrieval_failure"}, r.Reason) {
		return domain.Invalid("invalid consolidation selection")
	}
	if err := ValidateRequest(r.Plan(), false); err != nil {
		return err
	}
	raw, err := json.Marshal(r)
	if err != nil || len(raw) > maintenance.MaxInputBytes {
		return domain.Invalid("consolidation selection exceeds bound")
	}
	return nil
}
