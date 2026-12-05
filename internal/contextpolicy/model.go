// Package contextpolicy defines the pre-consumption source boundary. It does not
// assemble a budgeted Context Packet or decide how a client should perform work.
package contextpolicy

import (
	"github.com/ajadi/quipu3/internal/domain"
	"github.com/ajadi/quipu3/internal/intake"
	"github.com/ajadi/quipu3/internal/scopepolicy"
	"time"
)

const Version = "context-preparation-v1"

type Request struct {
	Selector *scopepolicy.Selector `json:"selector"`
	Purpose  string                `json:"purpose"`
	Query    scopepolicy.Query     `json:"query"`
}

type Preparation struct {
	Version       string               `json:"version"`
	Purpose       string               `json:"purpose"`
	Selector      scopepolicy.Selector `json:"selector"`
	AsOf          time.Time            `json:"as_of"`
	StateSequence int64                `json:"state_sequence"`
	Memory        scopepolicy.Result   `json:"memory"`
	States        []intake.StateView   `json:"states"`
	// Assembly explicitly prevents a source result from impersonating sufficiency.
	Assembly string `json:"assembly"`
}

// Validate rejects alternate read operations. Authorization remains the Core's
// responsibility; these input checks never establish visibility.
func (r Request) Validate() error {
	if r.Selector == nil || !scopepolicy.Text(r.Selector.CurrentProject) || !scopepolicy.Text(r.Selector.Consumer) {
		return domain.Invalid("explicit project and consumer are required")
	}
	switch r.Purpose {
	case "request", "event":
	case "task":
		if !scopepolicy.Text(r.Selector.TaskID) {
			return domain.Invalid("task purpose requires a task identifier")
		}
	default:
		return domain.Invalid("purpose must be request, task or event")
	}
	if r.Query.Graph != nil || r.Query.Expansion != nil || len(r.Query.IDs) != 0 {
		return domain.Invalid("context preparation requires a search query")
	}
	return nil
}
