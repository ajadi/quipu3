package store

import (
	"context"
	"encoding/json"

	"github.com/ajadi/quipu3/internal/domain"
	"github.com/ajadi/quipu3/internal/scopepolicy"
)

// Pass serialized copies, never aliases to the candidate about to be persisted.
// This check precedes SQL mutations, including scope registration and triggers.
func admitAuthorization(ctx context.Context, admission scopepolicy.Admission, candidate any) error {
	if admission == nil {
		return domain.Fail("policy_rejected", "complete candidate admission is required")
	}
	payload, err := json.Marshal(candidate)
	if err != nil || len(payload) > domain.MaxContentBytes {
		return domain.Invalid("candidate exceeds bounded policy envelope")
	}
	if err = admission(ctx, payload); err != nil {
		return err
	}
	return ctx.Err()
}

// A membership row and its trigger-generated immutable audit share these fields.
// SQLite assigns only the audit's surrogate event_id; it carries no authority.
type membershipCandidate struct {
	ObjectID      string `json:"object_id"`
	Scope         string `json:"scope"`
	Active        bool   `json:"active"`
	Revision      int64  `json:"revision"`
	Actor         string `json:"actor"`
	Reason        string `json:"reason"`
	PolicyVersion string `json:"policy_version"`
	ChangedAt     int64  `json:"changed_at"`
	Action        string `json:"audit_action"`
}
