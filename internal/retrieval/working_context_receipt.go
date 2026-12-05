package retrieval

import "time"

// WorkingContextReceipt acknowledges a durable recipe, not generated content.
// The revision token is a freshness binding, never an authorization grant.
type WorkingContextReceipt struct {
	ContextID string `json:"context_id"`
	WorkingContextRevision
	RecordedAt time.Time `json:"recorded_at"`
}
