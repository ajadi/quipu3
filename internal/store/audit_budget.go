package store

import (
	"context"
	"time"
)

// auditBudgetExpired distinguishes the internal scan budget from cancellation
// or a deadline supplied by the caller. A SQL operation can observe an elapsed
// deadline before the context timer publishes Err, so inspect both deadlines.
func auditBudgetExpired(parent, scan context.Context) bool {
	now := time.Now()
	if parent.Err() != nil {
		return false
	}
	if deadline, ok := parent.Deadline(); ok && !now.Before(deadline) {
		return false
	}
	deadline, ok := scan.Deadline()
	return ok && !now.Before(deadline)
}
