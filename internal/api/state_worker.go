package api

import (
	"context"
	"errors"
	"time"

	"github.com/ajadi/quipu3/internal/domain"
	"github.com/ajadi/quipu3/internal/intake"
)

// StateProcessor is the owner-authenticated State step a packaged server
// drains in the background; AuthorizedService implements it.
type StateProcessor interface {
	ProcessNextState(context.Context) (intake.StateStep, error)
}

// RunStateWorker drains admitted intake into State until ctx ends (TASK-144).
// Without it an admitted tail is never processed and a State compensation
// stays busy (solo-operations-v1, State transition). It is adaptive rather
// than tuned to one machine: it steps back to back while there is work; once
// the head has caught up, or a step is refused as retryable, it waits,
// starting from the measured cost of the last step and doubling up to
// maxIdle. A signal on wake, for example after an admission, ends the wait at
// once; a closed wake channel is ignored from then on. Retryable refusals
// (busy, backpressure, conflict: admission or lease contention) are reported
// to onRetry, which may be nil, so a refusal that never clears stays visible.
// A non-retryable refusal (no owner authority, State unavailable) stops the
// worker with that error; cancellation returns nil.
func RunStateWorker(ctx context.Context, p StateProcessor, wake <-chan struct{}, maxIdle time.Duration, onRetry func(error)) error {
	if p == nil || maxIdle <= 0 {
		return domain.Invalid("a State processor and a positive idle bound are required")
	}
	var idle time.Duration
	for {
		if ctx.Err() != nil {
			return nil
		}
		began := time.Now()
		step, err := p.ProcessNextState(ctx)
		cost := time.Since(began)
		switch {
		case ctx.Err() != nil:
			return nil
		case err != nil && !stateWorkerRetryable(err):
			return err
		case err == nil && step != (intake.StateStep{}):
			idle = 0
			continue
		case err != nil && onRetry != nil:
			onRetry(err)
		}
		idle = stateWorkerIdle(idle, cost, maxIdle)
		timer := time.NewTimer(idle)
		select {
		case <-ctx.Done():
			timer.Stop()
			return nil
		case _, open := <-wake:
			timer.Stop()
			if !open {
				wake = nil
				continue
			}
			idle = 0
		case <-timer.C:
		}
	}
}

// stateWorkerIdle doubles the previous wait, starting from the cost of the
// step that found nothing to do, and never exceeds maxIdle.
func stateWorkerIdle(previous, cost, maxIdle time.Duration) time.Duration {
	next := previous * 2
	if next < cost {
		next = cost
	}
	if next <= 0 {
		next = time.Millisecond
	}
	return min(next, maxIdle)
}

func stateWorkerRetryable(err error) bool {
	var e *domain.Error
	if !errors.As(err, &e) {
		return false
	}
	switch e.Code {
	case "busy", "backpressure", "conflict":
		return true
	}
	return false
}
