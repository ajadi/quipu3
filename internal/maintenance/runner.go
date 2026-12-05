package maintenance

import (
	"context"
	"encoding/json"
	"sync/atomic"
	"time"

	"github.com/ajadi/quipu3/internal/domain"
	"github.com/ajadi/quipu3/internal/scopepolicy"
)

type Repository interface {
	ClaimMaintenance(context.Context, *Registry, scopepolicy.Admission, time.Time) (Work, bool, error)
	FinishMaintenance(context.Context, Work, json.RawMessage, error, *Registry, scopepolicy.Admission, time.Time) error
}

type Runner struct {
	repo      Repository
	registry  *Registry
	admission scopepolicy.Admission
	clock     func() time.Time
}

var processSlot atomic.Bool

func NewRunner(repo Repository, registry *Registry, admission scopepolicy.Admission, clock func() time.Time) *Runner {
	return &Runner{repo: repo, registry: registry, admission: admission, clock: clock}
}

// RunOne claims one queued job and runs it outside SQL. Only one handler can
// execute across runners in this process. Another process is fenced by the
// single running row and the lease token in the durable repository.
func (r *Runner) RunOne(ctx context.Context) (bool, error) {
	if r == nil || r.repo == nil || r.registry == nil || r.admission == nil || r.clock == nil {
		return false, domain.Invalid("complete maintenance runner is required")
	}
	if !processSlot.CompareAndSwap(false, true) {
		return false, domain.Fail("busy", "maintenance handler slot is occupied")
	}
	releaseDirect := true
	defer func() {
		if releaseDirect {
			processSlot.Store(false)
		}
	}()
	work, ok, err := r.repo.ClaimMaintenance(ctx, r.registry, r.admission, r.clock())
	if err != nil || !ok {
		return false, err
	}
	capability, live := r.registry.Live(work.Handler, work.HandlerVersion, work.Scopes, r.clock())
	if !live {
		return true, r.repo.FinishMaintenance(ctx, work, nil, domain.Fail("unavailable", "maintenance capability was revoked"), r.registry, r.admission, r.clock())
	}
	runCtx, cancel := context.WithTimeout(ctx, RunDuration)
	type outcome struct {
		output json.RawMessage
		err    error
	}
	completed := make(chan outcome, 1)
	finishReturned := make(chan struct{})
	released := make(chan struct{})
	go func() {
		defer close(released)
		output, runErr := capability.Handler.Run(runCtx, work.Input)
		completed <- outcome{output, runErr}
		// A handler that ignores cancellation keeps the process slot. Its late
		// output cannot be persisted after the caller has finished the lease.
		<-finishReturned
		processSlot.Store(false)
	}()
	// Ownership of the slot has passed to the handler goroutine. A deadline
	// bounds RunOne's wait; the slot remains occupied until that goroutine exits.
	releaseDirect = false
	var result outcome
	finished := false
	select {
	case result = <-completed:
		finished = true
	case <-runCtx.Done():
		result.err = runCtx.Err()
	}
	// If completion and the deadline become ready together, select may choose
	// the completed branch. The deadline wins and late output is discarded.
	if deadlineErr := runCtx.Err(); deadlineErr != nil {
		result = outcome{err: deadlineErr}
	}
	cancel()
	// Completion gets its own bounded context: a caller cancellation or run
	// deadline must still persist a retry or terminal state before lease expiry.
	finishCtx, finishCancel := context.WithTimeout(context.WithoutCancel(ctx), RunDuration)
	finishErr := r.repo.FinishMaintenance(finishCtx, work, result.output, result.err, r.registry, r.admission, r.clock())
	finishCancel()
	close(finishReturned)
	if finished {
		<-released
	}
	return true, finishErr
}
