package lifecycle

import "errors"

type FaultPoint string

const (
	BeforeEvent      FaultPoint = "before_event"
	AfterEvent       FaultPoint = "after_event"
	BeforeCheckpoint FaultPoint = "before_checkpoint"
	AfterCheckpoint  FaultPoint = "after_checkpoint"
)

var ErrInjectedCrash = errors.New("injected lifecycle interruption")

// FaultHook may stop a replay at a named deterministic boundary. It receives no
// fixture values, so fault diagnostics cannot accidentally carry fixture content.
type FaultHook func(point FaultPoint) error

// CrashAt builds a controlled interruption hook for a single lifecycle boundary.
func CrashAt(want FaultPoint) FaultHook {
	return func(point FaultPoint) error {
		if point != want {
			return nil
		}
		return ErrInjectedCrash
	}
}
