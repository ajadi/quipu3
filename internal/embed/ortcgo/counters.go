package ortcgo

/*
#include "bridge.h"
*/
import "C"

import "sync/atomic"

// Native handles are counted rather than finalized. Finalizers would hide a
// leak and randomize release order; a counter makes a leak a deterministic
// test failure, which is the only reason these exist.
//
// Status handles are counted in bridge.c instead of here: creation happens on
// the C side, and counting it in Go next to the release would make the
// invariant unfalsifiable.
//
// The process-wide OrtEnv is deliberately absent: it is created once and never
// released, so counting it would only invite a test to assert the wrong thing.
var (
	sessionsCreated    atomic.Uint64
	sessionsReleased   atomic.Uint64
	valuesCreated      atomic.Uint64
	valuesReleased     atomic.Uint64
	namesCreated       atomic.Uint64
	namesReleased      atomic.Uint64
	namesFreeFailed    atomic.Uint64
	runOptionsCreated  atomic.Uint64
	runOptionsReleased atomic.Uint64
)

// Counters is a snapshot of native handle accounting. Not atomic as a whole:
// read it when no Run or Open is in flight.
type Counters struct {
	SessionsCreated  uint64
	SessionsReleased uint64
	ValuesCreated    uint64
	ValuesReleased   uint64
	StatusesCreated  uint64
	StatusesReleased uint64
	// NamesCreated and NamesReleased count the I/O name buffers ORT's own
	// allocator hands out during introspection. They are separate from the
	// status counters because they are freed through a different allocator,
	// and a regression that freed them with the process heap would otherwise
	// move no counter at all.
	NamesCreated  uint64
	NamesReleased uint64
	// NamesFreeFailed counts the frees ORT's allocator refused. The release
	// counter is incremented either way, so one failed AllocatorFree does not
	// read as a leak of a buffer that may well be gone; this counter is what
	// keeps the failure itself from being invisible, and Balanced requires it
	// to be zero.
	NamesFreeFailed    uint64
	RunOptionsCreated  uint64
	RunOptionsReleased uint64
}

// ReadCounters reports how many native handles this process has created and
// released since start.
func ReadCounters() Counters {
	return Counters{
		SessionsCreated:    sessionsCreated.Load(),
		SessionsReleased:   sessionsReleased.Load(),
		ValuesCreated:      valuesCreated.Load(),
		ValuesReleased:     valuesReleased.Load(),
		StatusesCreated:    uint64(C.q_statuses_created()),
		StatusesReleased:   uint64(C.q_statuses_released()),
		NamesCreated:       namesCreated.Load(),
		NamesReleased:      namesReleased.Load(),
		NamesFreeFailed:    namesFreeFailed.Load(),
		RunOptionsCreated:  runOptionsCreated.Load(),
		RunOptionsReleased: runOptionsReleased.Load(),
	}
}

// Balanced reports whether every handle created has been released, and that no
// release was refused. Open sessions make it false, which is the point.
func (c Counters) Balanced() bool {
	return c.NamesFreeFailed == 0 &&
		c.SessionsCreated == c.SessionsReleased &&
		c.ValuesCreated == c.ValuesReleased &&
		c.StatusesCreated == c.StatusesReleased &&
		c.NamesCreated == c.NamesReleased &&
		c.RunOptionsCreated == c.RunOptionsReleased
}
