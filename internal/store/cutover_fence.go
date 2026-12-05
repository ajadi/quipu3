package store

import (
	"context"
	"errors"
	"time"
)

// Private platform primitive only. It neither imports data nor authorizes a
// target/configuration switch. The caller must own a durable, admitted cutover
// journal outside every source parent before invoking it.
// The successful profile is Linux amd64, euid 0/CAP_LINUX_IMMUTABLE, local ext4,
// and a dedicated root-owned parent containing only DB/WAL/SHM, without any
// non-owner write permissions (including the effective POSIX ACL mask). Every
// ancestor above that parent must also be root-owned and protected against
// non-owner writes; root-owned sticky ancestors are supported. Symlink
// components, hardlink aliases and file mount crossings are refused. An unsafe
// layout is an error, never an instruction to chmod or relocate a real source.
// UID-0/CAP_DAC_OVERRIDE namespace mutators must be trusted or separately
// quiesced: directory modes cannot exclude them during the check-to-set window.
// Administrative flag removal, mount replacement and raw block writes are
// likewise outside this filesystem primitive's old-client protection boundary.
const (
	cutoverFenceFormat     = 1
	cutoverFenceMaxSources = 16
	cutoverFenceTimeout    = 5 * time.Second
)

var (
	errCutoverFenceUnsupported = errors.New("cutover fence platform or capability is unsupported")
	errCutoverFenceUnsafe      = errors.New("cutover fence requires dedicated protected root-owned parents and ancestors, and valid durable receipts")
	errCutoverFenceBusy        = errors.New("cutover fence requires quiescent sources")
	errCutoverFenceJournal     = errors.New("cutover fence durable journal operation failed")
)

type cutoverFenceSource struct {
	Path  string
	Files [3]cutoverFile // exact inventory DB/WAL/SHM receipts
}

type cutoverFenceNode struct {
	Path          string
	Present       bool
	Device, Inode uint64
	OriginalFlags int
	File          cutoverFile // empty for the dedicated directory
}

type cutoverFenceSourceReceipt struct {
	Parent cutoverFenceNode
	Files  [3]cutoverFenceNode
	// These intent/progress bits are part of the durable journal, not hints
	// reconstructed from paths or bytes after a restart. Index 0 is the parent.
	FreezeIntent   [4]bool
	RollbackIntent [4]bool
	RollbackDone   [4]bool
}

// Preserve this manifest from the prepared event even when fencing returns an
// error. A failed call can leave a durable partial fence. Closing descriptors,
// cancellation and process exit deliberately DO NOT restore source authority.
type cutoverFenceReceipt struct {
	Format           int
	Sources          []cutoverFenceSourceReceipt
	Complete         bool
	RollbackStarted  bool
	RollbackComplete bool
}

type cutoverFenceEvent struct {
	Kind    string // prepared, set_intent, fenced, rollback_started, rollback_intent, rollback_done, rolled_back
	Receipt cutoverFenceReceipt
	Source  int
	Object  int // 0 = parent, 1..3 = DB/WAL/SHM
	Flags   int // intended flags for this object
}

// The trusted callback must honor ctx, apply its journal's WritePolicy and
// durably persist the event before returning nil. It must not touch source
// directories, invoke this primitive recursively or publish target authority.
// Recovery MUST reload the latest durable event receipt, including progress;
// retaining only the original prepared/fenced receipt is not a recovery journal.
// An arbitrary callback or blocked kernel I/O cannot be forcibly time bounded.
type cutoverFenceJournal func(context.Context, cutoverFenceEvent) error

// A separate mandatory authorization gate must consult the durable cutover
// journal and reject rollback after ANY target admission. It is not an operator
// checkbox. This private primitive cannot independently infer target activity.
// It must verify the supplied manifest/progress against that journal and bar all
// subsequent target admission once rollback begins. Every retry reauthorizes.
type cutoverFenceRollbackAuthorization func(context.Context, cutoverFenceReceipt) error

func cloneCutoverFenceReceipt(r cutoverFenceReceipt) cutoverFenceReceipt {
	r.Sources = append([]cutoverFenceSourceReceipt(nil), r.Sources...)
	return r
}

func recordCutoverFence(ctx context.Context, journal cutoverFenceJournal, event cutoverFenceEvent) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if journal == nil {
		return errCutoverFenceJournal
	}
	event.Receipt = cloneCutoverFenceReceipt(event.Receipt)
	if journal(ctx, event) != nil {
		return errCutoverFenceJournal
	}
	return ctx.Err()
}
