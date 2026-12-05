package notesemantic

import (
	"context"
	"errors"
)

const (
	ReasonArtifactMissing = "artifact_missing"
	ReasonArtifactInvalid = "artifact_invalid"
	ReasonRuntimeAccess   = "runtime_access_refused"
	ReasonRuntimeOpen     = "runtime_open_failed"
	ReasonSnapshotStorage = "snapshot_storage_unavailable"

	ModeLexical = "exact_then_lexical"
	ModePartial = "partial_semantic_fill"
	ModeMeaning = "semantic_fill"
)

// StartupFailure is an allowlisted category for the serving boundary.
// An arbitrary opener error must not appear in capabilities or startup logs.
type StartupFailure string

func (e StartupFailure) Error() string { return "semantic model unavailable: " + string(e) }

func startupReason(err error) string {
	var failure StartupFailure
	if errors.As(err, &failure) {
		switch string(failure) {
		case ReasonArtifactMissing, ReasonArtifactInvalid, ReasonRuntimeAccess, ReasonRuntimeOpen, ReasonSnapshotStorage:
			return string(failure)
		}
	}
	return "model_open_failed"
}

// Diagnostics describes the exact/lexical service and its optional meaning fill.
type Diagnostics struct {
	Status       string `json:"status"`
	Mode         string `json:"mode"`
	Degraded     bool   `json:"degraded"`
	Reason       string `json:"reason,omitempty"`
	IndexedNotes int    `json:"-"` // local operator logs only
}

// Diagnostics returns one consistent snapshot of the semantic stage.
func (x *Index) Diagnostics() Diagnostics {
	if x == nil {
		return Diagnostics{Status: StatusUnavailable, Mode: ModeLexical, Degraded: true, Reason: "not_configured"}
	}
	x.mu.Lock()
	defer x.mu.Unlock()
	return x.diagnosticsLocked()
}

func (x *Index) diagnosticsLocked() Diagnostics {
	d := Diagnostics{Status: x.status, IndexedNotes: len(x.vectors), Degraded: true}
	switch {
	case x.status == StatusUnavailable:
		d.Mode, d.Reason = ModeLexical, x.startupFailure
	case x.queryFailed:
		d.Mode, d.Reason = ModeLexical, "query_inference_failed"
	case x.indexReadFailed:
		d.Mode, d.Reason = ModePartial, "index_read_failed"
	case x.status == StatusWarming:
		d.Mode, d.Reason = ModePartial, "index_warming"
		if x.embedder == nil {
			d.Reason = "model_opening"
		}
	case len(x.failed) != 0:
		d.Mode, d.Reason = ModePartial, "document_inference_failed"
	case x.atCapacity:
		d.Mode, d.Reason = ModePartial, "index_capacity"
	default:
		d.Mode, d.Degraded = ModeMeaning, false
	}
	if d.Mode == ModePartial && d.IndexedNotes == 0 {
		d.Mode = ModeLexical
	}
	return d
}

// WaitStartup waits for completion of the first index pass or a startup error.
// The owner can log this outcome without holding up the lexical server.
func (x *Index) WaitStartup(ctx context.Context) (Diagnostics, bool) {
	if x == nil {
		return x.Diagnostics(), true
	}
	for ctx.Err() == nil {
		x.mu.Lock()
		d, changed, failed := x.diagnosticsLocked(), x.changed, x.indexReadFailed
		x.mu.Unlock()
		if d.Status != StatusWarming || failed {
			return d, true
		}
		select {
		case <-ctx.Done():
		case <-changed:
		}
	}
	return Diagnostics{}, false
}
