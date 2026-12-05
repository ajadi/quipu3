package domain

import (
	"slices"
	"strings"
	"time"
)

const (
	ErasurePolicy          = "explicit-erasure-v1"
	ErasureMaxTargets      = 32
	ErasureMaxObjects      = 4096
	ErasureMaxEdges        = 16384
	ErasureMaxRequestBytes = 8192
)

// ErasureTarget identifies a permanent identity. ExpectedRevision is an admission
// witness; it does not limit the erasure to that revision.
type ErasureTarget struct {
	Kind             string `json:"kind"`
	ID               string `json:"id"`
	ExpectedRevision int64  `json:"expected_revision"`
}

// ErasureRequest is metadata only. Authentication, complete membership authority,
// WritePolicy and dependency discovery belong to the owning store transaction.
// The service requires an explicitly configured independent retention journal.
type ErasureRequest struct {
	Version       int             `json:"version"`
	CommandID     string          `json:"command_id"`
	PolicyID      string          `json:"policy_id"`
	PolicyVersion int             `json:"policy_version"`
	Targets       []ErasureTarget `json:"targets"`
}

type ErasureReceipt struct {
	Version            int             `json:"version"`
	CoreID             string          `json:"core_id"`
	Sequence           int64           `json:"sequence"`
	ReceiptID          string          `json:"receipt_id"`
	CommandID          string          `json:"command_id"`
	PolicyID           string          `json:"policy_id"`
	PolicyVersion      int             `json:"policy_version"`
	PolicyEpoch        int64           `json:"policy_epoch"`
	Targets            []ErasureTarget `json:"targets"`
	ObjectCount        int             `json:"object_count"`
	EdgeCount          int             `json:"edge_count"`
	ClosureFingerprint string          `json:"closure_fingerprint"`
	RecordedAt         time.Time       `json:"recorded_at"`
}

// ErasureRetentionReceipt proves durable retention outside the live database.
// It is not evidence that external copies expired.
type ErasureRetentionReceipt struct {
	CoreID    string `json:"core_id"`
	ReceiptID string `json:"receipt_id"`
	EntryHash string `json:"entry_hash"`
	Sequence  int64  `json:"sequence"`
}

type ErasureAcknowledgement struct {
	Receipt   ErasureReceipt          `json:"receipt"`
	Retention ErasureRetentionReceipt `json:"retention"`
}

// ErasureProgress is receipt-local metadata. PendingWork counts cleanup work
// items, not bytes or unique objects; GCBacklog and OldestTombstone concern only
// this receipt. FreePages and WALBytes observe the shared database's physical
// residue without exposing other receipts or content. Unknown external backup
// expiry keeps Complete false even after local physical cleanup. After guarded
// restore, ReceiptID identifies the local cleanup closure; the independently
// retained original receipt stays immutable.
type ErasureProgress struct {
	ReceiptID           string    `json:"receipt_id"`
	Revision            int64     `json:"revision"`
	SemanticDeleted     bool      `json:"semantic_deleted"`
	Phase               string    `json:"phase"`
	PendingReason       string    `json:"pending_reason"`
	PendingWork         int64     `json:"pending_work"`
	GCBacklog           int64     `json:"gc_backlog"`
	OldestTombstone     time.Time `json:"oldest_tombstone"`
	PayloadRowsDone     int64     `json:"payload_rows_done"`
	PayloadBytesRemoved int64     `json:"payload_bytes_removed"`
	FreePages           *int64    `json:"free_pages"`
	WALBytes            *int64    `json:"wal_bytes"`
	ObservedAt          time.Time `json:"observed_at"`
	BackupHorizon       string    `json:"backup_horizon"`
	Complete            bool      `json:"complete"`
}

func NormalizeErasure(r ErasureRequest) (ErasureRequest, error) {
	if r.Version != 1 || r.PolicyID != ErasurePolicy || r.PolicyVersion != 1 || ValidateID(r.CommandID) != nil || len(r.Targets) == 0 || len(r.Targets) > ErasureMaxTargets {
		return r, Invalid("erasure requires a supported policy, command and bounded targets")
	}
	r.CommandID = strings.ToLower(r.CommandID)
	r.Targets = slices.Clone(r.Targets)
	for i := range r.Targets {
		t := &r.Targets[i]
		if (t.Kind != "source_root" && t.Kind != "atom" && t.Kind != "working_context" && t.Kind != "procedure") || ValidateID(t.ID) != nil || t.ExpectedRevision < 1 || ((t.Kind == "source_root" || t.Kind == "working_context") && t.ExpectedRevision > 1024) || (t.Kind == "procedure" && t.ExpectedRevision > 32) {
			return r, Invalid("erasure requires typed identities and exact admission revisions")
		}
		t.ID = strings.ToLower(t.ID)
	}
	slices.SortFunc(r.Targets, func(a, b ErasureTarget) int {
		if c := strings.Compare(a.Kind, b.Kind); c != 0 {
			return c
		}
		return strings.Compare(a.ID, b.ID)
	})
	for i := 1; i < len(r.Targets); i++ {
		if r.Targets[i-1].Kind == r.Targets[i].Kind && r.Targets[i-1].ID == r.Targets[i].ID {
			return r, Invalid("erasure targets must be unique permanent identities")
		}
	}
	return r, nil
}
