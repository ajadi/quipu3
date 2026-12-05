package domain

import "time"

const SourceLifecyclePolicy = "permitted-source-payload-v1"

const SourceRetentionPolicy = "source-retention-v2"

// SourceLifecycle is a bounded, explicit owner command, not a retention scheduler.
type SourceLifecycle struct {
	Version          int    `json:"version"`
	AssertionID      string `json:"assertion_id"`
	AssertionVersion int    `json:"assertion_version"`
	CommandID        string `json:"command_id"`
	Operation        string `json:"operation"`
	Reason           string `json:"reason"`
}

type SourceLifecycleReceipt struct {
	Version            int       `json:"version"`
	ReceiptID          string    `json:"receipt_id"`
	AssertionID        string    `json:"assertion_id"`
	AssertionVersion   int       `json:"assertion_version"`
	EvidenceID         string    `json:"evidence_id"`
	Operation          string    `json:"operation"`
	Reason             string    `json:"reason"`
	PolicyID           string    `json:"policy_id"`
	PolicyVersion      int       `json:"policy_version"`
	IntegrityReference string    `json:"integrity_reference"`
	RecordedAt         time.Time `json:"recorded_at"`
	StateHorizon       int64     `json:"state_horizon,omitempty"`
}

func NormalizeSourceLifecycle(r SourceLifecycle) (SourceLifecycle, error) {
	if (r.Version != 1 && r.Version != 2) || ValidateID(r.AssertionID) != nil || ValidateID(r.CommandID) != nil || r.AssertionVersion < 1 || r.AssertionVersion > 1024 {
		return r, Invalid("source lifecycle requires exact source revision and command identity")
	}
	valid := r.Version == 1 && (r.Operation == "retain_receipt" && (r.Reason == "expired" || r.Reason == "archived") || r.Operation == "retract" && r.Reason == "source_retracted")
	if r.Version == 2 {
		valid = r.Operation == "age" && r.Reason == "retrieval_aging" || r.Operation == "archive" && r.Reason == "routine_archive" || r.Operation == "expire" && r.Reason == "retention_expired" || r.Operation == "delete" && r.Reason == "payload_deleted"
	}
	if !valid {
		return r, Invalid("unsupported source lifecycle operation or reason")
	}
	return r, nil
}
