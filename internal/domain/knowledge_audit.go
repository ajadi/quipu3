package domain

import "time"

const KnowledgeAuditVersion = "knowledge-audit/v1"

const MaxKnowledgeAuditPage = 32
const MaxKnowledgeAuditPrune = 64

// Routing accepts opaque UUIDs, not free-form agent names, reasons or content.
type KnowledgeAuditRequest struct {
	Version     string     `json:"version"`
	Operation   string     `json:"operation"`
	Project     string     `json:"project,omitempty"`
	KnowledgeID string     `json:"knowledge_id,omitempty"`
	RunID       string     `json:"run_id,omitempty"`
	DeliveryID  string     `json:"delivery_id,omitempty"`
	Revision    int        `json:"revision,omitempty"`
	ActionID    string     `json:"action_id,omitempty"`
	Use         string     `json:"use,omitempty"`
	Outcome     string     `json:"outcome,omitempty"`
	After       int64      `json:"after,omitempty"`
	Limit       int        `json:"limit,omitempty"`
	CommandID   string     `json:"command_id,omitempty"`
	Before      *time.Time `json:"before,omitempty"`
}

func (r KnowledgeAuditRequest) Validate() error {
	invalid := Invalid("invalid Knowledge audit request")
	if r.Version != KnowledgeAuditVersion || r.After < 0 || r.Limit < 0 {
		return invalid
	}
	if r.Operation == "prune" {
		if r.KnowledgeID != "" || r.RunID != "" || r.DeliveryID != "" || r.ActionID != "" || r.Use != "" || r.Outcome != "" || r.Revision != 0 || r.After != 0 ||
			r.Limit > MaxKnowledgeAuditPrune || ValidateID(r.CommandID) != nil || r.Before == nil || r.Before.UnixMicro() <= 0 || r.Before.Nanosecond()%1000 != 0 {
			return invalid
		}
		return nil
	}
	if ValidateID(r.KnowledgeID) != nil || r.Limit > MaxKnowledgeAuditPage || r.CommandID != "" || r.Before != nil {
		return invalid
	}
	switch r.Operation {
	case "retrieve":
		if ValidateID(r.RunID) != nil || r.DeliveryID != "" || r.ActionID != "" || r.Use != "" || r.Outcome != "" || r.Revision != 0 || r.After != 0 || r.Limit != 0 {
			return invalid
		}
	case "report":
		if ValidateID(r.RunID) != nil || ValidateID(r.DeliveryID) != nil || ValidateID(r.ActionID) != nil || r.Revision < 1 || r.Revision > MaxKnowledgeRevisions || r.After != 0 || r.Limit != 0 ||
			r.Use != "used" && r.Use != "not_used" || r.Outcome != "" && r.Outcome != "success" && r.Outcome != "failure" && r.Outcome != "partial" && r.Outcome != "unknown" {
			return invalid
		}
	case "list":
		if r.RunID != "" || r.DeliveryID != "" || r.ActionID != "" || r.Use != "" || r.Outcome != "" || r.Revision != 0 {
			return invalid
		}
	default:
		return invalid
	}
	return nil
}

type KnowledgeAuditPruned struct {
	Version       string    `json:"version"`
	CommandID     string    `json:"command_id"`
	Before        time.Time `json:"before"`
	RecordedAt    time.Time `json:"recorded_at"`
	DeliveryCount int       `json:"delivery_count"`
	ActionCount   int       `json:"action_count"`
	More          bool      `json:"more"`
}

type KnowledgeAuditDelivery struct {
	DeliveryID  string     `json:"delivery_id"`
	KnowledgeID string     `json:"knowledge_id"`
	Revision    int        `json:"revision"`
	Actor       string     `json:"actor"`
	Mode        string     `json:"mode"`
	RunID       string     `json:"run_id"`
	OfferedAt   time.Time  `json:"offered_at"`
	PublishedAt *time.Time `json:"published_at,omitempty"`
}

type KnowledgeAuditPublication struct {
	Version   string                  `json:"version"`
	Knowledge KnowledgeView           `json:"knowledge"`
	Delivery  *KnowledgeAuditDelivery `json:"delivery,omitempty"`
}

type KnowledgeAuditAction struct {
	ActionID   string    `json:"action_id"`
	Use        string    `json:"use"`
	Outcome    string    `json:"outcome,omitempty"`
	ReportedAt time.Time `json:"reported_at"`
}

type KnowledgeAuditEntry struct {
	KnowledgeAuditDelivery
	Actions        []KnowledgeAuditAction `json:"actions"`
	Attribution    string                 `json:"attribution"`
	BasisStatus    string                 `json:"basis_status"`
	ReviewRequired bool                   `json:"review_required"`
}

type KnowledgeAuditList struct {
	Version         string                `json:"version"`
	CurrentRevision int                   `json:"current_revision"`
	CurrentStatus   string                `json:"current_status"`
	Entries         []KnowledgeAuditEntry `json:"entries"`
	Next            int64                 `json:"next,omitempty"`
}
