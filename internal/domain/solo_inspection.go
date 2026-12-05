package domain

import (
	"encoding/json"
	"time"
)

// SoloInspectionWitness binds an immutable view. It grants no read authority.
type SoloInspectionWitness struct {
	CoreID            string     `json:"core_id"`
	Target            SoloTarget `json:"target"`
	HighWaterRevision int64      `json:"high_water_revision"`
	HighWaterEventID  string     `json:"high_water_event_id"`
}

type SoloHistoryEntry struct {
	EventID  string                   `json:"event_id"`
	Kind     string                   `json:"kind"`
	Image    Atom                     `json:"image"`
	State    *SoloInspectionState     `json:"state,omitempty"`
	Sources  []SoloExactTarget        `json:"sources,omitempty"`
	Edges    []SoloProvenanceEdge     `json:"edges,omitempty"`
	Evidence []SoloInspectionEvidence `json:"evidence,omitempty"`
}

type SoloInspectionState struct {
	Availability   string    `json:"availability"`
	ProjectScope   string    `json:"project_scope"`
	Kind           string    `json:"kind"`
	EntityID       string    `json:"entity_id"`
	Revision       int64     `json:"revision"`
	Status         string    `json:"status,omitempty"`
	Detail         string    `json:"detail,omitempty"`
	SourceSequence int64     `json:"source_sequence"`
	ObservedAt     time.Time `json:"observed_at"`
}

type SoloProvenanceEdge struct {
	From SoloExactTarget `json:"from"`
	To   SoloExactTarget `json:"to"`
	Role string          `json:"role"`
}

type SoloInspectionEvidence struct {
	Target SoloExactTarget `json:"target"`
	State  string          `json:"state"`
}

// Receipt projections contain retained identities and status, never a reason
// payload or a count of contributors the serving caller cannot read.
type SoloInspectionReceipt struct {
	Kind    string          `json:"kind"`
	ID      string          `json:"id"`
	Target  SoloExactTarget `json:"target"`
	State   string          `json:"state"`
	Horizon int64           `json:"horizon,omitempty"`
}

type SoloHistoryPage struct {
	Witness    SoloInspectionWitness `json:"witness"`
	Entries    []SoloHistoryEntry    `json:"entries"`
	Coverage   string                `json:"coverage"`
	NextCursor string                `json:"next_cursor,omitempty"`
}

type SoloFieldDifference struct {
	Field  string          `json:"field"`
	Before json.RawMessage `json:"before"`
	After  json.RawMessage `json:"after"`
}

type SoloDiffPage struct {
	Witness        SoloInspectionWitness    `json:"witness"`
	FromRevision   int64                    `json:"from_revision"`
	ToRevision     int64                    `json:"to_revision"`
	Changes        []SoloFieldDifference    `json:"changes"`
	Coverage       string                   `json:"coverage"`
	BeforeEvidence []SoloInspectionEvidence `json:"before_evidence"`
	AfterEvidence  []SoloInspectionEvidence `json:"after_evidence"`
	NextCursor     string                   `json:"next_cursor,omitempty"`
}

type SoloExplanation struct {
	Witness       SoloInspectionWitness    `json:"witness"`
	Entry         SoloHistoryEntry         `json:"entry"`
	Sources       []SoloExactTarget        `json:"sources"`
	Coverage      string                   `json:"coverage"`
	Edges         []SoloProvenanceEdge     `json:"edges"`
	Evidence      []SoloInspectionEvidence `json:"evidence"`
	Applicability string                   `json:"applicability"`
	Receipts      []SoloInspectionReceipt  `json:"receipts"`
	// The explained record's supplied external reference (solo_artifacts.go).
	ExternalArtifacts *SoloExternalArtifacts `json:"external_artifacts,omitempty"`
}
