package domain

import "time"

// Solo owner wiring of temporal assertions (SOLO-03, temporal-assertions.md):
// correct kind temporal calls ReviseTemporal and explain of a temporal target
// with as_of calls DeliverTemporal. Both bind the exact Core decisions; the
// read requires both a valid and a recorded time.
const (
	SoloKindTemporal   = "temporal"
	SoloTargetTemporal = "temporal"
)

// SoloTemporalRevision is TemporalRevision without its command identity, which
// the envelope supplies (it becomes the new segment's ID).
type SoloTemporalRevision struct {
	TimelineID       string            `json:"timeline_id"`
	ExpectedRevision int               `json:"expected_revision"`
	Kind             string            `json:"kind"`
	Arrival          string            `json:"arrival"`
	TargetSegmentID  string            `json:"target_segment_id,omitempty"`
	Source           TemporalReference `json:"source"`
	ValidFrom        *time.Time        `json:"valid_from,omitempty"`
	ValidUntil       *time.Time        `json:"valid_until,omitempty"`
	ReviewDue        *time.Time        `json:"review_due,omitempty"`
}

// Revision binds the envelope command identity.
func (r SoloTemporalRevision) Revision(commandID string) TemporalRevision {
	return TemporalRevision{TimelineID: r.TimelineID, ExpectedRevision: r.ExpectedRevision, CommandID: commandID, Kind: r.Kind, Arrival: r.Arrival,
		TargetSegmentID: r.TargetSegmentID, Source: r.Source, ValidFrom: r.ValidFrom, ValidUntil: r.ValidUntil, ReviewDue: r.ReviewDue}
}

// SoloTemporalAsOf is the bitemporal point of an explain of a temporal
// target: the time the answer is about and the recorded-time cutoff.
type SoloTemporalAsOf struct {
	ValidAt    time.Time `json:"valid_at"`
	RecordedAt time.Time `json:"recorded_at"`
}

// SoloTemporalReceipt is the receipt of correct kind temporal.
type SoloTemporalReceipt struct {
	CommandID  string          `json:"command_id"`
	Kind       string          `json:"kind"`
	State      string          `json:"state"`
	Enrollment string          `json:"enrollment"`
	Temporal   TemporalReceipt `json:"temporal"`
}
