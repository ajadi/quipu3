package domain

import (
	"slices"
	"time"
)

const MaxTemporalSegments = 64
const MaxTemporalRevisions = 1024

// TemporalReference binds an immutable Assertion version. Its Evidence and
// authority are loaded by the store, never asserted by the caller.
type TemporalReference struct {
	AssertionID string `json:"assertion_id"`
	Version     int    `json:"version"`
}

type TemporalRevision struct {
	TimelineID       string            `json:"timeline_id"`
	ExpectedRevision int               `json:"expected_revision"`
	CommandID        string            `json:"command_id"`
	Kind             string            `json:"kind"`    // initial, correction, world_change, addition
	Arrival          string            `json:"arrival"` // unspecified or late; independent of kind
	TargetSegmentID  string            `json:"target_segment_id,omitempty"`
	Source           TemporalReference `json:"source"`
	ValidFrom        *time.Time        `json:"valid_from,omitempty"`
	ValidUntil       *time.Time        `json:"valid_until,omitempty"`
	ReviewDue        *time.Time        `json:"review_due,omitempty"`
}

type TemporalSegment struct {
	ID         string            `json:"segment_id"`
	Source     TemporalReference `json:"source"`
	ValidFrom  *time.Time        `json:"valid_from,omitempty"`
	ValidUntil *time.Time        `json:"valid_until,omitempty"`
	ReviewDue  *time.Time        `json:"review_due,omitempty"`
}

type TemporalReceipt struct {
	TimelineID string    `json:"timeline_id"`
	Revision   int       `json:"revision"`
	RecordedAt time.Time `json:"recorded_at"`
}

type TemporalQuery struct {
	TimelineID string    `json:"timeline_id"`
	ValidAt    time.Time `json:"valid_at"`
	RecordedAt time.Time `json:"recorded_at"`
}

type TemporalView struct {
	TimelineID     string           `json:"timeline_id"`
	Revision       int              `json:"revision"`
	RecordedAt     *time.Time       `json:"recorded_at,omitempty"`
	ValidAt        time.Time        `json:"valid_at"`
	RecordedCutoff time.Time        `json:"recorded_cutoff"`
	Kind           string           `json:"change_kind"`
	Arrival        string           `json:"arrival"`
	Applicability  string           `json:"applicability"` // applicable, unknown or outside_interval
	Freshness      string           `json:"freshness"`     // unknown, current or stale; never truth
	BasisState     string           `json:"basis_state"`   // current, revised or unavailable
	Segment        *TemporalSegment `json:"segment,omitempty"`
	EvidenceID     string           `json:"evidence_id,omitempty"`
	ObservedAt     *time.Time       `json:"observed_at,omitempty"`
	Status         string           `json:"assertion_status,omitempty"`
	Interpretation string           `json:"interpretation,omitempty"`
}

type TemporalReviewRequest struct {
	TimelineID string   `json:"timeline_id"`
	Revision   int      `json:"revision"`
	SegmentID  string   `json:"segment_id"`
	Handler    string   `json:"handler"`
	Version    int      `json:"handler_version"`
	Scopes     []string `json:"scopes"`
}

type TemporalReviewReceipt struct {
	JobID string `json:"job_id"`
	State string `json:"state"` // scheduled; this is not a verification outcome
}

type TemporalStats struct {
	Timelines            int   `json:"timelines"`
	Segments             int   `json:"segments"`
	Stale                int   `json:"stale"`
	Overdue              int   `json:"overdue"`
	PendingReviews       int   `json:"pending_reviews"`
	ActiveReviewJobs     int   `json:"active_review_jobs"`
	OldestPendingSeconds int64 `json:"oldest_pending_seconds"`
	OldestQueueSeconds   int64 `json:"oldest_queue_seconds"`
}

func normalizeTemporalTime(value *time.Time) (*time.Time, error) {
	if value == nil {
		return nil, nil
	}
	t := value.UTC().Truncate(time.Microsecond)
	if t.Year() < 1 || t.Year() > 9999 {
		return nil, Invalid("temporal time is outside supported UTC range")
	}
	return &t, nil
}

func NormalizeTemporalQuery(q TemporalQuery) (TemporalQuery, error) {
	if ValidateID(q.TimelineID) != nil || q.ValidAt.IsZero() || q.RecordedAt.IsZero() {
		return q, Invalid("timeline, valid and recorded cutoffs are required")
	}
	valid, err := normalizeTemporalTime(&q.ValidAt)
	if err != nil {
		return q, err
	}
	recorded, err := normalizeTemporalTime(&q.RecordedAt)
	if err != nil {
		return q, err
	}
	q.ValidAt, q.RecordedAt = *valid, *recorded
	return q, nil
}

func NormalizeTemporalRevision(r TemporalRevision) (TemporalRevision, error) {
	if ValidateID(r.TimelineID) != nil || ValidateID(r.CommandID) != nil || ValidateID(r.Source.AssertionID) != nil ||
		r.Source.Version < 1 || r.Source.Version > MaxTemporalRevisions || r.ExpectedRevision < 0 || r.ExpectedRevision >= MaxTemporalRevisions ||
		!slices.Contains([]string{"initial", "correction", "world_change", "addition"}, r.Kind) ||
		!slices.Contains([]string{"unspecified", "late"}, r.Arrival) {
		return r, Invalid("invalid temporal revision")
	}
	if (r.Kind == "initial") != (r.ExpectedRevision == 0) || r.Kind == "initial" && r.Source.AssertionID != r.TimelineID {
		return r, Invalid("initial temporal revision must bind its root Assertion")
	}
	targeted := r.Kind == "correction" || r.Kind == "world_change"
	if targeted && ValidateID(r.TargetSegmentID) != nil || !targeted && r.TargetSegmentID != "" {
		return r, Invalid("temporal change requires an exact segment target")
	}
	for _, value := range []**time.Time{&r.ValidFrom, &r.ValidUntil, &r.ReviewDue} {
		var err error
		*value, err = normalizeTemporalTime(*value)
		if err != nil {
			return r, err
		}
	}
	if r.ValidFrom != nil && r.ValidUntil != nil && !r.ValidFrom.Before(*r.ValidUntil) {
		return r, Invalid("valid_from must precede valid_until")
	}
	if r.Kind == "world_change" && r.ValidFrom == nil || r.Kind == "addition" && (r.ValidFrom == nil || r.ValidUntil == nil || r.Arrival != "late") {
		return r, Invalid("world change requires a boundary; late addition requires a bounded interval")
	}
	return r, nil
}

// ContainsTemporal treats two missing bounds as unknown, not eternal validity.
func ContainsTemporal(s TemporalSegment, at time.Time) bool {
	return (s.ValidFrom != nil || s.ValidUntil != nil) &&
		(s.ValidFrom == nil || !at.Before(*s.ValidFrom)) && (s.ValidUntil == nil || at.Before(*s.ValidUntil))
}

func ApplyTemporalRevision(prior []TemporalSegment, r TemporalRevision) ([]TemporalSegment, error) {
	r, err := NormalizeTemporalRevision(r)
	if err != nil {
		return nil, err
	}
	if len(prior) > MaxTemporalSegments || r.Kind == "initial" && len(prior) != 0 || r.Kind != "initial" && len(prior) == 0 {
		return nil, Invalid("invalid temporal frame")
	}
	segments := slices.Clone(prior)
	next := TemporalSegment{ID: r.CommandID, Source: r.Source, ValidFrom: r.ValidFrom, ValidUntil: r.ValidUntil, ReviewDue: r.ReviewDue}
	if r.Kind == "correction" || r.Kind == "world_change" {
		index := slices.IndexFunc(segments, func(s TemporalSegment) bool { return s.ID == r.TargetSegmentID })
		if index < 0 {
			return nil, Fail("conflict", "temporal segment changed")
		}
		old := segments[index]
		if r.Kind == "correction" {
			if (old.ValidFrom != nil || old.ValidUntil != nil) && (!sameTemporalTime(old.ValidFrom, r.ValidFrom) || !sameTemporalTime(old.ValidUntil, r.ValidUntil)) {
				return nil, Invalid("correction must retain its known target interval")
			}
			segments[index] = next
		} else {
			if !ContainsTemporal(old, *r.ValidFrom) || old.ValidFrom != nil && !old.ValidFrom.Before(*r.ValidFrom) ||
				(old.ValidUntil == nil) != (r.ValidUntil == nil) || old.ValidUntil != nil && !old.ValidUntil.Equal(*r.ValidUntil) {
				return nil, Invalid("world change must split the target interval and retain its end")
			}
			segments[index].ValidUntil = r.ValidFrom
			segments = append(segments, next)
		}
	} else {
		if r.Kind == "addition" && slices.ContainsFunc(segments, func(s TemporalSegment) bool { return s.ValidFrom == nil && s.ValidUntil == nil }) {
			return nil, Fail("conflict", "unknown interval must be resolved before addition")
		}
		segments = append(segments, next)
	}
	if len(segments) > MaxTemporalSegments {
		return nil, Fail("quota_exceeded", "temporal segment quota reached")
	}
	unknown := 0
	for i, s := range segments {
		if s.ValidFrom == nil && s.ValidUntil == nil {
			unknown++
			continue
		}
		for _, other := range segments[:i] {
			if other.ValidFrom == nil && other.ValidUntil == nil {
				continue
			}
			if (s.ValidUntil == nil || other.ValidFrom == nil || other.ValidFrom.Before(*s.ValidUntil)) &&
				(other.ValidUntil == nil || s.ValidFrom == nil || s.ValidFrom.Before(*other.ValidUntil)) {
				return nil, Fail("conflict", "temporal intervals overlap")
			}
		}
	}
	if unknown > 1 {
		return nil, Fail("conflict", "multiple unknown temporal intervals")
	}
	return segments, nil
}

func sameTemporalTime(a, b *time.Time) bool {
	return a == nil && b == nil || a != nil && b != nil && a.Equal(*b)
}
