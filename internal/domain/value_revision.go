package domain

import (
	"math"
	"strings"
	"time"
)

// ValueRevision replaces nullable value and valid-time assertions on one atom.
// Nil Importance alone means preserve the existing hint and its origin.
type ValueRevision struct {
	ObjectID         string      `json:"object_id"`
	ExpectedRevision int64       `json:"expected_revision"`
	Importance       *float64    `json:"importance,omitempty"`
	Confidence       *float64    `json:"confidence,omitempty"`
	Value            ValueInputs `json:"value"`
	ValidFrom        *time.Time  `json:"valid_from,omitempty"`
	ValidUntil       *time.Time  `json:"valid_until,omitempty"`
	Evidence         string      `json:"evidence"`
}

func NormalizeValueRevision(r ValueRevision) (ValueRevision, error) {
	if ValidateID(r.ObjectID) != nil || r.ExpectedRevision < 1 || r.ExpectedRevision == math.MaxInt64 {
		return r, Invalid("value revision requires an object and expected revision")
	}
	if !validText(r.Evidence, 2048) || strings.TrimSpace(r.Evidence) == "" {
		return r, Invalid("value revision requires bounded evidence")
	}
	if err := r.Value.Validate(); err != nil {
		return r, err
	}
	for name, value := range map[string]*float64{"importance": r.Importance, "confidence": r.Confidence} {
		if value != nil && (math.IsNaN(*value) || math.IsInf(*value, 0) || *value < 0 || *value > 1) {
			return r, Invalid(name + " must be finite and between 0 and 1")
		}
	}
	for _, value := range []**time.Time{&r.Value.FreshnessObservedAt, &r.ValidFrom, &r.ValidUntil} {
		if *value == nil {
			continue
		}
		t := (*value).UTC().Truncate(time.Microsecond)
		if t.Year() < 1 || t.Year() > 9999 {
			return r, Invalid("validity or observation time is outside supported UTC range")
		}
		*value = &t
	}
	if r.ValidFrom != nil && r.ValidUntil != nil && !r.ValidFrom.Before(*r.ValidUntil) {
		return r, Invalid("valid_from must be before valid_until")
	}
	return r, nil
}
