package domain

import (
	"math"
	"strings"
	"time"
)

// ValueInputs are assertions offered at creation, not verified evidence or
// retention instructions. Recurrence requires independent evidence and cannot
// be supplied by a caller creating another copy of the same statement.
type ValueInputs struct {
	Durability          *string    `json:"durability,omitempty"`
	Utility             *float64   `json:"utility,omitempty"`
	FreshnessObservedAt *time.Time `json:"freshness_observed_at,omitempty"`
}

// ValueProfile is versioned independently of the atom's class, confidence,
// validity and lifecycle revision. Nil signals mean unknown, never zero.
type ValueProfile struct {
	Version             int        `json:"version"`
	Revision            int64      `json:"revision"`
	ImportanceOrigin    string     `json:"importance_origin"`
	Durability          *string    `json:"durability,omitempty"`
	Utility             *float64   `json:"utility,omitempty"`
	RecurrenceRoots     *int64     `json:"recurrence_roots,omitempty"`
	FreshnessObservedAt *time.Time `json:"freshness_observed_at,omitempty"`
	Authority           string     `json:"authority"`
	Actor               string     `json:"actor,omitempty"`
	Evidence            string     `json:"evidence,omitempty"`
}

func (v ValueInputs) Validate() error {
	if v.Durability != nil && *v.Durability != "transient" && *v.Durability != "standard" && *v.Durability != "durable" {
		return Invalid("durability must be transient, standard or durable")
	}
	if v.Utility != nil && (math.IsNaN(*v.Utility) || math.IsInf(*v.Utility, 0) || *v.Utility < 0 || *v.Utility > 1) {
		return Invalid("utility must be finite and between 0 and 1")
	}
	if v.FreshnessObservedAt != nil && (v.FreshnessObservedAt.Year() < 1 || v.FreshnessObservedAt.Year() > 9999) {
		return Invalid("freshness observation is outside supported range")
	}
	return nil
}

func (v ValueProfile) Validate() error {
	if v.Version != 1 || v.Revision < 1 {
		return Invalid("unsupported value profile version or revision")
	}
	if err := (ValueInputs{v.Durability, v.Utility, v.FreshnessObservedAt}).Validate(); err != nil {
		return err
	}
	switch v.ImportanceOrigin {
	case "core_default", "caller_asserted", "write_policy", "legacy_unknown":
	default:
		return Invalid("invalid importance origin")
	}
	switch v.Authority {
	case "caller_asserted", "authenticated_caller", "internal_evidence", "legacy_unknown":
	default:
		return Invalid("invalid value authority")
	}
	if v.RecurrenceRoots != nil && (*v.RecurrenceRoots < 1 || *v.RecurrenceRoots > 1000000 || v.Authority != "internal_evidence" || strings.TrimSpace(v.Evidence) == "") {
		return Invalid("recurrence requires bounded independent evidence")
	}
	if !validText(v.Actor, 512) || !validText(v.Evidence, 2048) {
		return Invalid("value attribution exceeds its UTF-8 bounds")
	}
	if v.Authority == "authenticated_caller" && strings.TrimSpace(v.Actor) == "" {
		return Invalid("authenticated value authority requires an actor")
	}
	if v.Authority == "legacy_unknown" && (v.Durability != nil || v.Utility != nil || v.RecurrenceRoots != nil || v.FreshnessObservedAt != nil || v.Actor != "" || v.Evidence != "") {
		return Invalid("legacy unknown value profile cannot claim evidence")
	}
	if v.Authority == "legacy_unknown" && v.ImportanceOrigin != "legacy_unknown" {
		return Invalid("legacy value authority requires unknown importance origin")
	}
	if v.ImportanceOrigin == "legacy_unknown" && v.Authority != "legacy_unknown" && v.Authority != "authenticated_caller" {
		return Invalid("unknown importance origin requires legacy or authenticated update")
	}
	return nil
}

func NewValueProfile(inputs ValueInputs, importanceOrigin, authority, actor, evidence string) ValueProfile {
	return ValueProfile{Version: 1, Revision: 1, ImportanceOrigin: importanceOrigin, Durability: inputs.Durability, Utility: inputs.Utility, FreshnessObservedAt: inputs.FreshnessObservedAt, Authority: authority, Actor: actor, Evidence: evidence}
}

func LegacyUnknownValueProfile() ValueProfile {
	return ValueProfile{Version: 1, Revision: 1, ImportanceOrigin: "legacy_unknown", Authority: "legacy_unknown"}
}
