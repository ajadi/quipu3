package domain

import (
	"slices"
	"time"
)

const (
	UsageOutcomeVersion       = 1
	MaxUsageOutcomesPerActor  = 1000
	MaxUsageOutcomesPerStore  = 10000
	MaxUsageEvaluationOutputs = 8
	UsageFixedPolicy          = "fixed-v1"
	UsageTiePolicy            = "usage-tie-v1"
)

// Verification is a proposal until the trusted owner and retained independent
// assessment have been proved. A caller cannot self-authenticate this field.
type UsageVerification struct {
	Kind          string `json:"kind"`
	Method        string `json:"method"`
	Justification string `json:"justification"`
}

// Each stage binds a separate admitted Evidence event, not an inferred funnel.
// Outcome application reports external effects, which withdrawal cannot undo.
type UsageOutcome struct {
	Version         int                `json:"version"`
	CommandID       string             `json:"command_id"`
	EvidenceID      string             `json:"evidence_id"`
	EvidenceVersion int                `json:"evidence_version"`
	OutputID        string             `json:"output_id"`
	Stage           string             `json:"stage"`
	Application     string             `json:"application,omitempty"`
	Outcome         string             `json:"outcome,omitempty"`
	PolicyRevision  string             `json:"policy_revision"`
	Verification    *UsageVerification `json:"verification,omitempty"`
}

type UsageOutcomeReceipt struct {
	UsageOutcome
	Actor       string    `json:"actor"`
	KnowledgeID string    `json:"knowledge_id"`
	Revision    int       `json:"revision"`
	RecordedAt  time.Time `json:"recorded_at"`
}

func NormalizeUsageOutcome(r UsageOutcome) (UsageOutcome, error) {
	if r.Version != UsageOutcomeVersion || r.EvidenceVersion != 1 || ValidateID(r.CommandID) != nil || ValidateID(r.EvidenceID) != nil || ValidateID(r.OutputID) != nil || r.EvidenceID == r.OutputID || !slices.Contains([]string{UsageFixedPolicy, UsageTiePolicy}, r.PolicyRevision) {
		return r, Invalid("invalid bounded usage outcome")
	}
	switch r.Stage {
	case "delivered":
		if r.Application != "" || r.Outcome != "" || r.Verification != nil {
			return r, Invalid("delivery cannot assert application or validity")
		}
	case "applied":
		if !usageApplication(r.Application) || r.Outcome != "" || r.Verification != nil {
			return r, Invalid("application cannot assert outcome or validity")
		}
	case "outcome":
		if !usageApplication(r.Application) || !slices.Contains([]string{"success", "failure", "partial", "unknown"}, r.Outcome) {
			return r, Invalid("invalid external application outcome")
		}
	default:
		return r, Invalid("invalid usage stage")
	}
	if r.Verification != nil {
		v := *r.Verification
		if v.Kind != "external_check" || len(v.Method) < 1 || len(v.Method) > 128 || !slices.Contains([]string{"supports", "refutes", "inconclusive"}, v.Justification) || r.Outcome == "unknown" && v.Justification != "inconclusive" {
			return r, Invalid("invalid outcome verification proposal")
		}
		for _, c := range v.Method {
			if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '.' || c == '_' || c == ':' || c == '-') {
				return r, Invalid("invalid verification method identifier")
			}
		}
		r.Verification = &v
	}
	return r, nil
}

func usageApplication(v string) bool {
	return slices.Contains([]string{"full", "partial", "unknown"}, v)
}

// Utility and justification have separate counters. None represents confidence,
// temporal validity, Knowledge status, or a fabricated delivery/application chain.
type UsageOutcomeSummary struct {
	Delivered            int `json:"delivered"`
	Applied              int `json:"applied"`
	Outcomes             int `json:"outcomes"`
	FullSuccesses        int `json:"full_successes"`
	FullFailures         int `json:"full_failures"`
	PartialApplications  int `json:"partial_applications"`
	PartialOutcomes      int `json:"partial_outcomes"`
	UnknownOutcomes      int `json:"unknown_outcomes"`
	VerifiedSupports     int `json:"verified_supports"`
	VerifiedRefutes      int `json:"verified_refutes"`
	VerifiedInconclusive int `json:"verified_inconclusive"`
}

// Observe requires an admitted receipt; normalization alone is not admission.
func (s *UsageOutcomeSummary) Observe(r UsageOutcomeReceipt) {
	switch r.Stage {
	case "delivered":
		s.Delivered++
	case "applied":
		s.Applied++
	case "outcome":
		s.Outcomes++
		if r.Application == "full" {
			if r.Outcome == "success" {
				s.FullSuccesses++
			}
			if r.Outcome == "failure" {
				s.FullFailures++
			}
		}
		if r.Outcome == "partial" {
			s.PartialOutcomes++
		}
		if r.Outcome == "unknown" {
			s.UnknownOutcomes++
		}
	}
	if r.Application == "partial" {
		s.PartialApplications++
	}
	if r.Stage == "outcome" && r.Verification != nil {
		switch r.Verification.Justification {
		case "supports":
			s.VerifiedSupports++
		case "refutes":
			s.VerifiedRefutes++
		case "inconclusive":
			s.VerifiedInconclusive++
		}
	}
}

func (s UsageOutcomeSummary) Utility() *float64 {
	n := s.FullSuccesses + s.FullFailures
	if n == 0 {
		return nil
	}
	u := float64(s.FullSuccesses) / float64(n)
	return &u
}
