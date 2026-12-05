package domain

import (
	"slices"
	"strings"
	"time"
)

const (
	EvidenceAssessmentVersion       = 1
	MaxEvidenceAssessmentBasis      = 16
	MaxEvidenceAssessmentBasisBytes = 2 << 10
	MaxEvidenceAssessmentsPerActor  = 1000
	MaxEvidenceAssessmentsPerStore  = 10000
)

type EvidenceRootReference struct {
	EvidenceID      string `json:"evidence_id"`
	EvidenceVersion int    `json:"evidence_version"`
}

// Kind and independence are explicit owner attestations, not intake actor claims.
type EvidenceAssessment struct {
	Version         int                     `json:"version"`
	CommandID       string                  `json:"command_id"`
	EvidenceID      string                  `json:"evidence_id"`
	EvidenceVersion int                     `json:"evidence_version"`
	Kind            string                  `json:"kind"`
	IndependentOf   []EvidenceRootReference `json:"independent_of"`
}

type EvidenceAssessmentReceipt struct {
	EvidenceAssessment
	AcceptedBy string    `json:"accepted_by"`
	RecordedAt time.Time `json:"recorded_at"`
}

func NormalizeEvidenceAssessment(r EvidenceAssessment) (EvidenceAssessment, error) {
	if r.Version != EvidenceAssessmentVersion || r.EvidenceVersion != 1 || ValidateID(r.CommandID) != nil || ValidateID(r.EvidenceID) != nil ||
		!slices.Contains([]string{"user_report", "agent_inference", "external_check"}, r.Kind) || len(r.IndependentOf) > MaxEvidenceAssessmentBasis ||
		(r.Kind == "external_check") != (len(r.IndependentOf) > 0) {
		return r, Invalid("invalid bounded evidence assessment")
	}
	r.IndependentOf = append([]EvidenceRootReference{}, r.IndependentOf...)
	slices.SortFunc(r.IndependentOf, func(a, b EvidenceRootReference) int { return strings.Compare(a.EvidenceID, b.EvidenceID) })
	for i, ref := range r.IndependentOf {
		if ref.EvidenceVersion != 1 || ValidateID(ref.EvidenceID) != nil || ref.EvidenceID == r.EvidenceID || i > 0 && ref.EvidenceID == r.IndependentOf[i-1].EvidenceID {
			return r, Invalid("invalid evidence assessment basis")
		}
	}
	return r, nil
}

type KnowledgeEvidenceSupportQuery = KnowledgeSourceEchoQuery

type KnowledgeEvidenceRootGroup struct {
	KnowledgeSourceEchoRootGroup
	Kind       string                     `json:"kind"`
	Assessment *EvidenceAssessmentReceipt `json:"assessment,omitempty"`
}

// Counts describe provenance only. Raw path roles retain their original meaning.
type KnowledgeEvidenceSupportResult struct {
	Version                     int                              `json:"version"`
	KnowledgeID                 string                           `json:"knowledge_id"`
	Revision                    int                              `json:"revision"`
	Status                      string                           `json:"status"`
	RecordedAt                  time.Time                        `json:"recorded_at"`
	Sources                     []KnowledgeEvidenceReference     `json:"sources"`
	Associations                []KnowledgeSourceEchoAssociation `json:"associations"`
	KnownRootGroups             []KnowledgeEvidenceRootGroup     `json:"known_root_groups"`
	UnknownSources              []KnowledgeEvidenceReference     `json:"unknown_sources"`
	Independence                string                           `json:"independence"`
	EvidenceLineCount           int                              `json:"evidence_line_count"`
	OwnerAttestedExternalChecks int                              `json:"owner_attested_external_checks"`
}
