package domain

// Acquisition path of reported Evidence (SOLO-02): how the evidence was
// acquired, derived read-only from what the store already holds. An owner
// attestation (TASK-103, evidence-support-v1) states how the evidence was
// acquired and what it is independent of, not that it is true. A reporter's
// own statement_kind is only a claim.
const (
	AcquisitionVerifiedResult  = "verified_result"
	AcquisitionUserStatement   = "user_statement"
	AcquisitionAgentHypothesis = "agent_hypothesis"
	AcquisitionObservation     = "observation"
	AcquisitionUnknown         = "unknown"

	AcquisitionOwnerAttested       = "owner_attested"
	AcquisitionAuthenticatedSource = "authenticated_source"
	AcquisitionClaimed             = "claimed"

	// SoloKindEvidenceAssessment is the owner-only correct kind that records
	// an EvidenceAssessment for a note addressed by its assertion_id.
	SoloKindEvidenceAssessment = "evidence_assessment"
)

// Acquisition is the derived acquisition member of a reported note. Basis
// tells an authenticated classification (owner_attested,
// authenticated_source) from the reporter's own label (claimed). Independent
// counts the basis items of an owner external check, never their content.
// Claimed repeats the reporter's statement_kind when it is not unknown.
type Acquisition struct {
	Kind        string `json:"kind"`
	Basis       string `json:"basis"`
	Independent int    `json:"independent_of,omitempty"`
	Claimed     string `json:"claimed,omitempty"`
}

// DeriveAcquisition maps what the store holds to the acquisition path:
// assessment is the kind of a verified owner EvidenceAssessment of exactly
// this Evidence ("" when there is none) with basis items; authenticated
// reports whether the Evidence was admitted through an authenticated source;
// claimed is the reporter's statement_kind. It never invents a kind: without
// an assessment only an authenticated claimed observation is an observation.
func DeriveAcquisition(assessment string, basis int, authenticated bool, claimed string) Acquisition {
	label := claimed
	if label == "unknown" {
		label = ""
	}
	switch assessment {
	case "external_check":
		return Acquisition{Kind: AcquisitionVerifiedResult, Basis: AcquisitionOwnerAttested, Independent: basis, Claimed: label}
	case "user_report":
		return Acquisition{Kind: AcquisitionUserStatement, Basis: AcquisitionOwnerAttested, Claimed: label}
	case "agent_inference":
		return Acquisition{Kind: AcquisitionAgentHypothesis, Basis: AcquisitionOwnerAttested, Claimed: label}
	}
	if authenticated && claimed == "observation" {
		return Acquisition{Kind: AcquisitionObservation, Basis: AcquisitionAuthenticatedSource, Claimed: label}
	}
	return Acquisition{Kind: AcquisitionUnknown, Basis: AcquisitionClaimed, Claimed: label}
}

// SoloEvidenceAssessment is the evidence_assessment variant of correct: the
// note's assertion_id, the attested kind (user_report, agent_inference or
// external_check) and, exactly for external_check, the assertion_ids of the
// notes the check is independent of. Each assertion is resolved to the
// Evidence of its current version.
type SoloEvidenceAssessment struct {
	AssertionID   string   `json:"assertion_id"`
	Kind          string   `json:"kind"`
	IndependentOf []string `json:"independent_of,omitempty"`
}

// SoloEvidenceAssessmentReceipt reports the recorded attestation by
// identity, with the number of basis items only.
type SoloEvidenceAssessmentReceipt struct {
	CommandID   string `json:"command_id"`
	Kind        string `json:"kind"`
	State       string `json:"state"`
	Enrollment  string `json:"enrollment"`
	AssertionID string `json:"assertion_id"`
	EvidenceID  string `json:"evidence_id"`
	Assessment  string `json:"assessment"`
	Independent int    `json:"independent_of"`
	AcceptedBy  string `json:"accepted_by"`
	RecordedAt  string `json:"recorded_at"`
}

// SoloAssertionEvidence is the owner's explain of an assertion target (a
// reported note) at its current version: its Evidence identity, the
// reporter's claimed statement_kind, the reported valid time when the note
// stated one, and the derived acquisition path.
type SoloAssertionEvidence struct {
	AssertionID   string      `json:"assertion_id"`
	Version       int         `json:"version"`
	EvidenceID    string      `json:"evidence_id"`
	StatementKind string      `json:"statement_kind"`
	ValidAt       string      `json:"valid_at,omitempty"`
	Acquisition   Acquisition `json:"acquisition"`
}
