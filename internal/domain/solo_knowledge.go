package domain

import (
	"encoding/hex"
	"slices"
	"strings"
	"time"
)

// Owner-only correct kinds recorded in their own canonical command ledgers
// (knowledge_commands, contradiction_commands, knowledge_selections), not in a
// Solo session: the envelope command_id is the ledger command identity, the
// envelope session_id is refused, and session withdrawal never compensates
// them (the receipt says so with Enrollment "not_enrolled").
const (
	SoloKindKnowledge       = "knowledge"
	SoloKindKnowledgeAccept = "knowledge_accept"
	SoloKindContradiction   = "contradiction"
	SoloKindSelection       = "selection"
)

// SoloLedgerKind reports a correct kind recorded outside the Solo session registry.
func SoloLedgerKind(kind string) bool {
	return kind == SoloKindKnowledge || kind == SoloKindKnowledgeAccept || kind == SoloKindContradiction || kind == SoloKindSelection || kind == SoloKindSourceLifecycle
}

// SoloKnowledgeDerive is KnowledgeDerive without version and command identity,
// which the envelope supplies.
type SoloKnowledgeDerive struct {
	KnowledgeID            string                `json:"knowledge_id"`
	ExpectedRevision       int                   `json:"expected_revision"`
	Memberships            []string              `json:"memberships"`
	Body                   KnowledgeBody         `json:"body"`
	AcknowledgedDowngrades []KnowledgeRoleChange `json:"acknowledged_downgrades,omitempty"`
}

type SoloKnowledgeAccept struct {
	KnowledgeID                 string `json:"knowledge_id"`
	ExpectedRevision            int    `json:"expected_revision"`
	AcknowledgeProtectedChanges bool   `json:"acknowledge_protected_changes,omitempty"`
}

// SoloKnowledgeSelection records one explicit selected output of an exact
// Knowledge revision (KnowledgeSelection); it is not a delivery assertion.
type SoloKnowledgeSelection struct {
	OutputID      string `json:"output_id"`
	KnowledgeID   string `json:"knowledge_id"`
	Revision      int    `json:"revision"`
	ConsumerClaim string `json:"consumer_claim,omitempty"`
}

// SoloKnowledgeReceipt identifies the recorded revision. Review members are
// present only for a proposal that needs review; AcknowledgedProtected names
// the classes an acceptance explicitly acknowledged.
type SoloKnowledgeReceipt struct {
	KnowledgeID           string                `json:"knowledge_id"`
	Revision              int                   `json:"revision"`
	Status                string                `json:"status"`
	RecordedAt            time.Time             `json:"recorded_at"`
	RoleDowngrades        []KnowledgeRoleChange `json:"role_downgrades,omitempty"`
	ProtectedChanges      []ProtectedChange     `json:"protected_changes,omitempty"`
	Review                string                `json:"review,omitempty"`
	AcknowledgedProtected []string              `json:"acknowledged_protected_classes,omitempty"`
}

// SoloLedgerReceipt is the receipt of a ledger kind. Enrollment is always
// "not_enrolled": no Solo session holds the act and withdrawal cannot undo it.
type SoloLedgerReceipt struct {
	CommandID     string                     `json:"command_id"`
	Kind          string                     `json:"kind"`
	State         string                     `json:"state"`
	Enrollment    string                     `json:"enrollment"`
	Knowledge     *SoloKnowledgeReceipt      `json:"knowledge,omitempty"`
	Contradiction *ContradictionReceipt      `json:"contradiction,omitempty"`
	Selection     *KnowledgeSelectionReceipt `json:"selection,omitempty"`
	// SourceLifecycle is the receipt of kind source_lifecycle.
	SourceLifecycle *SourceLifecycleReceipt `json:"source_lifecycle,omitempty"`
}

// KnowledgeReview is the review state of one exact Knowledge revision.
type KnowledgeReview struct {
	KnowledgeID      string                `json:"knowledge_id"`
	Revision         int                   `json:"revision"`
	Status           string                `json:"status"`
	RecordedAt       time.Time             `json:"recorded_at"`
	RoleDowngrades   []KnowledgeRoleChange `json:"role_downgrades,omitempty"`
	ProtectedChanges []ProtectedChange     `json:"protected_changes,omitempty"`
	Review           string                `json:"review,omitempty"`
}

// EvidenceArtifactReference is an external artifact reference exactly as an
// Evidence's admitted intake envelope supplied it: provenance.reference and
// the envelope's content reference. Nothing is synthesized, resolved or
// tracked; an Evidence without either has no artifact reference.
type EvidenceArtifactReference struct {
	EvidenceID          string                    `json:"evidence_id"`
	ProvenanceReference string                    `json:"provenance_reference,omitempty"`
	Content             *EvidenceContentReference `json:"content_reference,omitempty"`
}

type EvidenceContentReference struct {
	URI       string `json:"uri"`
	SHA256    string `json:"sha256"`
	Bytes     int64  `json:"bytes"`
	MediaType string `json:"media_type"`
}

// SoloKnowledgeExplanation is explain of a knowledge target. Knowledge is the
// fenced read (body withheld unless current or historical). EvidenceSupport is
// present only for the current head with current sources. Artifacts lists the
// source Evidence that carries an artifact reference.
type SoloKnowledgeExplanation struct {
	Knowledge       KnowledgeView                   `json:"knowledge"`
	EvidenceSupport *KnowledgeEvidenceSupportResult `json:"evidence_support,omitempty"`
	Artifacts       []EvidenceArtifactReference     `json:"artifacts,omitempty"`
}

// Review listing (SOLO-08). Read-only and owner-only.
const (
	SoloReviewConflict        = "conflict"
	SoloReviewStaleDerivative = "stale_derivative"
	SoloReviewProtectedChange = "protected_change"
	SoloReviewRoleDowngrade   = "role_downgrade"
	SoloReviewRecheckDue      = "recheck_due"
	// SoloApplicabilitySeparated marks a conflict group in which every
	// declared pair states explicit conditions that exclude each other
	// (ConditionsSeparate): the statements may both be right, in different
	// situations. It is absent for a live group.
	SoloApplicabilitySeparated = "separated"
	MaxSoloReviewSeen          = 256
	// MaxSoloReviewScanned bounds the subjects one request examines.
	MaxSoloReviewScanned = 1024
)

// SoloReviewArguments may name already-seen issue IDs; the page omits them.
type SoloReviewArguments struct {
	Seen   []string `json:"seen,omitempty"`
	Cursor string   `json:"cursor,omitempty"`
	Limit  int      `json:"limit,omitempty"`
}

// ValidSoloIssueID accepts a lowercase SHA-256 hex digest.
func ValidSoloIssueID(id string) bool {
	if len(id) != 64 {
		return false
	}
	_, err := hex.DecodeString(id)
	return err == nil && strings.ToLower(id) == id
}

// NormalizeSoloReviewSeen sorts and checks the seen list.
func NormalizeSoloReviewSeen(seen []string) ([]string, error) {
	if len(seen) > MaxSoloReviewSeen {
		return nil, Invalid("too many seen review issues")
	}
	if len(seen) == 0 {
		return nil, nil
	}
	seen = slices.Clone(seen)
	slices.Sort(seen)
	for i, id := range seen {
		if !ValidSoloIssueID(id) || i > 0 && seen[i-1] == id {
			return nil, Invalid("invalid seen review issue")
		}
	}
	return seen, nil
}

// SoloReviewSubject is one exact subject of an issue. Kind is atom, relation,
// assertion or knowledge; Revision is the exact revision the issue is about.
type SoloReviewSubject struct {
	Kind     string `json:"kind"`
	ID       string `json:"id"`
	Revision int64  `json:"revision"`
}

// SoloReviewIssue is one open issue. IssueID is the SHA-256 of its class and
// exact subjects, so it changes exactly when a subject revision changes.
// Order fields are categorical: OwnerItem (conflicts touching an owner
// statement), Applicability (a conflict group whose declared pairs all state
// mutually exclusive conditions is "separated" and follows the live ones),
// CriticalConstraint (a negation or exception marker in a subject text, or a
// negation or exception the proposal added or dropped), Importance (an
// explicit caller-set importance, when one exists).
type SoloReviewIssue struct {
	IssueID            string                `json:"issue_id"`
	Class              string                `json:"class"`
	OwnerItem          bool                  `json:"owner_item,omitempty"`
	Applicability      string                `json:"applicability,omitempty"`
	CriticalConstraint bool                  `json:"critical_constraint,omitempty"`
	Importance         *float64              `json:"importance,omitempty"`
	Subjects           []SoloReviewSubject   `json:"subjects"`
	ProtectedClasses   []string              `json:"protected_classes,omitempty"`
	RoleDowngrades     []KnowledgeRoleChange `json:"role_downgrades,omitempty"`
	RecheckBy          string                `json:"recheck_by,omitempty"`
}

// SoloReviewPage is one page. Coverage is complete or partial; StopReason is
// backpressure when the scan bound stopped examination before every candidate
// subject was examined, and Truncated then names the issue classes (in listing
// order) whose candidates were not all examined: issues of those classes may
// be missing from every page. OmittedSeen counts issues omitted because the
// request named them as seen.
type SoloReviewPage struct {
	Issues      []SoloReviewIssue `json:"issues"`
	OmittedSeen int               `json:"omitted_seen"`
	Coverage    string            `json:"coverage"`
	StopReason  string            `json:"stop_reason,omitempty"`
	Truncated   []string          `json:"truncated,omitempty"`
	NextCursor  string            `json:"next_cursor,omitempty"`
}

// ChangesCriticalConstraint reports whether a protected-condition report names
// a negation or exception change: a proposal that adds or drops one changes a
// constraint, whatever its own text says (a derivation that dropped "never"
// no longer carries the marker).
func ChangesCriticalConstraint(changes []ProtectedChange) bool {
	return slices.ContainsFunc(changes, func(c ProtectedChange) bool {
		return c.Class == ProtectedNegations || c.Class == ProtectedExceptions
	})
}
