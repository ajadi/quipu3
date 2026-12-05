package domain

import (
	"errors"
	"regexp"
	"slices"
	"strings"
	"time"
)

const SoloOperationsVersion = "solo-operations/v1"
const SoloOperationsMaxBytes = 65536

// SoloRequestBudget is the deadline of one Solo operation request.
// SoloRestoreBudget is the exception for restore apply and disposition, which
// copy and replay a whole store with no continuation (solo-operations-v1).
const (
	SoloRequestBudget = 10 * time.Second
	SoloRestoreBudget = 30 * time.Second
)

// ErrSoloRequestBudget is the context cause every layer arms its Solo request
// budget with (context.WithTimeoutCause), so an expired budget can be told
// apart from a caller's own deadline or cancellation.
var ErrSoloRequestBudget = errors.New("solo request budget exhausted")

// SoloSessionReceipt describes the immutable registry-creation receipt.
// It does not establish writer coverage or session completion.
type SoloSessionReceipt struct {
	CommandID string `json:"command_id"`
	SessionID string `json:"session_id"`
	Phase     string `json:"phase"`
	Revision  int    `json:"revision"`
}

// SoloConsumerRoot identifies retained work without including its contents.
type SoloConsumerRoot struct {
	Consumer string `json:"consumer"`
	Digest   string `json:"work_digest"`
}

// SoloSealReceipt reports bounded accounting metadata only. Pending work means
// incomplete coverage; a receipt alone does not authorize disclosure.
type SoloSealReceipt struct {
	CommandID       string             `json:"command_id"`
	SessionID       string             `json:"session_id"`
	Phase           string             `json:"phase"`
	AdmissionCutoff int64              `json:"admission_cutoff"`
	EffectCount     int64              `json:"effect_count"`
	EffectsDigest   string             `json:"effects_digest,omitempty"`
	PendingCount    int64              `json:"pending_count"`
	Pending         []SoloConsumerRoot `json:"pending"`
}

// SoloCorrectReceipt identifies the canonical mutation without retaining its
// content. Publication still requires the original command's current authority.
type SoloCorrectReceipt struct {
	CommandID    string                       `json:"command_id"`
	SessionID    string                       `json:"session_id"`
	Kind         string                       `json:"kind"`
	State        string                       `json:"state"`
	Value        *SoloValueCorrectReceipt     `json:"value,omitempty"`
	Assertion    *SoloAssertionCorrectReceipt `json:"assertion,omitempty"`
	Supersession *SupersessionReceipt         `json:"supersession,omitempty"`
}

type SoloValueCorrectReceipt struct {
	ObjectID string `json:"object_id"`
	Revision int64  `json:"revision"`
}

// A proposed interpretation carries its protected-condition report against the
// note text it interprets and Review "required" when the report is not empty;
// an acceptance names the classes it explicitly acknowledged.
type SoloAssertionCorrectReceipt struct {
	AssertionID           string            `json:"assertion_id"`
	Version               int               `json:"version"`
	ProtectedChanges      []ProtectedChange `json:"protected_changes,omitempty"`
	Review                string            `json:"review,omitempty"`
	AcknowledgedProtected []string          `json:"acknowledged_protected_classes,omitempty"`
}

var soloEntityID = regexp.MustCompile(`^[A-Za-z0-9._:-]{1,128}$`)

// Solo persistence uses lowercase UUID identities. Reject aliases rather than
// changing an existing object's identity through normalization.
func ValidateSoloID(id string) error {
	if ValidateID(id) != nil || id != strings.ToLower(id) {
		return Invalid("Solo identity requires a lowercase UUID")
	}
	return nil
}

// SoloTarget preserves namespaces: a state identity is never a UUID object.
// Optional union fields must be absent outside their selected variant.
type SoloTarget struct {
	Kind         string `json:"kind"`
	ID           string `json:"id,omitempty"`
	ProjectScope string `json:"project_scope,omitempty"`
	StateKind    string `json:"state_kind,omitempty"`
	EntityID     string `json:"entity_id,omitempty"`
}

func (t SoloTarget) Validate() error {
	if t.Kind == "state" {
		local := strings.TrimPrefix(t.ProjectScope, "project:")
		if t.ID != "" || local == t.ProjectScope || local == "" || !validText(local, 512) || strings.TrimSpace(local) != local || strings.ContainsAny(local, ":\r\n") ||
			!slices.Contains([]string{"project", "task", "execution", "endpoint", "hypothesis"}, t.StateKind) || !soloEntityID.MatchString(t.EntityID) {
			return Invalid("state target requires its exact typed project identity")
		}
		return nil
	}
	if !slices.Contains([]string{"atom", "assertion", "knowledge", "relation", "working_context", "procedure"}, t.Kind) || ValidateSoloID(t.ID) != nil || t.ProjectScope != "" || t.StateKind != "" || t.EntityID != "" {
		return Invalid("object target requires its exact UUID namespace")
	}
	return nil
}

type SoloExactTarget struct {
	SoloTarget
	Revision int64 `json:"revision"`
}

func (t SoloExactTarget) Validate() error {
	if err := t.SoloTarget.Validate(); err != nil {
		return err
	}
	if t.Revision < 1 {
		return Invalid("source reference requires a positive revision")
	}
	return nil
}

// These argument types carry intent only; none confer authority or claim that
// the corresponding repository operation is available.
type SoloExplainArguments struct {
	Target   SoloTarget `json:"target"`
	Revision int64      `json:"revision,omitempty"`
	// AsOf is required exactly for a temporal target (solo_temporal.go).
	AsOf *SoloTemporalAsOf `json:"as_of,omitempty"`
}

type SoloHistoryArguments struct {
	Target SoloTarget `json:"target"`
	Cursor string     `json:"cursor,omitempty"`
	Limit  int        `json:"limit,omitempty"`
}

type SoloDiffArguments struct {
	Target       SoloTarget `json:"target"`
	FromRevision int64      `json:"from_revision"`
	ToRevision   int64      `json:"to_revision"`
	Cursor       string     `json:"cursor,omitempty"`
	Limit        int        `json:"limit,omitempty"`
}

type SoloSessionBeginArguments struct {
	Label string `json:"label,omitempty"`
}

type SoloSessionSealArguments struct {
	SessionID string `json:"session_id"`
}

type SoloWithdrawPreviewArguments struct {
	SessionID string            `json:"session_id,omitempty"`
	Targets   []SoloExactTarget `json:"targets,omitempty"`
	Cursor    string            `json:"cursor,omitempty"`
}

type SoloApplyArguments struct {
	PreviewID string `json:"preview_id"`
}

type SoloResumeArguments struct {
	TargetCommandID string `json:"target_command_id"`
}

type SoloStatusArguments struct {
	TargetCommandID string `json:"target_command_id"`
	Cursor          string `json:"cursor,omitempty"`
	Limit           int    `json:"limit,omitempty"`
}

type SoloJobArguments struct {
	JobID string `json:"job_id"`
}

type SoloReportArguments struct {
	JobID  string `json:"job_id"`
	Cursor string `json:"cursor,omitempty"`
	Limit  int    `json:"limit,omitempty"`
}

type SoloRebuildPreviewArguments struct {
	JobID      string   `json:"job_id"`
	Subsystems []string `json:"subsystems"`
}

type SoloRestorePreviewArguments struct {
	ArtifactID string `json:"artifact_id"`
}

type SoloRestoreDispositionArguments struct {
	RestoreCommandID string `json:"restore_command_id"`
	Decision         string `json:"decision"`
	Reason           string `json:"reason"`
}

// SoloAssertionRevision uses the existing proposed/accepted revision intent.
// Accepted revisions still require trusted owner authorization at execution.
// The Assertion is named either by its current intake event (Source and
// EventID) or, alone, by AssertionID, the ID a search result reports. The ID
// is only another address: it resolves to the intake event of the current
// version, and the revision then runs exactly as when that event was named.
// AcknowledgeProtectedChanges is permitted only with Status accepted; it is
// required there when the proposal's protected-condition report is not empty.
type SoloAssertionRevision struct {
	Source                      string `json:"source,omitempty"`
	EventID                     string `json:"event_id,omitempty"`
	AssertionID                 string `json:"assertion_id,omitempty"`
	ExpectedVersion             int    `json:"expected_version"`
	Interpretation              string `json:"interpretation,omitempty"`
	Status                      string `json:"status"`
	AcknowledgeProtectedChanges bool   `json:"acknowledge_protected_changes,omitempty"`
}

// AddressedByID reports the AssertionID form: an ID and no event address.
func (r SoloAssertionRevision) AddressedByID() bool {
	return r.AssertionID != "" && r.Source == "" && r.EventID == ""
}

type SoloCorrectArguments struct {
	Kind         string                 `json:"kind"`
	Value        *ValueRevision         `json:"value,omitempty"`
	Assertion    *SoloAssertionRevision `json:"assertion,omitempty"`
	Supersession *SupersessionCommand   `json:"supersession,omitempty"`
	// Ledger kinds (solo_knowledge.go): owner-only, never session-enrolled.
	Knowledge       *SoloKnowledgeDerive    `json:"knowledge,omitempty"`
	KnowledgeAccept *SoloKnowledgeAccept    `json:"knowledge_accept,omitempty"`
	Contradiction   *ContradictionCommand   `json:"contradiction,omitempty"`
	Selection       *SoloKnowledgeSelection `json:"selection,omitempty"`
	// Ledger kind source_lifecycle (solo_source_lifecycle.go).
	SourceLifecycle *SoloSourceLifecycle `json:"source_lifecycle,omitempty"`
	// Owner-only, recorded in evidence_assessments (acquisition.go).
	EvidenceAssessment *SoloEvidenceAssessment `json:"evidence_assessment,omitempty"`
	// Owner-only, recorded in the temporal tables (solo_temporal.go).
	Temporal *SoloTemporalRevision `json:"temporal,omitempty"`
}
