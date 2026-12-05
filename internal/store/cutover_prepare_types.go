package store

import (
	"encoding/json"

	"github.com/ajadi/quipu3/internal/domain"
	"github.com/ajadi/quipu3/internal/scopepolicy"
)

// CutoverPrepareRequest contains proposals, never credentials or permissions.
// Decisions absent means authorized discovery. Supplied decisions must be complete.
// Original is the exact UTF-8 config text, not base64 or a reserialized object.
type CutoverPrepareRequest struct {
	Format                   int                      `json:"format"`
	Run                      CutoverPrepareRun        `json:"run"`
	Target                   CutoverPrepareTarget     `json:"target"`
	Sources                  []CutoverPrepareSource   `json:"sources"`
	Configs                  []CutoverPrepareConfig   `json:"configs"`
	ExpectedSourcePlanDigest string                   `json:"expected_source_plan_digest,omitempty"`
	Decisions                *CutoverPrepareDecisions `json:"decisions,omitempty"`
}

type CutoverPrepareRun struct {
	ID        string `json:"id"`
	CreatedAt int64  `json:"created_at"`
	Reason    string `json:"reason"`
}
type CutoverPrepareTarget struct {
	CoreID string `json:"core_id"`
	Path   string `json:"path"`
}
type CutoverPrepareSource struct {
	SourceID string `json:"source_id"`
	Path     string `json:"path"`
}
type CutoverPrepareConfig struct {
	SourceID   string `json:"source_id"`
	SourcePath string `json:"source_path"`
	ConfigPath string `json:"config_path"`
	Original   string `json:"original"`
}

type CutoverPrepareDecisions struct {
	Scopes              []CutoverScopeChoice      `json:"scopes,omitempty"`
	Objects             []CutoverIDChoice         `json:"objects,omitempty"`
	Events              []CutoverIDChoice         `json:"events,omitempty"`
	Generations         []CutoverGenerationChoice `json:"generations,omitempty"`
	ResolvedQuarantines []string                  `json:"resolved_quarantines,omitempty"`
	Adoptions           []CutoverAdoptionChoice   `json:"adoptions,omitempty"`
	Principals          []CutoverPrincipalChoice  `json:"principals,omitempty"`
	Denies              []CutoverDenyChoice       `json:"denies,omitempty"`
}
type CutoverScopeChoice struct {
	SourceID    string `json:"source_id"`
	Kind        string `json:"kind"`
	LocalKey    string `json:"local_key"`
	TargetScope string `json:"target_scope"`
}
type CutoverIDChoice struct {
	SourceID string `json:"source_id"`
	LocalID  string `json:"local_id"`
	TargetID string `json:"target_id"`
}
type CutoverGenerationChoice struct {
	SourceID     string `json:"source_id"`
	LocalID      int64  `json:"local_id"`
	TargetID     int64  `json:"target_id"`
	TargetStatus string `json:"target_status"`
}
type CutoverAdoptionChoice struct {
	SourceID string               `json:"source_id"`
	AtomID   string               `json:"atom_id"`
	Reason   string               `json:"reason"`
	Legacy   *CutoverLegacyChoice `json:"legacy,omitempty"`
}
type CutoverLegacyChoice struct {
	Basis       string                    `json:"basis"`
	Memberships []CutoverMembershipChoice `json:"memberships"`
	Guard       scopepolicy.Guard         `json:"guard"`
}
type CutoverMembershipChoice struct {
	Scope          string `json:"scope"`
	Active         bool   `json:"active"`
	SourceRevision int64  `json:"source_revision"`
	TargetRevision int64  `json:"target_revision"`
}
type CutoverPrincipalChoice struct {
	SourceID        string `json:"source_id"`
	Principal       string `json:"principal"`
	TargetPrincipal string `json:"target_principal"`
	TargetUserScope string `json:"target_user_scope,omitempty"`
}
type CutoverDenyChoice struct {
	SourceID string `json:"source_id"`
	DenyID   string `json:"deny_id"`
	TargetID string `json:"target_id"`
}

// Probe supplies only a grant-request binding of currently pinned OS metadata.
// It is not a grant and holds no handles after return. Prepare probes again.
type CutoverProbeRequest struct {
	Format  int                    `json:"format"`
	Target  CutoverPrepareTarget   `json:"target"`
	Sources []CutoverPrepareSource `json:"sources"`
}
type CutoverProbeResult struct {
	Format        int    `json:"format"`
	Operation     string `json:"operation"`
	BindingDigest string `json:"binding_digest"`
}

type CutoverPreparation struct {
	Ready  bool                 `json:"ready"`
	Report CutoverPrepareReport `json:"report"`
	Replay *CutoverReplayBundle `json:"replay,omitempty"`
}
type CutoverPrepareReport struct {
	SourcePlanDigest string                     `json:"source_plan_digest"`
	TargetSchema     int                        `json:"target_schema"`
	Inputs           []CutoverPrepareInput      `json:"inputs"`
	Required         CutoverPrepareRequirements `json:"required"`
}
type CutoverPrepareFile struct {
	Present bool   `json:"present"`
	Bytes   int64  `json:"bytes"`
	SHA256  string `json:"sha256"`
}
type CutoverPrepareInput struct {
	SourceID     string                `json:"source_id"`
	CoreID       string                `json:"core_id,omitempty"`
	Path         string                `json:"path"`
	Fingerprint  string                `json:"fingerprint"`
	DuplicateOf  string                `json:"duplicate_of,omitempty"`
	Schema       int                   `json:"schema"`
	ExpectedRows int                   `json:"expected_rows"`
	Files        [3]CutoverPrepareFile `json:"files"`
}
type CutoverPrepareRequirements struct {
	Scopes      []CutoverScopeRequirement      `json:"scopes,omitempty"`
	Objects     []CutoverIDRequirement         `json:"objects,omitempty"`
	Events      []CutoverIDRequirement         `json:"events,omitempty"`
	Generations []CutoverGenerationRequirement `json:"generations,omitempty"`
	Adoptions   []CutoverAdoptionRequirement   `json:"adoptions,omitempty"`
	Principals  []CutoverPrincipalRequirement  `json:"principals,omitempty"`
	Denies      []CutoverDenyRequirement       `json:"denies,omitempty"`
	Quarantines []CutoverQuarantineRequirement `json:"quarantines,omitempty"`
}
type CutoverScopeRequirement struct {
	SourceID string `json:"source_id"`
	Kind     string `json:"kind"`
	LocalKey string `json:"local_key"`
	State    string `json:"state"`
}
type CutoverIDRequirement struct {
	SourceID string `json:"source_id"`
	LocalID  string `json:"local_id"`
}
type CutoverGenerationRequirement struct {
	SourceID     string                   `json:"source_id"`
	LocalID      int64                    `json:"local_id"`
	Identity     domain.EmbeddingIdentity `json:"identity"`
	SourceStatus string                   `json:"source_status"`
}
type CutoverAdoptionRequirement struct {
	SourceID      string `json:"source_id"`
	AtomID        string `json:"atom_id"`
	SourceModel   string `json:"source_model"`
	EvidenceState string `json:"evidence_state"`
	Revision      int64  `json:"revision"`
	GuardRevision int64  `json:"guard_revision"`
}
type CutoverPrincipalRequirement struct {
	SourceID  string `json:"source_id"`
	Principal string `json:"principal"`
}
type CutoverDenyRequirement struct {
	SourceID string `json:"source_id"`
	DenyID   string `json:"deny_id"`
}
type CutoverQuarantineRequirement struct {
	Digest  string   `json:"digest"`
	Reason  string   `json:"reason"`
	Key     string   `json:"key"`
	Sources []string `json:"sources"`
}

type CutoverReplayDigests struct {
	SourcePlan  string `json:"source_plan"`
	Mapping     string `json:"mapping"`
	Adoption    string `json:"adoption"`
	Policy      string `json:"policy"`
	PolicyWrite string `json:"policy_write"`
	Config      string `json:"config"`
	Import      string `json:"import"`
	Vector      string `json:"vector"`
}
type CutoverReplayConfig struct {
	SourceID          string `json:"source_id"`
	SourcePath        string `json:"source_path"`
	SourceFingerprint string `json:"source_fingerprint"`
	ConfigPath        string `json:"config_path"`
	Original          string `json:"original"`
	Published         string `json:"published"`
	BeforeDigest      string `json:"before_digest"`
	AfterDigest       string `json:"after_digest"`
}
type CutoverReplayGeneration struct {
	ID        int64                    `json:"id"`
	Identity  domain.EmbeddingIdentity `json:"identity"`
	Status    string                   `json:"status"`
	CreatedAt int64                    `json:"created_at"`
}

// CutoverReplayData is inert evidence. Deserializing it never authorizes an
// inventory read, target mutation or recovery. Resume must rebuild the plans
// against exact source receipts and acquire fresh authority for every action.
type CutoverReplayData struct {
	Format                 int                       `json:"format"`
	Request                CutoverPrepareRequest     `json:"request"`
	Actor                  string                    `json:"actor"`
	InventoryBindingDigest string                    `json:"inventory_binding_digest"`
	Inputs                 []CutoverPrepareInput     `json:"inputs"`
	Configs                []CutoverReplayConfig     `json:"configs"`
	Generations            []CutoverReplayGeneration `json:"generations,omitempty"`
	Digests                CutoverReplayDigests      `json:"digests"`
	ReplayDigest           string                    `json:"replay_digest"`
}

// CutoverReplayBundle owns frozen canonical JSON. Accessors return independent
// copies; changing a request, report or Snapshot cannot modify this bundle.
// The journal persists the exact bytes before fencing; this value carries no authority.
type CutoverReplayBundle struct{ encoded []byte }

func (b CutoverReplayBundle) MarshalJSON() ([]byte, error) {
	if len(b.encoded) == 0 {
		return nil, cutoverPrepareInvalid()
	}
	return append([]byte(nil), b.encoded...), nil
}
func (b CutoverReplayBundle) Snapshot() CutoverReplayData {
	var d CutoverReplayData
	_ = json.Unmarshal(b.encoded, &d)
	return d
}
