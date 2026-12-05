package domain

import (
	"encoding/json"
	"slices"
	"strings"
	"time"
)

const (
	KnowledgeVersion       = 1
	KnowledgePolicyID      = "explicit-proposal"
	KnowledgePolicyVersion = "1"
	MaxKnowledgeSources    = 16
	MaxKnowledgeMembers    = 16
	MaxKnowledgeRevisions  = 1024
	MaxKnowledgeContent    = 16 << 10
	MaxKnowledgeBodyBytes  = 32 << 10
	MaxKnowledgeBytes      = 1 << 20
	MaxKnowledgeOutput     = 64 << 10
	MaxKnowledgePerCreator = 1000
	MaxKnowledgePerStore   = 10000
	MaxKnowledgeParents    = 16
	MaxKnowledgeGraphDepth = 32
	MaxKnowledgeGraphNodes = 256
	MaxKnowledgeGraphEdges = 4096
)

// Roles describe use in a proposal; every role retains complete source privacy.
type KnowledgeSource struct {
	AssertionID string `json:"assertion_id"`
	Version     int    `json:"version"`
	Role        string `json:"role"`
}

// Transformation names declared configuration, not an executed or calibrated model.
type KnowledgeTransformation struct {
	PolicyID        string `json:"policy_id"`
	PolicyVersion   string `json:"policy_version"`
	AnalyzerID      string `json:"analyzer_id,omitempty"`
	AnalyzerVersion string `json:"analyzer_version,omitempty"`
}

type KnowledgeBody struct {
	MemoryClass    string                  `json:"memory_class"`
	Kind           string                  `json:"kind"`
	Content        string                  `json:"content"`
	Sources        []KnowledgeSource       `json:"sources"`
	Transformation KnowledgeTransformation `json:"transformation"`
	Parents        []KnowledgeParent       `json:"parents,omitempty"`
}

// Parents identify exact derivation versions; they never imply independent evidence.
type KnowledgeParent struct {
	KnowledgeID string `json:"knowledge_id"`
	Revision    int    `json:"revision"`
	Role        string `json:"role"`
}

// ExpectedRevision zero creates a separate identity; subsequent proposals use CAS.
// AcknowledgedDowngrades must name exactly the role downgrades of this proposal
// relative to the current head (KnowledgeRoleDowngrades); absent means none.
type KnowledgeDerive struct {
	Version                int                   `json:"version"`
	KnowledgeID            string                `json:"knowledge_id"`
	CommandID              string                `json:"command_id"`
	ExpectedRevision       int                   `json:"expected_revision"`
	Memberships            []string              `json:"memberships"`
	Body                   KnowledgeBody         `json:"body"`
	AcknowledgedDowngrades []KnowledgeRoleChange `json:"acknowledged_downgrades,omitempty"`
}

// AcknowledgeProtectedChanges records the owner's explicit acceptance of a
// proposal whose protected-condition report is not empty. The Solo owner
// surface requires it then; storage records it with the command.
type KnowledgeAccept struct {
	Version                     int    `json:"version"`
	KnowledgeID                 string `json:"knowledge_id"`
	CommandID                   string `json:"command_id"`
	ExpectedRevision            int    `json:"expected_revision"`
	AcknowledgeProtectedChanges bool   `json:"acknowledge_protected_changes,omitempty"`
}

// KnowledgeRoleChange is one lowered dependency role: Kind source names an
// Assertion, Kind parent a Knowledge parent; From is the previous revision's
// role and To the new one. Roles never narrow privacy (knowledgeAuthorityAt).
type KnowledgeRoleChange struct {
	Kind string `json:"kind"`
	ID   string `json:"id"`
	From string `json:"from"`
	To   string `json:"to"`
}

// KnowledgeRoleRank orders roles by epistemic weight: substantive, then the
// conservative unknown, then reference_only. Unknown roles rank -1.
func KnowledgeRoleRank(role string) int {
	switch role {
	case "substantive":
		return 2
	case "unknown":
		return 1
	case "reference_only":
		return 0
	}
	return -1
}

// KnowledgeRoleDowngrades lists, sorted by kind then ID, every source or parent
// bound by both revisions whose role is lower in next (substantive to unknown or
// reference_only; unknown to reference_only). Upgrades and unchanged roles, and
// bindings present in only one revision, are not downgrades.
func KnowledgeRoleDowngrades(prevSources []KnowledgeSource, prevParents []KnowledgeParent, nextSources []KnowledgeSource, nextParents []KnowledgeParent) []KnowledgeRoleChange {
	var out []KnowledgeRoleChange
	prior := map[[2]string]string{}
	for _, s := range prevSources {
		prior[[2]string{"source", s.AssertionID}] = s.Role
	}
	for _, p := range prevParents {
		prior[[2]string{"parent", p.KnowledgeID}] = p.Role
	}
	check := func(kind, id, role string) {
		if from, ok := prior[[2]string{kind, id}]; ok && KnowledgeRoleRank(role) < KnowledgeRoleRank(from) {
			out = append(out, KnowledgeRoleChange{Kind: kind, ID: id, From: from, To: role})
		}
	}
	for _, p := range nextParents {
		check("parent", p.KnowledgeID, p.Role)
	}
	for _, s := range nextSources {
		check("source", s.AssertionID, s.Role)
	}
	slices.SortFunc(out, compareKnowledgeRoleChange)
	return out
}

func compareKnowledgeRoleChange(a, b KnowledgeRoleChange) int {
	if n := strings.Compare(a.Kind, b.Kind); n != 0 {
		return n
	}
	return strings.Compare(a.ID, b.ID)
}

// NormalizeKnowledgeRoleChanges validates and sorts an acknowledgement list.
// An empty list normalizes to nil, which the wire omits.
func NormalizeKnowledgeRoleChanges(changes []KnowledgeRoleChange) ([]KnowledgeRoleChange, error) {
	if len(changes) == 0 {
		return nil, nil
	}
	if len(changes) > MaxKnowledgeSources+MaxKnowledgeParents {
		return nil, Invalid("too many acknowledged Knowledge role changes")
	}
	changes = slices.Clone(changes)
	slices.SortFunc(changes, compareKnowledgeRoleChange)
	for i, c := range changes {
		if c.Kind != "source" && c.Kind != "parent" || ValidateID(c.ID) != nil || KnowledgeRoleRank(c.From) < 0 || KnowledgeRoleRank(c.To) < 0 || KnowledgeRoleRank(c.To) >= KnowledgeRoleRank(c.From) || i > 0 && compareKnowledgeRoleChange(changes[i-1], c) == 0 {
			return nil, Invalid("invalid acknowledged Knowledge role change")
		}
	}
	return changes, nil
}

type KnowledgeReceipt struct {
	Version     int       `json:"version"`
	KnowledgeID string    `json:"knowledge_id"`
	Revision    int       `json:"revision"`
	Status      string    `json:"status"`
	RecordedAt  time.Time `json:"recorded_at"`
}

// Revision zero selects the current head; a nonzero revision is explicitly historical.
type KnowledgeQuery struct {
	Version     int    `json:"version"`
	KnowledgeID string `json:"knowledge_id"`
	Revision    int    `json:"revision"`
}

type KnowledgeEvidenceReference struct {
	PayloadAvailability string                  `json:"payload_availability,omitempty"`
	Retention           *SourceLifecycleReceipt `json:"retention,omitempty"`
	Lifecycle           *SourceLifecycleReceipt `json:"lifecycle,omitempty"`
	Retracted           bool                    `json:"retracted,omitempty"`
	AssertionID         string                  `json:"assertion_id"`
	Version             int                     `json:"assertion_version"`
	Role                string                  `json:"role"`
	EvidenceID          string                  `json:"evidence_id"`
	EvidenceVer         int                     `json:"evidence_version"`
}

type KnowledgeView struct {
	Version     int                          `json:"version"`
	KnowledgeID string                       `json:"knowledge_id"`
	Revision    int                          `json:"revision"`
	Role        InformationRole              `json:"role"`
	Status      string                       `json:"status"`
	Freshness   string                       `json:"freshness"`
	RecordedAt  time.Time                    `json:"recorded_at"`
	AcceptedBy  string                       `json:"accepted_by,omitempty"`
	Memberships []string                     `json:"memberships"`
	Sources     []KnowledgeEvidenceReference `json:"sources"`
	Body        *KnowledgeBody               `json:"body,omitempty"`
	// Review members are computed at read time for a proposed derivation and
	// absent otherwise: roles lowered relative to the previous revision, the
	// protected-condition report of the body against its substantive and
	// unknown-role source texts, and Review "required" when either is present.
	RoleDowngrades   []KnowledgeRoleChange `json:"role_downgrades,omitempty"`
	ProtectedChanges []ProtectedChange     `json:"protected_changes,omitempty"`
	Review           string                `json:"review,omitempty"`
}

func knowledgeToken(value string, optional bool) bool {
	if value == "" {
		return optional
	}
	if len(value) > 128 {
		return false
	}
	for _, r := range value {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || strings.ContainsRune("._:-", r)) {
			return false
		}
	}
	return true
}

func NormalizeKnowledgeBody(body KnowledgeBody) (KnowledgeBody, error) {
	bad := func() (KnowledgeBody, error) { return body, Invalid("invalid bounded Knowledge derivation") }
	if (InformationDescriptor{Role: RoleKnowledge, MemoryClass: body.MemoryClass, Kind: body.Kind}).Validate() != nil || !validText(body.Content, MaxKnowledgeContent) || strings.TrimSpace(body.Content) == "" {
		return bad()
	}
	t := body.Transformation
	if t.PolicyID != KnowledgePolicyID || t.PolicyVersion != KnowledgePolicyVersion || !knowledgeToken(t.AnalyzerID, true) || !knowledgeToken(t.AnalyzerVersion, true) || (t.AnalyzerID == "") != (t.AnalyzerVersion == "") {
		return bad()
	}
	if len(body.Parents) > MaxKnowledgeParents {
		return bad()
	}
	body.Parents = slices.Clone(body.Parents)
	slices.SortFunc(body.Parents, func(a, b KnowledgeParent) int { return strings.Compare(a.KnowledgeID, b.KnowledgeID) })
	for i, parent := range body.Parents {
		if ValidateID(parent.KnowledgeID) != nil || parent.Revision < 1 || parent.Revision > MaxKnowledgeRevisions || !slices.Contains([]string{"substantive", "reference_only", "unknown"}, parent.Role) || i > 0 && body.Parents[i-1].KnowledgeID == parent.KnowledgeID {
			return bad()
		}
	}
	if len(body.Sources) < 1 || len(body.Sources) > MaxKnowledgeSources {
		return bad()
	}
	body.Sources = slices.Clone(body.Sources)
	slices.SortFunc(body.Sources, func(a, b KnowledgeSource) int { return strings.Compare(a.AssertionID, b.AssertionID) })
	for i, source := range body.Sources {
		if ValidateID(source.AssertionID) != nil || source.Version < 1 || source.Version > 1024 || !slices.Contains([]string{"substantive", "reference_only", "unknown"}, source.Role) || i > 0 && body.Sources[i-1].AssertionID == source.AssertionID {
			return bad()
		}
	}
	raw, err := json.Marshal(body)
	if err != nil || len(raw) > MaxKnowledgeBodyBytes {
		return bad()
	}
	return body, nil
}

func NormalizeKnowledgeDerive(r KnowledgeDerive) (KnowledgeDerive, error) {
	bad := func() (KnowledgeDerive, error) { return r, Invalid("invalid Knowledge derivation command") }
	if r.Version != KnowledgeVersion || ValidateID(r.KnowledgeID) != nil || ValidateID(r.CommandID) != nil || r.ExpectedRevision < 0 || r.ExpectedRevision > MaxKnowledgeRevisions || len(r.Memberships) < 1 || len(r.Memberships) > MaxKnowledgeMembers {
		return bad()
	}
	r.Memberships = slices.Clone(r.Memberships)
	slices.Sort(r.Memberships)
	for i, scope := range r.Memberships {
		if !episodeScope(scope) || i > 0 && r.Memberships[i-1] == scope {
			return bad()
		}
	}
	var err error
	r.Body, err = NormalizeKnowledgeBody(r.Body)
	if err != nil {
		return r, err
	}
	for _, source := range r.Body.Sources {
		if source.AssertionID == r.KnowledgeID {
			return bad()
		}
	}
	for _, parent := range r.Body.Parents {
		if parent.KnowledgeID == r.KnowledgeID {
			return bad()
		}
	}
	if r.AcknowledgedDowngrades, err = NormalizeKnowledgeRoleChanges(r.AcknowledgedDowngrades); err != nil {
		return r, err
	}
	if r.ExpectedRevision == 0 && r.AcknowledgedDowngrades != nil {
		return bad() // a new identity has no previous revision to lower
	}
	return r, nil
}

func NormalizeKnowledgeAccept(r KnowledgeAccept) (KnowledgeAccept, error) {
	if r.Version != KnowledgeVersion || ValidateID(r.KnowledgeID) != nil || ValidateID(r.CommandID) != nil || r.ExpectedRevision < 1 || r.ExpectedRevision > MaxKnowledgeRevisions {
		return r, Invalid("invalid Knowledge acceptance command")
	}
	return r, nil
}

func NormalizeKnowledgeQuery(q KnowledgeQuery) (KnowledgeQuery, error) {
	if q.Version != KnowledgeVersion || ValidateID(q.KnowledgeID) != nil || q.Revision < 0 || q.Revision > MaxKnowledgeRevisions {
		return q, Invalid("invalid Knowledge query")
	}
	return q, nil
}
