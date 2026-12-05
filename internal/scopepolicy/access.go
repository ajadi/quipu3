package scopepolicy

import (
	"context"
	"encoding/json"
	"time"

	"github.com/ajadi/quipu3/internal/domain"
)

// Access is issued only by the authoritative repository. Implementations retain
// their decision privately. Results are internal buffers, not publishable leases;
// every external serialization/sink must execute inside Publish.
type ReadAccess interface {
	Read(context.Context, Query) (Result, error)
	Publish(context.Context, func() error) error
}

// Admission checks an immutable JSON snapshot of the complete durable candidate
// under the repository's authority fence. It must not reenter the repository.
type Admission func(context.Context, json.RawMessage) error

type Access interface {
	ReadAccess
	Create(context.Context, Creation, Admission) (Receipt, error)
	ChangeMembership(context.Context, MembershipChange, Admission) (Receipt, error)
	PutEmbedding(context.Context, Embedding, Admission) error
}

type Query struct {
	Expansion   *domain.GraphExpansion      `json:"expansion,omitempty"`
	Graph       *domain.GraphWindow         `json:"graph,omitempty"`
	IDs         []string                    `json:"ids,omitempty"`
	Text        string                      `json:"text,omitempty"`
	Limit       int                         `json:"limit,omitempty"`
	MemoryClass string                      `json:"memory_class,omitempty"`
	Kind        string                      `json:"kind,omitempty"`
	SessionID   string                      `json:"session_id,omitempty"`
	Tags        []string                    `json:"tags,omitempty"`
	Generation  *domain.EmbeddingGeneration `json:"generation,omitempty"`
	Vector      []float32                   `json:"vector,omitempty"`
	Union       bool                        `json:"union,omitempty"`
	// Conditions are the normalized conditions of a local search (SOLO-03).
	// Only trusted composition sets them; they never travel in a serialized
	// query.
	Conditions *domain.SearchConditions `json:"-"`
}

type Record struct {
	KnowledgeState  *domain.KnowledgeState `json:"knowledge_state,omitempty"`
	GraphPath       *domain.GraphPath      `json:"graph_path,omitempty"`
	Graph           *GraphView             `json:"graph,omitempty"`
	Contributions   []SearchContribution   `json:"contributions,omitempty"`
	BasisState      string                 `json:"basis_state,omitempty"`
	RelationType    string                 `json:"relation_type,omitempty"`
	Atom            domain.Atom            `json:"atom"`
	Memberships     []string               `json:"memberships"`
	ProvenanceState string                 `json:"provenance_state"`
	Endpoints       []string               `json:"endpoints,omitempty"`
	Score           float64                `json:"score,omitempty"`
	// Recheck is set only by search-plan delivery for an atom with a
	// well-formed recheck-by tag; display metadata, never a filter or rank.
	Recheck *domain.RecheckMark `json:"recheck,omitempty"`
	// Applicability is present only on search records of a request that
	// stated applies or hints conditions.
	Applicability *domain.Applicability `json:"applicability,omitempty"`
}

type Historical struct {
	CorrelationID string    `json:"correlation_id,omitempty"`
	RelationID    string    `json:"relation_id,omitempty"`
	OtherAtomID   string    `json:"other_atom_id,omitempty"`
	ID            string    `json:"id"`
	Kind          string    `json:"kind"`
	OccurredAt    time.Time `json:"occurred_at"`
	Record        Record    `json:"record"`
}

type Result struct {
	KnowledgeState *domain.KnowledgeStateReport `json:"knowledge_state,omitempty"`
	SearchPlan     *domain.SearchPlanReport     `json:"search_plan,omitempty"`
	Expansion      *domain.GraphExpansionReport `json:"expansion,omitempty"`
	Stages         []SearchStage                `json:"stages,omitempty"`
	ProposalOnly   bool                         `json:"proposal_only,omitempty"`
	Records        []Record                     `json:"records"`
	History        []Historical                 `json:"history,omitempty"`
	Count          int                          `json:"count"`
}

// Search explanations describe only already-authorized source candidates; their
// shape does not import a ranking or embedding implementation into authority.
type SearchContribution struct {
	Stage  string  `json:"stage"`
	Signal string  `json:"signal"`
	Value  float64 `json:"value"`
}

type SearchStage struct {
	Stage  string `json:"stage"`
	Status string `json:"status"`
	Added  int    `json:"added"`
	Kept   int    `json:"kept"`
	Note   string `json:"note,omitempty"`
}

// Creation is a normalized, WritePolicy-admitted intent. Sources/endpoints are
// authoritative target object IDs; the store constructs inherited restrictions.
type Creation struct {
	Atom         domain.Atom `json:"atom"`
	EventID      string      `json:"event_id"`
	Memberships  []string    `json:"memberships"`
	Sources      []string    `json:"sources,omitempty"`
	Dependencies []Source    `json:"dependencies,omitempty"`
	RelationType string      `json:"relation_type,omitempty"`
	Endpoints    []string    `json:"endpoints,omitempty"`
	Reason       string      `json:"reason"`
}

// SoloEnrollment names the Solo session a creation is enrolled in. Only
// trusted composition builds it, from a begin it delivered itself: neither an
// atom's session label nor any request field selects the session. The
// repository checks the registry binding and that the session is still active.
type SoloEnrollment struct {
	SessionID string
	Binding   string
	Selector  Selector
}

// EnrolledCreator is implemented by an Access whose repository registers
// Solo sessions. CreateEnrolled is Create with the creation enrolled, in its
// own commit transaction, as an effect of the session (solo-operations-v1,
// "Session membership and preview"). A session that is no longer active takes
// no new effect, so the memory is then stored exactly as Create stores it.
type EnrolledCreator interface {
	CreateEnrolled(context.Context, Creation, SoloEnrollment, Admission) (Receipt, error)
}

type MembershipChange struct {
	ObjectID         string `json:"object_id"`
	Scope            string `json:"scope"`
	Active           bool   `json:"active"`
	ExpectedRevision int64  `json:"expected_revision"`
	Reason           string `json:"reason"`
}

type Receipt struct {
	ObjectID string `json:"object_id"`
	Revision int64  `json:"revision"`
}

// Diagnostics reports process-lifetime boundary denials, never hidden object counts.
type Diagnostics struct {
	DeniedOperations      uint64 `json:"denied_operations"`
	StaleHandleRejections uint64 `json:"stale_handle_rejections"`
}

// Embedding binds a computed vector to the exact protected source revision.
type Embedding struct {
	ObjectID       string                     `json:"object_id"`
	SourceRevision int64                      `json:"source_revision"`
	Generation     domain.EmbeddingGeneration `json:"generation"`
	Vector         []float32                  `json:"vector"`
}

type quietMaintenanceKey struct{}

// WithQuietMaintenance marks a derived write (a vector of search by meaning)
// as background maintenance. Trusted composition sets it; the repository then
// refuses the write with busy, under its own write fence, while a Solo
// integrity job can still continue, a restore awaits its disposition or a
// Solo preview is still open. It grants nothing and changes no candidate.
func WithQuietMaintenance(ctx context.Context) context.Context {
	return context.WithValue(ctx, quietMaintenanceKey{}, true)
}

// QuietMaintenance reports whether ctx carries WithQuietMaintenance.
func QuietMaintenance(ctx context.Context) bool {
	quiet, _ := ctx.Value(quietMaintenanceKey{}).(bool)
	return quiet
}

// ConfigurationChange is accepted only by the explicitly composed owner
// management service, never by a caller's read/write request.
type ConfigurationChange struct {
	ExpectedRevision int64         `json:"expected_revision"`
	RegisterScopes   []string      `json:"register_scopes"`
	Policy           Configuration `json:"policy"`
	Actor            string        `json:"actor"`
	Reason           string        `json:"reason"`
}
