package api

import (
	"bytes"
	"context"
	"encoding/json"
	"reflect"
	"sync"
	"time"

	"github.com/ajadi/quipu3/internal/domain"
	"github.com/ajadi/quipu3/internal/maintenance"
	"github.com/ajadi/quipu3/internal/scopepolicy"
)

// Authenticator is supplied by trusted composition. JSON selectors and request
// fields cannot supply principal identity or owner authority. Transport adapters
// must bind this to verified local/session credentials before exposing the API.
type Authenticator interface {
	Principal(context.Context) (string, error)
	Owner(context.Context) (bool, error)
}

type AuthorizedRepository interface {
	Authorize(context.Context, string, *scopepolicy.Selector, string) (scopepolicy.Access, error)
	ConfigureAuthorization(context.Context, scopepolicy.ConfigurationChange, scopepolicy.Admission) (int64, error)
}

type AuthorizedService struct {
	repo        AuthorizedRepository
	auth        Authenticator
	policy      WritePolicy
	maintenance *maintenance.Registry
	semantic    *semanticCandidateComposition
	erasure     *erasureComposition
	solo        *soloOperationsComposition
	meaning     *meaningComposition
	// writes orders the Write calls of every client of this service, and the
	// vector writes of the meaning index.
	writes sync.Mutex
}

func NewAuthorized(repo AuthorizedRepository, auth Authenticator, policy WritePolicy) (*AuthorizedService, error) {
	if repo == nil || auth == nil {
		return nil, domain.Invalid("trusted repository and authenticator are required")
	}
	if policy == nil {
		policy = CredentialPolicy{}
	}
	return &AuthorizedService{repo: repo, auth: auth, policy: policy}, nil
}

func (s *AuthorizedService) principal(ctx context.Context) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	principal, err := s.auth.Principal(ctx)
	if err != nil {
		return "", domain.Fail("policy_rejected", "authentication failed")
	}
	if !scopepolicy.Text(principal) {
		return "", domain.Invalid("authenticated principal is required")
	}
	return principal, nil
}

// Admit metadata along with content; identifiers, reason/evidence and labels are
// durable candidates too. Policy may reject, but cannot rewrite authority fields.
func (s *AuthorizedService) admit(ctx context.Context, candidate any) error {
	payload, err := json.Marshal(candidate)
	if err != nil || len(payload) > domain.MaxContentBytes {
		return domain.Invalid("candidate exceeds bounded policy envelope")
	}
	request, err := domain.NormalizeWrite(domain.WriteRequest{Scope: domain.Scope{Mode: "global"}, Content: string(payload)})
	if err != nil {
		return err
	}
	checked, err := s.policy.Check(ctx, request)
	if err != nil {
		return err
	}
	if !reflect.DeepEqual(request, checked) {
		return domain.Fail("policy_rejected", "policy cannot change authority or metadata fields")
	}
	return nil
}

func (s *AuthorizedService) admitFinal(ctx context.Context, candidate json.RawMessage) error {
	return s.admit(ctx, candidate)
}

// queuedRead deliberately does not embed Access: even a type assertion must not
// recover a mutation capability from the public service's queued handle.
type queuedRead struct{ access scopepolicy.ReadAccess }

func (q *queuedRead) Read(ctx context.Context, query scopepolicy.Query) (scopepolicy.Result, error) {
	return q.access.Read(ctx, query)
}
func (q *queuedRead) Publish(ctx context.Context, sink func() error) error {
	return q.access.Publish(ctx, sink)
}

// Prepare returns an internal queued read handle. It must be revalidated both at
// Read and Publish; an expired/revoked handle never silently reauthorizes itself.
func (s *AuthorizedService) Prepare(ctx context.Context, selector *scopepolicy.Selector, operation string) (scopepolicy.ReadAccess, error) {
	switch operation {
	case "get", "stats", "search", "history", "relation_read", "graph_expand", "context_packet", "delivery", "candidate", "promote", "queued_context":
	default:
		return nil, domain.Fail("policy_rejected", "queued handles support read operations only")
	}
	principal, err := s.principal(ctx)
	if err != nil {
		return nil, err
	}
	access, err := s.repo.Authorize(ctx, principal, selector, operation)
	if err != nil {
		return nil, err
	}
	return &queuedRead{access: access}, nil
}

// Deliver keeps serialization and the actual external sink inside the authority
// publication fence. The sink must complete publication before returning.
func (s *AuthorizedService) Deliver(ctx context.Context, selector *scopepolicy.Selector, operation string, q scopepolicy.Query, sink func([]byte) error) error {
	if sink == nil {
		return domain.Invalid("a publication sink is required")
	}
	access, err := s.Prepare(ctx, selector, operation)
	if err != nil {
		return err
	}
	result, err := access.Read(ctx, q)
	if err != nil {
		return err
	}
	return access.Publish(ctx, func() error {
		payload, e := json.Marshal(result)
		if e != nil {
			return e
		}
		return sink(payload)
	})
}

type AuthorizedWrite struct {
	Selector     *scopepolicy.Selector `json:"selector"`
	Write        domain.WriteRequest   `json:"write"`
	Memberships  []string              `json:"memberships"`
	Sources      []string              `json:"sources,omitempty"`
	Dependencies []scopepolicy.Source  `json:"dependencies,omitempty"`
	RelationType string                `json:"relation_type,omitempty"`
	Endpoints    []string              `json:"endpoints,omitempty"`
	Reason       string                `json:"reason"`
	// CommandID optionally names this write with a client-chosen lowercase
	// UUID: repeating the same write returns its first receipt instead of
	// storing it twice, and a different write under it conflicts
	// (write_replay.go). Absent, the write is exactly as before.
	CommandID string `json:"command_id,omitempty"`
}

// writeResolveAttempts bounds how often one write is resolved again.
const writeResolveAttempts = 8

// Write admits, authorizes and commits one memory. Its authorization is
// resolved first and used in the commit, and every commit on the Core moves
// the authorization epoch, so two writes resolved side by side would refuse
// one another: with several clients on one service (or parallel calls of
// one) the loser would be told to resolve again for no change of policy.
// Writes of this service are therefore taken one at a time, and a write that
// another committer still overtakes (a Solo operation, the State worker) is
// resolved again here, a bounded number of times. The refusal precedes the
// commit, so nothing is written twice. Waiting for the turn is not
// cancellable; it lasts the commits queued ahead, one each.
func (s *AuthorizedService) Write(ctx context.Context, r AuthorizedWrite) (scopepolicy.Receipt, error) {
	s.writes.Lock()
	defer s.writes.Unlock()
	for attempt := 1; ; attempt++ {
		receipt, err := s.write(ctx, r)
		if attempt == writeResolveAttempts || !AuthorizationChanged(err) {
			if err == nil {
				// A new memory is embedded promptly for search by meaning.
				s.meaning.wakeWorker()
			}
			return receipt, err
		}
	}
}

func (s *AuthorizedService) write(ctx context.Context, r AuthorizedWrite) (scopepolicy.Receipt, error) {
	var zero scopepolicy.Receipt
	if r.RelationType == "contradicts" {
		return zero, domain.Invalid("use an explicit contradiction command")
	}
	if r.RelationType == "supersedes" {
		return zero, domain.Invalid("use an explicit supersession command")
	}
	if r.CommandID != "" && domain.ValidateSoloID(r.CommandID) != nil {
		return zero, domain.Invalid("command_id must be a lowercase UUID")
	}
	importanceProvided := r.Write.Importance != nil
	principal, err := s.principal(ctx)
	if err != nil {
		return zero, err
	}
	// The physical compatibility scope is not selectable on this surface.
	if r.Write.Scope != (domain.Scope{}) {
		return zero, domain.Invalid("use explicit memberships instead of physical scope")
	}
	r.Write.Scope = domain.Scope{Mode: "global"}
	r.Write, err = domain.NormalizeWrite(r.Write)
	if err != nil {
		return zero, err
	}
	prePolicyImportance := *r.Write.Importance
	prePolicyReference := r.Write.Provenance.Reference
	prePolicyValue, err := json.Marshal(r.Write.Value)
	if err != nil {
		return zero, err
	}
	checked, err := s.policy.Check(ctx, r.Write)
	if err != nil {
		return zero, err
	}
	if checked.Scope != r.Write.Scope {
		return zero, domain.Fail("policy_rejected", "policy cannot change scope")
	}
	r.Write, err = domain.NormalizeWrite(checked)
	if err != nil {
		return zero, err
	}
	postPolicyValue, err := json.Marshal(r.Write.Value)
	if err != nil {
		return zero, err
	}
	if !bytes.Equal(prePolicyValue, postPolicyValue) || r.Write.Provenance.Reference != prePolicyReference {
		return zero, domain.Fail("policy_rejected", "write policy cannot change value assertions or evidence")
	}
	importanceOrigin := "core_default"
	if importanceProvided {
		importanceOrigin = "caller_asserted"
	}
	if *r.Write.Importance != prePolicyImportance {
		importanceOrigin = "write_policy"
	}
	if err = s.admit(ctx, r); err != nil {
		return zero, err
	}
	op := "write"
	if len(r.Endpoints) > 0 {
		op = "relation_write"
	}
	access, err := s.repo.Authorize(ctx, principal, r.Selector, op)
	if err != nil {
		return zero, err
	}
	id, err := NewID()
	if err != nil {
		return zero, err
	}
	eventID, err := NewID()
	if err != nil {
		return zero, err
	}
	w := r.Write
	now := time.Now().UTC().Truncate(time.Microsecond)
	atom := domain.Atom{ID: id, Scope: w.Scope, Content: w.Content, MemoryClass: w.MemoryClass, Kind: w.Kind, SessionID: w.SessionID, Tags: w.Tags, Confidence: w.Confidence, Importance: *w.Importance, Value: domain.NewValueProfile(w.Value, importanceOrigin, "authenticated_caller", principal, w.Provenance.Reference), Provenance: w.Provenance, CreatedAt: now, UpdatedAt: now, ValidFrom: w.ValidFrom, ValidUntil: w.ValidUntil, Status: "active", Revision: 1}
	creation := scopepolicy.Creation{Atom: atom, EventID: eventID, Memberships: r.Memberships, Sources: r.Sources, Dependencies: r.Dependencies, RelationType: r.RelationType, Endpoints: r.Endpoints, Reason: r.Reason}
	enroll := s.soloEnrollment(ctx, principal, r.Selector)
	if r.CommandID != "" {
		return s.writeOnce(ctx, principal, r.Selector, op, access, creation, r.CommandID, enroll)
	}
	return s.create(ctx, access, creation, enroll)
}

func (s *AuthorizedService) ChangeMembership(ctx context.Context, selector *scopepolicy.Selector, c scopepolicy.MembershipChange) (scopepolicy.Receipt, error) {
	var zero scopepolicy.Receipt
	principal, err := s.principal(ctx)
	if err != nil {
		return zero, err
	}
	if err = s.admit(ctx, struct {
		Selector *scopepolicy.Selector
		Change   scopepolicy.MembershipChange
	}{selector, c}); err != nil {
		return zero, err
	}
	access, err := s.repo.Authorize(ctx, principal, selector, "membership_admin")
	if err != nil {
		return zero, err
	}
	return access.ChangeMembership(ctx, c, s.admitFinal)
}

func (s *AuthorizedService) Configure(ctx context.Context, c scopepolicy.ConfigurationChange) (int64, error) {
	principal, err := s.principal(ctx)
	if err != nil {
		return 0, err
	}
	owner, err := s.auth.Owner(ctx)
	if err != nil || !owner {
		return 0, domain.Fail("policy_rejected", "authenticated owner authority is required")
	}
	if c.Actor != "" && c.Actor != principal {
		return 0, domain.Fail("policy_rejected", "configuration actor cannot be supplied by another principal")
	}
	c.Actor = principal
	if err = s.admit(ctx, c); err != nil {
		return 0, err
	}
	return s.repo.ConfigureAuthorization(ctx, c, s.admitFinal)
}

// Diagnostics requires owner authority from trusted authentication, not a request flag.
func (s *AuthorizedService) Diagnostics(ctx context.Context) (scopepolicy.Diagnostics, error) {
	var zero scopepolicy.Diagnostics
	if _, err := s.principal(ctx); err != nil {
		return zero, err
	}
	owner, err := s.auth.Owner(ctx)
	if err != nil || !owner {
		return zero, domain.Fail("policy_rejected", "authenticated owner authority is required")
	}
	provider, ok := s.repo.(interface {
		AuthorizationDiagnostics(context.Context) (scopepolicy.Diagnostics, error)
	})
	if !ok {
		return zero, domain.Fail("unavailable", "authorization diagnostics are unavailable")
	}
	return provider.AuthorizationDiagnostics(ctx)
}

func (s *AuthorizedService) PutEmbedding(ctx context.Context, selector *scopepolicy.Selector, embedding scopepolicy.Embedding) error {
	principal, err := s.principal(ctx)
	if err != nil {
		return err
	}
	if err = s.admit(ctx, struct {
		Selector  *scopepolicy.Selector
		Embedding scopepolicy.Embedding
	}{selector, embedding}); err != nil {
		return err
	}
	access, err := s.repo.Authorize(ctx, principal, selector, "write")
	if err != nil {
		return err
	}
	return access.PutEmbedding(ctx, embedding, s.admitFinal)
}
