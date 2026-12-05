package api

import (
	"context"
	"encoding/json"
	"time"

	"github.com/ajadi/quipu3/internal/clientgrant"
	"github.com/ajadi/quipu3/internal/contextpolicy"
	"github.com/ajadi/quipu3/internal/domain"
	"github.com/ajadi/quipu3/internal/intake"
	"github.com/ajadi/quipu3/internal/retrieval"
	"github.com/ajadi/quipu3/internal/scopepolicy"
)

// ClientCredential comes from trusted local/session composition. Event fields
// and remote request metadata never supply it to this service.
type ClientCredential interface {
	Credential(context.Context) (string, error)
}

type ClientRepository interface {
	AdmitClientIntake(context.Context, string, intake.Parsed, time.Time, scopepolicy.Admission) (intake.Receipt, error)
	AuthorizeClientRead(context.Context, string, string) (clientgrant.ReadAccess, error)
}

type ClientService struct {
	repo        ClientRepository
	credential  ClientCredential
	policy      WritePolicy
	admitIntake func(context.Context, string, intake.Parsed, time.Time, scopepolicy.Admission) (intake.Receipt, error)
	semantic    NotesSemantic
}

func NewClient(repo ClientRepository, credential ClientCredential, policy WritePolicy) (*ClientService, error) {
	if repo == nil || credential == nil {
		return nil, domain.Invalid("trusted client repository and credential provider are required")
	}
	if policy == nil {
		policy = CredentialPolicy{}
	}
	return &ClientService{repo: repo, credential: credential, policy: policy, admitIntake: repo.AdmitClientIntake}, nil
}

// NewReportedNotesClient selects the separate server's note-completion profile.
func NewReportedNotesClient(repo ClientRepository, credential ClientCredential, policy WritePolicy) (*ClientService, error) {
	client, err := NewClient(repo, credential, policy)
	if err != nil {
		return nil, err
	}
	r, ok := repo.(interface {
		AdmitReportedIntake(context.Context, string, intake.Parsed, time.Time, scopepolicy.Admission) (intake.Receipt, error)
	})
	if !ok {
		return nil, domain.NotAvailable("reported note completion")
	}
	client.admitIntake = r.AdmitReportedIntake
	return client, nil
}

func (s *ClientService) token(ctx context.Context) (string, error) {
	token, err := s.credential.Credential(ctx)
	if err != nil || token == "" {
		return "", domain.Fail("policy_rejected", "authenticated client credential is required")
	}
	return token, nil
}

func (s *ClientService) Intake(ctx context.Context, raw []byte) (intake.Receipt, error) {
	var zero intake.Receipt
	token, err := s.token(ctx)
	if err != nil {
		return zero, err
	}
	p, err := CheckIntakeEnvelope(ctx, s.policy, raw)
	if err != nil {
		return zero, err
	}
	admit := (&AuthorizedService{policy: s.policy}).admitFinal
	receipt, err := s.admitIntake(ctx, token, p, time.Now().UTC(), admit)
	if err == nil && s.semantic != nil {
		s.semantic.Wake()
	}
	return receipt, err
}

func (s *ClientService) PrepareRead(ctx context.Context, project string) (clientgrant.ReadAccess, error) {
	token, err := s.token(ctx)
	if err != nil {
		return nil, err
	}
	return s.repo.AuthorizeClientRead(ctx, token, project)
}

// DeliverRead gives the sink the earlier of the client and scope lease
// deadlines. The sink must publish atomically before that boundary.
func (s *ClientService) DeliverRead(ctx context.Context, project string, query scopepolicy.Query, sink func([]byte, time.Time) error) error {
	return s.DeliverOperation(ctx, project, "get", query, sink)
}

type ClientOperationRepository interface {
	AuthorizeClientOperation(context.Context, string, string, string) (clientgrant.ReadAccess, error)
}

// DeliverOperation preserves the project-only grant boundary for basic remote
// reads. Advanced search plans remain a separate explicit capability.
func (s *ClientService) DeliverOperation(ctx context.Context, project, operation string, query scopepolicy.Query, sink func([]byte, time.Time) error) error {
	if sink == nil {
		return domain.Invalid("a publication sink is required")
	}
	var access clientgrant.ReadAccess
	var err error
	if operation == "get" {
		access, err = s.PrepareRead(ctx, project)
	} else {
		repo, ok := s.repo.(ClientOperationRepository)
		if !ok {
			return domain.NotAvailable("client read operation")
		}
		var token string
		token, err = s.token(ctx)
		if err == nil {
			access, err = repo.AuthorizeClientOperation(ctx, token, project, operation)
		}
	}
	if err != nil {
		return err
	}
	result, err := access.Read(ctx, query)
	if err != nil {
		return err
	}
	return access.PublishBefore(ctx, func(deadline time.Time) error {
		payload, e := json.Marshal(result)
		if e != nil {
			return e
		}
		return sink(payload, deadline)
	})
}

type ClientContextRepository interface {
	DeliverClientContextPacket(context.Context, string, string, contextpolicy.Entry, retrieval.ContextProfile, func(context.Context, []byte) error) error
}

// DeliverContextPacket preserves the grant-aware Store publication boundary.
// project is fixed by trusted client/remote composition, never inferred from a
// prompt, client-claimed actor or owner identity in the JSON request.
func (s *ClientService) DeliverContextPacket(ctx context.Context, project string, entry contextpolicy.Entry, profile retrieval.ContextProfile, sink func(context.Context, []byte) error) error {
	token, err := s.token(ctx)
	if err != nil {
		return err
	}
	repo, ok := s.repo.(ClientContextRepository)
	if !ok {
		return domain.NotAvailable("client Context Packet delivery")
	}
	return repo.DeliverClientContextPacket(ctx, token, project, entry, profile, sink)
}

type ClientGrantRepository interface {
	IssueClientGrant(context.Context, string, clientgrant.Spec, time.Time, scopepolicy.Admission) (string, error)
	RevokeClientGrant(context.Context, string, string, time.Time, scopepolicy.Admission) error
}

type ClientWorkingContextRepository interface {
	DeliverClientWorkingContext(context.Context, string, string, retrieval.WorkingContextResume, func(context.Context, []byte) error) error
}

// DeliverWorkingContext retains the client's project restriction through resume
// and synchronous publication, including explicit refresh after revision changes.
func (s *ClientService) DeliverWorkingContext(ctx context.Context, project string, request retrieval.WorkingContextResume, sink func(context.Context, []byte) error) error {
	token, err := s.token(ctx)
	if err != nil {
		return err
	}
	repo, ok := s.repo.(ClientWorkingContextRepository)
	if !ok {
		return domain.NotAvailable("client working context delivery")
	}
	return repo.DeliverClientWorkingContext(ctx, token, project, request, sink)
}

func (s *AuthorizedService) clientGrantOwner(ctx context.Context) (string, ClientGrantRepository, error) {
	principal, err := s.principal(ctx)
	if err != nil {
		return "", nil, err
	}
	owner, err := s.auth.Owner(ctx)
	if err != nil || !owner {
		return "", nil, domain.Fail("policy_rejected", "authenticated owner authority is required")
	}
	repo, ok := s.repo.(ClientGrantRepository)
	if !ok {
		return "", nil, domain.Fail("not_available", "client grant management is unavailable")
	}
	return principal, repo, nil
}

func (s *AuthorizedService) IssueClientGrant(ctx context.Context, spec clientgrant.Spec) (string, error) {
	principal, repo, err := s.clientGrantOwner(ctx)
	if err != nil {
		return "", err
	}
	if err = s.admit(ctx, struct {
		Owner string           `json:"owner"`
		Spec  clientgrant.Spec `json:"spec"`
	}{principal, spec}); err != nil {
		return "", err
	}
	return repo.IssueClientGrant(ctx, principal, spec, time.Now().UTC(), s.admitFinal)
}

func (s *AuthorizedService) RevokeClientGrant(ctx context.Context, grantID string) error {
	principal, repo, err := s.clientGrantOwner(ctx)
	if err != nil {
		return err
	}
	if err = s.admit(ctx, struct {
		Owner   string `json:"owner"`
		GrantID string `json:"grant_id"`
	}{principal, grantID}); err != nil {
		return err
	}
	return repo.RevokeClientGrant(ctx, principal, grantID, time.Now().UTC(), s.admitFinal)
}

// IssueClientGrantWithReceipt is local-owner-only server composition, not a
// remote route. It preserves the ordinary owner, WritePolicy and grant checks.
func (s *AuthorizedService) IssueClientGrantWithReceipt(ctx context.Context, spec clientgrant.Spec, prepare func(string) error) (string, error) {
	principal, repo, err := s.clientGrantOwner(ctx)
	if err != nil {
		return "", err
	}
	if prepare == nil {
		return "", domain.Invalid("a durable grant receipt callback is required")
	}
	if err = s.admit(ctx, struct {
		Owner string           `json:"owner"`
		Spec  clientgrant.Spec `json:"spec"`
	}{principal, spec}); err != nil {
		return "", err
	}
	prepared, ok := repo.(interface {
		IssueClientGrantWithReceipt(context.Context, string, clientgrant.Spec, time.Time, scopepolicy.Admission, func(string) error) (string, error)
	})
	if !ok {
		return "", domain.NotAvailable("durable client grant preparation is unavailable")
	}
	return prepared.IssueClientGrantWithReceipt(ctx, principal, spec, time.Now().UTC(), s.admitFinal, prepare)
}
