package api

import (
	"context"
	"encoding/json"

	"github.com/ajadi/quipu3/internal/domain"
	"github.com/ajadi/quipu3/internal/intake"
	"github.com/ajadi/quipu3/internal/memorypolicy"
	"github.com/ajadi/quipu3/internal/scopepolicy"
)

type memoryIngestRepository interface {
	AdmitMemoryIngest(context.Context, string, string, intake.Parsed, []string, memorypolicy.Configuration, scopepolicy.Admission) (memorypolicy.Response, error)
	ProcessMemoryPolicy(context.Context, string, memorypolicy.Configuration, scopepolicy.Admission) (memorypolicy.Effect, bool, error)
}

// MemoryIngestService binds the event namespace, current project and policy to
// trusted composition. Request actor/context hints cannot provide credentials,
// replacement authority, interpretation rules, or broader memberships.
type MemoryIngestService struct {
	authorized *AuthorizedService
	repo       memoryIngestRepository
	source     string
	config     memorypolicy.Configuration
}

func NewMemoryIngest(authorized *AuthorizedService, source string, config memorypolicy.Configuration) (*MemoryIngestService, error) {
	if authorized == nil || config.Validate() != nil || source == "" {
		return nil, domain.Invalid("trusted memory ingest composition is required")
	}
	repo, ok := authorized.repo.(memoryIngestRepository)
	if !ok {
		return nil, domain.Fail("not_available", "memory ingest repository is unavailable")
	}
	// Configuration is an immutable private copy. A changed rule set requires a
	// new configured service; durable binding detects reuse of its old revision.
	encoded, err := json.Marshal(config)
	if err != nil {
		return nil, err
	}
	var frozen memorypolicy.Configuration
	if err = json.Unmarshal(encoded, &frozen); err != nil {
		return nil, err
	}
	return &MemoryIngestService{authorized, repo, source, frozen}, nil
}

func (s *MemoryIngestService) Ingest(ctx context.Context, raw []byte) (memorypolicy.Response, error) {
	principal, err := s.authorized.principal(ctx)
	if err != nil {
		return memorypolicy.Response{}, err
	}
	request, parsed, err := memorypolicy.Parse(raw)
	if err != nil {
		return memorypolicy.Response{}, err
	}
	return s.repo.AdmitMemoryIngest(ctx, principal, s.source, parsed, request.Memberships, s.config, s.authorized.admitFinal)
}

func (s *MemoryIngestService) Process(ctx context.Context) (memorypolicy.Effect, bool, error) {
	principal, err := s.authorized.principal(ctx)
	if err != nil {
		return memorypolicy.Effect{}, false, err
	}
	return s.repo.ProcessMemoryPolicy(ctx, principal, s.config, s.authorized.admitFinal)
}
