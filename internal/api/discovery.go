package api

import (
	"context"

	"github.com/ajadi/quipu3/internal/domain"
)

// DiscoveryRequest names an expected binding, never a grant or a store location.
type DiscoveryRequest struct {
	CoreID    string `json:"core_id"`
	ProjectID string `json:"project_id"`
}

// Discovery is the versioned, verified binding of one project to this Core.
// It deliberately contains no filesystem location, connection secret or scope grant.
type Discovery struct {
	Version   int    `json:"version"`
	CoreID    string `json:"core_id"`
	ProjectID string `json:"project_id"`
}

type identityRepository interface {
	Identity() string
	HasProject(context.Context, string) (bool, error)
}

// Discover checks a binding against an already selected repository. The caller
// owns that repository's local ownership/authentication boundary. This management
// operation must not be published as an unauthenticated network endpoint and does
// not authorize memory reads, enumerate projects, register a project or open a store.
func (s *Service) Discover(ctx context.Context, request DiscoveryRequest) (Discovery, error) {
	var zero Discovery
	if err := ctx.Err(); err != nil {
		return zero, err
	}
	if domain.ValidateID(request.CoreID) != nil || (domain.Scope{Mode: "project", ProjectID: request.ProjectID}).Validate() != nil {
		return zero, domain.Invalid("discovery requires a valid Core and project identity")
	}
	repo, ok := s.repo.(identityRepository)
	if !ok {
		return zero, domain.Fail("not_available", "Core discovery is unavailable for this repository")
	}
	if repo.Identity() != request.CoreID {
		return zero, domain.Invalid("project configuration does not match the selected Core identity")
	}
	registered, err := repo.HasProject(ctx, request.ProjectID)
	if err != nil {
		return zero, err
	}
	if err = ctx.Err(); err != nil {
		return zero, err
	}
	if !registered {
		return zero, domain.Fail("not_initialized", "project identity is not registered in the selected Core; run init")
	}
	return Discovery{Version: 1, CoreID: request.CoreID, ProjectID: request.ProjectID}, nil
}
