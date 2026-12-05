package api

import (
	"context"

	"github.com/ajadi/quipu3/internal/domain"
	"github.com/ajadi/quipu3/internal/scopepolicy"
)

type episodeRepository interface {
	CreateEpisode(context.Context, string, *scopepolicy.Selector, domain.EpisodeCreate, scopepolicy.Admission) (domain.EpisodeReceipt, error)
	AppendEpisode(context.Context, string, *scopepolicy.Selector, domain.EpisodeAppend, scopepolicy.Admission) (domain.EpisodeReceipt, error)
	DeliverEpisode(context.Context, string, *scopepolicy.Selector, domain.EpisodeQuery, func([]byte) error) error
}

func (s *AuthorizedService) episodeRepository() (episodeRepository, error) {
	repo, ok := s.repo.(episodeRepository)
	if !ok {
		return nil, domain.Fail("not_available", "resumable episodes are unavailable for this repository")
	}
	return repo, nil
}

func (s *AuthorizedService) CreateEpisode(ctx context.Context, selector *scopepolicy.Selector, request domain.EpisodeCreate) (domain.EpisodeReceipt, error) {
	var zero domain.EpisodeReceipt
	principal, err := s.principal(ctx)
	if err != nil {
		return zero, err
	}
	request, err = domain.NormalizeEpisodeCreate(request)
	if err != nil {
		return zero, err
	}
	if err = s.admit(ctx, struct {
		Selector *scopepolicy.Selector `json:"selector"`
		Request  domain.EpisodeCreate  `json:"request"`
	}{selector, request}); err != nil {
		return zero, err
	}
	repo, err := s.episodeRepository()
	if err != nil {
		return zero, err
	}
	return repo.CreateEpisode(ctx, principal, selector, request, s.admitFinal)
}

func (s *AuthorizedService) AppendEpisode(ctx context.Context, selector *scopepolicy.Selector, request domain.EpisodeAppend) (domain.EpisodeReceipt, error) {
	var zero domain.EpisodeReceipt
	principal, err := s.principal(ctx)
	if err != nil {
		return zero, err
	}
	request, err = domain.NormalizeEpisodeAppend(request)
	if err != nil {
		return zero, err
	}
	if err = s.admit(ctx, struct {
		Selector *scopepolicy.Selector `json:"selector"`
		Request  domain.EpisodeAppend  `json:"request"`
	}{selector, request}); err != nil {
		return zero, err
	}
	repo, err := s.episodeRepository()
	if err != nil {
		return zero, err
	}
	return repo.AppendEpisode(ctx, principal, selector, request, s.admitFinal)
}

// DeliverEpisode keeps current own/source authority fenced through the sink.
func (s *AuthorizedService) DeliverEpisode(ctx context.Context, selector *scopepolicy.Selector, query domain.EpisodeQuery, sink func([]byte) error) error {
	if sink == nil {
		return domain.Invalid("an episode publication sink is required")
	}
	principal, err := s.principal(ctx)
	if err != nil {
		return err
	}
	query, err = domain.NormalizeEpisodeQuery(query)
	if err != nil {
		return err
	}
	repo, err := s.episodeRepository()
	if err != nil {
		return err
	}
	return repo.DeliverEpisode(ctx, principal, selector, query, sink)
}
