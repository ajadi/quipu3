package api

import (
	"context"
	"github.com/ajadi/quipu3/internal/domain"
	"github.com/ajadi/quipu3/internal/memoryquery"
)

type clientNotesRepository interface {
	DeliverClientNotesQuery(context.Context, string, string, memoryquery.Request, func(context.Context, []byte) error) error
}

type clientNotesSemanticRepository interface {
	DeliverClientNotesSemanticQuery(context.Context, string, string, memoryquery.Request, []float32, func(owner, project, evidence string) ([]float32, bool), func(context.Context, []byte) error) error
}

// NotesSemantic is the optional RAM-only semantic stage of reported-note
// search. QueryVector reports false whenever no model is usable; search then
// stays exact-then-lexical. NoteVector is consulted by the store only for
// heads that already passed authorization.
type NotesSemantic interface {
	QueryVector(context.Context, string) ([]float32, bool)
	NoteVector(owner, project, evidence string) ([]float32, bool)
	Wake()
}

// UseNotesSemantic attaches the semantic stage to this client's note search
// and asks it to index newly admitted notes. A nil stage disables it.
func (s *ClientService) UseNotesSemantic(semantic NotesSemantic) { s.semantic = semantic }

func (s *ClientService) DeliverNotesQuery(ctx context.Context, project string, raw []byte, sink func(context.Context, []byte) error) error {
	if sink == nil {
		return domain.Invalid("notes publication sink is required")
	}
	token, err := s.token(ctx)
	if err != nil {
		return err
	}
	request, err := memoryquery.Parse(raw)
	if err != nil {
		return err
	}
	if request.Selector.CurrentProject != project || len(request.Selector.RelatedScopes) != 0 {
		return domain.Fail("policy_rejected", "client notes require their configured project")
	}
	// The query is embedded before the store takes its authority lock and
	// transaction. An exact ID is never embedded.
	if s.semantic != nil && domain.ValidateID(request.Text) != nil {
		if repo, ok := s.repo.(clientNotesSemanticRepository); ok {
			if vector, ok := s.semantic.QueryVector(ctx, request.Text); ok {
				return repo.DeliverClientNotesSemanticQuery(ctx, token, project, request, vector, s.semantic.NoteVector, sink)
			}
		}
	}
	repo, ok := s.repo.(clientNotesRepository)
	if !ok {
		return domain.NotAvailable("client notes query is unavailable")
	}
	return repo.DeliverClientNotesQuery(ctx, token, project, request, sink)
}
