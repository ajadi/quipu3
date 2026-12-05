package embed

import (
	"context"
	"errors"

	"github.com/ajadi/quipu3/internal/domain"
)

// ReindexStore is the bounded persistence lifecycle used by an embedding adapter.
// It deliberately contains no search/read method: TASK-032 may build and activate a
// replacement generation, but TASK-033 remains the owner of retrieval composition.
type ReindexStore interface {
	StartReindex(context.Context, domain.EmbeddingIdentity) (domain.EmbeddingGeneration, error)
	NextReindexItem(context.Context, domain.EmbeddingGeneration) (domain.EmbeddingReindexItem, bool, error)
	PutReindexEmbedding(context.Context, domain.EmbeddingGeneration, domain.EmbeddingReindexItem, []float32) error
	ActivateReindex(context.Context, domain.EmbeddingGeneration) (domain.EmbeddingGeneration, error)
}

// Reindex runs a single adapter against the durable, restartable work list. It embeds
// documents only, never queries, and retries a conflict only after Store has made the
// changed source revision pending again. The adapter identity is fixed before any
// work starts, so a resumed generation cannot silently switch model, export,
// tokenizer/preparation, dimensions, or adapter contract.
func Reindex(ctx context.Context, store ReindexStore, adapter Adapter) (domain.EmbeddingGeneration, error) {
	var generation domain.EmbeddingGeneration
	if store == nil {
		return generation, domain.Invalid("reindex store is required")
	}
	if adapter == nil {
		return generation, domain.Invalid("embedding adapter is required")
	}
	identity := adapter.Identity()
	if err := identity.Validate(); err != nil {
		return generation, err
	}
	generation, err := store.StartReindex(ctx, identity)
	if err != nil {
		return generation, err
	}
	for {
		if err := ctx.Err(); err != nil {
			return generation, err
		}
		item, ok, err := store.NextReindexItem(ctx, generation)
		if err != nil {
			return generation, err
		}
		if !ok {
			activated, err := store.ActivateReindex(ctx, generation)
			if isReindexConflict(err) {
				continue
			}
			return activated, err
		}
		vector, err := adapter.EmbedDocument(ctx, item.Content)
		if err != nil {
			return generation, err
		}
		if err = store.PutReindexEmbedding(ctx, generation, item, vector); err != nil {
			if isReindexConflict(err) {
				continue
			}
			return generation, err
		}
	}
}

func isReindexConflict(err error) bool {
	var problem *domain.Error
	return errors.As(err, &problem) && problem.Code == "conflict"
}
