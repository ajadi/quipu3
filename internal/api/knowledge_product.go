package api

import (
	"context"
	"encoding/json"

	"github.com/ajadi/quipu3/internal/domain"
	"github.com/ajadi/quipu3/internal/scopepolicy"
)

// DeliverKnowledgeProduct resolves a live reference under the reserved read fence.
// The sink consumes synchronously, honors its context and does not reenter Store.
func (s *AuthorizedService) DeliverKnowledgeProduct(ctx context.Context, selector *scopepolicy.Selector, query domain.KnowledgeProductQuery, sink func(context.Context, []byte) error) error {
	if sink == nil {
		return domain.Invalid("a Knowledge product publication sink is required")
	}
	query, err := domain.NormalizeKnowledgeProductQuery(query)
	if err != nil {
		return err
	}
	return s.DeliverKnowledge(ctx, selector, domain.KnowledgeQuery{Version: domain.KnowledgeVersion, KnowledgeID: query.KnowledgeID}, func(work context.Context, raw []byte) error {
		if err := work.Err(); err != nil {
			return err
		}
		var view domain.KnowledgeView
		if err := json.Unmarshal(raw, &view); err != nil {
			return domain.Fail("not_available", "Knowledge product is unavailable")
		}
		if view.Role != domain.RoleKnowledge || view.Status != "accepted" || view.Freshness != "current" || view.Body == nil || (query.ExpectedRevision != 0 && query.ExpectedRevision != view.Revision) {
			return domain.Fail("not_available", "Knowledge product is unavailable")
		}
		if (query.Product == "summary" && view.Body.MemoryClass != "semantic") || (query.Product == "procedure" && view.Body.MemoryClass != "procedural") {
			return domain.Fail("not_available", "Knowledge product is unavailable")
		}
		output, err := json.Marshal(domain.KnowledgeProduct{Version: domain.KnowledgeVersion, Product: query.Product, Knowledge: view})
		if err != nil || len(output) > domain.MaxKnowledgeOutput {
			return domain.Fail("not_available", "Knowledge product is unavailable")
		}
		if err := work.Err(); err != nil {
			return err
		}
		return sink(work, output)
	})
}
