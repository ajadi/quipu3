package mcp

import (
	"context"

	"github.com/ajadi/quipu3/internal/domain"
	protocol "github.com/modelcontextprotocol/go-sdk/mcp"
)

func addKnowledgeAuditTool(server *protocol.Server, publications *publications, local bool, deliver func(context.Context, domain.KnowledgeAuditRequest, func(context.Context, []byte) error) error) {
	operations := "retrieve and report"
	if local {
		operations += ", or list and prune (owner only). Prune uses a command UUID and an explicit before timestamp"
	}
	protocol.AddTool(server, &protocol.Tool{Name: "quipu_knowledge_audit", Description: "Knowledge audit v1: " + operations + ". Retrieve a current accepted Knowledge version by UUID and provide an opaque run UUID. A delivery ID records an offer; published_at on the owner list confirms server publication only, not use. Report your action UUID and the exact run, delivery, Knowledge ID and revision, with use=used or not_used. Omit free text. Local calls require a project scope; shared calls use the authenticated grant project."}, func(ctx context.Context, call *protocol.CallToolRequest, _ domain.KnowledgeAuditRequest) (*protocol.CallToolResult, any, error) {
		var r domain.KnowledgeAuditRequest
		if err := domain.DecodeExactJSON(call.Params.Arguments, &r, 4096); err != nil {
			return toolError(domain.Invalid("invalid Knowledge audit request"))
		}
		if err := r.Validate(); err != nil {
			return toolError(err)
		}
		return publications.deferCall(ctx, func(work context.Context, sink func([]byte) error) error {
			return deliver(work, r, func(publication context.Context, raw []byte) error {
				if local {
					return publishStdioContext(publication, sink, raw)
				}
				return publishHTTPContext(publication, sink, raw)
			})
		})
	})
}
