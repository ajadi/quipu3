package mcp

import (
	"context"

	"github.com/ajadi/quipu3/internal/api"
	"github.com/ajadi/quipu3/internal/domain"
	"github.com/ajadi/quipu3/internal/scopepolicy"
	protocol "github.com/modelcontextprotocol/go-sdk/mcp"
)

func (s *AuthorizedServer) registerProcedureTools(service *api.AuthorizedService) {
	protocol.AddTool(s.server, &protocol.Tool{Name: "quipu_procedure_propose", Description: "Propose or revise a procedure from exact verified Episode sources and environment. Returns a candidate receipt; structural validity does not establish approval. Requires explicit-tools/v2 and procedure v1."}, func(ctx context.Context, _ *protocol.CallToolRequest, args struct {
		Version  string                   `json:"version"`
		Selector scopepolicy.Selector     `json:"selector"`
		Request  domain.ProcedureProposal `json:"request"`
	}) (*protocol.CallToolResult, any, error) {
		if err := validExplicitVersion(args.Version); err != nil {
			return toolError(err)
		}
		return s.publications.deferCall(ctx, func(ctx context.Context, sink func([]byte) error) error {
			return service.DeliverProcedureProposal(ctx, &args.Selector, args.Request, func(_ context.Context, payload []byte) error { return sink(payload) })
		})
	})
	protocol.AddTool(s.server, &protocol.Tool{Name: "quipu_procedure_decide", Description: "Approve, review or withdraw an exact procedure revision with trusted owner authority. Approval requires current passed verification. Requires explicit-tools/v2 and procedure v1."}, func(ctx context.Context, _ *protocol.CallToolRequest, args struct {
		Version  string                   `json:"version"`
		Selector scopepolicy.Selector     `json:"selector"`
		Request  domain.ProcedureDecision `json:"request"`
	}) (*protocol.CallToolResult, any, error) {
		if err := validExplicitVersion(args.Version); err != nil {
			return toolError(err)
		}
		return s.publications.deferCall(ctx, func(ctx context.Context, sink func([]byte) error) error {
			return service.DeliverProcedureDecision(ctx, &args.Selector, args.Request, func(_ context.Context, payload []byte) error { return sink(payload) })
		})
	})
	protocol.AddTool(s.server, &protocol.Tool{Name: "quipu_procedure_environment_advance", Description: "Bootstrap or advance the project environment with trusted owner authority and an exact expected revision. Changes invalidate old procedure applicability; this does not verify or approve a recipe. Requires explicit-tools/v2 and environment v1."}, func(ctx context.Context, _ *protocol.CallToolRequest, args struct {
		Version  string                             `json:"version"`
		Selector scopepolicy.Selector               `json:"selector"`
		Request  domain.ProcedureEnvironmentAdvance `json:"request"`
	}) (*protocol.CallToolResult, any, error) {
		if err := validExplicitVersion(args.Version); err != nil {
			return toolError(err)
		}
		return s.publications.deferCall(ctx, func(ctx context.Context, sink func([]byte) error) error {
			return service.DeliverProcedureEnvironment(ctx, &args.Selector, args.Request, func(_ context.Context, payload []byte) error { return sink(payload) })
		})
	})
	protocol.AddTool(s.server, &protocol.Tool{Name: "quipu_procedure_get", Description: "Read an exact current procedure revision with its approval state, checks, exceptions and environment. Stale or withdrawn procedures are unavailable; candidates remain explicitly unapproved. Requires explicit-tools/v2."}, func(ctx context.Context, _ *protocol.CallToolRequest, args struct {
		Version  string               `json:"version"`
		Selector scopepolicy.Selector `json:"selector"`
		ID       string               `json:"id"`
		Revision int                  `json:"revision"`
	}) (*protocol.CallToolResult, any, error) {
		if err := validExplicitVersion(args.Version); err != nil {
			return toolError(err)
		}
		return s.publications.deferCall(ctx, func(ctx context.Context, sink func([]byte) error) error {
			return service.DeliverProcedure(ctx, &args.Selector, args.ID, args.Revision, func(_ context.Context, payload []byte) error { return sink(payload) })
		})
	})
}
