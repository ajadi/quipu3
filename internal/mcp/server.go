// Package mcp translates the five MCP capabilities to the shared memory service.
package mcp

import (
	"context"
	"encoding/json"
	"time"

	"github.com/ajadi/quipu3/internal/api"
	"github.com/ajadi/quipu3/internal/domain"
	protocol "github.com/modelcontextprotocol/go-sdk/mcp"
)

const Version = "0.0.1-dev"

type writeArgs struct {
	Content     string            `json:"content"`
	MemoryClass string            `json:"memory_class,omitempty"`
	Kind        string            `json:"kind,omitempty"`
	SessionID   string            `json:"session_id,omitempty"`
	Tags        []string          `json:"tags,omitempty"`
	Confidence  *float64          `json:"confidence,omitempty"`
	Importance  *float64          `json:"importance,omitempty"`
	Provenance  domain.Provenance `json:"provenance,omitempty"`
	ValidFrom   *time.Time        `json:"valid_from,omitempty"`
	ValidUntil  *time.Time        `json:"valid_until,omitempty"`
}

type searchArgs struct {
	Query       string   `json:"query"`
	Limit       *int     `json:"limit,omitempty"`
	MemoryClass string   `json:"memory_class,omitempty"`
	Kind        string   `json:"kind,omitempty"`
	SessionID   string   `json:"session_id,omitempty"`
	Tags        []string `json:"tags,omitempty"`
}

func toolError(err error) (*protocol.CallToolResult, any, error) {
	e := api.PublicError(err)
	return &protocol.CallToolResult{IsError: true}, map[string]any{"error": e}, nil
}

func New(service *api.Service, scope domain.Scope) (*protocol.Server, error) {
	if err := scope.Validate(); err != nil {
		return nil, err
	}
	server := protocol.NewServer(&protocol.Implementation{Name: "quipu3", Version: Version + "+mcp.v1"}, nil)
	// The SDK validates schemas before calling typed handlers. Normalize those
	// errors too, without returning rejected argument values to the client.
	server.AddReceivingMiddleware(func(next protocol.MethodHandler) protocol.MethodHandler {
		return func(ctx context.Context, method string, req protocol.Request) (protocol.Result, error) {
			result, err := next(ctx, method, req)
			if call, ok := result.(*protocol.CallToolResult); ok && call.IsError && call.StructuredContent == nil {
				payload := map[string]any{"error": api.PublicError(domain.Invalid("arguments do not match the tool schema"))}
				data, _ := json.Marshal(payload)
				call.Content = []protocol.Content{&protocol.TextContent{Text: string(data)}}
				call.StructuredContent = payload
			}
			return result, err
		}
	})
	protocol.AddTool(server, &protocol.Tool{Name: "quipu_write", Description: "Store a scoped memory atom. Classification and provenance are explicit; credential patterns are rejected."}, func(ctx context.Context, _ *protocol.CallToolRequest, args writeArgs) (*protocol.CallToolResult, any, error) {
		a, err := service.Write(ctx, domain.WriteRequest{Scope: scope, Content: args.Content, MemoryClass: args.MemoryClass, Kind: args.Kind, SessionID: args.SessionID, Tags: args.Tags, Confidence: args.Confidence, Importance: args.Importance, Provenance: args.Provenance, ValidFrom: args.ValidFrom, ValidUntil: args.ValidUntil})
		if err != nil {
			return toolError(err)
		}
		return nil, map[string]any{"atom": a}, nil
	})
	protocol.AddTool(server, &protocol.Tool{Name: "quipu_search", Description: "Lexical FTS5 search in the bound scope. Semantic/vector retrieval is not active in M1."}, func(ctx context.Context, _ *protocol.CallToolRequest, args searchArgs) (*protocol.CallToolResult, any, error) {
		limit := 10
		if args.Limit != nil {
			limit = *args.Limit
			if limit < 1 {
				return toolError(domain.Invalid("limit must be between 1 and 100"))
			}
		}
		hits, err := service.Search(ctx, domain.SearchRequest{Scope: scope, Query: args.Query, Limit: limit, MemoryClass: args.MemoryClass, Kind: args.Kind, SessionID: args.SessionID, Tags: args.Tags})
		if err != nil {
			return toolError(err)
		}
		return nil, map[string]any{"results": hits, "retrieval": "lexical"}, nil
	})
	protocol.AddTool(server, &protocol.Tool{Name: "quipu_get", Description: "Get an atom by UUID, restricted to the bound scope."}, func(ctx context.Context, _ *protocol.CallToolRequest, args struct {
		ID string `json:"id"`
	}) (*protocol.CallToolResult, any, error) {
		a, err := service.Get(ctx, scope, args.ID)
		if err != nil {
			return toolError(err)
		}
		return nil, map[string]any{"atom": a}, nil
	})
	protocol.AddTool(server, &protocol.Tool{Name: "quipu_prime", Description: "Context Builder capability; unavailable until M5. Returns not_available, not a memory bundle."}, func(_ context.Context, _ *protocol.CallToolRequest, args struct {
		SessionID   string `json:"session_id,omitempty"`
		CurrentTask string `json:"current_task,omitempty"`
		TokenBudget *int   `json:"token_budget,omitempty"`
	}) (*protocol.CallToolResult, any, error) {
		if args.TokenBudget != nil && *args.TokenBudget < 1 {
			return toolError(domain.Invalid("token_budget must be positive"))
		}
		return toolError(domain.NotAvailable("prime"))
	})
	protocol.AddTool(server, &protocol.Tool{Name: "quipu_graph", Description: "Scoped Graph v2 capability; unavailable until M6. Returns not_available, not an empty graph."}, func(_ context.Context, _ *protocol.CallToolRequest, args struct {
		Entity    string     `json:"entity"`
		MaxDepth  *int       `json:"max_depth,omitempty"`
		EdgeTypes []string   `json:"edge_types,omitempty"`
		AsOf      *time.Time `json:"as_of,omitempty"`
	}) (*protocol.CallToolResult, any, error) {
		if args.Entity == "" {
			return toolError(domain.Invalid("entity is required"))
		}
		if args.MaxDepth != nil && (*args.MaxDepth < 0 || *args.MaxDepth > 10) {
			return toolError(domain.Invalid("max_depth must be between 0 and 10"))
		}
		return toolError(domain.NotAvailable("graph"))
	})
	return server, nil
}
