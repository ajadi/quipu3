package mcp

import (
	"bytes"
	"context"
	"encoding/json"
	"io"

	"github.com/ajadi/quipu3/internal/api"
	"github.com/ajadi/quipu3/internal/domain"
	protocol "github.com/modelcontextprotocol/go-sdk/mcp"
)

// quipu_operations carries one solo-operations/v1 envelope
// (docs/contracts/solo-operations-protocol-v1.md, Wire boundary). It uses the
// raw SDK handler: the generic AddTool decodes arguments into a map, applies
// defaults and re-marshals them, which collapses duplicate keys, routes numbers
// through float64 and replaces invalid escapes before api.ParseSoloOperation
// could reject them. Here the outer {version, request} object is checked
// strictly and request reaches DeliverSoloOperation as the exact wire bytes.
// Identity comes only from the session-bound authenticator, never from JSON.
var operationsInputSchema = json.RawMessage(`{"type":"object","properties":{"version":{"type":"string"},"request":{"type":"object"}},"required":["version","request"],"additionalProperties":false}`)

func (s *AuthorizedServer) registerOperationsTool(service *api.AuthorizedService) {
	s.server.AddTool(&protocol.Tool{Name: "quipu_operations", InputSchema: operationsInputSchema, Description: "Run one Solo memory operation from a solo-operations/v1 envelope. Owner-only operations require trusted owner authority. Requires explicit-tools/v2; operations the repository does not yet support return not_available."}, func(ctx context.Context, req *protocol.CallToolRequest) (*protocol.CallToolResult, error) {
		version, request, err := splitOperationsArguments(req.Params.Arguments)
		if err != nil {
			return operationsResult(toolError(err))
		}
		if err = validExplicitVersion(version); err != nil {
			return operationsResult(toolError(err))
		}
		// An owner operation that deletes or ends memories, or settles a disputed
		// fact, is first confirmed with the owner when this client can show a form.
		// It precedes the task decision below and every read and write of the Core.
		if handled, res, err := s.confirmOwner(req, request); handled {
			return res, err
		}
		// A client that declared the Tasks extension in this request gets a task
		// handle for an operation that may be one; every other call, and any call
		// the session has no room for, takes the synchronous path below.
		if task, ok := s.startTask(req, request); ok {
			return operationsResult(nil, map[string]any{taskCreatedKey: task}, nil)
		}
		return operationsResult(s.publications.deferCall(ctx, func(ctx context.Context, sink func([]byte) error) error {
			return service.DeliverSoloOperation(api.WithSoloSession(ctx, s.solo), request, func(_ context.Context, payload []byte) error { return sink(payload) })
		}))
	})
}

// operationsResult performs what the generic AddTool would: the structured
// value (an error or the publication ticket) becomes both StructuredContent and
// its serialized TextContent fallback.
func operationsResult(res *protocol.CallToolResult, out any, err error) (*protocol.CallToolResult, error) {
	if err != nil {
		return nil, err
	}
	if res == nil {
		res = &protocol.CallToolResult{}
	}
	data, err := json.Marshal(out)
	if err != nil {
		return nil, err
	}
	res.StructuredContent = json.RawMessage(data)
	res.Content = []protocol.Content{&protocol.TextContent{Text: string(data)}}
	return res, nil
}

// splitOperationsArguments accepts exactly one JSON object with the keys
// version (string) and request (object), each once, and nothing after it. The
// request value is returned as its exact wire bytes.
func splitOperationsArguments(raw json.RawMessage) (string, json.RawMessage, error) {
	invalid := domain.Invalid("arguments do not match the tool schema")
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	if token, err := decoder.Token(); err != nil || token != json.Delim('{') {
		return "", nil, invalid
	}
	var version string
	var request json.RawMessage
	seen := map[string]bool{}
	for decoder.More() {
		token, err := decoder.Token()
		key, ok := token.(string)
		if err != nil || !ok || seen[key] {
			return "", nil, invalid
		}
		seen[key] = true
		switch key {
		case "version":
			if err = decoder.Decode(&version); err != nil {
				return "", nil, invalid
			}
		case "request":
			if err = decoder.Decode(&request); err != nil || len(bytes.TrimLeft(request, " \t\r\n")) == 0 || bytes.TrimLeft(request, " \t\r\n")[0] != '{' {
				return "", nil, invalid
			}
		default:
			return "", nil, invalid
		}
	}
	if token, err := decoder.Token(); err != nil || token != json.Delim('}') || !seen["version"] || !seen["request"] {
		return "", nil, invalid
	}
	if _, err := decoder.Token(); err != io.EOF {
		return "", nil, invalid
	}
	return version, request, nil
}
