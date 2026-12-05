package mcp

import (
	"context"
	"encoding/json"
	"io"
	"sync/atomic"

	"github.com/ajadi/quipu3/internal/api"
	"github.com/ajadi/quipu3/internal/contextpolicy"
	"github.com/ajadi/quipu3/internal/domain"
	"github.com/ajadi/quipu3/internal/retrieval"
	"github.com/ajadi/quipu3/internal/scopepolicy"
	protocol "github.com/modelcontextprotocol/go-sdk/mcp"
)

const ExplicitToolsVersion = "explicit-tools/v2"

// AuthorizedServer deliberately does not expose Server.Connect: arbitrary SDK
// transports can buffer protected responses outside the publication fence.
// The supplied service must already have a trusted, session-bound authenticator.
type AuthorizedServer struct {
	server       *protocol.Server
	publications publications
	started      atomic.Bool
	// solo is the Solo session this connection began; its writes are enrolled
	// in it (api.SoloSessionHandle). One per server, so every attached local
	// client has its own.
	solo *api.SoloSessionHandle
	// tasks is set only when the Tasks extension is offered (tasks.go).
	tasks *taskRegistry
	// confirmation is set only when owner confirmation is offered
	// (elicitation.go).
	confirmation *ownerConfirmation
}

func (s *AuthorizedServer) Run(ctx context.Context, reader io.ReadCloser, writer io.WriteCloser) error {
	if reader == nil || writer == nil || !s.started.CompareAndSwap(false, true) {
		return domain.Invalid("one authenticated stdio session is required")
	}
	if s.tasks != nil {
		// The session ending cancels its running tasks, and it ends only after
		// they have: the Core may be closed as soon as Run returns.
		s.tasks.begin(ctx)
		defer s.tasks.end()
	}
	return s.server.Run(ctx, publicationTransport{reader: reader, writer: writer, publications: &s.publications})
}

type authorizedSearchArgs struct {
	Version        string                        `json:"version"`
	Selector       scopepolicy.Selector          `json:"selector"`
	Query          string                        `json:"query"`
	Limit          int                           `json:"limit,omitempty"`
	Plan           domain.SearchPlan             `json:"plan"`
	KnowledgeState *domain.KnowledgeStateRequest `json:"knowledge_state,omitempty"`
	Conditions     *domain.SearchConditions      `json:"conditions,omitempty"`
}

// searchQuery is the query of a quipu_search call: require becomes the store's
// structured hard filters; applies, hints and exclude_contradicted travel as
// trusted conditions. Without conditions the query is the one it always was.
func (args authorizedSearchArgs) searchQuery() (scopepolicy.Query, error) {
	q := scopepolicy.Query{Text: args.Query, Limit: args.Limit}
	if args.Conditions == nil {
		return q, nil
	}
	conditions, err := domain.NormalizeSearchConditions(*args.Conditions)
	if err != nil {
		return q, err
	}
	if r := conditions.Require; r != nil {
		q.Tags, q.Kind, q.MemoryClass, q.SessionID = r.Tags, r.Kind, r.MemoryClass, r.SessionID
	}
	conditions.Require = nil
	q.Conditions = &conditions
	return q, nil
}

func validExplicitVersion(version string) error {
	if version != ExplicitToolsVersion {
		return domain.Invalid("unsupported explicit tool version")
	}
	return nil
}

func NewAuthorized(service *api.AuthorizedService) (*AuthorizedServer, error) {
	return NewAuthorizedSkill(service, nil)
}

// NewAuthorizedSkill is NewAuthorized that also offers skill over the Skills
// extension (skill.go); a nil skill is exactly NewAuthorized. The tools, their
// schemas and results do not depend on the skill.
func NewAuthorizedSkill(service *api.AuthorizedService, skill *Skill) (*AuthorizedServer, error) {
	return NewAuthorizedOptions(service, AuthorizedOptions{Skill: skill})
}

// AuthorizedOptions are the optional extensions of the authorized server. The
// zero value is the plain server: no extension, nothing added to its
// capabilities.
type AuthorizedOptions struct {
	// Skill is offered over the Skills extension (skill.go); nil offers none.
	Skill *Skill
	// Tasks offers the Tasks extension (tasks.go): a client that declares it may
	// run a few long owner operations of quipu_operations as tasks. It is for the
	// trusted local stdio sessions of Solo; the shared HTTPS route is stateless
	// and does not compose it.
	Tasks bool
	// OwnerConfirmation asks the owner, through MCP elicitation, to confirm the
	// owner operations that delete or end memories or settle disputed facts
	// (elicitation.go), when the calling client can show a form. It is for the
	// trusted local stdio sessions of Solo; the shared HTTPS route exposes no
	// owner operation and does not compose it. A client that cannot show a form
	// is served as without it.
	OwnerConfirmation bool
	// KnowledgeAuditEvaluation is an operator opt-in for a disposable store.
	KnowledgeAuditEvaluation bool
}

// authorizedServerOptions are the SDK options for the extensions offered; none
// offered is the SDK's own defaults.
func authorizedServerOptions(options AuthorizedOptions) *protocol.ServerOptions {
	server := options.Skill.serverOptions()
	if !options.Tasks {
		return server
	}
	if server == nil {
		server = &protocol.ServerOptions{Capabilities: &protocol.ServerCapabilities{Logging: &protocol.LoggingCapabilities{}}}
	}
	server.Capabilities.AddExtension(TasksExtension, nil)
	return server
}

// NewAuthorizedOptions is NewAuthorized with the extensions options selects.
// The tools, their schemas and results do not depend on them.
func NewAuthorizedOptions(service *api.AuthorizedService, options AuthorizedOptions) (*AuthorizedServer, error) {
	if service == nil {
		return nil, domain.Invalid("authorized service is required")
	}
	skill := options.Skill
	s := &AuthorizedServer{server: protocol.NewServer(&protocol.Implementation{Name: "Quipu Core", Version: Version + "+explicit-tools.v2"}, authorizedServerOptions(options)), solo: api.NewSoloSessionHandle()}
	if options.OwnerConfirmation {
		var err error
		if s.confirmation, err = newOwnerConfirmation(); err != nil {
			return nil, err
		}
	}
	// Schema errors must not echo rejected credentials or hidden identifiers.
	s.server.AddReceivingMiddleware(func(next protocol.MethodHandler) protocol.MethodHandler {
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
	protocol.AddTool(s.server, &protocol.Tool{Name: "quipu_search", Description: "Explicit Core search with bounded completeness and optional categorical KnowledgeState. Requires explicit-tools/v2 and an authorized selector. When the server runs a local embedding model, results combine word matches (first) and meaning matches in any language; search_plan.meaning says whether meaning took part and, if not, why. The order is not a judgement of truth or freshness. Optional conditions: require (tags, kind, memory_class, session_id) always filters; applies and hints (key/value conditions) add an applicability report to each record from its applies:/except:/recheck-by: tags; exclude_contradicted removes records an applies condition contradicts. Hints never remove or reorder."}, func(ctx context.Context, _ *protocol.CallToolRequest, args authorizedSearchArgs) (*protocol.CallToolResult, any, error) {
		if err := validExplicitVersion(args.Version); err != nil {
			return toolError(err)
		}
		q, err := args.searchQuery()
		if err != nil {
			return toolError(err)
		}
		return s.publications.deferCall(ctx, func(ctx context.Context, sink func([]byte) error) error {
			publish := func(_ context.Context, payload []byte) error { return sink(payload) }
			if args.KnowledgeState != nil {
				return service.DeliverKnowledgeState(ctx, &args.Selector, q, args.Plan, *args.KnowledgeState, publish)
			}
			return service.DeliverSearchPlan(ctx, &args.Selector, q, args.Plan, publish)
		})
	})
	protocol.AddTool(s.server, &protocol.Tool{Name: "quipu_get", Description: "Get authorized Core records by UUID. Requires explicit-tools/v2."}, func(ctx context.Context, _ *protocol.CallToolRequest, args struct {
		Version  string               `json:"version"`
		Selector scopepolicy.Selector `json:"selector"`
		ID       string               `json:"id"`
	}) (*protocol.CallToolResult, any, error) {
		if err := validExplicitVersion(args.Version); err != nil {
			return toolError(err)
		}
		if err := domain.ValidateID(args.ID); err != nil {
			return toolError(err)
		}
		return s.publications.deferCall(ctx, func(ctx context.Context, sink func([]byte) error) error {
			return service.Deliver(ctx, &args.Selector, "get", scopepolicy.Query{IDs: []string{args.ID}}, sink)
		})
	})
	protocol.AddTool(s.server, &protocol.Tool{Name: "quipu_graph", Description: "Execute bounded, membership-authorized graph expansion. Requires explicit-tools/v2."}, func(ctx context.Context, _ *protocol.CallToolRequest, args struct {
		Version   string                `json:"version"`
		Selector  scopepolicy.Selector  `json:"selector"`
		Expansion domain.GraphExpansion `json:"expansion"`
	}) (*protocol.CallToolResult, any, error) {
		if err := validExplicitVersion(args.Version); err != nil {
			return toolError(err)
		}
		return s.publications.deferCall(ctx, func(ctx context.Context, sink func([]byte) error) error {
			return service.DeliverGraphExpansion(ctx, &args.Selector, args.Expansion, sink)
		})
	})
	protocol.AddTool(s.server, &protocol.Tool{Name: "quipu_prime", Description: "Prepare a bounded Context Packet from an explicit authorized task profile. The packet budget covers the serialized packet, excluding MCP framing. Requires explicit-tools/v2."}, func(ctx context.Context, _ *protocol.CallToolRequest, args struct {
		Version string                   `json:"version"`
		Entry   contextpolicy.Entry      `json:"entry"`
		Profile retrieval.ContextProfile `json:"profile"`
	}) (*protocol.CallToolResult, any, error) {
		if err := validExplicitVersion(args.Version); err != nil {
			return toolError(err)
		}
		return s.publications.deferCall(ctx, func(ctx context.Context, sink func([]byte) error) error {
			return service.DeliverContextPacket(ctx, args.Entry, args.Profile, func(_ context.Context, payload []byte) error { return sink(payload) })
		})
	})
	protocol.AddTool(s.server, &protocol.Tool{Name: "quipu_write", Description: "Write an explicitly classified Core memory with authorized memberships and WritePolicy admission. Returns a receipt. Optional command_id (a new lowercase UUID per memory) makes a repeated call return the first receipt. After quipu_operations session.begin on this connection, the memory belongs to that session, so the owner can withdraw the session's memories as a group. Requires explicit-tools/v2."}, func(ctx context.Context, _ *protocol.CallToolRequest, args struct {
		Version string              `json:"version"`
		Request api.AuthorizedWrite `json:"request"`
	}) (*protocol.CallToolResult, any, error) {
		if err := validExplicitVersion(args.Version); err != nil {
			return toolError(err)
		}
		return s.publications.deferCall(ctx, func(ctx context.Context, sink func([]byte) error) error {
			receipt, err := service.Write(api.WithSoloSession(ctx, s.solo), args.Request)
			if err != nil {
				return err
			}
			payload, err := json.Marshal(map[string]any{"receipt": receipt})
			if err != nil {
				return err
			}
			return sink(payload)
		})
	})
	protocol.AddTool(s.server, &protocol.Tool{Name: "quipu_usage_outcome", Description: "Record one explicit delivered, applied or outcome observation against retained Evidence and a selected Knowledge output. Prerequisites: a selection output_id recorded by the owner (quipu_operations correct kind selection of an exact Knowledge revision, itself derived with correct kind knowledge), and a separate admitted Evidence event per stage, observed after the selection and writable by the caller (in Solo, a note a device reported in the same project). The receipt reports the Evidence artifact reference only as its envelope supplied it; nothing external is tracked or rolled back. Verification requires trusted owner authority and a retained owner-attested external check. Requires explicit-tools/v2."}, func(ctx context.Context, _ *protocol.CallToolRequest, args struct {
		Version  string               `json:"version"`
		Selector scopepolicy.Selector `json:"selector"`
		Request  domain.UsageOutcome  `json:"request"`
	}) (*protocol.CallToolResult, any, error) {
		if err := validExplicitVersion(args.Version); err != nil {
			return toolError(err)
		}
		return s.publications.deferCall(ctx, func(ctx context.Context, sink func([]byte) error) error {
			return service.DeliverUsageOutcome(ctx, &args.Selector, args.Request, func(_ context.Context, payload []byte) error { return sink(payload) })
		})
	})
	protocol.AddTool(s.server, &protocol.Tool{Name: "quipu_usage_evaluate", Description: "Evaluate fixed or explicitly requested usage tie policy over bounded selected outputs (selection output_ids recorded by the owner with quipu_operations correct kind selection). Counts remain separate from evidence validity. Requires explicit-tools/v2."}, func(ctx context.Context, _ *protocol.CallToolRequest, args struct {
		Version  string                  `json:"version"`
		Selector scopepolicy.Selector    `json:"selector"`
		Query    domain.UsagePolicyQuery `json:"query"`
	}) (*protocol.CallToolResult, any, error) {
		if err := validExplicitVersion(args.Version); err != nil {
			return toolError(err)
		}
		return s.publications.deferCall(ctx, func(ctx context.Context, sink func([]byte) error) error {
			return service.DeliverUsageOutcomeEvaluation(ctx, &args.Selector, args.Query, func(_ context.Context, payload []byte) error { return sink(payload) })
		})
	})
	s.registerProcedureTools(service)
	s.registerOperationsTool(service)
	if err := skill.register(s.server); err != nil {
		return nil, err
	}
	if options.Tasks {
		if err := s.registerTasks(service); err != nil {
			return nil, err
		}
	}
	if options.KnowledgeAuditEvaluation {
		addKnowledgeAuditTool(s.server, &s.publications, true, service.DeliverKnowledgeAudit)
	}
	return s, nil
}
