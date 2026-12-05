package mcp

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"strings"
	"unicode/utf8"

	"github.com/ajadi/quipu3/internal/domain"
	"github.com/modelcontextprotocol/go-sdk/jsonrpc"
	protocol "github.com/modelcontextprotocol/go-sdk/mcp"
)

// Skills over MCP (SEP-2640, extension io.modelcontextprotocol/skills, Beta,
// base revision 2026-07-28). A server offers at most one Agent Skill: one
// SKILL.md file, read as an ordinary text/markdown resource and described by
// skills/list and skills/get. The skill is fixed when the server is composed;
// serving it reads no store, no protected content and no publication ticket.
// No optional feature is declared: resources/directory/read is not offered and
// the SDK answers it as an unknown method. A client without the extension sees
// one ordinary resource; tools and their results are unchanged either way.

const (
	// SkillsExtension is the capability key of the Skills extension.
	SkillsExtension = "io.modelcontextprotocol/skills"
	// MemorySkill is the name of the one skill every Quipu profile offers, so
	// a client shows it the same way on each (Claude Code: /quipu3:memory).
	MemorySkill = "memory"

	skillsList    = "skills/list"
	skillsGet     = "skills/get"
	skillMIMEType = "text/markdown"
	skillComplete = "complete"
	skillMaxName  = 64
	skillMaxText  = 1024
	skillMaxFile  = 64 << 10
	// The text names the user's project: only the requesting user's client
	// may cache it. It changes only with a program upgrade (Solo) or a new
	// enrollment (shared host), each of which starts a new server or session;
	// five minutes, the spec's own example, bounds a stale copy across an
	// upgrade without refetching on every turn.
	skillCacheTTL   = 300000
	skillCacheScope = "private"
)

// Skill is a validated SKILL.md and its wire description. The zero value is
// not a skill; a nil *Skill offers none.
type Skill struct {
	uri, name, description string
	file                   string // the exact bytes resources/read returns
	digest                 string
}

// NewSkill renders SKILL.md as YAML frontmatter (name, description) followed
// by body, exactly. name follows the Agent Skills rule (1-64 of a-z, 0-9 and
// -, no leading, trailing or doubled -). description is one line of 1-1024
// printable ASCII characters that is a YAML plain scalar as it stands, so the
// frontmatter is written by hand without quoting or escapes. The file is
// bounded and valid UTF-8, so its text crosses JSON unchanged.
func NewSkill(name, description, body string) (*Skill, error) {
	if !skillName(name) {
		return nil, domain.Invalid("invalid skill name")
	}
	if !skillDescription(description) {
		return nil, domain.Invalid("invalid skill description")
	}
	file := "---\nname: " + name + "\ndescription: " + description + "\n---\n" + body
	if body == "" || len(file) > skillMaxFile || !utf8.ValidString(file) {
		return nil, domain.Invalid("skill body must be bounded non-empty UTF-8 text")
	}
	sum := sha256.Sum256([]byte(file))
	return &Skill{uri: "skill://" + name + "/SKILL.md", name: name, description: description, file: file, digest: "sha256:" + hex.EncodeToString(sum[:])}, nil
}

func skillName(name string) bool {
	if name == "" || len(name) > skillMaxName || name[0] == '-' || name[len(name)-1] == '-' || strings.Contains(name, "--") {
		return false
	}
	for _, c := range name {
		if (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '-' {
			return false
		}
	}
	return true
}

// skillDescription accepts only text a YAML parser reads back unchanged as a
// plain scalar: no indicator first, no ": " or " #", no trailing ":" or space.
func skillDescription(text string) bool {
	if text == "" || len(text) > skillMaxText || text[0] == ' ' || text[len(text)-1] == ' ' || text[len(text)-1] == ':' ||
		strings.ContainsRune("-?:,[]{}#&*!|>'\"%@`", rune(text[0])) || strings.Contains(text, ": ") || strings.Contains(text, " #") {
		return false
	}
	for i := 0; i < len(text); i++ {
		if text[i] < 0x20 || text[i] > 0x7e {
			return false
		}
	}
	return true
}

type skillFrontmatter struct {
	Name        string `json:"name"`
	Description string `json:"description"`
}

// skillResource is one file of a skill; the entry is atomic. Its digest and
// size are those of the exact bytes resources/read returns for uri.
type skillResource struct {
	URI    string `json:"uri"`
	Digest string `json:"digest"`
	Size   int    `json:"size"`
}

type skillEntry struct {
	URI         string           `json:"uri"`
	Frontmatter skillFrontmatter `json:"frontmatter"`
	Resources   []skillResource  `json:"resources"`
}

// skillsListParams are paginated request params; _meta is accepted and never
// required, so sessions negotiated before 2026-07-28 are served too.
type skillsListParams struct {
	protocol.ParamsBase
	Cursor string `json:"cursor,omitempty"`
}

type skillsGetParams struct {
	protocol.ParamsBase
	URI string `json:"uri"`
}

type skillsListResult struct {
	protocol.ResultBase
	ResultType string       `json:"resultType"`
	Skills     []skillEntry `json:"skills"`
	NextCursor string       `json:"nextCursor,omitempty"`
	protocol.Cacheable
}

type skillsGetResult struct {
	protocol.ResultBase
	ResultType string     `json:"resultType"`
	Skill      skillEntry `json:"skill"`
	protocol.Cacheable
}

func (k *Skill) entry() skillEntry {
	return skillEntry{URI: k.uri, Frontmatter: skillFrontmatter{Name: k.name, Description: k.description}, Resources: []skillResource{{URI: k.uri, Digest: k.digest, Size: len(k.file)}}}
}

func skillCache() protocol.Cacheable {
	return protocol.Cacheable{TTLMs: skillCacheTTL, CacheScope: skillCacheScope}
}

func skillInvalid(message string) error {
	return &jsonrpc.Error{Code: jsonrpc.CodeInvalidParams, Message: message}
}

// serverOptions keeps a server without a skill on the SDK defaults it always
// had (nil options: logging and the inferred tools capability). With a skill
// the same capabilities stay and resources plus the extension are added; the
// skill never changes in a session, so no list-changed or subscribe support.
func (k *Skill) serverOptions() *protocol.ServerOptions {
	if k == nil {
		return nil
	}
	capabilities := &protocol.ServerCapabilities{Logging: &protocol.LoggingCapabilities{}, Resources: &protocol.ResourceCapabilities{}}
	capabilities.AddExtension(SkillsExtension, nil)
	return &protocol.ServerOptions{Capabilities: capabilities}
}

// register adds SKILL.md as a resource and the two skills methods. A nil
// skill registers nothing.
func (k *Skill) register(server *protocol.Server) error {
	if k == nil {
		return nil
	}
	server.AddResource(&protocol.Resource{URI: k.uri, Name: k.name, Description: k.description, MIMEType: skillMIMEType, Size: int64(len(k.file))},
		func(context.Context, *protocol.ReadResourceRequest) (*protocol.ReadResourceResult, error) {
			return &protocol.ReadResourceResult{Cacheable: skillCache(), Contents: []*protocol.ResourceContents{{URI: k.uri, MIMEType: skillMIMEType, Text: k.file}}}, nil
		})
	if err := protocol.AddReceivingCustomMethod(server, skillsList, func(_ context.Context, _ *protocol.ServerSession, params *skillsListParams) (*skillsListResult, error) {
		// One skill is one page: no cursor is ever issued, so none is valid.
		if params != nil && params.Cursor != "" {
			return nil, skillInvalid("invalid cursor")
		}
		return &skillsListResult{ResultType: skillComplete, Skills: []skillEntry{k.entry()}, Cacheable: skillCache()}, nil
	}); err != nil {
		return err
	}
	return protocol.AddReceivingCustomMethod(server, skillsGet, func(_ context.Context, _ *protocol.ServerSession, params *skillsGetParams) (*skillsGetResult, error) {
		if params == nil || params.URI != k.uri {
			return nil, skillInvalid("unknown skill uri")
		}
		return &skillsGetResult{ResultType: skillComplete, Skill: k.entry(), Cacheable: skillCache()}, nil
	})
}
