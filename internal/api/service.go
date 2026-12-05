// Package api owns memory commands shared by every transport.
package api

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"regexp"
	"time"
	"unicode"

	"github.com/ajadi/quipu3/internal/domain"
	"github.com/ajadi/quipu3/internal/embed"
	"github.com/ajadi/quipu3/internal/retrieval"
)

type Repository interface {
	Create(context.Context, domain.Atom, string) error
	Get(context.Context, domain.Scope, string) (domain.Atom, error)
	Search(context.Context, domain.SearchRequest, time.Time) ([]domain.SearchHit, error)
	Stats(context.Context, domain.Scope) (domain.Stats, error)
}

type WritePolicy interface {
	Check(context.Context, domain.WriteRequest) (domain.WriteRequest, error)
}

type Service struct {
	repo      Repository
	policy    WritePolicy
	retriever *retrieval.Pipeline
}

func New(repo Repository, policy WritePolicy) *Service {
	return NewWithAdapter(repo, policy, nil)
}

// NewWithAdapter composes retrieval with a caller-selected embedding adapter. The
// caller retains ownership and must close the adapter; the service never selects a
// default adapter and does not close the supplied adapter.
func NewWithAdapter(repo Repository, policy WritePolicy, adapter embed.Adapter) *Service {
	if policy == nil {
		policy = CredentialPolicy{}
	}
	return &Service{repo: repo, policy: policy, retriever: retrieval.New(repo, adapter)}
}

func NewID() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[:4], b[4:6], b[6:8], b[8:10], b[10:]), nil
}

func (s *Service) Write(ctx context.Context, r domain.WriteRequest) (domain.Atom, error) {
	var zero domain.Atom
	importanceProvided := r.Importance != nil
	if err := ctx.Err(); err != nil {
		return zero, err
	}
	r, err := domain.NormalizeWrite(r)
	if err != nil {
		return zero, err
	}
	scope := r.Scope
	prePolicyImportance := *r.Importance
	prePolicyReference := r.Provenance.Reference
	prePolicyValue, err := json.Marshal(r.Value)
	if err != nil {
		return zero, err
	}
	r, err = s.policy.Check(ctx, r)
	if err != nil {
		return zero, err
	}
	if r.Scope != scope {
		return zero, domain.Fail("policy_rejected", "write policy cannot change scope")
	}
	r, err = domain.NormalizeWrite(r)
	if err != nil {
		return zero, err
	}
	postPolicyValue, err := json.Marshal(r.Value)
	if err != nil {
		return zero, err
	}
	if !bytes.Equal(prePolicyValue, postPolicyValue) || r.Provenance.Reference != prePolicyReference {
		return zero, domain.Fail("policy_rejected", "write policy cannot change value assertions or evidence")
	}
	importanceOrigin := "core_default"
	if importanceProvided {
		importanceOrigin = "caller_asserted"
	}
	if *r.Importance != prePolicyImportance {
		importanceOrigin = "write_policy"
	}
	id, err := NewID()
	if err != nil {
		return zero, err
	}
	eventID, err := NewID()
	if err != nil {
		return zero, err
	}
	now := time.Now().UTC().Truncate(time.Microsecond)
	a := domain.Atom{ID: id, Scope: r.Scope, Content: r.Content, MemoryClass: r.MemoryClass, Kind: r.Kind, SessionID: r.SessionID, Tags: r.Tags, Confidence: r.Confidence, Importance: *r.Importance, Value: domain.NewValueProfile(r.Value, importanceOrigin, "caller_asserted", "", r.Provenance.Reference), Provenance: r.Provenance, CreatedAt: now, UpdatedAt: now, ValidFrom: r.ValidFrom, ValidUntil: r.ValidUntil, Status: "active", Revision: 1}
	if err = s.repo.Create(ctx, a, eventID); err != nil {
		return zero, err
	}
	return a, nil
}

// Search runs the staged retrieval pipeline and returns the ranked hits.
func (s *Service) Search(ctx context.Context, r domain.SearchRequest) ([]domain.SearchHit, error) {
	result, err := s.Retrieve(ctx, r)
	if err != nil {
		return nil, err
	}
	hits := make([]domain.SearchHit, 0, len(result.Candidates))
	for _, c := range result.Candidates {
		hits = append(hits, domain.SearchHit{Atom: c.Atom, Score: c.Score})
	}
	return hits, nil
}

// Retrieve exposes stage reports and per-candidate contributions for explanation.
func (s *Service) Retrieve(ctx context.Context, r domain.SearchRequest) (retrieval.Result, error) {
	if err := ctx.Err(); err != nil {
		return retrieval.Result{}, err
	}
	return s.retriever.Run(ctx, r, time.Now().UTC())
}

func (s *Service) Get(ctx context.Context, scope domain.Scope, id string) (domain.Atom, error) {
	if err := scope.Validate(); err != nil {
		return domain.Atom{}, err
	}
	if err := domain.ValidateID(id); err != nil {
		return domain.Atom{}, err
	}
	return s.repo.Get(ctx, scope, id)
}

func (s *Service) Stats(ctx context.Context, scope domain.Scope) (domain.Stats, error) {
	if err := scope.Validate(); err != nil {
		return domain.Stats{}, err
	}
	return s.repo.Stats(ctx, scope)
}

// CredentialPolicy rejects a small explicit set of likely credentials. It is not
// an exhaustive secret detector; callers can supply a more specific local policy.
type CredentialPolicy struct{}

type credentialPattern struct {
	*regexp.Regexp
	// At least one must occur literally in every match. Keep these necessary
	// conditions beside the expression; case-folded names go in asciiNames.
	anyLiteral []string
	// Lowercase ASCII names required by the expression. Non-ASCII text always
	// reaches the regexp, preserving all Unicode case-fold equivalents.
	asciiNames []string
}

func compileCredentialPattern(expression string, anyLiteral ...string) credentialPattern {
	return credentialPattern{Regexp: regexp.MustCompile(expression), anyLiteral: anyLiteral}
}

// A pattern starts at the beginning of text or after a non-alphanumeric
// character, so a prefix such as "OPENAI_API_KEY=" or "DB_PASSWORD=" matches;
// Go's \b would treat the "_" before it as part of the same word.
var credentialPatterns = []credentialPattern{
	compileCredentialPattern(`q[cd]g1\.[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}\.[A-Za-z0-9_-]{43}`),
	compileCredentialPattern(`-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----`),
	compileCredentialPattern(`(?:^|[^A-Za-z0-9])AKIA[0-9A-Z]{16}(?:[^A-Za-z0-9]|$)`, "AKIA"),
	compileCredentialPattern(`(?:^|[^A-Za-z0-9])(?:ghp_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{20,})(?:[^A-Za-z0-9]|$)`, "ghp_", "github_pat_"),
	// A name, an optional closing quote, ":" or "=", an optional opening quote
	// and a long value: dotenv, YAML, JSON and quoted assignments alike.
	// Adding a name requires every spelling (including [_-]?) in asciiNames.
	{
		Regexp:     regexp.MustCompile(`(?i)(?:^|[^a-z0-9])(?:api[_-]?key|access[_-]?token|password)["']?\s*[:=]\s*["']?[A-Za-z0-9_./+=-]{12,}`),
		anyLiteral: []string{":", "="},
		asciiNames: []string{"apikey", "api_key", "api-key", "accesstoken", "access_token", "access-token", "password"},
	},
	// A URL carrying a password in its userinfo, with or without a user name.
	compileCredentialPattern(`(?i)[a-z][a-z0-9+.-]*://[^\s/?#@:]*:[^\s/?#@]+@`, "://"),
}

func (CredentialPolicy) Check(ctx context.Context, r domain.WriteRequest) (domain.WriteRequest, error) {
	if err := ctx.Err(); err != nil {
		return r, err
	}
	// Marshal the whole bounded candidate so tags and provenance cannot bypass policy.
	payload, err := json.Marshal(r)
	if err != nil {
		return r, domain.Invalid("invalid write candidate")
	}
	if ContainsCredential(payload) {
		return r, domain.Fail("policy_rejected", "candidate contains a credential pattern; store a reference instead")
	}
	return r, nil
}

// ContainsCredential applies the same explicit, replaceable pattern set as
// CredentialPolicy to already serialized bytes. It is not a complete detector.
// A JSON serialization escapes newlines, quotes, U+2028/2029 and possibly
// "<>&", which can hide a pattern, so every decoded string and key of a JSON
// document, and of JSON text nested in those strings up to three levels deep,
// is checked as well. Invisible format characters (such as a zero-width space
// inside "password") are also removed before a second match.
func ContainsCredential(payload []byte) bool {
	return containsCredential(payload, 0)
}

func credentialPatternMatch(text []byte) bool {
	for _, pattern := range credentialPatterns {
		// Check each representation separately: removing format characters or
		// decoding nested JSON can reveal literals absent from the raw bytes.
		if len(pattern.anyLiteral) != 0 {
			found := false
			for _, literal := range pattern.anyLiteral {
				if bytes.Contains(text, []byte(literal)) {
					found = true
					break
				}
			}
			if !found {
				continue
			}
		}
		if len(pattern.asciiNames) != 0 && !credentialNamePossible(text, pattern.asciiNames) {
			continue
		}
		if pattern.Match(text) {
			return true
		}
	}
	return false
}

func credentialNamePossible(text []byte, names []string) bool {
	for _, c := range text {
		if c >= 0x80 {
			return true
		}
	}
	lower := bytes.ToLower(text)
	for _, name := range names {
		if bytes.Contains(lower, []byte(name)) {
			return true
		}
	}
	return false
}

func credentialMatch(text []byte) bool {
	if credentialPatternMatch(text) {
		return true
	}
	visible := bytes.Map(func(r rune) rune {
		if unicode.Is(unicode.Cf, r) {
			return -1
		}
		return r
	}, text)
	if len(visible) == len(text) {
		return false
	}
	return credentialPatternMatch(visible)
}

func containsCredential(payload []byte, depth int) bool {
	if credentialMatch(payload) {
		return true
	}
	if depth > 3 || !json.Valid(payload) {
		return false
	}
	decoder := json.NewDecoder(bytes.NewReader(payload))
	decoder.UseNumber()
	_, found := credentialInJSON(decoder, depth)
	return found
}

// Walk tokens rather than unmarshalling to a map: duplicate object keys must
// each be checked, and numbers outside float64 range are still valid JSON.
func credentialInJSON(decoder *json.Decoder, depth int) (string, bool) {
	token, err := decoder.Token()
	if err != nil {
		return "", true // valid input should never fail; refuse on decoder error
	}
	switch v := token.(type) {
	case string:
		return v, containsCredential([]byte(v), depth+1)
	case json.Delim:
		switch v {
		case '{':
			for decoder.More() {
				keyToken, err := decoder.Token()
				if err != nil {
					return "", true
				}
				key, ok := keyToken.(string)
				if !ok || containsCredential([]byte(key), depth+1) {
					return "", true
				}
				value, found := credentialInJSON(decoder, depth)
				if found || value != "" && credentialMatch([]byte(key+":"+value)) {
					return "", true
				}
			}
			_, err := decoder.Token() // closing delimiter
			return "", err != nil
		case '[':
			for decoder.More() {
				_, found := credentialInJSON(decoder, depth)
				if found {
					return "", true
				}
			}
			_, err := decoder.Token() // closing delimiter
			return "", err != nil
		}
	}
	return "", false
}
