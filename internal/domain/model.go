// Package domain defines transport- and storage-independent memory values.
package domain

import (
	"fmt"
	"math"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode/utf8"
)

const MaxContentBytes = 64 * 1024

type Error struct {
	Code    string `json:"code"`
	Message string `json:"message"`
}

func (e *Error) Error() string        { return e.Code + ": " + e.Message }
func Fail(code, message string) error { return &Error{code, message} }
func Invalid(message string) error    { return Fail("invalid_argument", message) }

type Scope struct {
	Mode      string `json:"mode"`
	ProjectID string `json:"project_id,omitempty"`
}

var identifier = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`)

func (s Scope) Validate() error {
	if s.Mode == "global" && s.ProjectID == "" {
		return nil
	}
	if s.Mode == "project" && identifier.MatchString(s.ProjectID) {
		return nil
	}
	return Invalid("scope requires project with a valid project_id, or explicit global without project_id")
}

// Key must only be used after Validate; its zero value is never a wildcard.
func (s Scope) Key() string {
	if s.Mode == "global" {
		return "global"
	}
	return "project:" + s.ProjectID
}

var Classes = []string{"episodic", "semantic", "procedural"}
var Kinds = []string{"fact", "preference", "decision", "instruction", "observation", "experience", "problem", "solution", "task", "artifact", "skill", "relationship"}

type Provenance struct {
	Author    string `json:"author"`
	SourceAct string `json:"source_act"`
	Reference string `json:"reference,omitempty"`
}

type WriteRequest struct {
	Scope       Scope       `json:"scope"`
	Content     string      `json:"content"`
	MemoryClass string      `json:"memory_class,omitempty"`
	Kind        string      `json:"kind,omitempty"`
	SessionID   string      `json:"session_id,omitempty"`
	Tags        []string    `json:"tags,omitempty"`
	Confidence  *float64    `json:"confidence,omitempty"`
	Importance  *float64    `json:"importance,omitempty"`
	Value       ValueInputs `json:"value,omitempty"`
	Provenance  Provenance  `json:"provenance"`
	ValidFrom   *time.Time  `json:"valid_from,omitempty"`
	ValidUntil  *time.Time  `json:"valid_until,omitempty"`
}

type Atom struct {
	ID           string       `json:"id"`
	Scope        Scope        `json:"scope"`
	Content      string       `json:"content"`
	MemoryClass  string       `json:"memory_class"`
	Kind         string       `json:"kind"`
	SessionID    string       `json:"session_id,omitempty"`
	Tags         []string     `json:"tags"`
	Confidence   *float64     `json:"confidence"`
	Importance   float64      `json:"importance"`
	Value        ValueProfile `json:"value"`
	Provenance   Provenance   `json:"provenance"`
	CreatedAt    time.Time    `json:"created_at"`
	UpdatedAt    time.Time    `json:"updated_at"`
	ValidFrom    *time.Time   `json:"valid_from,omitempty"`
	ValidUntil   *time.Time   `json:"valid_until,omitempty"`
	AccessCount  int64        `json:"access_count"`
	LastAccessed *time.Time   `json:"last_accessed,omitempty"`
	Status       string       `json:"status"`
	Revision     int64        `json:"revision"`
}

type SearchRequest struct {
	Scope       Scope    `json:"scope"`
	Query       string   `json:"query"`
	Limit       int      `json:"limit,omitempty"`
	MemoryClass string   `json:"memory_class,omitempty"`
	Kind        string   `json:"kind,omitempty"`
	SessionID   string   `json:"session_id,omitempty"`
	Tags        []string `json:"tags,omitempty"`
	// TokenBudget is the caller's budget for the serialized content of the returned
	// result set (REQ-019). Zero means no token budget and leaves the result-count
	// budget alone; it is never a budget of zero tokens. The count is an estimate whose
	// estimator the retrieval stage names in its report — the domain fixes no tokenizer.
	TokenBudget int `json:"token_budget,omitempty"`
}

type SearchHit struct {
	Atom  Atom    `json:"atom"`
	Score float64 `json:"score"`
}

type Stats struct {
	Atoms         int64 `json:"atoms"`
	Events        int64 `json:"events"`
	SchemaVersion int   `json:"schema_version"`
}

// EmbeddingIdentity names the exact vector contract (atom contract): every component
// participates in compatibility; equal dimensions alone never imply comparability.
type EmbeddingIdentity struct {
	ModelID        string `json:"model_id"`
	ModelRevision  string `json:"model_revision"`
	Dimensions     int    `json:"dimensions"`
	AdapterVersion string `json:"adapter_version"`
	Preparation    string `json:"preparation"`
}

func (e EmbeddingIdentity) Validate() error {
	if !validText(e.ModelID, 256) || strings.TrimSpace(e.ModelID) == "" || !validText(e.ModelRevision, 256) || !validText(e.AdapterVersion, 128) || strings.TrimSpace(e.AdapterVersion) == "" || !validText(e.Preparation, 1024) {
		return Invalid("embedding identity fields must be bounded UTF-8; model_id and adapter_version are required")
	}
	if e.Dimensions < 1 || e.Dimensions > 8192 {
		return Invalid("embedding dimensions must be between 1 and 8192")
	}
	return nil
}

// EmbeddingGeneration is one registered identity with its lifecycle status. Queries
// and stored vectors must belong to the same generation.
type EmbeddingGeneration struct {
	ID        int64             `json:"id"`
	Identity  EmbeddingIdentity `json:"identity"`
	Status    string            `json:"status"`
	CreatedAt time.Time         `json:"created_at"`
}

// EmbeddingReindexItem is the current source snapshot leased to a reindex worker.
// Content is read from the atom table, never copied into the durable queue; Revision
// fences a result produced after the source has changed.
type EmbeddingReindexItem struct {
	AtomID   string `json:"atom_id"`
	Content  string `json:"content"`
	Revision int64  `json:"revision"`
}

// ValidateVector checks a query or document vector against a generation.
func ValidateVector(v []float32, g EmbeddingGeneration) error {
	if len(v) != g.Identity.Dimensions {
		return Invalid(fmt.Sprintf("vector has %d dimensions; generation %d requires %d", len(v), g.ID, g.Identity.Dimensions))
	}
	for _, x := range v {
		if math.IsNaN(float64(x)) || math.IsInf(float64(x), 0) {
			return Invalid("vector components must be finite")
		}
	}
	return nil
}

func validText(value string, max int) bool {
	return utf8.ValidString(value) && !strings.ContainsRune(value, 0) && len(value) <= max
}

func normalizeTags(tags []string) ([]string, error) {
	if len(tags) > 64 {
		return nil, Invalid("at most 64 tags are allowed")
	}
	result := append([]string{}, tags...)
	for _, tag := range result {
		if !validText(tag, 128) || strings.TrimSpace(tag) == "" {
			return nil, Invalid("tags must be nonblank UTF-8 strings of at most 128 bytes")
		}
	}
	slices.Sort(result)
	return slices.Compact(result), nil
}

func NormalizeWrite(r WriteRequest) (WriteRequest, error) {
	if err := r.Value.Validate(); err != nil {
		return r, err
	}
	if err := r.Scope.Validate(); err != nil {
		return r, err
	}
	if !validText(r.Content, MaxContentBytes) || strings.TrimSpace(r.Content) == "" {
		return r, Invalid("content must be nonblank UTF-8, without NUL, and at most 64 KiB")
	}
	if r.MemoryClass == "" {
		r.MemoryClass = "episodic"
	}
	if r.Kind == "" {
		r.Kind = "observation"
	}
	if err := validateFilters(r.MemoryClass, r.Kind, r.SessionID); err != nil {
		return r, err
	}
	var err error
	if r.Tags, err = normalizeTags(r.Tags); err != nil {
		return r, err
	}
	for name, value := range map[string]*float64{"confidence": r.Confidence, "importance": r.Importance} {
		if value != nil && (math.IsNaN(*value) || math.IsInf(*value, 0) || *value < 0 || *value > 1) {
			return r, Invalid(name + " must be finite and between 0 and 1")
		}
	}
	if r.Importance == nil {
		value := 0.5
		r.Importance = &value
	}
	if r.Value.FreshnessObservedAt != nil {
		t := r.Value.FreshnessObservedAt.UTC().Truncate(time.Microsecond)
		r.Value.FreshnessObservedAt = &t
	}
	if r.Provenance.Author == "" {
		r.Provenance.Author = "unknown"
	}
	if r.Provenance.SourceAct == "" {
		r.Provenance.SourceAct = "unknown"
	}
	if !slices.Contains([]string{"user", "assistant", "system", "unknown"}, r.Provenance.Author) || !slices.Contains([]string{"assertion", "question", "inference", "unknown"}, r.Provenance.SourceAct) {
		return r, Invalid("invalid provenance author or source_act")
	}
	if !validText(r.Provenance.Reference, 2048) {
		return r, Invalid("provenance reference exceeds its UTF-8 bounds")
	}
	for _, value := range []**time.Time{&r.ValidFrom, &r.ValidUntil} {
		if *value == nil {
			continue
		}
		if (*value).Year() < 1 || (*value).Year() > 9999 {
			return r, Invalid("validity time is outside supported range")
		}
		t := (*value).UTC().Truncate(time.Microsecond)
		*value = &t
	}
	if r.ValidFrom != nil && r.ValidUntil != nil && !r.ValidFrom.Before(*r.ValidUntil) {
		return r, Invalid("valid_from must be before valid_until")
	}
	return r, nil
}

func validateFilters(class, kind, session string) error {
	if class != "" && !slices.Contains(Classes, class) {
		return Invalid("unknown memory_class")
	}
	if kind != "" && !slices.Contains(Kinds, kind) {
		return Invalid("unknown kind")
	}
	if !validText(session, 128) || (session != "" && strings.TrimSpace(session) == "") {
		return Invalid("invalid session_id")
	}
	return nil
}

func NormalizeSearch(r SearchRequest) (SearchRequest, error) {
	if err := r.Scope.Validate(); err != nil {
		return r, err
	}
	if !validText(r.Query, 4096) || strings.TrimSpace(r.Query) == "" {
		return r, Invalid("query must be nonblank UTF-8 of at most 4096 bytes")
	}
	if r.Limit == 0 {
		r.Limit = 10
	}
	if r.Limit < 1 || r.Limit > 100 {
		return r, Invalid("limit must be between 1 and 100")
	}
	if r.TokenBudget < 0 {
		return r, Invalid("token_budget must be positive, or zero for no token budget")
	}
	if err := validateFilters(r.MemoryClass, r.Kind, r.SessionID); err != nil {
		return r, err
	}
	var err error
	r.Tags, err = normalizeTags(r.Tags)
	return r, err
}

func ValidateID(id string) error {
	if len(id) != 36 {
		return Invalid("id must be a UUID")
	}
	for i, c := range id {
		if i == 8 || i == 13 || i == 18 || i == 23 {
			if c != '-' {
				return Invalid("id must be a UUID")
			}
			continue
		}
		if !strings.ContainsRune("0123456789abcdefABCDEF", c) {
			return Invalid("id must be a UUID")
		}
	}
	return nil
}

func NotAvailable(capability string) error {
	return Fail("not_available", fmt.Sprintf("%s is not implemented in the M1 core", capability))
}
