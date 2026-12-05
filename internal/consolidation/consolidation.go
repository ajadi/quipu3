// Package consolidation owns bounded proposals, never semantic acceptance or model credentials.
package consolidation

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/ajadi/quipu3/internal/domain"
	"github.com/ajadi/quipu3/internal/maintenance"
	"github.com/ajadi/quipu3/internal/scopepolicy"
)

const Operation = "memory.consolidate/v1"

type Source struct {
	Kind    string `json:"kind"`
	ID      string `json:"id"`
	Version int    `json:"version"`
}
type Group struct {
	ID      string   `json:"group_id"`
	Sources []Source `json:"sources"`
}
type HandlerRef struct {
	ID      string `json:"id"`
	Version int    `json:"version"`
}
type Request struct {
	Operation             string     `json:"operation"`
	ID                    string     `json:"consolidation_id"`
	Groups                []Group    `json:"groups"`
	Handler               HandlerRef `json:"handler"`
	ConfigurationRevision string     `json:"configuration_revision"`
	DependencyToken       string     `json:"dependency_token"`
}
type Original struct {
	Source    Source                 `json:"source"`
	Assertion domain.KnowledgeSource `json:"assertion"`
	Text      string                 `json:"text"`
	Outcome   string                 `json:"outcome"`
}
type Input struct {
	Request     Request    `json:"request"`
	Originals   []Original `json:"originals"`
	Memberships []string   `json:"memberships"`
}
type Applicability struct {
	Project       string   `json:"project"`
	Environment   string   `json:"environment"`
	Version       string   `json:"version"`
	Preconditions []string `json:"preconditions"`
	Exceptions    []string `json:"exceptions"`
}
type Features struct {
	Negations  []string `json:"negations"`
	Numbers    []string `json:"numbers"`
	Versions   []string `json:"versions"`
	Conditions []string `json:"conditions"`
	Exceptions []string `json:"exceptions"`
}
type Outcomes struct {
	Successful []Source `json:"successful"`
	Failed     []Source `json:"failed"`
}
type Candidate struct {
	Status        string        `json:"status"`
	Sources       []Source      `json:"sources"`
	Text          string        `json:"text"`
	Applicability Applicability `json:"applicability"`
	Features      Features      `json:"semantic_features"`
	Outcomes      Outcomes      `json:"outcome_cases"`
	PolicyID      string        `json:"policy_id"`
	PolicyVersion string        `json:"policy_version"`
	Analyzer      HandlerRef    `json:"analyzer"`
	// ProtectedChanges is the domain.ProtectedChanges report of Text against
	// the originals. The candidate is verbatim, so it is expected to be empty
	// and is then absent; it flags, it never verifies.
	ProtectedChanges []domain.ProtectedChange `json:"protected_changes,omitempty"`
}
type Result struct {
	Operation string    `json:"operation"`
	ID        string    `json:"consolidation_id"`
	Status    string    `json:"status"`
	JobID     string    `json:"job_id,omitempty"`
	Candidate Candidate `json:"candidate"`
}
type Receipt struct {
	Operation string `json:"operation"`
	ID        string `json:"consolidation_id"`
	Status    string `json:"status"`
	JobID     string `json:"job_id"`
}
type Application struct {
	ID              string `json:"consolidation_id"`
	CommandID       string `json:"command_id"`
	DependencyToken string `json:"dependency_token"`
}
type ApplicationReceipt struct {
	ID        string                    `json:"consolidation_id"`
	CommandID string                    `json:"command_id"`
	Knowledge []domain.KnowledgeReceipt `json:"knowledge"`
}

var tokenPattern = regexp.MustCompile(`^[a-f0-9]{64}$`)
var identifierPattern = regexp.MustCompile(`^[A-Za-z0-9._:-]{1,128}$`)

func ValidateApplication(r Application) error {
	if !identifierPattern.MatchString(r.ID) || domain.ValidateID(r.CommandID) != nil || !tokenPattern.MatchString(r.DependencyToken) {
		return domain.Invalid("invalid consolidation application")
	}
	return nil
}

// Decode rejects extensions rather than guessing a new protocol version.
func Decode(raw []byte, value any) error {
	if len(raw) == 0 || len(raw) > maintenance.MaxInputBytes || !utf8.Valid(raw) {
		return domain.Invalid("consolidation bytes exceed bound")
	}
	tree, err := messageTree(raw)
	if err != nil {
		return domain.Invalid("invalid consolidation message")
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if d.Decode(value) != nil || d.Decode(new(any)) != io.EOF {
		return domain.Invalid("invalid consolidation message")
	}
	canonical, err := json.Marshal(value)
	if err != nil {
		return domain.Invalid("invalid consolidation message")
	}
	want, err := messageTree(canonical)
	if err != nil || !reflect.DeepEqual(tree, want) {
		return domain.Invalid("noncanonical consolidation fields")
	}
	return nil
}

func messageTree(raw []byte) (any, error) {
	d := json.NewDecoder(bytes.NewReader(raw))
	d.UseNumber()
	tree, err := messageToken(d, 0)
	if err != nil {
		return nil, err
	}
	if _, err = d.Token(); err != io.EOF {
		return nil, domain.Invalid("trailing consolidation message")
	}
	return tree, nil
}

func messageToken(d *json.Decoder, depth int) (any, error) {
	if depth > 32 {
		return nil, domain.Invalid("consolidation message nesting exceeds bound")
	}
	t, err := d.Token()
	if err != nil {
		return nil, err
	}
	switch t {
	case json.Delim('{'):
		object := map[string]any{}
		for d.More() {
			key, e := d.Token()
			name, ok := key.(string)
			if e != nil || !ok {
				return nil, domain.Invalid("invalid consolidation key")
			}
			if _, found := object[name]; found {
				return nil, domain.Invalid("duplicate consolidation key")
			}
			object[name], err = messageToken(d, depth+1)
			if err != nil {
				return nil, err
			}
		}
		_, err = d.Token()
		return object, err
	case json.Delim('['):
		values := []any{}
		for d.More() {
			v, e := messageToken(d, depth+1)
			if e != nil {
				return nil, e
			}
			values = append(values, v)
		}
		_, err = d.Token()
		return values, err
	}
	return t, nil
}
func ValidateRequest(r Request, prepared bool) error {
	if r.Operation != Operation || !identifierPattern.MatchString(r.ID) || !identifierPattern.MatchString(r.ConfigurationRevision) || !identifierPattern.MatchString(r.Handler.ID) || r.Handler.Version < 1 || r.Handler.Version > 65535 || len(r.Groups) < 1 || len(r.Groups) > 16 || prepared && !tokenPattern.MatchString(r.DependencyToken) || !prepared && r.DependencyToken != "" {
		return domain.Invalid("invalid consolidation request")
	}
	groups := map[string]bool{}
	union := map[Source]bool{}
	versions := map[string]int{}
	for _, group := range r.Groups {
		if !identifierPattern.MatchString(group.ID) || groups[group.ID] || len(group.Sources) < 1 || len(group.Sources) > 32 {
			return domain.Invalid("invalid consolidation group")
		}
		groups[group.ID] = true
		ids := map[string]bool{}
		for _, source := range group.Sources {
			key := source.Kind + ":" + source.ID
			if source.Kind != "evidence" && source.Kind != "assertion" || domain.ValidateID(source.ID) != nil || source.Version < 1 || source.Version > 1024 || source.Kind == "evidence" && source.Version != 1 || ids[key] || versions[key] != 0 && versions[key] != source.Version {
				return domain.Invalid("invalid consolidation source")
			}
			ids[key] = true
			versions[key] = source.Version
			union[source] = true
		}
	}
	if len(union) > 32 {
		return domain.Invalid("consolidation source union exceeds bound")
	}
	b, err := json.Marshal(r)
	if err != nil || len(b) > maintenance.MaxInputBytes {
		return domain.Invalid("consolidation request exceeds bound")
	}
	return nil
}
func Sources(r Request) []Source {
	var result []Source
	for _, group := range r.Groups {
		for _, source := range group.Sources {
			if !slices.Contains(result, source) {
				result = append(result, source)
			}
		}
	}
	return result
}

type Highlight struct {
	Source Source `json:"source"`
	Quote  string `json:"quote"`
}
type Proposal struct {
	ID              string      `json:"consolidation_id"`
	DependencyToken string      `json:"dependency_token"`
	Highlights      []Highlight `json:"highlights"`
}

// Provider is an external adapter. One call receives only the admitted bounded input.
type Provider interface {
	Propose(context.Context, Input) (json.RawMessage, error)
}
type Handler struct {
	Revision  string
	Reference HandlerRef
	Provider  Provider
}

func (h *Handler) Validate(ctx context.Context, token string) error {
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if !identifierPattern.MatchString(h.Revision) || !identifierPattern.MatchString(h.Reference.ID) || h.Reference.Version < 1 || h.Reference.Version > 65535 || !tokenPattern.MatchString(token) {
		return maintenance.ErrDependencyChanged
	}
	return nil
}
func (h *Handler) Run(ctx context.Context, raw json.RawMessage) (json.RawMessage, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	var input Input
	if Decode(raw, &input) != nil || ValidateRequest(input.Request, true) != nil || input.Request.ConfigurationRevision != h.Revision || input.Request.Handler != h.Reference {
		return nil, maintenance.ErrDependencyChanged
	}
	if _, err := Build(input, nil); err != nil {
		return nil, err
	}
	var proposal Proposal
	if h.Provider != nil {
		// The adapter receives its own decoded copy; slice mutation cannot alter the Core baseline.
		var external Input
		if Decode(raw, &external) != nil {
			return nil, domain.Invalid("invalid consolidation input")
		}
		out, err := h.Provider.Propose(ctx, external)
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		if err != nil {
			return nil, domain.Fail("not_available", "consolidation provider unavailable")
		}
		if Decode(out, &proposal) != nil {
			return nil, domain.Invalid("invalid consolidation provider proposal")
		}
		if proposal.ID != input.Request.ID || proposal.DependencyToken != input.Request.DependencyToken || len(proposal.Highlights) > 16 {
			return nil, domain.Invalid("consolidation provider binding changed")
		}
	}
	result, err := Build(input, proposal.Highlights)
	if err != nil {
		return nil, err
	}
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	return json.Marshal(result)
}

var numeric = regexp.MustCompile(`\b[0-9]+(?:\.[0-9]+)*\b`)
var version = regexp.MustCompile(`\b[vV]?[0-9]+\.[0-9]+(?:\.[0-9]+)*\b`)

func addUnique(values *[]string, value string) {
	if !slices.Contains(*values, value) {
		*values = append(*values, value)
	}
}
func annotations(text string, f *Features) {
	for _, number := range numeric.FindAllString(text, -1) {
		addUnique(&f.Numbers, number)
	}
	for _, value := range version.FindAllString(text, -1) {
		addUnique(&f.Versions, value)
	}
	for _, line := range strings.Split(text, "\n") {
		lower := " " + strings.ToLower(line) + " "
		for _, marker := range []string{" not ", " never ", " no ", " mustn't ", " don't ", " нельзя ", " не ", " никогда "} {
			if strings.Contains(lower, marker) {
				addUnique(&f.Negations, line)
				break
			}
		}
		for _, marker := range []string{" if ", " only ", " unless ", " when ", " если ", " только ", " при "} {
			if strings.Contains(lower, marker) {
				addUnique(&f.Conditions, line)
				break
			}
		}
		for _, marker := range []string{" except ", " exception ", " unless ", " кроме ", " исключение "} {
			if strings.Contains(lower, marker) {
				addUnique(&f.Exceptions, line)
				break
			}
		}
	}
}

// Build is extractive. The annotations are navigation, not a general language truth oracle.
func Build(input Input, highlights []Highlight) (Result, error) {
	var zero Result
	if ValidateRequest(input.Request, true) != nil || len(input.Originals) != len(Sources(input.Request)) || len(input.Memberships) < 1 || len(input.Memberships) > 16 {
		return zero, domain.Invalid("invalid consolidation originals")
	}
	seen := map[string]bool{}
	for _, member := range input.Memberships {
		if !scopepolicy.ScopeID(member) || seen[member] {
			return zero, domain.Invalid("invalid consolidation memberships")
		}
		seen[member] = true
	}
	c := Candidate{Status: "proposed", Sources: Sources(input.Request), PolicyID: "verbatim-consolidation", PolicyVersion: "1", Analyzer: input.Request.Handler,
		Applicability: Applicability{Environment: "unknown", Version: "unknown", Preconditions: []string{}, Exceptions: []string{}},
		Features:      Features{Negations: []string{}, Numbers: []string{}, Versions: []string{}, Conditions: []string{}, Exceptions: []string{}}, Outcomes: Outcomes{Successful: []Source{}, Failed: []Source{}}}
	var text strings.Builder
	if len(highlights) > 16 {
		return zero, domain.Invalid("consolidation highlights exceed bound")
	}
	for _, highlight := range highlights {
		valid := false
		for _, original := range input.Originals {
			if original.Source == highlight.Source && highlight.Quote != "" && slices.Contains(strings.Split(original.Text, "\n\n"), highlight.Quote) {
				valid = true
				break
			}
		}
		if !valid {
			return zero, domain.Invalid("consolidation highlight changed original paragraph")
		}
		text.WriteString("Highlight: ")
		text.WriteString(highlight.Quote)
		text.WriteString("\n\n")
	}
	for i, original := range input.Originals {
		if original.Source != c.Sources[i] || original.Source.Kind == "assertion" && (original.Source.ID != original.Assertion.AssertionID || original.Source.Version != original.Assertion.Version) || original.Text == "" || !utf8.ValidString(original.Text) || strings.ContainsRune(original.Text, '\x00') || strings.TrimSpace(original.Text) == "" || domain.ValidateID(original.Assertion.AssertionID) != nil || original.Assertion.Version < 1 || original.Assertion.Version > 1024 || original.Assertion.Role != "unknown" || !slices.Contains([]string{"unknown", "successful", "failed"}, original.Outcome) {
			return zero, domain.Invalid("invalid consolidation source content")
		}
		text.WriteString("Source ")
		text.WriteString(original.Source.ID)
		text.WriteString(":\n")
		text.WriteString(original.Text)
		text.WriteString("\n\n")
		annotations(original.Text, &c.Features)
		if original.Outcome == "successful" {
			c.Outcomes.Successful = append(c.Outcomes.Successful, original.Source)
		}
		if original.Outcome == "failed" {
			c.Outcomes.Failed = append(c.Outcomes.Failed, original.Source)
		}
	}
	c.Text = text.String()
	// The source labels and highlight markers are structure, not content.
	originals, structure := []string{}, []string{"Highlight: "}
	for _, original := range input.Originals {
		originals = append(originals, original.Text)
		structure = append(structure, "Source "+original.Source.ID+":")
	}
	c.ProtectedChanges = domain.ProtectedChangesAllowing(originals, structure, c.Text)
	c.Applicability.Preconditions = slices.Clone(c.Features.Conditions)
	c.Applicability.Exceptions = slices.Clone(c.Features.Exceptions)
	for _, membership := range input.Memberships {
		if strings.HasPrefix(membership, "project:") {
			if c.Applicability.Project == "" {
				c.Applicability.Project = membership
			} else {
				c.Applicability.Project = "multiple"
				break
			}
		}
	}
	if len(c.Text) > domain.MaxKnowledgeContent {
		return zero, domain.Fail("not_available", "consolidation candidate text exceeds bound")
	}
	result := Result{Operation: Operation, ID: input.Request.ID, Status: "candidate", Candidate: c}
	raw, err := json.Marshal(result)
	// Typed delivery adds a UUID job_id. Keep its bytes within the same result budget.
	if err != nil || len(raw)+48 > maintenance.MaxResultBytes {
		return zero, domain.Fail("not_available", "consolidation result exceeds bound")
	}
	return result, nil
}

// ValidateResult reproduces content and annotations; provider claims cannot bypass Core checks.
func ValidateResult(input Input, raw []byte) (Result, error) {
	var result Result
	if Decode(raw, &result) != nil || result.JobID != "" {
		return result, domain.Invalid("invalid consolidation result")
	}
	// Highlights are complete source paragraphs; reconstruct their exact prefix before originals.
	var highlights []Highlight
	text := result.Candidate.Text
	for strings.HasPrefix(text, "Highlight: ") {
		var best Highlight
		for _, original := range input.Originals {
			for _, paragraph := range strings.Split(original.Text, "\n\n") {
				prefix := "Highlight: " + paragraph + "\n\n"
				if paragraph != "" && len(paragraph) > len(best.Quote) && strings.HasPrefix(text, prefix) {
					best = Highlight{Source: original.Source, Quote: paragraph}
				}
			}
		}
		if best.Quote == "" || len(highlights) >= 16 {
			return result, domain.Invalid("invalid consolidation highlight")
		}
		highlights = append(highlights, best)
		text = strings.TrimPrefix(text, "Highlight: "+best.Quote+"\n\n")
	}
	expected, err := Build(input, highlights)
	if err != nil {
		return result, err
	}
	a, _ := json.Marshal(expected)
	b, _ := json.Marshal(result)
	if !bytes.Equal(a, b) {
		return result, domain.Invalid("consolidation result changed admitted content or metadata")
	}
	return result, nil
}
