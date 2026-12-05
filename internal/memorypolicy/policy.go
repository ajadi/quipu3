package memorypolicy

import (
	"bytes"
	"encoding/json"
	"github.com/ajadi/quipu3/internal/domain"
	"github.com/ajadi/quipu3/internal/intake"
	"github.com/ajadi/quipu3/internal/scopepolicy"
	"io"
	"math"
	"slices"
	"strings"
)

func Parse(raw []byte) (Request, intake.Parsed, error) {
	var request Request
	var zero intake.Parsed
	if len(raw) == 0 || len(raw) > intake.MaxEnvelopeBytes+4096 {
		return request, zero, domain.Invalid("memory ingest exceeds its bound")
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&request) != nil || decoder.Decode(&struct{}{}) != io.EOF || request.Operation != Operation {
		return Request{}, zero, domain.Invalid("unsupported memory ingest request")
	}
	if len(request.Memberships) < 1 || len(request.Memberships) > MaxMemberships {
		return Request{}, zero, domain.Invalid("explicit bounded memberships are required")
	}
	seen := map[string]bool{}
	for _, scope := range request.Memberships {
		if len(scope) > 128 || !scopepolicy.ScopeID(scope) || seen[scope] {
			return Request{}, zero, domain.Invalid("invalid memberships")
		}
		seen[scope] = true
	}
	request.Memberships = slices.Clone(request.Memberships)
	slices.Sort(request.Memberships)
	parsed, err := intake.Parse(request.Envelope)
	if err != nil {
		return Request{}, zero, err
	}
	return request, parsed, nil
}

func (c Configuration) Validate() error {
	if c.Version != 1 || c.Revision < 1 || !strings.HasPrefix(c.CurrentProject, "project:") || len(c.CurrentProject) > 128 || len(c.Rules) > 32 || len(c.Replacements) > 16 || !scopepolicy.Text(c.CurrentProject) {
		return domain.Invalid("invalid memory policy configuration")
	}
	seen := map[string]bool{}
	for _, r := range c.Rules {
		if !slices.Contains(domain.Kinds, r.Kind) {
			return domain.Invalid("invalid configured candidate kind")
		}
		switch r.EventType {
		case "conversation.turn/1", "git.commit/1", "worker.result/1", "client.note/1", "client.note/2":
		default:
			return domain.Invalid("unsupported memory extraction rule")
		}
		if r.StatementKind != "" && r.EventType != "client.note/2" {
			return domain.Invalid("statement kind requires versioned note")
		}
		if r.StatementKind != "" && !slices.Contains([]string{"observation", "proposal", "decision", "hypothesis", "correction"}, r.StatementKind) {
			return domain.Invalid("invalid statement kind rule")
		}
		if r.Durability != "standard" && r.Durability != "durable" || math.IsNaN(r.Utility) || math.IsInf(r.Utility, 0) || r.Utility < 0 || r.Utility > 1 || len(r.Reason) < 1 || len(r.Reason) > 512 || !scopepolicy.Text(r.Reason) {
			return domain.Invalid("invalid value rule")
		}
		key := r.EventType + "/" + r.StatementKind
		if seen[key] {
			return domain.Invalid("duplicate memory rule")
		}
		seen[key] = true
	}
	seenReplacement := map[string]bool{}
	for _, r := range c.Replacements {
		if domain.ValidateID(r.OldID) != nil || domain.ValidateID(r.NewID) != nil || r.OldID == r.NewID || r.OldRevision < 1 || r.NewRevision != 1 || len(r.Reason) < 1 || len(r.Reason) > 512 || !scopepolicy.Text(r.Reason) || seenReplacement[r.NewID] {
			return domain.Invalid("invalid exact replacement configuration")
		}
		seenReplacement[r.NewID] = true
	}
	return validateEntityConfiguration(c)
}

func Extract(p intake.Parsed, c Configuration) (Candidate, bool, error) {
	if err := c.Validate(); err != nil {
		return Candidate{}, false, err
	}
	if p.Envelope.Reference != nil {
		return Candidate{}, false, domain.Fail("not_available", "reference mapping is unavailable")
	}
	var v struct {
		Text            string   `json:"text"`
		Message         string   `json:"message"`
		Summary         string   `json:"summary"`
		StatementKind   string   `json:"statement_kind"`
		CorrectsEventID string   `json:"corrects_event_id"`
		Tags            []string `json:"tags"`
	}
	if json.Unmarshal(p.Envelope.Payload, &v) != nil {
		return Candidate{}, false, domain.Invalid("invalid retained event")
	}
	kind := v.StatementKind
	if kind == "" {
		kind = "unknown"
	}
	var text string
	switch p.Envelope.EventType {
	case "client.note/1", "client.note/2", "conversation.turn/1":
		text = v.Text
	case "git.commit/1":
		text = v.Message
	case "worker.result/1":
		text = v.Summary
	default:
		return Candidate{}, false, nil
	}
	for _, r := range c.Rules {
		if r.EventType == p.Envelope.EventType && (r.StatementKind == "" || r.StatementKind == kind) && strings.TrimSpace(text) != "" {
			return Candidate{r.Kind, text, kind, r.Durability, r.Utility, r.Reason, slices.Clone(v.Tags), v.CorrectsEventID}, true, nil
		}
	}
	return Candidate{}, false, nil
}

// ExactDuplicate does not collapse independent Evidence or normalize language,
// numbers, negations, versions, conditions, restrictions or source claims.
func ExactDuplicate(candidate Candidate, memberships []string, guard scopepolicy.Guard, existing RetainedCandidate) bool {
	return candidate.Kind == existing.Candidate.Kind && candidate.Text == existing.Candidate.Text && candidate.StatementKind == existing.Candidate.StatementKind && slices.Equal(memberships, existing.Memberships) && equalGuard(guard, existing.Guard)
}
func equalGuard(a, b scopepolicy.Guard) bool {
	x, _ := json.Marshal(a)
	y, _ := json.Marshal(b)
	return bytes.Equal(x, y)
}
