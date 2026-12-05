package retrieval

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"io"
	"math"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/ajadi/quipu3/internal/domain"
	"github.com/ajadi/quipu3/internal/scopepolicy"
)

const StructuredConflictClassifier = "structured-fact/v1"

// ClassifyStructuredFactPair reuses the accepted strict structured fact classifier
// for an exact, already-authorized pair, without inventing semantic calibration.
// The caller retains and rechecks source, endpoint and revision authority.
func ClassifyStructuredFactPair(ctx context.Context, leftKind, leftContent, rightKind, rightContent string) (CandidateConflictDecision, error) {
	if err := ctx.Err(); err != nil {
		return CandidateConflictDecision{}, err
	}
	result := CandidateConflictDecision{Status: "unknown", Reason: "unsupported_kind"}
	if leftKind == "fact" && rightKind == "fact" {
		result = classifyStructuredAssertions(parseStructuredAssertion(leftContent), parseStructuredAssertion(rightContent))
	}
	if err := ctx.Err(); err != nil {
		return CandidateConflictDecision{}, err
	}
	return result, nil
}

// StructuredFactCompatibilityProvider nominates only matching explicit fact keys.
// Compatibility does not assert contradiction, identity or source authority.
type StructuredFactCompatibilityProvider struct{}

func (StructuredFactCompatibilityProvider) Identity() string {
	return "structured-fact-compatibility/v1"
}

func (StructuredFactCompatibilityProvider) Classify(ctx context.Context, left, right scopepolicy.Record) (CandidateCompatibilityDecision, error) {
	decision := CandidateCompatibilityDecision{Left: candidateRevision(left), Right: candidateRevision(right), Compatibility: CandidateUnknown}
	if err := ctx.Err(); err != nil {
		return decision, err
	}
	if left.Atom.Kind != "fact" || right.Atom.Kind != "fact" {
		return decision, nil
	}
	l, r := parseStructuredAssertion(left.Atom.Content), parseStructuredAssertion(right.Atom.Content)
	if err := ctx.Err(); err != nil {
		return decision, err
	}
	if l == nil || r == nil {
		return decision, nil
	}
	decision.Compatibility = CandidateIncompatible
	if l.Subject == r.Subject && l.Property == r.Property && l.Unit == r.Unit {
		decision.Compatibility = CandidateCompatible
	}
	return decision, nil
}

// StructuredAssertion asserts one exclusive value for a subject/property/unit.
// It is a deliberately narrow content format, not a natural-language parser or
// a source-authority credential. Interval bounds are half-open; absent is open.
type StructuredAssertion struct {
	Version    int        `json:"version"`
	Subject    string     `json:"subject"`
	Property   string     `json:"property"`
	Value      string     `json:"value"`
	Unit       string     `json:"unit"`
	Polarity   string     `json:"polarity"`
	ValidFrom  *time.Time `json:"valid_from,omitempty"`
	ValidUntil *time.Time `json:"valid_until,omitempty"`
}

type CandidateConflictDecision struct {
	Status string               `json:"status"`
	Reason string               `json:"reason"`
	Left   *StructuredAssertion `json:"left_assertion,omitempty"`
	Right  *StructuredAssertion `json:"right_assertion,omitempty"`
}

type CandidateConflictProposal struct {
	Pair     SemanticCandidatePair     `json:"candidate_pair"`
	Decision CandidateConflictDecision `json:"decision"`
	// Classification never infers replacement authority. An explicit signal is
	// bound separately by the durable replacement command and its receipt.
	ReplacementSignal string `json:"replacement_signal"`
}

type CandidateConflictResult struct {
	Semantic   CandidateSemanticResult     `json:"semantic"`
	Classifier string                      `json:"classifier"`
	Proposals  []CandidateConflictProposal `json:"proposals"`
}

// CandidateConflictReadAccess retains the original prepared read and publication
// decision. Content-bearing results are publishable only through Publish.
type CandidateConflictReadAccess interface {
	Read(context.Context, domain.CandidateDedupQuery) (CandidateConflictResult, error)
	Publish(context.Context, func(context.Context) error) error
}

// ClassifySemanticConflicts operates only on nominated, authorized snapshots.
// The caller must hold the original authority fence during computation and final
// publication. A proposal never authorizes a durable relation or replacement.
func ClassifySemanticConflicts(parent context.Context, semantic CandidateSemanticResult, checkOriginal func(context.Context) error) (CandidateConflictResult, error) {
	zero := CandidateConflictResult{}
	ctx, cancel := context.WithTimeout(parent, 10*time.Second)
	defer cancel()
	check := func() error {
		if err := ctx.Err(); err != nil {
			return err
		}
		if deadline, ok := ctx.Deadline(); ok && !time.Now().Before(deadline) {
			return context.DeadlineExceeded
		}
		if checkOriginal == nil {
			return conflictUnavailable()
		}
		if err := checkOriginal(ctx); err != nil {
			return err
		}
		if deadline, ok := ctx.Deadline(); ok && !time.Now().Before(deadline) {
			return context.DeadlineExceeded
		}
		return ctx.Err()
	}
	if err := check(); err != nil {
		return zero, err
	}
	c := semantic.Configuration
	digest, err := hex.DecodeString(c.CalibrationSHA256)
	if semantic.Version != 2 || semantic.Mode != "semantic" || c.Model.Validate() != nil || strings.TrimSpace(c.Model.ModelRevision) == "" || math.IsNaN(c.Threshold) || math.IsInf(c.Threshold, 0) || c.Threshold < -1 || c.Threshold > 1 || !conflictText(c.CalibrationID, false, 128) || err != nil || len(digest) != 32 || c.CalibrationSHA256 != strings.ToLower(c.CalibrationSHA256) || !conflictText(semantic.Compatibility, false, 128) {
		return zero, conflictUnavailable()
	}
	if len(semantic.Pairs) > domain.CandidateDedupMaxRecords*(domain.CandidateDedupMaxRecords-1)/2 {
		return zero, conflictUnavailable()
	}
	retained, err := DeduplicateCandidateRecords(ctx, semantic.Records)
	if err != nil {
		return zero, err
	}
	if len(retained.Records) != len(semantic.Records) {
		return zero, conflictUnavailable()
	}
	semantic.Records = retained.Records
	semantic.Pairs = append([]SemanticCandidatePair{}, semantic.Pairs...)
	result := CandidateConflictResult{Semantic: semantic, Classifier: StructuredConflictClassifier, Proposals: make([]CandidateConflictProposal, 0, len(semantic.Pairs))}
	baseline, err := json.Marshal(result)
	if err != nil || len(baseline) > domain.CandidateDedupMaxBytes {
		return zero, conflictUnavailable()
	}
	encodedBytes := len(baseline)
	records := make(map[CandidateRevision]int, len(semantic.Records))
	for i, record := range semantic.Records {
		records[candidateRevision(record)] = i
	}
	seen := make(map[[2]CandidateRevision]bool, len(semantic.Pairs))
	for _, pair := range semantic.Pairs {
		if err := check(); err != nil {
			return zero, err
		}
		li, lok := records[pair.Left]
		ri, rok := records[pair.Right]
		key := [2]CandidateRevision{pair.Left, pair.Right}
		if pair.Left.ID > pair.Right.ID {
			key = [2]CandidateRevision{pair.Right, pair.Left}
		}
		if !lok || !rok || pair.Left.ID == pair.Right.ID || seen[key] || math.IsNaN(pair.Score) || math.IsInf(pair.Score, 0) || pair.Score < c.Threshold || pair.Score > 1 || pair.Score < -1 {
			return zero, conflictUnavailable()
		}
		seen[key] = true
		left, right := semantic.Records[li].Atom, semantic.Records[ri].Atom
		decision := CandidateConflictDecision{Status: "unknown", Reason: "unsupported_kind"}
		if left.Kind == "fact" && right.Kind == "fact" {
			decision = classifyStructuredAssertions(parseStructuredAssertion(left.Content), parseStructuredAssertion(right.Content))
		}
		proposal := CandidateConflictProposal{Pair: pair, Decision: decision, ReplacementSignal: "none"}
		encodedProposal, err := json.Marshal(proposal)
		if err != nil {
			return zero, conflictUnavailable()
		}
		encodedBytes += len(encodedProposal)
		if len(result.Proposals) != 0 {
			encodedBytes++
		}
		if encodedBytes > domain.CandidateDedupMaxBytes {
			return zero, conflictUnavailable()
		}
		result.Proposals = append(result.Proposals, proposal)
	}
	encoded, err := json.Marshal(result)
	if err != nil || len(encoded) > domain.CandidateDedupMaxBytes {
		return zero, conflictUnavailable()
	}
	if err := check(); err != nil {
		return zero, err
	}
	return result, nil
}

func conflictUnavailable() error {
	return domain.Fail("not_available", "conflict classification is unavailable")
}

func conflictText(value string, empty bool, limit int) bool {
	return (empty || value != "") && len(value) <= limit && utf8.ValidString(value) && !strings.ContainsRune(value, 0) && !strings.ContainsRune(value, utf8.RuneError) && strings.TrimSpace(value) == value
}

// ParseStructuredAssertion accepts only the bounded structured-fact/v1 grammar.
// Parsing a source claim does not establish its truth or application authority.
func ParseStructuredAssertion(content string) *StructuredAssertion {
	if len(content) > domain.MaxContentBytes || !utf8.ValidString(content) {
		return nil
	}
	d := json.NewDecoder(strings.NewReader(content))
	token, err := d.Token()
	if err != nil || token != json.Delim('{') {
		return nil
	}
	fields := map[string]json.RawMessage{}
	for d.More() {
		token, err = d.Token()
		if err != nil {
			return nil
		}
		name, ok := token.(string)
		if !ok {
			return nil
		}
		switch name {
		case "version", "subject", "property", "value", "unit", "polarity", "valid_from", "valid_until":
		default:
			return nil
		}
		if _, exists := fields[name]; exists {
			return nil
		}
		var raw json.RawMessage
		if d.Decode(&raw) != nil {
			return nil
		}
		fields[name] = raw
	}
	if token, err = d.Token(); err != nil || token != json.Delim('}') {
		return nil
	}
	if _, err = d.Token(); err != io.EOF {
		return nil
	}
	a := &StructuredAssertion{}
	if json.Unmarshal(fields["version"], &a.Version) != nil || a.Version != 1 {
		return nil
	}
	for name, target := range map[string]*string{"subject": &a.Subject, "property": &a.Property, "value": &a.Value, "unit": &a.Unit, "polarity": &a.Polarity} {
		raw, exists := fields[name]
		if !exists || string(raw) == "null" || json.Unmarshal(raw, target) != nil || !conflictText(*target, name == "unit", 1024) {
			return nil
		}
	}
	if a.Polarity != "positive" && a.Polarity != "negative" {
		return nil
	}
	for name, target := range map[string]**time.Time{"valid_from": &a.ValidFrom, "valid_until": &a.ValidUntil} {
		if raw, exists := fields[name]; exists {
			var text string
			if json.Unmarshal(raw, &text) != nil || text == "" {
				return nil
			}
			value, err := time.Parse(time.RFC3339Nano, text)
			if err != nil {
				return nil
			}
			*target = &value
		}
	}
	if a.ValidFrom != nil && a.ValidUntil != nil && !a.ValidFrom.Before(*a.ValidUntil) {
		return nil
	}
	return a
}

func parseStructuredAssertion(content string) *StructuredAssertion {
	return ParseStructuredAssertion(content)
}

func classifyStructuredAssertions(left, right *StructuredAssertion) CandidateConflictDecision {
	d := CandidateConflictDecision{Status: "unknown", Reason: "unsupported_assertion", Left: left, Right: right}
	if left == nil || right == nil {
		return d
	}
	if left.Subject != right.Subject || left.Property != right.Property {
		d.Status, d.Reason = "non_conflict", "different_subject_or_property"
		return d
	}
	if left.Unit != right.Unit {
		d.Reason = "incomparable_units"
		return d
	}
	if (left.ValidUntil != nil && right.ValidFrom != nil && !right.ValidFrom.Before(*left.ValidUntil)) || (right.ValidUntil != nil && left.ValidFrom != nil && !left.ValidFrom.Before(*right.ValidUntil)) {
		d.Status, d.Reason = "non_conflict", "disjoint_validity"
		return d
	}
	if left.Value == right.Value {
		if left.Polarity != right.Polarity {
			d.Status, d.Reason = "contradiction", "opposite_polarity"
		} else {
			d.Status, d.Reason = "non_conflict", "equal_assertion"
		}
		return d
	}
	if left.Polarity == "positive" && right.Polarity == "positive" {
		d.Status, d.Reason = "contradiction", "exclusive_values"
		return d
	}
	d.Reason = "unequal_values_with_negation"
	return d
}
