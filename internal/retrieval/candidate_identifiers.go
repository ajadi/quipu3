package retrieval

import (
	"context"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/ajadi/quipu3/internal/scopepolicy"
)

// ExplicitIdentifierCompatibilityProvider nominates a bounded structured subset.
// Equal identifier mentions are a compatibility hypothesis, never entity identity,
// duplicate proof or permission to merge. Unsupported text and unequal sets are
// unknown: different mentions can be aliases of the same subject.
type ExplicitIdentifierCompatibilityProvider struct{}

func (ExplicitIdentifierCompatibilityProvider) Identity() string {
	return "explicit-identifier-mentions/v2"
}

func (ExplicitIdentifierCompatibilityProvider) Classify(ctx context.Context, left, right scopepolicy.Record) (CandidateCompatibilityDecision, error) {
	result := CandidateCompatibilityDecision{Left: candidateRevision(left), Right: candidateRevision(right), Compatibility: CandidateUnknown}
	a, ok, err := identifierMentions(ctx, left.Atom.Content)
	if err != nil || !ok {
		return result, err
	}
	b, ok, err := identifierMentions(ctx, right.Atom.Content)
	if err != nil || !ok {
		return result, err
	}
	if len(a) != len(b) {
		return result, nil
	}
	for id := range a {
		if _, exists := b[id]; !exists {
			return result, nil
		}
	}
	result.Compatibility = CandidateCompatible
	return result, ctx.Err()
}

// Grammar v2: case-sensitive letter/digit segments separated by '-' or '_',
// with at least one letter and digit. No normalization or semantic role inference.
// Bodies containing '://', the listed quotation/bracket characters or NUL are
// unsupported. Other citation/URI contexts and different subjects mentioning the
// same identifier can still yield false compatibility hypotheses; no subject
// extraction or general URL detection is claimed. Angle characters are allowed
// as mathematical comparators; markup and angle citations can yield hypotheses.
func identifierMentions(ctx context.Context, body string) (map[string]struct{}, bool, error) {
	if err := ctx.Err(); err != nil {
		return nil, false, err
	}
	if len(body) > 64*1024 || !utf8.ValidString(body) || strings.ContainsAny(body, "\x00\"'`[]{}«»“”‘’") || strings.Contains(body, "://") {
		return nil, false, nil
	}
	ids := make(map[string]struct{})
	start := -1
	flush := func(end int) bool {
		if start < 0 {
			return true
		}
		token := body[start:end]
		start = -1
		if len(token) > 128 {
			return false
		}
		letter, digit, separator, previousSeparator := false, false, false, true
		for _, r := range token {
			if r == '-' || r == '_' {
				if previousSeparator {
					return true
				}
				separator, previousSeparator = true, true
			} else {
				letter = letter || unicode.IsLetter(r)
				digit = digit || unicode.IsDigit(r)
				previousSeparator = false
			}
		}
		if letter && digit && separator && !previousSeparator {
			ids[token] = struct{}{}
		}
		return len(ids) <= 32
	}
	for offset, r := range body {
		if err := ctx.Err(); err != nil {
			return nil, false, err
		}
		if unicode.IsLetter(r) || unicode.IsDigit(r) || r == '-' || r == '_' {
			if start < 0 {
				start = offset
			}
		} else if !flush(offset) {
			return nil, false, nil
		}
	}
	if !flush(len(body)) {
		return nil, false, nil
	}
	return ids, len(ids) > 0, ctx.Err()
}
