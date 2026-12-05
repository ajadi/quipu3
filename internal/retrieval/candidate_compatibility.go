package retrieval

import (
	"context"
	"encoding/json"
	"time"
	"unicode/utf8"

	"github.com/ajadi/quipu3/internal/domain"
	"github.com/ajadi/quipu3/internal/scopepolicy"
)

type CandidateRevision struct {
	ID       string `json:"id"`
	Revision int64  `json:"revision"`
}

// CandidateCompatibility is a semantic hypothesis, never identity or authority.
type CandidateCompatibility string

const (
	CandidateCompatible   CandidateCompatibility = "compatible"
	CandidateIncompatible CandidateCompatibility = "incompatible"
	CandidateUnknown      CandidateCompatibility = "unknown"
)

type CandidateCompatibilityDecision struct {
	Left          CandidateRevision      `json:"left"`
	Right         CandidateRevision      `json:"right"`
	Compatibility CandidateCompatibility `json:"compatibility"`
}

// CandidateCompatibilityProvider receives only already-authorized, redacted
// snapshots. Its identity must pin its adapter/model/configuration generation.
// No implementation is installed or activated by this interface.
// Implementations must honor cancellation/deadlines synchronously and must not
// perform network inference, durable writes or content-bearing diagnostics.
// Neither callback may reenter Store or any authorized capability operation:
// the caller holds an authority read fence, and recursive reads can deadlock
// when a writer is waiting. Providers are trusted internal adapters only.
type CandidateCompatibilityProvider interface {
	Identity() string
	Classify(context.Context, scopepolicy.Record, scopepolicy.Record) (CandidateCompatibilityDecision, error)
}

type CandidateCompatibilityResult struct {
	Provider string                           `json:"provider"`
	Records  []scopepolicy.Record             `json:"records"`
	Pairs    []CandidateCompatibilityDecision `json:"compatible_pairs"`
}

// ClassifyCandidatePairs is an internal computation boundary, not a public v2
// endpoint or duplicate selector. The prepared store operation must authorize
// complete closure before supplying records, hold its original authority fence,
// supply checkOriginal for that same decision, and fence final publication.
// A compatible pair is not evidence of duplication, contradiction or support.
func ClassifyCandidatePairs(parent context.Context, records []scopepolicy.Record, provider CandidateCompatibilityProvider, checkOriginal func(context.Context) error) (CandidateCompatibilityResult, error) {
	return classifyCandidatePairs(parent, records, provider, checkOriginal, "")
}

// expectedIdentity binds shortlisted calls to the generation pinned before
// embedding. A new helper invocation must not silently adopt another generation.
func classifyCandidatePairs(parent context.Context, records []scopepolicy.Record, provider CandidateCompatibilityProvider, checkOriginal func(context.Context) error, expectedIdentity string) (CandidateCompatibilityResult, error) {
	zero := CandidateCompatibilityResult{}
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
			return domain.Fail("not_available", "candidate compatibility is unavailable")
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
	if provider == nil {
		return zero, domain.Fail("not_available", "candidate compatibility is unavailable")
	}
	identity := provider.Identity()
	if identity == "" || len(identity) > 128 || !utf8.ValidString(identity) || (expectedIdentity != "" && identity != expectedIdentity) {
		return zero, domain.Fail("not_available", "candidate compatibility is unavailable")
	}
	retained, err := DeduplicateCandidateRecords(ctx, records)
	if err != nil {
		return zero, err
	}
	if err := check(); err != nil {
		return zero, err
	}
	result := CandidateCompatibilityResult{Provider: identity, Records: retained.Records, Pairs: make([]CandidateCompatibilityDecision, 0)}
	for i, left := range result.Records {
		for _, right := range result.Records[i+1:] {
			if err := check(); err != nil {
				return zero, err
			}
			// Missing or incompatible authoritative kinds never reach a provider.
			if left.Atom.Kind == "" || left.Atom.Kind != right.Atom.Kind {
				continue
			}
			// Providers cannot mutate retained output or later pair inputs.
			pair, err := json.Marshal([2]scopepolicy.Record{left, right})
			if err != nil {
				return zero, domain.Fail("not_available", "candidate compatibility is unavailable")
			}
			var detached [2]scopepolicy.Record
			if err := json.Unmarshal(pair, &detached); err != nil {
				return zero, err
			}
			if err := check(); err != nil {
				return zero, err
			}
			if provider.Identity() != identity {
				return zero, domain.Fail("not_available", "candidate compatibility is unavailable")
			}
			// Identity is also a provider callback; it cannot invalidate the
			// original decision and still receive content in Classify.
			if err := check(); err != nil {
				return zero, err
			}
			decision, providerErr := provider.Classify(ctx, detached[0], detached[1])
			if err := check(); err != nil {
				return zero, err
			}
			if providerErr != nil || provider.Identity() != identity || decision.Left != candidateRevision(left) || decision.Right != candidateRevision(right) {
				return zero, domain.Fail("not_available", "candidate compatibility is unavailable")
			}
			switch decision.Compatibility {
			case CandidateCompatible:
				result.Pairs = append(result.Pairs, decision)
			case CandidateIncompatible, CandidateUnknown:
				// Preserve both records; no eligible pair or independent vote.
			default:
				return zero, domain.Fail("not_available", "candidate compatibility is unavailable")
			}
		}
	}
	encoded, err := json.Marshal(result)
	if err != nil {
		return zero, err
	}
	if len(encoded) > domain.CandidateDedupMaxBytes {
		return zero, domain.Fail("not_available", "candidate dedup resource budget reached")
	}
	if err := check(); err != nil {
		return zero, err
	}
	return result, nil
}

func candidateRevision(r scopepolicy.Record) CandidateRevision {
	return CandidateRevision{ID: r.Atom.ID, Revision: r.Atom.Revision}
}
