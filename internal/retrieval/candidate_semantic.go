package retrieval

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"math"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/ajadi/quipu3/internal/domain"
	"github.com/ajadi/quipu3/internal/embed"
	"github.com/ajadi/quipu3/internal/scopepolicy"
)

// CandidateSemanticConfig is trusted composition, never request input. A receipt
// digest identifies the measured threshold; syntax validation is not approval of
// its quality. No configuration/provider is installed by this computation helper.
type CandidateSemanticConfig struct {
	Model             domain.EmbeddingIdentity `json:"model"`
	Threshold         float64                  `json:"threshold"`
	CalibrationID     string                   `json:"calibration_id"`
	CalibrationSHA256 string                   `json:"calibration_sha256"`
}

type SemanticCandidatePair struct {
	Left  CandidateRevision `json:"left"`
	Right CandidateRevision `json:"right"`
	Score float64           `json:"score"`
}

type CandidateSemanticResult struct {
	Version       int                     `json:"version"`
	Mode          string                  `json:"mode"`
	Configuration CandidateSemanticConfig `json:"configuration"`
	Compatibility string                  `json:"compatibility_provider"`
	Records       []scopepolicy.Record    `json:"records"`
	Pairs         []SemanticCandidatePair `json:"candidate_pairs"`
}

// CandidateSemanticReadAccess retains one originally prepared read/publication
// decision. Its result is an internal buffer, publishable only through Publish.
type CandidateSemanticReadAccess interface {
	Read(context.Context, domain.CandidateDedupQuery) (CandidateSemanticResult, error)
	Publish(context.Context, func(context.Context) error) error
}

// SelectSemanticCandidates consumes complete authorized snapshots under the
// original prepared capability guard. Similarity only shortlists; a separate
// compatibility decision is required for nomination. All records remain intact.
// Adapters/providers are trusted, synchronous, local, cancellation-aware and may
// not reenter Store/capability operations or write content-bearing diagnostics.
// The caller owns adapter lifetime and final publication under its original fence.
func SelectSemanticCandidates(parent context.Context, records []scopepolicy.Record, adapter embed.Adapter, provider CandidateCompatibilityProvider, config CandidateSemanticConfig, checkOriginal func(context.Context) error) (CandidateSemanticResult, error) {
	zero := CandidateSemanticResult{}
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
			return semanticUnavailable()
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
	digest, err := hex.DecodeString(config.CalibrationSHA256)
	if adapter == nil || provider == nil || config.Model.Validate() != nil || strings.TrimSpace(config.Model.ModelRevision) == "" || math.IsNaN(config.Threshold) || math.IsInf(config.Threshold, 0) || config.Threshold < -1 || config.Threshold > 1 || strings.TrimSpace(config.CalibrationID) == "" || len(config.CalibrationID) > 128 || !utf8.ValidString(config.CalibrationID) || strings.ContainsRune(config.CalibrationID, 0) || err != nil || len(digest) != 32 || config.CalibrationSHA256 != strings.ToLower(config.CalibrationSHA256) {
		return zero, semanticUnavailable()
	}
	identity := adapter.Identity()
	if err := check(); err != nil {
		return zero, err
	}
	if identity != config.Model {
		return zero, semanticUnavailable()
	}
	// Reuse compatibility validation (including empty-set identity checks) without
	// classifying any pair. Each shortlisted pair is subsequently checked by the
	// same detached, exact-revision compatibility boundary.
	compatibility, err := ClassifyCandidatePairs(ctx, nil, provider, checkOriginal)
	if err != nil {
		return zero, err
	}
	retained, err := DeduplicateCandidateRecords(ctx, records)
	if err != nil {
		return zero, err
	}
	result := CandidateSemanticResult{Version: 2, Mode: "semantic", Configuration: config, Compatibility: compatibility.Provider, Records: retained.Records, Pairs: make([]SemanticCandidatePair, 0)}
	kinds := map[string]int{}
	for _, record := range result.Records {
		kinds[record.Atom.Kind]++
	}
	vectors := make([][]float32, len(result.Records))
	for i, record := range result.Records {
		if err := check(); err != nil {
			return zero, err
		}
		if record.Atom.Kind == "" || kinds[record.Atom.Kind] < 2 {
			continue
		}
		currentIdentity := adapter.Identity()
		if err := check(); err != nil {
			return zero, err
		}
		if currentIdentity != identity {
			return zero, semanticUnavailable()
		}
		if err := check(); err != nil {
			return zero, err
		}
		vector, embedErr := adapter.EmbedDocument(ctx, record.Atom.Content)
		// Detach before any further adapter/authority callback can reuse it.
		// A malformed provider buffer must not expand the configured vector cap.
		if len(vector) == identity.Dimensions {
			vector = slices.Clone(vector)
		} else {
			vector = nil
		}
		if err := check(); err != nil {
			return zero, err
		}
		currentIdentity = adapter.Identity()
		if err := check(); err != nil {
			return zero, err
		}
		if embedErr != nil || currentIdentity != identity || domain.ValidateVector(vector, domain.EmbeddingGeneration{Identity: identity}) != nil {
			return zero, semanticUnavailable()
		}
		if _, err := candidateCosine(vector, vector); err != nil {
			return zero, err
		}
		vectors[i] = vector
	}
	for i, left := range result.Records {
		for j := i + 1; j < len(result.Records); j++ {
			if err := check(); err != nil {
				return zero, err
			}
			right := result.Records[j]
			if left.Atom.Kind == "" || left.Atom.Kind != right.Atom.Kind {
				continue
			}
			score, err := candidateCosine(vectors[i], vectors[j])
			if err != nil {
				return zero, err
			}
			if score < config.Threshold {
				continue
			}
			pair, err := classifyCandidatePairs(ctx, []scopepolicy.Record{left, right}, provider, checkOriginal, result.Compatibility)
			if err != nil {
				return zero, err
			}
			if pair.Provider != result.Compatibility {
				return zero, semanticUnavailable()
			}
			if len(pair.Pairs) == 1 {
				result.Pairs = append(result.Pairs, SemanticCandidatePair{Left: candidateRevision(left), Right: candidateRevision(right), Score: score})
			}
		}
	}
	finalModel := adapter.Identity()
	if err := check(); err != nil {
		return zero, err
	}
	finalCompatibility := provider.Identity()
	if err := check(); err != nil {
		return zero, err
	}
	if finalModel != identity || finalCompatibility != result.Compatibility {
		return zero, semanticUnavailable()
	}
	encoded, err := json.Marshal(result)
	if err != nil || len(encoded) > domain.CandidateDedupMaxBytes {
		return zero, semanticUnavailable()
	}
	if err := check(); err != nil {
		return zero, err
	}
	return result, nil
}

func semanticUnavailable() error {
	return domain.Fail("not_available", "semantic candidate selection is unavailable")
}

// The identical numeric rule is frozen in the retained E5 calibration protocol.
func candidateCosine(a, b []float32) (float64, error) {
	if len(a) == 0 || len(a) != len(b) {
		return 0, semanticUnavailable()
	}
	var dot, leftNorm, rightNorm float64
	for i, x := range a {
		left, right := float64(x), float64(b[i])
		if math.IsNaN(left) || math.IsInf(left, 0) || math.IsNaN(right) || math.IsInf(right, 0) {
			return 0, semanticUnavailable()
		}
		dot += left * right
		leftNorm += left * left
		rightNorm += right * right
	}
	if leftNorm == 0 || rightNorm == 0 {
		return 0, semanticUnavailable()
	}
	score := dot / math.Sqrt(leftNorm*rightNorm)
	if math.IsNaN(score) || math.IsInf(score, 0) || score < -1-1e-12 || score > 1+1e-12 {
		return 0, semanticUnavailable()
	}
	return math.Max(-1, math.Min(1, score)), nil
}
