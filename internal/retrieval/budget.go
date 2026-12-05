package retrieval

import (
	"context"
	"strconv"
	"strings"
)

// EstimatorUTF8Bytes names the token estimator this stage uses, and is reported in every
// token accounting it writes so a caller can never mistake an estimate for a measurement.
//
// It is an upper-bound heuristic, not a tokenizer. This project has no tokenizer: one
// arrives with the M3 embedding adapters (REQ-020), which own tokenization per model. Until
// then the budget is enforced with a bound that cannot be wrong in the direction that
// matters.
//
// The bound: the number of tokens of a string is at most the number of UTF-8 bytes of the
// text the tokenizer's segmenter actually sees.
//
// Unconditional for byte-level BPE. GPT-2, cl100k and o200k segment raw UTF-8 bytes and
// apply no normalizer, so the text they see is the caller's text. Their vocabularies are
// byte sequences and the tokens of a string partition that string's bytes: concatenating
// the bytes of the emitted tokens reproduces the input exactly. Every token therefore
// consumes at least one byte, so n bytes cannot produce more than n tokens. The worst case
// is text the vocabulary does not cover at all, which falls back to one token per byte —
// the bound itself, reached and not exceeded.
//
// Conditional for normalizing tokenizers, which is a requirement and not a caveat.
// SentencePiece models (Llama, XLM-R, BGE-M3 — and BGE-M3 is the model M3 plans to adopt)
// normalize before they segment, and their normalizer can expand the text: compatibility
// decomposition turns one character into many bytes before segmentation (U+FDFA is 3 bytes
// and NFKC-normalizes to 33, an 11x expansion; U+337F 3 bytes to 12; U+00BD 2 bytes to 5),
// and SentencePiece's whitespace marker rewrites each space as a 3-byte U+2581, so 100
// bytes of spaces become 300. For such a model the bound holds only when the count is taken
// AFTER the model's own normalizer; counting a caller's raw bytes under-estimates by that
// factor, which is the one direction this bound must never fail in. Binding requirement:
// the M3 embedding adapters (REQ-020) must count after their own model's normalizer and
// must not reuse a count taken over un-normalized text.
//
// Why not a per-rune bound, which would be tighter and is the tempting mistake: byte
// fallback is exactly what breaks it. SentencePiece byte fallback (Llama) emits one token
// per byte of uncovered text, and a Hebrew or Cyrillic letter is 2 UTF-8 bytes while an
// astral-plane emoji is 4, so an uncovered rune can produce 2 or 4 tokens. A rune count
// would under-estimate by that factor precisely on the ru/he/emoji content this project
// must serve, and under-estimating breaks the contract that output stays within budget.
// Tokenizers without byte fallback do not threaten the bound from this direction: WordPiece
// (BERT) emits a single [UNK] for uncovered text and XLM-R's unigram model a single <unk>,
// which is fewer tokens than bytes, never more.
//
// What the bound does not cover, stated rather than implied: per-sequence special tokens
// (BOS/EOS/CLS/SEP) a model wraps around a whole sequence. Like the normalizer, that is a
// property of a named model's tokenizer rather than of the text, so it belongs to the M3
// adapter that knows which model is loaded. This stage counts the bytes it serializes and
// nothing else.
//
// The cost of being safe is recall, deliberately: real tokenizers average well over one
// byte per token — several bytes per token on Russian and Hebrew — so a budget enforced
// this way returns less content than the same budget would allow under a real tokenizer.
// Over-counting costs results; under-counting would break the promise. Only one of the two
// is acceptable here.
const EstimatorUTF8Bytes = "utf8-bytes-upper-bound/v1"

// EstimateTokens returns the EstimatorUTF8Bytes upper bound on the token count of s. It is
// the byte length of the string's UTF-8 encoding, which is what a byte-level fallback can
// emit in the worst case.
func EstimateTokens(s string) int { return len(s) }

// candidateSeparator terminates every serialized candidate, the last one included, so one
// candidate's cost never depends on its position in the kept set and a prefix of a
// serialized set is the serialization of that prefix.
const candidateSeparator = "\n"

// Serialize renders the candidate set the token budget is measured over: each candidate's
// content verbatim in rank order, one newline-terminated record per candidate. Content is
// never abbreviated, so a caller is charged for the content bytes it receives.
//
// It is a measurement rendering, not a wire format and not a reversible framing: content
// that itself contains a newline makes the record boundaries unrecoverable, so this must
// not be parsed back into records. It also charges Atom.Content and nothing else — the
// transport's atom envelope, the atom's metadata and JSON escaping are outside the count. A
// budget over a complete serialized context bundle, labels and metadata included (the M5
// Context Builder, TASK-045), must therefore serialize that bundle and measure it: reusing
// this rendering there would under-count by everything it omits.
func Serialize(c []Candidate) string {
	var b strings.Builder
	for i := range c {
		b.WriteString(c[i].Atom.Content)
		b.WriteString(candidateSeparator)
	}
	return b.String()
}

// serializedCost is one candidate's contribution to Serialize. The serialization is a
// concatenation, so the cost is exactly additive — EstimateTokens(Serialize(c)) equals the
// sum of serializedCost over c — which is what lets trim decide without re-serializing.
func serializedCost(c Candidate) int {
	return EstimateTokens(c.Atom.Content) + EstimateTokens(candidateSeparator)
}

// trim keeps the longest rank-ordered prefix of c whose serialization fits the budget, and
// returns it with the estimated token count of that prefix.
//
// Whole candidates only. A truncated atom is a misleading atom: the result set is atoms,
// callers read Atom.Content as the stored content, and a half atom can invert the meaning
// of the half that survives. So this stage drops candidates and never edits one.
//
// A prefix, and not the best-fitting subset. Skipping an over-long candidate to fit two
// short ones below it would make size a ranking signal and hand a caller a lower-ranked
// result in place of a higher-ranked one; ranking is decided before this stage and this
// stage does not revise it. The kept set is therefore the top-k the budget affords.
//
// A budget too small for even the highest-ranked candidate yields an empty set. That is the
// same rule applied at k=0 rather than an exception to it, and the alternative — one
// truncated atom — is the thing the rule exists to prevent. The caller is told: the stage
// report carries the drop count and a note naming the shortfall.
func trim(c []Candidate, budget int) ([]Candidate, int) {
	tokens := 0
	for i := range c {
		cost := serializedCost(c[i])
		if tokens+cost > budget {
			return c[:i], tokens
		}
		tokens += cost
	}
	return c, tokens
}

// TokenBudgetReport is the token accounting of the budget stage. It is present only when a
// caller supplied a token budget and this stage applied it: a run without a token budget
// reports nothing here, so an absent or inapplicable trim can never read as a performed
// one. Estimator names the heuristic the counts come from, because they are an estimate.
type TokenBudgetReport struct {
	Estimator string `json:"estimator"`
	Budget    int    `json:"budget"`
	Estimated int    `json:"estimated_tokens"`
	Dropped   int    `json:"dropped"`
}

// budgetStage is the final stage: it applies the caller's budgets and changes no order. The
// result-count budget (Limit) always applies; the token budget applies only when the caller
// supplied one, and can only shrink what the result-count budget left.
type budgetStage struct{}

func (budgetStage) name() string { return StageBudget }

func (budgetStage) run(_ context.Context, q *Query, c []Candidate) ([]Candidate, StageReport, error) {
	if len(c) > q.Request.Limit {
		c = c[:q.Request.Limit]
	}
	if q.Request.TokenBudget <= 0 {
		return c, StageReport{Status: StatusActive, Kept: len(c), Note: "result-count budget only; the request carries no token budget, so no token trim was applied"}, nil
	}
	budget := q.Request.TokenBudget
	kept, tokens := trim(c, budget)
	dropped := len(c) - len(kept)
	note := "result-count budget, then a token budget of " + strconv.Itoa(budget) + " estimated by " + EstimatorUTF8Bytes +
		" (upper bound, not a tokenizer): kept " + strconv.Itoa(len(kept)) + " of " + strconv.Itoa(len(c)) +
		" candidate(s) at " + strconv.Itoa(tokens) + " estimated token(s); whole candidates only, content is never truncated"
	if len(kept) == 0 && dropped > 0 {
		note += "; the highest-ranked candidate alone needs " + strconv.Itoa(serializedCost(c[0])) +
			", so the budget affords no whole candidate and this stage returns none rather than a truncated atom"
	}
	return kept, StageReport{
		Status: StatusActive,
		Kept:   len(kept),
		Note:   note,
		Tokens: &TokenBudgetReport{Estimator: EstimatorUTF8Bytes, Budget: budget, Estimated: tokens, Dropped: dropped},
	}, nil
}
