// Package unigram implements the exact, deliberately narrow tokenizer JSON
// family used by pinned XLM-Roberta/Unigram ONNX artifacts. It is encoding-only:
// every unsupported component or option fails at load time rather than
// producing plausible but incompatible token IDs.
package unigram

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"regexp"
	"sort"
	"strings"
	"unicode/utf8"
)

// BGEM3MaxSequenceLength is the sentence-transformers configuration limit,
// including the leading <s> and trailing </s> tokens.
const BGEM3MaxSequenceLength = 8192

// MultilingualE5SmallMaxSequenceLength is the sentence-transformers limit of
// the pinned intfloat/multilingual-e5-small revision, including <s> and </s>.
const MultilingualE5SmallMaxSequenceLength = 512

// BGEM3MaxInputBytes caps source text before normalization and Viterbi work.
// Sequence truncation alone is too late because an unbounded source could
// consume CPU and memory before its token IDs are cut to max length.
const BGEM3MaxInputBytes = 64 << 10

// MultilingualE5SmallMaxInputBytes bounds source text before normalization and
// Viterbi work, independently of its shorter ONNX sequence limit.
const MultilingualE5SmallMaxInputBytes = 64 << 10

// GTEMultilingualBaseMaxSequenceLength is the product bound for the pinned
// Alibaba-NLP/gte-multilingual-base tokenizer, including <s> and </s>. The
// model accepts 8,192 positions; the product keeps the 512-token bound of the
// E5 profile so one inference stays cheap and long notes are cut as before.
const GTEMultilingualBaseMaxSequenceLength = 512

// GTEMultilingualBaseMaxInputBytes bounds source text before normalization and
// Viterbi work, independently of the sequence limit.
const GTEMultilingualBaseMaxInputBytes = 64 << 10

// InputTooLargeError reports a bounded, content-free input validation error.
// It intentionally exposes only size and limit, never submitted text.
type InputTooLargeError struct {
	Size  int
	Limit int
}

func (e *InputTooLargeError) Error() string {
	return fmt.Sprintf("tokenizer input has %d bytes, exceeds limit %d", e.Size, e.Limit)
}

// Encoding is a variable-width single-sequence ONNX input. BGE-M3 has no
// serialized padding configuration, so all produced attention and type IDs
// are one and zero respectively.
type Encoding struct {
	IDs           []int64
	AttentionMask []int64
	TypeIDs       []int64
}

// Tokenizer is immutable after a successful pinned-family loader call.
type Tokenizer struct {
	charsmap  *precompiled
	spaceRuns *regexp.Regexp
	// whitespaceSplit selects the WhitespaceSplit-then-Metaspace topology:
	// whitespace separates words and never becomes a piece (spaceRuns is nil).
	whitespaceSplit bool
	replacement     string
	pieces          map[string]int64
	scores          []float64
	minimumScore    float64
	maximumPiece    int
	unknownID       int64
	fuseUnknown     bool
	beginID         int64
	endID           int64
	added           map[string]addedToken
	addedTexts      []string
	maxLength       int
	maxInputBytes   int
}

type addedToken struct {
	id     int64
	lstrip bool
}

// MaxLength returns the configured input limit including special tokens.
func (t *Tokenizer) MaxLength() int { return t.maxLength }

// LoadBGEM3FromTokenizerJSON accepts only the revision-pinned BGE-M3
// SentencePiece/Unigram topology. Artifact identity is checked by the adapter
// before it calls this constructor; this loader additionally validates every
// relevant behavioral configuration field.
func LoadBGEM3FromTokenizerJSON(data []byte, maxLength int) (*Tokenizer, error) {
	return loadFromTokenizerJSON(data, maxLength, tokenizerProfile{
		name:                  "BGE-M3",
		maxInputBytes:         BGEM3MaxInputBytes,
		expectedPrependScheme: ptr("always"),
		expectedMaskLStrip:    true,
		replaceSpaceRuns:      true,
	})
}

// LoadMultilingualE5SmallFromTokenizerJSON accepts only the topology in the
// pinned intfloat/multilingual-e5-small tokenizer. It deliberately differs
// from BGE-M3 where the upstream JSON differs: this revision has no
// prepend_scheme field and its <mask> token does not lstrip. Keeping those
// differences explicit prevents accepting a superficially similar export.
func LoadMultilingualE5SmallFromTokenizerJSON(data []byte, maxLength int) (*Tokenizer, error) {
	return loadFromTokenizerJSON(data, maxLength, tokenizerProfile{
		name:                  "multilingual-e5-small",
		maxInputBytes:         MultilingualE5SmallMaxInputBytes,
		expectedPrependScheme: nil,
		expectedMaskLStrip:    false,
		replaceSpaceRuns:      true,
	})
}

// LoadGTEMultilingualBaseFromTokenizerJSON accepts only the topology of the
// pinned Alibaba-NLP/gte-multilingual-base tokenizer. It shares the XLM-R
// Unigram vocabulary, charsmap and template of the E5 profile, but its
// normalizer is the Precompiled charsmap alone (no space-run Replace), its
// pre-tokenizer is WhitespaceSplit followed by Metaspace with prepend_scheme
// "always", and its <mask> lstrips. Whitespace therefore never becomes a piece
// of its own: trailing or whitespace-only text adds no "▁" token.
func LoadGTEMultilingualBaseFromTokenizerJSON(data []byte, maxLength int) (*Tokenizer, error) {
	return loadFromTokenizerJSON(data, maxLength, tokenizerProfile{
		name:                  "gte-multilingual-base",
		maxInputBytes:         GTEMultilingualBaseMaxInputBytes,
		expectedPrependScheme: ptr("always"),
		expectedMaskLStrip:    true,
		replaceSpaceRuns:      false,
		whitespaceSplit:       true,
	})
}

type tokenizerProfile struct {
	name                  string
	maxInputBytes         int
	expectedPrependScheme *string
	expectedMaskLStrip    bool
	// replaceSpaceRuns: the normalizer is Sequence[Precompiled, Replace
	// " {2,}" -> " "]; otherwise it is the Precompiled charsmap alone.
	replaceSpaceRuns bool
	// whitespaceSplit: the pre-tokenizer is Sequence[WhitespaceSplit,
	// Metaspace]; otherwise it is Metaspace alone.
	whitespaceSplit bool
}

func ptr(value string) *string { return &value }

func loadFromTokenizerJSON(data []byte, maxLength int, profile tokenizerProfile) (*Tokenizer, error) {
	if maxLength < 2 {
		return nil, fmt.Errorf("max length must leave room for <s> and </s>, got %d", maxLength)
	}
	if profile.name == "" || profile.maxInputBytes <= 0 {
		return nil, fmt.Errorf("invalid tokenizer profile")
	}
	var raw tokenizerJSON
	if err := strictUnmarshal(data, &raw); err != nil {
		return nil, fmt.Errorf("parse tokenizer JSON: %w", err)
	}
	if raw.Version != "1.0" {
		return nil, fmt.Errorf("unsupported tokenizer JSON version %q", raw.Version)
	}
	charsmap, spaceRuns, replacement, err := validateNormalizer(raw.Normalizer, profile.replaceSpaceRuns)
	if err != nil {
		return nil, err
	}
	if err := validatePreTokenizer(raw.PreTokenizer, replacement, profile.expectedPrependScheme, profile.whitespaceSplit); err != nil {
		return nil, err
	}
	model, err := validateModel(raw.Model)
	if err != nil {
		return nil, err
	}
	beginID, endID, err := validatePostProcessor(raw.PostProcessor, model.pieces)
	if err != nil {
		return nil, err
	}
	if err := validateMetaspace(raw.Decoder, "decoder", replacement, profile.expectedPrependScheme); err != nil {
		return nil, err
	}
	if !isNull(raw.Truncation) || !isNull(raw.Padding) {
		return nil, fmt.Errorf("unsupported tokenizer truncation or padding configuration")
	}
	added, err := validateAddedTokens(raw.AddedTokens, model.pieces, profile.expectedMaskLStrip)
	if err != nil {
		return nil, err
	}
	for name, expectedID := range map[string]int64{"<s>": beginID, "</s>": endID, "<unk>": model.unknownID} {
		token, ok := added[name]
		if !ok || token.id != expectedID {
			return nil, fmt.Errorf("added_tokens does not define %q with id %d", name, expectedID)
		}
	}
	if token, ok := added["<pad>"]; !ok || token.id != 1 {
		return nil, fmt.Errorf("added_tokens does not define <pad> with id 1")
	}
	if token, ok := added["<mask>"]; !ok || token.id != 250001 || token.lstrip != profile.expectedMaskLStrip {
		return nil, fmt.Errorf("added_tokens does not define %s <mask> with id 250001 and lstrip=%t", profile.name, profile.expectedMaskLStrip)
	}

	addedTexts := make([]string, 0, len(added))
	for text := range added {
		addedTexts = append(addedTexts, text)
	}
	sort.Slice(addedTexts, func(i, j int) bool {
		if len(addedTexts[i]) == len(addedTexts[j]) {
			return addedTexts[i] < addedTexts[j]
		}
		return len(addedTexts[i]) > len(addedTexts[j])
	})
	return &Tokenizer{
		charsmap:        charsmap,
		spaceRuns:       spaceRuns,
		whitespaceSplit: profile.whitespaceSplit,
		replacement:     replacement,
		pieces:          model.pieces,
		scores:          model.scores,
		minimumScore:    model.minimumScore,
		maximumPiece:    model.maximumPiece,
		unknownID:       model.unknownID,
		fuseUnknown:     model.fuseUnknown,
		beginID:         beginID,
		endID:           endID,
		added:           added,
		addedTexts:      addedTexts,
		maxLength:       maxLength,
		maxInputBytes:   profile.maxInputBytes,
	}, nil
}

// Encode normalizes a bounded single string, applies Metaspace and Unigram
// Viterbi, wraps the sequence in <s> and </s>, and truncates content at max
// length. It checks cancellation before and during tokenizer work so an
// ended request never reaches inference.
func (t *Tokenizer) Encode(ctx context.Context, text string) (Encoding, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return Encoding{}, err
	}
	limit := t.maxInputBytes
	if limit == 0 {
		// A zero-value Tokenizer is never a valid loaded tokenizer, but retain
		// the historical bounded failure behaviour for defensive callers.
		limit = BGEM3MaxInputBytes
	}
	if len(text) > limit {
		return Encoding{}, &InputTooLargeError{Size: len(text), Limit: limit}
	}
	content, err := t.contentIDs(ctx, text)
	if err != nil {
		return Encoding{}, err
	}
	if limit := t.maxLength - 2; len(content) > limit {
		content = content[:limit]
	}
	ids := make([]int64, 0, len(content)+2)
	ids = append(ids, t.beginID)
	ids = append(ids, content...)
	ids = append(ids, t.endID)
	attention := make([]int64, len(ids))
	for i := range attention {
		attention[i] = 1
	}
	return Encoding{IDs: ids, AttentionMask: attention, TypeIDs: make([]int64, len(ids))}, nil
}

func (t *Tokenizer) contentIDs(ctx context.Context, text string) ([]int64, error) {
	var ids []int64
	segments, err := t.splitAddedTokens(ctx, text)
	if err != nil {
		return nil, err
	}
	for _, segment := range segments {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if segment.added != nil {
			ids = append(ids, segment.added.id)
			continue
		}
		tokens, err := t.tokenize(ctx, segment.text)
		if err != nil {
			return nil, err
		}
		ids = append(ids, tokens...)
	}
	return ids, nil
}

type inputSegment struct {
	text  string
	added *addedToken
}

func (t *Tokenizer) splitAddedTokens(ctx context.Context, text string) ([]inputSegment, error) {
	var segments []inputSegment
	for len(text) > 0 {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		matched := ""
		for _, candidate := range t.addedTexts {
			if strings.HasPrefix(text, candidate) {
				matched = candidate
				break
			}
		}
		if matched == "" {
			_, width := utf8.DecodeRuneInString(text)
			end := width
			for end < len(text) {
				if err := ctx.Err(); err != nil {
					return nil, err
				}
				isBoundary := false
				for _, candidate := range t.addedTexts {
					if strings.HasPrefix(text[end:], candidate) {
						isBoundary = true
						break
					}
				}
				if isBoundary {
					break
				}
				_, width = utf8.DecodeRuneInString(text[end:])
				end += width
			}
			segments = append(segments, inputSegment{text: text[:end]})
			text = text[end:]
			continue
		}
		token := t.added[matched]
		if token.lstrip && len(segments) > 0 && segments[len(segments)-1].added == nil {
			segments[len(segments)-1].text = strings.TrimRightFunc(segments[len(segments)-1].text, isUnicodeWhitespace)
		}
		segments = append(segments, inputSegment{text: matched, added: &token})
		text = text[len(matched):]
	}
	return segments, nil
}

func isUnicodeWhitespace(r rune) bool {
	return strings.ContainsRune("\t\n\v\f\r ", r) || r == '\u0085' || r == '\u00a0' || r == '\u1680' ||
		(r >= '\u2000' && r <= '\u200a') || r == '\u2028' || r == '\u2029' || r == '\u202f' || r == '\u205f' || r == '\u3000'
}

func (t *Tokenizer) tokenize(ctx context.Context, text string) ([]int64, error) {
	if t.whitespaceSplit {
		// WhitespaceSplit, then Metaspace with prepend_scheme "always", exactly
		// as Hugging Face tokenizers applies them: the normalized text is split
		// on Rust's char::is_whitespace set; every word that does not already
		// start with the replacement gets it as a prefix; each word is then
		// split before every replacement (MergedWithNext), and every resulting
		// pre-token is segmented on its own. Whitespace itself never becomes a
		// piece; a literal "▁" in the text starts a pre-token of its own.
		var ids []int64
		for _, word := range strings.FieldsFunc(t.charsmap.normalize(text), isUnicodeWhitespace) {
			if !strings.HasPrefix(word, t.replacement) {
				word = t.replacement + word
			}
			for _, preToken := range splitBefore(word, t.replacement) {
				tokens, err := t.viterbi(ctx, preToken)
				if err != nil {
					return nil, err
				}
				ids = append(ids, tokens...)
			}
		}
		return ids, nil
	}
	normalized := t.spaceRuns.ReplaceAllString(t.charsmap.normalize(text), " ")
	if normalized == "" {
		return nil, nil
	}
	metaspace := strings.ReplaceAll(normalized, " ", t.replacement)
	if !strings.HasPrefix(metaspace, t.replacement) {
		metaspace = t.replacement + metaspace
	}
	return t.viterbi(ctx, metaspace)
}

// splitBefore splits word before every occurrence of delimiter, keeping each
// delimiter at the start of the following part (Hugging Face's MergedWithNext
// split behaviour). It never returns an empty part.
func splitBefore(word, delimiter string) []string {
	var parts []string
	for word != "" {
		start := 0
		if strings.HasPrefix(word, delimiter) {
			start = len(delimiter)
		}
		next := strings.Index(word[start:], delimiter)
		if next < 0 {
			return append(parts, word)
		}
		next += start
		parts = append(parts, word[:next])
		word = word[next:]
	}
	return parts
}

// kUnkPenalty is SentencePiece's unknown-character lattice penalty.
const kUnkPenalty = 10.0

func (t *Tokenizer) viterbi(ctx context.Context, sentence string) ([]int64, error) {
	type node struct {
		id       int64
		score    float64
		startsAt int
	}
	nodes := make([]node, len(sentence)+1)
	for i := range nodes {
		nodes[i].startsAt = -1
	}
	unknownScore := t.minimumScore - kUnkPenalty
	for start := 0; start < len(sentence); {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		score := nodes[start].score
		_, width := utf8.DecodeRuneInString(sentence[start:])
		hasSingle := false
		limit := min(len(sentence), start+t.maximumPiece)
		for end := start + 1; end <= limit; end++ {
			id, ok := t.pieces[sentence[start:end]]
			if !ok {
				continue
			}
			candidate := t.scores[id] + score
			target := &nodes[end]
			if target.startsAt == -1 || candidate > target.score {
				target.id, target.score, target.startsAt = id, candidate, start
			}
			if !hasSingle && end-start == width {
				hasSingle = true
			}
		}
		if !hasSingle {
			target := &nodes[start+width]
			candidate := unknownScore + score
			if target.startsAt == -1 || candidate > target.score {
				target.id, target.score, target.startsAt = t.unknownID, candidate, start
			}
		}
		start += width
	}

	reversed := make([]int64, 0, len(sentence))
	for end := len(sentence); end > 0; {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		node := nodes[end]
		if node.startsAt < 0 {
			panic("unigram tokenizer reached an incomplete Viterbi path")
		}
		if !t.fuseUnknown || node.id != t.unknownID || len(reversed) == 0 || reversed[len(reversed)-1] != t.unknownID {
			reversed = append(reversed, node.id)
		}
		end = node.startsAt
	}
	ids := make([]int64, len(reversed))
	for i := range reversed {
		ids[len(reversed)-1-i] = reversed[i]
	}
	return ids, nil
}

type tokenizerJSON struct {
	Version       string          `json:"version"`
	Truncation    json.RawMessage `json:"truncation"`
	Padding       json.RawMessage `json:"padding"`
	AddedTokens   json.RawMessage `json:"added_tokens"`
	Normalizer    json.RawMessage `json:"normalizer"`
	PreTokenizer  json.RawMessage `json:"pre_tokenizer"`
	PostProcessor json.RawMessage `json:"post_processor"`
	Decoder       json.RawMessage `json:"decoder"`
	Model         json.RawMessage `json:"model"`
}

func strictUnmarshal(raw []byte, destination any) error {
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(destination); err != nil {
		return err
	}
	var extra json.RawMessage
	if err := decoder.Decode(&extra); err != io.EOF {
		if err == nil {
			return fmt.Errorf("multiple JSON values")
		}
		return err
	}
	return nil
}

func isNull(raw json.RawMessage) bool { return len(raw) != 0 && bytes.Equal(raw, []byte("null")) }

func componentType(raw json.RawMessage, name string) (string, error) {
	if len(raw) == 0 || isNull(raw) {
		return "", fmt.Errorf("unsupported %s <missing>", name)
	}
	var header struct {
		Type string `json:"type"`
	}
	if err := json.Unmarshal(raw, &header); err != nil {
		return "", fmt.Errorf("parse %s: %w", name, err)
	}
	if header.Type == "" {
		return "", fmt.Errorf("unsupported %s <missing type>", name)
	}
	return header.Type, nil
}

// validateNormalizer accepts Sequence[Precompiled, Replace " {2,}" -> " "] when
// replaceSpaceRuns is set, and the Precompiled charsmap alone otherwise. The
// returned space-run pattern is nil for the charsmap-only topology.
func validateNormalizer(raw json.RawMessage, replaceSpaceRuns bool) (*precompiled, *regexp.Regexp, string, error) {
	if !replaceSpaceRuns {
		charsmap, err := validatePrecompiled(raw)
		if err != nil {
			return nil, nil, "", err
		}
		return charsmap, nil, "▁", nil
	}
	type normalizerSequence struct {
		Type        string            `json:"type"`
		Normalizers []json.RawMessage `json:"normalizers"`
	}
	var sequence normalizerSequence
	if err := strictUnmarshal(raw, &sequence); err != nil {
		return nil, nil, "", fmt.Errorf("parse normalizer: %w", err)
	}
	if sequence.Type != "Sequence" || len(sequence.Normalizers) != 2 {
		return nil, nil, "", fmt.Errorf("unsupported normalizer configuration")
	}
	charsmap, err := validatePrecompiled(sequence.Normalizers[0])
	if err != nil {
		return nil, nil, "", err
	}
	var replaceConfig struct {
		Type    string `json:"type"`
		Pattern struct {
			Regex string `json:"Regex"`
		} `json:"pattern"`
		Content string `json:"content"`
	}
	if err := strictUnmarshal(sequence.Normalizers[1], &replaceConfig); err != nil {
		return nil, nil, "", fmt.Errorf("parse replace normalizer: %w", err)
	}
	if replaceConfig.Type != "Replace" || replaceConfig.Pattern.Regex != " {2,}" || replaceConfig.Content != " " {
		return nil, nil, "", fmt.Errorf("unsupported replace normalizer configuration")
	}
	return charsmap, regexp.MustCompile(` {2,}`), "▁", nil
}

// validatePrecompiled accepts exactly one Precompiled normalizer with a
// non-empty charsmap.
func validatePrecompiled(raw json.RawMessage) (*precompiled, error) {
	var charsmapConfig struct {
		Type     string `json:"type"`
		Charsmap string `json:"precompiled_charsmap"`
	}
	if err := strictUnmarshal(raw, &charsmapConfig); err != nil {
		return nil, fmt.Errorf("parse precompiled normalizer: %w", err)
	}
	if charsmapConfig.Type != "Precompiled" || charsmapConfig.Charsmap == "" {
		return nil, fmt.Errorf("unsupported precompiled normalizer configuration")
	}
	return newPrecompiled(charsmapConfig.Charsmap)
}

// validatePreTokenizer accepts Metaspace alone, or, when whitespaceSplit is
// set, exactly Sequence[WhitespaceSplit, Metaspace].
func validatePreTokenizer(raw json.RawMessage, replacement string, expectedPrependScheme *string, whitespaceSplit bool) error {
	if !whitespaceSplit {
		return validateMetaspace(raw, "pre_tokenizer", replacement, expectedPrependScheme)
	}
	var sequence struct {
		Type          string            `json:"type"`
		PreTokenizers []json.RawMessage `json:"pretokenizers"`
	}
	if err := strictUnmarshal(raw, &sequence); err != nil {
		return fmt.Errorf("parse pre_tokenizer: %w", err)
	}
	if sequence.Type != "Sequence" || len(sequence.PreTokenizers) != 2 {
		return fmt.Errorf("unsupported pre_tokenizer configuration")
	}
	var split struct {
		Type string `json:"type"`
	}
	if err := strictUnmarshal(sequence.PreTokenizers[0], &split); err != nil || split.Type != "WhitespaceSplit" {
		return fmt.Errorf("unsupported pre_tokenizer configuration")
	}
	return validateMetaspace(sequence.PreTokenizers[1], "pre_tokenizer", replacement, expectedPrependScheme)
}

func validateMetaspace(raw json.RawMessage, name, replacement string, expectedPrependScheme *string) error {
	var cfg struct {
		Type           string `json:"type"`
		Replacement    string `json:"replacement"`
		AddPrefixSpace bool   `json:"add_prefix_space"`
		// RawMessage distinguishes an absent member from JSON null. The pinned E5
		// topology requires the member to be absent; accepting null would silently
		// widen that allow-list.
		PrependScheme json.RawMessage `json:"prepend_scheme"`
	}
	if err := strictUnmarshal(raw, &cfg); err != nil {
		return fmt.Errorf("parse %s: %w", name, err)
	}
	if cfg.Type != "Metaspace" || cfg.Replacement != replacement || !cfg.AddPrefixSpace {
		return fmt.Errorf("unsupported %s configuration", name)
	}
	if expectedPrependScheme == nil {
		if cfg.PrependScheme != nil {
			return fmt.Errorf("unsupported %s configuration", name)
		}
		return nil
	}
	var got string
	if len(cfg.PrependScheme) == 0 || json.Unmarshal(cfg.PrependScheme, &got) != nil || got != *expectedPrependScheme {
		return fmt.Errorf("unsupported %s configuration", name)
	}
	return nil
}

type unigramModel struct {
	pieces       map[string]int64
	scores       []float64
	minimumScore float64
	maximumPiece int
	unknownID    int64
	fuseUnknown  bool
}

type sentencePiece struct {
	token string
	score float64
}

func (p *sentencePiece) UnmarshalJSON(data []byte) error {
	var values [2]any
	if err := json.Unmarshal(data, &values); err != nil {
		return err
	}
	token, ok := values[0].(string)
	if !ok || token == "" {
		return fmt.Errorf("unigram vocabulary token is not a non-empty string")
	}
	score, ok := values[1].(float64)
	if !ok {
		return fmt.Errorf("unigram vocabulary score for %q is not a number", token)
	}
	p.token, p.score = token, score
	return nil
}

func validateModel(raw json.RawMessage) (unigramModel, error) {
	var cfg struct {
		Type         string          `json:"type"`
		UnknownID    *int64          `json:"unk_id"`
		Vocabulary   []sentencePiece `json:"vocab"`
		ByteFallback bool            `json:"byte_fallback"`
		FuseUnknown  *bool           `json:"fuse_unk"`
	}
	if err := strictUnmarshal(raw, &cfg); err != nil {
		return unigramModel{}, fmt.Errorf("parse Unigram model: %w", err)
	}
	if cfg.Type != "Unigram" || cfg.UnknownID == nil || *cfg.UnknownID != 3 || cfg.ByteFallback || len(cfg.Vocabulary) < 5 {
		return unigramModel{}, fmt.Errorf("unsupported Unigram model configuration")
	}
	if cfg.FuseUnknown != nil && *cfg.FuseUnknown {
		return unigramModel{}, fmt.Errorf("unsupported Unigram fuse_unk=true")
	}
	if *cfg.UnknownID < 0 || *cfg.UnknownID >= int64(len(cfg.Vocabulary)) || cfg.Vocabulary[*cfg.UnknownID].token != "<unk>" {
		return unigramModel{}, fmt.Errorf("Unigram unknown token is invalid")
	}
	if cfg.Vocabulary[0].token != "<s>" || cfg.Vocabulary[1].token != "<pad>" || cfg.Vocabulary[2].token != "</s>" {
		return unigramModel{}, fmt.Errorf("Unigram special-token IDs are invalid")
	}
	model := unigramModel{
		pieces:       make(map[string]int64, len(cfg.Vocabulary)),
		scores:       make([]float64, len(cfg.Vocabulary)),
		minimumScore: cfg.Vocabulary[0].score,
		unknownID:    *cfg.UnknownID,
	}
	for id, piece := range cfg.Vocabulary {
		if _, exists := model.pieces[piece.token]; exists {
			return unigramModel{}, fmt.Errorf("Unigram vocabulary duplicates token %q", piece.token)
		}
		model.pieces[piece.token] = int64(id)
		model.scores[id] = piece.score
		if piece.score < model.minimumScore {
			model.minimumScore = piece.score
		}
		if len(piece.token) > model.maximumPiece {
			model.maximumPiece = len(piece.token)
		}
	}
	if model.maximumPiece == 0 {
		return unigramModel{}, fmt.Errorf("Unigram vocabulary has no usable pieces")
	}
	return model, nil
}

func validatePostProcessor(raw json.RawMessage, pieces map[string]int64) (int64, int64, error) {
	var cfg struct {
		Type          string                          `json:"type"`
		Single        []templatePiece                 `json:"single"`
		Pair          []templatePiece                 `json:"pair"`
		SpecialTokens map[string]templateSpecialToken `json:"special_tokens"`
	}
	if err := strictUnmarshal(raw, &cfg); err != nil {
		return 0, 0, fmt.Errorf("parse TemplateProcessing: %w", err)
	}
	if cfg.Type != "TemplateProcessing" || len(cfg.Single) != 3 || len(cfg.Pair) != 6 {
		return 0, 0, fmt.Errorf("unsupported TemplateProcessing configuration")
	}
	begin, beginOK := cfg.Single[0].special()
	end, endOK := cfg.Single[2].special()
	if !beginOK || !endOK || begin.ID != "<s>" || begin.TypeID != 0 || end.ID != "</s>" || end.TypeID != 0 ||
		!cfg.Single[1].sequence("A", 0) || !cfg.Pair[0].sameSpecial(begin) || !cfg.Pair[1].sequence("A", 0) ||
		!cfg.Pair[2].sameSpecial(end) || !cfg.Pair[3].sameSpecial(end) || !cfg.Pair[4].sequence("B", 0) || !cfg.Pair[5].sameSpecial(end) {
		return 0, 0, fmt.Errorf("unsupported TemplateProcessing template")
	}
	for name, want := range map[string]int64{"<s>": 0, "</s>": 2} {
		token, ok := cfg.SpecialTokens[name]
		if !ok || token.ID != name || len(token.IDs) != 1 || token.IDs[0] != want || len(token.Tokens) != 1 || token.Tokens[0] != name || pieces[name] != want {
			return 0, 0, fmt.Errorf("invalid TemplateProcessing special token %q", name)
		}
	}
	return 0, 2, nil
}

type templatePiece struct {
	SpecialToken *templateSpecialReference `json:"SpecialToken"`
	Sequence     *templateSequence         `json:"Sequence"`
}

type templateSpecialReference struct {
	ID     string `json:"id"`
	TypeID int64  `json:"type_id"`
}

type templateSequence struct {
	ID     string `json:"id"`
	TypeID int64  `json:"type_id"`
}

type templateSpecialToken struct {
	ID     string   `json:"id"`
	IDs    []int64  `json:"ids"`
	Tokens []string `json:"tokens"`
}

func (p templatePiece) special() (templateSpecialReference, bool) {
	if p.SpecialToken == nil || p.Sequence != nil || p.SpecialToken.ID == "" {
		return templateSpecialReference{}, false
	}
	return *p.SpecialToken, true
}

func (p templatePiece) sameSpecial(want templateSpecialReference) bool {
	got, ok := p.special()
	return ok && got == want
}

func (p templatePiece) sequence(id string, typeID int64) bool {
	return p.SpecialToken == nil && p.Sequence != nil && p.Sequence.ID == id && p.Sequence.TypeID == typeID
}

func validateAddedTokens(raw json.RawMessage, pieces map[string]int64, expectedMaskLStrip bool) (map[string]addedToken, error) {
	var entries []struct {
		ID         int64  `json:"id"`
		Content    string `json:"content"`
		SingleWord bool   `json:"single_word"`
		LStrip     bool   `json:"lstrip"`
		RStrip     bool   `json:"rstrip"`
		Normalized bool   `json:"normalized"`
		Special    bool   `json:"special"`
	}
	if err := strictUnmarshal(raw, &entries); err != nil {
		return nil, fmt.Errorf("parse added_tokens: %w", err)
	}
	if len(entries) != 5 {
		return nil, fmt.Errorf("unsupported added_tokens configuration")
	}
	added := make(map[string]addedToken, len(entries))
	for _, entry := range entries {
		pieceID, exists := pieces[entry.Content]
		if entry.Content == "" || !entry.Special || entry.SingleWord || entry.RStrip || entry.Normalized ||
			(entry.Content != "<mask>" && entry.LStrip) ||
			(entry.Content == "<mask>" && entry.LStrip != expectedMaskLStrip) || !exists || pieceID != entry.ID {
			return nil, fmt.Errorf("unsupported added token %q", entry.Content)
		}
		if _, exists := added[entry.Content]; exists {
			return nil, fmt.Errorf("duplicate added token %q", entry.Content)
		}
		added[entry.Content] = addedToken{id: entry.ID, lstrip: entry.LStrip}
	}
	return added, nil
}
