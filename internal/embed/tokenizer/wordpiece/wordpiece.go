// Package wordpiece implements the deliberately small, pure-Go subset of the
// Hugging Face tokenizer JSON contract used by all-MiniLM-L6-v2. It is an
// encoding-only package: unsupported tokenizer components fail while loading
// instead of producing plausible IDs with a different algorithm.
package wordpiece

import (
	"bytes"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"unicode"
	"unicode/utf8"

	"golang.org/x/text/unicode/norm"
)

// MiniLMMaxSequenceLength is the sentence-transformers max_seq_length for
// all-MiniLM-L6-v2. It deliberately overrides the serialized tokenizer's
// stale 128-token truncation and padding settings; callers still pass it to
// LoadFromTokenizerJSON explicitly.
const MiniLMMaxSequenceLength = 256

// Encoding is the fixed-width, single-sequence model input. The values are
// int64 because ONNX Runtime receives int64 tensors for MiniLM.
type Encoding struct {
	IDs           []int64
	AttentionMask []int64
	TypeIDs       []int64
}

// Tokenizer is an immutable WordPiece encoder after a successful load.
type Tokenizer struct {
	vocab        map[string]int64
	special      map[string]int64
	specialTexts []string
	unkID        int64
	clsID        int64
	sepID        int64
	padID        int64
	prefix       string
	maxWordRunes int
	maxLength    int
}

// MaxLength returns the fixed output length, including [CLS], [SEP], and
// right padding.
func (t *Tokenizer) MaxLength() int { return t.maxLength }

// LoadFromTokenizerJSON loads the exact BertNormalizer -> BertPreTokenizer ->
// WordPiece -> TemplateProcessing family. maxLength is intentionally required:
// accepting the JSON's serialized truncation would silently choose 128 where
// the MiniLM sentence-transformers contract says 256.
func LoadFromTokenizerJSON(data []byte, maxLength int) (*Tokenizer, error) {
	if maxLength < 2 {
		return nil, fmt.Errorf("max length must leave room for [CLS] and [SEP], got %d", maxLength)
	}

	var raw tokenizerJSON
	if err := json.Unmarshal(data, &raw); err != nil {
		return nil, fmt.Errorf("parse tokenizer JSON: %w", err)
	}
	if err := validateNormalizer(raw.Normalizer); err != nil {
		return nil, err
	}
	if err := validatePreTokenizer(raw.PreTokenizer); err != nil {
		return nil, err
	}
	model, err := validateModel(raw.Model)
	if err != nil {
		return nil, err
	}
	post, err := validatePostProcessor(raw.PostProcessor)
	if err != nil {
		return nil, err
	}
	if err := validateDecoder(raw.Decoder, model.Prefix); err != nil {
		return nil, err
	}
	if err := validateTruncation(raw.Truncation); err != nil {
		return nil, err
	}
	padding, err := validatePadding(raw.Padding)
	if err != nil {
		return nil, err
	}

	unkID, ok := model.Vocab[model.UnkToken]
	if !ok {
		return nil, fmt.Errorf("WordPiece unknown token %q is absent from vocab", model.UnkToken)
	}
	clsID, ok := post.Special[post.CLS]
	if !ok {
		return nil, fmt.Errorf("TemplateProcessing special token %q is absent from vocab", post.CLS)
	}
	sepID, ok := post.Special[post.SEP]
	if !ok {
		return nil, fmt.Errorf("TemplateProcessing special token %q is absent from vocab", post.SEP)
	}
	padID, ok := model.Vocab[padding.Token]
	if !ok || padID != padding.ID {
		return nil, fmt.Errorf("padding token %q with id %d does not match vocab", padding.Token, padding.ID)
	}
	if model.Vocab[post.CLS] != clsID || model.Vocab[post.SEP] != sepID {
		return nil, fmt.Errorf("TemplateProcessing special-token IDs do not match vocab")
	}

	special, err := validateAddedTokens(raw.AddedTokens, model.Vocab)
	if err != nil {
		return nil, err
	}
	for _, required := range []string{model.UnkToken, post.CLS, post.SEP, padding.Token} {
		if _, ok := special[required]; !ok {
			return nil, fmt.Errorf("added_tokens must declare special token %q", required)
		}
	}
	specialTexts := make([]string, 0, len(special))
	for text := range special {
		specialTexts = append(specialTexts, text)
	}
	// Longest first makes overlapping added tokens deterministic.
	sort.Slice(specialTexts, func(i, j int) bool {
		if len(specialTexts[i]) == len(specialTexts[j]) {
			return specialTexts[i] < specialTexts[j]
		}
		return len(specialTexts[i]) > len(specialTexts[j])
	})

	return &Tokenizer{
		vocab:        model.Vocab,
		special:      special,
		specialTexts: specialTexts,
		unkID:        unkID,
		clsID:        clsID,
		sepID:        sepID,
		padID:        padID,
		prefix:       model.Prefix,
		maxWordRunes: model.MaxInputCharsPerWord,
		maxLength:    maxLength,
	}, nil
}

// Encode applies the accepted tokenizer pipeline, wraps a single sequence in
// [CLS]/[SEP], truncates it, and right-pads it to MaxLength.
func (t *Tokenizer) Encode(text string) Encoding {
	content := t.contentIDs(text)
	maxContent := t.maxLength - 2
	if len(content) > maxContent {
		content = content[:maxContent]
	}

	ids := make([]int64, 0, t.maxLength)
	ids = append(ids, t.clsID)
	ids = append(ids, content...)
	ids = append(ids, t.sepID)
	used := len(ids)
	for len(ids) < t.maxLength {
		ids = append(ids, t.padID)
	}

	attention := make([]int64, t.maxLength)
	for i := 0; i < used; i++ {
		attention[i] = 1
	}
	return Encoding{IDs: ids, AttentionMask: attention, TypeIDs: make([]int64, t.maxLength)}
}

func (t *Tokenizer) contentIDs(text string) []int64 {
	var ids []int64
	for _, segment := range t.splitAddedTokens(text) {
		if segment.special {
			ids = append(ids, t.special[segment.text])
			continue
		}
		for _, word := range bertPreTokenize(bertNormalize(segment.text)) {
			ids = append(ids, t.wordPiece(word)...)
		}
	}
	return ids
}

type inputSegment struct {
	text    string
	special bool
}

func (t *Tokenizer) splitAddedTokens(text string) []inputSegment {
	var segments []inputSegment
	for len(text) > 0 {
		matched := ""
		for _, candidate := range t.specialTexts {
			if strings.HasPrefix(text, candidate) {
				matched = candidate
				break
			}
		}
		if matched == "" {
			// Advance one complete rune; malformed UTF-8 is represented by RuneError
			// and is subsequently removed by BertNormalizer's clean_text rule.
			_, size := decodeRune(text)
			end := size
			for end < len(text) {
				found := false
				for _, candidate := range t.specialTexts {
					if strings.HasPrefix(text[end:], candidate) {
						found = true
						break
					}
				}
				if found {
					break
				}
				_, size = decodeRune(text[end:])
				end += size
			}
			segments = append(segments, inputSegment{text: text[:end]})
			text = text[end:]
			continue
		}
		segments = append(segments, inputSegment{text: matched, special: true})
		text = text[len(matched):]
	}
	return segments
}

func decodeRune(s string) (rune, int) {
	r, size := utf8.DecodeRuneInString(s)
	return r, size
}

func (t *Tokenizer) wordPiece(word string) []int64 {
	runes := []rune(word)
	if len(runes) > t.maxWordRunes {
		return []int64{t.unkID}
	}
	ids := make([]int64, 0, len(runes))
	for start := 0; start < len(runes); {
		end := len(runes)
		var id int64
		found := false
		for start < end {
			piece := string(runes[start:end])
			if start > 0 {
				piece = t.prefix + piece
			}
			if id, found = t.vocab[piece]; found {
				break
			}
			end--
		}
		if !found {
			return []int64{t.unkID}
		}
		ids = append(ids, id)
		start = end
	}
	return ids
}

func bertNormalize(text string) string {
	var cleaned strings.Builder
	for _, r := range text {
		switch {
		case r == 0 || r == 0xfffd || isControl(r):
			continue
		case unicode.IsSpace(r):
			cleaned.WriteByte(' ')
		default:
			cleaned.WriteRune(r)
		}
	}

	lowerNFD := norm.NFD.String(strings.ToLower(cleaned.String()))
	var stripped strings.Builder
	for _, r := range lowerNFD {
		if unicode.Is(unicode.Mn, r) {
			continue
		}
		if isChinese(r) {
			stripped.WriteByte(' ')
			stripped.WriteRune(r)
			stripped.WriteByte(' ')
			continue
		}
		stripped.WriteRune(r)
	}
	return stripped.String()
}

func bertPreTokenize(text string) []string {
	var words []string
	var current strings.Builder
	flush := func() {
		if current.Len() != 0 {
			words = append(words, current.String())
			current.Reset()
		}
	}
	for _, r := range text {
		switch {
		case unicode.IsSpace(r):
			flush()
		case isPunctuation(r):
			flush()
			words = append(words, string(r))
		default:
			current.WriteRune(r)
		}
	}
	flush()
	return words
}

func isControl(r rune) bool {
	return r != '\t' && r != '\n' && r != '\r' && (unicode.IsControl(r) || unicode.Is(unicode.Cf, r))
}

func isPunctuation(r rune) bool {
	return (r >= '!' && r <= '/') || (r >= ':' && r <= '@') ||
		(r >= '[' && r <= '`') || (r >= '{' && r <= '~') || unicode.IsPunct(r)
}

func isChinese(r rune) bool {
	return (r >= 0x4e00 && r <= 0x9fff) || (r >= 0x3400 && r <= 0x4dbf) ||
		(r >= 0x20000 && r <= 0x2a6df) || (r >= 0x2a700 && r <= 0x2b73f) ||
		(r >= 0x2b740 && r <= 0x2b81f) || (r >= 0x2b820 && r <= 0x2ceaf) ||
		(r >= 0xf900 && r <= 0xfaff) || (r >= 0x2f800 && r <= 0x2fa1f)
}

type tokenizerJSON struct {
	Normalizer    json.RawMessage `json:"normalizer"`
	PreTokenizer  json.RawMessage `json:"pre_tokenizer"`
	Model         json.RawMessage `json:"model"`
	PostProcessor json.RawMessage `json:"post_processor"`
	Decoder       json.RawMessage `json:"decoder"`
	Truncation    json.RawMessage `json:"truncation"`
	Padding       json.RawMessage `json:"padding"`
	AddedTokens   json.RawMessage `json:"added_tokens"`
}

type wordPieceModel struct {
	Type                 string           `json:"type"`
	UnkToken             string           `json:"unk_token"`
	Prefix               string           `json:"continuing_subword_prefix"`
	MaxInputCharsPerWord int              `json:"max_input_chars_per_word"`
	Vocab                map[string]int64 `json:"vocab"`
}

type postProcessor struct {
	CLS     string
	SEP     string
	Special map[string]int64
}

type paddingConfig struct {
	ID    int64
	Token string
}

func componentType(raw json.RawMessage, name string) (string, error) {
	if len(raw) == 0 || bytes.Equal(raw, []byte("null")) {
		return "", fmt.Errorf("unsupported %s <missing>", name)
	}
	var typed struct {
		Type string `json:"type"`
	}
	if err := json.Unmarshal(raw, &typed); err != nil {
		return "", fmt.Errorf("parse %s: %w", name, err)
	}
	if typed.Type == "" {
		return "", fmt.Errorf("unsupported %s <missing type>", name)
	}
	return typed.Type, nil
}

// strictUnmarshal rejects a tokenizer field this package does not model. The
// enclosing tokenizerJSON unmarshal has already established that raw is one
// complete JSON value.
func strictUnmarshal(raw []byte, destination any) error {
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	return decoder.Decode(destination)
}

func validateNormalizer(raw json.RawMessage) error {
	typ, err := componentType(raw, "normalizer")
	if err != nil {
		return err
	}
	if typ != "BertNormalizer" {
		return fmt.Errorf("unsupported normalizer %q", typ)
	}
	var cfg struct {
		Type               string          `json:"type"`
		CleanText          bool            `json:"clean_text"`
		HandleChineseChars bool            `json:"handle_chinese_chars"`
		StripAccents       json.RawMessage `json:"strip_accents"`
		Lowercase          bool            `json:"lowercase"`
	}
	if err := strictUnmarshal(raw, &cfg); err != nil {
		return fmt.Errorf("parse BertNormalizer: %w", err)
	}
	if !cfg.CleanText || !cfg.HandleChineseChars || !cfg.Lowercase || !bytes.Equal(cfg.StripAccents, []byte("null")) {
		return fmt.Errorf("unsupported BertNormalizer configuration")
	}
	return nil
}

func validatePreTokenizer(raw json.RawMessage) error {
	typ, err := componentType(raw, "pre_tokenizer")
	if err != nil {
		return err
	}
	if typ != "BertPreTokenizer" {
		return fmt.Errorf("unsupported pre_tokenizer %q", typ)
	}
	var cfg struct {
		Type string `json:"type"`
	}
	if err := strictUnmarshal(raw, &cfg); err != nil {
		return fmt.Errorf("parse BertPreTokenizer: %w", err)
	}
	return nil
}

func validateModel(raw json.RawMessage) (wordPieceModel, error) {
	typ, err := componentType(raw, "model")
	if err != nil {
		return wordPieceModel{}, err
	}
	if typ != "WordPiece" {
		return wordPieceModel{}, fmt.Errorf("unsupported model %q", typ)
	}
	var cfg wordPieceModel
	if err := strictUnmarshal(raw, &cfg); err != nil {
		return wordPieceModel{}, fmt.Errorf("parse WordPiece model: %w", err)
	}
	if cfg.Type != "WordPiece" || cfg.UnkToken != "[UNK]" || cfg.Prefix != "##" ||
		cfg.MaxInputCharsPerWord != 100 || len(cfg.Vocab) == 0 {
		return wordPieceModel{}, fmt.Errorf("unsupported WordPiece configuration")
	}
	return cfg, nil
}

func validatePostProcessor(raw json.RawMessage) (postProcessor, error) {
	typ, err := componentType(raw, "post_processor")
	if err != nil {
		return postProcessor{}, err
	}
	if typ != "TemplateProcessing" {
		return postProcessor{}, fmt.Errorf("unsupported post_processor %q", typ)
	}
	var cfg struct {
		Type          string                          `json:"type"`
		Single        []templatePiece                 `json:"single"`
		Pair          []templatePiece                 `json:"pair"`
		SpecialTokens map[string]templateSpecialToken `json:"special_tokens"`
	}
	if err := strictUnmarshal(raw, &cfg); err != nil {
		return postProcessor{}, fmt.Errorf("parse TemplateProcessing: %w", err)
	}
	if len(cfg.Single) != 3 || len(cfg.Pair) != 5 {
		return postProcessor{}, fmt.Errorf("unsupported TemplateProcessing template")
	}
	cls, ok := cfg.Single[0].special()
	if !ok || !cfg.Single[1].sequence("A", 0) {
		return postProcessor{}, fmt.Errorf("unsupported TemplateProcessing single template")
	}
	sep, ok := cfg.Single[2].special()
	pairSep, pairSepOK := cfg.Pair[4].special()
	if !ok || !cfg.Pair[0].sameSpecial(cls) || !cfg.Pair[1].sequence("A", 0) ||
		!cfg.Pair[2].sameSpecial(sep) || !cfg.Pair[3].sequence("B", 1) ||
		!pairSepOK || pairSep.ID != sep.ID || pairSep.TypeID != 1 {
		return postProcessor{}, fmt.Errorf("unsupported TemplateProcessing pair template")
	}
	if cls.TypeID != 0 || sep.TypeID != 0 {
		return postProcessor{}, fmt.Errorf("unsupported TemplateProcessing special-token type IDs")
	}
	special := make(map[string]int64, len(cfg.SpecialTokens))
	for name, value := range cfg.SpecialTokens {
		if value.ID != name || len(value.IDs) != 1 || len(value.Tokens) != 1 || value.Tokens[0] != name {
			return postProcessor{}, fmt.Errorf("unsupported TemplateProcessing special token %q", name)
		}
		special[name] = value.IDs[0]
	}
	if _, ok := special[cls.ID]; !ok {
		return postProcessor{}, fmt.Errorf("TemplateProcessing does not define %q", cls.ID)
	}
	if _, ok := special[sep.ID]; !ok {
		return postProcessor{}, fmt.Errorf("TemplateProcessing does not define %q", sep.ID)
	}
	return postProcessor{CLS: cls.ID, SEP: sep.ID, Special: special}, nil
}

type templatePiece struct {
	SpecialToken *templateSpecialRef `json:"SpecialToken"`
	Sequence     *templateSequence   `json:"Sequence"`
}

type templateSpecialRef struct {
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

func (p templatePiece) special() (templateSpecialRef, bool) {
	if p.SpecialToken == nil || p.Sequence != nil || p.SpecialToken.ID == "" {
		return templateSpecialRef{}, false
	}
	return *p.SpecialToken, true
}

func (p templatePiece) sameSpecial(expected templateSpecialRef) bool {
	got, ok := p.special()
	return ok && got == expected
}

func (p templatePiece) sequence(id string, typeID int64) bool {
	return p.SpecialToken == nil && p.Sequence != nil && p.Sequence.ID == id && p.Sequence.TypeID == typeID
}

func validateDecoder(raw json.RawMessage, prefix string) error {
	typ, err := componentType(raw, "decoder")
	if err != nil {
		return err
	}
	if typ != "WordPiece" {
		return fmt.Errorf("unsupported decoder %q", typ)
	}
	var cfg struct {
		Type    string `json:"type"`
		Prefix  string `json:"prefix"`
		Cleanup bool   `json:"cleanup"`
	}
	if err := strictUnmarshal(raw, &cfg); err != nil {
		return fmt.Errorf("parse WordPiece decoder: %w", err)
	}
	if cfg.Type != "WordPiece" || cfg.Prefix != prefix || !cfg.Cleanup {
		return fmt.Errorf("unsupported WordPiece decoder configuration")
	}
	return nil
}

func validateTruncation(raw json.RawMessage) error {
	if len(raw) == 0 || bytes.Equal(raw, []byte("null")) {
		return fmt.Errorf("unsupported truncation <missing>")
	}
	var cfg struct {
		MaxLength int    `json:"max_length"`
		Strategy  string `json:"strategy"`
		Stride    int    `json:"stride"`
	}
	if err := strictUnmarshal(raw, &cfg); err != nil {
		return fmt.Errorf("parse truncation: %w", err)
	}
	if cfg.MaxLength < 2 || cfg.Strategy != "LongestFirst" || cfg.Stride != 0 {
		return fmt.Errorf("unsupported truncation configuration")
	}
	return nil
}

func validatePadding(raw json.RawMessage) (paddingConfig, error) {
	if len(raw) == 0 || bytes.Equal(raw, []byte("null")) {
		return paddingConfig{}, fmt.Errorf("unsupported padding <missing>")
	}
	var cfg struct {
		Strategy        json.RawMessage `json:"strategy"`
		Direction       string          `json:"direction"`
		PadToMultipleOf *int            `json:"pad_to_multiple_of"`
		ID              int64           `json:"pad_id"`
		TypeID          int64           `json:"pad_type_id"`
		Token           string          `json:"pad_token"`
	}
	if err := strictUnmarshal(raw, &cfg); err != nil {
		return paddingConfig{}, fmt.Errorf("parse padding: %w", err)
	}
	var fixed int
	var strategy struct {
		Fixed *int `json:"Fixed"`
	}
	if err := strictUnmarshal(cfg.Strategy, &strategy); err != nil || strategy.Fixed == nil {
		return paddingConfig{}, fmt.Errorf("unsupported padding strategy")
	}
	fixed = *strategy.Fixed
	if fixed < 2 || cfg.Direction != "Right" || cfg.PadToMultipleOf != nil || cfg.TypeID != 0 || cfg.Token == "" {
		return paddingConfig{}, fmt.Errorf("unsupported padding configuration")
	}
	return paddingConfig{ID: cfg.ID, Token: cfg.Token}, nil
}

func validateAddedTokens(raw json.RawMessage, vocab map[string]int64) (map[string]int64, error) {
	if len(raw) == 0 {
		return nil, fmt.Errorf("unsupported added_tokens <missing>")
	}
	var tokens []struct {
		ID         int64  `json:"id"`
		Content    string `json:"content"`
		Special    bool   `json:"special"`
		SingleWord bool   `json:"single_word"`
		LStrip     bool   `json:"lstrip"`
		RStrip     bool   `json:"rstrip"`
		Normalized bool   `json:"normalized"`
	}
	if err := strictUnmarshal(raw, &tokens); err != nil {
		return nil, fmt.Errorf("parse added_tokens: %w", err)
	}
	special := make(map[string]int64, len(tokens))
	for _, token := range tokens {
		if token.Content == "" || !token.Special || token.SingleWord || token.LStrip || token.RStrip || token.Normalized {
			return nil, fmt.Errorf("unsupported added token %q", token.Content)
		}
		vocabID, ok := vocab[token.Content]
		if !ok || vocabID != token.ID {
			return nil, fmt.Errorf("added token %q with id %d does not match vocab", token.Content, token.ID)
		}
		if _, exists := special[token.Content]; exists {
			return nil, fmt.Errorf("duplicate added token %q", token.Content)
		}
		special[token.Content] = token.ID
	}
	return special, nil
}
