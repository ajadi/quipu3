package bgem3

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"math"
	"path/filepath"
	"slices"
	"strings"

	"github.com/ajadi/quipu3/internal/domain"
	"github.com/ajadi/quipu3/internal/embed"
	"github.com/ajadi/quipu3/internal/embed/ortcgo"
	"github.com/ajadi/quipu3/internal/embed/tokenizer/unigram"
)

const (
	// Name is the registry/configuration name. It is deliberately not a
	// registry default: composition must name this candidate explicitly.
	Name = "bge-m3"

	// AdapterVersion changes whenever the preparation contract changes. A
	// changed version therefore creates a separate embedding generation.
	AdapterVersion = "bge-m3-cls-l2/v1"

	inputIDsName          = "input_ids"
	attentionMaskName     = "attention_mask"
	tokenEmbeddingsName   = "token_embeddings"
	sentenceEmbeddingName = "sentence_embedding"
	dimensions            = 1024

	poolingDescription       = "cls_token/v1"
	normalizeDescription     = "onnx_graph_l2/v1"
	specialTokensDescription = "bos:0,eos:2,pad:none,variable_width:true"
)

// Config supplies a BGE-M3 session opened through OpenProvider, the exact
// tokenizer source bytes, and manifest-derived identity. New bounds and hashes
// the tokenizer before parsing, so a substituted tokenizer can never inherit a
// trusted model identity or force an unbounded digest scan. The concrete session type prevents an interface
// implementation from claiming BGE-M3 artifact identity while executing a
// different provider.
type Config struct {
	Provider      *ortcgo.Session
	TokenizerJSON []byte
	Manifest      Manifest
}

// OpenProvider opens a BGE-M3 session from the two exact ONNX files declared
// by manifest. ortcgo snapshots both verified regular files before native code
// sees the graph, closing replacement races between graph validation and ONNX
// Runtime's external-data loading.
func OpenProvider(modelPath string, opts ortcgo.Options, manifest Manifest) (*ortcgo.Session, error) {
	if err := manifest.Validate(); err != nil {
		return nil, err
	}
	if len(opts.ModelArtifacts) != 0 {
		return nil, fmt.Errorf("BGE-M3 OpenProvider sets its own pinned model artifacts")
	}
	opts.ModelArtifacts = []ortcgo.ModelArtifact{
		{Path: modelPath, SHA256: manifest.Model.SHA256, Size: manifest.Model.Size},
		{Path: filepath.Join(filepath.Dir(modelPath), pinnedModelDataFile), SHA256: manifest.ExternalData.SHA256, Size: manifest.ExternalData.Size},
	}
	return ortcgo.Open(modelPath, opts)
}

// Register makes BGE-M3 available to a caller-owned generic registry. The
// caller opts in by name and supplies Config at Open time; no registration
// changes any existing configured adapter.
func Register(registry *embed.Registry) error {
	return registry.Register(Name, func(config embed.AdapterConfig) (embed.Adapter, error) {
		cfg, ok := config.Options.(Config)
		if !ok {
			return nil, fmt.Errorf("BGE-M3 registry options must be bgem3.Config")
		}
		return New(cfg)
	})
}

// Adapter executes the pinned BGE-M3 single-sequence contract. It is safe
// for concurrent embedding calls when its provider is safe for concurrent
// inference.
type Adapter struct {
	provider  embed.EmbeddingProvider
	tokenizer *unigram.Tokenizer
	identity  domain.EmbeddingIdentity
}

// New validates the actual ONNX tensor contract before any inference. The
// pinned graph emits a normalized CLS sentence_embedding; the adapter never
// re-pools or re-normalizes it.
func New(cfg Config) (*Adapter, error) {
	if cfg.Provider == nil {
		return nil, fmt.Errorf("BGE-M3 provider is required")
	}
	if err := cfg.Manifest.Validate(); err != nil {
		return nil, err
	}
	if err := verifyProviderArtifacts(cfg.Provider, cfg.Manifest); err != nil {
		return nil, err
	}
	tokenizer, err := validateTokenizerJSON(cfg.TokenizerJSON, cfg.Manifest)
	if err != nil {
		return nil, err
	}
	if err := validateContract(cfg.Provider.Inputs(), cfg.Provider.Outputs()); err != nil {
		return nil, err
	}
	intra, inter := cfg.Provider.Threads()
	if intra != 1 || inter != 1 {
		return nil, fmt.Errorf("BGE-M3 provider reports thread counts (%d, %d), want pinned 1, 1", intra, inter)
	}
	graph := cfg.Provider.GraphOptimization()
	if graph == "" {
		return nil, fmt.Errorf("BGE-M3 provider reports no graph optimization setting")
	}
	fingerprint := preparationFingerprint(cfg.Manifest.Model.SHA256, cfg.Manifest.ExternalData.SHA256, cfg.Manifest.Tokenizer.SHA256, intra, inter, graph)
	identity := domain.EmbeddingIdentity{
		ModelID:        cfg.Manifest.Model.ID,
		ModelRevision:  cfg.Manifest.Model.Revision,
		Dimensions:     dimensions,
		AdapterVersion: AdapterVersion,
		Preparation:    "sha256:" + fingerprint,
	}
	if err := identity.Validate(); err != nil {
		return nil, fmt.Errorf("BGE-M3 identity: %w", err)
	}
	return &Adapter{provider: cfg.Provider, tokenizer: tokenizer, identity: identity}, nil
}

// validateTokenizerJSON bounds untrusted tokenizer bytes before their digest
// is computed or JSON is parsed. Manifest.Validate has already fixed the
// permitted size and digest to the candidate's exact tokenizer artifact.
func validateTokenizerJSON(data []byte, manifest Manifest) (*unigram.Tokenizer, error) {
	if len(data) == 0 {
		return nil, fmt.Errorf("BGE-M3 tokenizer JSON is required")
	}
	if got, want := int64(len(data)), manifest.Tokenizer.Size; got != want {
		return nil, fmt.Errorf("BGE-M3 tokenizer JSON size = %d, want manifest %d", got, want)
	}
	digest := sha256.Sum256(data)
	if got := hex.EncodeToString(digest[:]); got != manifest.Tokenizer.SHA256 {
		return nil, fmt.Errorf("BGE-M3 tokenizer SHA-256 = %s, does not match manifest", got)
	}
	tokenizer, err := unigram.LoadBGEM3FromTokenizerJSON(data, unigram.BGEM3MaxSequenceLength)
	if err != nil {
		return nil, fmt.Errorf("load BGE-M3 tokenizer: %w", err)
	}
	return tokenizer, nil
}

// PrepareDocument leaves BGE-M3 document text unchanged. This pinned revision
// requires no document instruction.
func (a *Adapter) PrepareDocument(document string) string { return document }

// PrepareQuery leaves BGE-M3 query text unchanged. This pinned revision
// requires no query instruction.
func (a *Adapter) PrepareQuery(query string) string { return query }

// Identity returns the exact model, adapter, and preparation contract for
// vectors produced by this adapter.
func (a *Adapter) Identity() domain.EmbeddingIdentity { return a.identity }

// Close releases the provider session. The underlying provider defines
// idempotence; ortcgo.Session is idempotent.
func (a *Adapter) Close() error {
	if a == nil || a.provider == nil {
		return nil
	}
	return a.provider.Close()
}

// EmbedDocument prepares and embeds one document.
func (a *Adapter) EmbedDocument(ctx context.Context, document string) ([]float32, error) {
	return a.embed(ctx, a.PrepareDocument(document))
}

// EmbedQuery prepares and embeds one query.
func (a *Adapter) EmbedQuery(ctx context.Context, query string) ([]float32, error) {
	return a.embed(ctx, a.PrepareQuery(query))
}

func (a *Adapter) embed(ctx context.Context, text string) ([]float32, error) {
	if ctx != nil {
		if err := ctx.Err(); err != nil {
			return nil, embed.ProviderError(err)
		}
	}
	if len(text) > unigram.BGEM3MaxInputBytes {
		return nil, embed.NewError("invalid_argument", "BGE-M3 input exceeds the supported byte limit", &unigram.InputTooLargeError{Size: len(text), Limit: unigram.BGEM3MaxInputBytes})
	}
	if a == nil || a.provider == nil || a.tokenizer == nil {
		return nil, &embed.Error{Code: "not_available", Message: "BGE-M3 adapter is not initialized"}
	}
	encoded, err := a.tokenizer.Encode(ctx, text)
	if err != nil {
		return nil, embed.ProviderError(err)
	}
	output, err := a.provider.RunInt64(ctx, map[string]ortcgo.Int64Tensor{
		inputIDsName:      {Shape: []int64{1, int64(len(encoded.IDs))}, Data: encoded.IDs},
		attentionMaskName: {Shape: []int64{1, int64(len(encoded.AttentionMask))}, Data: encoded.AttentionMask},
	})
	if err != nil {
		return nil, embed.ProviderError(err)
	}
	if len(output) != 2 {
		return nil, &embed.Error{Code: "not_available", Message: "BGE-M3 provider returned an unexpected output contract"}
	}
	tokens, tokensOK := output[tokenEmbeddingsName]
	sentence, sentenceOK := output[sentenceEmbeddingName]
	if !tokensOK || !sentenceOK {
		return nil, &embed.Error{Code: "not_available", Message: "BGE-M3 provider returned an unexpected output contract"}
	}
	if err := validateOutputs(tokens, sentence, len(encoded.IDs)); err != nil {
		return nil, embed.NewError("not_available", "BGE-M3 provider returned invalid embedding tensors", err)
	}
	return slices.Clone(sentence.Data), nil
}

func validateContract(inputs, outputs []ortcgo.TensorSpec) error {
	wantInputs := []string{inputIDsName, attentionMaskName}
	if len(inputs) != len(wantInputs) {
		return fmt.Errorf("BGE-M3 model declares %d inputs, want %d", len(inputs), len(wantInputs))
	}
	for i, name := range wantInputs {
		spec := inputs[i]
		if spec.Name != name || spec.DType != ortcgo.DTypeInt64 || !slices.Equal(spec.Shape, []int64{-1, -1}) {
			return fmt.Errorf("BGE-M3 input %d = %+v, want int64 %q [-1 -1]", i, spec, name)
		}
	}
	wantOutputs := []ortcgo.TensorSpec{
		{Name: tokenEmbeddingsName, DType: ortcgo.DTypeFloat32, Shape: []int64{-1, -1, dimensions}},
		{Name: sentenceEmbeddingName, DType: ortcgo.DTypeFloat32, Shape: []int64{-1, dimensions}},
	}
	if len(outputs) != len(wantOutputs) {
		return fmt.Errorf("BGE-M3 model declares %d outputs, want %d", len(outputs), len(wantOutputs))
	}
	for i, want := range wantOutputs {
		if got := outputs[i]; got.Name != want.Name || got.DType != want.DType || !slices.Equal(got.Shape, want.Shape) {
			return fmt.Errorf("BGE-M3 output %d = %+v, want %+v", i, got, want)
		}
	}
	return nil
}

func validateOutputs(tokens, sentence ortcgo.FloatTensor, sequenceLength int) error {
	if !slices.Equal(tokens.Shape, []int64{1, int64(sequenceLength), dimensions}) || len(tokens.Data) != sequenceLength*dimensions {
		return fmt.Errorf("token embeddings = shape %v, values %d; want [1 %d %d], %d values", tokens.Shape, len(tokens.Data), sequenceLength, dimensions, sequenceLength*dimensions)
	}
	if !slices.Equal(sentence.Shape, []int64{1, dimensions}) || len(sentence.Data) != dimensions {
		return fmt.Errorf("sentence embedding = shape %v, values %d; want [1 %d], %d values", sentence.Shape, len(sentence.Data), dimensions, dimensions)
	}
	var squared float64
	for index, value := range sentence.Data {
		asFloat64 := float64(value)
		if math.IsNaN(asFloat64) || math.IsInf(asFloat64, 0) {
			return fmt.Errorf("sentence embedding[%d] is not finite", index)
		}
		squared += asFloat64 * asFloat64
	}
	if difference := math.Abs(math.Sqrt(squared) - 1); difference > 1e-5 {
		return fmt.Errorf("sentence embedding L2 norm differs from 1 by %.9g", difference)
	}
	return nil
}

func preparationFingerprint(modelSHA256, modelDataSHA256, tokenizerSHA256 string, intra, inter int, graph string) string {
	// This byte format is intentionally explicit and stable. The fixture test
	// pins its digest per AdapterVersion so a compatible-looking edit cannot
	// silently reuse a prior embedding generation.
	contents := strings.Join([]string{
		"pooling=" + poolingDescription,
		"normalize=" + normalizeDescription,
		fmt.Sprintf("max_length=%d", unigram.BGEM3MaxSequenceLength),
		"special_tokens=" + specialTokensDescription,
		"model_sha256=" + modelSHA256,
		"model_data_sha256=" + modelDataSHA256,
		"tokenizer_sha256=" + tokenizerSHA256,
		fmt.Sprintf("intra_op_threads=%d", intra),
		fmt.Sprintf("inter_op_threads=%d", inter),
		"graph_optimization=" + graph,
		"",
	}, "\n")
	sum := sha256.Sum256([]byte(contents))
	return hex.EncodeToString(sum[:])
}

func verifyProviderArtifacts(provider *ortcgo.Session, manifest Manifest) error {
	if provider == nil {
		return fmt.Errorf("BGE-M3 provider is required")
	}
	return verifyArtifactIdentities(provider.ModelArtifacts(), manifest)
}

func verifyArtifactIdentities(got []ortcgo.ArtifactIdentity, manifest Manifest) error {
	want := map[string]struct {
		sha256 string
		size   int64
	}{
		pinnedModelFile:     {sha256: manifest.Model.SHA256, size: manifest.Model.Size},
		pinnedModelDataFile: {sha256: manifest.ExternalData.SHA256, size: manifest.ExternalData.Size},
	}
	if len(got) != len(want) {
		return fmt.Errorf("BGE-M3 provider snapshot artifacts = %d, want %d", len(got), len(want))
	}
	for _, artifact := range got {
		expected, ok := want[artifact.Name]
		if !ok {
			return fmt.Errorf("BGE-M3 provider snapshot includes unexpected artifact %q", artifact.Name)
		}
		if !artifact.Pinned {
			return fmt.Errorf("BGE-M3 provider artifact %q was not opened with a SHA-256 and size pin", artifact.Name)
		}
		if artifact.SHA256 != expected.sha256 {
			return fmt.Errorf("BGE-M3 provider artifact %q SHA-256 does not match the pinned artifact", artifact.Name)
		}
		if artifact.Size != expected.size {
			return fmt.Errorf("BGE-M3 provider artifact %q size %d, want pinned %d", artifact.Name, artifact.Size, expected.size)
		}
		delete(want, artifact.Name)
	}
	if len(want) != 0 {
		return fmt.Errorf("BGE-M3 provider snapshot omits required artifact")
	}
	return nil
}
