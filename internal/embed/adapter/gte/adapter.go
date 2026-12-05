package gte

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
	// Name is deliberately opt-in. Registering this adapter never changes an
	// existing configured embedding generation or a registry default.
	Name = "gte-multilingual-base"

	// AdapterVersion changes whenever any preparation, pooling, or normalization
	// input changes, so incompatible vectors cannot share a generation identity.
	// The Go tokenizer profile is part of preparation too: a change in the IDs
	// it produces requires a new AdapterVersion.
	AdapterVersion = "gte-multilingual-base-cls-l2/v1"

	inputIDsName      = "input_ids"
	attentionMaskName = "attention_mask"
	lastHiddenState   = "last_hidden_state"
	dimensions        = 768

	poolingDescription     = "cls_token/v1"
	normalizeDescription   = "adapter_l2/v1"
	instructionDescription = "none"
	inputsDescription      = inputIDsName + "," + attentionMaskName
	// The dynamic INT8 graph quantizes activations per batch, so single-text
	// inference is part of what a vector means.
	batchDescription         = "1"
	specialTokensDescription = "bos:0,eos:2,pad:none,variable_width:true"
)

// Config supplies the already-opened, artifact-pinned ONNX Runtime session,
// exact tokenizer bytes, and manifest-derived identity. The concrete session
// type is intentional: a lookalike provider cannot claim the artifact snapshot
// checks performed by New.
type Config struct {
	Provider      *ortcgo.Session
	TokenizerJSON []byte
	Manifest      Manifest
}

// OpenProvider snapshots the sole ONNX graph before native runtime code sees
// it. The exact graph identity is then rechecked by New, which prevents a
// caller-controlled model path from selecting another graph after opening.
func OpenProvider(modelPath string, opts ortcgo.Options, manifest Manifest) (*ortcgo.Session, error) {
	if err := manifest.Validate(); err != nil {
		return nil, err
	}
	if len(opts.ModelArtifacts) != 0 {
		return nil, fmt.Errorf("GTE OpenProvider sets its own pinned model artifact")
	}
	// Reject an explicit non-reproducible setting before Open can create an
	// ORT session.
	if opts.IntraOpThreads != 0 && opts.IntraOpThreads != 1 {
		return nil, fmt.Errorf("GTE intra-op threads = %d, want 1", opts.IntraOpThreads)
	}
	if opts.InterOpThreads != 0 && opts.InterOpThreads != 1 {
		return nil, fmt.Errorf("GTE inter-op threads = %d, want 1", opts.InterOpThreads)
	}
	opts.IntraOpThreads = 1
	opts.InterOpThreads = 1
	opts.ModelArtifacts = []ortcgo.ModelArtifact{{
		Path: modelPath, SHA256: manifest.Model.SHA256, Size: manifest.Model.Size,
	}}
	return ortcgo.Open(modelPath, opts)
}

// Register makes this adapter available only under its explicit name.
func Register(registry *embed.Registry) error {
	return registry.Register(Name, func(config embed.AdapterConfig) (embed.Adapter, error) {
		cfg, ok := config.Options.(Config)
		if !ok {
			return nil, fmt.Errorf("GTE registry options must be gte.Config")
		}
		return New(cfg)
	})
}

// Adapter executes the pinned gte-multilingual-base contract. It is safe for
// concurrent calls when the underlying ONNX Runtime session is safe.
type Adapter struct {
	provider  embed.EmbeddingProvider
	tokenizer *unigram.Tokenizer
	identity  domain.EmbeddingIdentity
}

// New validates exact artifact identity, tokenizer bytes, model ABI, and
// session settings before it permits inference.
func New(cfg Config) (*Adapter, error) {
	if cfg.Provider == nil {
		return nil, fmt.Errorf("GTE provider is required")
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
		return nil, fmt.Errorf("GTE provider reports thread counts (%d, %d), want pinned 1, 1", intra, inter)
	}
	graph := cfg.Provider.GraphOptimization()
	if graph == "" {
		return nil, fmt.Errorf("GTE provider reports no graph optimization setting")
	}
	fingerprint := preparationFingerprint(cfg.Manifest.Model.SHA256, cfg.Manifest.Tokenizer.SHA256, intra, inter, graph)
	identity := domain.EmbeddingIdentity{
		ModelID:        cfg.Manifest.Model.ID,
		ModelRevision:  cfg.Manifest.Model.Revision,
		Dimensions:     dimensions,
		AdapterVersion: AdapterVersion,
		Preparation:    "sha256:" + fingerprint,
	}
	if err := identity.Validate(); err != nil {
		return nil, fmt.Errorf("GTE identity: %w", err)
	}
	return &Adapter{provider: cfg.Provider, tokenizer: tokenizer, identity: identity}, nil
}

// validateTokenizerJSON bounds the bytes before digest or JSON work. The
// manifest fixes both expected size and digest, so an altered tokenizer cannot
// inherit the model's trusted identity.
func validateTokenizerJSON(data []byte, manifest Manifest) (*unigram.Tokenizer, error) {
	if len(data) == 0 {
		return nil, fmt.Errorf("GTE tokenizer JSON is required")
	}
	if got, want := int64(len(data)), manifest.Tokenizer.Size; got != want {
		return nil, fmt.Errorf("GTE tokenizer JSON size = %d, want manifest %d", got, want)
	}
	digest := sha256.Sum256(data)
	if got := hex.EncodeToString(digest[:]); got != manifest.Tokenizer.SHA256 {
		return nil, fmt.Errorf("GTE tokenizer SHA-256 = %s, does not match manifest", got)
	}
	tokenizer, err := unigram.LoadGTEMultilingualBaseFromTokenizerJSON(data, unigram.GTEMultilingualBaseMaxSequenceLength)
	if err != nil {
		return nil, fmt.Errorf("load GTE tokenizer: %w", err)
	}
	return tokenizer, nil
}

// PrepareDocument returns the text unchanged: GTE takes no instruction.
func (a *Adapter) PrepareDocument(document string) string { return document }

// PrepareQuery returns the text unchanged: GTE takes no instruction.
func (a *Adapter) PrepareQuery(query string) string { return query }

// Identity returns the exact embedding generation produced by this adapter.
func (a *Adapter) Identity() domain.EmbeddingIdentity { return a.identity }

// Close releases the provider session. ortcgo.Session makes this idempotent.
func (a *Adapter) Close() error {
	if a == nil || a.provider == nil {
		return nil
	}
	return a.provider.Close()
}

// EmbedDocument embeds one document. Documents and queries are embedded
// identically; the two calls exist for the shared Adapter contract.
func (a *Adapter) EmbedDocument(ctx context.Context, document string) ([]float32, error) {
	return a.embed(ctx, document)
}

// EmbedQuery embeds one query, exactly as a document.
func (a *Adapter) EmbedQuery(ctx context.Context, query string) ([]float32, error) {
	return a.embed(ctx, query)
}

func (a *Adapter) embed(ctx context.Context, text string) ([]float32, error) {
	if ctx != nil {
		if err := ctx.Err(); err != nil {
			return nil, embed.ProviderError(err)
		}
	}
	if len(text) > unigram.GTEMultilingualBaseMaxInputBytes {
		return nil, inputTooLargeError(len(text))
	}
	if a == nil || a.provider == nil || a.tokenizer == nil {
		return nil, &embed.Error{Code: "not_available", Message: "GTE adapter is not initialized"}
	}
	encoded, err := a.tokenizer.Encode(ctx, text)
	if err != nil {
		return nil, embed.ProviderError(err)
	}
	// Single-text inference only: the dynamic INT8 graph quantizes per batch,
	// so batching would move every embedding.
	output, err := a.provider.RunInt64(ctx, map[string]ortcgo.Int64Tensor{
		inputIDsName:      {Shape: []int64{1, int64(len(encoded.IDs))}, Data: encoded.IDs},
		attentionMaskName: {Shape: []int64{1, int64(len(encoded.AttentionMask))}, Data: encoded.AttentionMask},
	})
	if err != nil {
		return nil, embed.ProviderError(err)
	}
	if len(output) != 1 {
		return nil, &embed.Error{Code: "not_available", Message: "GTE provider returned an unexpected output contract"}
	}
	tokens, ok := output[lastHiddenState]
	if !ok {
		return nil, &embed.Error{Code: "not_available", Message: "GTE provider returned an unexpected output contract"}
	}
	vector, err := clsAndNormalize(tokens, len(encoded.AttentionMask))
	if err != nil {
		return nil, embed.NewError("not_available", "GTE provider returned invalid embedding tensors", err)
	}
	return vector, nil
}

func inputTooLargeError(size int) error {
	return embed.NewError("invalid_argument", "GTE input exceeds the supported byte limit", &unigram.InputTooLargeError{Size: size, Limit: unigram.GTEMultilingualBaseMaxInputBytes})
}

func validateContract(inputs, outputs []ortcgo.TensorSpec) error {
	wantInputs := []string{inputIDsName, attentionMaskName}
	if len(inputs) != len(wantInputs) {
		return fmt.Errorf("GTE model declares %d inputs, want %d", len(inputs), len(wantInputs))
	}
	for i, name := range wantInputs {
		spec := inputs[i]
		if spec.Name != name || spec.DType != ortcgo.DTypeInt64 || !slices.Equal(spec.Shape, []int64{-1, -1}) {
			return fmt.Errorf("GTE input %d = %+v, want int64 %q [-1 -1]", i, spec, name)
		}
	}
	wantOutputs := []ortcgo.TensorSpec{{Name: lastHiddenState, DType: ortcgo.DTypeFloat32, Shape: []int64{-1, -1, dimensions}}}
	if len(outputs) != len(wantOutputs) {
		return fmt.Errorf("GTE model declares %d outputs, want %d", len(outputs), len(wantOutputs))
	}
	if got, want := outputs[0], wantOutputs[0]; got.Name != want.Name || got.DType != want.DType || !slices.Equal(got.Shape, want.Shape) {
		return fmt.Errorf("GTE output = %+v, want %+v", got, want)
	}
	return nil
}

// clsAndNormalize implements the model-card reference: take the hidden state
// of the first token (CLS, <s>) and L2-normalize it.
func clsAndNormalize(tokens ortcgo.FloatTensor, sequenceLength int) ([]float32, error) {
	if sequenceLength == 0 || !slices.Equal(tokens.Shape, []int64{1, int64(sequenceLength), dimensions}) || len(tokens.Data) != sequenceLength*dimensions {
		return nil, fmt.Errorf("last hidden state = shape %v, values %d; want [1 %d %d], %d values", tokens.Shape, len(tokens.Data), sequenceLength, dimensions, sequenceLength*dimensions)
	}
	var squared float64
	for dimension := 0; dimension < dimensions; dimension++ {
		value := float64(tokens.Data[dimension])
		if math.IsNaN(value) || math.IsInf(value, 0) {
			return nil, fmt.Errorf("last hidden state[0,%d] is not finite", dimension)
		}
		squared += value * value
	}
	if squared == 0 || math.IsNaN(squared) || math.IsInf(squared, 0) {
		return nil, fmt.Errorf("CLS embedding has zero or non-finite L2 norm")
	}
	scale := 1 / math.Sqrt(squared)
	result := make([]float32, dimensions)
	for dimension := range result {
		result[dimension] = float32(float64(tokens.Data[dimension]) * scale)
	}
	return result, nil
}

func preparationFingerprint(modelSHA256, tokenizerSHA256 string, intra, inter int, graph string) string {
	contents := strings.Join([]string{
		"instruction=" + instructionDescription,
		"pooling=" + poolingDescription,
		"normalize=" + normalizeDescription,
		"inputs=" + inputsDescription,
		"batch=" + batchDescription,
		fmt.Sprintf("max_length=%d", unigram.GTEMultilingualBaseMaxSequenceLength),
		"special_tokens=" + specialTokensDescription,
		"model_sha256=" + modelSHA256,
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
		return fmt.Errorf("GTE provider is required")
	}
	return verifyArtifactSnapshot(provider.ModelArtifacts(), manifest)
}

func verifyArtifactSnapshot(artifacts []ortcgo.ArtifactIdentity, manifest Manifest) error {
	if len(artifacts) != 1 {
		return fmt.Errorf("GTE provider snapshot artifacts = %d, want 1", len(artifacts))
	}
	artifact := artifacts[0]
	if artifact.Name != filepath.Base(pinnedModelFile) {
		return fmt.Errorf("GTE provider snapshot artifact = %q, want %q", artifact.Name, pinnedModelFile)
	}
	if !artifact.Pinned {
		return fmt.Errorf("GTE provider artifact %q was not opened with a SHA-256 and size pin", artifact.Name)
	}
	if artifact.SHA256 != manifest.Model.SHA256 {
		return fmt.Errorf("GTE provider artifact %q SHA-256 does not match the pinned artifact", artifact.Name)
	}
	if artifact.Size != manifest.Model.Size {
		return fmt.Errorf("GTE provider artifact %q size %d, want pinned %d", artifact.Name, artifact.Size, manifest.Model.Size)
	}
	return nil
}
