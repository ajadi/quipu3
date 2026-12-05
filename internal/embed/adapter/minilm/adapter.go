package minilm

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"math"
	"slices"
	"strings"

	"github.com/ajadi/quipu3/internal/domain"
	"github.com/ajadi/quipu3/internal/embed"
	"github.com/ajadi/quipu3/internal/embed/ortcgo"
	"github.com/ajadi/quipu3/internal/embed/tokenizer/wordpiece"
)

const (
	// Name is the stable registry/configuration name for this adapter. It is
	// deliberately not a registry default: MiniLM is only a test vehicle.
	Name = "minilm"

	// AdapterVersion changes whenever the preparation fingerprint changes.
	// That makes incompatible vectors a separate embedding generation.
	AdapterVersion = "minilm-masked-mean-l2/v1"

	inputIDsName             = "input_ids"
	attentionMaskName        = "attention_mask"
	tokenTypeIDsName         = "token_type_ids"
	hiddenStateName          = "last_hidden_state"
	dimensions               = 384
	poolingDescription       = "masked_mean/v1"
	normalizeDescription     = "l2/v1"
	specialTokensDescription = "cls:101,sep:102,pad:0,right_padding:true"
)

// Config supplies a previously opened provider, the exact tokenizer source
// bytes, and manifest-derived model identity. New hashes TokenizerJSON itself
// before parsing it, so a caller cannot stamp vectors from a substituted
// tokenizer with a trusted model identity. Opening the provider is deliberately
// separate so artifact acquisition and native-library policy remain outside
// the model-specific adapter.
type Config struct {
	Provider      embed.EmbeddingProvider
	TokenizerJSON []byte
	Manifest      Manifest
}

// Register makes MiniLM available to a caller-owned generic registry. The
// registry never imports or special-cases MiniLM; composition explicitly opts
// into this non-default adapter and supplies its typed Config at Open time.
func Register(registry *embed.Registry) error {
	return registry.Register(Name, func(config embed.AdapterConfig) (embed.Adapter, error) {
		cfg, ok := config.Options.(Config)
		if !ok {
			return nil, fmt.Errorf("MiniLM registry options must be minilm.Config")
		}
		return New(cfg)
	})
}

// Adapter executes MiniLM's exact single-sequence contract. It is safe for
// concurrent embedding calls when its provider is safe for concurrent runs.
type Adapter struct {
	provider  embed.EmbeddingProvider
	tokenizer *wordpiece.Tokenizer
	identity  domain.EmbeddingIdentity
}

// New validates the actual model contract before any inference. Dimensions
// come from the declared output shape and are cross-checked with MiniLM's
// pinned 384-dimensional contract rather than assumed from a caller setting.
func New(cfg Config) (*Adapter, error) {
	if cfg.Provider == nil {
		return nil, fmt.Errorf("MiniLM provider is required")
	}
	if err := cfg.Manifest.Validate(); err != nil {
		return nil, err
	}
	if len(cfg.TokenizerJSON) == 0 {
		return nil, fmt.Errorf("MiniLM tokenizer JSON is required")
	}
	tokenizerDigest := sha256.Sum256(cfg.TokenizerJSON)
	if got := hex.EncodeToString(tokenizerDigest[:]); got != cfg.Manifest.Tokenizer.SHA256 {
		return nil, fmt.Errorf("MiniLM tokenizer SHA-256 = %s, does not match manifest", got)
	}
	tokenizer, err := wordpiece.LoadFromTokenizerJSON(cfg.TokenizerJSON, wordpiece.MiniLMMaxSequenceLength)
	if err != nil {
		return nil, fmt.Errorf("load MiniLM tokenizer: %w", err)
	}
	if err := validateContract(cfg.Provider.Inputs(), cfg.Provider.Outputs()); err != nil {
		return nil, err
	}
	intra, inter := cfg.Provider.Threads()
	if intra != 1 || inter != 1 {
		return nil, fmt.Errorf("MiniLM provider reports thread counts (%d, %d), want pinned 1, 1", intra, inter)
	}
	graph := cfg.Provider.GraphOptimization()
	if graph == "" {
		return nil, fmt.Errorf("MiniLM provider reports no graph optimization setting")
	}
	fingerprint := preparationFingerprint(cfg.Manifest.Tokenizer.SHA256, intra, inter, graph)
	identity := domain.EmbeddingIdentity{
		ModelID:        cfg.Manifest.Model.ID,
		ModelRevision:  cfg.Manifest.Model.Revision,
		Dimensions:     dimensions,
		AdapterVersion: AdapterVersion,
		Preparation:    "sha256:" + fingerprint,
	}
	if err := identity.Validate(); err != nil {
		return nil, fmt.Errorf("MiniLM identity: %w", err)
	}
	return &Adapter{provider: cfg.Provider, tokenizer: tokenizer, identity: identity}, nil
}

// PrepareDocument applies MiniLM's document preparation. MiniLM has no
// role-specific prefix, unlike some later candidate adapters.
func (a *Adapter) PrepareDocument(document string) string { return document }

// PrepareQuery applies MiniLM's query preparation. MiniLM has no
// role-specific prefix, unlike some later candidate adapters.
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
	if a == nil || a.provider == nil || a.tokenizer == nil {
		return nil, &embed.Error{Code: "not_available", Message: "MiniLM adapter is not initialized"}
	}
	encoded := a.tokenizer.Encode(text)
	output, err := a.provider.RunInt64(ctx, map[string]ortcgo.Int64Tensor{
		inputIDsName:      {Shape: []int64{1, int64(len(encoded.IDs))}, Data: encoded.IDs},
		attentionMaskName: {Shape: []int64{1, int64(len(encoded.AttentionMask))}, Data: encoded.AttentionMask},
		tokenTypeIDsName:  {Shape: []int64{1, int64(len(encoded.TypeIDs))}, Data: encoded.TypeIDs},
	})
	if err != nil {
		return nil, embed.ProviderError(err)
	}
	hidden, ok := output[hiddenStateName]
	if !ok || len(output) != 1 {
		return nil, &embed.Error{Code: "not_available", Message: "MiniLM provider returned an unexpected output contract"}
	}
	vector, err := maskedMeanL2(hidden, encoded.AttentionMask)
	if err != nil {
		return nil, embed.NewError("not_available", "MiniLM provider returned an invalid hidden-state tensor", err)
	}
	return vector, nil
}

func validateContract(inputs, outputs []ortcgo.TensorSpec) error {
	wantInputs := []string{inputIDsName, attentionMaskName, tokenTypeIDsName}
	if len(inputs) != len(wantInputs) {
		return fmt.Errorf("MiniLM model declares %d inputs, want %d", len(inputs), len(wantInputs))
	}
	for i, name := range wantInputs {
		spec := inputs[i]
		if spec.Name != name || spec.DType != ortcgo.DTypeInt64 || spec.Rank() != 2 {
			return fmt.Errorf("MiniLM input %d = %+v, want int64 %q [batch, sequence]", i, spec, name)
		}
	}
	if len(outputs) != 1 {
		return fmt.Errorf("MiniLM model declares %d outputs, want 1", len(outputs))
	}
	out := outputs[0]
	if out.Name != hiddenStateName || out.DType != ortcgo.DTypeFloat32 || out.Rank() != 3 {
		return fmt.Errorf("MiniLM output = %+v, want float32 %q [batch, sequence, hidden]", out, hiddenStateName)
	}
	if got := out.Shape[2]; got != dimensions {
		return fmt.Errorf("MiniLM output dimensions = %d, want %d", got, dimensions)
	}
	return nil
}

func maskedMeanL2(hidden ortcgo.FloatTensor, attention []int64) ([]float32, error) {
	if !slices.Equal(hidden.Shape, []int64{1, int64(len(attention)), dimensions}) {
		return nil, fmt.Errorf("hidden state shape %v does not match [1,%d,%d]", hidden.Shape, len(attention), dimensions)
	}
	if len(hidden.Data) != len(attention)*dimensions {
		return nil, fmt.Errorf("hidden state has %d values, want %d", len(hidden.Data), len(attention)*dimensions)
	}
	pooled := make([]float64, dimensions)
	count := 0
	for token, mask := range attention {
		if mask != 0 && mask != 1 {
			return nil, fmt.Errorf("attention mask at %d is %d, want 0 or 1", token, mask)
		}
		if mask == 0 {
			continue
		}
		count++
		start := token * dimensions
		for dim := range pooled {
			value := float64(hidden.Data[start+dim])
			if math.IsNaN(value) || math.IsInf(value, 0) {
				return nil, fmt.Errorf("hidden state contains a non-finite value")
			}
			pooled[dim] += value
		}
	}
	if count == 0 {
		return nil, fmt.Errorf("attention mask selects no tokens")
	}
	var squared float64
	for dim := range pooled {
		pooled[dim] /= float64(count)
		squared += pooled[dim] * pooled[dim]
	}
	if squared == 0 || math.IsNaN(squared) || math.IsInf(squared, 0) {
		return nil, fmt.Errorf("masked mean has zero or non-finite L2 norm")
	}
	norm := math.Sqrt(squared)
	vector := make([]float32, dimensions)
	for dim := range vector {
		vector[dim] = float32(pooled[dim] / norm)
	}
	var normalizedSquared float64
	for _, value := range vector {
		normalizedSquared += float64(value) * float64(value)
	}
	if got := math.Sqrt(normalizedSquared); math.Abs(got-1) > 1e-6 {
		return nil, fmt.Errorf("normalized vector L2 norm is %.9f, want 1 +/- 1e-6", got)
	}
	return vector, nil
}

func preparationFingerprint(tokenizerSHA256 string, intra, inter int, graph string) string {
	// This byte format is intentionally explicit and stable. The fixture test
	// pins its digest per AdapterVersion so a compatible-looking edit cannot
	// silently reuse a prior embedding generation.
	contents := strings.Join([]string{
		"pooling=" + poolingDescription,
		"normalize=" + normalizeDescription,
		fmt.Sprintf("max_length=%d", wordpiece.MiniLMMaxSequenceLength),
		"special_tokens=" + specialTokensDescription,
		"tokenizer_sha256=" + tokenizerSHA256,
		fmt.Sprintf("intra_op_threads=%d", intra),
		fmt.Sprintf("inter_op_threads=%d", inter),
		"graph_optimization=" + graph,
		"",
	}, "\n")
	sum := sha256.Sum256([]byte(contents))
	return hex.EncodeToString(sum[:])
}
