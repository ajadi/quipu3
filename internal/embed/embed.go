// Package embed defines the boundary between model-specific embedding adapters
// and an inference provider. The boundary contains only Go-owned values: a
// provider can use ONNX Runtime today or a local sidecar in a later task
// without exposing native state to its callers.
package embed

import (
	"context"
	"errors"
	"fmt"

	"github.com/ajadi/quipu3/internal/domain"
	"github.com/ajadi/quipu3/internal/embed/ortcgo"
)

// EmbeddingProvider owns raw model inference and its lifetime. Its tensors are
// plain Go copies, so implementing this interface never exposes native memory.
// The provider reports the loaded model contract and reproducibility settings;
// an adapter validates both before it issues an inference request.
type EmbeddingProvider interface {
	Inputs() []ortcgo.TensorSpec
	Outputs() []ortcgo.TensorSpec
	Threads() (intra, inter int)
	GraphOptimization() string
	RunInt64(context.Context, map[string]ortcgo.Int64Tensor) (map[string]ortcgo.FloatTensor, error)
	Close() error
}

// Adapter is a model-specific embedding contract. Preparation remains visible
// because models can require different document and query prefixes. It is not
// connected to retrieval here: TASK-033 owns that integration.
type Adapter interface {
	PrepareDocument(string) string
	PrepareQuery(string) string
	EmbedDocument(context.Context, string) ([]float32, error)
	EmbedQuery(context.Context, string) ([]float32, error)
	Identity() domain.EmbeddingIdentity
	Close() error
}

// Error is a public adapter-boundary error. It deliberately carries a stable
// domain-facing code while preserving the provider error for local diagnostics.
// It never contains text submitted for embedding.
type Error struct {
	Code    string
	Message string
	cause   error
}

func (e *Error) Error() string {
	if e.Message == "" {
		return e.Code
	}
	return fmt.Sprintf("%s: %s", e.Code, e.Message)
}

func (e *Error) Unwrap() error { return e.cause }

// NewError constructs a stable embedding-layer error while preserving the
// provider cause for callers that need to inspect it.
func NewError(code, message string, cause error) *Error {
	return &Error{Code: code, Message: message, cause: cause}
}

// ProviderError maps native-provider failures before they can cross the
// adapter boundary. internal/domain therefore does not depend on cgo or ONNX
// Runtime error kinds.
func ProviderError(err error) error {
	if err == nil {
		return nil
	}
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) || ortcgo.KindOf(err) == ortcgo.KindRunCanceled {
		return NewError("canceled", "embedding inference was canceled", err)
	}
	if ortcgo.KindOf(err) == ortcgo.KindContractMismatch {
		return NewError("invalid_argument", "embedding provider rejected the model contract", err)
	}
	return NewError("not_available", "embedding provider is unavailable", err)
}
