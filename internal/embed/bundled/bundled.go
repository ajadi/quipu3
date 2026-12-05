// Package bundled names the embedding model this program bundles for Solo
// search by meaning (TASK-160) and the bundled model of earlier releases. It
// loads no model: it only names acquisition-manifest entries and embedding
// identities, so the store and the composition agree on one installed
// identity. A store whose vectors have another identity, including the
// earlier E5 one, stays word-only (model_configuration_differs, SOLO-01);
// 0.1.0-beta.1 does not migrate stored vectors.
package bundled

import (
	"github.com/ajadi/quipu3/internal/domain"
	"github.com/ajadi/quipu3/internal/embed/adapter/e5"
	"github.com/ajadi/quipu3/internal/embed/adapter/gte"
)

// Profile is one pinned bundled embedding model.
type Profile struct {
	// Name is the adapter name (gte.Name or e5.Name).
	Name string
	// ModelArtifact and TokenizerArtifact name entries of the committed
	// acquisition manifest (internal/embed/artifacts/manifest.json).
	ModelArtifact, TokenizerArtifact string
	ModelSHA256, TokenizerSHA256     string
	ModelSize, TokenizerSize         int64
	// Purpose describes the model in a snapshot's list of components.
	Purpose string
	// Identity is the embedding generation an opened adapter stamps.
	Identity domain.EmbeddingIdentity
}

// GTE is Alibaba-NLP/gte-multilingual-base as its pinned dynamic INT8 ONNX
// export, the bundled model since 0.1.0-beta.1 (owner decision 2026-11-29).
func GTE() Profile {
	m := gte.PinnedManifest()
	return Profile{
		Name: gte.Name, ModelArtifact: "gte-multilingual-base-onnx-int8", TokenizerArtifact: "gte-multilingual-base-tokenizer-json",
		ModelSHA256: m.Model.SHA256, ModelSize: m.Model.Size, TokenizerSHA256: m.Tokenizer.SHA256, TokenizerSize: m.Tokenizer.Size,
		Purpose: "embedding model (pinned GTE multilingual base INT8)", Identity: gte.PinnedIdentity(),
	}
}

// E5 is intfloat/multilingual-e5-small, the bundled model of 0.0.1.15 through
// the 0.0.1.20 E5 test candidate.
func E5() Profile {
	m := e5.PinnedManifest()
	return Profile{
		Name: e5.Name, ModelArtifact: "multilingual-e5-small-onnx-o4", TokenizerArtifact: "multilingual-e5-small-tokenizer-json",
		ModelSHA256: m.Model.SHA256, ModelSize: m.Model.Size, TokenizerSHA256: m.Tokenizer.SHA256, TokenizerSize: m.Tokenizer.Size,
		Purpose: "embedding model (pinned E5)", Identity: e5.PinnedIdentity(),
	}
}

// Installed is the profile this program opens for search by meaning.
func Installed() Profile { return GTE() }
