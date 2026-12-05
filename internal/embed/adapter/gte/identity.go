package gte

import (
	"github.com/ajadi/quipu3/internal/domain"
	"github.com/ajadi/quipu3/internal/embed/ortcgo"
)

// PinnedIntraOpThreads and PinnedInterOpThreads are the only thread counts New
// accepts; the packaged server opens the provider with exactly these.
const (
	PinnedIntraOpThreads = 1
	PinnedInterOpThreads = 1
)

// PinnedIdentity is the embedding generation identity New returns for the
// pinned manifest under the pinned session settings. It loads no model, so a
// store copy can be compared with the installed package's model by identity
// alone. Any other identity was produced by a different model, tokenizer,
// preparation or session and its vectors are not reusable with this package.
func PinnedIdentity() domain.EmbeddingIdentity {
	m := PinnedManifest()
	return domain.EmbeddingIdentity{
		ModelID:        m.Model.ID,
		ModelRevision:  m.Model.Revision,
		Dimensions:     dimensions,
		AdapterVersion: AdapterVersion,
		Preparation:    "sha256:" + preparationFingerprint(m.Model.SHA256, m.Tokenizer.SHA256, PinnedIntraOpThreads, PinnedInterOpThreads, ortcgo.GraphOptimizationLevel),
	}
}
