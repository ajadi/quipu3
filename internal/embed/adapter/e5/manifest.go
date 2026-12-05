// Package e5 implements the explicitly selected intfloat/multilingual-e5-small
// ONNX embedding contract. It does not register a default or wire retrieval.
package e5

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"strings"
)

const (
	pinnedModelID         = "intfloat/multilingual-e5-small"
	pinnedModelRevision   = "ccc66d3bcd826f577e26b9a4072cc5fe3a7ad6a3"
	pinnedModelSHA256     = "4654c156f3e4171abc9c716cdb771bf9116455d15ac1aab364aeeede0e3205b0"
	pinnedTokenizerSHA256 = "0b44a9d7b51c3c62626640cda0e2c2f70fdacdc25bbbd68038369d14ebdf4c39"
	pinnedModelSize       = 235052531
	pinnedTokenizerSize   = 17082730
	pinnedModelFile       = "model_O4.onnx"
)

// MaxMeaningDistance is the largest cosine distance (vec_distance_cosine)
// between a query and a document embedded by this pinned model at which the
// document still counts as a meaning match in search; 0 means no cutoff. It
// is bound to this model and adapter version and is meaningless for any other.
// TestMultilingualE5MeaningCutoff selects it from a published grid on the dev
// split of the frozen judged corpus and fails if it changes.
const MaxMeaningDistance = 0.0

// Manifest is the identity-bearing subset of the pinned multilingual E5
// artifact manifest. Acquisition remains outside the adapter; callers supply
// exact tokenizer bytes and an already opened inference provider.
type Manifest struct {
	Model struct {
		ID       string `json:"id"`
		Revision string `json:"revision"`
		SHA256   string `json:"sha256"`
		Size     int64  `json:"size"`
	} `json:"model"`
	Tokenizer struct {
		SHA256 string `json:"sha256"`
		Size   int64  `json:"size"`
	} `json:"tokenizer"`
}

// PinnedManifest is the only manifest this adapter accepts. A caller that
// opens the pinned files by explicit path needs no separate manifest file.
func PinnedManifest() Manifest {
	var m Manifest
	m.Model.ID, m.Model.Revision = pinnedModelID, pinnedModelRevision
	m.Model.SHA256, m.Model.Size = pinnedModelSHA256, pinnedModelSize
	m.Tokenizer.SHA256, m.Tokenizer.Size = pinnedTokenizerSHA256, pinnedTokenizerSize
	return m
}

// ParseManifest parses identity data and rejects missing fields rather than
// allowing a caller to stamp an ambiguous embedding generation.
func ParseManifest(data []byte) (Manifest, error) {
	var manifest Manifest
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&manifest); err != nil {
		return Manifest{}, fmt.Errorf("parse multilingual E5 manifest: %w", err)
	}
	var extra json.RawMessage
	if err := decoder.Decode(&extra); err != io.EOF {
		if err == nil {
			return Manifest{}, fmt.Errorf("parse multilingual E5 manifest: multiple JSON values")
		}
		return Manifest{}, fmt.Errorf("parse multilingual E5 manifest: %w", err)
	}
	if err := manifest.Validate(); err != nil {
		return Manifest{}, err
	}
	return manifest, nil
}

// Validate accepts only the exact artifacts this adapter implements. An
// ABI-compatible replacement is still a distinct embedding generation and
// requires a separately reviewed adapter revision.
func (m Manifest) Validate() error {
	if m.Model.ID != pinnedModelID {
		return fmt.Errorf("multilingual E5 manifest model.id = %q, want %q", m.Model.ID, pinnedModelID)
	}
	if m.Model.Revision != pinnedModelRevision {
		return fmt.Errorf("multilingual E5 manifest model.revision = %q, want pinned revision", m.Model.Revision)
	}
	for _, artifact := range []struct {
		name, got, want string
		size, wantSize  int64
	}{
		{"model.sha256", m.Model.SHA256, pinnedModelSHA256, m.Model.Size, pinnedModelSize},
		{"tokenizer.sha256", m.Tokenizer.SHA256, pinnedTokenizerSHA256, m.Tokenizer.Size, pinnedTokenizerSize},
	} {
		if !isLowerSHA256(artifact.got) {
			return fmt.Errorf("multilingual E5 manifest %s must be a 64-character lower-case SHA-256", artifact.name)
		}
		if artifact.got != artifact.want {
			return fmt.Errorf("multilingual E5 manifest %s does not match the pinned artifact", artifact.name)
		}
		if artifact.size != artifact.wantSize {
			return fmt.Errorf("multilingual E5 manifest %s size = %d, want pinned %d", artifact.name, artifact.size, artifact.wantSize)
		}
	}
	return nil
}

func isLowerSHA256(value string) bool {
	if len(value) != 64 || strings.TrimSpace(value) != value {
		return false
	}
	for _, r := range value {
		if !((r >= '0' && r <= '9') || (r >= 'a' && r <= 'f')) {
			return false
		}
	}
	return true
}
