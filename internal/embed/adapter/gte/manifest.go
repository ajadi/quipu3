// Package gte implements the explicitly selected Alibaba-NLP/gte-multilingual-base
// ONNX embedding contract (TASK-160): the owner-approved dynamic INT8 export of
// the official revision, CLS pooling, L2 normalization and no text prefixes.
// It does not register a default or wire retrieval.
package gte

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"strings"
)

const (
	pinnedModelID       = "Alibaba-NLP/gte-multilingual-base"
	pinnedModelRevision = "6dde5e2ebcac02a5459a3cf310346901fa1dc8ff"
	// The dynamic INT8 ONNX graph exported from the official safetensors of
	// the pinned revision with native Transformers (no remote code) and
	// approved by the owner on 2026-11-29: ONNX IR 8, ai.onnx opset 17 only.
	pinnedModelSHA256     = "b57b3ecba9e481630776bcf00e93ef05c4df4c9967f2e2cced9f1c37d357847b"
	pinnedModelSize       = 306658426
	pinnedModelFile       = "model_int8.onnx"
	pinnedTokenizerSHA256 = "f59925fcb90c92b894cb93e51bb9b4a6105c5c249fe54ce1c704420ac39b81af"
	pinnedTokenizerSize   = 17082756
)

// Manifest is the identity-bearing subset of the pinned GTE artifact
// manifest. Acquisition remains outside the adapter; callers supply exact
// tokenizer bytes and an already opened inference provider.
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

// PinnedManifest is the only manifest this adapter accepts.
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
		return Manifest{}, fmt.Errorf("parse GTE manifest: %w", err)
	}
	var extra json.RawMessage
	if err := decoder.Decode(&extra); err != io.EOF {
		if err == nil {
			return Manifest{}, fmt.Errorf("parse GTE manifest: multiple JSON values")
		}
		return Manifest{}, fmt.Errorf("parse GTE manifest: %w", err)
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
		return fmt.Errorf("GTE manifest model.id = %q, want %q", m.Model.ID, pinnedModelID)
	}
	if m.Model.Revision != pinnedModelRevision {
		return fmt.Errorf("GTE manifest model.revision = %q, want pinned revision", m.Model.Revision)
	}
	for _, artifact := range []struct {
		name, got, want string
		size, wantSize  int64
	}{
		{"model.sha256", m.Model.SHA256, pinnedModelSHA256, m.Model.Size, pinnedModelSize},
		{"tokenizer.sha256", m.Tokenizer.SHA256, pinnedTokenizerSHA256, m.Tokenizer.Size, pinnedTokenizerSize},
	} {
		if !isLowerSHA256(artifact.got) {
			return fmt.Errorf("GTE manifest %s must be a 64-character lower-case SHA-256", artifact.name)
		}
		if artifact.got != artifact.want {
			return fmt.Errorf("GTE manifest %s does not match the pinned artifact", artifact.name)
		}
		if artifact.size != artifact.wantSize {
			return fmt.Errorf("GTE manifest %s size = %d, want pinned %d", artifact.name, artifact.size, artifact.wantSize)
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
