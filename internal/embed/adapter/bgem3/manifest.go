// Package bgem3 implements the explicitly selected BAAI/bge-m3 ONNX
// embedding contract. It does not register a default or wire retrieval.
package bgem3

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"strings"
)

const (
	pinnedModelID         = "BAAI/bge-m3"
	pinnedModelRevision   = "5617a9f61b028005a4858fdac845db406aefb181"
	pinnedModelSHA256     = "f84251230831afb359ab26d9fd37d5936d4d9bb5d1d5410e66442f630f24435b"
	pinnedDataSHA256      = "1eebfb28493f67bba03ce0ef64bfdc7fc5a3bd9d7493f818bb1d78cd798416b4"
	pinnedTokenizerSHA256 = "6710678b12670bc442b99edc952c4d996ae309a7020c1fa0096dd245c2faf790"
	pinnedModelSize       = 724923
	pinnedDataSize        = 2266820608
	pinnedTokenizerSize   = 17082821

	pinnedModelFile     = "model.onnx"
	pinnedModelDataFile = "model.onnx_data"
)

// Manifest is the identity-bearing subset of the pinned BGE-M3 artifact
// manifest. Artifact acquisition remains outside the adapter; callers supply
// the exact tokenizer bytes and an already opened inference provider.
type Manifest struct {
	Model struct {
		ID       string `json:"id"`
		Revision string `json:"revision"`
		SHA256   string `json:"sha256"`
		Size     int64  `json:"size"`
	} `json:"model"`
	ExternalData struct {
		SHA256 string `json:"sha256"`
		Size   int64  `json:"size"`
	} `json:"external_data"`
	Tokenizer struct {
		SHA256 string `json:"sha256"`
		Size   int64  `json:"size"`
	} `json:"tokenizer"`
}

// ParseManifest parses identity data and rejects missing fields rather than
// allowing a caller to stamp an ambiguous embedding generation.
func ParseManifest(data []byte) (Manifest, error) {
	var manifest Manifest
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&manifest); err != nil {
		return Manifest{}, fmt.Errorf("parse BGE-M3 manifest: %w", err)
	}
	var extra json.RawMessage
	if err := decoder.Decode(&extra); err != io.EOF {
		if err == nil {
			return Manifest{}, fmt.Errorf("parse BGE-M3 manifest: multiple JSON values")
		}
		return Manifest{}, fmt.Errorf("parse BGE-M3 manifest: %w", err)
	}
	if err := manifest.Validate(); err != nil {
		return Manifest{}, err
	}
	return manifest, nil
}

// Validate accepts only the exact artifacts this adapter implements. An
// ABI-compatible replacement is still a different embedding generation and
// requires a separately reviewed adapter revision.
func (m Manifest) Validate() error {
	if m.Model.ID != pinnedModelID {
		return fmt.Errorf("BGE-M3 manifest model.id = %q, want %q", m.Model.ID, pinnedModelID)
	}
	if m.Model.Revision != pinnedModelRevision {
		return fmt.Errorf("BGE-M3 manifest model.revision = %q, want pinned revision", m.Model.Revision)
	}
	for _, artifact := range []struct {
		name, got, want string
		size, wantSize  int64
	}{
		{"model.sha256", m.Model.SHA256, pinnedModelSHA256, m.Model.Size, pinnedModelSize},
		{"external_data.sha256", m.ExternalData.SHA256, pinnedDataSHA256, m.ExternalData.Size, pinnedDataSize},
		{"tokenizer.sha256", m.Tokenizer.SHA256, pinnedTokenizerSHA256, m.Tokenizer.Size, pinnedTokenizerSize},
	} {
		if !isLowerSHA256(artifact.got) {
			return fmt.Errorf("BGE-M3 manifest %s must be a 64-character lower-case SHA-256", artifact.name)
		}
		if artifact.got != artifact.want {
			return fmt.Errorf("BGE-M3 manifest %s does not match the pinned artifact", artifact.name)
		}
		if artifact.size != artifact.wantSize {
			return fmt.Errorf("BGE-M3 manifest %s size = %d, want pinned %d", artifact.name, artifact.size, artifact.wantSize)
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
