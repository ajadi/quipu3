// Package minilm implements the all-MiniLM-L6-v2 adapter contract. MiniLM is
// a non-default test vehicle: its bert-base-uncased vocabulary is not a
// multilingual production choice.
package minilm

import (
	"encoding/json"
	"fmt"
	"strings"
)

// Manifest is the identity-bearing part of the pinned model-artifact
// manifest. The adapter receives parsed manifest data instead of embedding a
// model ID or a revision in code. TASK-073 owns the fetchable full manifest;
// this small type is intentionally limited to the fields TASK-071 consumes.
type Manifest struct {
	Model struct {
		ID       string `json:"id"`
		Revision string `json:"revision"`
	} `json:"model"`
	Tokenizer struct {
		SHA256 string `json:"sha256"`
	} `json:"tokenizer"`
}

// ParseManifest parses the identity data consumed by the adapter. It accepts
// no implicit defaults: a missing identity must fail before any vectors exist.
func ParseManifest(data []byte) (Manifest, error) {
	var manifest Manifest
	if err := json.Unmarshal(data, &manifest); err != nil {
		return Manifest{}, fmt.Errorf("parse MiniLM manifest: %w", err)
	}
	if err := manifest.Validate(); err != nil {
		return Manifest{}, err
	}
	return manifest, nil
}

// Validate rejects incomplete identity information and malformed SHA-256
// strings before an adapter can expose a potentially ambiguous generation.
func (m Manifest) Validate() error {
	if strings.TrimSpace(m.Model.ID) == "" {
		return fmt.Errorf("MiniLM manifest model.id is required")
	}
	if strings.TrimSpace(m.Model.Revision) == "" {
		return fmt.Errorf("MiniLM manifest model.revision is required")
	}
	if len(m.Tokenizer.SHA256) != 64 {
		return fmt.Errorf("MiniLM manifest tokenizer.sha256 must be a 64-character SHA-256")
	}
	for _, r := range m.Tokenizer.SHA256 {
		if !((r >= '0' && r <= '9') || (r >= 'a' && r <= 'f')) {
			return fmt.Errorf("MiniLM manifest tokenizer.sha256 must be lower-case hexadecimal")
		}
	}
	return nil
}
