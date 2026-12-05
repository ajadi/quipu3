// Package artifacts loads and verifies the external native and model artifacts
// used by the embedding verification suite. It deliberately owns metadata and
// acquisition only: loading an ONNX Runtime library remains ortcgo's explicit
// caller-controlled operation.
package artifacts

import (
	"bytes"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"path"
	"regexp"
	"slices"
	"strings"
)

//go:embed manifest.json
var manifestJSON []byte

var sha256Hex = regexp.MustCompile(`^[a-f0-9]{64}$`)

// Manifest describes only files which are intentionally excluded from Git.
// URL, size, sha256 and license are required for every artifact so that a
// clean checkout has all information needed to fetch and verify it.
type Manifest struct {
	SchemaVersion int        `json:"schema_version"`
	Artifacts     []Artifact `json:"artifacts"`
}

// Artifact is either one directly installed file or an archive whose selected
// files are installed under .local/.
type Artifact struct {
	Name        string   `json:"name"`
	Platforms   []string `json:"platforms"`
	URL         string   `json:"url"`
	Size        int64    `json:"size"`
	SHA256      string   `json:"sha256"`
	License     string   `json:"license"`
	Destination string   `json:"destination,omitempty"`
	Archive     *Archive `json:"archive,omitempty"`
}

// Archive records the archive encoding and precisely which checked files it
// installs. Unused archive members are never written to the checkout.
type Archive struct {
	Format string         `json:"format"`
	Files  []ArchivedFile `json:"files"`
}

// ArchivedFile is one required member of a pinned archive.
type ArchivedFile struct {
	Path        string `json:"path"`
	Destination string `json:"destination"`
	Size        int64  `json:"size"`
	SHA256      string `json:"sha256"`
}

// Load parses the committed manifest and validates the acquisition contract.
func Load() (Manifest, error) { return Parse(manifestJSON) }

// Parse parses and validates manifest bytes. It is public so tests and future
// tooling can validate a proposed manifest before it is committed.
func Parse(data []byte) (Manifest, error) {
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	var manifest Manifest
	if err := decoder.Decode(&manifest); err != nil {
		return Manifest{}, fmt.Errorf("parse artifact manifest: %w", err)
	}
	var extra any
	if err := decoder.Decode(&extra); !errors.Is(err, io.EOF) {
		return Manifest{}, fmt.Errorf("parse artifact manifest: multiple JSON values")
	}
	if err := manifest.Validate(); err != nil {
		return Manifest{}, err
	}
	return manifest, nil
}

// Validate checks values that protect the fetcher from an accidental or
// malicious metadata edit before any network or filesystem action occurs.
func (m Manifest) Validate() error {
	if m.SchemaVersion != 1 {
		return fmt.Errorf("artifact manifest schema_version = %d, want 1", m.SchemaVersion)
	}
	if len(m.Artifacts) == 0 {
		return fmt.Errorf("artifact manifest has no artifacts")
	}
	names := make(map[string]struct{}, len(m.Artifacts))
	for _, artifact := range m.Artifacts {
		if artifact.Name == "" {
			return fmt.Errorf("artifact has empty name")
		}
		if _, exists := names[artifact.Name]; exists {
			return fmt.Errorf("artifact %q is duplicated", artifact.Name)
		}
		names[artifact.Name] = struct{}{}
		if len(artifact.Platforms) == 0 || slices.Contains(artifact.Platforms, "") {
			return fmt.Errorf("artifact %q has no valid platforms", artifact.Name)
		}
		if err := validateURL(artifact.URL); err != nil {
			return fmt.Errorf("artifact %q: %w", artifact.Name, err)
		}
		if artifact.Size <= 0 || !sha256Hex.MatchString(artifact.SHA256) || artifact.License == "" {
			return fmt.Errorf("artifact %q needs positive size, lower-case sha256 and license", artifact.Name)
		}
		if artifact.Archive == nil {
			if err := validateDestination(artifact.Destination); err != nil {
				return fmt.Errorf("artifact %q: %w", artifact.Name, err)
			}
			continue
		}
		if artifact.Destination != "" {
			return fmt.Errorf("artifact %q cannot have both destination and archive", artifact.Name)
		}
		if artifact.Archive.Format != "zip" && artifact.Archive.Format != "tar.gz" {
			return fmt.Errorf("artifact %q archive format %q is unsupported", artifact.Name, artifact.Archive.Format)
		}
		if len(artifact.Archive.Files) == 0 {
			return fmt.Errorf("artifact %q archive has no required files", artifact.Name)
		}
		members := map[string]struct{}{}
		for _, file := range artifact.Archive.Files {
			if !safeArchivePath(file.Path) || file.Size <= 0 || !sha256Hex.MatchString(file.SHA256) {
				return fmt.Errorf("artifact %q has invalid archive member %q", artifact.Name, file.Path)
			}
			if err := validateDestination(file.Destination); err != nil {
				return fmt.Errorf("artifact %q archive member %q: %w", artifact.Name, file.Path, err)
			}
			if _, exists := members[file.Path]; exists {
				return fmt.Errorf("artifact %q archive member %q is duplicated", artifact.Name, file.Path)
			}
			members[file.Path] = struct{}{}
		}
	}
	return nil
}

func validateURL(raw string) error {
	parsed, err := url.Parse(raw)
	if err != nil || parsed.Scheme != "https" || parsed.Host == "" || parsed.User != nil || parsed.Fragment != "" {
		return fmt.Errorf("URL must be an absolute https URL without userinfo or fragment")
	}
	return nil
}

func validateDestination(destination string) error {
	if !strings.HasPrefix(destination, ".local/") || !safeArchivePath(destination) {
		return fmt.Errorf("destination %q must be a safe path under .local/", destination)
	}
	return nil
}

func safeArchivePath(name string) bool {
	return name != "" && !strings.Contains(name, `\`) && !strings.HasPrefix(name, "/") && path.Clean(name) == name && name != "." && !strings.HasPrefix(name, "../")
}

// ForPlatform returns every artifact needed for platform. A platform has no
// implicit fallback: callers must name a platform present in the manifest.
func (m Manifest) ForPlatform(platform string) ([]Artifact, error) {
	if platform == "" || strings.Contains(platform, `\`) || path.Clean(platform) != platform {
		return nil, fmt.Errorf("invalid platform %q", platform)
	}
	selected := make([]Artifact, 0, len(m.Artifacts))
	for _, artifact := range m.Artifacts {
		if slices.Contains(artifact.Platforms, platform) {
			selected = append(selected, artifact)
		}
	}
	if len(selected) == 0 {
		return nil, fmt.Errorf("no artifacts are pinned for %s", platform)
	}
	return selected, nil
}
