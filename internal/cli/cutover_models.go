package cli

import (
	"bytes"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"
	"unicode/utf8"

	"github.com/ajadi/quipu3/internal/domain"
	"github.com/ajadi/quipu3/internal/embed"
	"github.com/ajadi/quipu3/internal/embed/adapter/bgem3"
	"github.com/ajadi/quipu3/internal/embed/adapter/e5"
	"github.com/ajadi/quipu3/internal/embed/ortcgo"
	"github.com/ajadi/quipu3/internal/store"
)

// Model artifacts are explicitly selected for this invocation. The replay's
// generation identity is the authority for which model may regenerate vectors.
type cutoverModelsFile struct {
	Format      int                 `json:"format"`
	Generations []cutoverModelEntry `json:"generations"`
}

type cutoverModelEntry struct {
	ID             int64  `json:"id"`
	Adapter        string `json:"adapter"`
	Manifest       string `json:"manifest"`
	Model          string `json:"model"`
	Tokenizer      string `json:"tokenizer"`
	Runtime        string `json:"runtime"`
	RuntimeVersion string `json:"runtime_version"`
}

func invalidCutoverModels() error { return domain.Invalid("invalid cutover model configuration") }

func readCutoverModelFile(path string, limit int64) ([]byte, error) {
	if !filepath.IsAbs(path) || limit <= 0 {
		return nil, invalidCutoverModels()
	}
	before, err := os.Lstat(path)
	if err != nil || !before.Mode().IsRegular() || before.Size() > limit {
		return nil, invalidCutoverModels()
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, invalidCutoverModels()
	}
	defer f.Close()
	after, err := f.Stat()
	if err != nil || !os.SameFile(before, after) || !after.Mode().IsRegular() || after.Size() > limit {
		return nil, invalidCutoverModels()
	}
	raw, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil || int64(len(raw)) > limit || int64(len(raw)) != after.Size() {
		return nil, invalidCutoverModels()
	}
	return raw, nil
}

func decodeCutoverModels(raw []byte) (cutoverModelsFile, error) {
	var config cutoverModelsFile
	if len(raw) == 0 || len(raw) > 64<<10 || !utf8.Valid(raw) || bytes.Contains(raw, []byte(`\u`)) {
		return config, invalidCutoverModels()
	}
	// This file contains only operator-selected paths. Reject duplicate keys,
	// case aliases, unexpected fields, and all missing members before opening a model.
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if scanCutoverModelJSON(json.NewDecoder(bytes.NewReader(raw)), 0) != nil || d.Decode(&config) != nil || d.Decode(new(any)) != io.EOF || config.Format != 1 || len(config.Generations) == 0 || len(config.Generations) > 256 {
		return cutoverModelsFile{}, invalidCutoverModels()
	}
	seen := make(map[int64]bool, len(config.Generations))
	for _, item := range config.Generations {
		if item.ID <= 0 || seen[item.ID] || item.Adapter == "" || item.Manifest == "" || item.Model == "" || item.Tokenizer == "" || item.Runtime == "" || item.RuntimeVersion == "" {
			return cutoverModelsFile{}, invalidCutoverModels()
		}
		seen[item.ID] = true
		for _, path := range []string{item.Manifest, item.Model, item.Tokenizer, item.Runtime} {
			if !filepath.IsAbs(path) || strings.ContainsRune(path, '\ufffd') {
				return cutoverModelsFile{}, invalidCutoverModels()
			}
		}
	}
	return config, nil
}

func scanCutoverModelJSON(d *json.Decoder, depth int) error {
	if depth > 5 {
		return invalidCutoverModels()
	}
	token, err := d.Token()
	if err != nil || token == nil {
		return invalidCutoverModels()
	}
	delim, ok := token.(json.Delim)
	if !ok {
		return nil
	}
	switch delim {
	case '{':
		seen := map[string]bool{}
		for d.More() {
			key, err := d.Token()
			name, ok := key.(string)
			if err != nil || !ok || seen[name] {
				return invalidCutoverModels()
			}
			switch depth {
			case 0:
				if name != "format" && name != "generations" {
					return invalidCutoverModels()
				}
			case 2:
				if name != "id" && name != "adapter" && name != "manifest" && name != "model" && name != "tokenizer" && name != "runtime" && name != "runtime_version" {
					return invalidCutoverModels()
				}
			default:
				return invalidCutoverModels()
			}
			seen[name] = true
			if err := scanCutoverModelJSON(d, depth+1); err != nil {
				return err
			}
		}
	case '[':
		for d.More() {
			if err := scanCutoverModelJSON(d, depth+1); err != nil {
				return err
			}
		}
	default:
		return invalidCutoverModels()
	}
	wantEnd := json.Delim('}')
	if delim == '[' {
		wantEnd = ']'
	}
	end, err := d.Token()
	if err != nil || end != wantEnd {
		return invalidCutoverModels()
	}
	return nil
}

func openCutoverModels(path string, expected []store.CutoverReplayGeneration) (_ map[int64]embed.Adapter, err error) {
	raw, err := readCutoverModelFile(path, 64<<10)
	if err != nil {
		return nil, err
	}
	config, err := decodeCutoverModels(raw)
	if err != nil || len(config.Generations) != len(expected) {
		return nil, invalidCutoverModels()
	}
	want := make(map[int64]domain.EmbeddingIdentity, len(expected))
	for _, generation := range expected {
		want[generation.ID] = generation.Identity
	}
	for _, item := range config.Generations {
		if _, ok := want[item.ID]; !ok {
			return nil, invalidCutoverModels()
		}
	}
	opened := make(map[int64]embed.Adapter, len(expected))
	defer func() {
		if err != nil {
			closeCutoverModels(opened)
		}
	}()
	for _, item := range config.Generations {
		var adapter embed.Adapter
		adapter, err = openCutoverModel(item)
		if err != nil {
			return nil, invalidCutoverModels()
		}
		opened[item.ID] = adapter
		if adapter.Identity() != want[item.ID] {
			return nil, invalidCutoverModels()
		}
	}
	return opened, nil
}

func openCutoverModel(item cutoverModelEntry) (embed.Adapter, error) {
	manifest, err := readCutoverModelFile(item.Manifest, 64<<10)
	if err != nil {
		return nil, err
	}
	tokenizer, err := readCutoverModelFile(item.Tokenizer, 64<<20)
	if err != nil {
		return nil, err
	}
	opts := ortcgo.Options{LibraryPath: item.Runtime, ExpectVersion: item.RuntimeVersion, IntraOpThreads: 1, InterOpThreads: 1}
	switch item.Adapter {
	case e5.Name:
		m, err := e5.ParseManifest(manifest)
		if err != nil {
			return nil, err
		}
		provider, err := e5.OpenProvider(item.Model, opts, m)
		if err != nil {
			return nil, err
		}
		adapter, err := e5.New(e5.Config{Provider: provider, TokenizerJSON: tokenizer, Manifest: m})
		if err != nil {
			_ = provider.Close()
		}
		return adapter, err
	case bgem3.Name:
		m, err := bgem3.ParseManifest(manifest)
		if err != nil {
			return nil, err
		}
		provider, err := bgem3.OpenProvider(item.Model, opts, m)
		if err != nil {
			return nil, err
		}
		adapter, err := bgem3.New(bgem3.Config{Provider: provider, TokenizerJSON: tokenizer, Manifest: m})
		if err != nil {
			_ = provider.Close()
		}
		return adapter, err
	default:
		return nil, invalidCutoverModels()
	}
}

func closeCutoverModels(adapters map[int64]embed.Adapter) {
	for _, adapter := range adapters {
		_ = adapter.Close()
	}
}
