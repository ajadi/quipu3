package store

import (
	"bytes"
	"context"
	"encoding/json"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/ajadi/quipu3/internal/coreconfig"
	"github.com/ajadi/quipu3/internal/domain"
	"github.com/ajadi/quipu3/internal/scopepolicy"
)

const cutoverConfigMaxBytes = 4096

// SourcePath is an explicit operator choice, never inferred from a v1 file.
// Legacy CLI allowed --db overrides even though v1 stored only project_id.
// The coordinator must verify this SourceID/path pair against the actual fence.
type cutoverConfigRequest struct {
	SourceID, SourcePath, ConfigPath string
	Raw                              []byte
}

type cutoverConfigEntry struct {
	SourceID, SourceFingerprint, SourcePath, ConfigPath string
	Before, After                                       coreconfig.Config
	Original, Published                                 []byte
	BeforeDigest, AfterDigest                           string
}

// A prepared configuration plan binds bytes and identity decisions, not file
// ownership, source-use authority or permission to publish. No files are read
// or written here. Publication must verify protected namespaces and exact old
// bytes, journal its intent and recover without overwriting third-party edits.
type cutoverConfigPlan struct {
	MappingDigest, TargetCoreID, TargetPath, Digest string
	Entries                                         []cutoverConfigEntry
}

func buildCutoverConfigPlan(ctx context.Context, inputs []*cutoverInventory, mapping cutoverMappingDecisions, targetPath string, requests []cutoverConfigRequest, admission scopepolicy.Admission) (*cutoverConfigPlan, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if len(requests) < 1 || len(requests) > 16 || !cutoverConfigPath(targetPath) {
		return nil, cutoverConfigInvalid()
	}
	if admission == nil {
		return nil, domain.Fail("policy_rejected", "cutover configuration admission is required")
	}
	// Bound and copy before any callback can mutate the caller's slice/bytes.
	for _, r := range requests {
		if !canonicalCutoverID(r.SourceID) || !cutoverConfigPath(r.SourcePath) || !cutoverConfigPath(r.ConfigPath) || len(r.Raw) < 1 || len(r.Raw) > cutoverConfigMaxBytes {
			return nil, cutoverConfigInvalid()
		}
	}
	requests = slices.Clone(requests)
	for i := range requests {
		requests[i].Raw = bytes.Clone(requests[i].Raw)
	}
	m, err := resolveCutoverMappings(ctx, inputs, mapping, admission)
	if err != nil {
		return nil, err
	}
	p := &cutoverConfigPlan{MappingDigest: m.DecisionDigest, TargetCoreID: m.Decisions.TargetCoreID, TargetPath: targetPath}
	sources := map[string]cutoverPlanInput{}
	for _, source := range m.Plan.Inputs {
		sources[source.SourceID] = source
	}
	paths := map[string]bool{cutoverConfigPathKey(targetPath): true}
	sourcePaths := map[string]string{}
	for _, r := range requests {
		if err = ctx.Err(); err != nil {
			return nil, err
		}
		source, ok := sources[r.SourceID]
		if !ok || paths[cutoverConfigPathKey(r.ConfigPath)] || cutoverConfigPathKey(r.SourcePath) == cutoverConfigPathKey(targetPath) || cutoverConfigPathKey(r.SourcePath) == cutoverConfigPathKey(r.ConfigPath) {
			return nil, cutoverConfigInvalid()
		}
		paths[cutoverConfigPathKey(r.ConfigPath)] = true
		if previous := sourcePaths[r.SourceID]; previous != "" && previous != cutoverConfigPathKey(r.SourcePath) {
			return nil, cutoverConfigInvalid()
		}
		sourcePaths[r.SourceID] = cutoverConfigPathKey(r.SourcePath)
		before, err := decodeCutoverProjectConfig(r.Raw)
		if err != nil {
			return nil, err
		}
		if before.Version == coreconfig.Version && (before.Connection.CoreID != source.CoreID || cutoverConfigPathKey(before.Connection.Database) != cutoverConfigPathKey(r.SourcePath)) {
			return nil, cutoverConfigInvalid()
		}
		kind := "physical"
		if source.Schema >= 7 {
			kind = "canonical"
		}
		targetScope := m.Scopes[cutoverScopeKey{r.SourceID, kind, "project:" + before.ProjectID}]
		project, ok := strings.CutPrefix(targetScope, "project:")
		if !ok || (domain.Scope{Mode: "project", ProjectID: project}).Validate() != nil {
			return nil, cutoverConfigInvalid()
		}
		after := coreconfig.Config{Version: coreconfig.Version, ProjectID: project, Connection: coreconfig.Connection{Mode: "local", CoreID: p.TargetCoreID, Database: targetPath}}
		published, err := json.MarshalIndent(after, "", "  ")
		if err != nil || len(published)+1 > cutoverConfigMaxBytes {
			return nil, cutoverConfigInvalid()
		}
		published = append(published, '\n')
		entry := cutoverConfigEntry{SourceID: r.SourceID, SourceFingerprint: source.Fingerprint, SourcePath: r.SourcePath, ConfigPath: r.ConfigPath, Before: before, After: after, Original: r.Raw, Published: published, BeforeDigest: cutoverDigest(r.Raw), AfterDigest: cutoverDigest(published)}
		payload, err := json.Marshal(struct {
			Kind, MappingDigest, SourceID, SourceFingerprint, SourcePath, ConfigPath, BeforeDigest, AfterDigest string
			Before, After                                                                                       coreconfig.Config
		}{"cutover_configuration", p.MappingDigest, entry.SourceID, entry.SourceFingerprint, entry.SourcePath, entry.ConfigPath, entry.BeforeDigest, entry.AfterDigest, before, after})
		if err != nil || len(payload) > domain.MaxContentBytes {
			return nil, cutoverConfigInvalid()
		}
		if err = admission(ctx, payload); err != nil {
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			return nil, domain.Fail("policy_rejected", "cutover configuration admission rejected")
		}
		if err = ctx.Err(); err != nil {
			return nil, err
		}
		p.Entries = append(p.Entries, entry)
	}
	// Refuse cross-request config/database overlap as well as direct overlap.
	for _, r := range requests {
		if paths[cutoverConfigPathKey(r.SourcePath)] {
			return nil, cutoverConfigInvalid()
		}
	}
	slices.SortFunc(p.Entries, func(a, b cutoverConfigEntry) int { return strings.Compare(a.ConfigPath, b.ConfigPath) })
	p.Digest, err = cutoverPlanHash(p)
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	return p, err
}

func cutoverConfigPath(path string) bool {
	return len(path) > 0 && len(path) <= cutoverConfigMaxBytes && utf8.ValidString(path) && !strings.ContainsRune(path, 0) && filepath.IsAbs(path) && filepath.Clean(path) == path && filepath.Dir(path) != path
}

func cutoverConfigPathKey(path string) string {
	if runtime.GOOS == "windows" {
		return strings.ToLower(path)
	}
	return path
}

func cutoverConfigInvalid() error {
	return domain.Invalid("invalid cutover project configuration or mapping")
}

// The v1 shape is pinned to internal/cli/config.go before b8ef238. Strict
// migration decoding deliberately rejects JSON coercions tolerated by old CLI
// decoding. It cannot silently convert remote configuration into local access.
func decodeCutoverProjectConfig(raw []byte) (coreconfig.Config, error) {
	var c coreconfig.Config
	bad := func() (coreconfig.Config, error) { return coreconfig.Config{}, cutoverConfigInvalid() }
	if len(raw) == 0 || len(raw) > cutoverConfigMaxBytes || !utf8.Valid(raw) || !json.Valid(raw) || !cutoverJSONSurrogatesValid(string(raw)) {
		return bad()
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.UseNumber()
	v, err := cutoverJSON(d, 0)
	obj, ok := v.(map[string]any)
	if err != nil || !ok {
		return bad()
	}
	version, ok := obj["version"].(json.Number)
	if !ok || (version != "1" && version != "2") {
		return bad()
	}
	c.ProjectID, ok = obj["project_id"].(string)
	if !ok || (domain.Scope{Mode: "project", ProjectID: c.ProjectID}).Validate() != nil {
		return bad()
	}
	if version == "1" {
		if len(obj) != 2 {
			return bad()
		}
		c.Version = 1
		return c, nil
	}
	conn, ok := obj["connection"].(map[string]any)
	if len(obj) != 3 || !ok || len(conn) < 3 || len(conn) > 4 {
		return bad()
	}
	for key, value := range conn {
		if !slices.Contains([]string{"mode", "core_id", "database", "endpoint"}, key) {
			return bad()
		}
		if _, ok := value.(string); !ok {
			return bad()
		}
	}
	if coreconfig.Decode(raw, &c) != nil || coreconfig.ValidateConnection(c.Connection) != nil || c.Connection.Mode != "local" || !canonicalCutoverID(c.Connection.CoreID) || !cutoverConfigPath(c.Connection.Database) {
		return bad()
	}
	return c, nil
}
