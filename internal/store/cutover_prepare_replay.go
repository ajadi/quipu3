package store

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"reflect"
	"strings"
	"unicode/utf8"

	"github.com/ajadi/quipu3/internal/coreconfig"
	"github.com/ajadi/quipu3/internal/scopepolicy"
)

// DecodeCutoverReplay loads only the bounded canonical JSON produced by
// CutoverReplayBundle.MarshalJSON. It validates inert evidence, never authority
// or permission to read source content, publish configs or mutate a target.
// As with DecodeCutoverPrepare, the caller controls cancellation of its reader.
func DecodeCutoverReplay(r io.Reader) (*CutoverReplayBundle, error) {
	if r == nil {
		return nil, cutoverPrepareInvalid()
	}
	raw, err := io.ReadAll(io.LimitReader(r, cutoverPrepareMaxBytes+1))
	if err != nil || len(raw) > cutoverPrepareMaxBytes {
		return nil, cutoverPrepareInvalid()
	}
	b := &CutoverReplayBundle{encoded: raw}
	if _, _, err := freezeCutoverReplayBundle(context.Background(), b); err != nil {
		return nil, err
	}
	return b, nil
}

// A structural freeze is never authority. Journal composition calls it before
// matching a current grant and admits the returned data only inside that fence.
func freezeCutoverReplayBundle(ctx context.Context, b *CutoverReplayBundle) (CutoverReplayData, []byte, error) {
	bad := func() (CutoverReplayData, []byte, error) { return CutoverReplayData{}, nil, cutoverPrepareInvalid() }
	if ctx.Err() != nil {
		return CutoverReplayData{}, nil, ctx.Err()
	}
	if b == nil || len(b.encoded) == 0 || len(b.encoded) > cutoverPrepareMaxBytes {
		return bad()
	}
	raw := bytes.Clone(b.encoded)
	if !utf8.Valid(raw) || !cutoverJSONSurrogatesValid(string(raw)) {
		return bad()
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	p := cutoverPrepareDecoder{decoder: decoder}
	var d CutoverReplayData
	if p.value(reflect.ValueOf(&d).Elem(), 0) != nil {
		return bad()
	}
	if _, err := decoder.Token(); err != io.EOF {
		return bad()
	}
	canonical, err := json.Marshal(d)
	if err != nil || !bytes.Equal(canonical, raw) {
		return bad()
	}
	if d.Format != 1 || d.Request.Decisions == nil || validateCutoverPrepareRequest(d.Request) != nil || !scopepolicy.Text(d.Actor) || !cutoverHashValid(d.InventoryBindingDigest) || !cutoverHashValid(d.ReplayDigest) {
		return bad()
	}
	request, err := freezeCutoverPrepare(d.Request)
	if err != nil || !reflect.DeepEqual(request, d.Request) {
		return bad()
	}
	actual := d.ReplayDigest
	d.ReplayDigest = ""
	digest, err := cutoverPlanHash(struct {
		Purpose string
		Data    CutoverReplayData
	}{"quipu-cutover-replay-v1", d})
	d.ReplayDigest = actual
	if err != nil || digest != actual || d.Digests.SourcePlan != d.Request.ExpectedSourcePlanDigest {
		return bad()
	}
	digests := reflect.ValueOf(d.Digests)
	for i := 0; i < digests.NumField(); i++ {
		if !cutoverHashValid(digests.Field(i).String()) {
			return bad()
		}
	}
	if len(d.Inputs) != len(d.Request.Sources) || len(d.Configs) != len(d.Request.Configs) {
		return bad()
	}
	sources := map[string]CutoverPrepareInput{}
	for i, s := range d.Inputs {
		if s.SourceID != d.Request.Sources[i].SourceID || s.Path != d.Request.Sources[i].Path || s.Schema < 4 || s.Schema > len(migrations) || s.ExpectedRows < 0 || s.ExpectedRows > cutoverMaxRows || !cutoverHashValid(s.Fingerprint) || s.Schema >= 6 && !canonicalCutoverID(s.CoreID) || s.Schema < 6 && s.CoreID != "" || s.CoreID == d.Request.Target.CoreID || !s.Files[0].Present {
			return bad()
		}
		if s.DuplicateOf != "" {
			previous, ok := sources[s.DuplicateOf]
			if !ok || previous.CoreID != s.CoreID || previous.Fingerprint != s.Fingerprint {
				return bad()
			}
		}
		for _, f := range s.Files {
			if f.Present {
				if f.Bytes < 0 || f.Bytes > cutoverMaxSourceBytes || !cutoverHashValid(f.SHA256) {
					return bad()
				}
			} else if f != (CutoverPrepareFile{}) {
				return bad()
			}
		}
		sources[s.SourceID] = s
	}
	scopes := map[cutoverScopeKey]string{}
	for _, choice := range d.Request.Decisions.Scopes {
		key := cutoverScopeKey{choice.SourceID, choice.Kind, choice.LocalKey}
		if _, exists := scopes[key]; exists {
			return bad()
		}
		scopes[key] = choice.TargetScope
	}
	configPlan := cutoverConfigPlan{MappingDigest: d.Digests.Mapping, TargetCoreID: d.Request.Target.CoreID, TargetPath: d.Request.Target.Path}
	for i, c := range d.Configs {
		r := d.Request.Configs[i]
		s, ok := sources[c.SourceID]
		if !ok || c.SourceID != r.SourceID || c.SourcePath != r.SourcePath || c.ConfigPath != r.ConfigPath || c.Original != r.Original || c.SourceFingerprint != s.Fingerprint || c.BeforeDigest != cutoverDigest([]byte(c.Original)) || c.AfterDigest != cutoverDigest([]byte(c.Published)) || len(c.Published) == 0 || len(c.Published) > cutoverConfigMaxBytes {
			return bad()
		}
		before, err := decodeCutoverProjectConfig([]byte(c.Original))
		if err != nil {
			return bad()
		}
		after, err := decodeCutoverProjectConfig([]byte(c.Published))
		if err != nil || after.Version != coreconfig.Version || after.Connection.CoreID != d.Request.Target.CoreID || after.Connection.Database != d.Request.Target.Path || after.Connection.Mode != "local" {
			return bad()
		}
		if before.Version == coreconfig.Version && (before.Connection.CoreID != s.CoreID || cutoverConfigPathKey(before.Connection.Database) != cutoverConfigPathKey(s.Path)) {
			return bad()
		}
		kind := "physical"
		if s.Schema >= 7 {
			kind = "canonical"
		}
		project, ok := strings.CutPrefix(scopes[cutoverScopeKey{s.SourceID, kind, "project:" + before.ProjectID}], "project:")
		if !ok || after.ProjectID != project {
			return bad()
		}
		published, err := json.MarshalIndent(after, "", "  ")
		if err != nil || string(append(published, '\n')) != c.Published {
			return bad()
		}
		configPlan.Entries = append(configPlan.Entries, cutoverConfigEntry{SourceID: c.SourceID, SourceFingerprint: c.SourceFingerprint, SourcePath: c.SourcePath, ConfigPath: c.ConfigPath, Before: before, After: after, Original: []byte(c.Original), Published: []byte(c.Published), BeforeDigest: c.BeforeDigest, AfterDigest: c.AfterDigest})
	}
	if digest, err := cutoverPlanHash(configPlan); err != nil || digest != d.Digests.Config {
		return bad()
	}
	ids := map[int64]bool{}
	identities := map[string]bool{}
	for _, g := range d.Generations {
		identity, _ := json.Marshal(g.Identity)
		if g.ID < 1 || g.CreatedAt < 0 || g.Identity.Validate() != nil || ids[g.ID] || identities[string(identity)] || (g.Status != "active" && g.Status != "building" && g.Status != "retired") {
			return bad()
		}
		ids[g.ID], identities[string(identity)] = true, true
	}
	if ctx.Err() != nil {
		return CutoverReplayData{}, nil, ctx.Err()
	}
	return d, raw, nil
}

// Admit semantic config JSON separately from its containing UTF-8 string.
// This also rechecks every owner-provided decision/reason and metadata field;
// accepting yesterday's bundle is not a substitute for today's WritePolicy.
func admitCutoverReplayData(ctx context.Context, d CutoverReplayData, admission scopepolicy.Admission) error {
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if admission == nil {
		return cutoverPrepareInvalid()
	}
	admit := cutoverPrepareAdmission(admission)
	if err := admitCutoverPrepareRequest(ctx, d.Request, admit); err != nil {
		return err
	}
	for _, s := range d.Inputs {
		if err := admitCutoverPrepareValue(ctx, s, admit); err != nil {
			return err
		}
	}
	for _, c := range d.Configs {
		if err := admit(ctx, json.RawMessage(c.Original)); err != nil {
			return err
		}
		if err := admit(ctx, json.RawMessage(c.Published)); err != nil {
			return err
		}
		if err := admitCutoverPrepareValue(ctx, c, admit); err != nil {
			return err
		}
	}
	for _, g := range d.Generations {
		if err := admitCutoverPrepareValue(ctx, g, admit); err != nil {
			return err
		}
	}
	return admitCutoverPrepareValue(ctx, struct {
		Format                                      int
		Actor, InventoryBindingDigest, ReplayDigest string
		Digests                                     CutoverReplayDigests
	}{d.Format, d.Actor, d.InventoryBindingDigest, d.ReplayDigest, d.Digests}, admit)
}
