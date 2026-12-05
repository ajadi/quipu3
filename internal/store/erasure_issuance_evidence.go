package store

import (
	"bytes"
	"context"
	"encoding/json"
	"math"
	"slices"

	"github.com/ajadi/quipu3/internal/domain"
	"github.com/ajadi/quipu3/internal/scopepolicy"
)

// historicalEvidenceSnapshot projects closure-bound evidence and assertion
// subjects from a verified retained cut. It does not establish writer enrollment.
func (r *erasureBasisBootstrapReader) historicalEvidenceSnapshot(ctx context.Context, base scopepolicy.Snapshot, authorities []erasureAuthority, maxFacts, maxBytes, maxRelations int64, admit func(context.Context, json.RawMessage) error) (scopepolicy.Snapshot, error) {
	if ctx == nil || r == nil || r.closed || r.tx == nil {
		return scopepolicy.Snapshot{}, errErasureBasisBootstrap
	}
	cost := func(family, key string) (int64, int64, error) {
		var size, relations int64
		err := r.tx.QueryRowContext(ctx, `SELECT byte_count,relation_count FROM cut_facts WHERE family=? AND native_key=?`, family, key).Scan(&size, &relations)
		return size, relations, err
	}
	read := func(family, key string) (erasureBasisSourceFact, error) {
		return r.ReadFact(ctx, family, key)
	}
	return erasureHistoricalEvidenceSnapshot(ctx, r.summary.Header, base, authorities, maxFacts, maxBytes, maxRelations, admit, cost, read)
}

// Both retained readers share one semantic decoder. Costs are scalar metadata
// from the same pinned verified cut; hydration runs only after cumulative admission.
func erasureHistoricalEvidenceSnapshot(ctx context.Context, header erasureBasisCommitHeader, base scopepolicy.Snapshot, authorities []erasureAuthority, maxFacts, maxBytes, maxRelations int64, admit func(context.Context, json.RawMessage) error, cost func(string, string) (int64, int64, error), hydrate func(string, string) (erasureBasisSourceFact, error)) (scopepolicy.Snapshot, error) {
	var zero scopepolicy.Snapshot
	if ctx == nil || admit == nil || cost == nil || hydrate == nil || maxFacts < 1 || maxFacts > int64(math.MaxInt) || maxBytes < 1 || maxRelations < 0 || len(authorities) > domain.ErasureMaxObjects || int64(len(authorities)) > maxFacts || base.CoreID != header.CoreID || base.Epoch != header.SourceEpoch || base.Objects == nil || len(base.Objects) > scopepolicy.MaxEntries {
		return zero, errErasureBasisBootstrap
	}
	if err := ctx.Err(); err != nil {
		return zero, err
	}
	seen := make(map[erasureObjectKey]bool, len(authorities))
	for _, a := range authorities {
		if (a.Kind != "atom" && a.Kind != "evidence" && a.Kind != "assertion") || domain.ValidateID(a.ID) != nil || a.Revision < 1 || !validSHA256(a.BindingHash) || len(a.Scopes) > 16 || seen[a.erasureObjectKey] {
			return zero, errErasureBasisBootstrap
		}
		for _, scope := range a.Scopes {
			if len(scope) > 520 || !scopepolicy.ScopeID(scope) {
				return zero, errErasureBasisBootstrap
			}
		}
		seen[a.erasureObjectKey] = true
		raw, err := json.Marshal(struct {
			Subject erasureObjectKey `json:"subject"`
			Scopes  []string         `json:"scopes,omitempty"`
		}{a.erasureObjectKey, a.Scopes})
		if err != nil || knowledgeHash(raw) != a.BindingHash {
			return zero, errErasureBasisBootstrap
		}
		if a.Kind == "atom" {
			o, ok := base.Objects[a.ID]
			if !ok || o.Revision != a.Revision || len(a.Scopes) != 0 {
				return zero, errErasureBasisBootstrap
			}
			continue
		}
		if len(a.Scopes) == 0 || !slices.IsSorted(a.Scopes) || a.Kind == "evidence" && a.Revision != 1 || a.Kind == "assertion" && a.Revision > 1024 {
			return zero, errErasureBasisBootstrap
		}
		for j, scope := range a.Scopes {
			if !base.Scopes[scope] || j > 0 && scope == a.Scopes[j-1] {
				return zero, errErasureBasisBootstrap
			}
		}
	}
	var facts, totalBytes, relations int64
	admitCost := func() error {
		payload, err := json.Marshal(struct {
			Facts     int64 `json:"facts"`
			Bytes     int64 `json:"bytes"`
			Relations int64 `json:"relations"`
		}{facts, totalBytes, relations})
		if err != nil {
			return err
		}
		return admit(ctx, payload)
	}
	// Discover assertion roots in stages. Each stage admits the cumulative scalar
	// cost before hydrating any new fact, including its retained relations.
	loaded := make(map[string]erasureBasisSourceFact)
	read := func(family string, revision int64, parts ...any) (erasureBasisSourceFact, error) {
		var empty erasureBasisSourceFact
		key, err := encodeErasureBasisNativeKey(ctx, family, parts)
		if err != nil {
			return empty, err
		}
		identity := family + "\x00" + key
		if f, ok := loaded[identity]; ok {
			if f.Family != family || f.NativeKey != key || f.NativeRevision != revision {
				return empty, errErasureBasisBootstrap
			}
			return f, nil
		}
		size, rels, err := cost(family, key)
		if err != nil {
			return empty, err
		}
		if size < 1 || size > maxBytes-totalBytes || rels < 0 || rels > maxRelations-relations || facts >= maxFacts {
			return empty, errErasureBasisBootstrap
		}
		facts++
		totalBytes += size
		relations += rels
		if err = admitCost(); err != nil {
			return empty, err
		}
		f, err := hydrate(family, key)
		if err != nil {
			return empty, err
		}
		if f.Family != family || f.NativeKey != key || f.NativeRevision != revision {
			return empty, errErasureBasisBootstrap
		}
		loaded[identity] = f
		return f, nil
	}
	result := base
	result.Objects = make(map[string]scopepolicy.Object, len(base.Objects))
	for id, object := range base.Objects {
		result.Objects[id] = object
	}
	for _, a := range authorities {
		if a.Kind == "atom" {
			continue
		}
		evidenceID := a.ID
		if a.Kind == "assertion" {
			head, err := read("assertions", a.Revision, a.ID)
			if err != nil {
				return zero, err
			}
			var h struct {
				ID        string `json:"assertion_id"`
				Namespace string `json:"source_namespace"`
				Head      int64  `json:"current_version"`
			}
			if err = decodeErasureBasisHistoricalMetadata(head.Metadata, &h); err != nil {
				return zero, err
			}
			if h.ID != a.ID || h.Head != a.Revision || !ValidIntakeNamespace(h.Namespace) {
				return zero, errErasureBasisBootstrap
			}
			version, err := read("assertion_versions", a.Revision, a.ID, a.Revision)
			if err != nil {
				return zero, err
			}
			expectedVersion, err := erasureBasisRelation(ctx, "version", "assertion_versions", a.Revision, a.ID, a.Revision)
			if err != nil || !slices.Contains(head.Relations, expectedVersion) {
				return zero, errErasureBasisBootstrap
			}
			var m erasureBasisAssertionMetadata
			if err = decodeErasureBasisHistoricalMetadata(version.Metadata, &m); err != nil {
				return zero, err
			}
			if m.ID != a.ID || m.Version != a.Revision || domain.ValidateID(m.EvidenceID) != nil {
				return zero, errErasureBasisBootstrap
			}
			evidenceID = m.EvidenceID
			expectedRoot, err := erasureBasisRelation(ctx, "supporting_root", "evidence_records", 1, evidenceID)
			if err != nil || !slices.Contains(version.Relations, expectedRoot) {
				return zero, errErasureBasisBootstrap
			}
		}
		f, err := read("evidence_records", 1, evidenceID)
		if err != nil {
			return zero, err
		}
		var m erasureBasisEvidenceMetadata
		if err = decodeErasureBasisHistoricalMetadata(f.Metadata, &m); err != nil {
			return zero, err
		}
		if m.Version != 1 || m.ID != evidenceID {
			return zero, errErasureBasisBootstrap
		}
		// The evaluator uses provenance revision one even for a later assertion
		// revision; its native revision is authenticated above, not by this object.
		o, err := provenanceObject(a.ID, m.Memberships)
		if err != nil {
			return zero, err
		}
		scopes := make([]string, len(o.Memberships))
		for j, membership := range o.Memberships {
			scopes[j] = membership.Scope
		}
		slices.Sort(scopes)
		if !slices.Equal(scopes, a.Scopes) {
			return zero, errErasureBasisBootstrap
		}
		if previous, ok := result.Objects[a.ID]; ok {
			x, _ := json.Marshal(previous)
			y, _ := json.Marshal(o)
			if !bytes.Equal(x, y) {
				return zero, errErasureBasisBootstrap
			}
		} else {
			if len(result.Objects) >= scopepolicy.MaxEntries {
				return zero, errErasureBasisBootstrap
			}
			result.Objects[a.ID] = o
		}
	}
	if facts == 0 {
		if err := admitCost(); err != nil {
			return zero, err
		}
	}
	if err := ctx.Err(); err != nil {
		return zero, err
	}
	return result, nil
}
