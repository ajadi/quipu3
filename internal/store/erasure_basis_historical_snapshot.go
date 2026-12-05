package store

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"io"
	"math"
	"slices"
	"strconv"
	"strings"

	"github.com/ajadi/quipu3/internal/scopepolicy"
)

// This is a semantic projection of a privately verified retained cut. It is not
// original issuance authority, writer enrollment, or a seal activation path.
// Historical audit families remain verified by openReader; Snapshot consumes
// exactly current-at-cut identity, epoch, configuration, registry and objects.
func (r *erasureBasisBootstrapReader) historicalSnapshot(ctx context.Context, maxFacts, maxBytes, maxRelations int64, admit func(context.Context, json.RawMessage) error) (scopepolicy.Snapshot, int64, error) {
	var zero scopepolicy.Snapshot
	if ctx == nil || r == nil || r.closed || r.tx == nil || admit == nil || maxFacts < 1 || maxFacts > int64(math.MaxInt) || maxBytes < 1 || maxRelations < 0 {
		return zero, 0, errErasureBasisBootstrap
	}
	const selected = `family IN ('core_metadata','policy_state','authorization_config','scope_registry','atoms','object_guards','atom_memberships')`
	var facts, totalBytes, relations int64
	// Scalars only: admission and aggregate bounds precede typed hydration.
	if err := r.tx.QueryRowContext(ctx, `SELECT count(*),coalesce(sum(byte_count),0),coalesce(sum(relation_count),0) FROM cut_facts WHERE `+selected).Scan(&facts, &totalBytes, &relations); err != nil {
		return zero, 0, err
	}
	walk := func(family string, consume func(erasureBasisSourceFact, []any) error) error {
		var ordinal int64
		for {
			var next int64
			e := r.tx.QueryRowContext(ctx, `SELECT ordinal FROM cut_facts WHERE family=? AND ordinal>? ORDER BY ordinal LIMIT 1`, family, ordinal).Scan(&next)
			if e == sql.ErrNoRows {
				return nil
			}
			if e != nil {
				return e
			}
			f, e := r.readOrdinal(ctx, next)
			if e != nil {
				return e
			}
			parts, e := decodeErasureBasisNativeKey(ctx, family, f.NativeKey)
			if e != nil {
				return e
			}
			if e = consume(f, parts); e != nil {
				return e
			}
			ordinal = next
		}
	}
	return erasureBasisHistoricalSnapshot(ctx, r.summary.Header, facts, totalBytes, relations, maxFacts, maxBytes, maxRelations, admit, walk)
}

func erasureBasisHistoricalSnapshot(ctx context.Context, header erasureBasisCommitHeader, facts, totalBytes, relations, maxFacts, maxBytes, maxRelations int64, admit func(context.Context, json.RawMessage) error, walk func(string, func(erasureBasisSourceFact, []any) error) error) (scopepolicy.Snapshot, int64, error) {
	var zero scopepolicy.Snapshot
	if facts > maxFacts || totalBytes > maxBytes || relations > maxRelations || facts < 3 || totalBytes < 1 || relations < 0 {
		return zero, 0, errErasureBasisBootstrap
	}
	payload, err := json.Marshal(struct {
		Facts     int64 `json:"facts"`
		Bytes     int64 `json:"bytes"`
		Relations int64 `json:"relations"`
	}{facts, totalBytes, relations})
	if err != nil {
		return zero, 0, err
	}
	if err = admit(ctx, payload); err != nil {
		return zero, 0, err
	}
	s := scopepolicy.Snapshot{Scopes: map[string]bool{}, Objects: map[string]scopepolicy.Object{}}
	var policyRevision int64
	single := func(family string, consume func(erasureBasisSourceFact) error) error {
		count := 0
		e := walk(family, func(f erasureBasisSourceFact, p []any) error {
			count++
			if count != 1 || p[0] != int64(1) {
				return errErasureBasisBootstrap
			}
			return consume(f)
		})
		if e != nil {
			return e
		}
		if count != 1 {
			return errErasureBasisBootstrap
		}
		return nil
	}
	if err = single("core_metadata", func(f erasureBasisSourceFact) error {
		var m erasureBasisIdentityMetadata
		if e := decodeErasureBasisHistoricalMetadata(f.Metadata, &m); e != nil {
			return e
		}
		if m.Version != 1 || m.Singleton != 1 || m.Core != header.CoreID || m.Migration != 0 || m.Checksum != "" || f.NativeRevision != 0 {
			return errErasureBasisBootstrap
		}
		s.CoreID = m.Core
		return nil
	}); err != nil {
		return zero, 0, err
	}
	if err = single("policy_state", func(f erasureBasisSourceFact) error {
		var m erasureBasisAuthorityMetadata
		if e := decodeErasureBasisHistoricalMetadata(f.Metadata, &m); e != nil {
			return e
		}
		want := erasureBasisAuthorityMetadata{Version: 1, Singleton: 1, Epoch: m.Epoch}
		b, _ := json.Marshal(want)
		if !bytes.Equal(b, f.Metadata) || m.Epoch < 1 || m.Epoch != header.SourceEpoch || f.NativeRevision != 0 {
			return errErasureBasisBootstrap
		}
		s.Epoch = m.Epoch
		return nil
	}); err != nil {
		return zero, 0, err
	}
	if err = walk("scope_registry", func(f erasureBasisSourceFact, p []any) error {
		var m erasureBasisAuthorityMetadata
		if e := decodeErasureBasisHistoricalMetadata(f.Metadata, &m); e != nil {
			return e
		}
		want := erasureBasisAuthorityMetadata{Version: 1, Scope: m.Scope, ScopeFamily: m.ScopeFamily, LocalID: m.LocalID}
		b, _ := json.Marshal(want)
		if !bytes.Equal(b, f.Metadata) || m.Scope != p[0].(string) || m.Scope != m.ScopeFamily+":"+m.LocalID || !scopepolicy.ScopeID(m.Scope) || f.NativeRevision != 0 {
			return errErasureBasisBootstrap
		}
		s.Scopes[m.Scope] = true
		return nil
	}); err != nil {
		return zero, 0, err
	}
	if err = single("authorization_config", func(f erasureBasisSourceFact) error {
		var m erasureBasisAuthorityMetadata
		if e := decodeErasureBasisHistoricalMetadata(f.Metadata, &m); e != nil {
			return e
		}
		want := erasureBasisAuthorityMetadata{Version: 1, Singleton: 1, Revision: m.Revision, Actor: m.Actor, ChangedAt: m.ChangedAt, Policy: m.Policy}
		b, _ := json.Marshal(want)
		if !bytes.Equal(b, f.Metadata) || m.Policy == nil || m.Revision < 1 || m.Revision != f.NativeRevision {
			return errErasureBasisBootstrap
		}
		p := m.Policy
		s.Policy = scopepolicy.Configuration{Version: p.Version, Bindings: p.Bindings, Grants: p.Grants, Denies: p.Denies}
		if p.Promotions != nil {
			s.Policy.Promotions = make([]scopepolicy.Promotion, 0, len(p.Promotions))
		}
		for _, v := range p.Promotions {
			if !v.ReasonEvidenceValid {
				return errErasureBasisBootstrap
			}
			// Resolve observes only Text(Evidence), never the original reason bytes.
			// This private witness preserves that validated predicate, not original text.
			s.Policy.Promotions = append(s.Policy.Promotions, scopepolicy.Promotion{Grant: v.Grant, ObjectID: v.ObjectID, Actor: v.Actor, Evidence: "retained validated evidence", SourceFingerprint: v.SourceFingerprint, EligibleSources: v.EligibleSources, Destinations: v.Destinations, SourceGrants: v.SourceGrants, ReleaseSurface: v.ReleaseSurface})
		}
		policyRevision = m.Revision
		return s.Policy.Validate(s.Scopes)
	}); err != nil {
		return zero, 0, err
	}
	if err = walk("atoms", func(f erasureBasisSourceFact, p []any) error {
		var m erasureBasisAtomMetadata
		if e := decodeErasureBasisHistoricalMetadata(f.Metadata, &m); e != nil {
			return e
		}
		if m.ID != p[0].(string) || m.Revision < 1 || m.Revision != f.NativeRevision {
			return errErasureBasisBootstrap
		}
		if m.Authorization != scopepolicy.Version {
			return nil
		}
		if len(s.Objects) >= scopepolicy.MaxEntries {
			return errErasureBasisBootstrap
		}
		s.Objects[m.ID] = scopepolicy.Object{ID: m.ID, Revision: m.Revision}
		return nil
	}); err != nil {
		return zero, 0, err
	}
	guards := make(map[string]bool, len(s.Objects))
	if err = walk("object_guards", func(f erasureBasisSourceFact, p []any) error {
		var m struct {
			Atom       string `json:"atom_id"`
			Revision   int64  `json:"revision"`
			Relation   string `json:"relation_type,omitempty"`
			Evidence   string `json:"evidence_state"`
			NativeHash string `json:"native_guard_sha256"`
		}
		if e := decodeErasureBasisHistoricalMetadata(f.Metadata, &m); e != nil {
			return e
		}
		o, ok := s.Objects[m.Atom]
		if !ok || m.Atom != p[0].(string) || m.Revision < 1 || f.NativeRevision != m.Revision || len(m.NativeHash) != 64 || guards[m.Atom] {
			return errErasureBasisBootstrap
		}
		g := scopepolicy.Guard{RelationType: m.Relation, EvidenceState: m.Evidence}
		endpoints := map[int]string{}
		atomRelation := false
		for _, rel := range f.Relations {
			key, e := decodeErasureBasisNativeKey(ctx, rel.TargetFamily, rel.TargetNativeKey)
			if e != nil {
				return e
			}
			switch {
			case rel.Predicate == "atom":
				if atomRelation || rel.TargetFamily != "atoms" || key[0] != m.Atom || rel.TargetRevision != o.Revision {
					return errErasureBasisBootstrap
				}
				atomRelation = true
			case strings.HasPrefix(rel.Predicate, "endpoint:"):
				text := strings.TrimPrefix(rel.Predicate, "endpoint:")
				n, e := strconv.Atoi(text)
				if e != nil || n < 0 || strconv.Itoa(n) != text || n >= scopepolicy.MaxEntries || rel.TargetFamily != "atoms" {
					return errErasureBasisBootstrap
				}
				target, ok := s.Objects[key[0].(string)]
				if !ok || target.Revision != rel.TargetRevision {
					return errErasureBasisBootstrap
				}
				if _, ok = endpoints[n]; ok {
					return errErasureBasisBootstrap
				}
				endpoints[n] = target.ID
			case strings.HasPrefix(rel.Predicate, "source:"):
				if rel.TargetFamily != "atoms" {
					return errErasureBasisBootstrap
				}
				target, ok := s.Objects[key[0].(string)]
				if !ok || rel.TargetRevision < 1 || rel.TargetRevision > target.Revision {
					return errErasureBasisBootstrap
				}
				g.Sources = append(g.Sources, scopepolicy.Source{ID: target.ID, Revision: rel.TargetRevision, Role: strings.TrimPrefix(rel.Predicate, "source:")})
			case rel.Predicate == "restriction":
				if rel.TargetFamily != "scope_registry" || rel.TargetRevision != 0 || !s.Scopes[key[0].(string)] {
					return errErasureBasisBootstrap
				}
				g.Restrictions = append(g.Restrictions, key[0].(string))
			default:
				return errErasureBasisBootstrap
			}
		}
		if !atomRelation {
			return errErasureBasisBootstrap
		}
		for i := 0; i < len(endpoints); i++ {
			v, ok := endpoints[i]
			if !ok {
				return errErasureBasisBootstrap
			}
			g.Endpoints = append(g.Endpoints, v)
		}
		slices.Sort(g.Restrictions)
		slices.SortFunc(g.Sources, func(a, b scopepolicy.Source) int { return strings.Compare(a.ID, b.ID) })
		if e := g.Validate(s.Scopes); e != nil {
			return e
		}
		o.Guard = g
		s.Objects[o.ID] = o
		guards[o.ID] = true
		return nil
	}); err != nil {
		return zero, 0, err
	}
	if len(guards) != len(s.Objects) {
		return zero, 0, errErasureBasisBootstrap
	}
	memberships := 0
	if err = walk("atom_memberships", func(f erasureBasisSourceFact, p []any) error {
		var m erasureBasisAtomMembershipMetadata
		if e := decodeErasureBasisHistoricalMetadata(f.Metadata, &m); e != nil {
			return e
		}
		if m.Atom != p[0].(string) || m.Scope != p[1].(string) || m.Revision < 1 || m.Revision != f.NativeRevision || (m.Active != 0 && m.Active != 1) || !s.Scopes[m.Scope] {
			return errErasureBasisBootstrap
		}
		o, ok := s.Objects[m.Atom]
		if !ok || m.Active == 0 {
			return nil
		}
		memberships++
		if memberships > scopepolicy.MaxEntries {
			return errErasureBasisBootstrap
		}
		o.Memberships = append(o.Memberships, scopepolicy.Membership{Scope: m.Scope, Revision: m.Revision})
		s.Objects[o.ID] = o
		return nil
	}); err != nil {
		return zero, 0, err
	}
	for id, o := range s.Objects {
		slices.SortFunc(o.Memberships, func(a, b scopepolicy.Membership) int { return strings.Compare(a.Scope, b.Scope) })
		s.Objects[id] = o
	}
	if err := ctx.Err(); err != nil {
		return zero, 0, err
	}
	return s, policyRevision, nil
}

func decodeErasureBasisHistoricalMetadata(raw []byte, target any) error {
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if err := d.Decode(target); err != nil {
		return err
	}
	var extra any
	if err := d.Decode(&extra); err != io.EOF {
		return errErasureBasisBootstrap
	}
	canonical, err := json.Marshal(target)
	if err != nil {
		return err
	}
	if !bytes.Equal(raw, canonical) {
		return errErasureBasisBootstrap
	}
	return nil
}
