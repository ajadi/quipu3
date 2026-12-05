package store

import (
	"bytes"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"math"
	"slices"
)

var errErasureBasisDependencyUncovered = errors.New("native erasure read selector has not been registered")

// A selector is an inverse native query, not a source-fact provider. Its result
// is validated against the closed PK registry and subsequently captured from
// the publication's real transaction. Selectors must cover BOTH old and final
// predicate membership, including absent-to-present and present-to-absent reads.
// Catalog relation traversal alone is never a complete selector certificate.
type erasureBasisDependencySelector func(*erasureBasisPublication, erasureBasisPublicationIdentity, func(erasureBasisPublicationIdentity) error) error

type erasureBasisDependencyRule struct {
	// Complete requires reviewed coverage of every supported direct native read.
	// Conditional selectors must refuse unsupported changes before admission;
	// pending entries and missing reached families fail closed.
	complete  bool
	selectors []erasureBasisDependencySelector
}

type erasureBasisDependencyRegistry map[string]erasureBasisDependencyRule

// affectedDependencyIdentities is a bounded fixed point over the final native
// state and latest reverse catalog relations at the PREVIOUS cut. It never inventories
// a family. One identity is hydrated per catalog cursor query; frontier memory
// is bounded by the configured transaction descriptor budget. The caller must
// not seal until this completes; any failure poisons borrowed publication.
// This is a writer-side operation, NOT a claim about the verifier's independent
// aggregate64-row/64KiB per-step acceptance budget.
func (p *erasureBasisPublication) affectedDependencyIdentities(registry erasureBasisDependencyRegistry) (result []erasureBasisPublicationIdentity, err error) {
	defer func() {
		if err != nil && p != nil && p.failure == nil {
			p.failure = err
		}
	}()
	if p == nil || p.exec == nil || p.observer == nil || p.sequence < 2 || p.ctx == nil {
		return nil, errErasureBasisPublication
	}
	if p.failure != nil {
		return nil, p.failure
	}
	scope := p.dependencyScope()
	defer scope.close()
	// Reserve identities' observation copy/map/result and the initial frontier
	// capacities before allocation. Further discoveries retain their own charge.
	if err := scope.reserveObservedFrontier(); err != nil {
		return nil, err
	}
	dirty, err := p.identities()
	if err != nil {
		return nil, err
	}
	queue := make([]erasureBasisPublicationIdentity, 0, len(dirty))
	seen := make(map[string]int, len(dirty))
	forced := make(map[string]bool, len(dirty))
	keyBytes := 0
	priorMetadataBytes := int64(p.observer.maxBytes)
	add := func(id erasureBasisPublicationIdentity) error {
		if err := p.ctx.Err(); err != nil {
			return err
		}
		if _, err := decodeErasureBasisNativeKey(p.ctx, id.family, id.key); err != nil {
			return err
		}
		if _, ok := erasureBasisCaptureAdapter(id.family); !ok {
			return errErasureBasisCaptureUnsupported
		}
		key := id.family + "\x00" + id.key
		if _, ok := seen[key]; ok {
			// Only direct native observation can prove INSERT provenance. Selectors
			// cannot manufacture it; the first native operation remains authoritative.
			return nil
		}
		if len(queue) >= p.observer.maxRows || len(key) > p.observer.maxBytes-keyBytes {
			return errErasureBasisMutationBudget
		}
		// Keep queue, map entries and the eventual result live while nested
		// selectors collect their own frontiers and invoke this callback.
		if err := scope.charge(int64(256 + len(key))); err != nil {
			return err
		}
		seen[key] = len(queue)
		if !forced[key] {
			id.inserted = false
		}
		queue = append(queue, id)
		keyBytes += len(key)
		return nil
	}
	for _, id := range dirty {
		forced[id.family+"\x00"+id.key] = true
		if err := add(id); err != nil {
			return nil, err
		}
	}
	for at := 0; at < len(queue); at++ {
		id := queue[at]
		rule, ok := registry[id.family]
		if !ok || !rule.complete {
			return nil, errErasureBasisDependencyUncovered
		}
		_, fact, include, err := p.capture(id, 1)
		if err != nil {
			return nil, err
		}
		changed := forced[id.family+"\x00"+id.key]
		if include {
			// Tombstone comparison is handled by native absence and predecessor capture.
			exists, err := p.nativeExists(id)
			if err != nil {
				return nil, err
			}
			if exists {
				different, _, err := p.dependencyFactChanged(fact, &priorMetadataBytes)
				if err != nil {
					return nil, err
				}
				changed = changed || different
			} else {
				changed = true
			}
		}
		// A reader can validate a field without serializing it in its own fact.
		// Its inverse readers still need evaluation when this intermediate fact is
		// unchanged. Follow directed native-read inverses for every reached key;
		// do NOT traverse its reverse catalog dependents unless changed.
		for _, selector := range rule.selectors {
			if selector == nil {
				return nil, errErasureBasisDependencyUncovered
			}
			if err := selector(p, id, add); err != nil {
				return nil, err
			}
		}
		if !changed {
			continue
		}
		if include {
			result = append(result, id)
		}
		// Reverse catalog dependents preserve prior membership after DELETE.
		// Native selectors independently supply final and absent-row readers.
		if err := p.dependencyCatalogNeighbors(id, add); err != nil {
			return nil, err
		}

	}
	slices.SortFunc(result, func(a, b erasureBasisPublicationIdentity) int { return compareErasureBasisPublicationIdentities(a, b) })
	return result, nil
}

func compareErasureBasisPublicationIdentities(a, b erasureBasisPublicationIdentity) int {
	if a.family < b.family {
		return -1
	}
	if a.family > b.family {
		return 1
	}
	if a.key < b.key {
		return -1
	}
	if a.key > b.key {
		return 1
	}
	return 0
}

// Reverse traversal uses the target-first physical-position index, not a UNION
// sort over lifetime catalog rows. The additional index is a prerequisite;
// INDEXED BY refuses an installation that omitted it. Forward prerequisites never enter the affected frontier.
func (p *erasureBasisPublication) dependencyCatalogNeighbors(id erasureBasisPublicationIdentity, emit func(erasureBasisPublicationIdentity) error) error {
	if p == nil || p.ctx == nil || p.exec == nil || emit == nil || p.sequence < 2 {
		return errErasureBasisPublication
	}
	var sequence, ordinal, relation int64
	for {
		if err := p.ctx.Err(); err != nil {
			return err
		}
		var next erasureBasisPublicationIdentity
		err := p.exec.QueryRowContext(p.ctx, `SELECT r.sequence,r.ordinal,r.relation,CASE WHEN length(f.family)<=64 THEN f.family END,CASE WHEN length(CAST(f.native_key AS BLOB))<=2048 THEN f.native_key END
   FROM erasure_basis_relations r INDEXED BY erasure_basis_dependency_target
   JOIN erasure_basis_facts f ON f.sequence=r.sequence AND f.ordinal=r.ordinal
   WHERE r.target_family=? AND r.target_native_key=? AND r.sequence<?
    AND (r.sequence,r.ordinal,r.relation)>(?,?,?) AND f.disposition='live'
    AND NOT EXISTS(SELECT 1 FROM erasure_basis_facts n WHERE n.family=f.family AND n.native_key=f.native_key AND n.sequence>f.sequence AND n.sequence<?)
   ORDER BY r.sequence,r.ordinal,r.relation LIMIT 1`, id.family, id.key, p.sequence, sequence, ordinal, relation, p.sequence).Scan(&sequence, &ordinal, &relation, &next.family, &next.key)
		if errors.Is(err, sql.ErrNoRows) {
			break
		}
		if err != nil {
			return err
		}
		if err := emit(next); err != nil {
			return err
		}
	}
	return p.ctx.Err()
}

func (p *erasureBasisPublication) dependencyFactChanged(fact erasureBasisSourceFact, remainingMetadataBytes *int64) (changed, missing bool, err error) {
	var sequence, ordinal, revision, size, chunks int64
	var digest, disposition string
	err = p.exec.QueryRowContext(p.ctx, `SELECT sequence,ordinal,native_revision,byte_count,chunk_count,metadata_hash,disposition FROM erasure_basis_facts WHERE family=? AND native_key=? AND sequence<? ORDER BY sequence DESC LIMIT 1`, fact.Family, fact.NativeKey, p.sequence).Scan(&sequence, &ordinal, &revision, &size, &chunks, &digest, &disposition)
	if errors.Is(err, sql.ErrNoRows) {
		return true, true, nil
	}
	if err != nil {
		return false, false, err
	}
	if sequence < 1 || ordinal < 1 || size < 1 || size > math.MaxInt64-4095 || chunks != (size+4095)/4096 || !validSHA256(digest) || (disposition != "live" && disposition != "tombstone") {
		return false, false, errErasureBasisPublication
	}
	// Reserve the whole prior descriptor before its first chunk read. This
	// cumulative caller-bound work budget prevents a forged or simply enormous
	// retained size from causing an unbounded historical hydration loop.
	if remainingMetadataBytes == nil || size > *remainingMetadataBytes {
		return false, false, errErasureBasisMutationBudget
	}
	*remainingMetadataBytes -= size
	changed = disposition != "live" || revision != fact.NativeRevision || size != int64(len(fact.Metadata)) || digest != fact.MetadataHash
	hash := sha256.New()
	var total int64
	for chunk := int64(1); chunk <= chunks; chunk++ {
		var raw []byte
		// Bound before hydration, even if a raw/corrupt catalog bypassed triggers.
		var length int64
		err = p.exec.QueryRowContext(p.ctx, `SELECT length(bytes) FROM erasure_basis_chunks WHERE sequence=? AND ordinal=? AND chunk=?`, sequence, ordinal, chunk).Scan(&length)
		if err != nil || length < 1 || length > 4096 || (chunk < chunks && length != 4096) {
			return false, false, errErasureBasisPublication
		}
		if err = p.exec.QueryRowContext(p.ctx, `SELECT bytes FROM erasure_basis_chunks WHERE sequence=? AND ordinal=? AND chunk=?`, sequence, ordinal, chunk).Scan(&raw); err != nil {
			return false, false, err
		}
		if int64(len(raw)) != length || total > size-length {
			return false, false, errErasureBasisPublication
		}
		_, _ = hash.Write(raw)
		if !changed && !bytes.Equal(raw, fact.Metadata[int(total):int(total+length)]) {
			return false, false, errErasureBasisPublication
		}
		total += length
	}
	var extraChunks bool
	if err = p.exec.QueryRowContext(p.ctx, `SELECT EXISTS(SELECT 1 FROM erasure_basis_chunks WHERE sequence=?1 AND ordinal=?2 AND chunk<1) OR EXISTS(SELECT 1 FROM erasure_basis_chunks WHERE sequence=?1 AND ordinal=?2 AND chunk>?3)`, sequence, ordinal, chunks).Scan(&extraChunks); err != nil {
		return false, false, err
	}
	if total != size || extraChunks || hex.EncodeToString(hash.Sum(nil)) != digest {
		return false, false, errErasureBasisPublication
	}
	relations := slices.Clone(fact.Relations)
	slices.SortFunc(relations, compareErasureBasisRelations)
	var count int64
	if err = p.exec.QueryRowContext(p.ctx, `SELECT count(*) FROM (SELECT relation FROM erasure_basis_relations WHERE sequence=? AND ordinal=? LIMIT ?)`, sequence, ordinal, len(relations)+1).Scan(&count); err != nil {
		return false, false, err
	}
	if count != int64(len(relations)) {
		changed = true
	}
	// A count difference already proves replacement. No historical descriptor
	// hydration is needed; the existing sealed relation set remains immutable.
	if !changed {
		for i, want := range relations {
			var got erasureBasisSourceRelation
			err = p.exec.QueryRowContext(p.ctx, `SELECT predicate,target_family,target_native_key,target_revision FROM erasure_basis_relations WHERE sequence=? AND ordinal=? AND relation=? AND length(predicate)<=64 AND length(target_family)<=64 AND length(CAST(target_native_key AS BLOB))<=2048`, sequence, ordinal, i+1).Scan(&got.Predicate, &got.TargetFamily, &got.TargetNativeKey, &got.TargetRevision)
			if err != nil {
				return false, false, err
			}
			if got != want {
				changed = true
			}
		}
	}
	return changed, disposition == "tombstone", nil
}
