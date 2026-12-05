package store

import (
	"context"
	"encoding/json"
	"math"

	"github.com/ajadi/quipu3/internal/scopepolicy"
)

// Staging writes only deferred catalog children in the existing native owner
// transaction. This handle is deliberately not an enrollment capability: neither
// this function nor retaining a cut authorizes inserting a bootstrap commit.
type erasureBasisStagedBootstrap struct {
	publication *erasureBasisPublication
	summary     erasureBasisBootstrapSummary
}

func (c *erasureBasisRetainedBootstrapCut) stageCatalog(ctx context.Context, p *erasureBasisPublication, maxBytes, maxRelations int64, admit scopepolicy.Admission) (staged *erasureBasisStagedBootstrap, err error) {
	defer func() {
		if err != nil && p != nil && p.failure == nil {
			p.failure = err
		}
	}()
	if ctx == nil || ctx.Err() != nil || c == nil || p == nil || p.ctx == nil || p.ctx.Err() != nil || p.tx == nil || p.exec == nil || p.observer == nil || p.failure != nil || p.sealed || p.detached || admit == nil {
		return nil, errErasureBasisBootstrap
	}
	if err = p.observer.Err(); err != nil {
		return nil, err
	}
	if len(p.observer.rows) != 0 {
		return nil, errErasureBasisBootstrap
	}
	if err = c.comparePinned(ctx, p.tx); err != nil {
		return nil, err
	}
	if err = erasureBasisBootstrapCatalogEmpty(ctx, p); err != nil {
		return nil, err
	}
	r, err := c.openReader(ctx, maxBytes, maxRelations)
	if err != nil {
		return nil, err
	}
	defer func() {
		if r != nil && !r.closed {
			r.Close()
		}
	}()
	// Charge exact variable reference bytes too, before the first native INSERT.
	// The independent reader admits each fact before hydration; no lifetime cap
	// is introduced for the number of facts or immutable historical revisions.
	cost := erasureBasisPublicationCost{Facts: c.summary.Cost.Facts, Relations: c.summary.Cost.Relations, MetadataBytes: c.summary.Cost.MetadataBytes, Chunks: c.summary.Cost.Chunks}
	for done := int64(0); done < cost.Facts; done++ {
		f, e := r.readOrdinal(ctx, done+1)
		if e != nil {
			return nil, e
		}
		n := int64(len(f.Family) + 2*len(f.NativeKey) + len(f.MetadataHash))
		for _, rel := range f.Relations {
			part := int64(len(rel.Predicate) + len(rel.TargetFamily) + len(rel.TargetNativeKey))
			if n > math.MaxInt64-part {
				return nil, errErasureBasisBootstrap
			}
			n += part
		}
		if cost.ReferenceBytes > math.MaxInt64-n {
			return nil, errErasureBasisBootstrap
		}
		cost.ReferenceBytes += n
	}
	// The retained store deliberately has one connection. Release this read
	// transaction before admission and the independent post-admission compare.
	if err = r.Close(); err != nil {
		return nil, err
	}
	request, e := json.Marshal(struct {
		Operation string
		Summary   erasureBasisBootstrapSummary
		Cost      erasureBasisPublicationCost
	}{"stage_bootstrap_catalog", c.summary, cost})
	if e != nil {
		return nil, e
	}
	if err = admit(ctx, request); err != nil {
		return nil, err
	}
	// Admission may run owner code. Revalidate both the native cut and empty
	// catalog after that call, rather than trusting a previously computed hash.
	if err = ctx.Err(); err != nil {
		return nil, err
	}
	if err = p.ctx.Err(); err != nil {
		return nil, err
	}
	if err = c.comparePinned(ctx, p.tx); err != nil {
		return nil, err
	}
	if err = erasureBasisBootstrapCatalogEmpty(ctx, p); err != nil {
		return nil, err
	}
	if err = p.observer.Err(); err != nil {
		return nil, err
	}
	if len(p.observer.rows) != 0 {
		return nil, errErasureBasisBootstrap
	}
	r, err = c.openReader(ctx, maxBytes, maxRelations)
	if err != nil {
		return nil, err
	}
	for done := int64(0); done < cost.Facts; done++ {
		ordinal := done + 1
		f, e := r.readOrdinal(ctx, ordinal)
		if e != nil {
			return nil, e
		}
		for offset := 0; offset < len(f.Metadata); {
			end := offset + min(4096, len(f.Metadata)-offset)
			if _, err = p.insertCatalog("erasure_basis_chunks", `INSERT INTO erasure_basis_chunks(sequence,ordinal,chunk,bytes) VALUES(1,?,?,?)`, ordinal, offset/4096+1, f.Metadata[offset:end]); err != nil {
				return nil, err
			}
			offset = end
		}
		for i, rel := range f.Relations {
			if _, err = p.insertCatalog("erasure_basis_relations", `INSERT INTO erasure_basis_relations(sequence,ordinal,relation,predicate,target_family,target_native_key,target_revision) VALUES(1,?,?,?,?,?,?)`, ordinal, i+1, rel.Predicate, rel.TargetFamily, rel.TargetNativeKey, rel.TargetRevision); err != nil {
				return nil, err
			}
		}
		if _, err = p.insertCatalog("erasure_basis_facts", `INSERT INTO erasure_basis_facts(sequence,ordinal,family,native_key,fact_version,prior_sequence,prior_ordinal,producer_kind,producer_key,native_revision,disposition,byte_count,chunk_count,metadata_hash) VALUES(1,?,?,?,1,NULL,NULL,'bootstrap',?,?,'live',?,?,?)`, ordinal, f.Family, f.NativeKey, f.NativeKey, f.NativeRevision, len(f.Metadata), 1+(len(f.Metadata)-1)/4096, f.MetadataHash); err != nil {
			return nil, err
		}
	}
	if err = ctx.Err(); err != nil {
		return nil, err
	}
	if err = p.observer.Err(); err != nil {
		return nil, err
	}
	return &erasureBasisStagedBootstrap{publication: p, summary: c.summary}, nil
}

func erasureBasisBootstrapCatalogEmpty(ctx context.Context, p *erasureBasisPublication) error {
	var count int64
	if err := p.exec.QueryRowContext(ctx, `SELECT (SELECT count(*) FROM erasure_basis_commits)+(SELECT count(*) FROM erasure_basis_facts)+(SELECT count(*) FROM erasure_basis_relations)+(SELECT count(*) FROM erasure_basis_chunks)`).Scan(&count); err != nil {
		return err
	}
	if count != 0 {
		return errErasureBasisBootstrap
	}
	return nil
}
