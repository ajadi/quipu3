package store

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"math"
	"reflect"
	"slices"
	"time"

	"github.com/ajadi/quipu3/internal/domain"
	"github.com/ajadi/quipu3/internal/scopepolicy"
)

// These private artifacts prove regeneration of an exact adopted baseline, not
// authority to read sources, publish a configuration, or complete a cutover.
// The coordinator must durably retain the prepared bytes before writing them.
// A later terminal receipt, not regeneration, must handle replay after edits.
type cutoverVectorPlan struct {
	importPlan  *cutoverImportPlan
	policy      *cutoverPolicyWritePlan
	atoms       []cutoverVectorAtom
	generations []cutoverVectorGeneration
	digest      string
}

type cutoverVectorAtom struct {
	ID            string
	Revision      int64
	Content       string
	ContentDigest string
}

type cutoverVectorGeneration struct {
	ID        int64
	Identity  domain.EmbeddingIdentity
	Status    string
	CreatedAt int64
}

// Structurally satisfied by embed.Adapter. Construction and model loading stay
// in the trusted local composition root; this primitive never resolves models.
// EmbedDocument receives original content and owns its own preparation step.
type cutoverVectorAdapter interface {
	Identity() domain.EmbeddingIdentity
	EmbedDocument(context.Context, string) ([]float32, error)
}

type cutoverVectorCandidate struct {
	AtomID        string
	Revision      int64
	ContentDigest string
	Generation    cutoverVectorGeneration
	Vector        []byte
	CreatedAt     int64
}

type cutoverVectorBatch struct {
	planDigest string
	rows       []cutoverVectorCandidate
	digest     string
}

func buildCutoverVectorPlan(ctx context.Context, proposed *cutoverImportPlan, policy *cutoverPolicyWritePlan, admission scopepolicy.Admission) (*cutoverVectorPlan, error) {
	if admission == nil {
		return nil, cutoverVectorConflict()
	}
	i, w, err := freezeCutoverPolicyImport(ctx, proposed, policy)
	if err != nil {
		return nil, err
	}
	p := &cutoverVectorPlan{importPlan: i, policy: w}
	ids := map[string]bool{}
	gens := map[int64]bool{}
	identities := map[domain.EmbeddingIdentity]bool{}
	for _, row := range i.rows {
		switch row.Table {
		case "atoms":
			a := cutoverVectorAtom{ID: cutoverString(row, "id"), Revision: cutoverInt(row, "revision"), Content: cutoverString(row, "content")}
			a.ContentDigest = cutoverDigest([]byte(a.Content))
			if !canonicalCutoverID(a.ID) || a.Revision != 1 || cutoverString(row, "authorization_model") != scopepolicy.Version || ids[a.ID] {
				return nil, cutoverVectorConflict()
			}
			ids[a.ID] = true
			p.atoms = append(p.atoms, a)
		case "embedding_generations":
			g := cutoverVectorGeneration{ID: cutoverInt(row, "id"), Identity: domain.EmbeddingIdentity{ModelID: cutoverString(row, "model_id"), ModelRevision: cutoverString(row, "model_revision"), Dimensions: int(cutoverInt(row, "dimensions")), AdapterVersion: cutoverString(row, "adapter_version"), Preparation: cutoverString(row, "preparation")}, Status: cutoverString(row, "status"), CreatedAt: cutoverInt(row, "created_at")}
			if g.ID < 1 || g.Identity.Validate() != nil || g.CreatedAt < 0 || gens[g.ID] || identities[g.Identity] || (g.Status != "active" && g.Status != "building" && g.Status != "retired") {
				return nil, cutoverVectorConflict()
			}
			gens[g.ID], identities[g.Identity] = true, true
			p.generations = append(p.generations, g)
		}
	}
	slices.SortFunc(p.atoms, func(a, b cutoverVectorAtom) int { return compareCutoverVectorString(a.ID, b.ID) })
	slices.SortFunc(p.generations, func(a, b cutoverVectorGeneration) int {
		if a.ID < b.ID {
			return -1
		}
		if a.ID > b.ID {
			return 1
		}
		return 0
	})
	if err = cutoverVectorOutputBound(ctx, p.atoms, p.generations, i.run.CreatedAt); err != nil {
		return nil, err
	}
	p.digest, err = cutoverPlanHash(struct {
		Domain       string
		Format       int
		ImportDigest string
		Atoms        []cutoverVectorAtom
		Generations  []cutoverVectorGeneration
	}{"quipu-cutover-vector-plan", 1, i.digest, p.atoms, p.generations})
	if err != nil {
		return nil, cutoverVectorConflict()
	}
	for _, a := range p.atoms {
		if err = cutoverVectorAdmit(ctx, a, admission); err != nil {
			return nil, err
		}
	}
	for _, g := range p.generations {
		if err = cutoverVectorAdmit(ctx, g, admission); err != nil {
			return nil, err
		}
	}
	if err = cutoverVectorAdmit(ctx, struct{ Domain, Digest string }{"quipu-cutover-vector-plan:1", p.digest}, admission); err != nil {
		return nil, err
	}
	return p, ctx.Err()
}

// Prove the total serialized output fits before invoking any adapter. Fixed
// width float32 blobs have a predictable encoding size, including JSON escapes
// in identity strings. The artifact never retains the raw document content.
func cutoverVectorOutputBound(ctx context.Context, atoms []cutoverVectorAtom, generations []cutoverVectorGeneration, createdAt int64) error {
	if len(atoms) > cutoverMaxRows || len(generations) > 256 || (len(generations) > 0 && len(atoms) > cutoverMaxRows/len(generations)) {
		return cutoverVectorConflict()
	}
	size := len(cutoverVectorArtifactPrefix) + 68
	for _, g := range generations {
		if g.Identity.Validate() != nil {
			return cutoverVectorConflict()
		}
		blob := make([]byte, 4*g.Identity.Dimensions)
		for _, a := range atoms {
			if err := ctx.Err(); err != nil {
				return err
			}
			row := cutoverVectorCandidate{a.ID, a.Revision, a.ContentDigest, g, blob, createdAt}
			raw, err := json.Marshal(row)
			size += 4 + len(raw)
			if err != nil || len(raw) > domain.MaxContentBytes || size > cutoverMaxExportBytes {
				return cutoverVectorConflict()
			}
		}
	}
	return ctx.Err()
}

func compareCutoverVectorString(a, b string) int {
	if a < b {
		return -1
	}
	if a > b {
		return 1
	}
	return 0
}

func freezeCutoverVectorPlan(ctx context.Context, proposed *cutoverVectorPlan) (*cutoverVectorPlan, error) {
	if proposed == nil {
		return nil, cutoverVectorConflict()
	}
	p, err := buildCutoverVectorPlan(ctx, proposed.importPlan, proposed.policy, cutoverImportAlreadyAdmitted)
	if err != nil {
		return nil, err
	}
	if p.digest != proposed.digest || !slices.Equal(p.atoms, proposed.atoms) || !slices.Equal(p.generations, proposed.generations) {
		return nil, cutoverVectorConflict()
	}
	return p, nil
}

func regenerateCutoverVectors(ctx context.Context, proposed *cutoverVectorPlan, adapters map[int64]cutoverVectorAdapter, admission scopepolicy.Admission) (*cutoverVectorBatch, error) {
	if admission == nil {
		return nil, cutoverVectorConflict()
	}
	p, err := freezeCutoverVectorPlan(ctx, proposed)
	if err != nil {
		return nil, err
	}
	// Freeze map bindings before the first external call. Adapters remain local
	// trusted implementations; Identity is checked around every inference.
	bound, err := bindCutoverVectorAdapters(p, adapters)
	if err != nil {
		return nil, err
	}
	b := &cutoverVectorBatch{planDigest: p.digest}
	for _, g := range p.generations {
		for _, a := range p.atoms {
			if err = ctx.Err(); err != nil {
				return nil, err
			}
			adapter := bound[g.ID]
			if adapter.Identity() != g.Identity {
				return nil, cutoverVectorConflict()
			}
			vector, embedErr := adapter.EmbedDocument(ctx, a.Content)
			if err = ctx.Err(); err != nil {
				return nil, err
			}
			if embedErr != nil {
				return nil, domain.Fail("not_available", "cutover local embedding failed")
			}
			if adapter.Identity() != g.Identity || len(vector) != g.Identity.Dimensions {
				return nil, cutoverVectorConflict()
			}
			// Copy before admission or another adapter invocation can reuse its buffer.
			blob := make([]byte, len(vector)*4)
			for j, v := range vector {
				binary.LittleEndian.PutUint32(blob[j*4:], math.Float32bits(v))
			}
			row := cutoverVectorCandidate{a.ID, a.Revision, a.ContentDigest, g, blob, p.importPlan.run.CreatedAt}
			if !cutoverVectorUsable(blob, g.Identity.Dimensions) {
				return nil, cutoverVectorConflict()
			}
			if err = cutoverVectorAdmit(ctx, row, admission); err != nil {
				return nil, err
			}
			if adapter.Identity() != g.Identity {
				return nil, cutoverVectorConflict()
			}
			b.rows = append(b.rows, row)
		}
	}
	raw, err := cutoverVectorBatchBytes(ctx, p, b)
	if err != nil {
		return nil, err
	}
	b.digest = cutoverDigest(raw)
	if err = admitCutoverVectorHeader(ctx, b, admission); err != nil {
		return nil, err
	}
	return b, ctx.Err()
}

// Binding must be checked before the public executor admits a target. A
// committed vector seal may be replayed without adapters, but a fresh write
// must never discover absent or mismatched models after that barrier.
func bindCutoverVectorAdapters(p *cutoverVectorPlan, adapters map[int64]cutoverVectorAdapter) (map[int64]cutoverVectorAdapter, error) {
	bound := make(map[int64]cutoverVectorAdapter, len(adapters))
	if p == nil || len(adapters) != len(p.generations) {
		return nil, cutoverVectorConflict()
	}
	for _, g := range p.generations {
		a := adapters[g.ID]
		if a == nil {
			return nil, cutoverVectorConflict()
		}
		v := reflect.ValueOf(a)
		if (v.Kind() == reflect.Pointer || v.Kind() == reflect.Interface || v.Kind() == reflect.Map || v.Kind() == reflect.Func || v.Kind() == reflect.Slice || v.Kind() == reflect.Chan) && v.IsNil() {
			return nil, cutoverVectorConflict()
		}
		if a.Identity() != g.Identity {
			return nil, cutoverVectorConflict()
		}
		bound[g.ID] = a
	}
	return bound, nil
}

func cutoverVectorUsable(blob []byte, dimensions int) bool {
	if dimensions < 1 || dimensions > 8192 || len(blob) != dimensions*4 {
		return false
	}
	var norm float32
	for j := 0; j < len(blob); j += 4 {
		v := float64(math.Float32frombits(binary.LittleEndian.Uint32(blob[j:])))
		if math.IsNaN(v) || math.IsInf(v, 0) {
			return false
		}
		norm += float32(v) * float32(v)
	}
	// sqlite-vec's cosine implementation accumulates float32 products. Reject
	// values whose self norm would overflow or underflow that representation.
	return norm > 0 && !math.IsInf(float64(norm), 0)
}

func cutoverVectorAdmit(ctx context.Context, value any, admission scopepolicy.Admission) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	raw, err := json.Marshal(value)
	if err != nil || len(raw) > domain.MaxContentBytes {
		return cutoverVectorConflict()
	}
	// Marshal allocates a detached buffer; callbacks never receive backing arrays.
	if err = admission(ctx, raw); err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return domain.Fail("policy_rejected", "cutover vector admission rejected")
	}
	return ctx.Err()
}

func cutoverVectorConflict() error {
	return domain.Fail("conflict", "cutover vectors do not match the frozen adopted baseline")
}

func (g cutoverVectorGeneration) domainGeneration() domain.EmbeddingGeneration {
	return domain.EmbeddingGeneration{ID: g.ID, Identity: g.Identity, Status: g.Status, CreatedAt: time.UnixMicro(g.CreatedAt).UTC()}
}
