package store

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"

	"github.com/ajadi/quipu3/internal/domain"
	"github.com/ajadi/quipu3/internal/scopepolicy"
)

const cutoverVectorArtifactPrefix = "quipu-cutover-vectors:1\n"

// Format 1 is fixed prefix, 64-byte plan SHA256, uint32 row count, then
// uint32-length-prefixed canonical JSON rows. Framing is big endian. Each row
// has an independent 64KiB bound; the complete artifact is bounded at 64MiB.
// No filesystem operation or durable completion claim is made by this codec.
func cutoverVectorBatchBytes(ctx context.Context, p *cutoverVectorPlan, b *cutoverVectorBatch) ([]byte, error) {
	if b == nil || b.planDigest != p.digest || len(b.rows) != len(p.atoms)*len(p.generations) || !cutoverHashValid(p.digest) {
		return nil, cutoverVectorConflict()
	}
	raw := append([]byte(cutoverVectorArtifactPrefix), p.digest...)
	raw = binary.BigEndian.AppendUint32(raw, uint32(len(b.rows)))
	i := 0
	for _, g := range p.generations {
		for _, a := range p.atoms {
			if err := ctx.Err(); err != nil {
				return nil, err
			}
			r := b.rows[i]
			i++
			if r.AtomID != a.ID || r.Revision != a.Revision || r.ContentDigest != a.ContentDigest || r.Generation != g || r.CreatedAt != p.importPlan.run.CreatedAt || !cutoverVectorUsable(r.Vector, g.Identity.Dimensions) {
				return nil, cutoverVectorConflict()
			}
			encoded, err := json.Marshal(r)
			if err != nil || len(encoded) > domain.MaxContentBytes || len(raw)+4+len(encoded) > cutoverMaxExportBytes {
				return nil, cutoverVectorConflict()
			}
			raw = binary.BigEndian.AppendUint32(raw, uint32(len(encoded)))
			raw = append(raw, encoded...)
		}
	}
	return raw, nil
}

func freezeCutoverVectorBatch(ctx context.Context, p *cutoverVectorPlan, b *cutoverVectorBatch) (*cutoverVectorBatch, []byte, error) {
	raw, err := cutoverVectorBatchBytes(ctx, p, b)
	if err != nil {
		return nil, nil, err
	}
	if cutoverDigest(raw) != b.digest {
		return nil, nil, cutoverVectorConflict()
	}
	frozen := &cutoverVectorBatch{planDigest: b.planDigest, digest: b.digest}
	for _, r := range b.rows {
		r.Vector = bytes.Clone(r.Vector)
		frozen.rows = append(frozen.rows, r)
	}
	return frozen, raw, nil
}

func encodeCutoverVectors(ctx context.Context, proposed *cutoverVectorPlan, batch *cutoverVectorBatch, admission scopepolicy.Admission) ([]byte, string, error) {
	if admission == nil {
		return nil, "", cutoverVectorConflict()
	}
	p, err := freezeCutoverVectorPlan(ctx, proposed)
	if err != nil {
		return nil, "", err
	}
	b, raw, err := freezeCutoverVectorBatch(ctx, p, batch)
	if err != nil {
		return nil, "", err
	}
	if err = admitCutoverVectorBatch(ctx, b, admission); err != nil {
		return nil, "", err
	}
	return raw, b.digest, ctx.Err()
}

// Recovery must pass the independently journal-bound digest, not trust a digest
// supplied alongside untrusted bytes. Exact canonical rows reject duplicate or
// unknown JSON keys, invalid UTF8/surrogates, alternate numbers and trailing data.
func decodeCutoverVectors(ctx context.Context, proposed *cutoverVectorPlan, input []byte, expectedDigest string, admission scopepolicy.Admission) (*cutoverVectorBatch, error) {
	if admission == nil || len(input) > cutoverMaxExportBytes || len(input) < len(cutoverVectorArtifactPrefix)+68 || !cutoverHashValid(expectedDigest) {
		return nil, cutoverVectorConflict()
	}
	p, err := freezeCutoverVectorPlan(ctx, proposed)
	if err != nil {
		return nil, err
	}
	raw := bytes.Clone(input)
	if cutoverDigest(raw) != expectedDigest || !bytes.HasPrefix(raw, []byte(cutoverVectorArtifactPrefix)) {
		return nil, cutoverVectorConflict()
	}
	rest := raw[len(cutoverVectorArtifactPrefix):]
	b := &cutoverVectorBatch{planDigest: string(rest[:64]), digest: expectedDigest}
	count := int(binary.BigEndian.Uint32(rest[64:68]))
	rest = rest[68:]
	if b.planDigest != p.digest || count > cutoverMaxRows || count != len(p.atoms)*len(p.generations) {
		return nil, cutoverVectorConflict()
	}
	for i := 0; i < count; i++ {
		if err = ctx.Err(); err != nil {
			return nil, err
		}
		if len(rest) < 4 {
			return nil, cutoverVectorConflict()
		}
		n := int(binary.BigEndian.Uint32(rest[:4]))
		rest = rest[4:]
		if n < 1 || n > domain.MaxContentBytes || n > len(rest) {
			return nil, cutoverVectorConflict()
		}
		var r cutoverVectorCandidate
		if json.Unmarshal(rest[:n], &r) != nil {
			return nil, cutoverVectorConflict()
		}
		canonical, encodeErr := json.Marshal(r)
		if encodeErr != nil || !bytes.Equal(canonical, rest[:n]) {
			return nil, cutoverVectorConflict()
		}
		// Admission precedes retaining each decoded content-bearing candidate.
		if err = cutoverVectorAdmit(ctx, r, admission); err != nil {
			return nil, err
		}
		b.rows = append(b.rows, r)
		rest = rest[n:]
	}
	if len(rest) != 0 {
		return nil, cutoverVectorConflict()
	}
	validated, err := cutoverVectorBatchBytes(ctx, p, b)
	if err != nil || !bytes.Equal(validated, raw) {
		if err != nil {
			return nil, err
		}
		return nil, cutoverVectorConflict()
	}
	if err = admitCutoverVectorHeader(ctx, b, admission); err != nil {
		return nil, err
	}
	return b, ctx.Err()
}

func admitCutoverVectorHeader(ctx context.Context, b *cutoverVectorBatch, admission scopepolicy.Admission) error {
	return cutoverVectorAdmit(ctx, struct {
		Domain, PlanDigest, BatchDigest string
		Rows                            int
	}{cutoverVectorArtifactPrefix, b.planDigest, b.digest, len(b.rows)}, admission)
}

func admitCutoverVectorBatch(ctx context.Context, b *cutoverVectorBatch, admission scopepolicy.Admission) error {
	if err := admitCutoverVectorHeader(ctx, b, admission); err != nil {
		return err
	}
	for _, r := range b.rows {
		if err := cutoverVectorAdmit(ctx, r, admission); err != nil {
			return err
		}
	}
	return ctx.Err()
}
