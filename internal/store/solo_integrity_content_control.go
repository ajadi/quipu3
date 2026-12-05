package store

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"

	"github.com/ajadi/quipu3/internal/domain"
)

// This is structural metadata only. It confers neither policy administration
// rights nor authority for any payload or deleted physical bytes.
type soloIntegrityContentControl struct {
	Core, Schema, AtomSources, Digest string
	Epoch                             int64
}

type soloIntegrityControlProof struct {
	guard   *soloIntegrityAtomSourceCursor
	sources soloIntegrityAtomSources
}

// The completed cursor, rather than a caller-supplied descriptor, binds this
// proof to the exact owner, original expiry, schema ledger and SQL generation.
func (s *Store) beginSoloIntegrityContentControl(ctx context.Context, atoms *soloIntegrityAtomSourceCursor) (p *soloIntegrityControlProof, err error) {
	if s == nil || atoms == nil || atoms.store != s {
		return nil, domain.Fail("not_available", "control inventory requires its completed source cursor")
	}
	sources, err := atoms.Finalize(ctx)
	if err != nil {
		return nil, err
	}
	p = &soloIntegrityControlProof{guard: atoms, sources: sources}
	if _, err = p.Finalize(ctx); err != nil {
		return nil, err
	}
	return p, nil
}

func (p *soloIntegrityControlProof) Finalize(ctx context.Context) (result soloIntegrityContentControl, err error) {
	return p.finalizeWith(ctx, nil)
}

func (p *soloIntegrityControlProof) finalizeWith(ctx context.Context, w *soloReadOwnerWitness) (result soloIntegrityContentControl, err error) {
	if p == nil || p.guard == nil {
		return result, domain.Fail("not_available", "control inventory proof is missing")
	}
	c := p.guard
	defer func() {
		if err != nil {
			result = soloIntegrityContentControl{}
			err = c.reject(soloIntegrityWorkError(ctx, err))
		}
	}()
	work := ctx
	current, err := c.finalizeWith(work, w)
	if err != nil {
		return result, err
	}
	if current != p.sources {
		return result, domain.Fail("conflict", "control source proof changed")
	}
	// Scalars bound both tables before identity materialization. The exact
	// migration ledger was authenticated by the same cursor's schema proof;
	// total_changes/schema-cookie fences prevent subsequent ledger replacement.
	var cores, policies, invalidCore, invalidPolicy int64
	err = c.lease.tx.QueryRowContext(work, `SELECT
	 (SELECT count(*) FROM core_metadata),
	 (SELECT count(*) FROM policy_state),
	 (SELECT count(*) FROM core_metadata WHERE singleton<>1 OR typeof(core_id)<>'text' OR length(CAST(core_id AS BLOB))<>36),
	 (SELECT count(*) FROM policy_state WHERE singleton<>1 OR typeof(epoch)<>'integer' OR epoch<=0)`).Scan(&cores, &policies, &invalidCore, &invalidPolicy)
	if err != nil {
		return result, err
	}
	if cores != 1 || policies != 1 || invalidCore != 0 || invalidPolicy != 0 {
		return result, domain.Fail("not_available", "fixed control singleton metadata is malformed")
	}
	var core string
	var epoch int64
	if err = c.lease.tx.QueryRowContext(work, `SELECT core_id,(SELECT epoch FROM policy_state WHERE singleton=1) FROM core_metadata WHERE singleton=1`).Scan(&core, &epoch); err != nil {
		return result, err
	}
	if domain.ValidateID(core) != nil || core != current.Core || core != c.store.identity || epoch != current.Epoch {
		return result, domain.Fail("conflict", "fixed control identity differs from source lease")
	}
	encoded, err := json.Marshal([]any{"solo-fixed-control/v1", core, current.Schema, current.Digest, epoch})
	if err != nil {
		return result, err
	}
	sum := sha256.Sum256(encoded)
	if err = c.fenceWith(work, w); err != nil {
		return result, err
	}
	return soloIntegrityContentControl{Core: core, Schema: current.Schema, AtomSources: current.Digest, Digest: hex.EncodeToString(sum[:]), Epoch: epoch}, nil
}
