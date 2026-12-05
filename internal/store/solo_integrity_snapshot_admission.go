package store

import (
	"context"
	"errors"

	"github.com/ajadi/quipu3/internal/domain"
)

// A capability is minted only from a complete catalog in the actual sanitized
// read cutoff. A catalog descriptor supplied by a caller grants no authority.
// Unsupported populated families and unproved derived remnants remain denied.
// It holds no expiry: every later use runs inside a unit of the same
// operation, whose lease carries the live decisions.
type soloIntegritySnapshotCapability struct {
	store        *Store
	op           *soloIntegrityOperation
	lease        *leaseTransaction
	guard        *soloIntegrityAtomSourceCursor
	cutoff       *soloSanitationReadCutoff
	catalog      soloIntegrityContentCatalog
	used         bool
	artifactPath string
	receipt      soloIntegritySnapshotReceipt
}

type soloIntegritySnapshotReceipt struct {
	Version, Core, Schema, Catalog, UnusedInventory string
	Epoch                                           int64
	Snapshot                                        soloPhysicalSnapshot
	// Unproven names the tables an owner-wide start admitted without a
	// content proof (sorted, comma-separated). It is absent from every other
	// receipt, whose bytes and digest are therefore unchanged.
	Unproven string `json:",omitempty"`
}

// New receipts bind the adaptive Catalog/v24. Legacy receipts are read using
// their saved bytes and digest; recognizing them never authorizes a new mint.
const soloIntegritySnapshotReceiptVersion = "solo-physical-snapshot/v2"

func soloIntegritySnapshotReceiptVersionSupported(version string) bool {
	switch version {
	case "solo-physical-snapshot/v1", soloIntegritySnapshotReceiptVersion:
		return true
	default:
		return false
	}
}

func (s *Store) admitSoloIntegritySnapshot(ctx context.Context, g *leaseTransaction, catalog *soloIntegrityContentCatalogCursor) (cap *soloIntegritySnapshotCapability, err error) {
	defer func() {
		err = soloIntegrityWorkError(ctx, err)
		if err != nil && g != nil && g.store == s {
			if !soloIntegrityLapsed(err) {
				err = errors.Join(err, g.close())
			}
			cap = nil
		}
	}()
	if s == nil || g == nil || g.store != s || g.closed || g.operation == nil || g.sanitationCutoff == nil || catalog == nil || catalog.atoms == nil || catalog.atoms.store != s || catalog.atoms.lease != g {
		return nil, domain.Fail("not_available", "snapshot admission requires a complete catalog in its sanitation cutoff")
	}
	if err = g.sanitationCutoff.fence(ctx); err != nil {
		return nil, err
	}
	// Finalize verifies exhaustive enumeration and all current/historical source
	// decisions before native Backup Init. It is never called with a live native
	// backup handle: family rejection can close the source connection.
	proof, err := catalog.Finalize(ctx)
	if err != nil {
		return nil, err
	}
	if proof.Core != s.identity || proof.Schema != catalog.atoms.schema.Digest || proof.Epoch != catalog.atoms.owner.epoch || proof.Digest == "" {
		return nil, domain.Fail("not_available", "snapshot catalog binding is incomplete")
	}
	cap = &soloIntegritySnapshotCapability{store: s, op: g.operation, lease: g, guard: catalog.atoms, cutoff: g.sanitationCutoff, catalog: proof}
	if err = cap.fence(ctx); err != nil {
		return nil, err
	}
	return cap, nil
}

// fence runs inside a unit of the minting operation: the source binding, the
// catalog identity and the full source-cursor fence (owner, generation,
// session, lease) must all still hold.
func (c *soloIntegritySnapshotCapability) fence(ctx context.Context) error {
	if c == nil || c.store == nil || c.op == nil || c.op.closed || c.lease == nil || c.lease != c.op.lease || c.guard == nil || c.cutoff == nil || c.lease.store != c.store || c.guard.store != c.store || c.guard.lease != c.lease || c.lease.sanitationCutoff != c.cutoff || c.catalog.Core != c.store.identity || c.catalog.Schema != c.guard.schema.Digest || c.catalog.Epoch != c.guard.owner.epoch || c.catalog.Digest == "" {
		return domain.Fail("not_available", "physical copy lost its minted source binding")
	}
	if err := soloIntegrityContextError(ctx); err != nil {
		return err
	}
	return c.guard.fence(ctx)
}
