package store

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"reflect"

	"github.com/ajadi/quipu3/internal/domain"
)

// soloIntegrityContentPending proves these three queue families only. It does
// not authorize arbitrary maintenance handlers or clear global pending_work.
type soloIntegrityContentPending struct {
	Core, Schema, AtomSources, Intake, Digest      string
	Epoch, Outboxes, Reindex, Maintenance, Pending int64
}

type soloIntegrityPendingCursor struct {
	guard, parent              *soloIntegrityAtomSourceCursor
	intake                     *soloIntegrityIntakeCursor
	compose                    *soloIntegrityComposeCursor
	sources                    soloIntegrityAtomSources
	input                      soloIntegrityContentIntake
	phase                      int
	outboxes, reindex, pending int64
}

func (s *Store) beginSoloIntegrityContentPending(ctx context.Context, atoms *soloIntegrityAtomSourceCursor, intake *soloIntegrityIntakeCursor, composition ...*soloIntegrityComposeCursor) (*soloIntegrityPendingCursor, error) {
	if atoms == nil || atoms.store != s || intake == nil || intake.parent != atoms || intake.guard == nil || intake.guard.store != s || intake.guard.lease.tx != atoms.lease.tx || intake.guard.lease != atoms.lease {
		return nil, domain.Fail("not_available", "pending inventory requires complete bound originals")
	}
	if len(composition) > 1 || len(composition) == 1 && (composition[0] == nil || composition[0].parent != atoms || composition[0].intake != intake) {
		return nil, domain.Fail("not_available", "pending composition source bindings differ")
	}
	c := &soloIntegrityPendingCursor{parent: atoms, intake: intake}
	if len(composition) == 1 {
		c.compose = composition[0]
	}
	if err := soloEvidencePolicyBounds(ctx, atoms.lease.tx); err != nil {
		return nil, err
	}
	a, err := atoms.Finalize(ctx)
	if err != nil {
		return nil, err
	}
	i, err := c.finalizeInput(ctx, nil)
	if err != nil {
		return nil, err
	}
	g := *atoms
	g.digest = sha256.New()
	c.guard, c.sources, c.input, c.outboxes, c.pending = &g, a, i, i.Outboxes, i.Pending
	if err := g.encode([]any{"solo-integrity-pending/v1", a.Digest, i.Digest}); err != nil {
		return nil, err
	}
	return c, nil
}

func (c *soloIntegrityPendingCursor) finalizeInput(ctx context.Context, w *soloReadOwnerWitness) (soloIntegrityContentIntake, error) {
	if c.compose == nil {
		return c.intake.finalizeWith(ctx, w)
	}
	if c.compose.parent != c.parent || c.compose.intake != c.intake {
		return soloIntegrityContentIntake{}, domain.Fail("not_available", "pending composition source bindings differ")
	}
	p, err := c.compose.finalizeWith(ctx, w)
	if err != nil {
		return soloIntegrityContentIntake{}, err
	}
	// Compose authenticates its own bounded traversal, including all outboxes.
	// Its intake child is deliberately not a separately completed Intake cursor.
	return soloIntegrityContentIntake{Core: p.Core, Schema: p.Schema, AtomSources: p.AtomSources, Digest: p.Digest, Epoch: p.Epoch, Events: p.Events, Outboxes: p.Outboxes, Pending: p.Pending}, nil
}

func (c *soloIntegrityPendingCursor) fence(ctx context.Context) error {
	return c.fenceWith(ctx, nil)
}

func (c *soloIntegrityPendingCursor) fenceWith(ctx context.Context, w *soloReadOwnerWitness) error {
	if c == nil || c.guard == nil {
		return domain.Fail("not_available", "pending inventory requires complete bound originals")
	}
	g := c.guard
	if err := soloEvidencePolicyBounds(ctx, g.lease.tx); err != nil {
		return err
	}
	if err := g.fenceWith(ctx, w); err != nil {
		return err
	}
	a, err := c.parent.finalizeWith(ctx, w)
	if err != nil {
		return err
	}
	i, err := c.finalizeInput(ctx, w)
	if err != nil {
		return err
	}
	if !reflect.DeepEqual(a, c.sources) || !reflect.DeepEqual(i, c.input) {
		return domain.Fail("not_available", "pending inventory requires complete bound originals")
	}
	return nil
}

func (c *soloIntegrityPendingCursor) Step(ctx context.Context) (done bool, err error) {
	if c == nil || c.guard == nil {
		return false, domain.Fail("not_available", "pending inventory requires complete bound originals")
	}
	defer func() {
		if err != nil {
			err = c.guard.reject(soloIntegrityWorkError(ctx, err))
		}
	}()
	work := ctx
	if err = c.fence(work); err != nil {
		return false, err
	}
	if c.phase == 2 {
		return true, nil
	}
	tables := []string{"embedding_reindex_items", "maintenance_jobs"}
	var populated bool
	if err = c.guard.lease.tx.QueryRowContext(work, "SELECT EXISTS(SELECT 1 FROM "+tables[c.phase]+")").Scan(&populated); err != nil {
		return false, err
	}
	// Intake already authenticates every outbox on this same transaction.
	// Reindex and maintenance need result semantics absent from this proof.
	if populated {
		return false, domain.Fail("not_available", "populated reindex or maintenance inventory is unsupported")
	}
	c.phase++
	if err = c.fence(work); err != nil {
		return false, err
	}
	return c.phase == 2, nil
}

func (c *soloIntegrityPendingCursor) Finalize(ctx context.Context) (result soloIntegrityContentPending, err error) {
	return c.finalizeWith(ctx, nil)
}

func (c *soloIntegrityPendingCursor) finalizeWith(ctx context.Context, w *soloReadOwnerWitness) (result soloIntegrityContentPending, err error) {
	if c == nil || c.guard == nil {
		return result, domain.Fail("not_available", "pending inventory requires complete bound originals")
	}
	defer func() {
		if err != nil {
			result = soloIntegrityContentPending{}
			err = c.guard.reject(soloIntegrityWorkError(ctx, err))
		}
	}()
	work := ctx
	if err = c.fenceWith(work, w); err != nil {
		return result, err
	}
	if c.phase != 2 {
		return result, domain.Fail("not_available", "pending inventory requires complete bound originals")
	}
	return soloIntegrityContentPending{Core: c.guard.core, Schema: c.sources.Schema, AtomSources: c.sources.Digest, Intake: c.input.Digest, Digest: hex.EncodeToString(c.guard.digest.Sum(nil)), Epoch: c.sources.Epoch, Outboxes: c.outboxes, Reindex: c.reindex, Pending: c.pending}, nil
}
