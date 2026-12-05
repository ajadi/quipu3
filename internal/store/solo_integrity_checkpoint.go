package store

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding"
	"hash"
	"maps"
	"slices"
)

// soloIntegrityCheckpoint undoes one unit's changes to the state it saved. A
// cursor's progress is plain values plus a few owned digests, maps and scratch
// databases; shared parents are never mutated by another cursor's Step, so
// each checkpoint covers exactly the state its own unit can change.
type soloIntegrityCheckpoint struct {
	restores, releases []func()
	failed             error
}

func (cp *soloIntegrityCheckpoint) add(restore, release func()) {
	if restore != nil {
		cp.restores = append(cp.restores, restore)
	}
	if release != nil {
		cp.releases = append(cp.releases, release)
	}
}

// restore runs in reverse order, so an owned child restores before its owner.
// A restore also releases what the checkpoint held (a rolled-back scratch
// savepoint is released by its own restore), so nothing survives it.
func (cp *soloIntegrityCheckpoint) restore() {
	for i := len(cp.restores) - 1; i >= 0; i-- {
		cp.restores[i]()
	}
	cp.restores, cp.releases = nil, nil
}

func (cp *soloIntegrityCheckpoint) release() {
	for _, f := range cp.releases {
		f()
	}
}

// soloCloneHash copies a running digest state. Every cursor digest is sha256.
func soloCloneHash(h hash.Hash) hash.Hash {
	if h == nil {
		return nil
	}
	m, ok := h.(encoding.BinaryMarshaler)
	if !ok {
		return nil
	}
	state, err := m.MarshalBinary()
	if err != nil {
		return nil
	}
	clone := sha256.New()
	if err = clone.(encoding.BinaryUnmarshaler).UnmarshalBinary(state); err != nil {
		return nil
	}
	return clone
}

// soloSaveHash returns an independent copy of a running digest, recording a
// failure in cp when the digest cannot be copied.
func soloSaveHash(cp *soloIntegrityCheckpoint, h hash.Hash) hash.Hash {
	if h == nil {
		return nil
	}
	saved := soloCloneHash(h)
	if saved == nil {
		cp.failed = sanitationUnavailable()
	}
	return saved
}

// soloScratchSavepoint brackets one unit's scratch writes. A restore rolls
// the scratch back to the start of the unit; success releases the savepoint.
func soloScratchSavepoint(cp *soloIntegrityCheckpoint, tx **sql.Tx) {
	if *tx == nil {
		return
	}
	scratch := *tx
	if _, err := scratch.ExecContext(context.Background(), `SAVEPOINT quipu_integrity_unit`); err != nil {
		cp.failed = err
		return
	}
	cp.add(func() {
		if *tx == scratch {
			if _, err := scratch.ExecContext(context.Background(), `ROLLBACK TO quipu_integrity_unit`); err == nil {
				_, _ = scratch.ExecContext(context.Background(), `RELEASE quipu_integrity_unit`)
			}
		}
	}, func() {
		if *tx == scratch {
			_, _ = scratch.ExecContext(context.Background(), `RELEASE quipu_integrity_unit`)
		}
	})
}

func (c *soloIntegrityAtomSourceCursor) unitCheckpoint(cp *soloIntegrityCheckpoint) {
	if c == nil {
		return
	}
	saved := *c
	saved.digest = soloSaveHash(cp, c.digest)
	cp.add(func() { *c = saved }, nil)
}

func (c *soloIntegrityAtomCopyCursor) unitCheckpoint(cp *soloIntegrityCheckpoint) {
	if c == nil {
		return
	}
	saved := *c
	cp.add(func() { *c = saved }, nil)
	c.guard.unitCheckpoint(cp)
}

func (c *soloIntegrityIntakeCursor) unitCheckpoint(cp *soloIntegrityCheckpoint) {
	if c == nil {
		return
	}
	saved := *c
	cp.add(func() { *c = saved }, nil)
	c.guard.unitCheckpoint(cp)
}

func (c *soloIntegrityRetainedCursor) unitCheckpoint(cp *soloIntegrityCheckpoint) {
	if c == nil {
		return
	}
	saved := *c
	cp.add(func() { *c = saved }, nil)
	if c.note != nil {
		note := *c.note
		note.history = slices.Clone(note.history)
		note.seen = maps.Clone(note.seen)
		target := c.note
		cp.add(func() { *target = note }, nil)
	}
	c.base.unitCheckpoint(cp)
}

func (c *soloIntegrityStateCompensationCursor) unitCheckpoint(cp *soloIntegrityCheckpoint) {
	if c == nil {
		return
	}
	saved := *c
	cp.add(func() { *c = saved }, nil)
}

func (c *soloIntegrityStateCursor) unitCheckpoint(cp *soloIntegrityCheckpoint) {
	if c == nil {
		return
	}
	saved := *c
	saved.canonical = maps.Clone(c.canonical)
	saved.history = make(map[stateKey][]StateView, len(c.history))
	for k, v := range c.history {
		saved.history[k] = slices.Clone(v)
	}
	saved.projectionSeen = maps.Clone(c.projectionSeen)
	saved.erasedStates = maps.Clone(c.erasedStates)
	saved.erasedSeen = maps.Clone(c.erasedSeen)
	if c.checkpointProof != nil {
		proof := *c.checkpointProof
		proof.expected = slices.Clone(proof.expected)
		proof.bindings = slices.Clone(proof.bindings)
		target := c.checkpointProof
		cp.add(func() { *target = proof }, nil)
	}
	cp.add(func() { *c = saved }, nil)
	c.compensation.unitCheckpoint(cp)
	if c.compensation != nil && c.compensation.intake != c.intake {
		c.compensation.intake.unitCheckpoint(cp)
	}
	c.intake.unitCheckpoint(cp)
}

func (c *soloIntegrityComposeCursor) unitCheckpoint(cp *soloIntegrityCheckpoint) {
	if c == nil {
		return
	}
	saved := *c
	cp.add(func() { *c = saved }, nil)
	c.intake.unitCheckpoint(cp)
	c.retained.unitCheckpoint(cp)
	c.state.unitCheckpoint(cp)
}

func (c *soloIntegrityMembershipCursor) unitCheckpoint(cp *soloIntegrityCheckpoint) {
	if c == nil {
		return
	}
	saved := *c
	if c.pending != nil {
		chain := *c.pending
		saved.pending = &chain
	}
	cp.add(func() { *c = saved }, nil)
	c.guard.unitCheckpoint(cp)
}

func (c *soloIntegrityEvidenceCursor) unitCheckpoint(cp *soloIntegrityCheckpoint) {
	if c == nil {
		return
	}
	saved := *c
	cp.add(func() { *c = saved }, nil)
	c.guard.unitCheckpoint(cp)
}

func (c *soloIntegrityAssertionCursor) unitCheckpoint(cp *soloIntegrityCheckpoint) {
	if c == nil {
		return
	}
	saved := *c
	cp.add(func() { *c = saved }, nil)
	c.guard.unitCheckpoint(cp)
}

func (c *soloIntegritySessionCursor) unitCheckpoint(cp *soloIntegrityCheckpoint) {
	if c == nil {
		return
	}
	saved := *c
	cp.add(func() { *c = saved }, nil)
	c.guard.unitCheckpoint(cp)
}

// The FTS scratch is deliberately outside the checkpoint (spec P8b): it is one
// private build whose retained state the redo verifies before any reuse.
// Every externally usable phase, key, count and digest restores; completion
// is never inferred from the scratch's handles.
func (c *soloIntegrityFTSCursor) unitCheckpoint(cp *soloIntegrityCheckpoint) {
	if c == nil {
		return
	}
	saved := *c
	cp.add(func() { *c = saved }, nil)
	c.guard.unitCheckpoint(cp)
}

func (c *soloIntegrityVectorCursor) unitCheckpoint(cp *soloIntegrityCheckpoint) {
	if c == nil {
		return
	}
	saved := *c
	cp.add(func() { *c = saved }, nil)
	c.guard.unitCheckpoint(cp)
}

func (c *soloIntegrityNativeVectorCursor) unitCheckpoint(cp *soloIntegrityCheckpoint) {
	if c == nil {
		return
	}
	saved := *c
	cp.add(func() { *c = saved }, nil)
	c.guard.unitCheckpoint(cp)
	soloScratchSavepoint(cp, &c.reference)
}

func (c *soloIntegrityBeginCursor) unitCheckpoint(cp *soloIntegrityCheckpoint) {
	if c == nil {
		return
	}
	saved := *c
	saved.commands = slices.Clone(c.commands)
	cp.add(func() { *c = saved }, nil)
	c.guard.unitCheckpoint(cp)
}

func (c *soloIntegrityHistoryCursor) unitCheckpoint(cp *soloIntegrityCheckpoint) {
	if c == nil {
		return
	}
	saved := *c
	cp.add(func() { *c = saved }, nil)
	c.guard.unitCheckpoint(cp)
}

func (c *soloIntegrityOwnerControlCursor) unitCheckpoint(cp *soloIntegrityCheckpoint) {
	if c == nil {
		return
	}
	saved := *c
	saved.registry = maps.Clone(c.registry)
	cp.add(func() { *c = saved }, nil)
	c.guard.unitCheckpoint(cp)
}

func (c *soloIntegrityErasureCursor) unitCheckpoint(cp *soloIntegrityCheckpoint) {
	if c == nil {
		return
	}
	saved := *c
	if c.receipt != nil {
		receipt := *c.receipt
		saved.receipt = &receipt
	}
	saved.closure = soloSaveHash(cp, c.closure)
	cp.add(func() { *c = saved }, nil)
	c.guard.unitCheckpoint(cp)
}

func (c *soloIntegrityPendingCursor) unitCheckpoint(cp *soloIntegrityCheckpoint) {
	if c == nil {
		return
	}
	saved := *c
	cp.add(func() { *c = saved }, nil)
	c.guard.unitCheckpoint(cp)
}

// The catalog's Step and fences can reach every enrolled family's shared
// guard through reject; its own progress is values, three digests and the
// native-object map. Enrolled cursors are complete and are not stepped again.
func (c *soloIntegrityContentCatalogCursor) unitCheckpoint(cp *soloIntegrityCheckpoint) {
	if c == nil {
		return
	}
	saved := *c
	saved.nativeObjects = maps.Clone(c.nativeObjects)
	saved.unproven = slices.Clone(c.unproven)
	saved.guardHash = soloSaveHash(cp, c.guardHash)
	saved.policyScopeHash = soloSaveHash(cp, c.policyScopeHash)
	saved.cpScopeHash = soloSaveHash(cp, c.cpScopeHash)
	cp.add(func() { *c = saved }, nil)
	c.atoms.unitCheckpoint(cp)
}
