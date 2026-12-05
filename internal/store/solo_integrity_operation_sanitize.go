package store

import (
	"context"
	"errors"
	"fmt"

	"github.com/ajadi/quipu3/internal/domain"
)

// soloIntegrityZeroCheckBytes bounds the unused bytes one zero-check unit reads.
const soloIntegrityZeroCheckBytes = 64 << 10

// sanitize proves the structural inventory, zeroes every unused range one page
// per committed unit, and checks the zeroing, before the cutoff is issued.
// Every phase keeps a checkpoint, so no unit repeats earlier units' work.
func (op *soloIntegrityOperation) sanitize(ctx context.Context) error {
	c, s := op.cap, op.store
	var pageSize, size int64
	var walker *soloPhysicalWalker
	if err := op.unit(ctx, soloIntegrityUnitRead, nil, func(ctx context.Context) error {
		g := op.lease
		if err := op.cut.observe(ctx, nil, nil); err != nil {
			return err
		}
		if err := soloEvidencePolicyBounds(ctx, g.tx); err != nil {
			return err
		}
		var coreCount, coreBytes int64
		if err := g.tx.QueryRowContext(ctx, `SELECT count(*),coalesce(max(length(CAST(core_id AS BLOB))),0) FROM core_metadata`).Scan(&coreCount, &coreBytes); err != nil {
			return err
		}
		if coreCount != 1 || coreBytes < 1 || coreBytes > 128 || op.base.core != s.identity {
			return sanitationUnavailable()
		}
		schema, err := s.soloIntegrityContentSchema(ctx, g)
		if err != nil {
			return err
		}
		roots, err := soloIntegrityPhysicalRoots(ctx, g.tx)
		if err != nil {
			return err
		}
		var pages int64
		if err = g.tx.QueryRowContext(ctx, `SELECT page_size,page_count FROM pragma_page_size,pragma_page_count`).Scan(&pageSize, &pages); err != nil {
			return err
		}
		if pageSize < 512 || pageSize > 65536 || pageSize&(pageSize-1) != 0 || pages < 1 || pages > soloPhysicalInventoryLimitBytes/pageSize {
			return sanitationUnavailable()
		}
		size = pageSize * pages
		pager := op.readPager(ctx, pageSize, size)
		defer pager.release()
		// Probe the journaled extension before collecting any inventory.
		if _, err = pager.page(1); err != nil {
			return err
		}
		if walker, err = newSoloPhysicalWalker(ctx, pager, size, roots); err != nil {
			return err
		}
		c.schema, c.roots, c.core, c.cookie, c.epoch = schema, roots, op.base.core, op.base.schema, op.base.epoch
		return nil
	}); err != nil {
		return err
	}
	for !walker.done {
		save := func(cp *soloIntegrityCheckpoint) { cp.add(walker.checkpoint().restore, nil) }
		if err := op.unit(ctx, soloIntegrityUnitRead, save, func(ctx context.Context) error {
			if err := op.cut.observe(ctx, nil, nil); err != nil {
				return err
			}
			pager := op.readPager(ctx, pageSize, size)
			defer pager.release()
			before := walker.progress()
			if err := walker.step(ctx, pager); err != nil {
				return err
			}
			if !walker.done && walker.progress() == before {
				return soloIntegrityNoProgress()
			}
			return nil
		}); err != nil {
			return err
		}
	}
	inventory := walker.p.result
	c.inventory = sanitationInventoryDigest(inventory)
	for _, page := range soloIntegrityZeroPages(inventory) {
		if err := op.zeroPage(ctx, pageSize, size, page); err != nil {
			return err
		}
	}
	c.sanitized = true
	// Zero check: read opaque unused ranges only to establish zeroing.
	r, offset := 0, int64(0)
	for r < len(inventory.Unused) {
		save := func(cp *soloIntegrityCheckpoint) {
			sr, so := r, offset
			cp.add(func() { r, offset = sr, so }, nil)
		}
		if err := op.unit(ctx, soloIntegrityUnitRead, save, func(ctx context.Context) error {
			if err := op.cut.observe(ctx, nil, nil); err != nil {
				return err
			}
			pager := op.readPager(ctx, pageSize, size)
			defer pager.release()
			buf := make([]byte, soloIntegrityZeroCheckBytes)
			budget := int64(len(buf))
			for budget > 0 && r < len(inventory.Unused) {
				u := inventory.Unused[r]
				n := min(u.Length-offset, budget)
				if _, err := pager.ReadAt(buf[:n], u.Offset+offset); err != nil {
					return err
				}
				for _, b := range buf[:n] {
					if b != 0 {
						return sanitationUnavailable()
					}
				}
				budget -= n
				if offset += n; offset == u.Length {
					r, offset = r+1, 0
				}
			}
			return nil
		}); err != nil {
			return err
		}
	}
	c.committed = true
	return nil
}

// soloIntegrityZeroPage is one page and the unused ranges inside it.
type soloIntegrityZeroPage struct {
	number int64
	ranges []soloPhysicalRange
}

func soloIntegrityZeroPages(inventory soloPhysicalInventory) []soloIntegrityZeroPage {
	ps := int64(inventory.PageSize)
	var out []soloIntegrityZeroPage
	for _, r := range inventory.Unused {
		for offset, remaining := r.Offset, r.Length; remaining > 0; {
			number := offset/ps + 1
			length := min(remaining, ps-offset%ps)
			if len(out) == 0 || out[len(out)-1].number != number {
				out = append(out, soloIntegrityZeroPage{number: number})
			}
			last := &out[len(out)-1]
			last.ranges = append(last.ranges, soloPhysicalRange{Offset: offset, Length: length})
			offset += length
			remaining -= length
		}
	}
	return out
}

// zeroPage is one zeroing unit: one verified unused page, written through the
// journaled sqlite_dbpage extension under the writer lease and native commit
// hooks. A page that is already zero commits nothing; a redo is idempotent.
func (op *soloIntegrityOperation) zeroPage(ctx context.Context, pageSize, size int64, page soloIntegrityZeroPage) error {
	c := op.cap
	err := op.unit(ctx, soloIntegrityUnitZero, nil, func(ctx context.Context) error {
		g := op.lease
		if err := c.zeroFence(ctx, true); err != nil {
			return err
		}
		pager := &soloPhysicalPager{ctx: ctx, tx: g.tx, pageSize: int(pageSize), size: size, fence: func() error { return c.zeroFence(ctx, false) }}
		data, err := pager.page(page.number)
		if err != nil {
			return err
		}
		dirty := false
		base := (page.number - 1) * pageSize
		for _, r := range page.ranges {
			start, end := r.Offset-base, r.Offset-base+r.Length
			if start < 0 || end > pageSize {
				return fmt.Errorf("physical cleanup: range outside its page")
			}
			for i := start; i < end; i++ {
				if data[i] != 0 {
					data[i] = 0
					dirty = true
				}
			}
		}
		if !dirty {
			return nil
		}
		if err = c.zeroFence(ctx, false); err != nil {
			return err
		}
		result, err := g.tx.ExecContext(ctx, "UPDATE sqlite_dbpage SET data=? WHERE schema='main' AND pgno=?", data, page.number)
		if err != nil {
			return err
		}
		if n, e := result.RowsAffected(); e != nil || n != 1 {
			return errorsJoinFail(e, "physical cleanup: page update not exact")
		}
		// Only this exact dbpage update may advance the counter in this unit.
		op.written = 1
		if op.hooks != nil && op.hooks.afterZeroWrite != nil {
			if e := op.hooks.afterZeroWrite(ctx, op); e != nil {
				return e
			}
		}
		if err = c.zeroFence(ctx, false); err != nil {
			return err
		}
		err = g.commit()
		op.committed = g.committed
		if g.committed {
			caller := soloIntegrityCallerContext(ctx)
			if op.hooks != nil && op.hooks.afterZeroCommit != nil {
				if e := op.hooks.afterZeroCommit(ctx, op); e != nil {
					return errors.Join(err, soloIntegrityScratchError(e))
				}
			}
			if e := op.account(caller, 1, 1); e != nil {
				return errors.Join(err, soloIntegrityScratchError(e))
			}
			if op.hooks != nil && op.hooks.afterZeroAccount != nil {
				if e := op.hooks.afterZeroAccount(ctx, op); e != nil {
					return errors.Join(err, soloIntegrityScratchError(e))
				}
			}
			if e := op.sample(caller); e != nil {
				return errors.Join(err, soloIntegrityScratchError(e))
			}
			if err == nil && g.unitCancellation.expired() {
				return g.check()
			}
			return err
		}
		if err != nil {
			return err
		}
		// Identity revocation is checked adjacent to the synchronous commit.
		return op.sample(ctx)
	})
	return err
}

// readPager reads source pages in the current read unit. Every uncached page
// read runs the read-unit fence before and after it.
func (op *soloIntegrityOperation) readPager(ctx context.Context, pageSize, size int64) *soloPhysicalPager {
	g := op.lease
	live := func() error {
		if op.closed || g.closed {
			return sanitationUnavailable()
		}
		if err := soloIntegrityContextError(ctx); err != nil {
			return err
		}
		return g.check()
	}
	return &soloPhysicalPager{ctx: ctx, tx: g.tx, pageSize: int(pageSize), size: size, fence: func() error { return op.cut.observe(ctx, nil, nil) }, live: live}
}

func errorsJoinFail(err error, message string) error {
	if err != nil {
		return err
	}
	return domain.Fail("storage_error", message)
}
