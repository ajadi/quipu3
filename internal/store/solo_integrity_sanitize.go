package store

import (
	"context"
	"database/sql"
	"fmt"
	"io"
	"time"
)

// Structural cleanup is not semantic FTS/vector cleanup, source admission, or
// an integrity verdict. The caller retains an armed BEGIN IMMEDIATE writer
// lease and exclusive maintenance admission through final commit. No public
// request can construct the capability. Missing SQLITE_ENABLE_DBPAGE_VTAB fails
// closed; raw filesystem writes and transformed snapshots are never fallbacks.
type soloPhysicalPager struct {
	ctx      context.Context
	tx       *sql.Tx
	pageSize int
	size     int64
	fence    func() error
	// live is the cheap per-call capability/lease/request check repeated on
	// cache hits. Every SQLite page read still runs the full fence before and
	// after the read.
	live func() error
	// Bytes read in this pager's pinned transaction; the only write path (the
	// sanitation flush) forgets the page before it can be read again.
	cache  map[int64][]byte
	cached int64
	// fenced is the time of the last successful full fence.
	fenced time.Time
}

// Bounds retained page bytes per pager (8 MiB); pages beyond it are re-read
// with full fences. The cache is memory-only and released after each pass.
const soloPhysicalPagerCacheBytes = 8 << 20

// Cache hits run the full fence when the last successful one is older than
// this, so revocation is observed at least this often during cached reads.
const soloPhysicalPagerFenceInterval = 250 * time.Millisecond

func (p *soloPhysicalPager) page(number int64) ([]byte, error) {
	data, err := p.shared(number)
	if err != nil {
		return nil, err
	}
	return append([]byte(nil), data...), nil
}

func (p *soloPhysicalPager) fullFence() error {
	if err := p.fence(); err != nil {
		return err
	}
	p.fenced = time.Now()
	return nil
}

// shared returns cache-owned bytes; callers must not retain or modify them.
func (p *soloPhysicalPager) shared(number int64) ([]byte, error) {
	if data, ok := p.cache[number]; ok {
		if p.live == nil {
			return nil, fmt.Errorf("physical cleanup: pager liveness check required")
		}
		if err := p.live(); err != nil {
			return nil, err
		}
		if time.Since(p.fenced) > soloPhysicalPagerFenceInterval {
			if err := p.fullFence(); err != nil {
				return nil, err
			}
		}
		return data, nil
	}
	if err := p.fullFence(); err != nil {
		return nil, err
	}
	if number < 1 || number > p.size/int64(p.pageSize) {
		return nil, io.ErrUnexpectedEOF
	}
	var data []byte
	if err := p.tx.QueryRowContext(p.ctx, "SELECT data FROM sqlite_dbpage WHERE schema='main' AND pgno=?", number).Scan(&data); err != nil {
		return nil, err
	}
	if len(data) != p.pageSize {
		return nil, fmt.Errorf("physical cleanup: inconsistent pager page")
	}
	if err := p.fullFence(); err != nil {
		return nil, err
	}
	if p.live != nil && p.cached+int64(len(data)) <= soloPhysicalPagerCacheBytes {
		if p.cache == nil {
			p.cache = make(map[int64][]byte)
		}
		p.cache[number] = data
		p.cached += int64(len(data))
	}
	return data, nil
}

func (p *soloPhysicalPager) forget(number int64) {
	if data, ok := p.cache[number]; ok {
		clear(data)
		delete(p.cache, number)
		p.cached -= int64(len(data))
	}
}

// release clears and drops every cached page; the pager may still be read.
func (p *soloPhysicalPager) release() {
	for _, data := range p.cache {
		clear(data)
	}
	p.cache = nil
	p.cached = 0
}

func (p *soloPhysicalPager) ReadAt(dst []byte, offset int64) (int, error) {
	if offset < 0 || offset > p.size || int64(len(dst)) > p.size-offset {
		return 0, io.ErrUnexpectedEOF
	}
	n := 0
	for n < len(dst) {
		position := offset + int64(n)
		data, err := p.shared(position/int64(p.pageSize) + 1)
		if err != nil {
			return n, err
		}
		n += copy(dst[n:], data[int(position%int64(p.pageSize)):])
	}
	return n, nil
}
