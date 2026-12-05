package store

import (
	"context"
	"database/sql"
	"encoding/binary"
	"fmt"
	"io"
	"slices"
	"sort"
)

// This inventory is not source authorization or an integrity verdict. The caller
// must supply an immutable, checkpointed physical image and complete trusted
// sqlite_schema roots. Its ranges describe only structurally unused bytes;
// live FTS/vector blob slack requires separate semantic cleanup. Executing these
// ranges requires a journaled source-pager maintenance seam, never snapshot edits.
const soloPhysicalInventoryLimitBytes = 1 << 30

type soloPhysicalRoot struct {
	Page  uint32
	Index bool
}
type soloPhysicalRange struct {
	Offset int64
	Length int64
}
type soloPhysicalInventory struct {
	PageSize int
	Pages    uint32
	Unused   []soloPhysicalRange
}
type soloPhysicalTask struct {
	page  uint32
	index bool
	depth uint8
}
type soloPhysicalSpan struct{ start, end int }
type soloPhysicalParser struct {
	ctx     context.Context
	reader  io.ReaderAt
	result  soloPhysicalInventory
	used    []byte
	page    []byte
	pending []soloPhysicalTask
	spans   []soloPhysicalSpan
	// claimed records pages claimed since the last checkpoint, so a restore
	// releases exactly those claims without copying the whole bitmap.
	claimed []uint32
}

// soloPhysicalWalker is the same traversal as soloIntegrityUnusedRanges, run
// one task at a time: one Btree page with its overflow chains, or one
// freelist trunk with its leaves. Each step reads only through the reader it
// is given, so every step can run in its own transaction.
type soloPhysicalWalker struct {
	p                  soloPhysicalParser
	freelist           bool
	done               bool
	trunk, want, count uint32
	steps              int64
}

// soloPhysicalWalkerCheckpoint restores a walker to the state before a step.
type soloPhysicalWalkerCheckpoint struct {
	w                  *soloPhysicalWalker
	pending            []soloPhysicalTask
	ranges             int
	freelist, done     bool
	trunk, want, count uint32
	steps              int64
}

func (w *soloPhysicalWalker) checkpoint() *soloPhysicalWalkerCheckpoint {
	w.p.claimed = w.p.claimed[:0]
	return &soloPhysicalWalkerCheckpoint{w: w, pending: slices.Clone(w.p.pending), ranges: len(w.p.result.Unused), freelist: w.freelist, done: w.done, trunk: w.trunk, want: w.want, count: w.count, steps: w.steps}
}

func (c *soloPhysicalWalkerCheckpoint) restore() {
	w := c.w
	for _, page := range w.p.claimed {
		w.p.used[(page-1)/8] &^= 1 << ((page - 1) % 8)
	}
	w.p.claimed = w.p.claimed[:0]
	w.p.pending = c.pending
	w.p.result.Unused = w.p.result.Unused[:c.ranges]
	w.freelist, w.done, w.trunk, w.want, w.count, w.steps = c.freelist, c.done, c.trunk, c.want, c.count, c.steps
}

// progress is the walker's structural coordinate; a successful step that is
// not the last one strictly advances it.
func (w *soloPhysicalWalker) progress() [2]int64 {
	return [2]int64{w.steps, int64(len(w.p.result.Unused))}
}

// Collection is metadata-only. The caller must keep this same source generation
// immutably reserved through checkpointed physical reads. These roots are not a
// permission decision, and virtual-table blob semantics are not inferred here.
func soloIntegrityPhysicalRoots(ctx context.Context, tx *sql.Tx) ([]soloPhysicalRoot, error) {
	if tx == nil {
		return nil, fmt.Errorf("physical roots: missing source transaction")
	}
	rows, err := tx.QueryContext(ctx, `SELECT s.rootpage,s.type,coalesce(p.type,''),coalesce(p.wr,-1)
	 FROM sqlite_schema s LEFT JOIN pragma_table_list p ON p.schema='main' AND p.name=s.name
	 WHERE s.rootpage!=0 ORDER BY s.rootpage`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	roots := make([]soloPhysicalRoot, 0)
	var previous int64 = 1
	for rows.Next() {
		var page int64
		var kind, tableKind string
		var withoutRowID int
		if err := rows.Scan(&page, &kind, &tableKind, &withoutRowID); err != nil {
			return nil, err
		}
		if page <= previous || page > int64(^uint32(0)) {
			return nil, fmt.Errorf("physical roots: duplicate or invalid root")
		}
		if len(roots) >= 1024 {
			return nil, fmt.Errorf("physical roots: root-count backpressure")
		}
		index := kind == "index"
		if kind == "table" {
			if (tableKind != "table" && tableKind != "shadow") || (withoutRowID != 0 && withoutRowID != 1) {
				return nil, fmt.Errorf("physical roots: unrecognized table metadata")
			}
			index = withoutRowID == 1
		} else if kind != "index" {
			return nil, fmt.Errorf("physical roots: unrecognized root metadata")
		}
		roots = append(roots, soloPhysicalRoot{uint32(page), index})
		previous = page
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return roots, nil
}

// SQLite file-format local-payload formulas match pinned sqlite3-binding.c
// btreeParseCellPtr/Index and btreeParseCellAdjustSizeForOverflow. Rejecting an
// unsupported format is deliberate: guessing an unused range can destroy data.
func soloIntegrityUnusedRanges(ctx context.Context, reader io.ReaderAt, size int64, roots []soloPhysicalRoot) (soloPhysicalInventory, error) {
	var empty soloPhysicalInventory
	w, err := newSoloPhysicalWalker(ctx, reader, size, roots)
	if err != nil {
		return empty, err
	}
	for !w.done {
		if err = w.step(ctx, reader); err != nil {
			return empty, err
		}
	}
	return w.p.result, nil
}

func newSoloPhysicalWalker(ctx context.Context, reader io.ReaderAt, size int64, roots []soloPhysicalRoot) (*soloPhysicalWalker, error) {
	if err := soloIntegrityContextError(ctx); err != nil {
		return nil, err
	}
	if reader == nil || size < 512 || size > soloPhysicalInventoryLimitBytes || len(roots) > 1024 {
		return nil, fmt.Errorf("physical inventory: invalid or bounded-out input")
	}
	header := make([]byte, 100)
	if _, err := reader.ReadAt(header, 0); err != nil {
		return nil, err
	}
	if string(header[:16]) != "SQLite format 3\x00" {
		return nil, fmt.Errorf("physical inventory: invalid SQLite header")
	}
	ps := int(binary.BigEndian.Uint16(header[16:18]))
	if ps == 1 {
		ps = 65536
	}
	if ps < 512 || ps > 65536 || ps&(ps-1) != 0 || size%int64(ps) != 0 {
		return nil, fmt.Errorf("physical inventory: invalid page geometry")
	}
	if (header[18] != 1 && header[18] != 2) || (header[19] != 1 && header[19] != 2) || header[20] != 0 || header[21] != 64 || header[22] != 32 || header[23] != 32 {
		return nil, fmt.Errorf("physical inventory: unsupported pager format")
	}
	for _, b := range header[72:92] {
		if b != 0 {
			return nil, fmt.Errorf("physical inventory: unknown reserved header bytes")
		}
	}
	if binary.BigEndian.Uint32(header[52:56]) != 0 || binary.BigEndian.Uint32(header[64:68]) != 0 {
		return nil, fmt.Errorf("physical inventory: auto-vacuum pointer maps unsupported")
	}
	pages := uint32(size / int64(ps))
	if binary.BigEndian.Uint32(header[28:32]) != pages || binary.BigEndian.Uint32(header[24:28]) != binary.BigEndian.Uint32(header[92:96]) {
		return nil, fmt.Errorf("physical inventory: uncheckpointed or stale page-count header")
	}
	w := &soloPhysicalWalker{p: soloPhysicalParser{ctx: ctx, reader: reader, result: soloPhysicalInventory{PageSize: ps, Pages: pages}, used: make([]byte, (pages+7)/8), page: make([]byte, ps)}}
	w.trunk = binary.BigEndian.Uint32(header[32:36])
	w.want = binary.BigEndian.Uint32(header[36:40])
	p := &w.p
	p.pending = append(p.pending, soloPhysicalTask{page: 1})
	for _, r := range roots {
		if r.Page == 1 {
			if r.Index {
				return nil, fmt.Errorf("physical inventory: schema root cannot be index")
			}
			continue
		}
		if err := p.enqueue(soloPhysicalTask{page: r.Page, index: r.Index}); err != nil {
			return nil, err
		}
	}
	return w, nil
}

// step performs one task with reader. After an error the walker must not be
// stepped again unless restored from a checkpoint.
func (w *soloPhysicalWalker) step(ctx context.Context, reader io.ReaderAt) error {
	if w.done {
		return nil
	}
	p := &w.p
	p.ctx, p.reader = ctx, reader
	defer func() { p.ctx, p.reader = nil, nil }()
	w.steps++
	if !w.freelist {
		if len(p.pending) > 0 {
			i := len(p.pending) - 1
			task := p.pending[i]
			p.pending = p.pending[:i]
			return p.btree(task)
		}
		w.freelist = true
	}
	ps := p.result.PageSize
	if w.trunk != 0 {
		trunk := w.trunk
		if err := p.read(trunk); err != nil {
			return err
		}
		w.count++
		next := binary.BigEndian.Uint32(p.page[:4])
		n := binary.BigEndian.Uint32(p.page[4:8])
		if n > uint32(ps/4-2) {
			return fmt.Errorf("physical inventory: malformed freelist trunk")
		}
		leaves := make([]uint32, n)
		for i := range leaves {
			leaves[i] = binary.BigEndian.Uint32(p.page[8+i*4 : 12+i*4])
		}
		if err := p.unused(trunk, 8+int(n)*4, ps); err != nil {
			return err
		}
		for _, leaf := range leaves {
			if err := p.claim(leaf); err != nil {
				return err
			}
			w.count++
			if err := p.unused(leaf, 0, ps); err != nil {
				return err
			}
		}
		w.trunk = next
		return nil
	}
	if w.count != w.want {
		return fmt.Errorf("physical inventory: freelist count mismatch")
	}
	for page := uint32(1); page <= p.result.Pages; page++ {
		if p.used[(page-1)/8]&(1<<((page-1)%8)) == 0 {
			return fmt.Errorf("physical inventory: unaccounted page %d", page)
		}
	}
	sort.Slice(p.result.Unused, func(i, j int) bool { return p.result.Unused[i].Offset < p.result.Unused[j].Offset })
	w.done = true
	return nil
}
func (p *soloPhysicalParser) claim(page uint32) error {
	if err := soloIntegrityContextError(p.ctx); err != nil {
		return err
	}
	if page == 0 || page > p.result.Pages {
		return fmt.Errorf("physical inventory: invalid page %d", page)
	}
	i, b := (page-1)/8, byte(1<<((page-1)%8))
	if p.used[i]&b != 0 {
		return fmt.Errorf("physical inventory: duplicate/cyclic page %d", page)
	}
	p.used[i] |= b
	p.claimed = append(p.claimed, page)
	return nil
}
func (p *soloPhysicalParser) read(page uint32) error {
	if err := p.claim(page); err != nil {
		return err
	}
	_, err := p.reader.ReadAt(p.page, int64(page-1)*int64(p.result.PageSize))
	return err
}
func (p *soloPhysicalParser) enqueue(t soloPhysicalTask) error {
	if len(p.pending) >= 8192 || t.depth > 100 {
		return fmt.Errorf("physical inventory: traversal backpressure")
	}
	p.pending = append(p.pending, t)
	return nil
}
func (p *soloPhysicalParser) unused(page uint32, start, end int) error {
	if start == end {
		return nil
	}
	if start < 0 || end < start || end > p.result.PageSize {
		return fmt.Errorf("physical inventory: invalid unused range")
	}
	if len(p.result.Unused) >= 32768 {
		return fmt.Errorf("physical inventory: range backpressure")
	}
	p.result.Unused = append(p.result.Unused, soloPhysicalRange{int64(page-1)*int64(p.result.PageSize) + int64(start), int64(end - start)})
	return nil
}
func soloPhysicalVarint(b []byte, offset int) (uint64, int, error) {
	var v uint64
	for i := 0; i < 9; i++ {
		if offset+i >= len(b) {
			return 0, 0, fmt.Errorf("physical inventory: truncated varint")
		}
		x := b[offset+i]
		if i == 8 {
			return v<<8 | uint64(x), 9, nil
		}
		v = v<<7 | uint64(x&127)
		if x < 128 {
			return v, i + 1, nil
		}
	}
	panic("unreachable")
}
func (p *soloPhysicalParser) overflow(page uint32, remaining uint64) error {
	for remaining > 0 {
		if err := p.read(page); err != nil {
			return err
		}
		next := binary.BigEndian.Uint32(p.page[:4])
		n := uint64(p.result.PageSize - 4)
		if remaining < n {
			n = remaining
		}
		remaining -= n
		if remaining == 0 {
			if next != 0 {
				return fmt.Errorf("physical inventory: overflow has surplus tail")
			}
			return p.unused(page, 4+int(n), p.result.PageSize)
		}
		if next == 0 {
			return fmt.Errorf("physical inventory: truncated overflow chain")
		}
		page = next
	}
	return nil
}
func (p *soloPhysicalParser) btree(t soloPhysicalTask) error {
	if err := p.read(t.page); err != nil {
		return err
	}
	ps := p.result.PageSize
	h := 0
	if t.page == 1 {
		h = 100
	}
	typ := p.page[h]
	interior := typ == 2 || typ == 5
	if (t.index && typ != 2 && typ != 10) || (!t.index && typ != 5 && typ != 13) {
		return fmt.Errorf("physical inventory: unexpected Btree type %d", typ)
	}
	hs := 8
	if interior {
		hs = 12
	}
	n := int(binary.BigEndian.Uint16(p.page[h+3 : h+5]))
	start := int(binary.BigEndian.Uint16(p.page[h+5 : h+7]))
	if start == 0 && ps == 65536 {
		start = ps
	}
	if n > 8192 {
		return fmt.Errorf("physical inventory: cell-count backpressure")
	}
	pointers := h + hs + 2*n
	if pointers > start || start > ps || start < h+hs || p.page[h+7] > 60 {
		return fmt.Errorf("physical inventory: invalid Btree boundaries")
	}
	// Copy only bounded structural spans/overflow descriptors; a single shared
	// page buffer is reused for overflow traversal after this page is parsed.
	p.spans = p.spans[:0]
	type chain struct {
		page  uint32
		bytes uint64
	}
	chains := make([]chain, 0)
	if interior {
		if err := p.enqueue(soloPhysicalTask{binary.BigEndian.Uint32(p.page[h+8 : h+12]), t.index, t.depth + 1}); err != nil {
			return err
		}
	}
	for i := 0; i < n; i++ {
		off := int(binary.BigEndian.Uint16(p.page[h+hs+2*i : h+hs+2*i+2]))
		if off < start || off >= ps {
			return fmt.Errorf("physical inventory: invalid cell pointer")
		}
		cursor := off
		if interior {
			if cursor+4 > ps {
				return fmt.Errorf("physical inventory: truncated child")
			}
			if err := p.enqueue(soloPhysicalTask{binary.BigEndian.Uint32(p.page[cursor : cursor+4]), t.index, t.depth + 1}); err != nil {
				return err
			}
			cursor += 4
		}
		payload := uint64(0)
		if typ != 5 {
			v, k, err := soloPhysicalVarint(p.page, cursor)
			if err != nil {
				return err
			}
			payload = v
			cursor += k
			if payload > uint64(soloPhysicalInventoryLimitBytes) {
				return fmt.Errorf("physical inventory: payload backpressure")
			}
		}
		if !t.index {
			_, k, err := soloPhysicalVarint(p.page, cursor)
			if err != nil {
				return err
			}
			cursor += k
		}
		local := payload
		max := uint64((ps-12)*64/255 - 23)
		if typ == 13 {
			max = uint64(ps - 35)
		}
		if payload > max {
			min := uint64((ps-12)*32/255 - 23)
			local = min + (payload-min)%uint64(ps-4)
			if local > max {
				local = min
			}
		}
		if local > uint64(ps-cursor) {
			return fmt.Errorf("physical inventory: cell extends beyond page")
		}
		cursor += int(local)
		if local < payload {
			if cursor+4 > ps {
				return fmt.Errorf("physical inventory: missing overflow pointer")
			}
			chains = append(chains, chain{binary.BigEndian.Uint32(p.page[cursor : cursor+4]), payload - local})
			cursor += 4
		}
		if cursor-off < 4 {
			if err := p.unused(t.page, cursor, off+4); err != nil {
				return err
			}
			cursor = off + 4
		}
		if cursor > ps {
			return fmt.Errorf("physical inventory: invalid cell size")
		}
		p.spans = append(p.spans, soloPhysicalSpan{off, cursor})
	}
	free := int(binary.BigEndian.Uint16(p.page[h+1 : h+3]))
	last := 0
	for free != 0 {
		if free < start || free+4 > ps || free <= last {
			return fmt.Errorf("physical inventory: malformed freeblock chain")
		}
		next := int(binary.BigEndian.Uint16(p.page[free : free+2]))
		length := int(binary.BigEndian.Uint16(p.page[free+2 : free+4]))
		if length < 4 || free+length > ps || (next != 0 && next < free+length) {
			return fmt.Errorf("physical inventory: invalid freeblock size")
		}
		if len(p.spans) >= 16384 {
			return fmt.Errorf("physical inventory: span backpressure")
		}
		p.spans = append(p.spans, soloPhysicalSpan{free, free + length})
		if err := p.unused(t.page, free+4, free+length); err != nil {
			return err
		}
		last = free
		free = next
	}
	sort.Slice(p.spans, func(i, j int) bool { return p.spans[i].start < p.spans[j].start })
	cursor := start
	fragments := 0
	// Every byte of the content area outside a cell or a freeblock is fragment
	// space, and the page is well formed when the header's fragment total is
	// exactly their number (at most 60, checked above). The file format
	// describes one fragment as one to three bytes, but a page does not keep
	// to that: the fast path of SQLite's defragmentPage closes a freeblock by
	// moving the cells below it and leaves the fragment count alone, so the
	// fragment that trailed the last moved cell lands against the one that
	// trailed the freed cell. SQLite's integrity check compares the total
	// only. A gap of four bytes or more is therefore not refused for its size;
	// an unaccounted byte still is, by the total.
	for _, span := range p.spans {
		if span.start < cursor {
			return fmt.Errorf("physical inventory: overlapping cells/freeblocks")
		}
		fragments += span.start - cursor
		if err := p.unused(t.page, cursor, span.start); err != nil {
			return err
		}
		cursor = span.end
	}
	fragments += ps - cursor
	if fragments != int(p.page[h+7]) {
		return fmt.Errorf("physical inventory: fragment count mismatch")
	}
	if err := p.unused(t.page, cursor, ps); err != nil {
		return err
	}
	if err := p.unused(t.page, pointers, start); err != nil {
		return err
	}
	for _, c := range chains {
		if err := p.overflow(c.page, c.bytes); err != nil {
			return err
		}
	}
	return nil
}
