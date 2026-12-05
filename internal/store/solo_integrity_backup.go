package store

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"hash"
	"io"
	"math"
	"net/url"
	"os"

	"github.com/ajadi/quipu3/internal/domain"
	"github.com/mattn/go-sqlite3"
)

const soloIntegritySnapshotLimit int64 = 1 << 30

// soloIntegrityBackupStepPages is the native backup Step size of one unit.
const soloIntegrityBackupStepPages = 64

type soloPhysicalSnapshot struct {
	Bytes  int64
	Pages  int
	SHA256 string
}

// soloIntegrityCopy is one SQLite backup kept across many short units. The
// source is the operation's own connection; the destination is a private
// staging file opened directly on the pinned driver, which receives nothing
// between Init and Finish but Step. Its progress survives fresh admissions; a
// Step that returns after its decision expired leaves its staged pages
// quarantined until a later unit proves equal fresh authority, an unchanged
// source and strict progress. Finish runs exactly once, then the single
// physical close of any connection a discard released meanwhile.
type soloIntegrityCopy struct {
	op        *soloIntegrityOperation
	source    soloIntegrityCopySource
	path      string
	budget    int64
	pageSize  int64
	dst       *sqlite3.SQLiteConn
	backup    *sqlite3.SQLiteBackup
	held      bool
	finished  bool
	pages     int
	remaining int
	done      bool
	// stepped is set when the current unit called Step; quarantine is the
	// Remaining before a quarantined Step, or -1.
	stepped    bool
	quarantine int
	file       *os.File
	hash       hash.Hash
	offset     int64
	keep       bool
	// created is set once this copy created its staging file; teardown never
	// removes a file it did not create.
	created bool
	// finishes counts Finish calls; teardown asserts exactly one.
	finishes int
}

// soloIntegrityCopySource is what every copy unit must re-prove before its
// native Step: in production the snapshot capability minted from the complete
// catalog of this same operation.
type soloIntegrityCopySource interface {
	fence(context.Context) error
}

// copySnapshot copies the admitted source with SQLite's backup primitive only.
// Success transfers the staging file to the receipt; failure finishes the
// native backup before any close and removes the staging file.
func (op *soloIntegrityOperation) copySnapshot(ctx context.Context, cap *soloIntegritySnapshotCapability, destination string, availableBytes int64) (receipt soloIntegritySnapshotReceipt, err error) {
	if op == nil || cap == nil || cap.op != op {
		return receipt, domain.Fail("not_available", "physical copy requires a Store-minted capability")
	}
	if cap.used {
		return receipt, domain.Fail("conflict", "physical copy capability was already consumed")
	}
	cap.used = true
	image, err := op.copyPhysical(ctx, cap, destination, availableBytes)
	if err != nil {
		return receipt, err
	}
	receipt = soloIntegritySnapshotReceipt{Version: soloIntegritySnapshotReceiptVersion, Core: cap.catalog.Core, Schema: cap.catalog.Schema, Catalog: cap.catalog.Digest, UnusedInventory: op.cap.inventory, Epoch: cap.catalog.Epoch, Snapshot: image, Unproven: cap.catalog.Unproven}
	cap.artifactPath, cap.receipt = destination, receipt
	return receipt, nil
}

// copyPhysical is the copy itself: one Init unit, Step units with quarantine,
// exactly one Finish, then hash units over the finished private staging.
func (op *soloIntegrityOperation) copyPhysical(ctx context.Context, source soloIntegrityCopySource, destination string, availableBytes int64) (image soloPhysicalSnapshot, err error) {
	if op == nil || op.closed || source == nil || op.copy != nil {
		return image, domain.Fail("not_available", "physical copy requires its operation")
	}
	if availableBytes <= 0 || availableBytes > soloIntegritySnapshotLimit {
		return image, domain.Invalid("invalid physical snapshot budget")
	}
	fresh := func() soloIntegrityCopy {
		return soloIntegrityCopy{op: op, source: source, path: destination, budget: availableBytes, remaining: -1, quarantine: -1}
	}
	c := new(soloIntegrityCopy)
	*c = fresh()
	op.copy = c
	defer func() {
		if err != nil {
			image = soloPhysicalSnapshot{}
			err = errors.Join(err, c.teardown())
			op.copy = nil
		}
	}()
	if err = op.unit(ctx, soloIntegrityUnitCopy, func(cp *soloIntegrityCheckpoint) {
		cp.add(func() { _ = c.teardown(); *c = fresh() }, nil)
	}, c.init); err != nil {
		return image, err
	}
	for !c.done || c.quarantine >= 0 {
		if err = op.unit(ctx, soloIntegrityUnitCopy, c.checkpoint, c.step); err != nil {
			return image, err
		}
	}
	if err = c.finish(); err != nil {
		return image, err
	}
	if c.file, err = os.Open(destination); err != nil {
		return image, err
	}
	c.hash = sha256.New()
	var eof bool
	for !eof {
		if err = op.unit(ctx, soloIntegrityUnitRead, c.hashCheckpoint, func(ctx context.Context) (e error) {
			eof, e = c.hashUnit(ctx)
			return e
		}); err != nil {
			return image, err
		}
	}
	if c.offset != int64(c.pages)*c.pageSize {
		return image, domain.Fail("storage_error", "physical snapshot page count mismatch")
	}
	image = soloPhysicalSnapshot{Bytes: c.offset, Pages: c.pages, SHA256: hex.EncodeToString(c.hash.Sum(nil))}
	if err = c.file.Close(); err != nil {
		return image, err
	}
	c.file = nil
	c.keep = true
	op.copy = nil
	return image, nil
}

func (c *soloIntegrityCopy) init(ctx context.Context) error {
	op, tx := c.op, c.op.lease.tx
	if err := c.source.fence(ctx); err != nil {
		return err
	}
	var identity string
	if err := tx.QueryRowContext(ctx, "SELECT core_id FROM core_metadata WHERE singleton=1").Scan(&identity); err != nil {
		return err
	}
	if identity != op.store.identity {
		return domain.Fail("storage_error", "physical snapshot identity mismatch")
	}
	var sourcePages int64
	if err := tx.QueryRowContext(ctx, "SELECT page_size,page_count FROM pragma_page_size,pragma_page_count").Scan(&c.pageSize, &sourcePages); err != nil {
		return err
	}
	if c.pageSize < 512 || c.pageSize > 65536 {
		return domain.Fail("storage_error", "invalid SQLite page size")
	}
	if sourcePages <= 0 || sourcePages > c.budget/c.pageSize {
		return domain.Fail("backpressure", "physical snapshot exceeds staging budget")
	}
	file, err := os.OpenFile(c.path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	c.created = true
	if err = file.Close(); err != nil {
		_ = os.Remove(c.path)
		return err
	}
	if err = secureSnapshotFile(c.path); err != nil {
		_ = os.Remove(c.path)
		return err
	}
	conn, err := (&sqlite3.SQLiteDriver{}).Open(sqliteFileURI(c.path, url.Values{"mode": {"rw"}, "_busy_timeout": {"0"}}))
	if err != nil {
		_ = os.Remove(c.path)
		return err
	}
	dst, ok := conn.(*sqlite3.SQLiteConn)
	if !ok {
		_ = conn.Close()
		_ = os.Remove(c.path)
		return domain.Fail("not_available", "physical snapshot requires pinned SQLite driver")
	}
	c.dst = dst
	if _, err = dst.Exec("PRAGMA cache_size=-8192; PRAGMA temp_store=MEMORY; PRAGMA journal_mode=DELETE", nil); err != nil {
		return err
	}
	// The source connection stays physically open until Finish, whatever
	// database/sql does with it meanwhile.
	if !op.adapter.holdClose() {
		return soloIntegrityChanged("operation connection closed")
	}
	c.held = true
	return op.conn.Raw(func(raw any) (e error) {
		if raw != any(op.adapter) {
			return soloIntegrityChanged("operation connection replaced")
		}
		c.backup, e = dst.Backup("main", op.adapter.SQLiteConn, "main")
		return e
	})
}

// A copy unit restores no native state. If its Step ran and the unit lapsed,
// the staged pages that Step produced are quarantined instead.
// A lift in a unit that lapses is undone with the rest of that unit.
func (c *soloIntegrityCopy) checkpoint(cp *soloIntegrityCheckpoint) {
	// Even an attempt that lapses before its body must start without the
	// previous successful attempt's native Step marker.
	c.stepped = false
	pre := c.remaining
	if pre < 0 {
		pre = math.MaxInt // before the first Step every Remaining is progress
	}
	quarantine, done := c.quarantine, c.done
	cp.add(func() {
		stepped := c.stepped
		c.quarantine, c.stepped = quarantine, false
		if stepped && c.quarantine < 0 {
			c.quarantine = pre
		}
		if !stepped {
			c.done = done
		}
	}, nil)
}

func (c *soloIntegrityCopy) step(ctx context.Context) error {
	op := c.op
	c.stepped = false
	if c.backup == nil || c.finished {
		return sanitationUnavailable()
	}
	// Every SQL-capable check runs here, outside Raw, in this same unit.
	if err := c.source.fence(ctx); err != nil {
		return err
	}
	if c.quarantine >= 0 {
		// This unit already took the gate, began, sampled the owner, renewed
		// every decision with R1 equality and found the store unchanged. The
		// quarantined Step must also have made strict progress, with the
		// source connection never discarded.
		if c.discarded() {
			return soloIntegrityChanged("operation connection discarded during copy")
		}
		if !c.done && c.remaining >= c.quarantine {
			return soloIntegrityChanged("quarantined copy made no progress")
		}
		c.quarantine = -1
		return nil
	}
	before := c.remaining
	var done bool
	err := op.conn.Raw(func(raw any) error {
		if raw != any(op.adapter) {
			return soloIntegrityChanged("operation connection replaced")
		}
		// Inside Raw: only the local owner's identity callback (file system
		// and context, never SQL), the decision expiry and the discard flag.
		actual, e := op.current(ctx)
		if e != nil {
			return e
		}
		if !op.cap.matches(actual) {
			return sanitationUnavailable()
		}
		if !op.clock.now().Before(op.lease.expires) {
			return errSoloIntegrityLapse
		}
		if c.discarded() {
			return soloIntegrityChanged("operation connection discarded during copy")
		}
		c.stepped = true
		done, e = c.backup.Step(soloIntegrityBackupStepPages)
		c.pages, c.remaining = c.backup.PageCount(), c.backup.Remaining()
		return e
	})
	if err != nil {
		return err
	}
	if c.pages <= 0 || !done && c.remaining >= c.pages || !done && before >= 0 && c.remaining >= before {
		return domain.Fail("not_available", "physical snapshot source is locked or made no progress")
	}
	if int64(c.pages) > c.budget/c.pageSize {
		return domain.Fail("backpressure", "physical snapshot exceeds staging budget")
	}
	c.done = done
	return c.source.fence(ctx)
}

func (c *soloIntegrityCopy) discarded() bool {
	g := &c.op.adapter.closeGuard
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.pending || g.closed
}

// finish completes a healthy, unquarantined copy. A discard requested during
// the copy is honoured now, after Finish, and refuses the copy.
func (c *soloIntegrityCopy) finish() error {
	if c.finished || c.backup == nil || c.quarantine >= 0 || !c.done {
		return sanitationUnavailable()
	}
	c.finishes++
	c.finished = true
	err := c.backup.Finish()
	c.backup = nil
	discarded, closeErr := c.release()
	err = errors.Join(err, closeErr, c.dst.Close())
	c.dst = nil
	if err == nil && discarded {
		err = soloIntegrityChanged("operation connection discarded during copy")
	}
	return err
}

func (c *soloIntegrityCopy) release() (bool, error) {
	if !c.held {
		return false, nil
	}
	c.held = false
	return c.op.adapter.releaseClose()
}

func (c *soloIntegrityCopy) hashCheckpoint(cp *soloIntegrityCheckpoint) {
	offset, saved := c.offset, soloSaveHash(cp, c.hash)
	cp.add(func() {
		c.offset, c.hash = offset, saved
		if c.file != nil {
			_, _ = c.file.Seek(offset, io.SeekStart)
		}
	}, nil)
}

// hashUnit hashes up to 64 KiB of the finished private staging file.
func (c *soloIntegrityCopy) hashUnit(ctx context.Context) (bool, error) {
	if err := c.source.fence(ctx); err != nil {
		return false, err
	}
	buffer := make([]byte, 64<<10)
	n, err := io.ReadFull(c.file, buffer)
	if n > 0 {
		if c.offset += int64(n); c.offset > c.budget {
			return false, domain.Fail("backpressure", "physical snapshot exceeds staging budget")
		}
		_, _ = c.hash.Write(buffer[:n])
	}
	if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
		return true, nil
	}
	return false, err
}

// teardown is idempotent: Finish exactly once if still owed, then the single
// physical close, then staging cleanup. No finalizer is relied on.
func (c *soloIntegrityCopy) teardown() error {
	if c == nil {
		return nil
	}
	var err error
	if c.backup != nil && !c.finished {
		c.finishes++
		c.finished = true
		_ = c.backup.Finish() // cleanup only; its status describes the failed copy
		c.backup = nil
	}
	if _, e := c.release(); e != nil {
		err = errors.Join(err, e)
	}
	if c.dst != nil {
		err = errors.Join(err, c.dst.Close())
		c.dst = nil
	}
	if c.file != nil {
		err = errors.Join(err, c.file.Close())
		c.file = nil
	}
	if !c.keep && c.created {
		if e := os.Remove(c.path); e != nil && !errors.Is(e, os.ErrNotExist) {
			err = errors.Join(err, e)
		}
	}
	return err
}
