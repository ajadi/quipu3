package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/ajadi/quipu3/internal/domain"
	"github.com/ajadi/quipu3/internal/scopepolicy"
)

const erasureJournalZero = "0000000000000000000000000000000000000000000000000000000000000000"

// The independent file contains bounded deletion metadata, never memory bodies.
// It is deliberately outside Snapshot and must be retained separately from it.
var erasureJournalDefinitions = []string{`CREATE TABLE erasure_journal_identity (
 singleton INTEGER PRIMARY KEY CHECK(singleton=1),
 version INTEGER NOT NULL CHECK(version=1),
 core_id TEXT NOT NULL CHECK(length(core_id)=36),
 sequence INTEGER NOT NULL CHECK(sequence>=0),
 head_hash TEXT NOT NULL CHECK(length(head_hash)=64)
) STRICT`, `CREATE TABLE erasure_journal_receipts (
 sequence INTEGER PRIMARY KEY CHECK(sequence>0),
 receipt_id TEXT NOT NULL UNIQUE CHECK(length(receipt_id)=36),
 envelope TEXT NOT NULL CHECK(length(CAST(envelope AS BLOB)) BETWEEN 1 AND 16384),
 previous_hash TEXT NOT NULL CHECK(length(previous_hash)=64),
 entry_hash TEXT NOT NULL CHECK(length(entry_hash)=64)
) STRICT`, `CREATE TRIGGER erasure_journal_append BEFORE INSERT ON erasure_journal_receipts BEGIN
 SELECT CASE WHEN NOT EXISTS(SELECT 1 FROM erasure_journal_identity WHERE singleton=1)
  OR EXISTS(SELECT 1 FROM erasure_journal_receipts WHERE sequence=NEW.sequence OR receipt_id=NEW.receipt_id)
  OR NEW.sequence!=(SELECT sequence+1 FROM erasure_journal_identity WHERE singleton=1)
  OR NEW.previous_hash!=(SELECT head_hash FROM erasure_journal_identity WHERE singleton=1)
  THEN RAISE(ABORT,'erasure journal sequence or predecessor mismatch') END;
END`, `CREATE TRIGGER erasure_journal_advance AFTER INSERT ON erasure_journal_receipts BEGIN
 UPDATE erasure_journal_identity SET sequence=NEW.sequence,head_hash=NEW.entry_hash WHERE singleton=1;
END`, `CREATE TRIGGER erasure_journal_identity_insert BEFORE INSERT ON erasure_journal_identity BEGIN
 SELECT CASE WHEN EXISTS(SELECT 1 FROM erasure_journal_identity)
  OR NEW.sequence!=0 OR NEW.head_hash!='0000000000000000000000000000000000000000000000000000000000000000'
  THEN RAISE(ABORT,'erasure journal identity is retained') END;
END`, `CREATE TRIGGER erasure_journal_identity_update BEFORE UPDATE ON erasure_journal_identity BEGIN
 SELECT CASE WHEN NEW.singleton!=OLD.singleton OR NEW.version!=OLD.version OR NEW.core_id!=OLD.core_id
  OR NEW.sequence!=OLD.sequence+1 OR NOT EXISTS(SELECT 1 FROM erasure_journal_receipts
   WHERE sequence=NEW.sequence AND entry_hash=NEW.head_hash AND previous_hash=OLD.head_hash)
  THEN RAISE(ABORT,'erasure journal identity is sealed') END;
END`, `CREATE TRIGGER erasure_journal_identity_delete BEFORE DELETE ON erasure_journal_identity BEGIN
 SELECT RAISE(ABORT,'erasure journal identity is retained');
END`, `CREATE TRIGGER erasure_journal_receipt_update BEFORE UPDATE ON erasure_journal_receipts BEGIN
 SELECT RAISE(ABORT,'erasure journal receipts are immutable');
END`, `CREATE TRIGGER erasure_journal_receipt_delete BEFORE DELETE ON erasure_journal_receipts BEGIN
 SELECT RAISE(ABORT,'erasure journal receipts are retained');
END`}

type erasureRetainedEnvelope struct {
	Principal          string                `json:"principal"`
	CommandFingerprint string                `json:"command_fingerprint"`
	Receipt            domain.ErasureReceipt `json:"receipt"`
}

type erasureRetentionReceipt = domain.ErasureRetentionReceipt

type erasureJournalHead struct {
	CoreID   string
	Sequence int64
	Hash     string
}

type erasureJournalQuerier interface {
	epochQuerier
	QueryContext(context.Context, string, ...any) (*sql.Rows, error)
}

func erasureJournalUnavailable() error {
	return domain.Fail("not_available", "independent erasure history is missing or inconsistent")
}

func erasureJournalDigest(previous, envelope string) string {
	return knowledgeHash([]byte(previous + "\n" + envelope))
}

func erasureJournalEnvelope(raw string) (erasureRetainedEnvelope, error) {
	var e erasureRetainedEnvelope
	if len(raw) < 1 || len(raw) > 16384 || json.Unmarshal([]byte(raw), &e) != nil ||
		!scopepolicy.Text(e.Principal) || len(e.Principal) > 256 || !validSHA256(e.CommandFingerprint) {
		return e, erasureJournalUnavailable()
	}
	r := e.Receipt
	request, err := domain.NormalizeErasure(domain.ErasureRequest{Version: r.Version, CommandID: r.CommandID,
		PolicyID: r.PolicyID, PolicyVersion: r.PolicyVersion, Targets: r.Targets})
	if err != nil || domain.ValidateID(r.CoreID) != nil || domain.ValidateID(r.ReceiptID) != nil || r.Sequence < 1 ||
		r.PolicyEpoch < 1 || r.ObjectCount < 1 || r.ObjectCount > domain.ErasureMaxObjects || r.EdgeCount < 0 ||
		r.EdgeCount > domain.ErasureMaxEdges || !validSHA256(r.ClosureFingerprint) || r.RecordedAt.UnixMicro() < 1 {
		return e, erasureJournalUnavailable()
	}
	canonical, err := json.Marshal(e)
	normalized, _ := json.Marshal(request.Targets)
	targets, _ := json.Marshal(r.Targets)
	if err != nil || string(canonical) != raw || string(normalized) != string(targets) {
		return e, erasureJournalUnavailable()
	}
	return e, nil
}

func erasureJournalReadHead(ctx context.Context, q erasureJournalQuerier, identity string) (erasureJournalHead, error) {
	var h erasureJournalHead
	var mode string
	if err := q.QueryRowContext(ctx, `PRAGMA journal_mode`).Scan(&mode); err != nil || mode != "delete" {
		return h, erasureJournalUnavailable()
	}
	definitions := make(map[string]bool, len(erasureJournalDefinitions))
	for _, definition := range erasureJournalDefinitions {
		definitions[definition] = false
	}
	rows, err := q.QueryContext(ctx, `SELECT sql FROM sqlite_schema WHERE name NOT LIKE 'sqlite_%' LIMIT ?`, len(definitions)+1)
	if err != nil {
		return h, erasureJournalUnavailable()
	}
	for rows.Next() {
		var definition string
		if rows.Scan(&definition) != nil {
			rows.Close()
			return h, erasureJournalUnavailable()
		}
		seen, ok := definitions[definition]
		if !ok || seen {
			rows.Close()
			return h, erasureJournalUnavailable()
		}
		definitions[definition] = true
	}
	if err = errors.Join(rows.Err(), rows.Close()); err != nil {
		return h, erasureJournalUnavailable()
	}
	for _, seen := range definitions {
		if !seen {
			return h, erasureJournalUnavailable()
		}
	}
	var version int
	if err := q.QueryRowContext(ctx, `SELECT version,core_id,sequence,head_hash FROM erasure_journal_identity WHERE singleton=1`).
		Scan(&version, &h.CoreID, &h.Sequence, &h.Hash); err != nil {
		return h, erasureJournalUnavailable()
	}
	var count, maximum int64
	if err := q.QueryRowContext(ctx, `SELECT COUNT(*),COALESCE(MAX(sequence),0) FROM erasure_journal_receipts`).Scan(&count, &maximum); err != nil || version != 1 || h.CoreID != identity || !validSHA256(h.Hash) || h.Sequence < 0 || count != h.Sequence || maximum != h.Sequence {
		return h, erasureJournalUnavailable()
	}
	if h.Sequence == 0 {
		if h.Hash != erasureJournalZero {
			return h, erasureJournalUnavailable()
		}
		return h, nil
	}
	// Validate every predecessor from the fixed zero anchor. Bounded pages keep
	// at most 1 MiB of envelopes in each query; the caller's deadline bounds the
	// complete scan. An unchecked prefix must never authorize a later append.
	var sequence int64
	previous := erasureJournalZero
	for sequence < h.Sequence {
		if ctx.Err() != nil {
			return h, erasureJournalUnavailable()
		}
		rows, err := q.QueryContext(ctx, `SELECT sequence,receipt_id,envelope,previous_hash,entry_hash
 FROM erasure_journal_receipts WHERE sequence>? ORDER BY sequence LIMIT 64`, sequence)
		if err != nil {
			return h, erasureJournalUnavailable()
		}
		start := sequence
		for rows.Next() {
			var next int64
			var receiptID, raw, predecessor, digest string
			if ctx.Err() != nil || rows.Scan(&next, &receiptID, &raw, &predecessor, &digest) != nil {
				rows.Close()
				return h, erasureJournalUnavailable()
			}
			e, err := erasureJournalEnvelope(raw)
			if err != nil || next != sequence+1 || next > h.Sequence || e.Receipt.CoreID != identity ||
				e.Receipt.Sequence != next || e.Receipt.ReceiptID != receiptID || predecessor != previous ||
				digest != erasureJournalDigest(previous, raw) {
				rows.Close()
				return h, erasureJournalUnavailable()
			}
			sequence, previous = next, digest
		}
		if err := errors.Join(rows.Err(), rows.Close()); err != nil || sequence == start {
			return h, erasureJournalUnavailable()
		}
	}
	if previous != h.Hash {
		return h, erasureJournalUnavailable()
	}
	return h, nil
}

// Private until restore and public composition are complete. The canonical seal
// can precede retention, but an API must not acknowledge erasure until this
// independent durable append succeeds. Retrying after either commit is exact.
func (s *Store) retainErasure(parent context.Context, principal string, selector *scopepolicy.Selector, commandID, destination string,
	owner erasureOwner, admit scopepolicy.Admission) (result erasureRetentionReceipt, retErr error) {
	if owner == nil || admit == nil {
		return result, domain.Fail("policy_rejected", "erasure retention requires trusted owner and admission")
	}
	intent, _, err := knowledgeRequest(principal, selector, "erasure_retention", struct {
		CommandID string `json:"command_id"`
	}{commandID})
	if err != nil || !scopepolicy.Text(commandID) || len(commandID) > 128 {
		return result, domain.Invalid("erasure retention requires an explicit command and selector")
	}
	ctx, cancel := context.WithTimeout(parent, erasureGCTime)
	defer cancel()
	var expiry time.Time
	defer func() {
		retErr = knowledgeFailure(parent, ctx, expiry, retErr)
		if retErr != nil {
			result = erasureRetentionReceipt{}
		}
	}()
	if err = s.erasureLock(ctx); err != nil {
		return result, err
	}
	defer s.authority.Unlock()
	currentOwner := func(c context.Context) error {
		if s.owner == nil || s.owner.file == nil {
			return domain.Fail("policy_rejected", "erasure retention requires the exclusive store owner")
		}
		if _, err := s.owner.file.Stat(); err != nil {
			return domain.Fail("policy_rejected", "erasure retention requires a live store owner")
		}
		return owner(c, principal)
	}
	if err = currentOwner(ctx); err != nil {
		return result, err
	}
	g, err := s.beginLeaseTransaction(ctx)
	if err != nil {
		return result, err
	}
	defer func() { retErr = errors.Join(retErr, g.close()) }()
	if err = erasureRestoreAvailable(ctx, g.tx); err != nil {
		return result, err
	}
	r, fingerprint, err := erasureReceiptRead(ctx, g.tx, principal, commandID)
	if err != nil || r == nil {
		if err == nil {
			err = erasureNotFound()
		}
		return result, err
	}
	// A recovery shadow seals the closure that actually exists in one snapshot.
	// It must never become an alternative original entry in a fresh journal.
	var restored bool
	if err = g.tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM erasure_restore_closures WHERE receipt_id=?)`, r.ReceiptID).Scan(&restored); err != nil {
		return result, err
	}
	if restored {
		return result, erasureJournalUnavailable()
	}
	p, _, err := s.erasureRetrySeeds(ctx, g.tx, principal, selector, *r)
	if err != nil {
		return result, err
	}
	for _, access := range p.access.decisions {
		access.store = s
	}
	expiry = p.access.expires
	work, err := g.arm(expiry)
	if err != nil {
		return result, err
	}
	current := func() error {
		if err := currentOwner(work); err != nil {
			return err
		}
		return p.access.current(work, g.tx, g)
	}
	e := erasureRetainedEnvelope{principal, fingerprint, *r}
	raw, err := json.Marshal(e)
	if err != nil || len(raw) > 16384 {
		return result, erasureBound()
	}
	if err = current(); err != nil {
		return result, err
	}
	if err = admitAuthorization(work, admit, json.RawMessage(intent)); err != nil {
		return result, g.contextError(err)
	}
	if err = current(); err != nil {
		return result, err
	}
	if err = admitAuthorization(work, admit, struct {
		Intent    json.RawMessage         `json:"intent"`
		Envelope  erasureRetainedEnvelope `json:"envelope"`
		Authority []scopepolicy.Object    `json:"current_authority"`
	}{intent, e, p.currentAuthority()}); err != nil {
		return result, g.contextError(err)
	}
	if err = current(); err != nil {
		return result, err
	}
	path, err := filepath.Abs(destination)
	if err != nil || strings.TrimSpace(destination) == "" || strings.EqualFold(filepath.Clean(path), filepath.Clean(s.path)) ||
		strings.EqualFold(filepath.Dir(path), s.path) || strings.HasPrefix(strings.ToLower(path), strings.ToLower(s.path)+"-") {
		return result, domain.Invalid("independent erasure journal destination is invalid")
	}
	stage := ""
	journalPath := path
	info, statErr := os.Lstat(path)
	create := errors.Is(statErr, os.ErrNotExist)
	if statErr != nil && !create || statErr == nil && (!info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0) {
		return result, erasureJournalUnavailable()
	}
	if !create {
		mainInfo, err := os.Stat(s.path)
		if err != nil || os.SameFile(mainInfo, info) {
			return result, erasureJournalUnavailable()
		}
	}
	if create {
		if r.Sequence != 1 {
			return result, erasureJournalUnavailable()
		}
		stage, err = os.MkdirTemp(filepath.Dir(path), ".quipu-erasure-journal-")
		if err != nil {
			return result, err
		}
		defer os.RemoveAll(stage)
		if err = secureSnapshotDirectory(stage); err != nil {
			return result, err
		}
		journalPath = filepath.Join(stage, "journal.db")
	}
	parameters := url.Values{"mode": {"rw"}, "_foreign_keys": {"on"}, "_busy_timeout": {"50"}, "_txlock": {"immediate"}, "_synchronous": {"EXTRA"}}
	if create {
		parameters.Set("mode", "rwc")
	}
	journal, err := sql.Open(leaseSQLiteDriverName, sqliteFileURI(journalPath, parameters))
	if err != nil {
		return result, err
	}
	journal.SetMaxOpenConns(1)
	defer func() { retErr = errors.Join(retErr, journal.Close()) }()
	journalStore := &Store{db: journal}
	jg, err := journalStore.beginLeaseTransaction(work)
	if err != nil {
		return result, err
	}
	defer func() { retErr = errors.Join(retErr, jg.close()) }()
	jwork, err := jg.arm(expiry)
	if err != nil {
		return result, err
	}
	if create {
		if _, err = jg.tx.ExecContext(jwork, strings.Join(erasureJournalDefinitions, ";\n")+";"); err != nil {
			return result, err
		}
		if _, err = jg.tx.ExecContext(jwork, `INSERT INTO erasure_journal_identity VALUES(1,1,?,0,?)`, s.identity, erasureJournalZero); err != nil {
			return result, err
		}
	}
	head, err := erasureJournalReadHead(jwork, jg.tx, s.identity)
	if err != nil {
		return result, err
	}
	if head.Sequence < r.Sequence-1 {
		return result, erasureJournalUnavailable()
	}
	entryHash := ""
	if head.Sequence >= r.Sequence {
		var stored, previous, receiptID string
		if err = jg.tx.QueryRowContext(jwork, `SELECT receipt_id,envelope,previous_hash,entry_hash FROM erasure_journal_receipts WHERE sequence=?`, r.Sequence).
			Scan(&receiptID, &stored, &previous, &entryHash); err != nil || stored != string(raw) || receiptID != r.ReceiptID ||
			entryHash != erasureJournalDigest(previous, stored) {
			return result, erasureJournalUnavailable()
		}
	} else {
		entryHash = erasureJournalDigest(head.Hash, string(raw))
		if err = current(); err != nil {
			return result, err
		}
		if _, err = jg.tx.ExecContext(jwork, `INSERT INTO erasure_journal_receipts VALUES(?,?,?,?,?)`, r.Sequence, r.ReceiptID, string(raw), head.Hash, entryHash); err != nil {
			return result, err
		}
	}
	if err = knowledgeFault("erasure_retention_before_commit"); err != nil {
		return result, err
	}
	if err = current(); err != nil {
		return result, err
	}
	if err = jg.commit(); err != nil {
		return result, err
	}
	if err = knowledgeFault("erasure_retention_after_commit"); err != nil {
		return result, err
	}
	if err = current(); err != nil {
		return result, err
	}
	if err = jg.close(); err != nil {
		return result, err
	}
	if err = journal.Close(); err != nil {
		return result, err
	}
	if create {
		if err = secureSnapshotFile(journalPath); err != nil {
			return result, err
		}
		if err = current(); err != nil {
			return result, err
		}
		if err = publishErasureJournal(journalPath, path); err != nil {
			return result, err
		}
	}
	if err = knowledgeFault("erasure_retention_after_publication"); err != nil {
		return result, err
	}
	if err = current(); err != nil {
		return result, err
	}
	return erasureRetentionReceipt{
		CoreID: r.CoreID, ReceiptID: r.ReceiptID, EntryHash: entryHash, Sequence: r.Sequence,
	}, nil
}
