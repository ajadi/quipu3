package store

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/ajadi/quipu3/internal/domain"
)

const (
	soloIntegrityStagingPrefix = ".quipu-integrity-"
	soloIntegrityStagingSuffix = ".staging"
	soloIntegritySweepEntries  = 4096
	soloIntegrityRequestLimit  = 64 << 10
)

// A job is terminal once a step completed or failed, or its latest page
// recorded no next cursor. Derived only from immutable rows (alias j). The
// last range body is parsed only after native type, size and JSON-validity
// guards. CASE evaluates its branches in order (AND does not), so an oversized
// or malformed body reads as not terminal and is never parsed.
const soloIntegrityJobTerminalSQL = `(EXISTS(SELECT 1 FROM solo_integrity_steps s WHERE s.job_id=j.job_id AND s.state IN('complete','failed'))
 OR EXISTS(SELECT 1 FROM solo_integrity_steps s JOIN solo_payloads p ON p.payload_id=s.range_payload_id
  WHERE s.job_id=j.job_id AND s.step=(SELECT max(x.step) FROM solo_integrity_steps x WHERE x.job_id=j.job_id)
  AND p.payload_state='present' AND CASE WHEN typeof(p.content)<>'text' THEN 0
   WHEN length(CAST(p.content AS BLOB)) NOT BETWEEN 1 AND 65536 THEN 0
   WHEN NOT json_valid(p.content) THEN 0
   ELSE json_type(p.content,'$.value.Next') IS 'null' END))`

// One bind: the erasure receipt whose physical cleanup is in progress, or "".
// A superseded terminal job is retired. While receipt ? is still in payloads
// or compact every artifact is retired: a job started after the erasure but
// before its cleanup may hold erased bytes. Once a receipt reaches backups,
// only jobs created up to that progress time are retired, even when ? is bound
// to it, so a concurrent advance cannot make a stale sweep retire live
// post-backups artifacts; over-retirement before backups is the fail-closed
// direction. created_at and updated_at are both Unix microseconds.
//
// The `j.created_at<=g.updated_at` branch treats updated_at as the time the
// receipt reached backups. No code performs backups->complete yet. The slice
// that adds that transition moves updated_at to >= backup_expiry_at (see
// erasure_gc_progress in migrations/038_erasure_ledger.sql), so it must record
// a dedicated backups-reached timestamp and change this predicate; otherwise
// live post-backups jobs would be retired.
const soloIntegrityArtifactRetiredSQL = `((` + soloIntegrityJobTerminalSQL + ` AND EXISTS(SELECT 1 FROM solo_integrity_jobs k WHERE k.created_at>j.created_at OR (k.created_at=j.created_at AND k.job_id>j.job_id)))
 OR EXISTS(SELECT 1 FROM erasure_receipts r JOIN erasure_gc g ON g.receipt_id=r.receipt_id WHERE (r.receipt_id=? AND g.phase IN('payloads','compact')) OR (g.phase IN('backups','complete') AND j.created_at<=g.updated_at)))`

// An unfinished, unretired job holds the store's single integrity slot. One
// bind: the retired predicate's receipt ("" outside erasure cleanup). The start
// gate and the job writer share it so the two checks cannot drift.
const soloIntegrityJobActiveSQL = `EXISTS(SELECT 1 FROM solo_integrity_jobs j WHERE NOT ` + soloIntegrityJobTerminalSQL + ` AND NOT ` + soloIntegrityArtifactRetiredSQL + `)`

type soloIntegrityArtifactName struct{ ID, Staging, Final string }

type soloIntegritySweep struct {
	Retired, Published, Orphans, Remnants, Unknown, Conflicts, Busy, Pending int
}

func soloIntegrityArtifactIDValid(id string) bool {
	if len(id) != 36 {
		return false
	}
	for i := 0; i < len(id); i++ {
		c := id[i]
		switch i {
		case 8, 13, 18, 23:
			if c != '-' {
				return false
			}
		default:
			if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
				return false
			}
		}
	}
	return true
}

func soloIntegrityArtifactNames(root, id string) (soloIntegrityArtifactName, error) {
	if !filepath.IsAbs(root) || filepath.Clean(root) != root || !soloIntegrityArtifactIDValid(id) {
		return soloIntegrityArtifactName{}, soloIntegrityJobFailure()
	}
	return soloIntegrityArtifactName{ID: id, Staging: filepath.Join(root, soloIntegrityStagingPrefix+id+soloIntegrityStagingSuffix), Final: filepath.Join(root, id+".db")}, nil
}

func soloIntegrityArtifactConflict() error {
	return domain.Fail("conflict", "integrity artifact differs from its job")
}

func soloIntegrityArtifactConflicted(err error) bool {
	var d *domain.Error
	return errors.As(err, &d) && d.Code == "conflict"
}

const soloIntegrityVerifyChunk = 8 << 20

func soloIntegrityArtifactVerify(ctx context.Context, path string, size int64, sha string) (os.FileInfo, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || info.Size() != size {
		return nil, soloIntegrityArtifactConflict()
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	opened, err := f.Stat()
	if err != nil {
		return nil, errors.Join(err, f.Close())
	}
	if !os.SameFile(info, opened) || opened.Size() != size {
		return nil, errors.Join(soloIntegrityArtifactConflict(), f.Close())
	}
	hash := sha256.New()
	limited := io.LimitReader(f, size+1)
	var n int64
	for {
		if err = ctx.Err(); err != nil {
			break
		}
		m, e := io.CopyN(hash, limited, soloIntegrityVerifyChunk)
		n += m
		if e != nil {
			if !errors.Is(e, io.EOF) {
				err = e
			}
			break
		}
	}
	if err = errors.Join(err, f.Close()); err != nil {
		return nil, err
	}
	if n != size || hex.EncodeToString(hash.Sum(nil)) != sha {
		return nil, soloIntegrityArtifactConflict()
	}
	return info, nil
}

func soloIntegrityArtifactRemove(path string, verified os.FileInfo) error {
	info, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if verified == nil || !os.SameFile(info, verified) {
		return soloIntegrityArtifactConflict()
	}
	return os.Remove(path)
}

// Publication is a no-replace hard link of a verified staging file; an
// existing final name is accepted only when it is the same file. A missing
// staging name is already published when the final name verifies.
func soloIntegrityArtifactPublish(ctx context.Context, n soloIntegrityArtifactName, size int64, sha string) error {
	staged, err := soloIntegrityArtifactVerify(ctx, n.Staging, size, sha)
	if errors.Is(err, os.ErrNotExist) {
		if _, e := soloIntegrityArtifactVerify(ctx, n.Final, size, sha); e != nil {
			return errors.Join(err, e)
		}
		return nil
	}
	if err != nil {
		return err
	}
	if err = os.Link(n.Staging, n.Final); err != nil {
		if !errors.Is(err, os.ErrExist) {
			return err
		}
		final, e := os.Lstat(n.Final)
		if e != nil {
			return errors.Join(err, e)
		}
		if !os.SameFile(staged, final) {
			return soloIntegrityArtifactConflict()
		}
	}
	if err = knowledgeFault("integrity_artifact_after_link"); err != nil {
		return err
	}
	return soloIntegrityArtifactRemove(n.Staging, staged)
}

// The artifact directory must support hard links for no-replace publication.
func soloIntegrityArtifactProbe(root string) error {
	probe := filepath.Join(root, soloIntegrityStagingPrefix+"probe")
	link := probe + ".link"
	for _, p := range []string{link, probe} {
		if err := os.Remove(p); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	f, err := os.OpenFile(probe, os.O_RDWR|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	if err = f.Close(); err != nil {
		return errors.Join(err, os.Remove(probe))
	}
	err = os.Link(probe, link)
	if err != nil {
		err = domain.Fail("unavailable", "integrity artifact directory lacks hard links")
	} else {
		err = os.Remove(link)
	}
	return errors.Join(err, os.Remove(probe))
}

type soloIntegritySweepQuery interface {
	QueryRowContext(context.Context, string, ...any) *sql.Row
}

func soloIntegrityStoreHeader(path string, info os.FileInfo) bool {
	if info.Size() == 0 {
		return true
	}
	f, err := os.Open(path)
	if err != nil {
		return false
	}
	defer f.Close()
	header := make([]byte, 72)
	if _, err = io.ReadFull(f, header); err != nil {
		return false
	}
	return bytes.Equal(header[:16], []byte("SQLite format 3\x00")) && binary.BigEndian.Uint32(header[68:72]) == ApplicationID
}

// The caller holds s.authority as writer, so no start, step, report or restore
// uses the directory while it is swept.
func (s *Store) soloIntegrityArtifactSweep(ctx context.Context, q soloIntegritySweepQuery, root, receipt string) (soloIntegritySweep, error) {
	var out soloIntegritySweep
	dir, err := os.Open(root)
	if err != nil {
		return out, err
	}
	entries, err := dir.ReadDir(soloIntegritySweepEntries + 1)
	if err = errors.Join(err, dir.Close()); err != nil && !errors.Is(err, io.EOF) {
		return out, err
	}
	if len(entries) > soloIntegritySweepEntries {
		entries = entries[:soloIntegritySweepEntries]
		out.Pending++
	}
	type jobRow struct {
		found, retired bool
		bytes          int64
		digest         string
	}
	lookup := func(id string) (jobRow, error) {
		var r jobRow
		e := q.QueryRowContext(ctx, `SELECT artifact_bytes,artifact_digest,`+soloIntegrityArtifactRetiredSQL+` FROM solo_integrity_jobs j WHERE artifact_id=?`, receipt, id).Scan(&r.bytes, &r.digest, &r.retired)
		if errors.Is(e, sql.ErrNoRows) {
			return r, nil
		}
		r.found = e == nil
		return r, e
	}
	// Only a proven content/identity conflict is a conflict; any other I/O
	// failure is retryable and leaves the entry pending.
	failed := func(e error) {
		if soloIntegrityArtifactConflicted(e) {
			out.Conflicts++
			return
		}
		out.Busy++
		out.Pending++
	}
	remove := func(path string, info os.FileInfo, counter *int) {
		if e := soloIntegrityArtifactRemove(path, info); e != nil && !errors.Is(e, os.ErrNotExist) {
			failed(e)
			return
		}
		*counter++
	}
	retire := func(path string, r jobRow) {
		info, e := soloIntegrityArtifactVerify(ctx, path, r.bytes, r.digest)
		switch {
		case errors.Is(e, os.ErrNotExist):
		case e != nil:
			failed(e)
		default:
			remove(path, info, &out.Retired)
		}
	}
	for _, entry := range entries {
		if err = ctx.Err(); err != nil {
			return out, err
		}
		name := entry.Name()
		path := filepath.Join(root, name)
		info, e := os.Lstat(path)
		if errors.Is(e, os.ErrNotExist) {
			continue
		}
		if e != nil {
			failed(e)
			continue
		}
		regular := info.Mode().IsRegular()
		staged := strings.TrimSuffix(strings.TrimPrefix(name, soloIntegrityStagingPrefix), soloIntegrityStagingSuffix)
		journal := strings.TrimSuffix(strings.TrimPrefix(name, soloIntegrityStagingPrefix), soloIntegrityStagingSuffix+"-journal")
		switch {
		case regular && strings.HasSuffix(name, ".db") && soloIntegrityArtifactIDValid(strings.TrimSuffix(name, ".db")):
			r, e := lookup(strings.TrimSuffix(name, ".db"))
			if e != nil {
				return out, e
			}
			if !r.found {
				out.Unknown++
			} else if r.retired {
				retire(path, r)
			}
		case regular && name == soloIntegrityStagingPrefix+staged+soloIntegrityStagingSuffix && soloIntegrityArtifactIDValid(staged):
			r, e := lookup(staged)
			if e != nil {
				return out, e
			}
			switch {
			case !r.found && soloIntegrityStoreHeader(path, info):
				remove(path, info, &out.Orphans)
			case !r.found:
				out.Unknown++
			case r.retired:
				retire(path, r)
			default:
				n, e := soloIntegrityArtifactNames(root, staged)
				if e != nil {
					return out, e
				}
				final, fe := os.Lstat(n.Final)
				switch {
				case errors.Is(fe, os.ErrNotExist):
					if _, ve := soloIntegrityArtifactVerify(ctx, path, r.bytes, r.digest); ve != nil {
						failed(ve)
					} else if pe := soloIntegrityArtifactPublish(ctx, n, r.bytes, r.digest); pe != nil {
						failed(pe)
					} else {
						out.Published++
					}
				case fe != nil:
					failed(fe)
				case os.SameFile(final, info):
					remove(path, info, &out.Published)
				default:
					out.Conflicts++
				}
			}
		case regular && name == soloIntegrityStagingPrefix+journal+soloIntegrityStagingSuffix+"-journal" && soloIntegrityArtifactIDValid(journal):
			r, e := lookup(journal)
			if e != nil {
				return out, e
			}
			if r.found {
				out.Unknown++
			} else {
				remove(path, info, &out.Orphans)
			}
		case regular && strings.HasPrefix(name, "integrity-request-") && strings.HasSuffix(name, ".json") && info.Size() <= soloIntegrityRequestLimit:
			remove(path, info, &out.Remnants)
		case info.IsDir() && strings.HasPrefix(name, ".quipu-report-"):
			switch s.soloIntegrityReportRemnant(path) {
			case soloIntegrityReportRemoved:
				out.Remnants++
			case soloIntegrityReportBusy:
				out.Busy++
				out.Pending++
			default:
				out.Unknown++
			}
		default:
			out.Unknown++
		}
	}
	return out, nil
}

type soloIntegrityReportState int

const (
	soloIntegrityReportUnknown soloIntegrityReportState = iota
	soloIntegrityReportRemoved
	soloIntegrityReportBusy
)

// Removes a report directory that is empty or contains only image.db.
func (s *Store) soloIntegrityReportRemnant(dir string) soloIntegrityReportState {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return soloIntegrityReportBusy
	}
	if len(entries) == 1 && entries[0].Name() == "image.db" {
		path := filepath.Join(dir, "image.db")
		info, err := os.Lstat(path)
		if err != nil {
			return soloIntegrityReportBusy
		}
		if !info.Mode().IsRegular() {
			return soloIntegrityReportUnknown
		}
		if os.Chmod(path, 0o600) != nil || soloIntegrityArtifactRemove(path, info) != nil {
			return soloIntegrityReportBusy
		}
	} else if len(entries) != 0 {
		return soloIntegrityReportUnknown
	}
	if os.Remove(dir) != nil {
		return soloIntegrityReportBusy
	}
	return soloIntegrityReportRemoved
}

func (s *Store) soloIntegrityArtifactMaintain(ctx context.Context, root string) (soloIntegritySweep, error) {
	if err := s.erasureLock(ctx); err != nil {
		return soloIntegritySweep{}, err
	}
	defer s.authority.Unlock()
	return s.soloIntegrityArtifactSweep(ctx, s.db, root, "")
}

// The bounded erasure step cannot hash large artifacts, so this sweep runs
// before it with its own budget and treats every artifact as retired while
// receipt is being cleaned.
func (s *Store) soloIntegrityArtifactMaintainReceipt(parent context.Context, root, receipt string) (soloIntegritySweep, error) {
	ctx, cancel := context.WithTimeout(parent, 10*time.Second)
	defer cancel()
	if err := s.erasureLock(ctx); err != nil {
		return soloIntegritySweep{}, err
	}
	defer s.authority.Unlock()
	return s.soloIntegrityArtifactSweep(ctx, s.db, root, receipt)
}

// Only a parent cancellation or a proven replacement is fatal. Any other sweep
// failure leaves a retire-due name that the physical step reports as busy.
// Delivery settings are read before the authority lock is taken.
func (s *Store) soloIntegrityArtifactRetireReceipt(parent context.Context, receipt string) error {
	cfg, err := s.soloIntegrityDeliverySettings()
	if err != nil || cfg.artifacts == "" {
		return nil
	}
	sweep, _ := s.soloIntegrityArtifactMaintainReceipt(parent, cfg.artifacts, receipt)
	if err = parent.Err(); err != nil {
		return err
	}
	// sweep.Busy and sweep.Pending stay non-fatal on purpose: every busy entry
	// is a retire-due artifact or staging name, a report remnant, or an over-cap
	// directory, and the physical step's name check reports each as busy.
	if sweep.Conflicts > 0 {
		return domain.Fail("conflict", "integrity artifact was replaced; physical cleanup withheld")
	}
	return nil
}
