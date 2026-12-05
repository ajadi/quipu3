package store

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"time"

	"github.com/ajadi/quipu3/internal/domain"
	"github.com/mattn/go-sqlite3"
)

// The open descriptor remains owned by the report until publication finishes.
// File identity checks complement the authenticated snapshot hash; a path alone
// never grants authority to disclose findings or historical source metadata.
type soloIntegrityReportArtifact struct {
	db                   *sql.DB
	conn                 *sql.Conn
	tx                   *sql.Tx
	sqlRetirementStarted bool
	sqlRetirementErr     error
	receiptCutoff        int64
	file                 *os.File
	path                 string
	info                 os.FileInfo
	imagePath            string
	imageDirectory       string
	imageFile            *os.File
	imageInfo            os.FileInfo
}

func soloIntegrityReportOpenArtifact(ctx context.Context, root string, witness soloIntegrityJobWitness) (_ *soloIntegrityReportArtifact, err error) {
	path := witness.Snapshot.Artifact
	if !filepath.IsAbs(root) || filepath.Clean(root) != root || !filepath.IsAbs(path) || filepath.Clean(path) != path || filepath.Dir(path) != root || witness.Snapshot.Bytes <= 0 || witness.Snapshot.Bytes > 1<<30 || len(witness.Snapshot.SHA256) != 64 {
		return nil, soloIntegrityJobFailure()
	}
	if _, err := hex.DecodeString(witness.Snapshot.SHA256); err != nil {
		return nil, soloIntegritySafeWorkError(ctx, err, soloIntegrityJobFailure())
	}
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 || info.Size() != witness.Snapshot.Bytes {
		return nil, soloIntegritySafeWorkError(ctx, err, soloIntegrityJobFailure())
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	a := &soloIntegrityReportArtifact{file: f, path: path, info: info}
	defer func() {
		if err != nil {
			err = errors.Join(err, a.close())
		}
	}()
	if err = a.fence(ctx); err != nil {
		return nil, err
	}
	// SQLite must read the bytes authenticated here, rather than reopening the
	// caller-visible pathname after hashing it. The private directory belongs
	// only to this report and survives through publication and its final fence.
	a.imageDirectory, err = os.MkdirTemp(root, ".quipu-report-")
	if err != nil {
		return nil, err
	}
	a.imagePath = filepath.Join(a.imageDirectory, "image.db")
	image, err := os.OpenFile(a.imagePath, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return nil, err
	}
	defer func() {
		if image != nil {
			err = errors.Join(err, image.Close())
		}
	}()
	h := sha256.New()
	buffer := make([]byte, 64<<10)
	var total int64
	for {
		if err = soloIntegrityContextError(ctx); err != nil {
			return nil, err
		}
		n, readErr := f.Read(buffer)
		if n > 0 {
			total += int64(n)
			if total > witness.Snapshot.Bytes {
				return nil, soloIntegrityJobFailure()
			}
			_, _ = h.Write(buffer[:n])
			if _, err = image.Write(buffer[:n]); err != nil {
				return nil, err
			}
		}
		if readErr == io.EOF {
			break
		}
		if readErr != nil {
			return nil, readErr
		}
	}
	if total != witness.Snapshot.Bytes || hex.EncodeToString(h.Sum(nil)) != witness.Snapshot.SHA256 {
		return nil, soloIntegrityJobFailure()
	}
	if err = a.fence(ctx); err != nil {
		return nil, err
	}
	if err = image.Close(); err != nil {
		image = nil
		return nil, err
	}
	image = nil
	if err = os.Chmod(a.imagePath, 0400); err != nil {
		return nil, err
	}
	a.imageFile, err = os.Open(a.imagePath)
	if err != nil {
		return nil, err
	}
	a.imageInfo, err = a.imageFile.Stat()
	if err != nil {
		return nil, err
	}
	return a, nil
}

func (a *soloIntegrityReportArtifact) fence(ctx context.Context) error {
	if err := soloIntegrityContextError(ctx); err != nil {
		return err
	}
	if deadline, ok := ctx.Deadline(); ok && !time.Now().Before(deadline) {
		return context.DeadlineExceeded
	}
	if a == nil || a.file == nil {
		return soloIntegrityJobFailure()
	}
	opened, err := a.file.Stat()
	if err != nil {
		return err
	}
	named, err := os.Lstat(a.path)
	if err != nil {
		return err
	}
	if !named.Mode().IsRegular() || named.Mode()&os.ModeSymlink != 0 || !os.SameFile(a.info, opened) || !os.SameFile(a.info, named) || opened.Size() != a.info.Size() || named.Size() != a.info.Size() || !opened.ModTime().Equal(a.info.ModTime()) || !named.ModTime().Equal(a.info.ModTime()) {
		return soloIntegrityJobFailure()
	}
	if a.imageFile != nil {
		opened, err = a.imageFile.Stat()
		if err != nil {
			return err
		}
		named, err = os.Lstat(a.imagePath)
		if err != nil {
			return err
		}
		if !named.Mode().IsRegular() || named.Mode()&os.ModeSymlink != 0 || !os.SameFile(a.imageInfo, opened) || !os.SameFile(a.imageInfo, named) || opened.Size() != a.info.Size() || named.Size() != a.info.Size() || !opened.ModTime().Equal(a.imageInfo.ModTime()) || !named.ModTime().Equal(a.imageInfo.ModTime()) {
			return soloIntegrityJobFailure()
		}
	}
	return nil
}

// retireSQL acknowledges this owner's synchronous rollback and connection
// closure. ErrTxDone/ErrConnDone may describe competing cleanup still in flight;
// they cannot certify retirement. A failed attempt cannot become successful on
// a repeated call merely because a handle has since been marked done.
func (a *soloIntegrityReportArtifact) retireSQL() error {
	if a == nil {
		return soloIntegrityJobFailure()
	}
	if a.sqlRetirementStarted {
		return a.sqlRetirementErr
	}
	a.sqlRetirementStarted = true
	a.sqlRetirementErr = soloIntegrityJobFailure()
	if a.tx == nil || a.conn == nil || a.db == nil {
		return a.sqlRetirementErr
	}
	if err := a.tx.Rollback(); err != nil {
		a.sqlRetirementErr = errors.Join(a.sqlRetirementErr, err)
		return a.sqlRetirementErr
	}
	a.tx = nil
	if err := a.conn.Close(); err != nil {
		a.sqlRetirementErr = errors.Join(a.sqlRetirementErr, err)
		return a.sqlRetirementErr
	}
	a.conn = nil
	if err := a.db.Close(); err != nil {
		a.sqlRetirementErr = errors.Join(a.sqlRetirementErr, err)
		return a.sqlRetirementErr
	}
	a.db = nil
	a.sqlRetirementErr = nil
	return nil
}

func (a *soloIntegrityReportArtifact) close() error {
	if a == nil {
		return nil
	}
	var err error
	if a.tx != nil {
		err = a.tx.Rollback()
		if errors.Is(err, sql.ErrTxDone) {
			err = nil
		}
		a.tx = nil
	}
	if a.conn != nil {
		closeErr := a.conn.Close()
		if errors.Is(closeErr, sql.ErrConnDone) {
			closeErr = nil // cancellation already discarded the snapshot connection
		}
		err = errors.Join(err, closeErr)
		a.conn = nil
	}
	if a.db != nil {
		err = errors.Join(err, a.db.Close())
		a.db = nil
	}
	if a.file != nil {
		err = errors.Join(err, a.file.Close())
		a.file = nil
	}
	if a.imageFile != nil {
		err = errors.Join(err, a.imageFile.Close())
		a.imageFile = nil
	}
	if a.imagePath != "" {
		if e := os.Chmod(a.imagePath, 0600); e != nil && !errors.Is(e, os.ErrNotExist) {
			err = errors.Join(err, e)
		}
		if e := os.Remove(a.imagePath); e != nil && !errors.Is(e, os.ErrNotExist) {
			err = errors.Join(err, e)
		}
		a.imagePath = ""
	}
	if a.imageDirectory != "" {
		if e := os.Remove(a.imageDirectory); e != nil && !errors.Is(e, os.ErrNotExist) {
			err = errors.Join(err, e)
		}
		a.imageDirectory = ""
	}
	return err
}

// Resolve only a sealed integrity.start identity. This is a read operation:
// historical WRITE grants do not replace current GET/HISTORY source authority.
func (s *Store) soloIntegrityReportResolve(ctx context.Context, live *sql.Tx, owner soloIntakeAdmission, jobID, artifactID string) (*soloIntegrityReportArtifact, soloIntegrityJobWitness, time.Time, error) {
	// Restore callers keep the original strict erased-source barrier.
	return s.soloIntegrityResolveReport(ctx, live, owner, jobID, artifactID, false)
}

func (s *Store) soloIntegrityReadOnlyReportResolve(ctx context.Context, live *sql.Tx, owner soloIntakeAdmission, jobID string) (*soloIntegrityReportArtifact, soloIntegrityJobWitness, time.Time, error) {
	return s.soloIntegrityResolveReport(ctx, live, owner, jobID, "", true)
}

// Install only the existing pure retained-copy identity function, needed by
// native cleanup queries. This read-only connection gets no Store writer hooks.
func soloIntegrityReportArtifactConnection(raw any) error {
	native, ok := raw.(*sqlite3.SQLiteConn)
	if !ok {
		return soloIntegrityJobFailure()
	}
	native.SetLimit(sqlite3.SQLITE_LIMIT_LENGTH, 131072)
	return native.RegisterFuncInnocuous("quipu_erasure_copy_id", erasureRetainedCopyID)
}

func (s *Store) soloIntegrityResolveReport(ctx context.Context, live *sql.Tx, owner soloIntakeAdmission, jobID, artifactID string, erasedMetadata bool) (_ *soloIntegrityReportArtifact, w soloIntegrityJobWitness, expiry time.Time, err error) {
	if w, err = s.soloIntegrityReportIdentity(ctx, live, owner, jobID, artifactID); err != nil {
		return nil, w, expiry, err
	}
	configuration, e := s.soloIntegrityDeliverySettings()
	if e != nil {
		return nil, w, expiry, e
	}
	a, e := soloIntegrityReportOpenArtifact(ctx, configuration.artifacts, w)
	if e != nil {
		return nil, w, expiry, e
	}
	expiry, err = s.soloIntegrityReportAttach(ctx, live, owner, a, erasedMetadata)
	if err != nil {
		return nil, w, expiry, err
	}
	return a, w, expiry, nil
}

// soloIntegrityReportIdentity authenticates the sealed integrity.start identity
// and decodes its witness. It reads no artifact bytes.
func (s *Store) soloIntegrityReportIdentity(ctx context.Context, live *sql.Tx, owner soloIntakeAdmission, jobID, artifactID string) (w soloIntegrityJobWitness, err error) {
	if (jobID == "" && artifactID == "") || (jobID != "" && domain.ValidateSoloID(jobID) != nil) || (artifactID != "" && domain.ValidateSoloID(artifactID) != nil) {
		return w, soloIntegrityJobFailure()
	}
	var count int
	var malformed bool
	where := ` FROM solo_integrity_jobs j JOIN solo_commands c USING(command_id) WHERE c.operation='integrity.start' AND c.core_id=? AND c.principal=? AND c.binding_kind='local' AND c.binding_id=? AND c.project_scope=? AND (?='' OR j.job_id=?) AND (?='' OR j.artifact_id=?)`
	params := []any{s.identity, owner.principal, owner.binding, owner.selector.CurrentProject, jobID, jobID, artifactID, artifactID}
	if err = live.QueryRowContext(ctx, `SELECT count(*),coalesce(max(length(CAST(j.command_id AS BLOB))<>36 OR length(CAST(j.witness_payload_id AS BLOB))<>36 OR length(CAST(j.artifact_id AS BLOB))<>36 OR length(CAST(j.artifact_digest AS BLOB))<>64),0)`+where, params...).Scan(&count, &malformed); err != nil {
		return w, err
	}
	if count != 1 || malformed {
		return w, soloIntegrityJobFailure()
	}
	var command, payload, artifact, sha string
	var size int64
	var retired bool
	if err = live.QueryRowContext(ctx, `SELECT j.command_id,j.witness_payload_id,j.artifact_id,j.artifact_digest,j.artifact_bytes,`+soloIntegrityArtifactRetiredSQL+where, append([]any{""}, params...)...).Scan(&command, &payload, &artifact, &sha, &size, &retired); err != nil {
		return w, err
	}
	if retired {
		return w, soloIntegrityJobFailure()
	}
	// Bound every command role before any payload is decoded.
	var refs, bad int
	if err = live.QueryRowContext(ctx, `WITH refs(id) AS (SELECT request_payload_id FROM solo_commands WHERE command_id=? UNION ALL SELECT result_payload_id FROM solo_command_steps WHERE command_id=? UNION ALL SELECT postcondition_payload_id FROM solo_command_steps WHERE command_id=?) SELECT count(*),coalesce(sum(CASE WHEN p.payload_id IS NULL OR p.payload_state!='present' OR length(CAST(p.content AS BLOB)) NOT BETWEEN 1 AND 65536 OR EXISTS(SELECT 1 FROM solo_payload_sources x WHERE x.payload_id=r.id) THEN 1 ELSE 0 END),0) FROM refs r LEFT JOIN solo_payloads p ON p.payload_id=r.id`, command, command, command).Scan(&refs, &bad); err != nil {
		return w, err
	}
	if refs != 3 || bad != 0 {
		return w, soloIntegrityJobFailure()
	}
	if err = s.soloIntegrityReportDecode(ctx, live, owner, payload, &w); err != nil {
		return w, err
	}
	if (w.Version != "solo-integrity-witness/v1" && w.Version != "solo-integrity-witness/v2") || w.ArtifactID != artifact || w.Snapshot.SHA256 != sha || w.Snapshot.Bytes != size || size <= 0 || size > soloIntegritySnapshotLimit || w.Snapshot.CoreID != s.identity || w.Snapshot.SchemaVersion != SchemaVersion || !soloIntegrityHex(sha) || !soloIntegrityHex(w.WitnessDigest) || !reflect.DeepEqual(w.Snapshot.Cursor, SoloIntegrityScanCursor{Phase: "sqlite"}) || (w.Version == "solo-integrity-witness/v1" && w.Resume != nil) || (w.Version == "solo-integrity-witness/v2" && (w.Resume == nil || !soloIntegritySnapshotReceiptVersionSupported(w.Resume.Receipt.Version))) {
		return w, soloIntegrityJobFailure()
	}
	if w.Resume != nil {
		// Check the saved receipt unchanged. Historical format support does not
		// permit relabeling or replacing the logical catalog behind its seal.
		raw, e := json.Marshal(w.Resume.Receipt)
		if e != nil || soloDigest(raw) != w.WitnessDigest {
			return w, soloIntegrityJobFailure()
		}
	}
	if err = s.soloIntegrityReportCommand(ctx, live, owner, command, "integrity.start", payload, w); err != nil {
		return w, err
	}
	return w, nil
}

// soloIntegrityReportAttach opens SQLite on an authenticated private image and
// proves the report's source authority against the live store. On failure the
// artifact is closed.
func (s *Store) soloIntegrityReportAttach(ctx context.Context, live *sql.Tx, owner soloIntakeAdmission, a *soloIntegrityReportArtifact, erasedMetadata bool) (expiry time.Time, err error) {
	defer func() {
		if err != nil {
			err = errors.Join(err, a.close())
		}
	}()
	if err = s.soloIntegrityReportAttachOpen(ctx, a); err != nil {
		return expiry, err
	}
	return s.soloIntegrityReportAttachVerify(ctx, live, owner, a, erasedMetadata)
}

// soloIntegrityReportAttachOpen opens the authenticated private image once.
// It touches only that image; a repeated call finds it open.
func (s *Store) soloIntegrityReportAttachOpen(ctx context.Context, a *soloIntegrityReportArtifact) (err error) {
	if a != nil && a.sqlRetirementStarted {
		return soloIntegrityJobFailure()
	}
	if a == nil {
		return soloIntegrityJobFailure()
	}
	if a.tx != nil {
		return nil
	}
	if a.db != nil {
		return soloIntegrityJobFailure()
	}
	a.db, err = sql.Open("sqlite3", sqliteFileURI(a.imagePath, url.Values{"mode": {"ro"}, "immutable": {"1"}, "_busy_timeout": {"0"}}))
	if err != nil {
		return err
	}
	a.db.SetMaxOpenConns(1)
	a.conn, err = a.db.Conn(ctx)
	if err != nil {
		return err
	}
	if err = a.conn.Raw(soloIntegrityReportArtifactConnection); err != nil {
		return err
	}
	if _, err = a.conn.ExecContext(ctx, "PRAGMA query_only=ON; PRAGMA cache_size=-4096; PRAGMA temp_store=MEMORY; PRAGMA trusted_schema=OFF"); err != nil {
		return err
	}
	var application, version int
	if err = a.conn.QueryRowContext(ctx, "PRAGMA application_id").Scan(&application); err != nil {
		return err
	}
	if err = a.conn.QueryRowContext(ctx, "PRAGMA user_version").Scan(&version); err != nil {
		return err
	}
	if application != ApplicationID || version != SchemaVersion {
		return soloIntegrityJobFailure()
	}
	var objects, bytes int64
	if err = a.conn.QueryRowContext(ctx, `SELECT count(*),coalesce(sum(length(CAST(type AS BLOB))+length(CAST(name AS BLOB))+length(CAST(tbl_name AS BLOB))+length(CAST(coalesce(sql,'') AS BLOB))),0) FROM sqlite_schema`).Scan(&objects, &bytes); err != nil {
		return err
	}
	if objects > cutoverMaxSchemaObjects || bytes > 2<<20 {
		return soloIntegrityJobFailure()
	}
	if err = verifyCutoverSchemaMode(ctx, a.conn, version, true); err != nil {
		return err
	}
	if err = verifyLedger(ctx, a.conn, migrations); err != nil {
		return err
	}
	a.tx, err = a.conn.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return err
	}
	var core string
	if err = a.tx.QueryRowContext(ctx, `SELECT core_id FROM core_metadata WHERE singleton=1`).Scan(&core); err != nil {
		return err
	}
	if core != s.identity {
		return soloIntegrityJobFailure()
	}
	if err = a.tx.QueryRowContext(ctx, `SELECT MAX((SELECT COALESCE(MAX(sequence),0) FROM erasure_receipts),(SELECT COALESCE(MAX(sequence),0) FROM erasure_restore_history))`).Scan(&a.receiptCutoff); err != nil {
		return err
	}
	if hooks, _ := ctx.Value(soloIntegrityOperationHooksKey{}).(*soloIntegrityOperationHooks); hooks != nil && hooks.reportArtifactOpened != nil {
		return hooks.reportArtifactOpened(ctx, a)
	}
	return nil
}

// soloIntegrityReportAttachVerify proves the opened image's retained sources
// and atoms disclosable under live authority. Under an integrity observer it
// runs in bounded units (soloReportBudget); each unit re-enters it.
func (s *Store) soloIntegrityReportAttachVerify(ctx context.Context, live *sql.Tx, owner soloIntakeAdmission, a *soloIntegrityReportArtifact, erasedMetadata bool) (expiry time.Time, err error) {
	if a == nil || a.tx == nil {
		return expiry, soloIntegrityJobFailure()
	}
	expiry, err = s.soloIntegrityReportSourceAuthorityMode(ctx, live, a.tx, owner, erasedMetadata)
	if err != nil {
		return expiry, err
	}
	if hooks, _ := ctx.Value(soloIntegrityOperationHooksKey{}).(*soloIntegrityOperationHooks); hooks != nil && hooks.reportSourceDone != nil {
		if err = hooks.reportSourceDone(ctx); err != nil {
			return expiry, err
		}
	}
	atomExpiry, err := s.soloIntegrityReportAtomAuthority(ctx, live, a.tx, owner)
	if err != nil {
		return expiry, err
	}
	if atomExpiry.Before(expiry) {
		expiry = atomExpiry
	}
	if err = a.fence(ctx); err != nil {
		return expiry, err
	}
	return expiry, nil
}
