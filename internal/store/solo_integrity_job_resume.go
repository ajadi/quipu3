package store

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"time"

	"github.com/ajadi/quipu3/internal/domain"
	"github.com/ajadi/quipu3/internal/scopepolicy"
	"github.com/ajadi/quipu3/internal/soloworker"
)

// Resume supports continuity of an already exhaustively admitted physical copy,
// not a fresh copy and not a changed authority graph. The seal is published only
// in the canonical integrity.start payload by the real snapshot producer.
type soloIntegrityResumeSeal struct {
	Owner, Binding, Kind  string
	Selector              scopepolicy.Selector
	Receipt               soloIntegritySnapshotReceipt
	ConfigurationRevision int64
	ConfigurationDigest   string
	GrantHorizon          time.Time
	Availability          []int64
}

// Lifecycle/GC/restore publications narrow availability even when they do not
// advance policy epoch. Retention horizons are separately required empty:
// inactive views and checkpoints permit deletion, so counts cannot seal them.
// This fixed list deliberately excludes ordinary job/session insertion.
var soloIntegrityResumeMarkers = [...]string{
	"source_lifecycle_receipts", "source_retention_receipts",
	"state_retention_checkpoints", "state_retention_views",
	"erasure_receipts", "erasure_authorities", "erasure_objects",
	"erasure_source_roots", "erasure_atom_roots", "erasure_working_context_roots", "erasure_procedure_roots",
	"erasure_restore_audits", "erasure_restore_history", "erasure_restore_roots", "erasure_restore_closures",
	"erasure_payload_redactions", "erasure_copy_redactions", "erasure_atom_redactions",
	"erasure_operational_redactions", "erasure_history_redactions", "erasure_retained_redactions",
	"erasure_vector_scrubs", "erasure_fts_scrubs", "erasure_working_context_redactions",
	"erasure_usage_outcome_redactions", "erasure_procedure_redactions", "solo_payload_redactions",
}

func soloIntegrityWitness(a soloIntegrityJobAdmission) soloIntegrityJobWitness {
	w := soloIntegrityJobWitness{Version: "solo-integrity-witness/v1", ArtifactID: a.ArtifactID, WitnessDigest: a.WitnessDigest, Snapshot: a.Snapshot}
	if a.resumeSeal != nil {
		w.Version, w.Resume = "solo-integrity-witness/v2", a.resumeSeal
	}
	return w
}

func (s *Store) soloIntegrityMintResumeSeal(ctx context.Context, tx *sql.Tx, owner soloIntakeAdmission, receipt soloIntegritySnapshotReceipt) (*soloIntegrityResumeSeal, error) {
	if err := soloOwnerControlBounds(ctx, tx); err != nil {
		return nil, err
	}
	if err := erasureRestoreAvailable(ctx, tx); err != nil {
		return nil, err
	}
	z := &soloIntegrityResumeSeal{Owner: owner.principal, Binding: owner.binding, Kind: owner.kind, Selector: owner.selector, Receipt: receipt}
	var epoch int64
	var configuration string
	if err := tx.QueryRowContext(ctx, `SELECT p.epoch,c.revision,c.configuration FROM policy_state p JOIN authorization_config c USING(singleton) WHERE p.singleton=1`).Scan(&epoch, &z.ConfigurationRevision, &configuration); err != nil {
		return nil, err
	}
	// Every policy-relevant change, including the membership of each ordinary
	// write, advances the epoch the job was minted under. The job then fails
	// closed for good; it is named so a live write is not read as damage
	// (solo-operations-v1, "Supported stores"; TASK-156 narrows it).
	if epoch != receipt.Epoch {
		return nil, soloIntegrityStoreChanged()
	}
	if owner.epoch != epoch {
		return nil, soloIntegrityJobFailure()
	}
	z.ConfigurationDigest = soloDigest([]byte(configuration))
	var policy scopepolicy.Configuration
	if err := json.Unmarshal([]byte(configuration), &policy); err != nil {
		return nil, err
	}
	// Include every active grant, including promotion source references and
	// future-issued grants. This is deliberately more restrictive than selecting
	// one winning grant: time alone must not invalidate any original decision.
	narrow := func(g scopepolicy.Grant) {
		if g.Active && (z.GrantHorizon.IsZero() || g.ExpiresAt.Before(z.GrantHorizon)) {
			z.GrantHorizon = g.ExpiresAt
		}
	}
	for _, g := range policy.Grants {
		narrow(g)
	}
	for _, p := range policy.Promotions {
		narrow(p.Grant)
	}
	if z.GrantHorizon.IsZero() || !time.Now().Before(z.GrantHorizon) {
		return nil, soloIntegrityJobFailure()
	}
	var err error
	z.Availability, err = soloIntegrityResumeAvailability(ctx, tx)
	return z, err
}

func soloIntegrityResumeAvailability(ctx context.Context, tx *sql.Tx) ([]int64, error) {
	z := make([]int64, len(soloIntegrityResumeMarkers)+2)
	for i, table := range soloIntegrityResumeMarkers {
		// table is a hardcoded trusted schema name, never a request field.
		if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM `+table).Scan(&z[i]); err != nil {
			return nil, err
		}
		if (table == "state_retention_checkpoints" || table == "state_retention_views") && z[i] != 0 {
			return nil, soloIntegrityJobFailure()
		}
	}
	// client_grants allows exactly one null→non-null revocation and forbids
	// deletion. Event insertion is not a database trigger, so count revoked rows
	// directly rather than assuming that its audit producer always ran.
	if err := tx.QueryRowContext(ctx, `SELECT count(*),count(revoked_at) FROM client_grants`).Scan(&z[len(z)-2], &z[len(z)-1]); err != nil {
		return nil, err
	}
	return z, ctx.Err()
}

type soloIntegrityResumedJob struct {
	store           *Store
	lease           *leaseTransaction
	admission       soloIntegrityJobAdmission
	job             string
	changes, cookie int64
	cancel          context.CancelFunc
	locked, closed  bool
}

// Callers supply only an authenticated adapter, current write admission and job
// identity. Artifact path and all durable authority come from the sealed server
// witness; v1 witnesses cannot acquire this capability.
func (s *Store) resumeSoloIntegrityJob(ctx context.Context, job string, current func(context.Context) (soloIntakeAdmission, error), admit scopepolicy.Admission) (r *soloIntegrityResumedJob, err error) {
	if current == nil || admit == nil || domain.ValidateSoloID(job) != nil {
		return nil, soloIntegrityJobFailure()
	}
	work, cancel := context.WithCancel(ctx)
	r = &soloIntegrityResumedJob{store: s, job: job, cancel: cancel}
	defer func() {
		if err != nil {
			err = errors.Join(err, r.close())
			r = nil
		}
	}()
	if err = s.lockClientReadAuthority(work); err != nil {
		return r, err
	}
	r.locked = true
	if r.lease, err = s.beginLeaseTransaction(work); err != nil {
		return r, err
	}
	// No source table is read until scalar-bounded exact schema and ledger
	// verification completes. In particular, authentication hydration is later.
	if err = soloIntegrityResumeSchema(work, r.lease.tx); err != nil {
		return r, err
	}
	if err = soloOwnerControlBounds(work, r.lease.tx); err != nil {
		return r, err
	}
	owner, e := current(work)
	if e != nil {
		return r, e
	}
	if owner.token != "" || owner.kind == "client" || owner.principal == "" || owner.binding == "" {
		return r, soloIntegrityJobFailure()
	}
	if err = owner.prepare(work, s, r.lease.tx); err != nil {
		return r, err
	}
	if err = soloIntegrityResumeWriteAdmission(work, admit, owner, job); err != nil {
		return r, err
	}
	if _, err = r.lease.arm(owner.expiresAt); err != nil {
		return r, err
	}
	schema, e := s.soloIntegrityContentSchema(work, r.lease)
	if e != nil {
		return r, e
	}
	var payload string
	var epoch, length int64
	// Bound protected witness bytes before seal/decode. The complete canonical
	// start command is proved again by jobLoad after admission is constructed.
	if err = r.lease.tx.QueryRowContext(work, `SELECT j.witness_payload_id,p.policy_epoch,length(CAST(p.content AS BLOB)) FROM solo_integrity_jobs j JOIN solo_commands c ON c.command_id=j.command_id JOIN solo_payloads p ON p.payload_id=j.witness_payload_id JOIN solo_payload_seals z ON z.payload_id=p.payload_id WHERE j.job_id=? AND c.core_id=? AND c.principal=? AND c.binding_kind='local' AND c.binding_id=? AND c.project_scope=? AND c.operation='integrity.start' AND p.core_id=c.core_id AND p.principal=c.principal AND p.project_scope=c.project_scope AND p.policy_epoch=c.policy_epoch AND z.source_count=0 AND p.payload_state='present' AND NOT EXISTS(SELECT 1 FROM solo_payload_sources x WHERE x.payload_id=p.payload_id)`, job, s.identity, owner.principal, owner.binding, owner.selector.CurrentProject).Scan(&payload, &epoch, &length); err != nil {
		return r, err
	}
	if length <= 0 || length > 64<<10 {
		return r, soloIntegrityJobFailure()
	}
	if err = soloIntegrityJobLive(work, r.lease.tx, job); err != nil {
		return r, err
	}
	var witness soloIntegrityJobWitness
	historical := owner
	historical.epoch = epoch
	if err = s.soloWithdrawalDecode(work, r.lease.tx, historical, payload, &witness); err != nil {
		return r, err
	}
	z := witness.Resume
	if witness.Version != "solo-integrity-witness/v2" || z == nil || !soloIntegritySnapshotReceiptVersionSupported(z.Receipt.Version) || z.Owner != owner.principal || z.Binding != owner.binding || z.Kind != owner.kind || !reflect.DeepEqual(z.Selector, owner.selector) || z.Receipt.Core != s.identity || z.Receipt.Schema != schema.Digest || z.Receipt.Epoch != epoch || !soloIntegrityHex(z.Receipt.Catalog) || !soloIntegrityHex(z.Receipt.UnusedInventory) {
		return r, soloIntegrityJobFailure()
	}
	raw, e := json.Marshal(z.Receipt)
	if e != nil || soloDigest(raw) != witness.WitnessDigest || witness.Snapshot.CoreID != z.Receipt.Core || witness.Snapshot.SchemaVersion != SchemaVersion || witness.Snapshot.Bytes != z.Receipt.Snapshot.Bytes || witness.Snapshot.SHA256 != z.Receipt.Snapshot.SHA256 || !filepath.IsAbs(witness.Snapshot.Artifact) || !reflect.DeepEqual(witness.Snapshot.Cursor, SoloIntegrityScanCursor{Phase: "sqlite"}) {
		return r, soloIntegrityJobFailure()
	}
	r.admission = soloIntegrityJobAdmission{Transaction: r.lease, Owner: owner, Snapshot: witness.Snapshot, ArtifactID: witness.ArtifactID, WitnessDigest: witness.WitnessDigest, CurrentOwner: current, Admission: admit, resumeJob: r, resumeSeal: z, PhysicalProof: r.physicalProof}
	if err = r.lease.tx.QueryRowContext(work, `PRAGMA schema_version`).Scan(&r.cookie); err != nil {
		return r, err
	}
	if err = r.lease.tx.QueryRowContext(work, `SELECT total_changes()`).Scan(&r.changes); err != nil {
		return r, err
	}
	if _, _, err = s.soloIntegrityJobLoad(work, &r.admission, job); err != nil {
		return r, err
	}
	return r, nil
}

func soloIntegrityResumeSchema(ctx context.Context, tx *sql.Tx) error {
	var app, version, count, size int64
	if err := tx.QueryRowContext(ctx, `PRAGMA application_id`).Scan(&app); err != nil {
		return err
	}
	if err := tx.QueryRowContext(ctx, `PRAGMA user_version`).Scan(&version); err != nil {
		return err
	}
	if app != ApplicationID || version != int64(SchemaVersion) {
		return soloIntegrityJobFailure()
	}
	if err := tx.QueryRowContext(ctx, `SELECT count(*),coalesce(sum(length(CAST(type AS BLOB))+length(CAST(name AS BLOB))+length(CAST(tbl_name AS BLOB))+length(CAST(coalesce(sql,'') AS BLOB))),0) FROM sqlite_schema`).Scan(&count, &size); err != nil {
		return err
	}
	if count > cutoverMaxSchemaObjects || size > 2<<20 {
		return soloIntegrityJobFailure()
	}
	if err := verifyCutoverSchemaMode(ctx, tx, SchemaVersion, true); err != nil {
		return err
	}
	return verifyCutoverLedger(ctx, tx, SchemaVersion)
}

func (r *soloIntegrityResumedJob) preflight(ctx context.Context) error {
	if r == nil || r.closed || r.lease == nil || r.lease.closed || r.admission.resumeSeal == nil {
		return soloIntegrityJobFailure()
	}
	if err := r.lease.check(); err != nil {
		return err
	}
	var cookie, changes int64
	if err := r.lease.tx.QueryRowContext(ctx, `SELECT total_changes()`).Scan(&changes); err != nil {
		return err
	}
	if err := r.lease.tx.QueryRowContext(ctx, `PRAGMA schema_version`).Scan(&cookie); err != nil {
		return err
	}
	if changes != r.changes || cookie != r.cookie {
		return soloIntegrityJobFailure()
	}
	if err := soloOwnerControlBounds(ctx, r.lease.tx); err != nil {
		return err
	}
	owner, err := r.admission.CurrentOwner(ctx)
	if err != nil {
		return err
	}
	if owner.id != r.admission.Owner.id {
		return soloIntegrityJobFailure()
	}
	if err = owner.prepare(ctx, r.store, r.lease.tx); err != nil {
		return err
	}
	if err = soloIntegrityResumeWriteAdmission(ctx, r.admission.Admission, owner, r.job); err != nil {
		return err
	}
	if err = r.lease.narrowExpiry(owner.expiresAt); err != nil {
		return err
	}
	z, err := r.store.soloIntegrityMintResumeSeal(ctx, r.lease.tx, owner, r.admission.resumeSeal.Receipt)
	if err != nil {
		return err
	}
	if !reflect.DeepEqual(z, r.admission.resumeSeal) {
		return soloIntegrityJobFailure()
	}
	return ctx.Err()
}

func soloIntegrityResumeWriteAdmission(ctx context.Context, admit scopepolicy.Admission, owner soloIntakeAdmission, job string) error {
	return admitAuthorization(ctx, admit, map[string]any{"version": "solo-integrity-resume/v2", "operation": "integrity.resume", "job_id": job, "session_id": owner.id, "principal": owner.principal, "binding_id": owner.binding, "project_scope": owner.selector.CurrentProject})
}

func (r *soloIntegrityResumedJob) physicalProof(ctx context.Context, tx *sql.Tx, req SoloIntegrityWorkerRequest) error {
	if r == nil || r.lease == nil || tx != r.lease.tx {
		return soloIntegrityJobFailure()
	}
	expected := r.admission.Snapshot
	expected.Cursor = req.Cursor
	if !reflect.DeepEqual(req, expected) {
		return soloIntegrityJobFailure()
	}
	if err := r.preflight(ctx); err != nil {
		return err
	}
	info, err := os.Lstat(req.Artifact)
	if err != nil || !info.Mode().IsRegular() || info.Size() != req.Bytes {
		return soloIntegrityJobFailure()
	}
	f, err := os.Open(req.Artifact)
	if err != nil {
		return err
	}
	defer f.Close()
	opened, err := f.Stat()
	if err != nil || !os.SameFile(info, opened) || opened.Size() != req.Bytes {
		return soloIntegrityJobFailure()
	}
	hash := sha256.New()
	buf := make([]byte, 32<<10)
	var bytes int64
	for {
		if err = ctx.Err(); err != nil {
			return err
		}
		n, readErr := f.Read(buf)
		bytes += int64(n)
		if bytes > req.Bytes {
			return soloIntegrityJobFailure()
		}
		_, _ = hash.Write(buf[:n])
		if readErr == io.EOF {
			break
		}
		if readErr != nil {
			return readErr
		}
	}
	if bytes != req.Bytes || hex.EncodeToString(hash.Sum(nil)) != req.SHA256 {
		return soloIntegrityJobFailure()
	}
	return r.lease.check()
}

func (r *soloIntegrityResumedJob) step(ctx context.Context, cfg soloworker.Config, command string) (p soloIntegrityJobPage, err error) {
	if r == nil || r.closed {
		return p, soloIntegrityJobFailure()
	}
	p, err = r.store.soloIntegrityStep(ctx, r.admission, r.job, command, cfg, soloIntegrityProcess)
	if err != nil {
		err = errors.Join(err, r.close())
	}
	return
}

func (r *soloIntegrityResumedJob) commit(ctx context.Context) (err error) {
	return r.commitThen(ctx, nil)
}

// commitThen keeps the writer reservation and authority lock until the sink
// returns, including when acknowledgement fails after a durable commit.
func (r *soloIntegrityResumedJob) commitThen(ctx context.Context, publish func(context.Context) error) (err error) {
	if r == nil || r.closed {
		return soloIntegrityJobFailure()
	}
	defer func() { err = errors.Join(err, r.close()) }()
	if err = r.store.soloIntegrityJobFence(ctx, &r.admission); err != nil {
		return err
	}
	if err = r.lease.commit(); err != nil || publish == nil {
		return err
	}
	if err = soloIntegrityJobOwner(ctx, &r.admission); err != nil {
		return err
	}
	if err = r.lease.check(); err != nil {
		return err
	}
	// Publication carries the issued decision expiry as its deadline.
	publication, cancel := r.lease.deadlineContext(ctx)
	defer cancel()
	err = publish(publication)
	if err == nil {
		err = r.lease.check()
	}
	return err
}

func (r *soloIntegrityResumedJob) close() error {
	if r == nil || r.closed {
		return nil
	}
	r.closed = true
	var err error
	if r.lease != nil {
		err = r.lease.close()
	}
	if r.locked {
		r.store.authority.RUnlock()
		r.locked = false
	}
	if r.cancel != nil {
		r.cancel()
	}
	return err
}
