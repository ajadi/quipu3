package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"

	"github.com/ajadi/quipu3/internal/soloworker"
)

// This same-transaction admission is minted only by actual snapshot handoff.
// Its canonical start witness also seals the narrowly supported durable resume
// continuity. Unsupported catalog families still prevent physical-copy minting.
type soloIntegritySnapshotJob struct {
	handoff   *soloIntegrityReservationWriter
	admission soloIntegrityJobAdmission
	name      soloIntegrityArtifactName
	closed    bool
}

func (s *Store) beginSoloIntegritySnapshotJob(ctx context.Context, cap *soloIntegritySnapshotCapability, name soloIntegrityArtifactName, receipt soloIntegritySnapshotReceipt) (j *soloIntegritySnapshotJob, err error) {
	h, err := s.beginSoloIntegritySnapshotHandoff(ctx, cap, name.Staging, name.Final, receipt)
	if err != nil {
		return nil, err
	}
	defer func() {
		if err != nil {
			err = errors.Join(err, h.close())
			j = nil
		}
	}()
	if h.receipt.Core != s.identity || !soloIntegrityHex(h.receipt.Schema) || !soloIntegrityHex(h.receipt.Catalog) || !soloIntegrityHex(h.receipt.UnusedInventory) || h.receipt.Epoch != h.op.cap.epoch || h.receipt.Snapshot.Bytes <= 0 || !soloIntegrityHex(h.receipt.Snapshot.SHA256) {
		return nil, soloIntegrityJobFailure()
	}
	if !soloIntegrityArtifactIDValid(name.ID) {
		return nil, soloIntegrityJobFailure()
	}
	raw, err := json.Marshal(h.receipt)
	if err != nil {
		return nil, err
	}
	j = &soloIntegritySnapshotJob{handoff: h, name: name}
	c := h.op.cap
	// The job's owner is the operation's latest renewed admission: its expiry
	// bounds the writer, never the start's original decision.
	j.admission = soloIntegrityJobAdmission{Transaction: h.lease, Owner: h.op.fresh, ArtifactID: name.ID, WitnessDigest: soloDigest(raw), CurrentOwner: c.current, Admission: c.admit, snapshotJob: j,
		Snapshot: SoloIntegrityWorkerRequest{Artifact: name.Final, Bytes: receipt.Snapshot.Bytes, SHA256: receipt.Snapshot.SHA256, CoreID: receipt.Core, SchemaVersion: SchemaVersion, Cursor: SoloIntegrityScanCursor{Phase: "sqlite"}}}
	j.admission.PhysicalProof = j.physicalProof
	if err = s.soloIntegrityJobFence(ctx, &j.admission); err != nil {
		return nil, err
	}
	j.admission.resumeSeal, err = s.soloIntegrityMintResumeSeal(ctx, h.lease.tx, j.admission.Owner, h.receipt)
	if err != nil {
		return nil, err
	}
	return j, nil
}

func (j *soloIntegritySnapshotJob) physicalProof(ctx context.Context, tx *sql.Tx, r SoloIntegrityWorkerRequest) error {
	if j == nil || j.closed || j.handoff == nil || j.handoff.lease == nil || tx != j.handoff.lease.tx {
		return soloIntegrityJobFailure()
	}
	h := j.handoff
	if h.artifactPath == "" || h.finalPath == "" || r.Artifact != h.finalPath || r.Bytes != h.receipt.Snapshot.Bytes || r.SHA256 != h.receipt.Snapshot.SHA256 || r.CoreID != h.receipt.Core || r.SchemaVersion != SchemaVersion {
		return soloIntegrityJobFailure()
	}
	// Cursor is server-owned job progress; immutable artifact identity is fixed.
	return h.fence(ctx)
}

// Called only immediately after closed, hardcoded job INSERT paths. No policy
// callback executes between their preceding fence and this exact delta check.
// Unexpected writes poison the transaction; callers must close it entirely.
func (s *Store) soloIntegrityJobAccount(ctx context.Context, a *soloIntegrityJobAdmission, delta int64) error {
	if a.resumeJob != nil {
		r := a.resumeJob
		if r.closed || r.store != s || r.lease != a.Transaction || (delta != 1 && delta != 2) {
			return soloIntegrityJobFailure()
		}
		var actual int64
		if err := a.Transaction.tx.QueryRowContext(ctx, `SELECT total_changes()`).Scan(&actual); err != nil {
			return err
		}
		if actual != r.changes+delta {
			return soloIntegrityJobFailure()
		}
		r.changes += delta
	}
	if a.snapshotJob != nil {
		j := a.snapshotJob
		if j.closed || j.handoff == nil || j.handoff.store != s || j.handoff.lease != a.Transaction || (delta != 1 && delta != 2) {
			return soloIntegrityJobFailure()
		}
		var actual int64
		if err := a.Transaction.tx.QueryRowContext(ctx, `SELECT total_changes()`).Scan(&actual); err != nil {
			return err
		}
		if actual != j.handoff.changes+delta {
			return soloIntegrityJobFailure()
		}
		j.handoff.changes += delta
	}
	return s.soloIntegrityJobFence(ctx, a)
}

func (j *soloIntegritySnapshotJob) start(ctx context.Context, command string) (id string, err error) {
	if j == nil || j.closed || j.handoff == nil {
		return "", soloIntegrityJobFailure()
	}
	id, err = j.handoff.store.soloIntegrityStart(ctx, j.admission, command)
	if err != nil {
		err = errors.Join(err, j.close())
	}
	return
}

func (j *soloIntegritySnapshotJob) step(ctx context.Context, cfg soloworker.Config, job, command string) (page soloIntegrityJobPage, err error) {
	if j == nil || j.closed || j.handoff == nil {
		return page, soloIntegrityJobFailure()
	}
	page, err = j.handoff.store.soloIntegrityStep(ctx, j.admission, job, command, cfg, soloIntegrityProcess)
	if err != nil {
		err = errors.Join(err, j.close())
	}
	return
}

// Commit transfers the artifact to the admitted durable job only after the
// physical lease's commit hook succeeds. It does not publish a report or grant
// authority for later transactions; those need a fresh trusted admission.
func (j *soloIntegritySnapshotJob) commit(ctx context.Context) (err error) {
	return j.commitThen(ctx, nil)
}

// commitThen retains the reservation through synchronous receipt publication.
// Once committed, authority checks must not query the completed transaction.
func (j *soloIntegritySnapshotJob) commitThen(ctx context.Context, publish func(context.Context) error) (err error) {
	if j == nil || j.closed || j.handoff == nil {
		return soloIntegrityJobFailure()
	}
	defer func() { err = errors.Join(err, j.close()) }()
	if err = j.handoff.store.soloIntegrityJobFence(ctx, &j.admission); err != nil {
		return err
	}
	var admitted bool
	if err = j.admission.Transaction.tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM solo_integrity_jobs WHERE artifact_id=? AND artifact_digest=? AND artifact_bytes=?)`, j.admission.ArtifactID, j.admission.Snapshot.SHA256, j.admission.Snapshot.Bytes).Scan(&admitted); err != nil {
		return err
	}
	if !admitted {
		return soloIntegrityJobFailure()
	}
	if err = j.handoff.store.soloIntegrityJobFence(ctx, &j.admission); err != nil {
		return err
	}
	err = j.admission.Transaction.commit()
	if j.admission.Transaction.committed {
		// Durable ownership survives a withheld acknowledgement; a sweep
		// completes an interrupted publication from the immutable job row.
		j.handoff.artifactPath = ""
		if e := knowledgeFault("integrity_artifact_after_commit"); e != nil {
			err = errors.Join(err, e)
		} else if e = soloIntegrityArtifactPublish(ctx, j.name, j.admission.Snapshot.Bytes, j.admission.Snapshot.SHA256); e != nil {
			err = errors.Join(err, e)
		}
	}
	if err != nil || publish == nil {
		return err
	}
	if err = soloIntegrityJobOwner(ctx, &j.admission); err != nil {
		return err
	}
	if err = j.admission.Transaction.check(); err != nil {
		return err
	}
	// Publication carries the issued decision expiry as its deadline.
	publication, cancel := j.admission.Transaction.deadlineContext(ctx)
	defer cancel()
	err = publish(publication)
	if err == nil {
		err = j.admission.Transaction.check()
	}
	return err
}

func (j *soloIntegritySnapshotJob) close() error {
	if j == nil || j.closed {
		return nil
	}
	j.closed = true
	if j.handoff == nil {
		return nil
	}
	return j.handoff.close()
}
