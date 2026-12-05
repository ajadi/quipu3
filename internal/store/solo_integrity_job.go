package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"time"

	"github.com/ajadi/quipu3/internal/domain"
	"github.com/ajadi/quipu3/internal/scopepolicy"
	"github.com/ajadi/quipu3/internal/soloworker"
)

// This private capability is supplied by trusted physical-byte admission. A
// reachable-row witness is NOT sufficient to construct it. The caller owns the
// armed writer transaction, immutable artifact handle and source proof lease,
// and must retain them through its final commit and synchronous publication.
// Methods below never commit and never advertise a public operation.
type soloIntegrityJobAdmission struct {
	Transaction               *leaseTransaction
	Owner                     soloIntakeAdmission
	Snapshot                  SoloIntegrityWorkerRequest
	ArtifactID, WitnessDigest string
	PhysicalProof             func(context.Context, *sql.Tx, SoloIntegrityWorkerRequest) error
	CurrentOwner              func(context.Context) (soloIntakeAdmission, error)
	Admission                 scopepolicy.Admission
	snapshotJob               *soloIntegritySnapshotJob
	resumeJob                 *soloIntegrityResumedJob
	resumeSeal                *soloIntegrityResumeSeal
	// fenced is when the last full fence passed for this request.
	fenced time.Time
}

// A full fence re-hashes the whole snapshot artifact, so retained-page replay
// cannot repeat it for every decode without making each step cost O(steps).
const soloIntegrityReadFenceInterval = 250 * time.Millisecond

type soloIntegrityJobWitness struct {
	Version                   string
	ArtifactID, WitnessDigest string
	Snapshot                  SoloIntegrityWorkerRequest
	Resume                    *soloIntegrityResumeSeal `json:",omitempty"`
}

type soloIntegrityJobPage struct {
	Version, JobID, CommandID, WitnessDigest, State string
	Step                                            int64
	Before                                          SoloIntegrityScanCursor
	Next                                            *SoloIntegrityScanCursor
	CheckedRows                                     int
	Completed, Pending                              []string
	Findings                                        []SoloIntegrityFinding
	PeakBytes                                       uint64
}

type soloIntegrityJobRunner func(context.Context, soloworker.Config, SoloIntegrityWorkerRequest) (SoloIntegrityWorkerResult, uint64, error)

func soloIntegrityJobFailure() error {
	return domain.Fail("not_available", "integrity job proof unavailable")
}

const soloIntegrityStoreChangedMessage = "the store changed since integrity.start; this integrity job cannot continue"

func soloIntegrityStoreChanged() error {
	return domain.Fail("conflict", soloIntegrityStoreChangedMessage)
}

// Authentication identity is stable; its policy epoch is refreshed separately
// by correctAuthority, never accepted as caller-supplied authority.
func soloIntegrityJobOwner(ctx context.Context, a *soloIntegrityJobAdmission) error {
	if err := soloIntegrityContextError(ctx); err != nil {
		return err
	}
	if a.CurrentOwner == nil {
		return soloIntegrityJobFailure()
	}
	current, err := a.CurrentOwner(ctx)
	if err != nil {
		return err
	}
	if current.principal != a.Owner.principal || current.binding != a.Owner.binding || current.kind != a.Owner.kind || current.token != a.Owner.token || !reflect.DeepEqual(current.selector, a.Owner.selector) {
		return soloIntegrityJobFailure()
	}
	return soloIntegrityContextError(ctx)
}

// soloIntegrityJobContext bounds job work by the armed lease alone: its issued
// decision expiry, never an internal request duration. The caller's own
// deadline stays on ctx and is not folded into the lease.
func soloIntegrityJobContext(ctx context.Context, a *soloIntegrityJobAdmission) (context.Context, context.CancelFunc, error) {
	if a.Transaction == nil || a.Transaction.expires.IsZero() {
		return nil, nil, soloIntegrityJobFailure()
	}
	work, cancel := context.WithCancel(ctx)
	return work, cancel, nil
}

func (s *Store) soloIntegrityJobFence(ctx context.Context, a *soloIntegrityJobAdmission) error {
	// A fence never answers from a proof phase: it reads authority afresh.
	ctx = context.WithValue(ctx, soloAuthoritySnapshotKey{}, nil)
	a.fenced = time.Time{}
	if err := soloIntegrityJobOwner(ctx, a); err != nil {
		return err
	}
	g := a.Transaction
	if g == nil || g.store != s || g.closed || a.PhysicalProof == nil || a.Admission == nil || a.Owner.token != "" || a.Owner.kind == "client" || a.Owner.binding == "" || a.Owner.principal == "" || !filepath.IsAbs(a.Snapshot.Artifact) || a.Snapshot.CoreID != s.identity || a.Snapshot.SchemaVersion != SchemaVersion || a.Snapshot.Bytes <= 0 || a.Snapshot.Bytes > soloIntegritySnapshotLimit || !soloIntegrityHex(a.Snapshot.SHA256) || !soloIntegrityHex(a.WitnessDigest) || domain.ValidateSoloID(a.ArtifactID) != nil {
		return soloIntegrityJobFailure()
	}
	if err := g.check(); err != nil {
		return err
	}
	if a.resumeJob != nil {
		if err := a.resumeJob.preflight(ctx); err != nil {
			return err
		}
	}
	var original *soloIntakeAdmission
	if a.Owner.epoch > 0 {
		original = &a.Owner
	}
	fresh, _, _, expiry, err := s.correctAuthority(ctx, g.tx, a.Owner, original, a.Owner.epoch)
	if err != nil {
		return err
	}
	if err = g.narrowExpiry(expiry); err != nil {
		return err
	}
	a.Owner = fresh
	if err = a.PhysicalProof(ctx, g.tx, a.Snapshot); err != nil {
		return err
	}
	if err = soloIntegrityJobOwner(ctx, a); err != nil {
		return err
	}
	if err = g.check(); err != nil {
		return err
	}
	a.fenced = time.Now()
	return nil
}

// soloIntegrityJobReadFence guards decoding of immutable retained job rows.
// It repeats the full fence (owner authority, resume seal, physical artifact
// proof) at least every soloIntegrityReadFenceInterval and otherwise checks the
// owner binding and the live lease. Writes, worker runs and publication still
// call soloIntegrityJobFence directly, and job load ends with a full fence.
func (s *Store) soloIntegrityJobReadFence(ctx context.Context, a *soloIntegrityJobAdmission) error {
	// A fence never answers from a proof phase: it reads authority afresh.
	ctx = context.WithValue(ctx, soloAuthoritySnapshotKey{}, nil)
	if a.fenced.IsZero() || time.Since(a.fenced) >= soloIntegrityReadFenceInterval || a.Transaction == nil {
		return s.soloIntegrityJobFence(ctx, a)
	}
	if err := soloIntegrityJobOwner(ctx, a); err != nil {
		return err
	}
	if err := soloIntegrityContextError(ctx); err != nil {
		return err
	}
	return a.Transaction.check()
}

func soloIntegrityHex(s string) bool {
	return len(s) == 64 && strings.Trim(s, "0123456789abcdef") == ""
}

// Every candidate is policy-admitted before insertion. An error requires the
// caller to roll back the whole transaction, including any preceding candidates.
func (s *Store) soloIntegrityJobPayload(ctx context.Context, a *soloIntegrityJobAdmission, v any) (soloPayload, error) {
	if err := s.soloIntegrityJobFence(ctx, a); err != nil {
		return soloPayload{}, err
	}
	p, err := newSoloPayload(s.identity, a.Owner.principal, a.Owner.selector.CurrentProject, a.Owner.epoch, time.Now().UnixMicro(), v)
	if err == nil {
		err = admitAuthorization(ctx, a.Admission, p)
	}
	if err == nil {
		err = s.soloIntegrityJobFence(ctx, a)
	}
	if err == nil {
		if (a.snapshotJob != nil || a.resumeJob != nil) && p.SourceCount != 0 {
			return soloPayload{}, soloIntegrityJobFailure()
		}
		err = insertSoloPayload(ctx, a.Transaction.tx, p)
		if err == nil {
			err = s.soloIntegrityJobAccount(ctx, a, 2)
		}
	}
	return p, err
}

func soloIntegrityCommandStep(command, payload string, epoch, at int64) map[string]any {
	return map[string]any{"command_id": command, "step": 1, "previous_digest": nil, "state": "complete", "next_effect_ordinal": 1, "policy_epoch": epoch, "postcondition_payload_id": payload, "result_payload_id": payload, "occurred_at": at}
}

func (s *Store) soloIntegrityJobCommand(ctx context.Context, a *soloIntegrityJobAdmission, command, operation string, request any, result soloPayload) error {
	p, err := s.soloIntegrityJobPayload(ctx, a, request)
	if err != nil {
		return err
	}
	at := p.At
	row := map[string]any{"command_id": command, "operation": operation, "request_digest": p.Digest, "request_payload_id": p.ID, "core_id": s.identity, "principal": a.Owner.principal, "binding_kind": "local", "binding_id": a.Owner.binding, "project_scope": a.Owner.selector.CurrentProject, "policy_epoch": a.Owner.epoch, "admitted_at": at}
	if err = admitAuthorization(ctx, a.Admission, row); err != nil {
		return err
	}
	if err = s.soloIntegrityJobFence(ctx, a); err != nil {
		return err
	}
	tx := a.Transaction.tx
	if _, err = tx.ExecContext(ctx, `INSERT INTO solo_commands(command_id,core_id,principal,binding_kind,binding_id,project_scope,operation,request_digest,request_payload_id,policy_epoch,admitted_at) VALUES(?,?,?,'local',?,?,?,?,?,?,?)`, command, s.identity, a.Owner.principal, a.Owner.binding, a.Owner.selector.CurrentProject, operation, p.Digest, p.ID, a.Owner.epoch, at); err != nil {
		return err
	}
	if err = s.soloIntegrityJobAccount(ctx, a, 1); err != nil {
		return err
	}
	step := soloIntegrityCommandStep(command, result.ID, a.Owner.epoch, at)
	raw, _ := json.Marshal(step)
	if err = admitAuthorization(ctx, a.Admission, step); err != nil {
		return err
	}
	if err = s.soloIntegrityJobFence(ctx, a); err != nil {
		return err
	}
	if _, err = tx.ExecContext(ctx, `INSERT INTO solo_command_steps(command_id,step,step_digest,state,next_effect_ordinal,policy_epoch,postcondition_payload_id,result_payload_id,occurred_at) VALUES(?,1,?,'complete',1,?,?,?,?)`, command, soloDigest(raw), a.Owner.epoch, result.ID, result.ID, at); err != nil {
		return err
	}
	if err = s.soloIntegrityJobAccount(ctx, a, 1); err != nil {
		return err
	}
	if err = admitAuthorization(ctx, a.Admission, map[string]any{"command_id": command, "step": 1}); err != nil {
		return err
	}
	if err = s.soloIntegrityJobFence(ctx, a); err != nil {
		return err
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO solo_command_initial_steps VALUES(?,1)`, command)
	if err == nil {
		err = s.soloIntegrityJobAccount(ctx, a, 1)
	}
	return err
}

func (s *Store) soloIntegrityStart(ctx context.Context, a soloIntegrityJobAdmission, command string) (result string, err error) {
	work, cancel, err := soloIntegrityJobContext(ctx, &a)
	if err != nil {
		return "", err
	}
	defer func() { err = soloIntegrityWorkError(work, err); cancel() }()
	ctx = work
	if scope, _ := ctx.Value(soloIntegrityCancellationKey{}).(*soloIntegrityCancellation); scope != nil {
		if hooks, _ := ctx.Value(soloIntegrityOperationHooksKey{}).(*soloIntegrityOperationHooks); hooks != nil && hooks.jobWork != nil {
			if err = hooks.jobWork(ctx, &a); err != nil {
				return "", err
			}
		}
	}
	if domain.ValidateSoloID(command) != nil {
		return "", soloIntegrityJobFailure()
	}
	a.Snapshot.Cursor = SoloIntegrityScanCursor{Phase: "sqlite"}
	if err := s.soloIntegrityJobFence(ctx, &a); err != nil {
		return "", err
	}
	var existing string
	err = a.Transaction.tx.QueryRowContext(ctx, `SELECT job_id FROM solo_integrity_jobs WHERE command_id=?`, command).Scan(&existing)
	if err == nil {
		_, _, err = s.soloIntegrityJobLoad(ctx, &a, existing)
		return existing, err
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return "", err
	}
	// An unfinished historical job also occupies the exclusive store slot.
	var active bool
	err = a.Transaction.tx.QueryRowContext(ctx, `SELECT `+soloIntegrityJobActiveSQL, "").Scan(&active)
	if err != nil {
		return "", err
	}
	if active {
		return "", domain.Fail("busy", "integrity job already active")
	}
	id, err := newIntakeID()
	if err != nil {
		return "", err
	}
	witness := soloIntegrityWitness(a)
	p, err := s.soloIntegrityJobPayload(ctx, &a, witness)
	if err != nil {
		return "", err
	}
	if err = s.soloIntegrityJobCommand(ctx, &a, command, "integrity.start", witness, p); err != nil {
		return "", err
	}
	row := map[string]any{"job_id": id, "command_id": command, "artifact_id": a.ArtifactID, "artifact_digest": a.Snapshot.SHA256, "artifact_bytes": a.Snapshot.Bytes, "witness_payload_id": p.ID, "created_at": time.Now().UnixMicro()}
	if err = admitAuthorization(ctx, a.Admission, row); err != nil {
		return "", err
	}
	if err = s.soloIntegrityJobFence(ctx, &a); err != nil {
		return "", err
	}
	_, err = a.Transaction.tx.ExecContext(ctx, `INSERT INTO solo_integrity_jobs VALUES(?,?,?,?,?,?,?)`, id, command, a.ArtifactID, a.Snapshot.SHA256, a.Snapshot.Bytes, p.ID, row["created_at"])
	if err == nil {
		err = s.soloIntegrityJobAccount(ctx, &a, 1)
	}
	return id, err
}

// Payload owner/epoch is immutable metadata; current physical authority has
// already been checked before any content read, and is never inferred from it.
func (s *Store) soloIntegrityJobDecode(ctx context.Context, a *soloIntegrityJobAdmission, id string, v any) error {
	if err := s.soloIntegrityJobReadFence(ctx, a); err != nil {
		return err
	}
	var epoch int64
	err := a.Transaction.tx.QueryRowContext(ctx, `SELECT p.policy_epoch FROM solo_payloads p JOIN solo_payload_seals z USING(payload_id) WHERE p.payload_id=? AND p.core_id=? AND p.principal=? AND p.project_scope=? AND z.source_count=0 AND NOT EXISTS(SELECT 1 FROM solo_payload_sources x WHERE x.payload_id=p.payload_id)`, id, s.identity, a.Owner.principal, a.Owner.selector.CurrentProject).Scan(&epoch)
	if err != nil {
		return soloIntegritySafeWorkError(ctx, err, soloIntegrityJobFailure())
	}
	proof := a.Owner
	proof.epoch = epoch
	return s.soloWithdrawalDecode(ctx, a.Transaction.tx, proof, id, v)
}

// Retained SQL constraints are not a substitute for authenticating the exact
// immutable command request and its initial terminal receipt on every replay.
func (s *Store) soloIntegrityJobCommandProof(ctx context.Context, a *soloIntegrityJobAdmission, command, operation, result string, request any) error {
	if err := s.soloIntegrityJobReadFence(ctx, a); err != nil {
		return err
	}
	var requestID, requestDigest, stepDigest string
	var epoch, at int64
	var valid bool
	err := a.Transaction.tx.QueryRowContext(ctx, `SELECT c.request_payload_id,c.request_digest,z.step_digest,z.policy_epoch,z.occurred_at,
 EXISTS(SELECT 1 FROM solo_command_initial_steps i WHERE i.command_id=c.command_id AND i.step=1)
 FROM solo_commands c JOIN solo_command_steps z USING(command_id) JOIN solo_payloads rp ON rp.payload_id=c.request_payload_id JOIN solo_payloads receipt ON receipt.payload_id=z.result_payload_id
 WHERE c.command_id=? AND c.operation=? AND c.core_id=? AND c.principal=? AND c.binding_kind='local' AND c.binding_id=? AND c.project_scope=?
 AND c.preview_id IS NULL AND c.grant_id IS NULL AND c.grant_revision IS NULL AND c.request_digest=rp.content_digest AND rp.policy_epoch=c.policy_epoch
 AND z.step=1 AND z.previous_digest IS NULL AND z.state='complete'
 AND z.next_effect_ordinal=1 AND z.policy_epoch=c.policy_epoch AND z.occurred_at>=c.admitted_at
 AND z.postcondition_payload_id=? AND z.result_payload_id=? AND receipt.policy_epoch=c.policy_epoch
 AND NOT EXISTS(SELECT 1 FROM solo_command_steps t WHERE t.command_id=c.command_id AND t.step<>1)`, command, operation, s.identity, a.Owner.principal, a.Owner.binding, a.Owner.selector.CurrentProject, result, result).Scan(&requestID, &requestDigest, &stepDigest, &epoch, &at, &valid)
	if err != nil || !valid {
		return soloIntegritySafeWorkError(ctx, err, soloIntegrityJobFailure())
	}
	var body json.RawMessage
	if err = s.soloIntegrityJobDecode(ctx, a, requestID, &body); err != nil {
		return err
	}
	expected, err := json.Marshal(request)
	if err != nil || !soloIntegrityHex(requestDigest) || soloDigest(body) != soloDigest(expected) {
		return soloIntegritySafeWorkError(ctx, err, soloIntegrityJobFailure())
	}
	raw, _ := json.Marshal(soloIntegrityCommandStep(command, result, epoch, at))
	if soloDigest(raw) != stepDigest {
		return soloIntegrityJobFailure()
	}
	return nil
}

func (s *Store) soloIntegrityJobLoad(ctx context.Context, a *soloIntegrityJobAdmission, id string) (soloIntegrityJobWitness, soloIntegrityJobPage, error) {
	var w soloIntegrityJobWitness
	var latest soloIntegrityJobPage
	if err := s.soloIntegrityJobFence(ctx, a); err != nil {
		return w, latest, err
	}
	var payload, artifact, digest, startCommand string
	var size int64
	err := a.Transaction.tx.QueryRowContext(ctx, `SELECT j.witness_payload_id,j.artifact_id,j.artifact_digest,j.artifact_bytes,j.command_id FROM solo_integrity_jobs j JOIN solo_commands c USING(command_id) WHERE j.job_id=? AND c.core_id=? AND c.principal=? AND c.binding_kind='local' AND c.binding_id=? AND c.project_scope=? AND c.operation='integrity.start'`, id, s.identity, a.Owner.principal, a.Owner.binding, a.Owner.selector.CurrentProject).Scan(&payload, &artifact, &digest, &size, &startCommand)
	if err != nil {
		return w, latest, soloIntegritySafeWorkError(ctx, err, soloIntegrityJobFailure())
	}
	// The replay below reads the whole retained chain and writes nothing: one
	// read-only proof phase. Every retained payload of a job has no sources, so
	// its read authority is the same question each time; without the phase
	// each of them, three for every earlier step, loaded the whole snapshot
	// and resolved it, and a step grew with the store times the chain behind
	// it. The fences keep their own context (soloIntegrityJobReadFence).
	proof := withSoloHistoricalReadMemo(withSoloAuthoritySnapshot(ctx, s, a.Transaction.tx))
	if err = s.soloIntegrityJobDecode(proof, a, payload, &w); err != nil {
		return w, latest, err
	}
	expected := soloIntegrityWitness(*a)
	expected.Snapshot.Cursor = SoloIntegrityScanCursor{Phase: "sqlite"}
	if !reflect.DeepEqual(w, expected) || artifact != w.ArtifactID || digest != w.Snapshot.SHA256 || size != w.Snapshot.Bytes {
		return w, latest, soloIntegrityJobFailure()
	}
	if err = s.soloIntegrityJobCommandProof(proof, a, startCommand, "integrity.start", payload, w); err != nil {
		return w, latest, err
	}
	type retained struct {
		step, at                                             int64
		command, hash, subsystem, rangeID, findingsID, state string
		previous                                             sql.NullString
		count                                                int
	}
	previous := ""
	cursor := w.Snapshot.Cursor
	// Keyset iteration keeps retained proof memory bounded even for long jobs.
	for {
		var z retained
		err = a.Transaction.tx.QueryRowContext(ctx, `SELECT step,command_id,previous_digest,step_digest,subsystem,range_payload_id,scanned_count,findings_payload_id,state,occurred_at FROM solo_integrity_steps WHERE job_id=? AND step>? ORDER BY step LIMIT 1`, id, latest.Step).Scan(&z.step, &z.command, &z.previous, &z.hash, &z.subsystem, &z.rangeID, &z.count, &z.findingsID, &z.state, &z.at)
		if errors.Is(err, sql.ErrNoRows) {
			break
		}
		if err != nil {
			return w, latest, err
		}
		var p soloIntegrityJobPage
		var findings []SoloIntegrityFinding
		if err = s.soloIntegrityJobDecode(proof, a, z.rangeID, &p); err == nil {
			err = s.soloIntegrityJobDecode(proof, a, z.findingsID, &findings)
		}
		if err != nil {
			return w, latest, err
		}
		raw, _ := json.Marshal(soloIntegrityPageRow(id, z.step, z.command, z.previous, z.subsystem, z.rangeID, z.count, z.findingsID, z.state, z.at))
		if z.step != latest.Step+1 || z.previous.String != previous || z.previous.Valid != (z.step > 1) || soloDigest(raw) != z.hash || p.JobID != id || p.CommandID != z.command || p.Step != z.step || p.WitnessDigest != w.WitnessDigest || p.Before != cursor || p.CheckedRows != z.count || p.State != z.state || !reflect.DeepEqual(p.Findings, findings) || soloIntegritySubsystem(cursor.Phase) != z.subsystem {
			return w, latest, soloIntegrityJobFailure()
		}
		if err = soloIntegrityValidateRetainedPage(cursor, p); err != nil {
			return w, latest, err
		}
		if err = s.soloIntegrityJobCommandProof(proof, a, z.command, "integrity.step", z.rangeID, map[string]any{"job_id": id, "before": cursor, "witness_digest": w.WitnessDigest}); err != nil {
			return w, latest, err
		}
		if latest.Step > 0 && (latest.State != "incomplete" || latest.Next == nil) {
			return w, latest, soloIntegrityJobFailure()
		}
		if soloIntegrityCoverageTransitionMode(latest, p, true) != nil {
			return w, latest, soloIntegrityJobFailure()
		}
		previous = z.hash
		latest = p
		if p.Next != nil {
			cursor = *p.Next
		}
	}
	// Replay above may have reused a recent fence; decisions on its result run
	// under a fresh one.
	if err = s.soloIntegrityJobFence(ctx, a); err != nil {
		return w, latest, err
	}
	return w, latest, nil
}

// soloIntegrityPassCoverage is every coverage family a full scan of a
// supported store completes (owner decision 2026-10-20). Only a terminal page
// that holds all of them, has no remaining Pending and no finding may claim
// PASS (state "complete") for its scanned cutoff; failed pages are terminal, so
// no earlier page of such a chain had a finding. Mandatory caveats such as
// pending_work are covered by the empty Pending, whichever proof discharged them.
var soloIntegrityPassCoverage = []string{
	"assertion_source_chains", "atom_revision_chain", "erasure_manifest_bindings_v1", "erasure_sealed_closure_bindings",
	"event_identity_head", "foreign_keys", "fts_external_content", "identity_schema_migrations",
	"intake_original_fingerprint", "knowledge_lineage_withdrawal_empty",
	"knowledge_physical_inventory", "knowledge_version_bindings", "outbox_metadata_bindings",
	"rebuild_plan_bindings", "reindex_work_bindings", "retention_erasure_physical_inventory", "retention_erasure_receipts_empty",
	"source_lifecycle_receipt_bindings", "source_retention_receipt_bindings", "sqlite", "state_checkpoint_hashes",
	"state_erasure_copy_bindings", "state_ordinary_replay_tail", "vector_bytes_mapping", "vector_index",
	"withdrawal_exact_retained_barriers",
}

// soloIntegrityMarkerPhase binds each PASS coverage family (and the
// pending_work discharge marker) to the scan phase that emits it, as observed
// on a full scan through the production worker.
var soloIntegrityMarkerPhase = map[string][]string{
	"sqlite": {"sqlite"}, "foreign_keys": {"sqlite"}, "identity_schema_migrations": {"sqlite"},
	"atom_revision_chain": {"atoms"}, "event_identity_head": {"events"},
	"vector_bytes_mapping": {"embeddings"}, "vector_index": {"vector_index"}, "fts_external_content": {"fts"},
	"intake_original_fingerprint": {"intake"}, "assertion_source_chains": {"assertions"},
	"knowledge_version_bindings": {"knowledge"}, "knowledge_lineage_withdrawal_empty": {"knowledge"},
	"knowledge_physical_inventory": {"knowledge_inventory"}, "withdrawal_exact_retained_barriers": {"withdrawal_barriers"},
	"outbox_metadata_bindings": {"outbox"}, "state_checkpoint_hashes": {"state_checkpoints"},
	"state_ordinary_replay_tail": {"state_tail"}, "state_erasure_copy_bindings": {"state_erasure_copies"},
	"reindex_work_bindings": {"reindex"}, "rebuild_plan_bindings": {"rebuild"},
	"source_lifecycle_receipt_bindings": {"source_receipts"}, "source_retention_receipt_bindings": {"source_receipts"},
	"erasure_manifest_bindings_v1": {"erasure_receipts"}, "erasure_sealed_closure_bindings": {"erasure_receipts"},
	// The legacy receipt-EOF path (soloIntegrityScanErasureReceipts) also
	// emitted the two *_empty proofs from erasure_receipts; it is no longer
	// dispatched, so only retained pages may carry them from there.
	"retention_erasure_physical_inventory": {"retention_erasure_inventory"}, "retention_erasure_receipts_empty": {"retention_erasure_inventory"},
	"pending_work": {"pending_work"}, "pending_work_empty": {"pending_work"},
}

func soloIntegrityPageState(p soloIntegrityJobPage) string {
	if len(p.Findings) > 0 {
		return "failed"
	}
	// Only the last pending-work generation is a full scan's terminal page.
	terminal := p.Next == nil && p.Before.Phase == "pending_work" && p.Before.Generation == int64(len(soloIntegrityPendingWorkTables)-1)
	if terminal && len(p.Pending) == 0 && soloIntegrityContains(p.Completed, soloIntegrityPassCoverage) {
		return "complete"
	}
	return "incomplete"
}

func soloIntegrityContains(all, required []string) bool {
	for _, x := range required {
		if !slices.Contains(all, x) {
			return false
		}
	}
	return true
}

func soloIntegrityPageRow(job string, step int64, command string, previous sql.NullString, subsystem, rangeID string, count int, findingsID, state string, at int64) map[string]any {
	var prior any
	if previous.Valid {
		prior = previous.String
	}
	return map[string]any{"job_id": job, "step": step, "command_id": command, "previous_digest": prior, "subsystem": subsystem, "range_payload_id": rangeID, "scanned_count": count, "findings_payload_id": findingsID, "state": state, "occurred_at": at}
}

var soloIntegrityPhases = []string{"sqlite", "atoms", "events", "embeddings", "vector_index", "fts", "intake", "assertions", "knowledge", "knowledge_inventory", "withdrawal_barriers", "outbox", "state_checkpoints", "state_tail", "state_erasure_copies", "reindex", "rebuild", "source_receipts", "erasure_receipts", "retention_erasure_inventory", "pending_work"}

func soloIntegritySubsystem(phase string) string {
	switch phase {
	case "sqlite":
		return "sqlite"
	case "fts":
		return "fts"
	case "embeddings", "vector_index":
		return "vector"
	case "state_checkpoints", "state_tail":
		return "checkpoints"
	case "source_receipts", "erasure_receipts", "retention_erasure_inventory", "state_erasure_copies":
		return "retention"
	default:
		return "revisions"
	}
}

func soloIntegrityValidatePage(before SoloIntegrityScanCursor, p soloIntegrityJobPage) error {
	return soloIntegrityValidatePageMode(before, p, false)
}

func soloIntegrityValidateRetainedPage(before SoloIntegrityScanCursor, p soloIntegrityJobPage) error {
	return soloIntegrityValidatePageMode(before, p, true)
}

func soloIntegrityValidatePageMode(before SoloIntegrityScanCursor, p soloIntegrityJobPage, retained bool) error {
	if p.Version != "solo-integrity-page/v1" || p.CheckedRows < 0 || p.CheckedRows > 64 || len(p.Findings) > 64 || len(p.Completed) > 64 || len(p.Pending) > 64 || p.PeakBytes == 0 || p.PeakBytes > soloworker.MemoryLimit {
		return soloIntegrityJobFailure()
	}
	for _, list := range [][]string{p.Completed, p.Pending} {
		for i, x := range list {
			if x == "" || len(x) > 128 || (i > 0 && list[i-1] >= x) {
				return soloIntegrityJobFailure()
			}
		}
	}
	for _, f := range p.Findings {
		if f.Code == "" || len(f.Code) > 128 || f.Row < 0 {
			return soloIntegrityJobFailure()
		}
	}
	index := slices.Index(soloIntegrityPhases, before.Phase)
	if before.Phase == "retention_erasure_inventory" && (before.PendingState != (SoloIntegrityPendingStateCursor{}) || p.Next == nil) {
		return soloIntegrityJobFailure()
	}
	if !soloIntegrityErasureCursorValid(before) || !soloIntegrityPendingStateCursorValid(before) || index < 0 || before.After < 0 || before.Generation < 0 ||
		(before.Phase == "pending_work" && before.Generation >= int64(len(soloIntegrityPendingWorkTables))) ||
		(before.Phase == "knowledge_inventory" && before.Generation >= int64(len(soloIntegrityKnowledgeEmptyTables))) ||
		(before.Phase == "retention_erasure_inventory" && before.Generation >= int64(len(soloIntegrityRetentionErasureTables))) {
		return soloIntegrityJobFailure()
	}
	if p.Next == nil && (before.Erasure.Version != 0 || (before.PendingState.Version != 0 && len(p.Findings) == 0) || (!retained && before.Phase == "erasure_receipts")) {
		return soloIntegrityJobFailure()
	}
	if p.Next != nil {
		n := *p.Next
		if n.Phase == "retention_erasure_inventory" && n.PendingState != (SoloIntegrityPendingStateCursor{}) {
			return soloIntegrityJobFailure()
		}
		next := slices.Index(soloIntegrityPhases, n.Phase)
		// Old immutable v1 pages predate physical Knowledge inventory. Preserve
		// their bytes and exact transition, but never let a new page skip it.
		legacyKnowledge := retained && before.Phase == "knowledge" && n.Phase == "withdrawal_barriers"
		legacyErasure := retained && before.Phase == "erasure_receipts" && n.Phase == "pending_work"
		if !soloIntegrityErasureCursorValid(n) || !soloIntegrityPendingStateCursorValid(n) || n.After < 0 || n.Generation < 0 || next < index || (next > index+1 && !legacyKnowledge && !legacyErasure) ||
			(n.Phase == "knowledge_inventory" && n.Generation >= int64(len(soloIntegrityKnowledgeEmptyTables))) ||
			(n.Phase == "retention_erasure_inventory" && n.Generation >= int64(len(soloIntegrityRetentionErasureTables))) {
			return soloIntegrityJobFailure()
		}
		if next == index {
			ordinary := n.Generation == before.Generation && n.After > before.After
			generation := n.After == 0 && n.Generation > before.Generation && (before.Phase == "embeddings" || before.Phase == "vector_index" || (before.Phase == "source_receipts" && before.Generation == 1 && n.Generation == 2))
			generation = generation || before.Phase == "pending_work" && n.After == 0 &&
				n.Generation == before.Generation+1 && n.Generation < int64(len(soloIntegrityPendingWorkTables))
			generation = generation || before.Phase == "knowledge_inventory" && n.After == 0 &&
				n.Generation == before.Generation+1 && n.Generation < int64(len(soloIntegrityKnowledgeEmptyTables))
			generation = generation || before.Phase == "retention_erasure_inventory" && n.After == 0 &&
				n.Generation == before.Generation+1 && n.Generation < int64(len(soloIntegrityRetentionErasureTables))
			replay := false
			if before.Erasure.Version != 0 || n.Erasure.Version != 0 {
				ordinary, generation = false, false
				replay = soloIntegrityErasureCursorTransition(before, n)
				if before.Erasure.Version != 0 && n.Erasure.Version == 0 && before.Erasure.Stage < 8 {
					replay = replay && slices.ContainsFunc(p.Findings, func(f SoloIntegrityFinding) bool {
						return f.Code == "erasure_receipt_binding" && f.Row == before.Erasure.ReceiptSequence
					})
				}
				if p.CheckedRows < 2 {
					return soloIntegrityJobFailure()
				}
			}
			zero := SoloIntegrityPendingStateCursor{}
			a, b := before.PendingState, n.PendingState
			if a != zero || b != zero {
				ordinary, generation = false, false
				if p.CheckedRows < 2 && len(p.Findings) == 0 {
					return soloIntegrityJobFailure()
				}
				if a == zero {
					replay = b != zero && n.Generation == before.Generation && n.After >= before.After
				} else if b != zero {
					replay = n.Generation == before.Generation && n.After == before.After && b.Version == a.Version && b.Stage == a.Stage && b.ReceiptRow == a.ReceiptRow && b.CutoffSequence == a.CutoffSequence && b.LastSequence > a.LastSequence
				} else {
					replay = n.Generation == before.Generation && n.After == a.ReceiptRow
				}
			}
			if !ordinary && !generation && !replay {
				return soloIntegrityJobFailure()
			}
		} else {
			if before.Phase == "retention_erasure_inventory" && before.Generation != int64(len(soloIntegrityRetentionErasureTables)-1) {
				return soloIntegrityJobFailure()
			}
			generation := int64(0)
			if n.Phase == "source_receipts" {
				generation = 1
			}
			if before.Erasure.Version != 0 || n.Erasure.Version != 0 || before.PendingState.Version != 0 || n.PendingState.Version != 0 || n.After != 0 || n.Generation != generation {
				return soloIntegrityJobFailure()
			}
		}
	}
	// The state is derived, never taken from the worker. Pages retained before
	// the PASS verdict existed keep their terminal "incomplete" bytes.
	want := soloIntegrityPageState(p)
	legacyTerminal := retained && want == "complete" && p.State == "incomplete"
	if (p.State != want && !legacyTerminal) || !soloIntegrityCoveragePendingMatches(p.Completed, p.Pending, retained) {
		return soloIntegrityJobFailure()
	}
	return nil
}

func soloIntegrityUnion(a, b []string) []string {
	out := append(slices.Clone(a), b...)
	slices.Sort(out)
	return slices.Compact(out)
}

// Coverage is reduced only by named proofs from their terminal scan phases.
// Unknown completion labels cannot discharge a mandatory family. In particular,
// checkpoint hashes alone do not prove the replay suffix or live projection.
func soloIntegrityCoveragePending(completed, pending []string) []string {
	out := make([]string, 0, len(pending)+len(soloIntegrityPending))
	for _, name := range pending {
		if !slices.Contains(soloIntegrityPending, name) {
			out = append(out, name)
		}
	}
	stateComplete := slices.Contains(completed, "state_checkpoint_hashes") &&
		slices.Contains(completed, "state_ordinary_replay_tail") &&
		!slices.Contains(pending, "state_tail_compensation_receipts") &&
		!slices.Contains(pending, "state_tail_erasure_receipts")
	knowledgeComplete := slices.Contains(completed, "knowledge_lineage_withdrawal_empty")
	for _, name := range soloIntegrityPending {
		if name == "state_checkpoint_tail" && stateComplete || name == "knowledge_lineage_withdrawal" && knowledgeComplete ||
			name == "pending_work" && (slices.Contains(completed, "pending_work_empty") || slices.Contains(completed, "pending_work")) ||
			name == "retention_erasure_receipts" && slices.Contains(completed, "retention_erasure_receipts_empty") {
			continue
		}
		out = append(out, name)
	}
	slices.Sort(out)
	return slices.Compact(out)
}

func soloIntegrityCoverageTransition(previous, page soloIntegrityJobPage) error {
	return soloIntegrityCoverageTransitionMode(previous, page, false)
}

// Retained v1 pages may conservatively keep mandatory caveats
// after their proofs. Accept only these exact supersets without rewriting bytes.
func soloIntegrityCoveragePendingMatches(completed, pending []string, retained bool) bool {
	want := soloIntegrityCoveragePending(completed, pending)
	if slices.Equal(pending, want) {
		return true
	}
	if !retained {
		return false
	}
	for mask := 1; mask < 1<<len(soloIntegrityPending); mask++ {
		var caveats []string
		for bit, name := range soloIntegrityPending {
			if mask&(1<<bit) != 0 {
				caveats = append(caveats, name)
			}
		}
		if slices.Equal(pending, soloIntegrityUnion(want, caveats)) {
			return true
		}
	}
	return false
}

func soloIntegrityCoverageTransitionMode(previous, page soloIntegrityJobPage, retained bool) error {
	if !soloIntegrityContains(page.Completed, previous.Completed) ||
		!soloIntegrityCoveragePendingMatches(page.Completed, page.Pending, retained) {
		return soloIntegrityJobFailure()
	}
	for _, name := range previous.Pending {
		if !slices.Contains(soloIntegrityPending, name) && !slices.Contains(page.Pending, name) {
			return soloIntegrityJobFailure()
		}
	}
	// A new page may first claim a coverage family only from the phase that
	// proves it, so a worker cannot manufacture PASS coverage on the terminal
	// page. Retained pages keep their exact historical bytes.
	if !retained {
		for _, name := range page.Completed {
			if phases, bound := soloIntegrityMarkerPhase[name]; bound && !slices.Contains(previous.Completed, name) && !slices.Contains(phases, page.Before.Phase) {
				return soloIntegrityJobFailure()
			}
		}
	}
	for _, proof := range []struct{ name, before, after string }{
		{"state_checkpoint_hashes", "state_checkpoints", "state_tail"},
		{"state_ordinary_replay_tail", "state_tail", "state_erasure_copies"},
		{"knowledge_lineage_withdrawal_empty", "knowledge", "knowledge_inventory"},
	} {
		if slices.Contains(page.Completed, proof.name) && !slices.Contains(previous.Completed, proof.name) {
			legacyKnowledge := retained && proof.name == "knowledge_lineage_withdrawal_empty" && page.Next != nil && page.Next.Phase == "withdrawal_barriers"
			if page.Before.Phase != proof.before || page.Next == nil || (page.Next.Phase != proof.after && !legacyKnowledge) || len(page.Findings) != 0 {
				return soloIntegrityJobFailure()
			}
		}
	}
	if slices.Contains(page.Completed, "knowledge_physical_inventory") && !slices.Contains(previous.Completed, "knowledge_physical_inventory") {
		if page.Before.Phase != "knowledge_inventory" || page.Before.Generation != int64(len(soloIntegrityKnowledgeEmptyTables)-1) ||
			page.Next == nil || page.Next.Phase != "withdrawal_barriers" || len(page.Findings) != 0 || len(previous.Findings) != 0 {
			return soloIntegrityJobFailure()
		}
	}
	if slices.Contains(page.Completed, "retention_erasure_physical_inventory") && !slices.Contains(previous.Completed, "retention_erasure_physical_inventory") {
		if page.Before.Phase != "retention_erasure_inventory" || page.Before.Generation != int64(len(soloIntegrityRetentionErasureTables)-1) || page.Next == nil || page.Next.Phase != "pending_work" || page.Next.After != 0 || page.Next.Generation != 0 || len(page.Findings) != 0 || len(previous.Findings) != 0 {
			return soloIntegrityJobFailure()
		}
	}
	if slices.Contains(page.Completed, "erasure_manifest_bindings_v1") && !slices.Contains(previous.Completed, "erasure_manifest_bindings_v1") {
		if page.Before.Phase != "erasure_receipts" || page.Before.Erasure != (SoloIntegrityErasureCursor{}) ||
			page.Next == nil || *page.Next != (SoloIntegrityScanCursor{Phase: "retention_erasure_inventory"}) ||
			!slices.Contains(page.Completed, "erasure_sealed_closure_bindings") || len(page.Findings) != 0 || len(previous.Findings) != 0 {
			return soloIntegrityJobFailure()
		}
	}
	for _, proof := range []string{"pending_work_empty", "retention_erasure_receipts_empty"} {
		if slices.Contains(page.Completed, proof) && !slices.Contains(previous.Completed, proof) {
			inventoryEmpty := proof == "retention_erasure_receipts_empty" && page.Before.Phase == "retention_erasure_inventory"
			if inventoryEmpty {
				if page.Before.Generation != int64(len(soloIntegrityRetentionErasureTables)-1) ||
					page.Before.Erasure != (SoloIntegrityErasureCursor{}) || page.Before.PendingState != (SoloIntegrityPendingStateCursor{}) ||
					page.Next == nil || *page.Next != (SoloIntegrityScanCursor{Phase: "pending_work"}) ||
					page.CheckedRows < len(soloIntegrityRetentionErasureTables)+2 ||
					!slices.Contains(page.Completed, "retention_erasure_physical_inventory") || len(page.Findings) != 0 || len(previous.Findings) != 0 {
					return soloIntegrityJobFailure()
				}
				continue
			}
			nextValid := retained && page.Next == nil
			if page.Next != nil && page.Next.After == 0 && page.Next.Generation == 0 {
				nextValid = page.Next.Phase == "retention_erasure_inventory" ||
					(retained && proof == "retention_erasure_receipts_empty" && page.Next.Phase == "pending_work")
			}
			if page.Before.Phase != "erasure_receipts" || !nextValid || len(page.Findings) != 0 {
				return soloIntegrityJobFailure()
			}
		}
	}
	if slices.Contains(page.Completed, "pending_work") && !slices.Contains(previous.Completed, "pending_work") {
		if page.Before.Phase != "pending_work" || page.Before.Generation != int64(len(soloIntegrityPendingWorkTables)-1) ||
			page.Next != nil || len(page.Findings) != 0 || len(previous.Findings) != 0 {
			return soloIntegrityJobFailure()
		}
	}
	return nil
}

// A retired job's artifact may already be gone; no reader may use it.
func soloIntegrityJobLive(ctx context.Context, tx *sql.Tx, job string) error {
	var retired bool
	if err := tx.QueryRowContext(ctx, `SELECT `+soloIntegrityArtifactRetiredSQL+` FROM solo_integrity_jobs j WHERE j.job_id=?`, "", job).Scan(&retired); err != nil {
		return err
	}
	if retired {
		return soloIntegrityJobFailure()
	}
	return nil
}

// soloIntegrityStepPlan is what a step needs from its admission to run the
// worker without holding any transaction: the immutable request and the exact
// retained chain position it was computed from.
type soloIntegrityStepPlan struct {
	job, command string
	witness      soloIntegrityJobWitness
	last         soloIntegrityJobPage
	cursor       SoloIntegrityScanCursor
	request      SoloIntegrityWorkerRequest
	// replay is set when the command already names a retained page.
	replay *soloIntegrityJobPage
}

func (s *Store) soloIntegrityStep(ctx context.Context, a soloIntegrityJobAdmission, job, command string, cfg soloworker.Config, runner soloIntegrityJobRunner) (soloIntegrityJobPage, error) {
	var zero soloIntegrityJobPage
	if runner == nil {
		return zero, soloIntegrityJobFailure()
	}
	plan, err := s.soloIntegrityStepPlan(ctx, &a, job, command)
	if err != nil || plan.replay != nil {
		if plan.replay != nil {
			return *plan.replay, err
		}
		return zero, err
	}
	result, peak, err := runner(ctx, cfg, plan.request)
	if err != nil {
		return zero, err
	}
	return s.soloIntegrityStepCommit(ctx, &a, plan, result, peak)
}

// soloIntegrityStepPlan loads the job under a full fence and fixes the cursor
// the worker will scan. A command retry returns the exact retained page and
// never reruns a scan; an old page command cannot be repurposed.
func (s *Store) soloIntegrityStepPlan(ctx context.Context, a *soloIntegrityJobAdmission, job, command string) (plan soloIntegrityStepPlan, err error) {
	if domain.ValidateSoloID(job) != nil || domain.ValidateSoloID(command) != nil {
		return plan, soloIntegrityJobFailure()
	}
	work, cancel, err := soloIntegrityJobContext(ctx, a)
	if err != nil {
		return plan, err
	}
	defer func() { err = soloIntegrityWorkError(work, err); cancel() }()
	ctx = work
	plan.job, plan.command = job, command
	if plan.witness, plan.last, err = s.soloIntegrityJobLoad(ctx, a, job); err != nil {
		return plan, err
	}
	if err = soloIntegrityJobLive(ctx, a.Transaction.tx, job); err != nil {
		return plan, err
	}
	var retainedJob string
	var retainedStep int64
	err = a.Transaction.tx.QueryRowContext(ctx, `SELECT job_id,step FROM solo_integrity_steps WHERE command_id=?`, command).Scan(&retainedJob, &retainedStep)
	if err == nil {
		if retainedJob != job {
			return plan, soloIntegrityJobFailure()
		}
		if retainedStep == plan.last.Step {
			page := plan.last
			plan.replay = &page
			return plan, nil
		}
		var id string
		var page soloIntegrityJobPage
		err = a.Transaction.tx.QueryRowContext(ctx, `SELECT range_payload_id FROM solo_integrity_steps WHERE job_id=? AND step=?`, job, retainedStep).Scan(&id)
		if err == nil {
			err = s.soloIntegrityJobDecode(ctx, a, id, &page)
		}
		plan.replay = &page
		return plan, err
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return plan, err
	}
	plan.cursor = plan.witness.Snapshot.Cursor
	if plan.last.Step > 0 {
		if plan.last.State != "incomplete" || plan.last.Next == nil {
			return plan, domain.Fail("incomplete", "integrity coverage cannot advance")
		}
		plan.cursor = *plan.last.Next
	}
	plan.request = plan.witness.Snapshot
	plan.request.Cursor = plan.cursor
	return plan, nil
}

// soloIntegrityStepCommit admits the worker's page under a (fresh) admission.
// The retained chain must still end exactly where the plan was computed.
func (s *Store) soloIntegrityStepCommit(ctx context.Context, a *soloIntegrityJobAdmission, plan soloIntegrityStepPlan, result SoloIntegrityWorkerResult, peak uint64) (soloIntegrityJobPage, error) {
	var zero soloIntegrityJobPage
	work, cancel, err := soloIntegrityJobContext(ctx, a)
	if err != nil {
		return zero, err
	}
	defer cancel()
	job, command, cursor := plan.job, plan.command, plan.cursor
	w, last, err := s.soloIntegrityJobLoad(work, a, job)
	if err != nil {
		return zero, err
	}
	if !reflect.DeepEqual(w, plan.witness) || !reflect.DeepEqual(last, plan.last) {
		return zero, soloIntegrityStoreChanged()
	}
	if err = soloIntegrityJobLive(work, a.Transaction.tx, job); err != nil {
		return zero, err
	}
	var exists bool
	if err = a.Transaction.tx.QueryRowContext(work, `SELECT EXISTS(SELECT 1 FROM solo_integrity_steps WHERE command_id=?)`, command).Scan(&exists); err != nil {
		return zero, err
	}
	if exists {
		return zero, soloIntegrityStoreChanged()
	}
	if err = soloIntegrityContextError(work); err != nil {
		return zero, err
	}
	if err = s.soloIntegrityJobFence(work, a); err != nil {
		return zero, err
	}
	if len(result.Completed) > 64 || len(result.Pending) > 64 || len(result.Findings) > 64 {
		return zero, soloIntegrityJobFailure()
	}
	for _, list := range [][]string{result.Completed, result.Pending} {
		seen := map[string]bool{}
		for _, x := range list {
			if x == "" || len(x) > 128 || seen[x] {
				return zero, soloIntegrityJobFailure()
			}
			seen[x] = true
		}
	}
	completed := soloIntegrityUnion(last.Completed, result.Completed)
	pending := soloIntegrityCoveragePending(completed, soloIntegrityUnion(last.Pending, result.Pending))
	page := soloIntegrityJobPage{Version: "solo-integrity-page/v1", JobID: job, CommandID: command, WitnessDigest: w.WitnessDigest, State: "incomplete", Step: last.Step + 1, Before: cursor, Next: result.Next, CheckedRows: result.CheckedRows, Completed: completed, Pending: pending, Findings: result.Findings, PeakBytes: peak}
	page.State = soloIntegrityPageState(page)
	if err = soloIntegrityValidatePage(cursor, page); err != nil {
		return zero, err
	}
	if err = soloIntegrityCoverageTransition(last, page); err != nil {
		return zero, err
	}
	rangePayload, err := s.soloIntegrityJobPayload(work, a, page)
	if err != nil {
		return zero, err
	}
	findings, err := s.soloIntegrityJobPayload(work, a, page.Findings)
	if err != nil {
		return zero, err
	}
	if err = s.soloIntegrityJobCommand(work, a, command, "integrity.step", map[string]any{"job_id": job, "before": cursor, "witness_digest": w.WitnessDigest}, rangePayload); err != nil {
		return zero, err
	}
	var previous sql.NullString
	if last.Step > 0 {
		previous.Valid = true
		if err = a.Transaction.tx.QueryRowContext(work, `SELECT step_digest FROM solo_integrity_steps WHERE job_id=? AND step=?`, job, last.Step).Scan(&previous.String); err != nil {
			return zero, err
		}
	}
	at := time.Now().UnixMicro()
	subsystem := soloIntegritySubsystem(cursor.Phase)
	row := soloIntegrityPageRow(job, page.Step, command, previous, subsystem, rangePayload.ID, page.CheckedRows, findings.ID, page.State, at)
	raw, _ := json.Marshal(row)
	if err = admitAuthorization(work, a.Admission, row); err != nil {
		return zero, err
	}
	if err = s.soloIntegrityJobFence(work, a); err != nil {
		return zero, err
	}
	var prior any
	if previous.Valid {
		prior = previous.String
	}
	_, err = a.Transaction.tx.ExecContext(work, `INSERT INTO solo_integrity_steps VALUES(?,?,?,?,?,?,?,?,?,?,?)`, job, page.Step, command, prior, soloDigest(raw), subsystem, rangePayload.ID, page.CheckedRows, findings.ID, page.State, at)
	if err == nil {
		err = s.soloIntegrityJobAccount(work, a, 1)
	}
	if err != nil {
		return zero, err
	}
	return page, nil
}
