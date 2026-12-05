package store

import (
	"context"
	"database/sql"
	"errors"
	"maps"
	"os"
	"path/filepath"
	"slices"

	"github.com/ajadi/quipu3/internal/domain"
	"github.com/ajadi/quipu3/internal/scopepolicy"
	"github.com/ajadi/quipu3/internal/soloworker"
)

// Configuration comes from server composition, never from Solo arguments.
// A configured directory does not authorize a source or manufacture a witness.
type soloIntegrityDeliveryConfiguration struct {
	artifacts string
	worker    soloworker.Config
	sessions  map[soloIntegrityDeliveryBinding]string
}

type soloIntegrityDeliveryBinding struct {
	principal, binding, project string
}

// ConfigureSoloIntegrityDeliverySession selects an exact server-owned header.
// Selection grants no authority: admission revalidates its registry and policy.
// Replacing a selection publishes a new configuration; existing readers retain
// their immutable copy rather than observing a partially changed binding.
func (s *Store) ConfigureSoloIntegrityDeliverySession(principal, binding, project, sessionID string) error {
	if s == nil || !scopepolicy.Text(principal) || len(principal) > 128 || !scopepolicy.Text(binding) || len(binding) > 128 || !scopepolicy.Text(project) || len(project) > 128 || domain.ValidateSoloID(sessionID) != nil {
		return soloIntegrityJobFailure()
	}
	s.soloIntegrityDeliveryMu.Lock()
	defer s.soloIntegrityDeliveryMu.Unlock()
	if s.soloIntegrityDeliveryConfig == nil {
		return soloIntegrityJobFailure()
	}
	c := *s.soloIntegrityDeliveryConfig
	c.sessions = maps.Clone(c.sessions)
	if c.sessions == nil {
		c.sessions = make(map[soloIntegrityDeliveryBinding]string)
	}
	c.sessions[soloIntegrityDeliveryBinding{principal, binding, project}] = sessionID
	s.soloIntegrityDeliveryConfig = &c
	return nil
}

func soloIntegrityDeliveryWorkerCopy(c soloworker.Config) soloworker.Config {
	c.Args, c.Env = slices.Clone(c.Args), slices.Clone(c.Env)
	if c.BuildProof != nil {
		p := *c.BuildProof
		c.BuildProof = &p
	}
	return c
}

// ConfigureSoloIntegrityDelivery installs immutable trusted process settings.
// Run still verifies the build receipt and confinement before opening SQL.
func (s *Store) ConfigureSoloIntegrityDelivery(artifacts string, worker soloworker.Config) error {
	if s == nil || !filepath.IsAbs(artifacts) || filepath.Clean(artifacts) != artifacts || (worker.Executable != "" && (!filepath.IsAbs(worker.Staging) || filepath.Clean(worker.Staging) != artifacts)) {
		return soloIntegrityJobFailure()
	}
	info, err := os.Lstat(artifacts)
	if err != nil {
		return err
	}
	if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return soloIntegrityJobFailure()
	}
	s.soloIntegrityDeliveryMu.Lock()
	defer s.soloIntegrityDeliveryMu.Unlock()
	if s.soloIntegrityDeliveryConfig != nil {
		return soloIntegrityJobFailure()
	}
	if err = soloIntegrityArtifactProbe(artifacts); err != nil {
		return err
	}
	// Startup maintenance is bounded by the artifact caps, not by a duration.
	if _, err = s.soloIntegrityArtifactMaintain(context.Background(), artifacts); err != nil {
		return err
	}
	s.soloIntegrityDeliveryConfig = &soloIntegrityDeliveryConfiguration{artifacts: artifacts, worker: soloIntegrityDeliveryWorkerCopy(worker)}
	return nil
}

func (s *Store) soloIntegrityDeliverySettings() (*soloIntegrityDeliveryConfiguration, error) {
	if s == nil {
		return nil, soloIntegrityJobFailure()
	}
	s.soloIntegrityDeliveryMu.RLock()
	defer s.soloIntegrityDeliveryMu.RUnlock()
	if s.soloIntegrityDeliveryConfig == nil {
		return nil, soloIntegrityJobFailure()
	}
	c := *s.soloIntegrityDeliveryConfig
	c.worker = soloIntegrityDeliveryWorkerCopy(c.worker)
	c.sessions = maps.Clone(c.sessions)
	return &c, nil
}

// Resolve the exact server selection or one unambiguous immutable registry
// header. Scalar admission precedes hydration; a selector label is not a handle.
func (s *Store) soloIntegrityDeliveryAdmission(ctx context.Context, principal, binding string, selector scopepolicy.Selector, command string, current func(context.Context, string) error) (g *leaseTransaction, owner soloIntakeAdmission, duplicate string, err error) {
	if current == nil || !scopepolicy.Text(principal) || len(principal) > 128 || !scopepolicy.Text(binding) || len(binding) > 128 || (command != "" && domain.ValidateSoloID(command) != nil) {
		return nil, owner, "", soloIntegrityJobFailure()
	}
	if err = current(ctx, principal); err != nil {
		return
	}
	if err = s.lockClientReadAuthority(ctx); err != nil {
		return
	}
	defer s.authority.RUnlock()
	g, err = s.beginLeaseTransaction(ctx)
	if err != nil {
		return
	}
	defer func() {
		if err != nil {
			_ = g.close()
			g = nil
		}
	}()
	if err = soloIntegrityResumeSchema(ctx, g.tx); err != nil {
		return
	}
	if err = soloOwnerControlBounds(ctx, g.tx); err != nil {
		return
	}
	cfg, e := s.soloIntegrityDeliverySettings()
	if e != nil {
		err = e
		return
	}
	var count, bytes int64
	predicate := `core_id=? AND principal=? AND binding_kind='local' AND binding_id=? AND project_scope=?`
	args := []any{s.identity, principal, binding, selector.CurrentProject}
	if selected := cfg.sessions[soloIntegrityDeliveryBinding{principal, binding, selector.CurrentProject}]; selected != "" {
		predicate += ` AND session_id=?`
		args = append(args, selected)
	}
	if err = g.tx.QueryRowContext(ctx, `SELECT count(*),coalesce(max(length(CAST(session_id AS BLOB))),0) FROM solo_sessions WHERE `+predicate, args...).Scan(&count, &bytes); err != nil {
		return
	}
	if count != 1 || bytes != 36 {
		err = soloIntegrityJobFailure()
		return
	}
	owner = soloIntakeAdmission{principal: principal, binding: binding, selector: selector}
	owner.selector.RelatedScopes = slices.Clone(selector.RelatedScopes)
	if err = g.tx.QueryRowContext(ctx, `SELECT session_id FROM solo_sessions WHERE `+predicate, args...).Scan(&owner.id); err != nil {
		return
	}
	if domain.ValidateSoloID(owner.id) != nil {
		err = soloIntegrityJobFailure()
		return
	}
	if err = owner.prepare(ctx, s, g.tx); err != nil {
		return
	}
	// The lease carries the issued decision expiry; the caller's own deadline
	// stays on ctx and is not folded into authority.
	if _, err = g.arm(owner.expiresAt); err != nil {
		return
	}
	if err = current(ctx, principal); err != nil {
		return
	}
	if command == "" {
		return
	}
	var exists bool
	if err = g.tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM solo_commands WHERE command_id=?)`, command).Scan(&exists); err != nil {
		return
	}
	if exists {
		if err = g.tx.QueryRowContext(ctx, `SELECT count(*),coalesce(max(length(CAST(j.job_id AS BLOB))),0) FROM solo_integrity_jobs j JOIN solo_commands c ON c.command_id=j.command_id WHERE c.command_id=? AND c.operation='integrity.start' AND c.core_id=? AND c.principal=? AND c.binding_kind='local' AND c.binding_id=? AND c.project_scope=?`, command, s.identity, principal, binding, selector.CurrentProject).Scan(&count, &bytes); err != nil {
			return
		}
		if count != 1 || bytes != 36 {
			err = soloIntegrityJobFailure()
			return
		}
		if err = g.tx.QueryRowContext(ctx, `SELECT job_id FROM solo_integrity_jobs WHERE command_id=?`, command).Scan(&duplicate); err != nil {
			return
		}
	}
	return
}

func soloIntegrityDeliveryCurrent(owner soloIntakeAdmission, current func(context.Context, string) error) func(context.Context) (soloIntakeAdmission, error) {
	return func(ctx context.Context) (soloIntakeAdmission, error) { return owner, current(ctx, owner.principal) }
}

func soloIntegrityDeliveryStartReceipt(job, command string, a soloIntegrityJobAdmission) domain.SoloIntegrityStartReceipt {
	var unproven []string
	if a.resumeSeal != nil {
		unproven = soloIntegrityUnprovenList(a.resumeSeal.Receipt.Unproven)
	}
	return domain.SoloIntegrityStartReceipt{Version: "solo-integrity-start/v1", JobID: job, CommandID: command, Witness: domain.SoloIntegrityWitness{ArtifactID: a.ArtifactID, WitnessDigest: a.WitnessDigest, SHA256: a.Snapshot.SHA256, Bytes: a.Snapshot.Bytes, CoreID: a.Snapshot.CoreID, SchemaVersion: a.Snapshot.SchemaVersion}, State: "incomplete", Completed: []string{}, Pending: soloIntegrityUnion(soloIntegrityPhases, soloIntegrityPending), Unproven: unproven}
}

// soloIntegrityUnsupportedStore refuses, before any write, a store that holds
// content the integrity snapshot cannot cover yet (solo-operations-v1,
// "Supported stores"), and names that content. It only makes the refusal
// specific: the per-row copy-authority proofs remain authoritative and still
// fail closed on anything this check does not name.
func soloIntegrityUnsupportedStore(ctx context.Context, tx *sql.Tx, principal string) error {
	_, err := soloIntegrityStoreProfile(ctx, tx, principal)
	return err
}

// soloIntegrityStoreProfile is that gate for principal, the admitted local
// owner. wide reports the owner-wide admission: command history outside the
// proven families, or a populated owner ledger (soloIntegrityOwnerLedgerTables),
// on a store that qualifies for it (solo-operations-v1, "Owner-wide admission").
func soloIntegrityStoreProfile(ctx context.Context, tx *sql.Tx, principal string) (wide bool, err error) {
	// The plain write and serve commands store memories outside the owner's
	// policy. They have no copy-authority proof; say so before anything else
	// reads them. This boolean discloses no content.
	var plain bool
	if err = tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM atoms WHERE authorization_model<>'scope-policy-v1')`).Scan(&plain); err != nil {
		return false, err
	}
	if plain {
		return false, domain.Fail("not_available", "integrity.start does not yet support stores with memories written by the plain write or serve commands")
	}
	var unsupportedErasure bool
	// Only locally cleaned native note chains, and the exact erased first State
	// transition shape below, have row and ledger proofs.
	// This is an early shape check, not copy authority: the later exhaustive
	// cursors still authenticate every retained row and native redaction.
	if err = tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM erasure_receipts r
 WHERE r.target_count!=(SELECT count(*) FROM erasure_source_roots s WHERE s.receipt_id=r.receipt_id)
 OR (NOT `+soloIntegrityErasedStateRootSQL+` AND EXISTS(SELECT 1 FROM erasure_objects o WHERE o.receipt_id=r.receipt_id AND o.object_kind NOT IN ('source','evidence','assertion')))
 OR NOT EXISTS(SELECT 1 FROM erasure_gc g WHERE g.receipt_id=r.receipt_id AND g.phase='backups'
 AND g.pending_reason='backup_horizon_unknown' AND g.payload_rows_done>0 AND g.payload_bytes_removed>0
 AND g.free_pages IS NOT NULL AND g.wal_bytes IS NOT NULL AND g.backup_expiry_at IS NULL))`).Scan(&unsupportedErasure); err != nil {
		return false, err
	}
	if unsupportedErasure {
		return false, domain.Fail("not_available", "integrity.start does not yet support this erased content or unfinished local cleanup")
	}
	// Erased State roots have their own exact supported shape, named separately.
	if err = soloIntegrityErasedStateGate(ctx, tx); err != nil {
		return false, err
	}
	// Terminal integrity job graphs and identity-only restore previews have a
	// copy-authority proof. Any other command operation (including
	// restore.apply/disposition) is admitted only owner-wide; on a store that
	// does not qualify it is still named here before any write.
	var operation string
	err = tx.QueryRowContext(ctx, `SELECT operation FROM solo_commands WHERE operation NOT IN ('session.begin','integrity.start','integrity.step','restore.preview') ORDER BY operation LIMIT 1`).Scan(&operation)
	if errors.Is(err, sql.ErrNoRows) {
		// A write enrolled in a session (quipu_write inside a begun session)
		// leaves no command row, only a direct admission with its effect. It is
		// history outside the proven families exactly like a command is: the
		// session.begin graph proof refuses its payload sources, and it is
		// admitted only on a store that qualifies owner-wide (solo-operations-v1,
		// "Owner-wide admission"), where its tables are named unproven.
		err = tx.QueryRowContext(ctx, `SELECT 'session-enrolled write' WHERE EXISTS(SELECT 1 FROM solo_session_admissions WHERE origin_kind='direct' AND origin_id NOT IN (SELECT command_id FROM solo_commands))`).Scan(&operation)
	}
	switch {
	case err == nil:
		if wide, err = soloIntegrityOwnerWide(ctx, tx, principal); err != nil {
			return false, err
		}
		if !wide {
			return false, domain.Fail("not_available", "integrity.start does not yet support stores with "+operation+" command history")
		}
	case !errors.Is(err, sql.ErrNoRows):
		return false, err
	default:
		// The owner's Knowledge, contradiction, evidence, temporal and
		// source-lifecycle writes record no Solo command, so a store that
		// only used them has no command history to trigger the rule above.
		// Their ledger tables have no content proof; the store shape that
		// qualifies is the same, and a store that does not qualify is named
		// here instead of failing inside a graph proof.
		table, e := soloIntegrityFirstPopulated(ctx, tx, soloIntegrityOwnerLedgerTables)
		if e != nil {
			return false, e
		}
		if table != "" {
			blocker, e := soloIntegrityOwnerWideBlocker(ctx, tx, principal)
			if e != nil {
				return false, e
			}
			if blocker != "" {
				// A barred table (client grant, erasure) names itself; a
				// command of another owner leaves the ledger table named.
				if blocker == "command history" {
					blocker = table
				}
				return false, domain.Fail("not_available", "populated source family has no complete content proof: "+blocker)
			}
			wide = true
		}
	}
	// One active job per store: an unfinished, unretired job keeps the slot.
	// The caller already admitted the current local owner; this boolean
	// discloses no protected content. Copy authority (GET/HISTORY and every
	// history row) is still proven later by the history cursor.
	var active bool
	if err = tx.QueryRowContext(ctx, `SELECT `+soloIntegrityJobActiveSQL, "").Scan(&active); err != nil {
		return false, err
	}
	if active {
		return false, domain.Fail("busy", "integrity job already active")
	}
	return wide, nil
}

func (s *Store) DeliverSoloIntegrityStart(ctx context.Context, principal, binding string, selector scopepolicy.Selector, command string, current func(context.Context, string) error, admit scopepolicy.Admission, publish func(context.Context, domain.SoloIntegrityStartReceipt) error) (err error) {
	defer func() { err = soloStorageBackpressure(err) }()
	if admit == nil || publish == nil || domain.ValidateSoloID(command) != nil {
		return soloIntegrityJobFailure()
	}
	cfg, err := s.soloIntegrityDeliverySettings()
	if err != nil {
		return err
	}
	// Best effort, completed and released before any reservation is taken.
	// It has no duration of its own: only the caller bounds it.
	_, _ = s.soloIntegrityArtifactMaintain(ctx, cfg.artifacts)
	var superseded bool
	defer func() {
		// Runs after every reservation release below; a later start sweeps
		// what this misses.
		if superseded {
			_, _ = s.soloIntegrityArtifactMaintain(ctx, cfg.artifacts)
		}
	}()
	g, owner, duplicate, err := s.soloIntegrityDeliveryAdmission(ctx, principal, binding, selector, command, current)
	if err != nil {
		return err
	}
	auth := soloIntegrityDeliveryCurrent(owner, current)
	if duplicate != "" {
		if err = g.close(); err != nil {
			return err
		}
		artifact, e := s.soloIntegrityDeliveryPublished(ctx, cfg.artifacts, duplicate)
		if e != nil {
			return e
		}
		r, e := s.resumeSoloIntegrityJob(ctx, duplicate, auth, admit)
		if e != nil {
			return e
		}
		defer r.close()
		if r.admission.ArtifactID != artifact {
			return soloIntegrityJobFailure()
		}
		receipt := soloIntegrityDeliveryStartReceipt(duplicate, command, r.admission)
		return r.commitThen(ctx, func(work context.Context) error { return publish(work, receipt) })
	}
	err = soloIntegrityUnsupportedStore(ctx, g.tx, owner.principal)
	if e := g.close(); err == nil {
		err = e
	}
	if err != nil {
		return err
	}
	// An intact index written by ordinary transactions gets the one layout
	// the copy-authority proof compares, before any baseline is taken.
	if _, err = s.soloIntegrityCanonicalFTS(ctx, owner, auth, admit); err != nil {
		return err
	}
	// Preparation runs in bounded units on the operation's own connection;
	// no transaction or reservation spans two units.
	op, err := s.openSoloIntegrityOperation(ctx, owner, auth, admit)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, op.close()) }()
	if err = op.unit(ctx, soloIntegrityUnitRead, nil, func(ctx context.Context) (e error) {
		// The admission checks again, under the operation's fixed baselines;
		// its answer selects the proofs the coordinator runs.
		op.wide, e = soloIntegrityStoreProfile(ctx, op.lease.tx, op.owner.principal)
		return e
	}); err != nil {
		return err
	}
	if err = op.sanitize(ctx); err != nil {
		return err
	}
	cap, err := op.coordinate(ctx)
	if err != nil {
		return err
	}
	artifactID, err := newIntakeID()
	if err != nil {
		return err
	}
	name, err := soloIntegrityArtifactNames(cfg.artifacts, artifactID)
	if err != nil {
		return err
	}
	physical, err := op.copySnapshot(ctx, cap, name.Staging, soloIntegritySnapshotLimit)
	if err != nil {
		return err
	}
	if err = op.final(ctx, cap, name, physical, command, publish); err != nil {
		if !op.committed {
			// No job admitted this artifact: nothing names it.
			if e := os.Remove(name.Staging); e != nil && !errors.Is(e, os.ErrNotExist) {
				err = errors.Join(err, e)
			}
		}
		return err
	}
	superseded = true
	return nil
}

// A replayed start is acknowledged only once its final artifact name exists.
// An interrupted publication is completed by a checked sweep; otherwise the
// receipt stays withheld and the caller may retry.
func (s *Store) soloIntegrityDeliveryPublished(ctx context.Context, root, job string) (string, error) {
	var artifact string
	if err := s.db.QueryRowContext(ctx, `SELECT artifact_id FROM solo_integrity_jobs WHERE job_id=?`, job).Scan(&artifact); err != nil {
		return "", err
	}
	name, err := soloIntegrityArtifactNames(root, artifact)
	if err != nil {
		return "", err
	}
	published := func() bool {
		info, e := os.Lstat(name.Final)
		return e == nil && info.Mode().IsRegular()
	}
	if published() {
		return artifact, nil
	}
	if _, err = s.soloIntegrityArtifactMaintain(ctx, root); err != nil {
		return "", errors.Join(domain.Fail("not_available", "integrity artifact is not published"), err)
	}
	if !published() {
		return "", domain.Fail("not_available", "integrity artifact is not published")
	}
	return artifact, nil
}

func soloIntegrityDeliveryStepReceipt(p soloIntegrityJobPage) domain.SoloIntegrityStepReceipt {
	r := domain.SoloIntegrityStepReceipt{Version: p.Version, JobID: p.JobID, CommandID: p.CommandID, WitnessDigest: p.WitnessDigest, State: p.State, Step: p.Step, Before: domain.SoloIntegrityScanCursor{Phase: p.Before.Phase, After: p.Before.After, Generation: p.Before.Generation}, CheckedRows: p.CheckedRows, Completed: slices.Clone(p.Completed), Pending: slices.Clone(p.Pending), PeakBytes: p.PeakBytes}
	if p.Next != nil {
		r.Next = &domain.SoloIntegrityScanCursor{Phase: p.Next.Phase, After: p.Next.After, Generation: p.Next.Generation}
	}
	r.Findings = make([]domain.SoloIntegrityFinding, len(p.Findings))
	for i, f := range p.Findings {
		r.Findings[i] = domain.SoloIntegrityFinding{Code: f.Code, Row: f.Row}
	}
	return r
}

func (s *Store) DeliverSoloIntegrityStep(ctx context.Context, principal, binding string, selector scopepolicy.Selector, command string, args domain.SoloJobArguments, current func(context.Context, string) error, admit scopepolicy.Admission, publish func(context.Context, domain.SoloIntegrityStepReceipt) error) error {
	return soloStorageBackpressure(s.deliverSoloIntegrityStep(ctx, principal, binding, selector, command, args, current, admit, publish))
}

func (s *Store) deliverSoloIntegrityStep(ctx context.Context, principal, binding string, selector scopepolicy.Selector, command string, args domain.SoloJobArguments, current func(context.Context, string) error, admit scopepolicy.Admission, publish func(context.Context, domain.SoloIntegrityStepReceipt) error) error {
	if admit == nil || publish == nil || domain.ValidateSoloID(args.JobID) != nil || domain.ValidateSoloID(command) != nil {
		return soloIntegrityJobFailure()
	}
	cfg, err := s.soloIntegrityDeliverySettings()
	if err != nil {
		return err
	}
	// Step command replay is checked by the private sealed page ledger.
	g, owner, _, err := s.soloIntegrityDeliveryAdmission(ctx, principal, binding, selector, "", current)
	if err != nil {
		return err
	}
	if err = g.close(); err != nil {
		return err
	}
	auth := soloIntegrityDeliveryCurrent(owner, current)
	r, err := s.resumeSoloIntegrityJob(ctx, args.JobID, auth, admit)
	if err != nil {
		return err
	}
	plan, err := s.soloIntegrityStepPlan(ctx, &r.admission, args.JobID, command)
	if err != nil {
		return errors.Join(err, r.close())
	}
	if plan.replay != nil {
		defer r.close()
		receipt := soloIntegrityDeliveryStepReceipt(*plan.replay)
		return r.commitThen(ctx, func(work context.Context) error { return publish(work, receipt) })
	}
	// The worker reads only the sealed private artifact. No transaction or
	// gate is held while it runs: the operation's own connection observes the
	// store, and its renewals keep a chain of live decisions over the run.
	if err = r.close(); err != nil {
		return err
	}
	observer, err := s.openSoloIntegrityOperation(ctx, owner, auth, admit)
	if err != nil {
		return err
	}
	result, peak, err := observer.runWorker(ctx, args.JobID, func(work context.Context) (SoloIntegrityWorkerResult, uint64, error) {
		return soloIntegrityProcess(work, cfg.worker, plan.request)
	})
	if e := observer.close(); err == nil {
		err = e
	}
	if err != nil {
		return err
	}
	// The page commits only after the passing final renewal and a fresh
	// admission that finds the retained chain exactly where it was.
	r, err = s.resumeSoloIntegrityJob(ctx, args.JobID, auth, admit)
	if err != nil {
		return err
	}
	defer r.close()
	page, err := s.soloIntegrityStepCommit(ctx, &r.admission, plan, result, peak)
	if err != nil {
		return err
	}
	receipt := soloIntegrityDeliveryStepReceipt(page)
	return r.commitThen(ctx, func(work context.Context) error { return publish(work, receipt) })
}
