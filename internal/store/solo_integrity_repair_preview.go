package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"reflect"
	"time"

	"github.com/ajadi/quipu3/internal/domain"
	"github.com/ajadi/quipu3/internal/scopepolicy"
)

// This preview seals bounded canonical inputs for the selected derived indexes.
// It does not authorize a canonical inverse. The caller holds the authority
// reservation through Commit/Close; staging never changes the source indexes.
type soloFTSRepairPreviewWitness struct {
	Version, JobID, JobWitness, Core, Schema, Sources, Copies, Bodies string
	Epoch                                                             int64
	Atoms, Events                                                     int64
	Subsystems                                                        []string `json:",omitempty"`
	Vectors                                                           string   `json:",omitempty"`
	State                                                             string   `json:",omitempty"`
}

func soloRepairSubsystems(v []string) []string {
	if len(v) == 0 {
		return []string{"fts"}
	}
	return v
}

func soloRepairVersion(v []string, kind string) string {
	if len(v) == 1 && v[0] == "fts" {
		return "solo-fts-repair-" + kind + "/v1"
	}
	return "solo-derived-repair-" + kind + "/v1"
}

type soloFTSRepairPreviewReceipt struct {
	Version, CommandID, PreviewID, WitnessDigest string
	ExpiresAt                                    int64
}
type soloIntegrityFTSRepairPreview struct {
	repair     *soloIntegrityFTSRepair
	vector     *soloIntegrityVectorRepair
	state      *soloIntegrityStateRepair
	command    string
	args       domain.SoloRebuildPreviewArguments
	jobWitness string
}

func (s *Store) beginSoloIntegrityFTSRepairPreview(ctx context.Context, atoms *soloIntegrityAtomSourceCursor, copies *soloIntegrityAtomCopyCursor, current func(context.Context) (soloIntakeAdmission, error), admit scopepolicy.Admission, command string, args domain.SoloRebuildPreviewArguments) (c *soloIntegrityFTSRepairPreview, err error) {
	if domain.ValidateSoloID(command) != nil || domain.ValidateSoloID(args.JobID) != nil || !domain.SoloRebuildSubsystems(args.Subsystems) {
		return nil, domain.Fail("not_available", "repair preview requires supported derived subsystems")
	}
	r, err := s.beginSoloIntegrityFTSRepair(ctx, atoms, copies, current, admit)
	if err != nil {
		return nil, err
	}
	c = &soloIntegrityFTSRepairPreview{repair: r, command: command, args: domain.SoloRebuildPreviewArguments{JobID: args.JobID, Subsystems: append([]string(nil), args.Subsystems...)}}
	owned := c
	defer func() {
		if err != nil {
			_ = owned.Close()
			c = nil
		}
	}()
	work, cancel := soloRepairContext(ctx, atoms.lease.expires)
	defer cancel()
	for _, component := range args.Subsystems {
		if component == "vector" {
			c.vector, err = s.beginSoloIntegrityVectorRepair(work, r)
			if err != nil {
				return nil, err
			}
		}
		if component == "state" {
			c.state, err = s.beginSoloIntegrityStateRepair(work, r)
			if err != nil {
				return nil, err
			}
		}
	}
	c.jobWitness, err = s.soloFTSRepairPreviewJob(work, r.admission.Owner, atoms.lease.tx, args.JobID)
	return c, err
}
func (c *soloIntegrityFTSRepairPreview) Close() error {
	if c == nil {
		return nil
	}
	var err error
	if c.vector != nil {
		err = c.vector.Close()
	}
	if c.state != nil {
		err = errors.Join(err, c.state.Close())
	}
	return errors.Join(err, c.repair.Close())
}
func (c *soloIntegrityFTSRepairPreview) Step(ctx context.Context) (bool, error) {
	if c == nil {
		return false, soloIntegrityJobFailure()
	}
	done, err := c.repair.Step(ctx)
	if err != nil || !done {
		return done, err
	}
	if c.vector != nil {
		done, err = c.vector.Step(ctx)
		if err != nil || !done {
			return done, err
		}
	}
	if c.state != nil {
		return c.state.Step(ctx)
	}
	return true, nil
}

// The job is an immutable diagnostic identity, never a substitute for current
// canonical source authority. Preflight bounds all payloads before seal decoding.
func (s *Store) soloFTSRepairPreviewJob(ctx context.Context, owner soloIntakeAdmission, tx *sql.Tx, job string) (string, error) {
	var command, request, witness, artifact, sha string
	var bytes, epoch int64
	err := tx.QueryRowContext(ctx, `SELECT j.command_id,c.request_digest,j.witness_payload_id,j.artifact_id,j.artifact_digest,j.artifact_bytes,c.policy_epoch FROM solo_integrity_jobs j JOIN solo_commands c USING(command_id) WHERE j.job_id=? AND c.operation='integrity.start' AND c.core_id=? AND c.principal=? AND c.binding_kind='local' AND c.binding_id=? AND c.project_scope=?`, job, s.identity, owner.principal, owner.binding, owner.selector.CurrentProject).Scan(&command, &request, &witness, &artifact, &sha, &bytes, &epoch)
	if err != nil {
		return "", err
	}
	// Count the three command roles, not distinct payload identities: the real
	// producer deliberately binds result and postcondition to the same witness.
	var refs, bad, steps int
	err = tx.QueryRowContext(ctx, `WITH refs(id) AS (SELECT request_payload_id FROM solo_commands WHERE command_id=? UNION ALL SELECT result_payload_id FROM solo_command_steps WHERE command_id=? UNION ALL SELECT postcondition_payload_id FROM solo_command_steps WHERE command_id=?) SELECT count(*),coalesce(sum(CASE WHEN p.payload_id IS NULL OR p.payload_state!='present' OR length(CAST(p.content AS BLOB))>65536 OR EXISTS(SELECT 1 FROM solo_payload_sources x WHERE x.payload_id=r.id) THEN 1 ELSE 0 END),0),(SELECT count(*) FROM solo_command_steps WHERE command_id=?) FROM refs r LEFT JOIN solo_payloads p ON p.payload_id=r.id`, command, command, command, command).Scan(&refs, &bad, &steps)
	if err != nil {
		return "", err
	}
	if refs != 3 || bad != 0 || steps != 1 {
		return "", soloIntegrityJobFailure()
	}
	owner.epoch = epoch
	if err = s.soloSealCommandProof(ctx, tx, owner, command, request); err != nil {
		return "", err
	}
	var resultID, postID string
	if err = tx.QueryRowContext(ctx, `SELECT result_payload_id,postcondition_payload_id FROM solo_command_steps WHERE command_id=? AND step=1`, command).Scan(&resultID, &postID); err != nil {
		return "", err
	}
	if resultID != witness || postID != witness {
		return "", soloIntegrityJobFailure()
	}
	var w soloIntegrityJobWitness
	if err = s.soloWithdrawalDecode(ctx, tx, owner, witness, &w); err != nil {
		return "", err
	}
	if (w.Version != "solo-integrity-witness/v1" && w.Version != "solo-integrity-witness/v2") || w.ArtifactID != artifact || w.Snapshot.SHA256 != sha || w.Snapshot.Bytes != bytes || bytes <= 0 || w.Snapshot.CoreID != s.identity || w.Snapshot.SchemaVersion != SchemaVersion || !soloIntegrityHex(w.WitnessDigest) || !soloIntegrityHex(sha) {
		return "", soloIntegrityJobFailure()
	}
	raw, err := json.Marshal(w)
	return soloDigest(raw), err
}
func (c *soloIntegrityFTSRepairPreview) witness(ctx context.Context) (soloFTSRepairPreviewWitness, error) {
	r := c.repair
	w := soloFTSRepairPreviewWitness{Version: "solo-fts-repair-input/v1", JobID: c.args.JobID, JobWitness: c.jobWitness, Core: r.sources.Core, Schema: r.sources.Schema, Sources: r.sources.Digest, Copies: r.copySources.Digest, Epoch: r.sources.Epoch, Atoms: r.sources.Atoms, Events: r.sources.Events}
	if !r.ready {
		return w, domain.Fail("not_available", "repair preview staging incomplete")
	}
	rows, err := r.staged.scratch.reference.QueryContext(ctx, `SELECT rowid,content_folded,authorization_model FROM atoms ORDER BY rowid`)
	if err != nil {
		return w, err
	}
	defer rows.Close()
	values := make([]any, 0, 64)
	for rows.Next() {
		var id int64
		var body, model string
		if err = rows.Scan(&id, &body, &model); err != nil {
			return w, err
		}
		values = append(values, []any{id, body, model})
	}
	if err = rows.Err(); err != nil {
		return w, err
	}
	raw, err := json.Marshal(values)
	if err != nil {
		return w, err
	}
	w.Bodies = soloDigest(raw)
	if c.vector != nil || c.state != nil {
		w.Version = "solo-derived-repair-input/v1"
		w.Subsystems = append([]string(nil), c.args.Subsystems...)
	}
	if c.vector != nil {
		w.Vectors, err = c.vector.Witness(ctx)
		if err != nil {
			return w, err
		}
	}
	if c.state != nil {
		w.State, err = c.state.Witness(ctx)
		if err != nil {
			return w, err
		}
	}
	return w, nil
}

func (c *soloIntegrityFTSRepairPreview) Commit(ctx context.Context) (receipt soloFTSRepairPreviewReceipt, err error) {
	return c.commitThen(ctx, nil)
}

func (c *soloIntegrityFTSRepairPreview) commitThen(ctx context.Context, publish func(context.Context, soloFTSRepairPreviewReceipt) error) (receipt soloFTSRepairPreviewReceipt, err error) {
	if c == nil {
		return receipt, soloIntegrityJobFailure()
	}
	defer func() { err = errors.Join(err, c.Close()) }()
	r := c.repair
	s := r.atoms.store
	work, cancel := soloRepairContext(ctx, r.atoms.lease.expires)
	defer cancel()
	if err = r.fence(work); err != nil {
		return receipt, err
	}
	sealed, err := c.witness(work)
	if err != nil {
		return receipt, err
	}
	now := time.Now().UTC().UnixMicro()
	owner := r.admission.Owner
	request, err := newSoloPayload(s.identity, owner.principal, owner.selector.CurrentProject, owner.epoch, now, map[string]any{"version": "solo-request/v1", "operation": "rebuild.preview", "selector": owner.selector, "arguments": c.args, "command_id": c.command})
	if err != nil {
		return receipt, err
	}
	if err = admitAuthorization(work, r.admission.Admission, request); err != nil {
		return receipt, err
	}
	var digest, operation, core, principal, kind, binding, project, result string
	var epoch int64
	err = r.atoms.lease.tx.QueryRowContext(work, `SELECT c.request_digest,c.operation,c.core_id,c.principal,c.binding_kind,c.binding_id,c.project_scope,c.policy_epoch,st.result_payload_id FROM solo_commands c JOIN solo_command_initial_steps i USING(command_id) JOIN solo_command_steps st ON st.command_id=i.command_id AND st.step=i.step WHERE c.command_id=?`, c.command).Scan(&digest, &operation, &core, &principal, &kind, &binding, &project, &epoch, &result)
	var expiry int64
	if err == nil {
		if digest != request.Digest || operation != "rebuild.preview" || core != s.identity || principal != owner.principal || kind != "local" || binding != owner.binding || project != owner.selector.CurrentProject {
			return receipt, domain.Fail("conflict", "repair preview command changed")
		}
		historic := owner
		historic.epoch = epoch
		err = s.soloFTSRepairPreviewReplay(work, r.atoms.lease.tx, historic, c.command, digest, result, sealed, &receipt, &expiry)
	} else if errors.Is(err, sql.ErrNoRows) {
		receipt, expiry, err = s.soloFTSRepairPreviewPersist(work, r.atoms.lease.tx, owner, c.command, c.args, request, sealed, now, soloWithdrawalMinimum(r.atoms.lease.expires, time.UnixMicro(now).Add(5*time.Minute)), r.admission.Admission)
	}
	if err != nil {
		return receipt, err
	}
	if err = r.atoms.lease.narrowExpiry(time.UnixMicro(expiry)); err != nil {
		return receipt, err
	}
	if err = soloIntegrityJobOwner(work, &r.admission); err != nil {
		return receipt, err
	}
	if err = r.atoms.lease.commit(); err != nil {
		return receipt, err
	}
	if err = c.Close(); err != nil {
		return receipt, err
	}
	// Reopen under the caller's still-held authority lock. No closed transaction
	// queries or new deadline are used; publication proves fresh canonical inputs.
	err = c.reproveThen(work, sealed, receipt, time.UnixMicro(expiry), publish)
	return receipt, err
}

func (c *soloIntegrityFTSRepairPreview) reprove(ctx context.Context, expected soloFTSRepairPreviewWitness, receipt soloFTSRepairPreviewReceipt, expiry time.Time) (err error) {
	return c.reproveThen(ctx, expected, receipt, expiry, nil)
}

func (c *soloIntegrityFTSRepairPreview) reproveThen(ctx context.Context, expected soloFTSRepairPreviewWitness, receipt soloFTSRepairPreviewReceipt, expiry time.Time, publish func(context.Context, soloFTSRepairPreviewReceipt) error) (err error) {
	ctx, cancel := context.WithDeadline(ctx, expiry)
	defer cancel()
	s := c.repair.atoms.store
	if err = soloIntegrityJobOwner(ctx, &c.repair.admission); err != nil {
		return err
	}
	g, err := s.beginLeaseTransaction(ctx)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, g.close()) }()
	if _, err = g.arm(expiry); err != nil {
		return err
	}
	atoms, err := s.beginSoloIntegrityAtomSources(ctx, g, c.repair.admission.Owner)
	if err != nil {
		return err
	}
	for n := 0; ; n++ {
		if n >= 1024 {
			return domain.Fail("backpressure", "repair publication source proof exceeds work budget")
		}
		done, e := atoms.Step(ctx)
		if e != nil {
			return e
		}
		if done {
			break
		}
	}
	copies, err := s.beginSoloIntegrityAtomCopies(ctx, g, atoms.owner)
	if err != nil {
		return err
	}
	for n := 0; ; n++ {
		if n >= 1024 {
			return domain.Fail("backpressure", "repair publication copy proof exceeds work budget")
		}
		done, e := copies.Step(ctx)
		if e != nil {
			return e
		}
		if done {
			break
		}
	}
	fresh, err := s.beginSoloIntegrityFTSRepairPreview(ctx, atoms, copies, c.repair.admission.CurrentOwner, c.repair.admission.Admission, c.command, c.args)
	if err != nil {
		return err
	}
	defer fresh.Close()
	for n := 0; n < 132; n++ {
		done, e := fresh.Step(ctx)
		if e != nil {
			return e
		}
		if done {
			got, e := fresh.witness(ctx)
			if e != nil {
				return e
			}
			if !reflect.DeepEqual(got, expected) {
				return domain.Fail("conflict", "repair preview canonical inputs changed")
			}
			if e = fresh.repair.fence(ctx); e != nil {
				return e
			}
			if e = admitAuthorization(ctx, fresh.repair.admission.Admission, receipt); e != nil {
				return e
			}
			if e = soloIntegrityJobOwner(ctx, &fresh.repair.admission); e != nil {
				return e
			}
			if e = g.check(); e != nil {
				return e
			}
			if publish != nil {
				if e = publish(ctx, receipt); e != nil {
					return e
				}
				if e = soloIntegrityJobOwner(ctx, &fresh.repair.admission); e != nil {
					return e
				}
			}
			return g.check()
		}
	}
	return domain.Fail("backpressure", "repair publication staging exceeds work budget")
}
func (s *Store) soloFTSRepairPreviewReplay(ctx context.Context, tx *sql.Tx, owner soloIntakeAdmission, command, digest, result string, expected soloFTSRepairPreviewWitness, receipt *soloFTSRepairPreviewReceipt, expires *int64) error {
	var steps, size, sources int
	if err := tx.QueryRowContext(ctx, `SELECT (SELECT count(*) FROM solo_command_steps WHERE command_id=?),(SELECT length(CAST(content AS BLOB)) FROM solo_payloads WHERE payload_id=?),(SELECT count(*) FROM solo_payload_sources WHERE payload_id=?)`, command, result, result).Scan(&steps, &size, &sources); err != nil {
		return err
	}
	if steps != 1 || size > 65536 || sources != 0 {
		return soloIntegrityJobFailure()
	}
	var selectorID, witnessID, coverageID string
	if err := tx.QueryRowContext(ctx, `SELECT p.selector_payload_id,p.witness_payload_id,x.coverage_payload_id FROM solo_previews p JOIN solo_preview_seals x USING(preview_id) WHERE p.command_id=? AND p.kind='repair'`, command).Scan(&selectorID, &witnessID, &coverageID); err != nil {
		return err
	}
	var refs, bad int
	if err := tx.QueryRowContext(ctx, `WITH refs(id) AS (SELECT request_payload_id FROM solo_commands WHERE command_id=? UNION ALL SELECT result_payload_id FROM solo_command_steps WHERE command_id=? UNION ALL SELECT postcondition_payload_id FROM solo_command_steps WHERE command_id=? UNION ALL SELECT selector_payload_id FROM solo_previews WHERE command_id=? UNION ALL SELECT witness_payload_id FROM solo_previews WHERE command_id=? UNION ALL SELECT coverage_payload_id FROM solo_preview_seals JOIN solo_previews USING(preview_id) WHERE command_id=?) SELECT count(*),COALESCE(sum(CASE WHEN p.payload_id IS NULL OR p.payload_state!='present' OR length(CAST(p.content AS BLOB))>65536 OR EXISTS(SELECT 1 FROM solo_payload_sources z WHERE z.payload_id=r.id) THEN 1 ELSE 0 END),0) FROM refs r LEFT JOIN solo_payloads p ON p.payload_id=r.id`, command, command, command, command, command, command).Scan(&refs, &bad); err != nil {
		return err
	}
	if refs != 6 || bad != 0 {
		return soloIntegrityJobFailure()
	}
	if _, _, err := s.soloSealPayload(ctx, tx, owner, selectorID, owner.epoch, &owner.expiresAt); err != nil {
		return err
	}
	var selected domain.SoloRebuildPreviewArguments
	if err := s.soloWithdrawalDecode(ctx, tx, owner, selectorID, &selected); err != nil {
		return err
	}
	if selected.JobID != expected.JobID || !reflect.DeepEqual(selected.Subsystems, soloRepairSubsystems(expected.Subsystems)) {
		return soloIntegrityJobFailure()
	}
	if err := s.soloSealCommandProof(ctx, tx, owner, command, digest); err != nil {
		return err
	}
	var original, coverage soloFTSRepairPreviewWitness
	if err := s.soloWithdrawalDecode(ctx, tx, owner, witnessID, &original); err != nil {
		return err
	}
	if err := s.soloWithdrawalDecode(ctx, tx, owner, coverageID, &coverage); err != nil {
		return err
	}
	if !reflect.DeepEqual(original, expected) || !reflect.DeepEqual(coverage, expected) {
		return soloIntegrityJobFailure()
	}
	raw, _ := json.Marshal(expected)
	var sealOK bool
	if err := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM solo_preview_seals x JOIN solo_previews p USING(preview_id) JOIN solo_payloads w ON w.payload_id=p.witness_payload_id WHERE p.command_id=? AND x.manifest_count=0 AND x.manifest_digest=? AND x.dependency_frontier_digest=? AND p.witness_digest=w.content_digest)`, command, soloDigest([]byte("[]")), soloDigest(raw)).Scan(&sealOK); err != nil {
		return err
	}
	if !sealOK {
		return soloIntegrityJobFailure()
	}
	if err := s.soloWithdrawalDecode(ctx, tx, owner, result, receipt); err != nil {
		return err
	}
	var count int
	if err := tx.QueryRowContext(ctx, `SELECT p.expires_at,(SELECT count(*) FROM solo_preview_effects WHERE preview_id=p.preview_id) FROM solo_previews p JOIN solo_preview_seals x ON x.preview_id=p.preview_id WHERE p.preview_id=? AND p.command_id=? AND p.kind='repair' AND x.manifest_count=0`, receipt.PreviewID, command).Scan(expires, &count); err != nil {
		return err
	}
	if count != 0 || receipt.Version != soloRepairVersion(soloRepairSubsystems(expected.Subsystems), "preview") || receipt.CommandID != command || receipt.ExpiresAt != *expires || receipt.WitnessDigest != soloDigest(raw) || !time.Now().Before(time.UnixMicro(*expires)) {
		return soloIntegrityJobFailure()
	}
	return nil
}

func (s *Store) soloFTSRepairPreviewPersist(ctx context.Context, tx *sql.Tx, owner soloIntakeAdmission, command string, args domain.SoloRebuildPreviewArguments, request soloPayload, witness soloFTSRepairPreviewWitness, now int64, expiry time.Time, admission scopepolicy.Admission) (soloFTSRepairPreviewReceipt, int64, error) {
	var zero soloFTSRepairPreviewReceipt
	preview, err := newIntakeID()
	if err != nil {
		return zero, 0, err
	}
	receipt := soloFTSRepairPreviewReceipt{Version: soloRepairVersion(args.Subsystems, "preview"), CommandID: command, PreviewID: preview, ExpiresAt: expiry.UnixMicro()}
	witnessRaw, _ := json.Marshal(witness)
	receipt.WitnessDigest = soloDigest(witnessRaw)
	values := []any{args, witness, witness, receipt, map[string]any{"version": "solo-fts-repair-preview-only/v1", "preview_id": preview, "apply_supported": false, "subsystems": args.Subsystems, "canonical_effects": 0}}
	payloads := []soloPayload{request}
	for _, v := range values {
		p, e := newSoloPayload(s.identity, owner.principal, owner.selector.CurrentProject, owner.epoch, now, v)
		if e != nil {
			return zero, 0, e
		}
		payloads = append(payloads, p)
	}
	commandRow := map[string]any{"command_id": command, "core_id": s.identity, "principal": owner.principal, "binding_kind": "local", "binding_id": owner.binding, "project_scope": owner.selector.CurrentProject, "operation": "rebuild.preview", "request_digest": request.Digest, "request_payload_id": request.ID, "preview_id": nil, "grant_id": nil, "grant_revision": nil, "policy_epoch": owner.epoch, "admitted_at": now}
	previewRow := map[string]any{"preview_id": preview, "command_id": command, "kind": "repair", "selector_payload_id": payloads[1].ID, "witness_payload_id": payloads[2].ID, "witness_digest": payloads[2].Digest, "issued_at": now, "expires_at": expiry.UnixMicro()}
	empty := soloDigest([]byte("[]"))
	raw, _ := json.Marshal(witness)
	frontier := soloDigest(raw)
	seal := map[string]any{"preview_id": preview, "manifest_count": 0, "manifest_digest": empty, "dependency_frontier_digest": frontier, "coverage_payload_id": payloads[3].ID}
	step := map[string]any{"command_id": command, "step": 1, "previous_digest": nil, "state": "complete", "next_effect_ordinal": 1, "policy_epoch": owner.epoch, "postcondition_payload_id": payloads[5].ID, "result_payload_id": payloads[4].ID, "occurred_at": now}
	raw, _ = json.Marshal(step)
	stepDigest := soloDigest(raw)
	step["step_digest"] = stepDigest
	for _, p := range payloads {
		if len(p.Content) > 65536 {
			return zero, 0, domain.Fail("backpressure", "repair preview payload exceeds byte budget")
		}
		if err = admitAuthorization(ctx, admission, p); err != nil {
			return zero, 0, err
		}
	}
	for _, row := range []any{commandRow, previewRow, seal, step, map[string]any{"command_id": command, "initial_step": 1}} {
		if err = admitAuthorization(ctx, admission, row); err != nil {
			return zero, 0, err
		}
	}
	for _, p := range payloads {
		if err = insertSoloPayload(ctx, tx, p); err != nil {
			return zero, 0, err
		}
	}
	statements := []struct {
		sql  string
		args []any
	}{
		{`INSERT INTO solo_commands VALUES(?,?,?,?,?,?,'rebuild.preview',?,?,NULL,NULL,NULL,?,?)`, []any{command, s.identity, owner.principal, "local", owner.binding, owner.selector.CurrentProject, request.Digest, request.ID, owner.epoch, now}},
		{`INSERT INTO solo_previews VALUES(?,?,'repair',?,?,?,?,?)`, []any{preview, command, payloads[1].ID, payloads[2].ID, payloads[2].Digest, now, expiry.UnixMicro()}},
		{`INSERT INTO solo_preview_seals VALUES(?,0,?,?,?)`, []any{preview, empty, frontier, payloads[3].ID}},
		{`INSERT INTO solo_command_steps VALUES(?,1,NULL,?,'complete',1,?,?,?,?)`, []any{command, stepDigest, owner.epoch, payloads[5].ID, payloads[4].ID, now}},
		{`INSERT INTO solo_command_initial_steps VALUES(?,1)`, []any{command}},
	}
	for _, q := range statements {
		if _, err = tx.ExecContext(ctx, q.sql, q.args...); err != nil {
			return zero, 0, err
		}
	}
	if err = s.soloSealCommandProof(ctx, tx, owner, command, request.Digest); err != nil {
		return zero, 0, err
	}
	return receipt, expiry.UnixMicro(), nil
}
