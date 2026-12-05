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

// The generation identifies this durable derived-index publication. It is not
// a canonical revision or an integrity PASS.
type soloFTSRepairApplyReceipt struct {
	Version, CommandID, PreviewID, Generation, WitnessDigest string
	ExpiresAt                                                int64
	Subsystems                                               []string `json:",omitempty"`
}

// Staging is request-local; interruption rolls back to the prior index. Only
// completed publication and its exact retry receipt are durable. The caller
// retains the authority reservation through Commit/Close.
type soloIntegrityFTSRepairApply struct {
	preview                                          *soloIntegrityFTSRepairPreview
	command, previewID, previewDigest, previewResult string
	expiry                                           int64
}

func (s *Store) beginSoloIntegrityFTSRepairApply(ctx context.Context, atoms *soloIntegrityAtomSourceCursor, copies *soloIntegrityAtomCopyCursor, current func(context.Context) (soloIntakeAdmission, error), admit scopepolicy.Admission, command, previewID string) (c *soloIntegrityFTSRepairApply, err error) {
	if domain.ValidateSoloID(command) != nil || domain.ValidateSoloID(previewID) != nil {
		return nil, soloIntegrityJobFailure()
	}
	r, err := s.beginSoloIntegrityFTSRepair(ctx, atoms, copies, current, admit)
	if err != nil {
		return nil, err
	}
	var p *soloIntegrityFTSRepairPreview
	defer func() {
		if err != nil {
			if p != nil {
				_ = p.Close()
			} else {
				_ = r.Close()
			}
		}
	}()
	work, cancel := soloRepairContext(ctx, atoms.lease.expires)
	defer cancel()
	owner := r.admission.Owner
	var original, digest, selector, result string
	var epoch, expiry int64
	err = atoms.lease.tx.QueryRowContext(work, `SELECT c.command_id,c.request_digest,p.selector_payload_id,st.result_payload_id,c.policy_epoch,p.expires_at FROM solo_previews p JOIN solo_commands c USING(command_id) JOIN solo_command_initial_steps i USING(command_id) JOIN solo_command_steps st ON st.command_id=i.command_id AND st.step=i.step WHERE p.preview_id=? AND p.kind='repair' AND c.operation='rebuild.preview' AND c.core_id=? AND c.principal=? AND c.binding_kind='local' AND c.binding_id=? AND c.project_scope=?`, previewID, s.identity, owner.principal, owner.binding, owner.selector.CurrentProject).Scan(&original, &digest, &selector, &result, &epoch, &expiry)
	if err != nil {
		return nil, err
	}
	if epoch != owner.epoch || command == original {
		return nil, domain.Fail("conflict", "repair preview authority changed")
	}
	if err = atoms.lease.narrowExpiry(time.UnixMicro(expiry)); err != nil {
		return nil, err
	}
	var valid bool
	err = atoms.lease.tx.QueryRowContext(work, `SELECT EXISTS(SELECT 1 FROM solo_payloads p WHERE p.payload_id=? AND p.payload_state='present' AND length(CAST(p.content AS BLOB))<=65536 AND NOT EXISTS(SELECT 1 FROM solo_payload_sources x WHERE x.payload_id=p.payload_id))`, selector).Scan(&valid)
	if err != nil {
		return nil, err
	}
	if !valid {
		return nil, soloIntegrityJobFailure()
	}
	var args domain.SoloRebuildPreviewArguments
	if err = s.soloWithdrawalDecode(work, atoms.lease.tx, owner, selector, &args); err != nil {
		return nil, err
	}
	if domain.ValidateSoloID(args.JobID) != nil || !domain.SoloRebuildSubsystems(args.Subsystems) {
		return nil, soloIntegrityJobFailure()
	}
	p = &soloIntegrityFTSRepairPreview{repair: r, command: original, args: args}
	for _, component := range args.Subsystems {
		if component == "vector" {
			p.vector, err = s.beginSoloIntegrityVectorRepair(work, r)
			if err != nil {
				return nil, err
			}
		}
		if component == "state" {
			p.state, err = s.beginSoloIntegrityStateRepair(work, r)
			if err != nil {
				return nil, err
			}
		}
	}
	p.jobWitness, err = s.soloFTSRepairPreviewJob(work, owner, atoms.lease.tx, args.JobID)
	if err != nil {
		return nil, err
	}
	return &soloIntegrityFTSRepairApply{preview: p, command: command, previewID: previewID, previewDigest: digest, previewResult: result, expiry: expiry}, nil
}

func (c *soloIntegrityFTSRepairApply) Close() error {
	if c == nil {
		return nil
	}
	return c.preview.Close()
}
func (c *soloIntegrityFTSRepairApply) Step(ctx context.Context) (bool, error) {
	if c == nil {
		return false, soloIntegrityJobFailure()
	}
	return c.preview.Step(ctx)
}

func (c *soloIntegrityFTSRepairApply) Commit(ctx context.Context) (receipt soloFTSRepairApplyReceipt, err error) {
	return c.commitThen(ctx, nil)
}

// commitThen delivers a durable receipt only after a fresh canonical reproof.
// The trusted caller holds one authority reservation across both writers.
func (c *soloIntegrityFTSRepairApply) commitThen(ctx context.Context, publish func(context.Context, soloFTSRepairApplyReceipt) error) (receipt soloFTSRepairApplyReceipt, err error) {
	if c == nil {
		return receipt, soloIntegrityJobFailure()
	}
	defer func() { err = errors.Join(err, c.Close()) }()
	r := c.preview.repair
	s := r.atoms.store
	work, cancel := soloRepairContext(ctx, r.atoms.lease.expires)
	defer cancel()
	if err = r.fence(work); err != nil {
		return receipt, err
	}
	witness, err := c.preview.witness(work)
	if err != nil {
		return receipt, err
	}
	var old soloFTSRepairPreviewReceipt
	var expiry int64
	if err = s.soloFTSRepairPreviewReplay(work, r.atoms.lease.tx, r.admission.Owner, c.preview.command, c.previewDigest, c.previewResult, witness, &old, &expiry); err != nil {
		return receipt, err
	}
	if old.PreviewID != c.previewID || expiry != c.expiry {
		return receipt, soloIntegrityJobFailure()
	}
	now := time.Now().UTC().UnixMicro()
	owner := r.admission.Owner
	request, err := newSoloPayload(s.identity, owner.principal, owner.selector.CurrentProject, owner.epoch, now, map[string]any{"version": "solo-request/v1", "operation": "rebuild.apply", "selector": owner.selector, "arguments": domain.SoloApplyArguments{PreviewID: c.previewID}, "command_id": c.command})
	if err != nil {
		return receipt, err
	}
	if err = admitAuthorization(work, r.admission.Admission, request); err != nil {
		return receipt, err
	}
	var digest, operation, core, principal, kind, binding, project, result string
	var preview sql.NullString
	var epoch int64
	err = r.atoms.lease.tx.QueryRowContext(work, `SELECT c.request_digest,c.operation,c.core_id,c.principal,c.binding_kind,c.binding_id,c.project_scope,c.preview_id,c.policy_epoch,st.result_payload_id FROM solo_commands c JOIN solo_command_initial_steps i USING(command_id) JOIN solo_command_steps st ON st.command_id=i.command_id AND st.step=3 WHERE c.command_id=?`, c.command).Scan(&digest, &operation, &core, &principal, &kind, &binding, &project, &preview, &epoch, &result)
	if err == nil {
		if digest != request.Digest || operation != "rebuild.apply" || core != s.identity || principal != owner.principal || kind != "local" || binding != owner.binding || project != owner.selector.CurrentProject || !preview.Valid || preview.String != c.previewID || epoch != owner.epoch {
			return receipt, domain.Fail("conflict", "repair apply command changed")
		}
		if err = s.soloFTSRepairApplyReplay(work, r.atoms.lease.tx, owner, c.command, digest, result, c.previewID, old.WitnessDigest, expiry, &receipt, c.preview.args.Subsystems); err != nil {
			return receipt, err
		}
		if err = r.fence(work); err != nil {
			return receipt, err
		}
	} else if errors.Is(err, sql.ErrNoRows) {
		generation, e := newIntakeID()
		if e != nil {
			return receipt, e
		}
		receipt = soloFTSRepairApplyReceipt{Version: soloRepairVersion(c.preview.args.Subsystems, "apply"), CommandID: c.command, PreviewID: c.previewID, Generation: generation, WitnessDigest: old.WitnessDigest, ExpiresAt: expiry}
		if c.preview.vector != nil || c.preview.state != nil {
			receipt.Subsystems = append([]string(nil), c.preview.args.Subsystems...)
		}
		// Authorize every durable payload/row and the actual derived mutation before
		// the final unchanged-original fence and before any index or receipt write.
		persist, e := s.soloFTSRepairApplyPrepare(work, owner, c.command, c.previewID, request, receipt, now, r.admission.Admission)
		if e != nil {
			return receipt, e
		}
		for _, component := range c.preview.args.Subsystems {
			if err = admitAuthorization(work, r.admission.Admission, map[string]any{"operation": "rebuild.apply", "component": component, "preview_id": c.previewID, "generation": generation, "canonical_witness": old.WitnessDigest, "heads": r.sources.Atoms}); err != nil {
				return receipt, err
			}
		}
		var applyState func(*sql.Tx) error
		if c.preview.state != nil {
			applyState, err = c.preview.state.prepare(work)
			if err != nil {
				return receipt, err
			}
		}
		if err = r.fence(work); err != nil {
			return receipt, err
		}
		for _, name := range []string{"atom_fts", "legacy_atom_fts"} {
			fts := false
			for _, component := range c.preview.args.Subsystems {
				fts = fts || component == "fts"
			}
			if !fts {
				break
			}
			if _, err = r.atoms.lease.tx.ExecContext(work, "INSERT INTO "+name+"("+name+") VALUES('rebuild')"); err != nil {
				return receipt, err
			}
			if _, err = r.atoms.lease.tx.ExecContext(work, "INSERT INTO "+name+"("+name+",rank) VALUES('integrity-check',1)"); err != nil {
				return receipt, err
			}
		}
		if c.preview.vector != nil {
			if err = c.preview.vector.applyStaged(work); err != nil {
				return receipt, err
			}
		}
		if applyState != nil {
			if err = applyState(r.atoms.lease.tx); err != nil {
				return receipt, err
			}
		}
		if err = persist(r.atoms.lease.tx); err != nil {
			return receipt, err
		}
		if err = s.soloFTSRepairApplyReplay(work, r.atoms.lease.tx, owner, c.command, request.Digest, "", c.previewID, old.WitnessDigest, expiry, &receipt, c.preview.args.Subsystems); err != nil {
			return receipt, err
		}
	} else {
		return receipt, err
	}
	// Only fixed native derived operations and sealed Solo receipt inserts follow
	// the canonical fence. They cannot be represented as unchanged total_changes.
	if err = soloIntegrityJobOwner(work, &r.admission); err != nil {
		return receipt, err
	}
	if err = r.atoms.lease.check(); err != nil {
		return receipt, err
	}
	if err = r.atoms.lease.commit(); err != nil {
		return receipt, err
	}
	if err = soloIntegrityJobOwner(work, &r.admission); err != nil {
		return receipt, err
	}
	if err = admitAuthorization(work, r.admission.Admission, receipt); err != nil {
		return receipt, err
	}
	err = r.atoms.lease.check()
	if err != nil || publish == nil {
		return receipt, err
	}
	if err = c.Close(); err != nil {
		return receipt, err
	}
	// FTS and receipt writes are already committed. The fresh writer compares
	// canonical originals, not derived index bytes or connection total_changes.
	err = c.preview.reproveThen(work, witness, old, time.UnixMicro(expiry), func(fresh context.Context, _ soloFTSRepairPreviewReceipt) error {
		if e := admitAuthorization(fresh, r.admission.Admission, receipt); e != nil {
			return e
		}
		return publish(fresh, receipt)
	})
	return receipt, err
}

func (s *Store) soloFTSRepairApplyReplay(ctx context.Context, tx *sql.Tx, owner soloIntakeAdmission, command, digest, result, preview, witness string, expiry int64, receipt *soloFTSRepairApplyReceipt, selected ...[]string) error {
	var refs, bad, steps int
	err := tx.QueryRowContext(ctx, `WITH refs(id) AS (SELECT request_payload_id FROM solo_commands WHERE command_id=? UNION ALL SELECT result_payload_id FROM solo_command_steps WHERE command_id=? UNION ALL SELECT postcondition_payload_id FROM solo_command_steps WHERE command_id=?) SELECT count(*),COALESCE(sum(CASE WHEN p.payload_id IS NULL OR p.payload_state!='present' OR length(CAST(p.content AS BLOB))>65536 OR EXISTS(SELECT 1 FROM solo_payload_sources x WHERE x.payload_id=r.id) THEN 1 ELSE 0 END),0),(SELECT count(*) FROM solo_command_steps WHERE command_id=?) FROM refs r LEFT JOIN solo_payloads p ON p.payload_id=r.id`, command, command, command, command).Scan(&refs, &bad, &steps)
	if err != nil {
		return err
	}
	if refs != 7 || bad != 0 || steps != 3 {
		return soloIntegrityJobFailure()
	}
	var request string
	var initial int
	if err = tx.QueryRowContext(ctx, `SELECT c.request_payload_id,i.step FROM solo_commands c JOIN solo_command_initial_steps i USING(command_id) WHERE c.command_id=?`, command).Scan(&request, &initial); err != nil {
		return err
	}
	if initial != 1 {
		return soloIntegrityJobFailure()
	}
	got, _, err := s.soloSealPayload(ctx, tx, owner, request, owner.epoch)
	if err != nil {
		return err
	}
	if got != digest {
		return soloIntegrityJobFailure()
	}
	previousDigest := ""
	var sealedResult, sealedPost string
	for i, state := range []string{"accepted", "barrier_committed", "complete"} {
		var number, cursor, epoch, at int64
		var previous sql.NullString
		var stepDigest, actual, post, payload string
		err = tx.QueryRowContext(ctx, `SELECT step,previous_digest,step_digest,state,next_effect_ordinal,policy_epoch,postcondition_payload_id,result_payload_id,occurred_at FROM solo_command_steps WHERE command_id=? AND step=?`, command, i+1).Scan(&number, &previous, &stepDigest, &actual, &cursor, &epoch, &post, &payload, &at)
		if err != nil {
			return err
		}
		if number != int64(i+1) || actual != state || cursor != 1 || epoch != owner.epoch || i == 0 && previous.Valid || i > 0 && (!previous.Valid || previous.String != previousDigest) {
			return soloIntegrityJobFailure()
		}
		if i == 0 {
			sealedResult, sealedPost = payload, post
		} else if payload != sealedResult || post != sealedPost {
			return soloIntegrityJobFailure()
		}
		var prev any
		if previous.Valid {
			prev = previous.String
		}
		raw, e := json.Marshal(map[string]any{"command_id": command, "step": number, "previous_digest": prev, "state": actual, "next_effect_ordinal": cursor, "policy_epoch": epoch, "postcondition_payload_id": post, "result_payload_id": payload, "occurred_at": at})
		if e != nil {
			return e
		}
		if soloDigest(raw) != stepDigest {
			return soloIntegrityJobFailure()
		}
		for _, id := range []string{post, payload} {
			if _, _, e = s.soloSealPayload(ctx, tx, owner, id, epoch); e != nil {
				return e
			}
		}
		previousDigest = stepDigest
		if i == 2 {
			if result != "" && payload != result {
				return soloIntegrityJobFailure()
			}
			result = payload
		}
	}
	if err = s.soloWithdrawalDecode(ctx, tx, owner, result, receipt); err != nil {
		return err
	}
	subsystems := []string{"fts"}
	if len(selected) > 0 {
		subsystems = selected[0]
	}
	if !domain.SoloRebuildSubsystems(subsystems) || !reflect.DeepEqual(soloRepairSubsystems(receipt.Subsystems), subsystems) || receipt.Version != soloRepairVersion(subsystems, "apply") || receipt.CommandID != command || receipt.PreviewID != preview || receipt.WitnessDigest != witness || receipt.ExpiresAt != expiry || domain.ValidateSoloID(receipt.Generation) != nil || !time.Now().Before(time.UnixMicro(expiry)) {
		return soloIntegrityJobFailure()
	}
	var publication map[string]any
	if err = s.soloWithdrawalDecode(ctx, tx, owner, sealedPost, &publication); err != nil {
		return err
	}
	actual, err := json.Marshal(publication)
	if err != nil {
		return err
	}
	expected, err := json.Marshal(map[string]any{"version": "solo-fts-repair-publication/v1", "generation": receipt.Generation, "preview_id": preview, "canonical_witness": witness, "subsystems": subsystems, "canonical_effects": 0})
	if err != nil {
		return err
	}
	if soloDigest(actual) != soloDigest(expected) {
		return soloIntegrityJobFailure()
	}
	return nil
}

// Every immutable admission and progress row is authorized before any write.
// The three states record the actual zero-effect derived admission barrier;
// they grant no canonical support barrier and become visible atomically.
func (s *Store) soloFTSRepairApplyPrepare(ctx context.Context, owner soloIntakeAdmission, command, preview string, request soloPayload, receipt soloFTSRepairApplyReceipt, now int64, admit scopepolicy.Admission) (func(*sql.Tx) error, error) {
	result, err := newSoloPayload(s.identity, owner.principal, owner.selector.CurrentProject, owner.epoch, now, receipt)
	if err != nil {
		return nil, err
	}
	post, err := newSoloPayload(s.identity, owner.principal, owner.selector.CurrentProject, owner.epoch, now, map[string]any{"version": "solo-fts-repair-publication/v1", "generation": receipt.Generation, "preview_id": preview, "canonical_witness": receipt.WitnessDigest, "subsystems": soloRepairSubsystems(receipt.Subsystems), "canonical_effects": 0})
	if err != nil {
		return nil, err
	}
	commandRow := map[string]any{"command_id": command, "core_id": s.identity, "principal": owner.principal, "binding_kind": "local", "binding_id": owner.binding, "project_scope": owner.selector.CurrentProject, "operation": "rebuild.apply", "request_digest": request.Digest, "request_payload_id": request.ID, "preview_id": preview, "grant_id": nil, "grant_revision": nil, "policy_epoch": owner.epoch, "admitted_at": now}
	type progress struct {
		state, digest string
		previous      any
	}
	chain := []progress{}
	previous := ""
	for i, state := range []string{"accepted", "barrier_committed", "complete"} {
		var prev any
		if i > 0 {
			prev = previous
		}
		row := map[string]any{"command_id": command, "step": i + 1, "previous_digest": prev, "state": state, "next_effect_ordinal": 1, "policy_epoch": owner.epoch, "postcondition_payload_id": post.ID, "result_payload_id": result.ID, "occurred_at": now}
		raw, e := json.Marshal(row)
		if e != nil {
			return nil, e
		}
		previous = soloDigest(raw)
		row["step_digest"] = previous
		if e = admitAuthorization(ctx, admit, row); e != nil {
			return nil, e
		}
		chain = append(chain, progress{state, previous, prev})
	}
	payloads := []soloPayload{request, result, post}
	for _, p := range payloads {
		if len(p.Content) > 65536 {
			return nil, domain.Fail("backpressure", "repair apply receipt exceeds budget")
		}
		if err = admitAuthorization(ctx, admit, p); err != nil {
			return nil, err
		}
	}
	for _, v := range []any{commandRow, map[string]any{"command_id": command, "initial_step": 1}} {
		if err = admitAuthorization(ctx, admit, v); err != nil {
			return nil, err
		}
	}
	return func(tx *sql.Tx) error {
		for _, p := range payloads {
			if e := insertSoloPayload(ctx, tx, p); e != nil {
				return e
			}
		}
		if _, e := tx.ExecContext(ctx, `INSERT INTO solo_commands VALUES(?,?,?,?,?,?,'rebuild.apply',?,?,?,NULL,NULL,?,?)`, command, s.identity, owner.principal, "local", owner.binding, owner.selector.CurrentProject, request.Digest, request.ID, preview, owner.epoch, now); e != nil {
			return e
		}
		for i, v := range chain {
			if _, e := tx.ExecContext(ctx, `INSERT INTO solo_command_steps VALUES(?,?,?,?,?,1,?,?,?,?)`, command, i+1, v.previous, v.digest, v.state, owner.epoch, post.ID, result.ID, now); e != nil {
				return e
			}
		}
		_, e := tx.ExecContext(ctx, `INSERT INTO solo_command_initial_steps VALUES(?,1)`, command)
		return e
	}, nil
}
