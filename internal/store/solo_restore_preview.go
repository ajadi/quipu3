package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"reflect"
	"time"

	"github.com/ajadi/quipu3/internal/domain"
	"github.com/ajadi/quipu3/internal/embed/bundled"
	"github.com/ajadi/quipu3/internal/scopepolicy"
)

// This seal covers snapshot identity only. It deliberately leaves later erasure
// and authorization reconciliation uncertain; it cannot authorize restore.apply.
type soloRestorePreviewWitness struct {
	Version       string   `json:"version"`
	ArtifactID    string   `json:"artifact_id"`
	WitnessDigest string   `json:"witness_digest"`
	SHA256        string   `json:"sha256"`
	Bytes         int64    `json:"bytes"`
	CoreID        string   `json:"core_id"`
	SchemaVersion int      `json:"schema_version"`
	ReceiptCutoff int64    `json:"receipt_cutoff"`
	Uncertainty   []string `json:"uncertainty"`
}

func soloRestorePreviewUncertainty() []string {
	return []string{"later_erasure_receipts_unreconciled", "later_grant_revocations_unreconciled", "membership_policy_changes_unreconciled"}
}

func (s *Store) DeliverSoloRestorePreview(parent context.Context, principal, binding string, selector scopepolicy.Selector, command string, args domain.SoloRestorePreviewArguments, current func(context.Context, string) error, admission scopepolicy.Admission, publish func(context.Context, domain.SoloRestorePreviewReceipt) error) (err error) {
	defer func() { err = soloStorageBackpressure(err) }()
	if s == nil || current == nil || admission == nil || publish == nil || !scopepolicy.Text(principal) || !scopepolicy.Text(binding) || domain.ValidateSoloID(command) != nil || domain.ValidateSoloID(args.ArtifactID) != nil {
		return domain.Invalid("invalid restore preview admission")
	}
	ctx, cancel := context.WithTimeout(parent, 10*time.Second)
	defer cancel()
	requestContext := ctx
	if err = current(ctx, principal); err != nil {
		return err
	}
	if err = s.lockClientReadAuthority(ctx); err != nil {
		return err
	}
	defer s.authority.RUnlock()
	g, err := s.beginLeaseTransaction(ctx)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, g.close()) }()
	owner := soloIntakeAdmission{principal: principal, binding: binding, selector: selector}
	if err = soloIntegrityResumeSchema(ctx, g.tx); err != nil {
		return err
	}
	if err = soloOwnerControlBounds(ctx, g.tx); err != nil {
		return err
	}
	owner, _, _, expiry, err := s.correctAuthority(ctx, g.tx, owner, nil, 0)
	if err != nil {
		return err
	}
	ctx, err = g.arm(expiry)
	if err != nil {
		return err
	}
	artifact, witness, sourceExpiry, err := s.soloIntegrityReportResolve(ctx, g.tx, owner, "", args.ArtifactID)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, artifact.close()) }()
	if err = g.narrowExpiry(sourceExpiry); err != nil {
		return err
	}
	if witness.Snapshot.CoreID != s.identity || witness.Snapshot.SchemaVersion != SchemaVersion || artifact.receiptCutoff < 0 {
		return soloIntegrityJobFailure()
	}
	sealed := soloRestorePreviewWitness{Version: "solo-restore-identity/v1", ArtifactID: args.ArtifactID, WitnessDigest: witness.WitnessDigest, SHA256: witness.Snapshot.SHA256, Bytes: witness.Snapshot.Bytes, CoreID: witness.Snapshot.CoreID, SchemaVersion: witness.Snapshot.SchemaVersion, ReceiptCutoff: artifact.receiptCutoff, Uncertainty: soloRestorePreviewUncertainty()}
	requestValue := map[string]any{"version": "solo-request/v1", "operation": "restore.preview", "selector": selector, "arguments": args, "command_id": command}
	now := time.Now().UTC().UnixMicro()
	request, err := newSoloPayload(s.identity, principal, selector.CurrentProject, owner.epoch, now, requestValue)
	if err != nil {
		return err
	}
	var receipt domain.SoloRestorePreviewReceipt
	var previewExpiry int64
	var storedDigest, operation, core, storedPrincipal, kind, storedBinding, project, resultID string
	var epoch int64
	queryErr := g.tx.QueryRowContext(ctx, `SELECT c.request_digest,c.operation,c.core_id,c.principal,c.binding_kind,c.binding_id,c.project_scope,c.policy_epoch,st.result_payload_id FROM solo_commands c JOIN solo_command_initial_steps i ON i.command_id=c.command_id JOIN solo_command_steps st ON st.command_id=i.command_id AND st.step=i.step WHERE c.command_id=?`, command).Scan(&storedDigest, &operation, &core, &storedPrincipal, &kind, &storedBinding, &project, &epoch, &resultID)
	if queryErr == nil {
		if storedDigest != request.Digest || operation != "restore.preview" || core != s.identity || storedPrincipal != principal || kind != "local" || storedBinding != binding || project != selector.CurrentProject {
			return domain.Fail("conflict", "restore preview command identity changed")
		}
		old := owner
		old.epoch = epoch
		if err = s.soloRestorePreviewReplay(ctx, g.tx, old, command, storedDigest, resultID, sealed, &receipt, &previewExpiry); err != nil {
			return err
		}
		if receipt.ArtifactID != sealed.ArtifactID || receipt.CoreID != sealed.CoreID || receipt.SchemaVersion != sealed.SchemaVersion || receipt.ReceiptCutoff != sealed.ReceiptCutoff {
			return soloIntegrityJobFailure()
		}
	} else if errors.Is(queryErr, sql.ErrNoRows) {
		receipt, previewExpiry, err = s.soloRestorePreviewPersist(ctx, g.tx, owner, command, args, request, sealed, now, soloWithdrawalMinimum(g.expires, time.UnixMicro(now).Add(5*time.Minute)), admission)
		if err != nil {
			return err
		}
	} else {
		return queryErr
	}
	if err = g.narrowExpiry(time.UnixMicro(previewExpiry)); err != nil {
		return err
	}
	if err = artifact.fence(ctx); err != nil {
		return err
	}
	if err = current(ctx, principal); err != nil {
		return err
	}
	if err = g.commit(); err != nil {
		return err
	}
	// Release the snapshot reader before retiring its transaction context. The
	// publication phase opens a fresh reader under the original request lease.
	if err = artifact.close(); err != nil {
		return err
	}
	// Reopen current source authority after COMMIT. The publication reader retains
	// the original deadline, and the Store authority reservation spans the sink.
	if err = g.close(); err != nil {
		return err
	}
	read, err := s.beginLeaseReadTransaction(requestContext)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, read.close()) }()
	if err = soloIntegrityResumeSchema(requestContext, read.tx); err != nil {
		return err
	}
	if err = soloOwnerControlBounds(requestContext, read.tx); err != nil {
		return err
	}
	fresh, _, _, freshExpiry, err := s.correctAuthority(requestContext, read.tx, owner, &owner, owner.epoch)
	if err != nil {
		return err
	}
	work, err := read.arm(soloWithdrawalMinimum(g.expires, freshExpiry))
	if err != nil {
		return err
	}
	checked, again, until, err := s.soloIntegrityReportResolve(work, read.tx, fresh, "", args.ArtifactID)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, checked.close()) }()
	if again.WitnessDigest != witness.WitnessDigest || checked.receiptCutoff != sealed.ReceiptCutoff {
		return soloIntegrityJobFailure()
	}
	if err = read.narrowExpiry(until); err != nil {
		return err
	}
	work, publicationCancel := context.WithDeadline(work, read.expires)
	defer publicationCancel()
	published, err := soloRestorePreviewPublished(work, read.tx, checked, again, receipt)
	if err != nil {
		return err
	}
	if err = current(work, principal); err != nil {
		return err
	}
	if err = publish(work, published); err != nil {
		return err
	}
	if err = current(work, principal); err != nil {
		return err
	}
	if err = checked.fence(work); err != nil {
		return err
	}
	return read.commit()
}

func (s *Store) soloRestorePreviewReplay(ctx context.Context, tx *sql.Tx, owner soloIntakeAdmission, command, digest, result string, expected soloRestorePreviewWitness, receipt *domain.SoloRestorePreviewReceipt, expires *int64) error {
	var steps, size, sources int
	if err := tx.QueryRowContext(ctx, `SELECT (SELECT count(*) FROM solo_command_steps WHERE command_id=?),(SELECT length(CAST(content AS BLOB)) FROM solo_payloads WHERE payload_id=?),(SELECT count(*) FROM solo_payload_sources WHERE payload_id=?)`, command, result, result).Scan(&steps, &size, &sources); err != nil {
		return err
	}
	if steps != 1 || size > 65536 || sources != 0 {
		return soloIntegrityJobFailure()
	}
	var selectorID, witnessID, coverageID string
	if err := tx.QueryRowContext(ctx, `SELECT p.selector_payload_id,p.witness_payload_id,x.coverage_payload_id FROM solo_previews p JOIN solo_preview_seals x USING(preview_id) WHERE p.command_id=? AND p.kind='restore'`, command).Scan(&selectorID, &witnessID, &coverageID); err != nil {
		return err
	}
	var refs, bad int
	if err := tx.QueryRowContext(ctx, `WITH refs(id) AS (SELECT request_payload_id FROM solo_commands WHERE command_id=? UNION SELECT result_payload_id FROM solo_command_steps WHERE command_id=? UNION SELECT postcondition_payload_id FROM solo_command_steps WHERE command_id=? UNION SELECT selector_payload_id FROM solo_previews WHERE command_id=? UNION SELECT witness_payload_id FROM solo_previews WHERE command_id=? UNION SELECT coverage_payload_id FROM solo_preview_seals JOIN solo_previews USING(preview_id) WHERE command_id=?) SELECT count(*),COALESCE(sum(CASE WHEN p.payload_id IS NULL OR p.payload_state!='present' OR length(CAST(p.content AS BLOB))>65536 OR EXISTS(SELECT 1 FROM solo_payload_sources z WHERE z.payload_id=r.id) THEN 1 ELSE 0 END),0) FROM refs r LEFT JOIN solo_payloads p ON p.payload_id=r.id`, command, command, command, command, command, command).Scan(&refs, &bad); err != nil {
		return err
	}
	if refs != 6 || bad != 0 {
		return soloIntegrityJobFailure()
	}
	if _, _, err := s.soloSealPayload(ctx, tx, owner, selectorID, owner.epoch, &owner.expiresAt); err != nil {
		return err
	}
	if err := s.soloSealCommandProof(ctx, tx, owner, command, digest); err != nil {
		return err
	}
	var original, coverage soloRestorePreviewWitness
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
	if err := tx.QueryRowContext(ctx, `SELECT p.expires_at,(SELECT count(*) FROM solo_preview_effects WHERE preview_id=p.preview_id) FROM solo_previews p JOIN solo_preview_seals x ON x.preview_id=p.preview_id WHERE p.preview_id=? AND p.command_id=? AND p.kind='restore' AND x.manifest_count=0`, receipt.PreviewID, command).Scan(expires, &count); err != nil {
		return err
	}
	if count != 0 || receipt.Version != "solo-restore-preview/v1" || receipt.CommandID != command || !reflect.DeepEqual(receipt.Uncertainty, expected.Uncertainty) || !time.Now().Before(time.UnixMicro(*expires)) {
		return soloIntegrityJobFailure()
	}
	return nil
}

func (s *Store) soloRestorePreviewPersist(ctx context.Context, tx *sql.Tx, owner soloIntakeAdmission, command string, args domain.SoloRestorePreviewArguments, request soloPayload, witness soloRestorePreviewWitness, now int64, expiry time.Time, admission scopepolicy.Admission) (domain.SoloRestorePreviewReceipt, int64, error) {
	var zero domain.SoloRestorePreviewReceipt
	preview, err := newIntakeID()
	if err != nil {
		return zero, 0, err
	}
	receipt := domain.SoloRestorePreviewReceipt{Version: "solo-restore-preview/v1", CommandID: command, PreviewID: preview, ArtifactID: args.ArtifactID, CoreID: witness.CoreID, SchemaVersion: witness.SchemaVersion, ReceiptCutoff: witness.ReceiptCutoff, Uncertainty: soloRestorePreviewUncertainty()}
	values := []any{args, witness, witness, receipt, map[string]any{"version": "solo-restore-identity-only/v1", "preview_id": preview, "apply_supported": false}}
	payloads := []soloPayload{request}
	for _, v := range values {
		p, e := newSoloPayload(s.identity, owner.principal, owner.selector.CurrentProject, owner.epoch, now, v)
		if e != nil {
			return zero, 0, e
		}
		payloads = append(payloads, p)
	}
	commandRow := map[string]any{"command_id": command, "core_id": s.identity, "principal": owner.principal, "binding_kind": "local", "binding_id": owner.binding, "project_scope": owner.selector.CurrentProject, "operation": "restore.preview", "request_digest": request.Digest, "request_payload_id": request.ID, "preview_id": nil, "grant_id": nil, "grant_revision": nil, "policy_epoch": owner.epoch, "admitted_at": now}
	previewRow := map[string]any{"preview_id": preview, "command_id": command, "kind": "restore", "selector_payload_id": payloads[1].ID, "witness_payload_id": payloads[2].ID, "witness_digest": payloads[2].Digest, "issued_at": now, "expires_at": expiry.UnixMicro()}
	empty := soloDigest([]byte("[]"))
	raw, _ := json.Marshal(witness)
	frontier := soloDigest(raw)
	seal := map[string]any{"preview_id": preview, "manifest_count": 0, "manifest_digest": empty, "dependency_frontier_digest": frontier, "coverage_payload_id": payloads[3].ID}
	step := map[string]any{"command_id": command, "step": 1, "previous_digest": nil, "state": "complete", "next_effect_ordinal": 1, "policy_epoch": owner.epoch, "postcondition_payload_id": payloads[5].ID, "result_payload_id": payloads[4].ID, "occurred_at": now}
	raw, _ = json.Marshal(step)
	stepDigest := soloDigest(raw)
	step["step_digest"] = stepDigest
	for _, p := range payloads {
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
		{`INSERT INTO solo_commands VALUES(?,?,?,?,?,?,'restore.preview',?,?,NULL,NULL,NULL,?,?)`, []any{command, s.identity, owner.principal, "local", owner.binding, owner.selector.CurrentProject, request.Digest, request.ID, owner.epoch, now}},
		{`INSERT INTO solo_previews VALUES(?,?,'restore',?,?,?,?,?)`, []any{preview, command, payloads[1].ID, payloads[2].ID, payloads[2].Digest, now, expiry.UnixMicro()}},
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

// soloRestorePreviewPublished adds to the stored receipt, without changing
// it, what restore knows about the artifact at this delivery: the integrity
// job it came from, the wider cutoffs read from the authenticated image and
// the read-only index validation of that image. The stored receipt keeps its
// exact historical shape, which the integrity history proof of a restore
// preview compares field for field (soloIntegrityRestorePreviewValid).
func soloRestorePreviewPublished(ctx context.Context, live *sql.Tx, artifact *soloIntegrityReportArtifact, witness soloIntegrityJobWitness, stored domain.SoloRestorePreviewReceipt) (domain.SoloRestorePreviewReceipt, error) {
	published := stored
	source, err := soloRestoreArtifactSource(ctx, live, stored.ArtifactID)
	if err != nil {
		return published, err
	}
	facts, err := soloRestoreArtifactFacts(ctx, artifact, witness)
	if err != nil {
		return published, err
	}
	validation, _, err := soloRestoreIndexValidation(ctx, artifact.tx, nil, facts.Embeddings, bundled.Installed().Identity)
	if err != nil {
		return published, err
	}
	published.ArtifactSource, published.Snapshot, published.Validation = source, &facts, &validation
	return published, nil
}
