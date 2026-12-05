package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"time"

	"github.com/ajadi/quipu3/internal/domain"
	"github.com/ajadi/quipu3/internal/scopepolicy"
	"github.com/mattn/go-sqlite3"
)

// A disposition is a new quarantined copy, never an activation or a mutation of
// the immutable apply artifact. Historical seals retain their original epoch
// and deadline; the new command requires fresh current source and WRITE authority.
type soloRestoreDispositionPost struct {
	Version   string                               `json:"version"`
	Receipt   domain.SoloRestoreDispositionReceipt `json:"receipt"`
	ParentSHA string                               `json:"parent_sha"`
	Parent    soloRestorePublication               `json:"parent"`
	Head      erasureJournalHead                   `json:"head"`
	ExpiresAt int64                                `json:"expires_at"`
}

// All destination metadata is read under native limits before protected values.
func soloRestoreDispositionOpen(ctx context.Context, path string) (*sql.DB, *sql.Conn, *sql.Tx, error) {
	// Published restore artifacts are immutable main files. Reject pre-existing
	// sidecars before opening; immutable mode also avoids creating WAL readers.
	if _, err := erasureRestorePath(path, true); err != nil {
		return nil, nil, nil, err
	}
	info, err := os.Lstat(path)
	if err != nil {
		return nil, nil, nil, err
	}
	if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 || info.Size() <= 0 || info.Size() > erasureRestoreMaxBytes {
		return nil, nil, nil, erasureRestoreUnavailable()
	}
	db, err := sql.Open("sqlite3", sqliteReadOnlyURI(path)+"&immutable=1")
	if err != nil {
		return nil, nil, nil, err
	}
	db.SetMaxOpenConns(1)
	conn, err := db.Conn(ctx)
	if err != nil {
		db.Close()
		return nil, nil, nil, err
	}
	fail := func(e error) (*sql.DB, *sql.Conn, *sql.Tx, error) { conn.Close(); db.Close(); return nil, nil, nil, e }
	if err = conn.Raw(func(raw any) error {
		n, ok := raw.(*sqlite3.SQLiteConn)
		if !ok {
			return erasureRestoreUnavailable()
		}
		n.SetLimit(sqlite3.SQLITE_LIMIT_LENGTH, 131072)
		return nil
	}); err != nil {
		return fail(err)
	}
	if _, err = conn.ExecContext(ctx, "PRAGMA query_only=ON; PRAGMA cache_size=-4096; PRAGMA temp_store=MEMORY; PRAGMA trusted_schema=OFF"); err != nil {
		return fail(err)
	}
	tx, err := conn.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return fail(err)
	}
	var pages, size, objects, bytes int64
	if tx.QueryRowContext(ctx, "PRAGMA page_count").Scan(&pages) != nil || tx.QueryRowContext(ctx, "PRAGMA page_size").Scan(&size) != nil || pages <= 0 || size <= 0 || pages > erasureRestoreMaxBytes/size {
		tx.Rollback()
		return fail(erasureRestoreUnavailable())
	}
	if tx.QueryRowContext(ctx, `SELECT count(*),COALESCE(sum(length(CAST(sql AS BLOB))),0) FROM sqlite_schema`).Scan(&objects, &bytes) != nil || objects > 4096 || bytes > 1<<20 {
		tx.Rollback()
		return fail(erasureRestoreUnavailable())
	}
	if err = soloIntegrityResumeSchema(ctx, tx); err != nil {
		tx.Rollback()
		return fail(err)
	}
	return db, conn, tx, nil
}

func soloRestoreDispositionParent(ctx context.Context, path string, owner soloIntakeAdmission, command string) (post soloRestorePublication, historical soloIntakeAdmission, digest string, err error) {
	db, conn, tx, err := soloRestoreDispositionOpen(ctx, path)
	if err != nil {
		return post, historical, "", err
	}
	defer db.Close()
	defer conn.Close()
	defer tx.Rollback()
	historical = owner
	var id, core, preview string
	var at int64
	var valid bool
	err = tx.QueryRowContext(ctx, `SELECT c.request_digest,c.core_id,c.preview_id,c.policy_epoch,c.admitted_at,st.postcondition_payload_id,c.principal=? AND c.binding_kind='local' AND c.binding_id=? AND c.project_scope=? AND c.operation='restore.apply' AND c.grant_id IS NULL AND c.grant_revision IS NULL FROM solo_commands c JOIN solo_command_steps st ON st.command_id=c.command_id AND st.step=3 WHERE c.command_id=?`, owner.principal, owner.binding, owner.selector.CurrentProject, command).Scan(&digest, &core, &preview, &historical.epoch, &at, &id, &valid)
	if err != nil {
		return post, historical, "", err
	}
	if !valid || historical.epoch < 1 || domain.ValidateSoloID(preview) != nil {
		return post, historical, "", erasureRestoreUnavailable()
	}
	if _, err = soloRestoreApplyPayload(ctx, tx, historical, core, id, at, &post); err != nil {
		return post, historical, "", err
	}
	if post.Version != "solo-restore-publication/v1" || post.Receipt.CommandID != command || post.Receipt.PreviewID != preview || post.Witness.CoreID != core || post.ExpiresAt <= 0 {
		return post, historical, "", erasureRestoreUnavailable()
	}
	return post, historical, digest, nil
}

func soloRestoreDispositionSeal(ctx context.Context, tx *sql.Tx, owner soloIntakeAdmission, request soloPayload, args domain.SoloRestoreDispositionArguments, post soloRestoreDispositionPost, admit scopepolicy.Admission) error {
	values := []any{post.Receipt, post, args.Reason, post.Receipt.Uncertainty}
	payloads := []soloPayload{request}
	for _, v := range values {
		p, e := newSoloPayload(post.Receipt.CoreID, owner.principal, owner.selector.CurrentProject, owner.epoch, request.At, v)
		if e != nil {
			return e
		}
		payloads = append(payloads, p)
	}
	command := post.Receipt.CommandID
	row := map[string]any{"command_id": command, "core_id": post.Receipt.CoreID, "principal": owner.principal, "binding_kind": "local", "binding_id": owner.binding, "project_scope": owner.selector.CurrentProject, "operation": "restore.disposition", "request_digest": request.Digest, "request_payload_id": request.ID, "preview_id": nil, "grant_id": nil, "grant_revision": nil, "policy_epoch": owner.epoch, "admitted_at": request.At}
	step := map[string]any{"command_id": command, "step": 1, "previous_digest": nil, "state": "complete", "next_effect_ordinal": 1, "policy_epoch": owner.epoch, "postcondition_payload_id": payloads[2].ID, "result_payload_id": payloads[1].ID, "occurred_at": request.At}
	raw, _ := json.Marshal(step)
	hash := soloDigest(raw)
	step["step_digest"] = hash
	disposition := map[string]any{"disposition_command_id": command, "restore_command_id": args.RestoreCommandID, "decision": args.Decision, "reason_payload_id": payloads[3].ID, "receipt_cutoff": post.Receipt.ReceiptCutoff, "uncertainty_payload_id": payloads[4].ID}
	for _, p := range payloads {
		if len(p.Content) > 65536 {
			return domain.Fail("backpressure", "restore disposition payload exceeds budget")
		}
		if e := admitAuthorization(ctx, admit, p); e != nil {
			return e
		}
	}
	for _, v := range []any{row, step, disposition, map[string]any{"command_id": command, "initial_step": 1}} {
		if e := admitAuthorization(ctx, admit, v); e != nil {
			return e
		}
	}
	for _, p := range payloads {
		if e := insertSoloPayload(ctx, tx, p); e != nil {
			return e
		}
	}
	if _, e := tx.ExecContext(ctx, `INSERT INTO solo_commands VALUES(?,?,?,?,?,?,'restore.disposition',?,?,NULL,NULL,NULL,?,?)`, command, post.Receipt.CoreID, owner.principal, "local", owner.binding, owner.selector.CurrentProject, request.Digest, request.ID, owner.epoch, request.At); e != nil {
		return e
	}
	if _, e := tx.ExecContext(ctx, `INSERT INTO solo_command_steps VALUES(?,1,NULL,?,'complete',1,?,?,?,?)`, command, hash, owner.epoch, payloads[2].ID, payloads[1].ID, request.At); e != nil {
		return e
	}
	if _, e := tx.ExecContext(ctx, `INSERT INTO solo_command_initial_steps VALUES(?,1)`, command); e != nil {
		return e
	}
	_, e := tx.ExecContext(ctx, `INSERT INTO solo_restore_dispositions VALUES(?,?,?,?,?,?)`, command, args.RestoreCommandID, args.Decision, payloads[3].ID, post.Receipt.ReceiptCutoff, payloads[4].ID)
	return e
}

func (s *Store) soloRestoreDispositionReplay(ctx context.Context, path string, owner soloIntakeAdmission, command string, args domain.SoloRestoreDispositionArguments, request soloPayload, parent soloRestorePublication, parentSHA string, expiry *time.Time) (receipt domain.SoloRestoreDispositionReceipt, err error) {
	db, conn, tx, err := soloRestoreDispositionOpen(ctx, path)
	if err != nil {
		return receipt, err
	}
	defer db.Close()
	defer conn.Close()
	defer tx.Rollback()
	var epoch, at int64
	var req, result, postID, reason, uncertainty, stepDigest string
	var valid bool
	var cutoff int64
	err = tx.QueryRowContext(ctx, `SELECT c.policy_epoch,c.admitted_at,c.request_payload_id,st.result_payload_id,st.postcondition_payload_id,d.reason_payload_id,d.uncertainty_payload_id,d.receipt_cutoff,c.core_id=? AND c.principal=? AND c.binding_kind='local' AND c.binding_id=? AND c.project_scope=? AND c.operation='restore.disposition' AND c.request_digest=? AND c.preview_id IS NULL AND c.grant_id IS NULL AND c.grant_revision IS NULL AND d.restore_command_id=? AND d.decision=? AND i.step=1 AND st.step=1 AND st.previous_digest IS NULL AND st.state='complete' AND st.next_effect_ordinal=1 AND st.policy_epoch=c.policy_epoch AND st.occurred_at=c.admitted_at AND (SELECT count(*) FROM solo_command_steps WHERE command_id=c.command_id)=1 FROM solo_commands c JOIN solo_command_initial_steps i USING(command_id) JOIN solo_command_steps st ON st.command_id=i.command_id AND st.step=i.step JOIN solo_restore_dispositions d ON d.disposition_command_id=c.command_id WHERE c.command_id=?`, s.identity, owner.principal, owner.binding, owner.selector.CurrentProject, request.Digest, args.RestoreCommandID, args.Decision, command).Scan(&epoch, &at, &req, &result, &postID, &reason, &uncertainty, &cutoff, &valid)
	if err != nil {
		return receipt, err
	}
	if !valid || epoch != owner.epoch {
		return receipt, domain.Fail("conflict", "restore disposition authority or request changed")
	}
	// The five role identities are independently bound to the row and step.
	for _, id := range []string{req, result, postID, reason, uncertainty} {
		if _, err = soloRestoreApplyPayload(ctx, tx, owner, s.identity, id, at, nil); err != nil {
			return receipt, err
		}
	}
	// Quarantined copies intentionally have no destination GET grants. Their
	// empty-source payload seals were checked above under fresh live authority;
	// authenticate the request and complete step without deriving a copy grant.
	requestDigest, err := soloRestoreApplyPayload(ctx, tx, owner, s.identity, req, at, nil)
	if err != nil {
		return receipt, err
	}
	if requestDigest != request.Digest {
		return receipt, erasureRestoreUnavailable()
	}
	if err = tx.QueryRowContext(ctx, `SELECT step_digest FROM solo_command_steps WHERE command_id=? AND step=1`, command).Scan(&stepDigest); err != nil {
		return receipt, err
	}
	step, err := json.Marshal(map[string]any{"command_id": command, "step": 1, "previous_digest": nil, "state": "complete", "next_effect_ordinal": 1, "policy_epoch": epoch, "postcondition_payload_id": postID, "result_payload_id": result, "occurred_at": at})
	if err != nil {
		return receipt, err
	}
	if soloDigest(step) != stepDigest {
		return receipt, erasureRestoreUnavailable()
	}
	var post soloRestoreDispositionPost
	var why string
	var unknown []string
	if _, err = soloRestoreApplyPayload(ctx, tx, owner, s.identity, result, at, &receipt); err != nil {
		return receipt, err
	}
	if _, err = soloRestoreApplyPayload(ctx, tx, owner, s.identity, postID, at, &post); err != nil {
		return receipt, err
	}
	if _, err = soloRestoreApplyPayload(ctx, tx, owner, s.identity, reason, at, &why); err != nil {
		return receipt, err
	}
	if _, err = soloRestoreApplyPayload(ctx, tx, owner, s.identity, uncertainty, at, &unknown); err != nil {
		return receipt, err
	}
	if post.Version != "solo-restore-disposition-publication/v1" || !reflect.DeepEqual(post.Receipt, receipt) || !reflect.DeepEqual(post.Parent, parent) || post.ParentSHA != parentSHA || !time.Now().Before(time.UnixMicro(post.ExpiresAt)) || receipt.Version != "solo-restore-disposition/v1" || receipt.CommandID != command || receipt.RestoreCommandID != args.RestoreCommandID || receipt.ArtifactID != command || receipt.CoreID != s.identity || receipt.Decision != args.Decision || receipt.ReceiptCutoff != cutoff || post.Head.Sequence != cutoff || post.Head.CoreID != s.identity || why != args.Reason || !reflect.DeepEqual(unknown, soloRestorePreviewUncertainty()) || !reflect.DeepEqual(receipt.Uncertainty, unknown) || domain.ValidateSoloID(receipt.AuditID) != nil {
		return receipt, erasureRestoreUnavailable()
	}
	*expiry = time.UnixMicro(post.ExpiresAt)
	var audit bool
	err = tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM erasure_restore_audits WHERE audit_id=? AND core_id=? AND snapshot_sha256=? AND snapshot_cutoff=? AND head_sequence=? AND head_hash=? AND disposition='unknown' AND actor=? AND ordinal=(SELECT MAX(ordinal) FROM erasure_restore_audits)) AND NOT EXISTS(SELECT 1 FROM client_grants WHERE revoked_at IS NULL)`, receipt.AuditID, s.identity, parentSHA, parent.Receipt.ReceiptCutoff, cutoff, post.Head.Hash, owner.principal).Scan(&audit)
	if err != nil {
		return receipt, err
	}
	if !audit {
		return receipt, erasureRestoreUnavailable()
	}
	return receipt, nil
}

func (s *Store) DeliverSoloRestoreDisposition(parentContext context.Context, principal, binding string, selector scopepolicy.Selector, command string, args domain.SoloRestoreDispositionArguments, current func(context.Context, string) error, admit scopepolicy.Admission, publish func(context.Context, domain.SoloRestoreDispositionReceipt) error) (err error) {
	defer func() { err = soloStorageBackpressure(err) }()
	stage := "admission"
	defer func() {
		if err != nil {
			err = fmt.Errorf("restore disposition %s: %w", stage, err)
		}
	}()
	if s == nil || current == nil || admit == nil || publish == nil || !scopepolicy.Text(principal) || !scopepolicy.Text(binding) || domain.ValidateSoloID(command) != nil || domain.ValidateSoloID(args.RestoreCommandID) != nil || command == args.RestoreCommandID || (args.Decision != "quarantine" && args.Decision != "reset_grants") || !scopepolicy.Text(args.Reason) || len(args.Reason) > 2048 {
		return domain.Invalid("invalid restore disposition admission")
	}
	s.soloRestoreMu.RLock()
	var cfg soloRestoreConfiguration
	if s.soloRestoreConfig != nil {
		cfg = *s.soloRestoreConfig
	}
	s.soloRestoreMu.RUnlock()
	if cfg.Root == "" {
		return erasureRestoreUnavailable()
	}
	budgetEnd := time.Now().Add(soloRestoreBudget)
	ctx, cancel := context.WithDeadlineCause(parentContext, budgetEnd, domain.ErrSoloRequestBudget)
	defer cancel()
	// Runs before the stage wrapper above, so the named refusal keeps its stage.
	budgetCtx, sizing := ctx, false
	defer func() {
		if sizing {
			err = soloBudgetExhausted(parentContext, budgetCtx, budgetEnd, err, soloRestoreTooLargeMessage)
		}
	}()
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
	if err = soloIntegrityResumeSchema(ctx, g.tx); err != nil {
		return err
	}
	if err = soloOwnerControlBounds(ctx, g.tx); err != nil {
		return err
	}
	owner := soloIntakeAdmission{principal: principal, binding: binding, selector: selector}
	owner, _, _, until, err := s.correctAuthority(ctx, g.tx, owner, nil, 0)
	if err != nil {
		return err
	}
	ctx, err = g.arm(until)
	if err != nil {
		return err
	}
	parentPath := filepath.Join(cfg.Root, args.RestoreCommandID+".db")
	parentSHA, err := erasureRestoreCopy(ctx, parentPath, io.Discard)
	if err != nil {
		return err
	}
	stage = "parent publication"
	original, historical, digest, err := soloRestoreDispositionParent(ctx, parentPath, owner, args.RestoreCommandID)
	if err != nil {
		return err
	}
	if original.Witness.CoreID != s.identity {
		return erasureRestoreUnavailable()
	}
	var previewCommand, previewDigest, witnessID, resultID string
	var previewEpoch, previewExpiry int64
	err = g.tx.QueryRowContext(ctx, `SELECT c.command_id,c.request_digest,p.witness_payload_id,st.result_payload_id,c.policy_epoch,p.expires_at FROM solo_previews p JOIN solo_commands c USING(command_id) JOIN solo_command_initial_steps i USING(command_id) JOIN solo_command_steps st ON st.command_id=i.command_id AND st.step=i.step WHERE p.preview_id=? AND p.kind='restore' AND c.operation='restore.preview' AND c.core_id=? AND c.principal=? AND c.binding_kind='local' AND c.binding_id=? AND c.project_scope=?`, original.Receipt.PreviewID, s.identity, principal, binding, selector.CurrentProject).Scan(&previewCommand, &previewDigest, &witnessID, &resultID, &previewEpoch, &previewExpiry)
	if err != nil {
		return err
	}
	previewOwner := owner
	previewOwner.epoch = previewEpoch
	stage = "artifact authority"
	artifact, witness, sourceExpiry, err := s.soloIntegrityReportResolve(ctx, g.tx, owner, "", original.Witness.ArtifactID)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, artifact.close()) }()
	expected := soloRestorePreviewWitness{Version: "solo-restore-identity/v1", ArtifactID: original.Witness.ArtifactID, WitnessDigest: witness.WitnessDigest, SHA256: witness.Snapshot.SHA256, Bytes: witness.Snapshot.Bytes, CoreID: witness.Snapshot.CoreID, SchemaVersion: witness.Snapshot.SchemaVersion, ReceiptCutoff: artifact.receiptCutoff, Uncertainty: soloRestorePreviewUncertainty()}
	var preview domain.SoloRestorePreviewReceipt
	var expires int64
	stage = "preview proof"
	if err = s.soloRestoreDispositionPreviewProof(ctx, g.tx, previewOwner, previewCommand, previewDigest, resultID, expected, &preview, &expires); err != nil {
		return err
	}
	if !reflect.DeepEqual(original.Witness, expected) || expires != previewExpiry || expected.SchemaVersion != SchemaVersion || preview.PreviewID != original.Receipt.PreviewID || preview.ArtifactID != expected.ArtifactID || preview.CoreID != expected.CoreID || preview.SchemaVersion != expected.SchemaVersion || preview.ReceiptCutoff != expected.ReceiptCutoff {
		return erasureRestoreUnavailable()
	}
	graph, err := soloRestoreExport(ctx, g.tx, previewCommand, admit)
	if err != nil {
		return err
	}
	stage = "parent graph"
	if _, err = soloRestoreDispositionParentProof(ctx, parentPath, historical, args.RestoreCommandID, original.Receipt.PreviewID, digest, expected, original.ExpiresAt, graph, true); err != nil {
		return err
	}
	again, err := erasureRestoreCopy(ctx, parentPath, io.Discard)
	if err != nil {
		return err
	}
	if again != parentSHA {
		return erasureRestoreUnavailable()
	}
	if err = g.narrowExpiry(sourceExpiry); err != nil {
		return err
	}
	ctx, end := context.WithDeadline(ctx, g.expires)
	defer end()
	request, err := newSoloPayload(s.identity, principal, selector.CurrentProject, owner.epoch, time.Now().UTC().UnixMicro(), map[string]any{"version": "solo-request/v1", "operation": "restore.disposition", "selector": selector, "arguments": args, "command_id": command})
	if err != nil {
		return err
	}
	destination := filepath.Join(cfg.Root, command+".db")
	var receipt domain.SoloRestoreDispositionReceipt
	if _, e := os.Lstat(destination); e == nil {
		var replayExpiry time.Time
		receipt, err = s.soloRestoreDispositionReplay(ctx, destination, owner, command, args, request, original, parentSHA, &replayExpiry)
		if err != nil {
			return err
		}
		if err = g.narrowExpiry(replayExpiry); err != nil {
			return err
		}
		var retryCancel context.CancelFunc
		ctx, retryCancel = context.WithDeadline(ctx, g.expires)
		defer retryCancel()
		if _, err = soloRestoreDispositionParentProof(ctx, destination, historical, args.RestoreCommandID, original.Receipt.PreviewID, digest, expected, original.ExpiresAt, graph, false); err != nil {
			return err
		}
	} else if !errors.Is(e, os.ErrNotExist) {
		return e
	} else {
		journal, e := sql.Open("sqlite3", sqliteReadOnlyURI(cfg.Journal))
		if e != nil {
			return e
		}
		head, e := erasureJournalReadRecoveryHead(ctx, journal, s.identity)
		e = errors.Join(e, journal.Close())
		if e != nil {
			return e
		}
		if head.Sequence < original.Receipt.ReceiptCutoff {
			return erasureRestoreUnavailable()
		}
		restore := erasureRestoreRequest{Snapshot: parentPath, Destination: destination, CoreID: s.identity, SnapshotSHA256: parentSHA, SnapshotCutoff: original.Receipt.ReceiptCutoff, Journal: cfg.Journal, Head: head, Unknown: true}
		stage = "staged erasure replay"
		sizing = true
		_, err = restoreErasureStaged(ctx, principal, restore, current, admit, "", s, func(work context.Context, stage *Store, tx *sql.Tx, audit string, actual erasureJournalHead) error {
			if e := current(work, principal); e != nil {
				return e
			}
			if e := artifact.fence(work); e != nil {
				return e
			}
			if e := g.check(); e != nil {
				return e
			}
			receipt = domain.SoloRestoreDispositionReceipt{Version: "solo-restore-disposition/v1", CommandID: command, RestoreCommandID: args.RestoreCommandID, ArtifactID: command, CoreID: s.identity, AuditID: audit, Decision: args.Decision, ReceiptCutoff: actual.Sequence, Uncertainty: soloRestorePreviewUncertainty()}
			return soloRestoreDispositionSeal(work, tx, owner, request, args, soloRestoreDispositionPost{Version: "solo-restore-disposition-publication/v1", Receipt: receipt, ParentSHA: parentSHA, Parent: original, Head: actual, ExpiresAt: g.expires.UnixMicro()}, admit)
		})
		if err != nil {
			return err
		}
		sizing = false
	}
	if _, _, _, _, err = s.correctAuthority(ctx, g.tx, owner, &owner, owner.epoch); err != nil {
		return err
	}
	if err = current(ctx, principal); err != nil {
		return err
	}
	if err = artifact.fence(ctx); err != nil {
		return err
	}
	if err = g.check(); err != nil {
		return err
	}
	if err = publish(ctx, receipt); err != nil {
		return err
	}
	if err = current(ctx, principal); err != nil {
		return err
	}
	if err = artifact.fence(ctx); err != nil {
		return err
	}
	return g.check()
}

// Historical parent proof preserves every sealed graph check; current authority governs the new command.
func soloRestoreDispositionParentProof(ctx context.Context, path string, owner soloIntakeAdmission, command, preview, digest string, witness soloRestorePreviewWitness, expiry int64, graph []soloRestoreImport, latest bool) (receipt domain.SoloRestoreApplyReceipt, err error) {
	stage := "readonly schema"
	defer func() {
		if err != nil {
			err = fmt.Errorf("parent proof %s: %w", stage, err)
		}
	}()
	if _, err = erasureRestorePath(path, true); err != nil {
		return receipt, err
	}
	info, err := os.Lstat(path)
	if err != nil {
		return receipt, err
	}
	if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 || info.Size() <= 0 || info.Size() > erasureRestoreMaxBytes {
		return receipt, erasureRestoreUnavailable()
	}
	db, err := sql.Open("sqlite3", sqliteReadOnlyURI(path)+"&immutable=1")
	if err != nil {
		return receipt, err
	}
	defer func() { err = errors.Join(err, db.Close()) }()
	db.SetMaxOpenConns(1)
	conn, err := db.Conn(ctx)
	if err != nil {
		return receipt, err
	}
	defer func() { err = errors.Join(err, conn.Close()) }()
	if err = conn.Raw(func(raw any) error {
		native, ok := raw.(*sqlite3.SQLiteConn)
		if !ok {
			return erasureRestoreUnavailable()
		}
		native.SetLimit(sqlite3.SQLITE_LIMIT_LENGTH, 131072)
		return nil
	}); err != nil {
		return receipt, err
	}
	if _, err = conn.ExecContext(ctx, "PRAGMA query_only=ON; PRAGMA cache_size=-4096; PRAGMA temp_store=MEMORY; PRAGMA trusted_schema=OFF"); err != nil {
		return receipt, err
	}
	tx, err := conn.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return receipt, err
	}
	defer tx.Rollback()
	var pages, pageSize, objects, schemaBytes int64
	if tx.QueryRowContext(ctx, `PRAGMA page_count`).Scan(&pages) != nil || tx.QueryRowContext(ctx, `PRAGMA page_size`).Scan(&pageSize) != nil || pages <= 0 || pageSize <= 0 || pages > erasureRestoreMaxBytes/pageSize {
		return receipt, erasureRestoreUnavailable()
	}
	if tx.QueryRowContext(ctx, `SELECT count(*),COALESCE(sum(length(CAST(sql AS BLOB))),0) FROM sqlite_schema`).Scan(&objects, &schemaBytes) != nil || objects > 4096 || schemaBytes > 1<<20 {
		return receipt, erasureRestoreUnavailable()
	}
	if err = soloIntegrityResumeSchema(ctx, tx); err != nil {
		return receipt, err
	}
	// Every imported source row must still equal the independently authenticated
	// live original, including seals and all role identities.
	stage = "imported preview rows"
	for _, item := range graph {
		for _, expected := range item.rows {
			where := `"` + item.columns[0] + `"=?`
			args := []any{expected[0]}
			if item.table == "solo_command_steps" {
				where += ` AND step=?`
				args = append(args, expected[1])
			}
			actual := make([]any, len(expected))
			ptrs := make([]any, len(actual))
			for i := range ptrs {
				ptrs[i] = &actual[i]
			}
			if e := tx.QueryRowContext(ctx, "SELECT * FROM "+item.table+" WHERE "+where, args...).Scan(ptrs...); e != nil {
				return receipt, e
			}
			for i, v := range actual {
				if b, ok := v.([]byte); ok {
					actual[i] = string(b)
				}
			}
			if !reflect.DeepEqual(actual, expected) {
				return receipt, erasureRestoreUnavailable()
			}
		}
	}
	var request, core string
	stage = "command identity"
	var at int64
	var valid bool
	err = tx.QueryRowContext(ctx, `SELECT request_payload_id,core_id,admitted_at,principal=? AND binding_kind='local' AND binding_id=? AND project_scope=? AND operation='restore.apply' AND request_digest=? AND preview_id=? AND policy_epoch=? AND grant_id IS NULL AND grant_revision IS NULL FROM solo_commands WHERE command_id=?`, owner.principal, owner.binding, owner.selector.CurrentProject, digest, preview, owner.epoch, command).Scan(&request, &core, &at, &valid)
	if err != nil {
		return receipt, err
	}
	if !valid || core != witness.CoreID {
		return receipt, erasureRestoreUnavailable()
	}
	var refs, bad, steps, initial int
	stage = "payload role closure"
	err = tx.QueryRowContext(ctx, `WITH refs(id) AS(SELECT request_payload_id FROM solo_commands WHERE command_id=? UNION ALL SELECT result_payload_id FROM solo_command_steps WHERE command_id=? UNION ALL SELECT postcondition_payload_id FROM solo_command_steps WHERE command_id=?) SELECT count(*),COALESCE(sum(CASE WHEN p.payload_id IS NULL OR p.payload_state!='present' OR length(CAST(p.content AS BLOB))>65536 THEN 1 ELSE 0 END),0),(SELECT count(*) FROM solo_command_steps WHERE command_id=?),(SELECT step FROM solo_command_initial_steps WHERE command_id=?) FROM refs LEFT JOIN solo_payloads p ON p.payload_id=id`, command, command, command, command, command).Scan(&refs, &bad, &steps, &initial)
	if err != nil {
		return receipt, err
	}
	if refs != 7 || bad != 0 || steps != 3 || initial != 1 {
		return receipt, erasureRestoreUnavailable()
	}
	stage = "request seal"
	got, e := soloRestoreApplyPayload(ctx, tx, owner, core, request, at, nil)
	if e != nil {
		return receipt, e
	}
	if got != digest {
		return receipt, erasureRestoreUnavailable()
	}
	previous := ""
	stage = "three-step chain"
	resultID, postID := "", ""
	for i, state := range []string{"accepted", "barrier_committed", "complete"} {
		var prev sql.NullString
		var hash, actual, post, result string
		var cursor, epoch, when int64
		e = tx.QueryRowContext(ctx, `SELECT previous_digest,step_digest,state,next_effect_ordinal,policy_epoch,postcondition_payload_id,result_payload_id,occurred_at FROM solo_command_steps WHERE command_id=? AND step=?`, command, i+1).Scan(&prev, &hash, &actual, &cursor, &epoch, &post, &result, &when)
		if e != nil {
			return receipt, e
		}
		if actual != state || cursor != 1 || epoch != owner.epoch || when != at || i == 0 && prev.Valid || i > 0 && (!prev.Valid || prev.String != previous) {
			return receipt, erasureRestoreUnavailable()
		}
		if i == 0 {
			resultID, postID = result, post
		} else if resultID != result || postID != post {
			return receipt, erasureRestoreUnavailable()
		}
		var p any
		if prev.Valid {
			p = prev.String
		}
		raw, e := json.Marshal(map[string]any{"command_id": command, "step": i + 1, "previous_digest": p, "state": actual, "next_effect_ordinal": cursor, "policy_epoch": epoch, "postcondition_payload_id": post, "result_payload_id": result, "occurred_at": when})
		if e != nil {
			return receipt, e
		}
		if soloDigest(raw) != hash {
			return receipt, erasureRestoreUnavailable()
		}
		previous = hash
	}
	stage = "publication payload seals"
	if _, e = soloRestoreApplyPayload(ctx, tx, owner, core, resultID, at, &receipt); e != nil {
		return receipt, e
	}
	var post soloRestorePublication
	if _, e = soloRestoreApplyPayload(ctx, tx, owner, core, postID, at, &post); e != nil {
		return receipt, e
	}
	stage = "publication semantics"
	if receipt.Version != "solo-restore-apply/v1" || receipt.CommandID != command || receipt.PreviewID != preview || receipt.ArtifactID != witness.ArtifactID || receipt.CoreID != core || receipt.Disposition != "unknown" || domain.ValidateSoloID(receipt.AuditID) != nil || !reflect.DeepEqual(receipt.Uncertainty, soloRestorePreviewUncertainty()) || post.Version != "solo-restore-publication/v1" || !reflect.DeepEqual(post.Receipt, receipt) || !reflect.DeepEqual(post.Witness, witness) || post.ExpiresAt != expiry || post.Head.CoreID != core || post.Head.Sequence != receipt.ReceiptCutoff {
		return receipt, erasureRestoreUnavailable()
	}
	stage = "audit closure"
	err = tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM erasure_restore_audits WHERE audit_id=? AND core_id=? AND snapshot_sha256=? AND snapshot_cutoff=? AND head_sequence=? AND head_hash=? AND disposition='unknown' AND actor=? AND (NOT ? OR ordinal=(SELECT MAX(ordinal) FROM erasure_restore_audits))) AND NOT EXISTS(SELECT 1 FROM client_grants WHERE revoked_at IS NULL)`, receipt.AuditID, core, witness.SHA256, witness.ReceiptCutoff, post.Head.Sequence, post.Head.Hash, owner.principal, latest).Scan(&valid)
	if err != nil {
		return receipt, err
	}
	if !valid {
		return receipt, erasureRestoreUnavailable()
	}
	return receipt, nil
}

// Historical preview proof does not renew or reuse the old publication lease.
func (s *Store) soloRestoreDispositionPreviewProof(ctx context.Context, tx *sql.Tx, owner soloIntakeAdmission, command, digest, result string, expected soloRestorePreviewWitness, receipt *domain.SoloRestorePreviewReceipt, expires *int64) error {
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
	if count != 0 || receipt.Version != "solo-restore-preview/v1" || receipt.CommandID != command || !reflect.DeepEqual(receipt.Uncertainty, expected.Uncertainty) {
		return soloIntegrityJobFailure()
	}
	return nil
}
