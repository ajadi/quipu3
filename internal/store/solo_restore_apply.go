package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"io/fs"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"time"

	"github.com/ajadi/quipu3/internal/domain"
	"github.com/ajadi/quipu3/internal/embed/bundled"
	"github.com/ajadi/quipu3/internal/scopepolicy"
	"github.com/mattn/go-sqlite3"
)

// Recovery output and the independent deletion journal are server configuration.
// Neither can be selected by operation JSON. Published output stays quarantined.
type soloRestoreConfiguration struct{ Root, Journal string }

func (s *Store) ConfigureSoloRestore(root, journal string) error {
	if s == nil || !filepath.IsAbs(root) || !filepath.IsAbs(journal) || filepath.Clean(root) != root || filepath.Clean(journal) != journal || root == journal {
		return domain.Invalid("invalid trusted restore configuration")
	}
	info, err := os.Lstat(root)
	if err != nil {
		return err
	}
	if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return domain.Invalid("restore root must be a real directory")
	}
	if info, err = os.Lstat(journal); err != nil {
		return err
	}
	if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
		return domain.Invalid("restore journal must be a real file")
	}
	s.soloRestoreMu.Lock()
	defer s.soloRestoreMu.Unlock()
	cfg := soloRestoreConfiguration{root, journal}
	if s.soloRestoreConfig != nil && *s.soloRestoreConfig != cfg {
		return domain.Fail("conflict", "restore configuration already bound")
	}
	s.soloRestoreConfig = &cfg
	return nil
}

type soloRestorePublication struct {
	Version   string                         `json:"version"`
	Receipt   domain.SoloRestoreApplyReceipt `json:"receipt"`
	Witness   soloRestorePreviewWitness      `json:"witness"`
	ExpiresAt int64                          `json:"expires_at"`
	Head      erasureJournalHead             `json:"head"`
}

func soloRestoreApplySeal(ctx context.Context, tx *sql.Tx, owner soloIntakeAdmission, request soloPayload, receipt domain.SoloRestoreApplyReceipt, witness soloRestorePreviewWitness, expiry int64, head erasureJournalHead, admit scopepolicy.Admission) error {
	now := request.At
	result, err := newSoloPayload(request.Core, owner.principal, owner.selector.CurrentProject, owner.epoch, now, receipt)
	if err != nil {
		return err
	}
	post, err := newSoloPayload(request.Core, owner.principal, owner.selector.CurrentProject, owner.epoch, now, soloRestorePublication{"solo-restore-publication/v1", receipt, witness, expiry, head})
	if err != nil {
		return err
	}
	for _, p := range []soloPayload{request, result, post} {
		if len(p.Content) > 65536 {
			return domain.Fail("backpressure", "restore receipt exceeds budget")
		}
		if err = admitAuthorization(ctx, admit, p); err != nil {
			return err
		}
	}
	row := map[string]any{"command_id": receipt.CommandID, "core_id": request.Core, "principal": owner.principal, "binding_kind": "local", "binding_id": owner.binding, "project_scope": owner.selector.CurrentProject, "operation": "restore.apply", "request_digest": request.Digest, "request_payload_id": request.ID, "preview_id": receipt.PreviewID, "grant_id": nil, "grant_revision": nil, "policy_epoch": owner.epoch, "admitted_at": now}
	if err = admitAuthorization(ctx, admit, row); err != nil {
		return err
	}
	if err = admitAuthorization(ctx, admit, map[string]any{"command_id": receipt.CommandID, "initial_step": 1}); err != nil {
		return err
	}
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
		r := map[string]any{"command_id": receipt.CommandID, "step": i + 1, "previous_digest": prev, "state": state, "next_effect_ordinal": 1, "policy_epoch": owner.epoch, "postcondition_payload_id": post.ID, "result_payload_id": result.ID, "occurred_at": now}
		raw, e := json.Marshal(r)
		if e != nil {
			return e
		}
		previous = soloDigest(raw)
		r["step_digest"] = previous
		if e = admitAuthorization(ctx, admit, r); e != nil {
			return e
		}
		chain = append(chain, progress{state, previous, prev})
	}
	for _, p := range []soloPayload{request, result, post} {
		if err = insertSoloPayload(ctx, tx, p); err != nil {
			return err
		}
	}
	if _, err = tx.ExecContext(ctx, `INSERT INTO solo_commands VALUES(?,?,?,?,?,?,'restore.apply',?,?,?,NULL,NULL,?,?)`, receipt.CommandID, request.Core, owner.principal, "local", owner.binding, owner.selector.CurrentProject, request.Digest, request.ID, receipt.PreviewID, owner.epoch, now); err != nil {
		return err
	}
	for i, p := range chain {
		if _, err = tx.ExecContext(ctx, `INSERT INTO solo_command_steps VALUES(?,?,?,?,?,1,?,?,?,?)`, receipt.CommandID, i+1, p.previous, p.digest, p.state, owner.epoch, post.ID, result.ID, now); err != nil {
			return err
		}
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO solo_command_initial_steps VALUES(?,1)`, receipt.CommandID)
	return err
}

// Destination policy is deliberately quarantined. This verifies immutable
// source-authorized rows; it does not manufacture a destination policy grant.
func soloRestoreApplyPayload(ctx context.Context, tx *sql.Tx, owner soloIntakeAdmission, core, id string, at int64, out any) (string, error) {
	var digest string
	var valid bool
	err := tx.QueryRowContext(ctx, `SELECT p.content_digest,p.core_id=? AND p.principal=? AND p.project_scope=? AND p.policy_epoch=? AND p.admitted_at=? AND p.payload_state='present' AND length(CAST(p.content AS BLOB))<=65536 AND z.source_count=0 AND z.sources_digest=? AND NOT EXISTS(SELECT 1 FROM solo_payload_sources x WHERE x.payload_id=p.payload_id) FROM solo_payloads p JOIN solo_payload_seals z USING(payload_id) WHERE p.payload_id=?`, core, owner.principal, owner.selector.CurrentProject, owner.epoch, at, soloDigest([]byte("[]")), id).Scan(&digest, &valid)
	if err != nil {
		return "", err
	}
	if !valid {
		return "", erasureRestoreUnavailable()
	}
	var raw string
	if err = tx.QueryRowContext(ctx, `SELECT content FROM solo_payloads WHERE payload_id=?`, id).Scan(&raw); err != nil {
		return "", err
	}
	if soloDigest([]byte(raw)) != digest {
		return "", erasureRestoreUnavailable()
	}
	var envelope struct {
		Version string            `json:"version"`
		Value   json.RawMessage   `json:"value"`
		Sources []json.RawMessage `json:"sources"`
	}
	if json.Unmarshal([]byte(raw), &envelope) != nil || envelope.Version != "solo-payload/v1" || len(envelope.Sources) != 0 {
		return "", erasureRestoreUnavailable()
	}
	if out != nil {
		if err = json.Unmarshal(envelope.Value, out); err != nil {
			return "", err
		}
	}
	return digest, nil
}

func soloRestoreApplyReplay(ctx context.Context, path string, owner soloIntakeAdmission, command, preview, digest string, witness soloRestorePreviewWitness, expiry int64, graph []soloRestoreImport) (receipt domain.SoloRestoreApplyReceipt, err error) {
	info, err := os.Lstat(path)
	if err != nil {
		return receipt, err
	}
	if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 || info.Size() <= 0 || info.Size() > erasureRestoreMaxBytes {
		return receipt, erasureRestoreUnavailable()
	}
	// The copy was checkpointed (TRUNCATE) and closed before publication, so it
	// is self-contained; immutable keeps a verification read from creating
	// -wal/-shm files beside the quarantined copy. A non-empty sibling journal
	// would make an immutable read differ from a normal open: refuse it.
	for _, suffix := range []string{"-wal", "-journal"} {
		sibling, statErr := os.Lstat(path + suffix)
		if statErr != nil && !errors.Is(statErr, fs.ErrNotExist) || statErr == nil && (sibling.Size() > 0 || !sibling.Mode().IsRegular()) {
			return receipt, erasureRestoreUnavailable()
		}
	}
	db, err := sql.Open("sqlite3", sqliteFileURI(path, url.Values{"mode": {"ro"}, "immutable": {"1"}}))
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
	err = tx.QueryRowContext(ctx, `WITH refs(id) AS(SELECT request_payload_id FROM solo_commands WHERE command_id=? UNION ALL SELECT result_payload_id FROM solo_command_steps WHERE command_id=? UNION ALL SELECT postcondition_payload_id FROM solo_command_steps WHERE command_id=?) SELECT count(*),COALESCE(sum(CASE WHEN p.payload_id IS NULL OR p.payload_state!='present' OR length(CAST(p.content AS BLOB))>65536 THEN 1 ELSE 0 END),0),(SELECT count(*) FROM solo_command_steps WHERE command_id=?),(SELECT step FROM solo_command_initial_steps WHERE command_id=?) FROM refs LEFT JOIN solo_payloads p ON p.payload_id=id`, command, command, command, command, command).Scan(&refs, &bad, &steps, &initial)
	if err != nil {
		return receipt, err
	}
	if refs != 7 || bad != 0 || steps != 3 || initial != 1 {
		return receipt, erasureRestoreUnavailable()
	}
	got, e := soloRestoreApplyPayload(ctx, tx, owner, core, request, at, nil)
	if e != nil {
		return receipt, e
	}
	if got != digest {
		return receipt, erasureRestoreUnavailable()
	}
	previous := ""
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
	if _, e = soloRestoreApplyPayload(ctx, tx, owner, core, resultID, at, &receipt); e != nil {
		return receipt, e
	}
	var post soloRestorePublication
	if _, e = soloRestoreApplyPayload(ctx, tx, owner, core, postID, at, &post); e != nil {
		return receipt, e
	}
	if receipt.Version != "solo-restore-apply/v1" || receipt.CommandID != command || receipt.PreviewID != preview || receipt.ArtifactID != witness.ArtifactID || receipt.CoreID != core || receipt.Disposition != "unknown" || domain.ValidateSoloID(receipt.AuditID) != nil || !reflect.DeepEqual(receipt.Uncertainty, soloRestorePreviewUncertainty()) || post.Version != "solo-restore-publication/v1" || !reflect.DeepEqual(post.Receipt, receipt) || !reflect.DeepEqual(post.Witness, witness) || post.ExpiresAt != expiry || !time.Now().Before(time.UnixMicro(expiry)) || post.Head.CoreID != core || post.Head.Sequence != receipt.ReceiptCutoff {
		return receipt, erasureRestoreUnavailable()
	}
	err = tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM erasure_restore_audits WHERE audit_id=? AND core_id=? AND snapshot_sha256=? AND snapshot_cutoff=? AND head_sequence=? AND head_hash=? AND disposition='unknown' AND actor=? AND ordinal=(SELECT MAX(ordinal) FROM erasure_restore_audits)) AND NOT EXISTS(SELECT 1 FROM client_grants WHERE revoked_at IS NULL)`, receipt.AuditID, core, witness.SHA256, witness.ReceiptCutoff, post.Head.Sequence, post.Head.Hash, owner.principal).Scan(&valid)
	if err != nil {
		return receipt, err
	}
	if !valid {
		return receipt, erasureRestoreUnavailable()
	}
	return receipt, nil
}

type soloRestoreImport struct {
	table   string
	columns []string
	rows    [][]any
}

// The source graph has already passed the complete six-role preview seal.
// Export is limited to those exact rows, not reachable arbitrary payloads.
func soloRestoreExport(ctx context.Context, tx *sql.Tx, command string, admit scopepolicy.Admission) ([]soloRestoreImport, error) {
	refs := `SELECT request_payload_id FROM solo_commands WHERE command_id=? UNION SELECT result_payload_id FROM solo_command_steps WHERE command_id=? UNION SELECT postcondition_payload_id FROM solo_command_steps WHERE command_id=? UNION SELECT selector_payload_id FROM solo_previews WHERE command_id=? UNION SELECT witness_payload_id FROM solo_previews WHERE command_id=? UNION SELECT coverage_payload_id FROM solo_preview_seals JOIN solo_previews USING(preview_id) WHERE command_id=?`
	type spec struct {
		table, where string
		args         []any
		count        int
	}
	a := []any{command, command, command, command, command, command}
	specs := []spec{{"solo_payloads", "payload_id IN (" + refs + ")", a, 6}, {"solo_payload_seals", "payload_id IN (" + refs + ")", a, 6}, {"solo_commands", "command_id=?", []any{command}, 1}, {"solo_previews", "command_id=?", []any{command}, 1}, {"solo_preview_seals", "preview_id IN (SELECT preview_id FROM solo_previews WHERE command_id=?)", []any{command}, 1}, {"solo_command_steps", "command_id=?", []any{command}, 1}, {"solo_command_initial_steps", "command_id=?", []any{command}, 1}}
	out := []soloRestoreImport{}
	for _, sp := range specs {
		rows, e := tx.QueryContext(ctx, "SELECT * FROM "+sp.table+" WHERE "+sp.where, sp.args...)
		if e != nil {
			return nil, e
		}
		cols, e := rows.Columns()
		if e != nil {
			rows.Close()
			return nil, e
		}
		item := soloRestoreImport{table: sp.table, columns: cols}
		for rows.Next() {
			if len(item.rows) >= sp.count {
				rows.Close()
				return nil, erasureRestoreUnavailable()
			}
			values := make([]any, len(cols))
			p := make([]any, len(cols))
			for i := range p {
				p[i] = &values[i]
			}
			if e = rows.Scan(p...); e != nil {
				rows.Close()
				return nil, e
			}
			v := map[string]any{}
			for i, col := range cols {
				if b, ok := values[i].([]byte); ok {
					values[i] = string(b)
				}
				v[col] = values[i]
			}
			if e = admitAuthorization(ctx, admit, v); e != nil {
				rows.Close()
				return nil, e
			}
			item.rows = append(item.rows, values)
		}
		e = errors.Join(rows.Err(), rows.Close())
		if e != nil {
			return nil, e
		}
		if len(item.rows) != sp.count {
			return nil, erasureRestoreUnavailable()
		}
		out = append(out, item)
	}
	return out, nil
}

func soloRestoreImportGraph(ctx context.Context, tx *sql.Tx, graph []soloRestoreImport) error {
	for _, item := range graph {
		names := make([]string, len(item.columns))
		marks := make([]string, len(names))
		for i, col := range item.columns {
			names[i] = `"` + col + `"`
			marks[i] = "?"
		}
		q := "INSERT INTO " + item.table + " (" + strings.Join(names, ",") + ") VALUES (" + strings.Join(marks, ",") + ")"
		for _, row := range item.rows {
			if _, e := tx.ExecContext(ctx, q, row...); e != nil {
				return e
			}
		}
	}
	return nil
}

// Restore apply and disposition copy and replay a whole store in one request,
// with no continuation, so they have a longer budget than the 10 s of other
// operations (solo-operations-v1, request deadline). A copy that cannot finish
// within it is refused as too large for this machine.
const soloRestoreBudget = domain.SoloRestoreBudget

const soloRestoreTooLargeMessage = "restore could not finish within its 30 s deadline: this copy is too large to restore on this machine"

func (s *Store) DeliverSoloRestoreApply(parent context.Context, principal, binding string, selector scopepolicy.Selector, command string, args domain.SoloApplyArguments, current func(context.Context, string) error, admit scopepolicy.Admission, publish func(context.Context, domain.SoloRestoreApplyReceipt) error) (err error) {
	defer func() { err = soloStorageBackpressure(err) }()
	if s == nil || current == nil || admit == nil || publish == nil || !scopepolicy.Text(principal) || !scopepolicy.Text(binding) || domain.ValidateSoloID(command) != nil || domain.ValidateSoloID(args.PreviewID) != nil {
		return domain.Invalid("invalid restore apply admission")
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
	// Only the staged copy and replay can fail because the copy is too large
	// for this machine; admission and the replay of a finished copy keep their
	// own errors.
	budgetEnd := time.Now().Add(soloRestoreBudget)
	ctx, cancel := context.WithDeadlineCause(parent, budgetEnd, domain.ErrSoloRequestBudget)
	defer cancel()
	budgetCtx, sizing := ctx, false
	defer func() {
		if sizing {
			err = soloBudgetExhausted(parent, budgetCtx, budgetEnd, err, soloRestoreTooLargeMessage)
		}
	}()
	var publicationCancel context.CancelFunc
	defer func() {
		if publicationCancel != nil {
			publicationCancel()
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
	var original, digest, witnessID, resultID string
	var epoch, expiry int64
	err = g.tx.QueryRowContext(ctx, `SELECT c.command_id,c.request_digest,p.witness_payload_id,st.result_payload_id,c.policy_epoch,p.expires_at FROM solo_previews p JOIN solo_commands c USING(command_id) JOIN solo_command_initial_steps i USING(command_id) JOIN solo_command_steps st ON st.command_id=i.command_id AND st.step=i.step WHERE p.preview_id=? AND p.kind='restore' AND c.operation='restore.preview' AND c.core_id=? AND c.principal=? AND c.binding_kind='local' AND c.binding_id=? AND c.project_scope=?`, args.PreviewID, s.identity, principal, binding, selector.CurrentProject).Scan(&original, &digest, &witnessID, &resultID, &epoch, &expiry)
	if err != nil {
		return err
	}
	if epoch != owner.epoch || original == command {
		return domain.Fail("conflict", "restore preview authority changed")
	}
	if err = g.narrowExpiry(time.UnixMicro(expiry)); err != nil {
		return err
	}
	var valid bool
	if err = g.tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM solo_payloads p JOIN solo_payload_seals z USING(payload_id) WHERE p.payload_id=? AND p.payload_state='present' AND length(CAST(p.content AS BLOB))<=65536 AND z.source_count=0 AND NOT EXISTS(SELECT 1 FROM solo_payload_sources x WHERE x.payload_id=p.payload_id))`, witnessID).Scan(&valid); err != nil {
		return err
	}
	if !valid {
		return erasureRestoreUnavailable()
	}
	var sealed soloRestorePreviewWitness
	if err = s.soloWithdrawalDecode(ctx, g.tx, owner, witnessID, &sealed); err != nil {
		return err
	}
	artifact, witness, sourceExpiry, err := s.soloIntegrityReportResolve(ctx, g.tx, owner, "", sealed.ArtifactID)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, artifact.close()) }()
	expected := soloRestorePreviewWitness{Version: "solo-restore-identity/v1", ArtifactID: sealed.ArtifactID, WitnessDigest: witness.WitnessDigest, SHA256: witness.Snapshot.SHA256, Bytes: witness.Snapshot.Bytes, CoreID: witness.Snapshot.CoreID, SchemaVersion: witness.Snapshot.SchemaVersion, ReceiptCutoff: artifact.receiptCutoff, Uncertainty: soloRestorePreviewUncertainty()}
	var preview domain.SoloRestorePreviewReceipt
	var provenExpiry int64
	if err = s.soloRestorePreviewReplay(ctx, g.tx, owner, original, digest, resultID, expected, &preview, &provenExpiry); err != nil {
		return err
	}
	if preview.PreviewID != args.PreviewID || !reflect.DeepEqual(sealed, expected) || expected.SchemaVersion != SchemaVersion {
		return erasureRestoreUnavailable()
	}
	if err = g.narrowExpiry(sourceExpiry); err != nil {
		return err
	}
	work, end := context.WithDeadline(ctx, g.expires)
	publicationCancel = end
	ctx = work
	graph, err := soloRestoreExport(ctx, g.tx, original, admit)
	if err != nil {
		return err
	}
	// The wider cutoffs are read from the authenticated artifact image, the
	// source the staged copy is made from.
	source, err := soloRestoreArtifactSource(ctx, g.tx, sealed.ArtifactID)
	if err != nil {
		return err
	}
	facts, err := soloRestoreArtifactFacts(ctx, artifact, witness)
	if err != nil {
		return err
	}
	request, err := newSoloPayload(s.identity, principal, selector.CurrentProject, epoch, time.Now().UTC().UnixMicro(), map[string]any{"version": "solo-request/v1", "operation": "restore.apply", "selector": selector, "arguments": args, "command_id": command})
	if err != nil {
		return err
	}
	destination := filepath.Join(cfg.Root, command+".db")
	var receipt domain.SoloRestoreApplyReceipt
	if _, e := os.Lstat(destination); e == nil {
		// A restore killed after it published its copy may have left its
		// stage; the exclusive owner lease proves nobody else restores this
		// Core, so the replay removes it.
		erasureRestoreSweepDead(cfg.Root, s.identity)
		receipt, err = soloRestoreApplyReplay(ctx, destination, owner, command, args.PreviewID, request.Digest, expected, expiry, graph)
		if err != nil {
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
		if head.Sequence < expected.ReceiptCutoff {
			return erasureRestoreUnavailable()
		}
		restore := erasureRestoreRequest{Snapshot: artifact.path, Destination: destination, CoreID: s.identity, SnapshotSHA256: expected.SHA256, SnapshotCutoff: expected.ReceiptCutoff, Journal: cfg.Journal, Head: head, Unknown: true}
		sizing = true
		_, err = restoreErasureStaged(ctx, principal, restore, current, admit, "", s, func(stageContext context.Context, stage *Store, tx *sql.Tx, audit string, actualHead erasureJournalHead) error {
			if err := current(stageContext, principal); err != nil {
				return err
			}
			if err := artifact.fence(stageContext); err != nil {
				return err
			}
			if err := g.check(); err != nil {
				return err
			}
			// The restored copy is validated before its receipt is sealed: an
			// inconsistent index fails the restore and publishes nothing.
			validation, err := soloRestoreStagedValidation(stageContext, tx)
			if err != nil {
				return err
			}
			receipt = domain.SoloRestoreApplyReceipt{Version: "solo-restore-apply/v1", CommandID: command, PreviewID: args.PreviewID, ArtifactID: expected.ArtifactID, CoreID: s.identity, AuditID: audit, Disposition: "unknown", ReceiptCutoff: actualHead.Sequence, Uncertainty: soloRestorePreviewUncertainty(), ArtifactSource: source, Snapshot: &facts, Validation: &validation}
			if err := soloRestoreImportGraph(stageContext, tx, graph); err != nil {
				return err
			}
			return soloRestoreApplySeal(stageContext, tx, owner, request, receipt, expected, expiry, actualHead, admit)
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

// soloBudgetExhausted names an exhausted request budget as the adaptive size
// limit `message`. Every layer arms its budget with the cause
// domain.ErrSoloRequestBudget, so request
// (the Store's budget context, child of parent) reports that cause when its
// own budget or the API layer's budget for the same request expired. A lease
// armed for the same budget may fire a moment before request does; within
// 50 ms of budgetEnd that counts too. A caller's cancellation or own deadline,
// a deadline that fired well before budgetEnd (a short-lived grant's lease),
// and typed errors stay as they are.
func soloBudgetExhausted(parent, request context.Context, budgetEnd time.Time, err error, message string) error {
	if err == nil || !errors.Is(err, context.DeadlineExceeded) || request == nil {
		return err
	}
	var typed *domain.Error
	if errors.As(err, &typed) {
		return err
	}
	switch {
	case errors.Is(context.Cause(request), domain.ErrSoloRequestBudget):
	case parent.Err() != nil:
		return err
	case budgetEnd.IsZero() || time.Now().Before(budgetEnd.Add(-50*time.Millisecond)):
		return err
	}
	return errors.Join(domain.Fail("not_available", message), err)
}

// soloRestoreStagedValidation checks the staged restored copy, inside its own
// reconciliation transaction, for FTS content and vector consistency and
// compares its generations with the package's pinned model. A different model
// is reported; an inconsistency refuses the restore.
func soloRestoreStagedValidation(ctx context.Context, tx *sql.Tx) (domain.SoloRestoreValidation, error) {
	generations, err := soloSnapshotGenerations(ctx, tx)
	if err != nil {
		return domain.SoloRestoreValidation{}, err
	}
	validation, reasons, err := soloRestoreIndexValidation(ctx, tx, tx, generations, bundled.Installed().Identity)
	if err != nil {
		return validation, err
	}
	if len(reasons) > 0 {
		return validation, domain.Fail("integrity_failure", "the restored copy failed index validation: "+strings.Join(reasons, ","))
	}
	return validation, nil
}
