package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"reflect"

	"github.com/ajadi/quipu3/internal/domain"
	"github.com/ajadi/quipu3/internal/scopepolicy"
)

// Admission authority is historical: a later grant revision or revocation does
// not invalidate work admitted while that original grant was valid.
func soloIntegrityPendingAdmission(ctx context.Context, conn *sql.Conn, id string) (bool, error) {
	ok, err := soloIntegrityPendingParent(ctx, conn, "solo_session_admissions", "admission_id", id)
	if err != nil || !ok {
		return false, err
	}
	var session, kind, origin, payload, project, digest string
	var ordinal, epoch, at int64
	var grant sql.NullString
	var revision sql.NullInt64
	err = conn.QueryRowContext(ctx, `SELECT session_id,ordinal,origin_kind,origin_id,origin_payload_id,grant_id,grant_revision,policy_epoch,source_scope,admitted_at,consumers_digest FROM solo_session_admissions WHERE admission_id=?`, id).Scan(&session, &ordinal, &kind, &origin, &payload, &grant, &revision, &epoch, &project, &at, &digest)
	if err != nil {
		return false, err
	}
	if domain.ValidateSoloID(id) != nil || domain.ValidateSoloID(origin) != nil || ordinal < 1 || epoch < 1 || at < 1 || !soloIntegrityPendingHash(digest) {
		return false, nil
	}
	ok, err = soloIntegrityPendingParent(ctx, conn, "solo_sessions", "session_id", session)
	if err != nil || !ok {
		return false, err
	}
	var core, principal, bindingKind, binding string
	err = conn.QueryRowContext(ctx, `SELECT core_id,principal,binding_kind,binding_id FROM solo_sessions WHERE session_id=? AND project_scope=? AND created_at<=?`, session, project, at).Scan(&core, &principal, &bindingKind, &binding)
	if err != nil {
		return false, err
	}
	ok, err = soloIntegrityPendingHistoricalBinding(ctx, conn, bindingKind, binding, principal, project, grant, revision, epoch, at)
	if err != nil || !ok {
		return false, err
	}
	p, sources, ok, err := soloIntegrityPendingPayload(ctx, conn, payload)
	if err != nil || !ok || p.Core != core || p.Principal != principal || p.Project != project || p.Epoch != epoch || p.At != at {
		return false, err
	}
	var roots []soloConsumerRoot
	switch kind {
	case "intake":
		if bindingKind == "client" {
			valid, e := soloIntegrityPendingExists(ctx, conn, `SELECT 1 FROM client_attribution WHERE receipt_id=? AND grant_id=? AND grant_revision=? AND client_id=? AND owner_principal=? AND project_scope=? AND admitted_at=?`, origin, grant, revision, binding, principal, project, at)
			if e != nil || !valid {
				return false, e
			}
		}
		// Only scalar metadata is needed after lawful envelope erasure. Bound it
		// before copying; an intact origin additionally binds its canonical body.
		var bounded bool
		err = conn.QueryRowContext(ctx, `SELECT length(CAST(source_namespace AS BLOB))<=128 AND length(CAST(fingerprint AS BLOB))=64 AND coalesce(length(CAST(envelope AS BLOB)),0)<=65536 FROM intake_events WHERE receipt_id=?`, origin).Scan(&bounded)
		if err != nil || !bounded || len(sources) != 0 {
			return false, err
		}
		var source, fingerprint string
		var observed int64
		var envelope sql.NullString
		err = conn.QueryRowContext(ctx, `SELECT source_namespace,fingerprint,observed_at,envelope FROM intake_events WHERE receipt_id=?`, origin).Scan(&source, &fingerprint, &observed, &envelope)
		if err != nil || observed != at || !soloIntegrityPendingHash(fingerprint) {
			return false, err
		}
		roots, digestExpected, e := soloIntakeRoots(origin, fingerprint)
		if e != nil {
			return false, e
		}
		if digestExpected != digest {
			return false, nil
		}
		if p.State == "present" {
			var v soloIntakeOrigin
			if !soloIntegrityPendingValue(p, &v) || v.Kind != "intake" || v.ReceiptID != origin || v.Source != source || v.Fingerprint != fingerprint || (envelope.Valid && !reflect.DeepEqual(v.Envelope, json.RawMessage(envelope.String))) {
				return false, nil
			}
		}
		return soloIntegrityPendingAdmissionRoots(ctx, conn, id, roots, digest)
	case "direct":
		if p.State == "present" {
			var v struct {
				Kind   string          `json:"kind"`
				Origin string          `json:"origin_id"`
				Act    json.RawMessage `json:"act"`
			}
			if !soloIntegrityPendingValue(p, &v) || v.Kind != "direct" || v.Origin != origin || len(v.Act) == 0 || string(v.Act) == "null" {
				return false, nil
			}
		}
		raw, _ := json.Marshal([]string{"solo-direct-work/v1", origin, p.Digest, "direct"})
		roots = []soloConsumerRoot{{Consumer: "direct", Digest: soloDigest(raw)}}
		raw, _ = json.Marshal(roots)
		if soloDigest(raw) != digest {
			return false, nil
		}
		return soloIntegrityPendingAdmissionRoots(ctx, conn, id, roots, digest)
	default:
		return false, nil
	}
}

func soloIntegrityPendingHistoricalBinding(ctx context.Context, conn *sql.Conn, kind, binding, principal, project string, grant sql.NullString, revision sql.NullInt64, epoch, at int64) (bool, error) {
	if !scopepolicy.Text(principal) || len(principal) > 512 || !scopepolicy.Text(binding) || len(binding) > 128 || !scopepolicy.ScopeID(project) || epoch < 1 || at < 1 {
		return false, nil
	}
	if kind == "local" {
		return !grant.Valid && !revision.Valid, nil
	}
	if kind != "client" || !grant.Valid || domain.ValidateSoloID(grant.String) != nil || !revision.Valid || revision.Int64 < 1 {
		return false, nil
	}
	return soloIntegrityPendingExists(ctx, conn, `SELECT 1 FROM client_grants WHERE grant_id=? AND owner_principal=? AND client_id=? AND project_scope=? AND revision>=? AND policy_epoch>=? AND issued_at<=? AND valid_until>? AND (revoked_at IS NULL OR revoked_at>=?)`, grant.String, principal, binding, project, revision.Int64, epoch, at, at, at)
}

func soloIntegrityPendingAdmissionRoots(ctx context.Context, conn *sql.Conn, id string, roots []soloConsumerRoot, digest string) (bool, error) {
	ok, err := soloIntegrityPendingParent(ctx, conn, "solo_session_admission_seals", "admission_id", id)
	if err != nil || !ok {
		return false, err
	}
	ok, err = soloIntegrityPendingExists(ctx, conn, `SELECT 1 FROM solo_session_admission_seals WHERE admission_id=? AND root_consumer_count=? AND consumers_digest=? AND root_consumer_count=(SELECT count(*) FROM solo_session_consumers WHERE admission_id=? AND parent_consumer IS NULL)`, id, len(roots), digest, id)
	if err != nil || !ok {
		return false, err
	}
	for _, root := range roots {
		var row int64
		err = conn.QueryRowContext(ctx, `SELECT rowid FROM solo_session_consumers WHERE admission_id=? AND consumer=? AND parent_consumer IS NULL AND work_digest=?`, id, root.Consumer, root.Digest).Scan(&row)
		if err != nil {
			return false, err
		}
		ok, err = soloIntegrityPendingRowBounds(ctx, conn, "solo_session_consumers", row)
		if err != nil || !ok {
			return false, err
		}
	}
	return true, nil
}

// Floyd traversal retains two bounded names rather than allocating a lifetime
// ancestor set. Missing parents and cycles fail even when the root set is valid.
func soloIntegrityPendingConsumer(ctx context.Context, conn *sql.Conn, table string, row int64) (bool, error) {
	if table != "solo_session_consumers" && table != "solo_session_consumer_receipts" {
		return false, nil
	}
	bounded, boundsErr := soloIntegrityPendingRowBounds(ctx, conn, table, row)
	if boundsErr != nil || !bounded {
		return false, boundsErr
	}
	var admission, name string
	err := conn.QueryRowContext(ctx, `SELECT admission_id,consumer FROM `+table+` WHERE rowid=?`, row).Scan(&admission, &name)
	if err != nil {
		return false, err
	}
	ok, err := soloIntegrityPendingAdmission(ctx, conn, admission)
	if err != nil || !ok {
		return false, err
	}
	next := func(name string) (string, bool, error) {
		var r int64
		e := conn.QueryRowContext(ctx, `SELECT rowid FROM solo_session_consumers WHERE admission_id=? AND consumer=?`, admission, name).Scan(&r)
		if errors.Is(e, sql.ErrNoRows) {
			return "", false, nil
		}
		if e != nil {
			return "", false, e
		}
		valid, e := soloIntegrityPendingRowBounds(ctx, conn, "solo_session_consumers", r)
		if e != nil || !valid {
			return "", false, e
		}
		var parent sql.NullString
		var work string
		e = conn.QueryRowContext(ctx, `SELECT parent_consumer,work_digest FROM solo_session_consumers WHERE rowid=?`, r).Scan(&parent, &work)
		if e != nil || !scopepolicy.Text(name) || len(name) > 128 || !soloIntegrityPendingHash(work) || (parent.Valid && (!scopepolicy.Text(parent.String) || len(parent.String) > 128 || parent.String == name)) {
			return "", false, e
		}
		return parent.String, true, nil
	}
	slow, fast := name, name
	for fast != "" {
		if err = ctx.Err(); err != nil {
			return false, err
		}
		slow, ok, err = next(slow)
		if err != nil || !ok {
			return false, err
		}
		fast, ok, err = next(fast)
		if err != nil || !ok {
			return false, err
		}
		if fast != "" {
			fast, ok, err = next(fast)
			if err != nil || !ok {
				return false, err
			}
		}
		if fast != "" && fast == slow {
			return false, nil
		}
	}
	// A pending consumer is legitimate. A completion must bind the enrolled
	// work and original payload owner/epoch; current authority is irrelevant.
	var receiptRow int64
	err = conn.QueryRowContext(ctx, `SELECT rowid FROM solo_session_consumer_receipts WHERE admission_id=? AND consumer=?`, admission, name).Scan(&receiptRow)
	if errors.Is(err, sql.ErrNoRows) {
		return table == "solo_session_consumers", nil
	}
	if err != nil {
		return false, err
	}
	ok, err = soloIntegrityPendingRowBounds(ctx, conn, "solo_session_consumer_receipts", receiptRow)
	if err != nil || !ok {
		return false, err
	}
	var payload, work string
	var completed int64
	err = conn.QueryRowContext(ctx, `SELECT result_payload_id,work_digest,completed_at FROM solo_session_consumer_receipts WHERE rowid=?`, receiptRow).Scan(&payload, &work, &completed)
	if err != nil {
		return false, err
	}
	p, _, ok, err := soloIntegrityPendingPayload(ctx, conn, payload)
	if err != nil || !ok {
		return false, err
	}
	return soloIntegrityPendingExists(ctx, conn, `SELECT 1 FROM solo_session_consumers c JOIN solo_session_admissions a USING(admission_id) JOIN solo_sessions s USING(session_id) WHERE c.admission_id=? AND c.consumer=? AND c.work_digest=? AND a.admitted_at<=? AND s.core_id=? AND s.principal=? AND s.project_scope=? AND a.policy_epoch=?`, admission, name, work, completed, p.Core, p.Principal, p.Project, p.Epoch)
}
