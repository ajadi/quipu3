package store

import (
	"context"
	"database/sql"
	"errors"

	"github.com/ajadi/quipu3/internal/domain"
)

// soloIntegrityReportErasedSource decides whether one historical evidence or
// assertion identity in an authenticated integrity artifact is metadata of a
// source-root erasure that had already finished local cleanup when the artifact
// was minted, under the same sealed receipt that live still holds.
//
// It is only a metadata-report exception for the caller's erasure identity
// check. It grants no source read, restore or repair capability, and it never
// replaces the caller's exact metadata match or owner GET/HISTORY, epoch and
// expiry checks, which run independently. No envelope, claimed actor,
// interpretation or other removed body is selected; marker bodies are compared
// natively by erasureBasisPayloadRedaction.
//
// false,nil means the artifact holds no marker for this identity (an original
// copy), so the caller's strict live erasure check still decides. Any partial,
// forged or mismatched erasure state is an error, never a fallback.
func soloIntegrityReportErasedSource(ctx context.Context, live, artifact *sql.Tx, kind, id string, version int64) (bool, error) {
	if live == nil || artifact == nil || domain.ValidateSoloID(id) != nil {
		return false, erasureNotFound()
	}
	var keys []erasureObjectKey
	switch kind {
	case "evidence":
		if version != 1 {
			return false, erasureNotFound()
		}
		keys = []erasureObjectKey{{"source", id, 1}, {"evidence", id, 1}}
	case "assertion":
		if version < 1 || version > 1024 {
			return false, erasureNotFound()
		}
		keys = []erasureObjectKey{{"assertion", id, version}}
	default:
		return false, erasureNotFound()
	}
	if err := soloIntegrityContextError(ctx); err != nil {
		return false, err
	}
	present := 0
	for _, k := range keys {
		var n int
		if err := artifact.QueryRowContext(ctx, `SELECT count(*) FROM erasure_payload_redactions WHERE object_kind=? AND object_id=? AND object_revision=?`, k.Kind, k.ID, k.Revision).Scan(&n); err != nil {
			return false, err
		}
		if n > 1 {
			return false, erasureNotFound()
		}
		present += n
	}
	if present == 0 {
		return false, soloIntegrityReportErasedOriginal(ctx, artifact, keys)
	}
	if present != len(keys) {
		return false, erasureNotFound()
	}
	// Every required marker: exactly one bounded row per database, the same
	// receipt across all objects and both databases, and the same tuple.
	receipt := ""
	for _, k := range keys {
		a, err := soloIntegrityReportErasedMarker(ctx, artifact, k)
		if err != nil {
			return false, err
		}
		l, err := soloIntegrityReportErasedMarker(ctx, live, k)
		if err != nil {
			return false, err
		}
		if a != l || (receipt != "" && a.receipt != receipt) {
			return false, erasureNotFound()
		}
		receipt = a.receipt
		for _, tx := range []*sql.Tx{artifact, live} {
			sealed, _, err := erasureBasisPayloadRedaction(ctx, erasureBasisSQLTx{tx: tx}, k.Kind, k.ID, k.Revision)
			if errors.Is(err, errErasureBasisSource) {
				return false, erasureNotFound()
			}
			if err != nil {
				return false, err
			}
			if !sealed {
				return false, erasureNotFound()
			}
		}
		ab, err := soloIntegrityReportErasedBinding(ctx, artifact, receipt, k)
		if err != nil {
			return false, err
		}
		lb, err := soloIntegrityReportErasedBinding(ctx, live, receipt, k)
		if err != nil {
			return false, err
		}
		if ab != lb {
			return false, erasureNotFound()
		}
	}
	ar, err := soloIntegrityReportErasedReceipt(ctx, artifact, receipt)
	if err != nil {
		return false, err
	}
	lr, err := soloIntegrityReportErasedReceipt(ctx, live, receipt)
	if err != nil {
		return false, err
	}
	if ar != lr {
		return false, erasureNotFound()
	}
	aroot, err := soloIntegrityReportErasedRoot(ctx, artifact, receipt, kind, id, version)
	if err != nil {
		return false, err
	}
	lroot, err := soloIntegrityReportErasedRoot(ctx, live, receipt, kind, id, version)
	if err != nil {
		return false, err
	}
	if aroot != lroot {
		return false, erasureNotFound()
	}
	// No later erasure or restore may touch this identity or its root.
	if err = soloIntegrityReportErasedObjects(ctx, live, artifact, receipt, id); err != nil {
		return false, err
	}
	if err = erasureRestoreAvailable(ctx, live); err != nil {
		return false, err
	}
	for _, tx := range []*sql.Tx{artifact, live} {
		var restored bool
		if err = tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM erasure_restore_roots WHERE target_id IN (?,?))`, id, aroot.source).Scan(&restored); err != nil {
			return false, err
		}
		if restored {
			return false, erasureNotFound()
		}
	}
	// Local cleanup had finished when the artifact was minted and still has in
	// live. The external journal remains unproven (retention_erasure_receipts).
	for _, tx := range []*sql.Tx{artifact, live} {
		if err = soloIntegrityErasedReceiptReady(ctx, tx, receipt); err != nil {
			return false, err
		}
	}
	return true, soloIntegrityContextError(ctx)
}

// An artifact without a marker is an original copy only when it also holds no
// ledger state for this identity; partial or forged markers are refused.
func soloIntegrityReportErasedOriginal(ctx context.Context, artifact *sql.Tx, keys []erasureObjectKey) error {
	for _, k := range keys {
		sealed, _, err := erasureBasisPayloadRedaction(ctx, erasureBasisSQLTx{tx: artifact}, k.Kind, k.ID, k.Revision)
		if errors.Is(err, errErasureBasisSource) || (err == nil && sealed) {
			return erasureNotFound()
		}
		if err != nil {
			return err
		}
	}
	var held bool
	if err := artifact.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM erasure_objects WHERE object_kind IN ('source','evidence','assertion') AND object_id=?1)
 OR EXISTS(SELECT 1 FROM erasure_source_roots WHERE source_receipt_id=?1 OR assertion_id=?1)`, keys[0].ID).Scan(&held); err != nil {
		return err
	}
	if held {
		return erasureNotFound()
	}
	return soloIntegrityContextError(ctx)
}

type soloIntegrityReportMarker struct {
	receipt         string
	bytes, redacted int64
}

func soloIntegrityReportErasedMarker(ctx context.Context, tx *sql.Tx, k erasureObjectKey) (m soloIntegrityReportMarker, err error) {
	var count int
	var bounded bool
	if err = tx.QueryRowContext(ctx, `SELECT count(*),coalesce(min(typeof(receipt_id)='text' AND length(CAST(receipt_id AS BLOB))=36
 AND typeof(payload_bytes)='integer' AND payload_bytes BETWEEN 0 AND 65536 AND typeof(redacted_at)='integer' AND redacted_at>0
 AND typeof(marker)='text' AND length(CAST(marker AS BLOB)) BETWEEN 1 AND 128),0)
 FROM erasure_payload_redactions WHERE object_kind=? AND object_id=? AND object_revision=?`, k.Kind, k.ID, k.Revision).Scan(&count, &bounded); err != nil {
		return m, err
	}
	if count != 1 || !bounded {
		return m, erasureNotFound()
	}
	// Native checks below require the unique canonical marker for this receipt
	// on both sides. Equal receipt IDs therefore bind equal marker bytes without
	// loading a potentially corrupted marker into Go.
	if err = tx.QueryRowContext(ctx, `SELECT receipt_id,payload_bytes,redacted_at FROM erasure_payload_redactions WHERE object_kind=? AND object_id=? AND object_revision=?`, k.Kind, k.ID, k.Revision).Scan(&m.receipt, &m.bytes, &m.redacted); err != nil {
		return m, err
	}
	if domain.ValidateSoloID(m.receipt) != nil {
		return m, erasureNotFound()
	}
	return m, nil
}

func soloIntegrityReportErasedBinding(ctx context.Context, tx *sql.Tx, receipt string, k erasureObjectKey) (string, error) {
	var count int
	var bounded bool
	if err := tx.QueryRowContext(ctx, `SELECT count(*),coalesce(min(typeof(binding_hash)='text' AND length(binding_hash)=64 AND binding_hash NOT GLOB '*[^0-9a-f]*'),0)
 FROM erasure_objects WHERE receipt_id=? AND object_kind=? AND object_id=? AND object_revision=?`, receipt, k.Kind, k.ID, k.Revision).Scan(&count, &bounded); err != nil {
		return "", err
	}
	if count != 1 || !bounded {
		return "", erasureNotFound()
	}
	var hash string
	err := tx.QueryRowContext(ctx, `SELECT binding_hash FROM erasure_objects WHERE receipt_id=? AND object_kind=? AND object_id=? AND object_revision=?`, receipt, k.Kind, k.ID, k.Revision).Scan(&hash)
	return hash, err
}

// Every immutable erasure_receipts column; a fixed comparable struct.
type soloIntegrityReportReceipt struct {
	sequence, policyVersion, targets, objects, edges, epoch, recorded, version int64
	receipt, core, policy, principal, command, commandHash, closure            string
}

func soloIntegrityReportErasedReceipt(ctx context.Context, tx *sql.Tx, receipt string) (r soloIntegrityReportReceipt, err error) {
	var count int
	var bounded bool
	if err = tx.QueryRowContext(ctx, `SELECT count(*),coalesce(min(typeof(sequence)='integer' AND sequence>0 AND typeof(version)='integer' AND version=1
 AND typeof(core_id)='text' AND length(CAST(core_id AS BLOB)) BETWEEN 1 AND 64
 AND typeof(policy_id)='text' AND length(CAST(policy_id AS BLOB)) BETWEEN 1 AND 64 AND typeof(policy_version)='integer' AND policy_version>0
 AND typeof(principal)='text' AND length(CAST(principal AS BLOB)) BETWEEN 1 AND 256
 AND typeof(command_id)='text' AND length(CAST(command_id AS BLOB))=36
 AND typeof(command_fingerprint)='text' AND length(command_fingerprint)=64 AND command_fingerprint NOT GLOB '*[^0-9a-f]*'
 AND typeof(closure_fingerprint)='text' AND length(closure_fingerprint)=64 AND closure_fingerprint NOT GLOB '*[^0-9a-f]*'
 AND typeof(target_count)='integer' AND target_count BETWEEN 1 AND ? AND typeof(object_count)='integer' AND object_count BETWEEN 1 AND ?
 AND typeof(edge_count)='integer' AND edge_count BETWEEN 0 AND ? AND typeof(policy_epoch)='integer' AND policy_epoch>0
 AND typeof(recorded_at)='integer' AND recorded_at>0),0) FROM erasure_receipts WHERE receipt_id=?`,
		domain.ErasureMaxTargets, domain.ErasureMaxObjects, domain.ErasureMaxEdges, receipt).Scan(&count, &bounded); err != nil {
		return r, err
	}
	if count != 1 || !bounded {
		return r, erasureNotFound()
	}
	if err = tx.QueryRowContext(ctx, `SELECT sequence,version,receipt_id,core_id,policy_id,policy_version,principal,command_id,command_fingerprint,
 target_count,object_count,edge_count,closure_fingerprint,policy_epoch,recorded_at FROM erasure_receipts WHERE receipt_id=?`, receipt).Scan(
		&r.sequence, &r.version, &r.receipt, &r.core, &r.policy, &r.policyVersion, &r.principal, &r.command, &r.commandHash,
		&r.targets, &r.objects, &r.edges, &r.closure, &r.epoch, &r.recorded); err != nil {
		return r, err
	}
	if r.receipt != receipt || domain.ValidateID(r.core) != nil || domain.ValidateID(r.command) != nil {
		return r, erasureNotFound()
	}
	return r, nil
}

type soloIntegrityReportRoot struct {
	source, assertion string
	expected          int64
}

// The one native source root of this receipt whose chain holds the identity:
// evidence E is some version's evidence; assertion A at version v is the
// root's own assertion with v no later than the sealed expected version.
func soloIntegrityReportErasedRoot(ctx context.Context, tx *sql.Tx, receipt, kind, id string, version int64) (r soloIntegrityReportRoot, err error) {
	where := `r.receipt_id=?1 AND EXISTS(SELECT 1 FROM assertion_versions v WHERE v.assertion_id=r.assertion_id AND v.evidence_id=?2 AND v.version BETWEEN 1 AND r.expected_version) AND ?3=1`
	if kind == "assertion" {
		where = `r.receipt_id=?1 AND r.assertion_id=?2 AND ?3 BETWEEN 1 AND r.expected_version`
	}
	var count int
	var bounded bool
	if err = tx.QueryRowContext(ctx, `SELECT count(*),coalesce(min(typeof(r.source_receipt_id)='text' AND length(CAST(r.source_receipt_id AS BLOB))=36
 AND typeof(r.assertion_id)='text' AND length(CAST(r.assertion_id AS BLOB))=36 AND typeof(r.expected_version)='integer' AND r.expected_version BETWEEN 1 AND 1024
 AND r.source_receipt_id=r.assertion_id
 AND EXISTS(SELECT 1 FROM assertion_versions f WHERE f.assertion_id=r.assertion_id AND f.version=1 AND f.evidence_id=r.source_receipt_id)),0)
 FROM erasure_source_roots r WHERE `+where, receipt, id, version).Scan(&count, &bounded); err != nil {
		return r, err
	}
	if count != 1 || !bounded {
		return r, erasureNotFound()
	}
	if err = tx.QueryRowContext(ctx, `SELECT r.source_receipt_id,r.assertion_id,r.expected_version FROM erasure_source_roots r WHERE `+where, receipt, id, version).Scan(&r.source, &r.assertion, &r.expected); err != nil {
		return r, err
	}
	if domain.ValidateSoloID(r.source) != nil {
		return r, erasureNotFound()
	}
	return r, nil
}

// Every live ledger object for this identity, of any kind, must belong to the
// receipt and have the identical tuple in the artifact, and the artifact may
// hold no other. Streamed in pages of 64 under the receipt object ceiling.
func soloIntegrityReportErasedObjects(ctx context.Context, live, artifact *sql.Tx, receipt, id string) error {
	counts := [2]int64{}
	for i, tx := range []*sql.Tx{live, artifact} {
		var bad bool
		if err := tx.QueryRowContext(ctx, `SELECT count(*),coalesce(max(typeof(receipt_id)!='text' OR length(CAST(receipt_id AS BLOB))!=36 OR typeof(object_kind)!='text' OR length(CAST(object_kind AS BLOB)) NOT BETWEEN 1 AND 48
 OR typeof(object_revision)!='integer' OR typeof(binding_hash)!='text' OR length(binding_hash)!=64),0) FROM erasure_objects WHERE object_id=?`, id).Scan(&counts[i], &bad); err != nil {
			return err
		}
		if bad || counts[i] < 1 || counts[i] > domain.ErasureMaxObjects {
			return erasureNotFound()
		}
	}
	if counts[0] != counts[1] {
		return erasureNotFound()
	}
	var last erasureObjectKey
	seen := int64(0)
	for {
		if err := soloIntegrityContextError(ctx); err != nil {
			return err
		}
		rows, err := live.QueryContext(ctx, `SELECT receipt_id,object_kind,object_revision,binding_hash FROM erasure_objects WHERE object_id=?
 AND (receipt_id,object_kind,object_revision)>(?,?,?) ORDER BY receipt_id,object_kind,object_revision LIMIT 64`, id, last.ID, last.Kind, last.Revision)
		if err != nil {
			return err
		}
		type row struct {
			receipt, kind, hash string
			revision            int64
		}
		var page []row
		for rows.Next() {
			var r row
			if err = rows.Scan(&r.receipt, &r.kind, &r.revision, &r.hash); err != nil {
				break
			}
			page = append(page, r)
		}
		if err = errors.Join(err, rows.Err(), rows.Close()); err != nil {
			return err
		}
		if len(page) == 0 {
			break
		}
		for _, r := range page {
			if r.receipt != receipt {
				return erasureNotFound()
			}
			var match bool
			if err = artifact.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM erasure_objects WHERE receipt_id=? AND object_kind=? AND object_id=? AND object_revision=? AND binding_hash=?)`, r.receipt, r.kind, id, r.revision, r.hash).Scan(&match); err != nil {
				return err
			}
			if !match {
				return erasureNotFound()
			}
			seen++
			// The keyset reuses erasureObjectKey: ID carries the receipt here.
			last = erasureObjectKey{Kind: r.kind, ID: r.receipt, Revision: r.revision}
		}
	}
	if seen != counts[0] {
		return erasureNotFound()
	}
	return soloIntegrityContextError(ctx)
}
