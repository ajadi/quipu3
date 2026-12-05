package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"slices"

	"github.com/ajadi/quipu3/internal/domain"
)

// This is a typed family proof, not a receipt-manifest or whole-job verdict.
// The caller inventories physical rows (including nonpositive/orphan rows),
// streams the receipt manifest and persists its own snapshot-bound keyset.
// Each call uses a fixed number of indexed lookups; it never loads a chain.
type soloIntegrityErasureSourceProof struct {
	Valid   bool
	NeedsGC bool
}

// Unsupported namespaces fail closed. Missing GC of a valid sealed object is
// incomplete work, whereas a present seal with a wrong native copy is invalid.
func soloIntegrityRetentionErasureSourceRow(ctx context.Context, conn *sql.Conn, table string, row int64) (soloIntegrityErasureSourceProof, error) {
	if row <= 0 || table != "erasure_objects" && table != "erasure_payload_redactions" {
		return soloIntegrityErasureSourceProof{}, nil
	}
	var bounded bool
	query := `SELECT length(CAST(receipt_id AS BLOB))=36 AND length(CAST(object_kind AS BLOB))<=16 AND length(CAST(object_id AS BLOB))=36 AND object_revision>0`
	if table == "erasure_objects" {
		query += ` AND length(CAST(binding_hash AS BLOB))=64`
	} else {
		query += ` AND payload_bytes BETWEEN 0 AND 65536 AND redacted_at>0 AND length(CAST(marker AS BLOB))<=128`
	}
	err := conn.QueryRowContext(ctx, query+` FROM `+table+` WHERE rowid=?`, row).Scan(&bounded)
	if errors.Is(err, sql.ErrNoRows) {
		return soloIntegrityErasureSourceProof{}, nil
	}
	if err != nil || !bounded {
		return soloIntegrityErasureSourceProof{}, err
	}
	var receipt string
	var key erasureObjectKey
	if err = conn.QueryRowContext(ctx, `SELECT receipt_id,object_kind,object_id,object_revision FROM `+table+` WHERE rowid=?`, row).Scan(&receipt, &key.Kind, &key.ID, &key.Revision); err != nil {
		return soloIntegrityErasureSourceProof{}, err
	}
	valid, err := soloErasureSourceObject(ctx, conn, receipt, key)
	if err != nil || !valid {
		return soloIntegrityErasureSourceProof{}, err
	}
	return soloErasureSourceCopy(ctx, conn, key)
}

func soloErasureSourceExists(ctx context.Context, conn *sql.Conn, query string, args ...any) (bool, error) {
	var ok bool
	err := conn.QueryRowContext(ctx, `SELECT EXISTS(`+query+`)`, args...).Scan(&ok)
	return ok, err
}

func soloErasureSourceHash(key erasureObjectKey, binding any) string {
	raw, _ := json.Marshal(struct {
		Object  erasureObjectKey `json:"object"`
		Binding any              `json:"binding"`
	}{key, binding})
	return knowledgeHash(raw)
}

// Metadata shared by source/evidence and their assertion revision. All strings
// are scalar-bounded before Go hydration, including metadata of joined parents.
type soloErasureSourceMetadata struct {
	evidence, fingerprint, namespace, memberships string
	scopes                                        []string
	parent                                        sql.NullInt64
}

func soloErasureSourceMetadataRead(ctx context.Context, conn *sql.Conn, key erasureObjectKey) (soloErasureSourceMetadata, bool, error) {
	var m soloErasureSourceMetadata
	if domain.ValidateID(key.ID) != nil || key.Revision < 1 || key.Revision > 1024 || !slices.Contains([]string{"source", "evidence", "assertion"}, key.Kind) || key.Kind != "assertion" && key.Revision != 1 {
		return m, false, nil
	}
	if key.Kind != "assertion" {
		var bounded bool
		err := conn.QueryRowContext(ctx, `SELECT length(CAST(i.fingerprint AS BLOB))=64 AND length(CAST(i.source_namespace AS BLOB))<=256 AND length(CAST(i.scopes AS BLOB))<=16384 AND length(CAST(e.memberships AS BLOB))<=16384 AND length(CAST(e.trusted_source AS BLOB))<=256 AND e.evidence_version=1 AND i.rowid>0 AND e.rowid>0 FROM intake_events i JOIN evidence_records e ON e.evidence_id=i.receipt_id WHERE i.receipt_id=?`, key.ID).Scan(&bounded)
		if errors.Is(err, sql.ErrNoRows) {
			return m, false, nil
		}
		if err != nil || !bounded {
			return m, false, err
		}
		var intakeScopes, trusted string
		err = conn.QueryRowContext(ctx, `SELECT i.fingerprint,i.source_namespace,i.scopes,e.memberships,e.trusted_source FROM intake_events i JOIN evidence_records e ON e.evidence_id=i.receipt_id WHERE i.receipt_id=?`, key.ID).Scan(&m.fingerprint, &m.namespace, &intakeScopes, &m.memberships, &trusted)
		if err != nil {
			return m, false, err
		}
		m.evidence = key.ID
		var e error
		m.scopes, e = knowledgeScopes(m.memberships)
		intake, ie := knowledgeScopes(intakeScopes)
		return m, e == nil && ie == nil && validSHA256(m.fingerprint) && ValidIntakeNamespace(m.namespace) && trusted == m.namespace && slices.Equal(m.scopes, intake), nil
	}
	var bounded bool
	err := conn.QueryRowContext(ctx, `SELECT length(CAST(v.evidence_id AS BLOB))=36 AND length(CAST(v.supporting_roots AS BLOB))<=16384 AND length(CAST(v.opposing_roots AS BLOB))<=16384 AND length(CAST(a.source_namespace AS BLOB))<=256 AND length(CAST(f.memberships AS BLOB))<=16384 AND first.rowid>0 AND first.evidence_id=a.assertion_id AND first.parent_version IS NULL AND v.rowid>0 AND a.rowid>0 AND f.rowid>0 FROM assertion_versions v JOIN assertions a ON a.assertion_id=v.assertion_id JOIN assertion_versions first ON first.assertion_id=a.assertion_id AND first.version=1 JOIN evidence_records f ON f.evidence_id=first.evidence_id WHERE v.assertion_id=? AND v.version=?`, key.ID, key.Revision).Scan(&bounded)
	if errors.Is(err, sql.ErrNoRows) {
		return m, false, nil
	}
	if err != nil || !bounded {
		return m, false, err
	}
	var supporting, opposing, namespace, founding string
	err = conn.QueryRowContext(ctx, `SELECT v.evidence_id,v.parent_version,v.supporting_roots,v.opposing_roots,a.source_namespace,f.memberships FROM assertion_versions v JOIN assertions a ON a.assertion_id=v.assertion_id JOIN assertion_versions first ON first.assertion_id=a.assertion_id AND first.version=1 JOIN evidence_records f ON f.evidence_id=first.evidence_id WHERE v.assertion_id=? AND v.version=?`, key.ID, key.Revision).Scan(&m.evidence, &m.parent, &supporting, &opposing, &namespace, &founding)
	if err != nil {
		return m, false, err
	}
	meta, ok, err := soloErasureSourceMetadataRead(ctx, conn, erasureObjectKey{"evidence", m.evidence, 1})
	if err != nil || !ok {
		return m, false, err
	}
	// sourceFrom may enroll a suffix only. Its founding evidence is then not a
	// physical erasure object, so independently validate that immutable identity.
	foundingMeta := meta
	if key.Revision > 1 {
		foundingMeta, ok, err = soloErasureSourceMetadataRead(ctx, conn, erasureObjectKey{"evidence", key.ID, 1})
		if err != nil || !ok {
			return m, false, err
		}
	}
	roots, _ := json.Marshal([]struct {
		EvidenceID string `json:"evidence_id"`
		Version    int    `json:"version"`
	}{{m.evidence, 1}})
	firstScopes, e := knowledgeScopes(founding)
	if e != nil || !slices.Equal(firstScopes, meta.scopes) || !slices.Equal(foundingMeta.scopes, meta.scopes) || foundingMeta.namespace != meta.namespace || namespace != meta.namespace || opposing != "[]" || supporting != string(roots) || key.Revision == 1 && (m.evidence != key.ID || m.parent.Valid) || key.Revision > 1 && (!m.parent.Valid || m.parent.Int64 != key.Revision-1) {
		return m, false, nil
	}
	if key.Revision > 1 {
		ok, err = soloErasureSourceExists(ctx, conn, `SELECT 1 FROM assertion_versions WHERE assertion_id=? AND version=? AND rowid>0`, key.ID, key.Revision-1)
		if err != nil || !ok {
			return m, false, err
		}
	}
	meta.parent = m.parent
	return meta, true, nil
}

func soloErasureSourceObject(ctx context.Context, conn *sql.Conn, receipt string, key erasureObjectKey) (bool, error) {
	if domain.ValidateID(receipt) != nil {
		return false, nil
	}
	// Receipt existence is a committed seal, not a substitute for the caller's
	// independent canonical closure fingerprint/count/authority validation.
	ok, err := soloErasureSourceExists(ctx, conn, `SELECT 1 FROM erasure_receipts WHERE receipt_id=? AND sequence>0 AND version=1 AND policy_id='explicit-erasure-v1' AND policy_version=1 AND policy_epoch>0 AND recorded_at>0`, receipt)
	if err != nil || !ok {
		return false, err
	}
	m, ok, err := soloErasureSourceMetadataRead(ctx, conn, key)
	if err != nil || !ok {
		return false, err
	}
	var binding any = struct {
		Fingerprint string   `json:"fingerprint"`
		Namespace   string   `json:"namespace"`
		Memberships []string `json:"memberships"`
	}{m.fingerprint, m.namespace, m.scopes}
	if key.Kind == "assertion" {
		binding = struct {
			Evidence erasureObjectKey `json:"evidence"`
			Parent   sql.NullInt64    `json:"parent"`
		}{erasureObjectKey{"evidence", m.evidence, 1}, m.parent}
	}
	ok, err = soloErasureSourceExists(ctx, conn, `SELECT 1 FROM erasure_objects WHERE receipt_id=? AND object_kind=? AND object_id=? AND object_revision=? AND rowid>0 AND binding_hash=?`, receipt, key.Kind, key.ID, key.Revision, soloErasureSourceHash(key, binding))
	if err != nil || !ok {
		return false, err
	}
	// The founding evidence's typed authority is mandatory for all three kinds.
	authorityKey := erasureObjectKey{"evidence", m.evidence, 1}
	raw, _ := json.Marshal(struct {
		Subject erasureObjectKey `json:"subject"`
		Scopes  []string         `json:"scopes,omitempty"`
	}{authorityKey, m.scopes})
	members, _ := json.Marshal(m.scopes)
	ok, err = soloErasureSourceExists(ctx, conn, `SELECT 1 FROM erasure_authorities WHERE receipt_id=? AND subject_kind='evidence' AND subject_id=? AND subject_revision=1 AND rowid>0 AND memberships=? AND binding_hash=?`, receipt, m.evidence, string(members), knowledgeHash(raw))
	if err != nil || !ok {
		return false, err
	}
	from, to := erasureObjectKey{"source", m.evidence, 1}, erasureObjectKey{"evidence", m.evidence, 1}
	if key.Kind == "assertion" {
		from, to = to, key
	}
	ok, err = soloErasureSourceEdge(ctx, conn, receipt, from, to)
	if err != nil || !ok {
		return false, err
	}
	if key.Kind == "assertion" && key.Revision > 1 {
		prior := erasureObjectKey{"assertion", key.ID, key.Revision - 1}
		hasPrior, e := soloErasureSourceExists(ctx, conn, `SELECT 1 FROM erasure_objects WHERE receipt_id=? AND object_kind='assertion' AND object_id=? AND object_revision=?`, receipt, key.ID, key.Revision-1)
		if e != nil {
			return false, e
		}
		if hasPrior {
			return soloErasureSourceEdge(ctx, conn, receipt, prior, key)
		}
	}
	return true, nil
}

func soloErasureSourceEdge(ctx context.Context, conn *sql.Conn, receipt string, from, to erasureObjectKey) (bool, error) {
	return soloErasureSourceExists(ctx, conn, `SELECT 1 FROM erasure_edges e JOIN erasure_objects p ON p.receipt_id=e.receipt_id AND p.object_kind=e.parent_kind AND p.object_id=e.parent_id AND p.object_revision=e.parent_revision JOIN erasure_objects c ON c.receipt_id=e.receipt_id AND c.object_kind=e.child_kind AND c.object_id=e.child_id AND c.object_revision=e.child_revision WHERE e.rowid>0 AND p.rowid>0 AND c.rowid>0 AND e.receipt_id=? AND e.parent_kind=? AND e.parent_id=? AND e.parent_revision=? AND e.child_kind=? AND e.child_id=? AND e.child_revision=?`, receipt, from.Kind, from.ID, from.Revision, to.Kind, to.ID, to.Revision)
}

func soloErasureSourceCopy(ctx context.Context, conn *sql.Conn, key erasureObjectKey) (soloIntegrityErasureSourceProof, error) {
	var receipt string
	var bounded bool
	err := conn.QueryRowContext(ctx, `SELECT length(CAST(receipt_id AS BLOB))=36 AND payload_bytes BETWEEN 0 AND 65536 AND redacted_at>0 AND length(CAST(marker AS BLOB))<=128 AND rowid>0 FROM erasure_payload_redactions WHERE object_kind=? AND object_id=? AND object_revision=?`, key.Kind, key.ID, key.Revision).Scan(&bounded)
	if errors.Is(err, sql.ErrNoRows) {
		return soloIntegrityErasureSourceProof{Valid: true, NeedsGC: true}, nil
	}
	if err != nil || !bounded {
		return soloIntegrityErasureSourceProof{}, err
	}
	if err = conn.QueryRowContext(ctx, `SELECT receipt_id FROM erasure_payload_redactions WHERE object_kind=? AND object_id=? AND object_revision=?`, key.Kind, key.ID, key.Revision).Scan(&receipt); err != nil {
		return soloIntegrityErasureSourceProof{}, err
	}
	// Overlapping receipts keep the first seal. Validate its own parent object,
	// rather than requiring the seal to belong to the currently scanned receipt.
	ok, err := soloErasureSourceObject(ctx, conn, receipt, key)
	if err != nil || !ok {
		return soloIntegrityErasureSourceProof{}, err
	}
	native := `SELECT 1 FROM erasure_payload_redactions m JOIN erasure_receipts r ON r.receipt_id=m.receipt_id `
	switch key.Kind {
	case "source":
		native += `JOIN intake_events n ON n.receipt_id=m.object_id WHERE n.rowid>0 AND n.payload_state='receipt' AND n.envelope=m.marker`
	case "evidence":
		native += `JOIN evidence_records n ON n.evidence_id=m.object_id WHERE n.rowid>0 AND n.claimed_actor=m.marker`
	case "assertion":
		native += `JOIN assertion_versions n ON n.assertion_id=m.object_id AND n.version=m.object_revision WHERE n.rowid>0 AND n.interpretation=m.marker`
	default:
		return soloIntegrityErasureSourceProof{}, nil
	}
	ok, err = soloErasureSourceExists(ctx, conn, native+` AND m.object_kind=? AND m.object_id=? AND m.object_revision=? AND m.redacted_at>=r.recorded_at AND m.marker=json_object('type','quipu.erasure-redaction/1','receipt_id',m.receipt_id)`, key.Kind, key.ID, key.Revision)
	return soloIntegrityErasureSourceProof{Valid: ok}, err
}
