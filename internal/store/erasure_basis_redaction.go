package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/ajadi/quipu3/internal/domain"
	"github.com/ajadi/quipu3/internal/scopepolicy"
)

var errErasureBasisRedaction = errors.New("invalid native erasure redaction basis")

type erasureBasisRedactionMetadata struct {
	Receipt        string `json:"receipt_id"`
	ObjectKind     string `json:"object_kind"`
	ObjectID       string `json:"object_id"`
	ObjectRevision int64  `json:"object_revision"`
	CopyKind       string `json:"copy_kind"`
	CopyID         string `json:"copy_id"`
	CopyRevision   int64  `json:"copy_revision"`
	PayloadBytes   int64  `json:"original_payload_bytes"`
	RedactedAt     int64  `json:"redacted_at"`
	Generation     int64  `json:"generation_id,omitempty"`
	VectorRow      int64  `json:"vec_rowid,omitempty"`
}

// Capture records the retained seal and current scrub equation, never the erased
// bytes or original admission authority. The global copy key retains its first
// receipt even when a later overlapping receipt encounters the same copy.
func captureErasureBasisRedactionUsing(ctx context.Context, tx erasureBasisReader, family, nativeKey string) (erasureBasisSourceFact, error) {
	var zero erasureBasisSourceFact
	if err := ctx.Err(); err != nil {
		return zero, err
	}
	if tx == nil || (family != "erasure_copy_redactions" && family != "erasure_atom_redactions") {
		return zero, errErasureBasisRedaction
	}
	p, err := decodeErasureBasisNativeKey(ctx, family, nativeKey)
	if err != nil {
		return zero, err
	}
	kind, id, rev := p[0].(string), p[1].(string), p[2].(int64)
	if domain.ValidateID(id) != nil || rev < 1 {
		return zero, errErasureBasisRedaction
	}
	where := ` WHERE copy_kind=? AND copy_id=? AND copy_revision=?`
	// Scalar bounds cover every hydrated string, including a damaged generated marker.
	err = erasureBasisBoundedRow(ctx, tx, `SELECT count(*),coalesce(max(max(length(CAST(receipt_id AS BLOB)),length(CAST(object_kind AS BLOB)),length(CAST(object_id AS BLOB)),length(CAST(copy_kind AS BLOB)),length(CAST(copy_id AS BLOB)),length(CAST(marker AS BLOB)))),0) FROM `+family+where, 256, kind, id, rev)
	if err != nil {
		return zero, err
	}
	m := erasureBasisRedactionMetadata{CopyKind: kind, CopyID: id, CopyRevision: rev}
	err = tx.QueryRowContext(ctx, `SELECT receipt_id,object_kind,object_id,object_revision,payload_bytes,redacted_at FROM `+family+where, kind, id, rev).Scan(&m.Receipt, &m.ObjectKind, &m.ObjectID, &m.ObjectRevision, &m.PayloadBytes, &m.RedactedAt)
	if err != nil {
		return zero, err
	}
	if domain.ValidateID(m.Receipt) != nil || m.ObjectRevision < 1 || m.PayloadBytes < 0 || m.PayloadBytes > 131072 || m.RedactedAt <= 0 {
		return zero, errErasureBasisRedaction
	}
	// Knowledge command objects use SHA256 of the namespaced native command
	// tuple; their exact producer equation is checked after bounded native read.
	if m.CopyKind != "knowledge_command" && domain.ValidateID(m.ObjectID) != nil {
		return zero, errErasureBasisRedaction
	}
	var bound bool
	err = tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM `+family+` m JOIN erasure_receipts r ON r.receipt_id=m.receipt_id JOIN erasure_objects o ON o.receipt_id=m.receipt_id AND o.object_kind=m.object_kind AND o.object_id=m.object_id AND o.object_revision=m.object_revision WHERE m.copy_kind=? AND m.copy_id=? AND m.copy_revision=? AND r.recorded_at>0 AND r.recorded_at<=m.redacted_at AND m.marker=json_object('type','quipu.erasure-redaction/1','receipt_id',m.receipt_id))`, kind, id, rev).Scan(&bound)
	if err != nil {
		return zero, err
	}
	if !bound {
		return zero, errErasureBasisRedaction
	}
	if err = erasureBasisBoundedRow(ctx, tx, `SELECT count(*),0 FROM erasure_receipts WHERE receipt_id=?`, 0, m.Receipt); err != nil {
		return zero, err
	}
	var receiptSequence int64
	if err = tx.QueryRowContext(ctx, `SELECT sequence FROM erasure_receipts WHERE receipt_id=?`, m.Receipt).Scan(&receiptSequence); err != nil {
		return zero, err
	}
	if receiptSequence < 1 {
		return zero, errErasureBasisRedaction
	}
	f := erasureBasisSourceFact{Family: family, NativeKey: nativeKey, Relations: []erasureBasisSourceRelation{}}
	add := func(predicate, target string, revision int64, parts ...any) error {
		r, e := erasureBasisRelation(ctx, predicate, target, revision, parts...)
		if e == nil {
			f.Relations = append(f.Relations, r)
		}
		return e
	}
	if err = add("receipt_id", "erasure_receipts", 0, receiptSequence); err != nil {
		return zero, err
	}
	if err = add("object", "erasure_objects", 0, m.Receipt, m.ObjectKind, m.ObjectID, m.ObjectRevision); err != nil {
		return zero, err
	}
	query, target, targetRev, parts, err := erasureBasisRedactionNative(ctx, tx, family, m)
	if err != nil {
		return zero, err
	}
	// All predicates below compare native payloads inside SQLite; none hydrates them.
	err = tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM `+family+` m WHERE m.copy_kind=? AND m.copy_id=? AND m.copy_revision=? AND (`+query+`))`, kind, id, rev).Scan(&bound)
	if err != nil {
		return zero, err
	}
	if !bound {
		return zero, errErasureBasisRedaction
	}
	if err = add("native_copy", target, targetRev, parts...); err != nil {
		return zero, err
	}
	if kind == "atom_embedding" || kind == "atom_vec" {
		m.Generation = rev
		if err = add("generation_id", "embedding_generations", 0, rev); err != nil {
			return zero, err
		}
		if kind == "atom_vec" {
			if err = tx.QueryRowContext(ctx, `SELECT vec_rowid FROM atom_vec_rows WHERE atom_id=? AND generation_id=?`, id, rev).Scan(&m.VectorRow); err != nil {
				return zero, err
			}
		}
	}
	f.Metadata, err = json.Marshal(m)
	if err != nil {
		return zero, err
	}
	f.MetadataHash = knowledgeHash(f.Metadata)
	return f, nil
}

func erasureBasisRedactionNative(ctx context.Context, tx erasureBasisReader, family string, m erasureBasisRedactionMetadata) (string, string, int64, []any, error) {
	bad := func() (string, string, int64, []any, error) { return "", "", 0, nil, errErasureBasisRedaction }
	if family == "erasure_copy_redactions" {
		if m.CopyRevision != m.ObjectRevision {
			return bad()
		}
		view := `EXISTS(SELECT 1 FROM erasure_structured_copies c WHERE c.receipt_id=m.receipt_id AND c.object_kind=m.object_kind AND c.object_id=m.object_id AND c.object_revision=m.object_revision AND c.copy_kind=m.copy_kind AND c.copy_id=m.copy_id AND c.copy_revision=m.copy_revision) AND `
		switch m.CopyKind {
		case "knowledge":
			return view + `EXISTS(SELECT 1 FROM knowledge_versions n WHERE n.knowledge_id=m.copy_id AND n.revision=m.copy_revision AND n.body=m.marker)`, "knowledge_versions", m.CopyRevision, []any{m.CopyID, m.CopyRevision}, nil
		case "knowledge_command":
			if e := erasureBasisBoundedRow(ctx, tx, `SELECT count(*),coalesce(max(max(length(CAST(principal AS BLOB)),length(CAST(command_id AS BLOB)))),0) FROM knowledge_commands WHERE knowledge_id=? AND revision=?`, 256, m.CopyID, m.CopyRevision); e != nil {
				return "", "", 0, nil, e
			}
			var principal, command string
			if e := tx.QueryRowContext(ctx, `SELECT principal,command_id FROM knowledge_commands WHERE knowledge_id=? AND revision=?`, m.CopyID, m.CopyRevision).Scan(&principal, &command); e != nil {
				return "", "", 0, nil, e
			}
			if m.ObjectKind != "knowledge_command" || !scopepolicy.Text(principal) || len(principal) > 256 || domain.ValidateID(command) != nil || m.ObjectID != erasureKnowledgeCommandID(principal, command) {
				return bad()
			}
			return view + `EXISTS(SELECT 1 FROM knowledge_commands n WHERE n.knowledge_id=m.copy_id AND n.revision=m.copy_revision AND n.request=m.marker)`, "knowledge_commands", m.CopyRevision, []any{principal, command}, nil
		case "representation":
			return view + `EXISTS(SELECT 1 FROM representations n WHERE n.representation_id=m.copy_id AND n.revision=m.copy_revision AND n.body=json_set(m.marker,'$.selection_summary',json_array(json(m.marker)),'$.applicable_detail',json_array(json(m.marker))))`, "representations", m.CopyRevision, []any{m.CopyID}, nil
		case "representation_derivation":
			return view + `EXISTS(SELECT 1 FROM representation_derivations n WHERE n.representation_id=m.copy_id AND n.intent=m.marker AND n.binding=json_set(m.marker,'$.sources',json_array(json(m.marker))))`, "representation_derivations", 0, []any{m.CopyID}, nil
		case "episode_header":
			return view + `EXISTS(SELECT 1 FROM episodes n WHERE n.episode_id=m.copy_id AND m.copy_revision=1 AND n.header=m.marker)`, "episodes", 0, []any{m.CopyID}, nil
		case "episode_entry":
			return view + `EXISTS(SELECT 1 FROM episode_entries n WHERE n.episode_id=m.copy_id AND n.sequence+1=m.copy_revision AND n.entry=json_set(m.marker,'$.entry_id',n.entry_id))`, "episode_entries", 0, []any{m.CopyID, m.CopyRevision - 1}, nil
		default:
			return bad()
		}
	}
	if m.ObjectID != m.CopyID {
		return bad()
	}
	if m.CopyKind == "atom_event" {
		if m.ObjectKind != "atom_event" || m.CopyRevision != m.ObjectRevision {
			return bad()
		}
		return `EXISTS(SELECT 1 FROM events n WHERE n.id=m.copy_id AND n.atom_revision=m.copy_revision AND n.payload=m.marker)`, "events", m.CopyRevision, []any{m.CopyID}, nil
	}
	if m.ObjectKind != "atom" {
		return bad()
	}
	parent := `EXISTS(SELECT 1 FROM atoms a WHERE a.id=m.object_id AND a.revision=m.object_revision) AND `
	switch m.CopyKind {
	case "atom":
		if m.CopyRevision != m.ObjectRevision {
			return bad()
		}
		return parent + `EXISTS(SELECT 1 FROM atoms n WHERE n.id=m.copy_id AND n.revision=m.copy_revision AND n.content=m.marker AND n.provenance=m.marker)`, "atoms", m.ObjectRevision, []any{m.CopyID}, nil
	case "atom_profile":
		if m.CopyRevision != m.ObjectRevision {
			return bad()
		}
		return parent + `EXISTS(SELECT 1 FROM atom_value_profiles n WHERE n.atom_id=m.copy_id AND n.profile=m.marker)`, "atom_value_profiles", 0, []any{m.CopyID}, nil
	case "atom_tag":
		// SQLite may reuse a deleted rowid for another atom's lawful tag. The
		// original sealed copy identity contains both atom_id and native rowid.
		return parent + `NOT EXISTS(SELECT 1 FROM atom_tags n WHERE n.atom_id=m.copy_id AND n.rowid=m.copy_revision)`, "atoms", m.ObjectRevision, []any{m.CopyID}, nil
	case "atom_embedding":
		return parent + `EXISTS(SELECT 1 FROM atom_embeddings n JOIN embedding_generations g ON g.id=n.generation_id WHERE n.atom_id=m.copy_id AND n.generation_id=m.copy_revision AND g.dimensions BETWEEN 1 AND 8192 AND m.payload_bytes=g.dimensions*4 AND n.vector IS zeroblob(m.payload_bytes))`, "atoms", m.ObjectRevision, []any{m.CopyID}, nil
	case "atom_vec":
		if e := erasureBasisBoundedRow(ctx, tx, `SELECT count(*),0 FROM atom_vec_rows v JOIN embedding_generations g ON g.id=v.generation_id WHERE v.atom_id=? AND v.generation_id=? AND g.dimensions BETWEEN 1 AND 8192`, 0, m.CopyID, m.CopyRevision); e != nil {
			return "", "", 0, nil, e
		}
		var row int64
		if e := tx.QueryRowContext(ctx, `SELECT v.vec_rowid FROM atom_vec_rows v JOIN embedding_generations g ON g.id=v.generation_id WHERE v.atom_id=? AND v.generation_id=? AND g.dimensions BETWEEN 1 AND 8192`, m.CopyID, m.CopyRevision).Scan(&row); e != nil {
			return "", "", 0, nil, e
		}
		if row < 1 {
			return bad()
		}
		return parent + fmt.Sprintf(`EXISTS(SELECT 1 FROM atom_vec_rows v JOIN embedding_generations g ON g.id=v.generation_id WHERE v.vec_rowid=%d AND v.atom_id=m.copy_id AND v.generation_id=m.copy_revision AND m.payload_bytes IN (0,g.dimensions*4)) AND NOT EXISTS(SELECT 1 FROM %s n WHERE n.rowid=%d)`, row, vecTable(m.CopyRevision), row), "atoms", m.ObjectRevision, []any{m.CopyID}, nil
	case "atom_fts", "atom_legacy_fts":
		if m.CopyRevision != m.ObjectRevision {
			return bad()
		}
		table := "atom_fts_docsize"
		if m.CopyKind == "atom_legacy_fts" {
			table = "legacy_atom_fts_docsize"
		}
		return parent + `NOT EXISTS(SELECT 1 FROM ` + table + ` n JOIN atoms a ON a.rowid=n.id WHERE a.id=m.copy_id)`, "atoms", m.ObjectRevision, []any{m.CopyID}, nil
	default:
		return bad()
	}
}

func captureErasureBasisRedaction(ctx context.Context, tx *sql.Tx, family, nativeKey string) (erasureBasisSourceFact, error) {
	var reader erasureBasisReader
	if tx != nil {
		reader = erasureBasisSQLTx{tx: tx}
	}
	return captureErasureBasisRedactionUsing(ctx, reader, family, nativeKey)
}
