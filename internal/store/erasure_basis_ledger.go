package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/ajadi/quipu3/internal/domain"
	"slices"
)

var errErasureBasisLedger = errors.New("invalid native erasure ledger basis")

// Ledger captures preserve retained structural evidence, not original admission
// authority or erased payloads. Relations are exact native identities. The slice
// interface needs a streaming publisher for receipts with large retained cohorts.
func captureErasureBasisLedgerUsing(ctx context.Context, tx erasureBasisReader, family, key string) (erasureBasisSourceFact, error) {
	var zero erasureBasisSourceFact
	if err := ctx.Err(); err != nil {
		return zero, err
	}
	if tx == nil {
		return zero, errErasureBasisLedger
	}
	p, err := decodeErasureBasisNativeKey(ctx, family, key)
	if err != nil {
		return zero, err
	}
	f := erasureBasisSourceFact{Family: family, NativeKey: key, Relations: []erasureBasisSourceRelation{}}
	var metadata any
	switch family {
	case "erasure_receipts":
		metadata, err = erasureBasisLedgerReceipt(ctx, tx, &f, p[0].(int64))
	case "erasure_objects", "erasure_edges", "erasure_authorities", "erasure_atom_roots", "erasure_source_roots":
		metadata, err = erasureBasisLedgerClosureRow(ctx, tx, &f, p)
	case "erasure_gc", "erasure_fts_scrubs", "erasure_vector_scrubs":
		metadata, err = erasureBasisLedgerProgress(ctx, tx, &f, p)
	case "erasure_history_redactions", "erasure_operational_redactions", "erasure_retained_redactions":
		metadata, err = erasureBasisLedgerRedaction(ctx, tx, &f, p)
	case "erasure_restore_audits", "erasure_restore_closures", "erasure_restore_history", "erasure_restore_roots":
		metadata, err = erasureBasisLedgerRestore(ctx, tx, &f, p)
	default:
		err = errErasureBasisLedger
	}
	if err != nil {
		return zero, err
	}
	if err = ctx.Err(); err != nil {
		return zero, err
	}
	f.Metadata, err = json.Marshal(metadata)
	if err != nil {
		return zero, err
	}
	f.MetadataHash = knowledgeHash(f.Metadata)
	return f, nil
}

func erasureBasisLedgerAdd(ctx context.Context, f *erasureBasisSourceFact, predicate, family string, rev int64, parts ...any) error {
	r, err := erasureBasisRelation(ctx, predicate, family, rev, parts...)
	if err == nil {
		f.Relations = append(f.Relations, r)
	}
	return err
}
func erasureBasisLedgerBool(ctx context.Context, tx erasureBasisReader, q string, args ...any) error {
	var ok bool
	if err := tx.QueryRowContext(ctx, q, args...).Scan(&ok); err != nil {
		return err
	}
	if !ok {
		return errErasureBasisLedger
	}
	return nil
}
func erasureBasisLedgerReceiptLink(ctx context.Context, tx erasureBasisReader, f *erasureBasisSourceFact, id string) error {
	if domain.ValidateID(id) != nil {
		return errErasureBasisLedger
	}
	if err := erasureBasisBoundedRow(ctx, tx, `SELECT count(*),0 FROM erasure_receipts WHERE receipt_id=?`, 0, id); err != nil {
		return err
	}
	var seq int64
	if err := tx.QueryRowContext(ctx, `SELECT sequence FROM erasure_receipts WHERE receipt_id=?`, id).Scan(&seq); err != nil {
		return err
	}
	if seq < 1 {
		return errErasureBasisLedger
	}
	return erasureBasisLedgerAdd(ctx, f, "receipt_id", "erasure_receipts", 0, seq)
}
func erasureBasisLedgerObjectLink(ctx context.Context, tx erasureBasisReader, f *erasureBasisSourceFact, predicate, receipt, kind, id string, rev int64) error {
	if rev < 1 {
		return errErasureBasisLedger
	}
	if err := erasureBasisLedgerBool(ctx, tx, `SELECT EXISTS(SELECT 1 FROM erasure_objects WHERE receipt_id=? AND object_kind=? AND object_id=? AND object_revision=?)`, receipt, kind, id, rev); err != nil {
		return err
	}
	return erasureBasisLedgerAdd(ctx, f, predicate, "erasure_objects", 0, receipt, kind, id, rev)
}

type erasureBasisLedgerObjectMetadata struct {
	Receipt  string   `json:"receipt_id"`
	Kind     string   `json:"object_kind"`
	ID       string   `json:"object_id"`
	Revision int64    `json:"object_revision"`
	Binding  string   `json:"binding_hash,omitempty"`
	Scopes   []string `json:"scopes,omitempty"`
}
type erasureBasisLedgerEdgeMetadata struct {
	Receipt string           `json:"receipt_id"`
	Parent  erasureObjectKey `json:"parent"`
	Child   erasureObjectKey `json:"child"`
}
type erasureBasisLedgerRootMetadata struct {
	Receipt   string `json:"receipt_id"`
	ID        string `json:"target_id"`
	Expected  int64  `json:"expected_revision"`
	Assertion string `json:"assertion_id,omitempty"`
}

func erasureBasisLedgerClosureRow(ctx context.Context, tx erasureBasisReader, f *erasureBasisSourceFact, p []any) (any, error) {
	receipt := p[0].(string)
	if err := erasureBasisLedgerReceiptLink(ctx, tx, f, receipt); err != nil {
		return nil, err
	}
	switch f.Family {
	case "erasure_objects", "erasure_authorities":
		m := erasureBasisLedgerObjectMetadata{Receipt: receipt, Kind: p[1].(string), ID: p[2].(string), Revision: p[3].(int64)}
		column, where := "object", ""
		if f.Family == "erasure_authorities" {
			column = "subject"
		}
		where = fmt.Sprintf(` WHERE receipt_id=? AND %s_kind=? AND %s_id=? AND %s_revision=?`, column, column, column)
		extra := ""
		if f.Family == "erasure_authorities" {
			extra = ",length(CAST(memberships AS BLOB))"
		}
		if err := erasureBasisBoundedRow(ctx, tx, `SELECT count(*),coalesce(max(max(length(CAST(binding_hash AS BLOB)),length(CAST(`+column+`_id AS BLOB))`+extra+`)),0) FROM `+f.Family+where, 65536, receipt, m.Kind, m.ID, m.Revision); err != nil {
			return nil, err
		}
		var memberships string
		query := `SELECT binding_hash`
		dest := []any{&m.Binding}
		if extra != "" {
			query += `,memberships`
			dest = append(dest, &memberships)
		}
		if err := tx.QueryRowContext(ctx, query+` FROM `+f.Family+where, receipt, m.Kind, m.ID, m.Revision).Scan(dest...); err != nil {
			return nil, err
		}
		if m.Revision < 1 || len(m.ID) == 0 || len(m.ID) > 1024 || !validSHA256(m.Binding) {
			return nil, errErasureBasisLedger
		}
		if extra != "" {
			var err error
			if err = json.Unmarshal([]byte(memberships), &m.Scopes); err != nil {
				return nil, err
			}
			if domain.ValidateID(m.ID) != nil {
				return nil, errErasureBasisLedger
			}
			if (m.Kind == "atom" && len(m.Scopes) != 0) || (m.Kind != "atom" && (len(m.Scopes) < 1 || len(m.Scopes) > 16)) {
				return nil, errErasureBasisLedger
			}
			canonical := m.Scopes
			if len(m.Scopes) > 0 {
				canonical, err = knowledgeScopes(memberships)
				if err != nil || !slices.Equal(canonical, m.Scopes) {
					return nil, errErasureBasisLedger
				}
			}
			if m.Kind == "atom" && len(canonical) == 0 {
				canonical = nil
			}
			body, err := json.Marshal(struct {
				Subject erasureObjectKey `json:"subject"`
				Scopes  []string         `json:"scopes,omitempty"`
			}{erasureObjectKey{Kind: m.Kind, ID: m.ID, Revision: m.Revision}, canonical})
			if err != nil {
				return nil, err
			}
			if knowledgeHash(body) != m.Binding {
				return nil, errErasureBasisLedger
			}
			for _, scope := range m.Scopes {
				if err = erasureBasisLedgerBool(ctx, tx, `SELECT EXISTS(SELECT 1 FROM scope_registry WHERE scope_id=? AND scope_id=family||':'||local_id AND family IN ('user','project','domain'))`, scope); err != nil {
					return nil, err
				}
				if err = erasureBasisLedgerAdd(ctx, f, "memberships", "scope_registry", 0, scope); err != nil {
					return nil, err
				}
			}
		}
		return m, nil
	case "erasure_edges":
		m := erasureBasisLedgerEdgeMetadata{receipt, erasureObjectKey{Kind: p[1].(string), ID: p[2].(string), Revision: p[3].(int64)}, erasureObjectKey{Kind: p[4].(string), ID: p[5].(string), Revision: p[6].(int64)}}
		if err := erasureBasisBoundedRow(ctx, tx, `SELECT count(*),0 FROM erasure_edges WHERE receipt_id=? AND parent_kind=? AND parent_id=? AND parent_revision=? AND child_kind=? AND child_id=? AND child_revision=?`, 0, p...); err != nil {
			return nil, err
		}
		for i, v := range []erasureObjectKey{m.Parent, m.Child} {
			name := "parent"
			if i == 1 {
				name = "child"
			}
			if err := erasureBasisLedgerObjectLink(ctx, tx, f, name, receipt, v.Kind, v.ID, v.Revision); err != nil {
				return nil, err
			}
		}
		return m, nil
	case "erasure_atom_roots":
		m := erasureBasisLedgerRootMetadata{Receipt: receipt, ID: p[1].(string)}
		if err := erasureBasisBoundedRow(ctx, tx, `SELECT count(*),0 FROM erasure_atom_roots WHERE receipt_id=? AND atom_id=?`, 0, p...); err != nil {
			return nil, err
		}
		if err := tx.QueryRowContext(ctx, `SELECT expected_revision FROM erasure_atom_roots WHERE receipt_id=? AND atom_id=?`, p...).Scan(&m.Expected); err != nil {
			return nil, err
		}
		if domain.ValidateID(m.ID) != nil || m.Expected < 1 {
			return nil, errErasureBasisLedger
		}
		if err := erasureBasisLedgerObjectLink(ctx, tx, f, "root", receipt, "atom", m.ID, m.Expected); err != nil {
			return nil, err
		}
		if err := erasureBasisBoundedRow(ctx, tx, `SELECT count(*),0 FROM atoms WHERE id=?`, 0, m.ID); err != nil {
			return nil, err
		}
		var headRevision int64
		if err := tx.QueryRowContext(ctx, `SELECT revision FROM atoms WHERE id=?`, m.ID).Scan(&headRevision); err != nil {
			return nil, err
		}
		if headRevision < 1 {
			return nil, errErasureBasisLedger
		}
		if err := erasureBasisLedgerAdd(ctx, f, "atom_id", "atoms", headRevision, m.ID); err != nil {
			return nil, err
		}
		return m, nil
	case "erasure_source_roots":
		m := erasureBasisLedgerRootMetadata{Receipt: receipt, ID: p[1].(string)}
		if err := erasureBasisBoundedRow(ctx, tx, `SELECT count(*),coalesce(max(length(CAST(assertion_id AS BLOB))),0) FROM erasure_source_roots WHERE receipt_id=? AND source_receipt_id=?`, 36, p...); err != nil {
			return nil, err
		}
		if err := tx.QueryRowContext(ctx, `SELECT assertion_id,expected_version FROM erasure_source_roots WHERE receipt_id=? AND source_receipt_id=?`, p...).Scan(&m.Assertion, &m.Expected); err != nil {
			return nil, err
		}
		if domain.ValidateID(m.ID) != nil || domain.ValidateID(m.Assertion) != nil || m.Expected < 1 || m.Expected > 1024 {
			return nil, errErasureBasisLedger
		}
		if err := erasureBasisLedgerBool(ctx, tx, `SELECT EXISTS(SELECT 1 FROM assertion_versions first JOIN assertion_versions expected ON expected.assertion_id=first.assertion_id WHERE first.assertion_id=? AND first.version=1 AND first.evidence_id=? AND expected.version=?)`, m.Assertion, m.ID, m.Expected); err != nil {
			return nil, err
		}
		if err := erasureBasisLedgerObjectLink(ctx, tx, f, "root", receipt, "source", m.ID, 1); err != nil {
			return nil, err
		}
		if err := erasureBasisLedgerAdd(ctx, f, "source_receipt_id", "intake_events", 1, m.ID); err != nil {
			return nil, err
		}
		if err := erasureBasisLedgerAdd(ctx, f, "expected_version", "assertion_versions", m.Expected, m.Assertion, m.Expected); err != nil {
			return nil, err
		}
		return m, nil
	}
	return nil, errErasureBasisLedger
}

type erasureBasisLedgerReceiptMetadata struct {
	Receipt                    domain.ErasureReceipt `json:"receipt"`
	Principal                  string                `json:"principal"`
	CommandFingerprint         string                `json:"command_fingerprint"`
	OriginalAdmissionAvailable bool                  `json:"original_admission_available"`
}

func erasureBasisLedgerReceipt(ctx context.Context, tx erasureBasisReader, f *erasureBasisSourceFact, seq int64) (any, error) {
	if seq < 1 {
		return nil, errErasureBasisLedger
	}
	if err := erasureBasisBoundedRow(ctx, tx, `SELECT count(*),coalesce(max(max(length(CAST(principal AS BLOB)),length(CAST(core_id AS BLOB)),length(CAST(receipt_id AS BLOB)),length(CAST(command_id AS BLOB)),length(CAST(policy_id AS BLOB)),length(CAST(command_fingerprint AS BLOB)),length(CAST(closure_fingerprint AS BLOB)))),0) FROM erasure_receipts WHERE sequence=?`, 1024, seq); err != nil {
		return nil, err
	}
	var principal, command string
	if err := tx.QueryRowContext(ctx, `SELECT principal,command_id FROM erasure_receipts WHERE sequence=?`, seq).Scan(&principal, &command); err != nil {
		return nil, err
	}
	if len(principal) < 1 || len(principal) > 1024 || domain.ValidateID(command) != nil {
		return nil, errErasureBasisLedger
	}
	// Bound both closure rows and root projections before receiptRead hydrates.
	var objects, edges, authorities, maximum int64
	if err := tx.QueryRowContext(ctx, `SELECT (SELECT count(*) FROM erasure_objects WHERE receipt_id=r.receipt_id),(SELECT count(*) FROM erasure_edges WHERE receipt_id=r.receipt_id),(SELECT count(*) FROM erasure_authorities WHERE receipt_id=r.receipt_id),max(coalesce((SELECT max(max(length(CAST(object_kind AS BLOB)),length(CAST(object_id AS BLOB)),length(CAST(binding_hash AS BLOB)))) FROM erasure_objects WHERE receipt_id=r.receipt_id),0),coalesce((SELECT max(max(length(CAST(parent_kind AS BLOB)),length(CAST(parent_id AS BLOB)),length(CAST(child_kind AS BLOB)),length(CAST(child_id AS BLOB)))) FROM erasure_edges WHERE receipt_id=r.receipt_id),0),coalesce((SELECT max(max(length(CAST(subject_kind AS BLOB)),length(CAST(subject_id AS BLOB)),length(CAST(memberships AS BLOB)),length(CAST(binding_hash AS BLOB)))) FROM erasure_authorities WHERE receipt_id=r.receipt_id),0)) FROM erasure_receipts r WHERE sequence=?`, seq).Scan(&objects, &edges, &authorities, &maximum); err != nil {
		return nil, err
	}
	if objects < 1 || objects > 4096 || edges < 0 || edges > 16384 || authorities < 1 || authorities > 4096 || maximum > 65536 {
		return nil, errErasureBasisLedger
	}
	var roots, rootBytes int64
	if err := tx.QueryRowContext(ctx, `SELECT count(*),coalesce(max(length(CAST(id AS BLOB))),0) FROM (SELECT atom_id id FROM erasure_atom_roots WHERE receipt_id=(SELECT receipt_id FROM erasure_receipts WHERE sequence=?1) UNION ALL SELECT source_receipt_id FROM erasure_source_roots WHERE receipt_id=(SELECT receipt_id FROM erasure_receipts WHERE sequence=?1) UNION ALL SELECT context_id FROM erasure_working_context_roots WHERE receipt_id=(SELECT receipt_id FROM erasure_receipts WHERE sequence=?1) UNION ALL SELECT candidate_id FROM erasure_procedure_roots WHERE receipt_id=(SELECT receipt_id FROM erasure_receipts WHERE sequence=?1))`, seq).Scan(&roots, &rootBytes); err != nil {
		return nil, err
	}
	if roots < 1 || roots > 32 || rootBytes > 36 {
		return nil, errErasureBasisLedger
	}
	r, fingerprint, err := erasureBasisReaderErasureReceiptRead(ctx, tx, principal, command)
	if err != nil {
		return nil, err
	}
	if r == nil || r.Sequence != seq || !validSHA256(fingerprint) {
		return nil, errErasureBasisLedger
	}
	c := erasureClosure{Objects: []erasureObject{}, Edges: []erasureEdge{}, Authorities: []erasureAuthority{}}
	err = erasureBasisReaderErasureRows(ctx, tx, `SELECT object_kind,object_id,object_revision,binding_hash FROM erasure_objects WHERE receipt_id=? ORDER BY object_kind,object_id,object_revision`, 4096, func(rows erasureBasisRows) error {
		var o erasureObject
		if e := rows.Scan(&o.Kind, &o.ID, &o.Revision, &o.BindingHash); e != nil {
			return e
		}
		if o.Revision < 1 || !validSHA256(o.BindingHash) {
			return errErasureBasisLedger
		}
		c.Objects = append(c.Objects, o)
		return nil
	}, r.ReceiptID)
	if err != nil {
		return nil, err
	}
	err = erasureBasisReaderErasureRows(ctx, tx, `SELECT parent_kind,parent_id,parent_revision,child_kind,child_id,child_revision FROM erasure_edges WHERE receipt_id=? ORDER BY parent_kind,parent_id,parent_revision,child_kind,child_id,child_revision`, 16384, func(rows erasureBasisRows) error {
		var e erasureEdge
		if err := rows.Scan(&e.From.Kind, &e.From.ID, &e.From.Revision, &e.To.Kind, &e.To.ID, &e.To.Revision); err != nil {
			return err
		}
		c.Edges = append(c.Edges, e)
		return nil
	}, r.ReceiptID)
	if err != nil {
		return nil, err
	}
	err = erasureBasisReaderErasureRows(ctx, tx, `SELECT subject_kind,subject_id,subject_revision,memberships,binding_hash FROM erasure_authorities WHERE receipt_id=? ORDER BY subject_kind,subject_id,subject_revision`, 4096, func(rows erasureBasisRows) error {
		var a erasureAuthority
		var raw string
		if e := rows.Scan(&a.Kind, &a.ID, &a.Revision, &raw, &a.BindingHash); e != nil {
			return e
		}
		if e := json.Unmarshal([]byte(raw), &a.Scopes); e != nil {
			return e
		}
		if len(a.Scopes) == 0 {
			a.Scopes = nil
		}
		c.Authorities = append(c.Authorities, a)
		return nil
	}, r.ReceiptID)
	if err != nil {
		return nil, err
	}
	raw, err := json.Marshal(c)
	if err != nil {
		return nil, err
	}
	if len(c.Objects) != r.ObjectCount || len(c.Edges) != r.EdgeCount || knowledgeHash(raw) != r.ClosureFingerprint {
		return nil, errErasureBasisLedger
	}
	for _, o := range c.Objects {
		if err = erasureBasisLedgerAdd(ctx, f, "objects", "erasure_objects", 0, r.ReceiptID, o.Kind, o.ID, o.Revision); err != nil {
			return nil, err
		}
	}
	for _, e := range c.Edges {
		if err = erasureBasisLedgerObjectLink(ctx, tx, f, "parent", r.ReceiptID, e.From.Kind, e.From.ID, e.From.Revision); err != nil {
			return nil, err
		}
		if err = erasureBasisLedgerObjectLink(ctx, tx, f, "child", r.ReceiptID, e.To.Kind, e.To.ID, e.To.Revision); err != nil {
			return nil, err
		}
		if err = erasureBasisLedgerAdd(ctx, f, "edges", "erasure_edges", 0, r.ReceiptID, e.From.Kind, e.From.ID, e.From.Revision, e.To.Kind, e.To.ID, e.To.Revision); err != nil {
			return nil, err
		}
	}
	for _, a := range c.Authorities {
		if _, err = erasureBasisLedgerClosureRow(ctx, tx, &erasureBasisSourceFact{Family: "erasure_authorities", Relations: []erasureBasisSourceRelation{}}, []any{r.ReceiptID, a.Kind, a.ID, a.Revision}); err != nil {
			return nil, err
		}
		if err = erasureBasisLedgerAdd(ctx, f, "authorities", "erasure_authorities", 0, r.ReceiptID, a.Kind, a.ID, a.Revision); err != nil {
			return nil, err
		}
	}
	if err = erasureBasisLedgerBool(ctx, tx, `SELECT EXISTS(SELECT 1 FROM core_metadata WHERE singleton=1 AND core_id=?)`, r.CoreID); err != nil {
		return nil, err
	}
	if err = erasureBasisLedgerAdd(ctx, f, "core_id", "core_metadata", 0, int64(1)); err != nil {
		return nil, err
	}
	for _, target := range r.Targets {
		var family string
		switch target.Kind {
		case "atom":
			family = "erasure_atom_roots"
		case "source_root":
			family = "erasure_source_roots"
		case "working_context":
			family = "erasure_working_context_roots"
		case "procedure":
			family = "erasure_procedure_roots"
		default:
			return nil, errErasureBasisLedger
		}
		if err = erasureBasisLedgerAdd(ctx, f, "targets", family, 0, r.ReceiptID, target.ID); err != nil {
			return nil, err
		}
	}
	return erasureBasisLedgerReceiptMetadata{Receipt: *r, Principal: principal, CommandFingerprint: fingerprint}, nil
}

type erasureBasisLedgerProgressMetadata struct {
	Receipt    string        `json:"receipt_id"`
	Revision   int64         `json:"revision,omitempty"`
	Phase      string        `json:"phase,omitempty"`
	CursorKind string        `json:"cursor_kind,omitempty"`
	CursorKey  string        `json:"cursor_key,omitempty"`
	Rows       int64         `json:"rows"`
	Bytes      int64         `json:"bytes"`
	Free       sql.NullInt64 `json:"free,omitempty"`
	WAL        sql.NullInt64 `json:"wal,omitempty"`
	Expiry     sql.NullInt64 `json:"expiry,omitempty"`
	Reason     string        `json:"reason,omitempty"`
	Updated    int64         `json:"updated_at"`
	CopyKind   string        `json:"copy_kind,omitempty"`
	Started    bool          `json:"started,omitempty"`
	Steps      int64         `json:"steps,omitempty"`
	Complete   bool          `json:"complete"`
	Generation int64         `json:"generation,omitempty"`
	End        int64         `json:"end,omitempty"`
	Cursor     int64         `json:"cursor,omitempty"`
	Offset     int64         `json:"offset,omitempty"`
}

func erasureBasisLedgerProgress(ctx context.Context, tx erasureBasisReader, f *erasureBasisSourceFact, p []any) (any, error) {
	m := erasureBasisLedgerProgressMetadata{Receipt: p[0].(string)}
	if err := erasureBasisLedgerReceiptLink(ctx, tx, f, m.Receipt); err != nil {
		return nil, err
	}
	switch f.Family {
	case "erasure_gc":
		if err := erasureBasisBoundedRow(ctx, tx, `SELECT count(*),coalesce(max(max(length(CAST(phase AS BLOB)),length(CAST(cursor_kind AS BLOB)),length(CAST(cursor_key AS BLOB)),length(CAST(pending_reason AS BLOB)))),0) FROM erasure_gc WHERE receipt_id=?`, 1024, m.Receipt); err != nil {
			return nil, err
		}
		if err := tx.QueryRowContext(ctx, `SELECT revision,phase,cursor_kind,cursor_key,payload_rows_done,payload_bytes_removed,free_pages,wal_bytes,backup_expiry_at,pending_reason,updated_at FROM erasure_gc WHERE receipt_id=?`, m.Receipt).Scan(&m.Revision, &m.Phase, &m.CursorKind, &m.CursorKey, &m.Rows, &m.Bytes, &m.Free, &m.WAL, &m.Expiry, &m.Reason, &m.Updated); err != nil {
			return nil, err
		}
		if m.Revision < 1 || m.Rows < 0 || m.Bytes < 0 || m.Updated < 1 || !slices.Contains([]string{"payloads", "compact", "backups", "complete"}, m.Phase) || !slices.Contains([]string{"none", "busy", "budget", "disk_full", "io", "backup_horizon_unknown"}, m.Reason) || len(m.CursorKind) > 192 || len(m.CursorKey) > 1024 || (m.Free.Valid && m.Free.Int64 < 0) || (m.WAL.Valid && m.WAL.Int64 < 0) || (m.Expiry.Valid && m.Expiry.Int64 < 1) {
			return nil, errErasureBasisLedger
		}
		if m.Phase == "complete" && (m.Reason != "none" || !m.Free.Valid || m.Free.Int64 != 0 || !m.WAL.Valid || m.WAL.Int64 != 0 || !m.Expiry.Valid || m.Expiry.Int64 > m.Updated) {
			return nil, errErasureBasisLedger
		}
		f.NativeRevision = m.Revision
	case "erasure_fts_scrubs":
		m.CopyKind = p[1].(string)
		if !slices.Contains([]string{"atom_fts", "atom_legacy_fts"}, m.CopyKind) {
			return nil, errErasureBasisLedger
		}
		if err := erasureBasisBoundedRow(ctx, tx, `SELECT count(*),0 FROM erasure_fts_scrubs WHERE receipt_id=? AND copy_kind=?`, 0, p...); err != nil {
			return nil, err
		}
		if err := tx.QueryRowContext(ctx, `SELECT merge_started,merge_steps,complete,updated_at FROM erasure_fts_scrubs WHERE receipt_id=? AND copy_kind=?`, p...).Scan(&m.Started, &m.Steps, &m.Complete, &m.Updated); err != nil {
			return nil, err
		}
		if m.Steps < 0 || m.Updated < 1 || (!m.Started && (m.Steps != 0 || m.Complete)) || (m.Started && m.Steps < 1) {
			return nil, errErasureBasisLedger
		}
		if err := erasureBasisLedgerBool(ctx, tx, `SELECT EXISTS(SELECT 1 FROM erasure_atom_copies c JOIN erasure_atom_redactions m USING(copy_kind,copy_id,copy_revision) JOIN erasure_receipts r ON r.receipt_id=c.receipt_id WHERE c.receipt_id=? AND c.copy_kind=? AND r.recorded_at<=?)`, m.Receipt, m.CopyKind, m.Updated); err != nil {
			return nil, err
		}
	case "erasure_vector_scrubs":
		m.Generation = p[1].(int64)
		if err := erasureBasisBoundedRow(ctx, tx, `SELECT count(*),0 FROM erasure_vector_scrubs WHERE receipt_id=? AND generation_id=?`, 0, p...); err != nil {
			return nil, err
		}
		if err := tx.QueryRowContext(ctx, `SELECT end_chunk_id,cursor_chunk_id,next_offset,complete,slots_removed,bytes_removed,updated_at FROM erasure_vector_scrubs WHERE receipt_id=? AND generation_id=?`, p...).Scan(&m.End, &m.Cursor, &m.Offset, &m.Complete, &m.Rows, &m.Bytes, &m.Updated); err != nil {
			return nil, err
		}
		if m.Generation < 1 || m.End < 0 || m.Cursor < 0 || m.Cursor > m.End || m.Offset < 0 || m.Offset > 4096 || (m.Cursor == 0 && m.Offset != 0) || (m.Complete && m.Cursor != m.End) || m.Rows < 0 || m.Bytes < 0 || m.Updated < 1 {
			return nil, errErasureBasisLedger
		}
		if err := erasureBasisLedgerBool(ctx, tx, `SELECT EXISTS(SELECT 1 FROM erasure_atom_redactions m JOIN erasure_objects o ON o.object_kind=m.object_kind AND o.object_id=m.object_id AND o.object_revision=m.object_revision JOIN erasure_receipts r ON r.receipt_id=o.receipt_id WHERE o.receipt_id=? AND m.copy_kind='atom_vec' AND m.copy_revision=? AND r.recorded_at<=?)`, m.Receipt, m.Generation, m.Updated); err != nil {
			return nil, err
		}
		if err := erasureBasisLedgerAdd(ctx, f, "generation_id", "embedding_generations", 0, m.Generation); err != nil {
			return nil, err
		}
	}
	return m, nil
}

type erasureBasisLedgerRedactionMetadata struct {
	Receipt           string `json:"receipt_id"`
	ObjectKind        string `json:"object_kind"`
	ObjectID          string `json:"object_id"`
	ObjectRevision    int64  `json:"object_revision"`
	CopyKind          string `json:"copy_kind"`
	CopyID            string `json:"copy_id"`
	CopyRevision      int64  `json:"copy_revision"`
	Bytes             int64  `json:"original_payload_bytes"`
	At                int64  `json:"redacted_at"`
	OriginalAvailable bool   `json:"original_payload_available"`
}

func erasureBasisLedgerRedaction(ctx context.Context, tx erasureBasisReader, f *erasureBasisSourceFact, p []any) (any, error) {
	m := erasureBasisLedgerRedactionMetadata{CopyKind: p[0].(string), CopyID: p[1].(string), CopyRevision: p[2].(int64)}
	// Family is the closed dispatch enum above; SQL identifiers are never caller supplied.
	q := `SELECT count(*),coalesce(max(max(length(CAST(receipt_id AS BLOB)),length(CAST(object_kind AS BLOB)),length(CAST(object_id AS BLOB)))),0) FROM ` + f.Family + ` WHERE copy_kind=? AND copy_id=? AND copy_revision=?`
	if err := erasureBasisBoundedRow(ctx, tx, q, 1024, p...); err != nil {
		return nil, err
	}
	if err := tx.QueryRowContext(ctx, `SELECT receipt_id,object_kind,object_id,object_revision,payload_bytes,redacted_at FROM `+f.Family+` WHERE copy_kind=? AND copy_id=? AND copy_revision=?`, p...).Scan(&m.Receipt, &m.ObjectKind, &m.ObjectID, &m.ObjectRevision, &m.Bytes, &m.At); err != nil {
		return nil, err
	}
	if m.CopyKind != m.ObjectKind || m.CopyID != m.ObjectID || m.CopyRevision < 1 || m.ObjectRevision < 1 || m.Bytes < 0 || m.At < 1 {
		return nil, errErasureBasisLedger
	}
	if err := erasureBasisLedgerReceiptLink(ctx, tx, f, m.Receipt); err != nil {
		return nil, err
	}
	if err := erasureBasisLedgerObjectLink(ctx, tx, f, "object", m.Receipt, m.ObjectKind, m.ObjectID, m.ObjectRevision); err != nil {
		return nil, err
	}
	if err := erasureBasisLedgerBool(ctx, tx, `SELECT EXISTS(SELECT 1 FROM erasure_receipts WHERE receipt_id=? AND recorded_at<=?)`, m.Receipt, m.At); err != nil {
		return nil, err
	}
	var worker erasureGCWorker
	var view string
	switch f.Family {
	case "erasure_history_redactions":
		worker = erasureHistoryGCWorker()
		view = "erasure_history_copies"
		if m.ObjectRevision != 1 || m.Bytes > 196608 || (m.CopyKind != "history_record" && m.CopyRevision != 1) {
			return nil, errErasureBasisLedger
		}
	case "erasure_operational_redactions":
		worker = erasureOperationalGCWorker()
		view = "erasure_operational_copies"
		if m.CopyRevision != m.ObjectRevision || m.Bytes > 131072 {
			return nil, errErasureBasisLedger
		}
	case "erasure_retained_redactions":
		worker = erasureRetainedGCWorker()
		view = "erasure_retained_copies"
		if m.ObjectRevision != 1 || m.CopyRevision != 1 || m.Bytes > 98304 {
			return nil, errErasureBasisLedger
		}
	}
	// Native verify equations compare only stored markers and structural columns;
	// they never hydrate the erased payload, or manufacture its original hash.
	var invalid bool
	if err := tx.QueryRowContext(ctx, worker.verify, m.Receipt).Scan(&invalid); err != nil {
		return nil, err
	}
	if invalid {
		return nil, errErasureBasisLedger
	}
	where := ` WHERE receipt_id=? AND object_kind=? AND object_id=? AND object_revision=? AND copy_kind=? AND copy_id=? AND copy_revision=?`
	args := []any{m.Receipt, m.ObjectKind, m.ObjectID, m.ObjectRevision, m.CopyKind, m.CopyID, m.CopyRevision}
	extra := "0"
	if f.Family == "erasure_history_redactions" {
		extra = "coalesce(max(max(length(CAST(principal AS BLOB)),length(CAST(command_id AS BLOB)))),0)"
	}
	if f.Family == "erasure_retained_redactions" {
		extra = "coalesce(max(max(length(CAST(address_a AS BLOB)),length(CAST(address_b AS BLOB)),length(CAST(address_c AS BLOB)),length(CAST(address_d AS BLOB)))),0)"
	}
	if err := erasureBasisBoundedRow(ctx, tx, `SELECT count(*),`+extra+` FROM `+view+where, 65536, args...); err != nil {
		return nil, err
	}
	var target string
	var keys []any
	var targetRevision int64
	if f.Family == "erasure_history_redactions" {
		var a, b string
		if err := tx.QueryRowContext(ctx, `SELECT principal,command_id FROM `+view+where, args...).Scan(&a, &b); err != nil {
			return nil, err
		}
		keys = []any{a, b}
		switch m.CopyKind {
		case "contradiction_command":
			target = "contradiction_commands"
		case "supersession_command":
			target = "supersession_commands"
		case "history_capture":
			target = "supersession_history_captures"
		case "history_record":
			target = "supersession_history_records"
			keys = append(keys, m.CopyRevision-1)
		case "composition":
			target = "supersession_temporal_compositions"
			targetRevision = 1
			keys = []any{m.CopyID}
		case "composition_notification":
			target = "supersession_temporal_notifications"
			targetRevision = 1
			keys = []any{m.CopyID}
		default:
			return nil, errErasureBasisLedger
		}
	}
	if f.Family == "erasure_operational_redactions" {
		switch m.CopyKind {
		case "memory_candidate":
			target = "memory_policy_candidates"
			keys = []any{m.CopyID}
		case "memory_effect":
			target = "memory_policy_effects"
			keys = []any{m.CopyID}
		case "maintenance_job":
			target = "maintenance_jobs"
			keys = []any{m.CopyID}
		case "state_projection", "state_view":
			var a, b, c string
			if err := erasureBasisBoundedRow(ctx, tx, `SELECT count(*),coalesce(max(max(length(CAST(project_scope AS BLOB)),length(CAST(entity_kind AS BLOB)),length(CAST(entity_id AS BLOB)))),0) FROM `+view+where, 1024, args...); err != nil {
				return nil, err
			}
			if err := tx.QueryRowContext(ctx, `SELECT project_scope,entity_kind,entity_id FROM `+view+where, args...).Scan(&a, &b, &c); err != nil {
				return nil, err
			}
			keys = []any{a, b, c}
			target = "state_projection"
			if m.CopyKind == "state_view" {
				target = "state_retention_views"
				keys = []any{m.CopyRevision, a, b, c}
				if err := erasureBasisBoundedRow(ctx, tx, `SELECT count(*),0 FROM state_retention_views WHERE horizon_sequence=? AND project_scope=? AND kind=? AND entity_id=?`, 0, keys...); err != nil {
					return nil, err
				}
				if err := tx.QueryRowContext(ctx, `SELECT revision FROM state_retention_views WHERE horizon_sequence=? AND project_scope=? AND kind=? AND entity_id=?`, keys...).Scan(&targetRevision); err != nil {
					return nil, err
				}
			} else {
				targetRevision = m.CopyRevision
			}
			if targetRevision < 1 {
				return nil, errErasureBasisLedger
			}
		default:
			return nil, errErasureBasisLedger
		}
	}
	if f.Family == "erasure_retained_redactions" {
		var a, b, c, d string
		if err := tx.QueryRowContext(ctx, `SELECT address_a,address_b,address_c,address_d FROM `+view+where, args...).Scan(&a, &b, &c, &d); err != nil {
			return nil, err
		}
		id, err := erasureRetainedCopyID(m.CopyKind, a, b, c, d)
		if err != nil || id != m.CopyID {
			return nil, errErasureBasisLedger
		}
		if err = erasureBasisLedgerBool(ctx, tx, `SELECT EXISTS(SELECT 1 FROM erasure_retained_redactions WHERE copy_kind=? AND copy_id=? AND copy_revision=? AND address_a=? AND address_b=? AND address_c=? AND address_d=?)`, m.CopyKind, m.CopyID, m.CopyRevision, a, b, c, d); err != nil {
			return nil, err
		}
		switch m.CopyKind {
		case "selection":
			target = "knowledge_selections"
			targetRevision = 1
			keys = []any{a}
		case "selection_event":
			target = "selection_events"
			targetRevision = 1
			keys = []any{a}
		case "consolidation_plan":
			target = "consolidation_plans"
			targetRevision = 1
			keys = []any{a, b}
		case "consolidation_selection":
			target = "consolidation_selections"
			targetRevision = 1
			keys = []any{a, b}
		case "knowledge_rebuild_plan":
			target = "knowledge_rebuild_plans"
			keys = []any{a, b}
		case "cutover_receipt":
			target = "cutover_receipts"
			keys = []any{a, b, c}
		case "cutover_decision":
			target = "cutover_decisions"
			keys = []any{a, b, c, d}
		default:
			return nil, errErasureBasisLedger
		}
	}
	if err := erasureBasisLedgerAdd(ctx, f, "native_copy", target, targetRevision, keys...); err != nil {
		return nil, err
	}
	return m, nil
}

type erasureBasisLedgerRestoreMetadata struct {
	Sequence                   int64  `json:"sequence,omitempty"`
	ReceiptID                  string `json:"receipt_id,omitempty"`
	CoreID                     string `json:"core_id,omitempty"`
	EnvelopeHash               string `json:"envelope_hash,omitempty"`
	PreviousHash               string `json:"previous_hash,omitempty"`
	EntryHash                  string `json:"entry_hash,omitempty"`
	AuditID                    string `json:"audit_id,omitempty"`
	Ordinal                    int64  `json:"ordinal,omitempty"`
	SnapshotSHA                string `json:"snapshot_sha256,omitempty"`
	SnapshotCutoff             int64  `json:"snapshot_cutoff"`
	HeadSequence               int64  `json:"head_sequence"`
	HeadHash                   string `json:"head_hash,omitempty"`
	Disposition                string `json:"disposition,omitempty"`
	Actor                      string `json:"actor,omitempty"`
	AuthorizationRevision      int64  `json:"authorization_revision,omitempty"`
	At                         int64  `json:"restored_at,omitempty"`
	TargetKind                 string `json:"target_kind,omitempty"`
	TargetID                   string `json:"target_id,omitempty"`
	ExpectedRevision           int64  `json:"expected_revision,omitempty"`
	CommandID                  string `json:"command_id,omitempty"`
	OriginalHash               string `json:"original_hash,omitempty"`
	OriginalAdmissionAvailable bool   `json:"original_admission_available"`
}

func erasureBasisLedgerAuditLink(ctx context.Context, tx erasureBasisReader, f *erasureBasisSourceFact, id string) error {
	if domain.ValidateID(id) != nil {
		return errErasureBasisLedger
	}
	if err := erasureBasisBoundedRow(ctx, tx, `SELECT count(*),0 FROM erasure_restore_audits WHERE audit_id=?`, 0, id); err != nil {
		return err
	}
	var ordinal int64
	if err := tx.QueryRowContext(ctx, `SELECT ordinal FROM erasure_restore_audits WHERE audit_id=?`, id).Scan(&ordinal); err != nil {
		return err
	}
	if ordinal < 1 {
		return errErasureBasisLedger
	}
	return erasureBasisLedgerAdd(ctx, f, "audit_id", "erasure_restore_audits", 0, ordinal)
}

// Restore seals bind retained external envelopes, not the current live grants,
// policy head or mutable source bodies. Absent restored identities are fences.
func erasureBasisLedgerRestore(ctx context.Context, tx erasureBasisReader, f *erasureBasisSourceFact, p []any) (any, error) {
	m := erasureBasisLedgerRestoreMetadata{}
	switch f.Family {
	case "erasure_restore_audits":
		m.Ordinal = p[0].(int64)
		if err := erasureBasisBoundedRow(ctx, tx, `SELECT count(*),coalesce(max(max(length(CAST(actor AS BLOB)),length(CAST(audit_id AS BLOB)),length(CAST(core_id AS BLOB)),length(CAST(snapshot_sha256 AS BLOB)),length(CAST(head_hash AS BLOB)),length(CAST(disposition AS BLOB)))),0) FROM erasure_restore_audits WHERE ordinal=?`, 1024, m.Ordinal); err != nil {
			return nil, err
		}
		if err := tx.QueryRowContext(ctx, `SELECT audit_id,core_id,snapshot_sha256,snapshot_cutoff,head_sequence,head_hash,disposition,actor,authorization_revision,restored_at FROM erasure_restore_audits WHERE ordinal=?`, m.Ordinal).Scan(&m.AuditID, &m.CoreID, &m.SnapshotSHA, &m.SnapshotCutoff, &m.HeadSequence, &m.HeadHash, &m.Disposition, &m.Actor, &m.AuthorizationRevision, &m.At); err != nil {
			return nil, err
		}
		if m.Ordinal < 1 || domain.ValidateID(m.AuditID) != nil || domain.ValidateID(m.CoreID) != nil || !validSHA256(m.SnapshotSHA) || !validSHA256(m.HeadHash) || m.SnapshotCutoff < 0 || m.HeadSequence < 0 || m.AuthorizationRevision < 1 || m.At < 1 || len(m.Actor) < 1 || len(m.Actor) > 1024 || (m.Disposition != "verified" && m.Disposition != "unknown") || (m.Disposition == "verified" && m.SnapshotCutoff > m.HeadSequence) {
			return nil, errErasureBasisLedger
		}
		if err := erasureBasisLedgerBool(ctx, tx, `SELECT EXISTS(SELECT 1 FROM core_metadata WHERE singleton=1 AND core_id=?) AND EXISTS(SELECT 1 FROM authorization_events WHERE revision=?)`, m.CoreID, m.AuthorizationRevision); err != nil {
			return nil, err
		}
		if err := erasureBasisLedgerAdd(ctx, f, "core_id", "core_metadata", 0, int64(1)); err != nil {
			return nil, err
		}
		if err := erasureBasisLedgerAdd(ctx, f, "authorization_revision", "authorization_events", m.AuthorizationRevision, m.AuthorizationRevision); err != nil {
			return nil, err
		}
		if m.HeadSequence == 0 {
			if m.HeadHash != erasureJournalZero {
				return nil, errErasureBasisLedger
			}
		} else {
			if err := erasureBasisLedgerBool(ctx, tx, `SELECT EXISTS(SELECT 1 FROM erasure_restore_history WHERE sequence=? AND entry_hash=?)`, m.HeadSequence, m.HeadHash); err != nil {
				return nil, err
			}
			if err := erasureBasisLedgerAdd(ctx, f, "head_sequence", "erasure_restore_history", 0, m.HeadSequence); err != nil {
				return nil, err
			}
		}
		if m.Ordinal > 1 {
			if err := erasureBasisLedgerBool(ctx, tx, `SELECT EXISTS(SELECT 1 FROM erasure_restore_audits WHERE ordinal=?)`, m.Ordinal-1); err != nil {
				return nil, err
			}
			if err := erasureBasisLedgerAdd(ctx, f, "predecessor", "erasure_restore_audits", 0, m.Ordinal-1); err != nil {
				return nil, err
			}
		}
		if err := erasureBasisLedgerBool(ctx, tx, `SELECT NOT EXISTS(SELECT 1 FROM erasure_restore_history h WHERE h.audit_id=? AND (SELECT count(*) FROM erasure_restore_roots r WHERE r.history_sequence=h.sequence)!=json_array_length(h.envelope,'$.receipt.targets')) AND NOT EXISTS(SELECT 1 FROM erasure_restore_closures c WHERE c.audit_id=? AND c.snapshot_sha256!=?)`, m.AuditID, m.AuditID, m.SnapshotSHA); err != nil {
			return nil, err
		}
	case "erasure_restore_history":
		m.Sequence = p[0].(int64)
		if err := erasureBasisBoundedRow(ctx, tx, `SELECT count(*),coalesce(max(max(length(CAST(envelope AS BLOB)),length(CAST(receipt_id AS BLOB)),length(CAST(core_id AS BLOB)),length(CAST(previous_hash AS BLOB)),length(CAST(entry_hash AS BLOB)),length(CAST(audit_id AS BLOB)))),0) FROM erasure_restore_history WHERE sequence=?`, 16384, m.Sequence); err != nil {
			return nil, err
		}
		var raw string
		if err := tx.QueryRowContext(ctx, `SELECT receipt_id,core_id,envelope,previous_hash,entry_hash,audit_id FROM erasure_restore_history WHERE sequence=?`, m.Sequence).Scan(&m.ReceiptID, &m.CoreID, &raw, &m.PreviousHash, &m.EntryHash, &m.AuditID); err != nil {
			return nil, err
		}
		// Decode retained canonical bytes only. OriginalAdmissionAvailable remains false:
		// an anchor and matching digests do not establish historical issuer authority.
		env, err := decodeErasureOriginalJournalEnvelope(raw)
		if err != nil {
			return nil, err
		}
		m.EnvelopeHash = knowledgeHash([]byte(raw))
		if m.Sequence != env.Receipt.Sequence || m.ReceiptID != env.Receipt.ReceiptID || m.CoreID != env.Receipt.CoreID || !validSHA256(m.PreviousHash) || erasureJournalDigest(m.PreviousHash, raw) != m.EntryHash {
			return nil, errErasureBasisLedger
		}
		if m.Sequence == 1 {
			if m.PreviousHash != erasureJournalZero {
				return nil, errErasureBasisLedger
			}
		} else {
			if err = erasureBasisLedgerBool(ctx, tx, `SELECT EXISTS(SELECT 1 FROM erasure_restore_history WHERE sequence=? AND entry_hash=?)`, m.Sequence-1, m.PreviousHash); err != nil {
				return nil, err
			}
			if err = erasureBasisLedgerAdd(ctx, f, "predecessor", "erasure_restore_history", 0, m.Sequence-1); err != nil {
				return nil, err
			}
		}
		if err = erasureBasisLedgerAuditLink(ctx, tx, f, m.AuditID); err != nil {
			return nil, err
		}
		if err = erasureBasisLedgerBool(ctx, tx, `SELECT EXISTS(SELECT 1 FROM core_metadata WHERE singleton=1 AND core_id=?)`, m.CoreID); err != nil {
			return nil, err
		}
		if err = erasureBasisLedgerAdd(ctx, f, "core_id", "core_metadata", 0, int64(1)); err != nil {
			return nil, err
		}
		var count int
		if err = tx.QueryRowContext(ctx, `SELECT count(*) FROM erasure_restore_roots WHERE history_sequence=?`, m.Sequence).Scan(&count); err != nil {
			return nil, err
		}
		if count != len(env.Receipt.Targets) {
			return nil, errErasureBasisLedger
		}
		for _, target := range env.Receipt.Targets {
			if err = erasureBasisLedgerBool(ctx, tx, `SELECT EXISTS(SELECT 1 FROM erasure_restore_roots WHERE target_kind=? AND target_id=? AND expected_revision=? AND history_sequence=?)`, target.Kind, target.ID, target.ExpectedRevision, m.Sequence); err != nil {
				return nil, err
			}
			if err = erasureBasisLedgerAdd(ctx, f, "targets", "erasure_restore_roots", 0, target.Kind, target.ID); err != nil {
				return nil, err
			}
		}
	case "erasure_restore_roots":
		m.TargetKind, m.TargetID = p[0].(string), p[1].(string)
		if err := erasureBasisBoundedRow(ctx, tx, `SELECT count(*),0 FROM erasure_restore_roots WHERE target_kind=? AND target_id=?`, 0, p...); err != nil {
			return nil, err
		}
		if err := tx.QueryRowContext(ctx, `SELECT expected_revision,history_sequence FROM erasure_restore_roots WHERE target_kind=? AND target_id=?`, p...).Scan(&m.ExpectedRevision, &m.Sequence); err != nil {
			return nil, err
		}
		if domain.ValidateID(m.TargetID) != nil || m.ExpectedRevision < 1 || m.Sequence < 1 || (m.TargetKind != "atom" && m.TargetKind != "source_root" && m.TargetKind != "working_context" && m.TargetKind != "procedure") || (m.TargetKind == "source_root" && m.ExpectedRevision > 1024) {
			return nil, errErasureBasisLedger
		}
		if err := erasureBasisBoundedRow(ctx, tx, `SELECT count(*),coalesce(max(length(CAST(envelope AS BLOB))),0) FROM erasure_restore_history WHERE sequence=?`, 16384, m.Sequence); err != nil {
			return nil, err
		}
		if err := erasureBasisLedgerBool(ctx, tx, `SELECT EXISTS(SELECT 1 FROM erasure_restore_history h,json_each(h.envelope,'$.receipt.targets') t WHERE h.sequence=? AND json_extract(t.value,'$.kind')=? AND json_extract(t.value,'$.id')=? AND json_extract(t.value,'$.expected_revision')=?)`, m.Sequence, m.TargetKind, m.TargetID, m.ExpectedRevision); err != nil {
			return nil, err
		}
		if err := erasureBasisLedgerAdd(ctx, f, "history_sequence", "erasure_restore_history", 0, m.Sequence); err != nil {
			return nil, err
		}
	case "erasure_restore_closures":
		m.Sequence = p[0].(int64)
		if err := erasureBasisBoundedRow(ctx, tx, `SELECT count(*),coalesce(max(max(length(CAST(receipt_id AS BLOB)),length(CAST(command_id AS BLOB)),length(CAST(original_hash AS BLOB)),length(CAST(snapshot_sha256 AS BLOB)),length(CAST(audit_id AS BLOB)))),0) FROM erasure_restore_closures WHERE history_sequence=?`, 64, m.Sequence); err != nil {
			return nil, err
		}
		if err := tx.QueryRowContext(ctx, `SELECT receipt_id,command_id,original_hash,snapshot_sha256,audit_id FROM erasure_restore_closures WHERE history_sequence=?`, m.Sequence).Scan(&m.ReceiptID, &m.CommandID, &m.OriginalHash, &m.SnapshotSHA, &m.AuditID); err != nil {
			return nil, err
		}
		if m.Sequence < 1 || domain.ValidateID(m.ReceiptID) != nil || domain.ValidateID(m.CommandID) != nil || !validSHA256(m.OriginalHash) || !validSHA256(m.SnapshotSHA) {
			return nil, errErasureBasisLedger
		}
		if err := erasureBasisLedgerBool(ctx, tx, `SELECT EXISTS(SELECT 1 FROM erasure_restore_history h JOIN erasure_receipts r ON r.sequence=h.sequence JOIN erasure_restore_audits a ON a.audit_id=? WHERE h.sequence=? AND h.entry_hash=? AND r.receipt_id=? AND r.command_id=? AND r.core_id=h.core_id AND a.snapshot_sha256=?)`, m.AuditID, m.Sequence, m.OriginalHash, m.ReceiptID, m.CommandID, m.SnapshotSHA); err != nil {
			return nil, err
		}
		if err := erasureBasisLedgerAuditLink(ctx, tx, f, m.AuditID); err != nil {
			return nil, err
		}
		if err := erasureBasisLedgerAdd(ctx, f, "history_sequence", "erasure_restore_history", 0, m.Sequence); err != nil {
			return nil, err
		}
		if err := erasureBasisLedgerReceiptLink(ctx, tx, f, m.ReceiptID); err != nil {
			return nil, err
		}
	default:
		return nil, errErasureBasisLedger
	}
	return m, nil
}

func captureErasureBasisLedger(ctx context.Context, tx *sql.Tx, family, key string) (erasureBasisSourceFact, error) {
	var reader erasureBasisReader
	if tx != nil {
		reader = erasureBasisSQLTx{tx: tx}
	}
	return captureErasureBasisLedgerUsing(ctx, reader, family, key)
}
