package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"slices"

	"github.com/ajadi/quipu3/internal/domain"
)

type erasureCutoverDecision struct {
	Run, Source, Kind, LocalKey, Target, Digest string
	SourceRevision, TargetRevision              sql.NullInt64
}

type erasureCutoverReceipt struct {
	Origin, Table, LocalKey, Digest, SourceRefs string
}

func erasureCutoverID(kind string, parts ...string) string {
	raw, _ := json.Marshal(append([]string{"erasure:cutover:" + kind}, parts...))
	h := cutoverDigest(raw)
	return h[:8] + "-" + h[8:12] + "-8" + h[13:16] + "-a" + h[17:20] + "-" + h[20:32]
}

// An apply seal, rather than a declared target or evidence-only checkpoint,
// establishes that these source identities were adopted into this Core.
func erasureCutoverRun(ctx context.Context, tx *sql.Tx, run, core string) (bool, error) {
	var id, target, digest string
	var err error
	if run == "" {
		err = tx.QueryRowContext(ctx, `SELECT run_id,target_core_id,expected_manifest_digest FROM cutover_runs WHERE target_core_id=?`, core).Scan(&id, &target, &digest)
	} else {
		err = tx.QueryRowContext(ctx, `SELECT run_id,target_core_id,expected_manifest_digest FROM cutover_runs WHERE run_id=?`, run).Scan(&id, &target, &digest)
	}
	if err == sql.ErrNoRows && run == "" {
		return false, nil
	}
	if err != nil || !canonicalCutoverID(id) || target != core || !validSHA256(digest) {
		return false, erasureNotFound()
	}
	var seals, valid int
	if err = tx.QueryRowContext(ctx, `SELECT count(*),coalesce(sum(sequence=3 AND manifest_digest=?),0) FROM cutover_commits WHERE run_id=? AND kind='apply_seal'`, digest, id).Scan(&seals, &valid); err != nil {
		return false, err
	}
	if seals == 0 {
		return false, nil
	}
	if seals != 1 || valid != 1 {
		return false, erasureNotFound()
	}
	var commits, bound int
	if err = tx.QueryRowContext(ctx, `SELECT count(*),coalesce(sum(manifest_digest=? AND
	 ((sequence=1 AND kind='checkpoint') OR (sequence=2 AND kind='evidence_seal') OR (sequence=3 AND kind='apply_seal'))),0)
	 FROM cutover_commits WHERE run_id=?`, digest, id).Scan(&commits, &bound); err != nil {
		return false, err
	}
	if commits != 3 || bound != 3 {
		return false, erasureNotFound()
	}
	return true, nil
}

func erasureCutoverDecisionKey(ctx context.Context, tx *sql.Tx, run, source, kind, local string) (erasureCutoverDecision, error) {
	b := erasureCutoverDecision{Run: run, Source: source, Kind: kind, LocalKey: local}
	err := tx.QueryRowContext(ctx, `SELECT source_revision,target_key,target_revision,payload_digest,encoding_version FROM cutover_decisions
	 WHERE run_id=? AND source_id=? AND kind=? AND local_key=?`, run, source, kind, local)
	var encoding int
	if e := err.Scan(&b.SourceRevision, &b.Target, &b.TargetRevision, &b.Digest, &encoding); e != nil {
		return b, erasureNotFound()
	}
	if !canonicalCutoverID(run) || !canonicalCutoverID(source) || !canonicalCutoverID(b.Target) || !validSHA256(b.Digest) || encoding != 1 {
		return b, erasureNotFound()
	}
	if kind == "event" {
		if (b.SourceRevision.Valid && b.SourceRevision.Int64 < 1) || b.TargetRevision.Valid {
			return b, erasureNotFound()
		}
	} else if !b.SourceRevision.Valid || b.SourceRevision.Int64 < 1 || !b.TargetRevision.Valid || b.TargetRevision.Int64 != 1 {
		return b, erasureNotFound()
	}
	return b, nil
}

func (p *erasureSeeds) cutoverDecision(ctx context.Context, tx *sql.Tx, from erasureObjectKey, run, source, kind, local string) (erasureCutoverDecision, error) {
	b, err := erasureCutoverDecisionKey(ctx, tx, run, source, kind, local)
	if err != nil {
		return b, err
	}
	key, err := p.addObject("cutover_decision", erasureCutoverID("decision", run, source, kind, local), 1, b)
	if err == nil {
		err = p.addEdge(from, key)
	}
	return b, err
}

func cutoverSingleID(key string) (string, error) {
	var parts []string
	if len(key) > 64 || json.Unmarshal([]byte(key), &parts) != nil || len(parts) != 1 || !canonicalCutoverID(parts[0]) || cutoverImportKey(parts[0]) != key {
		return "", erasureNotFound()
	}
	return parts[0], nil
}

func cutoverReceiptReferences(ctx context.Context, tx *sql.Tx, b erasureCutoverReceipt) ([]cutoverReceiptReference, error) {
	if len(b.SourceRefs) > 256 || !validSHA256(b.Origin) || !validSHA256(b.Digest) {
		return nil, erasureNotFound()
	}
	var id string
	var revision sql.NullInt64
	err := tx.QueryRowContext(ctx, `SELECT source_atom_id,source_atom_revision FROM cutover_receipt_references
	 WHERE origin_id=? AND table_name=? AND local_key=?`, b.Origin, b.Table, b.LocalKey).Scan(&id, &revision)
	refs := []cutoverReceiptReference{}
	if err == nil {
		if !canonicalCutoverID(id) || (revision.Valid && revision.Int64 < 1) {
			return nil, erasureNotFound()
		}
		r := cutoverReceiptReference{ID: id}
		if revision.Valid {
			r.Revision = &revision.Int64
		}
		refs = append(refs, r)
	} else if err != sql.ErrNoRows {
		return nil, err
	}
	raw, _ := json.Marshal(refs)
	if string(raw) != b.SourceRefs {
		return nil, erasureNotFound()
	}
	var digest string
	var encoding int
	if err = tx.QueryRowContext(ctx, `SELECT payload_digest,encoding_version FROM cutover_receipts WHERE origin_id=? AND table_name=? AND local_key=?`, b.Origin, b.Table, b.LocalKey).Scan(&digest, &encoding); err != nil || digest != b.Digest || encoding != 2 {
		return nil, erasureNotFound()
	}
	return refs, nil
}

// Receipt revisions describe original atom/event state. Membership and guard
// revisions are separate counters and must never be treated as atom revisions.
func (p *erasureSeeds) cutoverOwnedReceipts(ctx context.Context, tx *sql.Tx, from erasureObjectKey, run, source, origin, atom string, sourceRevision int64) error {
	rows, err := tx.QueryContext(ctx, `SELECT p.origin_id,p.table_name,p.local_key,p.payload_digest,p.source_refs FROM cutover_receipt_reference_sets p
	 WHERE p.origin_id=?1 AND (EXISTS(SELECT 1 FROM cutover_receipt_references r WHERE r.origin_id=p.origin_id
	  AND r.table_name=p.table_name AND r.local_key=p.local_key AND r.source_atom_id=?2)
	 OR EXISTS(SELECT 1 FROM json_each(p.source_refs) r WHERE json_extract(r.value,'$.id')=?2))
	 ORDER BY p.table_name,p.local_key LIMIT ?3`, origin, atom, domain.ErasureMaxObjects+1)
	if err != nil {
		return err
	}
	var copies []erasureCutoverReceipt
	for rows.Next() {
		var b erasureCutoverReceipt
		if err = rows.Scan(&b.Origin, &b.Table, &b.LocalKey, &b.Digest, &b.SourceRefs); err != nil {
			break
		}
		copies = append(copies, b)
		if len(copies) > domain.ErasureMaxObjects {
			err = erasureBound()
			break
		}
	}
	if err == nil {
		err = rows.Err()
	}
	rows.Close()
	if err != nil {
		return err
	}
	foundAtom := false
	for _, b := range copies {
		refs, e := cutoverReceiptReferences(ctx, tx, b)
		if e != nil {
			return e
		}
		if len(refs) != 1 || refs[0].ID != atom || !slices.Contains([]string{"atoms", "events", "atom_tags", "atom_value_profiles", "atom_embeddings", "atom_vec_rows", "embedding_reindex_items", "atom_memberships", "membership_events", "object_guards"}, b.Table) {
			return erasureNotFound()
		}
		r := refs[0]
		versioned := slices.Contains([]string{"atoms", "events", "embedding_reindex_items"}, b.Table)
		if (r.Revision != nil) != versioned || (r.Revision != nil && *r.Revision > sourceRevision) {
			return erasureNotFound()
		}
		if b.Table == "atoms" {
			if b.LocalKey != cutoverImportKey(atom) || *r.Revision != sourceRevision {
				return erasureNotFound()
			}
			foundAtom = true
		}
		key, e := p.addObject("cutover_receipt", erasureCutoverID("receipt", b.Origin, b.Table, b.LocalKey), 1, b)
		if e != nil {
			return e
		}
		if e = p.addEdge(from, key); e != nil {
			return e
		}
		if b.Table == "events" {
			if _, e = cutoverSingleID(b.LocalKey); e != nil {
				return e
			}
			event, e := p.cutoverDecision(ctx, tx, key, run, source, "event", b.LocalKey)
			if e != nil {
				return e
			}
			if !event.SourceRevision.Valid || event.SourceRevision.Int64 != *r.Revision {
				return erasureNotFound()
			}
		}
	}
	if !foundAtom {
		return erasureNotFound()
	}
	return nil
}

// Resolve the source through its actual input and alias representative. A
// historical source ID is never resolved against the current atoms table.
func erasureCutoverOrigin(ctx context.Context, tx *sql.Tx, run, source string) (origin, core, history string, err error) {
	var alias, historyValue, coreValue sql.NullString
	var format, version int64
	var fingerprint string
	err = tx.QueryRowContext(ctx, `SELECT i.origin_id,i.alias_source_id,o.core_id,o.history_run_id,o.inventory_format,o.schema_version,o.fingerprint
	 FROM cutover_inputs i LEFT JOIN cutover_origins o ON o.origin_id=i.origin_id WHERE i.run_id=? AND i.source_id=?`, run, source).
		Scan(&origin, &alias, &coreValue, &historyValue, &format, &version, &fingerprint)
	if err != nil || !validSHA256(origin) || !validSHA256(fingerprint) || !slices.Contains([]int64{2, 3}, format) || version < 4 || version > cutoverMaxSourceSchema ||
		(coreValue.Valid != (version >= 6)) || (coreValue.Valid && !canonicalCutoverID(coreValue.String)) || (historyValue.Valid && (!canonicalCutoverID(historyValue.String) || version < 9)) ||
		origin != cutoverOriginID(format, version, coreValue.String, fingerprint) {
		return "", "", "", erasureNotFound()
	}
	if alias.Valid {
		var representative string
		var chained sql.NullString
		if !canonicalCutoverID(alias.String) || alias.String == source {
			return "", "", "", erasureNotFound()
		}
		err = tx.QueryRowContext(ctx, `SELECT origin_id,alias_source_id FROM cutover_inputs WHERE run_id=? AND source_id=?`, run, alias.String).Scan(&representative, &chained)
		if err != nil || representative != origin || chained.Valid {
			return "", "", "", erasureNotFound()
		}
	}
	return origin, coreValue.String, historyValue.String, nil
}

func (p *erasureSeeds) cutoverCopies(ctx context.Context, tx *sql.Tx, from erasureObjectKey) error {
	if !p.cutoverChecked {
		var missing int
		if err := tx.QueryRowContext(ctx, `SELECT EXISTS(
		 SELECT 1 FROM cutover_receipts r WHERE NOT EXISTS(SELECT 1 FROM cutover_receipt_reference_sets p
		  WHERE p.origin_id=r.origin_id AND p.table_name=r.table_name AND p.local_key=r.local_key)
		 UNION ALL SELECT 1 FROM cutover_receipt_reference_sets p WHERE NOT EXISTS(SELECT 1 FROM cutover_receipts r
		  WHERE p.origin_id=r.origin_id AND p.table_name=r.table_name AND p.local_key=r.local_key)
		 UNION ALL SELECT 1 FROM cutover_receipt_references r WHERE NOT EXISTS(SELECT 1 FROM cutover_receipt_reference_sets p
		  WHERE p.origin_id=r.origin_id AND p.table_name=r.table_name AND p.local_key=r.local_key))`).Scan(&missing); err != nil {
			return err
		}
		if missing != 0 {
			return erasureNotFound()
		}
		p.cutoverChecked = true
	}
	if from.Kind != "atom" {
		return nil
	}
	var core, run string
	if err := tx.QueryRowContext(ctx, `SELECT core_id FROM core_metadata WHERE singleton=1`).Scan(&core); err != nil {
		return err
	}
	if !canonicalCutoverID(core) {
		return erasureNotFound()
	}
	err := tx.QueryRowContext(ctx, `SELECT run_id FROM cutover_runs WHERE target_core_id=?`, core).Scan(&run)
	if err == sql.ErrNoRows {
		return nil
	}
	if err != nil {
		return err
	}
	type step struct {
		Run, Core, Atom string
		Depth           int
		Path            []string
	}
	queue := []step{{Run: run, Core: core, Atom: from.ID, Depth: 1}}
	seen := map[[2]string]bool{}
	for len(queue) > 0 {
		s := queue[0]
		queue = queue[1:]
		if err = ctx.Err(); err != nil {
			return err
		}
		if s.Depth > 32 || len(seen) > domain.ErasureMaxObjects {
			return erasureBound()
		}
		if slices.Contains(s.Path, s.Run) {
			return erasureNotFound()
		}
		identity := [2]string{s.Run, s.Atom}
		if seen[identity] {
			continue
		}
		seen[identity] = true
		applied, e := erasureCutoverRun(ctx, tx, s.Run, s.Core)
		if e != nil {
			return e
		}
		if !applied {
			continue
		}
		rows, e := tx.QueryContext(ctx, `SELECT DISTINCT coalesce(i.source_id,d.source_id),d.local_key FROM cutover_decisions d
		 LEFT JOIN cutover_inputs matched ON matched.run_id=d.run_id AND matched.source_id=d.source_id
		 LEFT JOIN cutover_inputs i ON i.run_id=d.run_id AND i.origin_id=matched.origin_id
		 WHERE d.run_id=? AND d.kind IN ('object','adoption') AND d.target_key=? ORDER BY 1,2 LIMIT ?`, s.Run, s.Atom, domain.ErasureMaxObjects+1)
		if e != nil {
			return e
		}
		var mappings [][2]string
		for rows.Next() {
			var m [2]string
			if e = rows.Scan(&m[0], &m[1]); e != nil {
				break
			}
			mappings = append(mappings, m)
			if len(mappings) > domain.ErasureMaxObjects {
				e = erasureBound()
				break
			}
		}
		if e == nil {
			e = rows.Err()
		}
		rows.Close()
		if e != nil {
			return e
		}
		for _, m := range mappings {
			atom, e := cutoverSingleID(m[1])
			if e != nil {
				return e
			}
			object, e := p.cutoverDecision(ctx, tx, from, s.Run, m[0], "object", m[1])
			if e != nil {
				return e
			}
			adoption, e := p.cutoverDecision(ctx, tx, from, s.Run, m[0], "adoption", m[1])
			if e != nil {
				return e
			}
			if object.Target != s.Atom || adoption.Target != s.Atom || object.SourceRevision != adoption.SourceRevision {
				return erasureNotFound()
			}
			origin, sourceCore, history, e := erasureCutoverOrigin(ctx, tx, s.Run, m[0])
			if e != nil {
				return e
			}
			if e = p.cutoverOwnedReceipts(ctx, tx, from, s.Run, m[0], origin, atom, object.SourceRevision.Int64); e != nil {
				return e
			}
			if history != "" {
				queue = append(queue, step{Run: history, Core: sourceCore, Atom: atom, Depth: s.Depth + 1, Path: append(slices.Clone(s.Path), s.Run)})
			}
		}
	}
	return nil
}
