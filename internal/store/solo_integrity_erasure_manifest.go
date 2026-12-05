package store

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding"
	"encoding/hex"
	"encoding/json"
	"hash"
	"slices"

	"github.com/ajadi/quipu3/internal/domain"
	"github.com/ajadi/quipu3/internal/scopepolicy"
)

// SoloIntegrityErasureCursor is trusted only through the admitted immutable
// page chain and its artifact identity. A hash state is not a cursor MAC.
// Comparable zero values preserve the bytes of retained v1 pages.
type SoloIntegrityErasureCursor struct {
	Version           uint8  `json:"version"`
	ReceiptSequence   int64  `json:"receipt_sequence"`
	ReceiptID         string `json:"receipt_id"`
	Stage             uint8  `json:"stage"`
	WorkOrdinal       int64  `json:"work_ordinal"`
	LastKind          string `json:"last_kind,omitempty"`
	LastID            string `json:"last_id,omitempty"`
	LastRevision      int64  `json:"last_revision,omitempty"`
	LastChildKind     string `json:"last_child_kind,omitempty"`
	LastChildID       string `json:"last_child_id,omitempty"`
	LastChildRevision int64  `json:"last_child_revision,omitempty"`
	RootCount         int    `json:"root_count"`
	ObjectCount       int    `json:"object_count"`
	EdgeCount         int    `json:"edge_count"`
	AuthorityCount    int    `json:"authority_count"`
	HashState         string `json:"hash_state"`
}

func soloIntegrityErasureCursorValid(c SoloIntegrityScanCursor) bool {
	v := c.Erasure
	if v.Version == 0 {
		return v == (SoloIntegrityErasureCursor{})
	}
	if c.Phase != "erasure_receipts" || c.After < 0 || c.Generation != 0 || c.PendingState != (SoloIntegrityPendingStateCursor{}) ||
		v.Version != 1 || v.ReceiptSequence <= c.After || domain.ValidateID(v.ReceiptID) != nil ||
		v.Stage < 1 || v.Stage > 8 || v.WorkOrdinal < 1 || v.RootCount < 0 || v.RootCount > domain.ErasureMaxTargets ||
		v.ObjectCount < 0 || v.ObjectCount > domain.ErasureMaxObjects || v.EdgeCount < 0 || v.EdgeCount > domain.ErasureMaxEdges ||
		v.AuthorityCount < 0 || v.AuthorityCount > domain.ErasureMaxObjects || len(v.LastKind) > 48 || len(v.LastID) > 256 ||
		len(v.LastChildKind) > 48 || len(v.LastChildID) > 256 || v.LastRevision < 0 || v.LastChildRevision < 0 {
		return false
	}
	if (v.LastKind == "") != (v.LastID == "") || (v.LastID == "") != (v.LastRevision == 0) ||
		(v.Stage != 6 && (v.LastChildKind != "" || v.LastChildID != "" || v.LastChildRevision != 0)) ||
		(v.Stage == 6 && ((v.LastChildKind == "") != (v.LastID == "") || (v.LastChildID == "") != (v.LastID == "") || (v.LastChildRevision == 0) != (v.LastID == ""))) {
		return false
	}
	if v.Stage <= 4 && (v.ObjectCount != 0 || v.EdgeCount != 0 || v.AuthorityCount != 0) ||
		v.Stage == 5 && (v.EdgeCount != 0 || v.AuthorityCount != 0) || v.Stage == 6 && v.AuthorityCount != 0 ||
		v.Stage >= 6 && v.ObjectCount < 1 || v.Stage == 8 && v.AuthorityCount < 1 {
		return false
	}
	if v.Stage == 5 && ((v.ObjectCount == 0) != (v.LastID == "")) ||
		v.Stage == 6 && ((v.EdgeCount == 0) != (v.LastID == "")) ||
		v.Stage == 7 && ((v.AuthorityCount == 0) != (v.LastID == "")) || v.Stage == 8 && v.LastID != "" {
		return false
	}
	_, err := soloErasureManifestHash(v.HashState)
	return err == nil
}

// The caller still checks page findings, budget and phase coverage. This helper
// checks only the admitted cursor's progression, not arbitrary cursor authority.
func soloIntegrityErasureCursorTransition(before, next SoloIntegrityScanCursor) bool {
	if !soloIntegrityErasureCursorValid(before) || !soloIntegrityErasureCursorValid(next) {
		return false
	}
	a, b := before.Erasure, next.Erasure
	if a.Version == 0 {
		return b.Version == 1 && next.After == before.After && b.WorkOrdinal == 1 && b.Stage == 1
	}
	if b.Version == 0 {
		return next.Phase == before.Phase && next.After == a.ReceiptSequence
	}
	base := before.Phase == next.Phase && before.After == next.After && a.ReceiptSequence == b.ReceiptSequence && a.ReceiptID == b.ReceiptID &&
		b.WorkOrdinal == a.WorkOrdinal+1 && b.Stage >= a.Stage && b.Stage <= a.Stage+1 &&
		b.RootCount >= a.RootCount && b.RootCount <= a.RootCount+1 && b.ObjectCount >= a.ObjectCount && b.ObjectCount <= a.ObjectCount+1 &&
		b.EdgeCount >= a.EdgeCount && b.EdgeCount <= a.EdgeCount+1 && b.AuthorityCount >= a.AuthorityCount && b.AuthorityCount <= a.AuthorityCount+1
	if !base {
		return false
	}
	if b.Stage != a.Stage {
		if b.RootCount != a.RootCount || b.ObjectCount != a.ObjectCount || b.EdgeCount != a.EdgeCount || b.AuthorityCount != a.AuthorityCount || b.LastID != "" {
			return false
		}
		h, err := soloErasureManifestHash(a.HashState)
		if err != nil {
			return false
		}
		switch a.Stage {
		case 5:
			h.Write([]byte(`],"edges":[`))
		case 6:
			h.Write([]byte(`],"authorities":[`))
		case 7:
			h.Write([]byte(`]}`))
		}
		want := a
		if soloErasureManifestSave(&want, h) != nil {
			return false
		}
		return b.HashState == want.HashState
	}
	if a.Stage <= 4 {
		kinds := []string{"", "atom", "source_root", "working_context", "procedure"}
		return b.RootCount == a.RootCount+1 && b.ObjectCount == a.ObjectCount && b.EdgeCount == a.EdgeCount && b.AuthorityCount == a.AuthorityCount && b.HashState == a.HashState && b.LastKind == kinds[a.Stage] && b.LastID > a.LastID
	}
	if a.Stage == 8 || b.RootCount != a.RootCount {
		return false
	}
	countDelta := b.ObjectCount - a.ObjectCount + b.EdgeCount - a.EdgeCount + b.AuthorityCount - a.AuthorityCount
	if countDelta != 1 {
		return false
	}
	if a.Stage == 5 && b.ObjectCount != a.ObjectCount+1 || a.Stage == 6 && b.EdgeCount != a.EdgeCount+1 || a.Stage == 7 && b.AuthorityCount != a.AuthorityCount+1 {
		return false
	}
	return soloErasureManifestCompare(a, b) < 0
}

func soloErasureManifestCompare(a, b SoloIntegrityErasureCursor) int {
	for _, pair := range [][2]string{{a.LastKind, b.LastKind}, {a.LastID, b.LastID}} {
		if pair[0] < pair[1] {
			return -1
		}
		if pair[0] > pair[1] {
			return 1
		}
	}
	if a.LastRevision < b.LastRevision {
		return -1
	}
	if a.LastRevision > b.LastRevision {
		return 1
	}
	for _, pair := range [][2]string{{a.LastChildKind, b.LastChildKind}, {a.LastChildID, b.LastChildID}} {
		if pair[0] < pair[1] {
			return -1
		}
		if pair[0] > pair[1] {
			return 1
		}
	}
	if a.LastChildRevision < b.LastChildRevision {
		return -1
	}
	if a.LastChildRevision > b.LastChildRevision {
		return 1
	}
	return 0
}

func soloErasureManifestHash(state string) (hash.Hash, error) {
	h := sha256.New()
	if len(state) != 216 {
		return nil, soloIntegrityScanFailure()
	}
	raw, err := hex.DecodeString(state)
	if err != nil {
		return nil, soloIntegrityScanFailure()
	}
	if err = h.(encoding.BinaryUnmarshaler).UnmarshalBinary(raw); err != nil {
		return nil, soloIntegrityScanFailure()
	}
	canonical, err := h.(encoding.BinaryMarshaler).MarshalBinary()
	if err != nil || hex.EncodeToString(canonical) != state {
		return nil, soloIntegrityScanFailure()
	}
	return h, nil
}

func soloErasureManifestSave(v *SoloIntegrityErasureCursor, h hash.Hash) error {
	raw, err := h.(encoding.BinaryMarshaler).MarshalBinary()
	if err == nil {
		v.HashState = hex.EncodeToString(raw)
	}
	return err
}

// Scalar next-row gates never hydrate unbounded retained text. Each gate and
// each subsequent materialization is counted as a physical row read, including
// repeated reads of the same row. Point dependencies are separately counted.
func soloErasureManifestNext(ctx context.Context, conn *sql.Conn, result *SoloIntegrityWorkerResult, query string, args ...any) (int64, error) {
	var row int64
	var bounded bool
	err := conn.QueryRowContext(ctx, query, args...).Scan(&row, &bounded)
	if err == sql.ErrNoRows {
		return 0, nil
	}
	if err != nil {
		return 0, err
	}
	result.CheckedRows++
	if !bounded {
		return 0, soloIntegrityScanFailure()
	}
	return row, nil
}

func soloErasureManifestResetKey(v *SoloIntegrityErasureCursor) {
	v.LastKind = ""
	v.LastID = ""
	v.LastRevision = 0
	v.LastChildKind = ""
	v.LastChildID = ""
	v.LastChildRevision = 0
}

func soloErasureManifestAppend(h hash.Hash, count int, value any) error {
	raw, err := json.Marshal(value)
	// Native memberships are at most 16KiB. JSON escaping can expand one
	// input byte to six bytes; this bound preserves every admitted row.
	if err != nil || len(raw) > 6*16384+2048 {
		return soloIntegrityScanFailure()
	}
	if count > 0 {
		h.Write([]byte(","))
	}
	h.Write(raw)
	return nil
}

// Each successful call admits one unit or one stage boundary. This binds the
// complete canonical manifest and the existing retained roots/authority/GC
// predicates. Original admission authorization and physical copy proofs remain
// distinct coverage; the root scanner supplies the separate physical inventory.
func soloIntegrityScanErasureManifest(ctx context.Context, conn *sql.Conn, cursor SoloIntegrityScanCursor, result *SoloIntegrityWorkerResult) (retErr error) {
	defer func() {
		if retErr != nil {
			*result = SoloIntegrityWorkerResult{}
		}
	}()
	if err := ctx.Err(); err != nil {
		return err
	}
	if cursor.Phase != "erasure_receipts" || cursor.After < 0 || cursor.Generation != 0 ||
		cursor.PendingState != (SoloIntegrityPendingStateCursor{}) || !soloIntegrityErasureCursorValid(cursor) {
		return soloIntegrityScanFailure()
	}
	v := cursor.Erasure
	query := `SELECT sequence,length(CAST(core_id AS BLOB))<=36 AND length(CAST(receipt_id AS BLOB))<=36 AND length(CAST(command_id AS BLOB))<=36 AND length(CAST(policy_id AS BLOB))<=64 AND length(CAST(principal AS BLOB))<=512 AND length(CAST(command_fingerprint AS BLOB))<=64 AND length(CAST(closure_fingerprint AS BLOB))<=64 FROM erasure_receipts WHERE sequence>? ORDER BY sequence LIMIT 1`
	args := []any{cursor.After}
	if v.Version != 0 {
		query = `SELECT sequence,length(CAST(core_id AS BLOB))<=36 AND length(CAST(receipt_id AS BLOB))<=36 AND length(CAST(command_id AS BLOB))<=36 AND length(CAST(policy_id AS BLOB))<=64 AND length(CAST(principal AS BLOB))<=512 AND length(CAST(command_fingerprint AS BLOB))<=64 AND length(CAST(closure_fingerprint AS BLOB))<=64 FROM erasure_receipts WHERE sequence=?`
		args = []any{v.ReceiptSequence}
	}
	seq, err := soloErasureManifestNext(ctx, conn, result, query, args...)
	if err != nil {
		return err
	}
	if seq == 0 {
		if v.Version != 0 {
			return soloIntegrityScanFailure()
		}
		result.Completed = []string{"erasure_manifest_bindings_v1", "erasure_sealed_closure_bindings"}
		result.Next = &SoloIntegrityScanCursor{Phase: "retention_erasure_inventory"}
		return nil
	}
	var r domain.ErasureReceipt
	var principal, fingerprint string
	var targets int
	var recorded int64
	err = conn.QueryRowContext(ctx, `SELECT sequence,version,core_id,receipt_id,command_id,policy_id,policy_version,policy_epoch,target_count,object_count,edge_count,closure_fingerprint,recorded_at,principal,command_fingerprint FROM erasure_receipts WHERE sequence=?`, seq).Scan(&r.Sequence, &r.Version, &r.CoreID, &r.ReceiptID, &r.CommandID, &r.PolicyID, &r.PolicyVersion, &r.PolicyEpoch, &targets, &r.ObjectCount, &r.EdgeCount, &r.ClosureFingerprint, &recorded, &principal, &fingerprint)
	if err != nil {
		return err
	}
	result.CheckedRows++
	valid := r.Version == 1 && domain.ValidateID(r.CoreID) == nil && domain.ValidateID(r.ReceiptID) == nil && domain.ValidateID(r.CommandID) == nil && r.PolicyID == domain.ErasurePolicy && r.PolicyVersion == 1 && r.PolicyEpoch > 0 && recorded > 0 && scopepolicy.Text(principal) && validSHA256(fingerprint) && validSHA256(r.ClosureFingerprint) && targets >= 1 && targets <= domain.ErasureMaxTargets && r.ObjectCount >= 1 && r.ObjectCount <= domain.ErasureMaxObjects && r.EdgeCount >= 0 && r.EdgeCount <= domain.ErasureMaxEdges
	if v.Version != 0 {
		valid = valid && r.ReceiptID == v.ReceiptID && v.RootCount <= targets && v.ObjectCount <= r.ObjectCount && v.EdgeCount <= r.EdgeCount
	}
	finish := func() { result.Next = &SoloIntegrityScanCursor{Phase: "erasure_receipts", After: r.Sequence} }
	bad := func() {
		result.Findings = append(result.Findings, SoloIntegrityFinding{Code: "erasure_receipt_binding", Row: r.Sequence})
		finish()
	}
	if !valid {
		bad()
		return nil
	}
	if v.Version == 0 {
		var coreOK bool
		if err = conn.QueryRowContext(ctx, `SELECT core_id=? FROM core_metadata WHERE singleton=1`, r.CoreID).Scan(&coreOK); err != nil {
			return err
		}
		result.CheckedRows++
		if !coreOK {
			bad()
			return nil
		}
		v = SoloIntegrityErasureCursor{Version: 1, ReceiptSequence: r.Sequence, ReceiptID: r.ReceiptID, Stage: 1, WorkOrdinal: 1}
		h := sha256.New()
		h.Write([]byte(`{"objects":[`))
		if err = soloErasureManifestSave(&v, h); err != nil {
			return err
		}
		result.Next = &SoloIntegrityScanCursor{Phase: cursor.Phase, After: cursor.After, Erasure: v}
		return nil
	}
	h, err := soloErasureManifestHash(v.HashState)
	if err != nil {
		return err
	}
	switch v.Stage {
	case 1, 2, 3, 4:
		valid, err = soloErasureManifestRoot(ctx, conn, &v, r, result)
	case 5:
		valid, err = soloErasureManifestObject(ctx, conn, &v, h, result)
		if valid && v.Stage == 6 {
			valid = v.ObjectCount == r.ObjectCount
		}
	case 6:
		valid, err = soloErasureManifestEdge(ctx, conn, &v, h, result)
		if valid && v.Stage == 7 {
			valid = v.EdgeCount == r.EdgeCount
		}
	case 7:
		valid, err = soloErasureManifestAuthority(ctx, conn, &v, h, result)
	case 8:
		var gc bool
		err = conn.QueryRowContext(ctx, `SELECT revision>0 AND phase IN ('payloads','compact','backups','complete') AND payload_rows_done>=0 AND payload_bytes_removed>=0 AND updated_at>0 AND pending_reason IN ('none','busy','budget','disk_full','io','backup_horizon_unknown') AND (free_pages IS NULL OR free_pages>=0) AND (wal_bytes IS NULL OR wal_bytes>=0) AND (backup_expiry_at IS NULL OR backup_expiry_at>0) AND (phase!='complete' OR (pending_reason='none' AND free_pages=0 AND wal_bytes=0 AND backup_expiry_at<=updated_at)) FROM erasure_gc WHERE receipt_id=?`, r.ReceiptID).Scan(&gc)
		if err == sql.ErrNoRows {
			err = nil
			gc = false
		} else if err == nil {
			result.CheckedRows++
		}
		valid = gc && v.RootCount == targets && v.ObjectCount == r.ObjectCount && v.EdgeCount == r.EdgeCount && v.AuthorityCount >= 1 && hex.EncodeToString(h.Sum(nil)) == r.ClosureFingerprint
		if err != nil {
			return err
		}
		if !valid {
			bad()
		} else {
			finish()
		}
		return ctx.Err()
	}
	if err != nil {
		return err
	}
	if !valid {
		bad()
		return ctx.Err()
	}
	v.WorkOrdinal++
	if err = soloErasureManifestSave(&v, h); err != nil {
		return err
	}
	result.Next = &SoloIntegrityScanCursor{Phase: cursor.Phase, After: cursor.After, Erasure: v}
	return ctx.Err()
}

func soloErasureManifestRoot(ctx context.Context, conn *sql.Conn, v *SoloIntegrityErasureCursor, r domain.ErasureReceipt, result *SoloIntegrityWorkerResult) (bool, error) {
	tables := []string{"", "erasure_atom_roots", "erasure_source_roots", "erasure_working_context_roots", "erasure_procedure_roots"}
	columns := []string{"", "atom_id", "source_receipt_id", "context_id", "candidate_id"}
	kinds := []string{"", "atom", "source_root", "working_context", "procedure"}
	revs := []string{"", "expected_revision", "expected_version", "expected_revision", "expected_revision"}
	table, col, rev, kind := tables[v.Stage], columns[v.Stage], revs[v.Stage], kinds[v.Stage]
	gate := `SELECT rowid,length(CAST(` + col + ` AS BLOB))<=36`
	if v.Stage == 2 {
		gate += ` AND length(CAST(assertion_id AS BLOB))<=36`
	}
	gate += ` FROM ` + table + ` WHERE receipt_id=? AND ` + col + `>? ORDER BY ` + col + ` LIMIT 1`
	row, err := soloErasureManifestNext(ctx, conn, result, gate, v.ReceiptID, v.LastID)
	if err != nil {
		return false, err
	}
	if row == 0 {
		v.Stage++
		soloErasureManifestResetKey(v)
		return true, nil
	}
	var t domain.ErasureTarget
	var assertion string
	t.Kind = kind
	if v.Stage == 2 {
		err = conn.QueryRowContext(ctx, `SELECT `+col+`,`+rev+`,assertion_id FROM `+table+` WHERE rowid=?`, row).Scan(&t.ID, &t.ExpectedRevision, &assertion)
	} else {
		err = conn.QueryRowContext(ctx, `SELECT `+col+`,`+rev+` FROM `+table+` WHERE rowid=?`, row).Scan(&t.ID, &t.ExpectedRevision)
	}
	if err != nil {
		return false, err
	}
	result.CheckedRows++
	normalized, err := domain.NormalizeErasure(domain.ErasureRequest{Version: r.Version, CommandID: r.CommandID, PolicyID: r.PolicyID, PolicyVersion: r.PolicyVersion, Targets: []domain.ErasureTarget{t}})
	if err != nil || normalized.Targets[0].ID != t.ID || v.RootCount >= domain.ErasureMaxTargets {
		return false, nil
	}
	var dependency bool
	switch v.Stage {
	case 1:
		err = conn.QueryRowContext(ctx, `SELECT 1 FROM events WHERE atom_id=? AND atom_revision=? LIMIT 1`, t.ID, t.ExpectedRevision).Scan(&dependency)
	case 2:
		err = conn.QueryRowContext(ctx, `SELECT 1 FROM assertion_versions WHERE assertion_id=? AND version=?`, assertion, t.ExpectedRevision).Scan(&dependency)
		if err == nil {
			result.CheckedRows++
			err = conn.QueryRowContext(ctx, `SELECT evidence_id=? FROM assertion_versions WHERE assertion_id=? AND version=1`, t.ID, assertion).Scan(&dependency)
		}
	case 3:
		err = conn.QueryRowContext(ctx, `SELECT 1 FROM working_context_versions WHERE context_id=? AND revision=?`, t.ID, t.ExpectedRevision).Scan(&dependency)
	case 4:
		err = conn.QueryRowContext(ctx, `SELECT 1 FROM procedure_versions WHERE candidate_id=? AND revision=?`, t.ID, t.ExpectedRevision).Scan(&dependency)
	}
	if err == sql.ErrNoRows {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	result.CheckedRows++
	if !dependency {
		return false, nil
	}
	v.RootCount++
	v.LastKind = t.Kind
	v.LastID = t.ID
	v.LastRevision = t.ExpectedRevision
	return true, nil
}

func soloErasureManifestObject(ctx context.Context, conn *sql.Conn, v *SoloIntegrityErasureCursor, h hash.Hash, result *SoloIntegrityWorkerResult) (bool, error) {
	row, err := soloErasureManifestNext(ctx, conn, result, `SELECT rowid,length(CAST(object_kind AS BLOB))<=48 AND length(CAST(object_id AS BLOB))<=256 AND length(CAST(binding_hash AS BLOB))<=64 FROM erasure_objects WHERE receipt_id=? AND (object_kind,object_id,object_revision)>(?,?,?) ORDER BY object_kind,object_id,object_revision LIMIT 1`, v.ReceiptID, v.LastKind, v.LastID, v.LastRevision)
	if err != nil {
		return false, err
	}
	if row == 0 {
		h.Write([]byte(`],"edges":[`))
		v.Stage++
		soloErasureManifestResetKey(v)
		return true, nil
	}
	var o erasureObject
	if err = conn.QueryRowContext(ctx, `SELECT object_kind,object_id,object_revision,binding_hash FROM erasure_objects WHERE rowid=?`, row).Scan(&o.Kind, &o.ID, &o.Revision, &o.BindingHash); err != nil {
		return false, err
	}
	result.CheckedRows++
	if !soloIntegrityErasureCopyInventory(o.Kind, result) || !scopepolicy.Text(o.ID) || o.Revision < 1 || !validSHA256(o.BindingHash) || v.ObjectCount >= domain.ErasureMaxObjects {
		return false, nil
	}
	if err = soloErasureManifestAppend(h, v.ObjectCount, o); err != nil {
		return false, err
	}
	v.ObjectCount++
	v.LastKind = o.Kind
	v.LastID = o.ID
	v.LastRevision = o.Revision
	return true, nil
}

func soloErasureManifestEdge(ctx context.Context, conn *sql.Conn, v *SoloIntegrityErasureCursor, h hash.Hash, result *SoloIntegrityWorkerResult) (bool, error) {
	row, err := soloErasureManifestNext(ctx, conn, result, `SELECT rowid,length(CAST(parent_kind AS BLOB))<=48 AND length(CAST(parent_id AS BLOB))<=256 AND length(CAST(child_kind AS BLOB))<=48 AND length(CAST(child_id AS BLOB))<=256 FROM erasure_edges WHERE receipt_id=? AND (parent_kind,parent_id,parent_revision,child_kind,child_id,child_revision)>(?,?,?,?,?,?) ORDER BY parent_kind,parent_id,parent_revision,child_kind,child_id,child_revision LIMIT 1`, v.ReceiptID, v.LastKind, v.LastID, v.LastRevision, v.LastChildKind, v.LastChildID, v.LastChildRevision)
	if err != nil {
		return false, err
	}
	if row == 0 {
		h.Write([]byte(`],"authorities":[`))
		v.Stage++
		soloErasureManifestResetKey(v)
		return true, nil
	}
	var e erasureEdge
	if err = conn.QueryRowContext(ctx, `SELECT parent_kind,parent_id,parent_revision,child_kind,child_id,child_revision FROM erasure_edges WHERE rowid=?`, row).Scan(&e.From.Kind, &e.From.ID, &e.From.Revision, &e.To.Kind, &e.To.ID, &e.To.Revision); err != nil {
		return false, err
	}
	result.CheckedRows++
	for _, key := range []erasureObjectKey{e.From, e.To} {
		var found bool
		err = conn.QueryRowContext(ctx, `SELECT 1 FROM erasure_objects WHERE receipt_id=? AND object_kind=? AND object_id=? AND object_revision=?`, v.ReceiptID, key.Kind, key.ID, key.Revision).Scan(&found)
		if err == sql.ErrNoRows {
			return false, nil
		}
		if err != nil {
			return false, err
		}
		result.CheckedRows++
	}
	if v.EdgeCount >= domain.ErasureMaxEdges {
		return false, nil
	}
	if err = soloErasureManifestAppend(h, v.EdgeCount, e); err != nil {
		return false, err
	}
	v.EdgeCount++
	v.LastKind = e.From.Kind
	v.LastID = e.From.ID
	v.LastRevision = e.From.Revision
	v.LastChildKind = e.To.Kind
	v.LastChildID = e.To.ID
	v.LastChildRevision = e.To.Revision
	return true, nil
}

func soloErasureManifestAuthority(ctx context.Context, conn *sql.Conn, v *SoloIntegrityErasureCursor, h hash.Hash, result *SoloIntegrityWorkerResult) (bool, error) {
	row, err := soloErasureManifestNext(ctx, conn, result, `SELECT rowid,length(CAST(subject_kind AS BLOB))<=48 AND length(CAST(subject_id AS BLOB))<=36 AND length(CAST(memberships AS BLOB))<=16384 AND length(CAST(binding_hash AS BLOB))<=64 FROM erasure_authorities WHERE receipt_id=? AND (subject_kind,subject_id,subject_revision)>(?,?,?) ORDER BY subject_kind,subject_id,subject_revision LIMIT 1`, v.ReceiptID, v.LastKind, v.LastID, v.LastRevision)
	if err != nil {
		return false, err
	}
	if row == 0 {
		h.Write([]byte(`]}`))
		v.Stage++
		soloErasureManifestResetKey(v)
		return v.AuthorityCount >= 1, nil
	}
	var a erasureAuthority
	var members string
	if err = conn.QueryRowContext(ctx, `SELECT subject_kind,subject_id,subject_revision,memberships,binding_hash FROM erasure_authorities WHERE rowid=?`, row).Scan(&a.Kind, &a.ID, &a.Revision, &members, &a.BindingHash); err != nil {
		return false, err
	}
	result.CheckedRows++
	valid := json.Unmarshal([]byte(members), &a.Scopes) == nil && domain.ValidateID(a.ID) == nil && a.Revision > 0 && validSHA256(a.BindingHash)
	if a.Kind == "atom" {
		valid = valid && len(a.Scopes) == 0
		a.Scopes = nil
	} else {
		scopes, e := knowledgeScopes(members)
		valid = valid && e == nil && slices.Equal(scopes, a.Scopes)
	}
	raw, err := json.Marshal(struct {
		Subject erasureObjectKey `json:"subject"`
		Scopes  []string         `json:"scopes,omitempty"`
	}{a.erasureObjectKey, a.Scopes})
	if err != nil {
		return false, err
	}
	if !valid || knowledgeHash(raw) != a.BindingHash || v.AuthorityCount >= domain.ErasureMaxObjects {
		return false, nil
	}
	if err = soloErasureManifestAppend(h, v.AuthorityCount, a); err != nil {
		return false, err
	}
	v.AuthorityCount++
	v.LastKind = a.Kind
	v.LastID = a.ID
	v.LastRevision = a.Revision
	return true, nil
}
