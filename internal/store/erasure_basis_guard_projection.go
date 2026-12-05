package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"reflect"
	"sort"

	"github.com/ajadi/quipu3/internal/domain"
	"github.com/ajadi/quipu3/internal/scopepolicy"
)

type erasureBasisGuardReference struct {
	relation   string
	ordinal    int64
	family, id string
	revision   int64
	role       string
}
type erasureBasisGuardNative struct {
	exists   bool
	revision int64
	hash     string
	refs     []erasureBasisGuardReference
}

// Private normalized maintenance, not catalog enrollment. The SQL transaction owns
// rollback; admission covers exact canonical metadata before projection DML.
type guardProjectionSession struct {
	ctx                 context.Context
	exec                erasureBasisExecutor
	maxRows, maxBytes   int64
	usedRows, usedBytes int64
	admit               func(context.Context, erasureBasisExecutor, erasureBasisPublicationCost) error
	failure             error
}

func (d *guardProjectionSession) live() error {
	if d == nil || d.ctx == nil || d.exec == nil || d.admit == nil || d.maxRows < 1 || d.maxBytes < 8192 {
		return errErasureBasisMutationUnsupported
	}
	if d.failure != nil {
		return d.failure
	}
	return d.ctx.Err()
}
func (d *guardProjectionSession) fail(err error) error {
	if err != nil && d.failure == nil {
		d.failure = err
	}
	return err
}
func (d *guardProjectionSession) budget(rows, bytes int64) error {
	if rows < 0 || bytes < 0 || d.usedRows > d.maxRows || d.usedBytes > d.maxBytes || rows > d.maxRows-d.usedRows || bytes > d.maxBytes-d.usedBytes {
		return d.fail(errErasureBasisMutationBudget)
	}
	d.usedRows += rows
	d.usedBytes += bytes
	return nil
}
func (d *guardProjectionSession) native(id string) (erasureBasisGuardNative, error) {
	if err := d.live(); err != nil {
		return erasureBasisGuardNative{}, err
	}
	// The decoder reports a per-owner high-water reservation twice: before raw
	// hydration, then after decoding the exact reference count. Charge only the
	// increase, retaining every previous owner's charge for this session.
	var reservedRows, reservedBytes int64
	return readErasureBasisGuardNative(d.ctx, d.exec, id, func(rows, bytes int64) error {
		rowDelta, byteDelta := rows-reservedRows, bytes-reservedBytes
		if rowDelta < 0 || byteDelta < 0 {
			return d.fail(errErasureBasisMutationBudget)
		}
		if err := d.budget(rowDelta, byteDelta); err != nil {
			return err
		}
		reservedRows, reservedBytes = rows, bytes
		return d.fail(d.admit(d.ctx, d.exec, erasureBasisPublicationCost{Relations: rowDelta, MetadataBytes: byteDelta}))
	})
}
func readErasureBasisGuardNative(ctx context.Context, exec erasureBasisExecutor, id string, reserve func(int64, int64) error) (out erasureBasisGuardNative, err error) {
	if ctx == nil || exec == nil || reserve == nil {
		return out, errErasureBasisAtom
	}
	if err = ctx.Err(); err != nil {
		return out, err
	}
	p := struct {
		ctx  context.Context
		exec erasureBasisExecutor
	}{ctx, exec}
	if domain.ValidateID(id) != nil {
		return out, errErasureBasisAtom
	}
	var revision, size int64
	err = p.exec.QueryRowContext(p.ctx, `SELECT CASE WHEN typeof(atom_id)='text' AND typeof(revision)='integer' AND typeof(guard)='text' THEN revision END,length(CAST(guard AS BLOB)) FROM object_guards WHERE atom_id=?`, id).Scan(&revision, &size)
	if errors.Is(err, sql.ErrNoRows) {
		return out, nil
	}
	if err != nil {
		return out, err
	}
	if revision < 1 || size < 2 || size > 65536 {
		return out, errErasureBasisAtom
	}
	// Decoder and tuple worst case is reserved before reading the native JSON.
	if err = reserve(1, 8192+128*size); err != nil {
		return out, err
	}
	var raw string
	if err = p.exec.QueryRowContext(p.ctx, `SELECT CASE WHEN typeof(atom_id)='text' AND typeof(revision)='integer' AND revision=? AND typeof(guard)='text' AND length(CAST(guard AS BLOB))=? THEN guard END FROM object_guards WHERE atom_id=?`, revision, size, id).Scan(&raw); err != nil {
		return out, err
	}
	var guard scopepolicy.Guard
	if err = json.Unmarshal([]byte(raw), &guard); err != nil {
		return out, err
	}
	key, e := encodeErasureBasisNativeKey(p.ctx, "object_guards", []any{id})
	if e != nil {
		return out, e
	}
	if _, err = captureErasureBasisAtomUsing(p.ctx, p.exec, "object_guards", key); err != nil {
		return out, err
	}
	out.exists = true
	out.revision = revision
	out.hash = knowledgeHash([]byte(raw))
	for i, v := range guard.Endpoints {
		out.refs = append(out.refs, erasureBasisGuardReference{"endpoint", int64(i), "atoms", v, 0, ""})
	}
	for i, v := range guard.Sources {
		out.refs = append(out.refs, erasureBasisGuardReference{"source", int64(i), "atoms", v.ID, v.Revision, v.Role})
	}
	for i, v := range guard.Restrictions {
		out.refs = append(out.refs, erasureBasisGuardReference{"restriction", int64(i), "scope_registry", v, 0, ""})
	}
	if err = reserve(int64(len(out.refs))+1, 8192+128*size); err != nil {
		return erasureBasisGuardNative{}, err
	}
	sort.Slice(out.refs, func(i, j int) bool {
		a, b := out.refs[i], out.refs[j]
		if a.relation != b.relation {
			return a.relation < b.relation
		}
		return a.ordinal < b.ordinal
	})
	return out, nil
}
func (d *guardProjectionSession) check(id string, native erasureBasisGuardNative) error {
	if err := d.live(); err != nil {
		return err
	}
	p := d
	var revision, count int64
	var hash string
	err := p.exec.QueryRowContext(p.ctx, `SELECT CASE WHEN typeof(owner_atom_id)='text' AND typeof(guard_revision)='integer' THEN guard_revision END,CASE WHEN typeof(native_guard_sha256)='text' AND length(CAST(native_guard_sha256 AS BLOB))=64 THEN native_guard_sha256 END,CASE WHEN typeof(reference_count)='integer' THEN reference_count END FROM erasure_basis_guard_projection WHERE owner_atom_id=?`, id).Scan(&revision, &hash, &count)
	if errors.Is(err, sql.ErrNoRows) && !native.exists { // Still reject orphan references.
		var n int64
		err = p.exec.QueryRowContext(p.ctx, `SELECT count(*) FROM erasure_basis_guard_references WHERE owner_atom_id=?`, id).Scan(&n)
		if err == nil && n != 0 {
			err = errErasureBasisMutationUnsupported
		}
		return d.fail(err)
	}
	if err != nil {
		return d.fail(err)
	}
	if !native.exists || revision != native.revision || hash != native.hash || count != int64(len(native.refs)) {
		return d.fail(errErasureBasisMutationUnsupported)
	}
	var n, bytes int64
	err = p.exec.QueryRowContext(p.ctx, `SELECT count(*),coalesce(sum(128+length(CAST(owner_atom_id AS BLOB))+length(CAST(relation AS BLOB))+length(CAST(dependency_family AS BLOB))+length(CAST(dependency_id AS BLOB))+length(CAST(source_role AS BLOB))),0) FROM erasure_basis_guard_references WHERE owner_atom_id=?`, id).Scan(&n, &bytes)
	if err != nil {
		return d.fail(err)
	}
	if err = d.budget(n, bytes); err != nil {
		return err
	}
	if n != count {
		return d.fail(errErasureBasisMutationUnsupported)
	}
	rows, err := p.exec.QueryContext(p.ctx, `SELECT CASE WHEN typeof(owner_atom_id)='text' AND typeof(relation)='text' THEN relation END,CASE WHEN typeof(ordinal)='integer' THEN ordinal END,CASE WHEN typeof(dependency_family)='text' THEN dependency_family END,CASE WHEN typeof(dependency_id)='text' THEN dependency_id END,CASE WHEN typeof(dependency_revision)='integer' THEN dependency_revision END,CASE WHEN typeof(source_role)='text' THEN source_role END FROM erasure_basis_guard_references WHERE owner_atom_id=? ORDER BY relation,ordinal`, id)
	if err != nil {
		return d.fail(err)
	}
	at := 0
	for rows.Next() {
		var r erasureBasisGuardReference
		if err = rows.Scan(&r.relation, &r.ordinal, &r.family, &r.id, &r.revision, &r.role); err != nil {
			break
		}
		if at >= len(native.refs) || !reflect.DeepEqual(r, native.refs[at]) {
			err = errErasureBasisMutationUnsupported
			break
		}
		at++
	}
	err = errors.Join(err, rows.Err(), rows.Close())
	if err == nil && at != len(native.refs) {
		err = errErasureBasisMutationUnsupported
	}
	return d.fail(err)
}

func (d *guardProjectionSession) sync(id string, n erasureBasisGuardNative) error {
	if err := d.live(); err != nil {
		return err
	}
	p := d
	cost := erasureBasisPublicationCost{Facts: 1, Relations: int64(len(n.refs)), MetadataBytes: int64(len(id) + 64 + 16)}
	for _, r := range n.refs {
		cost.ReferenceBytes += int64(24 + len(id) + len(r.relation) + len(r.family) + len(r.id) + len(r.role))
	}
	if err := d.budget(cost.Facts+cost.Relations, 8192+cost.MetadataBytes+cost.ReferenceBytes); err != nil {
		return err
	}
	if err := d.admit(p.ctx, p.exec, cost); err != nil {
		return d.fail(err)
	}
	if _, err := p.exec.ExecContext(p.ctx, `DELETE FROM erasure_basis_guard_references WHERE owner_atom_id=?`, id); err != nil {
		return d.fail(err)
	}
	if _, err := p.exec.ExecContext(p.ctx, `DELETE FROM erasure_basis_guard_projection WHERE owner_atom_id=?`, id); err != nil {
		return d.fail(err)
	}
	if n.exists {
		if _, err := p.exec.ExecContext(p.ctx, `INSERT INTO erasure_basis_guard_projection(owner_atom_id,guard_revision,native_guard_sha256,reference_count) VALUES(?,?,?,?)`, id, n.revision, n.hash, int64(len(n.refs))); err != nil {
			return d.fail(err)
		}
		for _, r := range n.refs {
			if _, err := p.exec.ExecContext(p.ctx, `INSERT INTO erasure_basis_guard_references(owner_atom_id,relation,ordinal,dependency_family,dependency_id,dependency_revision,source_role) VALUES(?,?,?,?,?,?,?)`, id, r.relation, r.ordinal, r.family, r.id, r.revision, r.role); err != nil {
				return d.fail(err)
			}
		}
	}
	if err := d.check(id, n); err != nil {
		return err
	}
	_, err := p.exec.ExecContext(p.ctx, `DELETE FROM erasure_basis_guard_pending WHERE owner_atom_id=?`, id)
	return err
}

type guardProjectionBootstrap struct {
	d           *guardProjectionSession
	after       string
	rows, bytes int64
	done        bool
}

func (b *guardProjectionBootstrap) step(repair bool) (bool, error) {
	if b == nil || b.d == nil || b.done {
		return false, errErasureBasisDependencyUncovered
	}
	d := b.d
	if err := d.live(); err != nil {
		return false, err
	}
	p := d

	// Raw reference owners are included independently, including orphans.
	const owners = `SELECT atom_id AS id FROM object_guards WHERE atom_id>? UNION SELECT owner_atom_id FROM erasure_basis_guard_projection WHERE owner_atom_id>? UNION SELECT owner_atom_id FROM erasure_basis_guard_references WHERE owner_atom_id>? UNION SELECT owner_atom_id FROM erasure_basis_guard_pending WHERE owner_atom_id>? UNION SELECT id FROM atoms WHERE authorization_model<>'legacy' AND id>?`
	ownerQuery := owners
	args := []any{b.after, b.after, b.after, b.after, b.after}
	if b.after == "" {
		// The initial page must inspect malformed empty/non-text owners too.
		// A sentinel comparison would filter them before validation.
		ownerQuery = `SELECT atom_id AS id FROM object_guards UNION SELECT owner_atom_id FROM erasure_basis_guard_projection UNION SELECT owner_atom_id FROM erasure_basis_guard_references UNION SELECT owner_atom_id FROM erasure_basis_guard_pending UNION SELECT id FROM atoms WHERE authorization_model<>'legacy'`
		args = nil
	}
	rows, err := p.exec.QueryContext(p.ctx, `SELECT CASE WHEN typeof(id)='text' AND length(CAST(id AS BLOB))=36 THEN id END FROM (`+ownerQuery+`) ORDER BY id LIMIT 64`, args...)
	if err != nil {
		return false, d.fail(err)
	}
	ids := make([]string, 0, 64)
	for rows.Next() {
		var id string
		if err = rows.Scan(&id); err != nil {
			break
		}
		if domain.ValidateID(id) != nil || len(ids) >= 64 {
			err = errErasureBasisAtom
			break
		}
		ids = append(ids, id)
	}
	err = errors.Join(err, rows.Err(), rows.Close())
	if err != nil {
		return false, d.fail(err)
	}
	if len(ids) == 0 {
		if err = d.admit(p.ctx, p.exec, erasureBasisPublicationCost{Facts: 1, MetadataBytes: 16}); err != nil {
			return false, d.fail(err)
		}
		if _, err = p.exec.ExecContext(p.ctx, `UPDATE erasure_basis_guard_state SET checked=1 WHERE singleton=1`); err != nil {
			return false, err
		}
		b.done = true
		return true, nil // Verification receipt only; never d.covered=true.
	}
	var stepBytes, stepRows int64
	for _, id := range ids {
		var size int64
		err = p.exec.QueryRowContext(p.ctx, `SELECT coalesce((SELECT CASE WHEN typeof(guard)='text' THEN length(CAST(guard AS BLOB)) END FROM object_guards WHERE atom_id=?),0)`, id).Scan(&size)
		if err != nil {
			return false, d.fail(err)
		}
		// Stop BEFORE decoding if the next owner does not fit this step.
		if size < 0 || size > 65536 {
			return false, d.fail(errErasureBasisMutationBudget)
		}
		if stepRows != 0 && size > 65536-stepBytes {
			return false, nil
		}
		if size > (d.maxBytes-8192)/128 || b.bytes > d.maxBytes-128*size-8192 || b.rows >= d.maxRows {
			return false, d.fail(errErasureBasisMutationBudget)
		}
		if err = d.admit(p.ctx, p.exec, erasureBasisPublicationCost{Facts: 1, MetadataBytes: 8192 + 128*size}); err != nil {
			return false, d.fail(err)
		}
		n, e := d.native(id)
		if e != nil {
			return false, e
		}
		if !n.exists {
			return false, d.fail(errErasureBasisMutationUnsupported)
		}
		need := 1 + int64(len(n.refs))
		if need > 64 {
			return false, d.fail(errErasureBasisMutationBudget)
		}
		if stepRows != 0 && need > 64-stepRows {
			return false, nil
		}
		if need > d.maxRows-b.rows {
			return false, d.fail(errErasureBasisMutationBudget)
		}
		var count int64
		if e = p.exec.QueryRowContext(p.ctx, `SELECT (SELECT count(*) FROM erasure_basis_guard_projection WHERE owner_atom_id=?)+(SELECT count(*) FROM erasure_basis_guard_references WHERE owner_atom_id=?)`, id, id).Scan(&count); e != nil {
			return false, d.fail(e)
		}
		if repair && count == 0 {
			e = d.sync(id, n)
		} else {
			e = d.check(id, n)
		}
		if e != nil {
			return false, e
		}
		if _, e = p.exec.ExecContext(p.ctx, `DELETE FROM erasure_basis_guard_pending WHERE owner_atom_id=?`, id); e != nil {
			return false, e
		}
		b.rows += need
		b.bytes += 8192 + 128*size
		stepRows += need
		stepBytes += size
		b.after = id
	}
	return false, nil
}

func (d *guardProjectionSession) reverse(family, id string, revision int64, exact bool, emit func(erasureBasisPublicationIdentity) error) error {
	if err := d.live(); err != nil {
		return err
	}
	if emit == nil {
		return d.fail(errErasureBasisMutationUnsupported)
	}
	p := d
	var ready bool
	if err := p.exec.QueryRowContext(p.ctx, `SELECT typeof(checked)='integer' AND checked=1 AND NOT EXISTS(SELECT 1 FROM erasure_basis_guard_pending LIMIT 1) FROM erasure_basis_guard_state WHERE singleton=1`).Scan(&ready); err != nil {
		return err
	}
	if !ready {
		return errErasureBasisDependencyUncovered
	}
	predicate := `dependency_family=? AND dependency_id=?`
	args := []any{family, id}
	if exact {
		predicate += ` AND relation='source' AND dependency_revision=?`
		args = append(args, revision)
	}
	query := `SELECT DISTINCT owner_atom_id FROM erasure_basis_guard_references INDEXED BY erasure_basis_guard_references_reverse WHERE ` + predicate
	var count, bytes int64
	if err := p.exec.QueryRowContext(p.ctx, `SELECT count(*),coalesce(sum(length(CAST(owner_atom_id AS BLOB))),0) FROM (`+query+`)`, args...).Scan(&count, &bytes); err != nil {
		return d.fail(err)
	}
	if count < 0 || count > d.maxRows || bytes < 0 || bytes > d.maxBytes-8192 || count > (d.maxBytes-8192-bytes)/128 {
		return d.fail(errErasureBasisMutationBudget)
	}
	// Charge the owner list to the same operation budget used by native hydration
	// and projection agreement below. Never reset the balance between owners.
	if err := d.budget(count, 8192+bytes+128*count); err != nil {
		return err
	}
	if err := d.admit(p.ctx, p.exec, erasureBasisPublicationCost{Relations: count, ReferenceBytes: 8192 + bytes + 128*count}); err != nil {
		return d.fail(err)
	}
	rows, err := p.exec.QueryContext(p.ctx, `SELECT CASE WHEN typeof(owner_atom_id)='text' THEN owner_atom_id END FROM (`+query+`) ORDER BY owner_atom_id`, args...)
	if err != nil {
		return d.fail(err)
	}
	ids := make([]string, 0, int(count))
	for rows.Next() {
		var owner string
		if err = rows.Scan(&owner); err != nil {
			break
		}
		if domain.ValidateID(owner) != nil || int64(len(ids)) >= count {
			err = errErasureBasisAtom
			break
		}
		ids = append(ids, owner)
	}
	err = errors.Join(err, rows.Err(), rows.Close())
	if err != nil {
		return d.fail(err)
	}
	if int64(len(ids)) != count {
		return d.fail(errErasureBasisMutationUnsupported)
	}
	for _, owner := range ids {
		n, e := d.native(owner)
		if e != nil {
			return e
		}
		if e = d.check(owner, n); e != nil {
			return e
		}
		key, e := encodeErasureBasisNativeKey(p.ctx, "object_guards", []any{owner})
		if e != nil {
			return d.fail(e)
		}
		if e = emit(erasureBasisPublicationIdentity{family: "object_guards", key: key}); e != nil {
			return d.fail(e)
		}
	}
	return nil
}

// Guard bytes in the native write candidate determine these exact projection
// rows; include the pending owner BEFORE native INSERT triggers can write it.
func guardProjectionCreateCost(id string, g scopepolicy.Guard) erasureBasisPublicationCost {
	cost := erasureBasisPublicationCost{Facts: 2, Relations: int64(len(g.Endpoints) + len(g.Sources) + len(g.Restrictions)), MetadataBytes: int64(2*len(id) + 80)}
	for _, v := range g.Endpoints {
		cost.ReferenceBytes += int64(24 + len(id) + len("endpoint") + len("atoms") + len(v))
	}
	for _, v := range g.Sources {
		cost.ReferenceBytes += int64(24 + len(id) + len("source") + len("atoms") + len(v.ID) + len(v.Role))
	}
	for _, v := range g.Restrictions {
		cost.ReferenceBytes += int64(24 + len(id) + len("restriction") + len("scope_registry") + len(v))
	}
	return cost
}

func syncAuthorizedGuardProjection(ctx context.Context, tx *sql.Tx, id string, admission scopepolicy.Admission) error {
	exec, err := wrapErasureBasisSQLTx(tx)
	if err != nil {
		return err
	}
	d := &guardProjectionSession{ctx: ctx, exec: exec, maxRows: 65795, maxBytes: 16 << 20}
	d.admit = func(ctx context.Context, _ erasureBasisExecutor, cost erasureBasisPublicationCost) error {
		// Payload retains all exact native guard bytes, which determine every tuple.
		var raw string
		if err := tx.QueryRowContext(ctx, `SELECT CASE WHEN typeof(guard)='text' AND length(CAST(guard AS BLOB))<=65536 THEN guard END FROM object_guards WHERE atom_id=?`, id).Scan(&raw); err != nil {
			return err
		}
		return admitAuthorization(ctx, admission, struct {
			Owner string                      `json:"guard_projection_owner"`
			Guard json.RawMessage             `json:"guard_projection_native"`
			Cost  erasureBasisPublicationCost `json:"guard_projection_cost"`
		}{id, json.RawMessage(raw), cost})
	}
	n, err := d.native(id)
	if err != nil {
		return err
	}
	if !n.exists {
		return errErasureBasisAtom
	}
	return d.sync(id, n)
}

// Adds only this implemented partial selector. The caller must retain all other
// rules; this function confers no complete-family or committed-cut capability.
func (d *guardProjectionSession) dependents(p *erasureBasisPublication, id erasureBasisPublicationIdentity, emit func(erasureBasisPublicationIdentity) error) error {
	if err := d.live(); err != nil {
		return err
	}
	if p == nil || p.observer == nil || p.exec != d.exec || p.ctx != d.ctx || emit == nil {
		return errErasureBasisDependencyUncovered
	}
	parts, err := decodeErasureBasisNativeKey(d.ctx, id.family, id.key)
	if err != nil {
		return err
	}
	switch id.family {
	case "atoms", "scope_registry":
		if id.family == "atoms" {
			key, e := encodeErasureBasisNativeKey(d.ctx, "object_guards", parts)
			if e != nil {
				return e
			}
			if e = emit(erasureBasisPublicationIdentity{family: "object_guards", key: key}); e != nil {
				return e
			}
		}
		return d.reverse(id.family, parts[0].(string), 0, false, emit)
	case "events":
		// Current observer retains PKs only. An UPDATE/DELETE cannot authenticate its
		// former atom/revision; refuse before treating the final image as coverage.
		for _, m := range p.observer.rows {
			if m.Family == "events" && (m.OldKey == id.key || m.NewKey == id.key) && m.OldKey != "" {
				return errErasureBasisDependencyUncovered
			}
		}
		var atom string
		var revision int64
		err = d.exec.QueryRowContext(d.ctx, `SELECT CASE WHEN typeof(atom_id)='text' AND length(CAST(atom_id AS BLOB))=36 THEN atom_id END,CASE WHEN typeof(atom_revision)='integer' AND atom_revision>0 THEN atom_revision END FROM events WHERE id=?`, parts[0]).Scan(&atom, &revision)
		if err != nil {
			return err
		}
		return d.reverse("atoms", atom, revision, true, emit)
	default:
		return nil
	}
}
