package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"slices"

	"github.com/ajadi/quipu3/internal/domain"
	"github.com/ajadi/quipu3/internal/scopepolicy"
)

// Each operation retains cumulative reservations, including duplicate owners.
// A refused operation is sticky; the caller owns rollback of its native tx.
type cpScopeProjection struct {
	ctx                                    context.Context
	exec                                   erasureBasisExecutor
	c                                      erasureBasisCPConfig
	maxRows, maxBytes, usedRows, usedBytes int64
	admit                                  func(context.Context, erasureBasisExecutor, erasureBasisPublicationCost) error
	failure                                error
}

var erasureBasisCPWorkingContext, _, _ = erasureBasisCPFamily("working_context_records")
var erasureBasisCPProcedure, _, _ = erasureBasisCPFamily("procedure_records")

type cpScopeNative struct {
	exists bool
	hash   string
	scopes []string
}

func (d *cpScopeProjection) table(suffix string) string {
	return "erasure_basis_" + d.c.prefix + "_scope_" + suffix
}
func (d *cpScopeProjection) fail(err error) error {
	if err != nil && d.failure == nil {
		d.failure = err
	}
	return err
}
func (d *cpScopeProjection) live() error {
	if d == nil || d.ctx == nil || d.exec == nil || d.admit == nil || d.maxRows < 1 || d.maxBytes < 1 || (d.c != erasureBasisCPWorkingContext && d.c != erasureBasisCPProcedure) {
		return errErasureBasisSourceProjection
	}
	if d.failure != nil {
		return d.failure
	}
	return d.ctx.Err()
}
func (d *cpScopeProjection) reserve(rows, bytes int64) error {
	if err := d.live(); err != nil {
		return err
	}
	if rows < 0 || bytes < 0 || d.usedRows > d.maxRows || d.usedBytes > d.maxBytes || rows > d.maxRows-d.usedRows || bytes > d.maxBytes-d.usedBytes {
		return d.fail(errErasureBasisMutationBudget)
	}
	d.usedRows += rows
	d.usedBytes += bytes
	return d.fail(d.admit(d.ctx, d.exec, erasureBasisPublicationCost{Facts: rows, MetadataBytes: bytes}))
}

// Scalar bounds and admission precede raw JSON hydration. Only syntax and
// canonical native membership semantics are checked here: registry absence
// must still let the inverse discover its consumer, whose native capture fails.
func (d *cpScopeProjection) native(id string) (cpScopeNative, error) {
	var n cpScopeNative
	if err := d.live(); err != nil {
		return n, err
	}
	if domain.ValidateID(id) != nil {
		return n, d.fail(errErasureBasisSourceProjection)
	}
	var count, size int64
	q := "SELECT count(*),coalesce(max(CASE WHEN typeof(memberships)='text' THEN length(CAST(memberships AS BLOB)) ELSE -1 END),0) FROM " + d.c.prefix + "_records WHERE " + d.c.id + "=?"
	if err := d.exec.QueryRowContext(d.ctx, q, id).Scan(&count, &size); err != nil {
		return n, d.fail(err)
	}
	if count > 1 || size < 0 || size > d.c.membershipBytes {
		return n, d.fail(errErasureBasisSourceProjection)
	}
	if err := d.reserve(1, 256+size*4); err != nil {
		return n, err
	}
	if count == 0 {
		return n, nil
	}
	var raw string
	if err := d.exec.QueryRowContext(d.ctx, "SELECT memberships FROM "+d.c.prefix+"_records WHERE "+d.c.id+"=?", id).Scan(&raw); err != nil {
		return n, d.fail(err)
	}
	if int64(len(raw)) != size || json.Unmarshal([]byte(raw), &n.scopes) != nil || len(n.scopes) < 1 || len(n.scopes) > 16 || !slices.IsSorted(n.scopes) {
		return n, d.fail(errErasureBasisSourceProjection)
	}
	for i, s := range n.scopes {
		if len(s) > 520 || !scopepolicy.ScopeID(s) || (i > 0 && s == n.scopes[i-1]) {
			return n, d.fail(errErasureBasisSourceProjection)
		}
	}
	n.exists = true
	n.hash = knowledgeHash([]byte(raw))
	return n, nil
}

// check returns absent only when BOTH physical collections are empty.
// Partial, stale, duplicate, orphan or malformed rows never get repaired silently.
func (d *cpScopeProjection) check(id string, n cpScopeNative) (bool, error) {
	var hc, rc, bytes, hashBytes int64
	q := "SELECT (SELECT count(*) FROM " + d.table("headers") + " WHERE " + d.c.id + "=?),(SELECT count(*) FROM " + d.table("refs") + " WHERE " + d.c.id + "=?),(SELECT coalesce(sum(length(CAST(scope_id AS BLOB))),0) FROM " + d.table("refs") + " WHERE " + d.c.id + "=?),(SELECT coalesce(max(CASE WHEN typeof(native_sha256)='text' THEN length(CAST(native_sha256 AS BLOB)) ELSE -1 END),0) FROM " + d.table("headers") + " WHERE " + d.c.id + "=?)"
	if err := d.exec.QueryRowContext(d.ctx, q, id, id, id, id).Scan(&hc, &rc, &bytes, &hashBytes); err != nil {
		return false, d.fail(err)
	}
	if hc > 1 || rc > 16 || bytes > 16*520 || hashBytes < 0 || hashBytes > 64 {
		return false, d.fail(errErasureBasisSourceProjection)
	}
	if err := d.reserve(hc+rc, 128*hc+128*rc+bytes); err != nil {
		return false, err
	}
	if hc == 0 && rc == 0 {
		return true, nil
	}
	if !n.exists || hc != 1 || rc != int64(len(n.scopes)) {
		return false, d.fail(errErasureBasisSourceProjection)
	}
	var hash string
	var count int64
	if err := d.exec.QueryRowContext(d.ctx, "SELECT native_sha256,member_count FROM "+d.table("headers")+" WHERE "+d.c.id+"=?", id).Scan(&hash, &count); err != nil {
		return false, d.fail(err)
	}
	if hash != n.hash || count != rc {
		return false, d.fail(errErasureBasisSourceProjection)
	}
	rows, err := d.exec.QueryContext(d.ctx, "SELECT ordinal,scope_id FROM "+d.table("refs")+" WHERE "+d.c.id+"=? ORDER BY ordinal", id)
	if err != nil {
		return false, d.fail(err)
	}
	i := 0
	for rows.Next() {
		var ord int64
		var scope string
		if err = rows.Scan(&ord, &scope); err != nil {
			break
		}
		if i >= len(n.scopes) || ord != int64(i) || scope != n.scopes[i] {
			err = errErasureBasisSourceProjection
			break
		}
		i++
	}
	if err == nil {
		err = rows.Err()
	}
	closeErr := rows.Close()
	if err == nil {
		err = closeErr
	}
	if err == nil && i != len(n.scopes) {
		err = errErasureBasisSourceProjection
	}
	return false, d.fail(err)
}

func (d *cpScopeProjection) install(id string, n cpScopeNative) error {
	if !n.exists {
		return d.fail(errErasureBasisSourceProjection)
	}
	cost := cpScopeCost(id, n.scopes)
	if err := d.reserve(cost.Facts+cost.Relations, cost.MetadataBytes+cost.ReferenceBytes); err != nil {
		return err
	}
	if _, err := d.exec.ExecContext(d.ctx, "INSERT INTO "+d.table("headers")+" VALUES(?,?,?)", id, n.hash, len(n.scopes)); err != nil {
		return d.fail(err)
	}
	for i, s := range n.scopes {
		if _, err := d.exec.ExecContext(d.ctx, "INSERT INTO "+d.table("refs")+" VALUES(?,?,?)", id, i, s); err != nil {
			return d.fail(err)
		}
	}
	_, err := d.exec.ExecContext(d.ctx, "DELETE FROM "+d.table("pending")+" WHERE "+d.c.id+"=?", id)
	return d.fail(err)
}

func cpScopeCost(id string, scopes []string) erasureBasisPublicationCost {
	c := erasureBasisPublicationCost{Facts: 2, Relations: int64(len(scopes)), MetadataBytes: int64(2*len(id) + 96)}
	for _, s := range scopes {
		c.ReferenceBytes += int64(len(id) + len(s) + 24)
	}
	return c
}

// Prepare is before native DML (including pending triggers). insert is called
// only for a newly inserted native record in the SAME authorized transaction.
type cpScopePlan struct {
	c       erasureBasisCPConfig
	id, raw string
	scopes  []string
}

type cpScopeAdmissionDescriptor struct {
	Action, Family, ID, NativeJSON string
	Cost                           erasureBasisPublicationCost
}

func (p cpScopePlan) admissionDescriptor() cpScopeAdmissionDescriptor {
	return cpScopeAdmissionDescriptor{"cp_scope_projection_insert", p.c.prefix + "_records", p.id, p.raw, cpScopeCost(p.id, p.scopes)}
}

// Construct without admission or DML so a writer can admit the projection as
// part of its complete native candidate in one public policy callback.
func newCPScopePlan(c erasureBasisCPConfig, id, raw string) (cpScopePlan, error) {
	p := cpScopePlan{c: c, id: id, raw: raw}
	if (c != erasureBasisCPWorkingContext && c != erasureBasisCPProcedure) || domain.ValidateID(id) != nil || int64(len(raw)) > c.membershipBytes || json.Unmarshal([]byte(raw), &p.scopes) != nil || len(p.scopes) < 1 || len(p.scopes) > 16 || !slices.IsSorted(p.scopes) {
		return cpScopePlan{}, errErasureBasisSourceProjection
	}
	for i, s := range p.scopes {
		if len(s) > 520 || !scopepolicy.ScopeID(s) || (i > 0 && s == p.scopes[i-1]) {
			return cpScopePlan{}, errErasureBasisSourceProjection
		}
	}
	return p, nil
}

func prepareCPScope(ctx context.Context, admit scopepolicy.Admission, c erasureBasisCPConfig, id, raw string) (cpScopePlan, error) {
	p, err := newCPScopePlan(c, id, raw)
	if err != nil {
		return cpScopePlan{}, err
	}
	return p, admitAuthorization(ctx, admit, p.admissionDescriptor())
}
func (p cpScopePlan) insert(ctx context.Context, tx *sql.Tx) error {
	exec, err := wrapErasureBasisSQLTx(tx)
	if err != nil {
		return err
	}
	d := cpScopeProjection{ctx: ctx, exec: exec, c: p.c, maxRows: 64, maxBytes: 1 << 20, admit: func(context.Context, erasureBasisExecutor, erasureBasisPublicationCost) error { return nil }}
	n, err := d.native(p.id)
	if err != nil {
		return err
	}
	if !n.exists || n.hash != knowledgeHash([]byte(p.raw)) || !slices.Equal(n.scopes, p.scopes) {
		return errErasureBasisSourceProjection
	}
	absent, err := d.check(p.id, n)
	if err != nil {
		return err
	}
	if !absent {
		return errErasureBasisSourceProjection
	}
	return d.install(p.id, n)
}

// One bounded caller-owned page. checked becomes 1 only after complete audited
// traversal in this transaction. Cursor belongs to this bootstrap, never caller.
type cpScopeBootstrap struct {
	d             *cpScopeProjection
	cursor        string
	started, done bool
}

func (b *cpScopeBootstrap) step() (bool, error) {
	if b == nil || b.d == nil {
		return false, errErasureBasisSourceProjection
	}
	d := b.d
	if err := d.live(); err != nil {
		return false, err
	}
	if b.done {
		return true, nil
	}
	if !b.started {
		if err := d.reserve(1, 64); err != nil {
			return false, err
		}
		if _, err := d.exec.ExecContext(d.ctx, "UPDATE "+d.table("state")+" SET checked=0 WHERE singleton=1"); err != nil {
			return false, d.fail(err)
		}
	}
	filter := ""
	args := []any{}
	if b.started {
		filter = " WHERE " + d.c.id + ">? COLLATE BINARY"
		args = append(args, b.cursor)
	}
	unions := []string{}
	for _, table := range []string{d.c.prefix + "_records", d.table("headers"), d.table("refs"), d.table("pending")} {
		unions = append(unions, "SELECT CASE WHEN typeof("+d.c.id+")='text' AND length(CAST("+d.c.id+" AS BLOB))=36 THEN "+d.c.id+" ELSE '' END AS "+d.c.id+" FROM "+table+filter)
		if b.started && len(unions) > 1 {
			args = append(args, b.cursor)
		}
	}
	q := "SELECT " + d.c.id + " FROM (" + unions[0] + " UNION " + unions[1] + " UNION " + unions[2] + " UNION " + unions[3] + ") ORDER BY " + d.c.id + " COLLATE BINARY LIMIT 32"
	if err := d.reserve(32, 32*128); err != nil {
		return false, err
	}
	rows, err := d.exec.QueryContext(d.ctx, q, args...)
	if err != nil {
		return false, d.fail(err)
	}
	ids := []string{}
	for rows.Next() {
		var id string
		if err = rows.Scan(&id); err != nil {
			break
		}
		if domain.ValidateID(id) != nil {
			err = errErasureBasisSourceProjection
			break
		}
		ids = append(ids, id)
	}
	if err == nil {
		err = rows.Err()
	}
	closeErr := rows.Close()
	if err == nil {
		err = closeErr
	}
	if err != nil {
		return false, d.fail(err)
	}
	for _, id := range ids {
		n, e := d.native(id)
		if e != nil {
			return false, e
		}
		absent, e := d.check(id, n)
		if e != nil {
			return false, e
		}
		if absent && n.exists {
			if e = d.install(id, n); e != nil {
				return false, e
			}
		} else {
			if e = d.reserve(1, int64(64+len(id))); e != nil {
				return false, e
			}
			if _, e = d.exec.ExecContext(d.ctx, "DELETE FROM "+d.table("pending")+" WHERE "+d.c.id+"=?", id); e != nil {
				return false, d.fail(e)
			}
		}
	}
	b.started = true
	if len(ids) > 0 {
		b.cursor = ids[len(ids)-1]
	}
	if len(ids) == 32 {
		return false, nil
	}
	if err = d.reserve(1, 64); err != nil {
		return false, err
	}
	if _, err = d.exec.ExecContext(d.ctx, "UPDATE "+d.table("state")+" SET checked=1 WHERE singleton=1"); err != nil {
		return false, d.fail(err)
	}
	b.done = true
	return true, d.live()
}

// Indexed scope lookup never searches native JSON. Every selected owner is
// checked against native bytes and all refs before emitting its whole CP history.
func (d *cpScopeProjection) reverse(scope string, emit func(erasureBasisPublicationIdentity) error) error {
	if err := d.live(); err != nil {
		return err
	}
	if !scopepolicy.ScopeID(scope) || len(scope) > 520 || emit == nil {
		return d.fail(errErasureBasisSourceProjection)
	}
	var checked, pending int
	if err := d.exec.QueryRowContext(d.ctx, "SELECT checked,(SELECT EXISTS(SELECT 1 FROM "+d.table("pending")+")) FROM "+d.table("state")+" WHERE singleton=1").Scan(&checked, &pending); err != nil {
		return d.fail(err)
	}
	if checked != 1 || pending != 0 {
		return d.fail(errErasureBasisSourceProjection)
	}
	var count, bytes int64
	base := " FROM " + d.table("refs") + " INDEXED BY erasure_basis_" + d.c.prefix + "_scope_reverse WHERE scope_id=?"
	if err := d.exec.QueryRowContext(d.ctx, "SELECT count(*),coalesce(sum(length(CAST("+d.c.id+" AS BLOB))),0)"+base, scope).Scan(&count, &bytes); err != nil {
		return d.fail(err)
	}
	if err := d.reserve(count, bytes+count*128); err != nil {
		return err
	}
	rows, err := d.exec.QueryContext(d.ctx, "SELECT "+d.c.id+base+" ORDER BY "+d.c.id+",ordinal", scope)
	if err != nil {
		return d.fail(err)
	}
	ids := []string{}
	for rows.Next() {
		var id string
		if err = rows.Scan(&id); err != nil {
			break
		}
		if domain.ValidateID(id) != nil || len(ids) > 0 && ids[len(ids)-1] == id {
			err = errErasureBasisSourceProjection
			break
		}
		ids = append(ids, id)
	}
	if err == nil {
		err = rows.Err()
	}
	closeErr := rows.Close()
	if err == nil {
		err = closeErr
	}
	if err != nil {
		return d.fail(err)
	}
	if int64(len(ids)) != count {
		return d.fail(errErasureBasisSourceProjection)
	}
	for _, id := range ids {
		n, e := d.native(id)
		if e != nil {
			return e
		}
		if !n.exists || !slices.Contains(n.scopes, scope) {
			return d.fail(errErasureBasisSourceProjection)
		}
		absent, e := d.check(id, n)
		if e != nil {
			return e
		}
		if absent {
			return d.fail(errErasureBasisSourceProjection)
		}
		key, e := encodeErasureBasisNativeKey(d.ctx, d.c.prefix+"_records", []any{id})
		if e != nil {
			return d.fail(e)
		}
		if e = emit(erasureBasisPublicationIdentity{family: d.c.prefix + "_records", key: key}); e != nil {
			return d.fail(e)
		}
	}
	return d.live()
}

func composeCPScopeRegistry(base erasureBasisDependencyRegistry) (erasureBasisDependencyRegistry, error) {
	var err error
	base, err = erasureBasisComposeCPInputRegistry(base)
	if err != nil {
		return nil, err
	}
	out := make(erasureBasisDependencyRegistry, len(base))
	for f, r := range base {
		r.selectors = append([]erasureBasisDependencySelector(nil), r.selectors...)
		out[f] = r
	}
	r := out["scope_registry"]
	r.selectors = append(r.selectors, func(p *erasureBasisPublication, id erasureBasisPublicationIdentity, emit func(erasureBasisPublicationIdentity) error) error {
		if p == nil || p.observer == nil {
			return errErasureBasisDependencyUncovered
		}
		parts, err := decodeErasureBasisNativeKey(p.ctx, id.family, id.key)
		if err != nil || len(parts) != 1 {
			return errErasureBasisSourceProjection
		}
		scope, ok := parts[0].(string)
		if !ok {
			return errErasureBasisSourceProjection
		}
		var usedRows, usedBytes int64
		for _, c := range []erasureBasisCPConfig{erasureBasisCPWorkingContext, erasureBasisCPProcedure} {
			d := cpScopeProjection{ctx: p.ctx, exec: p.exec, c: c, maxRows: int64(p.observer.maxRows), maxBytes: int64(p.observer.maxBytes), usedRows: usedRows, usedBytes: usedBytes, admit: func(context.Context, erasureBasisExecutor, erasureBasisPublicationCost) error { return nil }}
			if err = d.reverse(scope, emit); err != nil {
				return err
			}
			usedRows = d.usedRows
			usedBytes = d.usedBytes
		}
		return p.ctx.Err()
	})
	out["scope_registry"] = r
	return out, nil
}

func (p *erasureBasisPublication) publishCPScopeChangesUsing(admit func(context.Context, erasureBasisExecutor, erasureBasisPublicationCost) error, base erasureBasisDependencyRegistry) error {
	if p == nil {
		return errErasureBasisPublication
	}
	err := p.validateCPScopeMutations(admit)
	if err != nil {
		if p.failure == nil {
			p.failure = err
		}
		p.rollback()
		return err
	}
	registry, err := composeCPScopeRegistry(base)
	if err != nil {
		if p.failure == nil {
			p.failure = err
		}
		p.rollback()
		return err
	}
	return p.publishDependencyUsing(admit, registry)
}

// Caller-owned bootstrap transaction: no commit, background task or enrollment.
// A failed page leaves checked false in this transaction; caller must roll back.
func bootstrapCPScopeProjection(ctx context.Context, tx *sql.Tx, maxRows, maxBytes int64, admit func(context.Context, erasureBasisExecutor, erasureBasisPublicationCost) error) error {
	exec, err := wrapErasureBasisSQLTx(tx)
	if err != nil {
		return err
	}
	var usedRows, usedBytes int64
	for _, c := range []erasureBasisCPConfig{erasureBasisCPWorkingContext, erasureBasisCPProcedure} {
		d := cpScopeProjection{ctx: ctx, exec: exec, c: c, maxRows: maxRows, maxBytes: maxBytes, usedRows: usedRows, usedBytes: usedBytes, admit: admit}
		b := cpScopeBootstrap{d: &d}
		for {
			done, e := b.step()
			if e != nil {
				return e
			}
			if done {
				break
			}
		}
		usedRows, usedBytes = d.usedRows, d.usedBytes
	}
	return ctx.Err()
}
