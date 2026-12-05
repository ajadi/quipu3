package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"reflect"
	"sort"

	"github.com/ajadi/quipu3/internal/scopepolicy"
)

type policyScopeNative struct {
	raw, hash string
	refs      []string
}
type policyScopeProjection struct {
	ctx                                    context.Context
	exec                                   erasureBasisExecutor
	admission                              scopepolicy.Admission
	maxRows, maxBytes, usedRows, usedBytes int64
	failure                                error
}

func (d *policyScopeProjection) charge(rows, bytes int64) error {
	if d.failure != nil {
		return d.failure
	}
	if d.ctx == nil || d.exec == nil || d.admission == nil {
		d.failure = errErasureBasisMutationUnsupported
		return d.failure
	}
	if err := d.ctx.Err(); err != nil {
		d.failure = err
		return err
	}
	if rows < 0 || bytes < 0 || d.usedRows > d.maxRows || d.usedBytes > d.maxBytes || rows > d.maxRows-d.usedRows || bytes > d.maxBytes-d.usedBytes {
		d.failure = errErasureBasisMutationBudget
		return d.failure
	}
	d.usedRows += rows
	d.usedBytes += bytes
	return nil
}
func policyScopeReferences(policy scopepolicy.Configuration) []string {
	set := map[string]bool{}
	add := func(s string) {
		if s != "" {
			set[s] = true
		}
	}
	for _, b := range policy.Bindings {
		add(b.UserScope)
	}
	for _, g := range policy.Grants {
		add(g.Scope)
	}
	for _, v := range policy.Denies {
		if v.Kind == "identity" || v.Kind == "membership" {
			add(v.Subject)
		}
	}
	for _, v := range policy.Promotions {
		add(v.Scope)
		for _, s := range v.EligibleSources {
			add(s)
		}
		for _, s := range v.Destinations {
			add(s)
		}
	}
	out := make([]string, 0, len(set))
	for s := range set {
		out = append(out, s)
	}
	sort.Strings(out)
	return out
}
func (d *policyScopeProjection) native(revision int64) (out policyScopeNative, err error) {
	if err = d.charge(0, 0); err != nil {
		return
	}
	if revision < 1 {
		return out, errErasureBasisAuthority
	}
	var valid, size int64
	// Scalar inspection and high-water reservation precede hydration. Every native
	// and derived value used by this index is storage-type checked explicitly.
	err = d.exec.QueryRowContext(d.ctx, `SELECT typeof(revision)='integer' AND revision>0 AND typeof(configuration)='text' AND typeof(actor)='text' AND typeof(reason)='text' AND typeof(changed_at)='integer' AND length(CAST(actor AS BLOB)) BETWEEN 1 AND 512 AND length(CAST(reason AS BLOB)) BETWEEN 1 AND 512,length(CAST(configuration AS BLOB)) FROM authorization_events WHERE revision=?`, revision).Scan(&valid, &size)
	if err != nil {
		return
	}
	if valid != 1 || size < 1 || size > 65536 {
		return out, errErasureBasisAuthority
	}
	if err = d.charge(1+size, 8192+128*size); err != nil {
		return
	}
	if err = d.exec.QueryRowContext(d.ctx, `SELECT configuration FROM authorization_events WHERE revision=?`, revision).Scan(&out.raw); err != nil {
		return
	}
	c := erasureBasisAuthorityCapture{ctx: d.ctx, tx: d.exec}
	policy, _, _, e := c.readPolicy(revision)
	if e != nil {
		return out, e
	}
	out.refs = policyScopeReferences(policy)
	out.hash = knowledgeHash([]byte(out.raw))
	for _, s := range out.refs {
		var ok int
		err = d.exec.QueryRowContext(d.ctx, `SELECT typeof(scope_id)='text' AND typeof(family)='text' AND typeof(local_id)='text' FROM scope_registry WHERE scope_id=?`, s).Scan(&ok)
		if err != nil {
			return
		}
		if ok != 1 {
			return out, errErasureBasisAuthority
		}
	}
	return out, nil
}
func (d *policyScopeProjection) check(revision int64, n policyScopeNative) error {
	if err := d.charge(0, 0); err != nil {
		return err
	}
	var valid, count int64
	var hash string
	err := d.exec.QueryRowContext(d.ctx, `SELECT typeof(owner_revision)='integer' AND typeof(native_sha256)='text' AND length(native_sha256)=64 AND native_sha256 NOT GLOB '*[^0-9a-f]*' AND typeof(reference_count)='integer',CASE WHEN typeof(native_sha256)='text' AND length(CAST(native_sha256 AS BLOB))=64 THEN native_sha256 END,reference_count FROM erasure_basis_policy_scope_header WHERE owner_revision=?`, revision).Scan(&valid, &hash, &count)
	if err != nil {
		return err
	}
	if valid != 1 || hash != n.hash || count != int64(len(n.refs)) {
		return errErasureBasisAuthority
	}
	var rows, bytes, bad int64
	err = d.exec.QueryRowContext(d.ctx, `SELECT count(*),coalesce(sum(length(CAST(scope_id AS BLOB))),0),coalesce(sum(CASE WHEN typeof(owner_revision)='integer' AND owner_revision>0 AND typeof(scope_id)='text' AND length(CAST(scope_id AS BLOB)) BETWEEN 1 AND 520 THEN 0 ELSE 1 END),0) FROM erasure_basis_policy_scope_refs WHERE owner_revision=?`, revision).Scan(&rows, &bytes, &bad)
	if err != nil {
		return err
	}
	if bad != 0 || rows != count || rows < 0 || rows > 65536 || bytes < 0 || bytes > 65536*520 {
		return errErasureBasisAuthority
	}
	if err = d.charge(1+rows, 96+bytes+16*rows); err != nil {
		return err
	}
	cursor, err := d.exec.QueryContext(d.ctx, `SELECT scope_id FROM erasure_basis_policy_scope_refs WHERE owner_revision=? ORDER BY scope_id`, revision)
	if err != nil {
		return err
	}
	got := make([]string, 0, len(n.refs))
	for cursor.Next() {
		var s string
		if err = cursor.Scan(&s); err != nil {
			break
		}
		got = append(got, s)
	}
	err = errors.Join(err, cursor.Err(), cursor.Close())
	if err != nil {
		return err
	}
	if !reflect.DeepEqual(got, n.refs) {
		return errErasureBasisAuthority
	}
	return nil
}
func policyScopeCost(raw string, refs []string) erasureBasisPublicationCost {
	cost := erasureBasisPublicationCost{Facts: 2, Relations: int64(len(refs)), MetadataBytes: int64(len(raw) + 96)}
	for _, s := range refs {
		cost.ReferenceBytes += int64(len(s) + 16)
	}
	return cost
}
func (d *policyScopeProjection) admit(revision int64, n policyScopeNative) error {
	return admitAuthorization(d.ctx, d.admission, struct {
		Revision   int64                       `json:"policy_scope_owner"`
		Native     json.RawMessage             `json:"policy_scope_native"`
		References []string                    `json:"policy_scope_references"`
		Cost       erasureBasisPublicationCost `json:"policy_scope_cost"`
	}{revision, json.RawMessage(n.raw), n.refs, policyScopeCost(n.raw, n.refs)})
}
func (d *policyScopeProjection) sync(revision int64, n policyScopeNative) error {
	if err := d.admit(revision, n); err != nil {
		return err
	}
	// Admission precedes every durable derived write, including pending deletion.
	if _, err := d.exec.ExecContext(d.ctx, `INSERT INTO erasure_basis_policy_scope_header VALUES(?,?,?)`, revision, n.hash, len(n.refs)); err != nil {
		return err
	}
	for _, s := range n.refs {
		if _, err := d.exec.ExecContext(d.ctx, `INSERT INTO erasure_basis_policy_scope_refs VALUES(?,?)`, revision, s); err != nil {
			return err
		}
	}
	if err := d.check(revision, n); err != nil {
		return err
	}
	_, err := d.exec.ExecContext(d.ctx, `DELETE FROM erasure_basis_policy_scope_pending WHERE owner_revision=?`, revision)
	return err
}
func (d *policyScopeProjection) ready() error {
	if err := d.charge(0, 0); err != nil {
		return err
	}
	var checked, pending int
	var typ string
	err := d.exec.QueryRowContext(d.ctx, `SELECT typeof(checked),checked,EXISTS(SELECT 1 FROM erasure_basis_policy_scope_pending) FROM erasure_basis_policy_scope_state WHERE singleton=1`).Scan(&typ, &checked, &pending)
	if err != nil {
		return err
	}
	if typ != "integer" || checked < 0 || checked > 1 {
		return errErasureBasisAuthority
	}
	if checked != 1 || pending != 0 {
		return errErasureBasisDependencyUncovered
	}
	return nil
}

// Explicit legacy backfill verifies the raw native/header/ref/pending union,
// including malformed first-page IDs and orphan derived owners. It never treats
// a prior checked marker as proof that a stale stored tuple is authentic.
func (d *policyScopeProjection) bootstrap() error {
	after := int64(0)
	first := true
	for {
		where := ""
		args := []any{}
		if !first {
			where = " WHERE owner_revision>?"
			args = append(args, after)
		}
		cursor, err := d.exec.QueryContext(d.ctx, `SELECT owner_revision,typeof(owner_revision) FROM (SELECT revision AS owner_revision FROM authorization_events UNION SELECT owner_revision FROM erasure_basis_policy_scope_header UNION SELECT owner_revision FROM erasure_basis_policy_scope_refs UNION SELECT owner_revision FROM erasure_basis_policy_scope_pending)`+where+` ORDER BY owner_revision LIMIT 64`, args...)
		if err != nil {
			return err
		}
		ids := make([]int64, 0, 64)
		for cursor.Next() {
			var id int64
			var typ string
			if err = cursor.Scan(&id, &typ); err != nil {
				break
			}
			if typ != "integer" || id < 1 {
				err = errErasureBasisAuthority
				break
			}
			if err = d.charge(1, 16); err != nil {
				break
			}
			ids = append(ids, id)
		}
		err = errors.Join(err, cursor.Err(), cursor.Close())
		if err != nil {
			return err
		}
		if len(ids) == 0 {
			break
		}
		for _, id := range ids {
			n, e := d.native(id)
			if e != nil {
				return e
			}
			var headers, refs int64
			if e = d.exec.QueryRowContext(d.ctx, `SELECT (SELECT count(*) FROM erasure_basis_policy_scope_header WHERE owner_revision=?),(SELECT count(*) FROM erasure_basis_policy_scope_refs WHERE owner_revision=?)`, id, id).Scan(&headers, &refs); e != nil {
				return e
			}
			if headers == 0 && refs == 0 {
				if e = d.sync(id, n); e != nil {
					return e
				}
			} else {
				if e = d.check(id, n); e != nil {
					return e
				}
				if e = d.admit(id, n); e != nil {
					return e
				}
				if _, e = d.exec.ExecContext(d.ctx, `DELETE FROM erasure_basis_policy_scope_pending WHERE owner_revision=?`, id); e != nil {
					return e
				}
			}
		}
		after = ids[len(ids)-1]
		first = false
	}
	if err := admitAuthorization(d.ctx, d.admission, struct {
		PolicyScopeInventoryVerified bool `json:"policy_scope_inventory_verified"`
		Rows, Bytes                  int64
	}{true, d.usedRows, d.usedBytes}); err != nil {
		return err
	}
	_, err := d.exec.ExecContext(d.ctx, `UPDATE erasure_basis_policy_scope_state SET checked=1 WHERE singleton=1 AND NOT EXISTS(SELECT 1 FROM erasure_basis_policy_scope_pending)`)
	if err != nil {
		return err
	}
	return d.ready()
}

// Explicit existing-database preparation uses a real owner-management admission
// and transaction. Configured reopen keeps the durable, verified index. Failure
// rolls back all partial backfill; callers choose a finite global budget.
func (s *Store) bootstrapAuthorizationScopeProjection(ctx context.Context, admission scopepolicy.Admission, maxRows, maxBytes int64) error {
	s.authority.Lock()
	defer s.authority.Unlock()
	if maxRows < 1 || maxRows > 1048576 || maxBytes < 8192 || maxBytes > 256<<20 {
		return errErasureBasisMutationBudget
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	exec, err := wrapErasureBasisSQLTx(tx)
	if err != nil {
		return err
	}
	d := &policyScopeProjection{ctx: ctx, exec: exec, admission: admission, maxRows: maxRows, maxBytes: maxBytes}
	if err = d.bootstrap(); err != nil {
		return err
	}
	return tx.Commit()
}
func prepareAuthorizationPolicyScope(ctx context.Context, tx *sql.Tx, admission scopepolicy.Admission, revision int64, raw string, policy scopepolicy.Configuration) (*policyScopeProjection, error) {
	exec, err := wrapErasureBasisSQLTx(tx)
	if err != nil {
		return nil, err
	}
	d := &policyScopeProjection{ctx: ctx, exec: exec, admission: admission, maxRows: 1 << 20, maxBytes: 64 << 20}
	// Pre-admit the new exact tuples before native scopes/configuration/audit DML.
	if err = d.charge(0, 0); err != nil {
		return nil, err
	}
	if err = d.admit(revision+1, policyScopeNative{raw: raw, refs: policyScopeReferences(policy)}); err != nil {
		return nil, err
	}
	if err = d.ready(); err == nil {
		return d, nil
	}
	// Only a genuine not-ready inventory takes the bounded upgrade path. SQL,
	// cancellation, malformed-state and budget errors retain their exact failure.
	if !errors.Is(err, errErasureBasisDependencyUncovered) {
		return nil, err
	}
	// The real authenticated Configure caller supplied this admission after its
	// ordinary policy validation. Verify/backfill before any new native DML in
	// that same transaction. Any later denial or budget error rolls it all back.
	// This authenticates index tuples, not the entire native audit chain.
	if err = d.bootstrap(); err != nil {
		return nil, err
	}
	return d, nil
}
func (d *policyScopeProjection) dependents(p *erasureBasisPublication, id erasureBasisPublicationIdentity, emit func(erasureBasisPublicationIdentity) error) error {
	if p == nil || p.ctx != d.ctx || p.exec != d.exec || p.observer == nil || emit == nil || id.family != "scope_registry" {
		return errErasureBasisDependencyUncovered
	}
	if err := d.ready(); err != nil {
		return err
	}
	parts, err := decodeErasureBasisNativeKey(d.ctx, id.family, id.key)
	if err != nil {
		return err
	}
	scope, ok := parts[0].(string)
	if !ok || !scopepolicy.ScopeID(scope) {
		return errErasureBasisAuthority
	}
	var count int64
	if err = d.exec.QueryRowContext(d.ctx, `SELECT count(*) FROM erasure_basis_policy_scope_refs INDEXED BY erasure_basis_policy_scope_reverse WHERE scope_id=?`, scope).Scan(&count); err != nil {
		return err
	}
	if count < 0 || count > d.maxRows || count > d.maxBytes/16 {
		return errErasureBasisMutationBudget
	}
	if err = d.charge(count, 16*count); err != nil {
		return err
	}
	cursor, err := d.exec.QueryContext(d.ctx, `SELECT owner_revision,typeof(owner_revision) FROM erasure_basis_policy_scope_refs INDEXED BY erasure_basis_policy_scope_reverse WHERE scope_id=? ORDER BY owner_revision`, scope)
	if err != nil {
		return err
	}
	ids := make([]int64, 0, int(count))
	for cursor.Next() {
		var id int64
		var typ string
		if err = cursor.Scan(&id, &typ); err != nil {
			break
		}
		if typ != "integer" || id < 1 {
			err = errErasureBasisAuthority
			break
		}
		ids = append(ids, id)
	}
	err = errors.Join(err, cursor.Err(), cursor.Close())
	if err != nil {
		return err
	}
	if int64(len(ids)) != count {
		return errErasureBasisAuthority
	}
	// One shared budget spans all owners. A subsequent owner is never hydrated
	// or emitted if its scalar reservation exceeds the remaining frontier budget.
	for _, revision := range ids {
		n, e := d.native(revision)
		if e != nil {
			return e
		}
		if e = d.check(revision, n); e != nil {
			return e
		}
		key, e := encodeErasureBasisNativeKey(d.ctx, "authorization_events", []any{revision})
		if e != nil {
			return e
		}
		if e = emit(erasureBasisPublicationIdentity{family: "authorization_events", key: key}); e != nil {
			return e
		}
	}
	return nil
}
func (d *policyScopeProjection) compose(base erasureBasisDependencyRegistry) (erasureBasisDependencyRegistry, error) {
	if base == nil {
		return nil, errErasureBasisDependencyUncovered
	}
	out := make(erasureBasisDependencyRegistry, len(base))
	for family, rule := range base {
		rule.selectors = append([]erasureBasisDependencySelector(nil), rule.selectors...)
		out[family] = rule
	}
	rule, ok := out["scope_registry"]
	if !ok {
		return nil, errErasureBasisDependencyUncovered
	}
	if _, ok = out["authorization_events"]; !ok {
		return nil, errErasureBasisDependencyUncovered
	}
	rule.selectors = append(rule.selectors, d.dependents)
	out["scope_registry"] = rule
	return out, nil
}
