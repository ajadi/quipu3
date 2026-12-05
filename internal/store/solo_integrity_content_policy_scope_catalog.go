package store

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/json"

	"github.com/ajadi/quipu3/internal/domain"
)

func soloIntegrityPolicyScopeCatalogTable(name string) bool {
	switch name {
	case "erasure_basis_policy_scope_header", "erasure_basis_policy_scope_refs", "erasure_basis_policy_scope_pending", "erasure_basis_policy_scope_state":
		return true
	}
	return false
}

// Authenticate the complete native/derived owner union, one revision per call.
// Pending work and the checked bit are evidence, never repaired or consumed.
// The native decoder reserves JSON expansion before hydration; its finite
// per-owner budget is released on return and does not grow with the inventory.
func (c *soloIntegrityContentCatalogCursor) stepPolicyScopeCatalog(ctx context.Context) (bool, error) {
	if err := c.fence(ctx); err != nil {
		return false, err
	}
	if c.ownerControl == nil || c.ownerControlProof.Digest == "" {
		return false, domain.Fail("not_available", "policy-scope catalog requires authenticated owner-control content")
	}
	if c.policyScopeHash == nil {
		var count, valid, checked int64
		if err := c.atoms.lease.tx.QueryRowContext(ctx, `SELECT count(*),coalesce(sum(CASE WHEN typeof(singleton)='integer' AND singleton=1 AND typeof(checked)='integer' AND checked IN (0,1) THEN 1 ELSE 0 END),0) FROM erasure_basis_policy_scope_state`).Scan(&count, &valid); err != nil {
			return false, err
		}
		if count != 1 || valid != 1 {
			return false, sanitationUnavailable()
		}
		if err := c.atoms.lease.tx.QueryRowContext(ctx, `SELECT checked FROM erasure_basis_policy_scope_state WHERE singleton=1`).Scan(&checked); err != nil {
			return false, err
		}
		c.policyScopeHash = sha256.New()
		if err := json.NewEncoder(c.policyScopeHash).Encode([]any{"solo-policy-scope-catalog/v1", c.ownerControlProof.Digest, checked}); err != nil {
			return false, err
		}
	}
	const owners = `WITH owners(id) AS (
 SELECT revision FROM authorization_events UNION SELECT owner_revision FROM erasure_basis_policy_scope_header
 UNION SELECT owner_revision FROM erasure_basis_policy_scope_refs UNION SELECT owner_revision FROM erasure_basis_policy_scope_pending) `
	var valid bool
	err := c.atoms.lease.tx.QueryRowContext(ctx, owners+`SELECT typeof(id)='integer' AND id>0 FROM owners WHERE (? OR id>?) ORDER BY id LIMIT 1`, c.policyScopeOwners == 0, c.policyScopeAfter).Scan(&valid)
	if err == sql.ErrNoRows {
		if c.policyScopeOwners != c.ownerControlProof.Audit {
			return false, sanitationUnavailable()
		}
		c.policyScopeDone = true
		return true, nil
	}
	if err != nil {
		return false, err
	}
	if !valid {
		return false, sanitationUnavailable()
	}
	var revision int64
	if err = c.atoms.lease.tx.QueryRowContext(ctx, owners+`SELECT id FROM owners WHERE (? OR id>?) ORDER BY id LIMIT 1`, c.policyScopeOwners == 0, c.policyScopeAfter).Scan(&revision); err != nil {
		return false, err
	}
	exec, err := wrapErasureBasisSQLTx(c.atoms.lease.tx)
	if err != nil {
		return false, err
	}
	// Only native/check are used. This callback supplies a live read fence,
	// not write admission or permission to bootstrap a derivative.
	d := &policyScopeProjection{ctx: ctx, exec: exec, maxRows: 2*65536 + 2, maxBytes: 16 << 20,
		admission: func(ctx context.Context, _ json.RawMessage) error { return c.fence(ctx) }}
	native, err := d.native(revision)
	if err != nil {
		return false, err
	}
	if err = d.check(revision, native); err != nil {
		return false, err
	}
	var pending bool
	if err = c.atoms.lease.tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM erasure_basis_policy_scope_pending WHERE owner_revision=?)`, revision).Scan(&pending); err != nil {
		return false, err
	}
	if err = json.NewEncoder(c.policyScopeHash).Encode([]any{revision, native.hash, int64(len(native.refs)), pending}); err != nil {
		return false, err
	}
	c.policyScopeOwners++
	c.policyScopeAfter = revision
	return false, nil
}
