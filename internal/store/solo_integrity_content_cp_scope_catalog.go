package store

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/json"

	"github.com/ajadi/quipu3/internal/domain"
)

func soloIntegrityCPScopeCatalogTable(name string) bool {
	return erasureBasisCPScopeOwnerTable(name) || name == "erasure_basis_working_context_scope_state" || name == "erasure_basis_procedure_scope_state"
}

// This proves only the physical membership projections. Native CP body/history
// still require their own content proofs. Never bootstrap, clear pending work,
// or change checked state while inspecting the immutable source transaction.
func (c *soloIntegrityContentCatalogCursor) stepCPScopeCatalog(ctx context.Context) (bool, error) {
	if err := c.fence(ctx); err != nil {
		return false, err
	}
	if c.ownerControl == nil || c.ownerControlProof.Digest == "" {
		return false, sanitationUnavailable()
	}
	if c.cpScopeHash == nil {
		c.cpScopeHash = sha256.New()
		if err := json.NewEncoder(c.cpScopeHash).Encode([]any{"solo-cp-scope-catalog/v1", c.ownerControlProof.Digest}); err != nil {
			return false, err
		}
	}
	configs := [...]erasureBasisCPConfig{erasureBasisCPWorkingContext, erasureBasisCPProcedure}
	if c.cpScopeFamily >= len(configs) {
		c.cpScopeDone = true
		return true, nil
	}
	exec, err := wrapErasureBasisSQLTx(c.atoms.lease.tx)
	if err != nil {
		return false, err
	}
	d := &cpScopeProjection{ctx: ctx, exec: exec, c: configs[c.cpScopeFamily], maxRows: 18, maxBytes: 128 << 10,
		admit: func(ctx context.Context, _ erasureBasisExecutor, _ erasureBasisPublicationCost) error {
			return c.fence(ctx)
		}}
	if !c.cpScopeStarted {
		var count, valid, checked int64
		if err := c.atoms.lease.tx.QueryRowContext(ctx, "SELECT count(*),coalesce(sum(CASE WHEN typeof(singleton)='integer' AND singleton=1 AND typeof(checked)='integer' AND checked IN (0,1) THEN 1 ELSE 0 END),0) FROM "+d.table("state")).Scan(&count, &valid); err != nil {
			return false, err
		}
		if count != 1 || valid != 1 {
			return false, sanitationUnavailable()
		}
		if err := c.atoms.lease.tx.QueryRowContext(ctx, "SELECT checked FROM "+d.table("state")+" WHERE singleton=1").Scan(&checked); err != nil {
			return false, err
		}
		if err := json.NewEncoder(c.cpScopeHash).Encode([]any{d.c.prefix, checked}); err != nil {
			return false, err
		}
		c.cpScopeStarted = true
	}
	owners := "WITH owners(id) AS (SELECT " + d.c.id + " FROM " + d.c.prefix + "_records UNION SELECT " + d.c.id + " FROM " + d.table("headers") + " UNION SELECT " + d.c.id + " FROM " + d.table("refs") + " UNION SELECT " + d.c.id + " FROM " + d.table("pending") + ") "
	var valid bool
	err = c.atoms.lease.tx.QueryRowContext(ctx, owners+"SELECT typeof(id)='text' AND length(CAST(id AS BLOB))=36 FROM owners WHERE (? OR id>?) ORDER BY id LIMIT 1", c.cpScopeAfter == "", c.cpScopeAfter).Scan(&valid)
	if err == sql.ErrNoRows {
		c.cpScopeFamily++
		c.cpScopeAfter = ""
		c.cpScopeStarted = false
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if !valid {
		return false, sanitationUnavailable()
	}
	var id string
	if err = c.atoms.lease.tx.QueryRowContext(ctx, owners+"SELECT id FROM owners WHERE (? OR id>?) ORDER BY id LIMIT 1", c.cpScopeAfter == "", c.cpScopeAfter).Scan(&id); err != nil {
		return false, err
	}
	if domain.ValidateID(id) != nil {
		return false, sanitationUnavailable()
	}
	native, err := d.native(id)
	if err != nil {
		return false, err
	}
	absent, err := d.check(id, native)
	if err != nil {
		return false, err
	}
	if native.exists && absent {
		return false, sanitationUnavailable()
	}
	var pending bool
	if err = c.atoms.lease.tx.QueryRowContext(ctx, "SELECT EXISTS(SELECT 1 FROM "+d.table("pending")+" WHERE "+d.c.id+"=?)", id).Scan(&pending); err != nil {
		return false, err
	}
	// A deleted owner's pending tombstone carries no membership authority.
	// check already refused any remaining header/reference for that owner.
	if err = json.NewEncoder(c.cpScopeHash).Encode([]any{d.c.prefix, id, native.exists, native.hash, len(native.scopes), pending}); err != nil {
		return false, err
	}
	c.cpScopeAfter = id
	c.cpScopeOwners++
	return false, nil
}
