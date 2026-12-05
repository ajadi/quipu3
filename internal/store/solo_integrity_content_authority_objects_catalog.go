package store

import (
	"context"
	"database/sql"
	"encoding/json"
)

func soloIntegrityAuthorityObjectsCatalogTable(name string) bool {
	return name == "erasure_basis_solo_authority_objects" || name == "erasure_basis_solo_authority_projection_state"
}

// Reuse the native canonical Objects equation after historical get/history
// authorization. The immutable transaction prevents projection replacement
// between this comparison and the terminal catalog proof.
func checkSoloIntegrityEventObjects(ctx context.Context, tx *sql.Tx, a soloHistoricalAuthority) error {
	if a.Kind != "event" {
		return sanitationUnavailable()
	}
	_, raw, err := makeSoloHistoricalAuthority(a.Core, a.Kind, a.Image, a.Atom, a.Revision, a.Objects)
	if err != nil {
		return err
	}
	return checkSoloAuthorityObjectProjection(ctx, erasureBasisSQLTx{tx: tx}, a, soloDigest([]byte(raw)))
}

// Every event owner has already been authorized and compared by the source
// cursor; the seal inventory additionally excludes payload and dangling owners.
// State is committed as evidence, never used as an authorization shortcut.
func (c *soloIntegrityContentCatalogCursor) proveAuthorityObjectsCatalog(ctx context.Context) error {
	if err := c.fence(ctx); err != nil {
		return err
	}
	if !c.sealsDone || c.seals != c.atoms.events {
		return sanitationUnavailable()
	}
	a, err := c.atoms.Finalize(ctx)
	if err != nil {
		return err
	}
	if !c.authorityObjectsStart {
		// Even physically damaged singleton rows are inspected without a full count.
		rows, e := c.atoms.lease.tx.QueryContext(ctx, `SELECT typeof(singleton)='integer' AND singleton=1 AND typeof(complete)='integer' AND complete IN (0,1),complete FROM erasure_basis_solo_authority_projection_state LIMIT 2`)
		if e != nil {
			return e
		}
		count := 0
		for rows.Next() {
			var valid bool
			var complete int64
			if e = rows.Scan(&valid, &complete); e != nil {
				break
			}
			count++
			if !valid || count > 1 {
				e = sanitationUnavailable()
				break
			}
			c.authorityComplete = complete
		}
		if e == nil {
			e = rows.Err()
		}
		closeErr := rows.Close()
		if e != nil {
			return e
		}
		if closeErr != nil {
			return closeErr
		}
		if count != 1 {
			return sanitationUnavailable()
		}
		c.authorityObjectsStart = true
		c.authorityObjectsFirst = true
	}
	// Use the physical rowid, including nonpositive first keys. The explicit
	// first-page query avoids an OR sentinel that could disable the keyset seek.
	seek := ""
	var args []any
	if !c.authorityObjectsFirst {
		seek = " WHERE p.rowid>?"
		args = []any{c.authorityObjectsLast}
	}
	rows, e := c.atoms.lease.tx.QueryContext(ctx, `SELECT p.rowid,EXISTS(SELECT 1 FROM solo_historical_authority h WHERE h.image_kind=p.image_kind AND h.image_id=p.image_id) FROM erasure_basis_solo_authority_objects p`+seek+` ORDER BY p.rowid LIMIT 64`, args...)
	if e != nil {
		return e
	}
	count := 0
	for rows.Next() {
		var row int64
		var parent bool
		if e = rows.Scan(&row, &parent); e != nil {
			break
		}
		if !parent {
			e = sanitationUnavailable()
			break
		}
		c.authorityObjectsLast = row
		c.authorityObjectsFirst = false
		count++
	}
	if e == nil {
		e = rows.Err()
	}
	closeErr := rows.Close()
	if e != nil {
		return e
	}
	if closeErr != nil {
		return closeErr
	}
	if count == 64 {
		return nil
	}
	raw, err := json.Marshal([]any{"solo-authority-object-catalog/v1", a.Core, a.Schema, a.Epoch, a.Digest, a.Events, c.authorityComplete})
	if err != nil {
		return err
	}
	if err = c.fence(ctx); err != nil {
		return err
	}
	c.authorityObjectsDigest = soloDigest(raw)
	c.authorityObjectsDone = true
	return nil
}
