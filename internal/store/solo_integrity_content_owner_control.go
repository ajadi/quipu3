package store

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"

	"github.com/ajadi/quipu3/internal/domain"
	"github.com/ajadi/quipu3/internal/scopepolicy"
)

// Owner-control receipts cover live registry, guard and configuration audit
// rows only. They confer neither disclosure rights nor physical-copy authority.
type soloIntegrityContentOwnerControl struct {
	Core, Schema, SessionControl, Digest             string
	Epoch, Registry, Scopes, Bindings, Guards, Audit int64
	Projects                                         int64
}

type soloIntegrityOwnerControlCursor struct {
	parent   *soloIntegritySessionCursor
	session  soloIntegrityContentSession
	guard    *soloIntegrityAtomSourceCursor
	registry map[string]bool
	phase    int
	last     int64
	first    bool
	counts   [6]int64
	changed  int64
}

func (s *Store) beginSoloIntegrityContentOwnerControl(ctx context.Context, parent *soloIntegritySessionCursor) (*soloIntegrityOwnerControlCursor, error) {
	if s == nil || parent == nil || parent.guard == nil || parent.guard.store != s {
		return nil, sanitationUnavailable()
	}
	work := ctx
	if err := soloOwnerControlBounds(work, parent.guard.lease.tx); err != nil {
		return nil, parent.guard.reject(soloIntegrityWorkError(ctx, err))
	}
	receipt, err := parent.Finalize(work)
	if err != nil {
		return nil, err
	}
	guard := *parent.guard
	guard.digest = sha256.New()
	c := &soloIntegrityOwnerControlCursor{parent: parent, session: receipt, guard: &guard, registry: make(map[string]bool), first: true}
	if err = c.fence(work); err == nil {
		err = guard.encode([]any{"solo-owner-control/v2", receipt})
	}
	if err != nil {
		return nil, guard.reject(soloIntegrityWorkError(ctx, err))
	}
	return c, nil
}

// Scalar bounds precede every authorization snapshot and registry map allocation.
// This deliberately limits a proof's resident metadata, not database row count.
func soloOwnerControlBounds(ctx context.Context, tx *sql.Tx) error {
	if err := soloSessionControlBounds(ctx, tx); err != nil {
		return err
	}
	var registry, ids, projects, projectBytes, guards, guardBytes, atoms, members, memberBytes, configuration int64
	if err := tx.QueryRowContext(ctx, `SELECT count(*),coalesce(sum(length(CAST(scope_id AS BLOB))),0) FROM scope_registry`).Scan(&registry, &ids); err != nil {
		return err
	}
	if err := tx.QueryRowContext(ctx, `SELECT count(*),coalesce(sum(coalesce(length(CAST(project_id AS BLOB)),0)),0) FROM project_registry`).Scan(&projects, &projectBytes); err != nil {
		return err
	}
	if err := tx.QueryRowContext(ctx, `SELECT count(*),coalesce(sum(length(CAST(guard AS BLOB))+length(CAST(atom_id AS BLOB))),0) FROM object_guards`).Scan(&guards, &guardBytes); err != nil {
		return err
	}
	if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM atoms`).Scan(&atoms); err != nil {
		return err
	}
	if err := tx.QueryRowContext(ctx, `SELECT count(*),coalesce(sum(length(CAST(m.atom_id AS BLOB))+length(CAST(m.scope_id AS BLOB))),0) FROM atom_memberships m JOIN atoms a ON a.id=m.atom_id WHERE m.active=1 AND a.authorization_model='scope-policy-v1'`).Scan(&members, &memberBytes); err != nil {
		return err
	}
	if err := tx.QueryRowContext(ctx, `SELECT length(CAST(configuration AS BLOB)) FROM authorization_config WHERE singleton=1`).Scan(&configuration); err != nil {
		return err
	}
	// Account for both registry maps, snapshot object/member storage and JSON
	// expansion. Reserve space for the one historical proof/audit row in flight.
	for _, n := range []int64{registry, projects, guards, atoms, members} {
		if n < 0 || n > scopepolicy.MaxEntries {
			return domain.Fail("backpressure", "owner-control metadata count exceeds its resident budget")
		}
	}
	for _, n := range []int64{ids, projectBytes, guardBytes, memberBytes, configuration} {
		if n < 0 || n > 2<<20 {
			return domain.Fail("backpressure", "owner-control metadata bytes exceed its resident budget")
		}
	}
	if registry*256+ids*2+projects*128+projectBytes+guardBytes*8+guards*512+atoms*512+members*128+memberBytes+configuration*8+(512<<10) > 2<<20 {
		return domain.Fail("backpressure", "owner-control authorization metadata exceeds its resident budget")
	}
	return soloIntegrityContextError(ctx)
}

func (c *soloIntegrityOwnerControlCursor) fence(ctx context.Context) error {
	return c.fenceWith(ctx, nil)
}

func (c *soloIntegrityOwnerControlCursor) fenceWith(ctx context.Context, w *soloReadOwnerWitness) error {
	if c == nil || c.guard == nil || c.parent == nil {
		return sanitationUnavailable()
	}
	if err := soloOwnerControlBounds(ctx, c.guard.lease.tx); err != nil {
		return err
	}
	if err := c.guard.fenceWith(ctx, w); err != nil {
		return err
	}
	current, err := c.parent.finalizeWith(ctx, w)
	if err != nil {
		return err
	}
	if current != c.session {
		return domain.Fail("conflict", "owner-control source binding changed")
	}
	return nil

}

// The closed queries enumerate physical rows independently, including rowid<=0.
// No payload or actor string is fetched before its scalar bound and live fence.
func (c *soloIntegrityOwnerControlCursor) Step(ctx context.Context) (done bool, err error) {
	if c == nil || c.guard == nil {
		return false, sanitationUnavailable()
	}
	defer func() {
		if err != nil {
			done = false
			err = c.guard.reject(soloIntegrityWorkError(ctx, err))
		}
	}()
	work := ctx
	if err = c.fence(work); err != nil {
		return false, err
	}
	tables := [6]string{"scope_registry", "scopes", "legacy_scope_bindings", "object_guards", "authorization_events", "project_registry"}
	// The correlated scalar preserves independent guard enumeration: missing
	// atom/event/seal rows remain visible and guardRow rejects them. Include the
	// historical body before materializing it, not just the current guard JSON.
	guardLength := `length(CAST(atom_id AS BLOB))+length(CAST(guard AS BLOB))+
		coalesce((SELECT length(CAST(h.authority_metadata AS BLOB))
		FROM solo_historical_authority h WHERE h.image_kind='event'
		AND h.atom_id=object_guards.atom_id
		AND h.atom_revision=(SELECT revision FROM atoms WHERE id=object_guards.atom_id)
		AND h.image_id=(SELECT e.id FROM events e WHERE e.atom_id=object_guards.atom_id
		AND e.atom_revision=(SELECT revision FROM atoms WHERE id=object_guards.atom_id))),0)`
	lengths := [6]string{"length(CAST(scope_id AS BLOB))+length(CAST(family AS BLOB))+length(CAST(local_id AS BLOB))", "length(CAST(scope_key AS BLOB))+coalesce(length(CAST(mode AS BLOB)),0)+coalesce(length(CAST(project_id AS BLOB)),0)", "length(CAST(physical_scope AS BLOB))+length(CAST(scope_id AS BLOB))", guardLength, "length(CAST(configuration AS BLOB))+length(CAST(actor AS BLOB))+length(CAST(reason AS BLOB))", "coalesce(length(CAST(project_id AS BLOB)),0)"}
	var hydrated int64
	for n := 0; n < 64 && c.phase < 6; {
		if err = c.fence(work); err != nil {
			return false, err
		}
		var row, size int64
		query := `SELECT rowid,` + lengths[c.phase] + ` FROM ` + tables[c.phase] + ` WHERE (? OR rowid>?) ORDER BY rowid LIMIT 1`
		err = c.guard.lease.tx.QueryRowContext(work, query, c.first, c.last).Scan(&row, &size)
		if err == sql.ErrNoRows {
			err = nil
			c.phase++
			c.first = true
			c.last = 0
			continue
		}
		if err != nil {
			return false, err
		}
		if size < 0 || size+128 > 64<<10 {
			return false, domain.Fail("backpressure", "owner-control row exceeds its step metadata budget")
		}
		if hydrated+size+128 > 64<<10 {
			break
		}
		if err = c.row(work, row); err != nil {
			return false, err
		}
		hydrated += size + 128
		c.last, c.first = row, false
		c.counts[c.phase]++
		n++
	}
	if err = c.fence(work); err != nil {
		return false, err
	}
	return c.phase == 6, nil
}

func (c *soloIntegrityOwnerControlCursor) row(ctx context.Context, row int64) error {
	tx := c.guard.lease.tx
	switch c.phase {
	case 0:
		var id, family, local string
		if err := tx.QueryRowContext(ctx, `SELECT scope_id,family,local_id FROM scope_registry WHERE rowid=?`, row).Scan(&id, &family, &local); err != nil {
			return err
		}
		if !scopepolicy.ScopeID(id) || id != family+":"+local || c.registry[id] {
			return sanitationUnavailable()
		}
		c.registry[id] = true
		return c.guard.encode([]any{c.phase, row, id, family, local})
	case 1:
		var key, mode, project, binding string
		if err := tx.QueryRowContext(ctx, `SELECT scope_key,coalesce(mode,''),coalesce(project_id,'') FROM scopes WHERE rowid=?`, row).Scan(&key, &mode, &project); err != nil {
			return err
		}
		expected := "user:" + c.guard.core
		if mode == "project" {
			if !scopepolicy.Text(project) || key != "project:"+project {
				return sanitationUnavailable()
			}
			expected = key
		} else if mode != "global" || key != "global" || project != "" {
			return sanitationUnavailable()
		}
		var size int64
		if err := tx.QueryRowContext(ctx, `SELECT length(CAST(scope_id AS BLOB)) FROM legacy_scope_bindings WHERE physical_scope=?`, key).Scan(&size); err != nil || size < 1 || size > 512 {
			return soloIntegritySafeWorkError(ctx, err, sanitationUnavailable())
		}
		if err := tx.QueryRowContext(ctx, `SELECT scope_id FROM legacy_scope_bindings WHERE physical_scope=?`, key).Scan(&binding); err != nil {
			return soloIntegritySafeWorkError(ctx, err, sanitationUnavailable())
		}
		if binding != expected || !c.registry[binding] {
			return sanitationUnavailable()
		}
		return c.guard.encode([]any{c.phase, row, key, mode, project, binding})
	case 2:
		var key, id, mode, project string
		if err := tx.QueryRowContext(ctx, `SELECT physical_scope,scope_id FROM legacy_scope_bindings WHERE rowid=?`, row).Scan(&key, &id); err != nil {
			return err
		}
		var size int64
		if err := tx.QueryRowContext(ctx, `SELECT coalesce(length(CAST(mode AS BLOB)),0)+coalesce(length(CAST(project_id AS BLOB)),0) FROM scopes WHERE scope_key=?`, key).Scan(&size); err != nil || size < 1 || size > 1024 {
			return soloIntegritySafeWorkError(ctx, err, sanitationUnavailable())
		}
		if err := tx.QueryRowContext(ctx, `SELECT coalesce(mode,''),coalesce(project_id,'') FROM scopes WHERE scope_key=?`, key).Scan(&mode, &project); err != nil {
			return soloIntegritySafeWorkError(ctx, err, sanitationUnavailable())
		}
		expected := "user:" + c.guard.core
		if mode == "project" {
			if !scopepolicy.Text(project) || key != "project:"+project {
				return sanitationUnavailable()
			}
			expected = key
		} else if mode != "global" || key != "global" || project != "" {
			return sanitationUnavailable()
		}
		if !c.registry[id] || id != expected {
			return sanitationUnavailable()
		}
		return c.guard.encode([]any{c.phase, row, key, id})
	case 3:
		return c.guardRow(ctx, row)
	case 4:
		var revision, changed int64
		var raw, actor, reason string
		// c.fence has authenticated the live maintenance owner before audit hydration.
		if err := tx.QueryRowContext(ctx, `SELECT revision,configuration,actor,reason,changed_at FROM authorization_events WHERE rowid=?`, row).Scan(&revision, &raw, &actor, &reason, &changed); err != nil {
			return err
		}
		if revision != c.counts[4]+1 || revision > c.session.ConfigRevision || changed < c.changed || !scopepolicy.Text(actor) || !scopepolicy.Text(reason) {
			return sanitationUnavailable()
		}
		var policy scopepolicy.Configuration
		if err := json.Unmarshal([]byte(raw), &policy); err != nil {
			return soloIntegritySafeWorkError(ctx, err, sanitationUnavailable())
		}
		if err := policy.Validate(c.registry); err != nil {
			return err
		}
		if revision == c.session.ConfigRevision {
			var match bool
			if err := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM authorization_config WHERE singleton=1 AND revision=? AND configuration=? AND actor=? AND reason=? AND changed_at=?)`, revision, raw, actor, reason, changed).Scan(&match); err != nil {
				return err
			}
			if !match {
				return sanitationUnavailable()
			}
		}
		c.changed = changed
		return c.guard.encode([]any{c.phase, row, revision, raw, actor, reason, changed})
	case 5:
		// A registered project is a typed, valid project ID whose scope phase 0
		// already proved. A rowid table admits NULL and BLOB keys, and the
		// registering trigger ignores a scope it could not insert, so both are
		// checked rather than assumed (TASK-144 144d; TASK-156 item 6).
		var kind, id string
		var size int64
		if err := tx.QueryRowContext(ctx, `SELECT typeof(project_id),coalesce(CAST(project_id AS TEXT),''),coalesce(length(CAST(project_id AS BLOB)),-1) FROM project_registry WHERE rowid=?`, row).Scan(&kind, &id, &size); err != nil {
			return err
		}
		// The byte length guards against a value the text conversion shortened.
		if kind != "text" || size != int64(len(id)) || (domain.Scope{Mode: "project", ProjectID: id}).Validate() != nil || !scopepolicy.ScopeID("project:"+id) || !c.registry["project:"+id] {
			return sanitationUnavailable()
		}
		return c.guard.encode([]any{c.phase, row, id})
	}
	return sanitationUnavailable()
}

func (c *soloIntegrityOwnerControlCursor) guardRow(ctx context.Context, row int64) error {
	tx := c.guard.lease.tx
	var atom string
	var bytes int64
	if err := tx.QueryRowContext(ctx, `SELECT length(CAST(atom_id AS BLOB)) FROM object_guards WHERE rowid=?`, row).Scan(&bytes); err != nil {
		return err
	}
	if bytes > 512 {
		return sanitationUnavailable()
	}
	if err := tx.QueryRowContext(ctx, `SELECT atom_id FROM object_guards WHERE rowid=?`, row).Scan(&atom); err != nil {
		return err
	}
	var head, meta int64
	var model, event string
	if err := tx.QueryRowContext(ctx, `SELECT length(CAST(authorization_model AS BLOB)) FROM atoms WHERE id=?`, atom).Scan(&meta); err != nil {
		return soloIntegritySafeWorkError(ctx, err, sanitationUnavailable())
	}
	if meta > 512 {
		return sanitationUnavailable()
	}
	if err := tx.QueryRowContext(ctx, `SELECT revision,authorization_model FROM atoms WHERE id=?`, atom).Scan(&head, &model); err != nil {
		return soloIntegritySafeWorkError(ctx, err, sanitationUnavailable())
	}
	if model != "scope-policy-v1" || head < 1 {
		return sanitationUnavailable()
	}
	if err := tx.QueryRowContext(ctx, `SELECT length(CAST(id AS BLOB)) FROM events WHERE atom_id=? AND atom_revision=?`, atom, head).Scan(&meta); err != nil {
		return soloIntegritySafeWorkError(ctx, err, sanitationUnavailable())
	}
	if meta > 512 {
		return sanitationUnavailable()
	}
	if err := tx.QueryRowContext(ctx, `SELECT id FROM events WHERE atom_id=? AND atom_revision=?`, atom, head).Scan(&event); err != nil {
		return err
	}
	if err := tx.QueryRowContext(ctx, `SELECT length(CAST(authority_metadata AS BLOB)) FROM solo_historical_authority WHERE image_kind='event' AND image_id=? AND atom_id=? AND atom_revision=?`, event, atom, head).Scan(&meta); err != nil {
		return soloIntegritySafeWorkError(ctx, err, sanitationUnavailable())
	}
	if meta > 65536 {
		return domain.Fail("backpressure", "guard historical authority is oversized")
	}
	proofCtx := withSoloHistoricalReadMemo(withSoloAuthoritySnapshot(ctx, c.guard.store, tx))
	a, err := c.guard.store.soloHistoricalAuthority(proofCtx, tx, "event", event, atom, head)
	if err != nil {
		return err
	}
	expiry, err := c.guard.store.soloHistoricalReadAuthority(proofCtx, tx, c.guard.owner, a, "get", "history")
	if err != nil {
		return err
	}
	if err = c.guard.lease.narrowExpiry(expiry); err != nil {
		return err
	}
	if err = c.fence(ctx); err != nil {
		return err
	}
	var revision int64
	var raw string
	if err = tx.QueryRowContext(ctx, `SELECT revision,guard FROM object_guards WHERE rowid=?`, row).Scan(&revision, &raw); err != nil {
		return err
	}
	var guard scopepolicy.Guard
	if err = json.Unmarshal([]byte(raw), &guard); err != nil {
		return soloIntegritySafeWorkError(ctx, err, sanitationUnavailable())
	}
	if err = guard.Validate(c.registry); err != nil {
		return err
	}
	if revision < 1 || guard.EvidenceState != "available" {
		return sanitationUnavailable()
	}
	return c.guard.encode([]any{c.phase, row, atom, revision, raw})
}

func (c *soloIntegrityOwnerControlCursor) Finalize(ctx context.Context) (r soloIntegrityContentOwnerControl, err error) {
	return c.finalizeWith(ctx, nil)
}

func (c *soloIntegrityOwnerControlCursor) finalizeWith(ctx context.Context, w *soloReadOwnerWitness) (r soloIntegrityContentOwnerControl, err error) {
	if c == nil || c.guard == nil {
		return r, sanitationUnavailable()
	}
	defer func() {
		if err != nil {
			r = soloIntegrityContentOwnerControl{}
			err = c.guard.reject(soloIntegrityWorkError(ctx, err))
		}
	}()
	work := ctx
	if err = c.fenceWith(work, w); err != nil {
		return r, err
	}
	if c.phase != 6 {
		return r, domain.Fail("backpressure", "owner-control inventory is incomplete")
	}
	if c.counts[4] != c.session.ConfigRevision {
		return r, sanitationUnavailable()
	}
	var missing bool
	if err = c.guard.lease.tx.QueryRowContext(work, `SELECT EXISTS(SELECT 1 FROM atoms a WHERE NOT EXISTS(SELECT 1 FROM object_guards g WHERE g.atom_id=a.id))`).Scan(&missing); err != nil {
		return r, err
	}
	if missing {
		return r, sanitationUnavailable()
	}
	return soloIntegrityContentOwnerControl{Core: c.guard.core, Schema: c.guard.schema.Digest, SessionControl: c.session.Digest, Digest: hex.EncodeToString(c.guard.digest.Sum(nil)), Epoch: c.session.Epoch, Registry: c.counts[0], Scopes: c.counts[1], Bindings: c.counts[2], Guards: c.counts[3], Audit: c.counts[4], Projects: c.counts[5]}, nil
}
