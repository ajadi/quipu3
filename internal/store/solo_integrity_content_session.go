package store

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"strings"

	"github.com/ajadi/quipu3/internal/domain"
	"github.com/ajadi/quipu3/internal/scopepolicy"
)

// This owner-only control descriptor covers current configuration and session
// headers. It grants no protected-source access and covers neither label bodies,
// authorization audit, other Solo tables nor deleted physical bytes.
type soloIntegrityContentSession struct {
	Core, Schema, AtomSources, Session, Digest string
	Epoch, ConfigRevision, Sessions            int64
}

type soloIntegritySessionCursor struct {
	guard, parent *soloIntegrityAtomSourceCursor
	sources       soloIntegrityAtomSources
	cap           *soloSanitationCapability
	revision      int64
	last, count   int64
	first, done   bool
	ownerSeen     bool
}

func (s *Store) beginSoloIntegrityContentSession(ctx context.Context, atoms *soloIntegrityAtomSourceCursor) (*soloIntegritySessionCursor, error) {
	if s == nil || atoms == nil || atoms.store != s || atoms.lease == nil || atoms.lease.sanitationCutoff == nil {
		return nil, domain.Fail("not_available", "session control requires an authenticated sanitation cutoff")
	}
	cap := atoms.lease.sanitationCutoff.cap
	if cap == nil || cap.store != s || !cap.matches(atoms.owner) || cap.owner.kind != "local" || cap.owner.id == "" {
		return nil, atoms.reject(soloIntegrityWorkError(ctx, sanitationUnavailable()))
	}
	work := ctx
	if err := soloSessionControlBounds(work, atoms.lease.tx); err != nil {
		return nil, atoms.reject(soloIntegrityWorkError(ctx, err))
	}
	sources, err := atoms.Finalize(work)
	if err != nil {
		return nil, err
	}
	guard := *atoms
	guard.digest = sha256.New()
	c := &soloIntegritySessionCursor{guard: &guard, parent: atoms, sources: sources, cap: cap, first: true}
	if err = c.fence(work); err != nil {
		return nil, guard.reject(soloIntegrityWorkError(ctx, err))
	}
	// Only the live owner gate above authorizes materializing configuration.
	var configuration, actor, reason string
	var changed int64
	if err = guard.lease.tx.QueryRowContext(work, `SELECT revision,configuration,actor,reason,changed_at FROM authorization_config WHERE singleton=1`).Scan(&c.revision, &configuration, &actor, &reason, &changed); err != nil {
		return nil, guard.reject(soloIntegrityWorkError(ctx, err))
	}
	if c.revision <= 0 || changed <= 0 || strings.TrimSpace(actor) == "" || strings.TrimSpace(reason) == "" {
		return nil, guard.reject(soloIntegrityWorkError(ctx, domain.Fail("not_available", "configuration control metadata is malformed")))
	}
	rows, err := guard.lease.tx.QueryContext(work, `SELECT scope_id FROM scope_registry ORDER BY scope_id`)
	if err != nil {
		return nil, guard.reject(soloIntegrityWorkError(ctx, err))
	}
	scopes := make(map[string]bool)
	for rows.Next() {
		var id string
		if err = rows.Scan(&id); err != nil {
			break
		}
		if !scopepolicy.ScopeID(id) || scopes[id] {
			err = domain.Fail("not_available", "configuration scope registry is malformed")
			break
		}
		scopes[id] = true
	}
	if err == nil {
		err = rows.Err()
	}
	if closeErr := rows.Close(); err == nil {
		err = closeErr
	}
	var policy scopepolicy.Configuration
	if err == nil {
		err = json.Unmarshal([]byte(configuration), &policy)
	}
	if err == nil {
		err = policy.Validate(scopes)
	}
	if err == nil {
		err = guard.encode([]any{"solo-content-session/v1", sources.Core, sources.Schema, sources.Digest, sources.Epoch, cap.owner.id, cap.owner.principal, cap.owner.binding, cap.owner.selector, c.revision, configuration, actor, reason, changed})
	}
	if err == nil {
		err = c.fence(work)
	}
	if err != nil {
		return nil, guard.reject(soloIntegrityWorkError(ctx, err))
	}
	return c, nil
}

func soloSessionControlBounds(ctx context.Context, tx *sql.Tx) error {
	if err := soloEvidencePolicyBounds(ctx, tx); err != nil {
		return err
	}
	var count, bytes int64
	if err := tx.QueryRowContext(ctx, `SELECT count(*),coalesce(sum(length(CAST(configuration AS BLOB))+length(CAST(actor AS BLOB))+length(CAST(reason AS BLOB))),0) FROM authorization_config WHERE singleton=1`).Scan(&count, &bytes); err != nil {
		return err
	}
	var registryCount, registryBytes int64
	if err := tx.QueryRowContext(ctx, `SELECT count(*),coalesce(sum(length(CAST(scope_id AS BLOB))),0) FROM scope_registry`).Scan(&registryCount, &registryBytes); err != nil {
		return err
	}
	if count != 1 {
		return domain.Fail("not_available", "configuration control singleton is unavailable")
	}
	if bytes > 128<<10 || registryCount*128+registryBytes > (2<<20)-bytes {
		return domain.Fail("backpressure", "configuration control exceeds metadata budget")
	}
	return soloIntegrityContextError(ctx)
}

func (c *soloIntegritySessionCursor) fence(ctx context.Context) error {
	return c.fenceWith(ctx, nil)
}

func (c *soloIntegritySessionCursor) fenceWith(ctx context.Context, w *soloReadOwnerWitness) error {
	if c == nil || c.guard == nil || c.parent == nil || c.cap == nil || c.guard.lease == nil || c.guard.lease.sanitationCutoff == nil || c.guard.lease.sanitationCutoff.cap != c.cap || !c.cap.matches(c.guard.owner) {
		return sanitationUnavailable()
	}
	if err := soloSessionControlBounds(ctx, c.guard.lease.tx); err != nil {
		return err
	}
	// guard.fence invokes cutoff.fence, including current authenticated owner and
	// exact session binding, before any configuration/header strings are read.
	if err := c.guard.fenceWith(ctx, w); err != nil {
		return err
	}
	current, err := c.parent.finalizeWith(ctx, w)
	if err != nil {
		return err
	}
	if current != c.sources {
		return domain.Fail("conflict", "session control source binding changed")
	}
	return nil
}

func (c *soloIntegritySessionCursor) Step(ctx context.Context) (done bool, err error) {
	if c == nil || c.guard == nil {
		return false, sanitationUnavailable()
	}
	g := c.guard
	defer func() {
		if err != nil {
			done = false
			err = g.reject(soloIntegrityWorkError(ctx, err))
		}
	}()
	work := ctx
	if err = c.fence(work); err != nil {
		return false, err
	}
	for n := 0; n < 64 && !c.done; n++ {
		var row, size int64
		err = g.lease.tx.QueryRowContext(work, `SELECT rowid,length(CAST(session_id AS BLOB))+length(CAST(core_id AS BLOB))+length(CAST(principal AS BLOB))+length(CAST(binding_kind AS BLOB))+length(CAST(binding_id AS BLOB))+length(CAST(project_scope AS BLOB))+coalesce(length(CAST(label_payload_id AS BLOB)),0) FROM solo_sessions WHERE (? OR rowid>?) ORDER BY rowid LIMIT 1`, c.first, c.last).Scan(&row, &size)
		if err == sql.ErrNoRows {
			c.done, err = true, nil
			break
		}
		if err != nil {
			return false, err
		}
		if size > 4096 {
			return false, domain.Fail("backpressure", "session header exceeds metadata budget")
		}
		var id, core, principal, kind, binding, project string
		var label sql.NullString
		var created int64
		if err = g.lease.tx.QueryRowContext(work, `SELECT session_id,core_id,principal,binding_kind,binding_id,project_scope,label_payload_id,created_at FROM solo_sessions WHERE rowid=?`, row).Scan(&id, &core, &principal, &kind, &binding, &project, &label, &created); err != nil {
			return false, err
		}
		o := c.cap.owner
		if domain.ValidateID(id) != nil || core != g.core || principal != o.principal || kind != "local" || binding != o.binding || project != o.selector.CurrentProject || created <= 0 {
			return false, domain.Fail("not_available", "session header is foreign or malformed")
		}
		if label.Valid {
			var available bool
			if err = g.lease.tx.QueryRowContext(work, `SELECT EXISTS(SELECT 1 FROM solo_payloads WHERE payload_id=? AND core_id=? AND principal=? AND project_scope=? AND payload_state='present' AND NOT EXISTS(SELECT 1 FROM erasure_objects e WHERE e.object_kind='solo_payload' AND e.object_id=payload_id))`, label.String, core, principal, project).Scan(&available); err != nil {
				return false, err
			}
			if domain.ValidateID(label.String) != nil || !available {
				return false, domain.Fail("not_available", "session label binding is unavailable")
			}
		}
		if err = g.encode([]any{row, id, core, principal, kind, binding, project, label, created}); err != nil {
			return false, err
		}
		c.ownerSeen = c.ownerSeen || id == o.id
		c.last, c.first, c.count = row, false, c.count+1
	}
	if err = c.fence(work); err != nil {
		return false, err
	}
	return c.done, nil
}

func (c *soloIntegritySessionCursor) Finalize(ctx context.Context) (r soloIntegrityContentSession, err error) {
	return c.finalizeWith(ctx, nil)
}

func (c *soloIntegritySessionCursor) finalizeWith(ctx context.Context, w *soloReadOwnerWitness) (r soloIntegrityContentSession, err error) {
	if c == nil || c.guard == nil {
		return r, sanitationUnavailable()
	}
	defer func() {
		if err != nil {
			r = soloIntegrityContentSession{}
			err = c.guard.reject(soloIntegrityWorkError(ctx, err))
		}
	}()
	work := ctx
	if err = c.fenceWith(work, w); err != nil {
		return r, err
	}
	if !c.done || !c.ownerSeen {
		return r, domain.Fail("backpressure", "session control inventory is incomplete")
	}
	return soloIntegrityContentSession{Core: c.guard.core, Schema: c.guard.schema.Digest, AtomSources: c.sources.Digest, Session: c.cap.owner.id, Digest: hex.EncodeToString(c.guard.digest.Sum(nil)), Epoch: c.sources.Epoch, ConfigRevision: c.revision, Sessions: c.count}, nil
}
