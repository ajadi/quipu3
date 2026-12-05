package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"time"
)

// soloIntegrityStateRepair stages derived state in the caller's reserved lease.
// Retained prefixes require independently authenticated immutable originals.
type soloIntegrityStateRepair struct {
	repair            *soloIntegrityFTSRepair
	high, next        int64
	views             map[stateKey]StateView
	identities, bytes int64
	ready, closed     bool
	failure           error
	originals         string
	compensation      *soloIntegrityStateCompensationCursor
	retained          *soloIntegrityStateRetainedCursor
	horizon           int64
	absences          map[stateKey]bool
}

func (s *Store) beginSoloIntegrityStateRepair(ctx context.Context, r *soloIntegrityFTSRepair) (*soloIntegrityStateRepair, error) {
	if r == nil || r.atoms == nil || r.atoms.store != s {
		return nil, stateRetentionUnavailable()
	}
	if err := r.fence(ctx); err != nil {
		return nil, err
	}
	high, horizon, err := stateCheckpoint(ctx, r.atoms.lease.tx)
	if err != nil {
		return nil, err
	}
	if high > stateRetentionEvents {
		return nil, stateRetentionUnavailable()
	}
	c := &soloIntegrityStateRepair{repair: r, high: high, next: 1, views: map[stateKey]StateView{}, absences: map[stateKey]bool{}, originals: soloDigest([]byte("solo-state-originals/v1")), horizon: horizon}
	if horizon > 0 {
		c.retained, err = beginSoloIntegrityStateRetained(ctx, r.atoms, horizon)
		if err != nil {
			return nil, err
		}
	}
	return c, nil
}

func (c *soloIntegrityStateRepair) fail(err error) (bool, error) { c.failure = err; return false, err }

func (c *soloIntegrityStateRepair) Step(ctx context.Context) (bool, error) {
	if c == nil || c.closed {
		return false, stateRetentionUnavailable()
	}
	if c.failure != nil {
		return false, c.failure
	}
	if err := c.repair.fence(ctx); err != nil {
		return c.fail(err)
	}
	if c.ready {
		return true, nil
	}
	if c.retained != nil {
		done, err := c.retained.Step(ctx)
		if err != nil {
			return c.fail(err)
		}
		if !done {
			return false, nil
		}
		views, digest, err := c.retained.Finalize(ctx)
		if err != nil {
			return c.fail(err)
		}
		proof, err := json.Marshal([]any{"solo-state-retained-originals/v1", c.originals, c.horizon, digest})
		if err != nil {
			return c.fail(err)
		}
		c.views = views
		c.originals = soloDigest(proof)
		c.next = c.horizon + 1
		c.retained = nil
		return false, nil
	}
	if c.next > c.high {
		c.ready = true
		return true, nil
	}
	tx := c.repair.atoms.lease.tx
	var receiptBytes, typeBytes, fingerprintBytes, bodyBytes int64
	var original, compensation bool
	err := tx.QueryRowContext(ctx, `SELECT length(CAST(receipt_id AS BLOB)),length(CAST(event_type AS BLOB)),length(CAST(fingerprint AS BLOB)),length(CAST(envelope AS BLOB)),event_type='state.change/1',event_type='state.compensation/1' FROM intake_events WHERE rowid=?`, c.next).Scan(&receiptBytes, &typeBytes, &fingerprintBytes, &bodyBytes, &original, &compensation)
	if err != nil {
		return c.fail(stateRetentionUnavailable())
	}
	if receiptBytes < 1 || receiptBytes > 128 || typeBytes < 1 || typeBytes > 64 || fingerprintBytes != 64 || bodyBytes < 1 || bodyBytes > 65536 {
		return c.fail(stateRetentionUnavailable())
	}
	if original {
		var valid bool
		err = tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM intake_events e JOIN state_effects x ON x.sequence=e.rowid AND x.receipt_id=e.receipt_id JOIN state_intake_identities i ON i.receipt_id=e.receipt_id JOIN state_authority a ON a.receipt_id=e.receipt_id WHERE e.rowid=? AND x.fingerprint=e.fingerprint AND i.fingerprint=e.fingerprint AND x.project_scope=i.project_scope AND x.kind=i.kind AND x.entity_id=i.entity_id AND i.sequence=e.rowid AND x.revision=i.revision AND a.fingerprint=e.fingerprint AND a.project_scope=x.project_scope AND a.policy_epoch>0 AND length(CAST(a.principal AS BLOB)) BETWEEN 1 AND 128 AND length(CAST(x.project_scope AS BLOB)) BETWEEN 1 AND 128 AND length(CAST(x.kind AS BLOB)) BETWEEN 1 AND 64 AND length(CAST(x.entity_id AS BLOB)) BETWEEN 1 AND 128 AND x.revision>0)`, c.next).Scan(&valid)
		if err != nil || !valid {
			return c.fail(stateRetentionUnavailable())
		}
		var project, kind, id, receipt string
		err = tx.QueryRowContext(ctx, `SELECT x.project_scope,x.kind,x.entity_id,x.receipt_id FROM state_effects x WHERE x.sequence=?`, c.next).Scan(&project, &kind, &id, &receipt)
		if err != nil {
			return c.fail(err)
		}
		for _, operation := range []string{"get", "history"} {
			access, e := stateAccess(ctx, tx, c.repair.atoms.store, c.repair.atoms.owner.principal, project, operation, time.Now())
			if e != nil {
				return c.fail(e)
			}
			if access == nil || access.decision.Epoch != c.repair.atoms.owner.epoch {
				return c.fail(stateRetentionUnavailable())
			}
			if e = c.repair.atoms.lease.narrowExpiry(access.decision.ExpiresAt); e != nil {
				return c.fail(e)
			}
		}
		if err = erasureStateAvailable(ctx, tx, project, kind, id); err != nil {
			return c.fail(err)
		}
		if err = erasureIdentityAvailable(ctx, tx, "evidence", receipt); err != nil {
			return c.fail(err)
		}
		if err = erasureIdentityAvailable(ctx, tx, "state_effect", receipt); err != nil {
			return c.fail(err)
		}
		if c.identities >= 256 || c.bytes+bodyBytes > 1<<20 {
			return c.fail(stateRetentionUnavailable())
		}
		c.identities++
		c.bytes += bodyBytes
	}
	staged := make(map[stateKey]StateView, len(c.views))
	for k, v := range c.views {
		staged[k] = v
	}
	var compensationProof string
	if compensation {
		if c.compensation == nil {
			c.compensation, err = beginSoloIntegrityStateCompensation(ctx, c.repair.atoms, c.next)
			if err != nil {
				return c.fail(err)
			}
		}
		done, e := c.compensation.Step(ctx)
		if e != nil {
			return c.fail(e)
		}
		if !done {
			return false, nil
		}
		view, digest, e := c.compensation.Finalize(ctx)
		if e != nil {
			return c.fail(e)
		}
		key := stateKey{view.ProjectScope, view.Kind, view.EntityID}
		staged[key] = view
		c.absences[key] = view.Availability == "absent"
		compensationProof = digest
	} else {
		staged, err = stateRetentionReplay(ctx, tx, c.next, c.next-1, staged)
		if err != nil {
			return c.fail(err)
		}
	}
	if len(staged) > stateRetentionEntities {
		return c.fail(stateRetentionUnavailable())
	}
	if err = c.repair.fence(ctx); err != nil {
		return c.fail(err)
	}
	// Bind every replayed original and its terminal outcome, including originals
	// superseded by later revisions. A final projection alone cannot prove history.
	var receipt, eventType, fingerprint string
	var observed, delivered int64
	err = tx.QueryRowContext(ctx, `SELECT e.receipt_id,e.event_type,e.fingerprint,e.observed_at,o.delivered_at FROM intake_events e JOIN intake_outbox o ON o.receipt_id=e.receipt_id AND o.consumer='state' WHERE e.rowid=?`, c.next).Scan(&receipt, &eventType, &fingerprint, &observed, &delivered)
	if err != nil {
		return c.fail(stateRetentionUnavailable())
	}
	var originalProof string
	if original {
		var envelope, outcome, project, kind, id, principal string
		var revision, epoch int64
		err = tx.QueryRowContext(ctx, `SELECT e.envelope,x.outcome,x.project_scope,x.kind,x.entity_id,x.revision,a.principal,a.policy_epoch FROM intake_events e JOIN state_effects x ON x.sequence=e.rowid JOIN state_authority a ON a.receipt_id=e.receipt_id WHERE e.rowid=? AND length(CAST(x.outcome AS BLOB)) BETWEEN 1 AND 32`, c.next).Scan(&envelope, &outcome, &project, &kind, &id, &revision, &principal, &epoch)
		if err != nil {
			return c.fail(stateRetentionUnavailable())
		}
		proof, e := json.Marshal([]any{soloDigest([]byte(envelope)), outcome, project, kind, id, revision, principal, epoch})
		if e != nil {
			return c.fail(e)
		}
		originalProof = soloDigest(proof)
	}
	proof, err := json.Marshal([]any{c.originals, c.next, receipt, eventType, fingerprint, observed, delivered, originalProof, compensationProof})
	if err != nil {
		return c.fail(err)
	}
	if err = c.repair.fence(ctx); err != nil {
		return c.fail(err)
	}
	c.originals = soloDigest(proof)
	c.views = staged
	c.compensation = nil
	c.next++
	return false, nil
}

func (c *soloIntegrityStateRepair) Witness(ctx context.Context) (string, error) {
	if c == nil || c.closed || c.failure != nil || !c.ready {
		return "", stateRetentionUnavailable()
	}
	if err := c.repair.fence(ctx); err != nil {
		return "", err
	}
	b, err := json.Marshal(struct {
		Version   string
		Cursor    int64
		Originals string
		Views     []StateView
	}{"solo-state-derived-repair/v3", c.high, c.originals, stateRetentionOrdered(c.views)})
	if err != nil {
		return "", err
	}
	return soloDigest(b), nil
}

func (c *soloIntegrityStateRepair) prepare(ctx context.Context) (func(*sql.Tx) error, error) {
	if _, err := c.Witness(ctx); err != nil {
		return nil, err
	}
	tx := c.repair.atoms.lease.tx
	views := stateRetentionOrdered(c.views)
	// DELETE replaces the entire derived projection. Authorize existing keys as
	// well as reconstructed keys before any family in a joint repair is written.
	var count int64
	var valid bool
	if err := tx.QueryRowContext(ctx, `SELECT count(*),NOT EXISTS(SELECT 1 FROM state_projection WHERE length(CAST(project_scope AS BLOB)) NOT BETWEEN 1 AND 128 OR length(CAST(kind AS BLOB)) NOT BETWEEN 1 AND 64 OR length(CAST(entity_id AS BLOB)) NOT BETWEEN 1 AND 128) FROM state_projection`).Scan(&count, &valid); err != nil {
		return nil, err
	}
	if !valid || count > stateRetentionEntities {
		return nil, stateRetentionUnavailable()
	}
	rows, err := tx.QueryContext(ctx, `SELECT project_scope,kind,entity_id FROM state_projection ORDER BY project_scope,kind,entity_id`)
	if err != nil {
		return nil, err
	}
	keys := make(map[stateKey]bool, len(views)+int(count))
	for rows.Next() {
		var k stateKey
		if err = rows.Scan(&k.project, &k.kind, &k.id); err != nil {
			break
		}
		keys[k] = true
	}
	if err == nil {
		err = rows.Err()
	}
	rows.Close()
	if err != nil {
		return nil, err
	}
	for _, v := range views {
		if v.Availability == "absent" && (!c.absences[stateKey{v.ProjectScope, v.Kind, v.EntityID}] || v.Revision <= 0 || v.SourceSequence <= 0 || v.Status != "" || v.Detail != "") {
			return nil, stateRetentionUnavailable()
		}
		keys[stateKey{v.ProjectScope, v.Kind, v.EntityID}] = true
	}
	for k := range keys {
		for _, op := range []string{"get", "history", "write"} {
			a, e := stateAccess(ctx, tx, c.repair.atoms.store, c.repair.atoms.owner.principal, k.project, op, time.Now())
			if e != nil {
				return nil, e
			}
			if a == nil || a.decision.Epoch != c.repair.atoms.owner.epoch {
				return nil, stateRetentionUnavailable()
			}
			if e = c.repair.atoms.lease.narrowExpiry(a.decision.ExpiresAt); e != nil {
				return nil, e
			}
		}
	}
	for _, v := range views {
		if err = admitAuthorization(ctx, c.repair.admission.Admission, v); err != nil {
			return nil, err
		}
	}
	if err = admitAuthorization(ctx, c.repair.admission.Admission, struct{ Operation string }{"state_projection.replace"}); err != nil {
		return nil, err
	}
	return func(writeTx *sql.Tx) (err error) {
		if writeTx != tx || c.closed || c.failure != nil {
			return stateRetentionUnavailable()
		}
		if err = c.repair.atoms.lease.check(); err != nil {
			return err
		}
		if _, err = tx.ExecContext(ctx, "SAVEPOINT solo_state_derived_repair"); err != nil {
			return err
		}
		defer func() {
			if err != nil {
				_, _ = tx.ExecContext(context.Background(), "ROLLBACK TO solo_state_derived_repair")
			}
			_, release := tx.ExecContext(context.Background(), "RELEASE solo_state_derived_repair")
			if err == nil {
				err = release
			}
		}()
		if _, err = tx.ExecContext(ctx, "DELETE FROM state_projection"); err != nil {
			return err
		}
		for _, v := range views {
			if _, err = tx.ExecContext(ctx, `INSERT INTO state_projection(project_scope,kind,entity_id,revision,status,detail,source_sequence,updated_at) VALUES(?,?,?,?,?,?,?,?)`, v.ProjectScope, v.Kind, v.EntityID, v.Revision, v.Status, v.Detail, v.SourceSequence, v.ObservedAt.UnixMicro()); err != nil {
				return err
			}
		}
		return c.repair.atoms.lease.check()
	}, nil
}

func (c *soloIntegrityStateRepair) Apply(ctx context.Context) error {
	apply, err := c.prepare(ctx)
	if err != nil {
		return err
	}
	if err = c.repair.fence(ctx); err != nil {
		return err
	}
	return apply(c.repair.atoms.lease.tx)
}

func (c *soloIntegrityStateRepair) Close() error {
	if c != nil {
		c.closed = true
		c.views = nil
		c.absences = nil
		c.compensation = nil
	}
	return nil
}
