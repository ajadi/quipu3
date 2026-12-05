package store

import (
	"context"
	"errors"

	"github.com/ajadi/quipu3/internal/domain"
)

// This private establishment guard is the final unit's job writer: the Store's
// pool connection, reserved under the exclusive gate after the operation's
// detector proved the store unchanged since it opened. Its own data_version
// then rejects any intervening external commit. It permits no ledger writes: a
// later trusted job admission must separately account for its writes.
type soloIntegrityReservationWriter struct {
	store        *Store
	op           *soloIntegrityOperation
	lease        *leaseTransaction
	changes      int64
	dataVersion  int64
	closed       bool
	artifactPath string
	finalPath    string
	receipt      soloIntegritySnapshotReceipt
}

// beginSoloIntegrityReservationWriter binds the final unit's writer. The unit
// reserved it before its own transaction began, so the detector that ran in
// that unit also covers everything this writer can see.
func (s *Store) beginSoloIntegrityReservationWriter(ctx context.Context, op *soloIntegrityOperation) (h *soloIntegrityReservationWriter, err error) {
	if s == nil || op == nil || op.store != s || op.closed || op.writer == nil || op.writer.closed || op.cap == nil || !op.cap.committed {
		return nil, sanitationUnavailable()
	}
	h = &soloIntegrityReservationWriter{store: s, op: op, lease: op.writer}
	defer func() {
		if err != nil {
			err = errors.Join(err, h.close())
			h = nil
		}
	}()
	if err = h.lease.tx.QueryRowContext(ctx, `SELECT total_changes(),(SELECT data_version FROM pragma_data_version)`).Scan(&h.changes, &h.dataVersion); err != nil {
		return h, err
	}
	if err = h.fence(ctx); err != nil {
		return h, err
	}
	schema, e := s.soloIntegrityContentSchema(ctx, h.lease)
	if e != nil {
		return h, e
	}
	if schema != op.cap.schema {
		return h, domain.Fail("conflict", "reservation writer schema changed")
	}
	if err = h.fence(ctx); err != nil {
		return h, err
	}
	return h, nil
}

func (h *soloIntegrityReservationWriter) fence(ctx context.Context) error {
	if h == nil || h.closed || h.store == nil || h.op == nil || h.op.closed || h.lease == nil || h.lease.closed || h.lease != h.op.writer {
		return sanitationUnavailable()
	}
	op, c, g := h.op, h.op.cap, h.lease
	if !c.committed || !c.sanitized || c.store != h.store || g.store != h.store || c.current == nil {
		return sanitationUnavailable()
	}
	check := func() error {
		if e := ctx.Err(); e != nil {
			return e
		}
		if e := op.lease.check(); e != nil {
			return e
		}
		if e := g.check(); e != nil {
			return e
		}
		var changes, cookie, epoch, dataVersion int64
		var core string
		var only int
		if e := g.tx.QueryRowContext(ctx, `SELECT total_changes(),(SELECT schema_version FROM pragma_schema_version),(SELECT epoch FROM policy_state WHERE singleton=1),(SELECT core_id FROM core_metadata),(SELECT query_only FROM pragma_query_only),(SELECT data_version FROM pragma_data_version)`).Scan(&changes, &cookie, &epoch, &core, &only, &dataVersion); e != nil {
			return e
		}
		if changes != h.changes || cookie != op.base.schema || epoch != op.base.epoch || core != op.base.core || core != h.store.identity || only != 0 || dataVersion != h.dataVersion {
			return domain.Fail("conflict", "reservation writer binding changed")
		}
		return nil
	}
	if e := check(); e != nil {
		return e
	}
	current, e := c.current(ctx)
	if e != nil {
		return e
	}
	if !c.matches(current) {
		return sanitationUnavailable()
	}
	var bound bool
	if e = g.tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM solo_sessions WHERE session_id=? AND core_id=? AND principal=? AND binding_kind='local' AND binding_id=? AND project_scope=?)`, c.owner.id, c.core, current.principal, current.binding, current.selector.CurrentProject).Scan(&bound); e != nil {
		return e
	}
	if !bound {
		return sanitationUnavailable()
	}
	return check()
}

func (h *soloIntegrityReservationWriter) close() error {
	if h == nil || h.closed {
		return nil
	}
	h.closed = true
	// The writer belongs to the final unit; the operation's caller removes an
	// unadmitted staging file, so a redone final unit still finds it.
	if h.lease != nil {
		return h.lease.close()
	}
	return nil
}

// A copy receipt is minted and retained by copySnapshot, never accepted as
// caller authority. The returned guard owns the unadmitted artifact until a
// subsequent trusted admission takes ownership.
func (s *Store) beginSoloIntegritySnapshotHandoff(ctx context.Context, cap *soloIntegritySnapshotCapability, path, final string, receipt soloIntegritySnapshotReceipt) (h *soloIntegrityReservationWriter, err error) {
	if s == nil || cap == nil || cap.store != s || cap.op == nil || !cap.used || cap.artifactPath == "" || cap.receipt.Version != soloIntegritySnapshotReceiptVersion {
		return nil, sanitationUnavailable()
	}
	if path != cap.artifactPath || final == "" || final == path || receipt != cap.receipt {
		return nil, domain.Fail("conflict", "snapshot handoff receipt changed")
	}
	if e := cap.fence(ctx); e != nil {
		return nil, e
	}
	h, err = s.beginSoloIntegrityReservationWriter(ctx, cap.op)
	if err != nil {
		return nil, err
	}
	h.artifactPath, h.finalPath, h.receipt = path, final, receipt
	return h, nil
}
