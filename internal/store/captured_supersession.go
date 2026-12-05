package store

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"time"

	"github.com/ajadi/quipu3/internal/domain"
	"github.com/ajadi/quipu3/internal/scopepolicy"
)

const capturedSupersessionTimeout = 10 * time.Second

type capturedSupersessionAccess struct {
	store     *Store
	snapshot  scopepolicy.Snapshot
	decisions []scopepolicy.Decision // CURRENT, BEFORE, RESULT pairs, always GET then HISTORY
	command   supersessionCommand
	capture   supersessionCapture
	witness   string
}

func capturedSupersessionNotFound() error { return domain.Fail("not_found", "object not found") }

func capturedFailure(parent, work context.Context, expiry time.Time, err error) error {
	if err == nil {
		return nil
	}
	if current := supersessionContextCurrent(parent); current != nil {
		return current
	}
	if !expiry.IsZero() && !time.Now().Before(expiry) {
		return domain.Fail("policy_rejected", "authorization lease expired")
	}
	if errors.Is(err, context.DeadlineExceeded) || supersessionContextCurrent(work) != nil {
		return domain.Fail("not_available", "captured supersession execution is unavailable")
	}
	return err
}

func (a *capturedSupersessionAccess) expires() time.Time {
	var expiry time.Time
	for _, d := range a.decisions {
		if expiry.IsZero() || d.ExpiresAt.Before(expiry) {
			expiry = d.ExpiresAt
		}
	}
	return expiry
}

func capturedBounded(parent context.Context, expiry time.Time) (context.Context, context.CancelFunc) {
	deadline := time.Now().Add(capturedSupersessionTimeout)
	if !expiry.IsZero() {
		deadline = minTime(deadline, expiry)
	}
	if caller, ok := parent.Deadline(); ok {
		deadline = minTime(deadline, caller)
	}
	return context.WithDeadline(parent, deadline)
}

// Bound waiting as well as SQL: the gate wait ends with the request context.
func (a *capturedSupersessionAccess) lock(ctx context.Context) error {
	if err := supersessionContextCurrent(ctx); err != nil {
		return err
	}
	if err := a.store.authority.RLockContext(ctx); err != nil {
		return err
	}
	if err := supersessionContextCurrent(ctx); err != nil {
		a.store.authority.RUnlock()
		return err
	}
	return nil
}

// Equivalent identity/epoch/lease proof without access, denial or stale counters.
func (a *capturedSupersessionAccess) current(ctx context.Context, q epochQuerier) error {
	if err := supersessionContextCurrent(ctx); err != nil {
		return err
	}
	if len(a.decisions) < 2 || len(a.decisions) > 6 || len(a.decisions)%2 != 0 {
		return domain.Fail("policy_rejected", "invalid access handle")
	}
	first := a.decisions[0]
	check := func() error {
		if err := supersessionContextCurrent(ctx); err != nil {
			return err
		}
		now := time.Now().UTC()
		for i, d := range a.decisions {
			op := "get"
			if i%2 != 0 {
				op = "history"
			}
			if d.CoreID != a.store.identity || d.Epoch != first.Epoch || d.Principal != first.Principal || d.UserScope != first.UserScope || d.Fingerprint != a.decisions[i%2].Fingerprint || d.Consumer != first.Consumer || !d.IssuedAt.Equal(first.IssuedAt) || d.Operation != op {
				return domain.Fail("policy_rejected", "invalid access handle")
			}
			if now.Before(d.IssuedAt) || !now.Before(d.ExpiresAt) {
				return domain.Fail("policy_rejected", "authorization lease expired")
			}
		}
		return nil
	}
	if err := check(); err != nil {
		return err
	}
	var epoch int64
	err := q.QueryRowContext(ctx, "SELECT epoch FROM policy_state WHERE singleton=1").Scan(&epoch)
	if current := check(); current != nil {
		return current
	}
	if err != nil {
		return domain.Fail("policy_unavailable", "authorization epoch is unavailable")
	}
	if epoch != first.Epoch {
		return domain.Fail("policy_rejected", "authorization changed; resolve again")
	}
	return nil
}

func capturedSnapshot(current scopepolicy.Snapshot, closure []supersessionDisclosureCapture) scopepolicy.Snapshot {
	current.Objects = make(map[string]scopepolicy.Object, len(closure))
	for _, o := range closure {
		current.Objects[o.ID] = scopepolicy.Object{ID: o.ID, Revision: o.Revision, Memberships: o.Memberships, Guard: o.Guard}
	}
	return current
}

func (s *Store) PrepareCapturedSupersession(parent context.Context, principal string, selector *scopepolicy.Selector, query domain.CapturedSupersessionQuery) (_ domain.CapturedSupersessionReadAccess, retErr error) {
	ctx, cancel := capturedBounded(parent, time.Time{})
	a := &capturedSupersessionAccess{store: s}
	cancels := []context.CancelFunc{cancel}
	defer func() {
		retErr = capturedFailure(parent, ctx, a.expires(), retErr)
		for i := len(cancels) - 1; i >= 0; i-- {
			cancels[i]()
		}
	}()
	query, err := domain.NormalizeCapturedSupersession(query)
	if err != nil {
		return nil, err
	}
	if err = a.lock(ctx); err != nil {
		return nil, err
	}
	defer s.authority.RUnlock()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	a.snapshot, _, err = s.authorizationSnapshot(ctx, tx)
	if err != nil {
		return nil, domain.Fail("policy_unavailable", "authorization snapshot is unavailable")
	}
	issued := time.Now().UTC()
	for _, op := range []string{"get", "history"} {
		d, resolveErr := a.snapshot.Resolve(principal, selector, op, issued)
		if resolveErr != nil {
			return nil, resolveErr
		}
		a.decisions = append(a.decisions, d)
	}
	// Arm the original CURRENT pair's exact expiry before any command metadata.
	work, done := capturedBounded(ctx, a.expires())
	cancels = append(cancels, done)
	ctx = work
	if err = a.current(ctx, tx); err != nil {
		return nil, err
	}
	if !supersessionPermission(a.decisions[0], query.RelationID) || !supersessionPermission(a.decisions[1], query.RelationID) {
		return nil, capturedSupersessionNotFound()
	}
	a.command, err = readSupersessionMetadata(tx.QueryRowContext(ctx, "SELECT "+supersessionMetadataColumns+" FROM supersession_commands WHERE relation_id=?", query.RelationID))
	if err != nil || verifySupersession(ctx, tx, a.snapshot, a.command) != nil {
		return nil, capturedSupersessionNotFound()
	}
	if err = a.verifyCompositionMetadata(ctx, tx, a.command); err != nil {
		return nil, err
	}
	capture, err := loadSupersessionCapturePrepared(ctx, tx, nil, a.command)
	if err != nil {
		return nil, capturedSupersessionNotFound()
	}
	a.capture = *capture
	witness, err := json.Marshal(capture)
	if err != nil {
		return nil, capturedSupersessionNotFound()
	}
	a.witness = string(witness)
	for _, closure := range [][]supersessionDisclosureCapture{a.capture.BeforeClosure, a.capture.ResultClosure} {
		original := capturedSnapshot(a.snapshot, closure)
		for _, op := range []string{"get", "history"} {
			d, resolveErr := original.Resolve(principal, selector, op, issued)
			if resolveErr != nil {
				return nil, capturedSupersessionNotFound()
			}
			a.decisions = append(a.decisions, d)
		}
		// Each newly resolved pair can only shorten the original timer.
		work, done = capturedBounded(ctx, a.expires())
		cancels = append(cancels, done)
		ctx = work
		if err = a.current(ctx, tx); err != nil {
			return nil, err
		}
		for _, o := range closure {
			for _, d := range []scopepolicy.Decision{a.decisions[0], a.decisions[1], a.decisions[len(a.decisions)-2], a.decisions[len(a.decisions)-1]} {
				if !supersessionPermission(d, o.ID) {
					return nil, capturedSupersessionNotFound()
				}
			}
		}
	}
	if err = tx.Commit(); err != nil {
		return nil, err
	}
	if err = a.current(ctx, s.db); err != nil {
		return nil, err
	}
	return a, nil
}

// Binding defects have the fixed captured-read category; current policy,
// cancellation and lease failures retain their original categories.
func (a *capturedSupersessionAccess) verifyCompositionMetadata(ctx context.Context, tx *sql.Tx, c supersessionCommand) error {
	if err := a.current(ctx, tx); err != nil {
		return err
	}
	_, _, metadataErr := compositionVerifySupersessionMetadata(ctx, tx, compositionSupersessionKey{principal: c.Principal, commandID: c.Receipt.CommandID})
	if err := a.current(ctx, tx); err != nil {
		return err
	}
	if metadataErr != nil {
		return capturedSupersessionNotFound()
	}
	return nil
}

func (a *capturedSupersessionAccess) verify(ctx context.Context, tx *sql.Tx) error {
	if err := a.current(ctx, tx); err != nil {
		return err
	}
	c, err := readSupersessionMetadata(tx.QueryRowContext(ctx, "SELECT "+supersessionMetadataColumns+" FROM supersession_commands WHERE relation_id=?", a.command.Receipt.RelationID))
	if err != nil || c != a.command || verifySupersession(ctx, tx, a.snapshot, c) != nil {
		return capturedSupersessionNotFound()
	}
	if err = a.verifyCompositionMetadata(ctx, tx, c); err != nil {
		return err
	}
	capture, err := loadSupersessionCapturePrepared(ctx, tx, nil, c)
	if err != nil {
		return capturedSupersessionNotFound()
	}
	raw, err := json.Marshal(capture)
	if err != nil || string(raw) != a.witness {
		return capturedSupersessionNotFound()
	}
	if capture.normalized {
		// The command fingerprint is protected data. Read it only after current
		// and retained original authority have both been established.
		if err := a.current(ctx, tx); err != nil {
			return err
		}
		var fingerprint string
		if err := tx.QueryRowContext(ctx, `SELECT fingerprint FROM supersession_commands WHERE principal=? AND command_id=?`, c.Principal, c.Receipt.CommandID).Scan(&fingerprint); err != nil || fingerprint != capture.RequestFingerprint {
			return capturedSupersessionNotFound()
		}
	}
	return a.current(ctx, tx)
}

func (a *capturedSupersessionAccess) payload(ctx context.Context, tx *sql.Tx, event, digest string) (domain.Atom, []byte, error) {
	var raw []byte
	if err := a.current(ctx, tx); err != nil {
		return domain.Atom{}, nil, err
	}
	if err := tx.QueryRowContext(ctx, "SELECT payload FROM events WHERE id=? AND length(CAST(payload AS BLOB))<=?", event, domain.MaxContentBytes).Scan(&raw); err != nil || supersessionCaptureDigest(raw) != digest {
		return domain.Atom{}, nil, capturedSupersessionNotFound()
	}
	var atom domain.Atom
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&atom) != nil {
		return domain.Atom{}, nil, capturedSupersessionNotFound()
	}
	canonical, err := json.Marshal(atom)
	if err != nil || !bytes.Equal(canonical, raw) {
		return domain.Atom{}, nil, capturedSupersessionNotFound()
	}
	if err = a.current(ctx, tx); err != nil {
		return domain.Atom{}, nil, err
	}
	return atom, raw, nil
}

func (a *capturedSupersessionAccess) Read(parent context.Context) (_ domain.CapturedSupersessionResult, retErr error) {
	zero := domain.CapturedSupersessionResult{}
	ctx, cancel := capturedBounded(parent, a.expires())
	defer cancel()
	defer func() { retErr = capturedFailure(parent, ctx, a.expires(), retErr) }()
	if err := a.lock(ctx); err != nil {
		return zero, err
	}
	defer a.store.authority.RUnlock()
	if err := a.current(ctx, a.store.db); err != nil {
		return zero, err
	}
	tx, err := a.store.db.BeginTx(ctx, nil)
	if err != nil {
		return zero, err
	}
	defer tx.Rollback()
	result, err := a.readUsing(ctx, tx)
	if err != nil {
		return zero, err
	}
	if err = tx.Commit(); err != nil {
		return zero, err
	}
	if err = a.current(ctx, a.store.db); err != nil {
		return zero, err
	}
	return result, nil
}

// readUsing requires the caller to own the authority fence and transaction.
func (a *capturedSupersessionAccess) readUsing(ctx context.Context, tx *sql.Tx) (domain.CapturedSupersessionResult, error) {
	zero := domain.CapturedSupersessionResult{}
	if err := a.verify(ctx, tx); err != nil {
		return zero, err
	}
	old, oldRaw, err := a.payload(ctx, tx, a.command.OldEvent, a.capture.Old.ResultSHA256)
	if err != nil {
		return zero, err
	}
	newAtom, newRaw, err := a.payload(ctx, tx, a.command.NewEvent, a.capture.New.ResultSHA256)
	if err != nil {
		return zero, err
	}
	edge, _, err := a.payload(ctx, tx, a.command.EdgeEvent, a.capture.EdgeSHA256)
	if err != nil {
		return zero, err
	}
	beforeOld, err := reconstructSupersessionBefore(a.capture.Old, oldRaw)
	if err != nil {
		return zero, capturedSupersessionNotFound()
	}
	beforeNew, err := reconstructSupersessionBefore(a.capture.New, newRaw)
	if err != nil {
		return zero, capturedSupersessionNotFound()
	}
	r := a.command.Receipt
	recorded := time.UnixMicro(a.command.Recorded).UTC()
	if old.ID != r.OldID || newAtom.ID != r.NewID || edge.ID != r.RelationID || old.Revision != r.OldRevision || newAtom.Revision != r.NewRevision || edge.Revision != 1 || old.Status != "superseded" || newAtom.Status != "active" || edge.Status != "active" || !old.UpdatedAt.Equal(recorded) || !newAtom.UpdatedAt.Equal(recorded) || !edge.CreatedAt.Equal(recorded) || !edge.UpdatedAt.Equal(recorded) {
		return zero, capturedSupersessionNotFound()
	}
	for _, atom := range []*domain.Atom{&old, &newAtom, &edge, &beforeOld, &beforeNew} {
		atom.Scope = domain.Scope{}
	}
	if err = a.current(ctx, tx); err != nil {
		return zero, err
	}
	return domain.CapturedSupersessionResult{Version: domain.CapturedSupersessionVersion, Supersession: r, RecordedAt: recorded, Old: domain.CapturedSupersessionParticipant{Before: beforeOld, Result: old}, New: domain.CapturedSupersessionParticipant{Before: beforeNew, Result: newAtom}, Relation: edge}, nil
}

func (a *capturedSupersessionAccess) Publish(parent context.Context, sink func(context.Context) error) (retErr error) {
	if sink == nil {
		return domain.Invalid("a publication sink is required")
	}
	ctx, cancel := capturedBounded(parent, a.expires())
	defer cancel()
	defer func() { retErr = capturedFailure(parent, ctx, a.expires(), retErr) }()
	if err := a.lock(ctx); err != nil {
		return err
	}
	defer a.store.authority.RUnlock()
	if err := a.current(ctx, a.store.db); err != nil {
		return err
	}
	tx, err := a.store.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err = a.verify(ctx, tx); err != nil {
		return err
	}
	if err = tx.Commit(); err != nil {
		return err
	}
	if err = a.current(ctx, a.store.db); err != nil {
		return err
	}
	if err = sink(ctx); err != nil {
		return err
	}
	return a.current(ctx, a.store.db)
}

var _ domain.CapturedSupersessionReadAccess = (*capturedSupersessionAccess)(nil)
