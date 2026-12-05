package store

import (
	"context"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"hash"
	"reflect"

	"crypto/sha256"

	"github.com/ajadi/quipu3/internal/domain"
)

// soloIntegrityStepper is a content cursor run one Step per unit.
type soloIntegrityStepper interface {
	Step(context.Context) (bool, error)
	unitCheckpoint(*soloIntegrityCheckpoint)
}

// coordinate completes the actual supported content families on the
// operation's sanitized cutoff, one bounded unit at a time. Unsupported
// populated families remain denied by the exhaustive catalog. This private
// admission neither copies bytes nor grants a caller permission to
// manufacture a content descriptor.
func (op *soloIntegrityOperation) coordinate(ctx context.Context) (result *soloIntegritySnapshotCapability, resultErr error) {
	if op == nil || op.closed || op.cap == nil || !op.cap.committed {
		return nil, domain.Fail("not_available", "snapshot coordinator requires its owned sanitation cutoff")
	}
	s, g, owner := op.store, op.lease, op.cap.owner
	read := func(save func(*soloIntegrityCheckpoint), body func(context.Context) error) error {
		return op.unit(ctx, soloIntegrityUnitRead, save, body)
	}
	var atoms *soloIntegrityAtomSourceCursor
	if err := read(nil, func(ctx context.Context) (err error) {
		if err = op.cut.fence(ctx); err != nil {
			return err
		}
		atoms, err = s.beginSoloIntegrityAtomSources(ctx, g, owner)
		return err
	}); err != nil {
		return nil, err
	}
	if err := op.complete(ctx, atoms); err != nil {
		return nil, err
	}
	var copies *soloIntegrityAtomCopyCursor
	if err := read(nil, func(ctx context.Context) (err error) {
		copies, err = s.beginSoloIntegrityAtomCopies(ctx, g, owner)
		return err
	}); err != nil {
		return nil, err
	}
	if err := op.complete(ctx, copies); err != nil {
		return nil, err
	}
	var control *soloIntegrityControlProof
	var contents *soloIntegrityComposeCursor
	if err := read(nil, func(ctx context.Context) (err error) {
		if control, err = s.beginSoloIntegrityContentControl(ctx, atoms); err != nil {
			return err
		}
		contents, err = s.beginSoloIntegrityContentCompose(ctx, atoms)
		return err
	}); err != nil {
		return nil, err
	}
	if err := op.complete(ctx, contents); err != nil {
		return nil, err
	}
	var membership *soloIntegrityMembershipCursor
	if err := read(nil, func(ctx context.Context) (err error) {
		membership, err = s.beginSoloIntegrityContentMembership(ctx, atoms, copies)
		return err
	}); err != nil {
		return nil, err
	}
	if err := op.complete(ctx, membership); err != nil {
		return nil, err
	}
	var evidence *soloIntegrityEvidenceCursor
	if err := read(nil, func(ctx context.Context) (err error) {
		evidence, err = s.beginSoloIntegrityContentEvidence(ctx, atoms, contents)
		return err
	}); err != nil {
		return nil, err
	}
	if err := op.complete(ctx, evidence); err != nil {
		return nil, err
	}
	var assertions *soloIntegrityAssertionCursor
	if err := read(nil, func(ctx context.Context) (err error) {
		assertions, err = s.beginSoloIntegrityContentAssertionComposed(ctx, atoms, copies, contents)
		return err
	}); err != nil {
		return nil, err
	}
	if err := op.complete(ctx, assertions); err != nil {
		return nil, err
	}
	var catalog *soloIntegrityContentCatalogCursor
	if err := read(nil, func(ctx context.Context) (err error) {
		catalog, err = s.beginSoloIntegrityAssertionCatalog(ctx, atoms, copies, control, evidence, contents, membership, assertions)
		if err == nil {
			catalog.wide = op.wide
		}
		return err
	}); err != nil {
		return nil, err
	}
	// enroll attaches one completed family to the catalog in its own unit.
	enroll := func(attach func(context.Context) error) error {
		return read(catalog.unitCheckpoint, attach)
	}
	var sessions *soloIntegritySessionCursor
	if err := read(nil, func(ctx context.Context) (err error) {
		sessions, err = s.beginSoloIntegrityContentSession(ctx, atoms)
		return err
	}); err != nil {
		return nil, err
	}
	if err := op.complete(ctx, sessions); err != nil {
		return nil, err
	}
	if err := enroll(func(ctx context.Context) error {
		_, err := s.beginSoloIntegritySessionCatalog(ctx, catalog, sessions)
		return err
	}); err != nil {
		return nil, err
	}
	var fts *soloIntegrityFTSCursor
	// Terminal cleanup: the FTS scratch closes exactly once, on success after
	// its proof finalized, and on any error, cancellation or refusal.
	defer func() {
		if err := fts.Close(); err != nil {
			result, resultErr = nil, errors.Join(resultErr, err)
		}
	}()
	fts, err := soloIntegrityConstructCursor(ctx, op, func(ctx context.Context) (*soloIntegrityFTSCursor, error) {
		cursor, err := s.beginSoloIntegrityContentFTS(ctx, atoms, copies)
		if err == nil && op.hooks != nil && op.hooks.constructed != nil {
			op.hooks.constructed(cursor)
		}
		return cursor, err
	}, (*soloIntegrityFTSCursor).Close)
	if err != nil {
		return nil, err
	}
	if op.hooks != nil && op.hooks.fts != nil {
		op.hooks.fts(fts)
	}
	if err := op.complete(ctx, fts); err != nil {
		return nil, err
	}
	if err := enroll(func(ctx context.Context) error {
		_, err := s.beginSoloIntegrityFTSCatalog(ctx, catalog, fts)
		return err
	}); err != nil {
		return nil, err
	}
	var vectors *soloIntegrityVectorCursor
	if err := read(nil, func(ctx context.Context) (err error) {
		vectors, err = s.beginSoloIntegrityContentVector(ctx, atoms, copies)
		return err
	}); err != nil {
		return nil, err
	}
	if err := op.complete(ctx, vectors); err != nil {
		return nil, err
	}
	if err := enroll(func(ctx context.Context) error {
		_, err := s.beginSoloIntegrityVectorCatalog(ctx, catalog, vectors)
		return err
	}); err != nil {
		return nil, err
	}
	var native *soloIntegrityNativeVectorCursor
	defer func() {
		if resultErr != nil {
			resultErr = errors.Join(resultErr, native.Close())
		}
	}()
	native, err = soloIntegrityConstructCursor(ctx, op, func(ctx context.Context) (*soloIntegrityNativeVectorCursor, error) {
		cursor, err := s.beginSoloIntegrityContentNativeVector(ctx, vectors)
		if err == nil && op.hooks != nil && op.hooks.constructed != nil {
			op.hooks.constructed(cursor)
		}
		return cursor, err
	}, (*soloIntegrityNativeVectorCursor).Close)
	if err != nil {
		return nil, err
	}
	if err := op.complete(ctx, native); err != nil {
		return nil, err
	}
	if err := enroll(func(ctx context.Context) error {
		_, err := s.beginSoloIntegrityNativeVectorCatalog(ctx, catalog, native)
		return err
	}); err != nil {
		return nil, err
	}
	// The finalized proof no longer needs its scratch reference. Keep its source
	// fence live for catalog/copy publication; Close would invalidate that proof.
	if err := soloIntegrityReleaseNativeReference(native); err != nil {
		return nil, err
	}
	// Owner-wide: the command graphs have no exhaustive proof, so neither the
	// begin nor the history family is enrolled and the catalog names their
	// tables instead.
	if !op.wide {
		var begin *soloIntegrityBeginCursor
		if err := read(nil, func(ctx context.Context) (err error) {
			begin, err = s.beginSoloIntegrityContentBegin(ctx, atoms, sessions)
			return err
		}); err != nil {
			return nil, err
		}
		if err := op.complete(ctx, begin); err != nil {
			return nil, err
		}
		if err := enroll(func(ctx context.Context) error {
			_, err := s.beginSoloIntegrityBeginCatalog(ctx, catalog, begin)
			return err
		}); err != nil {
			return nil, err
		}
		var history *soloIntegrityHistoryCursor
		if err := read(nil, func(ctx context.Context) (err error) {
			history, err = s.beginSoloIntegrityContentHistory(ctx, atoms)
			return err
		}); err != nil {
			return nil, err
		}
		if err := op.complete(ctx, history); err != nil {
			return nil, err
		}
		if err := enroll(func(ctx context.Context) error {
			_, err := s.beginSoloIntegrityHistoryCatalog(ctx, catalog, history)
			return err
		}); err != nil {
			return nil, err
		}
	}
	var ownerControl *soloIntegrityOwnerControlCursor
	if err := read(nil, func(ctx context.Context) (err error) {
		ownerControl, err = s.beginSoloIntegrityContentOwnerControl(ctx, sessions)
		return err
	}); err != nil {
		return nil, err
	}
	if err := op.complete(ctx, ownerControl); err != nil {
		return nil, err
	}
	if err := enroll(func(ctx context.Context) error {
		_, err := s.beginSoloIntegrityOwnerControlCatalog(ctx, catalog, ownerControl)
		return err
	}); err != nil {
		return nil, err
	}
	sanitation := op.cap
	var erasure *soloIntegrityErasureCursor
	if err := read(nil, func(ctx context.Context) (err error) {
		erasure, err = s.beginSoloIntegrityContentErasure(ctx, g, sanitation.owner, func(ctx context.Context, principal string) error {
			actual, e := sanitation.current(ctx)
			if e != nil {
				return e
			}
			if principal != sanitation.owner.principal || !sanitation.matches(actual) {
				return sanitationUnavailable()
			}
			return nil
		})
		return err
	}); err != nil {
		return nil, err
	}
	if err := op.complete(ctx, erasure); err != nil {
		return nil, err
	}
	if err := enroll(func(ctx context.Context) error {
		_, err := s.beginSoloIntegrityErasureCatalog(ctx, catalog, erasure)
		return err
	}); err != nil {
		return nil, err
	}
	var pending *soloIntegrityPendingCursor
	if err := read(nil, func(ctx context.Context) (err error) {
		pending, err = s.beginSoloIntegrityContentPending(ctx, atoms, contents.intake, contents)
		return err
	}); err != nil {
		return nil, err
	}
	if err := op.complete(ctx, pending); err != nil {
		return nil, err
	}
	if err := enroll(func(ctx context.Context) error {
		_, err := s.beginSoloIntegrityPendingCatalog(ctx, catalog, pending)
		return err
	}); err != nil {
		return nil, err
	}
	if err := op.complete(ctx, catalog); err != nil {
		return nil, err
	}
	var cap *soloIntegritySnapshotCapability
	if err := read(catalog.unitCheckpoint, func(ctx context.Context) (err error) {
		cap, err = s.admitSoloIntegritySnapshot(ctx, g, catalog)
		return err
	}); err != nil {
		return nil, err
	}
	return cap, nil
}

// soloIntegrityConstructCursor owns a successful constructor result until its
// unit transfers it. A lapsed attempt disposes its result before re-admission;
// a disposal failure prevents another constructor even if authority stays live.
func soloIntegrityConstructCursor[T any](ctx context.Context, op *soloIntegrityOperation, build func(context.Context) (T, error), discard func(T) error) (T, error) {
	var value T
	var owned bool
	var cleanupErr error
	dispose := func() {
		if !owned {
			return
		}
		previous := value
		var zero T
		value, owned = zero, false
		cleanupErr = errors.Join(cleanupErr, discard(previous))
	}
	err := op.unit(ctx, soloIntegrityUnitRead, func(cp *soloIntegrityCheckpoint) {
		if cleanupErr != nil {
			cp.failed = cleanupErr
			return
		}
		cp.add(dispose, nil)
	}, func(work context.Context) error {
		var err error
		value, err = build(work)
		owned = err == nil
		return err
	})
	if err != nil {
		dispose()
		var zero T
		return zero, errors.Join(err, cleanupErr)
	}
	owned = false
	return value, nil
}

// complete runs one Step per unit until the cursor is done. A Step that
// neither finishes nor changes the cursor's structural coordinate is a
// no-progress fault, never retried.
func (op *soloIntegrityOperation) complete(ctx context.Context, cursor soloIntegrityStepper) error {
	for {
		var done bool
		err := op.unit(ctx, soloIntegrityUnitRead, cursor.unitCheckpoint, func(ctx context.Context) error {
			before := soloIntegrityCoordinate(cursor)
			d, e := cursor.Step(ctx)
			if e != nil {
				return e
			}
			if !d && soloIntegrityCoordinate(cursor) == before {
				return soloIntegrityNoProgress()
			}
			done = d
			return nil
		})
		if err != nil {
			return err
		}
		if done {
			return nil
		}
	}
}

func soloIntegrityReleaseNativeReference(c *soloIntegrityNativeVectorCursor) error {
	if c.reference != nil {
		if err := c.reference.Rollback(); err != nil {
			return err
		}
		c.reference = nil
	}
	if c.conn != nil {
		if err := c.conn.Close(); err != nil {
			return err
		}
		c.conn = nil
	}
	if c.db != nil {
		if err := c.db.Close(); err != nil {
			return err
		}
		c.db = nil
	}
	return nil
}

var soloIntegrityHashType = reflect.TypeFor[hash.Hash]()

// soloIntegrityCoordinate digests a cursor's structural progress: its scalar
// fields, arrays, nested values, collection sizes and running digests,
// following pointers to owned and shared cursors once. Collection contents
// and connections are not walked.
func soloIntegrityCoordinate(cursor any) string {
	h := sha256.New()
	seen := map[uintptr]bool{}
	var walk func(v reflect.Value, depth int)
	walk = func(v reflect.Value, depth int) {
		if depth > 8 {
			return
		}
		var b [8]byte
		switch v.Kind() {
		case reflect.Bool:
			if v.Bool() {
				b[0] = 1
			}
			_, _ = h.Write(b[:1])
		case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64:
			binary.BigEndian.PutUint64(b[:], uint64(v.Int()))
			_, _ = h.Write(b[:])
		case reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64:
			binary.BigEndian.PutUint64(b[:], v.Uint())
			_, _ = h.Write(b[:])
		case reflect.String:
			_, _ = h.Write([]byte(v.String()))
			_, _ = h.Write(b[:1])
		case reflect.Array:
			for i := 0; i < v.Len(); i++ {
				walk(v.Index(i), depth+1)
			}
		case reflect.Slice, reflect.Map:
			// Contents are not walked; growth still counts as progress.
			binary.BigEndian.PutUint64(b[:], uint64(v.Len()))
			_, _ = h.Write(b[:])
		case reflect.Struct:
			for i := 0; i < v.NumField(); i++ {
				walk(v.Field(i), depth+1)
			}
		case reflect.Interface:
			if !v.IsNil() && v.Type() == soloIntegrityHashType {
				// The running digest of encoded rows is part of the coordinate.
				if inner := v.Elem(); inner.Kind() == reflect.Pointer && !inner.IsNil() {
					walk(inner.Elem(), depth+1)
				}
			}
		case reflect.Pointer:
			if v.IsNil() || seen[v.Pointer()] {
				return
			}
			seen[v.Pointer()] = true
			if e := v.Elem(); e.Kind() == reflect.Struct && soloIntegrityCoordinateFollows(e.Type()) {
				walk(e, depth+1)
			}
		}
	}
	walk(reflect.ValueOf(cursor), 0)
	return hex.EncodeToString(h.Sum(nil))
}

// Only integrity cursors, proofs and their small owned progress records are
// followed; the Store, leases, connections and policy snapshots are not.
func soloIntegrityCoordinateFollows(t reflect.Type) bool {
	switch t {
	case reflect.TypeFor[Store](), reflect.TypeFor[leaseTransaction](), reflect.TypeFor[soloSanitationCapability]():
		return false
	}
	return t.PkgPath() == reflect.TypeFor[Store]().PkgPath() || t.PkgPath() == "crypto/sha256" || t.PkgPath() == "crypto/internal/fips140/sha256"
}
