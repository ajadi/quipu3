package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"time"

	"github.com/ajadi/quipu3/internal/domain"
	"github.com/ajadi/quipu3/internal/scopepolicy"
)

// Versioned typed metadata, sorted by GraphObjectBasis, contains no atom bytes.
// Endpoint objects retain the revisions omitted by Guard.Endpoints itself.
type soloHistoricalAuthority struct {
	Version  int                  `json:"version"`
	Core     string               `json:"core_id"`
	Kind     string               `json:"image_kind"`
	Image    string               `json:"image_id"`
	Atom     string               `json:"atom_id"`
	Revision int64                `json:"atom_revision"`
	Objects  []scopepolicy.Object `json:"objects"`
}

func makeSoloHistoricalAuthority(core, kind, image, atom string, revision int64, objects []scopepolicy.Object) (soloHistoricalAuthority, string, error) {
	a := soloHistoricalAuthority{1, core, kind, image, atom, revision, objects}
	if core == "" || (kind != "event" && kind != "payload") || image == "" || atom == "" || revision < 1 || len(objects) == 0 || len(objects) > scopepolicy.MaxGraphObjects {
		return a, "", domain.Fail("integrity_failure", "historical authority metadata is unavailable")
	}
	root := false
	for i, o := range objects {
		if o.ID == atom && o.Revision == revision {
			root = true
		}
		if o.ID == "" || o.Revision < 1 || (i > 0 && objects[i-1].ID >= o.ID) {
			return a, "", domain.Fail("integrity_failure", "historical authority metadata is not canonical")
		}
	}
	if !root {
		return a, "", domain.Fail("integrity_failure", "historical authority root differs")
	}
	raw, err := json.Marshal(a)
	if err != nil {
		return a, "", err
	}
	if len(raw) > 65536 {
		return a, "", domain.Fail("incomplete", "historical authority metadata exceeds bound")
	}
	return a, string(raw), nil
}

func insertSoloHistoricalAuthority(ctx context.Context, tx *sql.Tx, a soloHistoricalAuthority, raw string, admit func(any) error) error {
	if admit == nil {
		return domain.Invalid("historical authority requires WritePolicy admission")
	}
	candidate := struct {
		Authority soloHistoricalAuthority `json:"historical_authority"`
		Digest    string                  `json:"authority_digest"`
	}{a, soloDigest([]byte(raw))}
	if err := admit(candidate); err != nil {
		return err
	}
	_, err := tx.ExecContext(ctx, `INSERT INTO solo_historical_authority(image_kind,image_id,atom_id,atom_revision,core_id,authority_version,authority_metadata,authority_digest) VALUES(?,?,?,?,?,1,?,?)`, a.Kind, a.Image, a.Atom, a.Revision, a.Core, raw, candidate.Digest)
	if err != nil {
		return err
	}
	return insertSoloAuthorityObjectProjection(ctx, tx, a, raw)
}

// Capture belongs after canonical event, memberships and guard writes, in the
// same caller transaction. Legacy objects receive no invented current proof.
func (s *Store) captureSoloEventAuthority(ctx context.Context, tx *sql.Tx, eventID string, admit func(any) error) error {
	var id, model string
	var revision int64
	if err := tx.QueryRowContext(ctx, `SELECT e.atom_id,e.atom_revision,a.authorization_model FROM events e JOIN atoms a ON a.id=e.atom_id WHERE e.id=?`, eventID).Scan(&id, &revision, &model); err != nil {
		return err
	}
	if model != "scope-policy-v1" {
		return nil
	}
	snapshot, _, err := s.authorizationSnapshot(ctx, tx)
	if err != nil {
		return err
	}
	objects, err := snapshot.GraphObjectBasis(id)
	if err != nil {
		return err
	}
	a, raw, err := makeSoloHistoricalAuthority(snapshot.CoreID, "event", eventID, id, revision, objects)
	if err != nil {
		return err
	}
	return insertSoloHistoricalAuthority(ctx, tx, a, raw, admit)
}

// This reads only immutable authority metadata. Callers must resolve current
// get AND history on the reconstructed closure before fetching protected bytes.
func (s *Store) soloHistoricalAuthority(ctx context.Context, tx *sql.Tx, kind, image, atom string, revision int64) (soloHistoricalAuthority, error) {
	var a soloHistoricalAuthority
	var core, raw, digest string
	var version int
	err := tx.QueryRowContext(ctx, `SELECT core_id,authority_version,authority_metadata,authority_digest FROM solo_historical_authority WHERE image_kind=? AND image_id=? AND atom_id=? AND atom_revision=?`, kind, image, atom, revision).Scan(&core, &version, &raw, &digest)
	if err == sql.ErrNoRows {
		return a, domain.Fail("not_available", "exact historical authority metadata is unavailable")
	}
	if err != nil {
		return a, err
	}
	if version != 1 || len(raw) > 65536 || soloDigest([]byte(raw)) != digest {
		return a, domain.Fail("integrity_failure", "historical authority seal differs")
	}
	if err = json.Unmarshal([]byte(raw), &a); err != nil {
		return a, soloIntegritySafeWorkError(ctx, err, domain.Fail("integrity_failure", "historical authority encoding is invalid"))
	}
	canonical, encoded, err := makeSoloHistoricalAuthority(core, kind, image, atom, revision, a.Objects)
	if err != nil {
		return a, err
	}
	if encoded != raw || a.Version != 1 || a.Core != core || a.Kind != kind || a.Image != image || a.Atom != atom || a.Revision != revision {
		return a, domain.Fail("integrity_failure", "historical authority identity differs")
	}
	var currentCore string
	if err = tx.QueryRowContext(ctx, `SELECT core_id FROM core_metadata`).Scan(&currentCore); err != nil {
		return a, err
	}
	if core != currentCore {
		return a, fmt.Errorf("historical authority belongs to another core")
	}
	return canonical, nil
}

// A historical restriction never replaces current authority: both current and
// exact old closures must permit get/history for every retained contributor.
//
// A proof phase that opted into soloHistoricalReadMemo gets the same admission
// and refusal, and an expiry no later, from the memoized form; every other
// caller runs the plain form below.
func (s *Store) soloHistoricalReadAuthority(ctx context.Context, tx *sql.Tx, owner soloIntakeAdmission, a soloHistoricalAuthority, operations ...string) (time.Time, error) {
	if memo, err := soloHistoricalReadMemoFor(ctx, s, tx); err != nil {
		return time.Time{}, err
	} else if memo != nil {
		return s.soloHistoricalReadAuthorityMemo(ctx, tx, owner, a, memo, operations...)
	}
	current, _, err := s.authorizationSnapshot(ctx, tx)
	if err != nil {
		return time.Time{}, err
	}
	if a.Core != current.CoreID {
		return time.Time{}, domain.Fail("integrity_failure", "historical authority core differs")
	}
	historical, err := soloHistoricalSnapshot(current, a)
	if err != nil {
		return time.Time{}, err
	}
	now := soloAuthorityNow(ctx)
	if len(operations) == 0 {
		operations = []string{"get", "history"}
	}
	for _, operation := range operations {
		if operation != "get" && operation != "history" {
			return time.Time{}, domain.Invalid("invalid historical read operation")
		}
	}
	var expiry time.Time
	required := make([]string, 0, len(a.Objects))
	for _, o := range a.Objects {
		required = append(required, o.ID)
	}
	for i, snapshot := range []scopepolicy.Snapshot{current, historical} {
		variant := soloVariantCurrent
		if i == 1 {
			variant = soloVariantHistorical(s, a)
		}
		for _, operation := range operations {
			d, err := soloResolve(ctx, snapshot, variant, owner.principal, &owner.selector, operation, now, owner.kind == "client", required...)
			if err != nil {
				return time.Time{}, err
			}
			for _, o := range a.Objects {
				object, ok := snapshot.Objects[o.ID]
				if !ok || !episodePermitted(snapshot, d, object) {
					return time.Time{}, erasureNotFound()
				}
				if err = erasureIdentityAvailable(ctx, tx, "atom", o.ID); err != nil {
					return time.Time{}, err
				}
			}
			if expiry.IsZero() || d.ExpiresAt.Before(expiry) {
				expiry = d.ExpiresAt
			}
		}
	}
	if !soloAuthorityNow(ctx).Before(expiry) {
		return time.Time{}, context.DeadlineExceeded
	}
	return expiry, authorizationContextError(ctx)
}
