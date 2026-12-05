package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"reflect"
	"time"

	"github.com/ajadi/quipu3/internal/domain"
)

// Admit the entire historical atom/event family before publishing any finding.
// The caller first admits all payload sources. Typed before/after images are
// decoded only to require their producer's historical seals; content stays private.
func (s *Store) soloIntegrityReportAtomAuthority(ctx context.Context, live, artifact *sql.Tx, owner soloIntakeAdmission) (time.Time, error) {
	if s == nil || live == nil || artifact == nil || owner.epoch < 1 || owner.expiresAt.IsZero() {
		return time.Time{}, soloIntegrityJobFailure()
	}
	expires := owner.expiresAt
	minimum := func(t time.Time) error {
		if t.IsZero() || !soloAuthorityNow(ctx).Before(t) {
			return context.DeadlineExceeded
		}
		if t.Before(expires) {
			expires = t
		}
		return ctx.Err()
	}
	if err := minimum(expires); err != nil {
		return time.Time{}, err
	}
	if err := soloOwnerControlBounds(ctx, live); err != nil {
		return time.Time{}, err
	}
	for _, tx := range []*sql.Tx{live, artifact} {
		var bad bool
		if err := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM atoms WHERE length(CAST(id AS BLOB))!=36 OR length(CAST(scope_key AS BLOB))>512 OR length(CAST(authorization_model AS BLOB))>64 OR revision<1) OR EXISTS(SELECT 1 FROM events WHERE length(CAST(id AS BLOB))!=36 OR length(CAST(atom_id AS BLOB))!=36 OR length(CAST(scope_key AS BLOB))>512 OR atom_revision<1) OR EXISTS(SELECT 1 FROM solo_historical_authority WHERE length(CAST(authority_metadata AS BLOB))>65536 OR length(CAST(core_id AS BLOB))!=36 OR length(CAST(authority_digest AS BLOB))!=64 OR length(CAST(image_id AS BLOB))!=36 OR length(CAST(atom_id AS BLOB))!=36)`).Scan(&bad); err != nil {
			return time.Time{}, err
		}
		if bad {
			return time.Time{}, erasureBound()
		}
	}
	// One read-only proof phase over live: every row below resolves against
	// the same canonical object metadata, so the snapshot is read once and
	// each use rechecks the policy epoch and the restore barrier. Without it
	// every atom, event and seal reloaded every object guard of the store.
	// The same phase resolves the policy once per operation, not four times
	// per row (soloHistoricalReadMemo): nothing below writes through live.
	proof := withSoloHistoricalReadMemo(withSoloAuthoritySnapshot(ctx, s, live))
	snapshot, _, err := s.authorizationSnapshot(proof, live)
	if err != nil {
		return time.Time{}, err
	}
	if snapshot.CoreID != s.identity || snapshot.Epoch != owner.epoch {
		return time.Time{}, soloIntegrityJobFailure()
	}
	seal := func(tx *sql.Tx, event, atom string, revision int64) (soloHistoricalAuthority, error) {
		return s.soloHistoricalAuthority(ctx, tx, "event", event, atom, revision)
	}
	admit := func(a soloHistoricalAuthority) error {
		t, err := s.soloHistoricalReadAuthority(proof, live, owner, a, "get", "history")
		if err != nil {
			return err
		}
		return minimum(t)
	}
	// The current head closure can have contributors absent from an old image.
	// It must independently permit GET/HISTORY under the fresh live policy.
	current := func(atom string) error {
		var event, model, scope string
		var revision int64
		if err := live.QueryRowContext(ctx, `SELECT authorization_model,scope_key,revision FROM atoms WHERE id=?`, atom).Scan(&model, &scope, &revision); err != nil {
			return err
		}
		if model != "scope-policy-v1" {
			return soloIntegrityJobFailure()
		}
		if err := live.QueryRowContext(ctx, `SELECT id FROM events WHERE atom_id=? AND atom_revision=? AND scope_key=?`, atom, revision, scope).Scan(&event); err != nil {
			return err
		}
		a, err := seal(live, event, atom, revision)
		if err != nil {
			return err
		}
		return admit(a)
	}
	seen := 0
	// Walking existing seals alone cannot detect a removed artifact seal. The
	// producer seals every present atom before/after image, but not fields or an
	// explicitly absent creation image. Enumerate that expected set separately.
	var effectRow int64
	firstEffect := true
	for {
		if err := minimum(expires); err != nil {
			return time.Time{}, err
		}
		var row int64
		var before sql.NullString
		var after, atom string
		err := artifact.QueryRowContext(ctx, `SELECT e.rowid,e.before_payload_id,e.after_payload_id,t.target_id FROM solo_session_effects e JOIN solo_targets t ON t.target_ref_id=e.target_ref_id WHERE t.target_kind IN ('atom','relation') AND (? OR e.rowid>?) ORDER BY e.rowid LIMIT 1`, firstEffect, effectRow).Scan(&row, &before, &after, &atom)
		if err == sql.ErrNoRows {
			break
		}
		if err != nil {
			return time.Time{}, err
		}
		seen++
		if seen > 4096 {
			return time.Time{}, erasureBound()
		}
		if now, e := soloReportBudgetFrom(ctx).take(); e != nil {
			return time.Time{}, e
		} else if !now {
			effectRow, firstEffect = row, false
			continue
		}
		ids := []string{after}
		if before.Valid {
			ids = append(ids, before.String)
		}
		for _, id := range ids {
			if domain.ValidateSoloID(id) != nil || domain.ValidateSoloID(atom) != nil {
				return time.Time{}, soloIntegrityJobFailure()
			}
			var raw []byte
			var digest string
			if err := artifact.QueryRowContext(ctx, `SELECT CASE WHEN payload_state='present' AND length(content)<=65536 THEN content END,content_digest FROM solo_payloads WHERE payload_id=?`, id).Scan(&raw, &digest); err != nil {
				return time.Time{}, err
			}
			var envelope struct {
				Value json.RawMessage `json:"value"`
			}
			var image soloAtomImage
			if len(raw) == 0 || soloDigest(raw) != digest || json.Unmarshal(raw, &envelope) != nil || soloCompensationDecode(envelope.Value, &image) != nil {
				return time.Time{}, soloIntegrityJobFailure()
			}
			if !image.Present {
				continue
			}
			if image.Atom.ID != atom || image.Atom.Revision < 1 {
				return time.Time{}, soloIntegrityJobFailure()
			}
			if _, err := s.soloHistoricalAuthority(ctx, artifact, "payload", id, atom, image.Atom.Revision); err != nil {
				return time.Time{}, err
			}
		}
		effectRow, firstEffect = row, false
	}
	for phase := 0; phase < 3; phase++ {
		var last int64
		first := true
		for {
			if err := minimum(expires); err != nil {
				return time.Time{}, err
			}
			var rowid, revision int64
			var id, atom, scope, model string
			if phase == 0 {
				err = artifact.QueryRowContext(ctx, `SELECT rowid,id,scope_key,authorization_model,revision FROM atoms WHERE (? OR rowid>?) ORDER BY rowid LIMIT 1`, first, last).Scan(&rowid, &id, &scope, &model, &revision)
				atom = id
			} else if phase == 1 {
				err = artifact.QueryRowContext(ctx, `SELECT rowid,id,atom_id,scope_key,atom_revision FROM events WHERE (? OR rowid>?) ORDER BY rowid LIMIT 1`, first, last).Scan(&rowid, &id, &atom, &scope, &revision)
			} else {
				err = artifact.QueryRowContext(ctx, `SELECT rowid,image_id,atom_id,atom_revision FROM solo_historical_authority WHERE image_kind='payload' AND (? OR rowid>?) ORDER BY rowid LIMIT 1`, first, last).Scan(&rowid, &id, &atom, &revision)
			}
			if err == sql.ErrNoRows {
				break
			}
			if err != nil {
				return time.Time{}, err
			}
			seen++
			if seen > 4096 {
				return time.Time{}, erasureBound()
			}
			if now, e := soloReportBudgetFrom(ctx).take(); e != nil {
				return time.Time{}, e
			} else if !now {
				last, first = rowid, false
				continue
			}
			if domain.ValidateSoloID(id) != nil || domain.ValidateSoloID(atom) != nil {
				return time.Time{}, soloIntegrityJobFailure()
			}
			var event string
			kind := "event"
			if phase == 0 {
				if model != "scope-policy-v1" {
					return time.Time{}, soloIntegrityJobFailure()
				}
				var count, low, high int64
				if err = artifact.QueryRowContext(ctx, `SELECT count(*),coalesce(min(atom_revision),0),coalesce(max(atom_revision),0) FROM events WHERE atom_id=?`, atom).Scan(&count, &low, &high); err != nil {
					return time.Time{}, err
				}
				if count != revision || low != 1 || high != revision {
					return time.Time{}, soloIntegrityJobFailure()
				}
				if err = artifact.QueryRowContext(ctx, `SELECT id FROM events WHERE atom_id=? AND atom_revision=? AND scope_key=?`, atom, revision, scope).Scan(&event); err != nil {
					return time.Time{}, err
				}
			} else if phase == 1 {
				var head int64
				var atomScope string
				if err = artifact.QueryRowContext(ctx, `SELECT authorization_model,scope_key,revision FROM atoms WHERE id=?`, atom).Scan(&model, &atomScope, &head); err != nil {
					return time.Time{}, err
				}
				if model != "scope-policy-v1" || atomScope != scope || revision > head {
					return time.Time{}, soloIntegrityJobFailure()
				}
				event = id
			} else {
				kind, event = "payload", id
				var present bool
				if err = artifact.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM solo_payloads WHERE payload_id=? AND payload_state='present')`, id).Scan(&present); err != nil {
					return time.Time{}, err
				}
				if !present {
					return time.Time{}, soloIntegrityJobFailure()
				}
			}
			if kind == "event" {
				var exact bool
				if err = live.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM events WHERE id=? AND atom_id=? AND atom_revision=? AND scope_key=?)`, event, atom, revision, scope).Scan(&exact); err != nil {
					return time.Time{}, err
				}
				if !exact {
					return time.Time{}, soloIntegrityJobFailure()
				}
			}
			historical, err := s.soloHistoricalAuthority(ctx, artifact, kind, event, atom, revision)
			if err != nil {
				return time.Time{}, err
			}
			retained, err := s.soloHistoricalAuthority(ctx, live, kind, event, atom, revision)
			if err != nil {
				return time.Time{}, err
			}
			if !reflect.DeepEqual(historical, retained) {
				return time.Time{}, soloIntegrityJobFailure()
			}
			if err = admit(historical); err != nil {
				return time.Time{}, err
			}
			if err = current(atom); err != nil {
				return time.Time{}, err
			}
			last, first = rowid, false
		}
	}
	return expires, minimum(expires)
}
