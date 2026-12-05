package store

import (
	"context"
	"database/sql"
	"errors"
	"reflect"
	"time"

	"github.com/ajadi/quipu3/internal/domain"
)

// The caller authenticates the immutable artifact and holds the live authority
// lock. This checks historical metadata before any report content is disclosed.
func (s *Store) soloIntegrityReportSourceAuthority(ctx context.Context, live, artifact *sql.Tx, owner soloIntakeAdmission) (time.Time, error) {
	return s.soloIntegrityReportSourceAuthorityMode(ctx, live, artifact, owner, false)
}

// Only report delivery opts into already-redacted historical metadata. Restore
// keeps the original availability barrier, and every mode checks current scopes.
func (s *Store) soloIntegrityReportSourceAuthorityMode(ctx context.Context, live, artifact *sql.Tx, owner soloIntakeAdmission, erasedMetadata bool) (time.Time, error) {
	if s == nil || live == nil || artifact == nil || owner.epoch < 1 || owner.expiresAt.IsZero() {
		return time.Time{}, soloIntegrityJobFailure()
	}
	// The whole function is one read-only proof phase over live: it admits,
	// commits and publishes nothing. Every payload and source row resolves
	// against the same canonical object metadata, so that snapshot is read
	// once; each use still rechecks the policy epoch and the restore barrier.
	// Nothing is loaded here: the bounds below still precede any hydration.
	// The phase memo makes a payload's read authority resolve the policy over
	// what the payload depends on, not over the whole store
	// (soloPayloadReadAuthority). Each payload still takes its own copy of the
	// phase snapshot.
	ctx = withSoloHistoricalReadMemo(withSoloAuthoritySnapshot(ctx, s, live))
	expires := owner.expiresAt
	minimum := func(t time.Time) error {
		if t.IsZero() || !soloAuthorityNow(ctx).Before(t) {
			return context.DeadlineExceeded
		}
		if t.Before(expires) {
			expires = t
		}
		return soloIntegrityContextError(ctx)
	}
	if err := minimum(expires); err != nil {
		return time.Time{}, err
	}
	if err := soloOwnerControlBounds(ctx, live); err != nil {
		return time.Time{}, err
	}
	if err := soloIntegrityReportContextProcedureBounds(ctx, live, artifact); err != nil {
		return time.Time{}, err
	}
	// Existing provenance evaluators hydrate policy and current source metadata;
	// bound both databases before invoking them, including live-only sources.
	for _, tx := range []*sql.Tx{live, artifact} {
		for _, query := range []string{
			`SELECT EXISTS(SELECT 1 FROM evidence_records WHERE length(CAST(evidence_id AS BLOB))!=36 OR length(CAST(memberships AS BLOB))>4096 OR length(CAST(trusted_source AS BLOB)) NOT BETWEEN 3 AND 128)`,
			`SELECT EXISTS(SELECT 1 FROM assertion_versions WHERE length(CAST(assertion_id AS BLOB))!=36 OR length(CAST(evidence_id AS BLOB))!=36 OR length(CAST(supporting_roots AS BLOB))+length(CAST(opposing_roots AS BLOB))>65536)`,
			`SELECT EXISTS(SELECT 1 FROM solo_payloads WHERE length(CAST(payload_id AS BLOB))!=36 OR length(CAST(core_id AS BLOB))!=36 OR length(CAST(principal AS BLOB))>256 OR length(CAST(project_scope AS BLOB))>512 OR length(CAST(content_digest AS BLOB))!=64)`,
			`SELECT EXISTS(SELECT 1 FROM solo_targets WHERE length(CAST(target_ref_id AS BLOB))!=36 OR length(CAST(target_kind AS BLOB))>48 OR length(CAST(coalesce(target_id,'') AS BLOB))>256 OR length(CAST(coalesce(project_scope,'') AS BLOB))>512 OR length(CAST(coalesce(state_kind,'') AS BLOB))>64 OR length(CAST(coalesce(entity_id,'') AS BLOB))>256)`,
			`SELECT EXISTS(SELECT 1 FROM solo_payload_sources WHERE length(CAST(payload_id AS BLOB))!=36 OR length(CAST(target_ref_id AS BLOB))!=36 OR revision<1 OR role NOT IN ('privacy','support'))`,
			`SELECT EXISTS(SELECT 1 FROM solo_payload_seals WHERE length(CAST(payload_id AS BLOB))!=36 OR source_count NOT BETWEEN 0 AND 256 OR length(CAST(sources_digest AS BLOB))!=64)`,
		} {
			var bad bool
			if err := tx.QueryRowContext(ctx, query).Scan(&bad); err != nil {
				return time.Time{}, err
			}
			if bad {
				return time.Time{}, erasureBound()
			}
		}
	}
	// Rowids are scalar keyset cursors, including zero and negative identities.
	rowsSeen := 0
	walk := func(table string, visit func(int64) error) error {
		var last int64
		first := true
		for {
			if err := minimum(expires); err != nil {
				return err
			}
			rows, err := artifact.QueryContext(ctx, `SELECT rowid FROM "`+table+`" WHERE (? OR rowid>?) ORDER BY rowid LIMIT 64`, first, last)
			if err != nil {
				return err
			}
			var page []int64
			for rows.Next() {
				var id int64
				if err = rows.Scan(&id); err != nil {
					break
				}
				page = append(page, id)
			}
			err = errors.Join(err, rows.Err(), rows.Close())
			if err != nil {
				return err
			}
			if len(page) == 0 {
				return nil
			}
			for _, id := range page {
				rowsSeen++
				if rowsSeen > 4096 {
					return erasureBound()
				}
				if now, e := soloReportBudgetFrom(ctx).take(); e != nil {
					return e
				} else if !now {
					continue
				}
				if err = visit(id); err != nil {
					return err
				}
			}
			last, first = page[len(page)-1], false
		}
	}
	if err := walk("evidence_records", func(row int64) error {
		var id, members, source string
		var version int64
		if err := artifact.QueryRowContext(ctx, `SELECT evidence_id,evidence_version,memberships,trusted_source FROM evidence_records WHERE rowid=?`, row).Scan(&id, &version, &members, &source); err != nil {
			return err
		}
		var match bool
		if err := live.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM evidence_records WHERE evidence_id=? AND evidence_version=? AND memberships=? AND trusted_source=?)`, id, version, members, source).Scan(&match); err != nil {
			return err
		}
		if !match || version != 1 || domain.ValidateSoloID(id) != nil {
			return erasureNotFound()
		}
		snapshot, err := s.provenanceSnapshot(ctx, live, id, members)
		if err != nil {
			return err
		}
		for _, op := range []string{"get", "history"} {
			decision, err := soloResolve(ctx, snapshot, soloVariantProvenance(s, id, members), owner.principal, &owner.selector, op, soloAuthorityNow(ctx), owner.kind == "client", id)
			if err != nil {
				return err
			}
			if decision.Epoch != owner.epoch || !episodePermitted(snapshot, decision, snapshot.Objects[id]) {
				return erasureNotFound()
			}
			if err = minimum(decision.ExpiresAt); err != nil {
				return err
			}
		}
		// Native redaction equality also waits for current GET/HISTORY. A live
		// erasure after an original artifact cutoff never takes this exception.
		if erasedMetadata {
			erased, err := soloIntegrityReportErasedSource(ctx, live, artifact, "evidence", id, version)
			if err != nil || erased {
				return err
			}
		}
		return erasureIdentityAvailable(ctx, live, "evidence", id)
	}); err != nil {
		return time.Time{}, err
	}
	if err := walk("assertion_versions", func(row int64) error {
		var id, evidence, support, opposing string
		var version int64
		if err := artifact.QueryRowContext(ctx, `SELECT assertion_id,version,evidence_id,supporting_roots,opposing_roots FROM assertion_versions WHERE rowid=?`, row).Scan(&id, &version, &evidence, &support, &opposing); err != nil {
			return err
		}
		var match bool
		if err := live.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM assertion_versions WHERE assertion_id=? AND version=? AND evidence_id=? AND supporting_roots=? AND opposing_roots=?)`, id, version, evidence, support, opposing).Scan(&match); err != nil {
			return err
		}
		if !match {
			return erasureNotFound()
		}
		// Every evidence row is independently enumerated above. Require the
		// exact version's root to belong to that authenticated historical set.
		if err := artifact.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM evidence_records WHERE evidence_id=?)`, evidence).Scan(&match); err != nil {
			return err
		}
		if !match {
			return erasureNotFound()
		}
		if erasedMetadata {
			erased, err := soloIntegrityReportErasedSource(ctx, live, artifact, "assertion", id, version)
			if err != nil || erased {
				return err
			}
		}
		return erasureIdentityAvailable(ctx, live, "assertion", id)
	}); err != nil {
		return time.Time{}, err
	}
	// Retained payloads may reference older atom images. Their separate original
	// historical-authority proof remains the resolver's responsibility.
	if err := walk("solo_payloads", func(row int64) error {
		var id string
		if err := artifact.QueryRowContext(ctx, `SELECT payload_id FROM solo_payloads WHERE rowid=?`, row).Scan(&id); err != nil {
			return err
		}
		p, sources, err := soloPayloadMetadata(ctx, artifact, id)
		if err != nil {
			return err
		}
		current, currentSources, err := soloPayloadMetadata(ctx, live, id)
		if err != nil {
			return err
		}
		if !reflect.DeepEqual(p, current) || !reflect.DeepEqual(sources, currentSources) || p.State != "present" || p.Core != s.identity {
			return erasureNotFound()
		}
		if err = erasureIdentityAvailable(ctx, live, "solo_payload", id); err != nil {
			return err
		}
		bound := owner
		if owner.kind == "client" && p.Project != owner.selector.CurrentProject {
			return erasureNotFound()
		}
		bound.selector.CurrentProject = p.Project
		bound.selector.RelatedScopes = nil
		expiry, err := s.soloPayloadReadAuthority(ctx, live, bound, sources, false, "get", "history")
		if err != nil {
			return err
		}
		if err = minimum(expiry); err != nil {
			return err
		}
		snapshot, err := s.authorizationRootSnapshot(ctx, live)
		if err != nil {
			return err
		}
		for _, op := range []string{"get", "history"} {
			d, err := soloResolve(ctx, snapshot, soloVariantRoot, bound.principal, &bound.selector, op, soloAuthorityNow(ctx), bound.kind == "client")
			if err != nil {
				return err
			}
			if _, ok := d.Grants[p.Project]; !ok || d.Epoch != owner.epoch {
				return erasureNotFound()
			}
			if err = minimum(d.ExpiresAt); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		return time.Time{}, err
	}
	if err := s.soloIntegrityReportKnowledgeAuthority(ctx, live, artifact, owner, walk, minimum); err != nil {
		return time.Time{}, err
	}
	if err := s.soloIntegrityReportTemporalAuthority(ctx, live, artifact, owner, walk, minimum); err != nil {
		return time.Time{}, err
	}
	if err := s.soloIntegrityReportEpisodeAuthority(ctx, live, artifact, owner, walk, minimum); err != nil {
		return time.Time{}, err
	}
	if err := s.soloIntegrityReportStateAuthority(ctx, live, artifact, owner, walk, minimum); err != nil {
		return time.Time{}, err
	}
	if err := s.soloIntegrityReportContextProcedureAuthority(ctx, live, artifact, owner, walk, minimum); err != nil {
		return time.Time{}, err
	}
	return expires, soloIntegrityContextError(ctx)
}
