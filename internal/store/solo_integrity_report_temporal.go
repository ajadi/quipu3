package store

import (
	"context"
	"database/sql"
	"reflect"
	"time"
)

// Historical frames retain their exact identity across later live revisions.
// Disclosure still requires current GET and HISTORY authority for every source.
func (s *Store) soloIntegrityReportTemporalAuthority(ctx context.Context, live, artifact *sql.Tx, owner soloIntakeAdmission, walk func(string, func(int64) error) error, minimum func(time.Time) error) error {
	if s == nil || live == nil || artifact == nil || walk == nil || minimum == nil || owner.epoch < 1 {
		return soloIntegrityJobFailure()
	}
	if owner.kind == "client" {
		ctx = context.WithValue(ctx, clientProjectReadKey{}, owner.selector.CurrentProject)
	}
	for _, tx := range []*sql.Tx{live, artifact} {
		for _, query := range []string{
			`SELECT EXISTS(SELECT 1 FROM temporal_assertions WHERE length(CAST(timeline_id AS BLOB))!=36 OR length(CAST(root_evidence_id AS BLOB))!=36 OR current_revision NOT BETWEEN 1 AND 1024)`,
			`SELECT EXISTS(SELECT 1 FROM temporal_frames WHERE length(CAST(timeline_id AS BLOB))!=36 OR length(CAST(command_id AS BLOB))!=36 OR length(CAST(principal AS BLOB)) NOT BETWEEN 1 AND 256 OR length(CAST(fingerprint AS BLOB))!=64 OR length(CAST(change_kind AS BLOB))>16 OR length(CAST(arrival AS BLOB))>16 OR length(CAST(coalesce(target_segment_id,'') AS BLOB))>36 OR length(CAST(coalesce(composition_binding_id,'') AS BLOB))>36 OR revision NOT BETWEEN 1 AND 1024)`,
			`SELECT EXISTS(SELECT 1 FROM temporal_segments WHERE length(CAST(timeline_id AS BLOB))!=36 OR length(CAST(segment_id AS BLOB))!=36 OR length(CAST(assertion_id AS BLOB))!=36 OR assertion_version NOT BETWEEN 1 AND 1024 OR ordinal NOT BETWEEN 0 AND 63)`,
			`SELECT EXISTS(SELECT 1 FROM temporal_reviews WHERE length(CAST(timeline_id AS BLOB))!=36 OR length(CAST(segment_id AS BLOB))!=36 OR length(CAST(coalesce(job_id,'') AS BLOB))>36 OR length(CAST(coalesce(dispatch_fingerprint,'') AS BLOB))>64)`,
			`SELECT EXISTS(SELECT 1 FROM evidence_records WHERE length(CAST(memberships AS BLOB))>4096 OR length(CAST(trusted_source AS BLOB)) NOT BETWEEN 3 AND 128)`,
			`SELECT EXISTS(SELECT 1 FROM assertion_versions WHERE length(CAST(supporting_roots AS BLOB))+length(CAST(opposing_roots AS BLOB))>65536)`,
			`SELECT EXISTS(SELECT 1 FROM temporal_assertions a WHERE NOT EXISTS(SELECT 1 FROM temporal_frames f WHERE f.timeline_id=a.timeline_id AND f.revision=a.current_revision))`,
			`SELECT EXISTS(SELECT 1 FROM temporal_frames f WHERE NOT EXISTS(SELECT 1 FROM temporal_assertions a WHERE a.timeline_id=f.timeline_id AND a.current_revision>=f.revision))`,
			`SELECT EXISTS(SELECT 1 FROM temporal_segments s WHERE NOT EXISTS(SELECT 1 FROM temporal_frames f WHERE f.timeline_id=s.timeline_id AND f.revision=s.revision))`,
			`SELECT EXISTS(SELECT 1 FROM temporal_reviews r WHERE NOT EXISTS(SELECT 1 FROM temporal_segments s WHERE s.timeline_id=r.timeline_id AND s.revision=r.revision AND s.segment_id=r.segment_id))`,
		} {
			var bad bool
			if err := tx.QueryRowContext(ctx, query).Scan(&bad); err != nil {
				return err
			}
			if bad {
				return erasureBound()
			}
		}
	}
	return walk("temporal_frames", func(row int64) error {
		var id string
		var revision int
		if err := artifact.QueryRowContext(ctx, `SELECT timeline_id,revision FROM temporal_frames WHERE rowid=?`, row).Scan(&id, &revision); err != nil {
			return err
		}
		retained, retainedMarker, err := compositionReaderFrame(ctx, artifact, id, revision)
		if err != nil {
			return err
		}
		current, currentMarker, err := compositionReaderFrame(ctx, live, id, revision)
		if err != nil {
			return err
		}
		if !reflect.DeepEqual(retained, current) || retainedMarker != currentMarker {
			return erasureNotFound()
		}
		snapshot, _, err := s.erasureAuthoritySnapshot(ctx, live)
		if err != nil {
			return err
		}
		p := erasureSeeds{snapshot: snapshot, authority: map[string]bool{}}
		if err = p.operationalAuthority(ctx, live, "temporal", id, int64(revision)); err != nil {
			return err
		}
		// The timeline shares its founding assertion identity even when later
		// frames replace every original segment.
		if err = p.operationalAuthority(ctx, live, "assertion", id, 1); err != nil {
			return err
		}
		if err = p.validateAuthority(ctx); err != nil {
			return err
		}
		for subject := range p.subjects {
			if err = erasureIdentityAvailable(ctx, live, subject.Kind, subject.ID); err != nil {
				return err
			}
		}
		for _, operation := range []string{"get", "history"} {
			decision, err := resolvePacketAuthority(ctx, p.snapshot, owner.principal, &owner.selector, operation, soloAuthorityNow(ctx))
			if err != nil || decision.Epoch != owner.epoch {
				return soloIntegritySafeWorkError(ctx, err, erasureNotFound())
			}
			for contributor := range p.authority {
				if !episodePermitted(p.snapshot, decision, p.snapshot.Objects[contributor]) {
					return erasureNotFound()
				}
			}
			if err := minimum(decision.ExpiresAt); err != nil {
				return err
			}
		}
		return nil
	})
}
