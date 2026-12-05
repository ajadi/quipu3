package store

import (
	"context"
	"database/sql"
	"reflect"
	"strings"
	"time"
)

// Compare retained immutable descriptors while resolving disclosure against
// live policy. A later append does not invalidate an earlier Episode snapshot.
func (s *Store) soloIntegrityReportEpisodeAuthority(ctx context.Context, live, artifact *sql.Tx, owner soloIntakeAdmission, walk func(string, func(int64) error) error, minimum func(time.Time) error) error {
	if s == nil || live == nil || artifact == nil || walk == nil || minimum == nil || owner.epoch < 1 {
		return soloIntegrityJobFailure()
	}
	if owner.kind == "client" {
		ctx = context.WithValue(ctx, clientProjectReadKey{}, owner.selector.CurrentProject)
	}
	for _, tx := range []*sql.Tx{live, artifact} {
		for _, query := range []string{
			`SELECT EXISTS(SELECT 1 FROM episodes WHERE length(CAST(episode_id AS BLOB))!=36 OR length(CAST(creator AS BLOB)) NOT BETWEEN 1 AND 256 OR length(CAST(command_id AS BLOB))!=36 OR length(CAST(memberships AS BLOB))>16384 OR length(CAST(header AS BLOB))>16384)`,
			`SELECT EXISTS(SELECT 1 FROM episode_entries WHERE length(CAST(episode_id AS BLOB))!=36 OR length(CAST(entry_id AS BLOB))!=36 OR length(CAST(principal AS BLOB)) NOT BETWEEN 1 AND 256 OR length(CAST(command_id AS BLOB))!=36 OR length(CAST(entry AS BLOB))>16384 OR sequence NOT BETWEEN 1 AND 256)`,
			`SELECT EXISTS(SELECT 1 FROM episode_commands WHERE length(CAST(episode_id AS BLOB))!=36 OR length(CAST(command_id AS BLOB))!=36 OR length(CAST(principal AS BLOB)) NOT BETWEEN 1 AND 256 OR length(CAST(fingerprint AS BLOB))!=64 OR operation NOT IN ('create','append') OR sequence NOT BETWEEN 0 AND 256 OR revision!=sequence+1)`,
			`SELECT EXISTS(SELECT 1 FROM episode_sources WHERE length(CAST(episode_id AS BLOB))!=36 OR length(CAST(evidence_id AS BLOB))!=36 OR version!=1 OR first_sequence NOT BETWEEN 0 AND 256)`,
			`SELECT EXISTS(SELECT 1 FROM episode_entry_sources WHERE length(CAST(episode_id AS BLOB))!=36 OR length(CAST(evidence_id AS BLOB))!=36 OR version!=1 OR sequence NOT BETWEEN 1 AND 256)`,
			`SELECT EXISTS(SELECT 1 FROM evidence_records WHERE length(CAST(memberships AS BLOB))>4096 OR length(CAST(trusted_source AS BLOB)) NOT BETWEEN 3 AND 128)`,
			`SELECT EXISTS(SELECT 1 FROM episodes e WHERE NOT EXISTS(SELECT 1 FROM episode_heads h WHERE h.episode_id=e.episode_id))`,
			`SELECT EXISTS(SELECT 1 FROM episode_heads h WHERE NOT EXISTS(SELECT 1 FROM episodes e WHERE e.episode_id=h.episode_id) OR revision!=entry_count+1 OR entry_count NOT BETWEEN 0 AND 256 OR source_count NOT BETWEEN 1 AND 128 OR payload_bytes NOT BETWEEN 1 AND 1048576)`,
			`SELECT EXISTS(SELECT 1 FROM episode_entries r WHERE NOT EXISTS(SELECT 1 FROM episode_heads h WHERE h.episode_id=r.episode_id AND h.entry_count>=r.sequence))`,
			`SELECT EXISTS(SELECT 1 FROM episode_commands r WHERE NOT EXISTS(SELECT 1 FROM episode_heads h WHERE h.episode_id=r.episode_id AND h.revision>=r.revision))`,
			`SELECT EXISTS(SELECT 1 FROM episode_sources r WHERE NOT EXISTS(SELECT 1 FROM episode_heads h WHERE h.episode_id=r.episode_id AND h.entry_count>=r.first_sequence))`,
			`SELECT EXISTS(SELECT 1 FROM episode_entry_sources r WHERE NOT EXISTS(SELECT 1 FROM episode_entries e WHERE e.episode_id=r.episode_id AND e.sequence=r.sequence))`,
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
	// SQL identifiers below are compile-time descriptors, never caller input.
	for _, descriptor := range []struct {
		table, columns string
		keys           int
	}{
		{"episodes", "episode_id,creator,command_id,memberships,recorded_at", 1},
		{"episode_entries", "episode_id,sequence,entry_id,principal,command_id,recorded_at", 2},
		{"episode_commands", "episode_id,sequence,principal,command_id,operation,fingerprint,revision,recorded_at", 2},
		{"episode_sources", "episode_id,evidence_id,version,first_sequence", 2},
		{"episode_entry_sources", "episode_id,sequence,evidence_id,version", 3},
	} {
		if err := walk(descriptor.table, func(row int64) error {
			columns := strings.Split(descriptor.columns, ",")
			retained := make([]any, len(columns))
			current := make([]any, len(columns))
			scan := func(query *sql.Row, values []any) error {
				pointers := make([]any, len(values))
				for i := range values {
					pointers[i] = &values[i]
				}
				return query.Scan(pointers...)
			}
			prefix := "SELECT " + descriptor.columns + " FROM " + descriptor.table + " WHERE "
			if err := scan(artifact.QueryRowContext(ctx, prefix+"rowid=?", row), retained); err != nil {
				return err
			}
			predicates := make([]string, descriptor.keys)
			for i := range predicates {
				predicates[i] = columns[i] + "=?"
			}
			if err := scan(live.QueryRowContext(ctx, prefix+strings.Join(predicates, " AND "), retained[:descriptor.keys]...), current); err != nil {
				return err
			}
			if !reflect.DeepEqual(retained, current) {
				return erasureNotFound()
			}
			if descriptor.table != "episodes" {
				return nil
			}
			id, ok := retained[0].(string)
			if !ok {
				return erasureNotFound()
			}
			m, err := loadEpisodeMetadata(ctx, artifact, id)
			if err != nil {
				return err
			}
			liveMetadata, err := loadEpisodeMetadata(ctx, live, id)
			if err != nil || liveMetadata.revision < m.revision {
				return soloIntegritySafeWorkError(ctx, err, erasureNotFound())
			}
			for _, operation := range []string{"get", "history"} {
				access, err := s.episodeAuthority(ctx, live, owner.principal, &owner.selector, m, operation)
				if err != nil {
					return err
				}
				if access.own.decision.Epoch != owner.epoch || access.source.decision.Epoch != owner.epoch {
					return erasureNotFound()
				}
				if err := minimum(access.expires); err != nil {
					return err
				}
			}
			// Episode history uses GET for its source witnesses. Retained-report
			// disclosure additionally needs current HISTORY on every source.
			for _, ref := range m.roots {
				var members string
				if err := live.QueryRowContext(ctx, `SELECT memberships FROM evidence_records WHERE evidence_id=? AND evidence_version=?`, ref.EvidenceID, ref.Version).Scan(&members); err != nil {
					return err
				}
				snapshot, err := s.provenanceSnapshot(ctx, live, ref.EvidenceID, members)
				if err != nil {
					return err
				}
				decision, err := resolvePacketAuthority(ctx, snapshot, owner.principal, &owner.selector, "history", soloAuthorityNow(ctx))
				if err != nil || decision.Epoch != owner.epoch || !episodePermitted(snapshot, decision, snapshot.Objects[ref.EvidenceID]) {
					return soloIntegritySafeWorkError(ctx, err, erasureNotFound())
				}
				if err := minimum(decision.ExpiresAt); err != nil {
					return err
				}
			}
			return nil
		}); err != nil {
			return err
		}
	}
	return nil
}
