package store

import (
	"context"
	"database/sql"
	"reflect"
	"strconv"
	"time"
)

// State disclosure binds retained immutable admissions and effects, rather than
// borrowing the mutable live projection. Bodies are never loaded by this gate.
func (s *Store) soloIntegrityReportStateAuthority(ctx context.Context, live, artifact *sql.Tx, owner soloIntakeAdmission, walk func(string, func(int64) error) error, minimum func(time.Time) error) error {
	if s == nil || live == nil || artifact == nil || walk == nil || minimum == nil || owner.epoch < 1 {
		return soloIntegrityJobFailure()
	}
	for _, tx := range []*sql.Tx{live, artifact} {
		if err := soloOwnerControlBounds(ctx, tx); err != nil {
			return err
		}
		for _, query := range []string{
			`SELECT EXISTS(SELECT 1 FROM intake_events i JOIN state_intake_identities m ON m.receipt_id=i.receipt_id WHERE length(CAST(i.event_type AS BLOB))>32 OR length(CAST(i.fingerprint AS BLOB))!=64)`,
			`SELECT EXISTS(SELECT 1 FROM state_authority WHERE length(CAST(receipt_id AS BLOB))!=36 OR length(CAST(principal AS BLOB)) NOT BETWEEN 1 AND 256 OR length(CAST(project_scope AS BLOB)) NOT BETWEEN 9 AND 136 OR length(CAST(fingerprint AS BLOB))!=64 OR policy_epoch<1 OR admitted_at<=0)`,
			`SELECT EXISTS(SELECT 1 FROM state_intake_identities WHERE length(CAST(receipt_id AS BLOB))!=36 OR length(CAST(project_scope AS BLOB)) NOT BETWEEN 9 AND 136 OR length(CAST(kind AS BLOB)) NOT BETWEEN 4 AND 10 OR length(CAST(entity_id AS BLOB)) NOT BETWEEN 1 AND 128 OR length(CAST(fingerprint AS BLOB))!=64 OR sequence<1 OR revision NOT BETWEEN 1 AND 2147483647)`,
			`SELECT EXISTS(SELECT 1 FROM state_effects WHERE length(CAST(receipt_id AS BLOB))!=36 OR length(CAST(project_scope AS BLOB)) NOT BETWEEN 9 AND 136 OR length(CAST(kind AS BLOB)) NOT BETWEEN 4 AND 10 OR length(CAST(entity_id AS BLOB)) NOT BETWEEN 1 AND 128 OR length(CAST(outcome AS BLOB)) NOT BETWEEN 5 AND 12 OR length(CAST(fingerprint AS BLOB))!=64 OR sequence<1 OR revision NOT BETWEEN 1 AND 2147483647 OR decided_at<=0)`,
			`SELECT EXISTS(SELECT 1 FROM state_projection WHERE length(CAST(project_scope AS BLOB)) NOT BETWEEN 9 AND 136 OR length(CAST(kind AS BLOB)) NOT BETWEEN 4 AND 10 OR length(CAST(entity_id AS BLOB)) NOT BETWEEN 1 AND 128 OR revision NOT BETWEEN 1 AND 2147483647 OR source_sequence<1 OR updated_at<=0)`,
			`SELECT EXISTS(SELECT 1 FROM state_retention_checkpoints WHERE horizon_sequence<1 OR view_count NOT BETWEEN 0 AND 256 OR content_bytes NOT BETWEEN 0 AND 65536 OR length(CAST(bindings_hash AS BLOB))!=64 OR recorded_at<=0)`,
			`SELECT EXISTS(SELECT 1 FROM state_retention_views WHERE length(CAST(project_scope AS BLOB)) NOT BETWEEN 9 AND 136 OR length(CAST(kind AS BLOB)) NOT BETWEEN 4 AND 10 OR length(CAST(entity_id AS BLOB)) NOT BETWEEN 1 AND 128 OR length(CAST(payload_hash AS BLOB))!=64 OR length(CAST(payload AS BLOB)) NOT BETWEEN 1 AND 65536 OR revision NOT BETWEEN 1 AND 2147483647 OR source_sequence<1 OR horizon_sequence<source_sequence)`,
			`SELECT EXISTS(SELECT 1 FROM state_authority a WHERE NOT EXISTS(SELECT 1 FROM intake_events i JOIN state_intake_identities m ON m.receipt_id=i.receipt_id WHERE i.receipt_id=a.receipt_id))`,
			`SELECT EXISTS(SELECT 1 FROM state_intake_identities m WHERE NOT EXISTS(SELECT 1 FROM state_authority a JOIN intake_events i ON i.receipt_id=a.receipt_id WHERE a.receipt_id=m.receipt_id))`,
			`SELECT EXISTS(SELECT 1 FROM state_effects x WHERE NOT EXISTS(SELECT 1 FROM state_intake_identities m JOIN state_authority a ON a.receipt_id=m.receipt_id WHERE m.receipt_id=x.receipt_id AND m.sequence=x.sequence))`,
			`SELECT EXISTS(SELECT 1 FROM state_projection p WHERE NOT EXISTS(SELECT 1 FROM state_effects x WHERE x.sequence=p.source_sequence AND x.project_scope=p.project_scope AND x.kind=p.kind AND x.entity_id=p.entity_id AND x.revision=p.revision AND x.outcome='accepted'))`,
			`SELECT EXISTS(SELECT 1 FROM state_retention_views v WHERE NOT EXISTS(SELECT 1 FROM state_retention_checkpoints c WHERE c.horizon_sequence=v.horizon_sequence) OR NOT EXISTS(SELECT 1 FROM state_effects x WHERE x.sequence=v.source_sequence AND x.project_scope=v.project_scope AND x.kind=v.kind AND x.entity_id=v.entity_id AND x.revision=v.revision AND x.outcome='accepted'))`,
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
	authorize := func(project, kind, entity, receipt string) error {
		if owner.kind == "client" && project != owner.selector.CurrentProject {
			return erasureNotFound()
		}
		// Only an erased first transition sealed identically in the
		// authenticated artifact and live replaces the erasure identity checks;
		// current State GET/HISTORY, epoch and expiry below still apply.
		erased, err := soloIntegrityReportErasedState(ctx, live, artifact, receipt)
		if err != nil {
			return err
		}
		if !erased {
			if err = erasureStateAvailable(ctx, live, project, kind, entity); err != nil {
				return err
			}
			for _, subject := range []string{"evidence", "state_effect"} {
				if err = erasureIdentityAvailable(ctx, live, subject, receipt); err != nil {
					return err
				}
			}
		}
		for _, op := range []string{"get", "history"} {
			access, err := stateAccess(ctx, live, s, owner.principal, project, op, soloAuthorityNow(ctx))
			if err != nil {
				return err
			}
			if access == nil || access.decision.Epoch != owner.epoch {
				return erasureNotFound()
			}
			if err = minimum(access.decision.ExpiresAt); err != nil {
				return err
			}
		}
		return soloIntegrityContextError(ctx)
	}
	admission := func(receipt string) error {
		retained, err := stateIntakeIdentity(ctx, artifact, receipt)
		if err != nil {
			return err
		}
		current, err := stateIntakeIdentity(ctx, live, receipt)
		if err != nil {
			return err
		}
		if retained != current {
			return erasureNotFound()
		}
		var oldAt, newAt int64
		if err = artifact.QueryRowContext(ctx, `SELECT admitted_at FROM state_authority WHERE receipt_id=?`, receipt).Scan(&oldAt); err != nil {
			return err
		}
		if err = live.QueryRowContext(ctx, `SELECT admitted_at FROM state_authority WHERE receipt_id=?`, receipt).Scan(&newAt); err != nil {
			return err
		}
		if oldAt != newAt {
			return erasureNotFound()
		}
		return authorize(retained.Project, retained.Kind, retained.Entity, receipt)
	}
	effect := func(sequence int64) error {
		retained, err := soloReportStateEffect(ctx, artifact, sequence)
		if err != nil {
			return err
		}
		current, err := soloReportStateEffect(ctx, live, sequence)
		if err != nil {
			return err
		}
		if retained != current {
			return erasureNotFound()
		}
		if err = admission(retained.Receipt); err != nil {
			return err
		}
		// A compensation's complete mixed manifest remains a read dependency even
		// though State itself is project scoped. Resolve metadata, never inverse bodies.
		return s.soloReportStateCompensationAuthority(ctx, live, artifact, owner, retained.Receipt, minimum)
	}
	if err := walk("state_authority", func(row int64) error {
		var receipt string
		if err := artifact.QueryRowContext(ctx, `SELECT receipt_id FROM state_authority WHERE rowid=?`, row).Scan(&receipt); err != nil {
			return err
		}
		return admission(receipt)
	}); err != nil {
		return err
	}
	if err := walk("state_effects", effect); err != nil {
		return err
	}
	if err := walk("state_projection", func(row int64) error {
		var sequence int64
		if err := artifact.QueryRowContext(ctx, `SELECT source_sequence FROM state_projection WHERE rowid=?`, row).Scan(&sequence); err != nil {
			return err
		}
		return effect(sequence)
	}); err != nil {
		return err
	}
	if err := walk("state_retention_checkpoints", func(row int64) error {
		var horizon, oldCount, newCount, oldBytes, newBytes, oldAt, newAt int64
		var oldHash, newHash string
		if err := artifact.QueryRowContext(ctx, `SELECT horizon_sequence,view_count,content_bytes,bindings_hash,recorded_at FROM state_retention_checkpoints WHERE rowid=?`, row).Scan(&horizon, &oldCount, &oldBytes, &oldHash, &oldAt); err != nil {
			return err
		}
		if err := live.QueryRowContext(ctx, `SELECT view_count,content_bytes,bindings_hash,recorded_at FROM state_retention_checkpoints WHERE horizon_sequence=?`, horizon).Scan(&newCount, &newBytes, &newHash, &newAt); err != nil {
			return err
		}
		if oldCount != newCount || oldBytes != newBytes || oldHash != newHash || oldAt != newAt {
			return erasureNotFound()
		}
		retained, err := stateRetentionManifest(ctx, artifact, horizon)
		if err != nil {
			return err
		}
		current, err := stateRetentionManifest(ctx, live, horizon)
		if err != nil {
			return err
		}
		if !reflect.DeepEqual(retained, current) {
			return erasureNotFound()
		}
		if err = erasureIdentityAvailable(ctx, live, "state_checkpoint", strconv.FormatInt(horizon, 10)); err != nil {
			return err
		}
		for _, binding := range retained {
			if err = effect(binding.Sequence); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		return err
	}
	return walk("state_retention_views", func(row int64) error {
		var sequence int64
		if err := artifact.QueryRowContext(ctx, `SELECT source_sequence FROM state_retention_views WHERE rowid=?`, row).Scan(&sequence); err != nil {
			return err
		}
		return effect(sequence)
	})
}

func soloReportStateEffect(ctx context.Context, tx *sql.Tx, sequence int64) (erasureStateMetadata, error) {
	var m erasureStateMetadata
	err := tx.QueryRowContext(ctx, `SELECT sequence,receipt_id,project_scope,kind,entity_id,revision,outcome,fingerprint,decided_at FROM state_effects WHERE sequence=?`, sequence).Scan(&m.Sequence, &m.Receipt, &m.Project, &m.Kind, &m.Entity, &m.Revision, &m.Outcome, &m.Fingerprint, &m.Decided)
	return m, err
}

func (s *Store) soloReportStateCompensationAuthority(ctx context.Context, live, artifact *sql.Tx, owner soloIntakeAdmission, receipt string, minimum func(time.Time) error) error {
	var event string
	if err := artifact.QueryRowContext(ctx, `SELECT event_type FROM intake_events WHERE receipt_id=?`, receipt).Scan(&event); err != nil {
		return err
	}
	if event != "state.compensation/1" {
		return nil
	}
	// Scalar bounds precede every retained command, manifest and source read.
	for _, tx := range []*sql.Tx{live, artifact} {
		for _, query := range []string{
			`SELECT EXISTS(SELECT 1 FROM solo_compensation_receipts WHERE length(CAST(command_id AS BLOB))!=36 OR length(CAST(preview_id AS BLOB))!=36 OR length(CAST(event_id AS BLOB))!=36 OR length(CAST(target_ref_id AS BLOB))!=36 OR length(CAST(result_payload_id AS BLOB))!=36 OR resulting_revision<1 OR effect_ordinal NOT BETWEEN 1 AND 4096)`,
			`SELECT EXISTS(SELECT 1 FROM solo_commands WHERE length(CAST(command_id AS BLOB))!=36 OR length(CAST(coalesce(preview_id,'') AS BLOB)) NOT IN (0,36) OR length(CAST(request_payload_id AS BLOB))!=36 OR length(CAST(operation AS BLOB))>32)`,
			`SELECT EXISTS(SELECT 1 FROM solo_previews WHERE length(CAST(preview_id AS BLOB))!=36 OR length(CAST(selector_payload_id AS BLOB))!=36 OR length(CAST(witness_payload_id AS BLOB))!=36)`,
			`SELECT EXISTS(SELECT 1 FROM solo_preview_seals WHERE length(CAST(preview_id AS BLOB))!=36 OR length(CAST(coverage_payload_id AS BLOB))!=36 OR manifest_count NOT BETWEEN 0 AND 4096)`,
			`SELECT EXISTS(SELECT 1 FROM solo_preview_effects WHERE length(CAST(preview_id AS BLOB))!=36 OR length(CAST(payload_id AS BLOB))!=36 OR length(CAST(target_ref_id AS BLOB))!=36 OR length(CAST(payload_digest AS BLOB))!=64 OR ordinal NOT BETWEEN 1 AND 4096 OR target_revision<1 OR expected_head<1 OR length(CAST(inverse_kind AS BLOB))>32 OR length(CAST(disposition AS BLOB))>16)`,
			`SELECT EXISTS(SELECT 1 FROM solo_payloads WHERE length(CAST(payload_id AS BLOB))!=36 OR length(CAST(core_id AS BLOB))!=36 OR length(CAST(principal AS BLOB)) NOT BETWEEN 1 AND 256 OR length(CAST(project_scope AS BLOB)) NOT BETWEEN 9 AND 512 OR length(CAST(content_digest AS BLOB))!=64 OR length(CAST(payload_state AS BLOB))>32)`,
			`SELECT EXISTS(SELECT 1 FROM solo_payload_sources WHERE length(CAST(payload_id AS BLOB))!=36 OR length(CAST(target_ref_id AS BLOB))!=36 OR revision<1 OR role NOT IN ('privacy','support'))`,
			`SELECT EXISTS(SELECT 1 FROM solo_payload_seals WHERE length(CAST(payload_id AS BLOB))!=36 OR source_count NOT BETWEEN 0 AND 256 OR length(CAST(sources_digest AS BLOB))!=64)`,
			`SELECT EXISTS(SELECT 1 FROM solo_targets WHERE length(CAST(target_ref_id AS BLOB))!=36 OR length(CAST(target_kind AS BLOB))>48 OR length(CAST(coalesce(target_id,'') AS BLOB))>256 OR length(CAST(coalesce(project_scope,'') AS BLOB))>512 OR length(CAST(coalesce(state_kind,'') AS BLOB))>64 OR length(CAST(coalesce(entity_id,'') AS BLOB))>256)`,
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
	query := `SELECT r.command_id,r.preview_id,r.target_ref_id,r.resulting_revision,r.result_payload_id,c.request_payload_id,p.witness_payload_id,p.selector_payload_id,z.coverage_payload_id,z.manifest_count FROM solo_compensation_receipts r JOIN solo_commands c ON c.command_id=r.command_id AND c.preview_id=r.preview_id JOIN solo_previews p ON p.preview_id=r.preview_id JOIN solo_preview_seals z ON z.preview_id=r.preview_id JOIN solo_preview_effects x ON x.preview_id=r.preview_id AND x.ordinal=r.effect_ordinal AND x.target_ref_id=r.target_ref_id WHERE r.event_id=? AND c.operation='withdraw.apply' AND x.inverse_kind='state' AND x.disposition='apply'`
	type binding struct {
		command, preview, target, result, request, witness, selector, coverage string
		revision, count                                                        int64
	}
	load := func(tx *sql.Tx) (binding, error) {
		var b binding
		err := tx.QueryRowContext(ctx, query, receipt).Scan(&b.command, &b.preview, &b.target, &b.revision, &b.result, &b.request, &b.witness, &b.selector, &b.coverage, &b.count)
		return b, err
	}
	old, err := load(artifact)
	if err != nil {
		return err
	}
	current, err := load(live)
	if err != nil {
		return err
	}
	if old != current || old.count < 1 || old.count > 4096 {
		return erasureNotFound()
	}
	var currentCount int64
	if err = live.QueryRowContext(ctx, `SELECT count(*) FROM solo_preview_effects WHERE preview_id=?`, old.preview).Scan(&currentCount); err != nil {
		return err
	}
	if currentCount != old.count {
		return erasureNotFound()
	}
	rows, err := artifact.QueryContext(ctx, `SELECT ordinal,target_ref_id,target_revision,expected_head,inverse_kind,disposition,payload_id,payload_digest FROM solo_preview_effects WHERE preview_id=? ORDER BY ordinal LIMIT 4097`, old.preview)
	if err != nil {
		return err
	}
	ids := []string{}
	for rows.Next() {
		var id, target, kind, disposition, digest string
		var ordinal, revision, head int64
		if err = rows.Scan(&ordinal, &target, &revision, &head, &kind, &disposition, &id, &digest); err != nil {
			break
		}
		var matches bool
		err = live.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM solo_preview_effects WHERE preview_id=? AND ordinal=? AND target_ref_id=? AND target_revision=? AND expected_head=? AND inverse_kind=? AND disposition=? AND payload_id=? AND payload_digest=?)`, old.preview, ordinal, target, revision, head, kind, disposition, id, digest).Scan(&matches)
		if err == nil && !matches {
			err = erasureNotFound()
		}
		if err != nil {
			break
		}
		ids = append(ids, id)
	}
	if err == nil {
		err = rows.Err()
	}
	rows.Close()
	if err != nil {
		return err
	}
	if int64(len(ids)) != old.count {
		return erasureNotFound()
	}
	ids = append(ids, old.result, old.request, old.witness, old.selector, old.coverage)
	for _, id := range ids {
		retained, sources, err := soloPayloadMetadata(ctx, artifact, id)
		if err != nil {
			return err
		}
		current, currentSources, err := soloPayloadMetadata(ctx, live, id)
		if err != nil {
			return err
		}
		if !reflect.DeepEqual(retained, current) || !reflect.DeepEqual(sources, currentSources) || retained.State != "present" || retained.Core != s.identity {
			return erasureNotFound()
		}
		if err = erasureIdentityAvailable(ctx, live, "solo_payload", id); err != nil {
			return err
		}
		bound := owner
		if owner.kind == "client" && retained.Project != owner.selector.CurrentProject {
			return erasureNotFound()
		}
		bound.selector.CurrentProject = retained.Project
		bound.selector.RelatedScopes = nil
		expiry, err := s.soloPayloadReadAuthority(ctx, live, bound, sources, false, "get", "history")
		if err != nil {
			return err
		}
		if err = minimum(expiry); err != nil {
			return err
		}
	}
	return soloIntegrityContextError(ctx)
}
