package store

import (
	"context"
	"database/sql"
	"errors"
	"os"
	"strconv"
	"strings"

	"github.com/ajadi/quipu3/internal/domain"
	"github.com/ajadi/quipu3/internal/scopepolicy"
)

// command.status (solo-operations-protocol-v1): progress and a page of the
// step receipts of one command of the same owner, binding and project. The
// page carries states, cursors and digests only, never payload values, so it
// discloses no content; the full receipt of a command is its own replay. An
// unknown command and a command of another owner, binding or project are the
// same not_found.

const soloStatusCursorPrefix = "step:"

func soloStatusNotFound() error {
	return domain.Fail("not_found", "Solo command not found")
}

// soloStatusCursor parses the opaque continuation: the last step returned.
func soloStatusCursor(cursor string) (int64, error) {
	if cursor == "" {
		return 0, nil
	}
	digits, ok := strings.CutPrefix(cursor, soloStatusCursorPrefix)
	after, err := strconv.ParseInt(digits, 10, 64)
	if !ok || err != nil || after < 1 || strconv.FormatInt(after, 10) != digits {
		return 0, domain.Invalid("invalid command status cursor")
	}
	return after, nil
}

// DeliverSoloCommandStatus reads the status of target for the authenticated
// local owner under current GET and WRITE authority on the selected project.
func (s *Store) DeliverSoloCommandStatus(ctx context.Context, principal, binding string, selector scopepolicy.Selector, args domain.SoloStatusArguments, current func(context.Context, string) error, publish func(context.Context, domain.SoloCommandStatusPage) error) (err error) {
	if s == nil || current == nil || publish == nil || !scopepolicy.Text(principal) || !scopepolicy.Text(binding) || domain.ValidateSoloID(args.TargetCommandID) != nil || args.Limit < 1 || args.Limit > 64 || len(args.Cursor) > 2048 {
		return domain.Invalid("invalid command status request")
	}
	after, err := soloStatusCursor(args.Cursor)
	if err != nil {
		return err
	}
	if err = current(ctx, principal); err != nil {
		return err
	}
	if err = s.lockClientReadAuthority(ctx); err != nil {
		return err
	}
	defer s.authority.RUnlock()
	g, err := s.beginLeaseReadTransaction(ctx)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, g.close()) }()
	_, _, _, expiry, err := s.correctAuthority(ctx, g.tx, soloIntakeAdmission{principal: principal, binding: binding, selector: selector}, nil, 0)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithDeadline(ctx, expiry)
	defer cancel()
	page := domain.SoloCommandStatusPage{Version: domain.SoloCommandStatusVersion, CommandID: args.TargetCommandID, Steps: []domain.SoloCommandStepRecord{}}
	var preview sql.NullString
	err = g.tx.QueryRowContext(ctx, `SELECT operation,preview_id FROM solo_commands WHERE command_id=? AND core_id=? AND principal=? AND binding_kind='local' AND binding_id=? AND project_scope=?`, args.TargetCommandID, s.identity, principal, binding, selector.CurrentProject).Scan(&page.Operation, &preview)
	if errors.Is(err, sql.ErrNoRows) {
		page, err = s.soloSnapshotStatus(ctx, principal, binding, selector, args, after)
		if err != nil {
			return err
		}
		if err = current(ctx, principal); err != nil {
			return err
		}
		return publish(ctx, page)
	}
	if err != nil {
		return err
	}
	if err = g.tx.QueryRowContext(ctx, `SELECT count(*),COALESCE(MAX(step),0) FROM solo_command_steps WHERE command_id=?`, args.TargetCommandID).Scan(&page.Progress.Steps, new(int64)); err != nil {
		return err
	}
	if page.Progress.Steps > 0 {
		if err = g.tx.QueryRowContext(ctx, `SELECT state,next_effect_ordinal FROM solo_command_steps WHERE command_id=? ORDER BY step DESC LIMIT 1`, args.TargetCommandID).Scan(&page.Progress.State, &page.Progress.NextEffectOrdinal); err != nil {
			return err
		}
	}
	page.Progress.Terminal = page.Progress.State == "complete" || page.Progress.State == "failed"
	if preview.Valid {
		var count int64
		switch err = g.tx.QueryRowContext(ctx, `SELECT manifest_count FROM solo_preview_seals WHERE preview_id=?`, preview.String).Scan(&count); {
		case err == nil:
			page.Progress.ManifestCount = &count
		case !errors.Is(err, sql.ErrNoRows):
			return err
		}
	}
	if after > 0 && after >= page.Progress.Steps {
		return domain.Invalid("invalid command status cursor")
	}
	rows, err := g.tx.QueryContext(ctx, `SELECT s.step,s.state,s.occurred_at,s.next_effect_ordinal,s.step_digest,COALESCE(p.content_digest,'') FROM solo_command_steps s LEFT JOIN solo_payloads p ON p.payload_id=s.result_payload_id WHERE s.command_id=? AND s.step>? ORDER BY s.step LIMIT ?`, args.TargetCommandID, after, args.Limit+1)
	if err != nil {
		return err
	}
	for rows.Next() {
		var r domain.SoloCommandStepRecord
		if err = rows.Scan(&r.Step, &r.State, &r.OccurredAt, &r.NextEffectOrdinal, &r.StepDigest, &r.ResultDigest); err != nil {
			break
		}
		page.Steps = append(page.Steps, r)
	}
	if err = errors.Join(err, rows.Err(), rows.Close()); err != nil {
		return err
	}
	if len(page.Steps) > args.Limit {
		page.Steps = page.Steps[:args.Limit]
		page.NextCursor = soloStatusCursorPrefix + strconv.FormatInt(page.Steps[len(page.Steps)-1].Step, 10)
	}
	if err = current(ctx, principal); err != nil {
		return err
	}
	return publish(ctx, page)
}

// soloSnapshotStatus answers status for a snapshot command from its private
// record: one complete step whose digest is the digest of its receipt.
func (s *Store) soloSnapshotStatus(ctx context.Context, principal, binding string, selector scopepolicy.Selector, args domain.SoloStatusArguments, after int64) (domain.SoloCommandStatusPage, error) {
	page := domain.SoloCommandStatusPage{Version: domain.SoloCommandStatusVersion, CommandID: args.TargetCommandID, Steps: []domain.SoloCommandStepRecord{}}
	cfg, err := s.soloIntegrityDeliverySettings()
	if err != nil || cfg.artifacts == "" {
		return page, soloStatusNotFound()
	}
	record, found, err := readSoloSnapshotRecord(soloSnapshotRecordPath(cfg.artifacts, args.TargetCommandID))
	if err != nil {
		return page, err
	}
	if !found || record.CommandID != args.TargetCommandID || record.CoreID != s.identity || record.Principal != principal || record.Binding != binding || record.Project != selector.CurrentProject {
		return page, soloStatusNotFound()
	}
	if after != 0 {
		return page, domain.Invalid("invalid command status cursor")
	}
	digest, err := soloSnapshotReceiptDigest(record.Receipt)
	if err != nil {
		return page, err
	}
	available := false
	if path, e := SoloSnapshotArtifactPath(cfg.artifacts, record.Receipt.ArtifactID); e == nil {
		info, e := os.Lstat(path)
		available = e == nil && info.Mode().IsRegular() && info.Size() == record.Receipt.Snapshot.Bytes
	}
	page.Operation = "snapshot"
	page.Progress = domain.SoloCommandProgress{State: "complete", Steps: 1, Terminal: true, NextEffectOrdinal: 1, ArtifactAvailable: &available}
	page.Steps = append(page.Steps, domain.SoloCommandStepRecord{Step: 1, State: "complete", OccurredAt: record.Receipt.CreatedAt, NextEffectOrdinal: 1, StepDigest: digest, ResultDigest: digest})
	return page, nil
}
