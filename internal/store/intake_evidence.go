package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"time"

	"github.com/ajadi/quipu3/internal/domain"
	"github.com/ajadi/quipu3/internal/intake"
)

// projectIntakeEvidence is part of the intake admission transaction. A retry
// returns the original receipt before reaching this function, and an analyzer
// is never needed to retain the source record.
func projectIntakeEvidence(ctx context.Context, tx *sql.Tx, source, receiptID string, p intake.Parsed, scopes []byte, observed time.Time) error {
	actor, err := json.Marshal(p.Envelope.Actor)
	if err != nil {
		return err
	}
	kind, corrects := "unknown", ""
	if p.Envelope.EventType == "client.note/2" {
		var note struct {
			StatementKind   string `json:"statement_kind"`
			CorrectsEventID string `json:"corrects_event_id"`
		}
		if err = json.Unmarshal(p.Envelope.Payload, &note); err != nil {
			return domain.Invalid("validated note payload is unavailable")
		}
		kind, corrects = note.StatementKind, note.CorrectsEventID
	}
	if _, err = tx.ExecContext(ctx, `INSERT INTO evidence_records
		(evidence_id,trusted_source,claimed_actor,statement_kind,memberships,occurred_at,observed_at,valid_at,privacy_class,retention_class)
		VALUES(?,?,?,?,?,?,?,?,'private','retained')`, receiptID, source, string(actor), kind, string(scopes), p.OccurredAt.UnixMicro(), observed.UnixMicro(), reportedValidAtValue(p)); err != nil {
		return err
	}
	if corrects == "" {
		if _, err = tx.ExecContext(ctx, "INSERT INTO assertions(assertion_id,source_namespace,current_version) VALUES(?,?,1)", receiptID, source); err != nil {
			return err
		}
		root, _ := json.Marshal([]map[string]any{{"evidence_id": receiptID, "version": 1}})
		_, err = tx.ExecContext(ctx, `INSERT INTO assertion_versions(assertion_id,version,evidence_id,supporting_roots,opposing_roots,parent_version,status,created_at)
			VALUES(?,1,?,?,?,NULL,'proposed',?)`, receiptID, receiptID, string(root), "[]", observed.UnixMicro())
		return err
	}
	// Only an earlier, same-source Evidence with identical durable memberships
	// can amend this chain. Claimed actor and claimed "decision" are irrelevant.
	var assertionID, targetScopes string
	var version int
	err = tx.QueryRowContext(ctx, `SELECT a.assertion_id,a.current_version,e.memberships
		FROM intake_events i JOIN evidence_records e ON e.evidence_id=i.receipt_id
		JOIN assertion_versions v ON v.evidence_id=e.evidence_id
		JOIN assertions a ON a.assertion_id=v.assertion_id AND a.current_version=v.version
		WHERE i.source_namespace=? AND i.event_id=?
		ORDER BY v.version DESC LIMIT 1`, source, corrects).Scan(&assertionID, &version, &targetScopes)
	if errors.Is(err, sql.ErrNoRows) || targetScopes != string(scopes) || corrects == p.Envelope.EventID {
		return domain.Invalid("correction target must be a prior same-source Assertion in the same memberships")
	}
	if err != nil {
		return err
	}
	if version >= 1024 {
		return domain.Fail("not_available", "assertion version limit reached")
	}
	root, _ := json.Marshal([]map[string]any{{"evidence_id": receiptID, "version": 1}})
	if _, err = tx.ExecContext(ctx, `INSERT INTO assertion_versions(assertion_id,version,evidence_id,supporting_roots,opposing_roots,parent_version,status,created_at)
		VALUES(?,?,?,?,?,?,'proposed',?)`, assertionID, version+1, receiptID, string(root), "[]", version, observed.UnixMicro()); err != nil {
		return err
	}
	updated, err := tx.ExecContext(ctx, "UPDATE assertions SET current_version=? WHERE assertion_id=? AND current_version=?", version+1, assertionID, version)
	if err != nil {
		return err
	}
	n, err := updated.RowsAffected()
	if err != nil || n != 1 {
		return domain.Fail("conflict", "assertion head changed during correction")
	}
	return nil
}

// reportedValidAtValue is the evidence_records.valid_at value of an admitted
// event: the reported valid time of a client.note/2 that states one, in UTC
// microseconds, and NULL (explicitly unknown) for every other event.
func reportedValidAtValue(p intake.Parsed) any {
	if t := intake.NoteValidAt(p); t != nil {
		return t.UnixMicro()
	}
	return nil
}
