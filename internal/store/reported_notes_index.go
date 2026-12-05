package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"

	"github.com/ajadi/quipu3/internal/domain"
	"github.com/ajadi/quipu3/internal/scopepolicy"
)

// ReportedNoteIndexPageSize bounds one semantic-index read transaction.
const ReportedNoteIndexPageSize = 32

// ReportedNoteIndexEntry is one current reported-note head. Text is the raw
// stored payload.text, and is set only for a head the caller did not know.
type ReportedNoteIndexEntry struct {
	Assertion, Evidence, Text string
}

// ReportedNoteIndexPage is local server maintenance for the RAM-only note
// index. It reads at most one page of the owner's current reported-note heads
// after the assertion cursor, using the same head predicate as note search.
// Only heads of the single-project original shape
// (reportedNoteHead.semanticEligible) are returned. A corrected note is
// returned under its current head Evidence, so it is indexed; heads with a
// lifecycle or retention receipt stay lexical-only. A head with Solo-target
// history (owner confirmation, a pending recheck proposal, a device
// correction of a confirmed note) is re-proved here as in search: a
// withdrawn, retracted, retained or expired one is skipped before its text is
// read. Search re-proves the same before it may look a vector up, so a vector
// of a note withdrawn later is never consulted. The owner's GET below
// uses the project as scopes, which the shared shape guarantees. Text is
// hydrated only for heads that known rejects, and only
// after the owner's current per-Evidence GET, as FinishOlderReportedNotes
// does. A known head is listed without repeating that GET, so a vector whose
// note was later denied to the owner stays in RAM while the head remains
// canonical; search never consults it, because the store looks a vector up
// only after the querying grant passed authorization. next is empty after
// the last page. Nothing is written.
func (s *Store) ReportedNoteIndexPage(ctx context.Context, owner, project, after string, known func(evidence string) bool) (entries []ReportedNoteIndexEntry, next string, err error) {
	if known == nil {
		return nil, "", domain.Invalid("reported note index requires a known-head witness")
	}
	if err = s.VerifyLocalOwner(owner); err != nil {
		return nil, "", err
	}
	return s.reportedNoteIndexPage(ctx, owner, project, after, known)
}

// reportedNoteIndexPage is ReportedNoteIndexPage after the local owner check.
func (s *Store) reportedNoteIndexPage(ctx context.Context, owner, project, after string, known func(evidence string) bool) (entries []ReportedNoteIndexEntry, next string, err error) {
	if err = s.lockClientReadAuthority(ctx); err != nil {
		return nil, "", err
	}
	defer s.authority.RUnlock()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, "", err
	}
	defer tx.Rollback()
	rows, err := tx.QueryContext(ctx, reportedNoteHeads+" AND a.assertion_id>? ORDER BY a.assertion_id LIMIT ?", owner, project, after, ReportedNoteIndexPageSize)
	if err != nil {
		return nil, "", err
	}
	var heads []reportedNoteHead
	for rows.Next() {
		head, scanErr := scanReportedNoteHead(rows)
		if scanErr != nil {
			rows.Close()
			return nil, "", scanErr
		}
		heads = append(heads, head)
	}
	if err = errors.Join(rows.Err(), rows.Close()); err != nil {
		return nil, "", err
	}
	if len(heads) == ReportedNoteIndexPageSize {
		next = heads[len(heads)-1].id
	}
	scopes, err := json.Marshal([]string{project})
	if err != nil {
		return nil, "", err
	}
	selector := scopepolicy.Selector{CurrentProject: project, Consumer: "reported-note-index"}
	for _, head := range heads {
		if !head.semanticEligible() {
			continue
		}
		if !head.canonical {
			info, err := knowledgeLoadSource(ctx, tx, domain.KnowledgeSource{AssertionID: head.id, Version: head.version, Role: "substantive"})
			var failure *domain.Error
			if err != nil && (ctx.Err() != nil || !errors.As(err, &failure) || failure.Code != "not_found") {
				return nil, "", err
			}
			if err != nil || info.withdrawn || info.retracted || info.retention != nil || info.lifecycle != nil && info.lifecycle.Operation == "expire" {
				continue
			}
		}
		entry := ReportedNoteIndexEntry{Assertion: head.id, Evidence: head.evidence}
		if !known(head.evidence) {
			if _, err = s.provenancePermission(ctx, tx, owner, &selector, head.evidence, string(scopes), "get"); err != nil {
				var failure *domain.Error
				if ctx.Err() != nil || !errors.As(err, &failure) || failure.Code != "not_found" && failure.Code != "policy_rejected" {
					return nil, "", err
				}
				continue
			}
			var text sql.NullString
			if err = tx.QueryRowContext(ctx, `SELECT json_extract(envelope,'$.payload.text') FROM intake_events
				WHERE receipt_id=? AND payload_state='original'`, head.evidence).Scan(&text); err != nil {
				return nil, "", err
			}
			if !text.Valid {
				continue
			}
			entry.Text = text.String
		}
		entries = append(entries, entry)
	}
	return entries, next, nil
}
