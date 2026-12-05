package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/ajadi/quipu3/internal/domain"
	"github.com/ajadi/quipu3/internal/scopepolicy"
)

type erasureRestoredRetention struct {
	receipt domain.ErasureReceipt
	entries []erasureRestoreEntry
	head    erasureJournalHead
}

// Original command identities remain in their original principal namespace.
// Progress uses the mapped local ReceiptID; the original journal envelope and
// its ReceiptID never change when a snapshot needs a different local closure.
func erasurePublicCommand(ctx context.Context, tx *sql.Tx, principal, commandID string) (string, error) {
	mapped, err := erasureRestoredCommand(ctx, tx, principal, commandID)
	if err != nil {
		return "", err
	}
	if mapped == nil {
		return commandID, nil
	}
	return mapped.receipt.CommandID, nil
}

// Resolve metadata only. Original aliases use the envelope's principal; an
// explicit local command uses its canonical principal and verified restore actor.
// A different restore actor never gains an alias for the original command.
func erasureRestoredCommand(ctx context.Context, tx *sql.Tx, principal, commandID string) (*erasureRestoredRetention, error) {
	if err := authorizationContextError(ctx); err != nil {
		return nil, err
	}
	var core string
	if err := tx.QueryRowContext(ctx, `SELECT core_id FROM core_metadata WHERE singleton=1`).Scan(&core); err != nil || domain.ValidateID(core) != nil {
		return nil, erasureRestoreUnavailable()
	}
	entries, err := erasureRestoreReadEntries(ctx, tx, "erasure_restore_history", core)
	if err != nil {
		return nil, err
	}
	var sequence int64
	for _, entry := range entries {
		if entry.Envelope.Principal == principal && entry.Envelope.Receipt.CommandID == commandID {
			if sequence != 0 {
				return nil, erasureRestoreUnavailable()
			}
			sequence = entry.Envelope.Receipt.Sequence
		}
	}
	direct, directFingerprint, err := erasureReceiptRead(ctx, tx, principal, commandID)
	if err != nil {
		return nil, err
	}
	if direct != nil {
		var localSequence int64
		err = tx.QueryRowContext(ctx, `SELECT history_sequence FROM erasure_restore_closures WHERE receipt_id=? AND command_id=?`, direct.ReceiptID, direct.CommandID).Scan(&localSequence)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return nil, err
		}
		if err == nil {
			if sequence != 0 && sequence != localSequence {
				return nil, erasureRestoreUnavailable()
			}
			sequence = localSequence
		} else if sequence != 0 {
			// A command cannot name an original entry and an unrelated local seal.
			raw, encodeErr := json.Marshal(erasureRetainedEnvelope{principal, directFingerprint, *direct})
			if encodeErr != nil || string(raw) != entries[sequence-1].Raw {
				return nil, erasureRestoreUnavailable()
			}
		}
	}
	if sequence == 0 {
		return nil, authorizationContextError(ctx)
	}
	if sequence < 1 || sequence > int64(len(entries)) {
		return nil, erasureRestoreUnavailable()
	}
	entry := entries[sequence-1]
	var receiptID, localCommand, originalHash, snapshot, audit, auditCore, auditSnapshot, disposition, actor, auditHash, historyAudit string
	var auditHead int64
	err = tx.QueryRowContext(ctx, `SELECT c.receipt_id,c.command_id,c.original_hash,c.snapshot_sha256,c.audit_id,
	 a.core_id,a.snapshot_sha256,a.disposition,a.actor,a.head_sequence,a.head_hash,h.audit_id
	 FROM erasure_restore_closures c LEFT JOIN erasure_restore_history h ON h.sequence=c.history_sequence
	 LEFT JOIN erasure_restore_audits a ON a.audit_id=c.audit_id WHERE c.history_sequence=?`, sequence).
		Scan(&receiptID, &localCommand, &originalHash, &snapshot, &audit, &auditCore, &auditSnapshot, &disposition, &actor, &auditHead, &auditHash, &historyAudit)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, authorizationContextError(ctx)
	}
	if err != nil || originalHash != entry.Hash || auditCore != core ||
		snapshot != auditSnapshot || !validSHA256(snapshot) || domain.ValidateID(audit) != nil || historyAudit != audit ||
		disposition != "verified" || actor != principal || auditHead < sequence || auditHead > int64(len(entries)) || entries[auditHead-1].Hash != auditHash {
		return nil, erasureRestoreUnavailable()
	}
	local, fingerprint, err := erasureReceiptRead(ctx, tx, principal, localCommand)
	if err != nil || local == nil || local.ReceiptID != receiptID || local.CoreID != core || local.Sequence != sequence ||
		local.ReceiptID == entry.Envelope.Receipt.ReceiptID || local.CommandID == entry.Envelope.Receipt.CommandID ||
		local.PolicyID != entry.Envelope.Receipt.PolicyID || local.PolicyVersion != entry.Envelope.Receipt.PolicyVersion ||
		(direct != nil && direct.ReceiptID != local.ReceiptID) {
		return nil, erasureRestoreUnavailable()
	}
	intent, err := json.Marshal(struct {
		Principal      string                `json:"principal"`
		Operation      string                `json:"operation"`
		OriginalHash   string                `json:"original_hash"`
		SnapshotSHA256 string                `json:"snapshot_sha256"`
		AuditID        string                `json:"audit_id"`
		Request        domain.ErasureRequest `json:"request"`
	}{principal, "guarded_restore_closure", originalHash, snapshot, audit,
		domain.ErasureRequest{Version: local.Version, CommandID: local.CommandID, PolicyID: local.PolicyID, PolicyVersion: local.PolicyVersion, Targets: local.Targets}})
	if err != nil || knowledgeHash(intent) != fingerprint {
		return nil, erasureRestoreUnavailable()
	}
	if err = erasureRestoreVerifyRoots(ctx, tx, entry); err != nil {
		return nil, err
	}
	var head erasureJournalHead
	var latestDisposition string
	err = tx.QueryRowContext(ctx, `SELECT core_id,head_sequence,head_hash,disposition FROM erasure_restore_audits ORDER BY ordinal DESC LIMIT 1`).
		Scan(&head.CoreID, &head.Sequence, &head.Hash, &latestDisposition)
	if err != nil || latestDisposition != "verified" || head.CoreID != core || head.Sequence != int64(len(entries)) || head.Hash != entries[len(entries)-1].Hash {
		return nil, erasureRestoreUnavailable()
	}
	if err = authorizationContextError(ctx); err != nil {
		return nil, err
	}
	return &erasureRestoredRetention{receipt: *local, entries: entries, head: head}, nil
}

// A restored shadow can be cleaned only against its unchanged independent
// original history. This path never exports or appends the shadow receipt.
func (s *Store) erasureRetainedForAdvance(parent context.Context, principal string, selector *scopepolicy.Selector, commandID, journal string,
	owner erasureOwner, admit scopepolicy.Admission) (localCommandID string, retErr error) {
	if owner == nil || admit == nil {
		return "", domain.Fail("policy_rejected", "erasure advance requires trusted owner and admission")
	}
	commandID = strings.ToLower(commandID)
	intent, _, err := knowledgeRequest(principal, selector, "erasure_retention", struct {
		CommandID string `json:"command_id"`
	}{commandID})
	if err != nil || domain.ValidateID(commandID) != nil {
		return "", domain.Invalid("erasure advance requires an explicit command and selector")
	}
	ctx, cancel := context.WithTimeout(parent, erasureGCTime)
	defer cancel()
	var expiry time.Time
	defer func() {
		if err := authorizationContextError(ctx); err != nil {
			retErr = err
		}
		retErr = knowledgeFailure(parent, ctx, expiry, retErr)
		if retErr != nil {
			localCommandID = ""
		}
	}()
	mapped, err := func() (result *erasureRestoredRetention, retErr error) {
		if err := s.erasureLock(ctx); err != nil {
			return nil, err
		}
		defer s.authority.Unlock()
		currentOwner := func(c context.Context) error {
			if err := authorizationContextError(c); err != nil {
				return err
			}
			if s.owner == nil || s.owner.file == nil {
				return domain.Fail("policy_rejected", "erasure advance requires the exclusive store owner")
			}
			if _, err := s.owner.file.Stat(); err != nil {
				return domain.Fail("policy_rejected", "erasure advance requires a live store owner")
			}
			if err := owner(c, principal); err != nil {
				return err
			}
			return authorizationContextError(c)
		}
		if err := currentOwner(ctx); err != nil {
			return nil, err
		}
		g, err := s.beginLeaseTransaction(ctx)
		if err != nil {
			return nil, err
		}
		defer func() { retErr = errors.Join(retErr, g.close()) }()
		if err = erasureRestoreAvailable(ctx, g.tx); err != nil {
			return nil, err
		}
		result, err = erasureRestoredCommand(ctx, g.tx, principal, commandID)
		if err != nil || result == nil {
			return nil, err
		}
		p, closure, err := s.erasureRetrySeeds(ctx, g.tx, principal, selector, result.receipt)
		if err != nil {
			return nil, err
		}
		for _, access := range p.access.decisions {
			access.store = s
		}
		expiry = p.access.expires
		work, err := g.arm(expiry)
		if err != nil {
			return nil, err
		}
		current := func() error {
			if err := currentOwner(work); err != nil {
				return err
			}
			return p.access.current(work, g.tx, g)
		}
		if err = current(); err != nil {
			return nil, err
		}
		if err = admitAuthorization(work, admit, json.RawMessage(intent)); err != nil {
			return nil, err
		}
		if err = current(); err != nil {
			return nil, err
		}
		candidate := struct {
			Intent    json.RawMessage         `json:"intent"`
			Original  erasureRetainedEnvelope `json:"original"`
			Receipt   domain.ErasureReceipt   `json:"receipt"`
			Closure   erasureClosure          `json:"closure"`
			Authority []scopepolicy.Object    `json:"current_authority"`
		}{json.RawMessage(intent), result.entries[result.receipt.Sequence-1].Envelope, result.receipt, closure, p.currentAuthority()}
		if err = admitAuthorization(work, admit, candidate); err != nil {
			return nil, err
		}
		if err = current(); err != nil {
			return nil, err
		}
		if err = s.erasureValidateRestoredJournal(work, journal, result); err != nil {
			return nil, err
		}
		if err = current(); err != nil {
			return nil, err
		}
		if err = g.commit(); err != nil {
			return nil, err
		}
		if err = g.close(); err != nil {
			return nil, err
		}
		if err = currentOwner(g.parent); err != nil {
			return nil, err
		}
		if err = p.access.current(g.parent, s.db, g); err != nil {
			return nil, err
		}
		return result, nil
	}()
	if err != nil {
		return "", err
	}
	if mapped != nil {
		return mapped.receipt.CommandID, nil
	}
	if _, err = s.retainErasure(ctx, principal, selector, commandID, journal, owner, admit); err != nil {
		return "", err
	}
	return commandID, nil
}

func (s *Store) erasureValidateRestoredJournal(ctx context.Context, journal string, mapped *erasureRestoredRetention) (retErr error) {
	path, err := erasureRestorePath(journal, true)
	if err != nil {
		return erasureJournalUnavailable()
	}
	info, err := os.Stat(path)
	mainInfo, mainErr := os.Stat(s.path)
	if err != nil || mainErr != nil || os.SameFile(info, mainInfo) {
		return erasureJournalUnavailable()
	}
	db, err := sql.Open("sqlite3", sqliteFileURI(path, url.Values{"mode": {"ro"}, "_busy_timeout": {"50"}}))
	if err != nil {
		return erasureJournalUnavailable()
	}
	defer func() { retErr = errors.Join(retErr, db.Close()) }()
	db.SetMaxOpenConns(1)
	tx, err := db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return erasureJournalUnavailable()
	}
	defer tx.Rollback()
	var count int64
	if err = tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM erasure_journal_receipts`).Scan(&count); err != nil || count > erasureRestoreMaxReceipts {
		return erasureJournalUnavailable()
	}
	head, err := erasureJournalReadRecoveryHead(ctx, tx, mapped.head.CoreID)
	if err != nil || head.Sequence < mapped.head.Sequence {
		return erasureJournalUnavailable()
	}
	entries, err := erasureRestoreReadEntries(ctx, tx, "erasure_journal_receipts", mapped.head.CoreID)
	if err != nil || len(entries) < len(mapped.entries) {
		return erasureJournalUnavailable()
	}
	for i, entry := range mapped.entries {
		if entry.Raw != entries[i].Raw || entry.Previous != entries[i].Previous || entry.Hash != entries[i].Hash {
			return erasureJournalUnavailable()
		}
	}
	if entries[mapped.head.Sequence-1].Hash != mapped.head.Hash {
		return erasureJournalUnavailable()
	}
	currentInfo, err := os.Stat(path)
	if err != nil || !os.SameFile(info, currentInfo) {
		return erasureJournalUnavailable()
	}
	return authorizationContextError(ctx)
}
