package store

import (
	"context"
	"errors"
	"os"
	"strings"
	"time"

	"github.com/ajadi/quipu3/internal/domain"
	"github.com/ajadi/quipu3/internal/scopepolicy"
)

// Authority acquisition is part of the caller's maintenance budget. The gate
// wait is cancellable and leaves no goroutine behind.
func (s *Store) erasureLock(ctx context.Context) error {
	if err := authorizationContextError(ctx); err != nil {
		return err
	}
	if err := s.authority.LockContext(ctx); err != nil {
		return err
	}
	if err := authorizationContextError(ctx); err != nil {
		s.authority.Unlock()
		return err
	}
	return nil
}

// Erase is a trusted composition boundary. Its owner callback must recheck the
// authenticated identity without reentering this Store. The journal is trusted
// configuration, never a request field. A semantic barrier may have committed
// when retention fails; an exact retry safely resumes without acknowledging it.
func (s *Store) Erase(ctx context.Context, principal string, selector *scopepolicy.Selector, request domain.ErasureRequest,
	journal string, owner func(context.Context, string) error, admit scopepolicy.Admission) (result domain.ErasureAcknowledgement, retErr error) {
	defer func() {
		if err := authorizationContextError(ctx); err != nil {
			retErr = err
		}
		if retErr != nil {
			result = domain.ErasureAcknowledgement{}
		}
	}()
	if owner == nil || admit == nil {
		return result, domain.Fail("policy_rejected", "erasure requires trusted owner and admission")
	}
	receipt, err := s.recordErasure(ctx, principal, selector, request, erasureOwner(owner), admit)
	if err != nil {
		return result, err
	}
	retained, err := s.retainErasure(ctx, principal, selector, receipt.CommandID, journal, erasureOwner(owner), admit)
	if err != nil {
		return result, err
	}
	if err = owner(ctx, principal); err != nil {
		return result, err
	}
	return domain.ErasureAcknowledgement{Receipt: receipt, Retention: retained}, nil
}

// Order original payloads before vector/FTS reclamation, whose markers depend
// on those redactions. Each pending query reads metadata only.
func erasurePublicPending() []string {
	return []string{erasureSourceGCPending, erasureAtomGCPending, erasureStructuredGCPending,
		erasureOperationalGCPending, erasureHistoryGCPending, erasureRetainedGCPending,
		erasureWorkingContextPending, erasureProcedurePending, erasureUsageOutcomePending, erasureSoloGCPending,
		erasureVectorGCPending, erasureFTSGCPending}
}

// ErasureProgress reports the authenticated receipt's semantic and local cleanup
// state. It is not an acknowledgement of independent retention or backup expiry.
func (s *Store) ErasureProgress(parent context.Context, principal string, selector *scopepolicy.Selector, commandID string,
	owner func(context.Context, string) error) (domain.ErasureProgress, error) {
	result, _, err := s.erasurePublicProgress(parent, principal, selector, commandID, erasureOwner(owner))
	return result, err
}

func (s *Store) erasurePublicProgress(parent context.Context, principal string, selector *scopepolicy.Selector, commandID string,
	owner erasureOwner) (result domain.ErasureProgress, pending []int64, retErr error) {
	if owner == nil {
		return result, nil, domain.Fail("policy_rejected", "erasure progress requires trusted owner")
	}
	commandID = strings.ToLower(commandID)
	if domain.ValidateID(commandID) != nil {
		return result, nil, domain.Invalid("erasure progress requires a command identity")
	}
	if _, _, err := knowledgeRequest(principal, selector, "erasure_progress", struct {
		CommandID string `json:"command_id"`
	}{commandID}); err != nil {
		return result, nil, err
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
			result, pending = domain.ErasureProgress{}, nil
		}
	}()
	if err := s.erasureLock(ctx); err != nil {
		return result, nil, err
	}
	defer s.authority.Unlock()
	if err := owner(ctx, principal); err != nil {
		return result, nil, err
	}
	g, err := s.beginLeaseTransaction(ctx)
	if err != nil {
		return result, nil, err
	}
	defer func() { retErr = errors.Join(retErr, g.close()) }()
	if err = erasureRestoreAvailable(ctx, g.tx); err != nil {
		return result, nil, err
	}
	commandID, err = erasurePublicCommand(ctx, g.tx, principal, commandID)
	if err != nil {
		return result, nil, err
	}
	r, _, err := erasureReceiptRead(ctx, g.tx, principal, commandID)
	if err != nil {
		return result, nil, err
	}
	if r == nil {
		return result, nil, erasureNotFound()
	}
	p, _, err := s.erasureRetrySeeds(ctx, g.tx, principal, selector, *r)
	if err != nil {
		return result, nil, err
	}
	for _, access := range p.access.decisions {
		access.store = s
	}
	expiry = p.access.expires
	work, err := g.arm(expiry)
	if err != nil {
		return result, nil, err
	}
	current := func() error {
		if err := owner(work, principal); err != nil {
			return err
		}
		return p.access.current(work, g.tx, g)
	}
	if err = current(); err != nil {
		return result, nil, err
	}
	result.ReceiptID, result.SemanticDeleted = r.ReceiptID, true
	result.OldestTombstone, result.GCBacklog = r.RecordedAt, 1
	result.BackupHorizon = "unknown"
	if err = g.tx.QueryRowContext(work, `SELECT revision,phase,pending_reason,payload_rows_done,payload_bytes_removed
		FROM erasure_gc WHERE receipt_id=?`, r.ReceiptID).Scan(&result.Revision, &result.Phase, &result.PendingReason,
		&result.PayloadRowsDone, &result.PayloadBytesRemoved); err != nil {
		return result, nil, err
	}
	for _, query := range erasurePublicPending() {
		var count int64
		if err = g.tx.QueryRowContext(work, `SELECT COUNT(*) `+query, r.ReceiptID).Scan(&count); err != nil {
			return result, nil, g.contextError(err)
		}
		pending = append(pending, count)
		result.PendingWork += count
	}
	var free, wal int64
	if err = g.tx.QueryRowContext(work, `PRAGMA freelist_count`).Scan(&free); err != nil {
		return result, nil, err
	}
	stat, err := os.Stat(s.path + "-wal")
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return result, nil, err
	}
	if err == nil {
		wal = stat.Size()
	}
	result.FreePages, result.WALBytes = &free, &wal
	result.ObservedAt = knowledgeNow()
	if result.PendingWork == 0 && result.Phase == "payloads" {
		result.PendingReason = "physical_cleanup_pending"
	}
	if err = current(); err != nil {
		return result, nil, err
	}
	if err = g.commit(); err != nil {
		return result, nil, err
	}
	if err = g.close(); err != nil {
		return result, nil, err
	}
	if err = owner(g.parent, principal); err != nil {
		return result, nil, err
	}
	if err = p.access.current(g.parent, s.db, g); err != nil {
		return result, nil, err
	}
	return result, pending, nil
}

// AdvanceErasure spends at most one overall second on retention and one bounded
// cleanup step. Before the physical step a separately bounded integrity artifact
// sweep runs; the physical step then gets its own fresh second. A deadline after
// commit returns no success; the next call resumes.
func (s *Store) AdvanceErasure(parent context.Context, principal string, selector *scopepolicy.Selector, commandID, journal string,
	owner func(context.Context, string) error, admit scopepolicy.Admission) (result domain.ErasureProgress, retErr error) {
	ctx, cancel := context.WithTimeout(parent, erasureGCTime)
	defer cancel()
	// The physical step after a sweep checks its own budget and resets this.
	budget := ctx
	defer func() {
		if err := authorizationContextError(budget); err != nil {
			retErr = err
		}
		if retErr != nil {
			result = domain.ErasureProgress{}
		}
	}()
	if owner == nil || admit == nil {
		return result, domain.Fail("policy_rejected", "erasure cleanup requires trusted owner and admission")
	}
	commandID = strings.ToLower(commandID)
	// Revalidate the independent chain before any public destructive maintenance.
	var err error
	commandID, err = s.erasureRetainedForAdvance(ctx, principal, selector, commandID, journal, erasureOwner(owner), admit)
	if err != nil {
		return result, err
	}
	progress, pending, err := s.erasurePublicProgress(ctx, principal, selector, commandID, erasureOwner(owner))
	if err != nil {
		return result, err
	}
	workers := erasurePhysicalWorkers()
	for i, count := range pending {
		if count == 0 {
			continue
		}
		switch {
		case i < len(workers):
			_, err = s.erasurePayloadGC(ctx, principal, selector, commandID, erasureOwner(owner), admit, workers[i])
		case i == len(workers):
			_, err = s.erasureVectorGC(ctx, principal, selector, commandID, erasureOwner(owner), admit)
		default:
			_, err = s.erasureFTSGC(ctx, principal, selector, commandID, erasureOwner(owner), admit)
		}
		if err != nil {
			return result, err
		}
		return s.ErasureProgress(ctx, principal, selector, commandID, owner)
	}
	if progress.Phase != "backups" {
		step := func(c context.Context) (domain.ErasureProgress, error) {
			if _, err := s.erasurePhysicalGC(c, principal, selector, commandID, erasureOwner(owner), admit); err != nil {
				return domain.ErasureProgress{}, err
			}
			return s.ErasureProgress(c, principal, selector, commandID, owner)
		}
		if progress.Phase != "payloads" && progress.Phase != "compact" {
			return step(ctx)
		}
		// The artifact sweep has its own budget and must release the authority
		// lock before the bounded physical step takes it.
		if err = authorizationContextError(ctx); err != nil {
			return result, err
		}
		// From here the sweep and the physical step own their budgets; the 1s
		// ctx deadline must not mask a sweep conflict or error.
		budget = parent
		if err = s.soloIntegrityArtifactRetireReceipt(parent, progress.ReceiptID); err != nil {
			return result, err
		}
		// A successful slow sweep must not consume the physical step's budget.
		physical, stop := context.WithTimeout(parent, erasureGCTime)
		result, err = step(physical)
		if e := authorizationContextError(physical); e != nil {
			err = e
		}
		stop()
		return result, err
	}
	return progress, nil
}

// ErasureJournalHead is independently trusted recovery evidence.
type ErasureJournalHead = erasureJournalHead
type ErasureRestoreRequest = erasureRestoreRequest
type ErasureRestoreResult = erasureRestoreResult

// RestoreErasure reconciles a detached snapshot before serving it. Head must be
// independently pinned by the owner; inferring it from the snapshot or supplied
// journal cannot establish completeness. Unknown explicitly publishes quarantine.
func RestoreErasure(ctx context.Context, principal string, request ErasureRestoreRequest,
	owner func(context.Context, string) error, admit scopepolicy.Admission) (ErasureRestoreResult, error) {
	return restoreErasure(ctx, principal, request, erasureOwner(owner), admit, "")
}
