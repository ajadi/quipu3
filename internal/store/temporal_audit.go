package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"time"

	"github.com/ajadi/quipu3/internal/domain"
	"github.com/ajadi/quipu3/internal/scopepolicy"
)

func (s *Store) DeliverTemporalStats(ctx context.Context, principal string, selector *scopepolicy.Selector, sink func([]byte) error) error {
	return s.deliverTemporalStats(ctx, principal, selector, sink, scopepolicy.MaxLease/2, 10000)
}

func (s *Store) deliverTemporalStats(ctx context.Context, principal string, selector *scopepolicy.Selector, sink func([]byte) error, budget time.Duration, limit int) (retErr error) {
	if sink == nil || selector == nil || budget <= 0 || budget >= scopepolicy.MaxLease || limit < 1 || limit > 10000 {
		return domain.Invalid("invalid temporal statistics budget")
	}
	scanCtx, cancel := context.WithTimeout(ctx, budget)
	defer cancel()
	defer func() {
		if retErr != nil && auditBudgetExpired(ctx, scanCtx) {
			retErr = domain.Fail("not_available", "temporal statistics budget reached")
		}
	}()
	s.authority.RLock()
	defer s.authority.RUnlock()
	tx, err := s.db.BeginTx(scanCtx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	snapshot, err := s.provenanceBaseSnapshot(scanCtx, tx)
	if err != nil {
		return err
	}
	asOf := time.Now().UTC()
	decision, err := snapshot.Resolve(principal, selector, "stats", asOf)
	if err != nil {
		return err
	}
	if len(decision.Grants) == 0 {
		return domain.Fail("policy_rejected", "temporal statistics require a current grant")
	}
	rows, err := tx.QueryContext(scanCtx, "SELECT timeline_id,root_evidence_id,current_revision FROM temporal_assertions ORDER BY timeline_id LIMIT ?", limit+1)
	if err != nil {
		return err
	}
	type head struct {
		id, root string
		revision int
	}
	heads := []head{}
	for rows.Next() {
		var item head
		if err = rows.Scan(&item.id, &item.root, &item.revision); err != nil {
			rows.Close()
			return err
		}
		heads = append(heads, item)
	}
	err = rows.Err()
	rows.Close()
	if err != nil {
		return err
	}
	if len(heads) > limit {
		return domain.Fail("not_available", "temporal statistics scan bound reached")
	}
	var stats domain.TemporalStats
	mergeLease := func(other scopepolicy.Decision) {
		if other.ExpiresAt.Before(decision.ExpiresAt) {
			decision.ExpiresAt = other.ExpiresAt
		}
	}
	for _, item := range heads {
		if err = scanCtx.Err(); err != nil {
			return err
		}
		segments, err := temporalSegments(scanCtx, tx, item.id, item.revision)
		if err != nil {
			return err
		}
		permission, infos, _, err := s.temporalAuthority(scanCtx, tx, principal, selector, item.id, item.root, segments, "stats")
		if err != nil {
			var public *domain.Error
			if errors.As(err, &public) && public.Code == "not_found" {
				continue
			}
			return err
		}
		mergeLease(permission)
		stats.Timelines++
		stats.Segments += len(segments)
		for i, segment := range segments {
			stale := infos[i].Current != segment.Source.Version
			if segment.ReviewDue != nil {
				if !asOf.Before(*segment.ReviewDue) {
					stats.Overdue++
					stale = true
				}
				var job sql.NullString
				if err = tx.QueryRowContext(scanCtx, "SELECT job_id FROM temporal_reviews WHERE timeline_id=? AND revision=? AND segment_id=?", item.id, item.revision, segment.ID).Scan(&job); err != nil {
					return err
				}
				if !job.Valid {
					stats.PendingReviews++
					if age := (asOf.UnixMicro() - segment.ReviewDue.UnixMicro()) / 1000000; age > stats.OldestPendingSeconds {
						stats.OldestPendingSeconds = age
					}
				} else {
					j, err := scanMaintenance(tx.QueryRowContext(scanCtx, "SELECT "+maintenanceColumns+" FROM maintenance_jobs WHERE job_id=? AND principal=? AND state IN ('pending','running')", job.String, principal))
					if errors.Is(err, sql.ErrNoRows) {
						if stale {
							stats.Stale++
						}
						continue
					}
					if err != nil {
						return err
					}
					r, err := j.request()
					if err != nil {
						return err
					}
					r.Selector = selector
					jobPermission, err := s.maintenanceAuthority(scanCtx, tx, principal, r, "stats", "stats", asOf)
					if err != nil {
						if maintenanceStaleAuthority(err) {
							if stale {
								stats.Stale++
							}
							continue
						}
						return err
					}
					mergeLease(jobPermission)
					stats.ActiveReviewJobs++
					if age := (asOf.UnixMicro() - j.Eligible) / 1000000; age > stats.OldestQueueSeconds {
						stats.OldestQueueSeconds = age
					}
				}
			}
			if stale {
				stats.Stale++
			}
		}
	}
	payload, err := json.Marshal(stats)
	if err != nil {
		return err
	}
	if err = tx.Commit(); err != nil {
		return err
	}
	if err = scanCtx.Err(); err != nil {
		return err
	}
	if err = (&authorizedAccess{store: s, decision: decision}).current(scanCtx); err != nil {
		return err
	}
	return sink(payload)
}
