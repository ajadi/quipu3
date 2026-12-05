package store

import (
	"context"
	"time"

	"github.com/ajadi/quipu3/internal/domain"
)

// The publication sink returned success. The lock is still held; the original
// read transaction is closed. Reauthorize the separate acknowledgement write.
// A process or connection failure can leave a reserved receipt unconfirmed;
// it cannot erase a returned ID or establish that a client read or used it.
func (s *Store) confirmKnowledgeAuditPublication(ctx context.Context, call knowledgeAuditCall, actor knowledgeAuditActor, d domain.KnowledgeAuditDelivery) error {
	tx, err := s.beginLeaseTransaction(ctx)
	if err != nil {
		return err
	}
	defer tx.close()
	current, access, err := s.knowledgeAuditAuthority(ctx, tx.tx, actor.owner, call)
	if err != nil {
		return err
	}
	if current.owner != actor.owner || current.actor != actor.actor || current.grantID != actor.grantID {
		return domain.Fail("policy_rejected", "Knowledge audit identity changed")
	}
	work, err := tx.arm(access.expires)
	if err != nil {
		return err
	}
	at := time.Now().UTC().Truncate(time.Microsecond)
	if at.Before(d.OfferedAt) {
		return domain.NotAvailable("Knowledge audit clock")
	}
	d.PublishedAt = &at
	if err := auditAdmit(work, call.admit, "knowledge_audit.publication", call.request.Project, actor, d); err != nil {
		return err
	}
	if err := access.current(work, tx.tx, tx); err != nil {
		return err
	}
	res, err := tx.tx.ExecContext(work, `UPDATE knowledge_audit_deliveries SET published_at=? WHERE delivery_id=? AND published_at IS NULL`, at.UnixMicro(), d.DeliveryID)
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n != 1 {
		return domain.NotAvailable("Knowledge audit publication confirmation")
	}
	return tx.commit()
}
