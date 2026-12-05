package store

import (
	"context"
	"encoding/json"
	"time"

	"github.com/ajadi/quipu3/internal/domain"
	"github.com/ajadi/quipu3/internal/scopepolicy"
	vec "github.com/asg017/sqlite-vec-go-bindings/cgo"
)

// Protected vectors use canonical exact retrieval. They never enter the legacy
// nearest-neighbor index or its reindex work queue.
func (a *authorizedAccess) PutEmbedding(ctx context.Context, e scopepolicy.Embedding, admission scopepolicy.Admission) (retErr error) {
	defer func() { a.store.recordAuthorizationDenial(retErr) }()
	quiet := scopepolicy.QuietMaintenance(ctx)
	claim := &erasureBasisDriverClaim{maxRows: 65536, maxKeyBytes: 64 << 20}
	ctx = context.WithValue(ctx, erasureBasisDriverClaimKey{}, claim)
	a.store.authority.Lock()
	defer a.store.authority.Unlock()
	if err := a.current(ctx); err != nil {
		return err
	}
	if a.decision.Operation != "write" {
		return domain.Fail("policy_rejected", "vector persistence requires write authority")
	}
	if _, ok := a.decision.Permissions[e.ObjectID]; !ok {
		return domain.Fail("not_found", "object not found")
	}
	if e.SourceRevision != a.snapshot.Objects[e.ObjectID].Revision {
		return domain.Fail("conflict", "embedding source version changed")
	}
	lease, err := a.store.beginLeaseTransaction(ctx)
	if err != nil {
		return err
	}
	defer func() { retErr = leaseCleanupError(retErr, lease.close()) }()
	ctx, err = lease.arm(a.decision.ExpiresAt)
	if err != nil {
		return err
	}
	tx := lease.tx
	// Background maintenance repeats its quiet-store conditions here, under
	// the authority write fence and in the writing transaction, so it never
	// lands inside an integrity job, an open preview or a pending restore.
	if quiet {
		if err = soloMaintenanceQuietUsing(ctx, tx); err != nil {
			return err
		}
	}
	g, err := activeGenerationForClaim(ctx, tx, e.Generation)
	if err != nil {
		return err
	}
	if err = domain.ValidateVector(e.Vector, g); err != nil {
		return err
	}
	blob, err := vec.SerializeFloat32(e.Vector)
	if err != nil {
		return domain.Invalid("vector cannot be serialized")
	}
	e.Generation = g
	now := time.Now().UTC().UnixMicro()
	candidate := struct {
		Embedding scopepolicy.Embedding `json:"embedding"`
		CreatedAt int64                 `json:"created_at"`
	}{e, now}
	if err = admitAuthorization(ctx, admission, candidate); err != nil {
		return err
	}
	if err = a.currentUsing(ctx, tx); err != nil {
		return err
	}
	original, err := json.Marshal(candidate)
	if err != nil {
		return err
	}
	if err = lease.conn.Raw(func(raw any) error {
		adapter, ok := raw.(*leaseSQLiteConn)
		if !ok {
			return errErasureBasisDriverEnrollment
		}
		if adapter.basisOwner == nil {
			return nil // Inactive storage acquires no enrollment.
		}
		if adapter.basisOwner.claim != claim {
			return errErasureBasisDriverEnrollment
		}
		return adapter.bindOriginalBasisAdmission(erasureBasisDriverAdmission{
			admitCatalog: func(ctx context.Context, _ erasureBasisExecutor, cost erasureBasisPublicationCost) error {
				// Physical Commit owns the connection; this callback is SQL-free.
				if err := lease.check(); err != nil {
					return err
				}
				if err := authorizationContextError(ctx); err != nil {
					return err
				}
				if err := admitAuthorization(ctx, admission, struct {
					Original json.RawMessage             `json:"embedding_original_candidate"`
					Cost     erasureBasisPublicationCost `json:"erasure_basis_publication_cost"`
				}{original, cost}); err != nil {
					return err
				}
				return lease.check()
			},
			policyAdmission: admission, maxProjectionRows: 65536, maxProjectionBytes: 64 << 20,
		})
	}); err != nil {
		return err
	}
	_, err = tx.ExecContext(ctx, "INSERT INTO atom_embeddings(atom_id,generation_id,vector,created_at) VALUES(?,?,?,?) ON CONFLICT(atom_id,generation_id) DO UPDATE SET vector=excluded.vector,created_at=excluded.created_at", e.ObjectID, g.ID, blob, now)
	if err != nil {
		return err
	}
	return lease.commit()
}
