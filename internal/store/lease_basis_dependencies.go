package store

import (
	"context"
	"database/sql"
)

// publishBasisDependencies extends the same lease owner's WritePolicy admission
// over the complete affected catalog candidate. Registry ownership stays with
// the enrolled writer; missing coverage cannot fall back to direct dirty keys.
func (g *leaseTransaction) publishBasisDependencies(admit func(context.Context, *sql.Tx, erasureBasisPublicationCost) error, registry erasureBasisDependencyRegistry) error {
	if g == nil {
		return errErasureBasisPublication
	}
	if g.basisFailure != nil {
		return g.basisFailure
	}
	if g.basis == nil {
		g.basisFailure = errErasureBasisPublication
		return g.basisFailure
	}
	if admit == nil || registry == nil {
		g.basisFailure = errErasureBasisPublication
		return g.basisFailure
	}
	if err := g.check(); err != nil {
		g.basisFailure = err
		return err
	}
	g.basis.ctx = g.ctx
	err := g.basis.publishDependencyUsing(func(ctx context.Context, _ erasureBasisExecutor, cost erasureBasisPublicationCost) error {
		if err := g.check(); err != nil {
			return err
		}
		return admit(ctx, g.tx, cost)
	}, registry)
	if err != nil {
		g.basisFailure = err
	}
	return err
}
