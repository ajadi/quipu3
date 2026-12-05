package store

import (
	"context"
	"slices"

	"github.com/ajadi/quipu3/internal/scopepolicy"
)

// A real producer of independently retained PREPARATION, not an enrollment
// certificate. Only this constructor derives the binding from owned native SQL.
// No source header is inserted and no observer/lease enforcement is disabled.
type erasureBasisBootstrapPreparation struct {
	owner   *erasureBasisPublication
	cut     *erasureBasisRetainedBootstrapCut
	chain   *erasureBasisChainStore
	binding erasureBasisBootstrapSummary
	failed  error
}

// Caller serializes its existing owned TX. Trusted configuration owns the two
// separate retained stores and their lifetime; chainPath is never receipt input.
// The supplied admission is the original owner's WritePolicy admission, not a
// replacement authority callback. Its mutations are detected before returning.
func prepareErasureBasisBootstrap(ctx context.Context, p *erasureBasisPublication, store *erasureBasisBootstrapStore, chainPath string, maxBytes, maxRelations int64, admit scopepolicy.Admission) (out *erasureBasisBootstrapPreparation, err error) {
	defer func() {
		if err != nil && p != nil && p.failure == nil {
			p.failure = err
		}
	}()
	if err = bootstrapPreparationOwner(ctx, p); err != nil {
		return nil, err
	}
	if store == nil || admit == nil || maxBytes < 1 || maxRelations < 0 {
		return nil, errErasureBasisBootstrap
	}
	cut, err := store.retainPinned(ctx, p.tx, admit)
	if err != nil {
		return nil, err
	}
	chain, err := openErasureBasisChainStore(ctx, chainPath, true, cut, maxBytes, maxRelations, admit)
	if err != nil {
		return nil, err
	}
	out = &erasureBasisBootstrapPreparation{owner: p, cut: cut, chain: chain, binding: cut.summary}
	if err = out.verify(ctx); err != nil {
		chain.db.Close()
		return nil, err
	}
	return out, nil
}

func bootstrapPreparationOwner(ctx context.Context, p *erasureBasisPublication) error {
	if ctx == nil || p == nil || p.ctx == nil || p.tx == nil || p.exec == nil || p.observer == nil || p.failure != nil || p.detached || p.sealed {
		return errErasureBasisBootstrap
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := p.ctx.Err(); err != nil {
		return err
	}
	if err := p.observer.Err(); err != nil {
		return err
	}
	// Attachment precedes any source mutation in this preparation transaction.
	if len(p.observer.rows) != 0 {
		return errErasureBasisBootstrap
	}
	return nil
}

// Reopens the independently sealed seed/chain, checks all identity fields, then
// compares its complete native inventory to the SAME owned source TX. A digest
// supplied by a caller or a source seq1 row cannot create this object.
func (b *erasureBasisBootstrapPreparation) verify(ctx context.Context) (err error) {
	if b == nil {
		return errErasureBasisBootstrap
	}
	defer func() {
		if err != nil {
			b.failed = err
			if b.owner != nil && b.owner.failure == nil {
				b.owner.failure = err
			}
		}
	}()
	if b.failed != nil {
		return b.failed
	}
	if err = bootstrapPreparationOwner(ctx, b.owner); err != nil {
		return err
	}
	if b.cut == nil || b.chain == nil || b.chain.seed != b.cut || b.cut.summary != b.binding {
		return errErasureBasisBootstrap
	}
	families, err := erasureBasisNativeFamilies(ctx)
	if err != nil {
		return err
	}
	if !slices.Equal(families, erasureBasisCaptureFamilies()) || b.binding.Families != len(families) {
		return errErasureBasisBootstrap
	}
	r, err := b.chain.openReader(ctx, 1)
	if err != nil {
		return err
	}
	want := erasureBasisChainCommit{b.binding.Header, b.binding.Digest, b.binding.Cost.Facts, b.binding.Cost.Relations}
	equal := r.cut == want
	// The retained seed has one connection: close before comparePinned opens it.
	if err = r.Close(); err != nil {
		return err
	}
	if !equal {
		return errErasureBasisBootstrap
	}
	if err = b.cut.comparePinned(ctx, b.owner.tx); err != nil {
		return err
	}
	return bootstrapPreparationOwner(ctx, b.owner)
}

type erasureBasisBootstrapCoverageError struct{ Missing []string }

func (e *erasureBasisBootstrapCoverageError) Error() string {
	return "bootstrap dependency registry incomplete"
}
func (e *erasureBasisBootstrapCoverageError) Unwrap() error {
	return errErasureBasisDependencyUncovered
}

// Compile-time composition, never a caller-provided map or covered boolean.
// Head's reviewed rules are currently the only complete registry entries.
// Grant/Solo graphs and conditional tag/guard subsets cannot mark pending native
// read edges complete. Future composition must replace this function with the
// reviewed complete implementations, not toggle a constructor input.
func bootstrapImplementedDependencies() erasureBasisDependencyRegistry {
	return erasureBasisHeadDependencyRegistry()
}

func completeBootstrapDependencies(ctx context.Context) (erasureBasisDependencyRegistry, error) {
	if ctx == nil {
		return nil, errErasureBasisBootstrap
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	native, err := erasureBasisNativeFamilies(ctx)
	if err != nil {
		return nil, err
	}
	registry := bootstrapImplementedDependencies()
	missing := make([]string, 0)
	for _, family := range native {
		rule, ok := registry[family]
		if !ok || !rule.complete {
			missing = append(missing, family)
			continue
		}
		for _, selector := range rule.selectors {
			if selector == nil {
				missing = append(missing, family)
				break
			}
		}
	}
	if len(missing) != 0 {
		return nil, &erasureBasisBootstrapCoverageError{Missing: missing}
	}
	if len(registry) != len(native) || !slices.Equal(native, erasureBasisCaptureFamilies()) {
		return nil, errErasureBasisDependencyUncovered
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return registry, nil
}

// This reaches the existing actual children writer only after compiled registry
// completeness. It intentionally returns the existing STAGED type. Committing
// seq1 or constructing guardDependencies.covered here would falsely substitute
// dependency coverage for the still absent all-writer/replay/journal authority.
func (b *erasureBasisBootstrapPreparation) stageCompleteCatalog(ctx context.Context, admit scopepolicy.Admission) (staged *erasureBasisStagedBootstrap, err error) {
	if b == nil {
		return nil, errErasureBasisBootstrap
	}
	defer func() {
		if err != nil {
			b.failed = err
			if b.owner != nil && b.owner.failure == nil {
				b.owner.failure = err
			}
		}
	}()
	if b.failed != nil {
		return nil, b.failed
	}
	if _, err = completeBootstrapDependencies(ctx); err != nil {
		return nil, err
	}
	if err = b.verify(ctx); err != nil {
		return nil, err
	}
	if admit == nil {
		return nil, errErasureBasisBootstrap
	}
	return b.cut.stageCatalog(ctx, b.owner, b.chain.maxBytes, b.chain.maxRelations, admit)
}
