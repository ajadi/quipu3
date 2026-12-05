package store

import (
	"context"
	"database/sql"
	"errors"

	"github.com/ajadi/quipu3/internal/scopepolicy"
)

// A committed receipt proves storage completion and independent seed binding.
// It is deliberately NOT driver enrollment or full-writer coverage authority.
type erasureBasisBootstrapCommitted struct {
	chain *erasureBasisChainStore
	cut   erasureBasisChainCommit
}

// finishBootstrapStorage is the actual owned-TX completion primitive. Production
// activation must establish complete dependencies AND all-writer/replay/journal
// coverage before calling it; the focused storage fixture is not activation.
// Preparation and staging admissions are the original authorized owner's policy.
func (b *erasureBasisBootstrapPreparation) finishBootstrapStorage(ctx context.Context, staged *erasureBasisStagedBootstrap, conn *sql.Conn) (out *erasureBasisBootstrapCommitted, err error) {
	if b == nil || b.owner == nil {
		return nil, errErasureBasisBootstrap
	}
	p := b.owner
	committed := false
	defer func() {
		if err != nil {
			p.failure = errors.Join(p.failure, err)
			if !committed {
				p.rollback()
			}
		}
	}()
	if conn == nil || staged == nil || staged.publication != p || staged.summary != b.binding {
		return nil, errErasureBasisBootstrap
	}
	// Native equality is checked again AFTER admission and child staging, before
	// the header exists. comparePinned refuses a previously sealed source.
	if err = b.verify(ctx); err != nil {
		return nil, err
	}
	want := erasureBasisChainCommit{b.binding.Header, b.binding.Digest, b.binding.Cost.Facts, b.binding.Cost.Relations}
	if want.Header.Sequence != 1 || want.Header.Mode != "bootstrap" {
		return nil, errErasureBasisBootstrap
	}
	// Rehydrate the actual catalog bytes; never trust the staged pointer/counts.
	if err = walkErasureBasisChainCommit(ctx, p.tx, want, b.chain.maxBytes, b.chain.maxRelations, nil); err != nil {
		return nil, err
	}
	var commits, foreignFacts, foreignRelations, foreignChunks int64
	if err = p.tx.QueryRowContext(ctx, `SELECT (SELECT count(*) FROM erasure_basis_commits),(SELECT count(*) FROM erasure_basis_facts WHERE sequence<>1),(SELECT count(*) FROM erasure_basis_relations WHERE sequence<>1),(SELECT count(*) FROM erasure_basis_chunks WHERE sequence<>1)`).Scan(&commits, &foreignFacts, &foreignRelations, &foreignChunks); err != nil {
		return nil, err
	}
	if commits != 0 || foreignFacts != 0 || foreignRelations != 0 || foreignChunks != 0 {
		return nil, errErasureBasisBootstrap
	}
	h := want.Header
	if _, err = p.insertCatalog("erasure_basis_commits", `INSERT INTO erasure_basis_commits(sequence,core_id,schema_version,rule_version,source_epoch,mode,previous_hash,fact_count,relation_count,commit_hash) VALUES(?,?,?,?,?,?,?,?,?,?)`, h.Sequence, h.CoreID, h.SchemaVersion, h.RuleVersion, h.SourceEpoch, h.Mode, h.PreviousHash, want.Facts, want.Relations, want.Digest); err != nil {
		return nil, err
	}
	if err = ctx.Err(); err != nil {
		return nil, err
	}
	if err = p.observer.Err(); err != nil || len(p.observer.rows) != 0 {
		return nil, errors.Join(err, errErasureBasisBootstrap)
	}
	p.sequence, p.hash, p.sealed, p.mutationCount = 1, want.Digest, true, 0
	if err = p.commit(); err != nil {
		return nil, err
	}
	committed = true
	// A source commit cannot be undone when this read fails. Return no receipt;
	// recovery reopens configured stores and verifies exact binding before use.
	read, err := conn.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return nil, err
	}
	defer read.Rollback()
	result := &erasureBasisBootstrapCommitted{chain: b.chain, cut: want}
	reader, err := wrapErasureBasisSQLTx(read)
	if err != nil {
		return nil, err
	}
	if err = result.verifyPinned(ctx, reader); err != nil {
		return nil, err
	}
	return result, nil
}

// Called on an independently begun source read/driver-owner transaction. The
// configured retained store, not a source bootstrap row alone, anchors identity.
func (c *erasureBasisBootstrapCommitted) verifyPinned(ctx context.Context, source erasureBasisReader) error {
	if ctx == nil || source == nil || c == nil || c.chain == nil || c.cut.Header.Sequence != 1 {
		return errErasureBasisBootstrap
	}
	h := c.cut.Header
	var exact int64
	err := source.QueryRowContext(ctx, `SELECT count(*) FROM erasure_basis_commits WHERE sequence=1 AND core_id=? AND schema_version=? AND rule_version=? AND source_epoch=? AND mode=? AND previous_hash=? AND fact_count=? AND relation_count=? AND commit_hash=? AND typeof(sequence)='integer' AND typeof(core_id)='text' AND typeof(schema_version)='integer' AND typeof(rule_version)='integer' AND typeof(source_epoch)='integer' AND typeof(mode)='text' AND typeof(previous_hash)='text' AND typeof(fact_count)='integer' AND typeof(relation_count)='integer' AND typeof(commit_hash)='text'`, h.CoreID, h.SchemaVersion, h.RuleVersion, h.SourceEpoch, h.Mode, h.PreviousHash, c.cut.Facts, c.cut.Relations, c.cut.Digest).Scan(&exact)
	if err != nil || exact != 1 {
		return errors.Join(err, errErasureBasisBootstrap)
	}
	r, err := c.chain.openReader(ctx, 1)
	if err != nil {
		return err
	}
	equal := r.cut == c.cut
	if err = r.Close(); err != nil {
		return err
	}
	if !equal {
		return errErasureBasisBootstrap
	}
	return ctx.Err()
}

// The only production-directed entrypoint in this prototype. No registry
// argument, caller boolean or successful storage receipt can replace the missing
// compiled full-writer, replay and independent-journal proof producer.
func activateErasureBasisBootstrap(ctx context.Context, b *erasureBasisBootstrapPreparation, conn *sql.Conn, admit scopepolicy.Admission) (*erasureBasisBootstrapCommitted, error) {
	if b == nil || b.owner == nil || conn == nil || admit == nil {
		return nil, errErasureBasisBootstrap
	}
	if _, err := completeBootstrapDependencies(ctx); err != nil {
		b.owner.failure = err
		return nil, err
	}
	// There is no truthful full-writer/replay/journal producer in current source.
	// Do not stage seq1 merely because future registry entries become complete.
	err := errors.New("bootstrap activation requires compiled all-writer, replay and independent-journal coverage producer")
	b.owner.failure = err
	return nil, err
}
