package store

import (
	"context"
	"database/sql"
	"errors"
	"math"
	"slices"
	"strings"
)

var errErasureBasisBootstrap = errors.New("erasure basis bootstrap unavailable")

// This is an in-memory, transaction-bound candidate traversal, NOT an admitted
// activation capability or a serialized resume cursor. It does no durable writes.
// The existing typed capture API materializes one native fact's relations; a step
// is one indexed identity, not a promise of <=64 dependency reads. The publisher
// must replace that API with bounded relation streaming before worker enrollment.
type erasureBasisBootstrapCandidate struct {
	tx       *sql.Tx
	families []string
	family   int
	after    string
	header   erasureBasisCommitHeader
	hash     *erasureBasisCommitHasher
	cost     erasureBasisBootstrapCost
	failed   bool
	done     bool
}

type erasureBasisBootstrapCost struct{ Facts, Relations, MetadataBytes, Chunks int64 }
type erasureBasisBootstrapSummary struct {
	Header   erasureBasisCommitHeader
	Digest   string
	Cost     erasureBasisBootstrapCost
	Families int
}

func erasureBasisBootstrapHeader(ctx context.Context, tx *sql.Tx) (erasureBasisCommitHeader, error) {
	var h erasureBasisCommitHeader
	if ctx == nil {
		return h, errErasureBasisBootstrap
	}
	if err := ctx.Err(); err != nil {
		return h, err
	}
	if tx == nil {
		return h, errErasureBasisBootstrap
	}
	var count, coreBytes int64
	if err := tx.QueryRowContext(ctx, `SELECT count(*),coalesce(max(length(CAST(core_id AS BLOB))),0) FROM core_metadata WHERE singleton=1`).Scan(&count, &coreBytes); err != nil {
		return h, err
	}
	if count != 1 || coreBytes != 36 {
		return h, errErasureBasisBootstrap
	}
	if err := tx.QueryRowContext(ctx, `SELECT core_id,(SELECT user_version FROM pragma_user_version),(SELECT epoch FROM policy_state) FROM core_metadata WHERE singleton=1`).Scan(&h.CoreID, &h.SchemaVersion, &h.SourceEpoch); err != nil {
		return h, err
	}
	if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM erasure_basis_commits`).Scan(&count); err != nil {
		return h, err
	}
	if count != 0 {
		return h, errErasureBasisBootstrap
	}
	h.Sequence = 1
	h.RuleVersion = 1
	h.Mode = "bootstrap"
	h.PreviousHash = strings.Repeat("0", 64)
	if h.SchemaVersion < 65 {
		return erasureBasisCommitHeader{}, errErasureBasisBootstrap
	}
	return h, nil
}

func newErasureBasisBootstrapCandidate(ctx context.Context, tx *sql.Tx) (*erasureBasisBootstrapCandidate, error) {
	h, err := erasureBasisBootstrapHeader(ctx, tx)
	if err != nil {
		return nil, err
	}
	families, err := erasureBasisNativeFamilies(ctx)
	if err != nil {
		return nil, err
	}
	// Exact set equality prevents a routing omission from becoming an empty family.
	if !slices.Equal(families, erasureBasisCaptureFamilies()) {
		return nil, errErasureBasisBootstrap
	}
	hash, err := beginErasureBasisCommitHash(ctx, h)
	if err != nil {
		return nil, err
	}
	return &erasureBasisBootstrapCandidate{tx: tx, families: families, header: h, hash: hash}, nil
}

// step consumes either one physical identity or one exhausted namespace. There
// is no caller-supplied offset/hash state and no loop across lifetime history.
// A rejected step poisons the candidate, preventing a skipped damaged row.
func (c *erasureBasisBootstrapCandidate) step(ctx context.Context) (fact erasureBasisSourceFact, found bool, err error) {
	if ctx == nil || c == nil || c.failed || c.done {
		return fact, false, errErasureBasisBootstrap
	}
	defer func() {
		if err != nil {
			c.failed = true
		}
	}()
	if err = ctx.Err(); err != nil {
		return
	}
	family := c.families[c.family]
	var key string
	key, found, err = nextErasureBasisNativeKey(ctx, c.tx, family, c.after)
	if err != nil {
		return
	}
	if !found {
		c.family++
		c.after = ""
		c.done = c.family == len(c.families)
		return
	}
	fact, err = captureErasureBasisNative(ctx, c.tx, family, key)
	if err != nil {
		return erasureBasisSourceFact{}, false, err
	}
	bytes, relations := int64(len(fact.Metadata)), int64(len(fact.Relations))
	chunks := bytes / 4096
	if bytes%4096 != 0 {
		chunks++
	}
	if c.cost.Facts == math.MaxInt64 || bytes > math.MaxInt64-c.cost.MetadataBytes || relations > math.MaxInt64-c.cost.Relations || chunks > math.MaxInt64-c.cost.Chunks {
		return erasureBasisSourceFact{}, false, errErasureBasisBootstrap
	}
	position := erasureBasisFactPosition{Ordinal: c.cost.Facts + 1, FactVersion: 1, ProducerKind: "bootstrap", ProducerKey: key, Disposition: "live"}
	if err = c.hash.appendFact(ctx, position, fact); err != nil {
		return erasureBasisSourceFact{}, false, err
	}
	c.cost.Facts++
	c.cost.MetadataBytes += bytes
	c.cost.Relations += relations
	c.cost.Chunks += chunks
	c.after = key
	return fact, true, nil
}

// finish binds the exhausted inventory candidate, not historical authority or
// snapshot completeness under same-transaction writes. A future owner must pin
// mutations throughout BOTH inventory passes and independently retain the cut.
func (c *erasureBasisBootstrapCandidate) finish(ctx context.Context) (erasureBasisBootstrapSummary, error) {
	var zero erasureBasisBootstrapSummary
	if ctx == nil || c == nil || c.failed || !c.done {
		return zero, errErasureBasisBootstrap
	}
	h, err := erasureBasisBootstrapHeader(ctx, c.tx)
	if err != nil || h != c.header {
		c.failed = true
		if err != nil {
			return zero, err
		}
		return zero, errErasureBasisBootstrap
	}
	digest, facts, relations, err := c.hash.finish(ctx)
	if err != nil || facts != c.cost.Facts || relations != c.cost.Relations {
		c.failed = true
		if err != nil {
			return zero, err
		}
		return zero, errErasureBasisBootstrap
	}
	return erasureBasisBootstrapSummary{Header: h, Digest: digest, Cost: c.cost, Families: len(c.families)}, nil
}

// A complete candidate alone is not independent retention or a full writer
// enrollment certificate. Neither candidate completion nor an admission
// callback supplies these prerequisites. This candidate-only gate stays closed.
func (c *erasureBasisBootstrapCandidate) requirePublication(ctx context.Context) error {
	if ctx == nil {
		return errErasureBasisBootstrap
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	return errErasureBasisBootstrap
}
