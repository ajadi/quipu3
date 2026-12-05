package store

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"slices"
	"strings"

	sqlite3 "github.com/mattn/go-sqlite3"
)

var errErasureBasisPublication = errors.New("erasure basis transaction publication unavailable")

// This private publication binds capture to its owned or borrowed transaction. It is not a
// bootstrap gate or a writer-enrollment capability. Missing bootstrap refuses;
// no subset of observed mutations may become an activation snapshot.
// Native writer admission still precedes native writes. admit below extends
// that same WritePolicy decision to the complete catalog storage candidate.
type erasureBasisPublication struct {
	ctx              context.Context
	tx               *sql.Tx // non-nil only when this publication owns completion
	exec             erasureBasisExecutor
	native           *erasureBasisNativeExecutor
	failure          error
	detached         bool
	observer         *erasureBasisMutationObserver
	dependencyBudget *erasureBasisDependencyBudget
	sealed           bool
	mutationCount    int
	hash             string
	sequence         int64
}

type erasureBasisPublicationCost struct {
	// Exact variable descriptor/reference bytes and row counts, allowing
	// WritePolicy to charge configured row/chunk overhead before publication.
	Facts, Relations, MetadataBytes, ReferenceBytes, Chunks int64
}

type erasureBasisPublicationIdentity struct {
	family, key string
	inserted    bool // first observed operation creates this exact identity
}

func newErasureBasisPublication(ctx context.Context, conn *sql.Conn, slot *erasureBasisMutationSlot, maxRows, maxKeyBytes int) (*erasureBasisPublication, error) {
	if ctx == nil || conn == nil {
		return nil, errErasureBasisPublication
	}
	p := &erasureBasisPublication{ctx: ctx}
	err := conn.Raw(func(raw any) error {
		var native *sqlite3.SQLiteConn
		switch connection := raw.(type) {
		case *sqlite3.SQLiteConn:
			native = connection
		case *leaseSQLiteConn:
			if connection.queryOnlyUncertain {
				return errErasureBasisPublication
			}
			native = connection.SQLiteConn
		default:
			return errErasureBasisPublication
		}
		if native == nil || !native.AutoCommit() {
			return errErasureBasisPublication
		}
		var err error
		p.observer, err = newErasureBasisMutationObserver(ctx, slot, native, maxRows, maxKeyBytes)
		return err
	})
	if err != nil {
		return nil, err
	}
	p.tx, err = conn.BeginTx(ctx, nil)
	if err != nil {
		p.observer.Close()
		return nil, err
	}
	p.exec, err = wrapErasureBasisSQLTx(p.tx)
	if err != nil {
		p.rollback()
		return nil, err
	}
	return p, nil
}

// attachErasureBasisPublication borrows an already active native transaction.
// The owner MUST attach before any native DML, serialize all operations, and
// roll back on any publication/validation failure. This primitive cannot prove
// that the owner did not write before attachment and does not enroll writers.
func attachErasureBasisPublication(ctx context.Context, conn *sqlite3.SQLiteConn, slot *erasureBasisMutationSlot, maxRows, maxKeyBytes int) (*erasureBasisPublication, error) {
	executor, err := attachErasureBasisNativeExecutor(ctx, conn)
	if err != nil {
		return nil, err
	}
	observer, err := newErasureBasisMutationObserver(ctx, slot, conn, maxRows, maxKeyBytes)
	if err != nil {
		executor.Detach()
		return nil, err
	}
	return &erasureBasisPublication{ctx: ctx, exec: executor, native: executor, observer: observer}, nil
}

// rollback owns completion only for transactions created by this publication.
// Borrowed failures are sticky signals: the native owner MUST roll back, call
// detachBeforeCompletion before completion, then releaseAfterCompletion.
func (p *erasureBasisPublication) rollback() {
	if p == nil {
		return
	}
	if p.failure == nil {
		p.failure = errErasureBasisPublication
	}
	if p.tx != nil {
		_ = p.tx.Rollback()
		if p.observer != nil {
			p.observer.Close()
		}
	}
}

// validateBeforeCompletion is the mandatory borrowed-owner commit gate. It
// performs SQL outside SQLite callbacks while the original transaction is
// active. The owner must permit no writes or transaction control between this
// gate, detachBeforeCompletion and its Commit; a failed gate requires Rollback.
func (p *erasureBasisPublication) validateBeforeCompletion() (err error) {
	if p == nil {
		return errErasureBasisPublication
	}
	defer func() {
		if err != nil && p.failure == nil {
			p.failure = err
		}
	}()
	if p.failure != nil {
		return p.failure
	}
	if p.exec == nil || p.observer == nil || !p.sealed || p.detached {
		return errErasureBasisPublication
	}
	if err = p.observer.Err(); err != nil {
		return err
	}
	if len(p.observer.rows) != p.mutationCount {
		return errErasureBasisPublication
	}
	if err = p.ctx.Err(); err != nil {
		return err
	}
	// ROLLBACK TO emits no preupdate callbacks. The original seal must still
	// exist in this same transaction before native writes may be committed.
	var sealExists bool
	if err = p.exec.QueryRowContext(p.ctx, `SELECT EXISTS(SELECT 1 FROM erasure_basis_commits WHERE sequence=? AND commit_hash=?)`, p.sequence, p.hash).Scan(&sealExists); err != nil {
		return err
	}
	if !sealExists {
		return errErasureBasisPublication
	}
	return nil
}

// detachBeforeCompletion invalidates the borrowed SQL adapter, but keeps the
// mutation observer installed until the owner's transaction has completed.
func (p *erasureBasisPublication) detachBeforeCompletion() error {
	if p == nil || p.native == nil || p.detached {
		return errErasureBasisPublication
	}
	p.native.Detach()
	p.detached = true
	return nil
}

// releaseAfterCompletion releases only observation, never the native owner or
// its connection. Refusing early release prevents dropping active mutations.
func (p *erasureBasisPublication) releaseAfterCompletion() error {
	if p == nil || p.native == nil || !p.detached || !p.native.conn.AutoCommit() {
		return errErasureBasisPublication
	}
	p.observer.Close()
	return p.observer.Err()
}

func (p *erasureBasisPublication) commit() error {
	if p == nil || p.tx == nil {
		if p != nil {
			p.rollback()
		}
		return errErasureBasisPublication
	}
	if err := p.validateBeforeCompletion(); err != nil {
		p.rollback()
		return err
	}
	err := p.tx.Commit()
	p.observer.Close()
	return err
}

func (p *erasureBasisPublication) identities() ([]erasureBasisPublicationIdentity, error) {
	mutations, err := p.observer.Mutations()
	if err != nil {
		return nil, err
	}
	// At most two keys per admitted observer row; no native lifetime inventory.
	keys := make(map[string]erasureBasisPublicationIdentity, len(mutations))
	add := func(family, key string, inserted bool) {
		if key == "" {
			return
		}
		id := family + "\x00" + key
		if _, exists := keys[id]; !exists {
			keys[id] = erasureBasisPublicationIdentity{family, key, inserted}
		}
	}
	for _, m := range mutations {
		add(m.Family, m.OldKey, false)
		add(m.Family, m.NewKey, m.Operation == sqlite3.SQLITE_INSERT || m.OldKey != m.NewKey)
	}
	result := make([]erasureBasisPublicationIdentity, 0, len(keys))
	for _, key := range keys {
		result = append(result, key)
	}
	slices.SortFunc(result, func(a, b erasureBasisPublicationIdentity) int {
		if n := strings.Compare(a.family, b.family); n != 0 {
			return n
		}
		return strings.Compare(a.key, b.key)
	})
	return result, nil
}

// Exact native existence uses only the closed compiled PK registry. A capture
// adapter error is never interpreted as deletion evidence.
func (p *erasureBasisPublication) nativeExists(id erasureBasisPublicationIdentity) (bool, error) {
	parts, err := decodeErasureBasisNativeKey(p.ctx, id.family, id.key)
	if err != nil {
		return false, err
	}
	registry, err := erasureBasisNativeRegistry(p.ctx)
	if err != nil {
		return false, err
	}
	columns := registry[id.family]
	predicates := make([]string, len(columns))
	quote := func(s string) string { return `"` + strings.ReplaceAll(s, `"`, `""`) + `"` }
	for i, column := range columns {
		predicates[i] = quote(column.name) + "=?"
	}
	var exists bool
	err = p.exec.QueryRowContext(p.ctx, "SELECT EXISTS(SELECT 1 FROM "+quote(id.family)+" WHERE "+strings.Join(predicates, " AND ")+")", parts...).Scan(&exists)
	return exists, err
}

func (p *erasureBasisPublication) capture(id erasureBasisPublicationIdentity, ordinal int64) (erasureBasisFactPosition, erasureBasisSourceFact, bool, error) {
	pos := erasureBasisFactPosition{Ordinal: ordinal, FactVersion: 1, ProducerKey: id.key, Disposition: "live", ProducerKind: "insert"}
	fact := erasureBasisSourceFact{Family: id.family, NativeKey: id.key}
	var priorRevision int64
	var priorHash, priorDisposition string
	err := p.exec.QueryRowContext(p.ctx, `SELECT sequence,ordinal,fact_version,native_revision,metadata_hash,disposition FROM erasure_basis_facts WHERE family=? AND native_key=? ORDER BY sequence DESC LIMIT 1`, id.family, id.key).Scan(&pos.PriorSequence, &pos.PriorOrdinal, &pos.FactVersion, &priorRevision, &priorHash, &priorDisposition)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return pos, fact, false, err
	}
	prior := err == nil
	if prior {
		if pos.PriorSequence < 1 || pos.PriorSequence >= p.sequence || pos.PriorOrdinal < 1 || pos.FactVersion < 1 || pos.FactVersion == math.MaxInt64 || priorRevision < 0 || !validSHA256(priorHash) || (priorDisposition != "live" && priorDisposition != "tombstone") {
			return pos, fact, false, errErasureBasisPublication
		}
		pos.FactVersion++
		pos.ProducerKind = "replace"
	}
	exists, err := p.nativeExists(id)
	if err != nil {
		return pos, fact, false, err
	}
	if exists {
		if !prior && !id.inserted {
			return pos, fact, false, errErasureBasisPublication
		}
		fact, err = captureErasureBasisNativeUsing(p.ctx, p.exec, id.family, id.key)
		return pos, fact, true, err
	}
	if !prior {
		// An identity inserted and removed in this transaction has no durable state.
		if id.inserted {
			return pos, fact, false, nil
		}
		return pos, fact, false, errErasureBasisPublication
	}
	pos.ProducerKind = "tombstone"
	pos.Disposition = "tombstone"
	fact.NativeRevision = priorRevision
	// Typed minimal deletion authority binds the exact prior catalog position;
	// its descriptor remains in that immutable predecessor, never reconstructed.
	fact.Metadata, err = json.Marshal(struct {
		Version           int    `json:"version"`
		Family            string `json:"family"`
		NativeKey         string `json:"native_key"`
		PriorSequence     int64  `json:"prior_sequence"`
		PriorOrdinal      int64  `json:"prior_ordinal"`
		PriorMetadataHash string `json:"prior_metadata_hash"`
	}{1, id.family, id.key, pos.PriorSequence, pos.PriorOrdinal, priorHash})
	digest := sha256.Sum256(fact.Metadata)
	fact.MetadataHash = hex.EncodeToString(digest[:])
	return pos, fact, true, err
}

func (p *erasureBasisPublication) header() (erasureBasisCommitHeader, error) {
	h := erasureBasisCommitHeader{RuleVersion: 1, Mode: "transition"}
	var previousSequence, previousEpoch, previousSchema int64
	var previousCore string
	err := p.exec.QueryRowContext(p.ctx, `SELECT sequence,core_id,schema_version,source_epoch,commit_hash FROM erasure_basis_commits ORDER BY sequence DESC LIMIT 1`).Scan(&previousSequence, &previousCore, &previousSchema, &previousEpoch, &h.PreviousHash)
	if err != nil {
		return h, fmt.Errorf("%w: sealed bootstrap required: %v", errErasureBasisPublication, err)
	}
	if previousSequence < 1 || previousSequence == math.MaxInt64 {
		return h, errErasureBasisPublication
	}
	err = p.exec.QueryRowContext(p.ctx, `SELECT core_id,(SELECT user_version FROM pragma_user_version),(SELECT epoch FROM policy_state) FROM core_metadata WHERE singleton=1`).Scan(&h.CoreID, &h.SchemaVersion, &h.SourceEpoch)
	if err != nil {
		return h, err
	}
	if previousCore != h.CoreID || previousSchema != h.SchemaVersion || h.SourceEpoch < previousEpoch {
		return h, errErasureBasisPublication
	}
	h.Sequence = previousSequence + 1
	p.sequence = h.Sequence
	return h, nil
}

// publish captures twice, keeping only bounded identity keys between passes.
// The first pass admits the exact complete cost before ANY catalog INSERT.
// The second pass repeats native capture/hash and streams each fact's 4096-byte
// chunks. No caller-provided fact/producer tuple is accepted as native proof.
// publish preserves the original owned-sql.Tx admission API.
func (p *erasureBasisPublication) publish(admit func(context.Context, *sql.Tx, erasureBasisPublicationCost) error) error {
	if p == nil || p.tx == nil || admit == nil {
		if p != nil {
			p.rollback()
		}
		return errErasureBasisPublication
	}
	return p.publishUsing(func(ctx context.Context, _ erasureBasisExecutor, cost erasureBasisPublicationCost) error {
		return admit(ctx, p.tx, cost)
	})
}

// publishUsing admits on the same executor as final native capture. Borrowed
// mode failures do not complete the owner's transaction; they permanently
// invalidate the commit gate and require the owner to roll back.
func (p *erasureBasisPublication) publishUsing(admit func(context.Context, erasureBasisExecutor, erasureBasisPublicationCost) error) (err error) {
	return p.publishDependencyUsing(admit, nil)
}

// publishDependencyUsing recaptures directed affected identities before exact admission.
// A non-nil registry is checked for every reached family, including unchanged intermediates.
func (p *erasureBasisPublication) publishDependencyUsing(admit func(context.Context, erasureBasisExecutor, erasureBasisPublicationCost) error, registry erasureBasisDependencyRegistry) (err error) {
	if p == nil {
		return errErasureBasisPublication
	}
	defer func() {
		if err != nil {
			if p.failure == nil {
				p.failure = err
			}
			p.rollback()
		}
	}()
	if p.exec == nil || p.observer == nil || p.sealed || p.failure != nil || p.detached || admit == nil {
		return errErasureBasisPublication
	}
	h, err := p.header()
	if err != nil {
		return err
	}
	var ids []erasureBasisPublicationIdentity
	if registry == nil {
		ids, err = p.identities()
	} else {
		ids, err = p.affectedDependencyIdentities(registry)
	}
	if err != nil {
		return err
	}
	if err = p.validateGuardProjectionMutations(admit); err != nil {
		return err
	}
	observed := len(p.observer.rows)
	first, err := beginErasureBasisCommitHash(p.ctx, h)
	if err != nil {
		return err
	}
	var cost erasureBasisPublicationCost
	for _, id := range ids {
		pos, fact, include, e := p.capture(id, cost.Facts+1)
		if e != nil {
			return e
		}
		if !include {
			continue
		}
		if e = first.appendFact(p.ctx, pos, fact); e != nil {
			return e
		}
		n := int64(len(fact.Metadata))
		if n > math.MaxInt64-cost.MetadataBytes {
			return errErasureBasisPublication
		}
		cost.MetadataBytes += n
		references := int64(len(fact.Family) + len(fact.NativeKey) + len(pos.ProducerKey) + len(fact.MetadataHash))
		for _, relation := range fact.Relations {
			part := int64(len(relation.Predicate) + len(relation.TargetFamily) + len(relation.TargetNativeKey))
			if part > math.MaxInt64-references {
				return errErasureBasisPublication
			}
			references += part
		}
		if references > math.MaxInt64-cost.ReferenceBytes {
			return errErasureBasisPublication
		}
		cost.ReferenceBytes += references
		cost.Chunks += (n + 4095) / 4096
		cost.Facts++
		cost.Relations += int64(len(fact.Relations))
	}
	expected, _, _, err := first.finish(p.ctx)
	if err != nil {
		return err
	}
	if err = admit(p.ctx, p.exec, cost); err != nil {
		return err
	}
	if err = p.observer.Err(); err != nil {
		return err
	}
	if observed != len(p.observer.rows) {
		return errErasureBasisPublication
	}
	second, err := beginErasureBasisCommitHash(p.ctx, h)
	if err != nil {
		return err
	}
	var ordinal int64
	for _, id := range ids {
		pos, fact, include, e := p.capture(id, ordinal+1)
		if e != nil {
			return e
		}
		if !include {
			continue
		}
		if e = second.appendFact(p.ctx, pos, fact); e != nil {
			return e
		}
		ordinal++
		for offset := 0; offset < len(fact.Metadata); offset += 4096 {
			end := min(offset+4096, len(fact.Metadata))
			if _, e = p.insertCatalog("erasure_basis_chunks", `INSERT INTO erasure_basis_chunks(sequence,ordinal,chunk,bytes) VALUES(?,?,?,?)`, h.Sequence, ordinal, offset/4096+1, fact.Metadata[offset:end]); e != nil {
				return e
			}
		}
		relations := slices.Clone(fact.Relations)
		slices.SortFunc(relations, compareErasureBasisRelations)
		for i, r := range relations {
			if _, e = p.insertCatalog("erasure_basis_relations", `INSERT INTO erasure_basis_relations(sequence,ordinal,relation,predicate,target_family,target_native_key,target_revision) VALUES(?,?,?,?,?,?,?)`, h.Sequence, ordinal, i+1, r.Predicate, r.TargetFamily, r.TargetNativeKey, r.TargetRevision); e != nil {
				return e
			}
		}
		var priorSequence, priorOrdinal any
		if pos.PriorSequence != 0 {
			priorSequence = pos.PriorSequence
			priorOrdinal = pos.PriorOrdinal
		}
		if _, e = p.insertCatalog("erasure_basis_facts", `INSERT INTO erasure_basis_facts(sequence,ordinal,family,native_key,fact_version,prior_sequence,prior_ordinal,producer_kind,producer_key,native_revision,disposition,byte_count,chunk_count,metadata_hash) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)`, h.Sequence, ordinal, fact.Family, fact.NativeKey, pos.FactVersion, priorSequence, priorOrdinal, pos.ProducerKind, pos.ProducerKey, fact.NativeRevision, pos.Disposition, len(fact.Metadata), (len(fact.Metadata)+4095)/4096, fact.MetadataHash); e != nil {
			return e
		}
	}
	actual, facts, relations, err := second.finish(p.ctx)
	if err != nil {
		return err
	}
	if actual != expected || facts != cost.Facts || relations != cost.Relations {
		return errErasureBasisPublication
	}
	if err = p.observer.Err(); err != nil {
		return err
	}
	if observed != len(p.observer.rows) {
		return errErasureBasisPublication
	}
	if _, err = p.insertCatalog("erasure_basis_commits", `INSERT INTO erasure_basis_commits(sequence,core_id,schema_version,rule_version,source_epoch,mode,previous_hash,fact_count,relation_count,commit_hash) VALUES(?,?,?,?,?,?,?,?,?,?)`, h.Sequence, h.CoreID, h.SchemaVersion, h.RuleVersion, h.SourceEpoch, h.Mode, h.PreviousHash, facts, relations, actual); err != nil {
		return err
	}
	if err = p.observer.Err(); err != nil {
		return err
	}
	if observed != len(p.observer.rows) {
		return errErasureBasisPublication
	}
	p.sealed = true
	p.mutationCount = observed
	p.hash = actual
	return nil
}

// A single direct catalog statement consumes its permit. Trigger-origin catalog
// writes cannot borrow it; native trigger writes stay observed and fail sealing.
func (p *erasureBasisPublication) insertCatalog(table, query string, args ...any) (sql.Result, error) {
	if p.observer.catalogInsert != "" {
		return nil, errErasureBasisPublication
	}
	switch table {
	case "erasure_basis_chunks", "erasure_basis_relations", "erasure_basis_facts", "erasure_basis_commits":
	default:
		return nil, errErasureBasisPublication
	}
	p.observer.catalogInsert = table
	result, err := p.exec.ExecContext(p.ctx, query, args...)
	consumed := p.observer.catalogInsert == ""
	p.observer.catalogInsert = ""
	if err != nil {
		return nil, err
	}
	if err = p.observer.Err(); err != nil {
		return nil, err
	}
	if !consumed {
		return nil, errErasureBasisPublication
	}
	return result, nil
}
