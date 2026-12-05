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

// MeaningEmbeddingPageSize bounds one read transaction of the meaning index.
const MeaningEmbeddingPageSize = 32

// ResolveMeaningGeneration returns the store's active embedding generation for
// the local owner when it has exactly identity. A store without one is given
// identity as its first active generation only when register is true and the
// store is quiet, checked under the authority write fence so it cannot land
// between an integrity start's checks and its job; otherwise ok is false. An
// active generation of another identity is refused by name and left as it is
// (SOLO-01: an unknown model configuration fails explicitly; nothing is
// reindexed or switched).
func (s *Store) ResolveMeaningGeneration(ctx context.Context, owner string, identity domain.EmbeddingIdentity, register bool) (g domain.EmbeddingGeneration, ok bool, err error) {
	if err = identity.Validate(); err != nil {
		return g, false, err
	}
	if err = s.VerifyLocalOwner(owner); err != nil {
		return g, false, err
	}
	g, ok, err = s.ActiveGeneration(ctx)
	if err != nil {
		return g, false, err
	}
	if ok {
		if g.Identity != identity {
			return domain.EmbeddingGeneration{}, false, domain.Fail("conflict", domain.MeaningConfigurationDiffers)
		}
		return g, true, nil
	}
	if !register {
		return g, false, nil
	}
	// RegisterGeneration itself takes no authority.
	if err = s.MeaningMaintenanceQuietThen(ctx, func() error {
		g, err = s.RegisterGeneration(ctx, identity)
		return err
	}); err != nil {
		return domain.EmbeddingGeneration{}, false, err
	}
	return g, true, nil
}

// soloMaintenanceQuietUsing refuses background derived writes with busy while
// a Solo integrity job can still continue (unfinished, not retired and
// started under the current policy epoch: a job whose epoch moved can never
// take another step), while any Solo preview (withdrawal, repair or restore)
// is still open, and while a restore awaits its disposition. The integrity
// predicates are the ones the job slot itself uses.
func soloMaintenanceQuietUsing(ctx context.Context, q epochQuerier) error {
	if err := erasureRestoreAvailable(ctx, q); err != nil {
		var failure *domain.Error
		if errors.As(err, &failure) && failure.Code == "not_available" {
			return domain.Fail("busy", "a restore awaits its disposition")
		}
		return err
	}
	var busy bool
	if err := q.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM solo_integrity_jobs j JOIN solo_commands c ON c.command_id=j.command_id
	 WHERE NOT `+soloIntegrityJobTerminalSQL+` AND NOT `+soloIntegrityArtifactRetiredSQL+`
	 AND c.policy_epoch=(SELECT epoch FROM policy_state WHERE singleton=1))
	 OR EXISTS(SELECT 1 FROM solo_previews WHERE expires_at>?)`, "", time.Now().UnixMicro()).Scan(&busy); err != nil {
		return err
	}
	if busy {
		return domain.Fail("busy", "a Solo integrity job or preview is open")
	}
	return nil
}

// MeaningMaintenanceQuiet reports whether background maintenance of search by
// meaning may run its next inference now. It fails with busy while anything
// else holds the store's authority (a write, a search, an integrity operation
// or a restore, which holds it for its whole run), and under the conditions
// of soloMaintenanceQuietUsing. It holds nothing afterwards: the vector write
// repeats the durable conditions under its own write fence.
func (s *Store) MeaningMaintenanceQuiet(ctx context.Context) error {
	return s.MeaningMaintenanceQuietThen(ctx, nil)
}

// MeaningMaintenanceQuietThen runs then, when the store is quiet, while still
// holding the authority write fence. then must not take the authority.
func (s *Store) MeaningMaintenanceQuietThen(ctx context.Context, then func() error) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if !s.authority.TryLock() {
		return domain.Fail("busy", "the store is in use")
	}
	defer s.authority.Unlock()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	err = soloMaintenanceQuietUsing(ctx, tx)
	if rollback := tx.Rollback(); err == nil {
		err = rollback
	}
	if err != nil || then == nil {
		return err
	}
	return then()
}

// MeaningEmbeddingPage is local server maintenance for search by meaning. It
// reads at most one page, in ID order after the cursor, of the protected
// memories that word search can return to the verified local owner under
// selector, now or later, and that have no vector in generation: the
// scope-policy-v1, active, unexpired memories the owner's current search
// decision permits and whose Solo support is not withdrawn (searchUsing's
// predicate without the valid_from bound, so a memory that becomes valid
// later is ready then). Content is read only after that authorization, only
// for memories known reports as not handled yet, and is returned whole; the
// caller bounds what it embeds. next is empty after the last page. Nothing is
// written.
func (s *Store) MeaningEmbeddingPage(ctx context.Context, owner string, selector scopepolicy.Selector, generation domain.EmbeddingGeneration, after string, known func(id string, revision int64) bool) (items []domain.EmbeddingReindexItem, next string, err error) {
	if known == nil {
		return nil, "", domain.Invalid("meaning index requires a known-memory witness")
	}
	if err = s.VerifyLocalOwner(owner); err != nil {
		return nil, "", err
	}
	if err = s.lockClientReadAuthority(ctx); err != nil {
		return nil, "", err
	}
	defer s.authority.RUnlock()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, "", err
	}
	defer tx.Rollback()
	g, err := activeGenerationForClaim(ctx, tx, generation)
	if err != nil {
		return nil, "", err
	}
	snapshot, _, err := s.authorizationSnapshot(ctx, tx)
	if err != nil {
		return nil, "", err
	}
	now := time.Now().UTC()
	decision, err := snapshot.Resolve(owner, &selector, "search", now)
	if err != nil {
		return nil, "", err
	}
	a := &authorizedAccess{store: s, decision: decision, snapshot: snapshot}
	witnesses := []membershipWitness{}
	for id, permission := range decision.Permissions {
		for _, w := range permission.Witnesses {
			witnesses = append(witnesses, membershipWitness{id, w.Scope, w.MembershipRevision, w.GrantID, w.GrantRevision})
		}
	}
	if len(witnesses) == 0 {
		return nil, "", nil
	}
	rawWitnesses, err := json.Marshal(witnesses)
	if err != nil {
		return nil, "", err
	}
	if err = a.currentUsing(ctx, tx); err != nil {
		return nil, "", err
	}
	// The same eligibility spelling as a search (authorizedEligibleMembership):
	// every restarted pass scans the embedded memories again, and the correlated
	// form rescanned every witness for each of them.
	rows, err := tx.QueryContext(ctx, membershipCTE+`SELECT a.id,a.revision FROM atoms a WHERE a.authorization_model='scope-policy-v1'
	 AND `+authorizedEligibleMembership+` AND a.status='active' AND (a.valid_until IS NULL OR a.valid_until>?)
	 AND a.id>? AND NOT EXISTS(SELECT 1 FROM atom_embeddings e WHERE e.atom_id=a.id AND e.generation_id=?)
	 ORDER BY a.id LIMIT ?`, string(rawWitnesses), now.UnixMicro(), after, g.ID, MeaningEmbeddingPageSize)
	if err != nil {
		return nil, "", err
	}
	var page []domain.EmbeddingReindexItem
	for rows.Next() {
		var item domain.EmbeddingReindexItem
		if err = rows.Scan(&item.AtomID, &item.Revision); err != nil {
			rows.Close()
			return nil, "", err
		}
		page = append(page, item)
	}
	if err = errors.Join(rows.Err(), rows.Close()); err != nil {
		return nil, "", err
	}
	if len(page) == MeaningEmbeddingPageSize {
		next = page[len(page)-1].AtomID
	}
	for _, item := range page {
		withdrawn, err := a.soloAtomSupportWithdrawn(ctx, tx, item.AtomID)
		if err != nil {
			return nil, "", err
		}
		if withdrawn {
			continue
		}
		if !known(item.AtomID, item.Revision) {
			if err = a.currentUsing(ctx, tx); err != nil {
				return nil, "", err
			}
			if err = tx.QueryRowContext(ctx, `SELECT content FROM atoms WHERE id=? AND revision=? AND authorization_model='scope-policy-v1'`, item.AtomID, item.Revision).Scan(&item.Content); err != nil {
				if errors.Is(err, sql.ErrNoRows) {
					continue
				}
				return nil, "", err
			}
		}
		items = append(items, item)
	}
	if err = a.currentUsing(ctx, tx); err != nil {
		return nil, "", err
	}
	return items, next, nil
}

// DeliverMeaningSearchPlan is DeliverSearchPlan (state nil) or
// DeliverKnowledgeState with the meaning-stage report of a server composed
// with a local embedding model. The query vector, when q carries one, was
// computed by that trusted composition before this call; the report states
// it in used.model_cost_units and the coverage of the authorized candidates.
func (s *Store) DeliverMeaningSearchPlan(ctx context.Context, principal string, selector *scopepolicy.Selector, q scopepolicy.Query, plan domain.SearchPlan, state *domain.KnowledgeStateRequest, meaning domain.SearchMeaning, sink func(context.Context, []byte) error) error {
	if state != nil {
		request, err := domain.NormalizeKnowledgeStateRequest(*state)
		if err != nil {
			return err
		}
		state = &request
	}
	return s.deliverSearchPlan(ctx, principal, selector, q, plan, state, &meaning, sink)
}
