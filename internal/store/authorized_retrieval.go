package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"strconv"
	"strings"
	"time"

	"github.com/ajadi/quipu3/internal/domain"
	"github.com/ajadi/quipu3/internal/retrieval"
	"github.com/ajadi/quipu3/internal/scopepolicy"
	vec "github.com/asg017/sqlite-vec-go-bindings/cgo"
)

var authorizedRetrievalMaxDocuments = 4096
var authorizedRetrievalMaxBytes = 16 << 20
var authorizedRetrievalTimeout = 10 * time.Second
var authorizedRetrievalClockSeam func() time.Time

// authorizedEligibleMembership holds for an atom that some witnessed active
// membership (the permitted CTE of membership.go) names. The witnesses are one
// uncorrelated list that SQLite evaluates once per statement. The correlated
// spelling EXISTS(SELECT 1 FROM permitted p WHERE p.atom_id=a.id) selects the
// same atoms, but SQLite then rescans every witness for every atom, which made
// one search quadratic in the corpus (6.1 s at 2048 memories, past the ten
// seconds this search is allowed before 3000). Keep the uncorrelated form;
// TestAuthorizedRetrievalEligibleSetIsOneWitnessedList pins the atoms and the
// plan.
const authorizedEligibleMembership = "a.id IN (SELECT atom_id FROM permitted)"

var errSearchCandidateBudget = errors.New("search candidate budget reached")

type searchExecution struct {
	limit int
	ids   []string
	// vectorRan is set when the vector stage ranked the authorized candidates;
	// embedded of eligible of them had a vector in the claimed generation.
	vectorRan          bool
	embedded, eligible int
}

// meaningReport completes the meaning-stage report of trusted composition
// with the coverage of this search's authorized candidates. Hidden memories
// are never counted.
func (e *searchExecution) meaningReport(m domain.SearchMeaning, embeddedQuery bool) *domain.SearchMeaning {
	if embeddedQuery && e.vectorRan {
		m.Coverage = &domain.SearchMeaningCoverage{Embedded: e.embedded, Eligible: e.eligible}
		if e.embedded < e.eligible {
			m.State, m.Reason = domain.MeaningPartial, domain.MeaningEmbeddingInProgress
			m.Note = strconv.Itoa(e.embedded) + " of " + strconv.Itoa(e.eligible) + " memories this search considered are embedded so far; the others were matched by words only"
		}
	}
	return &m
}

func (a *authorizedAccess) search(ctx context.Context, q scopepolicy.Query) (_ scopepolicy.Result, retErr error) {
	zero := scopepolicy.Result{Records: []scopepolicy.Record{}}
	request, err := domain.NormalizeSearch(domain.SearchRequest{Scope: domain.Scope{Mode: "global"}, Query: q.Text, Limit: q.Limit, MemoryClass: q.MemoryClass, Kind: q.Kind, SessionID: q.SessionID, Tags: q.Tags})
	if err != nil {
		return zero, err
	}
	if q.Union && q.Generation == nil || q.Generation == nil && q.Vector != nil {
		return zero, domain.Invalid("vector or union requires an embedding generation")
	}
	now := time.Now().UTC()
	deadline := now.Add(authorizedRetrievalTimeout)
	if authorizedRetrievalClockSeam != nil {
		now = authorizedRetrievalClockSeam().UTC()
	}
	if a.decision.ExpiresAt.Before(deadline) {
		deadline = a.decision.ExpiresAt
	}
	if callerDeadline, ok := ctx.Deadline(); ok && callerDeadline.Before(deadline) {
		deadline = callerDeadline
	}
	parent := ctx
	ctx, cancel := context.WithDeadline(ctx, deadline)
	defer cancel()
	defer func() {
		if retErr == nil {
			return
		}
		if err := authorizationContextError(parent); err != nil {
			retErr = err
			return
		}
		if authorizationContextError(ctx) == context.DeadlineExceeded || errors.Is(retErr, context.DeadlineExceeded) {
			if !time.Now().Before(a.decision.ExpiresAt) {
				retErr = domain.Fail("policy_rejected", "authorization lease expired")
			} else {
				retErr = domain.Fail("not_available", "authorized retrieval execution budget reached")
			}
		}
	}()
	tx, err := a.store.db.BeginTx(ctx, nil)
	if err != nil {
		return zero, err
	}
	defer tx.Rollback()
	result, err := a.searchUsing(ctx, tx, q, request, now, nil)
	if err != nil {
		return zero, err
	}
	if err = tx.Commit(); err != nil {
		return zero, err
	}
	if err = ctx.Err(); err != nil {
		return zero, err
	}
	return result, nil
}

// searchUsing retains the caller's original lease and read transaction. Optional
// execution bounds reject an incomplete statistical corpus before hydration.
func (a *authorizedAccess) searchUsing(ctx context.Context, tx *sql.Tx, q scopepolicy.Query, request domain.SearchRequest, now time.Time, execution *searchExecution) (scopepolicy.Result, error) {
	zero := scopepolicy.Result{Records: []scopepolicy.Record{}}
	var err error
	maxDocuments := authorizedRetrievalMaxDocuments
	if execution != nil {
		maxDocuments = min(maxDocuments, execution.limit)
	}
	if err = a.currentUsing(ctx, tx); err != nil {
		return zero, err
	}
	witnesses := []membershipWitness{}
	for id, permission := range a.decision.Permissions {
		for _, w := range permission.Witnesses {
			witnesses = append(witnesses, membershipWitness{id, w.Scope, w.MembershipRevision, w.GrantID, w.GrantRevision})
		}
	}
	rawWitnesses, _ := json.Marshal(witnesses)
	// One predicate defines the exact, lexical and vector eligibility set.
	predicate := "a.authorization_model='scope-policy-v1' AND " + authorizedEligibleMembership + " AND a.status='active' AND (a.valid_from IS NULL OR a.valid_from<=?) AND (a.valid_until IS NULL OR a.valid_until>?)"
	args := []any{string(rawWitnesses), now.UnixMicro(), now.UnixMicro()}
	filters, filterArgs := structuredFilters(request)
	predicate += filters
	args = append(args, filterArgs...)
	candidateIDs := []string{}
	if len(witnesses) != 0 {
		rows, err := tx.QueryContext(ctx, membershipCTE+"SELECT a.id FROM atoms a WHERE "+predicate+" ORDER BY a.id LIMIT ?", append(args, scopepolicy.MaxEntries+1)...)
		if err != nil {
			return zero, err
		}
		for rows.Next() {
			var id string
			if err = rows.Scan(&id); err != nil {
				rows.Close()
				return zero, err
			}
			if len(candidateIDs) >= scopepolicy.MaxEntries {
				rows.Close()
				return zero, domain.Fail("not_available", "authorized retrieval metadata budget reached")
			}
			candidateIDs = append(candidateIDs, id)
		}
		err = rows.Err()
		rows.Close()
		if err != nil {
			return zero, err
		}
	}
	// Close discovery before nested verification SQL. Every eligible ID must be
	// checked before any corpus text or vector is evaluated in this transaction.
	applicableIDs := make([]string, 0, len(candidateIDs))
	for _, id := range candidateIDs {
		withdrawn, err := a.soloAtomSupportWithdrawn(ctx, tx, id)
		if err != nil {
			return zero, err
		}
		if withdrawn {
			continue
		}
		if len(applicableIDs) >= maxDocuments {
			if execution != nil {
				execution.ids = applicableIDs
				return zero, errSearchCandidateBudget
			}
			return zero, domain.Fail("not_available", "authorized retrieval corpus budget reached")
		}
		if err = a.preflightCompositionRelation(ctx, tx, id); err != nil {
			return zero, err
		}
		a.retainSoloAtomSupport(id)
		applicableIDs = append(applicableIDs, id)
	}
	candidateIDs, err = a.withoutContradicted(ctx, tx, applicableIDs, q.Conditions)
	if err != nil {
		return zero, err
	}
	if execution != nil {
		execution.ids = candidateIDs
	}
	rawCandidates, _ := json.Marshal(candidateIDs)
	protectedPredicate := predicate + " AND a.id IN (SELECT value FROM json_each(?))"
	protectedArgs := append(append([]any{}, args...), string(rawCandidates))
	if err = a.currentUsing(ctx, tx); err != nil {
		return zero, err
	}
	documents := []eligibleDocument{}
	if len(candidateIDs) != 0 {
		rows, err := tx.QueryContext(ctx, membershipCTE+"SELECT a.id,a.content_folded FROM atoms a WHERE "+protectedPredicate+" ORDER BY a.id LIMIT ?", append(protectedArgs, authorizedRetrievalMaxDocuments+1)...)
		if err != nil {
			return zero, err
		}
		bytes := 0
		for rows.Next() {
			var document eligibleDocument
			if err = rows.Scan(&document.ID, &document.Folded); err != nil {
				rows.Close()
				return zero, err
			}
			bytes += len(document.Folded)
			if len(documents) >= authorizedRetrievalMaxDocuments || bytes > authorizedRetrievalMaxBytes {
				rows.Close()
				return zero, domain.Fail("not_available", "authorized retrieval corpus budget reached")
			}
			documents = append(documents, document)
		}
		err = rows.Err()
		rows.Close()
		if err != nil {
			return zero, err
		}
	}
	sources := retrieval.RankedSources{LexicalEnabled: q.Generation == nil || q.Union, VectorEnabled: q.Generation != nil}
	cache := map[string]domain.Atom{}
	if sources.LexicalEnabled {
		identities, err := rankEligibleLexical(ctx, documents, request.Query)
		if err != nil {
			return zero, err
		}
		if err = a.currentUsing(ctx, tx); err != nil {
			return zero, err
		}
		sources.Lexical, err = a.searchCompositionAtoms(ctx, tx, identities, cache)
		if err != nil {
			return zero, err
		}
		exactID := strings.TrimSpace(request.Query)
		if domain.ValidateID(exactID) == nil {
			for _, document := range documents {
				if document.ID == exactID {
					if err = a.currentUsing(ctx, tx); err != nil {
						return zero, err
					}
					hits, err := a.searchCompositionAtoms(ctx, tx, []rankedIdentity{{ID: document.ID}}, cache)
					if err != nil {
						return zero, err
					}
					sources.Exact = []domain.Atom{hits[0].Atom}
					break
				}
			}
		}
	}
	if sources.VectorEnabled {
		g, err := activeGenerationForClaim(ctx, tx, *q.Generation)
		if err != nil {
			return zero, err
		}
		if err = domain.ValidateVector(q.Vector, g); err != nil {
			return zero, err
		}
		blob, err := vec.SerializeFloat32(q.Vector)
		if err != nil {
			return zero, domain.Invalid("vector cannot be serialized")
		}
		identities := []rankedIdentity{}
		if len(candidateIDs) != 0 {
			vectorArgs := []any{string(rawWitnesses), blob, g.ID, now.UnixMicro(), now.UnixMicro()}
			vectorArgs = append(vectorArgs, filterArgs...)
			vectorArgs = append(vectorArgs, string(rawCandidates))
			if err = a.currentUsing(ctx, tx); err != nil {
				return zero, err
			}
			rows, err := tx.QueryContext(ctx, membershipCTE+"SELECT a.id,vec_distance_cosine(e.vector,?) AS score FROM atom_embeddings e JOIN atoms a ON a.id=e.atom_id WHERE e.generation_id=? AND "+protectedPredicate+" ORDER BY score,a.id", vectorArgs...)
			if err != nil {
				return zero, err
			}
			for rows.Next() {
				var identity rankedIdentity
				if err = rows.Scan(&identity.ID, &identity.Score); err != nil {
					rows.Close()
					return zero, err
				}
				identities = append(identities, identity)
			}
			err = rows.Err()
			rows.Close()
			if err != nil {
				return zero, err
			}
		}
		if execution != nil {
			execution.vectorRan, execution.embedded, execution.eligible = true, len(identities), len(candidateIDs)
		}
		if err = a.currentUsing(ctx, tx); err != nil {
			return zero, err
		}
		sources.Vector, err = a.searchCompositionAtoms(ctx, tx, identities, cache)
		if err != nil {
			return zero, err
		}
	}
	ranked, err := retrieval.RankSources(ctx, retrieval.Query{Request: request, Now: now}, sources)
	if err != nil {
		return zero, err
	}
	result := zero
	for _, candidate := range ranked.Candidates {
		record := a.render(candidate.Atom, candidate.Score)
		for _, contribution := range candidate.Contributions {
			record.Contributions = append(record.Contributions, scopepolicy.SearchContribution{Stage: contribution.Stage, Signal: contribution.Signal, Value: contribution.Value})
		}
		result.Records = append(result.Records, record)
	}
	for _, stage := range ranked.Stages {
		result.Stages = append(result.Stages, scopepolicy.SearchStage{Stage: stage.Stage, Status: stage.Status, Added: stage.Added, Kept: stage.Kept, Note: stage.Note})
	}
	result.Count = len(result.Records)
	if err = a.currentUsing(ctx, tx); err != nil {
		return zero, err
	}
	if err = ctx.Err(); err != nil {
		return zero, err
	}
	return result, nil
}

// searchCompositionAtoms fences each hydration unit and cached handoff using
// the same original authority that admitted the bounded candidate preflight.
func (a *authorizedAccess) searchCompositionAtoms(ctx context.Context, tx *sql.Tx, identities []rankedIdentity, cache map[string]domain.Atom) ([]domain.SearchHit, error) {
	hits := make([]domain.SearchHit, 0, len(identities))
	for _, identity := range identities {
		if err := a.currentUsing(ctx, tx); err != nil {
			return nil, err
		}
		atom, ok := cache[identity.ID]
		if !ok {
			var err error
			atom, err = scanAtom(tx.QueryRowContext(ctx, "SELECT "+atomColumns+" FROM atoms a JOIN scopes sc ON sc.scope_key=a.scope_key WHERE a.id=? AND a.authorization_model='scope-policy-v1'", identity.ID))
			if err != nil {
				return nil, err
			}
			if err = a.currentUsing(ctx, tx); err != nil {
				return nil, err
			}
			atom.Tags, err = membershipStrings(ctx, tx, "SELECT tag FROM atom_tags WHERE atom_id=? ORDER BY tag", identity.ID)
			if err != nil {
				return nil, err
			}
			if err = a.currentUsing(ctx, tx); err != nil {
				return nil, err
			}
			atom.Value, err = readValueProfile(ctx, tx, identity.ID)
			if err != nil {
				return nil, err
			}
			atom.Scope = domain.Scope{}
			cache[identity.ID] = atom
		}
		if err := a.currentUsing(ctx, tx); err != nil {
			return nil, err
		}
		hits = append(hits, domain.SearchHit{Atom: atom, Score: identity.Score})
	}
	return hits, nil
}
