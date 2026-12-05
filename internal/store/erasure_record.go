package store

import (
	"cmp"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"math"
	"slices"
	"strings"
	"time"

	"github.com/ajadi/quipu3/internal/domain"
	"github.com/ajadi/quipu3/internal/scopepolicy"
)

// This capability comes from trusted composition, never from request fields.
// It must recheck that the authenticated principal is the configured owner and
// must not reenter this Store while its authority lock is held.
type erasureOwner func(context.Context, string) error

type erasureClosure struct {
	Objects     []erasureObject    `json:"objects"`
	Edges       []erasureEdge      `json:"edges"`
	Authorities []erasureAuthority `json:"authorities"`
}

func erasureKeyOrder(a, b erasureObjectKey) int {
	if c := strings.Compare(a.Kind, b.Kind); c != 0 {
		return c
	}
	if c := strings.Compare(a.ID, b.ID); c != 0 {
		return c
	}
	return cmp.Compare(a.Revision, b.Revision)
}

func (p *erasureSeeds) closure() (erasureClosure, string, error) {
	c := erasureClosure{Objects: []erasureObject{}, Edges: []erasureEdge{}, Authorities: []erasureAuthority{}}
	covered := map[string]bool{}
	for _, object := range p.objects {
		c.Objects = append(c.Objects, object)
	}
	for edge := range p.edges {
		c.Edges = append(c.Edges, edge)
	}
	for _, subject := range p.subjects {
		c.Authorities = append(c.Authorities, subject)
		covered[subject.ID] = true
	}
	for id := range p.authority {
		if !covered[id] {
			return c, "", erasureNotFound()
		}
	}
	if len(c.Objects) < 1 || len(c.Objects) > domain.ErasureMaxObjects || len(c.Edges) > domain.ErasureMaxEdges ||
		len(c.Authorities) < 1 || len(c.Authorities) > domain.ErasureMaxObjects {
		return c, "", erasureBound()
	}
	slices.SortFunc(c.Objects, func(a, b erasureObject) int { return erasureKeyOrder(a.erasureObjectKey, b.erasureObjectKey) })
	slices.SortFunc(c.Authorities, func(a, b erasureAuthority) int { return erasureKeyOrder(a.erasureObjectKey, b.erasureObjectKey) })
	slices.SortFunc(c.Edges, func(a, b erasureEdge) int {
		if c := erasureKeyOrder(a.From, b.From); c != 0 {
			return c
		}
		return erasureKeyOrder(a.To, b.To)
	})
	raw, err := json.Marshal(c)
	return c, knowledgeHash(raw), err
}

func (p *erasureSeeds) currentAuthority() []scopepolicy.Object {
	ids := make([]string, 0, len(p.authority))
	for id := range p.authority {
		ids = append(ids, id)
	}
	slices.Sort(ids)
	result := make([]scopepolicy.Object, 0, len(ids))
	for _, id := range ids {
		result = append(result, p.snapshot.Objects[id])
	}
	return result
}

// Private ledger publication only. Public composition must independently retain
// this receipt before acknowledging the durable semantic deletion.
func (s *Store) recordErasure(parent context.Context, principal string, selector *scopepolicy.Selector, request domain.ErasureRequest,
	owner erasureOwner, admit scopepolicy.Admission) (receipt domain.ErasureReceipt, retErr error) {
	if owner == nil || admit == nil {
		return receipt, domain.Fail("policy_rejected", "erasure requires trusted owner and complete admission")
	}
	request, intent, fingerprint, err := erasureIntent(principal, selector, request)
	if err != nil {
		return receipt, err
	}
	ctx, cancel := knowledgeContext(parent)
	defer cancel()
	claim := &erasureBasisDriverClaim{maxRows: 65536, maxKeyBytes: 64 << 20}
	ctx = context.WithValue(ctx, erasureBasisDriverClaimKey{}, claim)
	var expiry time.Time
	defer func() {
		retErr = knowledgeFailure(parent, ctx, expiry, retErr)
		if retErr != nil {
			receipt = domain.ErasureReceipt{}
		}
	}()
	if err = s.erasureLock(ctx); err != nil {
		return receipt, err
	}
	defer s.authority.Unlock()
	if err = owner(ctx, principal); err != nil {
		return receipt, err
	}
	g, err := s.beginLeaseTransaction(ctx)
	if err != nil {
		return receipt, err
	}
	defer func() { retErr = errors.Join(retErr, g.close()) }()
	if err = erasureRestoreAvailable(ctx, g.tx); err != nil {
		return receipt, err
	}
	r, previousFingerprint, err := erasureReceiptRead(ctx, g.tx, principal, request.CommandID)
	if err != nil {
		return receipt, err
	}
	var p *erasureSeeds
	var closure erasureClosure
	if r != nil {
		p, closure, err = s.erasureRetrySeeds(ctx, g.tx, principal, selector, *r)
	} else {
		p, err = s.erasureOperationalSeeds(ctx, g.tx, principal, selector, request)
		if err == nil {
			var digest string
			closure, digest, err = p.closure()
			if err == nil {
				var sequence int64
				err = g.tx.QueryRowContext(ctx, `SELECT MAX((SELECT COALESCE(MAX(sequence),0) FROM erasure_receipts),(SELECT COALESCE(MAX(sequence),0) FROM erasure_restore_history))`).Scan(&sequence)
				if sequence == math.MaxInt64 || p.snapshot.Epoch == math.MaxInt64 {
					return receipt, erasureBound()
				}
				id, idErr := newIntakeID()
				err = errors.Join(err, idErr)
				r = &domain.ErasureReceipt{Version: 1, CoreID: p.snapshot.CoreID, Sequence: sequence + 1,
					ReceiptID: id, CommandID: request.CommandID, PolicyID: request.PolicyID, PolicyVersion: 1,
					PolicyEpoch: p.snapshot.Epoch + 1, Targets: slices.Clone(request.Targets), ObjectCount: len(closure.Objects),
					EdgeCount: len(closure.Edges), ClosureFingerprint: digest, RecordedAt: knowledgeNow()}
				if r.RecordedAt.UnixMicro() <= 0 {
					return receipt, erasureNotFound()
				}
			}
		}
	}
	if err != nil {
		return receipt, err
	}
	for _, access := range p.access.decisions {
		access.store = s
	}
	expiry = p.access.expires
	work, err := g.arm(expiry)
	if err != nil {
		return receipt, err
	}
	current := func() error {
		if err := owner(work, principal); err != nil {
			return err
		}
		return p.access.current(work, g.tx, g)
	}
	if err = current(); err != nil {
		return receipt, err
	}
	if previousFingerprint != "" && previousFingerprint != fingerprint {
		return receipt, domain.Fail("conflict", "erasure command changed")
	}
	if err = admitAuthorization(work, admit, json.RawMessage(intent)); err != nil {
		return receipt, g.contextError(err)
	}
	if err = current(); err != nil {
		return receipt, err
	}
	// These are the actual final-cohort Resolve outputs for this attempt. Retry
	// decisions authorize the retry now; they never replace original issuance.
	if len(p.access.decisions) != 2 || p.access.decisions[0] == nil || p.access.decisions[1] == nil {
		return receipt, erasureNotFound()
	}
	writeDecision, getDecision := p.access.decisions[0].decision, p.access.decisions[1].decision
	if writeDecision.Operation != "write" || getDecision.Operation != "get" ||
		writeDecision.CoreID != p.snapshot.CoreID || getDecision.CoreID != p.snapshot.CoreID ||
		writeDecision.Principal != principal || getDecision.Principal != principal ||
		writeDecision.Epoch != p.snapshot.Epoch || getDecision.Epoch != p.snapshot.Epoch {
		return receipt, erasureNotFound()
	}
	var original *erasureOriginalAttempt
	if previousFingerprint == "" {
		original, err = mintErasureOriginalAttempt(work, owner, principal, selector, request, *r, p)
		if err != nil {
			return receipt, err
		}
	}
	candidate := struct {
		OriginalAuthorization *erasureOriginalAttempt `json:"original_authorization,omitempty"`
		Intent                json.RawMessage         `json:"intent"`
		Receipt               domain.ErasureReceipt   `json:"receipt"`
		Closure               erasureClosure          `json:"closure"`
		Authority             []scopepolicy.Object    `json:"current_authority"`
		CurrentAuthorization  struct {
			SourceEpoch int64                `json:"source_epoch"`
			Write       scopepolicy.Decision `json:"write_decision"`
			Get         scopepolicy.Decision `json:"get_decision"`
		} `json:"current_authorization"`
	}{OriginalAuthorization: original, Intent: intent, Receipt: *r, Closure: closure, Authority: p.currentAuthority()}
	candidate.CurrentAuthorization.SourceEpoch = p.snapshot.Epoch
	candidate.CurrentAuthorization.Write = writeDecision
	candidate.CurrentAuthorization.Get = getDecision
	if err = admitAuthorization(work, admit, candidate); err != nil {
		return receipt, g.contextError(err)
	}
	if err = current(); err != nil {
		return receipt, err
	}
	originalCandidate, err := json.Marshal(candidate)
	if err != nil {
		return receipt, err
	}
	if err = g.conn.Raw(func(raw any) error {
		adapter, ok := raw.(*leaseSQLiteConn)
		if !ok {
			return errErasureBasisDriverEnrollment
		}
		if adapter.basisOwner == nil {
			return nil
		}
		if adapter.basisOwner.claim != claim {
			return errErasureBasisDriverEnrollment
		}
		return adapter.bindOriginalBasisAdmission(erasureBasisDriverAdmission{
			admitCatalog: func(c context.Context, _ erasureBasisExecutor, cost erasureBasisPublicationCost) error {
				// Called inside driver Commit: never reenter database/sql here.
				if err := g.check(); err != nil {
					return err
				}
				if err := c.Err(); err != nil {
					return err
				}
				return admitAuthorization(c, admit, struct {
					Original json.RawMessage             `json:"erasure_original_candidate"`
					Cost     erasureBasisPublicationCost `json:"erasure_basis_publication_cost"`
				}{originalCandidate, cost})
			},
			policyAdmission: admit, maxProjectionRows: 65536, maxProjectionBytes: 64 << 20,
		})
	}); err != nil {
		return receipt, g.contextError(err)
	}
	if previousFingerprint == "" {
		var sequence, epoch int64
		var hash, core string
		err = g.tx.QueryRowContext(work, `SELECT sequence,commit_hash,source_epoch,core_id FROM erasure_basis_commits ORDER BY sequence DESC LIMIT 1`).Scan(&sequence, &hash, &epoch, &core)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return receipt, g.contextError(err)
		}
		if err == nil {
			if sequence < 1 || !validSHA256(hash) || epoch != p.snapshot.Epoch || core != r.CoreID {
				return receipt, errErasureOriginalUnavailable
			}
			issuanceContext := work
			if err = g.conn.Raw(func(raw any) error {
				adapter, ok := raw.(*leaseSQLiteConn)
				if !ok || adapter.basisOwner == nil || adapter.basisOwner.claim != claim || adapter.basisOwner.beforeNativeWrite() != nil {
					return errErasureBasisDriverEnrollment
				}
				issuanceContext = context.WithValue(work, erasureOriginalInsertKey{}, adapter.basisOwner)
				return nil
			}); err != nil {
				return receipt, err
			}
			if _, err = persistErasureOriginalAttempt(issuanceContext, g.tx, principal, p, *r, original, sequence, hash, current, admit); err != nil {
				return receipt, g.contextError(err)
			}
		}
		if err = erasurePublish(work, g.tx, principal, fingerprint, *r, closure); err != nil {
			return receipt, g.contextError(err)
		}
		p.access = p.access.advanced()
	}
	if err = knowledgeFault("erasure_before_commit"); err != nil {
		return receipt, err
	}
	if err = current(); err != nil {
		return receipt, err
	}
	if err = g.commit(); err != nil {
		return receipt, err
	}
	if err = g.close(); err != nil {
		return receipt, err
	}
	if err = owner(g.parent, principal); err != nil {
		return receipt, err
	}
	if err = p.access.current(g.parent, s.db, g); err != nil {
		return receipt, err
	}
	return *r, nil
}

func erasurePublish(ctx context.Context, tx *sql.Tx, principal, fingerprint string, r domain.ErasureReceipt, c erasureClosure) error {
	for _, target := range r.Targets {
		var err error
		if target.Kind == "source_root" {
			_, err = tx.ExecContext(ctx, `INSERT INTO erasure_source_roots VALUES(?,?,?,?)`, r.ReceiptID, target.ID, target.ID, target.ExpectedRevision)
		} else if target.Kind == "working_context" {
			_, err = tx.ExecContext(ctx, `INSERT INTO erasure_working_context_roots VALUES(?,?,?)`, r.ReceiptID, target.ID, target.ExpectedRevision)
		} else if target.Kind == "procedure" {
			_, err = tx.ExecContext(ctx, `INSERT INTO erasure_procedure_roots VALUES(?,?,?)`, r.ReceiptID, target.ID, target.ExpectedRevision)
		} else {
			_, err = tx.ExecContext(ctx, `INSERT INTO erasure_atom_roots VALUES(?,?,?)`, r.ReceiptID, target.ID, target.ExpectedRevision)
		}
		if err != nil {
			return err
		}
	}
	for _, subject := range c.Authorities {
		scopes := subject.Scopes
		if scopes == nil {
			scopes = []string{}
		}
		raw, err := json.Marshal(scopes)
		if err != nil {
			return err
		}
		if _, err = tx.ExecContext(ctx, `INSERT INTO erasure_authorities VALUES(?,?,?,?,?,?)`, r.ReceiptID, subject.Kind, subject.ID, subject.Revision, string(raw), subject.BindingHash); err != nil {
			return err
		}
	}
	for _, object := range c.Objects {
		if _, err := tx.ExecContext(ctx, `INSERT INTO erasure_objects VALUES(?,?,?,?,?)`, r.ReceiptID, object.Kind, object.ID, object.Revision, object.BindingHash); err != nil {
			return err
		}
	}
	for _, edge := range c.Edges {
		if _, err := tx.ExecContext(ctx, `INSERT INTO erasure_edges VALUES(?,?,?,?,?,?,?)`, r.ReceiptID, edge.From.Kind, edge.From.ID, edge.From.Revision, edge.To.Kind, edge.To.ID, edge.To.Revision); err != nil {
			return err
		}
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO erasure_gc(receipt_id,revision,phase,cursor_kind,cursor_key,payload_rows_done,payload_bytes_removed,pending_reason,updated_at)
	 VALUES(?,1,'payloads','','',0,0,'none',?)`, r.ReceiptID, r.RecordedAt.UnixMicro()); err != nil {
		return err
	}
	// The seal trigger advances exactly this transaction's policy epoch.
	_, err := tx.ExecContext(ctx, `INSERT INTO erasure_receipts(sequence,receipt_id,core_id,version,policy_id,policy_version,principal,command_id,
	 command_fingerprint,target_count,object_count,edge_count,closure_fingerprint,policy_epoch,recorded_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
		r.Sequence, r.ReceiptID, r.CoreID, r.Version, r.PolicyID, r.PolicyVersion, principal, r.CommandID, fingerprint, len(r.Targets), r.ObjectCount, r.EdgeCount, r.ClosureFingerprint, r.PolicyEpoch, r.RecordedAt.UnixMicro())
	return err
}
