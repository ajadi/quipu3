package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"slices"
	"strings"

	"github.com/ajadi/quipu3/internal/consolidation"
	"github.com/ajadi/quipu3/internal/domain"
	"github.com/ajadi/quipu3/internal/maintenance"
	"github.com/ajadi/quipu3/internal/scopepolicy"
)

type consolidationSelection struct {
	Principal, ID, Fingerprint, Namespace, Selector, Request, Receipt, Digest string
}

func selectionDigest(r consolidationSelection) string {
	r.Digest = ""
	raw, _ := json.Marshal(r)
	return knowledgeHash(raw)
}

func consolidationSelectionLoad(ctx context.Context, tx *sql.Tx, principal, id string) (consolidationSelection, error) {
	var r consolidationSelection
	if err := erasureIdentityAvailable(ctx, tx, "consolidation_selection", erasureConsolidationID(principal, "selection", id)); err != nil {
		return r, err
	}
	err := tx.QueryRowContext(ctx, `SELECT principal,selection_id,fingerprint,namespace,selector,request,receipt,receipt_digest FROM consolidation_selections WHERE principal=? AND selection_id=?`, principal, id).Scan(&r.Principal, &r.ID, &r.Fingerprint, &r.Namespace, &r.Selector, &r.Request, &r.Receipt, &r.Digest)
	return r, err
}

func selectionReceipt(r consolidationSelection) (consolidation.SelectionReceipt, error) {
	var receipt consolidation.SelectionReceipt
	if r.Digest != selectionDigest(r) || consolidation.Decode([]byte(r.Receipt), &receipt) != nil || receipt.Operation != consolidation.SelectionOperation || receipt.ID != r.ID {
		return receipt, maintenanceUnavailable()
	}
	return receipt, nil
}

// Selected plans additionally depend on the current composition of every group.
// Legacy plans have no selection record and retain their original contract.
func selectedConsolidationCurrent(ctx context.Context, tx *sql.Tx, principal, id string) error {
	r, err := consolidationSelectionLoad(ctx, tx, principal, id)
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	receipt, err := selectionReceipt(r)
	if err != nil || receipt.Plan == nil || receipt.Plan.ID != id || len(receipt.Changed) == 0 || len(receipt.Changed) != len(receipt.Plan.Groups) {
		return maintenance.ErrDependencyChanged
	}
	for _, group := range receipt.Plan.Groups {
		var current string
		if err = tx.QueryRowContext(ctx, `SELECT consolidation_id FROM consolidation_group_heads WHERE principal=? AND namespace=? AND group_id=?`, principal, r.Namespace, group.ID).Scan(&current); err != nil || current != id || !slices.Contains(receipt.Changed, group.ID) {
			return maintenance.ErrDependencyChanged
		}
	}
	return nil
}

func selectionCanonical(selector *scopepolicy.Selector) *scopepolicy.Selector {
	if selector == nil {
		return nil
	}
	copy := *selector
	copy.RelatedScopes = slices.Clone(selector.RelatedScopes)
	slices.Sort(copy.RelatedScopes)
	return &copy
}

func canonicalSelectionGroup(group consolidation.Group) consolidation.Group {
	group.Sources = slices.Clone(group.Sources)
	slices.SortFunc(group.Sources, func(a, b consolidation.Source) int {
		if a.Kind != b.Kind {
			return strings.Compare(a.Kind, b.Kind)
		}
		if a.ID != b.ID {
			return strings.Compare(a.ID, b.ID)
		}
		return a.Version - b.Version
	})
	return group
}

func selectionCapacity(ctx context.Context, tx *sql.Tx, principal string, newHeads int) error {
	for _, table := range []string{"consolidation_selections", "consolidation_group_heads"} {
		add := 1
		if table == "consolidation_group_heads" {
			add = newHeads
		}
		var owner, total int
		if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM (SELECT 1 FROM `+table+` WHERE principal=? LIMIT 1000)`, principal).Scan(&owner); err != nil {
			return err
		}
		if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM (SELECT 1 FROM `+table+` LIMIT 10000)`).Scan(&total); err != nil {
			return err
		}
		if owner+add > 1000 || total+add > 10000 {
			return knowledgeSaturated()
		}
	}
	return nil
}

func (s *Store) SelectConsolidation(parent context.Context, principal string, selector *scopepolicy.Selector, q consolidation.SelectionRequest, registry *maintenance.Registry, admit scopepolicy.Admission) (consolidation.SelectionReceipt, error) {
	var zero consolidation.SelectionReceipt
	if err := consolidation.ValidateSelection(q); err != nil {
		return zero, err
	}
	if registry == nil || admit == nil {
		return zero, domain.Invalid("consolidation selection admission and registry required")
	}
	selector = selectionCanonical(selector)
	intent, hash, err := knowledgeRequest(principal, selector, "consolidation_select", q)
	if err != nil {
		return zero, err
	}
	ctx, cancel := knowledgeContext(parent)
	defer cancel()
	s.authority.Lock()
	defer s.authority.Unlock()
	g, err := s.beginLeaseTransaction(ctx)
	if err != nil {
		return zero, err
	}
	defer g.close()
	// Authenticate the entire request before returning even unchanged/pending metadata.
	_, decision, err := s.consolidationAuthority(ctx, g.tx, principal, selector, q.Plan(), registry, false, "write")
	if err != nil {
		return zero, err
	}
	access := &authorizedAccess{store: s, decision: decision}
	if err = access.currentUsing(ctx, g.tx); err != nil {
		return zero, err
	}
	old, err := consolidationSelectionLoad(ctx, g.tx, principal, q.ID)
	if err == nil {
		if old.Fingerprint != hash {
			return zero, domain.Fail("conflict", "consolidation selection changed")
		}
		receipt, e := selectionReceipt(old)
		if e != nil {
			return zero, e
		}
		if _, e = g.arm(decision.ExpiresAt); e != nil {
			return zero, e
		}
		return receipt, g.check()
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return zero, err
	}
	if _, err = consolidationLoad(ctx, g.tx, principal, q.ID); err == nil {
		return zero, domain.Fail("conflict", "consolidation identity already used")
	} else if !errors.Is(err, sql.ErrNoRows) {
		return zero, err
	}
	namespaceRaw, _ := json.Marshal(struct {
		Selector *scopepolicy.Selector
		Handler  string
	}{selector, q.Handler.ID})
	namespace := knowledgeHash(namespaceRaw)
	receipt := consolidation.SelectionReceipt{Operation: consolidation.SelectionOperation, ID: q.ID, Changed: []string{}, Unchanged: []string{}, Pending: []consolidation.PendingGroup{}}
	plan := q.Plan()
	plan.Groups = []consolidation.Group{}
	fingerprints := map[string]string{}
	newHeads := 0
	for _, group := range q.Groups {
		r := q.Plan()
		r.ID = "selection-group"
		r.Groups = []consolidation.Group{canonicalSelectionGroup(group)}
		input, _, e := s.consolidationAuthority(ctx, g.tx, principal, selector, r, registry, false, "write")
		if e != nil {
			return zero, e
		}
		fingerprints[group.ID] = input.Request.DependencyToken
		var fingerprint, id string
		e = g.tx.QueryRowContext(ctx, `SELECT fingerprint,consolidation_id FROM consolidation_group_heads WHERE principal=? AND namespace=? AND group_id=?`, principal, namespace, group.ID).Scan(&fingerprint, &id)
		if errors.Is(e, sql.ErrNoRows) {
			newHeads++
		} else if e != nil {
			return zero, e
		} else if fingerprint == input.Request.DependencyToken {
			p, e := consolidationLoad(ctx, g.tx, principal, id)
			if e != nil || p.Digest != consolidationDigest(p) {
				return zero, maintenanceUnavailable()
			}
			if p.CandidateDigest.Valid {
				receipt.Unchanged = append(receipt.Unchanged, group.ID)
				continue
			}
			var state string
			e = g.tx.QueryRowContext(ctx, `SELECT state FROM maintenance_jobs WHERE job_id=? AND principal=?`, p.Job, principal).Scan(&state)
			if e != nil && !errors.Is(e, sql.ErrNoRows) {
				return zero, e
			}
			if e == nil && (state == "pending" || state == "running") && selectedConsolidationCurrent(ctx, g.tx, principal, id) == nil {
				receipt.Pending = append(receipt.Pending, consolidation.PendingGroup{GroupID: group.ID, ID: id, JobID: p.Job})
				continue
			}
		}
		plan.Groups = append(plan.Groups, group)
		receipt.Changed = append(receipt.Changed, group.ID)
	}
	if err = selectionCapacity(ctx, g.tx, principal, newHeads); err != nil {
		return zero, err
	}
	if len(plan.Groups) > 0 {
		input, active, e := s.consolidationAuthority(ctx, g.tx, principal, selector, plan, registry, true, "write")
		if e != nil {
			return zero, e
		}
		plan = input.Request
		if active.ExpiresAt.Before(decision.ExpiresAt) {
			decision.ExpiresAt = active.ExpiresAt
		}
	}
	ctx, err = g.arm(decision.ExpiresAt)
	if err != nil {
		return zero, err
	}
	access.decision = decision
	if err = admitAuthorization(ctx, admit, json.RawMessage(intent)); err != nil {
		return zero, err
	}
	if len(plan.Groups) > 0 {
		planIntent, planHash, e := knowledgeRequest(principal, selector, "consolidate", plan)
		if e != nil {
			return zero, e
		}
		job, e := s.enqueueConsolidationInTx(ctx, g, principal, selector, plan, registry, admit, planIntent, planHash)
		if e != nil {
			return zero, e
		}
		receipt.Plan, receipt.JobID = &plan, job.JobID
		for _, group := range plan.Groups {
			head := struct{ Principal, Namespace, Group, Fingerprint, Plan string }{principal, namespace, group.ID, fingerprints[group.ID], plan.ID}
			if e = admitAuthorization(ctx, admit, head); e != nil {
				return zero, e
			}
			if _, e = g.tx.ExecContext(ctx, `INSERT INTO consolidation_group_heads(principal,namespace,group_id,fingerprint,consolidation_id) VALUES(?,?,?,?,?) ON CONFLICT(principal,namespace,group_id) DO UPDATE SET fingerprint=excluded.fingerprint,consolidation_id=excluded.consolidation_id`, head.Principal, head.Namespace, head.Group, head.Fingerprint, head.Plan); e != nil {
				return zero, e
			}
		}
	}
	raw, _ := json.Marshal(receipt)
	req, _ := json.Marshal(q)
	sel, _ := json.Marshal(selector)
	row := consolidationSelection{Principal: principal, ID: q.ID, Fingerprint: hash, Namespace: namespace, Selector: string(sel), Request: string(req), Receipt: string(raw)}
	row.Digest = selectionDigest(row)
	if err = admitAuthorization(ctx, admit, row); err != nil {
		return zero, err
	}
	if err = access.currentUsing(ctx, g.tx); err != nil {
		return zero, err
	}
	if _, err = g.tx.ExecContext(ctx, `INSERT INTO consolidation_selections(principal,selection_id,fingerprint,namespace,selector,request,receipt,receipt_digest) VALUES(?,?,?,?,?,?,?,?)`, row.Principal, row.ID, row.Fingerprint, row.Namespace, row.Selector, row.Request, row.Receipt, row.Digest); err != nil {
		return zero, err
	}
	if err = knowledgeFault("consolidation_selection_before_commit"); err != nil {
		return zero, err
	}
	if err = g.commit(); err != nil {
		return zero, err
	}
	if err = knowledgeFault("consolidation_selection_after_commit"); err != nil {
		return zero, err
	}
	return receipt, nil
}
