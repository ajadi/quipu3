package store

import (
	"context"
	"errors"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/ajadi/quipu3/internal/domain"
	"github.com/ajadi/quipu3/internal/memoryquery"
	"github.com/ajadi/quipu3/internal/scopepolicy"
)

const memoryQueryMetadataLimit = 4096

type memoryQueryCandidate struct {
	source knowledgeSource
	labels []string
}

// DeliverMemoryQuery executes the baseline only. It never infers categorical
// truth, treats an Assertion as accepted Knowledge, or invokes a model provider.
func (s *Store) DeliverMemoryQuery(parent context.Context, principal string, request memoryquery.Request, sink func(context.Context, []byte) error) (retErr error) {
	return s.deliverMemoryQuery(parent, principal, request, sink, nil)
}

func (s *Store) deliverMemoryQuery(parent context.Context, principal string, request memoryquery.Request, sink func(context.Context, []byte) error, client *clientNotesQuery) (retErr error) {
	if err := request.Validate(); err != nil {
		return err
	}
	if sink == nil {
		return domain.Invalid("publication sink is required")
	}
	ctx, cancel := context.WithTimeout(parent, time.Duration(request.Budget.Milliseconds)*time.Millisecond)
	defer cancel()
	workContext := ctx
	var expiry time.Time
	defer func() {
		retErr = knowledgeFailure(parent, workContext, expiry, retErr)
		s.recordAuthorizationDenial(retErr)
	}()
	selector := request.AuthoritySelector()
	if err := s.authority.RLockContext(ctx); err != nil {
		return err
	}
	defer s.authority.RUnlock()
	transaction, err := s.beginLeaseTransaction(ctx)
	if err != nil {
		return err
	}
	defer transaction.close()
	tx := transaction.tx
	snapshot, access, err := s.memoryQueryAuthority(ctx, tx, principal, &selector, client)
	if err != nil {
		return err
	}
	expiry = access.expires
	ctx, err = transaction.arm(expiry)
	if err != nil {
		return err
	}
	var payload []byte
	if client == nil {
		payload, err = baselineMemoryQuery(ctx, transaction, principal, selector, snapshot, access, request)
	} else {
		payload, err = reportedNotesQuery(ctx, transaction.tx, client, selector, snapshot, access, request)
	}
	if err != nil {
		return err
	}
	for _, original := range access.decisions {
		if err = original.currentUsing(ctx, tx); err != nil {
			return err
		}
	}
	if client != nil {
		current, err := s.validClientGrant(ctx, tx, client.token, client.project, "read", time.Now().UTC())
		if err != nil {
			return err
		}
		if current.ID != client.grant.ID || current.Revision != client.grant.Revision {
			return domain.Fail("policy_rejected", "client notes grant changed")
		}
	}
	if err = transaction.check(); err != nil {
		return err
	}
	if err = sink(ctx, payload); err != nil {
		return err
	}
	return transaction.check()
}

func baselineMemoryQuery(ctx context.Context, transaction *leaseTransaction, principal string, selector scopepolicy.Selector, snapshot scopepolicy.Snapshot, access knowledgeAccess, request memoryquery.Request) ([]byte, error) {
	tx := transaction.tx
	// This scan reads scalar identity/version metadata only. Protected payloads
	// are loaded only after all root memberships, lifecycle and erasure checks.
	rows, err := tx.QueryContext(ctx, "SELECT assertion_id,current_version FROM assertions ORDER BY assertion_id LIMIT ?", memoryQueryMetadataLimit+1)
	if err != nil {
		return nil, err
	}
	var refs []domain.KnowledgeSource
	for rows.Next() {
		var ref domain.KnowledgeSource
		ref.Role = "substantive"
		if err = rows.Scan(&ref.AssertionID, &ref.Version); err != nil {
			rows.Close()
			return nil, err
		}
		refs = append(refs, ref)
	}
	err = rows.Err()
	rows.Close()
	if err != nil {
		return nil, err
	}
	if len(refs) > memoryQueryMetadataLimit {
		return nil, domain.Fail("not_available", "Memory query metadata ceiling reached")
	}
	candidates := []memoryQueryCandidate{}
	exhausted := false
	for _, ref := range refs {
		if err = transaction.check(); err != nil {
			return nil, err
		}
		info, e := knowledgeLoadSource(ctx, tx, ref)
		if e != nil {
			// Integrity failures never fall back to stale text.
			return nil, e
		}
		if info.withdrawn || info.retracted || info.retention != nil || info.lifecycle != nil && info.lifecycle.Operation == "expire" {
			continue
		}
		sealed := false
		for _, root := range []struct{ kind, id string }{{"assertion", ref.AssertionID}, {"evidence", info.evidence}} {
			if e := erasureIdentityAvailable(ctx, tx, root.kind, root.id); e != nil {
				var failure *domain.Error
				if !errors.As(e, &failure) || failure.Code != "not_found" {
					return nil, e
				}
				sealed = true
			}
		}
		if sealed {
			continue
		}
		allowed := true
		var labels []string
		for _, root := range []struct{ id, scopes string }{{ref.AssertionID, info.founding}, {info.evidence, info.scopes}} {
			object, e := provenanceObject(root.id, root.scopes)
			if e != nil {
				return nil, e
			}
			snapshot.Objects[root.id] = object
			for _, original := range access.decisions {
				decision, e := snapshot.Resolve(principal, &selector, original.decision.Operation, original.decision.IssuedAt)
				if e != nil {
					return nil, e
				}
				permission, exists := decision.Permissions[root.id]
				if !exists || permission.ProvenanceState != "available" || len(permission.Witnesses) == 0 {
					allowed = false
				}
				if original.decision.Operation == "get" {
					for _, witness := range permission.Witnesses {
						labels = append(labels, witness.Scope)
					}
				}
			}
			delete(snapshot.Objects, root.id)
		}
		if !allowed {
			continue
		}
		if len(candidates) == request.Budget.Candidates {
			exhausted = true
			break
		}
		slices.Sort(labels)
		candidates = append(candidates, memoryQueryCandidate{info, slices.Compact(labels)})
	}
	type match struct {
		item  memoryquery.Item
		exact bool
	}
	matches := []match{}
	needle := strings.ToLower(strings.TrimSpace(request.Text))
	for _, candidate := range candidates {
		if err = transaction.check(); err != nil {
			return nil, err
		}
		var text string
		// Entire immutable payload is returned, not a misleading excerpt or an
		// unlabelled accepted interpretation. Large items are withheld intact.
		err = tx.QueryRowContext(ctx, "SELECT json_extract(envelope,'$.payload') FROM intake_events WHERE receipt_id=? AND payload_state='original'", candidate.source.evidence).Scan(&text)
		if err != nil {
			return nil, err
		}
		id := candidate.source.ref.AssertionID
		exact := request.Text == id || request.Text == candidate.source.evidence
		if !exact && !strings.Contains(strings.ToLower(text), needle) {
			continue
		}
		if len(text) > 4096 {
			exhausted = true
			continue
		}
		matches = append(matches, match{memoryquery.Item{Source: memoryquery.Source{Kind: "assertion", ID: id, Version: candidate.source.ref.Version}, Text: text, WitnessLabels: candidate.labels, Category: "evidence"}, exact})
	}
	sort.SliceStable(matches, func(i, j int) bool {
		if matches[i].exact != matches[j].exact {
			return matches[i].exact
		}
		return matches[i].item.Source.ID < matches[j].item.Source.ID
	})
	response := memoryquery.Response{Operation: memoryquery.Operation, QueryID: request.QueryID, Items: []memoryquery.Item{}, Completeness: "incomplete", StopReason: "insufficient_evidence"}
	if len(matches) > request.Budget.Results {
		exhausted = true
		matches = matches[:request.Budget.Results]
	}
	for _, match := range matches {
		response.Items = append(response.Items, match.item)
	}
	if exhausted {
		response.StopReason = "budget_exhausted"
	}
	return response.Encode()
}
