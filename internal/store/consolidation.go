package store

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/ajadi/quipu3/internal/consolidation"
	"github.com/ajadi/quipu3/internal/domain"
	"github.com/ajadi/quipu3/internal/maintenance"
	"github.com/ajadi/quipu3/internal/scopepolicy"
)

type consolidationPlan struct {
	Principal, ID, Fingerprint, Selector, Request, Job, Digest string
	Candidate, CandidateDigest, Command, Application           sql.NullString
}

func consolidationDigest(p consolidationPlan) string {
	p.Digest = ""
	p.Candidate, p.CandidateDigest, p.Command, p.Application = sql.NullString{}, sql.NullString{}, sql.NullString{}, sql.NullString{}
	raw, _ := json.Marshal(p)
	return knowledgeHash(raw)
}
func consolidationLoad(ctx context.Context, tx *sql.Tx, p, id string) (consolidationPlan, error) {
	var r consolidationPlan
	if err := erasureIdentityAvailable(ctx, tx, "consolidation_plan", erasureConsolidationID(p, "plan", id)); err != nil {
		return r, err
	}
	// Stored selector and request are read only after the copy's erasure barrier.
	// Application.Valid is a presence flag, not hydrated application content.
	err := tx.QueryRowContext(ctx, `SELECT principal,consolidation_id,fingerprint,selector,request,job_id,plan_digest,NULL,candidate_digest,application_command,CASE WHEN application IS NOT NULL THEN '' ELSE NULL END FROM consolidation_plans WHERE principal=? AND consolidation_id=?`, p, id).Scan(&r.Principal, &r.ID, &r.Fingerprint, &r.Selector, &r.Request, &r.Job, &r.Digest, &r.Candidate, &r.CandidateDigest, &r.Command, &r.Application)
	return r, err
}
func consolidationQueue(selector *scopepolicy.Selector, input consolidation.Input) maintenance.Request {
	raw, _ := json.Marshal(input)
	r := maintenance.Request{Selector: selector, Scopes: input.Memberships, Handler: input.Request.Handler.ID, HandlerVersion: input.Request.Handler.Version, IdempotencyKey: "consolidation:" + input.Request.ID, DependencyToken: input.Request.DependencyToken, Input: raw}
	for _, original := range input.Originals {
		ref := maintenance.Source{Kind: "assertion", ID: original.Assertion.AssertionID, Revision: int64(original.Assertion.Version)}
		if !slices.Contains(r.Sources, ref) {
			r.Sources = append(r.Sources, ref)
		}
	}
	return r
}

// Metadata is resolved and every contributing scope authorized before source content is read.
// Policy configuration, rather than its object-write epoch, binds the dependency token.
func (s *Store) consolidationAuthority(ctx context.Context, tx *sql.Tx, principal string, selector *scopepolicy.Selector, r consolidation.Request, registry *maintenance.Registry, live bool, operation string) (consolidation.Input, scopepolicy.Decision, error) {
	input := consolidation.Input{Request: r, Originals: []consolidation.Original{}, Memberships: []string{}}
	var zero scopepolicy.Decision
	if !scopepolicy.Text(principal) || registry == nil {
		return input, zero, maintenanceUnavailable()
	}
	for _, source := range consolidation.Sources(r) {
		ref := domain.KnowledgeSource{AssertionID: source.ID, Version: source.Version, Role: "unknown"}
		if source.Kind == "evidence" {
			if source.Version != 1 {
				return input, zero, maintenanceUnavailable()
			}
			rows, err := tx.QueryContext(ctx, `SELECT a.assertion_id,a.current_version FROM assertions a JOIN assertion_versions v ON v.assertion_id=a.assertion_id AND v.version=a.current_version JOIN evidence_records e ON e.evidence_id=v.evidence_id WHERE v.evidence_id=? AND e.evidence_version=? ORDER BY a.assertion_id LIMIT 2`, source.ID, source.Version)
			if err != nil {
				return input, zero, err
			}
			count := 0
			for rows.Next() {
				count++
				if err = rows.Scan(&ref.AssertionID, &ref.Version); err != nil {
					break
				}
			}
			scanErr := rows.Err()
			rows.Close()
			if err != nil {
				return input, zero, err
			}
			if scanErr != nil {
				return input, zero, scanErr
			}
			if count != 1 {
				return input, zero, maintenanceUnavailable()
			}
		}
		info, err := knowledgeLoadSource(ctx, tx, ref)
		if err != nil || info.current != ref.Version {
			return input, zero, maintenanceUnavailable()
		}
		// New analysis requires an available original. Completed application ACKs
		// remain recoverable after retention and do not hydrate the source again.
		if live && (info.withdrawn || info.retracted || info.retention != nil || info.lifecycle != nil && info.lifecycle.Operation != "age") {
			return input, zero, maintenanceUnavailable()
		}
		members, err := knowledgeScopes(info.scopes)
		if err != nil {
			return input, zero, err
		}
		for _, scope := range members {
			if !slices.Contains(input.Memberships, scope) {
				input.Memberships = append(input.Memberships, scope)
			}
		}
		input.Originals = append(input.Originals, consolidation.Original{Source: source, Assertion: ref, Outcome: "unknown"})
	}
	if len(input.Memberships) < 1 || len(input.Memberships) > domain.MaxKnowledgeMembers {
		return input, zero, maintenanceUnavailable()
	}
	slices.Sort(input.Memberships)
	snapshot, revision, err := s.authorizationSnapshot(ctx, tx)
	if err != nil {
		return input, zero, err
	}
	decision, err := s.maintenanceAuthorityWithSnapshot(ctx, tx, principal, consolidationQueue(selector, input), operation, "get", time.Now().UTC(), &snapshot)
	if err != nil {
		return input, zero, err
	}
	// Only the process-owned registered consolidation adapter may analyze these sources.
	if live {
		capability, ok := registry.Live(r.Handler.ID, r.Handler.Version, input.Memberships, time.Now().UTC())
		h, typed := capability.Handler.(*consolidation.Handler)
		if !ok || !typed || h.Reference != r.Handler || h.Revision != r.ConfigurationRevision {
			return input, zero, maintenanceUnavailable()
		}
		if capability.ExpiresAt.Before(decision.ExpiresAt) {
			decision.ExpiresAt = capability.ExpiresAt
		}
	}
	prepared := input
	prepared.Request.DependencyToken = ""
	// Ordered request/source references and the exact selector are part of the binding.
	bound, _ := json.Marshal(struct {
		Principal string
		Selector  *scopepolicy.Selector
		Input     consolidation.Input
		Core      string
		Revision  int64
		Policy    scopepolicy.Configuration
		Scopes    map[string]bool
	}{principal, selector, prepared, snapshot.CoreID, revision, snapshot.Policy, snapshot.Scopes})
	input.Request.DependencyToken = knowledgeHash(bound)
	if r.DependencyToken != "" && r.DependencyToken != input.Request.DependencyToken {
		return input, zero, domain.Fail("conflict", "consolidation dependencies changed")
	}
	return input, decision, nil
}

func (s *Store) consolidationOriginals(ctx context.Context, tx *sql.Tx, input *consolidation.Input) error {
	for i := range input.Originals {
		o := &input.Originals[i]
		var raw, interpretation string
		if err := tx.QueryRowContext(ctx, `SELECT i.envelope,v.interpretation FROM assertion_versions v JOIN intake_events i ON i.receipt_id=v.evidence_id WHERE v.assertion_id=? AND v.version=?`, o.Assertion.AssertionID, o.Assertion.Version).Scan(&raw, &interpretation); err != nil {
			return maintenanceUnavailable()
		}
		text, details, envelope, payload, ok := intakeOriginalParts(raw)
		if !ok {
			return maintenanceUnavailable()
		}
		o.Text = text
		// Preserve qualified context along with the full statement, without interpreting it as authority.
		if len(details) != 0 {
			o.Text = strings.Join(details, "\n") + "\n\n" + o.Text
		}
		if envelope.EventType == "worker.result/1" {
			var status string
			_ = json.Unmarshal(payload["status"], &status)
			if status == "succeeded" {
				o.Outcome = "successful"
			}
			if status == "failed" {
				o.Outcome = "failed"
			}
		}
		if interpretation != "" {
			o.Text += "\n\nCurrent interpretation:\n" + interpretation
		}
	}
	raw, _ := json.Marshal(input)
	if len(raw) > maintenance.MaxInputBytes {
		return maintenanceUnavailable()
	}
	_, err := consolidation.Build(*input, nil)
	return err
}

func (s *Store) PrepareConsolidation(parent context.Context, principal string, selector *scopepolicy.Selector, r consolidation.Request, registry *maintenance.Registry) (consolidation.Request, error) {
	var zero consolidation.Request
	if err := consolidation.ValidateRequest(r, false); err != nil {
		return zero, err
	}
	ctx, cancel := knowledgeContext(parent)
	defer cancel()
	s.authority.RLock()
	defer s.authority.RUnlock()
	g, err := s.beginLeaseTransaction(ctx)
	if err != nil {
		return zero, err
	}
	defer g.close()
	input, decision, err := s.consolidationAuthority(ctx, g.tx, principal, selector, r, registry, true, "write")
	if err != nil {
		return zero, err
	}
	ctx, err = g.arm(decision.ExpiresAt)
	if err != nil {
		return zero, err
	}
	access := &authorizedAccess{store: s, decision: decision}
	if err = access.currentUsing(ctx, g.tx); err != nil {
		return zero, err
	}
	if err = s.consolidationOriginals(ctx, g.tx, &input); err != nil {
		return zero, err
	}
	if err = access.currentUsing(ctx, g.tx); err != nil {
		return zero, err
	}
	if err = g.check(); err != nil {
		return zero, err
	}
	return input.Request, nil
}

func (s *Store) EnqueueConsolidation(parent context.Context, principal string, selector *scopepolicy.Selector, r consolidation.Request, registry *maintenance.Registry, admit scopepolicy.Admission) (consolidation.Receipt, error) {
	var zero consolidation.Receipt
	if err := consolidation.ValidateRequest(r, true); err != nil {
		return zero, err
	}
	if admit == nil || registry == nil {
		return zero, domain.Invalid("consolidation admission and registry required")
	}
	intent, hash, err := knowledgeRequest(principal, selector, "consolidate", r)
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
	receipt, err := s.enqueueConsolidationInTx(ctx, g, principal, selector, r, registry, admit, intent, hash)
	if err != nil || receipt.Status == "duplicate" {
		return receipt, err
	}
	if err = knowledgeFault("consolidation_enqueue_before_commit"); err != nil {
		return zero, err
	}
	if err = g.commit(); err != nil {
		return zero, err
	}
	if err = knowledgeFault("consolidation_enqueue_after_commit"); err != nil {
		return zero, err
	}
	return receipt, nil
}

// Shared with selection so a receipt, group heads and its queue admission have
// one durable boundary. The caller owns the authority lock and transaction.
func (s *Store) enqueueConsolidationInTx(ctx context.Context, g *leaseTransaction, principal string, selector *scopepolicy.Selector, r consolidation.Request, registry *maintenance.Registry, admit scopepolicy.Admission, intent []byte, hash string) (consolidation.Receipt, error) {
	var zero consolidation.Receipt
	old, err := consolidationLoad(ctx, g.tx, principal, r.ID)
	exists := err == nil
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return zero, err
	}
	input, decision, err := s.consolidationAuthority(ctx, g.tx, principal, selector, r, registry, !exists, "write")
	if err != nil {
		return zero, err
	}
	if g.ctx == nil {
		ctx, err = g.arm(decision.ExpiresAt)
		if err != nil {
			return zero, err
		}
	} else {
		if g.expires.After(decision.ExpiresAt) {
			return zero, domain.Fail("policy_rejected", "consolidation authorization changed")
		}
		ctx = g.ctx
	}
	access := &authorizedAccess{store: s, decision: decision}
	if err = access.currentUsing(ctx, g.tx); err != nil {
		return zero, err
	}
	if exists {
		if old.Digest != consolidationDigest(old) {
			return zero, maintenanceUnavailable()
		}
		if old.Fingerprint != hash {
			return zero, domain.Fail("conflict", "consolidation request changed")
		}
		return consolidation.Receipt{Operation: consolidation.Operation, ID: r.ID, Status: "duplicate", JobID: old.Job}, g.check()
	}
	// A selection that skipped or reused all groups still reserves its ID.
	// Selection's own enqueue runs before that receipt is inserted.
	if _, err = consolidationSelectionLoad(ctx, g.tx, principal, r.ID); err == nil {
		return zero, domain.Fail("conflict", "consolidation identity already used by selection")
	} else if !errors.Is(err, sql.ErrNoRows) {
		return zero, err
	}
	var owner, total int
	if err = g.tx.QueryRowContext(ctx, `SELECT count(*) FROM (SELECT 1 FROM consolidation_plans WHERE principal=? LIMIT 1000)`, principal).Scan(&owner); err != nil {
		return zero, err
	}
	if err = g.tx.QueryRowContext(ctx, `SELECT count(*) FROM (SELECT 1 FROM consolidation_plans LIMIT 10000)`).Scan(&total); err != nil {
		return zero, err
	}
	if owner >= 1000 || total >= 10000 {
		return zero, knowledgeSaturated()
	}
	if err = s.consolidationOriginals(ctx, g.tx, &input); err != nil {
		return zero, err
	}
	if err = admitAuthorization(ctx, admit, json.RawMessage(intent)); err != nil {
		return zero, err
	}
	job, _, err := s.enqueueMaintenanceDecisionInTx(ctx, g.tx, principal, consolidationQueue(selector, input), registry, admit, time.Now().UTC(), time.Now().UTC())
	if err != nil {
		return zero, err
	}
	sel, _ := json.Marshal(selector)
	req, _ := json.Marshal(r)
	row := consolidationPlan{Principal: principal, ID: r.ID, Fingerprint: hash, Selector: string(sel), Request: string(req), Job: job.JobID}
	row.Digest = consolidationDigest(row)
	if err = admitAuthorization(ctx, admit, row); err != nil {
		return zero, err
	}
	if err = access.currentUsing(ctx, g.tx); err != nil {
		return zero, err
	}
	if _, err = g.tx.ExecContext(ctx, `INSERT INTO consolidation_plans(principal,consolidation_id,fingerprint,selector,request,job_id,plan_digest) VALUES(?,?,?,?,?,?,?)`, principal, r.ID, hash, row.Selector, row.Request, row.Job, row.Digest); err != nil {
		return zero, err
	}
	return consolidation.Receipt{Operation: consolidation.Operation, ID: r.ID, Status: "queued", JobID: job.JobID}, nil
}

func consolidationDecodePlan(p consolidationPlan) (consolidation.Request, *scopepolicy.Selector, error) {
	var r consolidation.Request
	var selector *scopepolicy.Selector
	if p.Digest != consolidationDigest(p) || consolidation.Decode([]byte(p.Request), &r) != nil || consolidation.ValidateRequest(r, true) != nil || r.ID != p.ID || json.Unmarshal([]byte(p.Selector), &selector) != nil {
		return r, nil, maintenanceUnavailable()
	}
	return r, selector, nil
}

// Called by shared worker claim/completion; source corrections and configuration changes cancel.
func (s *Store) consolidationJobCurrent(ctx context.Context, tx *sql.Tx, j maintenanceRow, registry *maintenance.Registry) error {
	var id string
	err := tx.QueryRowContext(ctx, `SELECT consolidation_id FROM consolidation_plans WHERE job_id=? AND principal=?`, j.ID, j.Principal).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	p, err := consolidationLoad(ctx, tx, j.Principal, id)
	if err != nil {
		return err
	}
	r, selector, err := consolidationDecodePlan(p)
	if err != nil {
		return maintenance.ErrDependencyChanged
	}
	if err = selectedConsolidationCurrent(ctx, tx, j.Principal, id); err != nil {
		return maintenance.ErrDependencyChanged
	}
	current, decision, err := s.consolidationAuthority(ctx, tx, j.Principal, selector, r, registry, true, "write")
	if err != nil {
		return maintenance.ErrDependencyChanged
	}
	var input consolidation.Input
	if consolidation.Decode([]byte(j.Input), &input) != nil {
		return maintenance.ErrDependencyChanged
	}
	work, cancel := context.WithDeadline(ctx, decision.ExpiresAt)
	defer cancel()
	if err = knowledgeFault("consolidation_before_body"); err != nil {
		return maintenance.ErrDependencyChanged
	}
	access := &authorizedAccess{store: s, decision: decision}
	if err = access.currentUsing(work, tx); err != nil {
		return maintenance.ErrDependencyChanged
	}
	if err = s.consolidationOriginals(work, tx, &current); err != nil {
		return maintenance.ErrDependencyChanged
	}
	if err = access.currentUsing(work, tx); err != nil {
		return maintenance.ErrDependencyChanged
	}
	a, _ := json.Marshal(input)
	b, _ := json.Marshal(current)
	stored, err := j.request()
	if err != nil || string(a) != string(b) {
		return maintenance.ErrDependencyChanged
	}
	_, a, err = canonicalMaintenance(stored)
	if err != nil || maintenanceFingerprint(a) != j.Fingerprint {
		return maintenance.ErrDependencyChanged
	}
	_, b, err = canonicalMaintenance(consolidationQueue(selector, current))
	if err != nil || string(a) != string(b) {
		return maintenance.ErrDependencyChanged
	}
	return nil
}

// Validation has no durable effects. Invalid provider output follows the shared bounded retry path.
func validateConsolidationResult(ctx context.Context, tx *sql.Tx, j maintenanceRow, output json.RawMessage) error {
	var exists int
	if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM consolidation_plans WHERE job_id=? AND principal=?`, j.ID, j.Principal).Scan(&exists); err != nil || exists == 0 {
		return err
	}
	var input consolidation.Input
	if consolidation.Decode([]byte(j.Input), &input) != nil {
		return domain.Invalid("invalid consolidation input")
	}
	_, err := consolidation.ValidateResult(input, output)
	return err
}

// The caller validated output; admission errors abort completion rather than persist a retry.
func (s *Store) retainConsolidationResult(ctx context.Context, tx *sql.Tx, j maintenanceRow, output json.RawMessage, admit scopepolicy.Admission) error {
	var id string
	err := tx.QueryRowContext(ctx, `SELECT consolidation_id FROM consolidation_plans WHERE job_id=? AND principal=?`, j.ID, j.Principal).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	candidate := struct {
		Action, Principal, ID, Job, Digest string
		Result                             json.RawMessage
	}{"retain_consolidation", j.Principal, id, j.ID, knowledgeHash(output), output}
	if err = admitAuthorization(ctx, admit, candidate); err != nil {
		return err
	}
	updated, err := tx.ExecContext(ctx, `UPDATE consolidation_plans SET candidate=?,candidate_digest=? WHERE principal=? AND consolidation_id=? AND candidate IS NULL`, string(output), candidate.Digest, j.Principal, id)
	if err != nil {
		return err
	}
	if n, err := updated.RowsAffected(); err != nil || n != 1 {
		return maintenanceUnavailable()
	}
	return nil
}

func (s *Store) DeliverConsolidation(parent context.Context, principal, id string, registry *maintenance.Registry, sink func([]byte) error) error {
	if sink == nil {
		return domain.Invalid("consolidation sink required")
	}
	ctx, cancel := knowledgeContext(parent)
	defer cancel()
	s.authority.RLock()
	defer s.authority.RUnlock()
	g, err := s.beginLeaseTransaction(ctx)
	if err != nil {
		return err
	}
	defer g.close()
	p, err := consolidationLoad(ctx, g.tx, principal, id)
	if err != nil {
		return maintenanceUnavailable()
	}
	r, selector, err := consolidationDecodePlan(p)
	if err != nil {
		return err
	}
	input, decision, err := s.consolidationAuthority(ctx, g.tx, principal, selector, r, registry, true, "get")
	if err != nil {
		return maintenanceUnavailable()
	}
	ctx, err = g.arm(decision.ExpiresAt)
	if err != nil {
		return err
	}
	access := &authorizedAccess{store: s, decision: decision}
	if err = access.currentUsing(ctx, g.tx); err != nil {
		return err
	}
	if err = selectedConsolidationCurrent(ctx, g.tx, principal, id); err != nil {
		return maintenanceUnavailable()
	}
	if err = s.consolidationOriginals(ctx, g.tx, &input); err != nil {
		return err
	}
	var candidate string
	var digest string
	if err = g.tx.QueryRowContext(ctx, `SELECT candidate,candidate_digest FROM consolidation_plans WHERE principal=? AND consolidation_id=? AND candidate IS NOT NULL`, principal, id).Scan(&candidate, &digest); err != nil || knowledgeHash([]byte(candidate)) != digest {
		return maintenanceUnavailable()
	}
	result, err := consolidation.ValidateResult(input, []byte(candidate))
	if err != nil {
		return maintenanceUnavailable()
	}
	result.JobID = p.Job
	raw, _ := json.Marshal(result)
	if len(raw) > maintenance.MaxResultBytes {
		return maintenanceUnavailable()
	}
	if err = access.currentUsing(ctx, g.tx); err != nil {
		return err
	}
	if err = g.check(); err != nil {
		return err
	}
	if err = sink(raw); err != nil {
		return g.contextError(err)
	}
	if err = g.check(); err != nil {
		return err
	}
	return access.currentUsing(ctx, g.tx)
}

// Deterministic internal identities make an atomic application reproducible across lost ACKs.
func consolidationIdentity(principal, id, command, purpose string) string {
	raw, _ := json.Marshal([]string{principal, id, command, purpose})
	sum := sha256.Sum256(raw)
	b := sum[:16]
	b[6] = (b[6] & 15) | 0x50
	b[8] = (b[8] & 63) | 0x80
	v := hex.EncodeToString(b)
	return v[:8] + "-" + v[8:12] + "-" + v[12:16] + "-" + v[16:20] + "-" + v[20:]
}

func (s *Store) ApplyConsolidation(parent context.Context, principal string, selector *scopepolicy.Selector, q consolidation.Application, registry *maintenance.Registry, admit scopepolicy.Admission) (consolidation.ApplicationReceipt, error) {
	var zero consolidation.ApplicationReceipt
	if consolidation.ValidateApplication(q) != nil || registry == nil || admit == nil {
		return zero, domain.Invalid("invalid consolidation application")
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
	p, err := consolidationLoad(ctx, g.tx, principal, q.ID)
	if err != nil {
		return zero, maintenanceUnavailable()
	}
	r, storedSelector, err := consolidationDecodePlan(p)
	if err != nil {
		return zero, err
	}
	a, _ := json.Marshal(selector)
	b, _ := json.Marshal(storedSelector)
	if string(a) != string(b) {
		return zero, maintenanceUnavailable()
	}
	input, decision, err := s.consolidationAuthority(ctx, g.tx, principal, selector, r, registry, !p.Application.Valid, "write")
	if err != nil {
		return zero, err
	}
	if q.DependencyToken != input.Request.DependencyToken {
		return zero, domain.Fail("conflict", "consolidation application dependencies changed")
	}
	ctx, err = g.arm(decision.ExpiresAt)
	if err != nil {
		return zero, err
	}
	access := &authorizedAccess{store: s, decision: decision}
	if err = access.currentUsing(ctx, g.tx); err != nil {
		return zero, err
	}
	refs := []domain.KnowledgeSource{}
	for _, original := range input.Originals {
		if !slices.Contains(refs, original.Assertion) {
			refs = append(refs, original.Assertion)
		}
	}
	if p.Application.Valid {
		if p.Command.String != q.CommandID {
			return zero, domain.Fail("conflict", "consolidation already applied")
		}
		var receipt consolidation.ApplicationReceipt
		var saved string
		if err = g.tx.QueryRowContext(ctx, `SELECT application FROM consolidation_plans WHERE principal=? AND consolidation_id=?`, principal, q.ID).Scan(&saved); err != nil || consolidation.Decode([]byte(saved), &receipt) != nil || receipt.ID != q.ID || receipt.CommandID != q.CommandID || len(receipt.Knowledge) != (len(refs)+domain.MaxKnowledgeSources-1)/domain.MaxKnowledgeSources {
			return zero, maintenanceUnavailable()
		}
		// Check every batch member and its complete current lineage before disclosing any receipt.
		for i, member := range receipt.Knowledge {
			start := i * domain.MaxKnowledgeSources
			chunk := refs[start:min(start+domain.MaxKnowledgeSources, len(refs))]
			if member.KnowledgeID != consolidationIdentity(principal, q.ID, q.CommandID, "knowledge:"+fmt.Sprint(start)) || member.Version != 1 || member.Revision != 1 || member.Status != "proposed" || member.RecordedAt.IsZero() {
				return zero, maintenanceUnavailable()
			}
			metadata, support, e := s.lineageAuthorize(ctx, g.tx, principal, selector, member.KnowledgeID, member.Revision)
			if e != nil {
				return zero, e
			}
			members, e := knowledgeScopes(metadata.members)
			if e != nil || !slices.Equal(members, input.Memberships) || metadata.recorded != member.RecordedAt.UnixMicro() || metadata.status != member.Status || len(metadata.sources) != len(chunk) {
				return zero, maintenanceUnavailable()
			}
			for _, source := range metadata.sources {
				if !slices.Contains(chunk, source.ref) {
					return zero, maintenanceUnavailable()
				}
			}
			if err = support.current(ctx, g.tx, g); err != nil {
				return zero, err
			}
		}
		return receipt, g.check()
	}
	if err = selectedConsolidationCurrent(ctx, g.tx, principal, q.ID); err != nil {
		return zero, maintenanceUnavailable()
	}
	if err = s.consolidationOriginals(ctx, g.tx, &input); err != nil {
		return zero, err
	}
	var raw, digest string
	if err = g.tx.QueryRowContext(ctx, `SELECT candidate,candidate_digest FROM consolidation_plans WHERE principal=? AND consolidation_id=? AND candidate IS NOT NULL`, principal, q.ID).Scan(&raw, &digest); err != nil || knowledgeHash([]byte(raw)) != digest {
		return zero, maintenanceUnavailable()
	}
	result, err := consolidation.ValidateResult(input, []byte(raw))
	if err != nil {
		return zero, maintenanceUnavailable()
	}
	if err = admitAuthorization(ctx, admit, struct {
		Application consolidation.Application
		Candidate   consolidation.Result
	}{q, result}); err != nil {
		return zero, err
	}
	transformation := domain.KnowledgeTransformation{PolicyID: domain.KnowledgePolicyID, PolicyVersion: domain.KnowledgePolicyVersion, AnalyzerID: r.Handler.ID, AnalyzerVersion: fmt.Sprint(r.Handler.Version)}
	stage := func(purpose, content string, sources []domain.KnowledgeSource) (domain.KnowledgeReceipt, error) {
		request := domain.KnowledgeDerive{Version: 1, KnowledgeID: consolidationIdentity(principal, q.ID, q.CommandID, "knowledge:"+purpose), CommandID: consolidationIdentity(principal, q.ID, q.CommandID, "command:"+purpose), Memberships: input.Memberships, Body: domain.KnowledgeBody{MemoryClass: "semantic", Kind: "fact", Content: content, Sources: sources, Transformation: transformation}}
		request, e := domain.NormalizeKnowledgeDerive(request)
		if e != nil {
			return domain.KnowledgeReceipt{}, e
		}
		intent, hash, e := knowledgeRequest(principal, selector, "derive", request)
		if e != nil {
			return domain.KnowledgeReceipt{}, e
		}
		var expiry time.Time
		return s.deriveKnowledgeMode(ctx, g, principal, selector, request, intent, hash, admit, knowledgeAccess{}, nil, &expiry, false, false)
	}
	application := consolidation.ApplicationReceipt{ID: q.ID, CommandID: q.CommandID, Knowledge: []domain.KnowledgeReceipt{}}
	for start := 0; start < len(refs); start += domain.MaxKnowledgeSources {
		chunk := refs[start:min(start+domain.MaxKnowledgeSources, len(refs))]
		content := result.Candidate.Text
		if len(refs) > domain.MaxKnowledgeSources {
			var text strings.Builder
			for _, o := range input.Originals {
				if slices.Contains(chunk, o.Assertion) {
					text.WriteString("Source " + o.Source.ID + ":\n" + o.Text + "\n\n")
				}
			}
			content = text.String()
		}
		receipt, e := stage(fmt.Sprint(start), content, chunk)
		if e != nil {
			return zero, e
		}
		application.Knowledge = append(application.Knowledge, receipt)
	}
	// Re-resolve after staged Knowledge writes advance the policy epoch, before the single commit.
	_, final, err := s.consolidationAuthority(ctx, g.tx, principal, selector, r, registry, true, "write")
	if err != nil {
		return zero, err
	}
	finalAccess := &authorizedAccess{store: s, decision: final}
	if err = finalAccess.currentUsing(ctx, g.tx); err != nil {
		return zero, err
	}
	if err = admitAuthorization(ctx, admit, application); err != nil {
		return zero, err
	}
	applicationRaw, _ := json.Marshal(application)
	updated, err := g.tx.ExecContext(ctx, `UPDATE consolidation_plans SET application_command=?,application=? WHERE principal=? AND consolidation_id=? AND application IS NULL`, q.CommandID, string(applicationRaw), principal, q.ID)
	if err != nil {
		return zero, err
	}
	if n, err := updated.RowsAffected(); err != nil || n != 1 {
		return zero, maintenanceUnavailable()
	}
	if err = knowledgeFault("consolidation_apply_before_commit"); err != nil {
		return zero, err
	}
	if err = finalAccess.currentUsing(ctx, g.tx); err != nil {
		return zero, err
	}
	if err = g.commit(); err != nil {
		return zero, err
	}
	if err = knowledgeFault("consolidation_apply_after_commit"); err != nil {
		return zero, err
	}
	return application, nil
}
