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

// Kept private until storage, owner publication, transport and evaluation acceptance.
// Test faults use the existing TASK-114 Knowledge transaction boundary seam.
func (s *Store) recordUsageOutcome(parent context.Context, actor string, selector *scopepolicy.Selector, request domain.UsageOutcome, admit scopepolicy.Admission, authority func(context.Context, string) error) (_ domain.UsageOutcomeReceipt, retErr error) {
	return s.recordUsageOutcomePublished(parent, actor, selector, request, admit, authority, nil)
}

// Delivery is synchronous under the same authority fence as commit and retained
// retry. The sink must honor its deadline and must not reenter Store. Returning a
// receipt for later transport would release this fence before the actual write.
func (s *Store) deliverUsageOutcome(parent context.Context, actor string, selector *scopepolicy.Selector, request domain.UsageOutcome, admit scopepolicy.Admission, authority func(context.Context, string) error, sink func(context.Context, []byte) error) error {
	if sink == nil {
		return domain.Invalid("a usage receipt publication sink is required")
	}
	_, err := s.recordUsageOutcomePublished(parent, actor, selector, request, admit, authority, func(work context.Context, receipt domain.UsageOutcomeReceipt) error {
		// The bound Evidence's artifact reference, exactly as its intake
		// envelope supplied it and never stored in the receipt, is read at
		// publication under the same fence (SOLO-06). Absent when none.
		artifact, err := evidenceArtifactReference(work, s.db, receipt.EvidenceID)
		if err != nil {
			return err
		}
		payload, err := json.Marshal(struct {
			Receipt  domain.UsageOutcomeReceipt        `json:"receipt"`
			Artifact *domain.EvidenceArtifactReference `json:"artifact_reference,omitempty"`
		}{receipt, artifact})
		if err != nil || len(payload) > domain.MaxKnowledgeOutput {
			return knowledgeSaturated()
		}
		return sink(work, payload)
	})
	return err
}

func (s *Store) recordUsageOutcomePublished(parent context.Context, actor string, selector *scopepolicy.Selector, request domain.UsageOutcome, admit scopepolicy.Admission, authority func(context.Context, string) error, publish func(context.Context, domain.UsageOutcomeReceipt) error) (_ domain.UsageOutcomeReceipt, retErr error) {
	var zero domain.UsageOutcomeReceipt
	if admit == nil || authority == nil {
		return zero, domain.Fail("policy_rejected", "complete usage outcome admission and trusted authority are required")
	}
	request, err := domain.NormalizeUsageOutcome(request)
	if err != nil {
		return zero, err
	}
	intent, fingerprint, err := knowledgeRequest(actor, selector, "record_usage_outcome", request)
	if err != nil {
		return zero, err
	}
	ctx, cancel := knowledgeContext(parent)
	defer cancel()
	// Composition callbacks must be synchronous and cannot reenter Store while
	// its authority fence and single SQLite connection are held.
	authorize := func(work context.Context) error {
		if e := supersessionContextCurrent(parent); e != nil {
			return e
		}
		if e := supersessionContextCurrent(work); e != nil {
			return e
		}
		err := authority(work, actor)
		if e := supersessionContextCurrent(parent); e != nil {
			return e
		}
		if e := supersessionContextCurrent(work); e != nil {
			return e
		}
		return err
	}
	a := selectionEventAccess{ctx: ctx}
	defer a.close()
	defer func() {
		retErr = knowledgeFailure(parent, ctx, a.access.expires, retErr)
		s.recordAuthorizationDenial(retErr)
	}()
	if err = supersessionContextCurrent(ctx); err != nil {
		return zero, err
	}
	if err = s.erasureLock(ctx); err != nil {
		return zero, err
	}
	defer s.authority.Unlock()
	if err = authorize(ctx); err != nil {
		return zero, err
	}
	if err = supersessionContextCurrent(ctx); err != nil {
		return zero, err
	}
	tx, err := s.beginLeaseTransaction(ctx)
	if err != nil {
		return zero, err
	}
	defer tx.close()
	proof, err := s.proveUsageOutcome(&a, tx.tx, actor, selector, request, true)
	if err != nil {
		return zero, err
	}
	// A conflicting command must prove its retained event/output closure too.
	var id, oldEvent, oldOutput string
	err = tx.tx.QueryRowContext(a.ctx, `SELECT observation_id,event_id,output_id FROM usage_outcomes WHERE principal=? AND command_id=?`, actor, request.CommandID).Scan(&id, &oldEvent, &oldOutput)
	if errors.Is(err, sql.ErrNoRows) {
		err = tx.tx.QueryRowContext(a.ctx, `SELECT observation_id,event_id,output_id FROM usage_outcomes WHERE event_id=?`, request.EvidenceID).Scan(&id, &oldEvent, &oldOutput)
	}
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return zero, err
	}
	var out domain.UsageOutcomeReceipt
	if err == nil {
		var oldFingerprint string
		out, oldFingerprint, _, err = s.usageOutcomeStoredProof(&a, tx.tx, actor, selector, id, oldEvent, oldOutput, request.CommandID, true)
		if err != nil {
			return zero, err
		}
		work, e := tx.arm(a.access.expires)
		if e != nil {
			return zero, e
		}
		if e = a.access.current(work, tx.tx, tx); e != nil {
			return zero, e
		}
		if e = authorize(work); e != nil {
			return zero, e
		}
		if e = a.access.current(work, tx.tx, tx); e != nil {
			return zero, e
		}
		if out.Actor != actor || out.CommandID != request.CommandID || oldFingerprint != fingerprint {
			return zero, domain.Fail("conflict", "usage outcome command changed")
		}
	} else {
		deps, digest, e := proof.dependencies()
		if e != nil {
			return zero, e
		}
		var own, all int
		if e = tx.tx.QueryRowContext(a.ctx, `SELECT (SELECT count(*) FROM usage_outcomes WHERE principal=?),(SELECT count(*) FROM usage_outcomes)`, actor).Scan(&own, &all); e != nil {
			return zero, e
		}
		if own >= domain.MaxUsageOutcomesPerActor || all >= domain.MaxUsageOutcomesPerStore {
			return zero, knowledgeSaturated()
		}
		now := knowledgeNow().UTC().Truncate(time.Microsecond)
		if !selectionEventTime(now.UnixMicro()) || now.UnixMicro() < proof.event.Observed {
			return zero, knowledgeSaturated()
		}
		out = domain.UsageOutcomeReceipt{UsageOutcome: request, Actor: actor, KnowledgeID: proof.selection.KnowledgeID, Revision: proof.selection.Revision, RecordedAt: now}
		payload, e := json.Marshal(out)
		if e != nil || len(payload) > 24576 {
			return zero, knowledgeSaturated()
		}
		// Stable identity is scoped by actor and command; neither is a content payload.
		identity, _ := json.Marshal([]string{"quipu.usage-outcome/1", actor, request.CommandID})
		h := knowledgeHash(identity)
		id = h[:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20] + "-" + h[20:32]
		raw, e := json.Marshal(struct {
			Capability     string                     `json:"capability"`
			Intent         json.RawMessage            `json:"intent"`
			ObservationID  string                     `json:"observation_id"`
			Receipt        domain.UsageOutcomeReceipt `json:"receipt"`
			Fingerprint    string                     `json:"command_fingerprint"`
			PayloadHash    string                     `json:"payload_sha256"`
			Dependencies   []erasureObjectKey         `json:"dependencies"`
			DependencyHash string                     `json:"dependency_sha256"`
		}{"usage-outcome/v1", intent, id, out, fingerprint, knowledgeHash(payload), deps, digest})
		if e != nil || len(raw) > domain.MaxKnowledgeOutput {
			return zero, knowledgeSaturated()
		}
		work, e := tx.arm(a.access.expires)
		if e != nil {
			return zero, e
		}
		for _, candidate := range []json.RawMessage{intent, raw} {
			if e = authorize(work); e != nil {
				return zero, e
			}
			if e = admitAuthorization(work, admit, candidate); e != nil {
				return zero, tx.contextError(e)
			}
			if e = authorize(work); e != nil {
				return zero, e
			}
			if e = proof.recheck(&a, tx.tx); e != nil {
				return zero, e
			}
			if e = a.access.current(work, tx.tx, tx); e != nil {
				return zero, e
			}
		}
		_, e = tx.tx.ExecContext(work, `INSERT INTO usage_outcomes VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)`, id, actor, request.CommandID, request.EvidenceID, request.OutputID, out.KnowledgeID, out.Revision, fingerprint, string(payload), knowledgeHash(payload), len(deps), digest, now.UnixMicro())
		if e != nil {
			return zero, tx.contextError(e)
		}
		for _, d := range deps {
			if _, e = tx.tx.ExecContext(work, `INSERT INTO usage_outcome_dependencies VALUES(?,?,?,?)`, id, d.Kind, d.ID, d.Revision); e != nil {
				return zero, tx.contextError(e)
			}
		}
		if e = knowledgeFault("usage_outcome_before_commit"); e != nil {
			return zero, e
		}
		if e = authorize(work); e != nil {
			return zero, e
		}
		if e = proof.recheck(&a, tx.tx); e != nil {
			return zero, e
		}
		if e = a.access.current(work, tx.tx, tx); e != nil {
			return zero, e
		}
		if e = tx.commit(); e != nil {
			return zero, e
		}
		if e = knowledgeFault("usage_outcome_after_commit"); e != nil {
			return zero, e
		}
	}
	if err = tx.close(); err != nil {
		return zero, err
	}
	if err = knowledgeFault("usage_outcome_after_close"); err != nil {
		return zero, err
	}
	if err = a.access.current(tx.parent, s.db, tx); err != nil {
		return zero, err
	}
	if err = authorize(tx.parent); err != nil {
		return zero, err
	}
	if err = a.access.current(tx.parent, s.db, tx); err != nil {
		return zero, err
	}
	if publish != nil {
		if err = knowledgeFault("usage_outcome_receipt_before_publication"); err != nil {
			return zero, err
		}
		if err = authorize(a.ctx); err != nil {
			return zero, err
		}
		if err = a.access.current(a.ctx, s.db, tx); err != nil {
			return zero, err
		}
		if err = publish(a.ctx, out); err != nil {
			return zero, tx.contextError(err)
		}
		if err = authorize(a.ctx); err != nil {
			return zero, err
		}
		if err = a.access.current(a.ctx, s.db, tx); err != nil {
			return zero, err
		}
	}
	return out, nil
}
