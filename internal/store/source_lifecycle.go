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

var sourceLifecycleFaultSeam func(string) error

func sourceLifecycleFault(phase string) error {
	if sourceLifecycleFaultSeam != nil {
		return sourceLifecycleFaultSeam(phase)
	}
	return nil
}

// Both selected Evidence and founding Assertion retain their original restrictions.
func (s *Store) sourceLifecycleAuthority(ctx context.Context, tx *sql.Tx, principal string, selector *scopepolicy.Selector, info knowledgeSource) (knowledgeAccess, error) {
	var access knowledgeAccess
	for _, identity := range []struct{ kind, id string }{{"assertion", info.ref.AssertionID}, {"evidence", info.evidence}} {
		if err := erasureIdentityAvailable(ctx, tx, identity.kind, identity.id); err != nil {
			return access, err
		}
	}
	snapshot, err := s.provenanceBaseSnapshot(ctx, tx)
	if err != nil {
		return access, err
	}
	for id, scopes := range map[string]string{info.ref.AssertionID: info.founding, info.evidence: info.scopes} {
		object, err := provenanceObject(id, scopes)
		if err != nil {
			return access, knowledgeNotFound()
		}
		snapshot.Objects[id] = object
	}
	issued := time.Now().UTC()
	for _, op := range []string{"write", "get"} {
		decision, err := snapshot.Resolve(principal, selector, op, issued)
		if err != nil {
			return access, knowledgeNotFound()
		}
		for _, id := range []string{info.ref.AssertionID, info.evidence} {
			if !episodePermitted(snapshot, decision, snapshot.Objects[id]) {
				return access, knowledgeNotFound()
			}
		}
		access.decisions = append(access.decisions, &authorizedAccess{store: s, decision: decision})
		if access.expires.IsZero() || decision.ExpiresAt.Before(access.expires) {
			access.expires = decision.ExpiresAt
		}
	}
	return access, supersessionContextCurrent(ctx)
}

func sourceLifecycleRead(ctx context.Context, tx *sql.Tx, assertion string, version int, operation string) (*domain.SourceLifecycleReceipt, error) {
	var r domain.SourceLifecycleReceipt
	var recorded int64
	err := tx.QueryRowContext(ctx, `SELECT receipt_id,assertion_id,assertion_version,evidence_id,operation,reason,policy_id,policy_version,integrity_reference,recorded_at,0
	 FROM source_lifecycle_receipts WHERE assertion_id=?1 AND assertion_version=?2 AND operation=?3
	 UNION ALL SELECT receipt_id,assertion_id,assertion_version,evidence_id,operation,reason,policy_id,policy_version,integrity_reference,recorded_at,state_horizon
	 FROM source_retention_receipts WHERE assertion_id=?1 AND assertion_version=?2 AND operation=?3`, assertion, version, operation).Scan(&r.ReceiptID, &r.AssertionID, &r.AssertionVersion, &r.EvidenceID, &r.Operation, &r.Reason, &r.PolicyID, &r.PolicyVersion, &r.IntegrityReference, &recorded, &r.StateHorizon)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	r.Version = r.PolicyVersion
	policy := domain.SourceLifecyclePolicy
	if r.Version == 2 {
		policy = domain.SourceRetentionPolicy
	}
	request := domain.SourceLifecycle{Version: r.Version, AssertionID: r.AssertionID, AssertionVersion: r.AssertionVersion, CommandID: r.ReceiptID, Operation: r.Operation, Reason: r.Reason}
	if _, err = domain.NormalizeSourceLifecycle(request); err != nil || domain.ValidateID(r.EvidenceID) != nil || domain.ValidateID(r.IntegrityReference) != nil || r.PolicyID != policy || recorded <= 0 || r.StateHorizon < 0 || r.StateHorizon > 0 && r.Operation != "expire" && r.Operation != "delete" {
		return nil, knowledgeNotFound()
	}
	r.RecordedAt = time.UnixMicro(recorded).UTC()
	return &r, nil
}

func sourceRetentionRank(operation string) int {
	switch operation {
	case "age":
		return 1
	case "archive":
		return 2
	case "expire":
		return 3
	case "delete":
		return 4
	}
	return 0
}

// Metadata proof never hydrates a protected Event or Knowledge body.
func sourceLifecycleMetadata(ctx context.Context, tx *sql.Tx, info *knowledgeSource) error {
	var state string
	if err := tx.QueryRowContext(ctx, "SELECT payload_state FROM intake_events WHERE receipt_id=?", info.evidence).Scan(&state); err != nil {
		return knowledgeNotFound()
	}
	r, err := sourceLifecycleRead(ctx, tx, info.ref.AssertionID, info.ref.Version, "retain_receipt")
	if err != nil || r != nil && r.EvidenceID != info.evidence || state != "receipt" && state != "original" {
		return knowledgeNotFound()
	}
	info.retention = r
	info.lifecycle = nil
	for _, operation := range []string{"age", "archive", "expire", "delete"} {
		modern, e := sourceLifecycleRead(ctx, tx, info.ref.AssertionID, info.ref.Version, operation)
		if e != nil || modern != nil && (modern.EvidenceID != info.evidence || r != nil) {
			return knowledgeNotFound()
		}
		if modern != nil {
			info.lifecycle = modern
			if operation == "delete" {
				info.retention = modern
			}
		}
	}
	if (state == "receipt") != (info.retention != nil) {
		return knowledgeNotFound()
	}
	r, err = sourceLifecycleRead(ctx, tx, info.ref.AssertionID, info.ref.Version, "retract")
	if err != nil || r != nil && r.EvidenceID != info.evidence {
		return knowledgeNotFound()
	}
	info.retracted = r != nil
	return nil
}

// This protected integrity check runs only after all source authorization.
func sourceLifecyclePayloadProof(ctx context.Context, tx *sql.Tx, m knowledgeMetadata) error {
	for _, info := range m.sources {
		if info.retention == nil {
			continue
		}
		var valid bool
		if err := tx.QueryRowContext(ctx, `SELECT payload_state='receipt' AND envelope=json_object('type','quipu.source-retention-receipt/1','receipt_id',?) FROM intake_events WHERE receipt_id=?`, info.retention.ReceiptID, info.evidence).Scan(&valid); err != nil || !valid {
			return knowledgeNotFound()
		}
	}
	return nil
}

func (s *Store) ApplySourceLifecycle(parent context.Context, principal string, selector *scopepolicy.Selector, request domain.SourceLifecycle, admit scopepolicy.Admission) (_ domain.SourceLifecycleReceipt, retErr error) {
	var zero domain.SourceLifecycleReceipt
	if admit == nil {
		return zero, domain.Fail("policy_rejected", "complete source lifecycle admission is required")
	}
	request, err := domain.NormalizeSourceLifecycle(request)
	if err != nil {
		return zero, err
	}
	_, fingerprint, err := knowledgeRequest(principal, selector, "source_lifecycle", request)
	if err != nil {
		return zero, err
	}
	ctx, cancel := knowledgeContext(parent)
	defer cancel()
	var expiry time.Time
	defer func() { retErr = knowledgeFailure(parent, ctx, expiry, retErr); s.recordAuthorizationDenial(retErr) }()
	s.authority.Lock()
	defer s.authority.Unlock()
	transaction, err := s.beginLeaseTransaction(ctx)
	if err != nil {
		return zero, err
	}
	defer transaction.close()
	info, err := knowledgeLoadSource(ctx, transaction.tx, domain.KnowledgeSource{AssertionID: request.AssertionID, Version: request.AssertionVersion, Role: "substantive"})
	if err != nil {
		return zero, err
	}
	access, err := s.sourceLifecycleAuthority(ctx, transaction.tx, principal, selector, info)
	if err != nil {
		return zero, err
	}
	var previousID, previousFingerprint string
	lookup := transaction.tx.QueryRowContext(ctx, `SELECT receipt_id,command_fingerprint FROM source_lifecycle_receipts WHERE principal=?1 AND command_id=?2
	 UNION ALL SELECT receipt_id,command_fingerprint FROM source_retention_receipts WHERE principal=?1 AND command_id=?2`, principal, request.CommandID).Scan(&previousID, &previousFingerprint)
	if lookup != nil && !errors.Is(lookup, sql.ErrNoRows) {
		return zero, lookup
	}
	var cursor, horizon, stateHorizon int64
	checkpointNeeded := false
	if errors.Is(lookup, sql.ErrNoRows) && request.Version == 2 && (request.Operation == "expire" || request.Operation == "delete") {
		var sequence int64
		var eventType string
		if err = transaction.tx.QueryRowContext(ctx, "SELECT rowid,event_type FROM intake_events WHERE receipt_id=?", info.evidence).Scan(&sequence, &eventType); err != nil {
			return zero, err
		}
		if eventType == "state.change/1" {
			cursor, horizon, err = stateCheckpoint(ctx, transaction.tx)
			if err != nil {
				return zero, err
			}
			if sequence > cursor {
				return zero, stateRetentionUnavailable()
			}
			stateHorizon = horizon
			checkpointNeeded = sequence > horizon
			if checkpointNeeded {
				stateAccess, e := s.stateRetentionAuthority(ctx, transaction.tx, principal, cursor)
				if e != nil {
					return zero, e
				}
				access.decisions = append(access.decisions, stateAccess.decisions...)
				if access.expires.IsZero() || !stateAccess.expires.IsZero() && stateAccess.expires.Before(access.expires) {
					access.expires = stateAccess.expires
				}
				stateHorizon = cursor
			} else if _, err = stateRetentionManifest(ctx, transaction.tx, horizon); err != nil {
				return zero, err
			}
		}
	}
	expiry = access.expires
	work, err := transaction.arm(expiry)
	if err != nil {
		return zero, err
	}
	if err = access.current(work, transaction.tx, transaction); err != nil {
		return zero, err
	}
	if lookup == nil {
		if previousFingerprint != fingerprint {
			return zero, domain.Fail("conflict", "source lifecycle command changed")
		}
		r, err := sourceLifecycleRead(work, transaction.tx, request.AssertionID, request.AssertionVersion, request.Operation)
		if err != nil || r == nil || r.ReceiptID != previousID || r.EvidenceID != info.evidence {
			return zero, knowledgeNotFound()
		}
		if err = sourceLifecyclePayloadProof(work, transaction.tx, knowledgeMetadata{sources: []knowledgeSource{info}}); err != nil {
			return zero, err
		}
		if err = access.current(work, transaction.tx, transaction); err != nil {
			return zero, err
		}
		if err = transaction.close(); err != nil {
			return zero, err
		}
		if err = access.current(transaction.parent, s.db, transaction); err != nil {
			return zero, err
		}
		return *r, nil
	}
	if err = sourceLifecyclePayloadProof(work, transaction.tx, knowledgeMetadata{sources: []knowledgeSource{info}}); err != nil {
		return zero, err
	}
	if info.current != request.AssertionVersion || info.retracted {
		return zero, domain.Fail("conflict", "source revision is not current")
	}
	prior, err := sourceLifecycleRead(work, transaction.tx, request.AssertionID, request.AssertionVersion, request.Operation)
	if err != nil {
		return zero, err
	}
	if prior != nil {
		return zero, domain.Fail("conflict", "source lifecycle operation already recorded")
	}
	if request.Version == 2 && (info.retention != nil || info.lifecycle != nil && sourceRetentionRank(request.Operation) <= sourceRetentionRank(info.lifecycle.Operation)) || request.Operation == "retain_receipt" && info.lifecycle != nil {
		return zero, domain.Fail("conflict", "source retention cannot move backwards or replace a legacy receipt")
	}
	if request.Version == 2 && request.Operation != "age" {
		var allowed bool
		if err = transaction.tx.QueryRowContext(work, `SELECT payload_state='original' AND NOT EXISTS(SELECT 1 FROM intake_outbox WHERE receipt_id=?1 AND delivered_at IS NULL) FROM intake_events WHERE receipt_id=?1`, info.evidence).Scan(&allowed); err != nil {
			return zero, err
		}
		if !allowed {
			return zero, domain.Fail("not_available", "source payload is required by an unfinished consumer")
		}
	}
	if request.Operation == "retain_receipt" {
		var allowed bool
		err = transaction.tx.QueryRowContext(work, `SELECT event_type='client.note/2' AND payload_state='original'
		 AND NOT EXISTS(SELECT 1 FROM intake_outbox WHERE receipt_id=?1 AND delivered_at IS NULL)
		 AND NOT EXISTS(SELECT 1 FROM state_authority WHERE receipt_id=?1)
		 AND NOT EXISTS(SELECT 1 FROM state_effects WHERE receipt_id=?1)
		 FROM intake_events WHERE receipt_id=?1`, info.evidence).Scan(&allowed)
		if err != nil {
			return zero, err
		}
		if !allowed {
			return zero, domain.Fail("not_available", "source payload is required by an unfinished consumer or State history")
		}
	}
	identifier, err := newIntakeID()
	if err != nil {
		return zero, err
	}
	integrity, err := newIntakeID()
	if err != nil {
		return zero, err
	}
	policy := domain.SourceLifecyclePolicy
	if request.Version == 2 {
		policy = domain.SourceRetentionPolicy
	}
	r := domain.SourceLifecycleReceipt{Version: request.Version, ReceiptID: identifier, AssertionID: request.AssertionID, AssertionVersion: request.AssertionVersion, EvidenceID: info.evidence, Operation: request.Operation, Reason: request.Reason, PolicyID: policy, PolicyVersion: request.Version, IntegrityReference: integrity, RecordedAt: knowledgeNow(), StateHorizon: stateHorizon}
	if r.RecordedAt.UnixMicro() <= 0 {
		return zero, domain.Fail("not_available", "source lifecycle clock is unavailable")
	}
	candidate, err := json.Marshal(struct {
		Principal   string                        `json:"principal"`
		Selector    *scopepolicy.Selector         `json:"selector"`
		Fingerprint string                        `json:"command_fingerprint"`
		Request     domain.SourceLifecycle        `json:"request"`
		Receipt     domain.SourceLifecycleReceipt `json:"receipt"`
	}{principal, selector, fingerprint, request, r})
	if err != nil {
		return zero, err
	}
	if len(candidate) > domain.MaxContentBytes {
		return zero, domain.Invalid("source lifecycle candidate exceeds content limit")
	}
	var checkpoint stateRetentionPlan
	if checkpointNeeded {
		// Checkpoint proofs may include a mixed-session compensation manifest.
		// Its retained sources require this caller's current read authority, and
		// their earliest expiry also constrains the physical retention commit.
		proofOwner := soloIntakeAdmission{principal: principal, kind: "local"}
		proofOwner.selector.Consumer = "state"
		if selector != nil {
			proofOwner.selector = *selector
		}
		proofContext := withSoloStateReadAuthority(work, s, transaction.tx, proofOwner, func(sourceExpiry time.Time) error {
			if err := transaction.narrowExpiry(sourceExpiry); err != nil {
				return err
			}
			expiry = transaction.expires
			return nil
		})
		checkpoint, err = stateRetentionPrepare(proofContext, transaction.tx, cursor, horizon, admit)
		if err != nil {
			return zero, err
		}
	}
	if err = admit(work, candidate); err != nil {
		return zero, err
	}
	if err = access.current(work, transaction.tx, transaction); err != nil {
		return zero, err
	}
	if checkpointNeeded {
		if err = stateRetentionStore(work, transaction.tx, checkpoint); err != nil {
			return zero, err
		}
	}
	args := []any{r.ReceiptID, r.AssertionID, r.AssertionVersion, r.EvidenceID, r.Operation, r.Reason, r.PolicyID, r.PolicyVersion, r.IntegrityReference, principal, request.CommandID, fingerprint, r.RecordedAt.UnixMicro()}
	statement := "INSERT INTO source_lifecycle_receipts VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)"
	if request.Version == 2 {
		statement = "INSERT INTO source_retention_receipts VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)"
		args = append(args, r.StateHorizon)
	}
	if _, err = transaction.tx.ExecContext(work, statement, args...); err != nil {
		return zero, err
	}
	if request.Operation == "retain_receipt" || request.Operation == "delete" {
		result, updateErr := transaction.tx.ExecContext(work, `UPDATE intake_events SET envelope=json_object('type','quipu.source-retention-receipt/1','receipt_id',?),payload_state='receipt' WHERE receipt_id=? AND payload_state='original'`, r.ReceiptID, info.evidence)
		if updateErr != nil {
			return zero, updateErr
		}
		count, countErr := result.RowsAffected()
		if countErr != nil {
			return zero, countErr
		}
		if count != 1 {
			return zero, knowledgeNotFound()
		}
	}
	if err = sourceLifecycleFault("before_commit"); err != nil {
		return zero, err
	}
	if err = access.current(work, transaction.tx, transaction); err != nil {
		return zero, err
	}
	if err = transaction.commit(); err != nil {
		return zero, err
	}
	if err = sourceLifecycleFault("after_commit"); err != nil {
		return zero, err
	}
	if err = transaction.close(); err != nil {
		return zero, err
	}
	if err = access.current(transaction.parent, s.db, transaction); err != nil {
		return zero, err
	}
	return r, nil
}
