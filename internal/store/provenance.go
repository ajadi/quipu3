package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"sort"
	"time"

	"github.com/ajadi/quipu3/internal/domain"
	"github.com/ajadi/quipu3/internal/scopepolicy"
)

func provenanceNotFound() error { return domain.Fail("not_found", "source origin is unavailable") }

// provenanceBaseSnapshot loads the current authority once per evaluation.
func (s *Store) provenanceBaseSnapshot(ctx context.Context, tx *sql.Tx) (scopepolicy.Snapshot, error) {
	return s.provenanceBaseSnapshotPrepared(ctx, tx, nil)
}

func (s *Store) provenanceBaseSnapshotPrepared(ctx context.Context, tx *sql.Tx, p *compositionPreparation) (snapshot scopepolicy.Snapshot, retErr error) {
	if err := erasureRestoreAvailable(ctx, tx); err != nil {
		return snapshot, err
	}
	defer func() {
		if err := p.checkUnarmed(); err != nil {
			snapshot = scopepolicy.Snapshot{}
			retErr = err
		}
	}()
	snapshot = scopepolicy.Snapshot{CoreID: s.identity, Scopes: map[string]bool{}, Objects: map[string]scopepolicy.Object{}}
	var configuration string
	if err := compositionQueryRow(ctx, tx, p, `SELECT p.epoch,c.configuration FROM policy_state p JOIN authorization_config c ON c.singleton=p.singleton WHERE p.singleton=1`).Scan(&snapshot.Epoch, &configuration); err != nil {
		return snapshot, domain.Fail("policy_unavailable", "authorization configuration is unavailable")
	}
	if err := json.Unmarshal([]byte(configuration), &snapshot.Policy); err != nil {
		return snapshot, domain.Fail("policy_unavailable", "authorization configuration is invalid")
	}
	registered, err := membershipStringsPrepared(ctx, tx, p, "SELECT scope_id FROM scope_registry ORDER BY scope_id")
	if err != nil {
		return snapshot, err
	}
	for _, scope := range registered {
		snapshot.Scopes[scope] = true
	}
	return snapshot, nil
}

// provenanceObject projects immutable Evidence memberships into the existing
// scope-policy evaluator. Claimed actor and kind have no authority here.
func provenanceObject(id, rawScopes string) (scopepolicy.Object, error) {
	var scopes []string
	if err := json.Unmarshal([]byte(rawScopes), &scopes); err != nil || len(scopes) == 0 || len(scopes) > scopepolicy.MaxEntries {
		return scopepolicy.Object{}, domain.Fail("policy_unavailable", "evidence memberships are unavailable")
	}
	object := scopepolicy.Object{ID: id, Revision: 1, Guard: scopepolicy.Guard{EvidenceState: "available", Restrictions: scopes}}
	for _, scope := range scopes {
		object.Memberships = append(object.Memberships, scopepolicy.Membership{Scope: scope, Revision: 1})
	}
	return object, nil
}

func (s *Store) provenanceSnapshot(ctx context.Context, tx *sql.Tx, id, rawScopes string) (scopepolicy.Snapshot, error) {
	snapshot, err := s.provenanceBaseSnapshot(ctx, tx)
	if err != nil {
		return snapshot, err
	}
	object, err := provenanceObject(id, rawScopes)
	if err != nil {
		return snapshot, err
	}
	snapshot.Objects[id] = object
	return snapshot, nil
}

func (s *Store) provenancePermission(ctx context.Context, tx *sql.Tx, principal string, selector *scopepolicy.Selector, id, scopes, operation string) (scopepolicy.Decision, error) {
	if err := erasureIdentityAvailable(ctx, tx, "evidence", id); err != nil {
		return scopepolicy.Decision{}, err
	}
	snapshot, err := s.provenanceSnapshot(ctx, tx, id, scopes)
	if err != nil {
		return scopepolicy.Decision{}, err
	}
	decision, err := snapshot.Resolve(principal, selector, operation, soloAuthorityNow(ctx))
	if err != nil {
		return scopepolicy.Decision{}, err
	}
	permission, allowed := decision.Permissions[id]
	// A promotion may produce a redacted derived output, never a raw source.
	if !allowed || permission.ProvenanceState != "available" || len(permission.Witnesses) == 0 {
		return scopepolicy.Decision{}, provenanceNotFound()
	}
	return decision, nil
}

// DeliverEvidenceOrigin holds the policy authority fence through the external
// sink. No envelope content is read until the current source grant is resolved.
func (s *Store) DeliverEvidenceOrigin(parent context.Context, principal string, selector *scopepolicy.Selector, source, eventID string, sink func([]byte) error) (retErr error) {
	if sink == nil || !ValidIntakeNamespace(source) || eventID == "" || len(eventID) > 128 {
		return domain.Invalid("exact source origin and sink are required")
	}
	ctx, cancel := knowledgeContext(parent)
	defer cancel()
	var expiry time.Time
	defer func() { retErr = knowledgeFailure(parent, ctx, expiry, retErr); s.recordAuthorizationDenial(retErr) }()
	s.authority.RLock()
	defer s.authority.RUnlock()
	transaction, err := s.beginLeaseTransaction(ctx)
	if err != nil {
		return err
	}
	defer transaction.close()
	tx := transaction.tx
	var id, scopes string
	err = tx.QueryRowContext(ctx, `SELECT e.evidence_id,e.memberships FROM intake_events i JOIN evidence_records e ON e.evidence_id=i.receipt_id WHERE i.source_namespace=? AND i.event_id=?`, source, eventID).Scan(&id, &scopes)
	if errors.Is(err, sql.ErrNoRows) {
		return provenanceNotFound()
	}
	if err != nil {
		return err
	}
	decision, err := s.provenancePermission(ctx, tx, principal, selector, id, scopes, "get")
	if err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return provenanceNotFound()
	}
	expiry = decision.ExpiresAt
	ctx, err = transaction.arm(expiry)
	if err != nil {
		return err
	}
	access := &authorizedAccess{store: s, decision: decision}
	if err = access.currentUsing(ctx, tx); err != nil {
		return err
	}
	var assertion string
	var selectedVersion int
	if err = tx.QueryRowContext(ctx, `SELECT assertion_id,version FROM assertion_versions WHERE evidence_id=? ORDER BY version DESC LIMIT 1`, id).Scan(&assertion, &selectedVersion); err != nil {
		return provenanceNotFound()
	}
	info, err := knowledgeLoadSource(ctx, tx, domain.KnowledgeSource{AssertionID: assertion, Version: selectedVersion, Role: "substantive"})
	if err != nil || info.evidence != id {
		return provenanceNotFound()
	}
	if err = sourceLifecycleFault("before_evidence_origin_body"); err != nil {
		return err
	}
	if err = transaction.check(); err != nil {
		return err
	}
	if err = sourceLifecyclePayloadProof(ctx, tx, knowledgeMetadata{sources: []knowledgeSource{info}}); err != nil {
		return provenanceNotFound()
	}
	withhold := info.retention != nil || info.lifecycle != nil && info.lifecycle.Operation == "expire"
	var markerID string
	if info.retention != nil {
		markerID = info.retention.ReceiptID
	} else if withhold {
		markerID = info.lifecycle.ReceiptID
	}
	var envelope, actor, kind string
	var occurred, observed int64
	var valid sql.NullInt64
	var version int
	var status, interpretation string
	err = tx.QueryRowContext(ctx, `SELECT CASE WHEN ? THEN json_object('type','quipu.source-retention-receipt/1','receipt_id',?) ELSE i.envelope END,e.claimed_actor,e.statement_kind,e.occurred_at,e.observed_at,e.valid_at,v.version,v.status,CASE WHEN ? THEN '' ELSE v.interpretation END
		FROM intake_events i JOIN evidence_records e ON e.evidence_id=i.receipt_id
		JOIN assertion_versions v ON v.evidence_id=e.evidence_id
		WHERE e.evidence_id=? ORDER BY v.version DESC LIMIT 1`, withhold, markerID, withhold, id).Scan(&envelope, &actor, &kind, &occurred, &observed, &valid, &version, &status, &interpretation)
	if err != nil {
		return err
	}
	var memberships []string
	if err := json.Unmarshal([]byte(scopes), &memberships); err != nil {
		return domain.Fail("storage_error", "evidence memberships are invalid")
	}
	response := struct {
		EvidenceID          string                         `json:"evidence_id"`
		EvidenceVersion     int                            `json:"evidence_version"`
		TrustedSource       string                         `json:"trusted_source"`
		ClaimedActor        json.RawMessage                `json:"claimed_actor"`
		StatementKind       string                         `json:"statement_kind"`
		Memberships         []string                       `json:"memberships"`
		OccurredAt          time.Time                      `json:"occurred_at"`
		ObservedAt          time.Time                      `json:"observed_at"`
		ValidAt             *time.Time                     `json:"valid_at,omitempty"`
		PrivacyClass        string                         `json:"privacy_class"`
		RetentionClass      string                         `json:"retention_class"`
		Envelope            json.RawMessage                `json:"envelope"`
		AssertionVersion    int                            `json:"assertion_version"`
		AssertionStatus     string                         `json:"assertion_status"`
		Interpretation      string                         `json:"interpretation,omitempty"`
		PayloadAvailability string                         `json:"payload_availability,omitempty"`
		Lifecycle           *domain.SourceLifecycleReceipt `json:"lifecycle,omitempty"`
	}{id, 1, source, json.RawMessage(actor), kind, memberships, time.UnixMicro(occurred).UTC(), time.UnixMicro(observed).UTC(), nil, "private", "retained", json.RawMessage(envelope), version, status, interpretation, knowledgeSourceViews(knowledgeMetadata{sources: []knowledgeSource{info}})[0].PayloadAvailability, info.lifecycle}
	if valid.Valid {
		at := time.UnixMicro(valid.Int64).UTC()
		response.ValidAt = &at
	}
	payload, err := json.Marshal(response)
	if err != nil {
		return err
	}
	if err = access.currentUsing(ctx, tx); err != nil {
		return err
	}
	if err = transaction.check(); err != nil {
		return err
	}
	if err = sink(payload); err != nil {
		return err
	}
	if err = transaction.close(); err != nil {
		return err
	}
	return transaction.check()
}

// DeliverEvidenceAudit counts the latest version attached to each Evidence
// record. Historical correction origins remain visible as historical records;
// a count never implies that their Assertion is the current chain head. The
// owner-facing diagnostic reads no source payload or interpretation.
func (s *Store) DeliverEvidenceAudit(ctx context.Context, principal string, selector *scopepolicy.Selector, sink func([]byte) error) error {
	return s.deliverEvidenceAuditAt(ctx, principal, selector, sink, time.Now().UTC(), 10000, scopepolicy.MaxLease/2)
}

func (s *Store) deliverEvidenceAuditAt(ctx context.Context, principal string, selector *scopepolicy.Selector, sink func([]byte) error, asOf time.Time, maxVisible int, budget time.Duration) (retErr error) {
	if sink == nil || selector == nil || maxVisible < 1 || budget <= 0 || budget >= scopepolicy.MaxLease {
		return domain.Invalid("an audit selector and sink are required")
	}
	const batchSize = 256
	// An audit is a point-in-time administrative read. Bound its scan by the
	// existing access lease without holding the policy writer fence while it
	// walks records. A policy change during that walk invalidates publication.
	scanCtx, cancel := context.WithTimeout(ctx, budget)
	defer cancel()
	defer func() {
		if retErr != nil && auditBudgetExpired(ctx, scanCtx) {
			retErr = domain.Fail("not_available", "provenance audit budget reached")
		}
	}()
	tx, err := s.db.BeginTx(scanCtx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	snapshot, err := s.provenanceBaseSnapshot(scanCtx, tx)
	if err != nil {
		return err
	}
	rows, err := tx.QueryContext(scanCtx, `SELECT e.evidence_id,e.memberships,e.statement_kind,v.status
		FROM evidence_records e JOIN assertion_versions v ON v.evidence_id=e.evidence_id
		WHERE v.version=(SELECT max(latest.version) FROM assertion_versions latest WHERE latest.evidence_id=e.evidence_id)
		AND NOT EXISTS(SELECT 1 FROM erasure_source_roots r WHERE r.assertion_id=v.assertion_id)
		AND NOT EXISTS(SELECT 1 FROM erasure_objects x WHERE
			(x.object_kind IN ('evidence','source') AND x.object_id=e.evidence_id) OR
			(x.object_kind='assertion' AND x.object_id=v.assertion_id))
		ORDER BY e.evidence_id`)
	if err != nil {
		return err
	}
	type key struct{ Kind, Status string }
	type auditRow struct{ ID, Kind, Status string }
	counts := map[key]int{}
	var fence *scopepolicy.Decision
	visible := 0
	batch := make([]auditRow, 0, batchSize)
	flush := func() error {
		decision, err := snapshot.Resolve(principal, selector, "stats", asOf)
		if err != nil {
			return err
		}
		if len(decision.Grants) == 0 {
			return domain.Fail("policy_rejected", "provenance audit requires a current stats grant")
		}
		if fence == nil {
			fence = &decision
		}
		for _, row := range batch {
			permission, allowed := decision.Permissions[row.ID]
			if !allowed || permission.ProvenanceState != "available" || len(permission.Witnesses) == 0 {
				continue
			}
			visible++
			if visible > maxVisible {
				return domain.Fail("not_available", "bounded provenance audit limit reached")
			}
			counts[key{row.Kind, row.Status}]++
		}
		clear(snapshot.Objects)
		batch = batch[:0]
		return nil
	}
	for rows.Next() {
		var id, scopes, kind, status string
		if err = rows.Scan(&id, &scopes, &kind, &status); err != nil {
			rows.Close()
			return err
		}
		if scanCtx.Err() != nil {
			rows.Close()
			return scanCtx.Err()
		}
		if scopes == "[]" {
			continue // unresolved project identity remains unreadable
		}
		object, err := provenanceObject(id, scopes)
		if err != nil {
			rows.Close()
			return err
		}
		snapshot.Objects[id] = object
		batch = append(batch, auditRow{id, kind, status})
		if len(batch) == batchSize {
			if err = flush(); err != nil {
				rows.Close()
				return err
			}
		}
	}
	if err = rows.Err(); err != nil {
		rows.Close()
		return err
	}
	if err = rows.Close(); err != nil {
		return err
	}
	if err = flush(); err != nil {
		return err
	}
	type auditCount struct {
		StatementKind   string `json:"statement_kind"`
		AssertionStatus string `json:"assertion_status"`
		Count           int    `json:"count"`
	}
	result := make([]auditCount, 0, len(counts))
	for k, count := range counts {
		result = append(result, auditCount{k.Kind, k.Status, count})
	}
	sort.Slice(result, func(i, j int) bool {
		if result[i].StatementKind != result[j].StatementKind {
			return result[i].StatementKind < result[j].StatementKind
		}
		return result[i].AssertionStatus < result[j].AssertionStatus
	})
	payload, err := json.Marshal(result)
	if err != nil {
		return err
	}
	if err = tx.Commit(); err != nil {
		return err
	}
	s.authority.RLock()
	defer s.authority.RUnlock()
	if err = (&authorizedAccess{store: s, decision: *fence}).current(scanCtx); err != nil {
		return err
	}
	return sink(payload)
}

// ReviseAssertion appends a proposed interpretation or an explicitly accepted
// version. It never edits or discards Evidence or earlier Assertion versions.
func (s *Store) ReviseAssertion(ctx context.Context, principal string, selector *scopepolicy.Selector, source, eventID string, expectedVersion int, interpretation, status string, admit scopepolicy.Admission) (int, error) {
	if admit == nil || !ValidIntakeNamespace(source) || eventID == "" || len(eventID) > 128 || expectedVersion < 1 || expectedVersion >= 1024 ||
		status != "proposed" && status != "accepted" || status == "proposed" && (interpretation == "" || len(interpretation) > 32768) || status == "accepted" && interpretation != "" {
		return 0, domain.Invalid("invalid Assertion revision")
	}
	s.authority.RLock()
	defer s.authority.RUnlock()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()
	version, err := s.reviseAssertionUsing(ctx, tx, principal, selector, source, eventID, expectedVersion, interpretation, status, admit)
	if err != nil {
		return 0, err
	}
	if err = tx.Commit(); err != nil {
		return 0, err
	}
	return version, nil
}

// reviseAssertionUsing appends canonical history within a caller-owned authority
// fence and transaction. It never commits, so Solo receipts can be atomic with it.
func (s *Store) reviseAssertionUsing(ctx context.Context, tx *sql.Tx, principal string, selector *scopepolicy.Selector, source, eventID string, expectedVersion int, interpretation, status string, admit scopepolicy.Admission) (int, error) {
	var assertionID, evidenceID, scopes, currentStatus, currentInterpretation, supporting, opposing string
	var current int
	err := tx.QueryRowContext(ctx, `SELECT a.assertion_id,a.current_version,v.evidence_id,e.memberships,v.status
		FROM intake_events i JOIN evidence_records origin ON origin.evidence_id=i.receipt_id
		JOIN assertion_versions origin_version ON origin_version.evidence_id=origin.evidence_id
		JOIN assertions a ON a.assertion_id=origin_version.assertion_id
		JOIN assertion_versions v ON v.assertion_id=a.assertion_id AND v.version=a.current_version
		JOIN evidence_records e ON e.evidence_id=v.evidence_id
		WHERE i.source_namespace=? AND i.event_id=? AND v.evidence_id=origin.evidence_id
		ORDER BY origin_version.version DESC LIMIT 1`, source, eventID).
		Scan(&assertionID, &current, &evidenceID, &scopes, &currentStatus)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, provenanceNotFound()
	}
	if err != nil {
		return 0, err
	}
	decision, err := s.provenancePermission(ctx, tx, principal, selector, evidenceID, scopes, "write")
	if err != nil {
		if ctx.Err() != nil {
			return 0, ctx.Err()
		}
		return 0, provenanceNotFound()
	}
	if current != expectedVersion {
		return 0, domain.Fail("conflict", "Assertion version changed")
	}
	if err = tx.QueryRowContext(ctx, `SELECT interpretation,supporting_roots,opposing_roots FROM assertion_versions WHERE assertion_id=? AND version=?`, assertionID, current).Scan(&currentInterpretation, &supporting, &opposing); err != nil {
		return 0, err
	}
	if status == "accepted" {
		if currentStatus != "proposed" || currentInterpretation == "" {
			return 0, domain.Invalid("only an interpreted proposal can be accepted")
		}
		interpretation = currentInterpretation
	}
	now := time.Now().UTC().Truncate(time.Microsecond)
	var acceptedBy any
	var acceptedAt any
	if status == "accepted" {
		acceptedBy, acceptedAt = principal, now.UnixMicro()
	}
	candidate, err := json.Marshal(struct {
		AssertionID    string `json:"assertion_id"`
		Version        int    `json:"version"`
		EvidenceID     string `json:"evidence_id"`
		Interpretation string `json:"interpretation"`
		Status         string `json:"status"`
		AcceptedBy     any    `json:"accepted_by"`
	}{assertionID, current + 1, evidenceID, interpretation, status, acceptedBy})
	if err != nil {
		return 0, err
	}
	if err = admit(ctx, candidate); err != nil {
		return 0, err
	}
	if _, err = tx.ExecContext(ctx, `INSERT INTO assertion_versions(assertion_id,version,evidence_id,supporting_roots,opposing_roots,parent_version,status,interpretation,accepted_by,accepted_at,created_at)
		VALUES(?,?,?,?,?,?,?,?,?,?,?)`, assertionID, current+1, evidenceID, supporting, opposing, current, status, interpretation, acceptedBy, acceptedAt, now.UnixMicro()); err != nil {
		return 0, err
	}
	updated, err := tx.ExecContext(ctx, `UPDATE assertions SET current_version=? WHERE assertion_id=? AND current_version=?`, current+1, assertionID, current)
	if err != nil {
		return 0, err
	}
	n, err := updated.RowsAffected()
	if err != nil || n != 1 {
		return 0, domain.Fail("conflict", "Assertion version changed")
	}
	access := &authorizedAccess{store: s, decision: decision}
	if err = access.currentUsing(ctx, tx); err != nil {
		return 0, err
	}
	return current + 1, nil
}
