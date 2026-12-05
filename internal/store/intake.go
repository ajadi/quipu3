package store

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"

	"github.com/ajadi/quipu3/internal/domain"
	"github.com/ajadi/quipu3/internal/intake"
	"github.com/ajadi/quipu3/internal/scopepolicy"
)

// IntakeConsumers are the registered delivery consumers of admitted activity.
// Each admitted event gets exactly one outbox row per consumer.
var IntakeConsumers = []string{"memory_policy", "state"}

// IntakeMaxPending bounds the undelivered entries of any one consumer. A full
// backlog refuses new admission explicitly (backpressure); it never drops or
// overwrites an admitted event, and an unchanged retry still gets its receipt.
const IntakeMaxPending = 100000

// intakeMaxPending is IntakeMaxPending; tests lower it to reach the bound.
var intakeMaxPending = IntakeMaxPending

// intakeCommitSeam lets a crash test stop at the durability boundary: "before"
// runs after every row is written but before commit, "after" right after it.
var intakeCommitSeam func(stage string)

var intakeNamespace = regexp.MustCompile(`^[a-z][a-z0-9-]{0,31}:[A-Za-z0-9._-]{1,95}$`)

func intakeConsumer(consumer string) bool {
	for _, c := range IntakeConsumers {
		if c == consumer {
			return true
		}
	}
	return false
}

func newIntakeID() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[:4], b[4:6], b[6:8], b[8:10], b[10:]), nil
}

// ValidIntakeNamespace reports whether a source namespace is well formed. The
// namespace itself is authenticated by trusted composition, never by payload.
func ValidIntakeNamespace(namespace string) bool { return intakeNamespace.MatchString(namespace) }

// AdmitIntake durably admits one already validated and WritePolicy-admitted
// envelope. Deduplication, hint and causation resolution and the backlog bound
// run inside the same transaction as the insert of the event and its outbox
// rows, so no reader observes a partially admitted event and no retry creates
// a second one.
func (s *Store) AdmitIntake(ctx context.Context, source string, p intake.Parsed, now time.Time) (intake.Receipt, error) {
	if strings.HasPrefix(source, "client:") {
		return intake.Receipt{}, domain.Fail("policy_rejected", "client sources require a verified credential")
	}
	if p.Envelope.EventType == "state.change/1" {
		return intake.Receipt{}, domain.Fail("policy_rejected", "state events require authenticated state admission")
	}
	s.authority.RLock()
	defer s.authority.RUnlock()
	return s.admitIntake(ctx, source, p, "", "", "", now, nil)
}

// AdmitAuthorizedState binds a state event to a verified principal and an
// exact project grant inside the event/outbox/authority-marker transaction.
func (s *Store) AdmitAuthorizedState(ctx context.Context, source string, p intake.Parsed, principal string, now time.Time) (intake.Receipt, error) {
	if strings.HasPrefix(source, "client:") {
		return intake.Receipt{}, domain.Fail("policy_rejected", "client sources require a verified credential")
	}
	if p.Envelope.EventType != "state.change/1" || p.ProjectScope() == "" || p.Envelope.Reference != nil || !scopepolicy.Text(principal) {
		return intake.Receipt{}, domain.Invalid("state admission requires a project, inline payload and verified principal")
	}
	change, err := intake.StatePayload(p)
	if err != nil {
		return intake.Receipt{}, err
	}
	if change.Kind == "project" && change.EntityID != p.Envelope.ContextHints.Project {
		return intake.Receipt{}, domain.Invalid("project state key must equal the project hint")
	}
	s.authority.RLock()
	defer s.authority.RUnlock()
	return s.admitIntake(ctx, source, p, principal, "", "", now, nil)
}

func (s *Store) admitIntake(ctx context.Context, source string, p intake.Parsed, principal, clientToken, clientAction string, now time.Time, admission scopepolicy.Admission) (intake.Receipt, error) {
	return s.admitIntakeWithMemoryBinding(ctx, source, p, principal, clientToken, clientAction, now, admission, nil)
}

func (s *Store) admitIntakeWithMemoryBinding(ctx context.Context, source string, p intake.Parsed, principal, clientToken, clientAction string, now time.Time, admission scopepolicy.Admission, memory *memoryIngestAdmission) (intake.Receipt, error) {
	return s.admitIntakeWithBindings(ctx, source, p, principal, clientToken, clientAction, now, admission, memory, nil)
}

func (s *Store) admitIntakeWithBindings(ctx context.Context, source string, p intake.Parsed, principal, clientToken, clientAction string, now time.Time, admission scopepolicy.Admission, memory *memoryIngestAdmission, session *soloIntakeAdmission) (intake.Receipt, error) {
	return s.admitRoutedIntake(ctx, source, p, principal, clientToken, clientAction, now, admission, memory, session, false)
}

func (s *Store) admitRoutedIntake(ctx context.Context, source string, p intake.Parsed, principal, clientToken, clientAction string, now time.Time, admission scopepolicy.Admission, memory *memoryIngestAdmission, session *soloIntakeAdmission, reported bool) (intake.Receipt, error) {
	var zero intake.Receipt
	if p.Envelope.EventType == "state.compensation/1" {
		return zero, domain.Fail("policy_rejected", "state compensation requires an accepted Solo command")
	}
	if err := ctx.Err(); err != nil {
		return zero, err
	}
	if !ValidIntakeNamespace(source) || len(p.Canonical) == 0 || len(p.Fingerprint) != 64 {
		return zero, domain.Invalid("event intake requires an authenticated source and a validated envelope")
	}
	receiptID, err := newIntakeID()
	if err != nil {
		return zero, err
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return zero, err
	}
	defer tx.Rollback()
	if err = erasureIntakePreflight(ctx, tx, source, p); err != nil {
		return zero, err
	}
	if memory != nil {
		if err = memory.prepare(ctx, s, tx); err != nil {
			return zero, err
		}
	}
	if session != nil {
		if err = session.prepare(ctx, s, tx); err != nil {
			return zero, err
		}
	}
	var client clientGrant
	if clientToken != "" {
		client, err = s.validClientGrant(ctx, tx, clientToken, p.ProjectScope(), clientAction, now.UTC())
		if err != nil {
			return zero, err
		}
		if source != "client:"+client.ID || principal != "" && principal != client.Owner {
			return zero, domain.Fail("policy_rejected", "client attribution does not match grant")
		}
		if clientAction == "state" {
			principal = client.Owner
		}
		if err = admitAuthorization(ctx, admission, clientIntakeCandidate(client, clientAction, p)); err != nil {
			return zero, err
		}
	}
	var authorityEpoch int64
	if principal != "" {
		var snapshot scopepolicy.Snapshot
		snapshot, _, err = s.authorizationSnapshot(ctx, tx)
		if err != nil {
			return zero, err
		}
		base := snapshot
		base.Objects = map[string]scopepolicy.Object{}
		decision, e := base.Resolve(principal, &scopepolicy.Selector{CurrentProject: p.ProjectScope(), Consumer: "state"}, "write", now.UTC())
		if e != nil {
			return zero, e
		}
		if e = decision.InitialMemberships([]string{p.ProjectScope()}); e != nil {
			return zero, e
		}
		authorityEpoch = decision.Epoch
	}
	var existing intake.Receipt
	var fingerprint, scopes string
	var observed int64
	err = tx.QueryRowContext(ctx, "SELECT receipt_id,event_type,fingerprint,scopes,observed_at FROM intake_events WHERE source_namespace=? AND event_id=?", source, p.Envelope.EventID).Scan(&existing.ReceiptID, &existing.EventType, &fingerprint, &scopes, &observed)
	if err == nil {
		if fingerprint != p.Fingerprint {
			return zero, domain.Fail("conflict", "event intake identity was already admitted with different content")
		}
		existing.SourceNamespace, existing.EventID, existing.Fingerprint, existing.Mode, existing.Status = source, p.Envelope.EventID, fingerprint, "durable", "duplicate"
		existing.ObservedAt = time.UnixMicro(observed).UTC()
		if json.Unmarshal([]byte(scopes), &existing.Scopes) != nil {
			return zero, domain.Fail("storage_error", "stored intake scopes are invalid")
		}
		if memory != nil {
			if err = memory.recover(ctx, s, tx, existing); err != nil {
				return zero, err
			}
		}
		if session != nil {
			if err = session.recover(ctx, tx, existing, p); err != nil {
				return zero, err
			}
			if err = session.prepare(ctx, s, tx); err != nil {
				return zero, err
			}
		}
		if principal != "" {
			allowed, e := stateAuthority(ctx, tx, s, principal, p.ProjectScope(), "write", time.Now().UTC())
			if e != nil {
				return zero, e
			}
			if !allowed {
				return zero, domain.Fail("policy_rejected", "state admission grant expired")
			}
		}
		if clientToken != "" {
			var attributed string
			if e := tx.QueryRowContext(ctx, "SELECT grant_id FROM client_attribution WHERE receipt_id=?", existing.ReceiptID).Scan(&attributed); e != nil || attributed != client.ID {
				return zero, domain.Fail("policy_rejected", "client duplicate lacks verified attribution")
			}
			if _, e := s.validClientGrant(ctx, tx, clientToken, p.ProjectScope(), clientAction, time.Now().UTC()); e != nil {
				return zero, e
			}
		}
		return existing, tx.Commit()
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return zero, err
	}
	if reported {
		// Grant rotation creates a new authenticated namespace. An ambiguous retry
		// must never produce a second assertion or disclose the old grant's receipt.
		var prior bool
		if err := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM client_grants g
			JOIN intake_events e ON e.source_namespace='client:'||g.grant_id AND e.event_id=?
			JOIN client_attribution a ON a.receipt_id=e.receipt_id AND a.grant_id=g.grant_id
			WHERE g.client_id=? AND g.owner_principal=? AND g.project_scope=? AND g.grant_id<>?
			AND e.event_type='client.note/2')`, p.Envelope.EventID, client.ClientID, client.Owner, client.Project, client.ID).Scan(&prior); err != nil {
			return zero, err
		}
		if prior {
			return zero, domain.Fail("conflict", "reported note event ID was already used under another grant for this client")
		}
	} else if err = checkIntakeCapacity(ctx, tx); err != nil {
		return zero, err
	}
	resolved := []string{}
	if scope := p.ProjectScope(); scope != "" && memory == nil {
		var registered int
		if err = tx.QueryRowContext(ctx, "SELECT count(*) FROM project_registry WHERE project_id=?", p.Envelope.ContextHints.Project).Scan(&registered); err != nil {
			return zero, err
		}
		if registered != 1 {
			return zero, domain.Invalid("event intake project hint is not registered in this Core")
		}
		resolved = append(resolved, scope)
	}
	if memory != nil {
		resolved = append(resolved, memory.memberships...)
	}
	if p.Envelope.CausationID != "" {
		var causes int
		if err = tx.QueryRowContext(ctx, "SELECT count(*) FROM intake_events WHERE source_namespace=? AND event_id=?", source, p.Envelope.CausationID).Scan(&causes); err != nil {
			return zero, err
		}
		if causes != 1 {
			return zero, domain.Invalid("event intake causation_id does not name an admitted event of this source")
		}
	}
	scopeJSON, err := json.Marshal(resolved)
	if err != nil {
		return zero, err
	}
	at := now.UTC().Truncate(time.Microsecond)
	if memory != nil {
		if err = memory.admit(ctx, s, tx, receiptID, p, resolved, at); err != nil {
			return zero, err
		}
	}
	var correlation, causation any
	if session != nil {
		if err = admitAuthorization(ctx, admission, map[string]any{"source_namespace": source, "envelope": json.RawMessage(p.Canonical), "fingerprint": p.Fingerprint, "scopes": resolved}); err != nil {
			return zero, err
		}
	}
	if p.Envelope.CorrelationID != "" {
		correlation = p.Envelope.CorrelationID
	}
	if p.Envelope.CausationID != "" {
		causation = p.Envelope.CausationID
	}
	inserted, err := tx.ExecContext(ctx, "INSERT INTO intake_events(receipt_id,source_namespace,event_id,event_type,fingerprint,envelope,scopes,occurred_at,observed_at,correlation_id,causation_id) VALUES(?,?,?,?,?,?,?,?,?,?,?)",
		receiptID, source, p.Envelope.EventID, p.Envelope.EventType, p.Fingerprint, string(p.Canonical), string(scopeJSON), p.OccurredAt.UnixMicro(), at.UnixMicro(), correlation, causation)
	if err != nil {
		return zero, err
	}
	sequence, err := inserted.LastInsertId()
	if err != nil {
		return zero, err
	}
	for _, consumer := range IntakeConsumers {
		if _, err = tx.ExecContext(ctx, "INSERT INTO intake_outbox(receipt_id,consumer,sequence) VALUES(?,?,?)", receiptID, consumer, sequence); err != nil {
			return zero, err
		}
	}
	if principal != "" {
		if _, err = tx.ExecContext(ctx, "INSERT INTO state_authority(receipt_id,principal,project_scope,policy_epoch,fingerprint,admitted_at) VALUES(?,?,?,?,?,?)", receiptID, principal, p.ProjectScope(), authorityEpoch, p.Fingerprint, at.UnixMicro()); err != nil {
			return zero, err
		}
	}
	if clientToken != "" {
		if _, err = tx.ExecContext(ctx, `INSERT INTO client_attribution(receipt_id,grant_id,grant_revision,client_id,owner_principal,project_scope,action,policy_revision,policy_epoch,admitted_at) VALUES(?,?,?,?,?,?,?,?,?,?)`,
			receiptID, client.ID, client.Revision, client.ClientID, client.Owner, client.Project, clientAction, client.PolicyRevision, client.PolicyEpoch, at.UnixMicro()); err != nil {
			return zero, err
		}
	}
	if err = projectIntakeEvidence(ctx, tx, source, receiptID, p, scopeJSON, at); err != nil {
		return zero, err
	}
	if reported {
		if err = finishReportedNote(ctx, tx, receiptID, client.Owner, client.Project, at, admission); err != nil {
			return zero, err
		}
	}
	if memory != nil {
		if err = memory.insert(ctx, tx, receiptID, at); err != nil {
			return zero, err
		}
	}
	if session != nil {
		if err = session.insert(ctx, s, tx, receiptID, source, p, at, admission); err != nil {
			return zero, err
		}
	}
	if intakeCommitSeam != nil {
		intakeCommitSeam("before")
	}
	if principal != "" {
		allowed, e := stateAuthority(ctx, tx, s, principal, p.ProjectScope(), "write", time.Now().UTC())
		if e != nil {
			return zero, e
		}
		if !allowed {
			return zero, domain.Fail("policy_rejected", "state admission grant expired")
		}
	}
	if clientToken != "" {
		if _, e := s.validClientGrant(ctx, tx, clientToken, p.ProjectScope(), clientAction, time.Now().UTC()); e != nil {
			return zero, e
		}
	}
	if err = ctx.Err(); err != nil {
		return zero, err
	}
	if memory != nil {
		if err = memory.current(ctx, s, tx); err != nil {
			return zero, err
		}
	}
	if session != nil {
		if err = session.prepare(ctx, s, tx); err != nil {
			return zero, err
		}
	}
	if err = tx.Commit(); err != nil {
		return zero, err
	}
	if intakeCommitSeam != nil {
		intakeCommitSeam("after")
	}
	return intake.Receipt{ReceiptID: receiptID, SourceNamespace: source, EventID: p.Envelope.EventID, EventType: p.Envelope.EventType, Fingerprint: p.Fingerprint, Scopes: resolved, ObservedAt: at, Mode: "durable", Status: "admitted"}, nil
}

func checkIntakeCapacity(ctx context.Context, tx *sql.Tx) error {
	for _, consumer := range IntakeConsumers {
		var pending int
		if err := tx.QueryRowContext(ctx, "SELECT count(*) FROM (SELECT 1 FROM intake_outbox WHERE consumer=? AND delivered_at IS NULL LIMIT ?)", consumer, intakeMaxPending).Scan(&pending); err != nil {
			return err
		}
		if pending >= intakeMaxPending {
			return domain.Fail("not_available", "event intake backlog is full; consumers must acknowledge delivered events before more activity is admitted")
		}
	}
	return nil
}

// ClaimIntake leases up to limit undelivered entries for one consumer in
// admission order. An entry whose lease expired is claimable again, so a
// consumer that crashed before acknowledging receives it once more.
func (s *Store) ClaimIntake(ctx context.Context, consumer string, limit int, lease time.Duration, now time.Time) ([]intake.Delivery, error) {
	if !intakeConsumer(consumer) || limit < 1 || limit > 1000 || lease < time.Second || lease > time.Hour {
		return nil, domain.Invalid("invalid intake consumer, limit or lease")
	}
	s.authority.RLock()
	defer s.authority.RUnlock()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	at := now.UTC().UnixMicro()
	rows, err := tx.QueryContext(ctx, `SELECT e.receipt_id,e.source_namespace,e.event_id,e.event_type,e.scopes,e.observed_at,o.attempts
		FROM intake_outbox o JOIN intake_events e ON e.receipt_id=o.receipt_id
		WHERE o.consumer=? AND o.delivered_at IS NULL AND (o.leased_until IS NULL OR o.leased_until<=?)
		`+erasureIntakeAvailableSQL+` ORDER BY o.sequence LIMIT ?`, consumer, at, limit)
	if err != nil {
		return nil, err
	}
	var out []intake.Delivery
	for rows.Next() {
		var d intake.Delivery
		var scopes string
		var observed int64
		if err = rows.Scan(&d.ReceiptID, &d.SourceNamespace, &d.EventID, &d.EventType, &scopes, &observed, &d.Attempts); err != nil {
			rows.Close()
			return nil, err
		}
		d.ObservedAt = time.UnixMicro(observed).UTC()
		if json.Unmarshal([]byte(scopes), &d.Scopes) != nil {
			rows.Close()
			return nil, domain.Fail("storage_error", "stored intake scopes are invalid")
		}
		out = append(out, d)
	}
	if err = rows.Err(); err != nil {
		rows.Close()
		return nil, err
	}
	rows.Close()
	until := now.Add(lease).UTC().UnixMicro()
	for i := range out {
		if out[i].EventType == "state.change/1" {
			identity, identityErr := stateIntakeIdentity(ctx, tx, out[i].ReceiptID)
			if identityErr != nil {
				return nil, identityErr
			}
			if err = erasureStateAvailable(ctx, tx, identity.Project, identity.Kind, identity.Entity); err != nil {
				return nil, err
			}
		}
		var envelope string
		if err = tx.QueryRowContext(ctx, "SELECT envelope FROM intake_events WHERE receipt_id=?", out[i].ReceiptID).Scan(&envelope); err != nil {
			return nil, err
		}
		out[i].Envelope = json.RawMessage(envelope)
		if _, err = tx.ExecContext(ctx, "UPDATE intake_outbox SET attempts=attempts+1,leased_until=? WHERE receipt_id=? AND consumer=? AND delivered_at IS NULL", until, out[i].ReceiptID, consumer); err != nil {
			return nil, err
		}
		out[i].Attempts++
	}
	if err = tx.Commit(); err != nil {
		return nil, err
	}
	return out, nil
}

// AckIntake marks entries delivered for one consumer. Acknowledging an entry
// twice, or an entry already delivered, is a no-op; unknown receipts refuse
// and acknowledge nothing.
func (s *Store) AckIntake(ctx context.Context, consumer string, receipts []string, now time.Time) (int, error) {
	if !intakeConsumer(consumer) || len(receipts) == 0 || len(receipts) > 1000 {
		return 0, domain.Invalid("invalid intake consumer or acknowledgement")
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()
	acknowledged := 0
	for _, id := range receipts {
		if domain.ValidateID(id) != nil {
			return 0, domain.Invalid("invalid intake receipt")
		}
		var delivered sql.NullInt64
		var eventType string
		err = tx.QueryRowContext(ctx, "SELECT o.delivered_at,e.event_type FROM intake_outbox o JOIN intake_events e ON e.receipt_id=o.receipt_id WHERE o.receipt_id=? AND o.consumer=?", id, consumer).Scan(&delivered, &eventType)
		if errors.Is(err, sql.ErrNoRows) {
			return 0, domain.Fail("not_found", "intake receipt is unknown for this consumer")
		}
		if err != nil {
			return 0, err
		}
		if consumer == "state" && eventType == "state.change/1" {
			return 0, domain.Fail("policy_rejected", "state changes require transactional projection acknowledgement")
		}
		if consumer == "memory_policy" {
			var enrolled bool
			var completed sql.NullInt64
			err = tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM solo_session_admissions WHERE origin_kind='intake' AND origin_id=?1),
			 (SELECT c.completed_at FROM solo_session_consumer_receipts c JOIN solo_session_admissions a ON a.admission_id=c.admission_id WHERE a.origin_kind='intake' AND a.origin_id=?1 AND c.consumer='memory_policy')`, id).Scan(&enrolled, &completed)
			if err != nil {
				return 0, err
			}
			if enrolled {
				if delivered.Valid != completed.Valid || delivered.Valid && delivered.Int64 != completed.Int64 {
					return 0, domain.Fail("integrity_failure", "Solo memory completion and acknowledgement differ")
				}
				if !delivered.Valid {
					return 0, domain.Fail("policy_rejected", "Solo memory requires transactional consumer completion")
				}
			}
		}
		if delivered.Valid {
			continue
		}
		if _, err = tx.ExecContext(ctx, "UPDATE intake_outbox SET delivered_at=?,leased_until=NULL WHERE receipt_id=? AND consumer=? AND delivered_at IS NULL", now.UTC().UnixMicro(), id, consumer); err != nil {
			return 0, err
		}
		acknowledged++
	}
	if err = tx.Commit(); err != nil {
		return 0, err
	}
	return acknowledged, nil
}

// IntakeStats reports the admitted count and each consumer's undelivered
// backlog. It carries no event content.
func (s *Store) IntakeStats(ctx context.Context) (intake.Stats, error) {
	stats := intake.Stats{Pending: map[string]int64{}, MaxPending: IntakeMaxPending}
	if err := s.db.QueryRowContext(ctx, "SELECT count(*) FROM intake_events").Scan(&stats.Admitted); err != nil {
		return stats, err
	}
	for _, consumer := range IntakeConsumers {
		var pending int64
		if err := s.db.QueryRowContext(ctx, "SELECT count(*) FROM intake_outbox WHERE consumer=? AND delivered_at IS NULL", consumer).Scan(&pending); err != nil {
			return stats, err
		}
		stats.Pending[consumer] = pending
	}
	return stats, nil
}
