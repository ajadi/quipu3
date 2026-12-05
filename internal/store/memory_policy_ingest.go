package store

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"github.com/ajadi/quipu3/internal/domain"
	"github.com/ajadi/quipu3/internal/intake"
	"github.com/ajadi/quipu3/internal/memorypolicy"
	"github.com/ajadi/quipu3/internal/scopepolicy"
	"reflect"
	"slices"
	"strings"
	"time"
)

type memoryBinding struct {
	ConfigurationFingerprint string                       `json:"configuration_fingerprint"`
	Principal                string                       `json:"principal"`
	Source                   string                       `json:"source"`
	Fingerprint              string                       `json:"fingerprint"`
	Memberships              []string                     `json:"memberships"`
	CurrentProject           string                       `json:"current_project"`
	Epoch                    int64                        `json:"policy_epoch"`
	Grants                   map[string]scopepolicy.Grant `json:"grants"`
	ConfigurationRevision    int64                        `json:"configuration_revision"`
}
type memoryIngestAdmission struct {
	binding     memoryBinding
	memberships []string
	admission   scopepolicy.Admission
	decision    scopepolicy.Decision
}

func memorySelector(project string, memberships []string) *scopepolicy.Selector {
	selector := &scopepolicy.Selector{CurrentProject: project, Consumer: "memory_policy"}
	for _, membership := range memberships {
		if membership != project && !strings.HasPrefix(membership, "user:") {
			selector.RelatedScopes = append(selector.RelatedScopes, membership)
		}
	}
	return selector
}

// AdmitMemoryIngest receives identity and configuration only from the trusted
// API composition. The actor and all envelope hints remain unauthenticated.
func (s *Store) AdmitMemoryIngest(ctx context.Context, principal, source string, p intake.Parsed, memberships []string, c memorypolicy.Configuration, admission scopepolicy.Admission) (memorypolicy.Response, error) {
	var zero memorypolicy.Response
	if c.Validate() != nil || !scopepolicy.Text(principal) || !ValidIntakeNamespace(source) || strings.HasPrefix(source, "client:") || len(memberships) < 1 || len(memberships) > memorypolicy.MaxMemberships || admission == nil {
		return zero, domain.Invalid("invalid trusted memory ingest composition")
	}
	if p.Envelope.Reference != nil {
		return zero, domain.Fail("not_available", "reference mapping is unavailable")
	}
	canonical, err := intake.Parse(p.Canonical)
	if err != nil || canonical.Fingerprint != p.Fingerprint || !reflect.DeepEqual(canonical.Envelope, p.Envelope) {
		return zero, domain.Invalid("validated intake envelope is required")
	}
	memberships = slices.Clone(memberships)
	slices.Sort(memberships)
	for i, scope := range memberships {
		if len(scope) > 128 || !scopepolicy.Text(scope) || i > 0 && scope == memberships[i-1] {
			return zero, domain.Invalid("invalid memory memberships")
		}
	}
	memory := &memoryIngestAdmission{binding: memoryBinding{Principal: principal, Source: source, Fingerprint: p.Fingerprint, Memberships: memberships, CurrentProject: c.CurrentProject, ConfigurationFingerprint: memoryConfigurationFingerprint(c), ConfigurationRevision: c.Revision}, memberships: memberships, admission: admission}
	statePrincipal := ""
	if p.Envelope.EventType == "state.change/1" {
		change, err := intake.StatePayload(p)
		if err != nil {
			return zero, err
		}
		if change.Kind == "project" && change.EntityID != p.Envelope.ContextHints.Project {
			return zero, domain.Invalid("state project key differs")
		}
		if p.ProjectScope() != c.CurrentProject {
			return zero, domain.Invalid("state context must match trusted project")
		}
		statePrincipal = principal
	}
	s.authority.RLock()
	defer s.authority.RUnlock()
	receipt, err := s.admitIntakeWithMemoryBinding(ctx, source, p, statePrincipal, "", "", time.Now().UTC(), admission, memory)
	if err != nil {
		return zero, err
	}
	comparison := memorypolicy.Comparison{Status: "pending"}
	var effectJSON string
	err = s.db.QueryRowContext(ctx, "SELECT effect FROM memory_policy_effects WHERE receipt_id=?", receipt.ReceiptID).Scan(&effectJSON)
	if err == nil {
		var effect memorypolicy.Effect
		if json.Unmarshal([]byte(effectJSON), &effect) != nil {
			return zero, domain.Fail("not_available", "comparison receipt unavailable")
		}
		comparison = effect.Comparison
	} else if !errors.Is(err, sql.ErrNoRows) {
		return zero, err
	}
	// The response reveals the original evidence ID only under current authority.
	if authorizationContextError(ctx) != nil || !time.Now().Before(memory.decision.ExpiresAt) {
		return zero, domain.Fail("policy_rejected", "memory ingest authority expired")
	}
	return memorypolicy.Response{Operation: memorypolicy.Operation, Receipt: receipt, EvidenceRefs: []memorypolicy.Reference{{Kind: "evidence", ID: receipt.ReceiptID, Version: 1}}, Comparison: comparison}, nil
}

func (m *memoryIngestAdmission) prepare(ctx context.Context, s *Store, tx *sql.Tx) error {
	snapshot, _, err := s.authorizationSnapshot(ctx, tx)
	if err != nil {
		return err
	}
	snapshot.Objects = map[string]scopepolicy.Object{}
	decision, err := snapshot.Resolve(m.binding.Principal, memorySelector(m.binding.CurrentProject, m.memberships), "write", time.Now().UTC())
	if err != nil {
		return err
	}
	if err = decision.InitialMemberships(m.memberships); err != nil {
		return err
	}
	m.binding.Epoch = decision.Epoch
	m.binding.Grants = map[string]scopepolicy.Grant{}
	for _, scope := range m.memberships {
		m.binding.Grants[scope] = decision.Grants[scope]
	}
	m.decision = decision
	return nil
}
func (m *memoryIngestAdmission) current(ctx context.Context, s *Store, tx *sql.Tx) error {
	return (&authorizedAccess{store: s, decision: m.decision}).currentUsing(ctx, tx)
}
func (m *memoryIngestAdmission) recover(ctx context.Context, s *Store, tx *sql.Tx, receipt intake.Receipt) error {
	var payloadState string
	if err := tx.QueryRowContext(ctx, "SELECT payload_state FROM intake_events WHERE receipt_id=?", receipt.ReceiptID).Scan(&payloadState); err != nil || payloadState != "original" {
		return domain.Fail("not_available", "original source payload is unavailable")
	}
	var stored memoryBinding
	err := readMemoryBinding(ctx, tx, receipt.ReceiptID, &stored)
	if err != nil {
		return domain.Fail("policy_rejected", "original memory binding is unavailable")
	}
	originalEpoch := stored.Epoch
	originalGrants := stored.Grants
	stored.Epoch = m.binding.Epoch
	stored.Grants = m.binding.Grants
	if !reflect.DeepEqual(stored, m.binding) || !slices.Equal(receipt.Scopes, m.memberships) {
		return domain.Fail("conflict", "memory ingest identity has different binding")
	}
	stored.Epoch = originalEpoch
	stored.Grants = originalGrants
	var scopes string
	var version int64
	if tx.QueryRowContext(ctx, "SELECT memberships,evidence_version FROM evidence_records WHERE evidence_id=?", receipt.ReceiptID).Scan(&scopes, &version) != nil || version != 1 {
		return domain.Fail("not_available", "original evidence is unavailable")
	}
	var evidenceScopes []string
	if json.Unmarshal([]byte(scopes), &evidenceScopes) != nil || !slices.Equal(evidenceScopes, m.memberships) {
		return domain.Fail("policy_rejected", "original evidence binding differs")
	}
	var envelope, actor, statement, privacy, retention, assertionID, roots, opposing, status string
	var occurred, observed, created, assertionVersion int64
	var validAt, parent sql.NullInt64
	err = tx.QueryRowContext(ctx, `SELECT i.envelope,e.claimed_actor,e.statement_kind,e.privacy_class,e.retention_class,e.occurred_at,e.observed_at,e.valid_at,v.assertion_id,v.version,v.supporting_roots,v.opposing_roots,v.parent_version,v.status,v.created_at FROM intake_events i JOIN evidence_records e ON e.evidence_id=i.receipt_id JOIN assertion_versions v ON v.evidence_id=e.evidence_id WHERE i.receipt_id=?`, receipt.ReceiptID).Scan(&envelope, &actor, &statement, &privacy, &retention, &occurred, &observed, &validAt, &assertionID, &assertionVersion, &roots, &opposing, &parent, &status, &created)
	if err != nil {
		return domain.Fail("not_available", "original projection is unavailable")
	}
	var validAtValue, parentValue any
	if validAt.Valid {
		validAtValue = validAt.Int64
	}
	if parent.Valid {
		parentValue = parent.Int64
	}
	projection := map[string]any{"binding": stored, "receipt": receipt, "envelope": json.RawMessage(envelope), "evidence": map[string]any{"evidence_id": receipt.ReceiptID, "evidence_version": version, "trusted_source": stored.Source, "claimed_actor": json.RawMessage(actor), "statement_kind": statement, "memberships": m.memberships, "occurred_at": occurred, "observed_at": observed, "valid_at": validAtValue, "privacy_class": privacy, "retention_class": retention}, "assertion": map[string]any{"assertion_id": assertionID, "version": assertionVersion, "evidence_id": receipt.ReceiptID, "supporting_roots": json.RawMessage(roots), "opposing_roots": json.RawMessage(opposing), "parent_version": parentValue, "status": status, "created_at": created}, "consumers": IntakeConsumers}
	if err = admitAuthorization(ctx, m.admission, projection); err != nil {
		return err
	}
	return m.current(ctx, s, tx)
}
func (m *memoryIngestAdmission) admit(ctx context.Context, s *Store, tx *sql.Tx, id string, p intake.Parsed, memberships []string, at time.Time) error {
	// Projection metadata includes exact original Evidence and Assertion roots.
	// Correction roots are looked up only within this authenticated source.
	roots := []map[string]any{{"evidence_id": id, "version": 1}}
	var parentVersion any
	assertionID, assertionVersion := id, int64(1)
	var correction struct {
		CorrectsEventID string `json:"corrects_event_id"`
	}
	if p.Envelope.EventType == "client.note/2" {
		json.Unmarshal(p.Envelope.Payload, &correction)
	}
	if correction.CorrectsEventID != "" {
		var parent int64
		var scopeJSON string
		err := tx.QueryRowContext(ctx, `SELECT a.assertion_id,a.current_version,e.memberships FROM intake_events i JOIN evidence_records e ON e.evidence_id=i.receipt_id JOIN assertion_versions v ON v.evidence_id=e.evidence_id JOIN assertions a ON a.assertion_id=v.assertion_id AND a.current_version=v.version WHERE i.source_namespace=? AND i.event_id=?`, m.binding.Source, correction.CorrectsEventID).Scan(&assertionID, &parent, &scopeJSON)
		encoded, _ := json.Marshal(m.memberships)
		if err != nil || scopeJSON != string(encoded) || parent >= 1024 || correction.CorrectsEventID == p.Envelope.EventID {
			return domain.Fail("not_available", "correction source is unavailable")
		}
		assertionVersion = parent + 1
		parentVersion = parent
	}
	statementKind := "unknown"
	if p.Envelope.EventType == "client.note/2" {
		var note struct {
			StatementKind string `json:"statement_kind"`
		}
		json.Unmarshal(p.Envelope.Payload, &note)
		statementKind = note.StatementKind
	}
	candidate := map[string]any{"binding": m.binding, "receipt_id": id, "envelope": p.Envelope, "consumers": slices.Clone(IntakeConsumers), "evidence": map[string]any{"evidence_id": id, "evidence_version": 1, "trusted_source": m.binding.Source, "claimed_actor": p.Envelope.Actor, "statement_kind": statementKind, "memberships": memberships, "occurred_at": p.OccurredAt.UnixMicro(), "observed_at": at.UnixMicro(), "valid_at": reportedValidAtValue(p), "privacy_class": "private", "retention_class": "retained"}, "assertion": map[string]any{"assertion_id": assertionID, "version": assertionVersion, "current_version": assertionVersion, "source_namespace": m.binding.Source, "evidence_id": id, "supporting_roots": roots, "opposing_roots": []any{}, "parent_version": parentVersion, "status": "proposed", "created_at": at.UnixMicro()}}
	if err := admitAuthorization(ctx, m.admission, candidate); err != nil {
		return err
	}
	return m.current(ctx, s, tx)
}
func (m *memoryIngestAdmission) insert(ctx context.Context, tx *sql.Tx, id string, at time.Time) error {
	memberships, _ := json.Marshal(m.memberships)
	grants, _ := json.Marshal(m.binding.Grants)
	_, err := tx.ExecContext(ctx, `INSERT INTO memory_ingest_bindings(receipt_id,principal,source_namespace,fingerprint,memberships,current_project,policy_epoch,grants,configuration_fingerprint,configuration_revision,admitted_at) VALUES(?,?,?,?,?,?,?,?,?,?,?)`, id, m.binding.Principal, m.binding.Source, m.binding.Fingerprint, string(memberships), m.binding.CurrentProject, m.binding.Epoch, string(grants), m.binding.ConfigurationFingerprint, m.binding.ConfigurationRevision, at.UnixMicro())
	return err
}
func readMemoryBinding(ctx context.Context, tx *sql.Tx, id string, b *memoryBinding) error {
	var memberships, grants string
	err := tx.QueryRowContext(ctx, `SELECT principal,source_namespace,fingerprint,memberships,current_project,policy_epoch,grants,configuration_fingerprint,configuration_revision FROM memory_ingest_bindings WHERE receipt_id=?`, id).Scan(&b.Principal, &b.Source, &b.Fingerprint, &memberships, &b.CurrentProject, &b.Epoch, &grants, &b.ConfigurationFingerprint, &b.ConfigurationRevision)
	if err != nil {
		return err
	}
	if json.Unmarshal([]byte(memberships), &b.Memberships) != nil || json.Unmarshal([]byte(grants), &b.Grants) != nil {
		return domain.Fail("policy_unavailable", "invalid memory authority binding")
	}
	return nil
}

func memoryConfigurationFingerprint(c memorypolicy.Configuration) string {
	raw, _ := json.Marshal(c)
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}
