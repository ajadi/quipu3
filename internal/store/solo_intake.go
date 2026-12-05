package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"reflect"
	"slices"
	"strings"
	"time"

	"github.com/ajadi/quipu3/internal/domain"
	"github.com/ajadi/quipu3/internal/intake"
	"github.com/ajadi/quipu3/internal/scopepolicy"
)

// AdmitSoloIntake receives a registry handle separately from untrusted context
// labels. The principal and local binding must come from trusted composition.
func (s *Store) AdmitSoloIntake(ctx context.Context, principal, binding, source, sessionID string, selector scopepolicy.Selector, p intake.Parsed, admission scopepolicy.Admission) (intake.Receipt, error) {
	if !scopepolicy.Text(principal) || !scopepolicy.Text(binding) || len(binding) > 128 || !ValidIntakeNamespace(source) || strings.HasPrefix(source, "client:") {
		return intake.Receipt{}, domain.Invalid("trusted local intake binding is required")
	}
	return s.admitSoloIntake(ctx, principal, binding, source, "", sessionID, selector, p, admission)
}

// AdmitSoloClientIntake requires both the event's action and the explicit
// operations action. Neither actor nor a session label establishes ownership.
func (s *Store) AdmitSoloClientIntake(ctx context.Context, token, sessionID string, selector scopepolicy.Selector, p intake.Parsed, admission scopepolicy.Admission) (intake.Receipt, error) {
	id, _, err := parseClientToken(token)
	if err != nil {
		return intake.Receipt{}, err
	}
	return s.admitSoloIntake(ctx, "", "", "client:"+id, token, sessionID, selector, p, admission)
}

func (s *Store) admitSoloIntake(ctx context.Context, principal, binding, source, token, sessionID string, selector scopepolicy.Selector, p intake.Parsed, admission scopepolicy.Admission) (intake.Receipt, error) {
	var zero intake.Receipt
	canonical, err := intake.Parse(p.Canonical)
	if err != nil || canonical.Fingerprint != p.Fingerprint || !reflect.DeepEqual(canonical.Envelope, p.Envelope) || canonical.Envelope.Reference != nil || canonical.ProjectScope() != selector.CurrentProject || canonical.ProjectScope() == "" || domain.ValidateSoloID(sessionID) != nil {
		return zero, domain.Invalid("Solo intake requires a validated inline envelope, exact project and registry handle")
	}
	action, statePrincipal := "intake", ""
	switch canonical.Envelope.EventType {
	case "worker.result/1":
		action = "result"
	case "state.change/1":
		action = "state"
		change, e := intake.StatePayload(canonical)
		if e != nil {
			return zero, e
		}
		if change.Kind == "project" && change.EntityID != canonical.Envelope.ContextHints.Project {
			return zero, domain.Invalid("project state key must equal the project hint")
		}
		statePrincipal = principal
	}
	selector.RelatedScopes = slices.Clone(selector.RelatedScopes)
	slices.Sort(selector.RelatedScopes)
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	if err = s.lockClientReadAuthority(ctx); err != nil {
		return zero, err
	}
	defer s.authority.RUnlock()
	session := &soloIntakeAdmission{id: sessionID, principal: principal, binding: binding, token: token, selector: selector}
	return s.admitIntakeWithBindings(ctx, source, canonical, statePrincipal, token, action, time.Now().UTC(), admission, nil, session)
}

type soloIntakeAdmission struct {
	id, principal, binding, token string
	selector                      scopepolicy.Selector
	kind                          string
	epoch                         int64
	grant                         clientGrant
	expiresAt                     time.Time
}

// prepare is called inside the original intake transaction and again just
// before publication. It intentionally allows retries after sealing; insertion
// separately requires an active phase and cannot retroactively enroll a receipt.
func (m *soloIntakeAdmission) prepare(ctx context.Context, s *Store, tx *sql.Tx) error {
	now := soloAuthorityNow(ctx)
	m.kind = "local"
	m.expiresAt = time.Time{}
	if m.token != "" {
		g, err := s.validClientGrant(ctx, tx, m.token, m.selector.CurrentProject, "operations", now)
		if err != nil {
			return err
		}
		m.grant, m.principal, m.binding, m.kind = g, g.Owner, g.ClientID, "client"
		m.expiresAt = time.UnixMicro(g.Expires)
	}
	// Project authority has no object targets: the root of the snapshot.
	snapshot, err := s.authorizationRootSnapshot(ctx, tx)
	if err != nil {
		return err
	}
	for _, op := range []string{"get", "write"} {
		decision, err := soloResolve(ctx, snapshot, soloVariantRoot, m.principal, &m.selector, op, now, m.kind == "client")
		if err != nil {
			return err
		}
		if _, ok := decision.Grants[m.selector.CurrentProject]; !ok || !now.Before(decision.ExpiresAt) {
			return domain.Fail("policy_rejected", "Solo project authority is unavailable")
		}
		if op == "write" {
			if err = decision.InitialMemberships([]string{m.selector.CurrentProject}); err != nil {
				return err
			}
		}
		m.epoch = decision.Epoch
		if m.expiresAt.IsZero() || decision.ExpiresAt.Before(m.expiresAt) {
			m.expiresAt = decision.ExpiresAt
		}
	}
	var matches bool
	if err = tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM solo_sessions WHERE session_id=? AND core_id=? AND principal=? AND binding_kind=? AND binding_id=? AND project_scope=?)`, m.id, s.identity, m.principal, m.kind, m.binding, m.selector.CurrentProject).Scan(&matches); err != nil {
		return err
	}
	if !matches {
		return domain.Fail("policy_rejected", "Solo session binding is unavailable")
	}
	return ctx.Err()
}

type soloIntakeOrigin struct {
	Kind        string          `json:"kind"`
	ReceiptID   string          `json:"receipt_id"`
	Source      string          `json:"source_namespace"`
	Fingerprint string          `json:"fingerprint"`
	Envelope    json.RawMessage `json:"envelope"`
}

type soloConsumerRoot = domain.SoloConsumerRoot

func soloIntakeRoots(receiptID, fingerprint string) ([]soloConsumerRoot, string, error) {
	names := slices.Clone(IntakeConsumers)
	slices.Sort(names)
	roots := make([]soloConsumerRoot, 0, len(names))
	for i, name := range names {
		if !scopepolicy.Text(name) || len(name) > 128 || (i > 0 && name == names[i-1]) {
			return nil, "", domain.Fail("integrity_failure", "Solo intake consumer registry is invalid")
		}
		work, err := json.Marshal([]string{"solo-intake-work/v1", receiptID, fingerprint, name})
		if err != nil {
			return nil, "", err
		}
		roots = append(roots, soloConsumerRoot{Consumer: name, Digest: soloDigest(work)})
	}
	raw, err := json.Marshal(roots)
	return roots, soloDigest(raw), err
}

func (m *soloIntakeAdmission) insert(ctx context.Context, s *Store, tx *sql.Tx, receiptID, source string, p intake.Parsed, at time.Time, admission scopepolicy.Admission) error {
	id, err := newIntakeID()
	if err != nil {
		return err
	}
	payload, err := newSoloPayload(s.identity, m.principal, m.selector.CurrentProject, m.epoch, at.UnixMicro(), soloIntakeOrigin{"intake", receiptID, source, p.Fingerprint, p.Canonical})
	if err != nil {
		return err
	}
	roots, digest, err := soloIntakeRoots(receiptID, p.Fingerprint)
	if err != nil {
		return err
	}
	var ordinal int64
	if err = tx.QueryRowContext(ctx, `SELECT coalesce(max(ordinal),0)+1 FROM solo_session_admissions WHERE session_id=?`, m.id).Scan(&ordinal); err != nil {
		return err
	}
	var grantID, grantRevision any
	if m.kind == "client" {
		grantID, grantRevision = m.grant.ID, m.grant.Revision
	}
	metadata := map[string]any{"admission_id": id, "session_id": m.id, "ordinal": ordinal, "origin_kind": "intake", "origin_id": receiptID, "origin_payload_id": payload.ID, "grant_id": grantID, "grant_revision": grantRevision, "policy_epoch": m.epoch, "source_scope": m.selector.CurrentProject, "admitted_at": at.UnixMicro(), "consumers_digest": digest, "root_consumers": roots, "root_consumer_count": len(roots)}
	if err = admitAuthorization(ctx, admission, payload); err != nil {
		return err
	}
	if err = admitAuthorization(ctx, admission, metadata); err != nil {
		return err
	}
	if err = insertSoloPayload(ctx, tx, payload); err != nil {
		return err
	}
	if _, err = tx.ExecContext(ctx, `INSERT INTO solo_session_admissions(admission_id,session_id,ordinal,origin_kind,origin_id,origin_payload_id,grant_id,grant_revision,policy_epoch,source_scope,admitted_at,consumers_digest) VALUES(?,?,?,'intake',?,?,?,?,?,?,?,?)`, id, m.id, ordinal, receiptID, payload.ID, grantID, grantRevision, m.epoch, m.selector.CurrentProject, at.UnixMicro(), digest); err != nil {
		return err
	}
	for _, root := range roots {
		if _, err = tx.ExecContext(ctx, `INSERT INTO solo_session_consumers(admission_id,consumer,parent_consumer,work_digest) VALUES(?,?,NULL,?)`, id, root.Consumer, root.Digest); err != nil {
			return err
		}
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO solo_session_admission_seals(admission_id,root_consumer_count,consumers_digest) VALUES(?,?,?)`, id, len(roots), digest)
	return err
}

func (m *soloIntakeAdmission) recover(ctx context.Context, tx *sql.Tx, receipt intake.Receipt, p intake.Parsed) error {
	return m.recoverEnrollment(ctx, tx, receipt, p.Fingerprint, &p)
}

// A nil envelope verifies retained enrollment without reading erased content.
func (m *soloIntakeAdmission) recoverEnrollment(ctx context.Context, tx *sql.Tx, receipt intake.Receipt, fingerprint string, p *intake.Parsed) error {
	var id, content, digest, rootDigest, sealDigest string
	contentColumn, statePredicate := "x.content", "x.payload_state='present'"
	if p == nil {
		contentColumn, statePredicate = "''", "x.payload_state IN ('present','receipt_redacted')"
	}
	var count int
	var grantID sql.NullString
	var grantRevision sql.NullInt64
	err := tx.QueryRowContext(ctx, `SELECT a.admission_id,`+contentColumn+`,x.content_digest,a.consumers_digest,z.consumers_digest,z.root_consumer_count
		,a.grant_id,a.grant_revision
		FROM solo_session_admissions a JOIN solo_sessions s ON s.session_id=a.session_id
		JOIN solo_payloads x ON x.payload_id=a.origin_payload_id JOIN solo_payload_seals ps ON ps.payload_id=x.payload_id
		JOIN solo_session_admission_seals z ON z.admission_id=a.admission_id
		WHERE a.origin_kind='intake' AND a.origin_id=? AND a.session_id=? AND a.source_scope=? AND a.admitted_at=?
		AND `+statePredicate+` AND s.principal=? AND s.binding_kind=? AND s.binding_id=? AND s.project_scope=a.source_scope
		AND x.core_id=s.core_id AND x.principal=s.principal AND x.project_scope=s.project_scope
		AND x.policy_epoch=a.policy_epoch AND x.admitted_at=a.admitted_at AND ps.source_count=0 AND ps.sources_digest=?
		AND NOT EXISTS(SELECT 1 FROM solo_payload_sources WHERE payload_id=x.payload_id)`, receipt.ReceiptID, m.id, m.selector.CurrentProject, receipt.ObservedAt.UnixMicro(), m.principal, m.kind, m.binding, soloDigest([]byte("[]"))).Scan(&id, &content, &digest, &rootDigest, &sealDigest, &count, &grantID, &grantRevision)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return domain.Fail("conflict", "intake retry lacks its original sealed session enrollment")
		}
		return err
	}
	if m.kind == "local" && (grantID.Valid || grantRevision.Valid) {
		return domain.Fail("integrity_failure", "local Solo intake has credential attribution")
	}
	if m.kind == "client" {
		var matches bool
		if err = tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM client_attribution WHERE receipt_id=? AND grant_id=? AND grant_revision=? AND client_id=? AND owner_principal=? AND project_scope=? AND admitted_at=?)`, receipt.ReceiptID, grantID, grantRevision, m.binding, m.principal, m.selector.CurrentProject, receipt.ObservedAt.UnixMicro()).Scan(&matches); err != nil {
			return err
		}
		if !grantID.Valid || !grantRevision.Valid || !matches {
			return domain.Fail("integrity_failure", "Solo intake credential proof is inconsistent")
		}
	}
	if p != nil {
		expected, err := json.Marshal(struct {
			Version string              `json:"version"`
			Value   soloIntakeOrigin    `json:"value"`
			Sources []soloPayloadSource `json:"sources"`
		}{"solo-payload/v1", soloIntakeOrigin{"intake", receipt.ReceiptID, receipt.SourceNamespace, p.Fingerprint, p.Canonical}, []soloPayloadSource{}})
		if err != nil || content != string(expected) || digest != soloDigest(expected) {
			return domain.Fail("integrity_failure", "Solo intake origin proof is inconsistent")
		}
	}
	roots, expectedDigest, err := soloIntakeRoots(receipt.ReceiptID, fingerprint)
	if err != nil {
		return err
	}
	if count != len(roots) || rootDigest != expectedDigest || sealDigest != expectedDigest {
		return domain.Fail("integrity_failure", "Solo intake root seal is inconsistent")
	}
	var actualRoots int
	if err = tx.QueryRowContext(ctx, `SELECT count(*) FROM solo_session_consumers WHERE admission_id=? AND parent_consumer IS NULL`, id).Scan(&actualRoots); err != nil {
		return err
	}
	if actualRoots != count {
		return domain.Fail("integrity_failure", "Solo intake root set is incomplete")
	}
	for _, root := range roots {
		var matches bool
		if err = tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM solo_session_consumers WHERE admission_id=? AND consumer=? AND parent_consumer IS NULL AND work_digest=?)`, id, root.Consumer, root.Digest).Scan(&matches); err != nil {
			return err
		}
		if !matches {
			return domain.Fail("integrity_failure", "Solo intake consumer proof is inconsistent")
		}
	}
	return nil
}
