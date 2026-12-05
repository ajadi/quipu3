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
	"unicode/utf8"

	"github.com/ajadi/quipu3/internal/domain"
	"github.com/ajadi/quipu3/internal/scopepolicy"
)

// CorrectSolo takes identity and acceptance authority from trusted composition.
// sessionID is a registry handle, independent of selector presentation labels.
func (s *Store) CorrectSolo(ctx context.Context, principal, binding string, selector scopepolicy.Selector, commandID, sessionID string, args domain.SoloCorrectArguments, owner func(context.Context, string) error, admission scopepolicy.Admission) (domain.SoloCorrectReceipt, error) {
	return s.correctSolo(ctx, principal, binding, "", selector, commandID, sessionID, args, owner, admission)
}

// CorrectSoloClient never confers owner acceptance through an operations grant.
func (s *Store) CorrectSoloClient(ctx context.Context, token string, selector scopepolicy.Selector, commandID, sessionID string, args domain.SoloCorrectArguments, admission scopepolicy.Admission) (domain.SoloCorrectReceipt, error) {
	if token == "" {
		return domain.SoloCorrectReceipt{}, domain.Invalid("client credential required")
	}
	return s.correctSolo(ctx, "", "", token, selector, commandID, sessionID, args, nil, admission)
}

type soloCorrectRequest struct {
	Version   string                      `json:"version"`
	Operation string                      `json:"operation"`
	Selector  scopepolicy.Selector        `json:"selector"`
	CommandID string                      `json:"command_id"`
	SessionID string                      `json:"session_id,omitempty"`
	Arguments domain.SoloCorrectArguments `json:"arguments"`
}

func (s *Store) DeliverSoloCorrect(ctx context.Context, principal, binding string, selector scopepolicy.Selector, commandID, sessionID string, args domain.SoloCorrectArguments, owner func(context.Context, string) error, admission scopepolicy.Admission, publish func(context.Context, domain.SoloCorrectReceipt) error) error {
	if publish == nil {
		return domain.Invalid("publication callback required")
	}
	_, err := s.correctSolo(ctx, principal, binding, "", selector, commandID, sessionID, args, owner, admission, publish)
	return err
}

func (s *Store) DeliverSoloClientCorrect(ctx context.Context, token string, selector scopepolicy.Selector, commandID, sessionID string, args domain.SoloCorrectArguments, admission scopepolicy.Admission, publish func(context.Context, domain.SoloCorrectReceipt) error) error {
	if token == "" || publish == nil {
		return domain.Invalid("credential and publication callback required")
	}
	_, err := s.correctSolo(ctx, "", "", token, selector, commandID, sessionID, args, nil, admission, publish)
	return err
}

func normalizeSoloCorrect(args domain.SoloCorrectArguments, commandID string) (domain.SoloCorrectArguments, error) {
	raw, err := json.Marshal(args)
	if err != nil || len(raw) > domain.SoloOperationsMaxBytes || json.Unmarshal(raw, &args) != nil {
		return args, domain.Invalid("correct request exceeds bound")
	}
	n := 0
	for _, set := range []bool{args.Value != nil, args.Assertion != nil, args.Supersession != nil} {
		if set {
			n++
		}
	}
	// Ledger kinds never reach the session-enrolled writer.
	if n != 1 || args.Knowledge != nil || args.KnowledgeAccept != nil || args.Contradiction != nil || args.Selection != nil || args.SourceLifecycle != nil {
		return args, domain.Invalid("correct requires exactly one typed variant")
	}
	switch args.Kind {
	case "value":
		if args.Value == nil || domain.ValidateSoloID(args.Value.ObjectID) != nil {
			return args, domain.Invalid("invalid correct value identity")
		}
		v, e := domain.NormalizeValueRevision(*args.Value)
		err = e
		args.Value = &v
	case "assertion":
		v := args.Assertion
		if v == nil || !validSoloAssertionAddress(*v) || !utf8.ValidString(v.Interpretation) || strings.ContainsRune(v.Interpretation, 0) || v.ExpectedVersion < 1 || v.ExpectedVersion >= 1024 || (v.Status != "proposed" && v.Status != "accepted") || v.Status == "proposed" && (v.Interpretation == "" || len(v.Interpretation) > 32768 || v.AcknowledgeProtectedChanges) || v.Status == "accepted" && v.Interpretation != "" {
			return args, domain.Invalid("invalid correct assertion")
		}
	case "supersession":
		if args.Supersession == nil || args.Supersession.CommandID != commandID || domain.ValidateSoloID(args.Supersession.OldID) != nil || domain.ValidateSoloID(args.Supersession.NewID) != nil {
			return args, domain.Invalid("supersession must retain the original command identity")
		}
		v, e := domain.NormalizeSupersession(*args.Supersession)
		err = e
		args.Supersession = &v
	default:
		return args, domain.Invalid("unknown correct variant")
	}
	return args, err
}

// correctAuthority resolves project authority without needing a registry first.
// After a writer's known epoch delta it validates the ORIGINAL grant instead of
// silently replacing it with a renewed credential.
func (s *Store) correctAuthority(ctx context.Context, tx *sql.Tx, binding soloIntakeAdmission, original *soloIntakeAdmission, expectedEpoch int64) (soloIntakeAdmission, scopepolicy.Snapshot, scopepolicy.Decision, time.Time, error) {
	var empty scopepolicy.Snapshot
	var zero scopepolicy.Decision
	now := soloAuthorityNow(ctx)
	binding.kind = "local"
	if binding.token != "" {
		var g clientGrant
		var err error
		if original == nil {
			g, err = s.validClientGrant(ctx, tx, binding.token, binding.selector.CurrentProject, "operations", now)
		} else {
			g, err = loadClientGrant(ctx, tx, original.grant.ID)
			if err == nil && (!reflect.DeepEqual(g, original.grant) || g.Revoked.Valid || now.UnixMicro() < g.Issued || now.UnixMicro() >= g.Expires) {
				err = domain.Fail("policy_rejected", "original correct client grant changed")
			}
			if err == nil {
				d, revision, e := s.clientScope(ctx, tx, g.Owner, g.Project, "operations", now)
				err = e
				if err == nil && (revision != g.PolicyRevision || d.Epoch != expectedEpoch || !now.Before(d.ExpiresAt)) {
					err = domain.Fail("policy_rejected", "correct client project authority changed")
				}
			}
		}
		if err != nil {
			return binding, empty, zero, time.Time{}, err
		}
		binding.grant, binding.principal, binding.binding, binding.kind = g, g.Owner, g.ClientID, "client"
	}
	snapshot, _, err := s.authorizationSnapshot(ctx, tx)
	if err != nil {
		return binding, empty, zero, time.Time{}, err
	}
	lease := time.Time{}
	var write scopepolicy.Decision
	for _, op := range []string{"get", "write"} {
		d, err := soloResolve(ctx, snapshot, soloVariantCurrent, binding.principal, &binding.selector, op, now, binding.kind == "client")
		if err != nil {
			return binding, empty, zero, time.Time{}, err
		}
		if _, ok := d.Grants[binding.selector.CurrentProject]; !ok || !now.Before(d.ExpiresAt) {
			return binding, empty, zero, time.Time{}, domain.Fail("policy_rejected", "correct project authority unavailable")
		}
		if op == "write" {
			if err = d.InitialMemberships([]string{binding.selector.CurrentProject}); err != nil {
				return binding, empty, zero, time.Time{}, err
			}
			write = d
		}
		if lease.IsZero() || d.ExpiresAt.Before(lease) {
			lease = d.ExpiresAt
		}
		binding.epoch = d.Epoch
	}
	if binding.kind == "client" && time.UnixMicro(binding.grant.Expires).Before(lease) {
		lease = time.UnixMicro(binding.grant.Expires)
	}
	if original != nil && (binding.epoch != expectedEpoch || binding.principal != original.principal || binding.kind != original.kind || binding.binding != original.binding) {
		return binding, empty, zero, time.Time{}, domain.Fail("conflict", "correct authority changed")
	}
	if original != nil && !original.expiresAt.IsZero() && original.expiresAt.Before(lease) {
		lease = original.expiresAt
	}
	binding.expiresAt = lease
	return binding, snapshot, write, lease, ctx.Err()
}

// Sources are sealed persistence references. Resolve their current authority
// before hydrating any retained command or receipt, including historical roots.
func (s *Store) correctSources(ctx context.Context, tx *sql.Tx, binding soloIntakeAdmission, sources []soloPayloadSource, args domain.SoloCorrectArguments, publicationExpiry ...*time.Time) error {
	bound := func(d scopepolicy.Decision) error {
		now := time.Now()
		if !now.Before(d.ExpiresAt) {
			return domain.Fail("policy_rejected", "correct source authority expired")
		}
		if len(publicationExpiry) > 0 && d.ExpiresAt.Before(*publicationExpiry[0]) {
			*publicationExpiry[0] = d.ExpiresAt
		}
		return nil
	}
	snapshot, _, err := s.authorizationSnapshot(ctx, tx)
	if err != nil {
		return err
	}
	var read, write scopepolicy.Decision
	resolve := func(snapshot scopepolicy.Snapshot, op string) (scopepolicy.Decision, error) {
		if binding.kind == "client" {
			return snapshot.ResolveProjectOnly(binding.principal, &binding.selector, op, time.Now().UTC())
		}
		return snapshot.Resolve(binding.principal, &binding.selector, op, time.Now().UTC())
	}
	read, err = resolve(snapshot, "get")
	if err != nil {
		return err
	}
	write, err = resolve(snapshot, "write")
	if err != nil {
		return err
	}
	if err = bound(read); err != nil {
		return err
	}
	if err = bound(write); err != nil {
		return err
	}
	if args.Supersession != nil {
		relation, e := resolve(snapshot, "relation_write")
		if e != nil {
			return e
		}
		if e = bound(relation); e != nil {
			return e
		}
		if e = relation.InitialMemberships(args.Supersession.Memberships); e != nil {
			return e
		}
	}
	for _, source := range sources {
		var kind, id string
		if err = tx.QueryRowContext(ctx, `SELECT target_kind,coalesce(target_id,'') FROM solo_targets WHERE target_ref_id=?`, source.TargetRefID).Scan(&kind, &id); err != nil {
			return err
		}
		switch kind {
		case "atom", "relation":
			if err = erasureIdentityAvailable(ctx, tx, "atom", id); err != nil {
				return err
			}
			if _, ok := read.Permissions[id]; !ok {
				return domain.Fail("policy_rejected", "correct source read authority unavailable")
			}
			needsWrite := args.Value != nil && args.Value.ObjectID == id || args.Supersession != nil && (args.Supersession.OldID == id || args.Supersession.NewID == id)
			if needsWrite {
				if _, ok := write.Permissions[id]; !ok {
					return domain.Fail("policy_rejected", "correct target write authority unavailable")
				}
			}
		case "assertion":
			if err = erasureIdentityAvailable(ctx, tx, "assertion", id); err != nil {
				return err
			}
			var evidence, scopes string
			if err = tx.QueryRowContext(ctx, `SELECT v.evidence_id,e.memberships FROM assertion_versions v JOIN evidence_records e ON e.evidence_id=v.evidence_id WHERE v.assertion_id=? AND v.version=?`, id, source.Revision).Scan(&evidence, &scopes); err != nil {
				return err
			}
			if err = erasureIdentityAvailable(ctx, tx, "evidence", evidence); err != nil {
				return err
			}
			p, e := s.provenanceSnapshot(ctx, tx, evidence, scopes)
			if e != nil {
				return e
			}
			d, e := resolve(p, "get")
			if e != nil {
				return e
			}
			if e = bound(d); e != nil {
				return e
			}
			permission, ok := d.Permissions[evidence]
			if !ok || permission.ProvenanceState != "available" || len(permission.Witnesses) == 0 {
				return provenanceNotFound()
			}
			if args.Assertion != nil {
				var current string
				if err = tx.QueryRowContext(ctx, `SELECT v.evidence_id FROM assertions a JOIN assertion_versions v ON v.assertion_id=a.assertion_id AND v.version=a.current_version WHERE a.assertion_id=?`, id).Scan(&current); err != nil {
					return err
				}
				if evidence == current {
					d, e = resolve(p, "write")
					if e != nil {
						return e
					}
					if e = bound(d); e != nil {
						return e
					}
					if _, ok = d.Permissions[evidence]; !ok {
						return provenanceNotFound()
					}
				}
			}
		default:
			return domain.Fail("integrity_failure", "unexpected correct source namespace")
		}
	}
	return ctx.Err()
}

func (s *Store) correctSolo(ctx context.Context, principal, localBinding, token string, selector scopepolicy.Selector, commandID, sessionID string, args domain.SoloCorrectArguments, owner erasureOwner, admission scopepolicy.Admission, publication ...func(context.Context, domain.SoloCorrectReceipt) error) (domain.SoloCorrectReceipt, error) {
	var zero domain.SoloCorrectReceipt
	if admission == nil || domain.ValidateSoloID(commandID) != nil || sessionID != "" && domain.ValidateSoloID(sessionID) != nil || token == "" && (!scopepolicy.Text(principal) || !scopepolicy.Text(localBinding) || len(localBinding) > 128) {
		return zero, domain.Invalid("correct requires trusted identity, admission and command")
	}
	args, err := normalizeSoloCorrect(args, commandID)
	if err != nil {
		return zero, err
	}
	selector.RelatedScopes = slices.Clone(selector.RelatedScopes)
	slices.Sort(selector.RelatedScopes)
	requestValue := soloCorrectRequest{domain.SoloOperationsVersion, "correct." + args.Kind, selector, commandID, sessionID, args}
	raw, err := json.Marshal(requestValue)
	if err != nil || len(raw) > domain.SoloOperationsMaxBytes {
		return zero, domain.Invalid("correct request exceeds bound")
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	if err = s.lockClientReadAuthority(ctx); err != nil {
		return zero, err
	}
	defer s.authority.RUnlock()
	transaction, err := s.beginLeaseTransaction(ctx)
	if err != nil {
		return zero, err
	}
	defer transaction.close()
	tx := transaction.tx
	binding := soloIntakeAdmission{id: sessionID, principal: principal, binding: localBinding, token: token, selector: selector}
	binding, snapshot, decision, lease, err := s.correctAuthority(ctx, tx, binding, nil, 0)
	if err != nil {
		return zero, err
	}
	parentContext := ctx
	ctx, err = transaction.arm(lease)
	if err != nil {
		return zero, err
	}
	finish := func(result domain.SoloCorrectReceipt, original soloIntakeAdmission, expected int64) (domain.SoloCorrectReceipt, error) {
		if e := transaction.commit(); e != nil {
			return zero, e
		}
		if len(publication) == 0 {
			return result, nil
		}
		transaction.close()
		read, e := s.db.BeginTx(parentContext, &sql.TxOptions{ReadOnly: true})
		if e != nil {
			return zero, e
		}
		defer read.Rollback()
		if args.Assertion != nil && args.Assertion.Status == "accepted" {
			if owner == nil {
				return zero, domain.Fail("policy_rejected", "trusted acceptance authority required")
			}
			if e = owner(parentContext, original.principal); e != nil {
				return zero, e
			}
		}
		fresh, _, _, expires, e := s.correctAuthority(parentContext, read, original, &original, expected)
		if e != nil {
			return zero, e
		}
		fresh.id = result.SessionID
		// Registry proof is checked with the current grant without rejecting the
		// known epoch advance made by this command's own canonical writer.
		var registryPrincipal, registryKind, registryBinding, registryProject string
		if e = read.QueryRowContext(parentContext, `SELECT principal,binding_kind,binding_id,project_scope FROM solo_sessions WHERE session_id=?`, result.SessionID).Scan(&registryPrincipal, &registryKind, &registryBinding, &registryProject); e != nil {
			return zero, e
		}
		if registryPrincipal != fresh.principal || registryKind != fresh.kind || registryBinding != fresh.binding || registryProject != fresh.selector.CurrentProject {
			return zero, domain.Fail("conflict", "correct session binding changed")
		}
		var digest, payload string
		var epoch int64
		if e = read.QueryRowContext(parentContext, `SELECT request_digest,request_payload_id,policy_epoch FROM solo_commands WHERE command_id=?`, commandID).Scan(&digest, &payload, &epoch); e != nil {
			return zero, e
		}
		_, sources, e := s.soloSealPayload(parentContext, read, fresh, payload, epoch)
		if e != nil {
			return zero, e
		}
		if e = s.correctSources(parentContext, read, fresh, sources, args, &expires); e != nil {
			return zero, e
		}
		if e = s.soloSealCommandProof(parentContext, read, fresh, commandID, digest); e != nil {
			return zero, e
		}
		work, stop := context.WithDeadline(parentContext, expires)
		defer stop()
		if work.Err() != nil {
			return zero, work.Err()
		}
		if !time.Now().Before(expires) {
			return zero, context.DeadlineExceeded
		}
		if e = read.Commit(); e != nil {
			return zero, e
		}
		if e = publication[0](work, result); e != nil {
			return zero, e
		}
		if work.Err() != nil {
			return zero, work.Err()
		}
		if !time.Now().Before(expires) {
			return zero, context.DeadlineExceeded
		}
		return result, nil
	}
	// Check command identity before generating a standalone registry or original act.
	var oldPrincipal, kind, b, project, operation, digest, payloadID string
	var epoch int64
	err = tx.QueryRowContext(ctx, `SELECT principal,binding_kind,binding_id,project_scope,operation,request_digest,request_payload_id,policy_epoch FROM solo_commands WHERE command_id=?`, commandID).Scan(&oldPrincipal, &kind, &b, &project, &operation, &digest, &payloadID, &epoch)
	if err == nil {
		if oldPrincipal != binding.principal || kind != binding.kind || b != binding.binding || project != selector.CurrentProject || operation != requestValue.Operation {
			return zero, domain.Fail("conflict", "Solo command identity is already bound")
		}
		_, sources, e := s.soloSealPayload(ctx, tx, binding, payloadID, epoch)
		if e != nil {
			return zero, e
		}
		if e = s.correctSources(ctx, tx, binding, sources, args); e != nil {
			return zero, e
		}
		content, e := soloCorrectPayloadContent(ctx, tx, payloadID)
		if e != nil {
			return zero, e
		}
		var envelope struct {
			Value json.RawMessage `json:"value"`
		}
		if json.Unmarshal(content, &envelope) != nil || string(envelope.Value) != string(raw) {
			return zero, domain.Fail("conflict", "correct retry arguments changed")
		}
		if e = s.soloSealCommandProof(ctx, tx, binding, commandID, digest); e != nil {
			return zero, e
		}
		var resultID string
		if e = tx.QueryRowContext(ctx, `SELECT result_payload_id FROM solo_command_steps WHERE command_id=? AND step=1 AND state='complete'`, commandID).Scan(&resultID); e != nil {
			return zero, e
		}
		content, e = soloCorrectPayloadContent(ctx, tx, resultID)
		if e != nil {
			return zero, e
		}
		var result struct {
			Value domain.SoloCorrectReceipt `json:"value"`
		}
		if json.Unmarshal(content, &result) != nil || result.Value.CommandID != commandID || result.Value.Kind != args.Kind || result.Value.State != "complete" || domain.ValidateSoloID(result.Value.SessionID) != nil {
			return zero, domain.Fail("integrity_failure", "correct receipt proof is inconsistent")
		}
		binding.id = result.Value.SessionID
		if e = binding.prepare(ctx, s, tx); e != nil {
			return zero, e
		}
		if args.Assertion != nil && args.Assertion.Status == "accepted" {
			if owner == nil {
				return zero, domain.Fail("policy_rejected", "trusted acceptance authority required")
			}
			if e = owner(ctx, binding.principal); e != nil {
				return zero, e
			}
		}
		if _, _, _, _, e = s.correctAuthority(ctx, tx, binding, &binding, binding.epoch); e != nil {
			return zero, e
		}
		if e = s.correctSources(ctx, tx, binding, sources, args); e != nil {
			return zero, e
		}
		return finish(result.Value, binding, binding.epoch)
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return zero, err
	}
	if sessionID == "" {
		beginID, e := newIntakeID()
		if e != nil {
			return zero, e
		}
		receipt, e := s.beginSoloSessionUsing(ctx, tx, binding.principal, binding.binding, token, selector, beginID, domain.SoloSessionBeginArguments{}, admission)
		if e != nil {
			return zero, e
		}
		binding.id = receipt.SessionID
	}
	if err = binding.prepare(ctx, s, tx); err != nil {
		return zero, err
	}
	original := binding
	result := domain.SoloCorrectReceipt{CommandID: commandID, SessionID: binding.id, Kind: args.Kind, State: "complete"}
	switch args.Kind {
	case "value":
		access := &authorizedAccess{store: s, snapshot: snapshot, decision: decision}
		receipt, e := access.reviseValueSoloUsing(ctx, tx, *args.Value, commandID, binding, admission)
		if e != nil {
			return zero, e
		}
		result.Value = &domain.SoloValueCorrectReceipt{ObjectID: receipt.ObjectID, Revision: receipt.Revision}
	case "assertion":
		version, e := s.reviseAssertionSoloUsing(ctx, tx, *args.Assertion, commandID, binding, owner, admission)
		if e != nil {
			return zero, e
		}
		// reviseAssertionSoloUsing revised exactly the addressed Assertion.
		id := args.Assertion.AssertionID
		if !args.Assertion.AddressedByID() {
			if e = tx.QueryRowContext(ctx, `SELECT v.assertion_id FROM intake_events i JOIN assertion_versions v ON v.evidence_id=i.receipt_id WHERE i.source_namespace=? AND i.event_id=? ORDER BY v.version DESC LIMIT 1`, args.Assertion.Source, args.Assertion.EventID).Scan(&id); e != nil {
				return zero, e
			}
		}
		result.Assertion = &domain.SoloAssertionCorrectReceipt{AssertionID: id, Version: version}
		// The accepted version copies its proposal's interpretation and note,
		// so the same report names what the acceptance acknowledged.
		changes, e := soloAssertionProtected(ctx, tx, id, version)
		if e != nil {
			return zero, e
		}
		if args.Assertion.Status == "proposed" && len(changes) > 0 {
			result.Assertion.ProtectedChanges, result.Assertion.Review = changes, "required"
		}
		if args.Assertion.Status == "accepted" && args.Assertion.AcknowledgeProtectedChanges {
			result.Assertion.AcknowledgedProtected = domain.ProtectedClasses(changes)
		}
	case "supersession":
		receipt, e := s.supersedeSoloUsing(ctx, transaction, binding, *args.Supersession, admission)
		if e != nil {
			return zero, e
		}
		result.Supersession = &receipt
	}
	delta := int64(0)
	if args.Value != nil {
		delta = 1
	}
	if args.Supersession != nil {
		delta = 3 + int64(len(args.Supersession.Memberships))
	}
	var originID string
	if err = tx.QueryRowContext(ctx, `SELECT origin_payload_id FROM solo_session_admissions WHERE session_id=? AND origin_kind='direct' AND origin_id=?`, binding.id, commandID).Scan(&originID); err != nil {
		return zero, err
	}
	_, sources, err := s.soloSealPayload(ctx, tx, original, originID, original.epoch)
	if err != nil {
		return zero, err
	}
	fence := func() error {
		if args.Assertion != nil && args.Assertion.Status == "accepted" {
			if owner == nil {
				return domain.Fail("policy_rejected", "trusted acceptance authority required")
			}
			if e := owner(ctx, original.principal); e != nil {
				return e
			}
		}
		if _, _, _, _, e := s.correctAuthority(ctx, tx, original, &original, original.epoch+delta); e != nil {
			return e
		}
		if e := s.correctSources(ctx, tx, original, sources, args); e != nil {
			return e
		}
		if result.Assertion != nil {
			var version int
			if e := tx.QueryRowContext(ctx, `SELECT current_version FROM assertions WHERE assertion_id=?`, result.Assertion.AssertionID).Scan(&version); e != nil {
				return e
			}
			if version != result.Assertion.Version {
				return domain.Fail("conflict", "correct assertion head changed")
			}
		}
		return transaction.check()
	}
	if err = fence(); err != nil {
		return zero, err
	}
	at := time.Now().UTC().UnixMicro()
	request, err := newSoloSourcedPayload(s.identity, binding.principal, selector.CurrentProject, original.epoch, at, requestValue, sources)
	if err != nil {
		return zero, err
	}
	receipt, err := newSoloSourcedPayload(s.identity, binding.principal, selector.CurrentProject, original.epoch, at, result, sources)
	if err != nil {
		return zero, err
	}
	post, err := newSoloSourcedPayload(s.identity, binding.principal, selector.CurrentProject, original.epoch, at, result, sources)
	if err != nil {
		return zero, err
	}
	var grantID, grantRevision any
	if binding.kind == "client" {
		grantID, grantRevision = binding.grant.ID, binding.grant.Revision
	}
	command := map[string]any{"command_id": commandID, "core_id": s.identity, "principal": binding.principal, "binding_kind": binding.kind, "binding_id": binding.binding, "project_scope": selector.CurrentProject, "operation": requestValue.Operation, "request_digest": request.Digest, "request_payload_id": request.ID, "grant_id": grantID, "grant_revision": grantRevision, "policy_epoch": original.epoch, "admitted_at": at}
	step := map[string]any{"command_id": commandID, "step": 1, "previous_digest": nil, "state": "complete", "next_effect_ordinal": 1, "policy_epoch": original.epoch, "postcondition_payload_id": post.ID, "result_payload_id": receipt.ID, "occurred_at": at}
	encoded, _ := json.Marshal(step)
	step["step_digest"] = soloDigest(encoded)
	for _, p := range []soloPayload{request, receipt, post} {
		if err = fence(); err != nil {
			return zero, err
		}
		if err = admitAuthorization(ctx, admission, p); err != nil {
			return zero, err
		}
		if err = fence(); err != nil {
			return zero, err
		}
	}
	if err = admitAuthorization(ctx, admission, map[string]any{"command": command, "step": step, "initial_step": map[string]any{"command_id": commandID, "step": 1}}); err != nil {
		return zero, err
	}
	if err = fence(); err != nil {
		return zero, err
	}
	for _, p := range []soloPayload{request, receipt, post} {
		if err = insertSoloPayload(ctx, tx, p); err != nil {
			return zero, err
		}
	}
	if _, err = tx.ExecContext(ctx, `INSERT INTO solo_commands(command_id,core_id,principal,binding_kind,binding_id,project_scope,operation,request_digest,request_payload_id,grant_id,grant_revision,policy_epoch,admitted_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)`, commandID, s.identity, binding.principal, binding.kind, binding.binding, selector.CurrentProject, requestValue.Operation, request.Digest, request.ID, grantID, grantRevision, original.epoch, at); err != nil {
		return zero, err
	}
	if _, err = tx.ExecContext(ctx, `INSERT INTO solo_command_steps(command_id,step,step_digest,state,next_effect_ordinal,policy_epoch,postcondition_payload_id,result_payload_id,occurred_at) VALUES(?,1,?,'complete',1,?,?,?,?)`, commandID, step["step_digest"], original.epoch, post.ID, receipt.ID, at); err != nil {
		return zero, err
	}
	if _, err = tx.ExecContext(ctx, `INSERT INTO solo_command_initial_steps(command_id,step) VALUES(?,1)`, commandID); err != nil {
		return zero, err
	}
	if err = fence(); err != nil {
		return zero, err
	}
	return finish(result, original, original.epoch+delta)
}

func soloCorrectPayloadContent(ctx context.Context, tx *sql.Tx, id string) ([]byte, error) {
	var content []byte
	err := tx.QueryRowContext(ctx, `SELECT CASE WHEN payload_state='present' AND NOT EXISTS(SELECT 1 FROM erasure_objects WHERE object_kind='solo_payload' AND object_id=payload_id) THEN content END FROM solo_payloads WHERE payload_id=?`, id).Scan(&content)
	if err != nil {
		return nil, err
	}
	if len(content) == 0 {
		return nil, domain.Fail("not_available", "correct retained contents are unavailable")
	}
	return content, nil
}
