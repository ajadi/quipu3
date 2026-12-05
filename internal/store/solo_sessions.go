package store

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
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

// SoloSessionReceipt describes registry creation only. Writer enrollment and
// draining must be implemented before a session can claim complete coverage.
type SoloSessionReceipt = domain.SoloSessionReceipt

// BeginSoloSession accepts identity from trusted local composition, never from
// operation JSON. It does not register or advertise an MCP operation.
func (s *Store) BeginSoloSession(ctx context.Context, principal, binding string, selector scopepolicy.Selector, commandID string, args domain.SoloSessionBeginArguments, admission scopepolicy.Admission) (SoloSessionReceipt, error) {
	return s.beginSoloSession(ctx, principal, binding, "", selector, commandID, args, admission)
}

// BeginSoloClientSession resolves the client binding from its current credential
// inside the same transaction as command admission and receipt publication.
func (s *Store) BeginSoloClientSession(ctx context.Context, token string, selector scopepolicy.Selector, commandID string, args domain.SoloSessionBeginArguments, admission scopepolicy.Admission) (SoloSessionReceipt, error) {
	return s.beginSoloSession(ctx, "", "", token, selector, commandID, args, admission)
}

func soloDigest(value []byte) string {
	d := sha256.Sum256(value)
	return hex.EncodeToString(d[:])
}

type soloBeginRequest struct {
	Version   string                           `json:"version"`
	Operation string                           `json:"operation"`
	Selector  scopepolicy.Selector             `json:"selector"`
	Arguments domain.SoloSessionBeginArguments `json:"arguments"`
	CommandID string                           `json:"command_id"`
}

type soloPayload struct {
	ID            string          `json:"payload_id"`
	Core          string          `json:"core_id"`
	Principal     string          `json:"principal"`
	Project       string          `json:"project_scope"`
	Epoch         int64           `json:"policy_epoch"`
	State         string          `json:"payload_state"`
	Content       json.RawMessage `json:"content"`
	Digest        string          `json:"content_digest"`
	At            int64           `json:"admitted_at"`
	SourceCount   int             `json:"source_count"`
	SourcesDigest string          `json:"sources_digest"`
}

func newSoloPayload(core, principal, project string, epoch, at int64, value any) (soloPayload, error) {
	return newSoloSourcedPayload(core, principal, project, epoch, at, value, nil)
}

// loadSoloBeginReceipt proves the immutable initial transition, independently
// of subsequent session phases. A later seal must not rewrite a begin receipt.
func loadSoloBeginReceipt(ctx context.Context, tx *sql.Tx, commandID string) (SoloSessionReceipt, error) {
	var zero SoloSessionReceipt
	var hash, postID, resultID, content, digest, postContent, postDigest string
	var epoch, at int64
	err := tx.QueryRowContext(ctx, `SELECT z.step_digest,z.policy_epoch,z.postcondition_payload_id,z.result_payload_id,z.occurred_at,p.content,p.content_digest,q.content,q.content_digest
		FROM solo_commands c JOIN solo_command_initial_steps i ON i.command_id=c.command_id AND i.step=1
		JOIN solo_command_steps z ON z.command_id=i.command_id AND z.step=i.step
		JOIN solo_payloads p ON p.payload_id=z.result_payload_id
		JOIN solo_payloads q ON q.payload_id=z.postcondition_payload_id
		JOIN solo_payload_seals ps ON ps.payload_id=p.payload_id
		JOIN solo_payload_seals qs ON qs.payload_id=q.payload_id
		WHERE c.command_id=? AND z.state='complete' AND z.previous_digest IS NULL AND z.next_effect_ordinal=1
		AND z.policy_epoch=c.policy_epoch AND z.occurred_at=c.admitted_at
		AND p.payload_state='present' AND q.payload_state='present'
		AND p.core_id=c.core_id AND q.core_id=c.core_id AND p.principal=c.principal AND q.principal=c.principal
		AND p.project_scope=c.project_scope AND q.project_scope=c.project_scope
		AND p.policy_epoch=z.policy_epoch AND q.policy_epoch=z.policy_epoch
		AND p.admitted_at=z.occurred_at AND q.admitted_at=z.occurred_at
		AND ps.source_count=0 AND qs.source_count=0 AND ps.sources_digest=? AND qs.sources_digest=?`, commandID, soloDigest([]byte("[]")), soloDigest([]byte("[]"))).Scan(&hash, &epoch, &postID, &resultID, &at, &content, &digest, &postContent, &postDigest)
	if errors.Is(err, sql.ErrNoRows) {
		return zero, domain.Fail("not_available", "Solo receipt proof is unavailable")
	}
	if err != nil {
		return zero, err
	}
	step, err := json.Marshal(map[string]any{"command_id": commandID, "step": 1, "previous_digest": nil, "state": "complete", "next_effect_ordinal": 1, "policy_epoch": epoch, "postcondition_payload_id": postID, "result_payload_id": resultID, "occurred_at": at})
	if err != nil {
		return zero, err
	}
	var result, post struct {
		Version string                   `json:"version"`
		Value   SoloSessionReceipt       `json:"value"`
		Sources []domain.SoloExactTarget `json:"sources"`
	}
	if soloDigest(step) != hash || soloDigest([]byte(content)) != digest || soloDigest([]byte(postContent)) != postDigest || json.Unmarshal([]byte(content), &result) != nil || json.Unmarshal([]byte(postContent), &post) != nil || result.Version != "solo-payload/v1" || post.Version != result.Version || len(result.Sources) != 0 || len(post.Sources) != 0 || post.Value != result.Value || result.Value.CommandID != commandID || domain.ValidateSoloID(result.Value.SessionID) != nil || result.Value.Phase != "active" || result.Value.Revision != 1 {
		return zero, domain.Fail("integrity_failure", "Solo receipt proof is inconsistent")
	}
	var exists bool
	err = tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM solo_sessions s JOIN solo_session_phases p ON p.session_id=s.session_id AND p.revision=1 JOIN solo_commands c ON c.command_id=p.command_id
		WHERE s.session_id=? AND c.command_id=? AND p.phase='active' AND p.occurred_at=c.admitted_at AND s.created_at=c.admitted_at
		AND s.core_id=c.core_id AND s.principal=c.principal AND s.binding_kind=c.binding_kind AND s.binding_id=c.binding_id AND s.project_scope=c.project_scope)`, result.Value.SessionID, commandID).Scan(&exists)
	if err != nil {
		return zero, err
	}
	if !exists {
		return zero, domain.Fail("integrity_failure", "Solo session registry proof is inconsistent")
	}
	return result.Value, nil
}

func (s *Store) DeliverSoloSessionBegin(ctx context.Context, principal, binding string, selector scopepolicy.Selector, commandID string, args domain.SoloSessionBeginArguments, admission scopepolicy.Admission, publish func(context.Context, domain.SoloSessionReceipt) error) error {
	if publish == nil {
		return domain.Invalid("publication callback required")
	}
	_, err := s.beginSoloSession(ctx, principal, binding, "", selector, commandID, args, admission, publish)
	return err
}

func (s *Store) DeliverSoloClientSessionBegin(ctx context.Context, token string, selector scopepolicy.Selector, commandID string, args domain.SoloSessionBeginArguments, admission scopepolicy.Admission, publish func(context.Context, domain.SoloSessionReceipt) error) error {
	if publish == nil {
		return domain.Invalid("publication callback required")
	}
	_, err := s.beginSoloSession(ctx, "", "", token, selector, commandID, args, admission, publish)
	return err
}

func (s *Store) beginSoloSession(ctx context.Context, principal, binding, token string, selector scopepolicy.Selector, commandID string, args domain.SoloSessionBeginArguments, admission scopepolicy.Admission, publication ...func(context.Context, domain.SoloSessionReceipt) error) (SoloSessionReceipt, error) {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	if err := s.lockClientReadAuthority(ctx); err != nil {
		return SoloSessionReceipt{}, err
	}
	defer s.authority.RUnlock()
	transaction, err := s.beginLeaseTransaction(ctx)
	if err != nil {
		return SoloSessionReceipt{}, err
	}
	defer transaction.close()
	tx := transaction.tx
	original := soloIntakeAdmission{principal: principal, binding: binding, token: token, selector: selector}
	original, _, _, lease, err := s.correctAuthority(ctx, tx, original, nil, 0)
	if err != nil {
		return SoloSessionReceipt{}, err
	}
	parentContext := ctx
	ctx, err = transaction.arm(lease)
	if err != nil {
		return SoloSessionReceipt{}, err
	}
	receipt, err := s.beginSoloSessionUsing(ctx, tx, principal, binding, token, selector, commandID, args, admission)
	if err != nil {
		return SoloSessionReceipt{}, err
	}
	original.id = receipt.SessionID
	checked, _, _, _, err := s.correctAuthority(ctx, tx, original, &original, original.epoch)
	if err != nil {
		return SoloSessionReceipt{}, err
	}
	if err = checked.prepare(ctx, s, tx); err != nil {
		return SoloSessionReceipt{}, err
	}
	if err = transaction.commit(); err != nil {
		return SoloSessionReceipt{}, err
	}
	if err = transaction.close(); err != nil {
		return SoloSessionReceipt{}, err
	}
	ctx = parentContext
	if len(publication) > 0 {
		read, e := s.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
		if e != nil {
			return SoloSessionReceipt{}, e
		}
		defer read.Rollback()
		fresh := original
		if e = fresh.prepare(ctx, s, read); e != nil {
			return SoloSessionReceipt{}, e
		}
		if fresh.epoch != original.epoch || fresh.principal != original.principal || fresh.kind != original.kind || fresh.binding != original.binding || !reflect.DeepEqual(fresh.grant, original.grant) {
			return SoloSessionReceipt{}, domain.Fail("conflict", "begin publication authority changed")
		}
		if original.expiresAt.Before(fresh.expiresAt) {
			fresh.expiresAt = original.expiresAt
		}
		proof, e := loadSoloBeginReceipt(ctx, read, commandID)
		if e != nil {
			return SoloSessionReceipt{}, e
		}
		if proof != receipt {
			return SoloSessionReceipt{}, domain.Fail("integrity_failure", "begin receipt changed")
		}
		work, stop := context.WithDeadline(ctx, fresh.expiresAt)
		defer stop()
		if work.Err() != nil {
			return SoloSessionReceipt{}, work.Err()
		}
		if !time.Now().Before(fresh.expiresAt) {
			return SoloSessionReceipt{}, context.DeadlineExceeded
		}
		if e = read.Commit(); e != nil {
			return SoloSessionReceipt{}, e
		}
		if e = publication[0](work, receipt); e != nil {
			return SoloSessionReceipt{}, e
		}
		if work.Err() != nil {
			return SoloSessionReceipt{}, work.Err()
		}
		if !time.Now().Before(fresh.expiresAt) {
			return SoloSessionReceipt{}, context.DeadlineExceeded
		}
	}
	return receipt, nil
}

// beginSoloSessionUsing preserves the registry command and its initial proof
// inside the caller's transaction. It never publishes an independent begin.
func (s *Store) beginSoloSessionUsing(ctx context.Context, tx *sql.Tx, principal, binding, token string, selector scopepolicy.Selector, commandID string, args domain.SoloSessionBeginArguments, admission scopepolicy.Admission) (SoloSessionReceipt, error) {
	var zero SoloSessionReceipt
	if domain.ValidateSoloID(commandID) != nil || len(args.Label) > 128 || !utf8.ValidString(args.Label) || strings.ContainsRune(args.Label, 0) {
		return zero, domain.Invalid("invalid Solo session command or label")
	}
	client := token != ""
	if !client && (!scopepolicy.Text(principal) || !scopepolicy.Text(binding) || len(binding) > 128) {
		return zero, domain.Invalid("trusted local session binding is required")
	}
	// Clone caller-owned slices before policy callbacks or asynchronous mutation.
	selector.RelatedScopes = append([]string(nil), selector.RelatedScopes...)
	slices.Sort(selector.RelatedScopes)
	var err error
	kind := "local"
	var grant clientGrant
	var issuedGrant clientGrant
	var issuedExpiry time.Time
	authorize := func() (int64, error) {
		now := time.Now().UTC()
		if !issuedExpiry.IsZero() && !now.Before(issuedExpiry) {
			return 0, domain.Fail("policy_rejected", "original Solo begin authority expired")
		}
		expires := time.Time{}
		if client {
			g, e := s.validClientGrant(ctx, tx, token, selector.CurrentProject, "operations", now)
			if e != nil {
				return 0, e
			}
			grant = g
			if !issuedExpiry.IsZero() && !reflect.DeepEqual(g, issuedGrant) {
				return 0, domain.Fail("policy_rejected", "original Solo begin grant changed")
			}
			expires = time.UnixMicro(g.Expires)
			principal, binding, kind = g.Owner, g.ClientID, "client"
		}
		// Beginning a registry has no object targets; it still requires explicit
		// project read and write authority, including the actual selector guards.
		snapshot, e := s.authorizationRootSnapshot(ctx, tx)
		if e != nil {
			return 0, e
		}
		var epoch int64
		for _, operation := range []string{"get", "write"} {
			var d scopepolicy.Decision
			if client {
				d, e = snapshot.ResolveProjectOnly(principal, &selector, operation, now)
			} else {
				d, e = snapshot.Resolve(principal, &selector, operation, now)
			}
			if e != nil {
				return 0, e
			}
			if _, ok := d.Grants[selector.CurrentProject]; !ok {
				return 0, domain.Fail("policy_rejected", "Solo project authority is unavailable")
			}
			if operation == "write" {
				if e = d.InitialMemberships([]string{selector.CurrentProject}); e != nil {
					return 0, e
				}
			}
			if !now.Before(d.ExpiresAt) {
				return 0, domain.Fail("policy_rejected", "Solo authority expired")
			}
			epoch = d.Epoch
			if expires.IsZero() || d.ExpiresAt.Before(expires) {
				expires = d.ExpiresAt
			}
		}
		if issuedExpiry.IsZero() {
			issuedExpiry, issuedGrant = expires, grant
		}
		return epoch, ctx.Err()
	}
	epoch, err := authorize()
	if err != nil {
		return zero, err
	}
	request, err := newSoloPayload(s.identity, principal, selector.CurrentProject, epoch, time.Now().UTC().UnixMicro(), soloBeginRequest{domain.SoloOperationsVersion, "session.begin", selector, args, commandID})
	if err != nil {
		return zero, err
	}
	var oldPrincipal, oldKind, oldBinding, oldProject, oldOperation, oldDigest string
	err = tx.QueryRowContext(ctx, `SELECT principal,binding_kind,binding_id,project_scope,operation,request_digest FROM solo_commands WHERE command_id=?`, commandID).Scan(&oldPrincipal, &oldKind, &oldBinding, &oldProject, &oldOperation, &oldDigest)
	if err == nil {
		if oldPrincipal != principal || oldKind != kind || oldBinding != binding || oldProject != selector.CurrentProject || oldOperation != "session.begin" || oldDigest != request.Digest {
			return zero, domain.Fail("conflict", "Solo command identity is already bound")
		}
		receipt, e := loadSoloBeginReceipt(ctx, tx, commandID)
		if e != nil {
			return zero, e
		}
		if _, err = authorize(); err != nil {
			return zero, err
		}
		return receipt, nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return zero, err
	}
	var ownerPending, storePending int
	err = tx.QueryRowContext(ctx, `SELECT coalesce(sum(c.principal=?),0),count(*) FROM solo_commands c JOIN solo_command_steps z ON z.command_id=c.command_id WHERE z.step=(SELECT max(step) FROM solo_command_steps WHERE command_id=c.command_id) AND z.state NOT IN ('complete','failed')`, principal).Scan(&ownerPending, &storePending)
	if err != nil {
		return zero, err
	}
	if ownerPending >= 1000 || storePending >= 10000 {
		return zero, domain.Fail("quota_exceeded", "Solo unfinished command limit reached")
	}
	sessionID, err := newIntakeID()
	if err != nil {
		return zero, err
	}
	receipt := SoloSessionReceipt{CommandID: commandID, SessionID: sessionID, Phase: "active", Revision: 1}
	result, err := newSoloPayload(s.identity, principal, selector.CurrentProject, epoch, request.At, receipt)
	if err != nil {
		return zero, err
	}
	post, err := newSoloPayload(s.identity, principal, selector.CurrentProject, epoch, request.At, map[string]any{"session_id": receipt.SessionID, "phase": "active", "revision": 1, "command_id": commandID})
	if err != nil {
		return zero, err
	}
	label, err := newSoloPayload(s.identity, principal, selector.CurrentProject, epoch, request.At, args)
	if err != nil {
		return zero, err
	}
	var grantID, grantRevision any
	if client {
		grantID, grantRevision = grant.ID, grant.Revision
	}
	command := map[string]any{"command_id": commandID, "core_id": s.identity, "principal": principal, "binding_kind": kind, "binding_id": binding, "project_scope": selector.CurrentProject, "operation": "session.begin", "request_digest": request.Digest, "request_payload_id": request.ID, "preview_id": nil, "grant_id": grantID, "grant_revision": grantRevision, "policy_epoch": epoch, "admitted_at": request.At}
	session := map[string]any{"session_id": receipt.SessionID, "core_id": s.identity, "principal": principal, "binding_kind": kind, "binding_id": binding, "project_scope": selector.CurrentProject, "label_payload_id": label.ID, "created_at": request.At}
	phase := map[string]any{"session_id": receipt.SessionID, "revision": 1, "phase": "active", "admission_cutoff": nil, "effect_count": nil, "effects_digest": nil, "occurred_at": request.At, "command_id": commandID}
	step := map[string]any{"command_id": commandID, "step": 1, "previous_digest": nil, "state": "complete", "next_effect_ordinal": 1, "policy_epoch": epoch, "postcondition_payload_id": post.ID, "result_payload_id": result.ID, "occurred_at": request.At}
	stepBytes, err := json.Marshal(step)
	if err != nil {
		return zero, err
	}
	step["step_digest"] = soloDigest(stepBytes)
	for _, p := range []soloPayload{request, label, result, post} {
		if err = admitAuthorization(ctx, admission, p); err != nil {
			return zero, err
		}
	}
	if err = admitAuthorization(ctx, admission, map[string]any{"command": command, "session": session, "phase": phase, "step": step, "initial_step": map[string]any{"command_id": commandID, "step": 1}}); err != nil {
		return zero, err
	}
	// No SQL mutation precedes admission of every retained value and metadata row.
	for _, p := range []soloPayload{request, label, result, post} {
		if err = insertSoloPayload(ctx, tx, p); err != nil {
			return zero, err
		}
	}
	if _, err = tx.ExecContext(ctx, `INSERT INTO solo_commands(command_id,core_id,principal,binding_kind,binding_id,project_scope,operation,request_digest,request_payload_id,grant_id,grant_revision,policy_epoch,admitted_at) VALUES(?,?,?,?,?,?,'session.begin',?,?,?,?,?,?)`, commandID, s.identity, principal, kind, binding, selector.CurrentProject, request.Digest, request.ID, grantID, grantRevision, epoch, request.At); err != nil {
		return zero, err
	}
	if _, err = tx.ExecContext(ctx, `INSERT INTO solo_sessions(session_id,core_id,principal,binding_kind,binding_id,project_scope,label_payload_id,created_at) VALUES(?,?,?,?,?,?,?,?)`, receipt.SessionID, s.identity, principal, kind, binding, selector.CurrentProject, label.ID, request.At); err != nil {
		return zero, err
	}
	if _, err = tx.ExecContext(ctx, `INSERT INTO solo_session_phases(session_id,revision,phase,occurred_at,command_id) VALUES(?,1,'active',?,?)`, receipt.SessionID, request.At, commandID); err != nil {
		return zero, err
	}
	if _, err = tx.ExecContext(ctx, `INSERT INTO solo_command_steps(command_id,step,step_digest,state,next_effect_ordinal,policy_epoch,postcondition_payload_id,result_payload_id,occurred_at) VALUES(?,1,?,'complete',1,?,?,?,?)`, commandID, step["step_digest"], epoch, post.ID, result.ID, request.At); err != nil {
		return zero, err
	}
	if _, err = tx.ExecContext(ctx, `INSERT INTO solo_command_initial_steps(command_id,step) VALUES(?,1)`, commandID); err != nil {
		return zero, err
	}
	if current, e := authorize(); e != nil {
		return zero, e
	} else if current != epoch {
		return zero, domain.Fail("conflict", "Solo policy epoch changed")
	}
	return receipt, nil
}
