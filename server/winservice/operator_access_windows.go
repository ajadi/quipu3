//go:build windows

package winservice

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/ajadi/quipu3/internal/cli"
	"github.com/ajadi/quipu3/internal/clientgrant"
	"github.com/ajadi/quipu3/internal/domain"
	"github.com/ajadi/quipu3/internal/store"
	"github.com/ajadi/quipu3/server/remoteconn"
	"github.com/ajadi/quipu3/server/setup"
)

type accessOperation struct {
	Schema         string    `json:"schema"`
	InstallID      string    `json:"install_id"`
	OperatorSID    string    `json:"operator_sid"`
	Core           string    `json:"core_id"`
	Project        string    `json:"project"`
	OperationID    string    `json:"operation_id"`
	ClientID       string    `json:"client_id"`
	Kind           string    `json:"client_kind"`
	Started        time.Time `json:"started"`
	Expires        time.Time `json:"expires"`
	Status         string    `json:"status"`
	GrantID        string    `json:"grant_id,omitempty"`
	PackageSHA     string    `json:"package_sha256,omitempty"`
	CertificateSHA string    `json:"certificate_sha256,omitempty"`
}

type operatorAccess struct {
	plan       Plan
	config     setup.Config
	owner      *cli.ServerOwner
	operations string
	mu         sync.Mutex
	fault      func(string) error // nil in production, used only by deterministic interruption tests
}

func digestService(b []byte) string               { v := sha256.Sum256(b); return hex.EncodeToString(v[:]) }
func (a *operatorAccess) opPath(id string) string { return filepath.Join(a.operations, id+".json") }
func (a *operatorAccess) packagePath(id string) string {
	return filepath.Join(a.plan.HandoffRoot(), "access-"+id+".json")
}
func (a *operatorAccess) certPath(id string) string {
	return filepath.Join(a.plan.HandoffRoot(), "certificate-"+id+".pem")
}
func (a *operatorAccess) validOperation(op accessOperation) bool {
	if op.GrantID != "" && domain.ValidateID(op.GrantID) != nil {
		return false
	}
	if op.PackageSHA != "" && !shaPattern.MatchString(op.PackageSHA) || op.CertificateSHA != "" && !shaPattern.MatchString(op.CertificateSHA) {
		return false
	}
	switch op.Status {
	case "intent", "not_issued":
	case "exported":
		if op.GrantID == "" || op.PackageSHA == "" || op.CertificateSHA == "" {
			return false
		}
	case "revoke_required", "recovered_revoked", "revoked":
		if op.GrantID == "" {
			return false
		}
	default:
		return false
	}
	return op.Schema == "quipu-service-access-operation/v1" && op.InstallID == a.plan.InstallID && op.OperatorSID == a.plan.OperatorSID &&
		op.Core == a.owner.Store.Identity() && op.Project == a.owner.Project && domain.ValidateID(op.OperationID) == nil && clientIDValid(op.ClientID) &&
		(op.Kind == "codex" || op.Kind == "claude") && !op.Started.IsZero() && op.Expires.After(op.Started) && op.Expires.Sub(op.Started) <= 24*time.Hour
}
func (a *operatorAccess) readOperation(id string) (accessOperation, []byte, error) {
	var op accessOperation
	path := a.opPath(id)
	held, e := openCheckedPath(path, false, false, a.plan.ServiceSID, "")
	if e != nil {
		return op, nil, e
	}
	defer held.Close()
	b, e := readHeld(held.File(), 16384)
	if e != nil || domain.DecodeExactJSON(b, &op, 16384) != nil || !a.validOperation(op) || op.OperationID != id {
		return op, nil, serviceError("E_ACCESS_JOURNAL")
	}
	return op, b, nil
}
func (a *operatorAccess) saveOperation(op accessOperation, prior []byte) error {
	if !a.validOperation(op) {
		return serviceError("E_ACCESS_JOURNAL")
	}
	path := a.opPath(op.OperationID)
	b, _ := json.Marshal(op)
	if prior == nil {
		if _, e := os.Lstat(path); !os.IsNotExist(e) {
			return serviceError("E_ACCESS_OPERATION_EXISTS")
		}
		return newServiceFile(path, append(b, '\n'), "")
	}
	old, current, e := a.readOperation(op.OperationID)
	if e != nil || !bytes.Equal(current, prior) || !sameAccessBinding(old, op) {
		return serviceError("E_ACCESS_JOURNAL_CHANGED")
	}
	tmp := path + ".new"
	if _, e := os.Lstat(tmp); !os.IsNotExist(e) {
		return serviceError("E_ACCESS_JOURNAL_PENDING")
	}
	if e = newServiceFile(tmp, append(b, '\n'), ""); e != nil {
		return e
	}
	if e = a.checkpoint("after_journal_stage"); e != nil {
		return e
	}
	if renameServiceSibling(tmp, path, false, false, a.plan.ServiceSID, "", true) != nil {
		return serviceError("E_ACCESS_JOURNAL_COMMIT")
	}
	return nil
}
func (a *operatorAccess) reply(op accessOperation) OperatorReply {
	return OperatorReply{Status: op.Status, GrantID: op.GrantID, PackageSHA: op.PackageSHA, CertificateSHA: op.CertificateSHA, Expires: op.Expires.Format(time.RFC3339Nano), Endpoint: a.config.Endpoint, RevokeRequired: op.Status == "revoke_required"}
}
func (a *operatorAccess) checkpoint(stage string) error {
	if a.fault != nil {
		return a.fault(stage)
	}
	return nil
}

// A pending intent is never re-issued. The Core-generated ID is made durable
// by its trusted precommit callback. No inference from client names or clocks.
func (a *operatorAccess) recoverOperation(ctx context.Context, op accessOperation, prior []byte) (accessOperation, error) {
	// A staged image is not a commit. Verify its immutable binding before
	// removing only our own derived file; an incomplete publication is revoked.
	staged := a.opPath(op.OperationID) + ".new"
	if _, e := os.Lstat(staged); e == nil {
		h, e := openCheckedPath(staged, false, false, a.plan.ServiceSID, "")
		if e != nil {
			return op, e
		}
		b, e := readHeld(h.File(), 16384)
		h.Close()
		var next accessOperation
		if e != nil || domain.DecodeExactJSON(b, &next, 16384) != nil || !a.validOperation(next) || !sameAccessBinding(op, next) {
			return op, serviceError("E_ACCESS_JOURNAL_PENDING")
		}
		if op.GrantID == "" {
			op.GrantID = next.GrantID
		}
		if e = removeServiceFile(staged, false, a.plan.ServiceSID, "", b); e != nil {
			return op, serviceError("E_ACCESS_JOURNAL_PENDING")
		}
		if op.Status == "exported" {
			op.Status = "revoke_required"
		}
	} else if !os.IsNotExist(e) {
		return op, serviceError("E_ACCESS_JOURNAL_PENDING")
	}
	if op.Status != "intent" && op.Status != "revoke_required" {
		return op, nil
	}
	principal, e := store.LocalPrincipal()
	if e != nil {
		return op, e
	}
	var grant *store.LocalClientGrantReceipt
	if op.GrantID != "" {
		grant, e = a.owner.Store.FindLocalClientGrantReceipt(ctx, principal, a.owner.Project, op.ClientID, op.GrantID, op.Expires)
		if e != nil {
			return op, e
		}
	}
	if grant == nil {
		op.Status = "not_issued"
	} else {
		op.GrantID = grant.ID
		if !grant.Revoked {
			if e = a.owner.Service.RevokeClientGrant(ctx, grant.ID); e != nil {
				op.Status = "revoke_required"
				_ = a.saveOperation(op, prior)
				return op, e
			}
		}
		op.Status = "recovered_revoked"
	}
	if e = a.saveOperation(op, prior); e != nil {
		return op, e
	}
	return op, nil
}

func sameAccessBinding(a, b accessOperation) bool {
	return a.Schema == b.Schema && a.InstallID == b.InstallID && a.OperatorSID == b.OperatorSID && a.Core == b.Core && a.Project == b.Project && a.OperationID == b.OperationID && a.ClientID == b.ClientID && a.Kind == b.Kind && a.Started.Equal(b.Started) && a.Expires.Equal(b.Expires) && (a.GrantID == "" || a.GrantID == b.GrantID)
}

func (a *operatorAccess) Handle(ctx context.Context, r OperatorRequest) OperatorReply {
	a.mu.Lock()
	defer a.mu.Unlock()
	fail := func(code string) OperatorReply { return OperatorReply{Status: "failed", Code: code} }
	if !validOperatorRequest(a.plan, r) {
		return fail("E_OPERATOR_BINDING")
	}
	if r.Action == "status" {
		op, prior, e := a.readOperation(r.OperationID)
		if e != nil {
			return fail("E_ACCESS_NOT_FOUND")
		}
		op, e = a.recoverOperation(ctx, op, prior)
		if e != nil {
			reply := a.reply(op)
			reply.Code = "E_ACCESS_RECOVERY"
			return reply
		}
		return a.reply(op)
	}
	if r.Action == "revoke" {
		// Revocation addresses the exact original issuance receipt. An inert
		// orphan or a full admission directory must never disable this path.
		id := r.OperationID
		op, prior, e := a.readOperation(id)
		if e != nil || op.GrantID != r.GrantID {
			return fail("E_ACCESS_FOREIGN_GRANT")
		}
		op, e = a.recoverOperation(ctx, op, prior)
		if e != nil {
			reply := a.reply(op)
			reply.Code = "E_ACCESS_RECOVERY"
			return reply
		}
		_, prior, e = a.readOperation(id)
		if e != nil {
			return fail("E_ACCESS_JOURNAL")
		}
		if op.Status == "revoked" || op.Status == "recovered_revoked" {
			return a.reply(op)
		}
		op.Status = "revoke_required"
		if a.saveOperation(op, prior) != nil {
			return OperatorReply{Status: "revoke_required", GrantID: r.GrantID, RevokeRequired: true, Code: "E_ACCESS_JOURNAL_COMMIT"}
		}
		_, prior, e = a.readOperation(id)
		if e != nil {
			return fail("E_ACCESS_JOURNAL")
		}
		op, e = a.recoverOperation(ctx, op, prior)
		if e != nil {
			reply := a.reply(op)
			reply.Code = "E_ACCESS_REVOKE"
			return reply
		}
		return a.reply(op)
	}
	// Keep historical receipts addressable. Admission and recovery only need
	// the exact operation's files; counting unrelated receipts adds no fence.
	if _, e := os.Lstat(a.opPath(r.OperationID)); !os.IsNotExist(e) {
		return fail("E_ACCESS_OPERATION_EXISTS")
	}
	start := time.Now().UTC().Truncate(time.Microsecond)
	op := accessOperation{Schema: "quipu-service-access-operation/v1", InstallID: a.plan.InstallID, OperatorSID: a.plan.OperatorSID, Core: a.owner.Store.Identity(), Project: a.owner.Project, OperationID: r.OperationID, ClientID: r.ClientID, Kind: r.ClientKind, Started: start, Expires: start.Add(time.Duration(r.TTLSeconds) * time.Second), Status: "intent"}
	if a.saveOperation(op, nil) != nil {
		return fail("E_ACCESS_JOURNAL")
	}
	_, prior, e := a.readOperation(op.OperationID)
	if e != nil {
		return fail("E_ACCESS_JOURNAL")
	}
	if a.checkpoint("after_intent") != nil {
		return fail("E_ACCESS_OUTCOME_UNKNOWN")
	}
	token, e := a.owner.Service.IssueClientGrantWithReceipt(ctx, clientgrant.Spec{ClientID: r.ClientID, Project: a.owner.Project, Actions: []string{"read", "intake"}, Expires: op.Expires}, func(id string) error {
		op.GrantID = id
		if e := a.saveOperation(op, prior); e != nil {
			return e
		}
		_, updated, e := a.readOperation(op.OperationID)
		if e == nil {
			prior = updated
		}
		return e
	})
	if e != nil {
		op, recoveryErr := a.recoverOperation(ctx, op, prior)
		reply := a.reply(op)
		reply.Code = "E_ACCESS_ISSUE"
		if recoveryErr != nil {
			reply.Status = "outcome_unknown"
			reply.RevokeRequired = true
		}
		return reply
	}
	parts := strings.Split(token, ".")
	if len(parts) != 3 || parts[1] != op.GrantID {
		return fail("E_ACCESS_OUTCOME_UNKNOWN")
	}
	if a.checkpoint("after_issue_before_publication") != nil {
		return fail("E_ACCESS_OUTCOME_UNKNOWN")
	}
	bundle, _ := json.Marshal(setup.Access{Schema: setup.AccessSchema, Endpoint: a.config.Endpoint, ProjectID: a.config.ProjectID, ClientID: r.ClientID, ClientKind: r.ClientKind, GrantID: op.GrantID, Expires: op.Expires, Token: token})
	certificate, e := os.ReadFile(a.config.Certificate)
	if e == nil && len(certificate) <= 65536 {
		e = newServiceFile(a.certPath(op.GrantID), certificate, a.plan.OperatorSID)
	} else {
		e = serviceError("E_ACCESS_CERTIFICATE")
	}
	if e == nil {
		e = newServiceFile(a.packagePath(op.GrantID), bundle, a.plan.OperatorSID)
	}
	if e != nil {
		op.Status = "revoke_required"
		_ = a.saveOperation(op, prior)
		_, updated, _ := a.readOperation(op.OperationID)
		op, recoveryErr := a.recoverOperation(ctx, op, updated)
		reply := a.reply(op)
		reply.Code = "E_ACCESS_PUBLICATION"
		if recoveryErr != nil {
			reply.RevokeRequired = true
		}
		return reply
	}
	op.PackageSHA, op.CertificateSHA = digestService(bundle), digestService(certificate)
	op.Status = "exported"
	if a.checkpoint("after_publication_before_receipt") != nil {
		return fail("E_ACCESS_OUTCOME_UNKNOWN")
	}
	if a.saveOperation(op, prior) != nil {
		return OperatorReply{Status: "revoke_required", GrantID: op.GrantID, RevokeRequired: true, Code: "E_ACCESS_JOURNAL_COMMIT"}
	}
	return a.reply(op)
}

// Claim creates an ordinary strict operator-owned package for the unchanged
// importer. Service-owned credential files are never directly imported.
func claimOperatorAccess(p Plan, r OperatorReply, destination string) (string, string, error) {
	sid, e := tokenSID()
	if e != nil || sid != p.OperatorSID || r.Status != "exported" || domain.ValidateID(r.GrantID) != nil || !shaPattern.MatchString(r.PackageSHA) || !shaPattern.MatchString(r.CertificateSHA) {
		return "", "", serviceError("E_ACCESS_CLAIM")
	}
	b, e := readHandoffFile(filepath.Join(p.HandoffRoot(), "access-"+r.GrantID+".json"), p.ServiceSID, p.OperatorSID, 8192)
	if e != nil || digestService(b) != r.PackageSHA {
		return "", "", serviceError("E_ACCESS_HANDOFF")
	}
	cert, e := readHandoffFile(filepath.Join(p.HandoffRoot(), "certificate-"+r.GrantID+".pem"), p.ServiceSID, p.OperatorSID, 1<<20)
	if e != nil || digestService(cert) != r.CertificateSHA {
		return "", "", serviceError("E_ACCESS_CERTIFICATE")
	}
	var access setup.Access
	if domain.DecodeExactJSON(b, &access, 8192) != nil || access.Schema != setup.AccessSchema || access.GrantID != r.GrantID || access.Endpoint != r.Endpoint || !time.Now().Before(access.Expires) {
		return "", "", serviceError("E_ACCESS_BINDING")
	}
	accessPath := filepath.Join(destination, "access-"+r.GrantID+".json")
	certPath := filepath.Join(destination, "certificate-"+r.GrantID+".pem")
	if e = writeClaimFile(certPath, cert); e != nil {
		return "", "", serviceError("E_ACCESS_DESTINATION")
	}
	if e = writeClaimFile(accessPath, b); e != nil {
		return "", "", serviceError("E_ACCESS_DESTINATION")
	}
	return accessPath, certPath, nil
}

func writeClaimFile(path string, b []byte) error {
	if _, e := os.Lstat(path); e == nil {
		prior, e := remoteconn.SecureRead(path, 65536)
		if e != nil || !bytes.Equal(prior, b) {
			return serviceError("E_ACCESS_DESTINATION")
		}
		return nil
	} else if !os.IsNotExist(e) {
		return serviceError("E_ACCESS_DESTINATION")
	}
	return remoteconn.PrivateWrite(path, b)
}
