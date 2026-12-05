package store

import (
	"bytes"
	"context"
	"encoding/json"
	"math"
	"slices"
	"time"

	"github.com/ajadi/quipu3/internal/domain"
	"github.com/ajadi/quipu3/internal/scopepolicy"
)

// This records the Store's actual owner-checked attempt. Serialized bytes alone
// are not an owner capability, an enrollment certificate, or permission to ACK.
// A trusted retained issuer path and complete original cut remain mandatory.
type erasureOriginalOwnerOrigin struct {
	Version            int64                `json:"version"`
	Origin             string               `json:"origin"`
	CoreID             string               `json:"core_id"`
	ReceiptID          string               `json:"receipt_id"`
	Principal          string               `json:"principal"`
	SourceEpoch        int64                `json:"source_epoch"`
	CommandFingerprint string               `json:"command_fingerprint"`
	ClosureFingerprint string               `json:"closure_fingerprint"`
	Selector           scopepolicy.Selector `json:"selector"`
}

type erasureOriginalAttempt struct {
	Owner json.RawMessage `json:"owner_origin"`
	Write json.RawMessage `json:"write_decision"`
	Get   json.RawMessage `json:"get_decision"`
}

// Mint only in the final recordErasure cohort, with its actual private seeds and
// owner callback. It produces an admitted, transaction-local candidate; it does
// not publish a native issuance or silently enroll a legacy store.
func mintErasureOriginalAttempt(ctx context.Context, owner erasureOwner, principal string,
	selector *scopepolicy.Selector, request domain.ErasureRequest, receipt domain.ErasureReceipt,
	p *erasureSeeds) (*erasureOriginalAttempt, error) {
	if owner == nil || p == nil || selector == nil || len(p.access.decisions) != 2 ||
		p.access.decisions[0] == nil || p.access.decisions[1] == nil {
		return nil, errErasureOriginalUnavailable
	}
	if err := owner(ctx, principal); err != nil {
		return nil, err
	}
	_, intent, fingerprint, err := erasureIntent(principal, selector, request)
	if err != nil {
		return nil, err
	}
	if !bytes.Equal(intent, p.intent) || fingerprint != p.fingerprint ||
		p.snapshot.Epoch < 1 || p.snapshot.Epoch == math.MaxInt64 ||
		receipt.PolicyEpoch != p.snapshot.Epoch+1 || receipt.CoreID != p.snapshot.CoreID ||
		!canonicalCutoverID(receipt.ReceiptID) || !validSHA256(receipt.ClosureFingerprint) {
		return nil, errErasureOriginalUnavailable
	}
	var command knowledgeIntent
	if json.Unmarshal(intent, &command) != nil {
		return nil, errErasureOriginalUnavailable
	}
	origin := erasureOriginalOwnerOrigin{Version: 1, Origin: "store-owner-v1", CoreID: receipt.CoreID,
		ReceiptID: receipt.ReceiptID, Principal: principal, SourceEpoch: p.snapshot.Epoch,
		CommandFingerprint: fingerprint, ClosureFingerprint: receipt.ClosureFingerprint, Selector: command.Selector}
	result := &erasureOriginalAttempt{}
	if result.Owner, err = json.Marshal(origin); err != nil {
		return nil, err
	}
	if result.Write, err = json.Marshal(p.access.decisions[0].decision); err != nil {
		return nil, err
	}
	if result.Get, err = json.Marshal(p.access.decisions[1].decision); err != nil {
		return nil, err
	}
	if err = verifyErasureOriginalAttemptReplay(ctx, p.snapshot, principal, intent, receipt, *result, max(len(result.Write), len(result.Get))); err != nil {
		return nil, err
	}
	return result, nil
}

// Replay exact decisions against an already trusted historical snapshot. This
// validates semantic correspondence only; callers must establish snapshot/cut
// provenance and original issuer enrollment independently before authority/ACK.
func verifyErasureOriginalAttemptReplay(ctx context.Context, snapshot scopepolicy.Snapshot,
	principal string, intent []byte, receipt domain.ErasureReceipt, attempt erasureOriginalAttempt, maxDecisionBytes int) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	// The caller supplies its admitted hydration budget, rather than imposing a
	// new lifetime cap on valid ScopePolicy decisions. Mint uses exact trusted
	// Resolve output sizes; retained readers must preflight their own budget.
	if maxDecisionBytes < 1 || len(attempt.Write) < 1 || len(attempt.Get) < 1 ||
		len(attempt.Write) > maxDecisionBytes || len(attempt.Get) > maxDecisionBytes {
		return errErasureOriginalUnavailable
	}
	var origin erasureOriginalOwnerOrigin
	if len(attempt.Owner) < 1 || len(attempt.Owner) > domain.ErasureMaxRequestBytes ||
		json.Unmarshal(attempt.Owner, &origin) != nil {
		return errErasureOriginalUnavailable
	}
	raw, err := json.Marshal(origin)
	if err != nil || !bytes.Equal(raw, attempt.Owner) || origin.Version != 1 || origin.Origin != "store-owner-v1" ||
		origin.CoreID != snapshot.CoreID || origin.CoreID != receipt.CoreID || origin.Principal != principal ||
		origin.ReceiptID != receipt.ReceiptID || origin.SourceEpoch != snapshot.Epoch ||
		snapshot.Epoch < 1 || snapshot.Epoch == math.MaxInt64 || receipt.PolicyEpoch != snapshot.Epoch+1 ||
		origin.ClosureFingerprint != receipt.ClosureFingerprint || !validSHA256(origin.ClosureFingerprint) ||
		origin.CommandFingerprint != knowledgeHash(intent) {
		return errErasureOriginalUnavailable
	}
	envelope, err := json.Marshal(erasureRetainedEnvelope{Principal: principal,
		CommandFingerprint: origin.CommandFingerprint, Receipt: receipt})
	if err != nil {
		return err
	}
	if _, err = erasureJournalEnvelope(string(envelope)); err != nil ||
		!canonicalCutoverID(receipt.CoreID) || !canonicalCutoverID(receipt.ReceiptID) {
		return errErasureOriginalUnavailable
	}
	var command knowledgeIntent
	if len(intent) < 1 || len(intent) > domain.ErasureMaxRequestBytes || json.Unmarshal(intent, &command) != nil ||
		command.Principal != principal || command.Operation != "erase" {
		return errErasureOriginalUnavailable
	}
	var request domain.ErasureRequest
	if json.Unmarshal(command.Request, &request) != nil {
		return errErasureOriginalUnavailable
	}
	_, canonical, _, err := erasureIntent(principal, &origin.Selector, request)
	if err != nil || !bytes.Equal(canonical, intent) || request.CommandID != receipt.CommandID ||
		request.PolicyID != receipt.PolicyID || request.PolicyVersion != receipt.PolicyVersion ||
		request.Version != receipt.Version || !slices.Equal(request.Targets, receipt.Targets) {
		return errErasureOriginalUnavailable
	}
	var issued time.Time
	for i, raw := range []json.RawMessage{attempt.Write, attempt.Get} {
		if err := ctx.Err(); err != nil {
			return err
		}
		var decision scopepolicy.Decision
		if len(raw) < 1 || json.Unmarshal(raw, &decision) != nil {
			return errErasureOriginalUnavailable
		}
		canonical, err := json.Marshal(decision)
		operation := []string{"write", "get"}[i]
		if err != nil || !bytes.Equal(raw, canonical) || decision.IssuedAt.IsZero() || decision.Operation != operation {
			return errErasureOriginalUnavailable
		}
		if i == 0 {
			issued = decision.IssuedAt
		} else if !decision.IssuedAt.Equal(issued) {
			return errErasureOriginalUnavailable
		}
		expected, err := snapshot.Resolve(principal, &origin.Selector, operation, decision.IssuedAt)
		if err != nil {
			return errErasureOriginalUnavailable
		}
		expectedRaw, err := json.Marshal(expected)
		if err != nil || !bytes.Equal(expectedRaw, raw) {
			return errErasureOriginalUnavailable
		}
	}
	return ctx.Err()
}
