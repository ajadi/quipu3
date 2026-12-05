package admin

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"unicode/utf8"

	"github.com/ajadi/quipu3/internal/api"
	"github.com/ajadi/quipu3/internal/cli"
	"github.com/ajadi/quipu3/internal/domain"
	"github.com/ajadi/quipu3/internal/scopepolicy"
	"github.com/ajadi/quipu3/internal/store"
)

// Owner operations on reported notes (confirm, expire, retract) for the owner
// of a shared host, without stopping it. They cross the same private
// live-owner channel as the device and snapshot commands, under the same
// checks: only the running project owner, on the same OS user, and
// VerifyLocalOwner before anything is read or written. A device grant has no
// route to this channel and no tool for these operations.
//
// Each command runs the Solo operation the local quipu_operations path runs,
// through AuthorizedService.DeliverSoloOperation with the same session and
// command-identity rules: an assertion correction without session_id opens
// its own session, and a repeated command_id returns the first receipt. The
// channel frame carries nothing but fixed-shape arguments, never a raw Solo
// request.

const (
	// notesBinding is the trusted local binding of the sessions these
	// commands open. A shared host has no solo-serve; the name is constant so
	// the owner's sessions stay attributable across restarts.
	notesBinding = "solo-notes:control"
	// notesStatementLimit keeps one frame (controlLimit) comfortably holding
	// the statement and its fixed fields.
	notesStatementLimit = 8192
)

// notesControlArgs are the frame arguments of the two commands.
const (
	notesConfirmFrame   = "notes-confirm"   // id, version, command, statement, acknowledge "0"|"1"
	notesLifecycleFrame = "notes-lifecycle" // operation, id, version, command
)

// NotesConfirmArgs and NotesLifecycleArgs build the frame arguments; the host
// parses them again and trusts none of them.
func NotesConfirmArgs(assertion string, version int, command, statement string, acknowledge bool) []string {
	flag := "0"
	if acknowledge {
		flag = "1"
	}
	return []string{notesConfirmFrame, assertion, fmt.Sprint(version), command, statement, flag}
}

func NotesLifecycleArgs(operation, assertion string, version int, command string) []string {
	return []string{notesLifecycleFrame, operation, assertion, fmt.Sprint(version), command}
}

// NotesCommand asks the running shared host to run one notes command and
// writes its JSON receipt to out. A request that cannot be delivered, or whose
// outcome is unknown, is never repeated by this function.
func NotesCommand(ctx context.Context, project, database string, args []string, out io.Writer) error {
	return callLive(ctx, project, database, args, out)
}

// NotesOffline runs the same command in this process on an owner it opened
// itself, when nothing serves the store.
func NotesOffline(ctx context.Context, owner *cli.ServerOwner, args []string, out io.Writer) error {
	return notesControl(ctx, args, out, owner)
}

// AcceptCommandID is the command identity of the acceptance step of a
// confirmation, derived from the identity the owner chose for the proposal, so
// that repeating the whole confirmation after an unknown outcome repeats both
// steps with their first identities.
func AcceptCommandID(command string) string {
	sum := sha256.Sum256([]byte("quipu3 notes confirm acceptance/v1\n" + command))
	sum[6] = sum[6]&0x0f | 0x40
	sum[8] = sum[8]&0x3f | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", sum[0:4], sum[4:6], sum[6:8], sum[8:10], sum[10:16])
}

// notesCorrect runs one correct operation of the owner's local path and returns
// its published receipt.
func notesCorrect(ctx context.Context, owner *cli.ServerOwner, command string, args domain.SoloCorrectArguments) (json.RawMessage, error) {
	raw, err := json.Marshal(struct {
		Version   string                      `json:"version"`
		Operation string                      `json:"operation"`
		Selector  scopepolicy.Selector        `json:"selector"`
		CommandID string                      `json:"command_id"`
		Arguments domain.SoloCorrectArguments `json:"arguments"`
	}{domain.SoloOperationsVersion, "correct", scopepolicy.Selector{CurrentProject: owner.Project, Consumer: "client"}, command, args})
	if err != nil {
		return nil, err
	}
	var receipt []byte
	if err = owner.Service.DeliverSoloOperation(ctx, raw, func(_ context.Context, payload []byte) error {
		receipt = bytes.Clone(payload)
		return nil
	}); err != nil {
		return nil, err
	}
	if len(receipt) == 0 || !json.Valid(receipt) {
		return nil, domain.Fail("not_available", "the notes receipt is unavailable; outcome unknown")
	}
	return receipt, nil
}

// notesRequest is a validated frame.
type notesRequest struct {
	confirm     bool
	operation   string // expire or retract
	assertion   string
	version     int
	command     string
	statement   string
	acknowledge bool
}

func parseNotes(args []string) (notesRequest, error) {
	var r notesRequest
	invalid := domain.Invalid("invalid notes command")
	version := func(s string) (int, bool) {
		var n int
		if _, e := fmt.Sscanf(s, "%d", &n); e != nil || fmt.Sprint(n) != s || n < 1 || n >= 1024 {
			return 0, false
		}
		return n, true
	}
	if len(args) == 0 {
		return r, invalid
	}
	switch args[0] {
	case notesConfirmFrame:
		if len(args) != 6 || args[5] != "0" && args[5] != "1" {
			return r, invalid
		}
		v, ok := version(args[2])
		if !ok || domain.ValidateSoloID(args[1]) != nil || domain.ValidateSoloID(args[3]) != nil || args[4] == "" || len(args[4]) > notesStatementLimit || !utf8.ValidString(args[4]) {
			return r, invalid
		}
		return notesRequest{confirm: true, assertion: args[1], version: v, command: args[3], statement: args[4], acknowledge: args[5] == "1"}, nil
	case notesLifecycleFrame:
		if len(args) != 5 || args[1] != "expire" && args[1] != "retract" {
			return r, invalid
		}
		v, ok := version(args[3])
		if !ok || domain.ValidateSoloID(args[2]) != nil || domain.ValidateSoloID(args[4]) != nil {
			return r, invalid
		}
		return notesRequest{operation: args[1], assertion: args[2], version: v, command: args[4]}, nil
	}
	return r, invalid
}

// ValidateNotesFrame applies the host's own checks to frame arguments, so the
// command refuses an invalid request before it opens or contacts anything.
func ValidateNotesFrame(args []string) error {
	_, err := parseNotes(args)
	return err
}

func notesControl(ctx context.Context, args []string, out io.Writer, owner *cli.ServerOwner) error {
	if owner == nil || len(args) == 0 {
		return domain.Invalid("a notes command requires the running project owner")
	}
	principal, err := store.LocalPrincipal()
	if err != nil {
		return err
	}
	if err = owner.Store.VerifyLocalOwner(principal); err != nil {
		return err
	}
	r, err := parseNotes(args)
	if err != nil {
		return err
	}
	// Idempotent: the same composition every time. It enables the owner-only
	// operations of this process's own service for the two fixed commands
	// below; no other route reaches that service.
	if err = owner.Service.ConfigureSoloOperations(api.SoloOperationsConfiguration{Binding: notesBinding}); err != nil {
		return err
	}
	if r.confirm {
		return notesConfirm(ctx, owner, r.assertion, r.version, r.command, r.statement, r.acknowledge, out)
	}
	reason := map[string]string{"expire": "retention_expired", "retract": "source_retracted"}[r.operation]
	receipt, err := notesCorrect(ctx, owner, r.command, domain.SoloCorrectArguments{Kind: domain.SoloKindSourceLifecycle, SourceLifecycle: &domain.SoloSourceLifecycle{AssertionID: r.assertion, ExpectedVersion: r.version, Operation: r.operation, Reason: reason}})
	if err != nil {
		return err
	}
	return json.NewEncoder(out).Encode(map[string]any{"operation": r.operation, "assertion_id": r.assertion, "command_id": r.command, "receipt": receipt})
}

// notesConfirm is the two owner calls of the documented local procedure: a
// proposal that states what the owner confirms (status proposed), then its
// acceptance (status accepted) at the version the proposal produced. A
// proposal that shows protected changes is accepted only when the owner
// acknowledged them; otherwise the command stops after the proposal and says
// so. Nothing is accepted on the owner's behalf.
func notesConfirm(ctx context.Context, owner *cli.ServerOwner, assertion string, version int, command, statement string, acknowledge bool, out io.Writer) error {
	proposal, err := notesCorrect(ctx, owner, command, domain.SoloCorrectArguments{Kind: "assertion", Assertion: &domain.SoloAssertionRevision{AssertionID: assertion, ExpectedVersion: version, Interpretation: statement, Status: "proposed"}})
	if err != nil {
		return err
	}
	var proposed domain.SoloCorrectReceipt
	if json.Unmarshal(proposal, &proposed) != nil || proposed.Assertion == nil || proposed.Assertion.AssertionID != assertion || proposed.Assertion.Version != version+1 {
		return domain.Fail("not_available", "the notes receipt is invalid; outcome unknown")
	}
	result := map[string]any{"operation": "confirm", "assertion_id": assertion, "command_id": command, "proposal": json.RawMessage(proposal)}
	if proposed.Assertion.Review == "required" && !acknowledge {
		result["status"] = "proposed"
		result["next"] = "the statement changes a negation, number, version, condition or exception of the note: read protected_changes, then repeat the same command with --acknowledge-protected-changes to confirm it"
		return json.NewEncoder(out).Encode(result)
	}
	acceptance := AcceptCommandID(command)
	accepted, err := notesCorrect(ctx, owner, acceptance, domain.SoloCorrectArguments{Kind: "assertion", Assertion: &domain.SoloAssertionRevision{AssertionID: assertion, ExpectedVersion: proposed.Assertion.Version, Status: "accepted", AcknowledgeProtectedChanges: acknowledge && proposed.Assertion.Review == "required"}})
	if err != nil {
		return err
	}
	result["status"] = "confirmed"
	result["acceptance_command_id"] = acceptance
	result["acceptance"] = json.RawMessage(accepted)
	return json.NewEncoder(out).Encode(result)
}

// notesFrame reports whether args are one of the notes frames.
func notesFrame(args []string) bool {
	return len(args) > 0 && (args[0] == notesConfirmFrame || args[0] == notesLifecycleFrame)
}
