package mcp

import (
	"bytes"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/ajadi/quipu3/internal/api"
	"github.com/ajadi/quipu3/internal/domain"
	protocol "github.com/modelcontextprotocol/go-sdk/mcp"
)

// Owner confirmation over MCP elicitation (GOAL 2 / G3), on the local Solo
// stdio sessions only. When the connected client can show a form to its human,
// the owner operations that delete or end memories, or that settle disputed
// facts, ask the owner to confirm before anything is applied. A client that
// cannot show a form is served exactly as before: the explicit two-step
// protocol of the operations (preview, then apply; explicit arguments) is the
// whole of it.
//
// The confirmation is a human-presence gate, not authority. Authentication,
// scope authorization and WritePolicy still run inside DeliverSoloOperation
// after it, unchanged, and a confirmed call is refused there exactly as an
// unconfirmed one would be. Nothing durable is written, and no protected
// content is read, before the owner has answered: the question is built from
// the parsed envelope alone and names identifiers, never memory text.
//
// The handler of quipu_operations is a pure function of the request, its
// inputResponses and its requestState (multi round-trip requests, SEP-2322).
// A client on revision 2026-07-28 retries the call itself; for an older client
// the SDK's own middleware sends the legacy elicitation/create and re-invokes
// the handler once with the answer. A call with an invalid answer is asked
// again on the first path; on the second the SDK has no further round, so the
// call ends with a typed error and nothing applied (the same call asks again).

const (
	// confirmationInput is the one input request key; its answer is the one
	// inputResponses member the retry may carry.
	confirmationInput = "quipu_owner_confirmation"

	confirmationDeclined  = "the owner declined this change"
	confirmationDismissed = "the owner dismissed the confirmation"
	confirmationUnusable  = "the owner confirmation could not be used; nothing was changed; repeat the call to be asked again"

	// confirmationTTL is how long a question stays answerable.
	confirmationTTL = 10 * time.Minute
	// confirmationMaxState bounds a requestState before it is decoded; a state
	// this server issues is far smaller.
	confirmationMaxState = 1024
	// confirmationMaxUsed bounds the nonces remembered as consumed. They are
	// pruned when they expire, never evicted early: a full set refuses to
	// redeem, so a state is never accepted twice.
	confirmationMaxUsed = 1024
	// confirmationClockSkew is how far into the future an issue time may be.
	confirmationClockSkew = time.Minute

	confirmationStateVersion = 1
	confirmationMACContext   = "quipu-owner-confirmation/v1\n"

	// mrtrProtocolVersion is the first revision whose clients retry a call that
	// returned input requests themselves. The SDK applies the same rule to the
	// session's negotiated revision (a session without initialize parameters is
	// the latest); TestOwnerConfirmationSDKProtocolRule guards it.
	mrtrProtocolVersion = "2026-07-28"
)

// confirmationSchema is the flat form: one boolean, off by default so that a
// form submitted untouched declines. It names no memory content.
var confirmationSchema = json.RawMessage(`{"type":"object","properties":{"confirm":{"type":"boolean","title":"Apply this change","description":"Yes applies the change described above. No leaves everything as it is.","default":false}},"required":["confirm"]}`)

// ownerConfirmation is the per-connection state of the gate: a random key that
// protects the integrity of every requestState it issues (a state from another
// connection, or forged, fails verification), and the nonces already redeemed.
// One AuthorizedServer serves one authenticated local session, so the key binds
// a question to the client connection and the owner it serves.
type ownerConfirmation struct {
	key [32]byte
	now func() time.Time

	mu   sync.Mutex
	used map[string]time.Time // nonce -> the state's expiry
}

func newOwnerConfirmation() (*ownerConfirmation, error) {
	c := &ownerConfirmation{used: make(map[string]time.Time)}
	if _, err := rand.Read(c.key[:]); err != nil {
		return nil, err
	}
	return c, nil
}

func (c *ownerConfirmation) clock() time.Time {
	if c.now != nil {
		return c.now()
	}
	return time.Now()
}

// confirmationState is what a requestState carries, covered by the MAC.
type confirmationState struct {
	Version   int    `json:"v"`
	Operation string `json:"op"`
	Digest    string `json:"d"`
	IssuedAt  int64  `json:"iat"`
	ExpiresAt int64  `json:"exp"`
	Nonce     string `json:"n"`
}

func (c *ownerConfirmation) sign(body string) string {
	mac := hmac.New(sha256.New, c.key[:])
	mac.Write([]byte(confirmationMACContext))
	mac.Write([]byte(body))
	return base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}

// issue returns a fresh state bound to the operation and the digest of the
// exact parsed envelope it asks about.
func (c *ownerConfirmation) issue(operation, digest string) (string, error) {
	var nonce [16]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return "", err
	}
	now := c.clock()
	payload, err := json.Marshal(confirmationState{Version: confirmationStateVersion, Operation: operation, Digest: digest,
		IssuedAt: now.Unix(), ExpiresAt: now.Add(confirmationTTL).Unix(), Nonce: base64.RawURLEncoding.EncodeToString(nonce[:])})
	if err != nil {
		return "", err
	}
	body := base64.RawURLEncoding.EncodeToString(payload)
	return body + "." + c.sign(body), nil
}

// redeem reports whether state is a state this connection issued for exactly
// this operation and envelope digest, unexpired and never redeemed before, and
// consumes it. The state is attacker-controlled input: the MAC is verified
// before anything else is read from it, and every failure is the same answer.
func (c *ownerConfirmation) redeem(state, operation, digest string) bool {
	if state == "" || len(state) > confirmationMaxState {
		return false
	}
	body, tag, found := strings.Cut(state, ".")
	if !found || !hmac.Equal([]byte(tag), []byte(c.sign(body))) {
		return false
	}
	payload, err := base64.RawURLEncoding.DecodeString(body)
	if err != nil {
		return false
	}
	var s confirmationState
	decoder := json.NewDecoder(bytes.NewReader(payload))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&s) != nil || s.Version != confirmationStateVersion || s.Operation != operation || s.Digest != digest || s.Nonce == "" {
		return false
	}
	now, issued, expires := c.clock(), time.Unix(s.IssuedAt, 0), time.Unix(s.ExpiresAt, 0)
	if !now.Before(expires) || expires.Sub(issued) != confirmationTTL || issued.After(now.Add(confirmationClockSkew)) {
		return false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	for nonce, until := range c.used {
		if !now.Before(until) {
			delete(c.used, nonce)
		}
	}
	if _, reused := c.used[s.Nonce]; reused || len(c.used) >= confirmationMaxUsed {
		return false
	}
	c.used[s.Nonce] = expires
	return true
}

// declaresFormElicitation reports whether a client's capabilities allow a form:
// an elicitation capability that names form, or names nothing (an empty object
// means form only). A client that declares only url mode gets no form.
func declaresFormElicitation(capabilities *protocol.ClientCapabilities) bool {
	if capabilities == nil || capabilities.Elicitation == nil {
		return false
	}
	return capabilities.Elicitation.Form != nil || capabilities.Elicitation.URL == nil
}

// confirmationPrompt is what the owner is asked: operation labels the question
// in the state, message is shown to the human.
type confirmationPrompt struct {
	operation string
	message   string
}

// What the question may echo of the envelope beyond UUIDs, numbers and fixed
// words: a project scope, and the source and event of an event-addressed note,
// only when they are plain tokens (the source has the shape parsing requires).
// Anything else is described, not shown.
var (
	confirmationProject = regexp.MustCompile(`^project:[A-Za-z0-9._-]{1,64}$`)
	confirmationSource  = regexp.MustCompile(`^[a-z][a-z0-9-]{0,31}:[A-Za-z0-9._-]{1,95}$`)
	confirmationEvent   = regexp.MustCompile(`^[A-Za-z0-9._-]{1,64}$`)
)

// confirmationID is an identifier as the question may show it: a lowercase
// UUID. Parsing has validated every one; anything else is not echoed.
func confirmationID(id string) string {
	if domain.ValidateSoloID(id) != nil {
		return "(unexpected identifier)"
	}
	return id
}

// confirmationPromptFor decides from the parsed envelope alone whether the
// operation is one the owner confirms, and builds the question. It reads no
// store and names no memory text: only identifiers, revisions and versions of
// the envelope, whose shape parsing has validated.
func confirmationPromptFor(parsed api.ParsedSoloOperation) (confirmationPrompt, bool) {
	var operation, what, effect string
	switch parsed.Request.Operation {
	case "withdraw.apply":
		a, _ := parsed.Arguments.(domain.SoloApplyArguments)
		operation = "withdraw.apply"
		what = "Withdraw memories: apply withdrawal preview " + confirmationID(a.PreviewID) + "."
		effect = "Applying it withdraws the memories that preview lists. Withdrawn memories stop being returned as current answers; Quipu keeps a withdrawal receipt."
	case "correct":
		a, _ := parsed.Arguments.(domain.SoloCorrectArguments)
		switch {
		case a.Kind == domain.SoloKindSourceLifecycle:
			operation = "correct/" + a.Kind
			l := a.SourceLifecycle
			if l == nil {
				l = &domain.SoloSourceLifecycle{}
			}
			if l.Operation == "retract" {
				what = "Retract a reported note: version " + strconv.Itoa(l.ExpectedVersion) + " of note " + confirmationID(l.AssertionID) + " was withdrawn by its source."
			} else {
				what = "End a reported note: version " + strconv.Itoa(l.ExpectedVersion) + " of note " + confirmationID(l.AssertionID) + " has ended."
			}
			effect = "The note version stops being returned as a current answer. Its history stays retained."
		case a.Kind == domain.SoloKindContradiction:
			operation = "correct/" + a.Kind
			c := a.Contradiction
			if c == nil {
				c = &domain.ContradictionCommand{}
			}
			what = "Record a contradiction between memory " + confirmationID(c.LeftID) + " (revision " + strconv.FormatInt(c.LeftRevision, 10) + ") and memory " + confirmationID(c.RightID) + " (revision " + strconv.FormatInt(c.RightRevision, 10) + ")."
			effect = "Both memories stay stored; the disputed pair is recorded and listed for your review."
		case a.Kind == domain.SoloKindKnowledgeAccept:
			operation = "correct/" + a.Kind
			k := a.KnowledgeAccept
			if k == nil {
				k = &domain.SoloKnowledgeAccept{}
			}
			what = "Accept derived knowledge " + confirmationID(k.KnowledgeID) + " at revision " + strconv.Itoa(k.ExpectedRevision) + " as current."
			effect = "Once accepted, Quipu can serve it to agents as an owner-accepted statement."
			if k.AcknowledgeProtectedChanges {
				effect += " You also acknowledge that it changes protected features of its sources, such as negations, numbers or conditions."
			}
		case a.Kind == "assertion" && a.Assertion != nil && a.Assertion.Status == "accepted":
			operation = "correct/" + a.Kind
			v := a.Assertion
			if v.AddressedByID() {
				what = "Confirm reported note " + confirmationID(v.AssertionID) + " at version " + strconv.Itoa(v.ExpectedVersion) + "."
			} else {
				what = "Confirm a reported note at version " + strconv.Itoa(v.ExpectedVersion) + ", addressed by its source and event."
				if confirmationSource.MatchString(v.Source) && confirmationEvent.MatchString(v.EventID) {
					what = "Confirm a reported note at version " + strconv.Itoa(v.ExpectedVersion) + ", addressed by source " + v.Source + " and event " + v.EventID + "."
				}
			}
			effect = "Its current interpretation becomes owner-accepted."
			if v.AcknowledgeProtectedChanges {
				effect += " You also acknowledge that it changes protected features of the note, such as negations, numbers or conditions."
			}
		default:
			return confirmationPrompt{}, false
		}
	default:
		return confirmationPrompt{}, false
	}
	var b strings.Builder
	b.WriteString("Quipu asks you to confirm an owner change.\n")
	b.WriteString(what + "\n" + effect + "\n")
	if project := parsed.Request.Selector.CurrentProject; confirmationProject.MatchString(project) {
		b.WriteString("Project: " + project + ". ")
	}
	b.WriteString("Command: " + confirmationID(parsed.Request.CommandID) + ".\n")
	b.WriteString("If you decline or dismiss this, nothing is changed.")
	return confirmationPrompt{operation: operation, message: b.String()}, true
}

type confirmationAnswer int

const (
	answerMalformed confirmationAnswer = iota
	answerConfirmed
	answerDeclined
	answerDismissed
)

// confirmationAnswerOf reads the one answer a retry may carry. Only an accepted
// form whose confirm is the boolean true applies; accept with confirm false and
// decline are a refusal, cancel a dismissal, and anything else (no answer, a
// second input, another type, a missing or non-boolean confirm, an unknown
// action) is malformed and is asked again.
func confirmationAnswerOf(responses protocol.InputResponseMap) confirmationAnswer {
	if len(responses) != 1 {
		return answerMalformed
	}
	result, ok := responses[confirmationInput].(*protocol.ElicitResult)
	if !ok || result == nil {
		return answerMalformed
	}
	switch result.Action {
	case "accept":
		confirm, ok := result.Content["confirm"].(bool)
		switch {
		case !ok:
			return answerMalformed
		case confirm:
			return answerConfirmed
		}
		return answerDeclined
	case "decline":
		return answerDeclined
	case "cancel":
		return answerDismissed
	}
	return answerMalformed
}

// mrtrSession reports whether the session retries a call that returned input
// requests itself (revision 2026-07-28 and later); an older one is served by
// the SDK, which asks with the legacy elicitation/create and re-invokes the
// handler exactly once.
func mrtrSession(req *protocol.CallToolRequest) bool {
	version := mrtrProtocolVersion
	if req.Session != nil {
		if params := req.Session.InitializeParams(); params != nil {
			version = params.ProtocolVersion
		}
	}
	return version >= mrtrProtocolVersion
}

// confirmOwner decides whether the quipu_operations call may proceed. It
// reports handled when it answered the call itself: with the question, or with
// the refusal. A call that is not handled continues into the existing path
// unchanged (a connection without the gate, an envelope the Core will refuse
// without asking, an operation outside the set, a client that cannot show a
// form, or an owner who confirmed).
func (s *AuthorizedServer) confirmOwner(req *protocol.CallToolRequest, request json.RawMessage) (handled bool, res *protocol.CallToolResult, err error) {
	c := s.confirmation
	if c == nil || req == nil || req.Params == nil {
		return false, nil, nil
	}
	// An invalid envelope is refused by the Core exactly as today, without a question.
	parsed, parseErr := api.ParseSoloOperation(request)
	if parseErr != nil {
		return false, nil, nil
	}
	prompt, needed := confirmationPromptFor(parsed)
	if !needed || !declaresFormElicitation(req.ClientCapabilities()) {
		return false, nil, nil
	}
	state, responses := req.Params.RequestState, req.Params.InputResponses
	retry := state != "" || len(responses) > 0
	if retry && c.redeem(state, prompt.operation, parsed.Digest) {
		switch confirmationAnswerOf(responses) {
		case answerConfirmed:
			return false, nil, nil
		case answerDeclined:
			res, err = operationsResult(toolError(domain.Fail("policy_rejected", confirmationDeclined)))
			return true, res, err
		case answerDismissed:
			res, err = operationsResult(toolError(domain.Fail("canceled", confirmationDismissed)))
			return true, res, err
		}
	}
	if retry && !mrtrSession(req) {
		// The SDK has no second round for an older client: end the call, applied
		// nothing. The same call asks again.
		res, err = operationsResult(toolError(domain.Invalid(confirmationUnusable)))
		return true, res, err
	}
	fresh, issueErr := c.issue(prompt.operation, parsed.Digest)
	if issueErr != nil {
		res, err = operationsResult(toolError(issueErr))
		return true, res, err
	}
	return true, &protocol.CallToolResult{
		InputRequests: protocol.InputRequestMap{confirmationInput: &protocol.ElicitParams{Mode: "form", Message: prompt.message, RequestedSchema: confirmationSchema}},
		RequestState:  fresh,
	}, nil
}
