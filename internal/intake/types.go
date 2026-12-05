package intake

import (
	"encoding/json"
	"path"
	"regexp"
	"sort"
	"strings"
	"time"
)

var commitHash = regexp.MustCompile(`^(?:[0-9a-f]{40}|[0-9a-f]{64})$`)

// eventType validates and canonicalizes the payload of one registered type.
type eventType struct {
	canonical func(json.RawMessage) (json.RawMessage, error)
}

// payload decodes raw exactly into a fresh T, validates (and may normalize)
// it and re-encodes it in the canonical serialization.
func payload[T any](valid func(*T) bool) eventType {
	return eventType{canonical: func(raw json.RawMessage) (json.RawMessage, error) {
		var v T
		if exact(raw, &v) != nil || !valid(&v) {
			return nil, invalid("payload does not match its event_type")
		}
		out, err := marshal(v)
		if err != nil {
			return nil, invalid("payload does not match its event_type")
		}
		return out, nil
	}}
}

type conversationTurn struct {
	Role         string `json:"role"`
	Text         string `json:"text"`
	Conversation string `json:"conversation,omitempty"`
}

type gitCommit struct {
	Repository string `json:"repository"`
	Commit     string `json:"commit"`
	Message    string `json:"message"`
	Branch     string `json:"branch,omitempty"`
}

type workerResult struct {
	Execution string `json:"execution"`
	Status    string `json:"status"`
	Summary   string `json:"summary"`
}

type filesystemChange struct {
	Path   string `json:"path"`
	Change string `json:"change"`
}

type schedulerTick struct {
	Schedule string `json:"schedule"`
}

type clientNote struct {
	Text string   `json:"text"`
	Tags []string `json:"tags,omitempty"`
}

// clientNoteV2 records a source's statement-kind claim. Neither this field nor
// the envelope actor authenticates a decision or accepts an Assertion.
type clientNoteV2 struct {
	Text            string   `json:"text"`
	Tags            []string `json:"tags,omitempty"`
	StatementKind   string   `json:"statement_kind"`
	CorrectsEventID string   `json:"corrects_event_id,omitempty"`
	// ValidAt is the time at which the reported fact holds, where the
	// reporter knows it (SOLO-02). Absent stays explicitly unknown. It is
	// the reporter's claim, like StatementKind.
	ValidAt string `json:"valid_at,omitempty"`
}

// reportedValidAt parses the canonical form of a reported valid time: RFC
// 3339 in UTC with "Z", at most microsecond precision without trailing zeros
// (the form it is shown in), between years 1 and 9999 and not the zero time.
func reportedValidAt(value string) (time.Time, bool) {
	t, err := time.Parse(time.RFC3339Nano, value)
	if err != nil || !rfc3339.MatchString(value) || !strings.HasSuffix(value, "Z") {
		return time.Time{}, false
	}
	t = t.UTC()
	if t.Format(time.RFC3339Nano) != value || t.Truncate(time.Microsecond) != t || t.Year() < 1 || t.Year() > 9999 || t.Equal(time.Time{}) {
		return time.Time{}, false
	}
	return t, true
}

// NoteValidAt returns the reported valid time of a validated client.note/2
// event, or nil when the note does not state one (and for every other type).
func NoteValidAt(p Parsed) *time.Time {
	if p.Envelope.EventType != "client.note/2" {
		return nil
	}
	var note struct {
		ValidAt string `json:"valid_at"`
	}
	if json.Unmarshal(p.Envelope.Payload, &note) != nil || note.ValidAt == "" {
		return nil
	}
	t, ok := reportedValidAt(note.ValidAt)
	if !ok {
		return nil
	}
	return &t
}

// StateChange is an asserted payload. Only a separate authenticated service
// may attach the durable authority marker that makes it projectable.
type StateChange struct {
	Kind     string `json:"kind"`
	EntityID string `json:"entity_id"`
	Revision int64  `json:"revision"`
	Status   string `json:"status"`
	Detail   string `json:"detail,omitempty"`
}

type StateStep struct {
	Sequence  int64  `json:"sequence"`
	ReceiptID string `json:"receipt_id"`
	Outcome   string `json:"outcome"`
}

type StateView struct {
	Availability   string    `json:"availability"`
	ProjectScope   string    `json:"project_scope"`
	Kind           string    `json:"kind"`
	EntityID       string    `json:"entity_id"`
	Revision       int64     `json:"revision,omitempty"`
	Status         string    `json:"status,omitempty"`
	Detail         string    `json:"detail,omitempty"`
	SourceSequence int64     `json:"source_sequence,omitempty"`
	ObservedAt     time.Time `json:"observed_at,omitempty"`
}

func validState(v *StateChange) bool {
	if !identifier.MatchString(v.EntityID) || v.Revision < 1 || v.Revision > 1<<31-1 ||
		v.Detail != "" && !text(v.Detail, 1, 4096, true) {
		return false
	}
	switch v.Kind {
	case "project":
		return oneOf(v.Status, "active", "paused", "closed")
	case "task":
		return oneOf(v.Status, "open", "running", "blocked", "completed", "cancelled")
	case "execution":
		return oneOf(v.Status, "queued", "running", "succeeded", "failed", "cancelled")
	case "endpoint":
		return oneOf(v.Status, "online", "degraded", "offline")
	case "hypothesis":
		return oneOf(v.Status, "open", "supported", "refuted", "inconclusive")
	}
	return false
}

// StatePayload returns the validated typed payload of state.change/1.
func StatePayload(p Parsed) (StateChange, error) {
	var v StateChange
	if p.Envelope.EventType != "state.change/1" || exact(p.Envelope.Payload, &v) != nil || !validState(&v) {
		return v, invalid("state payload is invalid")
	}
	return v, nil
}

func validNote(textValue string, tags []string) bool {
	if !text(textValue, 1, 32<<10, true) || len(tags) > 16 {
		return false
	}
	seen := map[string]bool{}
	for _, tag := range tags {
		if !identifier.MatchString(tag) || len(tag) > 64 || seen[tag] {
			return false
		}
		seen[tag] = true
	}
	sort.Strings(tags)
	return true
}

var types = map[string]eventType{
	"state.compensation/1": payload(validStateCompensation),
	"state.change/1":       payload(validState),
	"conversation.turn/1": payload(func(v *conversationTurn) bool {
		return oneOf(v.Role, "user", "assistant", "system", "tool") && text(v.Text, 1, 32<<10, true) && (v.Conversation == "" || identifier.MatchString(v.Conversation))
	}),
	"git.commit/1": payload(func(v *gitCommit) bool {
		return text(v.Repository, 1, 512, false) && commitHash.MatchString(v.Commit) && text(v.Message, 0, 16<<10, true) && (v.Branch == "" || text(v.Branch, 1, 256, false))
	}),
	"worker.result/1": payload(func(v *workerResult) bool {
		return identifier.MatchString(v.Execution) && oneOf(v.Status, "succeeded", "failed", "cancelled") && text(v.Summary, 0, 16<<10, true)
	}),
	"filesystem.change/1": payload(func(v *filesystemChange) bool {
		// A clean relative "/"-separated path inside the watched root: not ".",
		// "..", a Windows drive form ("C:...") or backslash-separated. The path
		// is reported, never opened, so other names (a POSIX "10:30 notes.md",
		// a Windows device name) are kept as data.
		clean := path.Clean(v.Path)
		drive := len(v.Path) >= 2 && v.Path[1] == ':' && (v.Path[0]|0x20) >= 'a' && (v.Path[0]|0x20) <= 'z'
		return text(v.Path, 1, 1024, false) && clean == v.Path && !path.IsAbs(v.Path) && clean != "." && clean != ".." && !strings.HasPrefix(clean, "../") &&
			!drive && !strings.Contains(v.Path, "\\") && oneOf(v.Change, "created", "modified", "deleted")
	}),
	"scheduler.tick/1": payload(func(v *schedulerTick) bool { return identifier.MatchString(v.Schedule) }),
	"client.note/1": payload(func(v *clientNote) bool {
		// Tags are a set: their canonical order is sorted, so a retry that
		// reorders them is the same event.
		return validNote(v.Text, v.Tags)
	}),
	"client.note/2": payload(func(v *clientNoteV2) bool {
		return validNote(v.Text, v.Tags) && oneOf(v.StatementKind, "observation", "proposal", "decision", "hypothesis", "correction") &&
			(v.StatementKind == "correction" && identifier.MatchString(v.CorrectsEventID) || v.StatementKind != "correction" && v.CorrectsEventID == "") &&
			(v.ValidAt == "" || func() bool { _, ok := reportedValidAt(v.ValidAt); return ok }())
	}),
}

func oneOf(value string, allowed ...string) bool {
	for _, a := range allowed {
		if value == a {
			return true
		}
	}
	return false
}

// Types lists the registered event types in stable order.
func Types() []string {
	out := make([]string, 0, len(types))
	for name := range types {
		out = append(out, name)
	}
	sort.Strings(out)
	return out
}
