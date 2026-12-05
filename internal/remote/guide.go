package remote

import (
	"fmt"
	"strings"

	"github.com/ajadi/quipu3/internal/clientgrant"
	"github.com/ajadi/quipu3/internal/mcp"
)

// SharedAgentGuide is the one source of the instructions for a device of the
// owner's shared Solo project: agent-setup installs it in the client's
// instruction file, and the reported-notes host serves it as the skill of the
// grant's client kind. project is the bare project ID; kind is codex or claude.
func SharedAgentGuide(project, kind string) string {
	return fmt.Sprintf(`Use the quipu3 MCP server for the owner's shared Solo project %s. These instructions apply when quipu3 advertises quipu_notes_search.
For an explicitly requested note, call quipu_write with the following arguments, replacing the three bracketed placeholders:
{"version":"client-tools/v1","envelope":{"envelope_version":1,"event_id":"<new unique event id>","event_type":"client.note/2","actor":{"kind":"agent","id":"%s","authority":"asserted"},"occurred_at":"<current UTC RFC3339 timestamp>","context_hints":{"project":"%s"},"provenance":{"version":1,"origin":"client"},"payload":{"text":"<requested note>","statement_kind":"observation"}}}
Use one call per event. To save multiple notes, send separate envelopes with separate event IDs and check each result.
Confirm a write only when the reply contains a matching receipt.event_id, receipt.receipt_id and receipt.status. An admitted receipt acknowledges a new event. A duplicate receipt identifies the original unchanged event.
To correct a note using the same reporting grant, use a new event_id and current occurred_at in the envelope and replace its payload with:
{"text":"<corrected note>","statement_kind":"correction","corrects_event_id":"<current note event ID from its write receipt>"}
Keep the event ID from that receipt distinct from a search result's source.id. After successful admission, search for the current source version and check its text.
If a tool call fails, report its error.code and error.message when available. If a client rejected the arguments before sending them, report that stage. If delivery is uncertain, search before retrying the unchanged envelope with the original event ID.
To recall a reported rule or observation, call quipu_notes_search with {"version":"client-tools/v1","query":"<question or receipt ID>","limit":3}. After an empty basic quipu_search, use the notes tool once when reported notes could help. Check relevance, source version and authority before acting. Cite the returned source and keep reported notes distinct from owner-approved knowledge. Never record secrets or whole conversations.
`, project, kind, project) + sharedFreshnessNotice
}

// sharedFreshnessNotice states the capture and freshness facts the shared host
// also reports in /v1/capabilities (capture explicit, refresh on a client call,
// no recall of delivered text).
const sharedFreshnessNotice = "Nothing is saved on its own: quipu3 keeps only notes you send with quipu_write. It does not push changes to you: you see notes another agent saved only when you call quipu_notes_search again. A note already shown to you cannot be taken back.\n"

// SharedSkillDescription is the frontmatter description of the guide served
// as a skill: what it is and when to use it.
const SharedSkillDescription = "How to write, correct and find reported notes through the quipu3 server of the owner's shared Solo project, including argument shapes and receipts. Use it when the task calls for shared notes."

// sharedSkillKinds are the client kinds a device enrollment can name
// (client_grants.device_kind, migration 086).
var sharedSkillKinds = []string{"claude", "codex"}

// sharedSkills builds the guide skill of every client kind, once per host.
func sharedSkills(scope string) (map[string]*mcp.Skill, error) {
	skills := make(map[string]*mcp.Skill, len(sharedSkillKinds))
	for _, kind := range sharedSkillKinds {
		skill, err := mcp.NewSkill(mcp.MemorySkill, SharedSkillDescription, SharedAgentGuide(strings.TrimPrefix(scope, "project:"), kind))
		if err != nil {
			return nil, err
		}
		skills[kind] = skill
	}
	return skills, nil
}

// skill is the guide of the client kind of the authenticated grant. A grant
// that names no kind (a short-lived action grant) is offered no skill rather
// than a guide for a guessed client; its tools are unchanged.
func (h *Handler) skill(access clientgrant.ReadAccess) *mcp.Skill {
	device, ok := access.(clientgrant.DeviceAccess)
	if !ok {
		return nil
	}
	return h.skills[device.DeviceKind()]
}
