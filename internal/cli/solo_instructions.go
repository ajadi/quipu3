package cli

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"strings"

	"github.com/ajadi/quipu3/internal/domain"
	memmcp "github.com/ajadi/quipu3/internal/mcp"
)

// soloInstructionCall is one tool call a client is shown: the tool, when to
// use it, and the exact arguments. Nearly every field in Arguments is required
// (the search limit and the importance are the exceptions); a client that
// leaves a required one out is refused with no hint which.
type soloInstructionCall struct {
	Purpose, Tool, Arguments, Notes string
}

// soloSearchBudgets are the budgets of the search plan the printed searches
// send. Budgets of 0 select the server's defaults (TASK-099: 128 candidates,
// 1000 ms), and a project of more than 128 eligible memories then exhausts the
// candidate budget: the search stops, reports partial/candidates and returns
// no record. So the shapes carry explicit values within the contract maxima
// (domain.NormalizeSearchPlan): candidates 4096, the cap of one search's
// eligible corpus (docs/contracts/authorized-retrieval-v1.md); elapsed_millis
// 10000, the ten seconds that same contract already gives the search itself,
// so the time budget is never the first limit a client meets; context_bytes
// 65536, the most one answer can carry (the store holds a plan to
// domain.MaxContentBytes); edges 16, the default, which only a plan with a
// need uses; model_cost_units 0 as before.
// TestSoloInstructionsSearchBudgetsAreContractMaxima keeps them honest.
const soloSearchBudgets = `{"candidates":4096,"context_bytes":65536,"edges":16,"elapsed_millis":10000,"model_cost_units":0}`

// soloSearchBudgetNotes tell a client what the budgets are and what a partial
// answer means and asks of it. Every claim is exercised through the printed
// shapes by the TestSoloInstructionsSearch* tests: the default budgets stop at
// 128 memories, 4096 is the cap, a smaller limit cures context_bytes, and
// conditions.require narrows an eligible set that is too large.
const soloSearchBudgetNotes = "Keep the budgets as shown: they are the largest the server accepts, so one search can consider up to 4096 memories of the project (budgets of 0 select the server's smaller defaults, 128 memories and one second, and a project of more than 128 memories then gets an answer with no records). search_plan.state in the answer is complete or partial. partial means the search stopped before it had looked at everything it may show you, so records may be missing or none returned: it never means that nothing matches. search_plan.stop_reason says why: candidates (the project holds more memories than the candidate budget), elapsed (the time budget ran out), context_bytes (the records did not all fit into one answer: repeat the call with a smaller limit) or retrieval_unavailable (the text of the project is more than one search can read, 16 MiB). If you changed a budget, put it back as shown and repeat the call. If the answer is still partial at the shown budgets, they cannot be raised further: narrow the search with the conditional search below (conditions.require), or tell the owner that the project is larger than one search can cover."

// soloInstructionCalls are the calls of the Solo profile a client needs for
// ordinary work, for scope "project:<id>". Placeholders are in angle brackets
// and stand inside JSON strings, so every Arguments value is valid JSON as it
// is. TestSoloInstructionsShapesAreAccepted sends each of them to a served
// store: a shape the server would refuse cannot be printed.
func soloInstructionCalls(scope string) []soloInstructionCall {
	selector := `{"current_project":"` + scope + `","consumer":"client"}`
	operation := func(name, arguments string) string {
		return `{"version":"` + memmcp.ExplicitToolsVersion + `","request":{"version":"` + domain.SoloOperationsVersion + `","operation":"` + name + `","selector":` + selector + `,"command_id":"<new-uuid>","arguments":` + arguments + `}}`
	}
	return []soloInstructionCall{
		{"Begin a session, once after connecting", "quipu_operations",
			operation("session.begin", `{}`),
			"Every command_id is a new lowercase UUID. Sending the same command_id again with the same arguments repeats the same command and returns its first answer. The memories you save with quipu_write after this call belong to this session, so the owner can later withdraw them as a group; a new session.begin starts a new group."},
		{"Save a memory", "quipu_write",
			`{"version":"` + memmcp.ExplicitToolsVersion + `","request":{"selector":` + selector + `,"write":{"scope":{"mode":""},"content":"<the text to remember>","provenance":{"author":"assistant","source_act":"assertion"}},"memberships":["` + scope + `"],"reason":"<why it is worth remembering>","command_id":"<new-uuid>"}}`,
			"Leave scope exactly as shown. author is user, assistant, system or unknown: who said it. source_act is assertion, question, inference or unknown. command_id is a new lowercase UUID for each new memory; sending the same call again with the same command_id returns the first answer and never saves the memory twice, and a different memory under that command_id is refused. The answer has receipt.object_id and receipt.revision; keep them if the memory may need correcting. A memory saved after session.begin belongs to that session; one saved before it belongs to none."},
		{"Find memories", "quipu_search",
			`{"version":"` + memmcp.ExplicitToolsVersion + `","selector":` + selector + `,"query":"<words to look for>","limit":20,"plan":{"schema":"` + domain.SearchPlanVersion + `","budgets":` + soloSearchBudgets + `}}`,
			"limit is yours to choose. " + soloSearchBudgetNotes + " When the bundled model is available, results combine word matches and meaning matches in any language, so a paraphrase or a question in another language can find a memory; memories that contain your words come first. The order is not a judgement of truth or freshness. search_plan.meaning in the answer says whether meaning took part: state on or partial means it did; state off, with its reason and note, means the search matched words only, and then the words the memory is likely to contain work best."},
		{"Replace an outdated memory with another one", "quipu_operations",
			operation("correct", `{"kind":"supersession","supersession":{"version":1,"command_id":"<the same new-uuid>","old_id":"<object_id of the outdated memory>","old_revision":1,"new_id":"<object_id of the memory that replaces it>","new_revision":1,"signal":"explicit_replacement","memberships":["`+scope+`"],"reason":"<why it is outdated>","evidence":"<what shows it>"}}`),
			"Write the replacing memory first. old_revision and new_revision are the current revisions of the two memories: 1 for a memory just written. The command_id inside supersession must equal the outer command_id. Afterwards the outdated memory is no longer returned by the search, and both memories are one revision higher; the answer gives the new revisions. The words of reason and evidence can be found by a search as well: that result has atom.kind relationship, relation_type supersedes and endpoints [old_id, new_id]. It records the replacement and is not a memory of its own; the memory at new_id is the current one."},
		{"Change how important a memory is", "quipu_operations",
			operation("correct", `{"kind":"value","value":{"object_id":"<object_id of the memory>","expected_revision":1,"importance":0.9,"value":{},"evidence":"<why>"}}`),
			"expected_revision is the memory's current revision, which every correction raises by one; importance is yours to choose between 0 and 1. The answer gives the new revision."},
		{"Save a technical conclusion with the conditions it holds under", "quipu_write",
			`{"version":"` + memmcp.ExplicitToolsVersion + `","request":{"selector":` + selector + `,"write":{"scope":{"mode":""},"content":"<the conclusion>","tags":["applies:environment=<where it holds>","applies:version=<the version>","except:environment=<where it does not hold>","verified-by:<how it was checked>","recheck-by:<YYYY-MM-DD>"],"provenance":{"author":"assistant","source_act":"assertion"}},"memberships":["` + scope + `"],"reason":"<why it is worth remembering>"}}`,
			"Keep only the tags you know; each is optional. applies:<key>=<value> says the memory holds under that condition, except:<key>=<value> that it does not; a key is lowercase letters, digits, - or _ (environment, version, os, project-area...). verified-by:<method> says how it was checked. recheck-by:<YYYY-MM-DD> asks for reverification after that day; it does not make the memory false."},
		{"Find memories that hold under your conditions", "quipu_search",
			`{"version":"` + memmcp.ExplicitToolsVersion + `","selector":` + selector + `,"query":"<words to look for>","limit":20,"plan":{"schema":"` + domain.SearchPlanVersion + `","budgets":` + soloSearchBudgets + `},"conditions":{"applies":{"environment":"<your environment>"},"hints":{"version":"<a version you only inferred>"},"exclude_contradicted":false}}`,
			"The budgets and a partial answer are as for the search above. applies are conditions you know; hints are conditions you only inferred; use up to 16 of each, a key in only one of them. Each record then carries applicability: state confirmed (an applies: tag names your value), contradicted (an except: tag names it, or the memory applies only elsewhere), unknown (the memory says nothing about it) or stale (its recheck-by day has passed: verify it again; it is not false). basis says whether applies or hints decided it. conditions.require with tags, kind, memory_class or session_id returns only memories that match them all. exclude_contradicted true leaves out memories your applies conditions contradict; hints never leave anything out or change the order."},
	}
}

// soloInstructions is the text a client keeps in its project instructions.
func soloInstructions(scope string) string {
	var b strings.Builder
	fmt.Fprintf(&b, "You have a shared memory server named quipu3. It is shared with the owner's other agents: what one saves, the others find.\nIts project scope is `%s`.\n\nUse the argument shapes below exactly. Keep every field shown: a call with a required field missing is refused and the refusal does not say which. Replace the parts in angle brackets, and the numbers where a note says so.\n", scope)
	for _, call := range soloInstructionCalls(scope) {
		fmt.Fprintf(&b, "\n%s: call the tool %s with\n%s\n%s\n", call.Purpose, call.Tool, call.Arguments, call.Notes)
	}
	b.WriteString("\nSave decisions, constraints, open questions and corrections as separate short memories, in plain words. Do not save secrets or whole conversations. If a call answers that the serving process stopped before answering, the call may or may not have been applied: send exactly the same call again, with the same command_id. A memory or command that was already applied returns its first answer and is not applied twice.\n")
	b.WriteString(soloFreshnessNotice)
	return b.String()
}

// soloSkillDescription is the frontmatter description of the instructions
// served as a skill: what they are and when to use them.
const soloSkillDescription = "How to save, find and correct memories with the quipu3 memory server of this project, with the exact argument shapes its tools accept. Use it before the first quipu3 tool call of a session and whenever the user asks to remember, recall or correct something."

// soloSkill is the same text served on demand over MCP (Skills extension) by
// solo-serve and its attached sessions; its body after the frontmatter is
// exactly what solo-instructions prints for scope.
func soloSkill(scope string) (*memmcp.Skill, error) {
	return memmcp.NewSkill(memmcp.MemorySkill, soloSkillDescription, soloInstructions(scope))
}

// soloFreshnessNotice states the capture and freshness facts of the package
// (SOLO-07, owner decision 2026-11-14: explicit calls only, no automatic or
// mixed profile).
const soloFreshnessNotice = "\nNothing is saved on its own: quipu3 keeps only what you save with a call. It does not push changes to you: you see what another agent saved or corrected only when you search again. A memory already shown to you cannot be taken back; if a later search shows it was replaced, follow the newer one.\n"

// runSoloInstructions prints those instructions for one initialized project.
// It reads the project binding only: it does not open the store, so it works
// while clients are connected.
func runSoloInstructions(args []string, out io.Writer) error {
	fs := flag.NewFlagSet("solo-instructions", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	project := fs.String("project", "", "project directory")
	dbPath := fs.String("db", "", "explicit database file (does not change the text)")
	if err := fs.Parse(args); errors.Is(err, flag.ErrHelp) {
		fs.SetOutput(out)
		fs.PrintDefaults()
		return nil
	} else if err != nil {
		return domain.Invalid("invalid command flags; use --help")
	}
	if fs.NArg() != 0 {
		return domain.Invalid("unexpected positional arguments")
	}
	loc, err := resolve(*project, "project", *dbPath, false)
	if err != nil {
		return err
	}
	if loc.connection.Mode == "remote" {
		return domain.Fail("not_available", "solo-instructions describes only a local Core")
	}
	// resolve already refuses an uninitialized project; this guards the text
	// against ever naming an empty scope.
	if loc.newConfig != nil || loc.scope.ProjectID == "" {
		return domain.Fail("not_initialized", "project is not initialized; run init")
	}
	_, err = io.WriteString(out, soloInstructions("project:"+loc.scope.ProjectID))
	return err
}
