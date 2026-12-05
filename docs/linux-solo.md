# Quipu3 Solo for Linux x86-64

Public beta 0.1.0-beta.22 supports a new program folder and a new data directory. Keep existing stores on their current release. You do not need root, Go or a compiler.

## Requirements

- x86-64 Linux with glibc 2.34 or newer (for example Ubuntu 22.04, Debian 12, RHEL 9 or newer)
  and the GNU C++ runtime (`libstdc++.so.6`), which almost every desktop or server installation
  has. This build was checked only on Ubuntu 26.04 under WSL2.
- Allow at least 400 MB for the program and search model, plus separate space for data and backups.
- A local Linux file system for both the program and the data, not a network share or a
  Windows-mounted directory.

## Install

1. Download `Quipu3-Solo-0.1.0-beta.22-linux-amd64.tar.gz` and compare its SHA-256 with the release's
   `SHA256SUMS.txt`.
2. Extract it as your normal user into a folder that only you can change:

```sh
uname -m                              # must print x86_64
sha256sum Quipu3-Solo-0.1.0-beta.22-linux-amd64.tar.gz
mkdir -p "$HOME/.local/opt"
tar -xzf Quipu3-Solo-0.1.0-beta.22-linux-amd64.tar.gz -C "$HOME/.local/opt"
Q="$HOME/.local/opt/Quipu3-Solo-linux-amd64/quipu3"
"$Q" --version
"$Q" --source-commit                  # the source commit this build was made from
```

`--source-commit` must print the same commit as `source_commit` in `inventory.json` beside
`quipu3` and in the release's build manifest.

Keep everything in the extracted folder together: `quipu3`, `quipu-solo-integrity`,
`solo-cgroup-scope.sh` and the hidden `.local` folder. Quipu calls `quipu-solo-integrity` to check
database integrity; it is not the program you launch (see [Integrity check](#integrity-check)).
`.local` holds the multilingual search model and ONNX Runtime described in
[Search by meaning](#search-by-meaning). Nothing is downloaded at run time. License texts and
third-party notices, including ONNX Runtime's `ThirdPartyNotices.txt`, are in `LICENSES`.

## One computer: local memory and MCP

```sh
DATA="$HOME/.local/share/quipu-solo-beta"
"$Q" settings apply --data-dir "$DATA" --mode local
"$Q" settings check --data-dir "$DATA"
```

Use the `project` path printed by `settings check` (normally `$DATA/owner/project`).

```sh
PROJECT="$DATA/owner/project"
"$Q" write --project "$PROJECT" --content 'Quipu installation check: saffron lighthouse' --author user --source-act assertion
"$Q" search --project "$PROJECT" --query 'saffron lighthouse'
"$Q" connect config --client claude --project "$PROJECT"
"$Q" connect config --client codex --project "$PROJECT"
"$Q" solo-instructions --project "$PROJECT"
```

The two `connect config` commands print snippets; they do not edit configuration. Merge the
relevant snippet into your Claude Code project's `.mcp.json`, or into Codex's
`~/.codex/config.toml`. Do not overwrite unrelated settings. Give the assistant the text printed
by `solo-instructions`, reopen the client and confirm that its MCP list shows `quipu3`. Linux does
not support automatic `agent-setup`. Close any running Quipu MCP session before using the direct
CLI on the same data; start with one local MCP session.

Local mode `quipu_search` uses the search model described in [Search by meaning](#search-by-meaning)
when it is usable: results combine memories that contain your words, which come first, and
memories closest in meaning, in any language. Meaning matches have no relevance cutoff: the places
up to `limit` that word matches leave free are filled with the closest memories, so the last
results can be weak. A long question written as a full sentence also matches memories in the same language on common words such as "the", "when" or "is"; those matches come first, and in a store with many memories in the question's language the memory in another language that answers it can be pushed far down the list. Short keyword queries, or just the key words of the question, avoid this. The order is not a judgement of truth or freshness. The `quipu3` process that serves the data folder embeds each memory once, in the background and one
at a time, and keeps the vectors in the database, so a restart reuses them; a memory written a
moment ago is found by its words until it is embedded. A memory replaced by `correct`
(`supersession`), one whose `valid_until` has passed or one withdrawn with its session is never returned by meaning either.

Every `quipu_search` answer says in `search_plan.meaning` whether meaning took part: `state` `on`
(every memory the search considered has a vector), `partial` (`coverage` gives how many of how
many are embedded so far) or `off`, with a `reason` and a plain `note`: `model_unavailable` (a
bundled file is missing or altered, or the folders can be changed by other users; the local server
also names this once on stderr, without any memory text), `model_loading` (the model loaded in about two seconds on
the test laptop, longer on slower machines), `model_configuration_differs` (the stored vectors were made by a different model
configuration; Quipu neither re-embeds nor replaces them), `exact_id` (the query is a memory's ID,
looked up exactly) or `query_not_embedded` (the query could not be embedded in time). With `off`
the search matched words only. `search_plan.used.model_cost_units` is 1 when the query was embedded
and 0 otherwise. No memory is embedded while an integrity job can still continue, while a preview
(withdrawal, repair or restore) is open, or while a restore awaits its decision. A question in
natural language shares common words such as "the" with many memories in its language, and those
word matches come first, so a match in another language can appear further down the list. Local
Search by meaning is approximate. Check relevant matches at their source.

How many memories one local search covers, and a partial answer. One local `quipu_search`
considers up to 4,096 memories of the project, spends at most 10 seconds and returns at most
64 KiB. The block that `solo-instructions` prints sends exactly those budgets (`candidates` 4096,
`elapsed_millis` 10000, `context_bytes` 65536). A search whose budgets are 0 gets smaller defaults,
128 memories and one second: in a project of more than 128 memories it stops, answers with
`search_plan.state` `partial` and stop reason `candidates`, and returns no records. The blocks
printed by 0.0.1.17 and by the 0.0.1.18 test build of 2026-11-26 tell the client to send 0, so a
client set up with one of them must be given the new block: run `solo-instructions` again and
replace the old text in the client's instruction file. `search_plan.state` is `complete` or
`partial`. `partial` means the search stopped before it had looked at everything it may show you;
`search_plan.stop_reason` says why: `candidates` (more memories than the candidate budget),
`elapsed` (the time budget ran out), `context_bytes`
(the records did not all fit into one answer: ask for a smaller `limit`) or `retrieval_unavailable`
(the project holds more than 16 MiB of memory text). A partial answer never means that nothing
matches. A project of more than 4,096 memories cannot be searched in one call: narrow the call with
`conditions.require` (below), or ask the owner. The shared host's `quipu_notes_search` has no such
budget. Measured on one machine: a word search over 4,096 short memories took about 0.4 seconds.
With the bundled model a search over 2,048 memories took about 1 second, and writing 2,048
memories and embedding them all in the background took about 10 minutes, so
`search_plan.meaning` reports `partial` for a while after a large save.

A local `quipu_search` call can add a `conditions` object; without it the answer is unchanged.
`require` (`tags`, `kind`, `memory_class`, `session_id`) returns only memories that match all of
them. `applies` (conditions the app knows) and `hints` (conditions it only inferred) each take up
to 16 key/value pairs, for example `{"environment":"ubuntu-24.04","version":"2.4"}`; a key is
lowercase letters, digits, `-` or `_` (at most 32), a value 1 to 128 bytes without control
characters, and a key cannot be in both. A memory states where it holds with ordinary tags:
`applies:<key>=<value>`, `except:<key>=<value>`, `verified-by:<method>` and
`recheck-by:YYYY-MM-DD`. With `applies` or `hints`, each record carries `applicability`: `state`
`confirmed` (an `applies:` tag names the requested value), `contradicted` (an `except:` tag names
it, or the memory applies to that key only elsewhere), `unknown` (it says nothing about the key) or
`stale` (confirmed or unknown, but its `recheck-by` day has passed: verify it again; a review date
never makes a memory contradicted); `basis` is `explicit` or, without `applies`, `hint`; each key
is listed with its own state. The record's `knowledge_state` is unchanged.
`exclude_contradicted: true` leaves out memories an `applies` condition contradicts, before
`limit`, whether words, meaning or the ID found them. Hints never leave a memory out or reorder.

In local mode a value correction (`correct`, `kind` `value`) can record, separately: how long a
memory tends to stay true (`durability`: `transient`, `standard` or `durable`), when it was last
verified (`freshness_observed_at`), when it stopped being valid (`valid_until`) and how certain it
is (`confidence`). Search shows these with the memory. It never hides a memory because it is old
or was verified long ago; it stops returning a memory only once its `valid_until` has passed. A
replaced memory (`kind` `supersession`) is not returned; the record of the replacement is.

In local mode the owner can also keep a history of when a reported fact held (`quipu_operations`
`correct`, `kind` `temporal`: an initial revision, then corrections, changes in the world and late
additions, each backed by a note) and ask what was known: `explain` of
`{"kind":"temporal","id":"<timeline ID>"}` with `"as_of":{"valid_at":"...","recorded_at":"..."}`
answers for that valid time with only what had been recorded by that recorded time. A passed review
date shows the answer as `stale`; it does not make it false. The exact shapes are in
docs/contracts/solo-operations-protocol-v1.md. A data folder with a timeline is accepted by the
integrity check as an owner-wide store, which lists the temporal tables as unproven, unless the
folder has a second principal (a device's client grant) or erased content, which the check refuses
by name.

## Integrity check

In local mode, `quipu_operations` offers `integrity.start`, `integrity.step` and
`integrity.report`. Steps run `quipu-solo-integrity` under a memory ceiling, which on Linux needs a
delegated cgroup v2 directory named by `QUIPU_SOLO_CGROUP_PARENT`. Without it, `integrity.step` is
refused with `delegated integrity memory controller unavailable`; memory and search keep working.

`solo-cgroup-scope.sh`, beside `quipu3`, starts a command in a transient systemd user scope
(`systemd-run --user --scope -p Delegate=yes`), creates a `workers` child with the memory
controller inside that scope, sets `QUIPU_SOLO_CGROUP_PARENT` and then runs the command. It needs a
systemd user session and cgroup v2. It needs no root and changes nothing outside its own scope,
which ends with the command. To use it for a local MCP session, edit the snippet printed by
`connect config`: make the helper's absolute path the `command`, and put the original `quipu3` path
first in `args`, before `solo-serve`. Use absolute paths; client configuration files do not expand
`$HOME`.

The check is not available for a data directory in which a device was ever enrolled, even after
that device was revoked and the directory was switched back to local mode. Quipu keeps the device
grant records, and the check refuses them with
`not_available: populated source family has no complete content proof`.

Beta status: both statements above come from the source code. The helper, the full integrity round
trip on this archive and the refusal after an enrollment have not yet been observed on a packaged
build.

## One owner, several computers: Linux host

If the host reports that your home directory path is too long for a local channel, use a Linux
account with a shorter real home path. Do not work around this with a symlink. Close local MCP
sessions before switching the same data directory to shared mode. Start by using both addresses
below as `127.0.0.1` for a host-only test. For another computer, use the host's reachable LAN or
VPN IP for both instead; choose a free port.

```sh
BIND=127.0.0.1
PEER=127.0.0.1
PORT=8765
"$Q" settings apply --data-dir "$DATA" --mode shared --listen "$BIND" --peer "$PEER" --port "$PORT" --autostart=false
"$Q" host status --data "$DATA"
"$Q" device enroll --data-dir "$DATA" --label 'Work laptop (Codex)' --client-kind codex
"$Q" device list --data-dir "$DATA"
```

A label is any text of 1 to 64 characters in any language, without control or formatting
characters; the zero-width non-joiner (U+200C, needed in Persian and other scripts) and the
zero-width joiner (U+200D, used in emoji such as 👨‍👩‍👧) are allowed. Several devices can share one. Enrollment also generates a technical client ID such as
`codex-3f9a1c2b7d4e`, which the enrollment receipt and note attribution record; `--client-id NAME`
(up to 32 lowercase letters, digits and hyphens, starting with a letter) chooses it instead.
Labels stay on the host in `owner/data/core.db.device-labels.json` inside the data directory and
are not part of the access file. Label an earlier device with
`"$Q" device label --data-dir "$DATA" --grant-id GRANT-ID --label 'Home PC'` (`--clear` removes
it); revocation removes the label too. A damaged label file is left untouched: devices are listed,
enrolled and revoked without labels until you repair or remove it.

Create a distinct enrollment for each device and app (`claude` or `codex`). Transfer the resulting
access file privately, and use the Windows package's manual to import it on a Windows device. It
contains a credential: never paste it into chat or a log. Existing network access between
computers is required; the archive does not change your firewall. Use a trusted LAN or VPN. Linux
**client-side** import and automatic registration are not supported in this release; they are
distinct from the Linux host capability.

```sh
"$Q" host stop --data "$DATA"
"$Q" host start --data "$DATA"
"$Q" host status --data "$DATA"
```

No service or boot-time startup is installed. To return to local mode, close clients, stop the
host and use `settings apply --data-dir "$DATA" --mode local` again.

## What a connected app sees and when

Claude Code and Codex connect to Quipu Solo with explicit calls only. An app keeps a memory only
when it calls Quipu to save it: nothing from a conversation is saved on its own, and neither app
has an automatic or mixed capture profile in this package.

Quipu does not push changes into a running session. An app sees what another app saved or
corrected only when it searches again: `quipu_search` in local mode, `quipu_notes_search` on
the shared host. Text that Quipu has already shown to an app cannot be taken back. After an
explicit correction, the app keeps what it read until its next search; that search returns the
current version. Search again, or open a new session, when you need the current state.

In local mode a `quipu_write` may carry a `command_id` (a new lowercase UUID per memory, as the
`solo-instructions` text shows). If the serving process stopped before answering, the app sends
the same call again: a memory that was already saved returns its first receipt and is not saved
twice. A different memory under the same `command_id` is refused. Without `command_id` every write
saves a new memory, as before.

The shared host states the same facts to a connecting app: its `/v1/capabilities` answer reports
`capture` with `profile` `explicit`, and `context_freshness` with `refresh` `client_call`,
`continuous` `false` and `delivered_text_recall` `false`. The text that `solo-instructions`
prints says the same.

### Version 0.1.0-beta.22

Use the CLI, MCP or the documented HTTP API from any compatible agent. Use the installed client guidance to select the tools for the configured mode. For reported rules and corrections, search shared notes on demand and verify the source and version before acting.

Shared notes search reports whether the semantic model is ready and whether the current result used semantic matching. An unavailable or incomplete meaning search can still return exact ID and word matches. Check the diagnostics before interpreting an empty result.

Release notes and SHA-256 checksums are on the [release page](https://github.com/ajadi/quipu3/releases/tag/v0.1.0-beta.22). The [matching Corresponding Source](https://github.com/ajadi/quipu3/releases/download/v0.1.0-beta.22/Quipu3-Solo-0.1.0-beta.22-corresponding-source.tar.gz) is available under AGPL-3.0-only. Operators of a modified network deployment must provide its users with the matching Corresponding Source under AGPL section 13.

### MCP extensions (0.0.1.19)

Version 0.0.1.19 adds three optional MCP extensions to the `quipu3` server; a fourth, File Uploads,
is not offered. None changes a tool name, schema or result, the database format or the installed
instructions: the text `solo-instructions` prints is the same as in the 0.0.1.18 release. An app
that does not use an extension works exactly as before.

- **Skill (the instructions on demand).** The server offers one Agent Skill named `memory` (the beta
  MCP Skills extension) whose text is the installed instructions: in local mode what
  `solo-instructions` prints (offered by the server that `solo-serve` starts and by every second
  client attached to the same data folder), on the shared host the guide for the device's app. An
  app that supports the extension can list and load it; Claude Code shows it as `/quipu3:memory`. It
  saves nothing and reads nothing from your memory, and the tools work the same with or without it.
  The installed instructions stay the main route. A short-lived action grant on a shared host gets
  no skill.
- **Tasks (long operations), local mode only.** For two operations of `quipu_operations`, `snapshot`
  and `withdraw.apply`, an app that declares support for the MCP Tasks extension on a call gets a
  task right away, can poll it and cancel it, and receives the same result the call would have
  returned. An app that does not declare it waits for the call as before. The local server and every
  second client attached to the same data folder offer it; the shared host does not. A task lives
  only as long as its session: if the app exits or the local server stops, its tasks are lost, and
  what was done stays recorded; check it with `command.status` or repeat the same call. A task holds
  no copy of the result: the result is read from Quipu again each time the app asks for it, so the
  result of a snapshot task is unavailable once Quipu has removed that snapshot (it keeps the newest
  two). A session runs at most two tasks at once and keeps sixteen for up to an hour; a call beyond
  that is answered as before.
- **Owner confirmation (MCP elicitation), local mode only.** When the connected app can show a form
  to you, these owner operations ask you first and change nothing until you say yes: applying a
  withdrawal, expiring or retracting a reported note, confirming a reported note, accepting a
  derived fact, and recording a contradiction. The question is a yes/no confirmation, not a
  free-form clarification, and it names only identifiers and numbers, never the text of a memory.
  Declining or dismissing it changes nothing, and the agent is told that you declined or dismissed
  it. An app that cannot show a form is not asked and works as before. The local server and every
  second client attached to the same data folder ask; the shared host does not. A hook configured in
  the app may answer the question instead of you, and Quipu cannot see whether a person or a hook
  answered. The owner commands you run yourself (`quipu3 notes confirm`, `notes expire` and
  `notes retract`) do not use it.
- **File Uploads: not implemented.** There is no official standard or implementation for MCP file
  uploads yet (only an experimental draft), so Quipu offers no upload method. Text reaches memory
  only through the existing tools such as `quipu_write`.

**Client support, as of 2026-11-27.** Support for these extensions is new and differs by app and
version.

Verified in this release (by the project's tests, with synthetic data, on Windows and Linux):

- the MCP wire behavior of the Skill and of owner confirmation with the official MCP Go SDK v1.8.0
  client, and of Tasks with raw JSON-RPC exchanges (the SDK has no Tasks support), against the local
  `quipu3` server and its attached local sessions, on protocol revisions 2025-11-25 and 2026-07-28;
  for the Skill also against the shared host's `/mcp` route and its stdio bridge `connect serve`;
- the same through the packaged program of this release (`quipu3 solo-serve`): the Skill on both
  revisions, tasks for `snapshot` and `withdraw.apply`, and owner confirmation (decline, dismiss,
  confirm) for recording a contradiction and applying a withdrawal;
- whether real Claude Code and Codex sessions still use the unchanged tools with this release is
  recorded in the acceptance report of the release folder (`BETA-ACCEPTANCE.md`), not in this manual.

Not verified (vendor documentation only, as of 2026-11-27):

- Claude Code loading the skill: public beta of MCP skills from Claude Code v2.1.331, in interactive
  sessions only (not `claude -p`, the Agent SDK or cloud sessions), shown as `/quipu3:memory`;
- Claude Code tasks: from v2.1.304, on protocol revision 2026-07-28; the vendor documentation limits
  tasks in one-shot `claude -p` runs (not confirmed here);
- Claude Code confirmation dialogs: form and URL dialogs, and its Elicitation hook can answer
  automatically; how `claude -p` behaves is undocumented;
- VS Code: skills over MCP (beta);
- Codex: documents neither MCP skills nor elicitation; skills over MCP are planned;
- Claude Desktop chat.

## Write and correct shared notes

Use the shared MCP tool `quipu_write` once per explicitly requested note. Supply the
bare project ID from your device instructions, a new event ID and the current UTC timestamp.
This example shows one call with a fictional project ID.

```json
{"version":"client-tools/v1","envelope":{"envelope_version":1,"event_id":"museum-note-01","event_type":"client.note/2","actor":{"kind":"agent","id":"example-client","authority":"asserted"},"occurred_at":"2026-12-05T10:00:00Z","context_hints":{"project":"11111111-1111-4111-8111-111111111111"},"provenance":{"version":1,"origin":"client"},"payload":{"text":"The test gallery opens at nine.","statement_kind":"observation"}}}
```

Check `receipt.event_id`, `receipt.receipt_id` and `receipt.status` before reporting a saved
note. `admitted` acknowledges the new event. `duplicate` returns the original receipt for an
unchanged retry. For several notes, use separate envelopes and check every receipt.
To correct the current note using the same reporting grant, send a new event ID and current
timestamp with `"payload":{"text":"The test gallery opens at ten.","statement_kind":"correction","corrects_event_id":"museum-note-01"}`.
The correction target is the current write receipt's event ID. After admission, read back the
current source version. A failed call needs its available `error.code` and `error.message`.
For an uncertain delivery, search first and retry the unchanged envelope with its original
event ID if needed. A client-side argument rejection happens before a server receipt.

## Search by meaning

For a task that needs a reported project rule or an earlier observation, call `quipu_notes_search`
with a short question in your own words and a small result limit. A successful shared-host
`quipu_search` with `count: 0` and `records: []` means the basic lexical lookup found no records.
If reported notes could help, try `quipu_notes_search` once. Verify relevance, source version
and authority before applying a rule. Search when the task needs it.

In shared mode, `quipu_notes_search` returns results in this order:

1. a note or receipt with exactly that ID;
2. notes whose text or one of whose tags contains your query text, ignoring case;
3. while the host's search model is active, the remaining places up to the requested limit,
   filled with the notes closest in meaning, in any language.

Step 3 has no relevance cutoff, so a query with few matches can return weak matches at the end.
Each result's `match` names its step: `exact`, `text` or `meaning`. A `meaning` result is not a
match, only the nearest note left, and may be unrelated. A found exact ID returns that note
alone. For any other query, unless `stop_reason` is `budget_exhausted`, the `text` results are
every current note the device may read whose text or a tag contains the query, so a topic of up
to 32 notes can be listed completely by a word every note about it contains. `budget_exhausted`
means a limit was reached (the requested limit, at most 32, the bytes one search reads, or the
64 KiB response) and more `text` results may exist; there is no way to continue past them, so
narrow the query instead. Step 3 stops before the 64 KiB response bound, so fewer results than
the limit can be returned. `completeness` is `incomplete` with `insufficient_evidence` for every
query except a found exact ID, because no sufficiency criterion is recorded; it does not mean
that a note is missing. Hosts of 0.0.1.19 and earlier do not send `match` and also match the
query against the note's JSON field names and `statement_kind`.
Search by meaning is approximate. Results show the stored text, its record ID (`source.id`), version and project, and
`reported_at`: when the host received that version of the note, by the host's clock, not the time
the device claims. A `client.note/2` payload may also state `valid_at`, the time at which the
reported fact holds when the device knows it (RFC 3339 in UTC, for example
`"valid_at":"2026-11-20T10:00:00Z"`); results then show it as `valid_at`. It is the device's
statement, not a verified time; a note without it shows none (unknown). Hosts before 0.0.1.18
refuse a note that carries `valid_at`. Each result also carries `acquisition`, how the note was
acquired: `verified_result`, `user_statement` or `agent_hypothesis` when the owner attested it
(`basis` `owner_attested`; a verified result counts in `independent_of` the notes it was checked
against), `observation` when the device reported an observation through its grant and nothing
was attested (`basis` `authenticated_source`), otherwise `unknown` (`basis` `claimed`); `claimed`
repeats the device's own `statement_kind`. The owner attests in local mode with
`quipu_operations` `correct`, `kind` `evidence_assessment`:
`{"assertion_id":"<source.id>","kind":"user_report"}`, `agent_inference`, or `external_check`
with `independent_of` listing the assertion IDs of the notes it was checked against. An
attestation says how the evidence was acquired, not that it is true; a device cannot attest. In
local mode, `explain` of `{"kind":"assertion","id":"<source.id>"}` shows the owner the same
`acquisition` and `valid_at` of a note's current version. A data folder with an attestation is
accepted by the integrity check as an owner-wide store, which lists the attestation table as
unproven, unless the folder has a second principal (a device's client grant) or erased content,
which the check refuses by name. A note whose current version has a `recheck-by:` tag also shows `recheck`
(described below); a note the owner confirmed also carries its confirmation, described below.
Check important facts at their source.

A note the owner has confirmed carries a `confirmation` with the statement the owner accepted and
the time of the last confirmation; every other note is an unconfirmed report. Among notes that
contain your text, confirmed notes come first. Among notes found by meaning, closeness alone
decides which notes are returned; a confirmed note comes before an unconfirmed one only when the
two are about the same subject (closer to each other than either is to your question), so a
confirmed note about something else never moves ahead. A note corrected by the device that
reported it is returned only in its corrected version, with that version's `reported_at`.
The host enforces no expiry or recheck date on reported notes: `reported_at` tells an old report
from a new one, and the confirmation time says when the owner last confirmed the note. Nothing is
hidden or demoted because of its age or a recheck date; only the owner's explicit expiry or
retraction (described below) removes a note from search.

**Check meaning search on a shared host (build #21).** A running HTTPS host can still serve
exact IDs and text with the meaning stage unavailable. An enrolled device can read
`reported_notes.semantic_diagnostics` from the authenticated `POST /v1/capabilities`
request with `{"version":"remote-client/v1"}`. The existing `reported_notes.semantic`
field still reports `warming`, `active` or `unavailable`. The diagnostic also reports the
effective `mode` (`exact_then_lexical`, `partial_semantic_fill` or `semantic_fill`), a
`degraded` flag and, when degraded, a reason. Warm-up is temporary. An active index can
still be degraded after an inference failure, an incomplete index pass or a capacity limit.
A failed query can fall back to words and the next query will try inference again.

In foreground `host run`, the startup diagnostic appears on stderr. Use capabilities to
check a detached host. The host reports bounded reasons without returning file paths or note
text. If the reason is `snapshot_storage_unavailable`, verify that the process's private
temporary filesystem has enough room for the complete pinned GTE graph (306,658,426 bytes)
and temporary work. Keep the checked model artifacts and the private snapshot protection.

Require a meaning-stage retrieval before declaring a build healthy. In the source checkout,
run the existing synthetic packaged test against a locally built binary with its pinned model
artifacts beside it, using an absolute disposable directory for the fixture:

```sh
QUIPU_PACKAGED_BINARY=/absolute/path/to/quipu3 \
QUIPU_SOLO_TEST_ROOT=/absolute/path/to/disposable-fixtures \
go -C server test -tags sqlite_fts5,sqlite_preupdate_hook -count=1 -v -run '^TestPackagedSemanticNotesSearch$' .
```

The default gate requires an active model. It checks five natural-language queries whose
expected notes must arrive with `match=meaning` and two literal top-rank controls whose
expected notes must arrive with `match=text`. A status response alone does not pass the gate.

**Confirming a note (owner only).** You need the note's `source.id` and `source.version` from a
`quipu_notes_search` result on any enrolled device. On the host computer, as the user that owns the
data directory, run, while the host keeps running:

```sh
"$Q" notes confirm --data-dir "$DATA" --assertion-id '<source.id>' --expected-version <source.version>   --statement 'The statement you confirm'
```

The command proposes your statement and then accepts it (the two calls described below) and prints
a JSON receipt with no note text. Only you can run it: it reaches the running host through its
private owner channel, which needs the same user, and a device has no way to it. Run with the host
stopped, it opens the data directory itself. If the statement drops or adds a negation, number,
version, condition or exception compared with the note, the command stops after the proposal and
prints `"status":"proposed"` with `protected_changes`; read them, then run the same command again
with `--acknowledge-protected-changes` to confirm. If the answer is lost or the host stops while it
runs, repeat exactly the same command with the same `--command-id` (printed in the receipt, or in
the error when none was given): the first answer comes back and nothing is applied twice. The
statement is at most 8,192 bytes. The command is refused while a local client session (`solo-serve`)
serves the data directory: use the local procedure below in that client. A note that changed in
between is refused with `conflict`: search again and use the new version.

The same confirmation by hand, in local mode:

1. Close clients, stop the host and run `settings apply --data-dir "$DATA" --mode local`.
2. In a local client session, call `quipu_operations` with operation `correct` and arguments
   `{"kind":"assertion","assertion":{"assertion_id":"<source.id>","expected_version":<source.version>,"interpretation":"<the statement you confirm>","status":"proposed"}}`.
3. Call `correct` again with
   `{"kind":"assertion","assertion":{"assertion_id":"<source.id>","expected_version":<source.version + 1>,"status":"accepted"}}`.
4. Switch back to shared mode and start the host again.

Each call needs a new `command_id`. If the note changed in between, the call is refused with a
version conflict: search again and use the new version. A device cannot confirm, not even with an
operations grant. To recheck a confirmed fact later, repeat steps 2 and 3 with its current
version; every earlier version is kept. Instead of `assertion_id`, a call can name `source`
`client:<grant ID>` and the `event_id` of the note's current version. While a recheck proposal
waits for acceptance, and after a device corrects a confirmed note, the note is an unconfirmed
report again; it is still found by its text and by meaning, in its current version only.

**Ending or withdrawing a note (owner only).** When a reported note no longer holds, the owner can
end it instead of waiting for a device correction. On the host, with the host running, run
`"$Q" notes expire --data-dir "$DATA" --assertion-id '<source.id>' --expected-version <source.version>`
when the note was true but has ended, or `notes retract` with the same options when the note was
wrong; both print a JSON receipt and accept `--command-id` as for `notes confirm`. By hand, in
local mode (steps 1 and 4 above), call `quipu_operations` `correct` with
`{"kind":"source_lifecycle","source_lifecycle":{"assertion_id":"<source.id>","expected_version":<source.version>,"operation":"expire","reason":"retention_expired"}}`
when the note was true but has ended, or with `"operation":"retract","reason":"source_retracted"`
when the note was wrong. From then on `quipu_notes_search` never returns that version: not by its
words, not by meaning and not by its ID. Its text, versions and the receipt stay in the store;
nothing is deleted, and `quipu_operations` cannot show that history in this release. The same
call with the same `command_id` returns the same receipt; a different call under that
`command_id` is refused. A device cannot do this. A store with device reports is not supported by
the integrity check in any case; after a retraction the check names "original evidence lifecycle
is unaccounted".

**Derived facts, contradictions and review (owner only, local mode).** `quipu_operations`
`correct` also takes `kind` `knowledge` (a conclusion derived from exact note versions, each marked
`substantive`, `reference_only` or `unknown`), `knowledge_accept`, `contradiction` (two memories
that contradict each other) and `selection`; operation `explain` with target
`{"kind":"knowledge","id":...}` reads a derived fact, and operation `review` lists what needs your
attention. Inspect the operation schema with MCP tools/list for exact arguments. A derived fact
is only proposed until you accept it. When a note it is based on is corrected, `explain` reports it
`stale` and withholds its text at once; derive and accept a new revision to bring it back. Lowering
a basis's role must be named in `acknowledged_downgrades`, or the call is refused. When a proposed
text (a derived fact, or a statement you propose for a note) drops or adds a negation, number,
version, condition or exception compared with its notes, the proposal shows `protected_changes` and
`review: "required"`, and accepting it needs `"acknowledge_protected_changes": true`. This limited check compares supported marker words and numbers. Review the underlying records even when it finds no changes. `review` lists open contradictions
(grouped; a group whose statements state exclusive `applies:`/`except:` conditions is marked
`applicability: "separated"` and follows the others), stale derived facts, flagged proposals and
notes or memories whose `recheck-by:` date has passed; a note you expired or retracted is not
listed; ordinary notes are never listed. Items carrying a negation or exception come first within
their kind (`critical_constraint`), and a proposal that dropped or added one is marked the same
way. Pass the `issue_id`s you have already seen in `seen` to hide them until they change; an
unchanged issue keeps its `issue_id`. When a bound stops the search, `stop_reason` is
`backpressure` and `truncated` names the kinds that may be incomplete. These writes are not part of
a session, so withdrawing a session does not undo them. After them, the integrity check names
their tables as unproven; it refuses by name only if the folder has a second principal (a device's
client grant) or erased content. A note you retracted is still refused by name ("original evidence
lifecycle is unaccounted").

**External artifacts.** When a memory was saved with `provenance.reference` (for example the
address of a CI run) or a device note carried a reference, `withdraw.preview` and `explain` list it
under `external_artifacts`, with the statement that Quipu does not track, verify or undo work
outside Quipu. Withdrawing a session or correcting a record never changes those artifacts; check
them yourself.

**Memories saved in a session (local mode).** After a client calls `session.begin` (the instruction
block asks for it once after connecting), every memory it saves with `quipu_write` belongs to that
session. Each attached client has its own session. A memory saved before the begin, after
`session.seal`, or by a client that never began a session belongs to none and is stored exactly as
before; to enroll later memories, begin a new session. To undo what a session saved: `session.seal`
it, call `withdraw.preview` with `{"session_id":"<id>"}` and read the manifest, call
`withdraw.apply` with its `preview_id`, then `command.resume` with the apply's `command_id` until the
state is `complete`. Afterwards search no longer returns those memories, a read by ID shows them as
`invalidated`, and their history and evidence stay. A memory that later work depends on (a later
correction of it, a memory built from it, a replacement, or a relation that links it) is not
withdrawn: its manifest entry says `preserve`. A repeated `withdraw.apply` changes nothing more. The
size limits are measured on small memories: a session can be sealed up to about 340 memories, and a
whole-session preview holds fewer (50 small memories previewed whole; 100 were refused as over its
aggregate bound). For a larger session, preview up to 32 memories at a time with
`{"targets":[{"kind":"atom","id":"<object_id>","revision":1}]}`, which needs no seal; a session too
large to seal is refused with `quota_exceeded`, and a seal or whole-session preview that does not
finish within its 10-second budget (a large session in a large store) with `not_available`, saying
that nothing was written and the session is unchanged; neither means damage, and the preview by
`targets` is the way through. A memory inside a session can be
about 130 bytes shorter than outside. A store whose session holds saved memories is admitted by
`integrity.start` owner-wide: it completes, and `unproven_families` names the session tables, as
after corrections; it is still not available if a device was ever enrolled.


**Marking a time-sensitive note.** A device can add an ordinary tag to a note it writes, for
example `"tags":["recheck-by:2026-12-31"]` in the `client.note/2` payload (up to 16 tags of
letters, digits and `.:_-`). The tag is part of the stored text: search shows it, and a search for
`recheck-by:2026-12` finds the notes tagged for December 2026 first (the meaning fill can add
other notes after them, so check each result's tags). Each result whose returned version has such a
tag also shows `"recheck":{"by":"2026-12-31","due":false}`: the earliest tagged date, and `due`
`true` from the day after it (UTC). The host only shows the mark: a note past its date is still
returned in its usual place, nothing is hidden, demoted or expired by date, and the owner's
`review` listing (above) lists it. A memory saved with `quipu_write` and the same tag shows the
same `recheck` member in `quipu_search` results.
To recheck, the device writes a correction (`"statement_kind":"correction"` and
`"corrects_event_id"` set to the event ID of the note's current version) with the new text and the
next date. Search then returns only the new version, with a new `reported_at`; every earlier
version is kept, and untagged notes are unaffected. The host never expires a note by its date; to
end a note, the owner uses `source_lifecycle` (above).

The host loads `gte-multilingual-base` and ONNX Runtime from `.local` beside `quipu3`. The model
starts in about two seconds on the test laptop (longer on slower machines) and indexes each note in
roughly 45 milliseconds in the background (measured with up to 100 notes), up to 4,096 notes per
project. The index exists in memory only. The model stays off, and search works by text only, if a
bundled file is missing or altered, or if the program folder, or the folder that holds ONNX Runtime,
can be changed by other users (group- or world-writable). Extracting as shown above, with a normal
umask, qualifies.

## Experimental Knowledge audit

Use the opt-in audit only on a disposable evaluation store. Normal local and shared hosts leave it disabled. The evaluation route can record the exact Knowledge revision offered and published by the server and link explicit client-reported use or actions. Publication alone leaves client receipt and use unknown. Reports describe the client's claim. A source correction can invalidate dependent Knowledge while independent support remains available.

The local owner can list and prune retained audit entries. There is no automatic expiry. A verified offline snapshot at the same schema can restore the retained entries to the same owner. A pre-prune snapshot can retain old entries. Guarded integrity, guarded restore and cross-store transfer require empty audit tables.

## Snapshot and restore

`quipu3 snapshot create --data-dir "$DATA" --out NEW-FILE` copies the memory while Quipu keeps
running: it asks the running host, a running `solo-serve`, or nothing when nothing runs, for a
consistent copy and writes `NEW-FILE` and `NEW-FILE.manifest.json`. Both are new private files
in a directory only you can write. With the host running, the host makes the copy as a
background job (at most 10 minutes) and the command waits for it; Ctrl+C cancels the copy.
`quipu3 snapshot verify --file FILE` checks a copy
without using it (checksum, version, SQLite integrity, search index, embeddings and model) and
prints a verdict without memory content. `quipu3 snapshot restore --file FILE --data-dir NEW-DIR
--erasure-head none` creates a new data directory from a verified copy; `none` states that this
memory never recorded an erasure, which holds for Quipu Solo. Devices enrolled in the copy are
disabled and must be enrolled again, and anything written after the snapshot is not in it. Do not
run the original and the restored directory at the same time. Snapshots that a client takes with
the `snapshot` operation stay in the data directory's private area, which keeps the newest two.
A file written with `--out` is yours: Quipu never removes it, and a later erasure does not remove
anything from it.

If a snapshot or restore is interrupted (the command is killed, the machine loses power), nothing
is reported as done and the memory is untouched. `snapshot create` prints `created` only after the
copy and its manifest exist: run the same command again. If the destination exists, the command
refuses and never replaces it; check it with `snapshot verify --file`. A complete copy without a
manifest can be left when the interruption came between the two files (it verifies as valid with
`manifest: absent`); keep it or delete it and choose another destination. Hidden staging
directories (`.quipu-snapshot-…`, `.quipu-verify-…`) that an interrupted command leaves are removed
by the next snapshot, verify or restore that runs there; a copy the shared host made that was never
moved out is removed by the host's next snapshot after an hour. An interrupted `snapshot restore`
leaves a new data directory that Settings and `solo-serve` do not accept (it has no installation
marker): run the same restore into the same directory again. Quipu clears and redoes it only when
it holds nothing but what an interrupted restore created; a directory with any other file, or a
finished restore, is refused and left alone.

Beta status: create (with a client connected, with nothing running and with the shared host
running and a device enrolled), verify of intact and damaged copies, restore into a new directory
under a fresh profile, and the interruptions above (the command killed with SIGKILL at many points
of create and restore, the serving process and the shared host killed under a running create, and
the snapshot operation of a connected client interrupted and repeated) are covered by automated
checks of the program built from this source on Linux (Ubuntu under WSL, ext4) and on Windows.
Restore by another user or on another computer has not been qualified. Keep the cold backup below
for upgrades.

## Earlier installations

This beta is qualified for fresh installations. Use a new, empty data folder. Keep a known-good backup of your existing installation. An in-place upgrade, a store with vectors from a different model, or a move to another owner or machine requires separate qualification.

The first public GTE beta and its instructions remain available on [Releases](https://github.com/ajadi/quipu3/releases/tag/v0.1.0-beta.1).

## Removal

Stop the host, remove the MCP entries you added manually, then delete the program folder. Keep
`$DATA` unless you intend to discard your data.

See the [release notes](https://github.com/ajadi/quipu3/releases/tag/v0.1.0-beta.22) for the platforms and workflows exercised.
