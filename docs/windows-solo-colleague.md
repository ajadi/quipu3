# Quipu3 Solo for Windows x64

Use **This computer only** to give your local agent sessions access to one Solo project on this PC. Setup can connect Claude Code and Codex as example clients. They can open it from different working folders. Use **Share memory across my computers** to let your devices reach that project on its host. Both packages include the same native `quipu3.exe`, the integrity worker and its receipt, and the multilingual search model described in [Search by meaning](#search-by-meaning). Setup and the portable tools run without a separate .NET installation.

## Install with Setup

1. Sign in as the Windows user who will run Quipu. Run `Quipu3-Solo-0.1.0-beta.22-windows-amd64-setup.exe`. For **This computer only**, select **Connect Claude Code**, **Connect Codex**, both, or neither. Each selected client gets a user-wide `quipu3` server and Solo instructions for this installation. Local mode uses stdio and needs no listening port or device credential.
2. Select **Configure** to choose separate program and data folders, such as `Quipu3Solo` and `Quipu3Data`. On a fresh installation choose new or empty local folders outside each other. Keep using this data folder with this program. Version 0.1.0-beta.22 is qualified for a new program folder and a new data folder. See [Earlier installations](#earlier-installations) for the scope.
3. In shared mode, enter the numeric address to listen on, the concrete IP address your other devices will use, and the TCP port (default 8765). For a host-only test, use `127.0.0.1` for both addresses. Binding to `0.0.0.0` listens on all IPv4 interfaces and requires a separate reachable device IP. The host and devices need an existing permitted network route. Select **Start sharing when I sign in** for automatic startup in your session. Sharing requires the host to be awake and running.
4. Review the settings. **Change** returns to Configure. Select **Install**. Finish shows the database check and a separate result for each app. In shared mode, select **Enroll or connect a device** and follow the device steps below.
5. To connect an app later, open **Start > Quipu3 Solo > Settings**. In local mode select the app and **Apply**, or use its **Connect** button on Finish. Leaving a box unchecked skips that app for this run. An earlier connection stays registered.

## Earlier installations

This beta is qualified for fresh installations. Use a new, empty data folder. Keep a known-good backup of your existing installation. An in-place upgrade, a store with vectors from a different model, or a move to another owner or machine requires separate qualification.

The first public GTE beta and its instructions remain available on [Releases](https://github.com/ajadi/quipu3/releases/tag/v0.1.0-beta.1).

## Use the portable ZIP

Extract the whole archive to a stable program folder inside your user profile, for example under `Documents`. Keep `quipu3.exe`, the integrity worker, the receipt and the `.local` folder together. Open PowerShell in that folder. `.\quipu3.exe --version` and `.\quipu3.exe --source-commit` print the build's version and source commit; both must match `product_version` and `source_commit` in `inventory.json`. License texts and third-party notices, including ONNX Runtime's `ThirdPartyNotices.txt`, are in `LICENSES`. On the computer that will hold the memory, choose one private data folder. Use its absolute path in place of the example if you prefer another location.

~~~powershell
$data = Join-Path $env:USERPROFILE 'Quipu3Data'
~~~

**This computer only.** Initialize the store, then run the registration command for each client you want. A client launched in another work folder will still use this store.

~~~powershell
.\quipu3.exe settings apply --data-dir "$data" --mode local
.\quipu3.exe settings check --data-dir "$data"
.\quipu3.exe agent-setup --client claude --data-dir "$data"
.\quipu3.exe agent-setup --client codex --data-dir "$data"
~~~

**Share memory across my computers.** On the host, close local stdio sessions before switching modes. Apply shared settings to the same data folder. If you start in shared mode, the first apply initializes the store.

~~~powershell
$bindIP = Read-Host 'Numeric address to listen on'
$deviceIP = Read-Host 'Concrete host IP devices will use'
.\quipu3.exe settings apply --data-dir "$data" --mode shared --listen "$bindIP" --peer "$deviceIP" --port 8765 --autostart=false
.\quipu3.exe settings check --data-dir "$data"
.\quipu3.exe host status --data "$data"
~~~

Pause or resume sharing with `host stop --data "$data"` or `host start --data "$data"` using the same executable. Change sign-in startup with `host autostart --data "$data" --enabled=true` or `--enabled=false`. To switch back, apply local mode to the same folder and repeat local registration for each selected client.

## Connect an app to the shared host

Enroll **one device and app per grant**, including apps on the host itself. Each grant can be revoked independently. A client-only computer needs the extracted program and a connection to the host. Run the database setup steps only on the host.

1. **On the host**, open **Device access** in Settings. Select Claude Code or Codex, enter a label for the device, such as `Work laptop (Codex)`, and choose **Enroll a device**. For an app on the host itself, choose **Use on this PC**. With the ZIP, run the following example for Codex. For Claude Code use `--client-kind claude`.

   ~~~powershell
   .\quipu3.exe device enroll --data-dir "$data" --label 'Work laptop (Codex)' --client-kind codex
   .\quipu3.exe device list --data-dir "$data"
   ~~~

   A label is any text of 1 to 64 characters in any language, without control or formatting characters; the zero-width non-joiner (U+200C, needed in Persian and other scripts) and the zero-width joiner (U+200D, used in emoji such as 👨‍👩‍👧) are allowed. Settings also refuses double quotation marks (`"`). Several devices can share a label. Each grant also gets a technical client ID, such as `codex-3f9a1c2b7d4e`, which the enrollment receipt and the attribution of reported notes record. To choose it yourself, add `--client-id NAME` (up to 32 lowercase letters, digits and hyphens, starting with a letter). Labels stay on the host, in `owner\data\core.db.device-labels.json` inside the data folder. They are not part of the access file, and the device never receives them. To label a device enrolled without one, run `.\quipu3.exe device label --data-dir "$data" --grant-id '<grant ID from device list>' --label 'Home PC'`; `--clear` removes the label. If the label file is damaged, Quipu lists, enrolls and revokes devices without labels and leaves the file untouched until you repair or remove it.

2. **On the intended device**, run `quipu3.exe connect inbox` from its program folder. Transfer the private access file to the directory it prints. The file contains a credential. Keep it out of messages, repositories and logs. Import checks the live HTTPS host using the listener certificate authority in the access file. Trust applies to this Quipu connection. Windows protects the saved credential for the importing user.
3. **With Settings**, open **Device access**, select the same app and choose **Import an access file**. After import, confirm the prompt to connect the app and install its instructions. For a previous import use **Use an imported connection**. With the ZIP, use the following commands for the selected app. Import creates a private connection file. The new receipt records its path.

   ~~~powershell
   $app = 'codex'  # Use 'claude' for Claude Code.
   $access = Read-Host 'Absolute path to the private access file'
   $receipt = Join-Path $env:TEMP ("quipu-import-" + [guid]::NewGuid() + ".ini")
   .\quipu3.exe connect import --client $app --access-file "$access" --result "$receipt"
   if ($LASTEXITCODE -ne 0) { throw 'Import failed. Check the host, file and selected app.' }
   $line = Get-Content -LiteralPath $receipt | Where-Object { $_ -like 'connection=*' }
   $connection = $line.Substring('connection='.Length)
   .\quipu3.exe agent-setup --client $app --connection "$connection"
   ~~~

Keep the installed program and the protected connection file at their registered paths. An enrollment remains valid across ordinary restarts and listener certificate renewal under the same identity at the same address. To revoke a device, choose it in **Device access** or run `quipu3.exe device revoke --data-dir "$data" --grant-id '<grant ID from device list>'`. Revocation also removes the device's label. After revocation, or a change to the host identity or address, use a new grant for the new connection. For an address change, revoke the old grant first.

## Check Claude Code and Codex

Finish and `agent-setup` report each selected client separately.

| Result | Meaning and next step |
| --- | --- |
| Skipped | You did not request registration in this run, or the wizard could not verify the local settings. See the detail for that app. |
| Not found | Setup could not locate the native client. Install it or add the folder containing `claude.exe` or `codex.exe` to your user PATH, reopen Settings and retry. |
| Prepared | After import, the protected connection file is ready for registration. After registration, Codex has read back its MCP entry and its instructions are in place. Claude Code can also report prepared when it has the entry and instructions but could not confirm a live connection. Open a fresh session and use `/mcp`. |
| Connected | Claude Code reported a successful MCP connection and the user instructions are in place. Verify a write and search in fresh sessions. |
| Error | Read the app's detail. If settings changed concurrently, close other editors and retry. Review a conflicting server entry or instruction block before retrying. |

Claude Code uses user scope and a marked block in the user's `CLAUDE.md` (normally `~/.claude/CLAUDE.md`). If you set `CLAUDE_CONFIG_DIR`, launch Settings and Claude with the same value. [Claude Code MCP](https://code.claude.com/docs/en/mcp) and [Claude Code instructions](https://code.claude.com/docs/en/memory).

Codex uses the user's `config.toml` and a marked block in `AGENTS.md` under `CODEX_HOME` (normally `~/.codex`). If the global `AGENTS.override.md` is active, Setup adds the block there. Start Codex with the same profile as Setup. [Codex MCP](https://developers.openai.com/codex/mcp/) and [Codex instructions](https://developers.openai.com/codex/guides/agents-md/).

Repeating registration for the same target reuses its entry and instructions. After a mode or device change, explicitly connect the app again to update its unchanged Setup-managed entry. A manually configured .13 entry with a different target or an edited instruction block requires review. Inspect the entry with `claude mcp get quipu3` or `codex mcp get quipu3 --json` and compare it with your chosen program and data or connection file. Preserve a private copy of the affected files before resolving a conflict.

Check the effective server from the project where you will work. For example, a `quipu3` entry in a project's .13 `.mcp.json` can take precedence over Claude's user registration. Run `claude mcp get quipu3` in that project and inspect the scope, program and arguments. In Codex, a trusted project's `.codex/config.toml` or a managed policy can affect the active server.

To test the connection, start a **new session** in a test project and open `/mcp`. In the first client ask **"Use Quipu to save the decision that the Quipu Solo installer does not require .NET."** Check for a successful Quipu write receipt, then close that session. From a different test folder, start a new session in the other selected client and ask **"Search Quipu for our installer decision and show its source."** Check the returned text and source against the write. In shared mode, run the second step on the other enrolled device.

## What a connected app sees and when

Claude Code and Codex connect to Quipu Solo with explicit calls only. An app keeps a memory only when it calls Quipu to save it: nothing from a conversation is saved on its own, and neither app has an automatic or mixed capture profile in this package.

Quipu does not push changes into a running session. An app sees what another app saved or corrected only when it searches again: `quipu_search` in local mode, `quipu_notes_search` on the shared host. Text that Quipu has already shown to an app cannot be taken back. After an explicit correction, the app keeps what it read until its next search; that search returns the current version. Search again, or open a new session, when you need the current state.

In local mode a `quipu_write` may carry a `command_id` (a new lowercase UUID per memory, as the `solo-instructions` text shows). If the serving process stopped before answering, the app sends the same call again: a memory that was already saved returns its first receipt and is not saved twice. A different memory under the same `command_id` is refused. Without `command_id` every write saves a new memory, as before.

The shared host states the same facts to a connecting app: its `/v1/capabilities` answer reports `capture` with `profile` `explicit`, and `context_freshness` with `refresh` `client_call`, `continuous` `false` and `delivered_text_recall` `false`. The instructions that Setup and `agent-setup` install say the same.

### Version 0.1.0-beta.22

Use the CLI, MCP or the documented HTTP API from any compatible agent. Use the installed client guidance to select the tools for the configured mode. For reported rules and corrections, search shared notes on demand and verify the source and version before acting.

Shared notes search reports whether the semantic model is ready and whether the current result used semantic matching. An unavailable or incomplete meaning search can still return exact ID and word matches. Check the diagnostics before interpreting an empty result.

Release notes and SHA-256 checksums are on the [release page](https://github.com/ajadi/quipu3/releases/tag/v0.1.0-beta.22). The [matching Corresponding Source](https://github.com/ajadi/quipu3/releases/download/v0.1.0-beta.22/Quipu3-Solo-0.1.0-beta.22-corresponding-source.tar.gz) is available under AGPL-3.0-only. Operators of a modified network deployment must provide its users with the matching Corresponding Source under AGPL section 13.

### MCP extensions (0.0.1.19)

Version 0.0.1.19 adds three optional MCP extensions to the `quipu3` server; a fourth, File Uploads, is not offered. None changes a tool name, schema or result, the database format or the installed instructions: the text `solo-instructions` prints is the same as in the 0.0.1.18 release. An app that does not use an extension works exactly as before.

- **Skill (the instructions on demand).** The server offers one Agent Skill named `memory` (the beta MCP Skills extension) whose text is the installed instructions: in local mode what `solo-instructions` prints (offered by the server that `solo-serve` starts and by every second client attached to the same data folder), on the shared host the guide for the device's app. An app that supports the extension can list and load it; Claude Code shows it as `/quipu3:memory`. It saves nothing and reads nothing from your memory, and the tools work the same with or without it. The installed instructions stay the main route. A short-lived action grant on a shared host gets no skill.
- **Tasks (long operations), local mode only.** For two operations of `quipu_operations`, `snapshot` and `withdraw.apply`, an app that declares support for the MCP Tasks extension on a call gets a task right away, can poll it and cancel it, and receives the same result the call would have returned. An app that does not declare it waits for the call as before. The local server and every second client attached to the same data folder offer it; the shared host does not. A task lives only as long as its session: if the app exits or the local server stops, its tasks are lost, and what was done stays recorded; check it with `command.status` or repeat the same call. A task holds no copy of the result: the result is read from Quipu again each time the app asks for it, so the result of a snapshot task is unavailable once Quipu has removed that snapshot (it keeps the newest two). A session runs at most two tasks at once and keeps sixteen for up to an hour; a call beyond that is answered as before.
- **Owner confirmation (MCP elicitation), local mode only.** When the connected app can show a form to you, these owner operations ask you first and change nothing until you say yes: applying a withdrawal, expiring or retracting a reported note, confirming a reported note, accepting a derived fact, and recording a contradiction. The question is a yes/no confirmation, not a free-form clarification, and it names only identifiers and numbers, never the text of a memory. Declining or dismissing it changes nothing, and the agent is told that you declined or dismissed it. An app that cannot show a form is not asked and works as before. The local server and every second client attached to the same data folder ask; the shared host does not. A hook configured in the app may answer the question instead of you, and Quipu cannot see whether a person or a hook answered. The owner commands you run yourself (`quipu3 notes confirm`, `notes expire` and `notes retract`) do not use it.
- **File Uploads: not implemented.** There is no official standard or implementation for MCP file uploads yet (only an experimental draft), so Quipu offers no upload method. Text reaches memory only through the existing tools such as `quipu_write`.

**Client support, as of 2026-11-27.** Support for these extensions is new and differs by app and version.

Verified in this release (by the project's tests, with synthetic data, on Windows and Linux):

- the MCP wire behavior of the Skill and of owner confirmation with the official MCP Go SDK v1.8.0 client, and of Tasks with raw JSON-RPC exchanges (the SDK has no Tasks support), against the local `quipu3` server and its attached local sessions, on protocol revisions 2025-11-25 and 2026-07-28; for the Skill also against the shared host's `/mcp` route and its stdio bridge `connect serve`;
- the same through the packaged program of this release (`quipu3 solo-serve`): the Skill on both revisions, tasks for `snapshot` and `withdraw.apply`, and owner confirmation (decline, dismiss, confirm) for recording a contradiction and applying a withdrawal;
- whether real Claude Code and Codex sessions still use the unchanged tools with this release is recorded in the acceptance report of the release folder (`BETA-ACCEPTANCE.md`), not in this manual.

Not verified (vendor documentation only, as of 2026-11-27):

- Claude Code loading the skill: public beta of MCP skills from Claude Code v2.1.331, in interactive sessions only (not `claude -p`, the Agent SDK or cloud sessions), shown as `/quipu3:memory`;
- Claude Code tasks: from v2.1.304, on protocol revision 2026-07-28; the vendor documentation limits tasks in one-shot `claude -p` runs (not confirmed here);
- Claude Code confirmation dialogs: form and URL dialogs, and its Elicitation hook can answer automatically; how `claude -p` behaves is undocumented;
- VS Code: skills over MCP (beta);
- Codex: documents neither MCP skills nor elicitation; skills over MCP are planned;
- Claude Desktop chat.

## Interrupted registration and cleanup after uninstall

If Settings reports an incomplete registration, close other profile editors and finish it with the same Quipu version, client and original data folder or imported connection. Apply refreshed instructions after that registration completes. Under that client's instruction folder, `.quipu-solo-setup/claude/` or `.quipu-solo-setup/codex/` holds its ownership receipt (`registration.json`). If it contains a `recovery-*` directory, registration stops. Compare the saved versions with the current files and reconcile any other editor's changes. Keep unresolved files in place. After reconciliation, move the recovery directory to a private archive outside the state folder, then retry.

Uninstall leaves both client profiles in place. To remove an unwanted Quipu connection, close the client and use the same Windows account and client profile as Setup.

1. In a folder outside your projects, inspect `quipu3` with the client's `mcp get` command above. Confirm the executable and arguments identify the intended installation. Back up the affected config and instruction files privately.
2. For Claude Code, run `claude mcp remove quipu3 --scope user`. For Codex, `codex mcp remove quipu3` removes the global entry. This command can drop unrelated TOML comments. To preserve formatting, remove only the Setup-written `# Quipu Solo user registration` comment, `[mcp_servers.quipu3]` heading and its two lines (`command` and `args`) from the user's `config.toml`. Compare the result with the backup.
3. In the active user instruction file, remove only the block between `<!-- Quipu Solo user instructions BEGIN -->` and `<!-- Quipu Solo user instructions END -->`, including both markers. Verify the user entry and the block are gone. For a fresh registration after deliberate removal, privately archive only that client's completed `registration.json` outside its state folder once `Pending` is null and any recovery files have been reconciled. Keep the rest of the profile intact.

Removing a local client entry leaves its shared device grant active. Revoke the grant on the host if that device should lose access.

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
3. while the host's search model is active, the remaining places up to the requested limit, filled with the notes closest in meaning, in any language.

Each result's `match` names its step: `exact`, `text` or `meaning`. A `meaning` result is not a match, only the nearest note left, and may be unrelated. A found exact ID returns that note alone. For any other query, unless `stop_reason` is `budget_exhausted`, the `text` results are every current note the device may read whose text or a tag contains the query, so a topic of up to 32 notes can be listed completely by a word every note about it contains. `budget_exhausted` means a limit was reached (the requested limit, at most 32, the bytes one search reads, or the 64 KiB response) and more `text` results may exist; there is no way to continue past them, so narrow the query instead. Step 3 stops before the 64 KiB response bound, so fewer results than the limit can be returned. `completeness` is `incomplete` with `insufficient_evidence` for every query except a found exact ID, because no sufficiency criterion is recorded; it does not mean that a note is missing. Hosts of 0.0.1.19 and earlier do not send `match` and also match the query against the note's JSON field names and `statement_kind`.

Step 3 has no relevance cutoff, so a query with few matches can return weak matches at the end. Search by meaning is approximate. Results show the stored text, its record ID (`source.id`), version and project, and `reported_at`: when the host received that version of the note, by the host's clock, not the time the device claims. A `client.note/2` payload may also state `valid_at`, the time at which the reported fact holds when the device knows it (RFC 3339 in UTC, for example `"valid_at":"2026-11-20T10:00:00Z"`); results then show it as `valid_at`. It is the device's statement, not a verified time, and a note without it shows none: the time is unknown. Hosts before 0.0.1.18 refuse a note that carries `valid_at`. Each result also carries `acquisition`, how the note was acquired: `verified_result`, `user_statement` or `agent_hypothesis` when the owner attested it (`basis` `owner_attested`; for a verified result `independent_of` counts the notes it was checked against), `observation` when the device reported an observation through its grant and nothing was attested (`basis` `authenticated_source`), otherwise `unknown` (`basis` `claimed`); `claimed` repeats the device's own `statement_kind`. The owner attests in local mode with `quipu_operations` `correct`, `kind` `evidence_assessment`: `{"assertion_id":"<source.id>","kind":"user_report"}`, `agent_inference`, or `external_check` with `independent_of` listing the assertion IDs of the notes it was checked against. An attestation says how the evidence was acquired, not that it is true. A device cannot attest. In local mode, `explain` of `{"kind":"assertion","id":"<source.id>"}` shows the owner the same `acquisition` and `valid_at` of a note's current version. A data folder with an attestation is accepted by the integrity check as an owner-wide store, which lists the attestation table as unproven, unless the folder has a second principal (a device's client grant) or erased content, which the check refuses by name. A note whose current version has a `recheck-by:` tag also shows `recheck` (described below); a note the owner confirmed also carries its confirmation, described below. Check important facts at their source.

A note the owner has confirmed carries a `confirmation` with the statement the owner accepted and the time of the last confirmation; every other note is an unconfirmed report. Among notes that contain your text, confirmed notes come first. Among notes found by meaning, closeness alone decides which notes are returned; a confirmed note comes before an unconfirmed one only when the two are about the same subject (closer to each other than either is to your question), so a confirmed note about something else never moves ahead. A note corrected by the device that reported it is returned only in its corrected version, with that version's `reported_at`. The host enforces no expiry or recheck date on reported notes: `reported_at` tells an old report from a new one, and the confirmation time says when the owner last confirmed the note. Nothing is hidden or demoted because of its age or a recheck date; only the owner's explicit expiry or retraction (described below) removes a note from search.

**Confirming a note (owner only).** You need the note's `source.id` and `source.version` from a `quipu_notes_search` result on any enrolled device. On the host computer, as the Windows user that owns the data folder, run, while the host keeps running:

```powershell
.\quipu3.exe notes confirm --data-dir "$data" --assertion-id '<source.id>' --expected-version <source.version> --statement 'The statement you confirm'
```

The command proposes your statement and then accepts it (the two calls described below) and prints a JSON receipt with no note text. Only you can run it: it reaches the running host through its private owner channel, which needs the same Windows user, and a device has no way to it. If you ran it with the host stopped, it opens the data folder itself. If the statement drops or adds a negation, number, version, condition or exception compared with the note, the command stops after the proposal and prints `"status":"proposed"` with `protected_changes`; read them, then run the same command again with `--acknowledge-protected-changes` to confirm. If the answer is lost or the host stops while it runs, repeat exactly the same command with the same `--command-id` (printed in the receipt, or in the error when none was given): the first answer comes back and nothing is applied twice. The statement is at most 8,192 bytes. It is refused while a local client session (`solo-serve`) serves the data folder: use the local procedure below in that client. A note that changed in between is refused with `conflict`: search again and use the new version.

The same confirmation by hand, in local mode:

1. Stop sharing and switch the same data folder to **This computer only** (Settings, or `host stop` and then `settings apply --mode local`).
2. In a local client session, call `quipu_operations` with operation `correct` and arguments `{"kind":"assertion","assertion":{"assertion_id":"<source.id>","expected_version":<source.version>,"interpretation":"<the statement you confirm>","status":"proposed"}}`.
3. Call `correct` again with `{"kind":"assertion","assertion":{"assertion_id":"<source.id>","expected_version":<source.version + 1>,"status":"accepted"}}`.
4. Switch back to shared mode and start sharing again.

Each call needs a new `command_id`. If the note changed in between, the call is refused with a version conflict: search again and use the new version. A device cannot confirm, not even with an operations grant. To recheck a confirmed fact later, repeat steps 2 and 3 with its current version; every earlier version is kept. Instead of `assertion_id`, a call can name `source` `client:<grant ID>` and the `event_id` of the note's current version. While a recheck proposal waits for acceptance, and after a device corrects a confirmed note, the note is an unconfirmed report again; it is still found by its text and by meaning, in its current version only.

**Ending or withdrawing a note (owner only).** When a reported note no longer holds, the owner can end it instead of waiting for a device correction. On the host, with the host running, run `.\quipu3.exe notes expire --data-dir "$data" --assertion-id '<source.id>' --expected-version <source.version>` when the note was true but has ended, or `notes retract` with the same options when the note was wrong; both print a JSON receipt and accept `--command-id` as for `notes confirm`. By hand, in local mode (steps 1 and 4 above), call `quipu_operations` `correct` with `{"kind":"source_lifecycle","source_lifecycle":{"assertion_id":"<source.id>","expected_version":<source.version>,"operation":"expire","reason":"retention_expired"}}` when the note was true but has ended, or with `"operation":"retract","reason":"source_retracted"` when the note was wrong. From then on `quipu_notes_search` never returns that version: not by its words, not by meaning and not by its ID. Its text, versions and the receipt stay in the store; nothing is deleted, and `quipu_operations` cannot show that history in this release. The same call with the same `command_id` returns the same receipt; a different call under that `command_id` is refused. A device cannot do this. A store with device reports is not supported by the integrity check in any case; after a retraction the check names "original evidence lifecycle is unaccounted".

**Derived facts, contradictions and review (owner only, local mode).** `quipu_operations` `correct` also takes `kind` `knowledge` (a conclusion derived from exact note versions, each marked `substantive`, `reference_only` or `unknown`), `knowledge_accept`, `contradiction` (two memories that contradict each other) and `selection`; operation `explain` with target `{"kind":"knowledge","id":...}` reads a derived fact, and operation `review` lists what needs your attention. Inspect the operation schema with MCP tools/list for exact arguments. A derived fact is only proposed until you accept it. When a note it is based on is corrected, `explain` reports it `stale` and withholds its text at once; derive and accept a new revision to bring it back. Lowering a basis's role must be named in `acknowledged_downgrades`, or the call is refused. When a proposed text (a derived fact, or a statement you propose for a note) drops or adds a negation, number, version, condition or exception compared with its notes, the proposal shows `protected_changes` and `review: "required"`, and accepting it needs `"acknowledge_protected_changes": true`. This limited check compares supported marker words and numbers. Review the underlying records even when it finds no changes. `review` lists open contradictions (grouped; a group whose statements state exclusive `applies:`/`except:` conditions is marked `applicability: "separated"` and follows the others), stale derived facts, flagged proposals and notes or memories whose `recheck-by:` date has passed; a note you expired or retracted is not listed; ordinary notes are never listed. Items carrying a negation or exception come first within their kind (`critical_constraint`), and a proposal that dropped or added one is marked the same way. Pass the `issue_id`s you have already seen in `seen` to hide them until they change; an unchanged issue keeps its `issue_id`. When a bound stops the search, `stop_reason` is `backpressure` and `truncated` names the kinds that may be incomplete. These writes are not part of a session, so withdrawing a session does not undo them. After them, the integrity check names their tables as unproven; it refuses by name only if the folder has a second principal (a device's client grant) or erased content. A note you retracted is still refused by name ("original evidence lifecycle is unaccounted").

**External artifacts.** When a memory was saved with `provenance.reference` (for example the address of a CI run) or a device note carried a reference, `withdraw.preview` and `explain` list it under `external_artifacts`, with the statement that Quipu does not track, verify or undo work outside Quipu. Withdrawing a session or correcting a record never changes those artifacts; check them yourself.

**Memories saved in a session (local mode).** After a client calls `session.begin` (the instruction block asks for it once after connecting), every memory it saves with `quipu_write` belongs to that session. Each attached client has its own session. A memory saved before the begin, after `session.seal`, or by a client that never began a session belongs to none and is stored exactly as before; to enroll later memories, begin a new session. To undo what a session saved: `session.seal` it, call `withdraw.preview` with `{"session_id":"<id>"}` and read the manifest, call `withdraw.apply` with its `preview_id`, then `command.resume` with the apply's `command_id` until the state is `complete`. Afterwards search no longer returns those memories, a read by ID shows them as `invalidated`, and their history and evidence stay. A memory that later work depends on (a later correction of it, a memory built from it, a replacement, or a relation that links it) is not withdrawn: its manifest entry says `preserve`. A repeated `withdraw.apply` changes nothing more. The size limits are measured on small memories: a session can be sealed up to about 340 memories, and a whole-session preview holds fewer (50 small memories previewed whole; 100 were refused as over its aggregate bound). For a larger session, preview up to 32 memories at a time with `{"targets":[{"kind":"atom","id":"<object_id>","revision":1}]}`, which needs no seal; a session too large to seal is refused with `quota_exceeded`, and a seal or whole-session preview that does not finish within its 10-second budget (a large session in a large store) with `not_available`, saying that nothing was written and the session is unchanged; neither means damage, and the preview by `targets` is the way through. A memory inside a session can be about 130 bytes shorter than outside. A store whose session holds saved memories is admitted by `integrity.start` owner-wide: it completes, and `unproven_families` names the session tables, as after corrections; it is still not available if a device was ever enrolled.


**Marking a time-sensitive note.** A device can add an ordinary tag to a note it writes, for example `"tags":["recheck-by:2026-12-31"]` in the `client.note/2` payload (up to 16 tags of letters, digits and `.:_-`). The tag is part of the stored text: search shows it, and a search for `recheck-by:2026-12` finds the notes tagged for December 2026 first (the meaning fill can add other notes after them, so check each result's tags). Each result whose returned version has such a tag also shows `"recheck":{"by":"2026-12-31","due":false}`: the earliest tagged date, and `due` `true` from the day after it (UTC). The host only shows the mark: a note past its date is still returned in its usual place, nothing is hidden, demoted or expired by date, and the owner's `review` listing (above) lists it. A memory saved with `quipu_write` and the same tag shows the same `recheck` member in `quipu_search` results. To recheck, the device writes a correction (`"statement_kind":"correction"` and `"corrects_event_id"` set to the event ID of the note's current version) with the new text and the next date. Search then returns only the new version, with a new `reported_at`; every earlier version is kept, and untagged notes are unaffected. The host never expires a note by its date; to end a note, the owner uses `source_lifecycle` (above).

The host loads the bundled `gte-multilingual-base` model and ONNX Runtime from the `.local` folder beside `quipu3.exe`. The model starts in about two seconds on the test laptop (longer on slower machines) and indexes each note in roughly 50 milliseconds in the background (measured with up to 100 notes), up to 4,096 notes per project. With the model loaded, the host used about 640 MB of working memory and up to about 930 MB of committed memory in a measurement of this build (Windows 11, Intel Core 7 240H). The host does not download anything. The index exists in memory only.

The model stays off, and search works by text only, if any of these apply:

- The Microsoft Visual C++ 2015–2022 x64 runtime is not installed. ONNX Runtime needs it.
- A bundled file is missing or altered.
- The program folder can be changed by other Windows users. Setup's default location qualifies. For the ZIP, extract it inside your user profile, not into a shared folder such as `C:\Tools`.

**This computer only** uses the same bundled model for `quipu_search`. Results combine memories that contain your words, which come first, and memories closest in meaning, in any language, so a paraphrase or a question in another language can find a memory. Meaning matches have no relevance cutoff: the places up to `limit` that word matches leave free are filled with the closest memories, so the last results can be weak. A long question written as a full sentence also matches memories in the same language on common words such as "the", "when" or "is"; those matches come first, and in a store with many memories in the question's language the memory in another language that answers it can be pushed far down the list. Short keyword queries, or just the key words of the question, avoid this. The order is not a judgement of truth or freshness. The `quipu3` process that serves the data folder embeds each memory once, in the background and one at a time, and keeps the vectors in the database, so a restart reuses them; a memory written a moment ago is found by its words until it is embedded. Only memories that search can return are embedded; a memory replaced by `correct` (`supersession`), one whose `valid_until` has passed or one withdrawn with its session is never returned by meaning either.

Every `quipu_search` answer says in `search_plan.meaning` whether meaning took part. `state` `on` means every memory the search considered has a vector; `partial` means some have none yet (`coverage` gives how many of how many are embedded). `state` `off` means the search matched words only, for the `reason` given, with a plain `note`:

- `model_unavailable`: a bundled file is missing or altered, or the folder can be changed by other Windows users (the same conditions as for the host above). The local server also names this once in its diagnostics, without any memory text.
- `model_loading`: the model is still loading, which took about two seconds on the test laptop and takes longer on slower machines.
- `model_configuration_differs`: the stored vectors were made by a different model configuration. Quipu neither re-embeds nor replaces them; search keeps working by words.
- `exact_id`: the query is a memory's ID, which is looked up exactly.
- `query_not_embedded`: the query could not be embedded in time.

`search_plan.used.model_cost_units` is 1 when the query was embedded and 0 otherwise. No memory is embedded while an integrity job can still continue, while a preview (withdrawal, repair or restore) is open, or while a restore awaits its decision; those memories are found by their words meanwhile. A question in natural language shares common words such as "the" with many memories in its language, and those word matches come first, so a match in another language can appear further down the list. Search by meaning is approximate. Check relevant matches at their source.

**How many memories one local search covers, and a partial answer.** One local `quipu_search` considers up to 4,096 memories of the project, spends at most 10 seconds and returns at most 64 KiB. The block that `solo-instructions` prints sends exactly those budgets (`candidates` 4096, `elapsed_millis` 10000, `context_bytes` 65536). A search whose budgets are 0 gets smaller defaults, 128 memories and one second: in a project of more than 128 memories it stops, answers with `search_plan.state` `partial` and stop reason `candidates`, and returns no records. The blocks printed by 0.0.1.17 and by the 0.0.1.18 test build of 2026-11-26 tell the client to send 0, so a client set up with one of them keeps the old block until you connect it again with Settings or `agent-setup`, which replaces a block you have not edited (or until you replace the text by hand from `solo-instructions`). `search_plan.state` is `complete` or `partial`. `partial` means the search stopped before it had looked at everything it may show you; `search_plan.stop_reason` says why: `candidates` (more memories than the candidate budget), `elapsed` (the time budget ran out), `context_bytes` (the records did not all fit into one answer: ask for a smaller `limit`) or `retrieval_unavailable` (the project holds more than 16 MiB of memory text). A partial answer never means that nothing matches. A project of more than 4,096 memories cannot be searched in one call: narrow the call with `conditions.require` (below), or ask the owner. The shared host's `quipu_notes_search` has no such budget. Measured on one machine: a word search over 4,096 short memories took about 0.4 seconds. With the bundled model, the same laptop under Linux searched 2,048 memories in about 1 second and wrote and embedded 2,048 memories in about 10 minutes. Under Windows it wrote the 2,048 memories in about 6 minutes, but after 20 minutes only about half of them had been embedded, so a search by meaning over 2,048 memories was not measured on Windows. `search_plan.meaning` reports `partial` for a long while after a large save; words find every memory meanwhile.

### Conditions in local search

A local `quipu_search` call can add a `conditions` object; without it the answer is exactly what it was before. `require` takes `tags`, `kind`, `memory_class` and `session_id` and returns only memories that match all of them. `applies` and `hints` each take up to 16 key/value conditions (key: lowercase letters, digits, `-` or `_`, at most 32; value: 1 to 128 bytes, no control characters), for example `{"environment":"windows-11","version":"2.4"}`: `applies` are conditions the app knows, `hints` are conditions it only inferred. A key cannot be in both.

A memory states where it holds with ordinary tags, saved with `quipu_write`: `applies:<key>=<value>` (holds there), `except:<key>=<value>` (does not hold there), `verified-by:<method>` and `recheck-by:YYYY-MM-DD`. With `applies` or `hints`, each record carries `applicability`: `state` `confirmed` (an `applies:` tag names the requested value), `contradicted` (an `except:` tag names it, or the memory has `applies:` tags for that key and none names it), `unknown` (the memory says nothing about that key) or `stale` (it would be confirmed or unknown, but its `recheck-by` day has passed: verify it again; a review date never makes a memory contradicted). `basis` says whether the explicit conditions (`explicit`) or, when there are none, the hints (`hint`) decided the state; `conditions` lists each key with its own state and basis, and `verified_by` and `recheck_by` repeat the memory's tags. The `knowledge_state` of a record is unchanged. `exclude_contradicted: true` leaves out memories an `applies` condition contradicts, before `limit` is applied, whether they were found by words, by meaning or by ID. Hints never leave a memory out or change the order, and `unknown` or `stale` memories are always returned.

In local mode a value correction (`correct`, `kind` `value`) can record, separately: how long a memory tends to stay true (`durability`: `transient`, `standard` or `durable`), when it was last verified (`freshness_observed_at`), when it stopped being valid (`valid_until`) and how certain it is (`confidence`). Search shows these with the memory. It never hides a memory because it is old or was verified long ago; it stops returning a memory only once its `valid_until` has passed. A replaced memory (`kind` `supersession`) is not returned; the record of the replacement is.

In local mode the owner can also keep a history of when a reported fact held (`quipu_operations` `correct`, `kind` `temporal`: an initial revision, then corrections, changes in the world and late additions, each backed by a note) and ask what was known: `explain` of `{"kind":"temporal","id":"<timeline ID>"}` with `"as_of":{"valid_at":"...","recorded_at":"..."}` answers for that valid time with only what had been recorded by that recorded time. A passed review date shows the answer as `stale`; it does not make it false. The exact shapes are in docs/contracts/solo-operations-protocol-v1.md. A data folder with a timeline is accepted by the integrity check as an owner-wide store, which lists the temporal tables as unproven, unless the folder has a second principal (a device's client grant) or erased content, which the check refuses by name.

## Integrity check

In **This computer only** mode, `quipu_operations` offers `integrity.start`, `integrity.step` and `integrity.report`. Steps run the bundled integrity worker under a memory limit. Memory and search are not affected by the check.

The check is not available for a data folder in which a device was ever enrolled for sharing, even after that device was revoked and the folder was switched back to local mode. Quipu keeps the device grant records, and the check refuses them with `not_available: populated source family has no complete content proof`. Beta status: this limit comes from the source code; the refusal after an enrollment has not yet been observed on a packaged build.

## Experimental Knowledge audit

Use the opt-in audit only on a disposable evaluation store. Normal local and shared hosts leave it disabled. The evaluation route can record the exact Knowledge revision offered and published by the server and link explicit client-reported use or actions. Publication alone leaves client receipt and use unknown. Reports describe the client's claim. A source correction can invalidate dependent Knowledge while independent support remains available.

The local owner can list and prune retained audit entries. There is no automatic expiry. A verified offline snapshot at the same schema can restore the retained entries to the same owner. A pre-prune snapshot can retain old entries. Guarded integrity, guarded restore and cross-store transfer require empty audit tables.

## Records, settings and backups

Both modes use the same project and SQLite database. Local working-memory entries and remotely reported notes retain their original record types. Enrolled clients can read project records and exchange reported notes. After a return to local mode, a reported note does not appear as a local working-memory entry. Returning to shared mode exposes the original reported note to authorized clients without rewriting it. Beta status: this visibility across a mode switch was seen in qualification logs but is not yet covered by an automated check.

Settings keeps previous configuration in the chosen data folder under `settings-history`. A configuration snapshot is insufficient to restore memory.

### Snapshot of the memory

`quipu3 snapshot` copies the memory itself while Quipu keeps running. The snapshot folder must be private to your account, for example a folder under your profile. Use your own program and data folders:

~~~powershell
$quipu = Join-Path $env:LOCALAPPDATA 'Programs\Quipu3Solo\quipu3.exe'
$data = Join-Path $env:USERPROFILE 'Quipu3Data'
$snap = Join-Path $env:USERPROFILE 'Quipu3Snapshots\memory-2026-11-25.db'
New-Item -ItemType Directory (Split-Path $snap) -Force | Out-Null
& $quipu snapshot create --data-dir "$data" --out "$snap"
& $quipu snapshot verify --file "$snap"
~~~

- **create** asks whoever currently owns the memory for a consistent copy: the command itself when nothing is running, a running `solo-serve` client, or the running shared host. Writes may continue meanwhile; the copy contains every write that finished before it. It writes the new file and `FILE.manifest.json` beside it and never replaces an existing file. With the shared host running, the host makes the copy as a background job (at most 10 minutes) and the command waits for it; Ctrl+C cancels the copy, and you do not need to stop sharing for a larger memory.
- **verify** checks a copy without opening it for use: the manifest and checksum, that it is a Quipu memory of a supported version, SQLite integrity, the search index, stored embeddings and whether they were made by the model this installation bundles. It prints a verdict and the manifest, never memory content. A copy is not an integrity check of the memory itself: its result says `content_proof: not_run`.
- **restore** creates a **new** data folder from a verified copy, for example after losing the original folder: `quipu3 snapshot restore --file "$snap" --data-dir (Join-Path $env:USERPROFILE 'Quipu3Data-restored') --erasure-head none`. The folder must not exist or must be empty. `--erasure-head none` is your statement that this memory never recorded an erasure; Quipu Solo has no erase command, so that holds unless another Quipu edition erased data in it. A restore refuses a copy that already holds erasures unless you give the installation's erasure journal (`--erasure-journal FILE --erasure-head SEQUENCE:SHA256`). The result states the snapshot time: anything written after it is not in the restored memory.

After a restore, devices enrolled in the copy can no longer connect: enroll them again with `quipu3 device enroll`. The restored folder works in **This computer only** mode; point clients at it with `quipu3 agent-setup --data-dir` and choose shared mode in Settings again if you share it. Do not run the original folder and the restored one at the same time: they are the same memory, and Quipu serves it from one place at a time.

Snapshots that a client takes with the `snapshot` operation stay in the data folder's private area; Quipu keeps only the newest two there and removes older ones. A file written with `snapshot create --out` is yours to keep or delete: Quipu never removes it, and a later erasure does not remove anything from it.

The snapshot does not contain the program, the bundled search model or ONNX Runtime (the manifest lists them by checksum), the erasure journal, or integrity reports. A restore needs free disk space of about twice the snapshot size while it runs.

If a snapshot or restore is interrupted (the window is closed, the computer loses power, the process is ended in Task Manager), nothing is reported as done and the memory is untouched:

- **create** prints `created` only after the copy and its manifest both exist. Run the same command again. If the destination already exists, the command refuses with a message that says so, never replacing it: run `snapshot verify --file` on it. A complete copy without a manifest can be left when the interruption came between the two files; it verifies as valid with `manifest: absent`, and you can keep it or delete it and choose another destination.
- Hidden staging folders (`.quipu-snapshot-…`, `.quipu-verify-…`) that an interrupted command leaves beside its destination or in Quipu's private folders are removed by the next snapshot, verify or restore that runs there; a copy made by the shared host that was never moved out is removed by the host's next snapshot after an hour.
- **restore** leaves a new data folder that Settings and `solo-serve` do not accept (it has no installation marker). Run the same restore command into the same folder again: Quipu clears and redoes it only when it holds nothing but what an interrupted restore created. A folder with any other file, or a restore that finished, is refused and left alone; use another folder name in that case.

Beta status: create while a client is connected, with nothing running and with the shared host running and a device enrolled, verify of intact and damaged copies, restore into a new folder under a fresh profile of the same Windows user followed by search in the restored folder, and the interruptions above (the command ended with TerminateProcess at many points of create and restore, the serving process and the shared host ended under a running create, and the snapshot operation of a connected client interrupted and repeated) are covered by automated checks of the program built from this source on Windows. Restore on another computer or for another Windows user has not been qualified.

### Cold copy of the data folder

The upgrade procedure keeps a cold copy of the whole data folder, including settings history and access files. For a cold backup, stop sharing, close every stdio client using this installation, and copy the whole data folder **with its permissions**. Quipu keeps these files private to your Windows account and refuses a copy that took the permissions of its new location, which happens with Explorer or `Copy-Item`. Use `robocopy` instead, with your own folders:

~~~powershell
$data = Join-Path $env:USERPROFILE 'Quipu3Data'
$backup = Join-Path $env:USERPROFILE 'Quipu3Data-backup'
robocopy "$data" "$backup" /E /COPY:DATSO /DCOPY:DAT
~~~

Robocopy exit codes below 8 mean success. To restore, stop sharing and close every client, move the current data folder aside (for example rename it to `Quipu3Data-replaced`), then run `robocopy "$backup" "$data" /E /COPY:DATSO /DCOPY:DAT` to recreate it at the same path. If Settings or `settings show` reports that the installation marker is not privately owned, the copy lost its permissions: restore again with `robocopy` as shown. Retain the original Windows user profile and its protected Quipu owner and connection files. The tested recovery restores the latest verified clean copy to the same location under the same user while all these processes are stopped. There were no writes, revocations or erasures between the backup and restore. An older copy can contain superseded access rights or erased data. Historical rollback, transfer to another user or machine, and migration from previous editions require separate recovery qualification.
