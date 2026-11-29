<p align="center"><img src="assets/quipu3-horizontal.png" alt="Quipu3 logo" width="680"></p>

# Quipu3 Solo

[![Status: Public Beta](https://img.shields.io/badge/status-Public%20Beta-orange)](https://github.com/ajadi/quipu3/releases) [![Version](https://img.shields.io/github/v/release/ajadi/quipu3?include_prereleases&label=version)](https://github.com/ajadi/quipu3/releases)

**Persistent, self-hosted memory for AI assistants.** Keep project decisions, requirements, preferences and useful findings available between independent sessions, even when you change tools or computers.

Quipu3 is a memory service, not a chatbot or an LLM. It gives MCP-capable clients explicit tools to record and retrieve knowledge. The supported clients in this beta are Claude Code and Codex.

## What it does

- Stores knowledge in a local SQLite database under your control. Nothing is saved merely because it appeared in a conversation; the assistant must call a memory tool.
- Finds notes by words, exact IDs and meaning using the bundled multilingual-e5-small embedding model. Semantic inference runs locally; it does not need a paid embedding API.
- Keeps source and attribution information, supports explicit corrections, and lets an assistant retrieve the current version of a remembered fact.
- Supports two modes: one computer via MCP stdio, or multiple enrolled devices using a single self-hosted HTTPS MCP service. Each device grant can be revoked separately.
- Provides local settings, backup and integrity-check procedures. The Windows distribution includes a setup wizard; the portable ZIP also includes the optional standalone configurator.

## Download

Get **0.1.0-beta.1 (Public Beta)** from [GitHub Releases](https://github.com/ajadi/quipu3/releases/tag/v0.1.0-beta.1). The initial E5 binaries report CLI version `0.0.1.20` (build #20), source commit `c093a0a86b41a48d7357a8e080f6ac451b240c0f`. Choose one package for your platform:

| System | File |
| --- | --- |
| Windows x64 | `Quipu3-windows-amd64-setup.exe` (recommended) |
| Windows x64, no installer | `Quipu-Solo-windows-x64-portable.zip` |
| Linux x86-64 (glibc 2.34+; GNU C++ runtime) | `Quipu-Solo-linux-amd64.tar.gz` |

Compare the SHA-256 of your download with `SHA256SUMS.txt` on the release page. A normal binary installation needs neither Go nor a compiler, and no separate .NET installation. Keep the whole extracted package together, including its hidden `.local` directory; the bundled model and runtime must remain together with the program. Use a local filesystem for data, not a network-mounted directory.

## Semantic search

This version includes the **multilingual-e5-small** ONNX O4 model with ONNX Runtime 1.20.1 (MIT). It runs locally. The exact upstream revision is `ccc66d3bcd826f577e26b9a4072cc5fe3a7ad6a3` and the artifact checksums are pinned in the corresponding source manifest. Search first matches words and exact identifiers, then fills available result slots using similarity in meaning. Similarity is not a guarantee of relevance or correctness; assess the returned text and its attribution. On a frozen 100-query English/Russian model diagnostic, this model returned the expected result first in 63 cases and within the top three in 80 cases (MRR 0.7349). These are isolated diagnostic results rather than guaranteed end-to-end search quality.

## Quick start

### Windows

1. Run Setup as the Windows user who will use Quipu. Select **This computer only** and choose Claude Code, Codex or both. Select separate, private program and data directories.
2. Finish installation. Reopen the clients, confirm `quipu3` appears in the MCP list, and start a new session. If you are using the ZIP, follow the included Windows installation guide; the separate `quipu-solo-configurator.exe` is optional.

### Linux

Extract the archive, then run these commands from the extracted `Quipu-Solo-linux-amd64` directory:

```sh
DATA="$HOME/.local/share/quipu-solo"
./quipu3 settings apply --data-dir "$DATA" --mode local
./quipu3 settings check --data-dir "$DATA"
```

Use the project path printed by `settings check` (usually `$DATA/owner/project`):

```sh
PROJECT="$DATA/owner/project"
./quipu3 connect config --client claude --project "$PROJECT"
./quipu3 connect config --client codex --project "$PROJECT"
./quipu3 solo-instructions --project "$PROJECT"
```

Merge the relevant generated configuration into your client's existing MCP configuration and add the generated Solo instructions. The included Linux `INSTALL.md` gives the complete steps. Linux automatic app registration is not supported by the current package.

### Try it

In one fresh assistant session, ask:

> Use Quipu to remember this project decision: the API uses UTC timestamps. Record the source as this decision.

Check its successful Quipu write receipt, close the session, and open a fresh session in the same or another configured client. Ask:

> Search Quipu for our timestamp decision and show its source.

Then try a paraphrase, such as "Which time zone do our API times use?" Search is ranked, not a guarantee of relevance or truth; check the returned record rather than accepting the first result automatically.

### Share memory between computers

On the computer that holds your database, select **Share memory across my computers**, configure the reachable address and port, and keep the host running. Enroll each chosen device/client, transfer its private access file to that device, import it and register the client. Read the platform manual for exact steps and revocation. The host must be reachable over an existing permitted network route; do not publish enrollment files, credentials or private databases.

## Beta notes

**Known issue: interrupted shared snapshots.** An interrupted shared snapshot may leave a snapshot copy without its required manifest. This behavior also exists in the previous release. An incomplete snapshot must not be trusted, even if a file appears valid. Do not rely on an incomplete snapshot for recovery; retain a known-good cold backup and follow the documented integrity and restore procedures.

**Qualification status:** the shared-note D2 black-box checks passed 13/13. The Windows full packaged suite did not complete (30-minute test timeout). Linux packaged interruption tests produced mixed pass/fail outcomes; the full suite is not a clean pass. This release is a public prerelease for evaluation, not a production qualification claim.

This is an early release. Back up the data directory before upgrades and use the upgrade procedure in the release's manuals. Search may be incomplete or return weak meaning matches, and newly written entries may need time to be indexed. There is no automatic transcript capture or push of memory changes into an ongoing assistant session. A remote AI provider may still receive the excerpts your assistant reads, according to that client's own settings.

Please report reproducible bugs or feedback through [GitHub Issues](https://github.com/ajadi/quipu3/issues). Include your Quipu version (`quipu3 --version`), OS, deployment mode, steps, expected and observed behavior, and a redacted error or receipt. Never include access tokens, private memory contents or personal data.

## Source and license

Quipu Core and the separately distributed Solo Windows configurator are licensed **AGPL-3.0-only**. The release page includes the corresponding-source snapshots, build instructions, checksum list and third-party license notices. See also [Build from source](BUILD-FROM-SOURCE.md). The source archive is the supported public release snapshot, not private development history. Distributed third-party components and model weights retain their own licenses.

Copyright (c) 2026 David Sandler.
