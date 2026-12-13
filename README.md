<p align="center"><img src="assets/quipu3-horizontal.png" width="420" alt="Quipu3"></p>

<h1 align="center">Quipu3 Solo</h1>

<p align="center"><strong>Start a new AI session without starting over.</strong><br>
Self-hosted, structured memory shared by your AI tools.</p>

<p align="center">
<a href="https://github.com/ajadi/quipu3/releases/tag/v0.1.0-beta.22.2"><img alt="Public beta 0.1.0-beta.22.2" src="https://img.shields.io/badge/public%20beta-0.1.0--beta.22.2-blue"></a>
<a href="LICENSE"><img alt="AGPL-3.0-only" src="https://img.shields.io/badge/license-AGPL--3.0--only-blue"></a>
<a href="https://x.com/QuipuMCP"><img alt="Follow Quipu on X" src="https://img.shields.io/badge/follow-%40QuipuMCP-black"></a>
</p>

<p align="center">
<a href="https://github.com/ajadi/quipu3/releases/download/v0.1.0-beta.22.2/Quipu3-Solo-0.1.0-beta.22.2-windows-amd64-setup.exe"><img alt="Download Windows Installer" src="https://img.shields.io/badge/Windows-Download%20installer-0078D4?style=for-the-badge"></a>
<a href="https://github.com/ajadi/quipu3/releases/download/v0.1.0-beta.22.2/Quipu3-Solo-0.1.0-beta.22.2-windows-x64-portable.zip"><img alt="Download Windows portable ZIP" src="https://img.shields.io/badge/Windows-Portable%20ZIP-0078D4?style=for-the-badge"></a>
<a href="https://github.com/ajadi/quipu3/releases/download/v0.1.0-beta.22.2/Quipu3-Solo-0.1.0-beta.22.2-linux-amd64.tar.gz"><img alt="Download Linux archive" src="https://img.shields.io/badge/Linux-Download%20archive-333333?style=for-the-badge"></a>
</p>

<p align="center"><a href="https://github.com/ajadi/quipu3/releases/tag/v0.1.0-beta.22.2">Release notes</a> · <a href="CHANGELOG.md">Changelog</a> · <a href="https://github.com/ajadi/quipu3/issues">Issues</a> · <a href="https://github.com/ajadi/quipu3/releases">Releases</a> · <a href="#quick-start">Quick start</a></p>

> **Public beta — fresh installations only.** Use a new data directory; do not upgrade an existing E5 store in place. [Read the release limitations](https://github.com/ajadi/quipu3/releases/tag/v0.1.0-beta.22.2).

## See what persistent memory looks like

Any AI agent that can use CLI tools, MCP, or the HTTP API can integrate with Quipu3. Claude Code and Codex are examples of compatible clients. Here is an illustrative handoff between two sessions:

| Session 1 — Claude Code | Shared memory | Session 2 — Codex |
| --- | --- | --- |
| Remember: API timestamps must be UTC, as agreed in the design review. | Decision + source + version | What timezone does our API use, and why? |
| Close the session. | The record stays available. | Retrieve the decision and its source. |

If the decision changes, record a correction. Future memory calls can retrieve the current version, while earlier versions and provenance are retained. This is an illustrative workflow, not a benchmark result.

## Quick start

**Windows**
1. [Download Setup](https://github.com/ajadi/quipu3/releases/download/v0.1.0-beta.22.2/Quipu3-Solo-0.1.0-beta.22.2-windows-amd64-setup.exe).
2. Choose local or shared mode and a new data folder.
3. Connect an MCP-capable agent using the included instructions, or integrate through the CLI or HTTP API. Claude Code and Codex are example clients.

**Linux**
1. [Download the tar.gz archive](https://github.com/ajadi/quipu3/releases/download/v0.1.0-beta.22.2/Quipu3-Solo-0.1.0-beta.22.2-linux-amd64.tar.gz).
2. Extract the complete archive.
3. Follow the [Linux installation manual](https://github.com/ajadi/quipu3/releases/download/v0.1.0-beta.22.2/INSTALL-LINUX.md) to configure the store and connect your MCP client.

[Windows guide](https://github.com/ajadi/quipu3/releases/download/v0.1.0-beta.22.2/INSTALL-WINDOWS.md) · [SHA-256 checksums](https://github.com/ajadi/quipu3/releases/download/v0.1.0-beta.22.2/SHA256SUMS.txt)

## Why Quipu?

AI agents lose their working context when a session ends. A new agent may know nothing about decisions made yesterday, why an approach failed, or which instructions are still valid.

Quipu gives agents persistent, structured memory they can read, write and review through MCP. The same knowledge can be reused across sessions, assistants and computers without depending on a particular model provider.

- **Remember decisions, not just chats.** Store individually addressable decisions, observations, requirements and outcomes with their sources.
- **Know what to trust.** Distinguish reported observations, user statements, agent hypotheses and verified results; review and accept derived knowledge.
- **Handle changing facts.** Correct records, retain history, mark time-sensitive information for rechecking and expire outdated reports. Dependent conclusions can become stale when supporting evidence changes.
- **Find meaning, not just matching words.** Multilingual semantic search alongside exact identifiers and word search. Local-mode tools expose bounded context packets and record relationships.
- **Stay in control.** Review contradictions, confirm or withdraw information, and preview withdrawal of an agent's session memories while preserving later dependent work.
- **Own your data.** Local SQLite, a bundled embedding model and self-hosted MCP access. No separate cloud embedding service or subscription is required.

## One memory, multiple agents

| | Local mode | Shared mode |
| --- | --- | --- |
| Where memory lives | On your computer | On your own host |
| Connection | MCP stdio / CLI | HTTPS MCP / HTTP API |
| Clients | Any compatible local MCP or CLI client | Enrolled devices with individually revocable access grants |
| Capabilities | Full local memory operations, owner review, derived knowledge and session withdrawal | Narrower shared profile for reporting and retrieving notes, sources, versions, timestamps and confirmation status |

Shared mode lets the owner control confirmation, expiry and retraction. Both modes use explicit memory operations: Quipu does not silently record conversations or inject updates into an agent's active context. Search results are evidence to examine, not a guarantee of correctness.

## Verified model compatibility

Beyond our existing Claude Code and Codex integrations, we tested **10 additional models** against Quipu3 Solo `0.1.0-beta.1` on December 5, 2026. All ten retrieved shared memory, eight completed at least one verified write, and five passed all seven functional scenarios.

| Model | Read | Verified write | Scenarios passed |
| --- | :---: | :---: | :---: |
| DeepSeek V4.1 Flash 1017 | ✓ | ✓ | 7/7 |
| Amazon Ergo 1.0 | ✓ | ✓ | 7/7 |
| GLM 5.3 Flash | ✓ | ✓ | 7/7 |
| Gemini 4 Neon | ✓ | ✓ | 7/7 |
| Grok 4.7 | ✓ | ✓ | 7/7 |
| Kimi K3.1 Pro | ✓ | ✓ | 5/7 |
| Qwen3.8 Flash | ✓ | ✓ | 3/7 |
| NVIDIA Nemotron 3 Ultra (free) | ✓ | Not verified | 2/7 |
| Mistral Large 4 | ✓ | ✓ | 2/7 |
| MiniMax M3.1 Flash | ✓ | Not verified | 1/7 |

The checks covered connection and retrieval, multi-fact writes, fresh-session recall, applying stored rules, correcting facts, unknown-answer handling, and cross-agent memory handoffs. Models used OpenRouter function calling through a bounded HTTPS MCP adapter, on a dedicated synthetic test store. A write counted only when Quipu returned an admission receipt. Models with partial results sometimes hit tool-call limits or supplied arguments that were not accepted; Mistral also completed multi-fact writing and recall in an interrupted earlier attempt. The scores above reflect completed runs, not best-of-run cherry-picking. These are functional compatibility checks, **not a model leaderboard, an official memory benchmark, or a guarantee of support for every model or provider**.

## Downloads and documentation

| Version | Status | Release | Source |
| --- | --- | --- | --- |
| 0.1.0-beta.22.2 | Public beta hotfix, fresh installations | [Downloads and release notes](https://github.com/ajadi/quipu3/releases/tag/v0.1.0-beta.22.2) | [Corresponding Source](https://github.com/ajadi/quipu3/tree/v0.1.0-beta.22.2-source) |
| 0.1.0-beta.22 | Public beta, fresh installations | [Downloads and release notes](https://github.com/ajadi/quipu3/releases/tag/v0.1.0-beta.22) | [Corresponding Source](https://github.com/ajadi/quipu3/tree/v0.1.0-beta.22-source) |
| 0.1.0-beta.1 | First public beta, retained | [Downloads and release notes](https://github.com/ajadi/quipu3/releases/tag/v0.1.0-beta.1) | [Corresponding Source](https://github.com/ajadi/quipu3/releases/download/v0.1.0-beta.1/Quipu3-Solo-0.1.0-beta.1-corresponding-source.tar.gz) |

[Windows Setup](https://github.com/ajadi/quipu3/releases/download/v0.1.0-beta.22.2/Quipu3-Solo-0.1.0-beta.22.2-windows-amd64-setup.exe) · [Windows portable ZIP](https://github.com/ajadi/quipu3/releases/download/v0.1.0-beta.22.2/Quipu3-Solo-0.1.0-beta.22.2-windows-x64-portable.zip) · [Linux tar.gz](https://github.com/ajadi/quipu3/releases/download/v0.1.0-beta.22.2/Quipu3-Solo-0.1.0-beta.22.2-linux-amd64.tar.gz) · [Build instructions](BUILD-FROM-SOURCE.md)

## Beta status

Quipu3 Solo 0.1.0-beta.22.2 bundles the GTE multilingual-base INT8 model and ONNX Runtime. Use a fresh data directory and keep a known-good backup. This hotfix explains blank shared searches and rejects obsolete note writes that shared search cannot find. See the [release notes](https://github.com/ajadi/quipu3/releases/tag/v0.1.0-beta.22.2) for test coverage, audit limits and installation requirements.

## Project history

Quipu development began on June 29, 2026, the date of the earliest recorded commit of the original Quipu project (v0.3.0). The original series concluded with v0.3.9 in September 2026, and development continued as Quipu3.

## Feedback and source

Trying Quipu with a real project? We'd love to hear which AI tools you use, what you want them to remember, and where recall breaks down.

- [Report a reproducible issue](https://github.com/ajadi/quipu3/issues) — include CLI version, OS, mode, steps and expected/observed results; redact memories and credentials.
- [Follow development on X](https://x.com/QuipuMCP) — releases, demos and progress.

Quipu Core and the standalone Windows configurator are licensed under AGPL-3.0-only. The complete corresponding source is tracked in this public repository; release-specific source links and third-party notices are provided above.

Copyright (c) 2026 David Sandler.
