<p align="center"><img src="assets/quipu3-horizontal.png" width="680" alt="Quipu3"></p>

# Quipu3 Solo

**Long-term memory for AI agents, owned by you.**

**Current release: [0.1.0-beta.1](https://github.com/ajadi/quipu3/releases/tag/v0.1.0-beta.1)** · Public beta

[![Public beta](https://img.shields.io/badge/status-public%20beta-orange)](https://github.com/ajadi/quipu3/releases/tag/v0.1.0-beta.1)
[![Release](https://img.shields.io/badge/release-0.1.0--beta.1-blue)](https://github.com/ajadi/quipu3/releases)
[![License: AGPL-3.0-only](https://img.shields.io/badge/license-AGPL--3.0--only-blue)](LICENSE)

AI agents lose their working context when a session ends. A new agent may know nothing about decisions made yesterday, why an approach failed, or which instructions are still valid. Simply storing chat history or finding similar text does not solve the problem of knowing what to trust.

Quipu gives agents a persistent, structured memory they can read, write and review through MCP. The same knowledge can be reused across sessions, assistants and computers without depending on a particular model provider.

## What makes Quipu different

- **Structured memory.** Preserve decisions, observations, requirements, constraints, outcomes and their sources as individually addressable records, rather than an accumulating transcript.
- **Knowledge with evidence.** Distinguish a reported observation, a user statement, an agent hypothesis and a verified result. Review and accept derived knowledge without confusing a proposal with an established fact.
- **Memory that changes.** Correct records while retaining their history; mark time-sensitive information for rechecking; expire or retract outdated reports. A derived conclusion can become stale when its supporting evidence changes.
- **Meaning and context.** Local multilingual semantic search works alongside exact identifiers and word search. Local-mode tools also expose bounded context packets, relationships between records and applicability conditions.
- **Human control.** Review contradictions, confirm or withdraw information, and preview withdrawal of an agent's session memories. Preserve later work that depends on those memories.
- **Your data, your infrastructure.** A local SQLite store, bundled embedding model and self-hosted MCP access. No separate cloud embedding service or subscription is needed.

## One memory, multiple agents

| Local mode | Shared mode |
| --- | --- |
| Claude Code and Codex on one computer use the same database through MCP stdio. No listener or device key required. | A host keeps the authoritative database. Enrolled devices connect through HTTPS MCP with individually revocable access grants. |
| Full local Solo memory operations, including owner review, derived knowledge and session withdrawal. | Devices report and retrieve shared notes with source, version, timestamps and confirmation status. The owner controls confirmation, expiry and retraction. |

Shared mode uses a narrower tool and permission profile than local mode. Both modes use explicit memory operations: Quipu does not silently record conversations or inject updates into an agent's active context. Agents retrieve changes on their next memory call.

## A typical workflow

1. Ask Claude Code to remember a decision: “API timestamps must be UTC, and this was agreed in the design review.”
2. Close that session. Start Codex on the same shared memory, or in a new local session.
3. Ask: “Which timezone is used in our API, and why?” Retrieve the record and its source, even if the question uses different wording.
4. If the decision changes, record a correction. The next search sees the current version; provenance and earlier versions are retained.

Use Quipu for long-running projects, research, engineering decisions, troubleshooting findings and handoffs between agents. Search results are evidence to examine, not a guarantee of correctness.

## Get Quipu

**[Download the public beta](https://github.com/ajadi/quipu3/releases/tag/v0.1.0-beta.1)**

| Platform | Distribution |
| --- | --- |
| Windows x64 | [Setup](https://github.com/ajadi/quipu3/releases/download/v0.1.0-beta.1/Quipu3-Solo-0.1.0-beta.1-windows-amd64-setup.exe) |
| Windows x64 portable | [Portable ZIP](https://github.com/ajadi/quipu3/releases/download/v0.1.0-beta.1/Quipu3-Solo-0.1.0-beta.1-windows-x64-portable.zip) |
| Linux x86-64 | [tar.gz](https://github.com/ajadi/quipu3/releases/download/v0.1.0-beta.1/Quipu3-Solo-0.1.0-beta.1-linux-amd64.tar.gz) |

- Windows: run Setup, select local or shared mode, choose the data folder and connect Claude Code or Codex. Portable users can follow the included Windows manual and use the CLI.
- Linux: extract the complete archive and follow the included installation manual to configure the store and your MCP client.
- Verify your download against the [SHA-256 checksums](https://github.com/ajadi/quipu3/releases/download/v0.1.0-beta.1/SHA256SUMS.txt). [English](https://github.com/ajadi/quipu3/releases/download/v0.1.0-beta.1/INSTALL-WINDOWS-EN.md) and [Russian](https://github.com/ajadi/quipu3/releases/download/v0.1.0-beta.1/INSTALL-WINDOWS-RU.md) Windows guides are available, as is the [Linux manual](https://github.com/ajadi/quipu3/releases/download/v0.1.0-beta.1/INSTALL-LINUX.md).

## Beta status

This is a public evaluation release. The package reports CLI version `0.1.0-beta.1` and bundles GTE multilingual-base INT8 with ONNX Runtime. It is qualified for fresh installations only: use a new data directory. Existing E5 stores must not be upgraded in place until migration acceptance is complete. The interrupted shared-snapshot fix passed repeated tests on Windows and Linux. See the [release notes](https://github.com/ajadi/quipu3/releases/download/v0.1.0-beta.1/RELEASE-NOTES.md) for measured performance and limitations. Keep a known-good backup.

We welcome real use cases, feedback and reproducible bugs: [GitHub Issues](https://github.com/ajadi/quipu3/issues). Please include the CLI version, operating system, mode, steps, expected and observed result. Redact private memories and credentials.

## Source and license

Quipu Core and the standalone Windows configurator are licensed under AGPL-3.0-only. The release provides the corresponding source, third-party notices and [build instructions](BUILD-FROM-SOURCE.md).

Copyright (c) 2026 David Sandler.
