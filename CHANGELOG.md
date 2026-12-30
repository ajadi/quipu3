# Changelog

Public release history for Quipu3 Solo.

## [0.9.0](https://github.com/ajadi/quipu3/releases/tag/v0.9.0) - 2026-12-30

- Quipu3 Solo is now distributed as a regular pre-1.0 release, with new versioned Windows Setup, Windows portable and Linux packages.
- Carries forward the Solo functionality and fixes from 0.1.0-beta.22.2. No new Core features are included.
- For fresh installations only. In-place upgrades and existing-store migration are not qualified.


## [0.1.0-beta.22.2](https://github.com/ajadi/quipu3/releases/tag/v0.1.0-beta.22.2) - 2026-12-13

- An empty or whitespace-only query now explains what to fix; it still returns the same invalid-argument code.
- Includes the .22.1 hotfix: the shared notes endpoint rejects new legacy notes it could not make searchable and tells the caller which format to use. Existing and earlier records are not migrated or deleted.

## [0.1.0-beta.22](https://github.com/ajadi/quipu3/releases/tag/v0.1.0-beta.22)

- Shared notes search reports semantic availability and fallback. Detached Linux host startup supports ordinary loopback HTTPS connections.
- Shared-memory guidance covers on-demand recall, structured write receipts, explicit corrections and unchanged retries.
- Versioned Knowledge retains source history, invalidates dependent conclusions when their basis changes and preserves independent evidence.
- The opt-in evaluation audit records exact version delivery and separate action reports. Same-schema offline snapshots can restore retained audit history. Use a fresh data directory.

## [0.1.0-beta.1](https://github.com/ajadi/quipu3/releases/tag/v0.1.0-beta.1) — 2026-11-29

- First public beta, with Windows Setup, a Windows portable ZIP and a Linux archive.
- The GTE update under the same tag bundled an offline semantic search model with ONNX Runtime 1.20.1 and fixed interrupted shared snapshot publication.
- The release includes installation guides, matching corresponding source and SHA-256 checksums. Its supported installation path starts with a fresh data directory.

[All public releases](https://github.com/ajadi/quipu3/releases)
