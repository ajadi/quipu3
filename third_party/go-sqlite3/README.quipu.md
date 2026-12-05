# Quipu pinned SQLite driver

This directory preserves every file of `github.com/mattn/go-sqlite3` v1.14.52
from the verified local Go module archive, including the upstream MIT `LICENSE`
and source notices. Upstream tag commit:
`b0be46fa28d17ee0b65c79774ac0dad84b6db068`.

The archive's cached module checksum matches the repository `go.sum`:
`h1:wVbm2Qnf4OXkqhBTSPuCRZDRnxfbVrrmiCEroVdog8U=`.
`UPSTREAM.sha256` records all 106 upstream files, checked byte-for-byte against
the archive before copying. No upstream file or module-cache file was changed.
It is a provenance manifest, not a runtime schema or authority commitment.

Quipu additions are this document, `UPSTREAM.sha256`,
`sqlite3_opt_preupdate_sparse.go`, and its focused test file. The extension
starts from the reviewed isolated sparse driver experiment and adds defensive
invalid-data/null checks and explicit callback-lifetime documentation.

The extension is enabled with cgo and `sqlite_preupdate_hook`. `OldColumns` and
`NewColumns` copy only selected native INTEGER/TEXT columns during the existing
preupdate callback. They reject duplicate/out-of-range columns, unsupported
types and exceeded byte budgets before copying text into Go. Integers consume
eight budget bytes; text consumes its UTF-8 byte length. At most 64 columns may
be requested. Returned values own their bytes after callback return. Callers
must supply the reviewed native-key byte limit and use the methods only during
that callback; keeping `SQLitePreUpdateData` does not extend SQLite's lifetime.

This prerequisite does not activate mutation observation, writer enrollment,
catalog publication or original erasure authority. Preupdate observations are
tentative: statement/savepoint rollback still requires same-transaction final
reconciliation. Existing upstream hook registration has one slot per hook;
connection ownership and composition with lease gates remain required.

The root module pins v1.14.52 with an exact-version local replacement. Local
checks use `sqlite_fts5,sqlite_preupdate_hook`. The nested module's sparse tests
must also be run explicitly; root `./...` does not traverse nested modules.

TASK-156a adds explicit `RegisterFuncInnocuous` for audited deterministic
callbacks with no side effects or external state. It sets `SQLITE_INNOCUOUS`
only for that registration; ordinary `RegisterFunc`, including `pure=true`,
keeps its existing flags. The report artifact connection uses it only for the
existing pure retained-copy identity calculation, so native cleanup views work
with `trusted_schema=OFF`. That pragma remains off. The new nested-module test
also proves ordinary deterministic callbacks remain blocked in those views.
The flag's security meaning follows [SQLite's function flags](https://www.sqlite.org/c3ref/c_deterministic.html).
