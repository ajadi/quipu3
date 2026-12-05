# Experimental audited Knowledge delivery v1

`quipu_knowledge_audit` is an opt-in MCP route. It does not backfill receipts for
`quipu_get`, `quipu_search`, `quipu_prime`, older versions or integrations.
Knowledge derivation and dependency invalidation govern the version graph and source validity. Use the owner's existing operations to accept, renew or rederive Knowledge.
Usage-policy observations and explicit audit reports are separate contracts.

Every call uses `version: "knowledge-audit/v1"`. Retrieve, report and list also require a `knowledge_id` UUID.
Local stdio calls require an authenticated owner and an explicit `project`;
shared Solo calls derive the project and actor from the verified grant and
reject a request-supplied project. `--knowledge-audit-evaluation` must be set by the operator with an explicit absolute
`--db` on local `solo-serve` or on the development reported-notes server on numeric
loopback. Use a disposable synthetic store. The ordinary local, attached, and
shared hosts omit the MCP tool. Shared calls require both the existing
`read` and `intake` grant actions. No grant gains permissions by upgrade.

| Operation | Additional input | Result |
| --- | --- | --- |
| `retrieve` | Opaque `run_id` UUID, scoped as a client-supplied correlation ID, not authentication. | Current authorized view. A stale or proposed head supplies no body and no delivery ID. An accepted current version has a server-assigned delivery ID and exact revision. |
| `report` | Exact `run_id`, `delivery_id`, `revision`, an opaque `action_id` UUID, and `use` = `used` or `not_used`; optional `outcome` = `success`, `failure`, `partial` or `unknown`. | Separate self-reported action with a server timestamp. An identical retry replays it. An ordinary source correction does not prevent the original recipient from reporting use of its old basis if the sources remain accessible. |
| `list` | Local owner only, with a Knowledge UUID. Optional `limit` (1–32) and `after` (previous page's `next`). | Current head status and version, matching delivery receipts and separate reported actions. Current and historical access are checked again. |
| `prune` | Local owner only, with project, `command_id` UUID and `before` UTC cutoff at microsecond precision or coarser. Optional `limit` (1–64, default 64). | A durable receipt reports `delivery_count`, `action_count` and `more`. An exact retry returns the original receipt. To continue when `more` is true, use a new command UUID and the same cutoff. |

The server commits an offer receipt before attempting synchronous publication.
While publishing it retains the reserved connection and the current authority
fence. A successful sink is recorded separately as `published_at` on the owner
list; it proves server publication, not client receipt, reading, use or external
execution. Crash, expiry or sink error can leave a durable offer without
`published_at`; its publication is unknown, even if some bytes reached the client.
A report on an exact receipt is an explicit claim and does not retroactively
confirm publication. No action report means `attribution: "unknown"`, not “no action”.
For a delivery with reports, the aggregate reads `reported_used` if any report
says used; the individual reports remain separately inspectable.
A used stale or superseded basis has `review_required: true`; historical
reports and independently current Knowledge are not rewritten.

Privacy and scope: version UUIDs, timestamps, authenticated local principal or
shared client ID, grant binding, and opaque run/action identifiers are retained
in the owner's private store. No bearer credential, prompts, action text, or
additional Knowledge body is persisted by this audit. Use random identifiers,
not free-text labels or embedded personal data. Revoking or rotating the
original grant does not change earlier history or let a replacement grant
report in its place. Authorization denial does not disclose that a receipt exists.

The evaluation supports up to 10,000 retained offers per store, 16 reports
per offer, and 10,000 retention receipts per store. The local owner's authorized
project GET and WRITE and WritePolicy must approve each pruning batch. The cutoff
must be at or before the server's current time. A batch removes a delivery and
its associated actions atomically if the offer, recorded publication when present
and all reported actions are strictly older than the cutoff. Pruning waits for
active audited publication acknowledgements to finish. It preserves Knowledge
versions and source history, keeps cursor sequences increasing, and records the
batch counts plus the internal sequences for exact retry.

Stop the owner for the offline snapshot route, then use the packaged
`snapshot create`, `snapshot verify` and `snapshot restore` commands. Use a snapshot
created at the same schema as the restoring binary. A verified copy captures audit deliveries, actions and retention receipts as of that
snapshot. Restore disables historical device grants while the local owner can
inspect the retained audit through the established authorization checks. A
snapshot made before a prune still contains the earlier metadata. Retire such
copies according to the backup retention policy. The audit has no automatic TTL
or forward-erasure enrollment. The separate guarded Solo Integrity, guarded restore
and cross-store cutover profiles still require the audit tables to be empty.
