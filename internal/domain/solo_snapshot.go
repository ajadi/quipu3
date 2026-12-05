package domain

// Snapshot and command status shapes (solo-operations-protocol-v1). Every
// field is metadata about a store copy; none carries memory content, a
// credential or a server path.

const (
	SoloSnapshotReceiptVersion = "solo-snapshot/v1"
	SoloCommandStatusVersion   = "solo-command-status/v1"
	// SoloSnapshotContentProofNotRun is the only content_proof value: a
	// snapshot is a WAL-consistent physical copy, not an integrity job.
	SoloSnapshotContentProofNotRun = "not_run"
	// Bounds of the repeated snapshot facts; a store beyond them is refused
	// by name rather than described partially.
	SoloSnapshotMaxProjects    = 64
	SoloSnapshotMaxGenerations = 64
	// SoloSnapshotRetained is how many snapshot artifacts of a Core the
	// private artifact folder keeps; a new snapshot removes older ones.
	SoloSnapshotRetained = 2
)

// SoloSnapshotReceipt is the result of the snapshot operation. Checked names
// the structural checks the copy passed; ContentProof is always "not_run".
type SoloSnapshotReceipt struct {
	Version      string            `json:"version"`
	CommandID    string            `json:"command_id"`
	ArtifactID   string            `json:"artifact_id"`
	CreatedAt    int64             `json:"created_at"`
	ContentProof string            `json:"content_proof"`
	Checked      []string          `json:"checked"`
	Snapshot     SoloSnapshotFacts `json:"snapshot"`
	// RetentionRemoved lists the older snapshot artifacts this delivery
	// removed (at most SoloSnapshotRetained are kept). It is published with
	// the minting delivery only, not recorded, so a replay omits it.
	RetentionRemoved []string `json:"retention_removed,omitempty"`
}

// SoloSnapshotFacts are read from the snapshot file itself after the copy
// finished, never from separately timed reads of the live store.
type SoloSnapshotFacts struct {
	CoreID        string `json:"core_id"`
	ApplicationID int64  `json:"application_id"`
	SchemaVersion int    `json:"schema_version"`
	// LedgerSHA256 digests the ordered "version:checksum" lines of the
	// copy's migration ledger.
	LedgerSHA256 string   `json:"migration_ledger_sha256"`
	Bytes        int64    `json:"bytes"`
	PageSize     int64    `json:"page_size"`
	Pages        int64    `json:"pages"`
	SHA256       string   `json:"sha256"`
	Projects     []string `json:"projects"`
	// ReceiptCutoff is the erasure receipt cutoff restore already uses: the
	// larger of the last erasure receipt and the last imported restore
	// history sequence.
	ReceiptCutoff int64                    `json:"receipt_cutoff"`
	Canonical     SoloSnapshotCanonical    `json:"canonical"`
	ReceiptHeads  SoloSnapshotReceiptHeads `json:"receipt_heads"`
	Pending       SoloSnapshotPending      `json:"pending"`
	Derived       SoloSnapshotDerived      `json:"derived"`
	ClientGrants  SoloSnapshotGrants       `json:"client_grants"`
	Embeddings    []SoloSnapshotGeneration `json:"embedding_generations"`
	// NotRecorded names contract cutoffs this schema does not hold.
	NotRecorded []string `json:"not_recorded"`
}

// SoloSnapshotCanonical holds the canonical sequence cutoffs: the last
// assigned sequence (SQLite rowid) of each append-ordered family.
type SoloSnapshotCanonical struct {
	Atoms                 int64 `json:"atoms"`
	AtomSequence          int64 `json:"atom_sequence"`
	EventSequence         int64 `json:"event_sequence"`
	IntakeSequence        int64 `json:"intake_sequence"`
	MembershipSequence    int64 `json:"membership_sequence"`
	AuthorizationRevision int64 `json:"authorization_revision"`
	SoloCommands          int64 `json:"solo_commands"`
}

// SoloSnapshotReceiptHeads are the heads of the retained receipt families.
type SoloSnapshotReceiptHeads struct {
	ErasureReceipt          int64  `json:"erasure_receipt"`
	ErasureRestoreHistory   int64  `json:"erasure_restore_history"`
	RestoreAudit            int64  `json:"restore_audit"`
	RestoreAuditDisposition string `json:"restore_audit_disposition,omitempty"`
	SourceRetentionReceipts int64  `json:"source_retention_receipts"`
	SourceLifecycleReceipts int64  `json:"source_lifecycle_receipts"`
}

// SoloSnapshotPending counts work the copy records as unfinished.
type SoloSnapshotPending struct {
	UnfinishedCommands       int64 `json:"unfinished_commands"`
	RecoveryRequiredCommands int64 `json:"recovery_required_commands"`
	IntakeOutbox             int64 `json:"intake_outbox"`
	MaintenanceJobs          int64 `json:"maintenance_jobs"`
	EmbeddingReindex         int64 `json:"embedding_reindex"`
	ErasureCleanup           int64 `json:"erasure_cleanup"`
}

// SoloSnapshotDerived are the derived checkpoint and generation versions.
type SoloSnapshotDerived struct {
	StateSequence             int64 `json:"state_sequence"`
	StateHorizon              int64 `json:"state_horizon"`
	StateRetentionHorizon     int64 `json:"state_retention_horizon"`
	ActiveEmbeddingGeneration int64 `json:"active_embedding_generation"`
}

type SoloSnapshotGrants struct {
	Total  int64 `json:"total"`
	Active int64 `json:"active"`
}

// SoloSnapshotGeneration is one embedding generation of the copy with its
// full model identity and vector counts.
type SoloSnapshotGeneration struct {
	ID              int64             `json:"id"`
	Identity        EmbeddingIdentity `json:"identity"`
	Status          string            `json:"status"`
	VecIndexVersion int64             `json:"vec_index_version"`
	Vectors         int64             `json:"vectors"`
	VectorRows      int64             `json:"vector_rows"`
}

// SoloSnapshotVerification is the offline verdict on a snapshot file. Reasons
// are stable codes; Detail never contains memory content.
type SoloSnapshotVerification struct {
	Verdict    string                       `json:"verdict"`
	Reasons    []string                     `json:"reasons"`
	Facts      *SoloSnapshotFacts           `json:"facts,omitempty"`
	FTS        []SoloSnapshotIndexCheck     `json:"fts"`
	Embeddings []SoloSnapshotEmbeddingCheck `json:"embeddings"`
	// Model compares every generation with the installed package's pinned
	// model: "no_embeddings", "embeddings_reusable" or "model_differs".
	Model string `json:"model"`
}

// SoloRestoreValidation is the index validation restore reports: FTS content
// against its index, every embedding generation against its declared
// dimension and stable rows, and each generation's model identity against the
// installed package's pinned model.
type SoloRestoreValidation struct {
	FTS        []SoloSnapshotIndexCheck     `json:"fts"`
	Embeddings []SoloSnapshotEmbeddingCheck `json:"embeddings"`
	Model      string                       `json:"model"`
}

type SoloSnapshotIndexCheck struct {
	Table  string `json:"table"`
	Result string `json:"result"`
}

// SoloSnapshotEmbeddingCheck reports one generation: Result is "consistent"
// or a named inconsistency; Model is "reusable" or "differs".
type SoloSnapshotEmbeddingCheck struct {
	Generation int64  `json:"generation"`
	Result     string `json:"result"`
	Model      string `json:"model"`
}

// SoloCommandStatusPage is the command.status result: progress of one
// command of the same owner and binding and a page of its step receipts.
// Steps carry digests, never payload values: the full receipt of a command
// is returned by retrying the command with its own command_id.
type SoloCommandStatusPage struct {
	Version    string                  `json:"version"`
	CommandID  string                  `json:"command_id"`
	Operation  string                  `json:"operation"`
	Progress   SoloCommandProgress     `json:"progress"`
	Steps      []SoloCommandStepRecord `json:"steps"`
	NextCursor string                  `json:"next_cursor,omitempty"`
}

type SoloCommandProgress struct {
	State             string `json:"state"`
	Steps             int64  `json:"steps"`
	Terminal          bool   `json:"terminal"`
	NextEffectOrdinal int64  `json:"next_effect_ordinal"`
	ManifestCount     *int64 `json:"manifest_count,omitempty"`
	// ArtifactAvailable is present for a snapshot command: whether its
	// private artifact is still in place.
	ArtifactAvailable *bool `json:"artifact_available,omitempty"`
}

type SoloCommandStepRecord struct {
	Step              int64  `json:"step"`
	State             string `json:"state"`
	OccurredAt        int64  `json:"occurred_at"`
	NextEffectOrdinal int64  `json:"next_effect_ordinal"`
	StepDigest        string `json:"step_digest"`
	ResultDigest      string `json:"result_digest"`
}
