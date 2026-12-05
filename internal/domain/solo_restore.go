package domain

// SoloRestorePreviewReceipt describes a sealed preview of a trusted artifact.
// It grants no cutover authority and makes no claim that later receipts or
// independently revoked grants have been completely reconciled. Server paths
// and trusted resolver configuration are deliberately absent.
type SoloRestorePreviewReceipt struct {
	Version       string   `json:"version"`
	CommandID     string   `json:"command_id"`
	PreviewID     string   `json:"preview_id"`
	ArtifactID    string   `json:"artifact_id"`
	CoreID        string   `json:"core_id"`
	SchemaVersion int      `json:"schema_version"`
	ReceiptCutoff int64    `json:"receipt_cutoff"`
	Uncertainty   []string `json:"uncertainty"`
	// Published additions, absent from the stored receipt so its recorded
	// shape and digest stay exactly the historical ones: which kind of
	// artifact this is, the wider cutoffs read from it, and what restore
	// checked on it (FTS content is checked by restore.apply on the staged
	// copy, which a read-only preview cannot run).
	ArtifactSource string                 `json:"artifact_source,omitempty"`
	Snapshot       *SoloSnapshotFacts     `json:"snapshot,omitempty"`
	Validation     *SoloRestoreValidation `json:"validation,omitempty"`
}
