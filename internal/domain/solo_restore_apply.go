package domain

// SoloRestoreApplyReceipt identifies a durably published recovery artifact.
// Its unknown disposition keeps the artifact quarantined until a separately
// authorized recovery decision reconciles remaining uncertainty. Paths and
// journal configuration are trusted composition and never receipt data.
type SoloRestoreApplyReceipt struct {
	Version       string   `json:"version"`
	CommandID     string   `json:"command_id"`
	PreviewID     string   `json:"preview_id"`
	ArtifactID    string   `json:"artifact_id"`
	CoreID        string   `json:"core_id"`
	AuditID       string   `json:"audit_id"`
	Disposition   string   `json:"disposition"`
	ReceiptCutoff int64    `json:"receipt_cutoff"`
	Uncertainty   []string `json:"uncertainty"`
	// Recorded with the receipt by restores of this version, absent from
	// earlier ones: the artifact's kind, the wider cutoffs read from the
	// artifact, and the index validation of the restored copy that preceded
	// publication.
	ArtifactSource string                 `json:"artifact_source,omitempty"`
	Snapshot       *SoloSnapshotFacts     `json:"snapshot,omitempty"`
	Validation     *SoloRestoreValidation `json:"validation,omitempty"`
}
