package domain

// SoloRestoreDispositionReceipt records a fresh recovery decision in a new
// quarantined artifact. It does not activate the artifact or clear uncertainty.
type SoloRestoreDispositionReceipt struct {
	Version          string   `json:"version"`
	CommandID        string   `json:"command_id"`
	RestoreCommandID string   `json:"restore_command_id"`
	ArtifactID       string   `json:"artifact_id"`
	CoreID           string   `json:"core_id"`
	AuditID          string   `json:"audit_id"`
	Decision         string   `json:"decision"`
	ReceiptCutoff    int64    `json:"receipt_cutoff"`
	Uncertainty      []string `json:"uncertainty"`
}
