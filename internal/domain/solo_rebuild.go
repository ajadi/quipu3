package domain

// SoloRebuildPreviewReceipt describes an admitted derived repair preview.
type SoloRebuildPreviewReceipt struct {
	Version       string   `json:"version"`
	CommandID     string   `json:"command_id"`
	PreviewID     string   `json:"preview_id"`
	JobID         string   `json:"job_id"`
	WitnessDigest string   `json:"witness_digest"`
	ExpiresAt     int64    `json:"expires_at"`
	Subsystems    []string `json:"subsystems"`
}

// SoloRebuildApplyReceipt describes the committed derived repair generation.
// ExpiresAt is Unix microseconds, matching the retained preview lease.
type SoloRebuildApplyReceipt struct {
	Version       string   `json:"version"`
	CommandID     string   `json:"command_id"`
	PreviewID     string   `json:"preview_id"`
	Generation    string   `json:"generation"`
	WitnessDigest string   `json:"witness_digest"`
	ExpiresAt     int64    `json:"expires_at"`
	Subsystems    []string `json:"subsystems"`
}

// SoloRebuildSubsystems admits implemented derived repair families. Each family
// must independently prove its canonical inputs before preview or mutation.
func SoloRebuildSubsystems(v []string) bool {
	if len(v) == 0 || len(v) > 3 {
		return false
	}
	seen := map[string]bool{}
	for _, name := range v {
		if (name != "fts" && name != "vector" && name != "state") || seen[name] {
			return false
		}
		seen[name] = true
	}
	return true
}
