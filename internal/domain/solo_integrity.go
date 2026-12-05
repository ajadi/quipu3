package domain

// SoloIntegrityWitness identifies the immutable physical snapshot. It conveys
// no current read authority and deliberately excludes the server artifact path.
type SoloIntegrityWitness struct {
	ArtifactID    string `json:"artifact_id"`
	WitnessDigest string `json:"witness_digest"`
	SHA256        string `json:"sha256"`
	Bytes         int64  `json:"bytes"`
	CoreID        string `json:"core_id"`
	SchemaVersion int    `json:"schema_version"`
}

type SoloIntegrityScanCursor struct {
	Phase      string `json:"phase"`
	After      int64  `json:"after"`
	Generation int64  `json:"generation,omitempty"`
}

type SoloIntegrityFinding struct {
	Code string `json:"code"`
	Row  int64  `json:"row,omitempty"`
}

type SoloIntegrityStartReceipt struct {
	Version   string               `json:"version"`
	JobID     string               `json:"job_id"`
	CommandID string               `json:"command_id"`
	Witness   SoloIntegrityWitness `json:"witness"`
	State     string               `json:"state"`
	Completed []string             `json:"completed"`
	Pending   []string             `json:"pending"`
	// Unproven names the tables an owner-wide start admitted without a
	// content proof; it is absent otherwise.
	Unproven []string `json:"unproven_families,omitempty"`
}

// SoloIntegrityStepReceipt projects the committed private job page without
// replacing incomplete coverage with an inferred successful verdict.
type SoloIntegrityStepReceipt struct {
	Version       string                   `json:"version"`
	JobID         string                   `json:"job_id"`
	CommandID     string                   `json:"command_id"`
	WitnessDigest string                   `json:"witness_digest"`
	State         string                   `json:"state"`
	Step          int64                    `json:"step"`
	Before        SoloIntegrityScanCursor  `json:"before"`
	Next          *SoloIntegrityScanCursor `json:"next,omitempty"`
	CheckedRows   int                      `json:"checked_rows"`
	Completed     []string                 `json:"completed"`
	Pending       []string                 `json:"pending"`
	Findings      []SoloIntegrityFinding   `json:"findings"`
	PeakBytes     uint64                   `json:"peak_bytes"`
}

// Report coverage and findings refer to Witness, never to unexamined current
// database contents. Pagination tokens carry no authorization of their own.
type SoloIntegrityReportPage struct {
	Version    string                 `json:"version"`
	JobID      string                 `json:"job_id"`
	Witness    SoloIntegrityWitness   `json:"witness"`
	State      string                 `json:"state"`
	Completed  []string               `json:"completed"`
	Pending    []string               `json:"pending"`
	Findings   []SoloIntegrityFinding `json:"findings"`
	NextCursor string                 `json:"next_cursor,omitempty"`
	Unproven   []string               `json:"unproven_families,omitempty"`
}
