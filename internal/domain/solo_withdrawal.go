package domain

import "encoding/json"

// Withdrawal receipts retain the admitted immutable manifest or execution slice.
// Their presence confers no source authority or permission to publish them.
type SoloWithdrawPreviewReceipt struct {
	CommandID      string                 `json:"command_id"`
	PreviewID      string                 `json:"preview_id"`
	Manifest       []SoloWithdrawalEffect `json:"manifest"`
	ManifestCount  int                    `json:"manifest_count"`
	ManifestDigest string                 `json:"manifest_digest"`
	Complete       bool                   `json:"complete"`
	ExpiresAt      int64                  `json:"expires_at"`
	Cursor         string                 `json:"cursor,omitempty"`
	// Set only at publication (solo_artifacts.go); never retained or hashed.
	ExternalArtifacts *SoloExternalArtifacts `json:"external_artifacts,omitempty"`
}

type SoloWithdrawalEffect struct {
	SessionID      string                 `json:"session_id"`
	SessionOrdinal int64                  `json:"session_effect_ordinal"`
	TargetRefID    string                 `json:"target_ref_id"`
	Target         SoloTarget             `json:"target"`
	TargetRevision int64                  `json:"target_revision"`
	ExpectedHead   int64                  `json:"expected_head"`
	Kind           string                 `json:"inverse_kind"`
	Disposition    string                 `json:"disposition"`
	OriginKind     string                 `json:"origin_kind"`
	OriginID       string                 `json:"origin_id"`
	OriginRevision int64                  `json:"origin_revision"`
	Inverse        json.RawMessage        `json:"inverse"`
	Frontier       json.RawMessage        `json:"frontier"`
	Sources        []SoloWithdrawalSource `json:"sources"`
}

type SoloWithdrawalSource struct {
	TargetRefID string `json:"target_ref_id"`
	Revision    int64  `json:"revision"`
	Role        string `json:"role"`
}

// Admission can commit a barrier while compensation is still pending.
type SoloWithdrawalCommandReceipt struct {
	CommandID         string `json:"command_id"`
	PreviewID         string `json:"preview_id"`
	State             string `json:"state"`
	NextEffectOrdinal int64  `json:"next_effect_ordinal"`
	ManifestCount     int    `json:"manifest_count"`
	ManifestDigest    string `json:"manifest_digest"`
	PolicyEpoch       int64  `json:"policy_epoch"`
}

// A resume acknowledges one immutable slice, not future target progress.
type SoloWithdrawalResumeReceipt struct {
	CommandID             string                       `json:"command_id"`
	TargetCommandID       string                       `json:"target_command_id"`
	StartTargetStep       int64                        `json:"start_target_step"`
	StartTargetStepDigest string                       `json:"start_target_step_digest"`
	StartEffectOrdinal    int64                        `json:"start_effect_ordinal"`
	TargetStep            int64                        `json:"target_step"`
	TargetStepDigest      string                       `json:"target_step_digest"`
	Progress              SoloWithdrawalCommandReceipt `json:"progress"`
	Effects               []SoloWithdrawalResumeEffect `json:"effects"`
}

type SoloWithdrawalResumeEffect struct {
	EffectOrdinal     int64  `json:"effect_ordinal"`
	EventID           string `json:"event_id"`
	ResultingRevision int64  `json:"resulting_revision"`
}
