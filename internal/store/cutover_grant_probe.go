package store

import "context"

// CutoverGrantProbe describes the operations an administrator may grant for
// one exact replay. It is metadata for policy issuance, never an authorization.
type CutoverGrantProbe struct {
	Format        int      `json:"format"`
	BindingDigest string   `json:"binding_digest"`
	Operations    []string `json:"operations"`
}

func ProbeCutoverGrants(ctx context.Context, replay *CutoverReplayBundle) (CutoverGrantProbe, error) {
	d, _, err := freezeCutoverReplayBundle(ctx, replay)
	if err != nil {
		return CutoverGrantProbe{}, err
	}
	request, err := cutoverManifestAuthorityRequest(cutoverJournalBegin, cutoverReplayManifest(d))
	if err != nil {
		return CutoverGrantProbe{}, err
	}
	return CutoverGrantProbe{Format: 1, BindingDigest: request.BindingDigest,
		Operations: []string{string(cutoverJournalBegin), string(cutoverJournalFence), string(cutoverJournalRollback),
			string(cutoverJournalBootstrap), string(cutoverJournalImport), string(cutoverJournalConfig), string(cutoverJournalFinish)}}, nil
}
