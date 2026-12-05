package store

import (
	"bytes"
	"context"
	"reflect"
	"sort"
)

// The purpose-separated replay digest binds the complete preparation evidence.
// Artifact.SHA256 binds the canonical bytes including that digest. Neither is
// current authority, and an unreferenced file cannot replace this typed receipt.
type cutoverReplayPrepared struct {
	ReplayDigest string
	Artifact     cutoverVectorArtifactIdentity
}

func (j *cutoverJournal) advanceReplay(r cutoverReplayPrepared) error {
	s := &j.state
	if !s.Active || s.Manifest == nil || s.Direction != "" || s.Fence != nil || s.Target != nil || s.Replay != nil ||
		!cutoverJournalDigest(r.ReplayDigest) || r.ReplayDigest != s.Manifest.ReplayDigest ||
		!cutoverReplayArtifactName(r.Artifact.Name) || !validCutoverStoredArtifact(r.Artifact) {
		return errCutoverJournalState
	}
	s.Replay = &r
	return nil
}

func cutoverReplayManifest(d CutoverReplayData) cutoverJournalManifest {
	m := cutoverJournalManifest{RunID: d.Request.Run.ID, TargetPath: d.Request.Target.Path, TargetCoreID: d.Request.Target.CoreID,
		MappingDigest: d.Digests.Mapping, AdoptionDigest: d.Digests.Adoption, PolicyDigest: d.Digests.Policy, ConfigPlanDigest: d.Digests.Config, ReplayDigest: d.ReplayDigest}
	for _, input := range d.Inputs {
		s := cutoverJournalSource{SourceID: input.SourceID, Fingerprint: input.Fingerprint, Source: cutoverFenceSource{Path: input.Path}}
		for i, f := range input.Files {
			s.Source.Files[i] = cutoverFile{Present: f.Present, Bytes: f.Bytes, SHA256: f.SHA256}
		}
		m.Sources = append(m.Sources, s)
	}
	for _, config := range d.Configs {
		m.ConfigPaths = append(m.ConfigPaths, config.ConfigPath)
	}
	sort.Strings(m.ConfigPaths)
	return m
}

// PrepareReplay must run under held fresh manifest/begin authority, before
// fencing. The supplied bundle stays inert: this method checks its exact binding,
// admits semantic fields/configs and persists bytes before recording their inode.
// Retrying after a durable prepared record verifies the same artifact, never
// adopts an orphan or creates replacement evidence.
func (j *cutoverJournal) PrepareReplay(ctx context.Context, proposed *CutoverReplayBundle, authorize cutoverJournalAuthorization) error {
	d, raw, err := freezeCutoverReplayBundle(ctx, proposed)
	if err != nil {
		return err
	}
	ctx, done, err := j.enter(ctx)
	if err != nil {
		return err
	}
	defer done()
	manifest := cutoverReplayManifest(d)
	if !j.state.Active || j.state.Direction != "" || j.state.Fence != nil || j.state.Manifest == nil || !reflect.DeepEqual(manifest, *j.state.Manifest) {
		return errCutoverJournalState
	}
	if err = j.authorize(ctx, cutoverJournalBegin, authorize); err != nil {
		return err
	}
	if err = admitCutoverReplayData(ctx, d, j.admit); err != nil {
		return err
	}
	if j.state.Replay != nil {
		return j.matchPreparedReplay(ctx, raw)
	}
	id, err := publishCutoverReplayArtifact(ctx, j.disk, raw, cutoverDigest(raw))
	if err != nil {
		// A partial/unreferenced file may exist. Reopen to rescan the bounded
		// namespace; do not continue using ambiguous I/O state.
		j.poisoned = true
		return err
	}
	receipt := cutoverReplayPrepared{ReplayDigest: d.ReplayDigest, Artifact: id}
	return j.appendChecked(ctx, cutoverJournalRecord{Kind: "replay_prepared", RunID: manifest.RunID, Replay: &receipt}, func(c context.Context) error {
		stored, err := readCutoverReplayArtifact(c, j.disk, id)
		if err != nil || !bytes.Equal(stored, raw) {
			if err != nil {
				return err
			}
			return errCutoverJournalUnsafe
		}
		return c.Err()
	})
}

// ValidateReplay requires a freshly authorized action even for a completed run.
// Public composition performs this check before rebuilding plans or invoking any
// mutation. Rollback authenticates the supplied bundle against the manifest but
// restores flags using durable per-node receipts even if the artifact was lost.
func (j *cutoverJournal) ValidateReplay(ctx context.Context, proposed *CutoverReplayBundle, action cutoverJournalAction, authorize cutoverJournalAuthorization) error {
	d, raw, err := freezeCutoverReplayBundle(ctx, proposed)
	if err != nil {
		return err
	}
	ctx, done, err := j.enter(ctx)
	if err != nil {
		return err
	}
	defer done()
	if j.state.Manifest == nil || !reflect.DeepEqual(cutoverReplayManifest(d), *j.state.Manifest) {
		return errCutoverJournalState
	}
	if action == cutoverJournalRollback && j.state.Direction == "target_admission_started" {
		return errCutoverJournalState
	}
	switch action {
	case cutoverJournalBegin, cutoverJournalFence, cutoverJournalRollback, cutoverJournalBootstrap, cutoverJournalImport, cutoverJournalConfig, cutoverJournalFinish:
	default:
		return errCutoverJournalState
	}
	if err = j.authorize(ctx, action, authorize); err != nil {
		return err
	}
	if err = admitCutoverReplayData(ctx, d, j.admit); err != nil {
		return err
	}
	if action == cutoverJournalRollback {
		return ctx.Err()
	}
	return j.matchPreparedReplay(ctx, raw)
}

func (j *cutoverJournal) matchPreparedReplay(ctx context.Context, raw []byte) error {
	if j.state.Manifest == nil || j.state.Replay == nil || j.state.Replay.ReplayDigest != j.state.Manifest.ReplayDigest {
		return errCutoverJournalState
	}
	stored, err := readCutoverReplayArtifact(ctx, j.disk, j.state.Replay.Artifact)
	if err != nil {
		return err
	}
	if !bytes.Equal(stored, raw) {
		return errCutoverJournalState
	}
	return ctx.Err()
}

func (j *cutoverJournal) verifyPreparedReplay(ctx context.Context) error {
	if j.state.Manifest == nil {
		return errCutoverJournalState
	}
	if j.state.Manifest.ReplayDigest == "" {
		return ctx.Err() // historical private primitive; forbidden by public apply
	}
	if j.state.Replay == nil || j.state.Replay.ReplayDigest != j.state.Manifest.ReplayDigest {
		return errCutoverJournalState
	}
	_, err := readCutoverReplayArtifact(ctx, j.disk, j.state.Replay.Artifact)
	return err
}
