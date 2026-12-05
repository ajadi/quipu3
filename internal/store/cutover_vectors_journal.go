package store

import (
	"context"
	"database/sql"
	"encoding/json"
)

// These typed receipts bind the retained artifact to the exact frozen import
// and target inode. They are progress evidence, never current authority.
type cutoverVectorJournalEvent struct {
	Kind                     string
	PlanDigest, BatchDigest  string
	Artifact                 cutoverVectorArtifactIdentity
	Rows                     int
	TargetPath, TargetCoreID string
	TargetFile               cutoverTargetIdentity
}

type cutoverVectorJournalState struct {
	Prepared  cutoverVectorJournalEvent
	Committed bool
}

type cutoverVectorJournalResult struct {
	PlanDigest, BatchDigest string
	Rows                    int
	Replayed                bool
}

func (j *cutoverJournal) advanceVectors(event cutoverVectorJournalEvent) error {
	s := &j.state
	if !s.Active || s.Direction != "target_admission_started" || s.Manifest == nil || s.Fence == nil || !s.Fence.Complete || s.Fence.RollbackStarted ||
		s.Target == nil || !s.Target.Published || !s.Target.SQLiteStarted || event.TargetPath != s.Manifest.TargetPath || event.TargetCoreID != s.Manifest.TargetCoreID ||
		event.TargetFile != s.Target.Intent.File || !cutoverHashValid(event.PlanDigest) || !cutoverHashValid(event.BatchDigest) ||
		!validCutoverVectorArtifact(event.Artifact) || event.Artifact.SHA256 != event.BatchDigest || event.Rows < 0 || event.Rows > cutoverMaxRows || len(s.Configs) != 0 {
		return errCutoverJournalState
	}
	switch event.Kind {
	case "prepared":
		if s.Vectors != nil {
			return errCutoverJournalState
		}
		s.Vectors = &cutoverVectorJournalState{Prepared: event}
	case "committed":
		if s.Vectors == nil || s.Vectors.Committed {
			return errCutoverJournalState
		}
		want := s.Vectors.Prepared
		want.Kind = "committed"
		if want != event {
			return errCutoverJournalState
		}
		s.Vectors.Committed = true
	default:
		return errCutoverJournalState
	}
	return nil
}

// Bind current-run native inputs too: a retained plan must describe the exact
// source snapshots already fenced by the manifest, including all aliases. Raw
// paths are bound by the manifest/fence; native receipts preserve file hashes.
func cutoverVectorJournalBinding(p *cutoverVectorPlan, s cutoverJournalView) error {
	if p == nil || s.Manifest == nil || s.Target == nil || p.importPlan.run.RunID != s.Manifest.RunID || p.importPlan.run.TargetCoreID != s.Manifest.TargetCoreID ||
		p.importPlan.adoptionDigest != s.Manifest.AdoptionDigest || p.importPlan.policyDigest != s.Manifest.PolicyDigest {
		return errCutoverJournalState
	}
	origins := make(map[string]string)
	for _, row := range p.importPlan.evidence {
		if row.Table == "cutover_origins" {
			origins[cutoverString(row, "origin_id")] = cutoverString(row, "fingerprint")
		}
	}
	sources := make(map[string]cutoverJournalSource, len(s.Manifest.Sources))
	for _, source := range s.Manifest.Sources {
		sources[source.SourceID] = source
	}
	for _, row := range p.importPlan.evidence {
		if row.Table != "cutover_inputs" || cutoverString(row, "run_id") != p.importPlan.run.RunID {
			continue
		}
		source, found := sources[cutoverString(row, "source_id")]
		files, err := json.Marshal(source.Source.Files)
		if !found || err != nil || string(files) != cutoverString(row, "file_manifest") || origins[cutoverString(row, "origin_id")] != source.Fingerprint {
			return errCutoverJournalState
		}
		delete(sources, source.SourceID)
	}
	if len(sources) != 0 {
		return errCutoverJournalState
	}
	if s.Vectors != nil {
		e := s.Vectors.Prepared
		if e.PlanDigest != p.digest || e.Rows != len(p.atoms)*len(p.generations) || e.TargetCoreID != s.Manifest.TargetCoreID || e.TargetPath != s.Manifest.TargetPath || e.TargetFile != s.Target.Intent.File {
			return errCutoverJournalState
		}
	} else if len(s.Configs) != 0 {
		return errCutoverJournalState
	}
	return nil
}

// WriteVectors owns one authorized target action. The complete admitted artifact
// and its prepared receipt are durable BEFORE the SQLite transaction. The native
// apply seal commits in that same transaction as the vectors. On recovery an
// existing exact seal permits later serving edits; adapters and mutable baseline
// validation are bypassed, but the prepared artifact is still authenticated.
// Config publication/terminal completion are separate coordinator gates.
func (j *cutoverJournal) WriteVectors(ctx context.Context, target *cutoverTarget, proposed *cutoverVectorPlan, proposedAdapters map[int64]cutoverVectorAdapter, authorize cutoverJournalAuthorization) (cutoverVectorJournalResult, error) {
	p, err := freezeCutoverVectorPlan(ctx, proposed)
	if err != nil {
		return cutoverVectorJournalResult{}, err
	}
	if len(proposedAdapters) > 256 {
		return cutoverVectorJournalResult{}, cutoverVectorConflict()
	}
	adapters := make(map[int64]cutoverVectorAdapter, len(proposedAdapters))
	for id, adapter := range proposedAdapters {
		adapters[id] = adapter
	}
	var result cutoverVectorJournalResult
	err = j.TargetDBAction(ctx, target, cutoverJournalImport, authorize, func(ctx context.Context, db *sql.DB, state cutoverJournalView) error {
		if err := cutoverVectorJournalBinding(p, state); err != nil {
			return err
		}
		if state.Vectors == nil {
			// Reject a seal without its prior prepared receipt. Never invent a
			// replacement artifact by regenerating potentially different output.
			tx, err := db.BeginTx(ctx, nil)
			if err != nil {
				return cutoverEvidenceWriteError(ctx)
			}
			sealed, err := readCutoverApplySeal(ctx, tx, p.importPlan)
			if err == nil && !sealed {
				err = validateCutoverVectorBaseline(ctx, tx, p)
			}
			_ = tx.Rollback()
			if err != nil {
				return err
			}
			if sealed {
				return errCutoverJournalState
			}
			batch, err := regenerateCutoverVectors(ctx, p, adapters, j.admit)
			if err != nil {
				return err
			}
			artifact, err := storeCutoverVectorArtifact(ctx, j.disk, p, batch, j.admit)
			if err != nil {
				return err
			}
			event := cutoverVectorJournalEvent{Kind: "prepared", PlanDigest: p.digest, BatchDigest: batch.digest, Artifact: artifact, Rows: len(batch.rows),
				TargetPath: state.Manifest.TargetPath, TargetCoreID: state.Manifest.TargetCoreID, TargetFile: state.Target.Intent.File}
			if err = j.append(ctx, cutoverJournalRecord{Kind: "vectors", RunID: p.importPlan.run.RunID, Vectors: &event}); err != nil {
				return err
			}
		}
		prepared := j.state.Vectors.Prepared
		// Read back the exact durable bytes on the first attempt as well as on
		// restart. No inference or artifact substitution is allowed after prepare.
		batch, err := loadCutoverVectorArtifact(ctx, j.disk, p, prepared.Artifact, j.admit)
		if err != nil || batch == nil || batch.digest != prepared.BatchDigest || len(batch.rows) != prepared.Rows {
			if err == nil {
				err = errCutoverJournalState
			}
			return err
		}
		tx, err := db.BeginTx(ctx, nil)
		if err != nil {
			return cutoverEvidenceWriteError(ctx)
		}
		defer tx.Rollback()
		sealed, err := readCutoverApplySeal(ctx, tx, p.importPlan)
		if err != nil {
			return err
		}
		if j.state.Vectors.Committed && !sealed {
			return errCutoverJournalState
		}
		if !sealed {
			if _, err = writeCutoverVectors(ctx, tx, p, batch, j.admit); err != nil {
				return err
			}
			if err = writeCutoverApplySeal(ctx, tx, p, batch, j.admit); err != nil {
				return err
			}
		}
		if err = tx.Commit(); err != nil {
			return cutoverEvidenceWriteError(ctx)
		}
		if !j.state.Vectors.Committed {
			event := prepared
			event.Kind = "committed"
			if err = j.append(ctx, cutoverJournalRecord{Kind: "vectors", RunID: p.importPlan.run.RunID, Vectors: &event}); err != nil {
				return err
			}
		}
		result = cutoverVectorJournalResult{p.digest, batch.digest, len(batch.rows), sealed}
		return ctx.Err()
	})
	if err != nil {
		return cutoverVectorJournalResult{}, err
	}
	return result, nil
}
