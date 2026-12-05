//go:build linux && amd64

package store

import (
	"bytes"
	"context"
	"database/sql"
	"os"
	"path/filepath"

	"github.com/ajadi/quipu3/internal/embed"
	"github.com/ajadi/quipu3/internal/scopepolicy"
)

const cutoverProductionJournalRoot = "/var/lib/quipu/cutover"

// Cutover apply is deliberately bound to the administrator-provisioned local
// coordinator and the ordinary Core owner namespace. The retained bundle is
// evidence, never a substitute for current inventory and action grants.
func ApplyCutover(ctx context.Context, replay *CutoverReplayBundle, admission scopepolicy.Admission, adapters map[int64]embed.Adapter) error {
	e, err := productionCutoverExecutor()
	if err != nil {
		return err
	}
	return e.apply(ctx, replay, admission, adapters)
}

func ResumeCutover(ctx context.Context, replay *CutoverReplayBundle, admission scopepolicy.Admission, adapters map[int64]embed.Adapter) error {
	e, err := productionCutoverExecutor()
	if err != nil {
		return err
	}
	return e.resume(ctx, replay, admission, adapters)
}

func RollbackCutover(ctx context.Context, replay *CutoverReplayBundle, admission scopepolicy.Admission) error {
	e, err := productionCutoverExecutor()
	if err != nil {
		return err
	}
	return e.rollback(ctx, replay, admission)
}

type cutoverExecutor struct {
	journalRoot string
	ownerRoot   string
	authority   cutoverAuthoritySource
	prepare     func(context.Context, CutoverPrepareRequest, scopepolicy.Admission) (CutoverPreparation, error)
}

func productionCutoverExecutor() (cutoverExecutor, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return cutoverExecutor{}, errCutoverAuthority
	}
	return cutoverExecutor{cutoverProductionJournalRoot, filepath.Join(home, ".quipu3", "owners"), localCutoverAuthoritySource(), PrepareCutover}, nil
}

func (e cutoverExecutor) preflight(ctx context.Context, d CutoverReplayData, replay *CutoverReplayBundle, admission scopepolicy.Admission) error {
	if e.prepare == nil {
		return errCutoverAuthority
	}
	ready, err := e.prepare(ctx, d.Request, admission)
	if err != nil {
		return err
	}
	if !ready.Ready || ready.Replay == nil {
		return errCutoverJournalState
	}
	got, err := ready.Replay.MarshalJSON()
	if err != nil {
		return err
	}
	want, err := replay.MarshalJSON()
	if err != nil {
		return err
	}
	if !bytes.Equal(got, want) {
		return errCutoverJournalState
	}
	return ctx.Err()
}

func (e cutoverExecutor) spec(manifest cutoverJournalManifest) cutoverJournalSpec {
	spec := cutoverJournalSpec{Root: e.journalRoot, TargetPath: manifest.TargetPath, ConfigPaths: append([]string(nil), manifest.ConfigPaths...)}
	for _, source := range manifest.Sources {
		spec.SourcePaths = append(spec.SourcePaths, source.Source.Path)
	}
	return spec
}

func cutoverExecutionVerify(ctx context.Context, action cutoverJournalAction, state cutoverJournalView) error {
	if state.Manifest == nil || state.Direction == "rollback_selected" && action != cutoverJournalRollback {
		return errCutoverJournalState
	}
	switch action {
	case cutoverJournalBegin:
		// Begin constructs an inactive proposed view; replay validation may also
		// reopen an active or completed run with the same frozen manifest.
	case cutoverJournalFence:
		if !state.Active || state.Direction != "" || state.Replay == nil || state.Fence != nil {
			return errCutoverJournalState
		}
	case cutoverJournalRollback:
		if !state.Active || state.Direction == "target_admission_started" {
			return errCutoverJournalState
		}
	case cutoverJournalBootstrap, cutoverJournalImport, cutoverJournalConfig, cutoverJournalFinish:
		if !state.Active || state.Fence == nil || !state.Fence.Complete || state.Fence.RollbackStarted {
			return errCutoverJournalState
		}
	default:
		return errCutoverJournalState
	}
	return ctx.Err()
}

func (e cutoverExecutor) action(ctx context.Context, manifest cutoverJournalManifest, action cutoverJournalAction, use func(context.Context, cutoverJournalAuthorization) error) error {
	return withAuthorizedCutoverOperation(ctx, e.authority, manifest, action, cutoverExecutionVerify, use)
}

func (e cutoverExecutor) openValidated(ctx context.Context, replay *CutoverReplayBundle, d CutoverReplayData, admission scopepolicy.Admission, action cutoverJournalAction) (*cutoverJournal, cutoverJournalView, error) {
	manifest := cutoverReplayManifest(d)
	var j *cutoverJournal
	var state cutoverJournalView
	err := e.action(ctx, manifest, action, func(c context.Context, authorize cutoverJournalAuthorization) error {
		var err error
		j, err = openCutoverJournal(c, e.spec(manifest), cutoverPrepareAdmission(admission))
		if err != nil {
			return err
		}
		if err = j.ValidateReplay(c, replay, action, authorize); err != nil {
			return err
		}
		state, err = j.State(c)
		return err
	})
	if err != nil && j != nil {
		_ = j.Close()
		j = nil
	}
	return j, state, err
}

func (e cutoverExecutor) apply(ctx context.Context, replay *CutoverReplayBundle, admission scopepolicy.Admission, adapters map[int64]embed.Adapter) error {
	d, _, err := freezeCutoverReplayBundle(ctx, replay)
	if err != nil {
		return err
	}
	if admission == nil || e.authority == nil {
		return errCutoverAuthority
	}
	// A target path can only be reused through the journal-bound resume path.
	// In particular, a completed run must not require the old pre-fence
	// inventory grant when apply is repeated after serving edits.
	if _, statErr := os.Lstat(d.Request.Target.Path); statErr == nil {
		return e.resume(ctx, replay, admission, adapters)
	} else if !os.IsNotExist(statErr) {
		return errCutoverTarget
	}
	if err = precheckCutoverExecutionAdapters(d, adapters); err != nil {
		return err
	}
	if err = e.preflight(ctx, d, replay, admission); err != nil {
		return err
	}
	manifest := cutoverReplayManifest(d)
	var j *cutoverJournal
	err = e.action(ctx, manifest, cutoverJournalBegin, func(c context.Context, authorize cutoverJournalAuthorization) error {
		var openErr error
		j, openErr = openCutoverJournal(c, e.spec(manifest), cutoverPrepareAdmission(admission))
		if openErr != nil {
			return openErr
		}
		return j.Begin(c, manifest, authorize)
	})
	if j != nil {
		defer j.Close()
	}
	if err != nil {
		return err
	}
	if err = e.action(ctx, manifest, cutoverJournalBegin, func(c context.Context, authorize cutoverJournalAuthorization) error {
		return j.PrepareReplay(c, replay, authorize)
	}); err != nil {
		return err
	}
	if err = e.action(ctx, manifest, cutoverJournalFence, func(c context.Context, authorize cutoverJournalAuthorization) error {
		return j.FenceSources(c, authorize)
	}); err != nil {
		return err
	}
	return e.resumeFenced(ctx, j, replay, d, admission, adapters)
}

func (e cutoverExecutor) resume(ctx context.Context, replay *CutoverReplayBundle, admission scopepolicy.Admission, adapters map[int64]embed.Adapter) error {
	d, _, err := freezeCutoverReplayBundle(ctx, replay)
	if err != nil {
		return err
	}
	if admission == nil || e.authority == nil {
		return errCutoverAuthority
	}
	j, state, err := e.openValidated(ctx, replay, d, admission, cutoverJournalBegin)
	if err != nil {
		return err
	}
	defer j.Close()
	if state.Direction == "rollback_selected" || state.Fence != nil && (!state.Fence.Complete || state.Fence.RollbackStarted) {
		return errCutoverJournalState
	}
	if state.Fence == nil {
		if state.Direction != "" || state.Replay == nil {
			return errCutoverJournalState
		}
		if err = precheckCutoverExecutionAdapters(d, adapters); err != nil {
			return err
		}
		if err = e.preflight(ctx, d, replay, admission); err != nil {
			return err
		}
		manifest := cutoverReplayManifest(d)
		if err = e.action(ctx, manifest, cutoverJournalFence, func(c context.Context, authorize cutoverJournalAuthorization) error {
			return j.FenceSources(c, authorize)
		}); err != nil {
			return err
		}
	}
	return e.resumeFenced(ctx, j, replay, d, admission, adapters)
}

// Check obvious missing or mismatched model input before the first source
// fence. The fenced replay still rederives the plan and checks its actual
// generations; a sealed vector artifact needs no adapters on resume.
func precheckCutoverExecutionAdapters(d CutoverReplayData, adapters map[int64]embed.Adapter) error {
	p := &cutoverVectorPlan{generations: make([]cutoverVectorGeneration, 0, len(d.Generations))}
	for _, g := range d.Generations {
		p.generations = append(p.generations, cutoverVectorGeneration{ID: g.ID, Identity: g.Identity})
	}
	private := make(map[int64]cutoverVectorAdapter, len(adapters))
	for id, adapter := range adapters {
		private[id] = adapter
	}
	_, err := bindCutoverVectorAdapters(p, private)
	return err
}

func (e cutoverExecutor) resumeFenced(ctx context.Context, j *cutoverJournal, replay *CutoverReplayBundle, d CutoverReplayData, admission scopepolicy.Admission, adapters map[int64]embed.Adapter) error {
	manifest := cutoverReplayManifest(d)
	var plans cutoverReplayPlans
	var state cutoverJournalView
	if err := e.action(ctx, manifest, cutoverJournalBegin, func(c context.Context, authorize cutoverJournalAuthorization) error {
		if err := j.ValidateReplay(c, replay, cutoverJournalBegin, authorize); err != nil {
			return err
		}
		var err error
		state, err = j.State(c)
		if err != nil {
			return err
		}
		if state.Fence == nil || !state.Fence.Complete || state.Fence.RollbackStarted || state.Direction == "rollback_selected" {
			return errCutoverJournalState
		}
		plans, err = rederiveCutoverFencedReplay(c, *state.Fence, replay, cutoverPrepareAdmission(admission))
		return err
	}); err != nil {
		return err
	}
	if !state.Active {
		return j.ReplayCompleted(ctx, e.ownerRoot, plans.vectorPlan, *plans.configPlan, e.authority)
	}
	privateAdapters := make(map[int64]cutoverVectorAdapter, len(adapters))
	for id, adapter := range adapters {
		privateAdapters[id] = adapter
	}
	if state.Vectors == nil {
		if _, err := bindCutoverVectorAdapters(plans.vectorPlan, privateAdapters); err != nil {
			return err
		}
	}
	var target *cutoverTarget
	if err := e.action(ctx, manifest, cutoverJournalBootstrap, func(c context.Context, authorize cutoverJournalAuthorization) error {
		var err error
		target, err = j.OpenTarget(c, e.ownerRoot, authorize)
		return err
	}); err != nil {
		return err
	}
	defer target.Close()
	if err := e.action(ctx, manifest, cutoverJournalBootstrap, func(c context.Context, authorize cutoverJournalAuthorization) error {
		return j.TargetDBAction(c, target, cutoverJournalBootstrap, authorize, func(c context.Context, db *sql.DB, state cutoverJournalView) error {
			var app, version int
			if err := db.QueryRowContext(c, "PRAGMA application_id").Scan(&app); err != nil {
				return errCutoverTarget
			}
			if err := db.QueryRowContext(c, "PRAGMA user_version").Scan(&version); err != nil {
				return errCutoverTarget
			}
			if app == 0 && version == 0 {
				return bootstrapCutoverSchema(c, db, state.Manifest.TargetCoreID, cutoverPrepareAdmission(admission))
			}
			return validateCutoverTargetSchema(c, db, state.Manifest.TargetCoreID)
		})
	}); err != nil {
		return err
	}
	if err := e.action(ctx, manifest, cutoverJournalImport, func(c context.Context, authorize cutoverJournalAuthorization) error {
		return j.TargetDBAction(c, target, cutoverJournalImport, authorize, func(c context.Context, db *sql.DB, _ cutoverJournalView) error {
			tx, err := db.BeginTx(c, nil)
			if err != nil {
				return err
			}
			defer tx.Rollback()
			if _, err = importCutoverWithPolicy(c, tx, plans.importPlan, plans.policyWrite, cutoverPrepareAdmission(admission)); err != nil {
				return err
			}
			return tx.Commit()
		})
	}); err != nil {
		return err
	}
	if err := e.action(ctx, manifest, cutoverJournalImport, func(c context.Context, authorize cutoverJournalAuthorization) error {
		_, err := j.WriteVectors(c, target, plans.vectorPlan, privateAdapters, authorize)
		return err
	}); err != nil {
		return err
	}
	return j.ActivateTarget(ctx, target, plans.vectorPlan, *plans.configPlan, e.authority)
}

func (e cutoverExecutor) rollback(ctx context.Context, replay *CutoverReplayBundle, admission scopepolicy.Admission) error {
	d, _, err := freezeCutoverReplayBundle(ctx, replay)
	if err != nil {
		return err
	}
	if admission == nil || e.authority == nil {
		return errCutoverAuthority
	}
	j, _, err := e.openValidated(ctx, replay, d, admission, cutoverJournalRollback)
	if err != nil {
		return err
	}
	defer j.Close()
	return e.action(ctx, cutoverReplayManifest(d), cutoverJournalRollback, func(c context.Context, authorize cutoverJournalAuthorization) error {
		return j.RollbackSources(c, authorize)
	})
}
