package store

import (
	"context"
	"database/sql"
	"net/url"

	vec "github.com/asg017/sqlite-vec-go-bindings/cgo"
)

// ActivateTarget composes the private publication and terminal gates. The caller
// retains the exact target owner handle until this operation returns. Each action
// obtains fresh current authority; a successful config switch is not authority
// to finish. No mutable imported baseline is compared after the native seal.
func (j *cutoverJournal) ActivateTarget(ctx context.Context, target *cutoverTarget, proposed *cutoverVectorPlan, config cutoverConfigPlan, authority cutoverAuthoritySource) error {
	p, err := freezeCutoverVectorPlan(ctx, proposed)
	if err != nil {
		return err
	}
	state, err := j.State(ctx)
	if err != nil || !state.Active || state.Manifest == nil {
		if err != nil {
			return err
		}
		return errCutoverJournalState
	}
	config, err = validateCutoverPublishPlan(config, state)
	if err != nil {
		return err
	}
	verify := func(ctx context.Context, _ cutoverJournalAction, state cutoverJournalView) error {
		return j.checkActivationTarget(ctx, target, p, state)
	}
	if err = withAuthorizedCutoverOperation(ctx, authority, *state.Manifest, cutoverJournalConfig, verify,
		func(ctx context.Context, authorize cutoverJournalAuthorization) error {
			return j.publishConfigs(ctx, config, authorize, func(ctx context.Context) error {
				return j.checkActivationTarget(ctx, target, p, j.state)
			})
		}); err != nil {
		return err
	}
	return withAuthorizedCutoverOperation(ctx, authority, *state.Manifest, cutoverJournalFinish, verify,
		func(ctx context.Context, authorize cutoverJournalAuthorization) error {
			return j.finishActivation(ctx, target, p, config, authorize)
		})
}

// Called only under the journal gate and current authority. A protected journal
// commitment alone is insufficient: the exact owned database must also contain
// its immutable native seal. Later application writes are intentionally retained.
func (j *cutoverJournal) checkActivationTarget(ctx context.Context, target *cutoverTarget, p *cutoverVectorPlan, state cutoverJournalView) error {
	if state.Manifest == nil || state.Direction != "target_admission_started" || state.Fence == nil || !state.Fence.Complete || state.Fence.RollbackStarted ||
		state.Target == nil || !state.Target.Published || !state.Target.SQLiteStarted || state.Vectors == nil || !state.Vectors.Committed ||
		target == nil || target.db == nil || target.files == nil || target.journal != j || target.run != state.Manifest.RunID || target.core != state.Manifest.TargetCoreID || target.state != *state.Target {
		return errCutoverJournalState
	}
	if err := cutoverVectorJournalBinding(p, state); err != nil {
		return err
	}
	if err := target.files.check(ctx); err != nil {
		return err
	}
	tx, err := target.db.BeginTx(ctx, nil)
	if err != nil {
		return cutoverEvidenceWriteError(ctx)
	}
	defer tx.Rollback()
	sealed, err := readCutoverApplySeal(ctx, tx, p.importPlan)
	if err != nil {
		return err
	}
	if !sealed {
		return errCutoverJournalState
	}
	return target.files.check(ctx)
}

func (j *cutoverJournal) finishActivation(ctx context.Context, target *cutoverTarget, p *cutoverVectorPlan, config cutoverConfigPlan, authorize cutoverJournalAuthorization) error {
	ctx, done, err := j.enter(ctx)
	if err != nil {
		return err
	}
	defer done()
	if !j.state.Active || !cutoverConfigsComplete(j.state) {
		return errCutoverJournalState
	}
	if err = j.authorize(ctx, cutoverJournalFinish, authorize); err != nil {
		return err
	}
	if err = verifyCutoverFence(ctx, *j.state.Fence); err != nil {
		return err
	}
	config, err = validateCutoverPublishPlan(config, j.state)
	if err != nil {
		return err
	}
	// Opening a fully published plan verifies all current config identities and
	// bytes. Hold those leases through terminal admission and durable publication.
	publisher, err := openCutoverConfigPublisher(ctx, config, j.spec, j.state, nil)
	if err != nil {
		return err
	}
	defer publisher.close()
	return j.appendChecked(ctx, cutoverJournalRecord{Kind: "run_completed", RunID: j.state.Manifest.RunID}, func(ctx context.Context) error {
		if err := publisher.check(ctx); err != nil {
			return err
		}
		return j.checkActivationTarget(ctx, target, p, j.state)
	})
}

// ReplayCompleted verifies a historical completion and the current activation
// without writing the target, its owner receipt, journal or configs. The Core
// must be stopped and its target cleanly checkpointed: WAL/SHM or any rollback
// journal refuse unchanged. This is not live-WAL snapshot/recovery support.
// Existing protected namespaces and trusted/quiescent privileged actors remain
// required. The ordinary Core owner lock is retained throughout verification.
func (j *cutoverJournal) ReplayCompleted(ctx context.Context, fixedOwnerRoot string, proposed *cutoverVectorPlan, config cutoverConfigPlan, authority cutoverAuthoritySource) error {
	p, err := freezeCutoverVectorPlan(ctx, proposed)
	if err != nil {
		return err
	}
	state, err := j.State(ctx)
	if err != nil {
		return err
	}
	if state.Active || state.Manifest == nil || !cutoverConfigsComplete(state) || state.Target == nil || state.Vectors == nil || !state.Vectors.Committed {
		return errCutoverJournalState
	}
	config, err = validateCutoverPublishPlan(config, state)
	if err != nil {
		return err
	}
	return withAuthorizedCutoverOperation(ctx, authority, *state.Manifest, cutoverJournalFinish,
		func(ctx context.Context, _ cutoverJournalAction, actual cutoverJournalView) error {
			if actual.Active || !cutoverConfigsComplete(actual) || actual.Vectors == nil || !actual.Vectors.Committed {
				return errCutoverJournalState
			}
			return cutoverVectorJournalBinding(p, actual)
		}, func(ctx context.Context, authorize cutoverJournalAuthorization) error {
			ctx, done, err := j.enter(ctx)
			if err != nil {
				return err
			}
			defer done()
			if err = j.authorize(ctx, cutoverJournalFinish, authorize); err != nil {
				return err
			}
			if err = verifyCutoverFence(ctx, *j.state.Fence); err != nil {
				return err
			}
			files, err := openCutoverTargetFiles(ctx, j.spec, *j.state.Manifest, fixedOwnerRoot, j.state.Target, nil)
			if err != nil {
				return err
			}
			target := &cutoverTarget{files: files, state: *j.state.Target, core: j.state.Manifest.TargetCoreID, journal: j, run: j.state.Manifest.RunID}
			defer target.Close()
			size, err := files.size()
			if err != nil || size <= 0 || files.recoveryInfo() != nil {
				return errCutoverTarget
			}
			// Leases prove quiescence at open; the fixed owner lock and protected
			// privileged namespace then guard the lifetime, as with active targets.
			// Release the process signal slot before acquiring config leases.
			files.releaseLeases()
			registerVec.Do(vec.Auto)
			query := url.Values{"mode": {"ro"}, "immutable": {"1"}, "_query_only": {"on"}, "_foreign_keys": {"on"}, "_busy_timeout": {"50"}}
			target.db, err = sql.Open("sqlite3", sqliteFileURI(j.state.Manifest.TargetPath, query))
			if err != nil {
				return errCutoverTarget
			}
			target.db.SetMaxOpenConns(1)
			if err = j.checkActivationTarget(ctx, target, p, j.state); err != nil {
				return err
			}
			publisher, err := openCutoverConfigPublisher(ctx, config, j.spec, j.state, nil)
			if err != nil {
				return err
			}
			defer publisher.close()
			if err = publisher.check(ctx); err != nil {
				return err
			}
			return j.checkActivationTarget(ctx, target, p, j.state)
		})
}
