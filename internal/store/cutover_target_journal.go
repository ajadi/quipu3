package store

import (
	"context"
	"database/sql"
	"encoding/json"
)

// OpenTarget binds an offline SQLite handle to this coordinator, exact run and
// prebound Core ID. The trusted caller supplies the SAME fixed owner namespace
// as ordinary local ownership, keeps privileged writers quiescent, and closes
// the handle before closing the journal. This does not bootstrap or import.
func (j *cutoverJournal) OpenTarget(ctx context.Context, fixedOwnerRoot string, authorize cutoverJournalAuthorization) (_ *cutoverTarget, resultErr error) {
	ctx, done, err := j.enter(ctx)
	if err != nil {
		return nil, err
	}
	defer done()
	defer func() {
		if ctx.Err() != nil && resultErr != nil {
			resultErr = ctx.Err()
		}
	}()
	if !j.state.Active || j.state.Manifest == nil || j.state.Direction == "rollback_selected" || j.state.Fence == nil || !j.state.Fence.Complete {
		return nil, errCutoverJournalState
	}
	if err = j.authorize(ctx, cutoverJournalBootstrap, authorize); err != nil {
		return nil, err
	}
	if err = verifyCutoverFence(ctx, *j.state.Fence); err != nil {
		return nil, err
	}
	files, err := openCutoverTargetFiles(ctx, j.spec, *j.state.Manifest, fixedOwnerRoot, j.state.Target, j.targetAfterIO)
	if err != nil {
		return nil, err
	}
	target := &cutoverTarget{files: files, core: j.state.Manifest.TargetCoreID, journal: j, run: j.state.Manifest.RunID}
	ok := false
	defer func() {
		if !ok {
			_ = target.Close()
		}
	}()
	if j.state.Direction == "" {
		if err = j.append(ctx, cutoverJournalRecord{Kind: "target_admission_started", RunID: j.state.Manifest.RunID}); err != nil {
			return nil, err
		}
	}
	var changed bool
	target.state, changed, err = files.publish(ctx,
		func(ctx context.Context, raw json.RawMessage) error {
			if e := ctx.Err(); e != nil {
				return e
			}
			err := j.admit(ctx, append(json.RawMessage(nil), raw...))
			if e := ctx.Err(); e != nil {
				return e
			}
			return err
		},
		func(ctx context.Context, event cutoverTargetEvent) error {
			return j.append(ctx, cutoverJournalRecord{Kind: "target", RunID: j.state.Manifest.RunID, Target: &event})
		})
	if err != nil {
		if changed {
			j.poisoned = true
		}
		return nil, err
	}
	// Every attempted owner metadata write has already crossed the admission
	// barrier. Later ambiguity requires reload; no failure permits source rollback.
	if !target.state.SQLiteStarted {
		event := target.state.Intent
		event.Kind = "sqlite_open_started"
		if err = j.append(ctx, cutoverJournalRecord{Kind: "target", RunID: j.state.Manifest.RunID, Target: &event}); err != nil {
			j.poisoned = true
			return nil, err
		}
		target.state.SQLiteStarted = true
	}
	if j.targetAfterIO != nil {
		err = j.targetAfterIO("sqlite_open_started")
	}
	if err == nil {
		err = target.openDatabase(ctx, j.spec.TargetPath)
	}
	if err == nil && j.targetAfterIO != nil {
		err = j.targetAfterIO("sqlite_opened")
	}
	if err == nil {
		err = ctx.Err()
	}
	if err != nil {
		j.poisoned = true
		return nil, err
	}
	ok = true
	return target, nil
}

// TargetDBAction authorizes one bootstrap/import action while the coordinator,
// ordinary Core owner lock and exact target identity remain held. The callback
// must finish/rollback its transactions and must not retain the DB, spawn work,
// reenter the journal or race Close. Its admissions still govern every durable
// candidate. Fresh authorization must include current destination policy and
// actual target readiness; the stored journal is not authority or a completion
// proof. Unknown SQLite sidecars reject before the callback and after its return.
func (j *cutoverJournal) TargetDBAction(ctx context.Context, target *cutoverTarget, action cutoverJournalAction, authorize cutoverJournalAuthorization, mutate func(context.Context, *sql.DB, cutoverJournalView) error) (resultErr error) {
	ctx, done, err := j.enterOperation(ctx)
	if err != nil {
		return err
	}
	defer done()
	defer func() {
		if ctx.Err() != nil && resultErr != nil {
			resultErr = ctx.Err()
		}
	}()
	if action != cutoverJournalBootstrap && action != cutoverJournalImport || mutate == nil || target == nil || target.db == nil || target.files == nil || target.journal != j ||
		!j.state.Active || j.state.Manifest == nil || target.run != j.state.Manifest.RunID || target.core != j.state.Manifest.TargetCoreID || j.state.Direction != "target_admission_started" ||
		j.state.Target == nil || target.state != *j.state.Target || !target.state.SQLiteStarted || j.state.Fence == nil || !j.state.Fence.Complete {
		return errCutoverJournalState
	}
	if err = j.authorize(ctx, action, authorize); err != nil {
		return err
	}
	if err = verifyCutoverFence(ctx, *j.state.Fence); err != nil {
		return err
	}
	if err = target.files.check(ctx); err != nil {
		j.poisoned = true
		_ = target.Close()
		return err
	}
	if action == cutoverJournalImport {
		if err = validateCutoverTargetSchema(ctx, target.db, target.core); err != nil {
			j.poisoned = true
			_ = target.Close()
			return err
		}
	}
	err = mutate(ctx, target.db, cloneCutoverJournalView(j.state))
	if err == nil {
		err = target.files.check(ctx)
	}
	if err == nil {
		err = validateCutoverTargetSchema(ctx, target.db, target.core)
	}
	if err == nil {
		err = ctx.Err()
	}
	if err != nil {
		j.poisoned = true
		_ = target.Close() // SQLite is closed before owner release, even on error.
	}
	return err
}
