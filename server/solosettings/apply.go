package solosettings

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"time"

	"github.com/ajadi/quipu3/internal/domain"
	"github.com/ajadi/quipu3/internal/store"
	"github.com/ajadi/quipu3/server/remoteconn"
	"github.com/ajadi/quipu3/server/setup"
)

// Start returns only after the selected installation is serving HTTPS. Stop
// waits for its listener and SQLite lease to close. Both identify the actual
// owned process; neither may terminate an unrelated process.
type Controller interface {
	Start(context.Context, string, string) error
	Stop(context.Context, string, string) error
	IsRunning(context.Context, string, string) (bool, error)
	SetAutostart(string, string, bool) error
}

type transition struct {
	Before, After Config
	WasRunning    bool
}

func (t transition) sameEndpoint() bool {
	return t.Before.Mode == t.After.Mode && (t.Before.Mode == "local" || (t.Before.Listen == t.After.Listen && t.Before.Peer == t.After.Peer && t.Before.Port == t.After.Port))
}

func settingsLock() (*os.File, error) {
	root, err := store.LocalOwnerRoot()
	if err != nil {
		return nil, err
	}
	path := filepath.Join(root, "solo-colleague-settings.lock")
	if info, e := os.Lstat(path); e == nil && !info.Mode().IsRegular() {
		return nil, errors.New("settings lock is not a regular file")
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return nil, err
	}
	if err = lockFile(f); err != nil {
		f.Close()
		return nil, errors.New("another settings operation is in progress")
	}
	return f, nil
}

func pending(current Config, b binding) (transition, bool, error) {
	var tx transition
	path := filepath.Join(current.Data, pendingFile)
	if _, e := os.Lstat(path); errors.Is(e, os.ErrNotExist) {
		return tx, false, nil
	}
	raw, e := remoteconn.SecureRead(path, 65536)
	if e != nil || domain.DecodeExactJSON(raw, &tx, 65536) != nil || validateSaved(tx.Before, b) != nil || validateSaved(tx.After, b) != nil ||
		tx.Before.CoreID != tx.After.CoreID || tx.Before.ProjectID != tx.After.ProjectID || (current != tx.Before && current != tx.After) {
		return transition{}, false, errors.New("interrupted settings transaction does not match the installation")
	}
	return tx, true, nil
}

func setRuntime(ctx context.Context, host Controller, program string, c Config) error {
	if c.Mode == "shared" {
		if err := host.Start(ctx, program, c.Data); err != nil {
			return err
		}
	}
	return host.SetAutostart(program, c.Data, c.Autostart)
}

func restore(ctx context.Context, host Controller, program string, tx transition) error {
	// Stop before changing the authoritative config the process will resolve.
	if !tx.sameEndpoint() && (tx.After.Mode == "shared" || tx.Before.Mode == "shared") {
		if err := host.Stop(ctx, program, tx.Before.Data); err != nil {
			return err
		}
	}
	if err := publish(filepath.Join(tx.Before.Data, settingsFile), tx.Before, true); err != nil {
		return err
	}
	if !tx.WasRunning && (tx.Before.Mode == "shared" || tx.After.Mode == "shared") {
		if err := host.Stop(ctx, program, tx.Before.Data); err != nil {
			return err
		}
	}
	if err := reconcileRuntime(ctx, host, program, tx.Before, tx.WasRunning); err != nil {
		return err
	}
	return os.Remove(filepath.Join(tx.Before.Data, pendingFile))
}

func reconcileRuntime(ctx context.Context, host Controller, program string, c Config, start bool) error {
	if start {
		return setRuntime(ctx, host, program, c)
	}
	return host.SetAutostart(program, c.Data, c.Autostart)
}

// Apply holds a process lock while switching a single bound data directory.
// A crash leaves a durable before/after pair. The next Apply recovers the
// original process/startup settings before accepting another change.
func Apply(ctx context.Context, program, data string, options Options, host Controller) (Config, error) {
	return apply(ctx, program, data, options, host, nil, false)
}

// SetStartAtSignIn changes the shortcut preference without implicitly
// starting a manually stopped shared host. Refuse stale concurrent edits.
func SetStartAtSignIn(ctx context.Context, program, data string, on bool, host Controller) error {
	c, e := Read(data)
	if e != nil {
		return e
	}
	if c.Mode != "shared" {
		return errors.New("sign-in startup requires shared mode")
	}
	o := c.Options
	o.Autostart = on
	_, e = apply(ctx, program, data, o, host, &c, true)
	return e
}

func apply(ctx context.Context, program, data string, options Options, host Controller, expected *Config, startupOnly bool) (Config, error) {
	if host == nil || !filepath.IsAbs(program) {
		return Config{}, errors.New("an installed program and host controller are required")
	}
	data, err := cleanRoot(data)
	if err != nil {
		return Config{}, err
	}
	if err = validOptions(options); err != nil {
		return Config{}, err
	}
	// Refuse unknown locations before creating a settings lock or any file.
	if _, _, _, err = inspect(data); err != nil {
		return Config{}, err
	}
	lock, err := settingsLock()
	if err != nil {
		return Config{}, err
	}
	defer lock.Close()
	current, b, configured, err := inspect(data)
	if err != nil {
		return Config{}, err
	}
	if expected != nil && current != *expected {
		return Config{}, errors.New("settings changed concurrently; reload before applying")
	}
	if !configured {
		current, err = claim(ctx, data, b)
		if err != nil {
			return Config{}, err
		}
		b = binding{schema, current.Data, current.Principal, current.InstallID}
	}
	if sealed, e := checkSeal(current); e != nil {
		return Config{}, e
	} else if !sealed {
		if e = publish(filepath.Join(data, projectFile), projectSeal{current.InstallID, current.CoreID, current.ProjectID}, false); e != nil {
			return Config{}, e
		}
	}
	if err = checkRegistration(ctx, current); err != nil {
		return Config{}, err
	}
	tx, found, err := pending(current, b)
	if err != nil {
		return Config{}, err
	}
	if found {
		if err = restore(ctx, host, program, tx); err != nil {
			return Config{}, err
		}
		current = tx.Before
		if expected != nil && *expected != current {
			return Config{}, errors.New("interrupted settings restored; reload before applying")
		}
	}
	next := current
	next.Options = options
	if current == next {
		if next.Mode == "shared" {
			if startupOnly {
				return next, host.SetAutostart(program, data, next.Autostart)
			}
			return next, setRuntime(ctx, host, program, next)
		}
		return next, nil
	}
	if next.Mode == "shared" {
		if current.Mode == "shared" && current.Peer == next.Peer && current.Listen == next.Listen {
			if err = setup.VerifySoloOrigin(current.ownerRoot(), current.Listen, current.Peer, current.Port); err != nil {
				return Config{}, err
			}
		}
		if _, _, err = setup.BoundSoloListener(ctx, next.ownerRoot(), next.CoreID, next.ProjectID, next.Listen, next.Peer, next.Port); err != nil {
			return Config{}, err
		}
	}
	if err = backup(data, current); err != nil {
		return Config{}, err
	}
	tx = transition{Before: current, After: next}
	if current.Mode == "shared" {
		tx.WasRunning, err = host.IsRunning(ctx, program, data)
		if err != nil {
			return Config{}, err
		}
	}
	intent := filepath.Join(data, pendingFile)
	if err = publish(intent, tx, false); err != nil {
		return Config{}, err
	}
	if current.Mode == "shared" && !tx.sameEndpoint() {
		err = host.Stop(ctx, program, data)
	}
	if err == nil {
		err = publish(filepath.Join(data, settingsFile), next, true)
	}
	// A direct host start can race the pre-stop while the previous shared
	// configuration is still visible. Once local is committed, no new host
	// can load it. Drain any host which started between those two operations.
	if err == nil && current.Mode == "shared" && next.Mode == "local" {
		err = host.Stop(ctx, program, data)
	}
	if err == nil {
		err = reconcileRuntime(ctx, host, program, next, !tx.sameEndpoint() || tx.WasRunning)
	}
	if err == nil {
		err = os.Remove(intent)
	}
	if err != nil {
		// A timed-out request still gets a bounded opportunity to put the old
		// runtime back. Retain the journal if recovery itself is interrupted.
		recovery, cancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
		defer cancel()
		return Config{}, errors.Join(err, restore(recovery, host, program, tx))
	}
	return next, nil
}
