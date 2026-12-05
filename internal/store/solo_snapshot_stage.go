package store

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// Staging folders of snapshot work: the VACUUM INTO copy, the command record,
// the manifest and the staged copy of a publication across volumes are written into a
// private ".quipu-snapshot-NNN" folder beside the name they publish, then
// linked into place, so a failure never shows a half-written file; the scratch
// copy a verification checks lives in a ".quipu-verify-NNN" folder the same
// way. A process that is killed cannot run its deferred removal, and the
// folder holds a complete or partial copy of the memory (up to the 1 GiB
// snapshot cap).
//
// A live stage therefore holds an exclusive operating-system lock on its
// "live" file; the lock dies with the process, however it ends. Before it
// creates a stage, an operation removes the stages beside the same name whose
// lock it can take: nobody works in those. Only real folders named exactly as
// MkdirTemp names them and holding nothing but the files snapshot work
// writes are removed, contents first and the live file last; anything else
// stays. A folder with no "live" file is a
// stage of an earlier version or one whose creator died in the instant
// between creating the folder and its lock file; it is removed only after
// soloSnapshotStageGrace, which is far longer than any snapshot step (the
// owner channel alone bounds a request to 10 seconds).

const (
	soloSnapshotStageLive    = "live"
	soloSnapshotStageGrace   = time.Hour
	soloSnapshotStageEntries = 1024 // folders listed per sweep
	soloSnapshotStageRemoved = 16   // folders removed per sweep
)

// soloSnapshotStageKind names a family of stages: the folder prefix and the
// only file names its folders may hold.
type soloSnapshotStageKind struct {
	prefix string
	files  map[string]bool
}

var (
	soloSnapshotStages = soloSnapshotStageKind{".quipu-snapshot-", map[string]bool{soloSnapshotStageLive: true, "snapshot.db": true, "snapshot.db-journal": true, "snapshot.db-wal": true, "snapshot.db-shm": true, "record.json": true, "manifest.json": true}}
	soloVerifyStages   = soloSnapshotStageKind{".quipu-verify-", map[string]bool{soloSnapshotStageLive: true, "verify.db": true, "verify.db-journal": true, "verify.db-wal": true, "verify.db-shm": true}}
)

type soloSnapshotStage struct {
	dir  string
	live *os.File
}

// newSoloSnapshotStage removes dead stages in parent, then creates a private
// stage there whose live lock it holds until close.
func newSoloSnapshotStage(parent string, kind soloSnapshotStageKind) (*soloSnapshotStage, error) {
	soloSnapshotSweepStages(parent, kind)
	dir, err := os.MkdirTemp(parent, kind.prefix)
	if err != nil {
		return nil, err
	}
	stage := &soloSnapshotStage{dir: dir}
	if err = secureSnapshotDirectory(dir); err != nil {
		return nil, errors.Join(err, stage.close())
	}
	if stage.live, err = os.OpenFile(filepath.Join(dir, soloSnapshotStageLive), os.O_CREATE|os.O_EXCL|os.O_RDWR, 0o600); err != nil {
		return nil, errors.Join(err, stage.close())
	}
	locked, err := tryLockFile(stage.live)
	if err == nil && !locked {
		err = errors.New("a new snapshot stage is already locked")
	}
	if err != nil {
		return nil, errors.Join(err, stage.close())
	}
	return stage, nil
}

func (s *soloSnapshotStage) file(name string) string { return filepath.Join(s.dir, name) }

// close releases the lock and removes the stage with everything in it.
func (s *soloSnapshotStage) close() error {
	if s == nil || s.dir == "" {
		return nil
	}
	var err error
	if s.live != nil {
		err = errors.Join(unlockFile(s.live), s.live.Close())
		s.live = nil
	}
	err = errors.Join(err, soloSnapshotStageRemove(s.dir))
	s.dir = ""
	return err
}

// soloSnapshotStageRemove removes a stage's contents first and its live file
// last, so that a process killed part way through still leaves a stage the
// next sweep can prove dead.
func soloSnapshotStageRemove(dir string) error {
	entries, err := os.ReadDir(dir)
	for _, entry := range entries {
		if entry.Name() != soloSnapshotStageLive {
			err = errors.Join(err, os.RemoveAll(filepath.Join(dir, entry.Name())))
		}
	}
	return errors.Join(err, os.RemoveAll(dir))
}

// soloSnapshotSweepStages removes the dead stages in parent. It is best
// effort: whatever it cannot prove dead or cannot remove stays for the next
// operation.
func soloSnapshotSweepStages(parent string, kind soloSnapshotStageKind) {
	dir, err := os.Open(parent)
	if err != nil {
		return
	}
	entries, _ := dir.ReadDir(soloSnapshotStageEntries)
	_ = dir.Close()
	removed := 0
	for _, entry := range entries {
		name := entry.Name()
		digits := strings.TrimPrefix(name, kind.prefix)
		if removed == soloSnapshotStageRemoved || !strings.HasPrefix(name, kind.prefix) || digits == "" || strings.Trim(digits, "0123456789") != "" || !entry.IsDir() || entry.Type()&os.ModeSymlink != 0 {
			continue
		}
		path := filepath.Join(parent, name)
		if soloSnapshotStageDead(path, kind) && soloSnapshotStageRemove(path) == nil {
			removed++
		}
	}
}

// soloSnapshotStageDead reports whether path is a snapshot stage nobody works
// in. The probe's own lock is released before it returns.
func soloSnapshotStageDead(path string, kind soloSnapshotStageKind) bool {
	dir, err := os.Open(path)
	if err != nil {
		return false
	}
	entries, err := dir.ReadDir(len(kind.files) + 1)
	_ = dir.Close()
	if err != nil && !errors.Is(err, io.EOF) {
		return false
	}
	if len(entries) > len(kind.files) {
		return false
	}
	for _, e := range entries {
		if !kind.files[e.Name()] || !e.Type().IsRegular() {
			return false
		}
	}
	live, err := os.OpenFile(filepath.Join(path, soloSnapshotStageLive), os.O_RDWR, 0)
	if errors.Is(err, os.ErrNotExist) {
		info, e := os.Lstat(path)
		return e == nil && time.Since(info.ModTime()) > soloSnapshotStageGrace
	}
	if err != nil {
		return false
	}
	defer live.Close()
	locked, err := tryLockFile(live)
	if err != nil || !locked {
		return false
	}
	return unlockFile(live) == nil
}
