//go:build linux && amd64

package store

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"io"
	"path/filepath"
)

func (s *cutoverTargetLinuxFiles) openRecovery(ctx context.Context) error {
	name := filepath.Base(s.path) + "-journal"
	if cutoverTargetAbsent(s.parent, name) == nil {
		return nil
	}
	var err error
	s.rollbackJournal, err = cutoverTargetOpenFile(s.parent, name, false)
	if err != nil {
		return err
	}
	if err = s.lease(s.rollbackJournal); err != nil {
		return err
	}
	id, size, err := cutoverTargetFileIdentity(s.rollbackJournal, cutoverTargetMaxBytes)
	if err != nil || id.Device != s.parentID.Device || id == s.fileID {
		return errCutoverTarget
	}
	hot, err := cutoverTargetJournalShape(s.rollbackJournal, size)
	if err != nil {
		return err
	}
	r := &cutoverTargetRecovery{Journal: cutoverTargetRecoveryFile{Identity: id, Size: size}, Hot: hot}
	if hot {
		var pages [4]byte
		if _, err = s.rollbackJournal.ReadAt(pages[:], 16); err != nil {
			return errCutoverTarget
		}
		r.OriginalPages = binary.BigEndian.Uint32(pages[:])
	}
	r.Target.Identity, r.Target.Size, err = cutoverTargetFileIdentity(s.file, cutoverTargetMaxBytes)
	if err != nil || r.Target.Identity != s.fileID {
		return errCutoverTarget
	}
	r.Target.SHA256, err = cutoverTargetRecoveryHash(ctx, s.file, r.Target.Size)
	if err != nil {
		return err
	}
	r.Journal.SHA256, err = cutoverTargetRecoveryHash(ctx, s.rollbackJournal, size)
	if err != nil {
		return err
	}
	s.recovery = r
	return s.checkRecovery()
}

func (s *cutoverTargetLinuxFiles) checkRecovery() error {
	if s.recovery == nil {
		return nil
	}
	if s.rollbackJournal == nil || !s.final || !s.state.SQLiteStarted {
		return errCutoverTarget
	}
	id, size, err := cutoverTargetFileIdentity(s.rollbackJournal, cutoverTargetMaxBytes)
	if err != nil || id != s.recovery.Journal.Identity || size != s.recovery.Journal.Size ||
		cutoverTargetNamed(s.parent, filepath.Base(s.path)+"-journal", id) != nil {
		return errCutoverTarget
	}
	return nil
}

func (s *cutoverTargetLinuxFiles) recoveryInfo() *cutoverTargetRecovery {
	if s.recovery == nil {
		return nil
	}
	r := *s.recovery
	return &r
}

func (s *cutoverTargetLinuxFiles) admitRecovery(ctx context.Context, admit func(context.Context, json.RawMessage) error) error {
	if s.recovery == nil {
		return nil
	}
	// Metadata admission is restricted to recovery of this exact already
	// admitted target. It cannot authorize new rows or expand content rights.
	raw, err := json.Marshal(struct {
		Kind, RunID, CoreID, Path string
		Parent                    cutoverTargetIdentity
		Recovery                  cutoverTargetRecovery
	}{"cutover_target_recovery", s.run, s.core, s.path, s.parentID, *s.recovery})
	if err != nil {
		return errCutoverTarget
	}
	if err = admit(ctx, append(json.RawMessage(nil), raw...)); err != nil {
		return err
	}
	if err = s.check(ctx); err != nil {
		return err
	}
	for _, item := range []struct {
		file     io.ReaderAt
		expected cutoverTargetRecoveryFile
	}{{s.file, s.recovery.Target}, {s.rollbackJournal, s.recovery.Journal}} {
		hash, e := cutoverTargetRecoveryHash(ctx, item.file, item.expected.Size)
		if e != nil || hash != item.expected.SHA256 {
			return errCutoverTarget
		}
	}
	return s.check(ctx)
}

func (s *cutoverTargetLinuxFiles) finishRecovery(ctx context.Context) error {
	if s.recovery == nil || s.rollbackJournal == nil {
		return errCutoverTarget
	}
	if err := s.hook("recovery_sqlite"); err != nil {
		return err
	}
	if cutoverTargetAbsent(s.parent, filepath.Base(s.path)+"-journal") != nil {
		return errCutoverTarget
	}
	if !s.recovery.Hot {
		id, size, err := cutoverTargetFileIdentity(s.file, cutoverTargetMaxBytes)
		if err != nil || id != s.recovery.Target.Identity || size != s.recovery.Target.Size {
			return errCutoverTarget
		}
		hash, err := cutoverTargetRecoveryHash(ctx, s.file, size)
		if err != nil || hash != s.recovery.Target.SHA256 {
			return errCutoverTarget
		}
	}
	// SQLite synced restored pages before deleting its journal. Also make the
	// directory deletion durable before claiming that recovery is complete.
	if s.file.Sync() != nil || s.parent.Sync() != nil {
		return errCutoverTarget
	}
	if err := s.rollbackJournal.Close(); err != nil {
		return errCutoverTarget
	}
	s.rollbackJournal, s.recovery = nil, nil
	if err := s.hook("recovery_synced"); err != nil {
		return err
	}
	return s.check(ctx)
}
