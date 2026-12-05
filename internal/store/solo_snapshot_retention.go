package store

import (
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/ajadi/quipu3/internal/domain"
)

// Retention of snapshot artifacts minted by the snapshot operation. The
// private artifact folder keeps the newest domain.SoloSnapshotRetained
// artifacts of this Core that are still in place; a successful mint removes
// older ones. A file is removed only when a readable record of this Core
// names it, no integrity job names its artifact ID, and its bytes and SHA-256
// still equal the record. Records stay, so a replay of a removed snapshot's
// command answers that its artifact was removed. Copies published elsewhere
// (quipu3 snapshot create --out) are the owner's files and are never touched.

// soloSnapshotRemovalLimit bounds the removals of one delivery.
const soloSnapshotRemovalLimit = 64

// soloSnapshotRecords returns the readable snapshot records of core in root,
// newest first. Unreadable or foreign records are skipped, never acted on.
func soloSnapshotRecords(root, core string) ([]soloSnapshotRecord, error) {
	dir, err := os.Open(root)
	if err != nil {
		return nil, err
	}
	entries, err := dir.ReadDir(soloIntegritySweepEntries + 1)
	if err = errors.Join(err, dir.Close()); err != nil && !errors.Is(err, io.EOF) {
		return nil, err
	}
	var records []soloSnapshotRecord
	for _, entry := range entries {
		command, ok := strings.CutPrefix(entry.Name(), "snapshot-")
		command, suffix := strings.CutSuffix(command, ".json")
		if !ok || !suffix || domain.ValidateSoloID(command) != nil || !entry.Type().IsRegular() {
			continue
		}
		r, found, err := readSoloSnapshotRecord(filepath.Join(root, entry.Name()))
		if err != nil || !found || r.CommandID != command || r.CoreID != core || r.Receipt.CommandID != command || domain.ValidateSoloID(r.Receipt.ArtifactID) != nil {
			continue
		}
		records = append(records, r)
	}
	sort.Slice(records, func(i, j int) bool {
		a, b := records[i].Receipt, records[j].Receipt
		return a.CreatedAt > b.CreatedAt || a.CreatedAt == b.CreatedAt && a.CommandID > b.CommandID
	})
	return records, nil
}

func soloSnapshotArtifactPresent(root string, r soloSnapshotRecord) bool {
	path, err := SoloSnapshotArtifactPath(root, r.Receipt.ArtifactID)
	if err != nil {
		return false
	}
	info, err := os.Lstat(path)
	return err == nil && info.Mode().IsRegular()
}

// soloSnapshotRetain removes the snapshot artifacts of this Core beyond the
// newest retained ones still in place and returns the removed artifact IDs.
// It is best effort: a file it cannot prove is a snapshot artifact of its
// record stays, and the caller's mint stands either way.
func (s *Store) soloSnapshotRetain(ctx context.Context, root string) []string {
	records, err := soloSnapshotRecords(root, s.identity)
	if err != nil {
		return nil
	}
	removed := []string{}
	kept := 0
	for _, r := range records {
		if ctx.Err() != nil || len(removed) == soloSnapshotRemovalLimit {
			break
		}
		if !soloSnapshotArtifactPresent(root, r) {
			continue
		}
		if kept < domain.SoloSnapshotRetained {
			kept++
			continue
		}
		var witness bool
		if err = s.db.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM solo_integrity_jobs WHERE artifact_id=?)`, r.Receipt.ArtifactID).Scan(&witness); err != nil || witness {
			continue
		}
		path, err := SoloSnapshotArtifactPath(root, r.Receipt.ArtifactID)
		if err != nil {
			continue
		}
		if soloSnapshotRemove(path, r.Receipt.Snapshot) == nil {
			if _, e := os.Lstat(path); errors.Is(e, os.ErrNotExist) {
				removed = append(removed, r.Receipt.ArtifactID)
			}
		}
	}
	return removed
}

// soloSnapshotSweepOrphans removes snapshot artifacts that no record names: a
// mint killed after it published its artifact and before it recorded its
// command leaves one, and nothing else would ever remove it. It runs under the
// snapshot lock and the exclusive owner lease, after the delivery recorded its
// own mint, so no mint of this Core is in flight. An artifact of an integrity
// job always has a job row (the row commits before the artifact is published);
// a file is removed only with no record and no job naming it and the header
// of a Quipu store. When any record in the folder cannot be read, nothing is
// removed: that record might name one. Best effort and bounded, like the
// retention sweep.
func (s *Store) soloSnapshotSweepOrphans(ctx context.Context, root string) {
	dir, err := os.Open(root)
	if err != nil {
		return
	}
	entries, err := dir.ReadDir(soloIntegritySweepEntries + 1)
	if err = errors.Join(err, dir.Close()); err != nil && !errors.Is(err, io.EOF) || len(entries) > soloIntegritySweepEntries {
		return
	}
	named := map[string]bool{}
	for _, entry := range entries {
		command, ok := strings.CutPrefix(entry.Name(), "snapshot-")
		command, suffix := strings.CutSuffix(command, ".json")
		if !ok || !suffix || !entry.Type().IsRegular() {
			continue
		}
		r, found, err := readSoloSnapshotRecord(filepath.Join(root, entry.Name()))
		if err != nil || !found {
			return
		}
		named[r.Receipt.ArtifactID] = true
	}
	removed := 0
	for _, entry := range entries {
		id, ok := strings.CutSuffix(entry.Name(), ".db")
		if ctx.Err() != nil || removed == soloSnapshotRemovalLimit {
			return
		}
		if !ok || named[id] || !entry.Type().IsRegular() || !soloIntegrityArtifactIDValid(id) {
			continue
		}
		var witness bool
		if err = s.db.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM solo_integrity_jobs WHERE artifact_id=?)`, id).Scan(&witness); err != nil || witness {
			continue
		}
		path := filepath.Join(root, entry.Name())
		info, err := os.Lstat(path)
		if err != nil || !info.Mode().IsRegular() {
			continue
		}
		if application, err := soloSnapshotHeader(path); err == nil && int64(application) == ApplicationID && soloIntegrityArtifactRemove(path, info) == nil {
			removed++
		}
	}
}

// SweepSoloSnapshotMints removes copies the shared host minted into the local
// owner root ("snapshot-ID.db") that no command line ever moved out, because
// that process was killed. The command line moves a copy within the owner
// channel's 10-second request bound, so a copy older than the stage grace
// period belongs to nobody. Only a regular file of exactly that name with the
// header of a Quipu store is removed.
func SweepSoloSnapshotMints(root string) {
	dir, err := os.Open(root)
	if err != nil {
		return
	}
	entries, _ := dir.ReadDir(soloSnapshotStageEntries)
	_ = dir.Close()
	removed := 0
	for _, entry := range entries {
		id, ok := strings.CutSuffix(strings.TrimPrefix(entry.Name(), "snapshot-"), ".db")
		if removed == soloSnapshotStageRemoved || !strings.HasPrefix(entry.Name(), "snapshot-") || !ok || !entry.Type().IsRegular() || domain.ValidateID(id) != nil {
			continue
		}
		path := filepath.Join(root, entry.Name())
		info, err := os.Lstat(path)
		if err != nil || !info.Mode().IsRegular() || time.Since(info.ModTime()) <= soloSnapshotStageGrace {
			continue
		}
		if application, err := soloSnapshotHeader(path); err == nil && int64(application) == ApplicationID && soloIntegrityArtifactRemove(path, info) == nil {
			removed++
		}
	}
}

// soloSnapshotMissing explains a replay whose artifact is gone: retention
// removed it when at least the retained number of newer artifacts of this
// Core are still in place; otherwise it was moved out or removed otherwise.
func (s *Store) soloSnapshotMissing(root string, record soloSnapshotRecord) error {
	records, err := soloSnapshotRecords(root, s.identity)
	if err == nil {
		newer := 0
		for _, r := range records {
			if r.Receipt.CreatedAt > record.Receipt.CreatedAt && soloSnapshotArtifactPresent(root, r) {
				newer++
			}
		}
		if newer >= domain.SoloSnapshotRetained {
			return soloSnapshotUnavailable("artifact was removed by retention: only the newest 2 snapshot artifacts are kept")
		}
	}
	return soloSnapshotUnavailable("artifact of this command is no longer available: quipu3 snapshot create moved it out, or it was removed")
}
