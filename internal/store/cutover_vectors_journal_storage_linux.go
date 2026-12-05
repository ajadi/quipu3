//go:build linux && amd64

package store

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"io"
	"os"
	"strings"

	"golang.org/x/sys/unix"
)

func cutoverVectorArtifactDisk(storage cutoverJournalStorage) (*cutoverJournalDisk, error) {
	d, ok := storage.(*cutoverJournalDisk)
	if !ok || d == nil || d.root == nil || d.lock == nil {
		return nil, errCutoverJournalUnsafe
	}
	if _, err := cutoverJournalPrivateFile(d.lock, 0); err != nil {
		return nil, err
	}
	return d, nil
}

func cutoverVectorArtifactStat(file *os.File, name string) (cutoverVectorArtifactIdentity, error) {
	var st unix.Stat_t
	if unix.Fstat(int(file.Fd()), &st) != nil || st.Uid != 0 || st.Mode&unix.S_IFMT != unix.S_IFREG || st.Mode&07777 != 0600 || st.Nlink != 1 || st.Size < 0 || st.Size > cutoverMaxExportBytes {
		return cutoverVectorArtifactIdentity{}, errCutoverJournalUnsafe
	}
	return cutoverVectorArtifactIdentity{Name: name, Device: uint64(st.Dev), Inode: st.Ino, Bytes: st.Size}, nil
}

// This bounded scan counts both referenced and unreferenced artifacts. A crash
// before the prepared record leaves an orphan; neither its name nor its content
// authorizes recovery. The journal scanner validates ordinary record names too.
func (d *cutoverJournalDisk) vectorArtifactUsage(ctx context.Context) (int, int64, error) {
	fd, err := unix.Openat(int(d.root.Fd()), ".", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC|unix.O_NOATIME, 0)
	if err != nil {
		return 0, 0, errCutoverJournalUnsafe
	}
	directory := os.NewFile(uintptr(fd), "vector artifact scan")
	defer directory.Close()
	limit := cutoverJournalMaxRecords + cutoverJournalMaxTemps + cutoverVectorArtifactMaxFiles + 1
	entries, err := directory.ReadDir(limit + 1)
	if err != nil && err != io.EOF || len(entries) > limit {
		return 0, 0, errCutoverJournalUnsafe
	}
	var count int
	var total int64
	for _, entry := range entries {
		if err = ctx.Err(); err != nil {
			return 0, 0, err
		}
		name := entry.Name()
		if !cutoverVectorArtifactName(name) && !cutoverReplayArtifactName(name) {
			if name == "coordinator.lock" || len(name) == 15 && strings.HasSuffix(name, ".record") && strings.Trim(name[:8], "0123456789") == "" || len(name) == 41 && strings.HasPrefix(name, ".pending-") && strings.Trim(name[9:], "0123456789abcdef") == "" {
				continue
			}
			return 0, 0, errCutoverJournalUnsafe
		}
		file, err := d.open(name)
		if err != nil {
			return 0, 0, err
		}
		id, err := cutoverVectorArtifactStat(file, name)
		_ = file.Close()
		if err != nil {
			return 0, 0, err
		}
		count++
		total += id.Bytes
		if count > cutoverVectorArtifactMaxFiles || total > cutoverVectorArtifactMaxBytes {
			return 0, 0, errCutoverJournalUnsafe
		}
	}
	return count, total, nil
}

func publishCutoverVectorArtifact(ctx context.Context, storage cutoverJournalStorage, proposed []byte, digest string) (cutoverVectorArtifactIdentity, error) {
	if len(proposed) < len(cutoverVectorArtifactPrefix)+68 {
		return cutoverVectorArtifactIdentity{}, errCutoverJournalUnsafe
	}
	return publishCutoverArtifact(ctx, storage, proposed, digest, "vectors-")
}

func publishCutoverReplayArtifact(ctx context.Context, storage cutoverJournalStorage, proposed []byte, digest string) (cutoverVectorArtifactIdentity, error) {
	return publishCutoverArtifact(ctx, storage, proposed, digest, "replay-")
}

// Both artifact families share the same private namespace, quota and durable
// publication protocol. Their typed prepared receipts remain distinct.
func publishCutoverArtifact(ctx context.Context, storage cutoverJournalStorage, proposed []byte, digest, prefix string) (cutoverVectorArtifactIdentity, error) {
	if err := ctx.Err(); err != nil {
		return cutoverVectorArtifactIdentity{}, err
	}
	if len(proposed) == 0 || len(proposed) > cutoverMaxExportBytes || !cutoverHashValid(digest) || prefix != "vectors-" && prefix != "replay-" {
		return cutoverVectorArtifactIdentity{}, errCutoverJournalUnsafe
	}
	raw := bytes.Clone(proposed)
	if cutoverDigest(raw) != digest {
		return cutoverVectorArtifactIdentity{}, errCutoverJournalUnsafe
	}
	d, err := cutoverVectorArtifactDisk(storage)
	if err != nil {
		return cutoverVectorArtifactIdentity{}, err
	}
	count, total, err := d.vectorArtifactUsage(ctx)
	if err != nil || count == cutoverVectorArtifactMaxFiles || total+int64(len(raw)) > cutoverVectorArtifactMaxBytes {
		if err == nil {
			err = errCutoverJournalUnsafe
		}
		return cutoverVectorArtifactIdentity{}, err
	}
	var nonce [16]byte
	if _, err = rand.Read(nonce[:]); err != nil {
		return cutoverVectorArtifactIdentity{}, errCutoverJournalUnsafe
	}
	name := prefix + hex.EncodeToString(nonce[:]) + ".artifact"
	fd, err := unix.Openat2(int(d.root.Fd()), name, &unix.OpenHow{
		Flags: unix.O_RDWR | unix.O_CREAT | unix.O_EXCL | unix.O_CLOEXEC | unix.O_NOFOLLOW,
		Mode:  0600, Resolve: unix.RESOLVE_BENEATH | unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_XDEV,
	})
	if err != nil {
		return cutoverVectorArtifactIdentity{}, errCutoverJournalPoisoned
	}
	file := os.NewFile(uintptr(fd), name)
	defer file.Close()
	if _, err = cutoverVectorArtifactStat(file, name); err != nil {
		return cutoverVectorArtifactIdentity{}, err
	}
	stepPrefix := "vector_artifact_"
	if prefix == "replay-" {
		stepPrefix = "replay_artifact_"
	}
	if err = d.step(stepPrefix + "created"); err != nil {
		return cutoverVectorArtifactIdentity{}, err
	}
	for offset := 0; offset < len(raw); {
		if err = ctx.Err(); err != nil {
			return cutoverVectorArtifactIdentity{}, err
		}
		n := min(64<<10, len(raw)-offset)
		written, writeErr := file.Write(raw[offset : offset+n])
		if writeErr != nil || written != n {
			return cutoverVectorArtifactIdentity{}, errCutoverJournalPoisoned
		}
		offset += n
	}
	if err = d.step(stepPrefix + "written"); err != nil {
		return cutoverVectorArtifactIdentity{}, err
	}
	if err = ctx.Err(); err != nil {
		return cutoverVectorArtifactIdentity{}, err
	}
	if err = file.Sync(); err != nil {
		return cutoverVectorArtifactIdentity{}, errCutoverJournalPoisoned
	}
	if err = d.step(stepPrefix + "file_synced"); err != nil {
		return cutoverVectorArtifactIdentity{}, err
	}
	// The complete file AND its name precede the prepared record. There is no
	// earlier digest intent that could require reproducing nondeterministic output.
	if err = d.root.Sync(); err != nil {
		return cutoverVectorArtifactIdentity{}, errCutoverJournalPoisoned
	}
	if err = d.step(stepPrefix + "directory_synced"); err != nil {
		return cutoverVectorArtifactIdentity{}, err
	}
	id, err := cutoverVectorArtifactStat(file, name)
	if err != nil {
		return cutoverVectorArtifactIdentity{}, err
	}
	id.SHA256 = digest
	if id.Bytes != int64(len(raw)) {
		return cutoverVectorArtifactIdentity{}, errCutoverJournalUnsafe
	}
	if _, err = readCutoverArtifact(ctx, storage, id); err != nil {
		return cutoverVectorArtifactIdentity{}, err
	}
	return id, ctx.Err()
}

func readCutoverVectorArtifact(ctx context.Context, storage cutoverJournalStorage, expected cutoverVectorArtifactIdentity) ([]byte, error) {
	if !validCutoverVectorArtifact(expected) {
		return nil, errCutoverJournalUnsafe
	}
	return readCutoverArtifact(ctx, storage, expected)
}

func readCutoverReplayArtifact(ctx context.Context, storage cutoverJournalStorage, expected cutoverVectorArtifactIdentity) ([]byte, error) {
	if !cutoverReplayArtifactName(expected.Name) {
		return nil, errCutoverJournalUnsafe
	}
	return readCutoverArtifact(ctx, storage, expected)
}

func readCutoverArtifact(ctx context.Context, storage cutoverJournalStorage, expected cutoverVectorArtifactIdentity) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if !validCutoverStoredArtifact(expected) {
		return nil, errCutoverJournalUnsafe
	}
	d, err := cutoverVectorArtifactDisk(storage)
	if err != nil {
		return nil, err
	}
	file, err := d.open(expected.Name)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	check := func(f *os.File) error {
		id, err := cutoverVectorArtifactStat(f, expected.Name)
		id.SHA256 = expected.SHA256
		if err != nil || id != expected {
			return errCutoverJournalUnsafe
		}
		return nil
	}
	if err = check(file); err != nil {
		return nil, err
	}
	raw := make([]byte, int(expected.Bytes))
	for offset := 0; offset < len(raw); {
		if err = ctx.Err(); err != nil {
			return nil, err
		}
		n := min(64<<10, len(raw)-offset)
		if read, err := file.ReadAt(raw[offset:offset+n], int64(offset)); err != nil || read != n {
			return nil, errCutoverJournalUnsafe
		}
		offset += n
	}
	if cutoverDigest(raw) != expected.SHA256 || check(file) != nil {
		return nil, errCutoverJournalUnsafe
	}
	namespace, err := d.open(expected.Name)
	if err != nil {
		return nil, err
	}
	err = check(namespace)
	_ = namespace.Close()
	if err != nil {
		return nil, err
	}
	return raw, ctx.Err()
}
