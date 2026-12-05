package store

import (
	"context"
	"path/filepath"
	"strings"
	"unicode/utf8"

	"github.com/ajadi/quipu3/internal/scopepolicy"
)

type cutoverInventorySourceSpec struct {
	SourceID, Path string
}

type cutoverInventoryAuthoritySpec struct {
	TargetCoreID, TargetPath string
	Sources                  []cutoverInventorySourceSpec
}

// This metadata-only receipt is computed from actual descriptors, never accepted
// as evidence from request JSON. Content hashes cannot authorize the first raw
// read: the inventory grant covers the current snapshot of these exact inodes.
// Post-inventory apply grants instead bind the complete byte-hashed manifest.
type cutoverInventoryFileIdentity struct {
	Present                              bool
	Device, Inode                        uint64
	Size                                 int64
	Mode, UID, GID                       uint32
	ModifiedSeconds, ModifiedNanoseconds int64
	ChangedSeconds, ChangedNanoseconds   int64
}

type cutoverInventorySourceIdentity struct {
	Spec   cutoverInventorySourceSpec
	Parent cutoverInventoryFileIdentity
	Files  [3]cutoverInventoryFileIdentity
}

type cutoverInventoryAuthorityBinding struct {
	Domain                   string
	TargetCoreID, TargetPath string
	Sources                  []cutoverInventorySourceIdentity
}

func validateCutoverInventoryAuthoritySpec(spec cutoverInventoryAuthoritySpec) error {
	path := func(p string) bool {
		return len(p) <= 4096 && utf8.ValidString(p) && strings.IndexByte(p, 0) < 0 && filepath.IsAbs(p) && filepath.Clean(p) == p && filepath.Base(p) != "." && filepath.Dir(p) != p
	}
	if !canonicalCutoverID(spec.TargetCoreID) || !path(spec.TargetPath) || len(spec.Sources) == 0 || len(spec.Sources) > cutoverFenceMaxSources {
		return errCutoverAuthority
	}
	ids, paths := map[string]bool{}, map[string]bool{spec.TargetPath: true, spec.TargetPath + "-wal": true, spec.TargetPath + "-shm": true, spec.TargetPath + "-journal": true}
	for _, source := range spec.Sources {
		if !canonicalCutoverID(source.SourceID) || ids[source.SourceID] || !path(source.Path) {
			return errCutoverAuthority
		}
		ids[source.SourceID] = true
		for _, suffix := range []string{"", "-wal", "-shm", "-journal"} {
			if paths[source.Path+suffix] {
				return errCutoverAuthority
			}
			paths[source.Path+suffix] = true
		}
	}
	return nil
}

// The capability owns descriptors until Close. Inspect reloads authority every
// time; possession of this scope or its audit receipt never authorizes a read.
type cutoverInventoryAuthorityScope struct {
	request cutoverAuthorityRequest
	inspect func(context.Context, cutoverAuthoritySource, scopepolicy.Admission) ([]*cutoverInventory, error)
	close   func()
}

func (s *cutoverInventoryAuthorityScope) Close() {
	if s != nil && s.close != nil {
		s.close()
	}
}

func (s *cutoverInventoryAuthorityScope) Inspect(ctx context.Context, authority cutoverAuthoritySource, admission scopepolicy.Admission) ([]*cutoverInventory, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if s == nil || s.inspect == nil || admission == nil {
		return nil, errCutoverAuthority
	}
	return s.inspect(ctx, authority, admission)
}
