package store

import (
	"context"
	"strings"

	"github.com/ajadi/quipu3/internal/scopepolicy"
)

const (
	cutoverVectorArtifactMaxFiles = 64
	cutoverVectorArtifactMaxBytes = 256 << 20
)

// A prepared record, not an artifact filename or matching bytes, commits this
// identity to a run. Unreferenced artifacts are bounded leftovers and are never
// adopted or removed automatically. Storage uses the existing journal root/lock.
type cutoverVectorArtifactIdentity struct {
	Name          string
	Device, Inode uint64
	Bytes         int64
	SHA256        string
}

func cutoverVectorArtifactName(name string) bool {
	return cutoverArtifactName(name, "vectors-")
}

func cutoverArtifactName(name, prefix string) bool {
	return len(name) == len(prefix)+41 && strings.HasPrefix(name, prefix) && strings.HasSuffix(name, ".artifact") && strings.Trim(name[len(prefix):len(prefix)+32], "0123456789abcdef") == ""
}

func cutoverReplayArtifactName(name string) bool {
	return cutoverArtifactName(name, "replay-")
}

func validCutoverStoredArtifact(id cutoverVectorArtifactIdentity) bool {
	return (cutoverVectorArtifactName(id.Name) || cutoverReplayArtifactName(id.Name)) && id.Device != 0 && id.Inode != 0 && id.Bytes > 0 && id.Bytes <= cutoverMaxExportBytes && cutoverHashValid(id.SHA256)
}

func validCutoverVectorArtifact(id cutoverVectorArtifactIdentity) bool {
	return cutoverVectorArtifactName(id.Name) && id.Device != 0 && id.Inode != 0 && id.Bytes >= int64(len(cutoverVectorArtifactPrefix)+68) && id.Bytes <= cutoverMaxExportBytes && cutoverHashValid(id.SHA256)
}

// The coordinator must hold its gate and current authority throughout this
// operation, after the durable forward-only barrier. No target write is allowed
// until the returned identity itself has a durable prepared journal record.
func storeCutoverVectorArtifact(ctx context.Context, disk cutoverJournalStorage, p *cutoverVectorPlan, b *cutoverVectorBatch, admission scopepolicy.Admission) (cutoverVectorArtifactIdentity, error) {
	raw, digest, err := encodeCutoverVectors(ctx, p, b, admission)
	if err != nil {
		return cutoverVectorArtifactIdentity{}, err
	}
	return publishCutoverVectorArtifact(ctx, disk, raw, digest)
}

func loadCutoverVectorArtifact(ctx context.Context, disk cutoverJournalStorage, p *cutoverVectorPlan, id cutoverVectorArtifactIdentity, admission scopepolicy.Admission) (*cutoverVectorBatch, error) {
	if !validCutoverVectorArtifact(id) {
		return nil, errCutoverJournalUnsafe
	}
	raw, err := readCutoverVectorArtifact(ctx, disk, id)
	if err != nil {
		return nil, err
	}
	return decodeCutoverVectors(ctx, p, raw, id.SHA256, admission)
}
