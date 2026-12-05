//go:build !linux || !amd64

package store

import "context"

func publishCutoverVectorArtifact(context.Context, cutoverJournalStorage, []byte, string) (cutoverVectorArtifactIdentity, error) {
	return cutoverVectorArtifactIdentity{}, errCutoverFenceUnsupported
}

func readCutoverVectorArtifact(context.Context, cutoverJournalStorage, cutoverVectorArtifactIdentity) ([]byte, error) {
	return nil, errCutoverFenceUnsupported
}

func publishCutoverReplayArtifact(context.Context, cutoverJournalStorage, []byte, string) (cutoverVectorArtifactIdentity, error) {
	return cutoverVectorArtifactIdentity{}, errCutoverFenceUnsupported
}

func readCutoverReplayArtifact(context.Context, cutoverJournalStorage, cutoverVectorArtifactIdentity) ([]byte, error) {
	return nil, errCutoverFenceUnsupported
}
