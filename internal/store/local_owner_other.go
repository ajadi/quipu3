//go:build !linux && !windows

package store

import "github.com/ajadi/quipu3/internal/domain"

// Local owner verification exists for Linux and Windows (TASK-144h) only; on
// other platforms the packaged server refuses to start rather than serve an
// unverified owner.
func localPrincipal() (string, error) {
	return "", domain.Fail("not_available", "local owner verification is not yet available on this platform")
}

func verifyLocalOwnerFiles(string) error {
	return domain.Fail("not_available", "local owner verification is not yet available on this platform")
}

func EnsureLocalPrivateDir(string) error {
	return domain.Fail("not_available", "local owner verification is not yet available on this platform")
}

func VerifyLocalExecutable(string) error {
	return domain.Fail("not_available", "local owner verification is not yet available on this platform")
}

func VerifyLocalPrivateFile(string) error {
	return domain.Fail("not_available", "local owner verification is not yet available on this platform")
}
