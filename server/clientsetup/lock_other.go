//go:build !windows

package clientsetup

func lockSetup(string) (func(), error) { return nil, fail("E_CLIENT_PLATFORM_NOT_QUALIFIED") }
