//go:build !windows

package remoteconn

func crypt([]byte, bool) ([]byte, error) { return nil, failure("E_CLIENT_PLATFORM_NOT_QUALIFIED") }
