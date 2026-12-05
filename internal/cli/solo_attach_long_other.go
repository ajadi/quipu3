//go:build !windows

package cli

import (
	"context"
	"errors"
	"net"
)

func listenLongSoloPath(string) (net.Listener, error) {
	return nil, errors.New("home directory path is too long for a local channel")
}

func dialLongSoloPath(context.Context, string) (net.Conn, error) {
	return nil, errors.New("home directory path is too long for a local channel")
}
