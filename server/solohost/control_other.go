//go:build !windows && !linux

package solohost

import (
	"context"
	"errors"
	"net"
	"os/exec"
)

var errPlatform = errors.New("shared Solo host control requires Windows or Linux")

func controlBusy(error) bool    { return false }
func controlClosing(error) bool { return false }

func localIdentity(string) (string, string, error)                  { return "", "", errPlatform }
func samePath(a, b string) bool                                     { return a == b }
func controlAddress(string) string                                  { return "" }
func background(*exec.Cmd)                                          {}
func listenControl(string) (net.Listener, error)                    { return nil, errPlatform }
func dialControl(context.Context, string, string) (net.Conn, error) { return nil, errPlatform }
func (Controller) SetAutostart(string, string, bool) error          { return errPlatform }
