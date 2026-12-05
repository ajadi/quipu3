//go:build linux

package solohost

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"syscall"

	"golang.org/x/sys/unix"
)

func localIdentity(dir string) (string, string, error) { return strconv.Itoa(os.Geteuid()), dir, nil }
func samePath(a, b string) bool                        { return filepath.Clean(a) == filepath.Clean(b) }

// Linux abstract sockets disappear on process exit without stale PID/socket files.
func controlAddress(key string) string { return "@quipu-solo-host-" + key }
func controlBusy(err error) bool       { return errors.Is(err, unix.EADDRINUSE) }
func background(cmd *exec.Cmd)         { cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true} }

// controlClosing reports the errors a probe gets when the host's socket closes
// under it as the host exits.
func controlClosing(err error) bool {
	return errors.Is(err, unix.ECONNRESET) || errors.Is(err, unix.EPIPE)
}
func peer(c net.Conn) (*unix.Ucred, error) {
	raw, err := c.(*net.UnixConn).SyscallConn()
	if err != nil {
		return nil, err
	}
	var cred *unix.Ucred
	var e error
	err = raw.Control(func(fd uintptr) { cred, e = unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED) })
	if err != nil {
		return nil, err
	}
	if e != nil {
		return nil, e
	}
	if cred.Uid != uint32(os.Geteuid()) {
		return nil, errors.New("different owner on Solo host socket")
	}
	return cred, nil
}

type ownerListener struct{ net.Listener }

func (l ownerListener) Accept() (net.Conn, error) {
	for {
		c, e := l.Listener.Accept()
		if e != nil {
			return nil, e
		}
		if _, e = peer(c); e == nil {
			return c, nil
		}
		c.Close()
	}
}
func listenControl(path string) (net.Listener, error) {
	l, err := net.Listen("unix", path)
	if err != nil {
		return nil, err
	}
	return ownerListener{l}, nil
}
func dialControl(ctx context.Context, path, program string) (net.Conn, error) {
	c, err := (&net.Dialer{}).DialContext(ctx, "unix", path)
	if errors.Is(err, unix.ECONNREFUSED) {
		return nil, errAbsent
	}
	if err != nil {
		return nil, err
	}
	p, err := peer(c)
	if err != nil {
		c.Close()
		return nil, err
	}
	serving, e := os.Stat(fmt.Sprintf("/proc/%d/exe", p.Pid))
	expected, err := os.Stat(program)
	if e != nil || err != nil || !os.SameFile(serving, expected) {
		c.Close()
		return nil, errors.New("Solo control endpoint belongs to another executable")
	}
	return c, nil
}
func (Controller) SetAutostart(program, data string, enable bool) error {
	if enable {
		return errors.New("Start at sign-in is supported by the Windows edition")
	}
	return nil
}
