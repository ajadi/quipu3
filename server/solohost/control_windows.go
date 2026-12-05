//go:build windows

package solohost

import (
	"context"
	"errors"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"

	winio "github.com/Microsoft/go-winio"
	"github.com/ajadi/quipu3/internal/store"
	"golang.org/x/sys/windows"
)

func localIdentity(dir string) (string, string, error) {
	id, err := store.LocalPrincipal()
	return strings.TrimPrefix(id, "os-sid:"), strings.ToLower(dir), err
}
func samePath(a, b string) bool        { return strings.EqualFold(filepath.Clean(a), filepath.Clean(b)) }
func controlAddress(key string) string { return `\\.\pipe\QuipuSolo-host-` + key }
func controlBusy(err error) bool {
	return errors.Is(err, windows.ERROR_ACCESS_DENIED) || errors.Is(err, windows.ERROR_PIPE_BUSY)
}

// controlClosing reports the errors Windows gives a probe that reaches a named
// pipe in its last moment: "The pipe is being closed" (ERROR_NO_DATA), "The
// pipe has been ended" (ERROR_BROKEN_PIPE) and "No process is on the other end
// of the pipe" (ERROR_PIPE_NOT_CONNECTED). Access denied and busy are not
// among them: they also mean a pipe another account owns.
func controlClosing(err error) bool {
	return errors.Is(err, windows.ERROR_NO_DATA) || errors.Is(err, windows.ERROR_BROKEN_PIPE) || errors.Is(err, windows.ERROR_PIPE_NOT_CONNECTED)
}
func background(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: windows.CREATE_NO_WINDOW}
}
func listenControl(path string) (net.Listener, error) {
	sid, _, err := localIdentity("")
	if err != nil {
		return nil, err
	}
	// go-winio requests first-instance-only and rejects remote clients.
	return winio.ListenPipe(path, &winio.PipeConfig{SecurityDescriptor: "O:" + sid + "D:P(A;;GA;;;" + sid + ")"})
}

func dialControl(ctx context.Context, path, program string) (net.Conn, error) {
	// Do not request impersonation or FILE_CREATE_PIPE_INSTANCE authority.
	c, err := winio.DialPipeAccess(ctx, path, windows.FILE_READ_DATA|windows.FILE_WRITE_DATA|windows.FILE_READ_ATTRIBUTES|windows.READ_CONTROL|windows.SYNCHRONIZE)
	if errors.Is(err, windows.ERROR_FILE_NOT_FOUND) {
		return nil, errAbsent
	}
	if err != nil {
		return nil, err
	}
	if err = verifyServer(c, program); err != nil {
		c.Close()
		return nil, err
	}
	return c, nil
}
func verifyServer(c net.Conn, program string) error {
	fd, ok := c.(interface{ Fd() uintptr })
	if !ok {
		return errors.New("cannot verify Solo control pipe")
	}
	pipe := windows.Handle(fd.Fd())
	sd, err := windows.GetSecurityInfo(pipe, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION)
	if err != nil {
		return err
	}
	owner, _, err := sd.Owner()
	if err != nil {
		return err
	}
	me, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return err
	}
	if !me.User.Sid.Equals(owner) {
		return errors.New("Solo control pipe has a different owner")
	}
	var pid uint32
	if err = windows.GetNamedPipeServerProcessId(pipe, &pid); err != nil {
		return err
	}
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
	if err != nil {
		return err
	}
	defer windows.CloseHandle(h)
	var token windows.Token
	if err = windows.OpenProcessToken(h, windows.TOKEN_QUERY, &token); err != nil {
		return err
	}
	defer token.Close()
	user, err := token.GetTokenUser()
	if err != nil {
		return err
	}
	if !user.User.Sid.Equals(me.User.Sid) {
		return errors.New("Solo control process has a different owner")
	}
	buf := make([]uint16, 32768)
	size := uint32(len(buf))
	if err = windows.QueryFullProcessImageName(h, 0, &buf[0], &size); err != nil {
		return err
	}
	actual := windows.UTF16ToString(buf[:size])
	if !samePath(program, actual) {
		expected, err := os.Stat(program)
		if err != nil {
			return err
		}
		serving, err := os.Stat(actual)
		if err != nil {
			return err
		}
		if !os.SameFile(serving, expected) {
			return errors.New("Solo control endpoint belongs to another executable")
		}
	}
	return nil
}
