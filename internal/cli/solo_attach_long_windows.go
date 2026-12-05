package cli

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"net"
	"path/filepath"
	"strings"

	winio "github.com/Microsoft/go-winio"
	"golang.org/x/sys/windows"
)

func longSoloAddress(path string, owner *windows.SID) string {
	key := sha256.Sum256([]byte(owner.String() + "\x00" + strings.ToLower(filepath.Clean(path))))
	return fmt.Sprintf(`\\.\pipe\QuipuSolo-attach-%x`, key)
}

func listenLongSoloPath(path string) (net.Listener, error) {
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return nil, err
	}
	sid := user.User.Sid
	// go-winio uses a first-instance-only listener and rejects remote clients.
	return winio.ListenPipe(longSoloAddress(path, sid), &winio.PipeConfig{
		SecurityDescriptor: "O:" + sid.String() + "D:P(A;;GA;;;" + sid.String() + ")",
	})
}

func dialLongSoloPath(ctx context.Context, path string) (net.Conn, error) {
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return nil, err
	}
	sid := user.User.Sid
	c, err := winio.DialPipeAccess(ctx, longSoloAddress(path, sid),
		windows.FILE_READ_DATA|windows.FILE_WRITE_DATA|windows.FILE_READ_ATTRIBUTES|windows.READ_CONTROL|windows.SYNCHRONIZE)
	if err != nil {
		return nil, err
	}
	// The private-directory challenge authenticates the connecting process to
	// the Core. Authenticate the pipe owner before accepting any challenge.
	fd, ok := c.(interface{ Fd() uintptr })
	if ok {
		sd, err := windows.GetSecurityInfo(windows.Handle(fd.Fd()), windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION)
		if err == nil {
			owner, _, err := sd.Owner()
			if err == nil && sid.Equals(owner) {
				return c, nil
			}
		}
	}
	c.Close()
	return nil, errors.New("local Solo pipe owner could not be verified")
}
