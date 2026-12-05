//go:build windows

package remoteconn

import (
	"os"
	"path/filepath"
	"runtime"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

func openPrivate(path string) (*os.File, error) {
	u, e := windows.GetCurrentProcessToken().GetTokenUser()
	if e != nil {
		return nil, failure("E_FILE_SECURITY")
	}
	sd, e := windows.SecurityDescriptorFromString("O:" + u.User.Sid.String() + "D:P(A;;FA;;;" + u.User.Sid.String() + ")(A;;FA;;;SY)")
	if e != nil {
		return nil, failure("E_FILE_SECURITY")
	}
	p, e := windows.UTF16PtrFromString(path)
	if e != nil {
		return nil, failure("E_PATH")
	}
	sa := windows.SecurityAttributes{Length: uint32(unsafe.Sizeof(windows.SecurityAttributes{})), SecurityDescriptor: sd}
	h, e := windows.CreateFile(p, windows.GENERIC_READ|windows.GENERIC_WRITE, windows.FILE_SHARE_READ|windows.FILE_SHARE_DELETE, &sa, windows.CREATE_NEW, windows.FILE_ATTRIBUTE_NORMAL, 0)
	runtime.KeepAlive(sd)
	if e != nil {
		return nil, failure("E_FILE_EXISTS_OR_CREATE")
	}
	return os.NewFile(uintptr(h), path), nil
}

func privateFile(path string) error {
	i, e := os.Lstat(path)
	if e != nil || !i.Mode().IsRegular() {
		return failure("E_CONFIG_FILE")
	}
	f, e := os.Open(path)
	if e != nil {
		return failure("E_CONFIG_FILE")
	}
	defer f.Close()
	info, e := f.Stat()
	if e != nil || !os.SameFile(i, info) {
		return failure("E_CONFIG_FILE")
	}
	return privateHeld(f)
}

func privateHeld(f *os.File) error {
	sd, e := windows.GetSecurityInfo(windows.Handle(f.Fd()), windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	if e != nil {
		return failure("E_CONFIG_SECURITY")
	}
	owner, _, e := sd.Owner()
	if e != nil {
		return failure("E_CONFIG_SECURITY")
	}
	token := windows.GetCurrentProcessToken()
	user, e := token.GetTokenUser()
	if e != nil || !owner.Equals(user.User.Sid) {
		return failure("E_CONFIG_OWNER")
	}
	acl, _, e := sd.DACL()
	if e != nil || acl == nil {
		return failure("E_CONFIG_DACL")
	}
	system, e := windows.CreateWellKnownSid(windows.WinLocalSystemSid)
	if e != nil {
		return failure("E_CONFIG_SECURITY")
	}
	for n := uint32(0); n < uint32(acl.AceCount); n++ {
		var ace *windows.ACCESS_ALLOWED_ACE
		if windows.GetAce(acl, n, &ace) != nil {
			return failure("E_CONFIG_DACL")
		}
		if ace.Header.AceType == windows.ACCESS_DENIED_ACE_TYPE {
			continue
		}
		if ace.Header.AceType != windows.ACCESS_ALLOWED_ACE_TYPE {
			return failure("E_CONFIG_DACL")
		}
		sid := (*windows.SID)(unsafe.Pointer(&ace.SidStart))
		if !sid.Equals(user.User.Sid) && !sid.Equals(system) {
			return failure("E_CONFIG_NOT_PRIVATE")
		}
	}
	return nil
}

func replaceFile(path, tmp string, existing bool) error {
	to, e := syscall.UTF16PtrFromString(path)
	if e != nil {
		return failure("E_PATH")
	}
	from, e := syscall.UTF16PtrFromString(tmp)
	if e != nil {
		return failure("E_PATH")
	}
	var result uintptr
	if existing {
		result, _, e = syscall.NewLazyDLL("kernel32.dll").NewProc("ReplaceFileW").Call(uintptr(unsafe.Pointer(to)), uintptr(unsafe.Pointer(from)), 0, 0, 0, 0)
	} else {
		result, _, e = syscall.NewLazyDLL("kernel32.dll").NewProc("MoveFileExW").Call(uintptr(unsafe.Pointer(from)), uintptr(unsafe.Pointer(to)), 8)
	}
	if result == 0 {
		return failure("E_CONFIG_REPLACE")
	}
	return nil
}

func noLinks(path string) error {
	for {
		if _, e := os.Lstat(path); e == nil {
			p, e := syscall.UTF16PtrFromString(path)
			if e != nil {
				return failure("E_PATH")
			}
			a, e := syscall.GetFileAttributes(p)
			if e != nil || a&syscall.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
				return failure("E_REPARSE_PATH")
			}
		} else if !os.IsNotExist(e) {
			return failure("E_PATH_ACCESS")
		}
		p := filepath.Dir(path)
		if p == path {
			break
		}
		path = p
	}
	return nil
}
