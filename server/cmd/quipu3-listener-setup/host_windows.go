//go:build windows

package main

import (
	"errors"
	"github.com/ajadi/quipu3/internal/store"
	"golang.org/x/sys/windows"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"unsafe"
)

func checkedApp(app string) error {
	i, e := os.Lstat(app)
	if e != nil {
		return e
	}
	if !i.IsDir() || safePath(app) != nil {
		return errors.New("E_APP")
	}
	return store.EnsureLocalPrivateDir(app)
}

// Program receipts may retain trusted administrator grants from an earlier
// installation. Preserve that accepted policy; never rewrite an existing ACL.
func readOwnedReceipt(path string) ([]byte, error) {
	if safePath(path) != nil {
		return nil, errors.New("E_RECEIPT_PATH")
	}
	p, e := windows.UTF16PtrFromString(path)
	if e != nil {
		return nil, e
	}
	h, e := windows.CreateFile(p, windows.GENERIC_READ|windows.READ_CONTROL, windows.FILE_SHARE_READ, nil, windows.OPEN_EXISTING, windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	if e != nil {
		return nil, e
	}
	f := os.NewFile(uintptr(h), path)
	defer f.Close()
	var info windows.ByHandleFileInformation
	if windows.GetFileInformationByHandle(h, &info) != nil || info.NumberOfLinks != 1 ||
		info.FileAttributes&(windows.FILE_ATTRIBUTE_REPARSE_POINT|windows.FILE_ATTRIBUTE_DIRECTORY) != 0 {
		return nil, errors.New("E_RECEIPT_FILE")
	}
	u, e := windows.GetCurrentProcessToken().GetTokenUser()
	if e != nil {
		return nil, e
	}
	sid := u.User.Sid.String()
	sd, e := windows.GetSecurityInfo(h, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	if e != nil || !sd.IsValid() || sd.Length() > 65536 {
		return nil, errors.New("E_RECEIPT_ACL")
	}
	owner, _, e := sd.Owner()
	if e != nil || owner == nil || owner.String() != sid {
		return nil, errors.New("E_RECEIPT_OWNER")
	}
	acl, _, e := sd.DACL()
	if e != nil || acl == nil || acl.AceCount > 256 {
		return nil, errors.New("E_RECEIPT_ACL")
	}
	danger := uint32(windows.DELETE|windows.WRITE_DAC|windows.WRITE_OWNER|windows.GENERIC_ALL|windows.GENERIC_WRITE) | 0x2 | 0x4 | 0x10 | 0x100
	for n := uint32(0); n < uint32(acl.AceCount); n++ {
		var ace *windows.ACCESS_ALLOWED_ACE
		if windows.GetAce(acl, n, &ace) != nil || ace == nil || ace.Header.AceSize < 16 {
			return nil, errors.New("E_RECEIPT_ACL")
		}
		if ace.Header.AceType == windows.ACCESS_DENIED_ACE_TYPE {
			continue
		}
		if ace.Header.AceType != windows.ACCESS_ALLOWED_ACE_TYPE {
			return nil, errors.New("E_RECEIPT_ACL")
		}
		s := (*windows.SID)(unsafe.Pointer(&ace.SidStart))
		if !s.IsValid() || s.Len() > int(ace.Header.AceSize)-8 {
			return nil, errors.New("E_RECEIPT_ACL")
		}
		v := s.String()
		if uint32(ace.Mask)&danger != 0 && v != sid && v != "S-1-5-18" && v != "S-1-5-32-544" &&
			v != "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464" {
			return nil, errors.New("E_RECEIPT_ACL")
		}
	}
	i, e := f.Stat()
	if e != nil || !i.Mode().IsRegular() || i.Size() > 65536 {
		return nil, errors.New("E_RECEIPT_FILE")
	}
	return io.ReadAll(io.LimitReader(f, 65537))
}

func moveReceipt(from, to string, replace bool) error {
	a, e := windows.UTF16PtrFromString(from)
	if e != nil {
		return e
	}
	b, e := windows.UTF16PtrFromString(to)
	if e != nil {
		return e
	}
	flags := uint32(windows.MOVEFILE_WRITE_THROUGH)
	if replace {
		flags |= windows.MOVEFILE_REPLACE_EXISTING
	}
	return windows.MoveFileEx(a, b, flags)
}

func safePath(path string) error {
	for path != "" {
		p, e := windows.UTF16PtrFromString(path)
		if e != nil {
			return errors.New("E_PATH")
		}
		a, e := windows.GetFileAttributes(p)
		if e == nil && a&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
			return errors.New("E_PATH")
		}
		if e != nil && e != windows.ERROR_FILE_NOT_FOUND && e != windows.ERROR_PATH_NOT_FOUND {
			return errors.New("E_PATH")
		}
		parent := filepath.Dir(path)
		if parent == path {
			break
		}
		path = parent
	}
	return nil
}
func installLock(app string) (func(), error) {
	runtime.LockOSThread()
	name, e := windows.UTF16PtrFromString("Local\\QuipuListenerSetup-" + digest([]byte(strings.ToLower(app))))
	if e != nil {
		runtime.UnlockOSThread()
		return nil, e
	}
	h, e := windows.CreateMutex(nil, false, name)
	if e != nil {
		runtime.UnlockOSThread()
		return nil, e
	}
	status, e := windows.WaitForSingleObject(h, 5000)
	if e != nil || (status != windows.WAIT_OBJECT_0 && status != windows.WAIT_ABANDONED) {
		windows.CloseHandle(h)
		runtime.UnlockOSThread()
		return nil, errors.New("E_BUSY")
	}
	return func() { windows.ReleaseMutex(h); windows.CloseHandle(h); runtime.UnlockOSThread() }, nil
}
func launchServer(app string, s installState) error {
	if s.Phase != "committed" {
		return errors.New("E_NOT_CONFIGURED")
	}
	server := filepath.Join(app, "quipu3-server.exe")
	binary, e := readBounded(server, 64<<20)
	if e != nil || digest(binary) != stateServerSHA(s) {
		return errors.New("E_SERVER_PIN")
	}
	job, e := windows.CreateJobObject(nil, nil)
	if e != nil {
		return errors.New("E_LAUNCH_JOB")
	}
	defer windows.CloseHandle(job)
	info := windows.JOBOBJECT_EXTENDED_LIMIT_INFORMATION{}
	info.BasicLimitInformation.LimitFlags = windows.JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
	if _, e = windows.SetInformationJobObject(job, windows.JobObjectExtendedLimitInformation, uintptr(unsafe.Pointer(&info)), uint32(unsafe.Sizeof(info))); e != nil {
		return errors.New("E_LAUNCH_JOB")
	}
	cmd := exec.Command(server, "serve-config", s.Config)
	cmd.Stdin = os.Stdin
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	if e = cmd.Start(); e != nil {
		return errors.New("E_LAUNCH")
	}
	process, e := windows.OpenProcess(windows.PROCESS_SET_QUOTA|windows.PROCESS_TERMINATE, false, uint32(cmd.Process.Pid))
	if e == nil {
		e = windows.AssignProcessToJobObject(job, process)
		windows.CloseHandle(process)
	}
	if e != nil {
		cmd.Process.Kill()
		cmd.Wait()
		return errors.New("E_LAUNCH_JOB")
	}
	return cmd.Wait()
}
