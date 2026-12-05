//go:build windows

package store

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"unsafe"

	"github.com/ajadi/quipu3/internal/domain"
	"golang.org/x/sys/windows"
)

// Windows local owner (TASK-144, 144h local-owner half). The principal is the
// process token user SID; thread impersonation is refused. Store files are
// checked through handles opened component by component from the volume
// root without following reparse points:
//   - the store directory and the DB, -wal and -shm files are owned by exactly
//     that SID (an Administrators-owned file is refused), are not reparse
//     points, each file has one link, and no ACE beyond the owner, SYSTEM,
//     Administrators or TrustedInstaller grants write, delete, WRITE_DAC or
//     WRITE_OWNER;
//   - every ancestor is owned by one of those principals and grants nobody
//     else delete, delete-child, WRITE_DAC or WRITE_OWNER (adding unrelated
//     children is allowed, as ProgramData and the volume root do);
//   - the path is a drive-letter path on a fixed local volume whose final path
//     is the requested one: remote, removable, mapped and substituted drives
//     are refused, since SQLite WAL and the owner lock are unsafe there.

// localOwnerWindowsVolumeGUID is VOLUME_NAME_GUID for GetFinalPathNameByHandle.
const localOwnerWindowsVolumeGUID = 0x1

func localOwnerWindowsRootDanger(ntfs bool) uint32 {
	danger := cutoverWindowsDanger(true, false)
	if ntfs {
		// Only the already proven volume-root caller may use this mask.
		// NTFS cannot rename/delete its own root. DELETE_CHILD still permits
		// deleting the protected child and is deliberately NOT excluded.
		danger &^= windows.DELETE
	}
	return danger
}

func localPrincipal() (string, error) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	sid, err := localOwnerWindowsSID()
	if err != nil {
		return "", err
	}
	return "os-sid:" + sid, nil
}

// localOwnerWindowsSID must run on a locked OS thread: the impersonation check
// applies to the thread that then uses the identity.
func localOwnerWindowsSID() (string, error) {
	sid, err := cutoverWindowsPrincipal()
	if err != nil {
		return "", domain.Fail("not_available", "current OS principal is unavailable or the thread is impersonating")
	}
	return sid, nil
}

func verifyLocalOwnerFiles(path string) error { return verifyLocalOwnerNames(path, true) }

// VerifyLocalPrivateFile applies the store-file rule to one existing file that
// native code will load: the file and its directory are owned by exactly this
// OS user, nobody beyond the owner, SYSTEM, Administrators or TrustedInstaller
// can write, delete or re-permission either or create files in the directory,
// and every ancestor passes the store-ancestor rule. A dependency the Windows
// loader resolves from the file's own directory therefore cannot be planted by
// another user.
func VerifyLocalPrivateFile(path string) error { return verifyLocalOwnerNames(path, false) }

func verifyLocalOwnerNames(path string, sqlite bool) error {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	sid, err := localOwnerWindowsSID()
	if err != nil {
		return err
	}
	abs, err := filepath.Abs(path)
	if err != nil {
		return localOwnerRefusal(path, "its absolute path is unavailable")
	}
	dir := filepath.Dir(abs)
	chain, err := localOwnerWindowsOpen(dir, sid, false)
	if err != nil {
		return err
	}
	defer chain.close()
	base := filepath.Base(abs)
	names := []string{base}
	if sqlite {
		names = append(names, base+"-wal", base+"-shm")
	}
	for _, name := range names {
		file, err := cutoverWindowsOpen(chain.final(), name, false, false)
		if err == windows.STATUS_OBJECT_NAME_NOT_FOUND && name != base {
			continue
		}
		full := filepath.Join(dir, name)
		switch {
		case err == windows.STATUS_OBJECT_NAME_NOT_FOUND:
			return localOwnerRefusal(full, "it does not exist")
		case err == windows.STATUS_FILE_IS_A_DIRECTORY:
			return localOwnerRefusal(full, "it is not a regular file")
		case err != nil:
			return localOwnerRefusal(full, "it cannot be inspected")
		}
		volume, err := localOwnerWindowsEntry(file, full, sid, false)
		file.Close()
		if err != nil {
			return err
		}
		if volume != chain.volume {
			return localOwnerRefusal(full, "it is not on the store directory's volume")
		}
	}
	return nil
}

// EnsureLocalPrivateDir creates dir, and any missing parent, with a protected
// DACL granting only this OS user and SYSTEM, owned by this user; or checks
// that an existing directory already passes the local-owner rule. Creation is
// atomic with its security descriptor, relative to the checked parent handle,
// so no window exists in which the new directory is loose. A loose existing
// directory, including one another process creates first, is refused and
// never tightened.
func EnsureLocalPrivateDir(dir string) error {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	sid, err := localOwnerWindowsSID()
	if err != nil {
		return err
	}
	abs, err := filepath.Abs(dir)
	if err != nil {
		return localOwnerRefusal(dir, "its absolute path is unavailable")
	}
	chain, err := localOwnerWindowsOpen(abs, sid, true)
	if err != nil {
		return err
	}
	chain.close()
	return nil
}

type localOwnerWindowsChain struct {
	files  []*os.File
	volume uint64
}

func (c *localOwnerWindowsChain) close() {
	for i := len(c.files) - 1; i >= 0; i-- {
		c.files[i].Close()
	}
}

func (c *localOwnerWindowsChain) final() *os.File { return c.files[len(c.files)-1] }

// localOwnerWindowsOpen opens path from its volume root, one component at a
// time relative to the previous handle, without following reparse points.
// Ancestors pass the non-final rule and path itself the strict entry rule;
// with create, missing components are created private. The handles stay open
// until the final path is confirmed, so a renamed ancestor is detected.
func localOwnerWindowsOpen(path, sid string, create bool) (*localOwnerWindowsChain, error) {
	if !cutoverWindowsPath(path) {
		return nil, localOwnerRefusal(path, "it is not a local drive-letter path")
	}
	root := path[:3]
	rootName, err := windows.UTF16PtrFromString(root)
	if err != nil {
		return nil, localOwnerRefusal(path, "it is not a local drive-letter path")
	}
	if reason := localOwnerWindowsDrive(windows.GetDriveType(rootName)); reason != "" {
		return nil, localOwnerRefusal(path, reason)
	}
	var private *windows.SECURITY_DESCRIPTOR
	if create {
		// Owner full control and SYSTEM, inherited by the store files; the
		// protected DACL takes nothing from the parent.
		if private, err = windows.SecurityDescriptorFromString("O:" + sid + "D:P(A;OICI;FA;;;" + sid + ")(A;OICI;FA;;;SY)"); err != nil {
			return nil, localOwnerRefusal(path, "its private access control cannot be prepared")
		}
	}
	chain := &localOwnerWindowsChain{}
	complete := false
	defer func() {
		if !complete {
			chain.close()
		}
	}()
	file, err := cutoverWindowsOpen(nil, "\\??\\"+root, true, false)
	if err != nil {
		return nil, localOwnerRefusal(root, "the volume root cannot be opened")
	}
	chain.files = append(chain.files, file)
	var flags uint32
	var filesystem [64]uint16
	if windows.GetVolumeInformationByHandle(windows.Handle(file.Fd()), nil, 0, nil, nil, &flags, &filesystem[0], uint32(len(filesystem))) != nil || flags&windows.FILE_PERSISTENT_ACLS == 0 {
		return nil, localOwnerRefusal(path, "its volume does not enforce access control")
	}
	// Prove this very handle is the volume's root, not a folder alias, before
	// considering root-specific access semantics or creating any child.
	if !localOwnerWindowsExactVolumeRoot(file, root) {
		return nil, localOwnerRefusal(root, "its final path is not the requested local path")
	}
	ntfs := strings.EqualFold(windows.UTF16ToString(filesystem[:]), "NTFS")
	identity, err := cutoverWindowsStatMask(file, sid, true, localOwnerWindowsRootDanger(ntfs))
	if err != nil {
		return nil, localOwnerRefusal(root, "a parent directory is not protected from other users")
	}
	chain.volume = identity.Volume
	parts := strings.Split(path[3:], "\\")
	current := root
	for i, part := range parts {
		current = filepath.Join(current, part)
		last := i == len(parts)-1
		file, err = cutoverWindowsChild(chain.final(), part, true)
		if err == windows.STATUS_OBJECT_NAME_NOT_FOUND && create {
			file, err = localOwnerWindowsCreate(chain.final(), part, private)
			if err == windows.STATUS_OBJECT_NAME_COLLISION {
				// Created concurrently: checked like any existing directory.
				file, err = cutoverWindowsChild(chain.final(), part, true)
			}
		}
		switch {
		case err == windows.STATUS_OBJECT_NAME_NOT_FOUND || err == windows.STATUS_OBJECT_PATH_NOT_FOUND:
			return nil, localOwnerRefusal(current, "it does not exist")
		case err == windows.STATUS_NOT_A_DIRECTORY:
			return nil, localOwnerRefusal(current, "it is not a directory")
		case err != nil:
			return nil, localOwnerRefusal(current, "it cannot be opened without following reparse points")
		}
		chain.files = append(chain.files, file)
		volume := chain.volume
		if last {
			volume, err = localOwnerWindowsEntry(file, current, sid, true)
		} else {
			identity, err = cutoverWindowsStat(file, sid, true, false)
			if err != nil {
				err = localOwnerRefusal(current, "a parent directory is not protected from other users")
			}
			volume = identity.Volume
		}
		if err != nil {
			return nil, err
		}
		if volume != chain.volume {
			return nil, localOwnerRefusal(current, "it is not on its drive's volume")
		}
	}
	if !cutoverWindowsExactPath(chain.final(), path) || !localOwnerWindowsSameVolume(chain.final(), root) {
		return nil, localOwnerRefusal(path, "its final path is not the requested local path")
	}
	complete = true
	return chain, nil
}

func localOwnerWindowsCreate(parent *os.File, name string, sd *windows.SECURITY_DESCRIPTOR) (*os.File, error) {
	objectName, err := windows.NewNTUnicodeString(name)
	if err != nil {
		return nil, err
	}
	oa := windows.OBJECT_ATTRIBUTES{RootDirectory: windows.Handle(parent.Fd()), ObjectName: objectName, Attributes: windows.OBJ_CASE_INSENSITIVE | windows.OBJ_DONT_REPARSE, SecurityDescriptor: sd}
	oa.Length = uint32(unsafe.Sizeof(oa))
	var handle windows.Handle
	var status windows.IO_STATUS_BLOCK
	access := uint32(windows.FILE_READ_ATTRIBUTES | windows.READ_CONTROL | windows.SYNCHRONIZE)
	share := uint32(windows.FILE_SHARE_READ | windows.FILE_SHARE_WRITE | windows.FILE_SHARE_DELETE)
	options := uint32(windows.FILE_DIRECTORY_FILE | windows.FILE_OPEN_REPARSE_POINT | windows.FILE_SYNCHRONOUS_IO_NONALERT)
	err = windows.NtCreateFile(&handle, access, &oa, &status, nil, 0, share, windows.FILE_CREATE, options, 0, 0)
	if err != nil {
		if handle != 0 && handle != windows.InvalidHandle {
			windows.CloseHandle(handle)
		}
		return nil, err
	}
	return os.NewFile(uintptr(handle), name), nil
}

// localOwnerWindowsEntry applies the strict rule to the store directory or a
// store file and returns its volume serial number.
func localOwnerWindowsEntry(file *os.File, name, sid string, directory bool) (uint64, error) {
	var id cutoverWindowsID
	var basic cutoverWindowsBasic
	var standard cutoverWindowsStandard
	handle := windows.Handle(file.Fd())
	for _, item := range []struct {
		class uint32
		ptr   unsafe.Pointer
		size  uintptr
	}{
		{windows.FileIdInfo, unsafe.Pointer(&id), unsafe.Sizeof(id)},
		{windows.FileBasicInfo, unsafe.Pointer(&basic), unsafe.Sizeof(basic)},
		{windows.FileStandardInfo, unsafe.Pointer(&standard), unsafe.Sizeof(standard)},
	} {
		if windows.GetFileInformationByHandleEx(handle, item.class, (*byte)(item.ptr), uint32(item.size)) != nil {
			return 0, localOwnerRefusal(name, "it cannot be inspected")
		}
	}
	switch {
	case standard.Deleted != 0:
		return 0, localOwnerRefusal(name, "it is being deleted")
	case basic.Attributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0:
		return 0, localOwnerRefusal(name, "it is a reparse point")
	case directory && standard.Directory == 0:
		return 0, localOwnerRefusal(name, "it is not a directory")
	case !directory && (standard.Directory != 0 || basic.Attributes&(windows.FILE_ATTRIBUTE_DEVICE|windows.FILE_ATTRIBUTE_OFFLINE) != 0):
		return 0, localOwnerRefusal(name, "it is not a regular file")
	case !directory && standard.Links != 1:
		return 0, localOwnerRefusal(name, "it has more than one hard link")
	case id.FileID == [16]byte{}:
		return 0, localOwnerRefusal(name, "its file identity is unavailable")
	}
	sd, err := windows.GetSecurityInfo(handle, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION)
	if err != nil {
		return 0, localOwnerRefusal(name, "its ownership is unavailable")
	}
	owner, _, err := sd.Owner()
	if err != nil || owner == nil || !localOwnerWindowsOwner(owner.String(), sid) {
		return 0, localOwnerRefusal(name, "it belongs to another OS principal")
	}
	if _, err = cutoverWindowsSecurity(handle, sid, directory, true); err != nil {
		return 0, localOwnerRefusal(name, "other users can modify, delete or change access to it")
	}
	if directory && !localOwnerWindowsInheritable(handle, sid) {
		return 0, localOwnerRefusal(name, "files created in it would inherit access for other users")
	}
	return id.Volume, nil
}

// localOwnerWindowsInheritable checks the grants a final directory passes to
// the DB, -wal, -shm and lock files created in it later. The shared ACE walk
// skips inherit-only ACEs, which do not apply to the directory itself, so
// every ACE that propagates (object or container inherit) is checked here:
// deny ACEs only restrict, an unknown type fails closed, and a write-class
// grant must go to a trusted principal or to CREATOR OWNER. CREATOR OWNER
// becomes the creator of each child, and only trusted principals can create
// children in a directory whose own ACEs passed the final rule. CREATOR GROUP
// and OWNER RIGHTS are not substituted that way and stay untrusted.
func localOwnerWindowsInheritable(handle windows.Handle, sid string) bool {
	sd, err := windows.GetSecurityInfo(handle, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
	if err != nil || !sd.IsValid() || sd.Length() > cutoverAuthorityMaxBytes {
		return false
	}
	acl, _, err := sd.DACL()
	if err != nil || acl == nil || acl.AceCount > 256 {
		return false
	}
	// The final-directory mask of cutoverWindowsSecurity; the file rights
	// write, append, EA and attributes share their bits with it.
	danger := uint32(windows.DELETE|windows.WRITE_DAC|windows.WRITE_OWNER|windows.GENERIC_ALL|windows.GENERIC_WRITE) | 0x2 | 0x4 | 0x10 | 0x40 | 0x100
	for i := uint32(0); i < uint32(acl.AceCount); i++ {
		var ace *windows.ACCESS_ALLOWED_ACE
		if windows.GetAce(acl, i, &ace) != nil || ace == nil || ace.Header.AceSize < 16 {
			return false
		}
		if ace.Header.AceFlags&(windows.OBJECT_INHERIT_ACE|windows.CONTAINER_INHERIT_ACE) == 0 {
			continue
		}
		switch ace.Header.AceType {
		case windows.ACCESS_DENIED_ACE_TYPE:
			continue
		case windows.ACCESS_ALLOWED_ACE_TYPE:
		default:
			return false
		}
		grantee := (*windows.SID)(unsafe.Pointer(&ace.SidStart))
		if !grantee.IsValid() || grantee.Len() > int(ace.Header.AceSize)-8 {
			return false
		}
		if s := grantee.String(); uint32(ace.Mask)&danger != 0 && s != "S-1-3-0" && !cutoverWindowsTrusted(s, sid) {
			return false
		}
	}
	return true
}

// localOwnerWindowsOwner is TASK-144 rule 1: the owner is exactly the process
// SID. SYSTEM, Administrators and TrustedInstaller may hold access, but an
// object they own is not privately owned by this user.
func localOwnerWindowsOwner(owner, sid string) bool { return sid != "" && owner == sid }

func localOwnerWindowsDrive(kind uint32) string {
	switch kind {
	case windows.DRIVE_FIXED:
		return ""
	case windows.DRIVE_REMOTE:
		return "it is on a network drive, not a local volume"
	case windows.DRIVE_REMOVABLE, windows.DRIVE_CDROM:
		return "it is on a removable drive, not a fixed local volume"
	default:
		return "it is not on a fixed local volume"
	}
}

// localOwnerWindowsSameVolume checks that the handle's final path lies on the
// volume mounted at root, so a drive letter substituted for a folder of
// another volume cannot stand in for it.
func localOwnerWindowsSameVolume(file *os.File, root string) bool {
	rootName, err := windows.UTF16PtrFromString(root)
	if err != nil {
		return false
	}
	var volume [64]uint16
	var final [4096]uint16
	if windows.GetVolumeNameForVolumeMountPoint(rootName, &volume[0], uint32(len(volume))) != nil {
		return false
	}
	n, err := windows.GetFinalPathNameByHandle(windows.Handle(file.Fd()), &final[0], uint32(len(final)), localOwnerWindowsVolumeGUID)
	if err != nil || n >= uint32(len(final)) {
		return false
	}
	name := windows.UTF16ToString(volume[:])
	return strings.HasSuffix(name, "\\") && len(name) > 1 && strings.HasPrefix(strings.ToLower(windows.UTF16ToString(final[:n])), strings.ToLower(name))
}

// Exact equality is intentional: SameVolume's descendant-prefix check does
// not establish that DELETE applies to an immovable volume root.
func localOwnerWindowsExactVolumeRoot(file *os.File, root string) bool {
	rootName, err := windows.UTF16PtrFromString(root)
	if err != nil {
		return false
	}
	var volume [64]uint16
	var final [4096]uint16
	if windows.GetVolumeNameForVolumeMountPoint(rootName, &volume[0], uint32(len(volume))) != nil {
		return false
	}
	n, err := windows.GetFinalPathNameByHandle(windows.Handle(file.Fd()), &final[0], uint32(len(final)), localOwnerWindowsVolumeGUID)
	if err != nil || n == 0 || n >= uint32(len(final)) {
		return false
	}
	name := windows.UTF16ToString(volume[:])
	return strings.HasPrefix(strings.ToLower(name), `\\?\volume{`) && strings.HasSuffix(name, `}\`) &&
		strings.EqualFold(windows.UTF16ToString(final[:n]), name)
}
