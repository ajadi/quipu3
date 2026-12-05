//go:build windows

package store

import (
	"crypto/sha256"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"unicode/utf8"
	"unsafe"

	"golang.org/x/sys/windows"
)

// Windows evidence deliberately has its own domain and full FILE_ID_128. A
// truncated Unix-shaped inode is not an identity for an NTFS file.
type cutoverWindowsIdentity struct {
	Present                    bool
	Volume                     uint64
	FileID                     [16]byte
	Size                       int64
	Attributes                 uint32
	Links                      uint32
	Created, Modified, Changed int64
	Security                   string
}

type cutoverWindowsID struct {
	Volume uint64
	FileID [16]byte
}
type cutoverWindowsBasic struct {
	Created, Accessed, Modified, Changed int64
	Attributes                           uint32
	Padding                              uint32
}
type cutoverWindowsStandard struct {
	Allocated, Size    int64
	Links              uint32
	Deleted, Directory uint8
	Padding            uint16
}

func cutoverWindowsPath(path string) bool {
	if len(path) < 4 || len(path) > 4096 || !utf8.ValidString(path) || strings.ContainsAny(path, "/\x00") ||
		path[1:3] != ":\\" || !((path[0] >= 'A' && path[0] <= 'Z') || (path[0] >= 'a' && path[0] <= 'z')) || filepath.Clean(path) != path {
		return false
	}
	for _, component := range strings.Split(path[3:], "\\") {
		if component == "" || strings.ContainsAny(component, ":*?\"<>|") || strings.HasSuffix(component, ".") || strings.HasSuffix(component, " ") {
			return false
		}
	}
	return true
}

func cutoverWindowsPrincipal() (string, error) {
	// Callers lock their OS thread through use. Any thread impersonation is
	// refused; ownership/elevation never substitutes for an explicit grant.
	var token windows.Token
	err := windows.OpenThreadToken(windows.CurrentThread(), windows.TOKEN_QUERY, true, &token)
	if err == nil {
		token.Close()
		return "", errCutoverAuthority
	}
	if err != windows.ERROR_NO_TOKEN {
		return "", errCutoverAuthority
	}
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil || user.User.Sid == nil || !user.User.Sid.IsValid() {
		return "", errCutoverAuthority
	}
	return user.User.Sid.String(), nil
}

func cutoverWindowsTrusted(sid, principal string) bool {
	return sid == principal && principal != "" || sid == "S-1-5-18" || sid == "S-1-5-32-544" ||
		sid == "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464"
}

func cutoverWindowsSecurity(handle windows.Handle, principal string, directory, final bool) (string, error) {
	return cutoverWindowsSecurityMask(handle, principal, cutoverWindowsDanger(directory, final))
}

func cutoverWindowsDanger(directory, final bool) uint32 {
	danger := uint32(windows.DELETE | windows.WRITE_DAC | windows.WRITE_OWNER | windows.GENERIC_ALL | windows.GENERIC_WRITE)
	if directory {
		danger |= 0x40 // FILE_DELETE_CHILD
	}
	if !directory || final {
		danger |= 0x2 | 0x4 | 0x10 | 0x100
	}
	return danger
}

func cutoverWindowsSecurityMask(handle windows.Handle, principal string, danger uint32) (string, error) {
	sd, err := windows.GetSecurityInfo(handle, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION|windows.GROUP_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	if err != nil || !sd.IsValid() || sd.Length() > cutoverAuthorityMaxBytes {
		return "", errCutoverAuthority
	}
	owner, _, err := sd.Owner()
	if err != nil || owner == nil || !cutoverWindowsTrusted(owner.String(), principal) {
		return "", errCutoverAuthority
	}
	acl, _, err := sd.DACL()
	if err != nil || acl == nil || acl.AceCount > 256 {
		return "", errCutoverAuthority
	}
	for i := uint32(0); i < uint32(acl.AceCount); i++ {
		var ace *windows.ACCESS_ALLOWED_ACE
		if windows.GetAce(acl, i, &ace) != nil || ace == nil || ace.Header.AceSize < 16 {
			return "", errCutoverAuthority
		}
		if ace.Header.AceFlags&windows.INHERIT_ONLY_ACE != 0 {
			continue
		}
		if ace.Header.AceType == windows.ACCESS_DENIED_ACE_TYPE {
			continue
		}
		if ace.Header.AceType != windows.ACCESS_ALLOWED_ACE_TYPE {
			return "", errCutoverAuthority
		}
		sid := (*windows.SID)(unsafe.Pointer(&ace.SidStart))
		if !sid.IsValid() || sid.Len() > int(ace.Header.AceSize)-8 {
			return "", errCutoverAuthority
		}
		if uint32(ace.Mask)&danger != 0 && !cutoverWindowsTrusted(sid.String(), principal) {
			return "", errCutoverAuthority
		}
	}
	return fmt.Sprintf("%x", sha256.Sum256([]byte(sd.String()))), nil
}

func cutoverWindowsStat(file *os.File, principal string, directory, final bool) (cutoverWindowsIdentity, error) {
	return cutoverWindowsStatMask(file, principal, directory, cutoverWindowsDanger(directory, final))
}

func cutoverWindowsStatMask(file *os.File, principal string, directory bool, danger uint32) (cutoverWindowsIdentity, error) {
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
			return cutoverWindowsIdentity{}, errCutoverAuthority
		}
	}
	if standard.Deleted != 0 || (standard.Directory != 0) != directory || basic.Attributes&(windows.FILE_ATTRIBUTE_REPARSE_POINT|windows.FILE_ATTRIBUTE_DEVICE|windows.FILE_ATTRIBUTE_OFFLINE) != 0 ||
		!directory && (standard.Links != 1 || standard.Size < 0 || standard.Size > cutoverMaxSourceBytes) || id.FileID == [16]byte{} {
		return cutoverWindowsIdentity{}, errCutoverAuthority
	}
	security, err := cutoverWindowsSecurityMask(handle, principal, danger)
	if err != nil {
		return cutoverWindowsIdentity{}, err
	}
	result := cutoverWindowsIdentity{Present: true, Volume: id.Volume, FileID: id.FileID, Attributes: basic.Attributes, Security: security}
	if !directory {
		result.Size, result.Links, result.Created, result.Modified, result.Changed = standard.Size, standard.Links, basic.Created, basic.Modified, basic.Changed
	}
	return result, nil
}

func cutoverWindowsChild(parent *os.File, name string, directory bool) (*os.File, error) {
	return cutoverWindowsOpen(parent, name, directory, false)
}

func cutoverWindowsOpen(parent *os.File, name string, directory, read bool) (*os.File, error) {
	objectName, err := windows.NewNTUnicodeString(name)
	if err != nil {
		return nil, err
	}
	oa := windows.OBJECT_ATTRIBUTES{ObjectName: objectName, Attributes: windows.OBJ_CASE_INSENSITIVE | windows.OBJ_DONT_REPARSE}
	if parent != nil {
		oa.RootDirectory = windows.Handle(parent.Fd())
	}
	oa.Length = uint32(unsafe.Sizeof(oa))
	// Even a read-only oplock holder can withhold acknowledgment indefinitely.
	// Complete the open without waiting and reject EVERY nonzero NTSTATUS,
	// including the alternate success STATUS_OPLOCK_BREAK_IN_PROGRESS. No raw
	// read may use a handle returned while another client's break is pending.
	options := uint32(windows.FILE_OPEN_REPARSE_POINT | windows.FILE_SYNCHRONOUS_IO_NONALERT | windows.FILE_COMPLETE_IF_OPLOCKED)
	if directory {
		options |= windows.FILE_DIRECTORY_FILE
	} else {
		options |= windows.FILE_NON_DIRECTORY_FILE
	}
	var handle windows.Handle
	var status windows.IO_STATUS_BLOCK
	access := uint32(windows.FILE_READ_ATTRIBUTES | windows.READ_CONTROL | windows.SYNCHRONIZE)
	share := uint32(windows.FILE_SHARE_READ | windows.FILE_SHARE_WRITE | windows.FILE_SHARE_DELETE)
	if read {
		access |= windows.FILE_READ_DATA
		share = windows.FILE_SHARE_READ
	}
	err = windows.NtCreateFile(&handle, access, &oa, &status, nil, 0, share, windows.FILE_OPEN, options, 0, 0)
	if err != nil {
		if handle != 0 && handle != windows.InvalidHandle {
			windows.CloseHandle(handle)
		}
		return nil, err
	}
	return os.NewFile(uintptr(handle), name), nil
}

func cutoverWindowsReadHandle(parent *os.File, name string, pinned *os.File) (*os.File, error) {
	file, err := cutoverWindowsOpen(parent, name, false, true)
	if err != nil {
		return nil, err
	}
	var expected, actual cutoverWindowsID
	for _, item := range []struct {
		file *os.File
		id   *cutoverWindowsID
	}{{pinned, &expected}, {file, &actual}} {
		if windows.GetFileInformationByHandleEx(windows.Handle(item.file.Fd()), windows.FileIdInfo, (*byte)(unsafe.Pointer(item.id)), uint32(unsafe.Sizeof(*item.id))) != nil {
			file.Close()
			return nil, errCutoverAuthority
		}
	}
	if expected != actual || expected.FileID == [16]byte{} {
		file.Close()
		return nil, errCutoverAuthority
	}
	return file, nil
}

func cutoverWindowsExactPath(file *os.File, path string) bool {
	var final [4096]uint16
	n, err := windows.GetFinalPathNameByHandle(windows.Handle(file.Fd()), &final[0], uint32(len(final)), 0)
	return err == nil && n < uint32(len(final)) && strings.EqualFold(windows.UTF16ToString(final[:n]), "\\\\?\\"+path)
}

type cutoverWindowsDirectory struct {
	path       string
	principal  string
	files      []*os.File
	identities []cutoverWindowsIdentity
}

func (d *cutoverWindowsDirectory) close() {
	for i := len(d.files) - 1; i >= 0; i-- {
		d.files[i].Close()
	}
}
func (d *cutoverWindowsDirectory) parent() *os.File { return d.files[len(d.files)-1] }

func cutoverWindowsOpenDirectory(path, principal string) (*cutoverWindowsDirectory, error) {
	if !cutoverWindowsPath(path) {
		return nil, errCutoverAuthority
	}
	d := &cutoverWindowsDirectory{path: path, principal: principal}
	complete := false
	defer func() {
		if !complete {
			d.close()
		}
	}()
	root, err := cutoverWindowsOpen(nil, "\\??\\"+path[:3], true, false)
	if err != nil {
		return nil, errCutoverAuthority
	}
	d.files = append(d.files, root)
	var fs [32]uint16
	if windows.GetVolumeInformationByHandle(windows.Handle(root.Fd()), nil, 0, nil, nil, nil, &fs[0], uint32(len(fs))) != nil || windows.UTF16ToString(fs[:]) != "NTFS" {
		return nil, errCutoverAuthority
	}
	parts := strings.Split(path[3:], "\\")
	for i := 0; i <= len(parts); i++ {
		if i > 0 {
			file, err := cutoverWindowsChild(d.parent(), parts[i-1], true)
			if err != nil {
				return nil, errCutoverAuthority
			}
			d.files = append(d.files, file)
		}
		identity, err := cutoverWindowsStat(d.parent(), principal, true, i == len(parts))
		if err != nil || i > 0 && identity.Volume != d.identities[0].Volume {
			return nil, errCutoverAuthority
		}
		d.identities = append(d.identities, identity)
	}
	if !cutoverWindowsExactPath(d.parent(), path) {
		return nil, errCutoverAuthority
	}
	complete = true
	return d, nil
}

func (d *cutoverWindowsDirectory) check() error {
	current, err := cutoverWindowsOpenDirectory(d.path, d.principal)
	if err != nil {
		return err
	}
	defer current.close()
	if len(current.identities) != len(d.identities) {
		return errCutoverAuthority
	}
	for i, expected := range d.identities {
		actual, err := cutoverWindowsStat(d.files[i], d.principal, true, i == len(d.files)-1)
		if err != nil || actual != expected || current.identities[i] != expected {
			return errCutoverAuthority
		}
	}
	return nil
}
