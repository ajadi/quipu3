//go:build windows

package winservice

import (
	"bytes"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"
)

// The open/create pattern is the existing Core cutover/local-owner primitive:
// one component relative to a retained parent, OBJ_DONT_REPARSE, and rejection
// of every nonzero NTSTATUS (including incomplete oplock success).
func relativeServiceOpen(parent *os.File, name string, directory, read, mutate, create bool, sd *windows.SECURITY_DESCRIPTOR) (*os.File, error) {
	if parent != nil && (name == "" || name == "." || name == ".." || strings.ContainsAny(name, `\/:*?"<>|`+"\x00") || strings.HasSuffix(name, ".") || strings.HasSuffix(name, " ")) {
		return nil, serviceError("E_SERVICE_COMPONENT")
	}
	unicode, e := windows.NewNTUnicodeString(name)
	if e != nil {
		return nil, serviceError("E_SERVICE_COMPONENT")
	}
	oa := windows.OBJECT_ATTRIBUTES{ObjectName: unicode, Attributes: windows.OBJ_CASE_INSENSITIVE | windows.OBJ_DONT_REPARSE, SecurityDescriptor: sd}
	oa.Length = uint32(unsafe.Sizeof(oa))
	if parent != nil {
		oa.RootDirectory = windows.Handle(parent.Fd())
	}
	options := uint32(windows.FILE_OPEN_REPARSE_POINT | windows.FILE_SYNCHRONOUS_IO_NONALERT | windows.FILE_COMPLETE_IF_OPLOCKED)
	if directory {
		options |= windows.FILE_DIRECTORY_FILE
	} else {
		options |= windows.FILE_NON_DIRECTORY_FILE
	}
	access := uint32(windows.READ_CONTROL | windows.FILE_READ_ATTRIBUTES | windows.SYNCHRONIZE)
	if read {
		if directory {
			access |= windows.FILE_LIST_DIRECTORY
		} else {
			access |= windows.FILE_READ_DATA
		}
	}
	if mutate {
		access |= windows.DELETE
		if !directory {
			access |= windows.FILE_WRITE_DATA
		}
	}
	if create && !directory {
		access |= windows.FILE_WRITE_DATA
	}
	disposition := uint32(windows.FILE_OPEN)
	if create {
		disposition = windows.FILE_CREATE
	}
	var h windows.Handle
	var status windows.IO_STATUS_BLOCK
	e = windows.NtCreateFile(&h, access, &oa, &status, nil, 0, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE, disposition, options, 0, 0)
	runtime.KeepAlive(sd)
	if e != nil {
		if h != 0 && h != windows.InvalidHandle {
			windows.CloseHandle(h)
		}
		return nil, serviceError("E_SERVICE_PATH_OPEN")
	}
	return os.NewFile(uintptr(h), name), nil
}

func serviceDirectoryNames(path string, control bool, serviceSID, operatorSID string, limit int) ([]string, error) {
	if limit < 0 || limit > 1024 {
		return nil, serviceError("E_SERVICE_DIRECTORY_BOUND")
	}
	held, e := openCheckedPath(path, true, control, serviceSID, operatorSID)
	if e != nil {
		return nil, e
	}
	defer held.Close()
	// Go 1.27 Windows File.ReadDir uses this retained directory HANDLE with
	// GetFileInformationByHandleEx, not a fresh absolute directory traversal.
	entries, e := held.File().ReadDir(limit + 1)
	if e != nil && e != io.EOF {
		return nil, serviceError("E_SERVICE_DIRECTORY_READ")
	}
	if len(entries) > limit {
		return nil, serviceError("E_SERVICE_DIRECTORY_BOUND")
	}
	names := make([]string, len(entries))
	for i, v := range entries {
		names[i] = v.Name()
	}
	sort.Strings(names)
	return names, nil
}

type serviceFileIdentity struct {
	Volume uint64
	ID     [16]byte
}

func serviceIdentity(f *os.File) (serviceFileIdentity, error) {
	var id serviceFileIdentity
	e := windows.GetFileInformationByHandleEx(windows.Handle(f.Fd()), windows.FileIdInfo, (*byte)(unsafe.Pointer(&id)), uint32(unsafe.Sizeof(id)))
	if e != nil || id.ID == [16]byte{} {
		return id, serviceError("E_SERVICE_FILE_ID")
	}
	return id, nil
}

func renameServiceSibling(source, target string, directory, control bool, serviceSID, operatorSID string, replace bool) error {
	if !strings.EqualFold(filepath.Dir(source), filepath.Dir(target)) {
		return serviceError("E_SERVICE_RENAME_SCOPE")
	}
	return renameServiceObject(source, target, directory, control, serviceSID, operatorSID, replace)
}

func renameServiceObject(source, target string, directory, control bool, serviceSID, operatorSID string, replace bool) error {
	held, e := openServicePath(source, directory, control, serviceSID, operatorSID, true)
	if e != nil {
		return e
	}
	defer held.Close()
	if len(held.files) < 2 {
		return serviceError("E_SERVICE_RENAME_SCOPE")
	}
	targetParent, e := openCheckedPath(filepath.Dir(target), true, control, serviceSID, operatorSID)
	if e != nil {
		return e
	}
	defer targetParent.Close()
	parent := targetParent.File()
	sourceID, e := serviceIdentity(held.File())
	if e != nil {
		return e
	}
	parentID, e := serviceIdentity(parent)
	if e != nil || parentID.Volume != sourceID.Volume {
		return serviceError("E_SERVICE_RENAME_SCOPE")
	}
	name, e := windows.UTF16FromString(filepath.Base(target))
	if e != nil || len(name) < 2 {
		return serviceError("E_SERVICE_RENAME")
	}
	// Same ABI as the pinned x/sys native FileRenameInformation test.
	type renameInformation struct {
		Flags  uint32
		Root   windows.Handle
		Length uint32
		Name   [1]uint16
	}
	var header renameInformation
	size := int(unsafe.Offsetof(header.Name)) + (len(name)-1)*2
	b := make([]byte, size)
	info := (*renameInformation)(unsafe.Pointer(&b[0]))
	if replace {
		info.Flags = 1
	}
	info.Root = windows.Handle(parent.Fd())
	info.Length = uint32((len(name) - 1) * 2)
	copy(unsafe.Slice(&info.Name[0], len(name)-1), name[:len(name)-1])
	var status windows.IO_STATUS_BLOCK
	if e = windows.NtSetInformationFile(windows.Handle(held.File().Fd()), &status, &b[0], uint32(len(b)), windows.FileRenameInformation); e != nil {
		return serviceError("E_SERVICE_RENAME")
	}
	if !directory && held.File().Sync() != nil {
		return serviceError("E_SERVICE_RENAME_SYNC")
	}
	return nil
}

func discardServiceHandle(f *os.File) error {
	var status windows.IO_STATUS_BLOCK
	remove := byte(1)
	if windows.NtSetInformationFile(windows.Handle(f.Fd()), &status, &remove, 1, windows.FileDispositionInformation) != nil {
		return serviceError("E_SERVICE_DELETE")
	}
	return nil
}

func removeServiceFile(path string, control bool, serviceSID, operatorSID string, expected []byte) error {
	held, e := openServicePath(path, false, control, serviceSID, operatorSID, true)
	if e != nil {
		return e
	}
	defer held.Close()
	b, e := readHeld(held.File(), 65536)
	if e != nil || !bytes.Equal(b, expected) {
		return serviceError("E_SERVICE_DELETE_BINDING")
	}
	return discardServiceHandle(held.File())
}

// Before handing the sealed installation to independently opening Inno/SCM,
// reopen through the checked root and compare full file identities. Protected
// nonempty parents then cannot be renamed/deleted or newly made reparse points
// by an untrusted principal; no mutable ancestor is relied on while empty.
func (p *heldPath) Stable() error {
	current, e := openCheckedPath(p.path, p.directory, p.control, p.serviceSID, p.operatorSID)
	if e != nil {
		return e
	}
	defer current.Close()
	if len(p.files) != len(current.files) {
		return serviceError("E_SERVICE_PATH_CHANGED")
	}
	for i, f := range p.files {
		var info windows.ByHandleFileInformation
		if windows.GetFileInformationByHandle(windows.Handle(f.Fd()), &info) != nil || info.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
			return serviceError("E_SERVICE_PATH_CHANGED")
		}
		a, e := serviceIdentity(f)
		if e != nil {
			return e
		}
		b, e := serviceIdentity(current.files[i])
		if e != nil || a != b {
			return serviceError("E_SERVICE_PATH_CHANGED")
		}
	}
	return nil
}
