//go:build windows

package store

import (
	"os"
	"path/filepath"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"
)

// Compatibility observation only, never an authority/DACL/quiescence witness.
type cutoverInventoryWindowsPin struct {
	file *os.File
	id   cutoverWindowsID
	size int64
}

func cutoverInventoryWindowsOpen(path string, read bool) (*os.File, error) {
	if !filepath.IsAbs(path) || strings.ContainsRune(path, '\x00') || len(path) > 4096 {
		return nil, cutoverReadError()
	}
	name := "\\??\\" + filepath.Clean(path)
	if strings.HasPrefix(path, "\\\\") {
		name = "\\??\\UNC\\" + strings.TrimPrefix(filepath.Clean(path), "\\\\")
	}
	native, err := windows.NewNTUnicodeString(name)
	if err != nil {
		return nil, cutoverReadError()
	}
	oa := windows.OBJECT_ATTRIBUTES{ObjectName: native, Attributes: windows.OBJ_CASE_INSENSITIVE}
	oa.Length = uint32(unsafe.Sizeof(oa))
	access := uint32(windows.FILE_READ_ATTRIBUTES | windows.SYNCHRONIZE)
	share := uint32(windows.FILE_SHARE_READ | windows.FILE_SHARE_WRITE | windows.FILE_SHARE_DELETE)
	if read {
		access |= windows.GENERIC_READ
		share = windows.FILE_SHARE_READ | windows.FILE_SHARE_WRITE
	}
	options := uint32(windows.FILE_OPEN_REPARSE_POINT | windows.FILE_NON_DIRECTORY_FILE | windows.FILE_SYNCHRONOUS_IO_NONALERT | windows.FILE_COMPLETE_IF_OPLOCKED)
	var handle windows.Handle
	var status windows.IO_STATUS_BLOCK
	if err = windows.NtCreateFile(&handle, access, &oa, &status, nil, 0, share, windows.FILE_OPEN, options, 0, 0); err != nil {
		if handle != 0 && handle != windows.InvalidHandle {
			windows.CloseHandle(handle)
		}
		return nil, cutoverReadError()
	}
	return os.NewFile(uintptr(handle), path), nil
}

func cutoverInventoryWindowsIdentity(file *os.File, maxBytes int64) (cutoverWindowsID, int64, error) {
	var zero, id cutoverWindowsID
	var basic cutoverWindowsBasic
	var standard cutoverWindowsStandard
	if file == nil {
		return zero, 0, cutoverReadError()
	}
	handle := windows.Handle(file.Fd())
	kind, err := windows.GetFileType(handle)
	if err != nil || kind != windows.FILE_TYPE_DISK {
		return zero, 0, cutoverReadError()
	}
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
			return zero, 0, cutoverReadError()
		}
	}
	if id.FileID == [16]byte{} || standard.Deleted != 0 || standard.Directory != 0 || standard.Size < 0 || standard.Size > maxBytes || basic.Attributes&(windows.FILE_ATTRIBUTE_DIRECTORY|windows.FILE_ATTRIBUTE_REPARSE_POINT|windows.FILE_ATTRIBUTE_DEVICE|windows.FILE_ATTRIBUTE_OFFLINE) != 0 {
		return zero, 0, cutoverReadError()
	}
	return id, standard.Size, nil
}

func pinCutoverInventoryWindowsFile(path string, maxBytes int64) (cutoverInventoryWindowsPin, error) {
	var zero cutoverInventoryWindowsPin
	file, err := cutoverInventoryWindowsOpen(path, false)
	if err != nil {
		return zero, err
	}
	id, size, err := cutoverInventoryWindowsIdentity(file, maxBytes)
	if err != nil {
		file.Close()
		return zero, err
	}
	return cutoverInventoryWindowsPin{file, id, size}, nil
}

func readPinnedCutoverInventoryWindowsFile(path string, pin cutoverInventoryWindowsPin, maxBytes int64) (*os.File, error) {
	// Re-prove the still-open original pin; a closed/zero/error never falls back.
	id, size, err := cutoverInventoryWindowsIdentity(pin.file, maxBytes)
	if err != nil || id != pin.id || size != pin.size {
		return nil, cutoverReadError()
	}
	file, err := cutoverInventoryWindowsOpen(path, true)
	if err != nil {
		return nil, err
	}
	actual, actualSize, err := cutoverInventoryWindowsIdentity(file, maxBytes)
	if err != nil || actual != id || actualSize != size {
		file.Close()
		return nil, cutoverReadError()
	}
	return file, nil
}

func openCutoverInventoryFile(path string, maxBytes int64) (*os.File, func(), error) {
	// Native pin, rather than Windows cached Lstat, is the observation point.
	if _, err := os.Lstat(path); os.IsNotExist(err) {
		return nil, nil, nil
	} else if err != nil {
		return nil, nil, cutoverReadError()
	}
	pin, err := pinCutoverInventoryWindowsFile(path, maxBytes)
	if err != nil {
		return nil, nil, err
	}
	file, err := readPinnedCutoverInventoryWindowsFile(path, pin, maxBytes)
	if err != nil {
		pin.file.Close()
		return nil, nil, err
	}
	return file, func() { pin.file.Close() }, nil
}
