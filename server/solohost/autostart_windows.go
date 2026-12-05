//go:build windows

package solohost

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

// IShellLinkW writes a normal per-user Startup shortcut. Target and arguments
// are separate Unicode fields, so paths never pass through a command shell.
var createCOMObject = windows.NewLazySystemDLL("ole32.dll").NewProc("CoCreateInstance")
var shellClass = windows.GUID{Data1: 0x00021401, Data4: [8]byte{0xc0, 0, 0, 0, 0, 0, 0, 0x46}}
var shellLinkW = windows.GUID{Data1: 0x000214f9, Data4: [8]byte{0xc0, 0, 0, 0, 0, 0, 0, 0x46}}
var persistFile = windows.GUID{Data1: 0x0000010b, Data4: [8]byte{0xc0, 0, 0, 0, 0, 0, 0, 0x46}}

type comObject struct{ methods *[21]uintptr }

func hr(v uintptr) error {
	if int32(v) < 0 {
		return fmt.Errorf("Windows Shell shortcut failed (HRESULT 0x%08x)", uint32(v))
	}
	return nil
}

//go:uintptrescapes
func (o *comObject) invoke(slot int, params ...uintptr) error {
	args := append([]uintptr{uintptr(unsafe.Pointer(o))}, params...)
	r, _, _ := syscall.SyscallN(o.methods[slot], args...)
	return hr(r)
}
func withLink(action func(*comObject, *comObject) error) error {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	// S_FALSE means the calling thread was already initialized in this model.
	init := windows.NewLazySystemDLL("ole32.dll").NewProc("CoInitializeEx")
	r, _, _ := init.Call(0, windows.COINIT_APARTMENTTHREADED)
	if uint32(r) != 0x80010106 {
		if err := hr(r); err != nil {
			return err
		}
		defer windows.CoUninitialize()
	}
	var link *comObject
	r, _, _ = createCOMObject.Call(uintptr(unsafe.Pointer(&shellClass)), 0, 1, uintptr(unsafe.Pointer(&shellLinkW)), uintptr(unsafe.Pointer(&link)))
	if err := hr(r); err != nil {
		return err
	}
	defer link.invoke(2)
	var persist *comObject
	if err := link.invoke(0, uintptr(unsafe.Pointer(&persistFile)), uintptr(unsafe.Pointer(&persist))); err != nil {
		return err
	}
	defer persist.invoke(2)
	return action(link, persist)
}

const startupDescription = "Start this Quipu Solo shared host at Windows sign-in."

var errForeignShortcut = errors.New("preserved existing Startup shortcut with different settings")

func writeShortcut(path, program, data string) error {
	args := "host sign-in --data " + windows.EscapeArg(data)
	return withLink(func(link, persist *comObject) error {
		for _, field := range []struct {
			slot int
			text string
		}{{20, program}, {11, args}, {7, startupDescription}} {
			value, err := windows.UTF16PtrFromString(field.text)
			if err != nil {
				return err
			}
			err = link.invoke(field.slot, uintptr(unsafe.Pointer(value)))
			runtime.KeepAlive(value)
			if err != nil {
				return err
			}
		}
		// The shell starts only a short, non-activating launcher. Its
		// independent controller and resident host both use CREATE_NO_WINDOW.
		if err := link.invoke(15, windows.SW_SHOWMINNOACTIVE); err != nil {
			return err
		}
		p, err := windows.UTF16PtrFromString(path)
		if err != nil {
			return err
		}
		err = persist.invoke(6, uintptr(unsafe.Pointer(p)), 1)
		runtime.KeepAlive(p)
		return err
	})
}

var memStream = windows.NewLazySystemDLL("shlwapi.dll").NewProc("SHCreateMemStream")
var persistStream = windows.GUID{Data1: 0x00000109, Data4: [8]byte{0xc0, 0, 0, 0, 0, 0, 0, 0x46}}

func verifyShortcut(image []byte, program, data string) error {
	return withLink(func(link, _ *comObject) error {
		var loader *comObject
		if err := link.invoke(0, uintptr(unsafe.Pointer(&persistStream)), uintptr(unsafe.Pointer(&loader))); err != nil {
			return err
		}
		defer loader.invoke(2)
		stream, _, _ := memStream.Call(uintptr(unsafe.Pointer(&image[0])), uintptr(len(image)))
		runtime.KeepAlive(image)
		if stream == 0 {
			return errors.New("could not read Windows shortcut")
		}
		// SHCreateMemStream returns an IStream interface pointer in the native return register.
		streamObject := *(**comObject)(unsafe.Pointer(&stream))
		defer streamObject.invoke(2)
		if err := loader.invoke(5, stream); err != nil {
			return err
		}
		read := func(slot int) (string, error) {
			buf := make([]uint16, 32768)
			fields := []uintptr{uintptr(unsafe.Pointer(&buf[0])), uintptr(len(buf))}
			if slot == 3 {
				fields = append(fields, 0, 4)
			} // SLGP_RAWPATH; do not resolve or open a target.
			err := link.invoke(slot, fields...)
			return windows.UTF16ToString(buf), err
		}
		target, e := read(3)
		if e != nil {
			return e
		}
		raw, e := read(10)
		if e != nil {
			return e
		}
		label, e := read(6)
		if e != nil {
			return e
		}
		args, e := windows.DecomposeCommandLine(raw)
		if e != nil || !samePath(target, program) || label != startupDescription || len(args) != 4 ||
			args[0] != "host" || args[1] != "sign-in" || args[2] != "--data" || !samePath(args[3], data) {
			return errForeignShortcut
		}
		return nil
	})
}

// Decode bytes from the same handle that authorizes deletion. Deny writes
// and replacement throughout verification; never unlink a pathname re-read.
func inspectShortcut(path, program, data string, remove bool) error {
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return err
	}
	access := uint32(windows.GENERIC_READ)
	if remove {
		access |= windows.DELETE
	}
	h, err := windows.CreateFile(p, access, windows.FILE_SHARE_READ, nil, windows.OPEN_EXISTING, windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	if err != nil {
		return err
	}
	f := os.NewFile(uintptr(h), path)
	defer f.Close()
	var entry windows.ByHandleFileInformation
	if err = windows.GetFileInformationByHandle(h, &entry); err != nil {
		return err
	}
	if entry.FileAttributes&(windows.FILE_ATTRIBUTE_REPARSE_POINT|windows.FILE_ATTRIBUTE_DIRECTORY) != 0 || entry.NumberOfLinks != 1 {
		return errors.New("unverified Startup shortcut file")
	}
	const max = 1 << 20
	image, err := io.ReadAll(io.LimitReader(f, max+1))
	if err != nil {
		return err
	}
	if len(image) == 0 || len(image) > max {
		return errors.New("invalid Startup shortcut size")
	}
	if err = verifyShortcut(image, program, data); err != nil {
		return err
	}
	if remove {
		dispose := uint32(1)
		return windows.SetFileInformationByHandle(h, windows.FileDispositionInfo, (*byte)(unsafe.Pointer(&dispose)), 4)
	}
	return nil
}

func startupDirectory() (string, error) {
	if os.Getenv("QUIPU_SOLO_TEST_ROOT") != "" {
		// The project test harness supplies a disposable profile. Never query
		// the interactive Windows account's real Startup folder in a fixture.
		roaming, err := os.UserConfigDir()
		if err != nil || !filepath.IsAbs(roaming) {
			return "", errors.New("absolute fixture AppData required")
		}
		profile, err := os.UserHomeDir()
		if err != nil {
			return "", err
		}
		root := os.Getenv("QUIPU_SOLO_TEST_ROOT")
		if !filepath.IsAbs(root) {
			return "", errors.New("absolute synthetic test root required")
		}
		if !samePath(filepath.Dir(roaming), profile) || !samePath(filepath.Dir(root), profile) {
			// A caller that has only changed the test root must never reach
			// the real user's (normally nested) AppData/Startup directory.
			return filepath.Join(root, "Startup"), nil
		}
		return filepath.Join(roaming, "Microsoft", "Windows", "Start Menu", "Programs", "Startup"), nil
	}
	return windows.KnownFolderPath(windows.FOLDERID_Startup, windows.KF_FLAG_DONT_VERIFY)
}
func (Controller) SetAutostart(program, data string, enable bool) error {
	b, err := bind(program, data)
	if err != nil {
		return err
	}
	dir, err := startupDirectory()
	if err != nil {
		return err
	}
	return setShortcut(dir, b.program, b.data, enable)
}
func setShortcut(dir, program, data string, enable bool) error {
	path := filepath.Join(dir, "Quipu Solo.lnk")
	stat, err := os.Lstat(path)
	if err == nil {
		if !stat.Mode().IsRegular() {
			return errors.New("existing Startup shortcut is not a regular file")
		}
		if err = inspectShortcut(path, program, data, !enable); err != nil {
			// Disabling this installation cannot revoke another installation's
			// verified login action, and no change is needed for this one.
			if !enable && errors.Is(err, errForeignShortcut) {
				return nil
			}
			return err
		}
		return nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if !enable {
		return nil
	}
	if !filepath.IsAbs(program) || !filepath.IsAbs(data) || strings.ContainsAny(program+data, "\r\n\x00") {
		return errors.New("invalid Startup shortcut paths")
	}
	if err = os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	// Stage outside Startup so an interrupted write cannot become a login action.
	temp, err := os.MkdirTemp(filepath.Dir(dir), ".quipu-shortcut-")
	if err != nil {
		return err
	}
	defer os.Remove(temp)
	staged := filepath.Join(temp, "Quipu Solo.lnk")
	defer os.Remove(staged)
	if err = writeShortcut(staged, program, data); err != nil {
		return err
	}
	if err = inspectShortcut(staged, program, data, false); err != nil {
		return err
	}
	src, err := windows.UTF16PtrFromString(staged)
	if err != nil {
		return err
	}
	dst, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return err
	}
	if err = windows.MoveFileEx(src, dst, windows.MOVEFILE_WRITE_THROUGH); errors.Is(err, windows.ERROR_ALREADY_EXISTS) || errors.Is(err, windows.ERROR_FILE_EXISTS) {
		return inspectShortcut(path, program, data, false)
	}
	return err
}
