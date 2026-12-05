//go:build windows

package winservice

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"unsafe"

	winio "github.com/Microsoft/go-winio"
	"golang.org/x/sys/windows"
)

const systemSID = "S-1-5-18"
const adminsSID = "S-1-5-32-544"
const installerSID = "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464"

func serviceError(code string) error { return errors.New(code) }
func systemTrusted(sid string) bool {
	return sid == systemSID || sid == adminsSID || sid == installerSID
}
func tokenSID() (string, error) {
	u, e := windows.GetCurrentProcessToken().GetTokenUser()
	if e != nil {
		return "", serviceError("E_SERVICE_IDENTITY")
	}
	return u.User.Sid.String(), nil
}
func localServicePath(path string) bool {
	return len(path) >= 4 && len(path) <= 220 && path[1] == ':' && path[2] == '\\' &&
		((path[0] >= 'a' && path[0] <= 'z') || (path[0] >= 'A' && path[0] <= 'Z')) &&
		filepath.Clean(path) == path && !strings.ContainsAny(path, "\x00\r\n\"")
}

type heldPath struct {
	files                   []*os.File
	path                    string
	directory, control      bool
	serviceSID, operatorSID string
}

func (p *heldPath) Close() {
	for i := len(p.files) - 1; i >= 0; i-- {
		p.files[i].Close()
	}
}
func (p *heldPath) File() *os.File { return p.files[len(p.files)-1] }

// Hold every component without delete-sharing: an untrusted rename cannot
// redirect later opens. This policy is separate from and does not relax Core's
// private service-SID directory rule.
func openCheckedPath(path string, directory, control bool, serviceSID, operatorSID string) (*heldPath, error) {
	return openServicePath(path, directory, control, serviceSID, operatorSID, false)
}
func openServicePath(path string, directory, control bool, serviceSID, operatorSID string, mutate bool) (*heldPath, error) {
	parentRoot := directory && control && len(path) == 3 && localServicePath(path+"x")
	if !localServicePath(path) && !parentRoot {
		return nil, serviceError("E_SERVICE_LOCAL_PATH")
	}
	root := path[:3]
	u, _ := windows.UTF16PtrFromString(root)
	if windows.GetDriveType(u) != windows.DRIVE_FIXED {
		return nil, serviceError("E_SERVICE_VOLUME")
	}
	parts := []string{root}
	current := root
	if len(path) > 3 {
		for _, part := range strings.Split(path[3:], "\\") {
			current = filepath.Join(current, part)
			parts = append(parts, current)
		}
	}
	held := &heldPath{path: path, directory: directory, control: control, serviceSID: serviceSID, operatorSID: operatorSID}
	ok := false
	defer func() {
		if !ok {
			held.Close()
		}
	}()
	for i, component := range parts {
		last := i == len(parts)-1
		isDir := !last || directory
		var parent *os.File
		name := "\\??\\" + root
		if i > 0 {
			parent = held.File()
			name = filepath.Base(component)
		}
		f, e := relativeServiceOpen(parent, name, isDir, last, last && mutate, false, nil)
		if e != nil {
			return nil, serviceError("E_SERVICE_PATH_OPEN")
		}
		h := windows.Handle(f.Fd())
		held.files = append(held.files, f)
		var info windows.ByHandleFileInformation
		if windows.GetFileInformationByHandle(h, &info) != nil || info.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 ||
			((info.FileAttributes&windows.FILE_ATTRIBUTE_DIRECTORY) != 0) != isDir || (!isDir && info.NumberOfLinks != 1) {
			return nil, serviceError("E_SERVICE_PATH_KIND")
		}
		if i == 0 && !serviceExactVolumeRoot(h, root) {
			return nil, serviceError("E_SERVICE_VOLUME_ROOT")
		}
		if e = verifyServiceSecurity(h, isDir, last && !parentRoot, i == 0, control, serviceSID, operatorSID); e != nil {
			return nil, e
		}
		id, e := serviceIdentity(f)
		if e != nil {
			return nil, e
		}
		if i > 0 {
			first, e := serviceIdentity(held.files[0])
			if e != nil || first.Volume != id.Volume {
				return nil, serviceError("E_SERVICE_VOLUME")
			}
		}
	}
	ok = true
	return held, nil
}

func verifyServiceSecurity(h windows.Handle, directory, final, root, control bool, serviceSID, operatorSID string) error {
	sd, e := windows.GetSecurityInfo(h, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	if e != nil || !sd.IsValid() || sd.Length() > 65536 {
		return serviceError("E_SERVICE_PATH_SECURITY")
	}
	owner, _, e := sd.Owner()
	if e != nil || owner == nil {
		return serviceError("E_SERVICE_PATH_OWNER")
	}
	ownerText := owner.String()
	if control {
		if !systemTrusted(ownerText) {
			return serviceError("E_SERVICE_CONTROL_OWNER")
		}
	} else if final {
		if ownerText != serviceSID {
			return serviceError("E_SERVICE_HANDOFF_OWNER")
		}
	} else if !systemTrusted(ownerText) && ownerText != serviceSID {
		return serviceError("E_SERVICE_PARENT_OWNER")
	}
	acl, _, e := sd.DACL()
	if e != nil || acl == nil || acl.AceCount > 128 {
		return serviceError("E_SERVICE_PATH_DACL")
	}
	danger := uint32(windows.DELETE | windows.WRITE_DAC | windows.WRITE_OWNER | windows.GENERIC_WRITE | windows.GENERIC_ALL)
	if directory {
		danger |= 0x40
	}
	if final {
		danger |= 0x2 | 0x4 | 0x10 | 0x100
	}
	if root {
		var flags uint32
		var filesystem [32]uint16
		if windows.GetVolumeInformationByHandle(h, nil, 0, nil, nil, &flags, &filesystem[0], uint32(len(filesystem))) != nil || flags&windows.FILE_PERSISTENT_ACLS == 0 {
			return serviceError("E_SERVICE_VOLUME")
		}
		if strings.EqualFold(windows.UTF16ToString(filesystem[:]), "NTFS") {
			danger &^= windows.DELETE
		} // Exact GUID root was verified by the caller; DELETE_CHILD stays.
	}
	for n := uint32(0); n < uint32(acl.AceCount); n++ {
		var ace *windows.ACCESS_ALLOWED_ACE
		if windows.GetAce(acl, n, &ace) != nil || ace == nil || ace.Header.AceSize < 16 {
			return serviceError("E_SERVICE_PATH_DACL")
		}
		if ace.Header.AceType == windows.ACCESS_DENIED_ACE_TYPE {
			continue
		}
		if ace.Header.AceType != windows.ACCESS_ALLOWED_ACE_TYPE {
			return serviceError("E_SERVICE_PATH_DACL")
		}
		if ace.Header.AceFlags&windows.INHERIT_ONLY_ACE != 0 {
			continue
		}
		sid := (*windows.SID)(unsafe.Pointer(&ace.SidStart))
		if !sid.IsValid() || sid.Len() > int(ace.Header.AceSize)-8 {
			return serviceError("E_SERVICE_PATH_DACL")
		}
		v := sid.String()
		mask := uint32(ace.Mask)
		if final && !control && !directory {
			if v != serviceSID && v != systemSID {
				if v != operatorSID || mask&^uint32(windows.FILE_GENERIC_READ) != 0 {
					return serviceError("E_SERVICE_HANDOFF_DACL")
				}
			}
		} else if mask&danger != 0 && !systemTrusted(v) && (control || v != serviceSID) {
			return serviceError("E_SERVICE_PATH_WRITABLE")
		}
	}
	return nil
}

// Same exact-root proof as Core's reviewed localOwnerWindowsExactVolumeRoot.
// A substituted drive or descendant prefix cannot obtain the NTFS exception.
func serviceExactVolumeRoot(h windows.Handle, root string) bool {
	p, e := windows.UTF16PtrFromString(root)
	if e != nil {
		return false
	}
	var mounted [64]uint16
	var final [4096]uint16
	if windows.GetVolumeNameForVolumeMountPoint(p, &mounted[0], uint32(len(mounted))) != nil {
		return false
	}
	n, e := windows.GetFinalPathNameByHandle(h, &final[0], uint32(len(final)), 0x1)
	if e != nil || n == 0 || n >= uint32(len(final)) {
		return false
	}
	return serviceExactRootNames(windows.UTF16ToString(mounted[:]), windows.UTF16ToString(final[:n]))
}
func serviceExactRootNames(mounted, final string) bool {
	return strings.HasPrefix(strings.ToLower(mounted), `\\?\volume{`) && strings.HasSuffix(mounted, `}\`) && strings.EqualFold(mounted, final)
}

func readSystemFile(path string, max int64) ([]byte, error) {
	held, e := openCheckedPath(path, false, true, "", "")
	if e != nil {
		return nil, e
	}
	defer held.Close()
	return readHeld(held.File(), max)
}
func readHandoffFile(path, serviceSID, operatorSID string, max int64) ([]byte, error) {
	held, e := openCheckedPath(path, false, false, serviceSID, operatorSID)
	if e != nil {
		return nil, e
	}
	defer held.Close()
	return readHeld(held.File(), max)
}
func readHeld(f *os.File, max int64) ([]byte, error) {
	i, e := f.Stat()
	if e != nil || !i.Mode().IsRegular() || i.Size() < 1 || i.Size() > max {
		return nil, serviceError("E_SERVICE_FILE_BOUND")
	}
	b, e := io.ReadAll(io.LimitReader(f, max+1))
	if e != nil || int64(len(b)) > max {
		return nil, serviceError("E_SERVICE_FILE_READ")
	}
	return b, nil
}

func hashHeld(f *os.File) (string, error) {
	i, e := f.Stat()
	if e != nil || !i.Mode().IsRegular() || i.Size() < 1 || i.Size() > 80<<20 {
		return "", serviceError("E_SERVICE_BINARY")
	}
	h := sha256.New()
	if n, e := io.Copy(h, io.LimitReader(f, 80<<20+1)); e != nil || n != i.Size() {
		return "", serviceError("E_SERVICE_BINARY")
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

func newServiceFile(path string, b []byte, operatorSID string) error {
	sid, e := tokenSID()
	if e != nil {
		return e
	}
	return publishSecuredFile(path, b, "O:"+sid+"D:P(A;;FA;;;"+sid+")(A;;FA;;;SY)"+func() string {
		if operatorSID != "" {
			return "(A;;FR;;;" + operatorSID + ")"
		}
		return ""
	}(), operatorSID, filepath.Dir(path))
}

// Nil in production. The subprocess-only regression exits after exclusive
// creation, before a write; no environment/command flag enables it in a product.
var serviceFileBeforeWrite func()

// Only a complete synced image receives the canonical name. A process crash
// can leave an unreferenced unique temporary file; retries do not adopt/delete
// its unknown bytes and do not mistake it for a committed image.
func publishSecuredFile(path string, b []byte, sddl, operatorSID, tempParent string) error {
	id, e := newUUID()
	if e != nil {
		return serviceError("E_SERVICE_FILE_ID")
	}
	tmp := filepath.Join(tempParent, ".QuipuSolo-image-"+id+".pending")
	if e = createSecuredFile(tmp, b, sddl, operatorSID); e != nil {
		return e
	}
	owner, _, e := func() (*windows.SID, bool, error) {
		sd, e := windows.SecurityDescriptorFromString(sddl)
		if e != nil {
			return nil, false, e
		}
		return sd.Owner()
	}()
	if e != nil || owner == nil {
		return serviceError("E_SERVICE_FILE_SECURITY")
	}
	control := systemTrusted(owner.String())
	return renameServiceObject(tmp, path, false, control, owner.String(), operatorSID, false)
}
func createSecuredFile(path string, b []byte, sddl, operatorSID string) error {
	if !localServicePath(path) || len(b) > 65536 {
		return serviceError("E_SERVICE_FILE")
	}
	sd, e := windows.SecurityDescriptorFromString(sddl)
	if e != nil {
		return serviceError("E_SERVICE_FILE_SECURITY")
	}
	owner, _, e := sd.Owner()
	if e != nil || owner == nil {
		return serviceError("E_SERVICE_FILE_SECURITY")
	}
	control := systemTrusted(owner.String())
	parent, e := openCheckedPath(filepath.Dir(path), true, control, owner.String(), operatorSID)
	if e != nil {
		return e
	}
	defer parent.Close()
	f, e := relativeServiceOpen(parent.File(), filepath.Base(path), false, false, true, true, sd)
	if e != nil {
		return serviceError("E_SERVICE_FILE_CREATE")
	}
	ok := false
	defer func() {
		if !ok {
			discardServiceHandle(f)
		}
		f.Close()
	}()
	if e = verifyServiceSecurity(windows.Handle(f.Fd()), false, true, false, control, owner.String(), operatorSID); e != nil {
		return e
	}
	if serviceFileBeforeWrite != nil {
		serviceFileBeforeWrite()
	}
	if _, e = f.Write(b); e != nil {
		return serviceError("E_SERVICE_FILE_WRITE")
	}
	if f.Sync() != nil {
		return serviceError("E_SERVICE_FILE_SYNC")
	}
	if e = parent.Stable(); e != nil {
		return e
	}
	ok = true
	return nil
}

func newSystemFile(path string, b []byte, serviceSID string) error {
	return newSystemFileFrom(path, b, serviceSID, filepath.Dir(path))
}
func newSystemFileFrom(path string, b []byte, serviceSID, tempParent string) error {
	return publishSecuredFile(path, b, "O:BAD:P(A;;FA;;;BA)(A;;FA;;;SY)(A;;FR;;;"+serviceSID+")(A;;FR;;;BU)", "", tempParent)
}

func createServiceDirectory(path, serviceSID, operatorSID string, system bool) error {
	if !localServicePath(path) {
		return serviceError("E_SERVICE_LOCAL_PATH")
	}
	if _, e := os.Lstat(path); !os.IsNotExist(e) {
		return serviceError("E_SERVICE_DIRECTORY_EXISTS")
	}
	parent, e := openCheckedPath(filepath.Dir(path), true, true, "", "")
	if e != nil {
		return e
	}
	defer parent.Close()
	sddl := "O:" + serviceSID + "D:P(A;OICI;FA;;;" + serviceSID + ")(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)"
	if system {
		sddl = "O:BAD:P(A;OICI;FA;;;BA)(A;OICI;FA;;;SY)(A;OICI;GRGX;;;BU)(A;OICI;GRGX;;;" + serviceSID + ")"
	} else if operatorSID != "" {
		sddl += "(A;;GRGX;;;" + operatorSID + ")"
	}
	sd, e := windows.SecurityDescriptorFromString(sddl)
	if e != nil {
		return serviceError("E_SERVICE_DIRECTORY_SECURITY")
	}
	var created *os.File
	create := func() error {
		var e error
		created, e = relativeServiceOpen(parent.File(), filepath.Base(path), true, false, false, true, sd)
		return e
	}
	if system {
		e = create()
	} else {
		e = winio.RunWithPrivilege(winio.SeRestorePrivilege, create)
	}
	if e != nil {
		return serviceError("E_SERVICE_DIRECTORY_CREATE")
	}
	defer created.Close()
	if e = verifyServiceSecurity(windows.Handle(created.Fd()), true, true, false, system, serviceSID, operatorSID); e != nil {
		return e
	}
	return parent.Stable()
}

func atomicSystemJSON(path string, b []byte, serviceSID string) error {
	parent, e := openCheckedPath(filepath.Dir(path), true, true, "", "")
	if e != nil {
		return e
	}
	defer parent.Close()
	if _, statErr := os.Lstat(path); statErr == nil {
		old, readErr := readSystemFile(path, 65536)
		if readErr != nil {
			return readErr
		}
		if bytes.Equal(old, b) {
			return nil
		}
	} else if !os.IsNotExist(statErr) {
		return serviceError("E_SERVICE_FILE_ACCESS")
	}
	tmp := path + ".new"
	if _, statErr := os.Lstat(tmp); statErr == nil {
		staged, readErr := readSystemFile(tmp, 65536)
		if readErr != nil || !bytes.Equal(staged, b) {
			return serviceError("E_SERVICE_PENDING_FILE")
		}
	} else if !os.IsNotExist(statErr) {
		return serviceError("E_SERVICE_PENDING_FILE")
	} else if e = newSystemFile(tmp, b, serviceSID); e != nil {
		return e
	}
	if renameServiceSibling(tmp, path, false, true, "", "", true) != nil {
		return serviceError("E_SERVICE_FILE_COMMIT")
	}
	return nil
}
