//go:build windows

package winservice

import (
	"runtime"
	"unsafe"

	"golang.org/x/sys/windows"
)

// One protected native-controller mutex serializes receipt/SCM read-modify-
// write transitions across helper processes and sessions. Inno separately holds
// a workflow mutex over [Files] and removal, including intervals between calls.
func lockServiceLifecycle() (func(), error) {
	if !windows.GetCurrentProcessToken().IsElevated() {
		return nil, serviceError("E_SERVICE_ADMIN_REQUIRED")
	}
	runtime.LockOSThread()
	owned := false
	defer func() {
		if !owned {
			runtime.UnlockOSThread()
		}
	}()
	sd, e := windows.SecurityDescriptorFromString("O:BAD:P(A;;GA;;;BA)(A;;GA;;;SY)")
	if e != nil {
		return nil, serviceError("E_SERVICE_LOCK")
	}
	sa := windows.SecurityAttributes{Length: uint32(unsafe.Sizeof(windows.SecurityAttributes{})), SecurityDescriptor: sd}
	name, _ := windows.UTF16PtrFromString(`Global\QuipuSoloLifecycleController-v1`)
	h, e := windows.CreateMutex(&sa, false, name)
	runtime.KeepAlive(sd)
	if h == 0 {
		return nil, serviceError("E_SERVICE_LOCK")
	}
	closeOnError := true
	defer func() {
		if closeOnError {
			windows.CloseHandle(h)
		}
	}()
	actual, e := windows.GetSecurityInfo(h, windows.SE_KERNEL_OBJECT, windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	if e != nil || !trustedLifecycleMutex(actual) {
		return nil, serviceError("E_SERVICE_LOCK_OWNER")
	}
	status, e := windows.WaitForSingleObject(h, 10000)
	if e != nil || (status != windows.WAIT_OBJECT_0 && status != windows.WAIT_ABANDONED) {
		return nil, serviceError("E_SERVICE_BUSY")
	}
	owned = true
	closeOnError = false
	return func() { windows.ReleaseMutex(h); windows.CloseHandle(h); runtime.UnlockOSThread() }, nil
}

func trustedLifecycleMutex(sd *windows.SECURITY_DESCRIPTOR) bool {
	if sd == nil || !sd.IsValid() || sd.Length() > 65536 {
		return false
	}
	owner, _, e := sd.Owner()
	if e != nil || owner == nil || (owner.String() != adminsSID && owner.String() != systemSID) {
		return false
	}
	acl, _, e := sd.DACL()
	if e != nil || acl == nil || acl.AceCount > 64 {
		return false
	}
	for n := uint32(0); n < uint32(acl.AceCount); n++ {
		var ace *windows.ACCESS_ALLOWED_ACE
		if windows.GetAce(acl, n, &ace) != nil || ace == nil || ace.Header.AceSize < 16 {
			return false
		}
		if ace.Header.AceType == windows.ACCESS_DENIED_ACE_TYPE {
			continue
		}
		if ace.Header.AceType != windows.ACCESS_ALLOWED_ACE_TYPE || ace.Header.AceFlags&windows.INHERIT_ONLY_ACE != 0 {
			return false
		}
		sid := (*windows.SID)(unsafe.Pointer(&ace.SidStart))
		if !sid.IsValid() || sid.Len() > int(ace.Header.AceSize)-8 || (sid.String() != adminsSID && sid.String() != systemSID) {
			return false
		}
	}
	return true
}
