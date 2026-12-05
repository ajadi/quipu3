//go:build windows

package store

import (
	"runtime"

	"golang.org/x/sys/windows"
)

func secureSnapshotDirectory(path string) error { return applyPrivateDACL(path) }

func secureSnapshotFile(path string) error { return applyPrivateDACL(path) }

// applyPrivateDACL protects a staging directory and its published snapshot from
// inherited shared-directory ACLs. OWNER RIGHTS grants the file owner full access
// without naming an account or preserving broader inherited readers.
func applyPrivateDACL(path string) error {
	sd, err := windows.SecurityDescriptorFromString("D:P(A;;FA;;;OW)")
	if err != nil {
		return err
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		return err
	}
	return windows.SetNamedSecurityInfo(path, windows.SE_FILE_OBJECT,
		windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION,
		nil, nil, dacl, nil)
}

// SecureSoloRestoredStore gives a restored store file the local-owner file
// rule a served store must pass (VerifyLocalOwner): the guarded restore
// protects its staging with OWNER RIGHTS, which that rule does not accept, so
// the published file gets the explicit owner and SYSTEM entries every other
// private store file has.
func SecureSoloRestoredStore(path string) error {
	// The SID lookup reads this thread's token and must not run while another
	// goroutine impersonates on it; the same thread applies the permission.
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	sid, err := localOwnerWindowsSID()
	if err != nil {
		return err
	}
	sd, err := windows.SecurityDescriptorFromString("D:P(A;;FA;;;" + sid + ")(A;;FA;;;SY)")
	if err != nil {
		return err
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		return err
	}
	return windows.SetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, nil, nil, dacl, nil)
}
