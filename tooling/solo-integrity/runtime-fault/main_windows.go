//go:build windows

// Fault-only executable. Production workers must never use -checklinkname=0.
package main

import (
	"fmt"
	"golang.org/x/sys/windows"
	"os"
	"unsafe"
)

//go:linkname commit runtime.sysUsedOS
func commit(unsafe.Pointer, uintptr)

//go:linkname allocate runtime.sysAllocOS
func allocate(uintptr, string) unsafe.Pointer

var kernel = windows.NewLazySystemDLL("kernel32.dll")
var va = kernel.NewProc("VirtualAlloc")
var vf = kernel.NewProc("VirtualFree")

func reserve(address, size uintptr) uintptr {
	p, _, e := va.Call(address, size, 0x2000, 4)
	if p == 0 {
		panic(e)
	}
	return p
}

func main() {
	if len(os.Args) != 2 {
		panic("mode required")
	}
	switch os.Args[1] {
	case "regions":
		// Release a placeholder, reserve the two halves separately at exact addresses.
		p := reserve(0, 128<<10)
		if ok, _, e := vf.Call(p, 0, 0x8000); ok == 0 {
			panic(e)
		}
		a := reserve(p, 64<<10)
		b := reserve(p+(64<<10), 64<<10)
		defer vf.Call(a, 0, 0x8000)
		defer vf.Call(b, 0, 0x8000)
		// A single crossing commit must fail with INVALID_ADDRESS; smaller commits work.
		if q, _, e := va.Call(a, 128<<10, 0x1000, 4); q != 0 || e != windows.ERROR_INVALID_ADDRESS {
			panic("fixture did not produce crossing-region failure")
		}
		commit(unsafe.Pointer(a), 128<<10)
		*(*byte)(unsafe.Pointer(a)) = 1
		*(*byte)(unsafe.Pointer(b)) = 2
	case "commit", "allocate":
		// The kernel, rather than a mocked error code, refuses the large commit.
		job, err := windows.CreateJobObject(nil, nil)
		if err != nil {
			panic(err)
		}
		defer windows.CloseHandle(job)
		limits := windows.JOBOBJECT_EXTENDED_LIMIT_INFORMATION{}
		limits.BasicLimitInformation.LimitFlags = windows.JOB_OBJECT_LIMIT_JOB_MEMORY
		limits.JobMemoryLimit = 128 << 20
		if _, err = windows.SetInformationJobObject(job, windows.JobObjectExtendedLimitInformation, uintptr(unsafe.Pointer(&limits)), uint32(unsafe.Sizeof(limits))); err != nil {
			panic(err)
		}
		if err = windows.AssignProcessToJobObject(job, windows.CurrentProcess()); err != nil {
			panic(err)
		}
		if os.Args[1] == "commit" {
			p := reserve(0, 256<<20)
			commit(unsafe.Pointer(p), 256<<20)
		} else {
			allocate(256<<20, "fault")
		}
		// Reaching this smaller healthy allocation would conceal the prior refusal.
		p := allocate(4096, "healthy")
		*(*byte)(p) = 3
	default:
		panic("unknown mode")
	}
	fmt.Println("SUCCESS")
}
