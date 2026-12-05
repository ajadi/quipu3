//go:build windows

package soloworker

import (
	"context"
	"errors"
	"io"
	"os/exec"
	"syscall"
	"time"
	"unsafe"

	"github.com/ajadi/quipu3/internal/domain"
	"golang.org/x/sys/windows"
)

func runConfined(ctx context.Context, cmd *exec.Cmd, gate io.Writer, _ string) (peak uint64, err error) {
	job, err := windows.CreateJobObject(nil, nil)
	if err != nil {
		return 0, domain.Fail("not_available", "integrity job confinement unavailable")
	}
	defer windows.CloseHandle(job)
	port, err := windows.CreateIoCompletionPort(windows.InvalidHandle, 0, 0, 1)
	if err != nil {
		return 0, domain.Fail("not_available", "integrity job notifications unavailable")
	}
	defer windows.CloseHandle(port)
	association := struct {
		Key  uintptr
		Port windows.Handle
	}{1, port}
	if _, err = windows.SetInformationJobObject(job, windows.JobObjectAssociateCompletionPortInformation, uintptr(unsafe.Pointer(&association)), uint32(unsafe.Sizeof(association))); err != nil {
		return 0, domain.Fail("not_available", "integrity job notifications unavailable")
	}
	limits := windows.JOBOBJECT_EXTENDED_LIMIT_INFORMATION{}
	const flags = windows.JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE | windows.JOB_OBJECT_LIMIT_JOB_MEMORY | windows.JOB_OBJECT_LIMIT_PROCESS_MEMORY
	limits.BasicLimitInformation.LimitFlags = flags
	limits.JobMemoryLimit, limits.ProcessMemoryLimit = MemoryLimit, MemoryLimit
	if _, err = windows.SetInformationJobObject(job, windows.JobObjectExtendedLimitInformation, uintptr(unsafe.Pointer(&limits)), uint32(unsafe.Sizeof(limits))); err != nil {
		return 0, domain.Fail("not_available", "integrity job limits unavailable")
	}
	if err = windows.QueryInformationJobObject(job, windows.JobObjectExtendedLimitInformation, uintptr(unsafe.Pointer(&limits)), uint32(unsafe.Sizeof(limits)), nil); err != nil || limits.BasicLimitInformation.LimitFlags != flags || limits.JobMemoryLimit != MemoryLimit || limits.ProcessMemoryLimit != MemoryLimit {
		return 0, domain.Fail("not_available", "integrity job limits not effective")
	}
	cmd.SysProcAttr = &syscall.SysProcAttr{CreationFlags: windows.CREATE_SUSPENDED, HideWindow: true}
	cmd.WaitDelay = 2 * time.Second
	if err = ctx.Err(); err != nil {
		return 0, err
	}
	if err = cmd.Start(); err != nil {
		return 0, err
	}
	// Always reap the child before returning. Suspended launch prevents any worker
	// code (including descendants) from running outside the configured job.
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	reaped := false
	defer func() {
		defer func() {
			if err != nil {
				peak = 0
			}
		}()
		cleanupErr := terminateIntegrityJob(job)
		if !reaped {
			_ = cmd.Process.Kill()
			select {
			case <-done:
			case <-time.After(2 * time.Second):
				cleanupErr = errors.New("integrity worker reap timeout")
			}
		}
		if cleanupErr != nil {
			peak, err = 0, cleanupErr
		}
		if err == nil {
			// Drain notifications after verified job emptiness, including allocation
			// denials caught by a worker which otherwise exits successfully.
			for {
				denied, empty, notificationErr := integrityJobNotification(port, 0)
				if notificationErr != nil {
					peak, err = 0, notificationErr
					break
				}
				if denied {
					peak, err = 0, domain.Fail("backpressure", "integrity worker memory limit exceeded")
					break
				}
				if empty {
					break
				}
			}
		}
		if err == nil && ctx.Err() != nil {
			peak, err = 0, ctx.Err()
		}
		if err == nil {
			// Capture the retained aggregate peak only after every descendant has
			// exited. Reading it at the main process exit omits later allocations.
			if queryErr := windows.QueryInformationJobObject(job, windows.JobObjectExtendedLimitInformation, uintptr(unsafe.Pointer(&limits)), uint32(unsafe.Sizeof(limits)), nil); queryErr != nil {
				err = queryErr
			} else if limits.PeakJobMemoryUsed == 0 || uint64(limits.PeakJobMemoryUsed) > MemoryLimit {
				err = domain.Fail("backpressure", "integrity worker memory accounting invalid")
			} else {
				peak = uint64(limits.PeakJobMemoryUsed)
			}
		}
	}()
	process, e := windows.OpenProcess(windows.PROCESS_SET_QUOTA|windows.PROCESS_TERMINATE, false, uint32(cmd.Process.Pid))
	if e != nil {
		return 0, domain.Fail("not_available", "integrity worker assignment unavailable")
	}
	defer windows.CloseHandle(process)
	if e = windows.AssignProcessToJobObject(job, process); e != nil {
		return 0, domain.Fail("not_available", "integrity worker assignment unavailable")
	}
	if e = ctx.Err(); e != nil {
		return 0, e
	}
	if e = resumeWorker(cmd.Process.Pid); e != nil {
		return 0, e
	}
	if e = ctx.Err(); e != nil {
		return 0, e
	}
	if _, e = gate.Write([]byte{1}); e != nil {
		return 0, e
	}
	for {
		select {
		case e = <-done:
			reaped = true
			if e != nil {
				return 0, e
			}
			if e = ctx.Err(); e != nil {
				return 0, e
			}
			return 0, nil
		case <-ctx.Done():
			return 0, ctx.Err()
		default:
		}
		denied, _, notificationErr := integrityJobNotification(port, 20)
		if notificationErr != nil {
			return 0, notificationErr
		}
		if denied {
			return 0, domain.Fail("backpressure", "integrity worker memory limit exceeded")
		}
	}
}

func integrityJobNotification(port windows.Handle, timeout uint32) (denied, empty bool, err error) {
	var message uint32
	var key uintptr
	var process *windows.Overlapped
	err = windows.GetQueuedCompletionStatus(port, &message, &key, &process, timeout)
	if errors.Is(err, windows.WAIT_TIMEOUT) {
		return false, true, nil
	}
	if err != nil {
		return false, false, err
	}
	if key != 1 {
		return false, false, errors.New("unexpected integrity job notification")
	}
	// JOB_OBJECT_MSG_PROCESS_MEMORY_LIMIT and JOB_OBJECT_MSG_JOB_MEMORY_LIMIT.
	return message == 9 || message == 10, false, nil
}

func closeIntegrityJobAdmission(job windows.Handle) error {
	// Close job admission before taking the tree snapshot. A zero active-process
	// limit denies every subsequent child association, including implicit joins.
	limits := windows.JOBOBJECT_EXTENDED_LIMIT_INFORMATION{}
	if e := windows.QueryInformationJobObject(job, windows.JobObjectExtendedLimitInformation, uintptr(unsafe.Pointer(&limits)), uint32(unsafe.Sizeof(limits)), nil); e != nil {
		return e
	} else {
		limits.BasicLimitInformation.LimitFlags |= windows.JOB_OBJECT_LIMIT_ACTIVE_PROCESS
		limits.BasicLimitInformation.ActiveProcessLimit = 0
		if _, e := windows.SetInformationJobObject(job, windows.JobObjectExtendedLimitInformation, uintptr(unsafe.Pointer(&limits)), uint32(unsafe.Sizeof(limits))); e != nil {
			return e
		} else if e = windows.QueryInformationJobObject(job, windows.JobObjectExtendedLimitInformation, uintptr(unsafe.Pointer(&limits)), uint32(unsafe.Sizeof(limits)), nil); e != nil {
			return e
		} else if limits.BasicLimitInformation.LimitFlags&windows.JOB_OBJECT_LIMIT_ACTIVE_PROCESS == 0 || limits.BasicLimitInformation.ActiveProcessLimit != 0 {
			return errors.New("integrity job admission fence ineffective")
		}
	}
	return nil
}

func terminateIntegrityJob(job windows.Handle) error {
	deadline := time.Now().Add(2 * time.Second)
	var proofErr error
	proofErr = closeIntegrityJobAdmission(job)
	// ActiveProcesses can reach zero before the process handles become signaled.
	// Retain handles to the live tree before terminating it, and await the actual
	// kernel exit as well as the accounting transition.
	processes := struct {
		Assigned, Listed uint32
		IDs              [4096]uintptr
	}{}
	if err := windows.QueryInformationJobObject(job, windows.JobObjectBasicProcessIdList, uintptr(unsafe.Pointer(&processes)), uint32(unsafe.Sizeof(processes)), nil); err != nil {
		proofErr = errors.Join(proofErr, err)
	}
	if processes.Assigned != processes.Listed || processes.Listed > uint32(len(processes.IDs)) {
		proofErr = errors.Join(proofErr, errors.New("integrity job process list exceeds cleanup bound"))
		processes.Listed = 0
	}
	var handles []windows.Handle
	defer func() {
		for _, handle := range handles {
			windows.CloseHandle(handle)
		}
	}()
	for _, pid := range processes.IDs[:processes.Listed] {
		handle, err := windows.OpenProcess(windows.SYNCHRONIZE, false, uint32(pid))
		if errors.Is(err, windows.ERROR_INVALID_PARAMETER) {
			continue
		}
		if err != nil {
			proofErr = errors.Join(proofErr, err)
			continue
		}
		handles = append(handles, handle)
	}
	if err := windows.TerminateJobObject(job, 1); err != nil {
		return err
	}
	for {
		accounting := struct {
			User, Kernel, PeriodUser, PeriodKernel                           int64
			PageFaults, TotalProcesses, ActiveProcesses, TerminatedProcesses uint32
		}{}
		if err := windows.QueryInformationJobObject(job, windows.JobObjectBasicAccountingInformation, uintptr(unsafe.Pointer(&accounting)), uint32(unsafe.Sizeof(accounting)), nil); err != nil {
			return err
		}
		if accounting.ActiveProcesses == 0 {
			for _, handle := range handles {
				remaining := time.Until(deadline)
				if remaining <= 0 {
					return errors.New("integrity process exit timeout")
				}
				status, err := windows.WaitForSingleObject(handle, uint32(remaining.Milliseconds())+1)
				if err != nil {
					return err
				}
				if status != windows.WAIT_OBJECT_0 {
					return errors.New("integrity process exit timeout")
				}
			}
			return proofErr
		}
		if time.Now().After(deadline) {
			return errors.New("integrity job cleanup timeout")
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func resumeWorker(pid int) error {
	snapshot, err := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPTHREAD, 0)
	if err != nil {
		return err
	}
	defer windows.CloseHandle(snapshot)
	entry := windows.ThreadEntry32{Size: uint32(unsafe.Sizeof(windows.ThreadEntry32{}))}
	for err = windows.Thread32First(snapshot, &entry); err == nil; err = windows.Thread32Next(snapshot, &entry) {
		if entry.OwnerProcessID != uint32(pid) {
			continue
		}
		thread, e := windows.OpenThread(windows.THREAD_SUSPEND_RESUME, false, entry.ThreadID)
		if e != nil {
			return e
		}
		_, e = windows.ResumeThread(thread)
		windows.CloseHandle(thread)
		return e
	}
	if errors.Is(err, windows.ERROR_NO_MORE_FILES) {
		return errors.New("suspended integrity worker thread unavailable")
	}
	return err
}
