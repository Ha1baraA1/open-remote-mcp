package procgroup

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

type processGroup struct {
	job windows.Handle
}

var resumeProcess = windows.NewLazySystemDLL("ntdll.dll").NewProc("NtResumeProcess")

func startGroup(cmd *exec.Cmd, opts Options) (processGroup, time.Time, error) {
	if err := resumeProcess.Find(); err != nil {
		return processGroup{}, time.Time{}, err
	}
	job, err := windows.CreateJobObject(nil, nil)
	if err != nil {
		return processGroup{}, time.Time{}, fmt.Errorf("create process job: %w", err)
	}
	var limits windows.JOBOBJECT_EXTENDED_LIMIT_INFORMATION
	limits.BasicLimitInformation.LimitFlags = windows.JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
	if _, err := windows.SetInformationJobObject(job, windows.JobObjectExtendedLimitInformation, uintptr(unsafe.Pointer(&limits)), uint32(unsafe.Sizeof(limits))); err != nil {
		_ = windows.CloseHandle(job)
		return processGroup{}, time.Time{}, fmt.Errorf("configure process job: %w", err)
	}

	var attr syscall.SysProcAttr
	if cmd.SysProcAttr != nil {
		attr = *cmd.SysProcAttr
	}
	// Attach while suspended so descendants cannot start outside the job.
	attr.CreationFlags |= windows.CREATE_SUSPENDED
	if opts.HideWindow {
		attr.CreationFlags |= windows.CREATE_NO_WINDOW
	}
	cmd.SysProcAttr = &attr
	if err := cmd.Start(); err != nil {
		_ = windows.CloseHandle(job)
		return processGroup{}, time.Time{}, err
	}
	start := time.Now()
	if err := attachAndResume(cmd.Process, job); err != nil {
		_ = windows.CloseHandle(job)
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		return processGroup{}, time.Time{}, err
	}
	return processGroup{job: job}, start, nil
}

func attachAndResume(proc *os.Process, job windows.Handle) error {
	var launchErr error
	err := proc.WithHandle(func(handle uintptr) {
		h := windows.Handle(handle)
		if err := windows.AssignProcessToJobObject(job, h); err != nil {
			if !hasExited(h) {
				launchErr = fmt.Errorf("assign process to job: %w", err)
			}
			return
		}
		status, _, _ := resumeProcess.Call(handle)
		if result := windows.NTStatus(status); int32(result) < 0 && !hasExited(h) {
			launchErr = fmt.Errorf("resume process in job: %w", result)
		}
	})
	if err != nil {
		return err
	}
	return launchErr
}

func hasExited(h windows.Handle) bool {
	const stillActive = 259
	var exitCode uint32
	return windows.GetExitCodeProcess(h, &exitCode) == nil && exitCode != stillActive
}

func observeExit(proc *os.Process) error {
	var waitErr error
	err := proc.WithHandle(func(handle uintptr) {
		result, err := windows.WaitForSingleObject(windows.Handle(handle), windows.INFINITE)
		switch {
		case err != nil:
			waitErr = err
		case result != windows.WAIT_OBJECT_0:
			waitErr = fmt.Errorf("unexpected process wait status %d", result)
		}
	})
	if err != nil {
		return err
	}
	return waitErr
}

func (g processGroup) kill(proc *os.Process, _ error) error {
	if err := windows.CloseHandle(g.job); err != nil {
		killErr := proc.Kill()
		if errors.Is(killErr, os.ErrProcessDone) {
			return err
		}
		return errors.Join(err, killErr)
	}
	return nil
}

// Windows cancellation closes the job immediately, without a grace period.
func (*Process) stopGracefully() {}
