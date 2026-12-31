//go:build darwin

package procgroup

import (
	"errors"
	"os"
	"os/exec"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

// XNU bsd/sys/proc.h defines SZOMB = 5 (exited unreaped zombie) and
// P_WEXIT = 0x2000 (process inside exit1() before transitioning to SZOMB).
const (
	darwinProcStatZombie  = 5
	darwinProcFlagExiting = 0x2000
)

type processGroup struct {
	grace time.Duration
}

func startGroup(cmd *exec.Cmd, opts Options) (processGroup, time.Time, error) {
	var attr syscall.SysProcAttr
	if cmd.SysProcAttr != nil {
		attr = *cmd.SysProcAttr
	}
	attr.Setsid = true
	attr.Setpgid = false
	attr.Pgid = 0
	cmd.SysProcAttr = &attr
	if err := cmd.Start(); err != nil {
		return processGroup{}, time.Time{}, err
	}
	return processGroup{grace: opts.GracePeriod}, time.Now(), nil
}

// observeExit watches the leader via EVFILT_PROC NOTE_EXIT without reaping it,
// keeping the leader's PID reserved until Wait calls cmd.Wait() after the last
// negative-PID group signal.
func observeExit(proc *os.Process) error {
	kq, err := unix.Kqueue()
	if err != nil {
		return err
	}
	unix.CloseOnExec(kq)
	defer unix.Close(kq)

	var change unix.Kevent_t
	unix.SetKevent(&change, proc.Pid, unix.EVFILT_PROC, unix.EV_ADD|unix.EV_ENABLE|unix.EV_ONESHOT)
	change.Fflags = unix.NOTE_EXIT

	for {
		_, err = unix.Kevent(kq, []unix.Kevent_t{change}, nil, nil)
		if errors.Is(err, unix.EINTR) {
			continue
		}
		if errors.Is(err, unix.ESRCH) {
			// XNU filt_procattach returns ESRCH both when a child has already
			// entered exit1() (P_WEXIT through SZOMB, still in kern.proc.pid)
			// and when the PID was already reaped (absent from kern.proc.pid).
			return waitUnreapedChildZombie(proc.Pid, false)
		}
		if err != nil {
			return err
		}
		break
	}

	var events [1]unix.Kevent_t
	for {
		n, err := unix.Kevent(kq, nil, events[:], nil)
		if errors.Is(err, unix.EINTR) {
			continue
		}
		if err != nil {
			return err
		}
		if n == 0 {
			continue
		}
		if events[0].Flags&unix.EV_ERROR != 0 {
			errno := unix.Errno(events[0].Data)
			if errno == unix.ESRCH {
				return waitUnreapedChildZombie(proc.Pid, false)
			}
			return errno
		}
		if events[0].Fflags&unix.NOTE_EXIT != 0 {
			return waitUnreapedChildZombie(proc.Pid, true)
		}
	}
}

// waitUnreapedChildZombie distinguishes our own unreaped direct child (in
// P_WEXIT or SZOMB, before cmd.Wait() removes it from XNU's proc tables) from
// an already-reaped or foreign PID, and waits for exit1() to reach SZOMB so
// the subsequent process-group SIGKILL cannot race an in-flight clean exit.
func waitUnreapedChildZombie(pid int, noteDelivered bool) error {
	if pid <= 0 {
		return unix.ESRCH
	}
	ppid := os.Getpid()
	deadline := time.Now().Add(100 * time.Millisecond)
	for {
		procs, err := unix.SysctlKinfoProcSlice("kern.proc.pid", pid)
		if err != nil || len(procs) != 1 {
			if noteDelivered {
				return nil
			}
			return unix.ESRCH
		}
		kp := procs[0]
		if int(kp.Proc.P_pid) != pid || int(kp.Eproc.Ppid) != ppid {
			if noteDelivered {
				return nil
			}
			return unix.ESRCH
		}
		if kp.Proc.P_stat == darwinProcStatZombie {
			return nil
		}
		if !noteDelivered && kp.Proc.P_flag&darwinProcFlagExiting == 0 {
			return unix.ESRCH
		}
		if time.Now().After(deadline) {
			return nil
		}
		time.Sleep(100 * time.Microsecond)
	}
}

func darwinProcExited(kp unix.KinfoProc) bool {
	return kp.Proc.P_stat == darwinProcStatZombie || kp.Proc.P_flag&darwinProcFlagExiting != 0
}

func (g processGroup) kill(proc *os.Process, observeErr error) error {
	if errors.Is(observeErr, unix.ECHILD) || errors.Is(observeErr, unix.ESRCH) {
		return nil
	}
	if observeErr != nil {
		err := proc.Kill()
		if errors.Is(err, os.ErrProcessDone) {
			return nil
		}
		return err
	}
	err := unix.Kill(-proc.Pid, unix.SIGKILL)
	if errors.Is(err, unix.ESRCH) {
		return nil
	}
	// XNU killpg1 skips SZOMB processes and returns EPERM (nfound == 0) when a
	// pgrp still exists solely because its unreaped zombie leader has not yet
	// been collected by cmd.Wait(). Confirm no live member remains before
	// treating EPERM as already-terminated.
	if errors.Is(err, unix.EPERM) && !darwinGroupHasLiveMember(proc.Pid) {
		return nil
	}
	return err
}

func (p *Process) stopGracefully() {
	if p.group.grace <= 0 {
		return
	}
	p.mu.Lock()
	select {
	case <-p.killed:
		p.mu.Unlock()
		return
	default:
	}
	p.graceful = true
	pgid := p.cmd.Process.Pid
	_ = unix.Kill(-pgid, unix.SIGTERM)
	_ = unix.Kill(-pgid, unix.SIGCONT)
	p.mu.Unlock()

	timer := time.NewTimer(p.group.grace)
	defer timer.Stop()
	select {
	case <-p.exited:
		if p.exitErr == nil {
			waitForDarwinGroupMembers(pgid, timer.C, p.killed)
		}
	case <-p.killed:
	case <-timer.C:
	}
}

// An unreaped zombie leader remains in XNU's pgrp table until cmd.Wait(), so
// unix.Kill(-pgid, 0) would return nil for the entire grace window. Inspect
// kern.proc.pgrp directly and return as soon as no non-zombie members remain.
func waitForDarwinGroupMembers(pgid int, deadline <-chan time.Time, killed <-chan struct{}) {
	if !darwinGroupHasLiveMember(pgid) {
		return
	}
	interval := 25 * time.Millisecond
	timer := time.NewTimer(interval)
	defer timer.Stop()
	for {
		select {
		case <-deadline:
			return
		case <-killed:
			return
		case <-timer.C:
		}
		if !darwinGroupHasLiveMember(pgid) {
			return
		}
		interval = min(interval*2, 100*time.Millisecond)
		timer.Reset(interval)
	}
}

func darwinGroupHasLiveMember(pgid int) bool {
	procs, err := unix.SysctlKinfoProcSlice("kern.proc.pgrp", pgid)
	if err != nil {
		if errors.Is(err, unix.ESRCH) || errors.Is(err, unix.ENOENT) {
			return false
		}
		return true
	}
	for _, kp := range procs {
		if int(kp.Eproc.Pgid) == pgid && !darwinProcExited(kp) {
			return true
		}
	}
	return false
}
