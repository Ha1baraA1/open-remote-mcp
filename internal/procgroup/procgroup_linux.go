package procgroup

import (
	"bytes"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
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

// Keep the leader's PID reserved until after the last group signal. Otherwise
// the kernel can reuse the leader's PID and a negative-PID kill can hit a
// different process group.
func observeExit(proc *os.Process) error {
	var info unix.Siginfo
	for {
		err := unix.Waitid(unix.P_PID, proc.Pid, &info, unix.WEXITED|unix.WNOWAIT, nil)
		if !errors.Is(err, unix.EINTR) {
			return err
		}
	}
}

func (g processGroup) kill(proc *os.Process, observeErr error) error {
	if errors.Is(observeErr, unix.ECHILD) {
		// Another reaper already released the PID.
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
			probe := processGroupProbe{procRoot: "/proc", self: os.Getpid(), getpgid: unix.Getpgid}
			waitForGroupMembers(pgid, timer.C, p.killed, probe)
		}
	case <-p.killed:
	case <-timer.C:
	}
}

func waitForGroupMembers(pgid int, deadline <-chan time.Time, killed <-chan struct{}, probe processGroupProbe) {
	tracked, complete := probe.liveMember(pgid)
	interval := 25 * time.Millisecond
	timer := time.NewTimer(interval)
	defer timer.Stop()
	for {
		if !complete {
			select {
			case <-deadline:
			case <-killed:
			}
			return
		}
		if tracked == 0 {
			return
		}
		select {
		case <-deadline:
			return
		case <-killed:
			return
		case <-timer.C:
		}
		if live, _ := probe.memberStatus(tracked, pgid); !live {
			tracked, complete = probe.liveMember(pgid)
		}
		interval = min(interval*2, 100*time.Millisecond)
		timer.Reset(interval)
	}
}

type processGroupProbe struct {
	procRoot string
	self     int
	getpgid  func(int) (int, error)
}

// memberStatus distinguishes a PID of unknown group from a known member
// whose state is unavailable. The latter may still be handling SIGTERM.
func (p processGroupProbe) memberStatus(pid, pgid int) (live, known bool) {
	pgrp, err := p.getpgid(pid)
	if errors.Is(err, unix.ESRCH) || (err == nil && pgrp != pgid) {
		return false, true
	}
	knownMember := err == nil
	data, err := os.ReadFile(filepath.Join(p.procRoot, strconv.Itoa(pid), "stat"))
	if err != nil {
		return knownMember, knownMember
	}
	state, statPgrp, ok := processGroupStat(data)
	if !ok {
		return knownMember, knownMember
	}
	return statPgrp == pgid && !processExited(state), true
}

func processExited(state byte) bool {
	return state == 'Z' || state == 'X' || state == 'x'
}

func processGroupStat(data []byte) (state byte, pgrp int, ok bool) {
	// The command name in /proc/PID/stat can contain spaces and parentheses.
	closeParen := bytes.LastIndexByte(data, ')')
	if closeParen == -1 {
		return 0, 0, false
	}
	fields := bytes.Fields(data[closeParen+1:])
	if len(fields) < 3 || len(fields[0]) != 1 {
		return 0, 0, false
	}
	pgrp, err := strconv.Atoi(string(fields[2]))
	if err != nil || pgrp < 0 {
		return 0, 0, false
	}
	return fields[0][0], pgrp, true
}

// A procfs directory read can succeed while hidepid silently hides processes.
func procMountSupportsFullScan(mountInfo []byte) bool {
	found := false
	for line := range strings.SplitSeq(string(mountInfo), "\n") {
		fields := strings.Fields(line)
		if len(fields) < 5 || fields[4] != "/proc" {
			continue
		}
		separator := 0
		for i := 6; i < len(fields); i++ {
			if fields[i] == "-" {
				separator = i
				break
			}
		}
		if separator == 0 || separator+3 >= len(fields) || fields[3] != "/" || fields[separator+1] != "proc" {
			return false
		}
		for _, options := range []string{fields[5], fields[separator+3]} {
			for option := range strings.SplitSeq(options, ",") {
				if strings.HasPrefix(option, "hidepid=") && option != "hidepid=0" && option != "hidepid=off" {
					return false
				}
			}
		}
		found = true
	}
	return found
}

// liveMember finds a potentially live group member other than the unreaped
// leader. Only a complete procfs view can establish that none are left.
func (p processGroupProbe) liveMember(pgid int) (pid int, complete bool) {
	entries, err := os.ReadDir(p.procRoot)
	if err != nil {
		return 0, false
	}
	selfName, leaderName := strconv.Itoa(p.self), strconv.Itoa(pgid)
	seenSelf, seenLeader, unknown := false, false, false
	for _, entry := range entries {
		if !entry.IsDir() {
			continue
		}
		name := entry.Name()
		if name == selfName {
			seenSelf = true
		}
		if name == leaderName {
			seenLeader = true
			continue
		}
		candidate, err := strconv.Atoi(name)
		if err != nil || candidate <= 0 {
			continue
		}
		live, known := p.memberStatus(candidate, pgid)
		if live {
			return candidate, true
		}
		unknown = unknown || !known
	}
	if unknown || !seenSelf || !seenLeader {
		return 0, false
	}
	self, err := os.Readlink(filepath.Join(p.procRoot, "self"))
	if err != nil || self != selfName {
		return 0, false
	}
	mountInfo, err := os.ReadFile(filepath.Join(p.procRoot, "self", "mountinfo"))
	if err != nil || !procMountSupportsFullScan(mountInfo) {
		return 0, false
	}
	leaderStat, err := os.ReadFile(filepath.Join(p.procRoot, leaderName, "stat"))
	if err != nil {
		return 0, false
	}
	state, leaderGroup, valid := processGroupStat(leaderStat)
	return 0, valid && leaderGroup == pgid && processExited(state)
}
