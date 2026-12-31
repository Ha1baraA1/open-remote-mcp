package proto

import (
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"strings"
	"testing"

	"github.com/Ha1baraA1/open-remote-mcp/internal/agentrelease"
	"github.com/Ha1baraA1/open-remote-mcp/internal/device"
	"github.com/Ha1baraA1/open-remote-mcp/internal/limits"
	"github.com/Ha1baraA1/open-remote-mcp/internal/testutil"
)

func TestRegistrationPayloadBoundaries(t *testing.T) {
	newRegister := func() Register {
		return Register{
			RegisterHead: RegisterHead{
				Proto: Version, DeviceID: "fixture", Agent: agentrelease.Agent{
					Version: "dev", OS: "linux", Arch: "amd64", Variant: "standard",
				},
			},
			HostEnv: HostEnv{
				Hostname: "builder", OSUser: "fixture user", InstanceID: "bfabb4b6-0ece-43da-93d8-52bafbe192ee",
			},
			Facts: HostFacts{
				ResolvedPaths: ResolvedPaths{Workspace: "/home/a", Shell: "/bin/sh"},
				AskTools:      []string{"read_file"},
			},
			Config:        validReport(),
			IsolatedPaths: []string{"/agent-state"},
			Runtime:       RuntimeBoot{RuntimeState: RuntimeState{LogOutput: "stdout"}},
			Jobs:          JobInventory{Active: []string{"a", "b"}, PendingResult: []string{"d", "c"}},
		}
	}
	testutil.Require(t, newRegister().Valid(), "registration with a complete host report was rejected")
	for name, change := range map[string]func(*Register){
		"missing host environment": func(r *Register) { r.HostEnv = HostEnv{} },
		"hostname control":         func(r *Register) { r.HostEnv.Hostname = "builder\x7f" },
		"instance is not UUIDv4":   func(r *Register) { r.HostEnv.InstanceID = "bfabb4b6-0ece-53da-93d8-52bafbe192ee" },
		"foreign platform":         func(r *Register) { r.Agent.OS = "windows" },
		"future registration":      func(r *Register) { r.Proto++ },
		"unsorted active jobs":     func(r *Register) { r.Jobs.Active = []string{"b", "a"} },
		"duplicate pending job":    func(r *Register) { r.Jobs.PendingResult = []string{"c", "c"} },
		"foreign isolated path":    func(r *Register) { r.IsolatedPaths = []string{`C:\agent-state`} },
		"log directory absent from isolation": func(r *Register) {
			r.Runtime.RuntimeState = RuntimeState{LogOutput: "file", LogDirectory: "/logs", LogFile: "/logs/agent.log"}
		},
	} {
		t.Run(name, func(t *testing.T) {
			r := newRegister()
			change(&r)
			testutil.Require(t, !r.Valid(), "invalid registration accepted")
		})
	}
	head := newRegister().RegisterHead
	head.Proto++
	testutil.Require(t, head.Valid(), "future frozen registration head must remain readable")
}

func TestRegisterAck(t *testing.T) {
	mismatch := RegisterAck{Proto: Version + 1, Error: &WireError{Code: "proto_mismatch"}}
	testutil.Require(t, mismatch.Valid(), "protocol mismatch from newer Hub was rejected")
	for label, ack := range map[string]RegisterAck{
		"mismatch cannot open connection":    {Proto: Version + 1, ConnID: 1, Error: mismatch.Error},
		"changed protocol requires mismatch": {Proto: Version + 1, ConnID: 1},
		"closed success":                     {Proto: Version},
	} {
		t.Run(label, func(t *testing.T) {
			testutil.Require(t, !ack.Valid(), "invalid acknowledgement accepted")
		})
	}
	if !(RegisterAck{Proto: Version, ConnID: 1}).Valid() || !(RegisterAck{Proto: Version, Error: &WireError{Code: "unavailable"}}).Valid() {
		t.Fatal("valid success or failure acknowledgement rejected")
	}
}

func TestRuntimePayloadDirection(t *testing.T) {
	for _, tc := range []struct {
		name  string
		set   RuntimeSet
		valid bool
	}{
		{"reset", RuntimeSet{Reset: true}, true},
		{"reset conflicts with debug", RuntimeSet{Reset: true, Debug: true}, false},
		{"empty request", RuntimeSet{}, false},
		{"default directory", RuntimeSet{LogOutput: "file"}, true},
		{"stdout cannot choose directory", RuntimeSet{LogOutput: "stdout", LogDirectory: "/logs"}, false},
		{"file cannot choose foreign directory", RuntimeSet{LogOutput: "file", LogDirectory: `C:\logs`}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if tc.set.Valid(false) != tc.valid {
				t.Fatalf("RuntimeSet.Valid() disagrees with expected validity %t", tc.valid)
			}
		})
	}
	actual := RuntimeState{LogOutput: "file", LogDirectory: "/logs", LogFile: "/logs/current.log"}
	for _, tc := range []struct {
		name  string
		ack   RuntimeAck
		valid bool
	}{
		{"success", RuntimeAck{State: &actual, IsolatedPaths: []string{"/logs"}}, true},
		{"missing isolation", RuntimeAck{State: &actual}, false},
		{"different isolation", RuntimeAck{State: &actual, IsolatedPaths: []string{"/other"}}, false},
		{"failure", RuntimeAck{Error: &WireError{Code: "log_destination", Message: "path unavailable"}}, true},
		{"ambiguous failure with state", RuntimeAck{State: &actual, Error: &WireError{Code: "busy"}}, false},
		{"ambiguous failure with paths", RuntimeAck{IsolatedPaths: []string{"/logs"}, Error: &WireError{Code: "busy"}}, false},
		{"unexpected code", RuntimeAck{Error: &WireError{Code: "proto_mismatch"}}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if tc.ack.Valid(false) != tc.valid {
				t.Fatalf("RuntimeAck.Valid() disagrees with expected validity %t", tc.valid)
			}
		})
	}
}

func TestAllUpdateAbortReasons(t *testing.T) {
	for _, reason := range []string{
		"invalid_offer", "signature_invalid", "download_failed", "checksum_mismatch", "version_mismatch",
		"io_error", "drain_timeout", "evictions_changed", "activate_failed", "canceled",
	} {
		if !(UpdateAborted{Revision: 1, Stage: "prepare", Reason: reason}).Valid() {
			t.Errorf("rejected reason %q", reason)
		}
	}
	for _, aborted := range []UpdateAborted{
		{Revision: 1, Stage: "prepare", Reason: "unknown"},
		{Revision: 1, Stage: "unknown", Reason: "canceled"},
		{Revision: 1, Stage: "drain", Reason: "canceled", Message: strings.Repeat("x", 513)},
		{Stage: "ready", Reason: "canceled"},
	} {
		if aborted.Valid() {
			t.Errorf("accepted invalid abort %+v", aborted)
		}
	}
}

func TestProgressAndResultMetaValidation(t *testing.T) {
	validProgress := JobProgress{Stream: "stdout", Chunk: strings.Repeat("a", limits.JobProgressChunkBytes), DroppedChunks: 2}
	testutil.Require(t, validProgress.Valid() && (JobProgress{Stream: "status", DroppedChunks: 1}).Valid(), "valid progress was rejected")
	for _, p := range []JobProgress{
		{Stream: "stderr", Chunk: validProgress.Chunk + "a"},
		{Stream: "stderr", Chunk: "\xff"},
		{Stream: "stdout", DroppedChunks: -1},
		{Stream: "other", Chunk: "line"},
	} {
		if p.Valid() {
			t.Errorf("accepted invalid progress stream %q with %d bytes and %d drops", p.Stream, len(p.Chunk), p.DroppedChunks)
		}
	}
	for _, tc := range []struct {
		name   string
		result ToolResult
		job    bool
		valid  bool
	}{
		{"process failure", ToolResult{Result: device.Result{Meta: &device.ResultMeta{ExitCode: new(-1), Status: "nonzero_exit"}}}, false, true},
		{"largest exit", ToolResult{Result: device.Result{Meta: &device.ResultMeta{ExitCode: new(math.MaxInt32)}}}, false, true},
		{"exit too low", ToolResult{Result: device.Result{Meta: &device.ResultMeta{ExitCode: new(-2)}}}, false, false},
		{"exit too high", ToolResult{Result: device.Result{Meta: &device.ResultMeta{ExitCode: new(math.MaxInt32 + 1)}}}, false, false},
		{"invalid status", ToolResult{Result: device.Result{Meta: &device.ResultMeta{Status: "unknown status"}}}, false, false},
		{"synchronous result with dropped progress", ToolResult{Stats: &ExecStats{DroppedProgress: 1}}, false, false},
		{"asynchronous result with dropped progress", ToolResult{Stats: &ExecStats{DroppedProgress: 1}}, true, true},
		{"asynchronous result with negative duration", ToolResult{Stats: &ExecStats{ExecMs: -1}}, true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			kind := KindToolResult
			if tc.job {
				kind = KindJobResult
			}
			_, err := Encode(kind, "fixture-1", &tc.result)
			if (err == nil) != tc.valid {
				t.Fatalf("Encode(%s) = %v, want validity %t", kind, err, tc.valid)
			}
		})
	}
}

func TestHostFactsCapabilitiesValidation(t *testing.T) {
	validCap := device.CapabilityManifest{
		Name:              "k3s_logs",
		Summary:           "Read pod logs",
		ParamsSummary:     []string{"pod", "tail?"},
		InputSchema:       json.RawMessage(`{"type":"object","properties":{"pod":{"type":"string","minLength":1,"maxLength":128},"tail":{"type":"integer","minimum":1,"maximum":500}},"required":["pod"],"additionalProperties":false}`),
		MaxTimeoutSeconds: 30,
		ContractHash:      strings.Repeat("a", 64),
	}
	facts := HostFacts{
		ResolvedPaths: ResolvedPaths{Workspace: "/home/a", Shell: "/bin/sh"},
		Capabilities:  []device.CapabilityManifest{validCap},
	}
	testutil.Require(t, facts.Valid(), "valid capability HostFacts rejected")

	// Capabilities must not be smuggled into AskTools or DisabledTools.
	smuggled := facts
	smuggled.AskTools = []string{"cap.k3s_logs"}
	testutil.Require(t, !smuggled.Valid(), "cap.* in AskTools accepted")

	smuggledDisabled := facts
	smuggledDisabled.DisabledTools = []string{"cap.k3s_logs"}
	testutil.Require(t, !smuggledDisabled.Valid(), "cap.* in DisabledTools accepted")

	// Duplicate or invalid capability manifest is rejected.
	dup := facts
	dup.Capabilities = []device.CapabilityManifest{validCap, validCap}
	testutil.Require(t, !dup.Valid(), "duplicate capability accepted")

	badHash := validCap
	badHash.ContractHash = "short"
	invalid := facts
	invalid.Capabilities = []device.CapabilityManifest{badHash}
	testutil.Require(t, !invalid.Valid(), "short contract hash accepted")
}

func TestIsolatedPathsLimitsAndAllowedRootsSeparation(t *testing.T) {
	makePaths := func(n int) []string {
		paths := make([]string, n)
		for i := range paths {
			paths[i] = fmt.Sprintf("/opt/caps/p-%04d/file.sh", i)
		}
		return paths
	}
	newRegister := func(isolated []string) Register {
		return Register{
			RegisterHead: RegisterHead{
				Proto: Version, DeviceID: "fixture", Agent: agentrelease.Agent{
					Version: "dev", OS: "linux", Arch: "amd64", Variant: "standard",
				},
			},
			HostEnv: HostEnv{
				Hostname: "builder", OSUser: "fixture user", InstanceID: "bfabb4b6-0ece-43da-93d8-52bafbe192ee",
			},
			Facts:         HostFacts{ResolvedPaths: ResolvedPaths{Workspace: "/home/a", Shell: "/bin/sh"}},
			Config:        validReport(),
			IsolatedPaths: isolated,
			Runtime:       RuntimeBoot{RuntimeState: RuntimeState{LogOutput: "stdout"}},
		}
	}

	for _, count := range []int{200, device.MaxIsolatedPaths} {
		paths := makePaths(count)
		reg := newRegister(paths)
		testutil.Requiref(t, reg.Valid(), "Register with %d isolated paths was rejected", count)
		frame, err := Encode(KindRegister, "", reg)
		testutil.Requiref(t, err == nil, "Encode Register with %d isolated paths failed: %v", count, err)
		_, _, err = Decode(frame, SideAgent)
		testutil.Requiref(t, err == nil, "Decode Register with %d isolated paths failed: %v", count, err)

		ack := RuntimeAck{State: &RuntimeState{LogOutput: "stdout"}, IsolatedPaths: paths}
		testutil.Requiref(t, ack.Valid(false), "RuntimeAck with %d isolated paths was rejected", count)
		ackFrame, err := Encode(KindRuntimeAck, "rt-1", ack)
		testutil.Requiref(t, err == nil, "Encode RuntimeAck with %d isolated paths failed: %v", count, err)
		_, _, err = Decode(ackFrame, SideAgent)
		testutil.Requiref(t, err == nil, "Decode RuntimeAck with %d isolated paths failed: %v", count, err)
	}

	t.Run("reserve runtime and job growth", func(t *testing.T) {
		paths := make([]string, 80)
		for i := range paths {
			paths[i] = fmt.Sprintf("/%02d%s", i, strings.Repeat("&", device.MaxHostPathLength-3))
		}
		reg := newRegister(paths)
		// The empty inventory fits now, but a full registration would overflow.
		_, err := Encode(KindRegister, "", reg)
		testutil.NoError(t, err)
		if err := reg.CheckReportBudget(); !errors.Is(err, ErrFrameTooLarge) {
			t.Fatalf("accepted escaped paths with no space for runtime changes: %v", err)
		}
		reg.IsolatedPaths = paths[:79]
		testutil.NoError(t, reg.CheckReportBudget())
		dir := "/" + strings.Repeat("&", device.MaxHostPathLength-3)
		reg.IsolatedPaths = append(reg.IsolatedPaths, dir)
		reg.Runtime = RuntimeBoot{
			RuntimeState:        RuntimeState{LogOutput: "file", LogDirectory: dir, LogFile: dir + "/&"},
			DefaultLogDirectory: dir,
		}
		for i := range maxJobIDsPerList {
			reg.Jobs.Active = append(reg.Jobs.Active, fmt.Sprintf("%02d%s", i, strings.Repeat("&", maxJobIDBytes-2)))
			reg.Jobs.PendingResult = append(reg.Jobs.PendingResult, fmt.Sprintf("%02d%s", i, strings.Repeat("<", maxJobIDBytes-2)))
		}
		_, err = Encode(KindRegister, "", reg)
		testutil.NoError(t, err)
		ack := RuntimeAck{State: &reg.Runtime.RuntimeState, IsolatedPaths: reg.IsolatedPaths}
		_, err = Encode(KindRuntimeAck, strings.Repeat("&", 128), ack)
		testutil.NoError(t, err)
	})

	tooMany := makePaths(device.MaxIsolatedPaths + 1)
	testutil.Require(t, !newRegister(tooMany).Valid(), "Register exceeding MaxIsolatedPaths was accepted")
	ackTooMany := RuntimeAck{State: &RuntimeState{LogOutput: "stdout"}, IsolatedPaths: tooMany}
	testutil.Require(t, !ackTooMany.Valid(false), "RuntimeAck exceeding MaxIsolatedPaths was accepted")

	// AllowedRoots must remain bounded by MaxAllowedRoots.
	overRoots := newRegister([]string{"/agent-state"})
	overRoots.Facts.AllowedRoots = makePaths(device.MaxAllowedRoots + 1)
	testutil.Require(t, !overRoots.Valid(), "Register exceeding MaxAllowedRoots in AllowedRoots was accepted")
}
