//go:build windows

package terminal

import (
	"context"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
	"unicode/utf16"

	"github.com/Ha1baraA1/open-remote-mcp/internal/device"
	"github.com/Ha1baraA1/open-remote-mcp/internal/testutil"
	"golang.org/x/sys/windows"
)

func testPowerShell(t *testing.T, cfg Config) *Host {
	t.Helper()
	shells := discoverShells(nil)
	if len(shells) == 0 {
		t.Skip("PowerShell 7 unavailable")
	}
	cfg.Shell = shells[0].Path
	cfg.Workspace = t.TempDir()
	ps, err := New(t.Context(), cfg, nil)
	testutil.NoError(t, err)
	t.Cleanup(func() {
		if err := ps.Close(); err != nil {
			t.Error(err)
		}
	})
	return ps
}

func fakeWindowsShell(t *testing.T) Config {
	t.Helper()
	workspace := t.TempDir()
	shell := filepath.Join(workspace, "pwsh.exe")
	testutil.NoError(t, os.WriteFile(shell, nil, 0600))
	return Config{Workspace: workspace, Shell: shell}
}

func TestDiscoverShellsDeduplicatesEqualFoldPaths(t *testing.T) {
	dirs := []string{filepath.Join(t.TempDir(), "S"), ""}
	dirs[1] = filepath.Join(filepath.Dir(dirs[0]), "ſ")
	for _, dir := range dirs {
		testutil.NoError(t, os.MkdirAll(dir, 0700))
		testutil.NoError(t, os.WriteFile(filepath.Join(dir, "pwsh.exe"), nil, 0600))
	}
	t.Setenv("PATH", strings.Join(dirs, string(os.PathListSeparator)))
	key := device.FoldKey(filepath.Join(dirs[0], "pwsh.exe"))
	count := 0
	for _, shell := range discoverShells(nil) {
		if device.FoldKey(shell.Path) == key {
			count++
		}
	}
	testutil.Require(t, !ShellUsable("", nil), "an empty path requested auto-selection instead of checking an explicit shell")
	testutil.Requiref(t, count == 1, "discovered %d shells for EqualFold paths, want 1", count)
}

func TestPowerShellBootstrapKeepsExtraEnvironmentOffCommandLine(t *testing.T) {
	p := powerShellDriver{}
	cfg := fakeWindowsShell(t)
	cfg.InheritLoginEnv = true
	cfg.ExtraEnv = map[string]string{"FIRST": "secret'`$\n"}
	first, err := p.Prepare(t.Context(), cfg, nil, nil)
	testutil.NoError(t, err)
	cfg.ExtraEnv = map[string]string{"SECOND": "another secret"}
	second, err := p.Prepare(t.Context(), cfg, nil, nil)
	testutil.NoError(t, err)
	firstSetup, secondSetup := first.driver, second.driver
	testutil.Require(t, firstSetup.bootstrap == secondSetup.bootstrap, "PowerShell command line depends on extra environment names or values")
	testutil.Require(t, firstSetup.extraEnv["FIRST"] == "secret'`$\n" && secondSetup.extraEnv["SECOND"] == "another secret", "PowerShell input does not reflect the configured environment")
}

func TestPowerShellWorkspaceCanonicalizesJunction(t *testing.T) {
	base := t.TempDir()
	realDir := filepath.Join(base, "real-ws")
	aliasDir := filepath.Join(base, "alias-ws")
	testutil.NoError(t, os.MkdirAll(realDir, 0700))
	if out, err := exec.Command("cmd", "/d", "/c", "mklink", "/J", aliasDir, realDir).CombinedOutput(); err != nil {
		t.Fatalf("mklink /J failed: %v (%s)", err, out)
	}
	resolvedReal, err := filepath.EvalSymlinks(realDir)
	testutil.NoError(t, err)
	wantReal := normalizeWindowsWorkspace(resolvedReal)

	cfg := fakeWindowsShell(t)
	if len(aliasDir) >= 2 && aliasDir[1] == ':' {
		aliasDir = strings.ToLower(aliasDir[:1]) + aliasDir[1:]
	}
	cfg.Workspace = aliasDir
	snap, err := (powerShellDriver{}).Prepare(t.Context(), cfg, nil, nil)
	testutil.NoError(t, err)
	testutil.Requiref(t, snap.workspace == wantReal, "PowerShell workspace = %q, want canonical %q", snap.workspace, wantReal)
}

func TestPowerShellExecute(t *testing.T) {
	t.Setenv("private_agent_token", "must-not-inherit")
	t.Setenv("rEmOtE_mCp_unused", "must-not-inherit")
	t.Setenv("agent_release_signing_test", "must-not-inherit")
	t.Setenv("GOMEMLIMIT", "32MiB")
	t.Setenv("GOMAXPROCS", "3")
	t.Setenv("GOGC", "20")
	ps := testPowerShell(t, Config{TokenEnv: "PRIVATE_AGENT_TOKEN", ExtraEnv: map[string]string{"MCP_WINDOWS_TEST": "value", "GOGC": "80"}})
	const relative = "含空格的 工作目录"
	testutil.NoError(t, os.Mkdir(filepath.Join(ps.Workspace(), relative), 0700))
	for _, tc := range []struct {
		name, script, cwd, stdout, stderr string
		code                              int
		truncated                         bool
	}{
		{name: "unicode cwd and explicit exit", script: `if ($env:PRIVATE_AGENT_TOKEN -or $env:REMOTE_MCP_UNUSED -or $env:AGENT_RELEASE_SIGNING_TEST) { exit 100 }; if ($env:GOMEMLIMIT -or $env:GOMAXPROCS -or $env:GOGC -cne '80') { exit 101 }; [Console]::Write("你好|$($PWD.Path)|$env:MCP_WINDOWS_TEST"); [Console]::Error.Write('错误'); exit 37`, cwd: relative, stdout: "你好|" + filepath.Join(ps.Workspace(), relative) + "|value", stderr: "错误", code: 37},
		{name: "leading newline in command", script: "\n[Console]::Write('leading newline')", stdout: "leading newline"},
		{name: "native exit code", script: `cmd.exe /d /c exit 23`, code: 23},
		{name: "explicit exit overrides native exit code", script: `cmd.exe /d /c exit 23; exit 0`},
		{name: "long input", script: strings.Repeat(" ", maxInput-len(`[Console]::Write('long command')`)) + `[Console]::Write('long command')`, stdout: "long command"},
		{name: "bounded output", script: fmt.Sprintf(`[Console]::Write('x' * %d); [Console]::Error.Write('diagnostic')`, maxOutput+1), stdout: strings.Repeat("x", maxOutput-4-len("diagnostic")), stderr: "diagnostic", truncated: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			result := execute(t, ps, "run_command", commandArgs{Command: tc.script, Cwd: tc.cwd})
			value, ok := result.Value.(commandResult)
			if result.IsError || !ok || value.ExitCode != tc.code || value.Stdout != tc.stdout || value.Stderr != tc.stderr || value.Truncated != tc.truncated {
				t.Fatalf("result type=%T error=%v exit=%d stdout_size=%d stderr=%q truncated=%v", result.Value, result.IsError, value.ExitCode, len(value.Stdout), value.Stderr, value.Truncated)
			}
			if result.Meta == nil || result.Meta.ExitCode == nil || *result.Meta.ExitCode != tc.code || result.Meta.Truncated != tc.truncated || result.ProcessMs == nil || *result.ProcessMs < 0 {
				t.Fatalf("unexpected command metadata: %+v", result.Meta)
			}
		})
	}
}

func TestPowerShellFinalCommandStatus(t *testing.T) {
	ps := testPowerShell(t, Config{})
	testutil.NoError(t, os.WriteFile(filepath.Join(ps.Workspace(), "exit19.ps1"), []byte("exit 19\n"), 0600))
	testutil.NoError(t, os.WriteFile(filepath.Join(ps.Workspace(), "success.ps1"), []byte("[Console]::Write('completed')\n"), 0600))
	testutil.NoError(t, os.WriteFile(filepath.Join(ps.Workspace(), "native-no-exit.ps1"), []byte("cmd.exe /d /c exit 23\n"), 0600))
	testutil.NoError(t, os.WriteFile(filepath.Join(ps.Workspace(), "native-explicit-exit.ps1"), []byte("cmd.exe /d /c exit 23\nexit $LASTEXITCODE\n"), 0600))
	for _, tc := range []struct {
		name, script, stdout string
		code                 int
		wantStderr           bool
	}{
		{name: "native failure", script: `cmd.exe /d /c exit 23`, code: 23},
		{name: "native failure in pipeline", script: `cmd.exe /d /c exit 23 | Out-Null`, code: 23},
		{name: "native failure handled by fallback", script: `cmd.exe /d /c exit 23 || Write-Output 'recovered'`, stdout: "recovered\r\n"},
		{name: "successful cmdlet after native failure", script: `cmd.exe /d /c exit 23; Write-Output 'completed'`, stdout: "completed\r\n"},
		{name: "successful expression after native failure", script: `cmd.exe /d /c exit 23; [Console]::Write('completed')`, stdout: "completed"},
		{name: "explicit successful exit", script: `cmd.exe /d /c exit 23; exit 0`},
		{name: "explicit nonzero exit", script: `exit 37`, code: 37},
		{name: "script exit", script: `& './exit19.ps1'`, code: 19},
		{name: "script explicitly propagates native exit", script: `& './native-explicit-exit.ps1'`, code: 23},
		{name: "script without explicit exit uses PowerShell status", script: `& './native-no-exit.ps1'`},
		{name: "successful script after native failure", script: `cmd.exe /d /c exit 23; & './success.ps1'`, stdout: "completed"},
		{name: "progress leaves stderr empty", script: `Write-Progress -Activity 'sample' -PercentComplete 20; Write-Output 'completed'; Write-Progress -Activity 'sample' -Completed`, stdout: "completed\r\n"},
		{name: "success after nonterminating error", script: `Get-Item -LiteralPath './missing' -ErrorAction Continue; Write-Output 'completed'`, stdout: "completed\r\n", wantStderr: true},
		{name: "nonterminating PowerShell error", script: `Write-Error 'failure'`, code: 1, wantStderr: true},
		{name: "terminating PowerShell error", script: `throw 'failure'`, code: 1, wantStderr: true},
		{name: "unknown command", script: `remote_mcp_unknown_command`, code: 1, wantStderr: true},
		{name: "syntax error", script: `if (`, code: 1, wantStderr: true},
		{name: "return after native failure", script: `cmd.exe /d /c exit 23; return`},
		{name: "trailing comment", script: `cmd.exe /d /c exit 23 # preserve status`, code: 23},
		{name: "trailing continuation", script: "[Console]::Write('completed')`", stdout: "completed"},
		{name: "named end block", script: `begin { [Console]::Write('started') } end { cmd.exe /d /c exit 23 }`, stdout: "started", code: 23},
		{name: "named begin block", script: `begin { cmd.exe /d /c exit 23 }`, code: 23},
		{name: "dynamic parameter block", script: `dynamicparam {}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			result := execute(t, ps, "run_command", commandArgs{Command: tc.script})
			value, ok := result.Value.(commandResult)
			if result.IsError || !ok || value.ExitCode != tc.code || value.Stdout != tc.stdout || (value.Stderr != "") != tc.wantStderr {
				t.Fatalf("unexpected result: %#v", result)
			}
		})
	}
}

func TestPowerShellEnvironmentSnapshotAndIsolation(t *testing.T) {
	t.Setenv("MCP_WINDOWS_SNAPSHOT", "before")
	ps := testPowerShell(t, Config{})
	t.Setenv("MCP_WINDOWS_SNAPSHOT", "after")
	for i := 0; i < 2; i++ {
		result := execute(t, ps, "run_command", commandArgs{Command: `[Console]::Write($env:MCP_WINDOWS_SNAPSHOT); $env:MCP_WINDOWS_SNAPSHOT = 'changed'`})
		value, ok := result.Value.(commandResult)
		testutil.Requiref(t, !result.IsError && ok && value.ExitCode == 0 && value.Stdout == "before", "invocation %d: unexpected result: %#v", i, result)
	}
}

func TestPowerShellExtraEnvOverridesStartup(t *testing.T) {
	for _, tc := range []struct{ name, value string }{
		{name: "configured", value: `C:\rmcp-configured-modules`},
		{name: "empty", value: ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ps := testPowerShell(t, Config{ExtraEnv: map[string]string{"PSModulePath": tc.value}})
			result := execute(t, ps, "run_command", commandArgs{Command: `if ($null -ne $__remoteMcpBootHandle -or $null -ne $__remoteMcpBootPipe -or $null -ne $__remoteMcpBootReader -or $null -ne [Environment]::GetEnvironmentVariable('REMOTE_MCP_BOOT_PIPE')) { exit 97 }
if ($null -ne $__remoteMcpEnvJson -or $null -ne $__remoteMcpDocument -or $null -ne $__remoteMcpProperty -or $null -ne $__remoteMcpEnvironment -or $null -ne $__remoteMcpValue -or $null -ne $__remoteMcpKey) { exit 98 }
$value = [Environment]::GetEnvironmentVariable('PSModulePath')
if ($null -eq $value) { exit 99 }
[Console]::Write($value)`})
			value, ok := result.Value.(commandResult)
			testutil.Requiref(t, !result.IsError && ok && value.ExitCode == 0 && value.Stdout == tc.value, "unexpected result: %#v", result)
		})
	}
}

func TestPowerShellProfilesRunForEachCommand(t *testing.T) {
	dir := t.TempDir()
	counter := filepath.Join(dir, "counter")
	t.Setenv("MCP_PROFILE_SEQUENCE", "")
	const special = "中文 'quote' \"double\" `$value\r\nnext=line"
	profiles := make([]string, 4)
	for i, name := range []string{"A", "B", "C", "D"} {
		profiles[i] = filepath.Join(dir, name+".ps1")
		content := `[IO.File]::AppendAllText($env:MCP_PROFILE_COUNTER, '` + name + `')
$env:MCP_PROFILE_SEQUENCE += '` + name + `'
`
		if i == 0 {
			content += `if ($env:MCP_PROFILE_VALUE -cne 'extra') { exit 96 }
$env:mcp_profile_value = 'profile'
$env:MCP_PROFILE_SPECIAL = 'profile'
$env:MCP_PROFILE_EMPTY = 'profile'
$env:MCP_PROFILE_DATE = 'profile'
$env:Keys = 'profile-keys'
$env:Values = 'profile-values'
Remove-Item Env:\MCP_PROFILE_REMOVED -ErrorAction Stop
$env:PRIVATE_AGENT_TOKEN = 'restored'
$env:REMOTE_MCP_PROFILE_SECRET = 'restored'
$env:AGENT_RELEASE_SIGNING_PROFILE_SECRET = 'restored'
$env:GOMAXPROCS = '7'
function Get-McpProfileValue { [Console]::Write($env:MCP_PROFILE_SEQUENCE) }
Set-Alias -Name Read-McpProfileValue -Value Get-McpProfileValue
Set-Location -LiteralPath $env:MCP_PROFILE_DIR
Write-Progress -Activity 'loading profile' -PercentComplete 20
Write-Output 'profile banner should be suppressed'
[Console]::Write('profile:')
`
		}
		testutil.NoError(t, os.WriteFile(profiles[i], []byte(content), 0600))
	}
	ps := testPowerShell(t, Config{InheritLoginEnv: true, TokenEnv: "PRIVATE_AGENT_TOKEN", ExtraEnv: map[string]string{
		"GOMEMLIMIT":          "128MiB",
		"MCP_PROFILE_COUNTER": counter,
		"MCP_PROFILE_DIR":     dir,
		"MCP_PROFILE_VALUE":   "extra",
		"MCP_PROFILE_SPECIAL": special,
		"MCP_PROFILE_EMPTY":   "",
		"MCP_PROFILE_DATE":    "2020-01-01T00:00:00Z",
		"MCP_PROFILE_REMOVED": "restored",
		"Keys":                "extra-keys",
		"Values":              "extra-values",
	}})
	snapshot := *ps.cfg.Load()
	settings := snapshot.driver
	bootstrap, err := base64.StdEncoding.DecodeString(settings.bootstrap)
	testutil.NoError(t, err)
	words := make([]uint16, len(bootstrap)/2)
	for i := range words {
		words[i] = binary.LittleEndian.Uint16(bootstrap[i*2:])
	}
	script := string(utf16.Decode(words))
	quote := func(s string) string { return "'" + strings.ReplaceAll(s, "'", "''") + "'" }
	profile := fmt.Sprintf("$PROFILE = [pscustomobject]@{ AllUsersAllHosts = %s; AllUsersCurrentHost = %s; CurrentUserAllHosts = %s; CurrentUserCurrentHost = %s }\n", quote(profiles[0]), quote(profiles[1]), quote(profiles[2]), quote(profiles[3]))
	const marker = "$__remoteMcpCwd = (Get-Location).Path"
	testutil.Require(t, strings.Contains(script, marker), "profile initialization is missing")
	script = strings.Replace(script, marker, profile+marker, 1)
	encoded := make([]byte, 0, len(script)*2)
	for _, word := range utf16.Encode([]rune(script)) {
		encoded = binary.LittleEndian.AppendUint16(encoded, word)
	}
	settings.bootstrap = base64.StdEncoding.EncodeToString(encoded)
	snapshot.driver = settings
	ps.cfg.Store(&snapshot)
	for i, tc := range []struct {
		env     envInput
		timeout time.Duration
		exit    int
		want    string
	}{
		{envInput{"mcp_profile_value": new(special), "MCP_PROFILE_SPECIAL": new(""), "MCP_PROFILE_EMPTY": new("")}, time.Minute, 37, special + "|"},
		{nil, 0, 0, "extra|" + special},
	} {
		args := commandArgs{Env: tc.env, Command: `$environment = [Environment]::GetEnvironmentVariables()
if ($environment.Contains('PRIVATE_AGENT_TOKEN') -or $environment.Contains('REMOTE_MCP_PROFILE_SECRET') -or $environment.Contains('AGENT_RELEASE_SIGNING_PROFILE_SECRET')) { exit 97 }
if (Get-Variable -Name mcpTestGlobal -Scope Global -ErrorAction SilentlyContinue) { exit 98 }
if ($env:MCP_PROFILE_REMOVED -cne 'restored') { exit 99 }
if ($env:MCP_PROFILE_DATE -cne '2020-01-01T00:00:00Z') { exit 101 }
if ($env:Keys -cne 'extra-keys' -or $env:Values -cne 'extra-values') { exit 102 }
if ($env:GOMAXPROCS -cne '7' -or $env:GOMEMLIMIT -cne '128MiB') { exit 103 }
if (-not $environment.Contains('MCP_PROFILE_EMPTY') -or $environment['MCP_PROFILE_EMPTY'] -cne '') { exit 100 }
$global:mcpTestGlobal = 'set'
Read-McpProfileValue
[Console]::Write("|$($PWD.Path)|$env:MCP_PROFILE_VALUE|$env:MCP_PROFILE_SPECIAL")
cmd.exe /d /c exit ` + strconv.Itoa(tc.exit)}
		req := testRequest(t, "run_command", args)
		req.Timeout = tc.timeout
		result := ps.Execute(t.Context(), req)
		value, ok := result.Value.(commandResult)
		want := "profile:ABCD|" + ps.Workspace() + "|" + tc.want
		if result.IsError || !ok || value.ExitCode != tc.exit || value.Stdout != want || value.Stderr != "" {
			t.Fatalf("invocation %d: unexpected result: %#v; want stdout %q", i, result, want)
		}
	}
	data, err := os.ReadFile(counter)
	testutil.Requiref(t, err == nil && string(data) == "ABCDABCD", "profile side effects: %q, %v", data, err)
}

func TestPowerShellTimeout(t *testing.T) {
	ps := testPowerShell(t, Config{})
	for _, tc := range []struct {
		name       string
		jobTimeout time.Duration
	}{
		{name: "sync"},
		{name: "async explicit timeout is shorter", jobTimeout: time.Minute},
	} {
		t.Run(tc.name, func(t *testing.T) {
			done := ps.executeAsync(t.Context(), device.ExecRequest{
				Name:    "run_command",
				Args:    json.RawMessage(`{"command":"Start-Sleep -Seconds 30","timeout_seconds":1}`),
				Timeout: tc.jobTimeout,
			})
			checkCommandTimeout(t, awaitCommand(t, done, 8*time.Second), "command_timeout")
		})
	}
}

func TestPowerShellStream(t *testing.T) {
	ps := testPowerShell(t, Config{})
	ps.checkLiveOutput(t, device.ExecRequest{
		Name:    "run_command",
		Args:    json.RawMessage(`{"command":"Write-Progress -Activity 'sample' -PercentComplete 20; [Console]::Write('你好'); [Console]::Error.Write('错误'); Start-Sleep -Seconds 2; [Console]::Write('完成')"}`),
		Timeout: 8 * time.Second,
	}, streamExpectation{
		first: "你好", stderr: "错误", last: "完成",
		liveTimeout: 5 * time.Second, finishTimeout: 8 * time.Second,
	})
}

func checkPowerShellCancellation(t *testing.T, done <-chan device.Result) {
	t.Helper()
	result := awaitCommand(t, done, 5*time.Second)
	details, ok := result.Value.(map[string]any)
	testutil.Requiref(t, result.IsError && ok && details["error"] == context.Canceled.Error(), "unexpected cancellation result: %+v", result)
}

func TestPowerShellStreamCancellation(t *testing.T) {
	ps := testPowerShell(t, Config{})
	if got, want := ps.DisabledTools(), device.SessionToolNames(); !slices.Equal(got, want) {
		t.Fatalf("disabled tools = %v, want %v", got, want)
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	progress := make(chan string, 1)
	done := ps.executeAsync(ctx, device.ExecRequest{
		Name:    "run_command",
		Args:    json.RawMessage(`{"command":"[Console]::Write('started'); Start-Sleep -Seconds 30"}`),
		Timeout: time.Minute,
		Sink:    func(_, chunk string) { progress <- chunk },
	})
	select {
	case chunk := <-progress:
		testutil.Requiref(t, chunk == "started", "unexpected progress: %q", chunk)
	case result := <-done:
		t.Fatalf("PowerShell exited before cancellation: %+v", result)
	case <-time.After(10 * time.Second):
		t.Fatal("PowerShell did not start")
	}
	count := ps.ActiveSessionsCounter()
	if got := count(t.Context()); got != 1 {
		t.Fatalf("active command count = %d, want 1", got)
	}
	cancel()
	checkPowerShellCancellation(t, done)
	if got := count(t.Context()); got != 1 {
		t.Fatalf("captured active command count = %d, want 1", got)
	}
	if got := ps.ActiveSessionsCounter()(t.Context()); got != 0 {
		t.Fatalf("current active command count = %d, want 0", got)
	}
}

func TestPowerShellCancelsProcessTree(t *testing.T) {
	ps := testPowerShell(t, Config{})
	script := fmt.Sprintf(`$child = Start-Process -FilePath '%s' -ArgumentList '-NoLogo','-NoProfile','-NonInteractive','-Command','Start-Sleep -Seconds 30' -WindowStyle Hidden -PassThru
[IO.File]::WriteAllText([IO.Path]::Combine($PWD.Path, 'child.pid'), [string]$child.Id)
Start-Sleep -Seconds 30`, strings.ReplaceAll(ps.Shell(), "'", "''"))
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	done := ps.executeAsync(ctx, testRequest(t, "run_command", commandArgs{Command: script}))
	deadline := time.Now().Add(10 * time.Second)
	var pid uint64
	for time.Now().Before(deadline) {
		data, err := os.ReadFile(filepath.Join(ps.Workspace(), "child.pid"))
		if err == nil {
			pid, err = strconv.ParseUint(string(data), 10, 32)
			if err == nil && pid != 0 {
				break
			}
		}
		select {
		case result := <-done:
			t.Fatalf("PowerShell exited before spawning child: %#v", result)
		case <-time.After(25 * time.Millisecond):
		}
	}
	testutil.Require(t, pid != 0, "child did not start")
	child, err := windows.OpenProcess(windows.SYNCHRONIZE|windows.PROCESS_QUERY_LIMITED_INFORMATION, false, uint32(pid))
	testutil.Requiref(t, err == nil, "open child process: %v", err)
	defer windows.CloseHandle(child)
	name := make([]uint16, 32768)
	size := uint32(len(name))
	if err := windows.QueryFullProcessImageName(child, 0, &name[0], &size); err != nil || !strings.EqualFold(filepath.Base(windows.UTF16ToString(name[:size])), "pwsh.exe") {
		t.Fatalf("verify PowerShell child: %v", err)
	}
	cancel()
	checkPowerShellCancellation(t, done)
	if status, err := windows.WaitForSingleObject(child, 5000); err != nil || status != windows.WAIT_OBJECT_0 {
		t.Fatalf("child did not exit: status=%d error=%v", status, err)
	}
}

func TestPowerShellEnvironmentCaseInsensitive(t *testing.T) {
	if env := powerShellEnvironment(nil, nil); env == nil || len(env) != 0 {
		t.Fatalf("PowerShell must receive an explicitly empty environment, got %#v", env)
	}
	t.Setenv("MCP_WINDOWS_FOLD", "inherited")
	t.Setenv("private_agent_token", "sensitive")
	cfg := fakeWindowsShell(t)
	cfg.TokenEnv = "PRIVATE_AGENT_TOKEN"
	cfg.ExtraEnv = map[string]string{"McP_WiNdOwS_FoLd": "configured"}
	host, err := New(t.Context(), cfg, nil)
	testutil.NoError(t, err)
	defer host.Close()
	var folded []string
	for _, entry := range host.Environment() {
		name, _, _ := strings.Cut(entry, "=")
		if strings.EqualFold(name, "MCP_WINDOWS_FOLD") {
			folded = append(folded, entry)
		}
		testutil.Require(t, !strings.EqualFold(name, cfg.TokenEnv), "PowerShell environment preserved the token")
	}
	if want := []string{"McP_WiNdOwS_FoLd=configured"}; !slices.Equal(folded, want) {
		t.Fatalf("PowerShell folded environment = %v, want %v", folded, want)
	}
	for _, extra := range []map[string]string{
		{"private_agent_token": "must-not-be-sent"},
		{"rEmOtE_mCp_secret": "must-not-be-sent"},
		{"REMOTE_MCP_BOOT_PIPE": "must-not-be-sent"},
		{"aGeNt_ReLeAsE_sIgNiNg_secret": "must-not-be-sent"},
		{"MCP_WINDOWS_FOLD": "first", "Mcp_Windows_Fold": "second"},
	} {
		cfg.ExtraEnv = extra
		if _, err := host.Prepare(t.Context(), cfg); err == nil {
			t.Error("PowerShell accepted a reserved or duplicate environment name")
		}
		if result := execute(t, host, "run_command", map[string]any{"command": "exit 0", "env": extra}); !result.IsError || !strings.Contains(result.Value.(map[string]string)["error"], "env") {
			t.Fatalf("PowerShell request did not reject a reserved or duplicate environment name: %+v", result)
		}
	}
}

func TestPowerShellStdin(t *testing.T) {
	ps := testPowerShell(t, Config{})
	largeUTF8 := "PREFIX_BYTE0_你好_$1_'single'_\"double\"\n" + strings.Repeat("middle-line-中文-0123456789\n", 500) + "SUFFIX_END_界"
	testutil.Require(t, len(largeUTF8) > 12<<10, "UTF-8 payload must exceed 8 KiB")

	var asciiBuilder strings.Builder
	asciiBuilder.WriteString("FIRST_NATIVE_BYTE_0000\r\n")
	for i := range 500 {
		fmt.Fprintf(&asciiBuilder, "native-line-%04d-payload\r\n", i)
	}
	asciiBuilder.WriteString("LAST_NATIVE_LINE_END\r\n")
	nativeLines := asciiBuilder.String()
	testutil.Require(t, len(nativeLines) > 12<<10, "native line payload must exceed 8 KiB")

	fullStdin := "HEAD_0000_" + strings.Repeat("<>&界\n", (maxInput-32)/7)
	fullStdin += strings.Repeat("W", maxInput-len(fullStdin))
	largeScript := strings.Repeat("# padding comment exceeding Windows 4 KiB pipe buffer\n", 180) + "[Console]::Write([Console]::In.ReadToEnd())"

	for _, tc := range []struct {
		name string
		raw  json.RawMessage
		args commandArgs
		want string
	}{
		{
			name: "omitted stdin sends immediate EOF",
			raw:  json.RawMessage(`{"command":"[Console]::Write([Console]::In.ReadToEnd())"}`),
			want: "",
		},
		{
			name: "empty stdin sends immediate EOF to native child",
			args: commandArgs{Command: `findstr "^" > $null; exit 0`, Stdin: ""},
			want: "",
		},
		{
			name: "Console.In reads >8 KiB UTF-8 stdin completely",
			args: commandArgs{Command: `[Console]::Write([Console]::In.ReadToEnd())`, Stdin: largeUTF8},
			want: largeUTF8,
		},
		{
			name: "64 KiB stdin with >8 KiB script avoids pipe deadlock",
			args: commandArgs{Command: largeScript, Stdin: fullStdin},
			want: fullStdin,
		},
		{
			name: "native findstr preserves first 4 KiB bytes of >8 KiB stdin",
			args: commandArgs{Command: `findstr "^"`, Stdin: nativeLines},
			want: nativeLines,
		},
		{
			name: "early exit without reading 64 KiB stdin",
			args: commandArgs{Command: `[Console]::Write('early-ok'); exit 0`, Stdin: fullStdin},
			want: "early-ok",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req := device.ExecRequest{Name: "run_command", Args: tc.raw}
			if tc.raw == nil {
				req = testRequest(t, "run_command", tc.args)
			}
			result := ps.Execute(t.Context(), req)
			value, ok := result.Value.(commandResult)
			if result.IsError || !ok || value.ExitCode != 0 || value.Stdout != tc.want {
				prefix := value.Stdout[:min(48, len(value.Stdout))]
				t.Fatalf("error=%v exit=%d stdout_len=%d want_len=%d prefix=%q stderr=%q", result.IsError, value.ExitCode, len(value.Stdout), len(tc.want), prefix, value.Stderr)
			}
		})
	}

	if _, err := exec.LookPath("python"); err == nil {
		t.Run("native python dash executes >8 KiB script from stdin without prefix loss", func(t *testing.T) {
			pyScript := "import os, sys\n" +
				strings.Repeat("# filler comment to cross 4 KiB boundary\n", 220) +
				"assert os.environ.get('REMOTE_MCP_BOOT_PIPE') is None\n" +
				"sys.stdout.buffer.write((sys.argv[1] + '|python-dash-ok').encode('utf-8'))\n"
			testutil.Require(t, len(pyScript) > 8<<10, "python script must exceed 8 KiB")
			result := execute(t, ps, "run_command", commandArgs{
				Command: `python - py-arg`,
				Stdin:   pyScript,
			})
			value, ok := result.Value.(commandResult)
			if result.IsError || !ok || value.ExitCode != 0 || value.Stdout != "py-arg|python-dash-ok" {
				t.Fatalf("python - failed: %#v", result)
			}
		})
		t.Run("native python child reads >8 KiB UTF-8 stdin from byte zero", func(t *testing.T) {
			result := execute(t, ps, "run_command", commandArgs{
				Command: `python -c "import sys; sys.stdout.buffer.write(sys.stdin.buffer.read())"`,
				Stdin:   largeUTF8,
			})
			value, ok := result.Value.(commandResult)
			if result.IsError || !ok || value.ExitCode != 0 || value.Stdout != largeUTF8 {
				prefix := value.Stdout[:min(48, len(value.Stdout))]
				t.Fatalf("python stdin mismatch: error=%v exit=%d got_len=%d want_len=%d prefix=%q stderr=%q", result.IsError, value.ExitCode, len(value.Stdout), len(largeUTF8), prefix, value.Stderr)
			}
		})
	}

	for _, tc := range []struct {
		name string
		raw  json.RawMessage
	}{
		{
			name: "stdin exceeds 64 KiB",
			raw:  testRequest(t, "run_command", commandArgs{Command: "exit 0", Stdin: strings.Repeat("a", maxInput+1)}).Args,
		},
		{
			name: "stdin contains NUL",
			raw:  testRequest(t, "run_command", commandArgs{Command: "exit 0", Stdin: "a\x00b"}).Args,
		},
		{
			name: "stdin is explicit null",
			raw:  json.RawMessage(`{"command":"exit 0","stdin":null}`),
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := ps.Execute(t.Context(), device.ExecRequest{Name: "run_command", Args: tc.raw}); !got.IsError {
				t.Fatalf("invalid stdin accepted: %s", tc.name)
			}
		})
	}
}
