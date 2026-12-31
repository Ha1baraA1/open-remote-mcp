package terminal

import (
	"context"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unicode/utf16"

	"github.com/Ha1baraA1/open-remote-mcp/internal/device"
	"github.com/Ha1baraA1/open-remote-mcp/internal/procgroup"
	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

const powerShellBootPipeEnv = "REMOTE_MCP_BOOT_PIPE"

type powerShellDriver struct{}

func newShellDriver() shellDriver { return powerShellDriver{} }

type platformSnapshot struct {
	extraEnv  map[string]string
	bootstrap string
}

// Persistent sessions are unavailable on Windows.
func (*Host) StartSessions(_ string) {}

func normalizeWindowsWorkspace(path string) string {
	path = filepath.Clean(path)
	if len(path) >= 2 && path[1] == ':' && path[0] >= 'a' && path[0] <= 'z' {
		path = string(path[0]-'a'+'A') + path[1:]
	}
	return path
}

func (powerShellDriver) Prepare(_ context.Context, cfg Config, baseEnv []string, _ *slog.Logger) (*shellSnapshot, error) {
	if !filepath.IsAbs(cfg.Workspace) {
		return nil, errors.New("workspace must be an absolute directory")
	}
	realWorkspace, err := filepath.EvalSymlinks(filepath.Clean(cfg.Workspace))
	if err != nil {
		return nil, errors.New("workspace must be an existing directory")
	}
	workspace := normalizeWindowsWorkspace(realWorkspace)
	if info, err := os.Stat(workspace); err != nil || !info.IsDir() {
		return nil, errors.New("workspace must be an existing directory")
	}
	shell, err := selectShell(cfg)
	if err != nil {
		return nil, err
	}
	extra := make(map[string]string, len(cfg.ExtraEnv))
	for name, value := range cfg.ExtraEnv {
		extra[strings.ToUpper(name)] = value
	}
	return &shellSnapshot{
		workspace: workspace,
		shell:     shell,
		tokenEnv:  cfg.TokenEnv,
		env:       powerShellEnvironment(baseEnv, cfg.ExtraEnv),
		driver: platformSnapshot{
			extraEnv:  extra,
			bootstrap: powerShellBootstrap(cfg.InheritLoginEnv, cfg.TokenEnv),
		},
	}, nil
}

func (powerShellDriver) RunCommand(ctx context.Context, snap *shellSnapshot, req commandRequest, stdout, stderr io.Writer) (time.Duration, bool, error) {
	if err := ctx.Err(); err != nil {
		return 0, false, err
	}
	var bootRead, bootWrite windows.Handle
	if err := windows.CreatePipe(&bootRead, &bootWrite, nil, 0); err != nil {
		return 0, false, fmt.Errorf("create PowerShell boot pipe: %w", err)
	}
	if err := windows.SetHandleInformation(bootRead, windows.HANDLE_FLAG_INHERIT, windows.HANDLE_FLAG_INHERIT); err != nil {
		_ = windows.CloseHandle(bootRead)
		_ = windows.CloseHandle(bootWrite)
		return 0, false, fmt.Errorf("configure PowerShell boot pipe: %w", err)
	}

	settings := snap.driver
	cmd := exec.Command(snap.shell, "-NoLogo", "-NoProfile", "-NonInteractive", "-EncodedCommand", settings.bootstrap)
	cmd.Dir = req.Cwd
	env := make([]string, len(snap.env)+1)
	copy(env, snap.env)
	env[len(snap.env)] = powerShellBootPipeEnv + "=" + strconv.FormatUint(uint64(bootRead), 10)
	cmd.Env = env
	if req.Stdin != "" {
		cmd.Stdin = strings.NewReader(req.Stdin)
	}
	cmd.Stdout, cmd.Stderr = stdout, stderr
	// Send environment JSON and command over a dedicated inherited pipe so both
	// stay off the command line while leaving stdin untouched for the command.
	cmd.SysProcAttr = &syscall.SysProcAttr{
		AdditionalInheritedHandles: []syscall.Handle{syscall.Handle(bootRead)},
	}
	cmd.WaitDelay = 3 * time.Second

	process, err := procgroup.Start(cmd, procgroup.Options{HideWindow: true})
	_ = windows.CloseHandle(bootRead)
	if err != nil {
		_ = windows.CloseHandle(bootWrite)
		return 0, false, err
	}
	bootWriter := os.NewFile(uintptr(bootWrite), "pwsh-boot")
	writeDone := make(chan struct{})
	go func() {
		defer close(writeDone)
		defer bootWriter.Close()
		// Per-call variables are applied after profiles and never enter pwsh's startup environment.
		extra := settings.extraEnv
		if len(req.Env) > 0 {
			extra = maps.Clone(extra)
			for name, value := range req.Env {
				extra[strings.ToUpper(name)] = value
			}
		}
		if err := json.NewEncoder(bootWriter).Encode(extra); err != nil {
			return
		}
		_, _ = io.WriteString(bootWriter, req.Command)
	}()
	err = process.Wait(ctx)
	<-writeDone
	duration, ok := process.Duration()
	return duration, ok, err
}

func (powerShellDriver) RunExecutable(ctx context.Context, req ExecutableRequest, stdout, stderr io.Writer) (time.Duration, bool, error) {
	if err := ctx.Err(); err != nil {
		return 0, false, err
	}
	if err := device.ValidateWindowsCapabilityExecutable(req.Executable); err != nil {
		return 0, false, err
	}
	// procgroup requires exec.Command without its own Cancel; ctx controls cancellation via Wait.
	cmd := exec.Command(req.Executable, req.Argv...)
	if err := device.ValidateWindowsCapabilityExecutable(cmd.Path); err != nil {
		return 0, false, fmt.Errorf("windows capability executable resolved to a disallowed binary: %w", err)
	}
	cmd.Dir = req.Cwd
	cmd.Env = environmentList(req.Env)
	cmd.Stdout, cmd.Stderr = stdout, stderr
	cmd.WaitDelay = 3 * time.Second
	return procgroup.RunWithTiming(ctx, cmd, procgroup.Options{HideWindow: true, GracePeriod: 3 * time.Second})
}

var (
	errShellPath        = errors.New("shell must be an absolute path to an existing pwsh.exe")
	errShellUnsupported = errors.New("shell is not a PowerShell 7 installation discovered on this host")
	errNoShell          = errors.New("PowerShell 7 not found; configure shell with the absolute path to pwsh.exe")
)

func classifyShell(string) (string, bool) { return "powershell", true }

func isShellExecutable(path string) bool {
	path = filepath.Clean(path)
	if !filepath.IsAbs(path) || !strings.EqualFold(filepath.Base(path), "pwsh.exe") {
		return false
	}
	info, err := os.Stat(path)
	return err == nil && info.Mode().IsRegular()
}

func shellCandidates() []shellCandidate {
	var candidates []shellCandidate
	for _, dir := range filepath.SplitList(os.Getenv("PATH")) {
		candidates = append(candidates, shellCandidate{filepath.Join(dir, "pwsh.exe"), "path"})
	}
	if key, err := registry.OpenKey(registry.LOCAL_MACHINE, `SOFTWARE\OpenSSH`, registry.QUERY_VALUE|registry.WOW64_64KEY); err == nil {
		path, _, err := key.GetStringValue("DefaultShell")
		_ = key.Close()
		if err == nil {
			candidates = append(candidates, shellCandidate{path, "openssh"})
		}
	}
	for _, version := range []string{"7", "7-preview"} {
		for _, name := range []string{"ProgramW6432", "ProgramFiles"} {
			if base := os.Getenv(name); base != "" {
				candidates = append(candidates, shellCandidate{filepath.Join(base, "PowerShell", version, "pwsh.exe"), "program_files"})
			}
		}
	}
	return candidates
}

func powerShellEnvironment(base []string, extra map[string]string) []string {
	entries := make(map[string]string, len(base)+len(extra))
	for _, item := range base {
		name, _, _ := strings.Cut(item, "=")
		entries[strings.ToUpper(name)] = item
	}
	for name, value := range extra {
		entries[strings.ToUpper(name)] = name + "=" + value
	}
	// A nil Cmd.Env would inherit the unfiltered Agent environment.
	result := make([]string, 0, len(entries))
	for _, entry := range entries {
		result = append(result, entry)
	}
	slices.Sort(result)
	return result
}

func powerShellBootstrap(inheritLoginEnv bool, tokenEnv string) string {
	// The fixed startup script drains and closes the dedicated boot pipe before
	// sourcing user profiles or compiling any command, leaving stdin untouched.
	script := `[Console]::InputEncoding = [Text.UTF8Encoding]::new($false)
[Console]::OutputEncoding = [Text.UTF8Encoding]::new($false)
$OutputEncoding = [Console]::OutputEncoding
# Suppress progress CLIXML from profiles and commands by default.
$ProgressPreference = 'SilentlyContinue'
$__remoteMcpBootHandle = [Environment]::GetEnvironmentVariable('REMOTE_MCP_BOOT_PIPE')
[Environment]::SetEnvironmentVariable('REMOTE_MCP_BOOT_PIPE', [NullString]::Value)
if ([string]::IsNullOrEmpty($__remoteMcpBootHandle)) { exit 1 }
$__remoteMcpBootPipe = [IO.Pipes.AnonymousPipeClientStream]::new([IO.Pipes.PipeDirection]::In, $__remoteMcpBootHandle)
$__remoteMcpBootReader = $null
try {
    $__remoteMcpBootReader = [IO.StreamReader]::new($__remoteMcpBootPipe, [Text.UTF8Encoding]::new($false), $false)
    $__remoteMcpEnvJson = $__remoteMcpBootReader.ReadLine()
    $__remoteMcpCommand = $__remoteMcpBootReader.ReadToEnd()
} finally {
    if ($null -ne $__remoteMcpBootReader) { $__remoteMcpBootReader.Dispose() }
    $__remoteMcpBootPipe.Dispose()
}
$__remoteMcpBootHandle = $null
$__remoteMcpBootPipe = $null
$__remoteMcpBootReader = $null
if ([string]::IsNullOrEmpty($__remoteMcpEnvJson) -or $__remoteMcpCommand.Length -eq 0) { exit 1 }
$__remoteMcpEnvironment = @{}
$__remoteMcpDocument = [Text.Json.JsonDocument]::Parse($__remoteMcpEnvJson)
foreach ($__remoteMcpProperty in $__remoteMcpDocument.RootElement.EnumerateObject()) {
    $__remoteMcpEnvironment[$__remoteMcpProperty.Name] = $__remoteMcpProperty.Value.GetString()
}
$__remoteMcpDocument.Dispose()
$__remoteMcpDocument = $null
$__remoteMcpProperty = $null
$__remoteMcpEnvJson = $null
# .NET before 9 deletes empty values in Environment.SetEnvironmentVariable.
# Use the Windows API for empty values so supported PowerShell 7 versions agree.
$__remoteMcpNativeEnvironment = $null
if ($__remoteMcpEnvironment.get_Values() -contains '') {
    $__remoteMcpNativeEnvironment = Microsoft.PowerShell.Utility\Add-Type -Name Environment -Namespace RemoteMcpInternal -PassThru -ErrorAction Stop -MemberDefinition @'
[System.Runtime.InteropServices.DllImport("kernel32.dll", EntryPoint="SetEnvironmentVariableW", CharSet=System.Runtime.InteropServices.CharSet.Unicode, SetLastError=true, ExactSpelling=true)]
public static extern bool SetEnvironmentVariable(string name, string value);
'@
}
`
	if inheritLoginEnv {
		script += `$__remoteMcpCwd = (Get-Location).Path
foreach ($__remoteMcpProfile in @($PROFILE.AllUsersAllHosts, $PROFILE.AllUsersCurrentHost, $PROFILE.CurrentUserAllHosts, $PROFILE.CurrentUserCurrentHost)) {
    if (Test-Path -LiteralPath $__remoteMcpProfile -PathType Leaf) { $null = . $__remoteMcpProfile }
}
Set-Location -LiteralPath $__remoteMcpCwd
`
	}
	script += `# PowerShell startup may alter environment variables even with -NoProfile.
foreach ($__remoteMcpKey in $__remoteMcpEnvironment.get_Keys()) {
    $__remoteMcpValue = $__remoteMcpEnvironment[$__remoteMcpKey]
    if ($__remoteMcpValue -ceq '') {
        if (-not $__remoteMcpNativeEnvironment::SetEnvironmentVariable($__remoteMcpKey, $__remoteMcpValue)) {
            throw [ComponentModel.Win32Exception]::new([Runtime.InteropServices.Marshal]::GetLastWin32Error())
        }
    } else {
        [Environment]::SetEnvironmentVariable($__remoteMcpKey, $__remoteMcpValue)
    }
}
`
	if inheritLoginEnv {
		script += fmt.Sprintf(`
foreach ($__remoteMcpKey in [Environment]::GetEnvironmentVariables().get_Keys()) {
    if ($__remoteMcpKey -ieq '%s' -or $__remoteMcpKey.StartsWith('%s', [StringComparison]::OrdinalIgnoreCase) -or $__remoteMcpKey.StartsWith('%s', [StringComparison]::OrdinalIgnoreCase)) {
        [Environment]::SetEnvironmentVariable($__remoteMcpKey, [NullString]::Value)
    }
}
[Console]::InputEncoding = [Text.UTF8Encoding]::new($false)
[Console]::OutputEncoding = [Text.UTF8Encoding]::new($false)
$OutputEncoding = [Console]::OutputEncoding
`, tokenEnv, device.ReservedEnvPrefixRemoteMCP, device.ReservedEnvPrefixAgentReleaseSigning)
	}
	script += `$__remoteMcpEnvironment = $null
$__remoteMcpValue = $null
$__remoteMcpKey = $null
$__remoteMcpNewline = [string][char]10
# Complete a trailing line continuation before parsing for the status capture.
$__remoteMcpCommand += $__remoteMcpNewline + $__remoteMcpNewline
try {
    $__remoteMcpAst = [ScriptBlock]::Create($__remoteMcpCommand).Ast
} catch {
    Write-Error -ErrorRecord $_
    exit 1
}
$__remoteMcpCapture = $__remoteMcpNewline + $__remoteMcpNewline + '$__remoteMcpStatus[0] = $?' + $__remoteMcpNewline
$__remoteMcpCleanProperty = $__remoteMcpAst.PSObject.Properties['CleanBlock']
if ($null -ne $__remoteMcpAst.EndBlock -and -not $__remoteMcpAst.EndBlock.Unnamed) {
    $__remoteMcpCommand = $__remoteMcpCommand.Insert($__remoteMcpAst.EndBlock.Extent.EndOffset - 1, $__remoteMcpCapture)
} elseif ($null -ne $__remoteMcpAst.DynamicParamBlock -or $null -ne $__remoteMcpAst.BeginBlock -or $null -ne $__remoteMcpAst.ProcessBlock -or ($null -ne $__remoteMcpCleanProperty -and $null -ne $__remoteMcpCleanProperty.Value)) {
    $__remoteMcpEnd = $__remoteMcpNewline + 'end {' + $__remoteMcpCapture + $__remoteMcpNewline + '}' + $__remoteMcpNewline
    if ($null -ne $__remoteMcpCleanProperty -and $null -ne $__remoteMcpCleanProperty.Value) {
        $__remoteMcpCommand = $__remoteMcpCommand.Insert($__remoteMcpCleanProperty.Value.Extent.StartOffset, $__remoteMcpEnd)
    } else {
        $__remoteMcpCommand += $__remoteMcpEnd
    }
} else {
    $__remoteMcpCommand += $__remoteMcpCapture
}
$__remoteMcpStatus = [object[]]::new(1)
$global:LASTEXITCODE = $null
& ([ScriptBlock]::Create($__remoteMcpCommand))
$__remoteMcpCallSuccess = $?
# Capture $? inside the user's script: the call operator can itself succeed
# even when its last command fails. An early return skips the capture.
if ($null -eq $__remoteMcpStatus[0]) { $__remoteMcpStatus[0] = $__remoteMcpCallSuccess }
if ($__remoteMcpStatus[0]) { exit 0 }
if ($null -ne $global:LASTEXITCODE -and $global:LASTEXITCODE -ne 0) { exit $global:LASTEXITCODE }
exit 1
`
	encoded := make([]byte, 0, len(script)*2)
	for _, word := range utf16.Encode([]rune(script)) {
		encoded = binary.LittleEndian.AppendUint16(encoded, word)
	}
	return base64.StdEncoding.EncodeToString(encoded)
}
