//go:build linux || windows || darwin

package agent

import (
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"time"

	"github.com/Ha1baraA1/open-remote-mcp/internal/config"
	"github.com/Ha1baraA1/open-remote-mcp/internal/device"
	"github.com/Ha1baraA1/open-remote-mcp/internal/hostfs"
	"github.com/Ha1baraA1/open-remote-mcp/internal/limits"
	"github.com/Ha1baraA1/open-remote-mcp/internal/strictjson"
	"github.com/Ha1baraA1/open-remote-mcp/internal/terminal"
)

const (
	maxProtectedFileBytes       = 16 << 20
	maxSyncCapabilityTimeoutSec = 45
)

var errApprovalContextChanged = errors.New(device.ApprovalContextChanged)

type pinnedProtectedFile struct {
	cleanPath     string
	canonicalPath string
	id            hostfs.FileID
	sha256        string
	passFile      bool
}

type pinnedCapability struct {
	cfg           config.CapabilityConfig
	manifest      device.CapabilityManifest
	cleanExec     string
	canonicalExec string
	execID        hostfs.FileID
	execSize      int64
	execModTime   time.Time
	execRevision  string
	cleanCwd      string
	canonicalCwd  string
	cwdID         hostfs.FileID
	protected     []pinnedProtectedFile
	expandedEnv   map[string]string
}

type pinnedCapabilities struct {
	byName        map[string]pinnedCapability
	manifests     []device.CapabilityManifest
	isolatedPaths []string
	windows       bool
}

func (p *pinnedCapabilities) Manifests() []device.CapabilityManifest {
	if p == nil || len(p.manifests) == 0 {
		return nil
	}
	return device.CloneCapabilityManifests(p.manifests)
}

func (p *pinnedCapabilities) IsolatedPaths() []string {
	if p == nil || len(p.isolatedPaths) == 0 {
		return nil
	}
	return slices.Clone(p.isolatedPaths)
}

type capabilityContractInput struct {
	Name              string                      `json:"name"`
	InputSchema       json.RawMessage             `json:"input_schema"`
	MaxTimeoutSeconds int                         `json:"max_timeout_seconds"`
	RequireApproval   bool                        `json:"require_approval"`
	CanonicalExec     string                      `json:"canonical_executable"`
	ExecDev           uint64                      `json:"exec_dev"`
	ExecIno           uint64                      `json:"exec_ino"`
	ExecSize          int64                       `json:"exec_size"`
	ExecModTimeUnixNs int64                       `json:"exec_mod_time_unix_ns"`
	ExecRevision      string                      `json:"exec_revision"`
	AllowLeadingDash  []string                    `json:"allow_leading_dash,omitempty"`
	ProtectedFiles    []capabilityProtectedDigest `json:"protected_files,omitempty"`
	Cwd               string                      `json:"cwd,omitempty"`
	CwdDev            uint64                      `json:"cwd_dev,omitempty"`
	CwdIno            uint64                      `json:"cwd_ino,omitempty"`
	ExpandedEnvSHA256 string                      `json:"expanded_env_sha256"`
	Argv              []config.CapabilityArgSpec  `json:"argv"`
}

type capabilityProtectedDigest struct {
	Path   string `json:"path"`
	Dev    uint64 `json:"dev"`
	Ino    uint64 `json:"ino"`
	SHA256 string `json:"sha256"`
}

// AgentConfig has validated the declarations. Bind the current host files and environment here.
func compileAgentCapabilities(caps []config.CapabilityConfig, tokenEnv string, windows bool) (*pinnedCapabilities, error) {
	if len(caps) == 0 {
		return nil, nil
	}
	lookup := envLookup(tokenEnv, windows)
	compiled := &pinnedCapabilities{
		byName:    make(map[string]pinnedCapability, len(caps)),
		manifests: make([]device.CapabilityManifest, 0, len(caps)),
		windows:   windows,
	}
	for _, capCfg := range caps {
		cleanExec := device.CleanHostPath(capCfg.Executable)
		canonicalExec, err := filepath.EvalSymlinks(cleanExec)
		if err != nil {
			return nil, fmt.Errorf("capability %q executable %q: %w", capCfg.Name, capCfg.Executable, err)
		}
		if err := config.ValidateCapabilityResolvedExecutable(canonicalExec, capCfg, windows); err != nil {
			return nil, fmt.Errorf("capability %q executable %q: %w", capCfg.Name, canonicalExec, err)
		}
		execFile, execMeta, err := openPinnedExecutable(canonicalExec, windows)
		if err != nil {
			return nil, fmt.Errorf("capability %q executable %q: %w", capCfg.Name, canonicalExec, err)
		}
		revision, err := executableRevision(execFile)
		execFile.Close()
		if err != nil {
			return nil, fmt.Errorf("capability %q executable revision: %w", capCfg.Name, err)
		}
		compiled.isolatedPaths = append(compiled.isolatedPaths, cleanExec, canonicalExec)

		protected := make([]pinnedProtectedFile, 0, len(capCfg.ProtectedPaths))
		protectedDigests := make([]capabilityProtectedDigest, 0, len(capCfg.ProtectedPaths))
		for _, rawPath := range capCfg.ProtectedPaths {
			cleanPath := device.CleanHostPath(rawPath)
			canonicalPath, err := filepath.EvalSymlinks(cleanPath)
			if err != nil {
				return nil, fmt.Errorf("capability %q protected path %q: %w", capCfg.Name, rawPath, err)
			}
			file, id, digest, err := openPinnedProtectedFile(canonicalPath)
			if err != nil {
				return nil, fmt.Errorf("capability %q protected path %q: %w", capCfg.Name, canonicalPath, err)
			}
			file.Close()
			protected = append(protected, pinnedProtectedFile{cleanPath: cleanPath, canonicalPath: canonicalPath, id: id, sha256: digest})
			protectedDigests = append(protectedDigests, capabilityProtectedDigest{
				Path: canonicalPath, Dev: id.Dev, Ino: id.Ino, SHA256: digest,
			})
			compiled.isolatedPaths = append(compiled.isolatedPaths, cleanPath, canonicalPath)
		}
		if err := bindPinnedPowerShellScript(canonicalExec, &capCfg, protected, filepath.EvalSymlinks, windows); err != nil {
			return nil, fmt.Errorf("capability %q: %w", capCfg.Name, err)
		}
		var cleanCwd, canonicalCwd string
		var cwdID hostfs.FileID
		if capCfg.Cwd != "" {
			cleanCwd = device.CleanHostPath(capCfg.Cwd)
			resolvedCwd, err := filepath.EvalSymlinks(cleanCwd)
			if err != nil {
				return nil, fmt.Errorf("capability %q cwd %q: %w", capCfg.Name, capCfg.Cwd, err)
			}
			cwdMeta, err := statPinnedDirectory(resolvedCwd)
			if err != nil {
				return nil, fmt.Errorf("capability %q cwd %q: %w", capCfg.Name, resolvedCwd, err)
			}
			canonicalCwd = resolvedCwd
			cwdID = cwdMeta.ID
		}

		expandedEnv := make(map[string]string, len(capCfg.Env))
		for _, k := range slices.Sorted(maps.Keys(capCfg.Env)) {
			expanded, err := config.ExpandEnvRefs(capCfg.Env[k], lookup)
			if err != nil {
				return nil, fmt.Errorf("capability %q env.%s: %w", capCfg.Name, k, err)
			}
			expandedEnv[k] = expanded
		}
		expandedEnv = capabilityEnvironment(expandedEnv, tokenEnv, windows)
		envHasher := sha256.New()
		for _, k := range slices.Sorted(maps.Keys(expandedEnv)) {
			_, _ = io.WriteString(envHasher, k)
			_, _ = envHasher.Write([]byte{'='})
			_, _ = io.WriteString(envHasher, expandedEnv[k])
			_, _ = envHasher.Write([]byte{0})
		}

		var allowLeadingDash []string
		for name, param := range capCfg.Params {
			if param.AllowLeadingDash {
				allowLeadingDash = append(allowLeadingDash, name)
			}
		}
		slices.Sort(allowLeadingDash)
		inputSchema, err := config.BuildCapabilityInputSchema(capCfg)
		if err != nil {
			return nil, fmt.Errorf("capability %q input_schema: %w", capCfg.Name, err)
		}
		maxTimeout := capCfg.EffectiveMaxTimeoutSeconds()
		contractRaw, err := json.Marshal(capabilityContractInput{
			Name:              capCfg.Name,
			InputSchema:       inputSchema,
			MaxTimeoutSeconds: maxTimeout,
			RequireApproval:   capCfg.RequireApproval,
			CanonicalExec:     canonicalExec,
			ExecDev:           execMeta.ID.Dev,
			ExecIno:           execMeta.ID.Ino,
			ExecSize:          execMeta.Size,
			ExecModTimeUnixNs: execMeta.ModTime.UTC().UnixNano(),
			ExecRevision:      revision,
			AllowLeadingDash:  allowLeadingDash,
			ProtectedFiles:    protectedDigests,
			Cwd:               canonicalCwd,
			CwdDev:            cwdID.Dev,
			CwdIno:            cwdID.Ino,
			ExpandedEnvSHA256: hex.EncodeToString(envHasher.Sum(nil)),
			Argv:              capCfg.Argv,
		})
		if err != nil {
			return nil, fmt.Errorf("capability %q contract hash: %w", capCfg.Name, err)
		}
		sum := sha256.Sum256(contractRaw)
		manifest := device.CapabilityManifest{
			Name:              capCfg.Name,
			Summary:           capCfg.Summary,
			Description:       capCfg.Description,
			ParamsSummary:     config.CapabilityParamsSummary(capCfg),
			InputSchema:       inputSchema,
			MaxTimeoutSeconds: maxTimeout,
			RequireApproval:   capCfg.RequireApproval,
			ContractHash:      hex.EncodeToString(sum[:]),
		}
		bound := pinnedCapability{
			cfg:           capCfg,
			manifest:      manifest,
			cleanExec:     cleanExec,
			canonicalExec: canonicalExec,
			execID:        execMeta.ID,
			execSize:      execMeta.Size,
			execModTime:   execMeta.ModTime,
			execRevision:  revision,
			cleanCwd:      cleanCwd,
			canonicalCwd:  canonicalCwd,
			cwdID:         cwdID,
			protected:     protected,
			expandedEnv:   expandedEnv,
		}
		switch runtime.GOOS {
		case "linux", "android":
			bindLinuxProtectedFiles(&bound)
		case "darwin":
			bindCanonicalProtectedFiles(&bound)
		}
		compiled.byName[capCfg.Name] = bound
		compiled.manifests = append(compiled.manifests, manifest)
	}
	slices.SortFunc(compiled.manifests, func(a, b device.CapabilityManifest) int {
		return cmp.Compare(a.Name, b.Name)
	})
	compiled.isolatedPaths = uniquePaths(compiled.isolatedPaths)
	if err := device.ValidateCapabilityManifests(compiled.manifests); err != nil {
		return nil, fmt.Errorf("capabilities manifest: %w", err)
	}
	return compiled, nil
}

// Precondition: config.ValidateCapabilityResolvedExecutable already passed for canonicalExec.
func bindPinnedPowerShellScript(
	canonicalExec string,
	capCfg *config.CapabilityConfig,
	protected []pinnedProtectedFile,
	evalSymlinks func(string) (string, error),
	windows bool,
) error {
	if !windows || (!device.IsWindowsPowerShellExecutable(canonicalExec) && !device.IsWindowsPowerShellExecutable(capCfg.Executable)) {
		return nil
	}
	i := config.WindowsPowerShellScriptIndex(*capCfg)
	scriptPath := *capCfg.Argv[i].Lit
	resolvedScript, err := evalSymlinks(device.CleanHostPath(scriptPath))
	if err != nil {
		return fmt.Errorf("resolve PowerShell -File target %q: %w", scriptPath, err)
	}
	for _, pf := range protected {
		if sameWindowsPath(resolvedScript, pf.canonicalPath) {
			// PinPath holds the canonical chain, not the caller's mutable alias.
			capCfg.Argv = slices.Clone(capCfg.Argv)
			capCfg.Argv[i].Lit = &pf.canonicalPath
			return nil
		}
	}
	return fmt.Errorf("PowerShell -File target %q resolved outside pinned protected_paths", scriptPath)
}

func sameWindowsPath(a, b string) bool {
	return strings.EqualFold(device.CleanHostPath(a), device.CleanHostPath(b))
}

func openPinnedExecutable(canonicalPath string, windows bool) (*os.File, hostfs.FileMeta, error) {
	dir, err := hostfs.OpenDirNoFollow(filepath.Dir(canonicalPath))
	if err != nil {
		return nil, hostfs.FileMeta{}, err
	}
	defer dir.Close()
	open := dir.OpenEntryNoFollow
	if windows || runtime.GOOS == "darwin" {
		open = dir.OpenFileReadNoFollow
	}
	entry, meta, _, err := open(filepath.Base(canonicalPath))
	if err != nil {
		return nil, hostfs.FileMeta{}, err
	}
	if err := checkPinnedRegularMeta(meta); err != nil {
		entry.Close()
		return nil, hostfs.FileMeta{}, err
	}
	if !windows && meta.Mode.Perm()&0o111 == 0 {
		entry.Close()
		return nil, hostfs.FileMeta{}, errors.New("executable must have execute permission")
	}
	return entry, meta, nil
}

func statPinnedDirectory(canonicalPath string) (hostfs.FileMeta, error) {
	dir, err := hostfs.OpenDirNoFollow(canonicalPath)
	if err != nil {
		return hostfs.FileMeta{}, err
	}
	defer dir.Close()
	meta, err := dir.Stat()
	if err != nil {
		return hostfs.FileMeta{}, err
	}
	if err := checkPinnedDirMeta(meta); err != nil {
		return hostfs.FileMeta{}, err
	}
	return meta, nil
}

func checkPinnedDirMeta(meta hostfs.FileMeta) error {
	switch {
	case meta.IsReparse:
		return hostfs.ErrReparsePoint
	case !meta.IsDir:
		return hostfs.ErrNotDir
	case !meta.ID.Valid():
		return errors.New("host directory identity is unavailable")
	default:
		return nil
	}
}

func openPinnedProtectedFile(canonicalPath string) (*os.File, hostfs.FileID, string, error) {
	dir, err := hostfs.OpenDirNoFollow(filepath.Dir(canonicalPath))
	if err != nil {
		return nil, hostfs.FileID{}, "", err
	}
	defer dir.Close()
	file, meta, _, err := dir.OpenFileReadNoFollow(filepath.Base(canonicalPath))
	if err != nil {
		return nil, hostfs.FileID{}, "", err
	}
	if err := checkPinnedRegularMeta(meta); err != nil {
		file.Close()
		return nil, hostfs.FileID{}, "", err
	}
	digest, err := hashProtectedReader(io.NewSectionReader(file, 0, maxProtectedFileBytes+1))
	if err != nil {
		file.Close()
		return nil, hostfs.FileID{}, "", err
	}
	return file, meta.ID, digest, nil
}

func hashProtectedReader(r io.Reader) (string, error) {
	h := sha256.New()
	n, err := io.Copy(h, io.LimitReader(r, maxProtectedFileBytes+1))
	if err != nil {
		return "", err
	}
	if n > maxProtectedFileBytes {
		return "", fmt.Errorf("protected file exceeds %d MiB limit", maxProtectedFileBytes>>20)
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

func checkPinnedRegularMeta(meta hostfs.FileMeta) error {
	switch {
	case meta.IsReparse:
		return hostfs.ErrReparsePoint
	case meta.IsDir || !meta.IsRegular:
		return hostfs.ErrNotRegular
	case meta.Nlink != 1:
		return hostfs.ErrHardLink
	case !meta.ID.Valid():
		return errors.New("host file identity is unavailable")
	default:
		return nil
	}
}

// Bind only fixed host paths. Dynamically expanded parameter values must stay literal.
func bindLinuxProtectedFiles(p *pinnedCapability) {
	if len(p.protected) == 0 {
		return
	}
	// os/exec maps the executable to 3, followed by referenced protected files in declaration order.
	p.cfg.Argv = slices.Clone(p.cfg.Argv)
	childFD := 4
	for i := range p.protected {
		pf := &p.protected[i]
		bind := func(value string) (string, bool) {
			prefix, path := "", value
			if strings.HasPrefix(value, "-") {
				if flag, arg, ok := strings.Cut(value, "="); ok {
					prefix, path = flag+"=", arg
				}
			}
			if path != p.cfg.ProtectedPaths[i] && path != pf.cleanPath && path != pf.canonicalPath {
				return value, false
			}
			pf.passFile = true
			return fmt.Sprintf("%s/proc/self/fd/%d", prefix, childFD), true
		}
		for j, arg := range p.cfg.Argv {
			if arg.Lit == nil {
				continue
			}
			if value, ok := bind(*arg.Lit); ok {
				p.cfg.Argv[j].Lit = &value
			}
		}
		for name, value := range p.expandedEnv {
			if bound, ok := bind(value); ok {
				p.expandedEnv[name] = bound
			}
		}
		if pf.passFile {
			childFD++
		}
	}
}

func bindCanonicalProtectedFiles(p *pinnedCapability) {
	if len(p.protected) == 0 {
		return
	}
	p.cfg.Argv = slices.Clone(p.cfg.Argv)
	for i := range p.protected {
		pf := &p.protected[i]
		bind := func(value string) (string, bool) {
			prefix, path := "", value
			if strings.HasPrefix(value, "-") {
				if flag, arg, ok := strings.Cut(value, "="); ok {
					prefix, path = flag+"=", arg
				}
			}
			if !hostfs.SamePath(path, p.cfg.ProtectedPaths[i]) &&
				!hostfs.SamePath(path, pf.cleanPath) &&
				!hostfs.SamePath(path, pf.canonicalPath) {
				return value, false
			}
			return prefix + pf.canonicalPath, true
		}
		for j, arg := range p.cfg.Argv {
			if arg.Lit == nil {
				continue
			}
			if value, ok := bind(*arg.Lit); ok {
				p.cfg.Argv[j].Lit = &value
			}
		}
		for name, value := range p.expandedEnv {
			if bound, ok := bind(value); ok {
				p.expandedEnv[name] = bound
			}
		}
	}
}

type capabilityExecPayload struct {
	ContractHash   string                     `json:"contract_hash"`
	Arguments      map[string]json.RawMessage `json:"arguments"`
	TimeoutSeconds *int                       `json:"timeout_seconds,omitempty"`
}

func (p *pinnedCapabilities) execute(
	ctx context.Context,
	workspace string,
	runExec func(context.Context, terminal.ExecutableRequest, time.Duration, device.ProgressSink) device.Result,
	req device.ExecRequest,
) device.Result {
	if p == nil {
		return device.StatusFailure(device.StatusDenied, "unknown device capability")
	}
	capName, ok := device.ParseCapabilityTool(req.Name)
	if !ok {
		return device.StatusFailure(device.StatusInvalid, "invalid capability tool name")
	}
	pinned, ok := p.byName[capName]
	if !ok {
		return device.StatusFailure(device.StatusDenied, "unknown device capability")
	}
	var payload capabilityExecPayload
	if len(req.Args) == 0 {
		return device.StatusFailure(device.StatusInvalid, "capability arguments are required")
	}
	if err := strictjson.DecodeBytes(req.Args, &payload, strictjson.Options{
		RejectNullFields: []string{"contract_hash", "arguments", "timeout_seconds"},
	}); err != nil {
		return device.StatusFailure(device.StatusInvalid, fmt.Sprintf("invalid capability payload: %v", err))
	}
	if payload.ContractHash != pinned.manifest.ContractHash {
		return device.StatusFailure(device.ApprovalContextChanged, "capability definition changed; refresh device capabilities and retry")
	}
	argv, err := config.ValidateAndExpandCapabilityArgs(pinned.cfg, payload.Arguments, p.windows)
	if err != nil {
		return device.StatusFailure(device.StatusInvalid, err.Error())
	}
	timeout, err := effectiveCapabilityTimeout(payload.TimeoutSeconds, pinned.manifest.MaxTimeoutSeconds, req.Timeout)
	if err != nil {
		return device.StatusFailure(device.StatusInvalid, err.Error())
	}
	command := terminal.ExecutableRequest{
		Executable: pinned.canonicalExec,
		Argv:       argv,
		Cwd:        cmp.Or(pinned.canonicalCwd, workspace),
		Env:        pinned.expandedEnv,
	}
	releasePins, err := verifyAndPinCapability(ctx, pinned, &command)
	if err != nil {
		if errors.Is(err, context.DeadlineExceeded) {
			return device.StatusFailure(device.StatusTimeout, "capability call timed out")
		}
		if errors.Is(err, context.Canceled) {
			return device.StatusFailure(device.StatusCancelled, "capability call was cancelled")
		}
		return device.StatusFailure(device.ApprovalContextChanged, "capability binary or protected file changed on host")
	}
	defer releasePins()
	return runExec(ctx, command, timeout, req.Sink)
}

func effectiveCapabilityTimeout(explicitSeconds *int, capMaxSeconds int, requestTimeout time.Duration) (time.Duration, error) {
	if requestTimeout != 0 && (requestTimeout < time.Second || requestTimeout > limits.JobMaxTimeoutSeconds*time.Second) {
		return 0, errors.New("job timeout must be between 1 second and 2 hours")
	}
	capMax := time.Duration(capMaxSeconds) * time.Second
	if explicitSeconds == nil {
		if requestTimeout > 0 {
			return min(requestTimeout, capMax), nil
		}
		return min(capMax, maxSyncCapabilityTimeoutSec*time.Second), nil
	}
	maximum := capMaxSeconds
	if requestTimeout == 0 && maximum > maxSyncCapabilityTimeoutSec {
		maximum = maxSyncCapabilityTimeoutSec
	}
	if *explicitSeconds < 1 || *explicitSeconds > maximum {
		return 0, fmt.Errorf("timeout_seconds must be between 1 and %d", maximum)
	}
	timeout := time.Duration(*explicitSeconds) * time.Second
	if requestTimeout > 0 {
		timeout = min(timeout, requestTimeout)
	}
	return timeout, nil
}
