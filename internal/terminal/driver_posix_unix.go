//go:build linux || darwin

package terminal

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"time"

	"github.com/Ha1baraA1/open-remote-mcp/internal/device"
	"github.com/Ha1baraA1/open-remote-mcp/internal/procgroup"
)

type posixShellDriver struct{}

func newShellDriver() shellDriver { return posixShellDriver{} }

type platformSnapshot struct {
	tmux            string
	inheritLoginEnv bool
	startupEnv      []string
	extraEnv        map[string]string
	scrubEnv        []string
}

func (posixShellDriver) Prepare(ctx context.Context, cfg Config, baseEnv []string, log *slog.Logger) (*shellSnapshot, error) {
	workspace, err := filepath.Abs(cfg.Workspace)
	if err != nil {
		return nil, fmt.Errorf("workspace: %w", err)
	}
	realWorkspace, err := filepath.EvalSymlinks(workspace)
	if err != nil {
		return nil, errors.New("workspace must be an existing directory")
	}
	workspace = filepath.Clean(realWorkspace)
	if info, err := os.Stat(workspace); err != nil || !info.IsDir() {
		return nil, errors.New("workspace must be an existing directory")
	}
	shell, err := selectShell(cfg)
	if err != nil {
		return nil, err
	}
	env := baseEnv
	if cfg.InheritLoginEnv {
		snapshot, err := probeLoginEnvironment(ctx, shell, workspace, env, 5*time.Second)
		if err != nil {
			if err := ctx.Err(); err != nil {
				return nil, err
			}
			// Shell startup output can contain credentials; never log it.
			log.Warn("login environment probe failed; inheriting agent environment")
		} else {
			env = snapshot
		}
	}
	scrub := reservedScrubNames(env, cfg.TokenEnv)
	startupValues := environmentMap(env)
	startupValues["SHELL"] = shell
	startupEnv := filterTerminalEnvironment(environmentList(startupValues), cfg.TokenEnv, false)

	values := maps.Clone(startupValues)
	extra := maps.Clone(cfg.ExtraEnv)
	maps.Copy(values, extra)
	s := &shellSnapshot{
		workspace: workspace,
		shell:     shell,
		tokenEnv:  cfg.TokenEnv,
		env:       filterTerminalEnvironment(environmentList(values), cfg.TokenEnv, false),
		driver: platformSnapshot{
			inheritLoginEnv: cfg.InheritLoginEnv,
			startupEnv:      startupEnv,
			extraEnv:        extra,
			scrubEnv:        scrub,
		},
	}
	s.driver.tmux = lookupExecutable("tmux", s.env)
	return s, nil
}

func (posixShellDriver) RunCommand(ctx context.Context, snap *shellSnapshot, req commandRequest, stdout, stderr io.Writer) (time.Duration, bool, error) {
	flag := "-c"
	if snap.driver.inheritLoginEnv {
		flag = "-lc"
	}
	command, env := snap.commandWithOverrides(req.Command, req.Env)
	cmd := exec.Command(snap.shell, flag, command)
	cmd.Dir, cmd.Env = req.Cwd, env
	if req.Stdin != "" {
		cmd.Stdin = strings.NewReader(req.Stdin)
	}
	cmd.Stdout, cmd.Stderr = stdout, stderr
	return runPOSIXTimed(ctx, cmd)
}

func (posixShellDriver) RunExecutable(ctx context.Context, req ExecutableRequest, stdout, stderr io.Writer) (time.Duration, bool, error) {
	// procgroup requires exec.Command without its own Cancel; ctx controls cancellation via Wait.
	cmd := exec.Command(req.Executable, req.Argv...)
	if runtime.GOOS == "linux" || runtime.GOOS == "android" {
		// Preserve argv[0] while executing the pinned inode. The fd must survive exec for shebang scripts.
		cmd.Path = "/proc/self/fd/3"
		cmd.ExtraFiles = req.ExtraFiles
	}
	cmd.Dir, cmd.Env = req.Cwd, environmentList(req.Env)
	cmd.Stdout, cmd.Stderr = stdout, stderr
	if (runtime.GOOS == "linux" || runtime.GOOS == "android") && req.CwdDir != nil {
		var duration time.Duration
		var observed bool
		err := req.CwdDir.WithFD(func(fd int) error {
			// Linux chdir runs before the child renumbers ExtraFiles.
			cmd.Dir = fmt.Sprintf("/proc/self/fd/%d", fd)
			var err error
			duration, observed, err = runPOSIXTimed(ctx, cmd)
			return err
		})
		return duration, observed, err
	}
	return runPOSIXTimed(ctx, cmd)
}

func (s *shellSnapshot) shellEnvironment(extra map[string]string) []string {
	if len(extra) == 0 {
		return s.env
	}
	values := environmentMap(s.env)
	maps.Copy(values, extra)
	return environmentList(values)
}

func reservedScrubNames(env []string, tokenEnv string) []string {
	var seen map[string]struct{}
	add := func(name string) {
		if !device.ValidEnvName(name) {
			return
		}
		if seen == nil {
			seen = make(map[string]struct{})
		}
		seen[name] = struct{}{}
	}
	if tokenEnv != "" {
		add(tokenEnv)
	}
	for _, entry := range env {
		if name, _, ok := strings.Cut(entry, "="); ok && device.IsReservedEnvName(name, tokenEnv, false) {
			add(name)
		}
	}
	if len(seen) == 0 {
		return nil
	}
	return slices.Sorted(maps.Keys(seen))
}

func reservedEnvCasePattern(tokenEnv string) string {
	const base = "[Rr][Ee][Mm][Oo][Tt][Ee]_[Mm][Cc][Pp]_*|[Aa][Gg][Ee][Nn][Tt]_[Rr][Ee][Ll][Ee][Aa][Ss][Ee]_[Ss][Ii][Gg][Nn][Ii][Nn][Gg]_*"
	if !device.ValidEnvName(tokenEnv) {
		return base
	}
	var b strings.Builder
	b.Grow(len(base) + 1 + len(tokenEnv)*4)
	b.WriteString(base)
	b.WriteByte('|')
	for i := range len(tokenEnv) {
		c := tokenEnv[i]
		switch {
		case c >= 'a' && c <= 'z':
			b.WriteByte('[')
			b.WriteByte(c - 'a' + 'A')
			b.WriteByte(c)
			b.WriteByte(']')
		case c >= 'A' && c <= 'Z':
			b.WriteByte('[')
			b.WriteByte(c)
			b.WriteByte(c - 'A' + 'a')
			b.WriteByte(']')
		default:
			b.WriteByte(c)
		}
	}
	return b.String()
}

// Re-apply configured and per-call environment overrides after shell startup
// scripts finish while keeping values out of argv and leaving stdin untouched.
// Callers validate extraEnv, reqEnv, and scrubEnv names with device.ValidEnvName.
func (s *shellSnapshot) commandWithOverrides(command string, reqEnv map[string]string) (string, []string) {
	var nonce [16]byte
	_, _ = rand.Read(nonce[:])
	id := hex.EncodeToString(nonce[:])

	overrides := make(map[string]string, len(s.driver.extraEnv)+len(reqEnv))
	maps.Copy(overrides, s.driver.extraEnv)
	maps.Copy(overrides, reqEnv)

	base := s.driver.startupEnv
	if len(base) == 0 {
		base = s.env
	}
	values := environmentMap(base)

	carrier := "__RMCP_ENV_" + id
	optVar := "__RMCP_O_" + id
	keyVar := "__RMCP_K_" + id
	listVar := "__RMCP_L_" + id
	lineVar := "__RMCP_N_" + id
	ifsVar := "__RMCP_IFS_" + id
	hasIFSVar := "__RMCP_HIFS_" + id
	pattern := reservedEnvCasePattern(s.tokenEnv)

	var script, unsets strings.Builder
	script.WriteString(`\unset -v ` + carrier)
	for _, name := range s.driver.scrubEnv {
		script.WriteByte(' ')
		script.WriteString(name)
	}
	zshScrub := fmt.Sprintf(
		`{ \zmodload zsh/parameter 2>/dev/null || [ "${+parameters}" = 1 ]; } || \exit $?; for %[1]s in "${(@k)parameters[@]}"; do case "$%[1]s" in %[2]s) \unset -v "$%[1]s" || \exit $? ;; esac; done; \unset -v %[1]s`,
		keyVar, pattern,
	)
	bashScrub := fmt.Sprintf(
		`%[2]s="${IFS-}"; %[3]s="${IFS+1}"; IFS=" `+"\t\n"+`"; \set -f; %[4]s=$(\compgen -v) || \exit $?; for %[1]s in $%[4]s; do case "$%[1]s" in %[6]s) \unset -v "$%[1]s" || \exit $? ;; esac; done; if [ -n "$%[3]s" ]; then IFS="$%[2]s"; else \unset -v IFS; fi; case "$%[5]s" in *f*) ;; *) \set +f ;; esac; \unset -v %[1]s %[4]s %[2]s %[3]s`,
		keyVar, ifsVar, hasIFSVar, listVar, optVar, pattern,
	)
	posixScrub := fmt.Sprintf(
		`%[3]s="${IFS-}"; %[4]s="${IFS+1}"; IFS="`+"\n"+`"; \set -f; %[5]s=$(\set) || \exit $?; for %[2]s in $%[5]s; do case "$%[2]s" in *=*) %[1]s="${%[2]s%%=*}" ;; *) continue ;; esac; case "$%[1]s" in ""|[!A-Za-z_]*|*[!A-Za-z0-9_]*) continue ;; %[7]s) \unset -v "$%[1]s" || \exit $? ;; esac; done; if [ -n "$%[4]s" ]; then IFS="$%[3]s"; else \unset -v IFS; fi; case "$%[6]s" in *f*) ;; *) \set +f ;; esac; \unset -v %[5]s %[2]s %[1]s %[3]s %[4]s`,
		keyVar, lineVar, ifsVar, hasIFSVar, listVar, optVar, pattern,
	)
	fmt.Fprintf(&script,
		` && if [ -n "${ZSH_VERSION-}" ]; then \eval '%s' || \exit $?; elif [ -n "${BASH_VERSION-}" ]; then \eval '%s' || \exit $?; else %s; fi`,
		zshScrub, bashScrub, posixScrub,
	)
	if len(overrides) > 0 {
		script.WriteString(` && \export`)
		for i, name := range slices.Sorted(maps.Keys(overrides)) {
			valVar := fmt.Sprintf("__RMCP_V_%s_%d", id, i)
			values[valVar] = overrides[name]
			fmt.Fprintf(&script, ` %s="$%s"`, name, valVar)
			unsets.WriteByte(' ')
			unsets.WriteString(valVar)
		}
		script.WriteString(` && \unset -v`)
		script.WriteString(unsets.String())
	}
	fmt.Fprintf(&script,
		` && case "$%[1]s" in *x*v*|*v*x*) \unset -v %[1]s && \set -xv ;; *x*) \unset -v %[1]s && \set -x ;; *v*) \unset -v %[1]s && \set -v ;; *) \unset -v %[1]s ;; esac`,
		optVar,
	)
	values[carrier] = script.String()

	prelude := fmt.Sprintf(`{ %[1]s="$-"; \set +xv; } 2>/dev/null; [ "${%[2]s+1}" = 1 ] && \eval "$%[2]s" || \exit $?`, optVar, carrier)
	return prelude + "\n" + command, environmentList(values)
}

func runPOSIX(ctx context.Context, cmd *exec.Cmd) error {
	_, _, err := runPOSIXTimed(ctx, cmd)
	return err
}

func runPOSIXTimed(ctx context.Context, cmd *exec.Cmd) (time.Duration, bool, error) {
	const grace = 3 * time.Second
	cmd.WaitDelay = grace
	return procgroup.RunWithTiming(ctx, cmd, procgroup.Options{GracePeriod: grace})
}

// Resolve fixed program names against the snapshot. Relative PATH entries
// could otherwise execute workspace files unexpectedly.
func lookupExecutable(name string, env []string) string {
	if name == "" || strings.ContainsAny(name, "/\x00") {
		return ""
	}
	for _, dir := range filepath.SplitList(environmentMap(env)["PATH"]) {
		if !filepath.IsAbs(dir) {
			continue
		}
		if candidate := filepath.Join(dir, name); executableFile(candidate) {
			return candidate
		}
	}
	return ""
}

func executableFile(path string) bool {
	if !filepath.IsAbs(path) || strings.ContainsRune(path, 0) {
		return false
	}
	info, err := os.Stat(path)
	return err == nil && info.Mode().IsRegular() && info.Mode().Perm()&0111 != 0
}

func shellEnvironmentPaths(goos, prefix string) (shells, envPrograms []string) {
	if goos != "android" {
		return []string{"/bin/bash", "/bin/sh"}, []string{"/usr/bin/env", "/bin/env"}
	}
	if filepath.IsAbs(prefix) {
		bin := filepath.Join(prefix, "bin")
		shells = []string{filepath.Join(bin, "bash"), filepath.Join(bin, "sh")}
		envPrograms = []string{filepath.Join(bin, "env")}
	}
	return append(shells, "/system/bin/sh"), append(envPrograms, "/system/bin/env")
}

func environmentMap(env []string) map[string]string {
	values := make(map[string]string, len(env))
	for _, item := range env {
		if name, value, found := strings.Cut(item, "="); found {
			values[name] = value
		}
	}
	return values
}

func probeLoginEnvironment(ctx context.Context, shell, workspace string, env []string, timeout time.Duration) ([]string, error) {
	probeCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	snapshot, err := loginEnvironmentWithFlag(probeCtx, shell, "-lic", workspace, env)
	if err == nil || probeCtx.Err() != nil {
		return snapshot, err
	}
	return loginEnvironmentWithFlag(probeCtx, shell, "-lc", workspace, env)
}

func loginEnvironment(ctx context.Context, shell, workspace string, env []string, timeout time.Duration) ([]string, error) {
	probeCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	return loginEnvironmentWithFlag(probeCtx, shell, "-lic", workspace, env)
}

func loginEnvironmentWithFlag(probeCtx context.Context, shell, flag, workspace string, env []string) ([]string, error) {
	var nonce [16]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return nil, err
	}
	id := hex.EncodeToString(nonce[:])
	begin, end := "RMCP_ENV_BEGIN_"+id, "RMCP_ENV_END_"+id
	_, envPrograms := shellEnvironmentPaths(runtime.GOOS, environmentMap(env)["PREFIX"])
	var envProgram string
	for _, candidate := range envPrograms {
		if executableFile(candidate) {
			envProgram = candidate
			break
		}
	}
	if envProgram == "" {
		return nil, errors.New("env is unavailable")
	}
	quotedEnv := "'" + strings.ReplaceAll(envProgram, "'", `'\''`) + "'"
	command := "printf '%s\\000' '" + begin + "'; " + quotedEnv + " -0 && printf '%s\\000' '" + end + "'"
	cmd := exec.Command(shell, flag, command)
	cmd.Dir, cmd.Env = workspace, env
	// A nil stdin is /dev/null. Startup scripts cannot wait for terminal input.
	stdout := &limitedBuffer{limit: 1 << 20}
	cmd.Stdout, cmd.Stderr = stdout, &limitedBuffer{limit: 16 << 10}
	if err := runPOSIX(probeCtx, cmd); err != nil {
		return nil, err
	}
	if stdout.Truncated() {
		return nil, errors.New("login environment exceeded size limit")
	}
	_, output, found := strings.Cut(stdout.String(), begin+"\x00")
	if !found {
		return nil, errors.New("login environment start marker is missing")
	}
	envData, _, found := strings.Cut(output, end+"\x00")
	if !found || envData != "" && !strings.HasSuffix(envData, "\x00") {
		return nil, errors.New("login environment end marker is missing")
	}
	// Drop the final NUL field without retaining unrelated login output.
	items := strings.Split(strings.Clone(envData), "\x00")
	items = items[:len(items)-1]
	for _, item := range items {
		if strings.IndexByte(item, '=') <= 0 {
			return nil, errors.New("invalid login environment snapshot")
		}
	}
	return items, nil
}
