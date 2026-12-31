//go:build linux || windows || darwin

package agent

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/url"
	"os"
	"runtime"
	"strings"

	"github.com/Ha1baraA1/open-remote-mcp/internal/agentrelease"
	"github.com/Ha1baraA1/open-remote-mcp/internal/agentupdate"
	"github.com/Ha1baraA1/open-remote-mcp/internal/buildinfo"
	"github.com/Ha1baraA1/open-remote-mcp/internal/config"
	"github.com/Ha1baraA1/open-remote-mcp/internal/device"
	"github.com/Ha1baraA1/open-remote-mcp/internal/diagnostics"
	tunnelagent "github.com/Ha1baraA1/open-remote-mcp/internal/tunnel/agent"
	"github.com/Ha1baraA1/open-remote-mcp/internal/tunnel/proto"
)

func validateAgentEnvironment(tokenEnv string) error {
	for _, entry := range os.Environ() {
		name, value, _ := strings.Cut(entry, "=")
		if device.HasEnvPrefix(name, device.ReservedEnvPrefixAgentReleaseSigning) ||
			value != "" && device.HasEnvPrefix(name, device.ReservedEnvPrefixRemoteMCP) && !device.MatchesEnvName(name, tokenEnv, runtime.GOOS == "windows") {
			return fmt.Errorf("agent must not inherit %s", name)
		}
	}
	return nil
}

func takeAgentToken(name string) (string, error) {
	token, tokenErr := config.BearerSecret(name)
	if err := os.Unsetenv(name); err != nil {
		return "", errors.New("unable to remove agent token from process environment")
	}
	return token, tokenErr
}

// RunAgent runs a configuration loaded with config.LoadAgent or
// config.LoadAgentForManaged until shutdown.
func RunAgent(ctx context.Context, c *config.AgentConfig, logs *diagnostics.AgentLogger, ignoreManaged bool) error {
	if err := validateAgentEnvironment(c.TokenEnv); err != nil {
		return err
	}
	user, err := agentOSUser()
	if err != nil {
		return err
	}
	token, err := takeAgentToken(c.TokenEnv)
	if err != nil {
		return err
	}
	log := logs.Logger()
	if err := protectAgentProcess(log); err != nil {
		return err
	}
	applyAgentMemoryLimit(c.MemoryLimitMiB, log)
	err = runManaged(ctx, c, logs, token, user, ignoreManaged)
	if errors.Is(err, context.Canceled) && ctx.Err() != nil {
		return nil
	}
	return err
}

func agentRestartArgs(configPath string, ignoreManaged bool) []string {
	args := []string{os.Args[0], "-config", configPath}
	if ignoreManaged {
		args = append(args, "-ignore-managed")
	}
	return args
}

func buildIdentity() agentrelease.Agent {
	return agentrelease.Agent{Version: buildinfo.Version, OS: runtime.GOOS, Arch: runtime.GOARCH, Variant: buildinfo.Variant}
}

func newAgentInstaller(c *config.AgentConfig, token string, ignoreManaged bool, log *slog.Logger) (*agentupdate.Installer, error) {
	identity := buildIdentity()
	if !identity.Valid() {
		return nil, errors.New("invalid Agent build identity")
	}
	if !agentrelease.ValidVersion(identity.Version) {
		return nil, agentupdate.ErrUnsupported
	}
	u, err := url.Parse(c.HubWSURL)
	if err != nil {
		return nil, err
	}
	if host := u.Hostname(); u.Scheme != "wss" && !strings.EqualFold(host, "localhost") && !net.ParseIP(host).IsLoopback() {
		return nil, errors.New("Agent self-update requires a TLS or loopback Hub connection")
	}
	verifier, err := agentrelease.NewVerifier(c.ReleaseVerifyKeys)
	if err != nil {
		return nil, err
	}
	if verifier == nil {
		log.Warn("agent release signature verification disabled: no verify keys configured")
	}
	var restartEnv []string
	if token != "" {
		// Only the replacement Agent receives the credential on exec.
		restartEnv = append(os.Environ(), c.TokenEnv+"="+token)
	}
	return agentupdate.New(agentupdate.Options{
		Version: identity.Version, Variant: identity.Variant, TunnelProto: proto.Version,
		RestartArgs: agentRestartArgs(c.Path, ignoreManaged), RestartEnv: restartEnv,
		Verifier: verifier, AllowedOrigins: c.AllowedReleaseOrigins, Logger: log,
	})
}

func agentUpdateHooks(c *config.AgentConfig, token string, ignoreManaged bool, log *slog.Logger) (tunnelagent.AgentUpdateHooks, []string) {
	hooks := tunnelagent.AgentUpdateHooks{Info: buildIdentity()}
	installer, err := newAgentInstaller(c, token, ignoreManaged, log)
	if err != nil {
		if !errors.Is(err, agentupdate.ErrUnsupported) {
			log.Warn("Agent self-update unavailable", "error", err)
		}
		return hooks, nil
	}
	hooks.Info.CanUpdate = true
	hooks.Prepare = installer.Prepare
	hooks.Confirm = installer.ConfirmContext
	return hooks, installer.ProtectedPaths()
}

type agentExecutor struct {
	next     device.Executor
	disabled map[string]bool
}

func (e *agentExecutor) Execute(ctx context.Context, req device.ExecRequest) device.Result {
	if e.disabled[req.Name] {
		return device.StatusFailure(device.StatusDenied, "tool is disabled on this Agent")
	}
	return e.next.Execute(ctx, req)
}
