package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"runtime"
	"syscall"

	"github.com/Ha1baraA1/open-remote-mcp/internal/agentconfig"
	"github.com/Ha1baraA1/open-remote-mcp/internal/app/agent"
	"github.com/Ha1baraA1/open-remote-mcp/internal/buildinfo"
	"github.com/Ha1baraA1/open-remote-mcp/internal/config"
	"github.com/Ha1baraA1/open-remote-mcp/internal/diagnostics"
	"github.com/Ha1baraA1/open-remote-mcp/internal/tunnel/proto"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	code := run(ctx, os.Args[1:], os.Stdout, os.Stderr)
	stop()
	os.Exit(code)
}

func run(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	if len(args) != 0 {
		switch args[0] {
		case "config":
			if len(args) >= 2 {
				switch args[1] {
				case "check":
					return checkConfig(ctx, args[2:], stdout, stderr)
				case "reset":
					return resetManagedConfig(args[2:], stdout, stderr, validateCurrentResetIdentity)
				}
			}
			return fail(stderr, 2, "usage: agent config {check|reset} -config <path>")
		case "status":
			return status(args[1:], stdout, stderr)
		case "release":
			if len(args) >= 2 && args[1] == "verify" {
				return verifyRelease(args[2:], stderr)
			}
			return fail(stderr, 2, "usage: agent release verify -version <version> -manifest <path>")
		}
	}
	flags, path := newConfigFlags("agent", stderr)
	ignoreManaged := flags.Bool("ignore-managed", false, "run from the startup configuration without reading or changing the managed config record")
	showVersion := flags.Bool("version", false, "print the Agent version and exit")
	showBuildInfo := flags.Bool("build-info", false, "print the Agent build identity as JSON")
	if code, done := parseFlags(flags, args, nil); done {
		return code
	}
	if *showVersion {
		_, err := fmt.Fprintln(stdout, buildinfo.Version)
		return outputResult(stderr, err)
	}
	if *showBuildInfo {
		return outputResult(stderr, json.NewEncoder(stdout).Encode(agentBuildInfo{
			Version: buildinfo.Version, OS: runtime.GOOS, Arch: runtime.GOARCH,
			Variant: buildinfo.Variant, TunnelProto: proto.Version,
		}))
	}
	if *path == "" {
		return fail(stderr, 2, "-config is required")
	}
	logs := diagnostics.NewAgentLogger(stdout)
	defer logs.Close()
	log := logs.Logger()
	load := config.LoadAgentForManaged
	if *ignoreManaged {
		load = config.LoadAgent
	}
	c, err := load(*path)
	if err != nil {
		log.Error("configuration failed", "error", err)
		return 1
	}
	if err := agent.RunAgent(ctx, c, logs, *ignoreManaged); err != nil {
		log.Error("agent stopped", "error", err)
		return 1
	}
	log.Info("agent stopped")
	return 0
}

type agentBuildInfo struct {
	Version     string `json:"version"`
	OS          string `json:"os"`
	Arch        string `json:"arch"`
	Variant     string `json:"variant"`
	TunnelProto int    `json:"tunnel_proto"`
}

func newConfigFlags(name string, stderr io.Writer) (*flag.FlagSet, *string) {
	flags := flag.NewFlagSet(name, flag.ContinueOnError)
	flags.SetOutput(stderr)
	return flags, flags.String("config", "", "path to JSON configuration")
}

func parseFlags(flags *flag.FlagSet, args []string, requiredConfig *string) (code int, done bool) {
	if err := flags.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0, true
		}
		return 2, true
	}
	if flags.NArg() != 0 {
		return fail(flags.Output(), 2, "unexpected arguments"), true
	}
	if requiredConfig != nil && *requiredConfig == "" {
		return fail(flags.Output(), 2, "-config is required"), true
	}
	return 0, false
}

func fail(stderr io.Writer, code int, message string) int {
	fmt.Fprintln(stderr, message)
	return code
}

func outputResult(stderr io.Writer, err error) int {
	if err != nil {
		return fail(stderr, 1, err.Error())
	}
	return 0
}

func validateResetIdentity(platform string, euid int) error {
	if (platform == "linux" || platform == "android" || platform == "darwin") && euid == 0 {
		return errors.New("agent must run as a non-root user")
	}
	return nil
}

func validateCurrentResetIdentity() error {
	if err := validateResetIdentity(runtime.GOOS, os.Geteuid()); err != nil {
		return err
	}
	return validateResetPlatformIdentity()
}

// resetManagedConfig resets configuration or repairs a protected status receipt.
func resetManagedConfig(args []string, stdout, stderr io.Writer, validateIdentity func() error) int {
	flags, path := newConfigFlags("agent config reset", stderr)
	repairStatus := flags.Bool("repair-status", false, "back up and remove a corrupt status receipt only")
	if code, done := parseFlags(flags, args, path); done {
		return code
	}
	configPath, deviceID, err := config.LoadAgentIdentity(*path)
	if err != nil {
		return fail(stderr, 1, "configuration failed: "+err.Error())
	}
	if err := validateIdentity(); err != nil {
		return fail(stderr, 1, "configuration failed: "+err.Error())
	}
	statePath := agentconfig.Path(configPath, deviceID)
	var backup string
	if *repairStatus {
		backup, err = agentconfig.RepairStatus(statePath, deviceID)
	} else {
		backup, err = agentconfig.Reset(statePath)
	}
	switch {
	case errors.Is(err, agentconfig.ErrBusy):
		if *repairStatus {
			return fail(stderr, 1, "stop the running Agent before repairing its status receipt")
		}
		return fail(stderr, 1, "the Agent is running; stop it before resetting its managed configuration")
	case errors.Is(err, agentconfig.ErrUnconfirmed):
		return fail(stderr, 1, err.Error())
	case err != nil:
		return fail(stderr, 1, "reset failed: "+err.Error())
	case *repairStatus && backup == "":
		_, err = fmt.Fprintln(stdout, "no corrupt Agent status receipt to repair")
	case *repairStatus:
		_, err = fmt.Fprintln(stdout, "corrupt Agent status receipt backed up to", backup)
	case backup == "":
		_, err = fmt.Fprintln(stdout, "no managed configuration to reset")
	default:
		_, err = fmt.Fprintln(stdout, "managed configuration removed; backup saved to", backup)
	}
	return outputResult(stderr, err)
}
