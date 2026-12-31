package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strings"
	"syscall"

	"github.com/Ha1baraA1/open-remote-mcp/internal/agentrelease"
)

var errUsage = errors.New("invalid arguments")

const usage = "Usage: agent-release {build|publish|rebuild-index|keygen} [options]"

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	code := run(ctx, os.Args[1:], os.Stdout, os.Stderr)
	stop()
	os.Exit(code)
}

func run(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprintln(stderr, usage)
		return 2
	}
	var command func(context.Context, []string, io.Writer, io.Writer) error
	switch args[0] {
	case "build":
		command = runBuild
	case "publish":
		command = runPublish
	case "rebuild-index":
		command = runRebuildIndex
	case "keygen":
		command = runKeygen
	case "-h", "--help":
		fmt.Fprintln(stdout, usage)
		return 0
	default:
		fmt.Fprintf(stderr, "Unknown command %q\n%s\n", args[0], usage)
		return 2
	}
	err := command(ctx, args[1:], stdout, stderr)
	switch {
	case err == nil, errors.Is(err, flag.ErrHelp):
		return 0
	case err == errUsage:
		return 2 // The flag parser already printed the diagnostic and usage.
	case errors.Is(err, errUsage):
		fmt.Fprintf(stderr, "agent-release %s: %v\n", args[0], err)
		return 2
	default:
		fmt.Fprintf(stderr, "agent-release %s: %v\n", args[0], err)
		return 1
	}
}

func releaseFlags(name string, stderr io.Writer) *flag.FlagSet {
	flags := flag.NewFlagSet("agent-release "+name, flag.ContinueOnError)
	flags.SetOutput(stderr)
	return flags
}

func parseFlags(flags *flag.FlagSet, args []string) error {
	if err := flags.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return err
		}
		return errUsage
	}
	if flags.NArg() != 0 {
		return fmt.Errorf("%w: unexpected positional arguments", errUsage)
	}
	return nil
}

func loadVerifyKeys(raw string) (*agentrelease.Verifier, error) {
	if raw == "" {
		return nil, errors.New("configure AGENT_RELEASE_VERIFY_KEYS or pass --verify-keys")
	}
	return agentrelease.NewVerifier(strings.Split(raw, ","))
}
