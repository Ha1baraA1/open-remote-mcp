//go:build linux && !android

package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/signal"
	"syscall"

	"github.com/Ha1baraA1/open-remote-mcp/internal/agentrelease"
	"github.com/Ha1baraA1/open-remote-mcp/internal/app/hub"
	"github.com/Ha1baraA1/open-remote-mcp/internal/buildinfo"
	"github.com/Ha1baraA1/open-remote-mcp/internal/config"
	"github.com/Ha1baraA1/open-remote-mcp/internal/tunnel/proto"
	"github.com/Ha1baraA1/open-remote-mcp/web"
)

func main() {
	os.Exit(run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr))
}

func run(args []string, stdin *os.File, stdout, stderr io.Writer) int {
	flags := flag.NewFlagSet("hub", flag.ContinueOnError)
	flags.SetOutput(stderr)
	path := flags.String("config", "", "path to JSON configuration")
	mode := flags.String("mode", "hub", "hub")
	version := flags.Bool("version", false, "print the build version")
	info := flags.Bool("build-info", false, "print build information as JSON")
	bootstrap := flags.Bool("bootstrap-admin", false, "create the first administrator in an empty Hub database")
	recoverAdmin := flags.Bool("recover-admin", false, "set an existing builtin administrator's password from stdin")
	userID := flags.String("user-id", "", "existing administrator ID for -recover-admin")
	username := flags.String("username", "", "local username for bootstrap or recovery of an administrator without one")
	displayName := flags.String("display-name", "", "administrator's display name for -bootstrap-admin")
	proxyUsername := flags.String("proxy-username", "", "administrator's trusted proxy identity for -bootstrap-admin")
	if err := flags.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if flags.NArg() != 0 {
		fmt.Fprintln(stderr, "unexpected arguments")
		return 2
	}
	if *mode != "hub" {
		fmt.Fprintln(stderr, "-mode must be hub")
		return 2
	}
	if !*bootstrap && (*displayName != "" || *proxyUsername != "") || !*bootstrap && !*recoverAdmin && *username != "" {
		fmt.Fprintln(stderr, "-display-name and -proxy-username require -bootstrap-admin; -username requires bootstrap or recovery")
		return 2
	}
	if *recoverAdmin != (*userID != "") {
		fmt.Fprintln(stderr, "-recover-admin and -user-id must be used together")
		return 2
	}
	if *version && *info || *bootstrap && *recoverAdmin || (*bootstrap || *recoverAdmin) && (*version || *info) {
		fmt.Fprintln(stderr, "choose one of -version, -build-info, -bootstrap-admin, or -recover-admin")
		return 2
	}
	if *version {
		if _, err := fmt.Fprintln(stdout, buildinfo.Version); err != nil {
			fmt.Fprintf(stderr, "write version: %v\n", err)
			return 1
		}
		return 0
	}
	if *info {
		if err := printBuildInfo(stdout); err != nil {
			fmt.Fprintf(stderr, "build info: %v\n", err)
			return 1
		}
		return 0
	}

	debugLogs := &slog.LevelVar{}
	log := slog.New(slog.NewJSONHandler(stdout, &slog.HandlerOptions{Level: debugLogs}))
	c, err := config.LoadHub(*path)
	if err != nil {
		log.Error("configuration failed", "error", err)
		return 1
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if *recoverAdmin {
		if err := hub.RecoverAdminPassword(ctx, c.ConsoleAuth.Mode, *userID, *username, stdin); err != nil {
			log.Error("administrator password recovery failed", "error", err)
			return 1
		}
		if _, err := fmt.Fprintln(stdout, *userID); err != nil {
			fmt.Fprintf(stderr, "write administrator ID: %v\n", err)
			return 1
		}
		return 0
	}
	if *bootstrap {
		var input io.Reader = stdin
		if c.ConsoleAuth.Mode == config.ConsoleAuthModeProxyHeader {
			stat, err := stdin.Stat()
			if err != nil {
				log.Error("inspect stdin failed", "error", err)
				return 1
			}
			if stat.Mode()&os.ModeCharDevice != 0 {
				input = nil
			}
		}
		user, err := hub.BootstrapAdmin(ctx, c, *username, *displayName, *proxyUsername, input)
		if err != nil {
			log.Error("administrator bootstrap failed", "error", err)
			return 1
		}
		if _, err := fmt.Fprintln(stdout, user.ID); err != nil {
			fmt.Fprintf(stderr, "write administrator ID: %v\n", err)
			return 1
		}
		return 0
	}
	assets, err := web.Assets()
	if err != nil {
		log.Error("loading console assets failed", "error", err)
		return 1
	}
	if err := hub.Run(ctx, c, assets, log, debugLogs); err != nil {
		log.Error("hub stopped", "error", err)
		return 1
	}
	log.Info("hub stopped")
	return 0
}

func printBuildInfo(w io.Writer) error {
	verifier, err := agentrelease.NewVerifier(nil)
	if err != nil {
		return err
	}
	return json.NewEncoder(w).Encode(struct {
		Version      string   `json:"version"`
		Commit       string   `json:"commit"`
		TunnelProto  int      `json:"tunnel_proto"`
		VerifyKeyIDs []string `json:"verify_key_ids"`
	}{buildinfo.Version, buildinfo.Commit, proto.Version, verifier.KeyIDs()})
}
