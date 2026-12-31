package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"github.com/Ha1baraA1/open-remote-mcp/internal/agentupdate"
)

func main() {
	if err := recoverAgent(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func recoverAgent() error {
	if len(os.Args) != 1 {
		return errors.New("Agent recovery does not accept arguments")
	}
	executable, err := os.Executable()
	if err != nil {
		return fmt.Errorf("locate Agent recovery executable: %w", err)
	}
	return agentupdate.RestoreInterruptedWindowsUpdate(context.Background(), filepath.Dir(executable))
}
