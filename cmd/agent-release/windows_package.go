package main

import (
	"archive/zip"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/Ha1baraA1/open-remote-mcp/deploy/installer"
	"github.com/Ha1baraA1/open-remote-mcp/internal/agentrelease"
)

func writeWindowsPackage(binary, recovery, scripts, destination string) error {
	const installerName = "Install-AgentTask.ps1"
	rawInstaller, err := os.ReadFile(filepath.Join(scripts, installerName))
	if err != nil {
		return err
	}
	script, err := installer.RenderWindowsScript(string(rawInstaller))
	if err != nil {
		return fmt.Errorf("render Windows installer for release: %w", err)
	}
	file, err := os.OpenFile(destination, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644)
	if err != nil {
		return err
	}
	archive := zip.NewWriter(file)
	entries := []struct{ path, name string }{
		{binary, agentrelease.WindowsAgentExecutable},
		{recovery, agentrelease.WindowsRecoveryExecutable},
		{"", installerName},
		{filepath.Join(scripts, "Start-Agent.ps1"), "Start-Agent.ps1"},
		{filepath.Join(scripts, "SupervisorJob.cs"), "SupervisorJob.cs"},
	}
	for _, entry := range entries {
		if entry.name == installerName {
			err = addWindowsPackageEntry(archive, entry.name, strings.NewReader(script))
		} else {
			err = addWindowsPackageFile(archive, entry.name, entry.path)
		}
		if err != nil {
			return errors.Join(err, file.Close())
		}
	}
	err = archive.Close()
	if err == nil {
		err = file.Sync()
	}
	return errors.Join(err, file.Close())
}

func addWindowsPackageFile(archive *zip.Writer, name, path string) error {
	file, err := os.Open(path)
	if err != nil {
		return err
	}
	defer file.Close()
	return addWindowsPackageEntry(archive, name, file)
}

func addWindowsPackageEntry(archive *zip.Writer, name string, file io.Reader) error {
	header := zip.FileHeader{
		Name:     name,
		Method:   zip.Deflate,
		Modified: time.Date(1980, time.January, 1, 0, 0, 0, 0, time.UTC),
	}
	header.SetMode(0o644)
	writer, err := archive.CreateHeader(&header)
	if err != nil {
		return err
	}
	_, err = io.Copy(writer, file)
	return err
}
