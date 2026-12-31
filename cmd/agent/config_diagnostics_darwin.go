//go:build darwin

package main

import (
	"context"
	"fmt"
	"slices"
	"strings"

	"github.com/Ha1baraA1/open-remote-mcp/internal/app/agent"
	"github.com/Ha1baraA1/open-remote-mcp/internal/config"
	"golang.org/x/sys/unix"
)

func addPlatformDiagnostics(_ context.Context, c *config.AgentConfig, result *agent.ConfigCheckOutput) {
	startup := c.StartupManaged()
	paths := slices.Concat([]string{startup.Workspace}, startup.Files.AllowedRoots)
	seen := make(map[string]bool, len(paths))
	for _, path := range paths {
		if seen[path] {
			continue
		}
		seen[path] = true
		var stat unix.Statfs_t
		if err := unix.Statfs(path, &stat); err != nil {
			result.Warnings = append(result.Warnings, fmt.Sprintf("statfs %q: %v", path, err))
		} else if fs := unsupportedDarwinRenameFilesystem(unix.ByteSliceToString(stat.Fstypename[:])); fs != "" {
			result.Warnings = append(result.Warnings, fmt.Sprintf("%q uses %s, which may not support renameatx_np(RENAME_EXCL). Use a local APFS volume", path, fs))
		}
	}
}

func unsupportedDarwinRenameFilesystem(fstype string) string {
	lower := strings.ToLower(strings.TrimSpace(fstype))
	switch {
	case lower == "smbfs":
		return "SMB"
	case lower == "nfs":
		return "NFS"
	case lower == "exfat":
		return "exFAT"
	case lower == "msdos":
		return "FAT"
	case lower == "webdav":
		return "WebDAV"
	case strings.Contains(lower, "fuse"):
		return fstype
	}
	return ""
}
