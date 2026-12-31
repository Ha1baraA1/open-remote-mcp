package main

import (
	"context"
	"fmt"
	"slices"

	"github.com/Ha1baraA1/open-remote-mcp/internal/app/agent"
	"github.com/Ha1baraA1/open-remote-mcp/internal/config"
	"golang.org/x/sys/unix"
)

func addPlatformDiagnostics(ctx context.Context, c *config.AgentConfig, result *agent.ConfigCheckOutput) {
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
		} else if fs := unsupportedRenameFilesystem(uint32(stat.Type)); fs != "" {
			result.Warnings = append(result.Warnings, fmt.Sprintf("%q uses %s, which may not support renameat2(RENAME_NOREPLACE). Use a local POSIX filesystem", path, fs))
		}
	}
	if warning := androidDNSWarning(ctx, c.HubWSURL); warning != "" {
		result.Warnings = append(result.Warnings, warning)
	}
}

func unsupportedRenameFilesystem(magic uint32) string {
	switch magic {
	case unix.FUSE_SUPER_MAGIC:
		return "FUSE"
	case 0x5dca2df5:
		return "sdcardfs"
	case unix.MSDOS_SUPER_MAGIC:
		return "FAT"
	case unix.EXFAT_SUPER_MAGIC:
		return "exFAT"
	case unix.SMB2_SUPER_MAGIC:
		return "SMB2"
	case unix.CIFS_SUPER_MAGIC:
		return "CIFS"
	case unix.NFS_SUPER_MAGIC:
		return "NFS"
	}
	return ""
}
