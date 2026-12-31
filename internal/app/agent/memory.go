//go:build linux || windows || darwin

package agent

import (
	"log/slog"
	"os"
	"runtime"
	"runtime/debug"
)

func applyAgentMemoryLimit(cfgMiB int, log *slog.Logger) {
	if os.Getenv("GOMEMLIMIT") != "" || cfgMiB < 0 {
		return
	}
	if cfgMiB == 0 {
		cfgMiB = 128
		if runtime.GOOS == "android" {
			cfgMiB = 64
		}
	}
	debug.SetMemoryLimit(int64(cfgMiB) << 20)
	log.Info("agent memory limit configured", "memory_limit_mib", cfgMiB)
}
