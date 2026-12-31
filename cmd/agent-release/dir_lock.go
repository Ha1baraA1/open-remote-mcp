package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"time"
)

var errReleaseDirectoryBusy = errors.New("release directory lock is held by another process")

func lockReleaseDirectory(ctx context.Context, root *os.Root) (*os.File, error) {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	ticker := time.NewTicker(100 * time.Millisecond)
	defer ticker.Stop()
	for {
		if err := ctx.Err(); err != nil {
			return nil, fmt.Errorf("wait for the release directory lock: %w", err)
		}
		lock, err := tryLockReleaseDirectory(root)
		if !errors.Is(err, errReleaseDirectoryBusy) {
			return lock, err
		}
		select {
		case <-ctx.Done():
		case <-ticker.C:
		}
	}
}
