package executor

import (
	"context"
	"errors"
	"testing"
	"testing/synctest"
	"time"
)

func TestWindowsLockKeysUseSimpleFold(t *testing.T) {
	for _, tc := range [][2]string{{`C:\S`, `c:\ſ`}, {`C:\Σ`, `c:\ς`}} {
		synctest.Test(t, func(t *testing.T) {
			locker := newPathLocker()
			unlock, err := locker.lock(context.Background(), tc[0])
			if err != nil {
				t.Fatal(err)
			}
			defer unlock()
			ctx, cancel := context.WithTimeout(context.Background(), time.Second)
			defer cancel()
			unlockAlias, err := locker.lock(ctx, tc[1])
			if err == nil {
				unlockAlias()
			}
			if !errors.Is(err, context.DeadlineExceeded) {
				t.Fatalf("lock for fold-equivalent paths %q and %q: %v", tc[0], tc[1], err)
			}
		})
	}
}
