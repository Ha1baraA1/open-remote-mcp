//go:build linux && !android

package hub

import (
	"context"
	"fmt"
	"slices"
	"testing"
	"testing/synctest"
)

func TestSlowApprovalNotificationsCoalesceOrResync(t *testing.T) {
	for _, overflow := range []bool{false, true} {
		t.Run(fmt.Sprintf("overflow=%t", overflow), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				notifier := &approvalNotifications{wake: make(chan struct{}, 1)}
				release := make(chan struct{})
				var published []approvalNotification
				resyncs := 0
				stop := notifier.start(t.Context(), func(ctx context.Context, owner string, delta int) {
					if owner == "slow" {
						select {
						case <-release:
						case <-ctx.Done():
						}
					}
					published = append(published, approvalNotification{owner: owner, delta: delta})
				}, func() { resyncs++ })
				defer func() {
					if err := stop(t.Context()); err != nil {
						t.Error(err)
					}
				}()

				notifier.enqueue("slow", 1)
				synctest.Wait()
				notifier.enqueue("alice", 0) // A coalesced job still changed the approval list.
				notifier.enqueue("bob", 1)
				notifier.enqueue("bob", -1)
				notifier.enqueue("alice", 1)
				if overflow {
					for i := range approvalNotificationLimit {
						notifier.enqueue(fmt.Sprintf("owner-%d", i), -1)
					}
				}
				close(release)
				synctest.Wait()
				notifier.enqueue("charlie", 1)
				synctest.Wait()

				want := []approvalNotification{{owner: "slow", delta: 1}}
				wantResyncs := 1
				if !overflow {
					want = append(want, approvalNotification{owner: "alice", delta: 1}, approvalNotification{owner: "bob", delta: 0})
					wantResyncs = 0
				}
				want = append(want, approvalNotification{owner: "charlie", delta: 1})
				if !slices.Equal(published, want) || resyncs != wantResyncs {
					t.Fatalf("published=%+v resyncs=%d, want %+v and %d resyncs", published, resyncs, want, wantResyncs)
				}
			})
		})
	}
}
