package testutil

import (
	"testing"
	"time"
)

// Receive waits for a value or a closed channel, failing the test on timeout.
func Receive[T any](t testing.TB, ch <-chan T, timeout time.Duration, failure string) T {
	t.Helper()
	select {
	case value := <-ch:
		return value
	case <-time.After(timeout):
		t.Fatal(failure)
		var zero T
		return zero
	}
}

func NoError(t testing.TB, err error) {
	if err != nil {
		t.Helper()
		t.Fatal(err)
	}
}

func Require(t testing.TB, ok bool, message string) {
	if !ok {
		t.Helper()
		t.Fatal(message)
	}
}

func Requiref(t testing.TB, ok bool, format string, args ...any) {
	if !ok {
		t.Helper()
		t.Fatalf(format, args...)
	}
}
