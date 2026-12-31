package agentupdate

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/Ha1baraA1/open-remote-mcp/internal/testutil"
)

func TestRetryTransient(t *testing.T) {
	transient := errors.New("transient")
	permanent := errors.New("permanent")
	retryable := func(err error) bool { return errors.Is(err, transient) }
	t.Run("eventually succeeds", func(t *testing.T) {
		attempts := 0
		err := retryTransient(context.Background(), time.Millisecond, retryable, func() error {
			attempts++
			if attempts < 3 {
				return transient
			}
			return nil
		})
		testutil.Requiref(t, err == nil && attempts == 3, "attempts = %d, error = %v", attempts, err)
	})
	t.Run("permanent failure", func(t *testing.T) {
		attempts := 0
		err := retryTransient(context.Background(), time.Millisecond, retryable, func() error {
			attempts++
			return permanent
		})
		testutil.Requiref(t, errors.Is(err, permanent) && attempts == 1, "attempts = %d, error = %v", attempts, err)
	})
	t.Run("cancel during wait", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		attempts := 0
		err := retryTransient(ctx, time.Hour, retryable, func() error {
			attempts++
			cancel()
			return transient
		})
		testutil.Requiref(t, errors.Is(err, context.Canceled) && errors.Is(err, transient) && attempts == 1, "attempts = %d, error = %v", attempts, err)
	})
}

func updateRecordFixture(nonce, version string, oldDev, oldIno, newDev, newIno int) string {
	return fmt.Sprintf(`{"nonce":"%s","version":"%s","old":{"device":%d,"inode":%d},"new":{"device":%d,"inode":%d}}`,
		nonce, version, oldDev, oldIno, newDev, newIno)
}

func TestUpdateRecordJSON(t *testing.T) {
	const nonce = "0123456789abcdef0123456789abcdef"
	want := updateRecordFixture(nonce, "v0.3.1", 0, 1, 0, 2)
	record, err := readUpdateRecord(strings.NewReader(want))
	testutil.NoError(t, err)
	path := filepath.Join(t.TempDir(), "record")
	file, err := os.Create(path)
	testutil.NoError(t, err)
	testutil.NoError(t, writeUpdateRecord(file, *record))
	got, err := os.ReadFile(path)
	if err != nil || string(got) != want+"\n" {
		t.Fatalf("encoded record = %q, %v; want %q", got, err, want+"\n")
	}
	suffix := ""
	if runtime.GOOS == "windows" {
		suffix = ".exe"
	}
	if record.candidate() != "candidate-"+nonce+suffix || record.previous() != "previous-"+nonce+suffix {
		t.Fatalf("record paths = %q, %q", record.candidate(), record.previous())
	}
}

func TestUpdateRecordValidation(t *testing.T) {
	const nonce = "0123456789abcdef0123456789abcdef"
	fixture := updateRecordFixture(nonce, "v0.3.1", 0, 1, 0, 2)
	for _, tc := range []struct {
		name  string
		data  string
		valid bool
	}{
		{"valid", fixture, true},
		{"distinct volume", updateRecordFixture(nonce, "v0.3.1", 0, 1, 1, 1), true},
		{"invalid hex", updateRecordFixture("g"+nonce[1:], "v0.3.1", 0, 1, 0, 2), false},
		{"uppercase nonce", updateRecordFixture(strings.ToUpper(nonce), "v0.3.1", 0, 1, 0, 2), false},
		{"short nonce", updateRecordFixture(nonce[:30], "v0.3.1", 0, 1, 0, 2), false},
		{"invalid version", updateRecordFixture(nonce, "not-a-version", 0, 1, 0, 2), false},
		{"zero old identity", updateRecordFixture(nonce, "v0.3.1", 0, 0, 0, 2), false},
		{"zero new identity", updateRecordFixture(nonce, "v0.3.1", 0, 1, 0, 0), false},
		{"same identity", updateRecordFixture(nonce, "v0.3.1", 0, 1, 0, 1), false},
		{"malformed json", `{`, false},
		{"duplicate identity", strings.Replace(fixture, `"inode":1`, `"inode":1,"INODE":2`, 1), false},
		{"unknown field", strings.Replace(fixture, "{", `{"state":1,`, 1), false},
		{"over budget", fixture + strings.Repeat(" ", maxRecordBytes-len(fixture)+1), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := readUpdateRecord(strings.NewReader(tc.data))
			if (err == nil) != tc.valid {
				t.Fatalf("readUpdateRecord() error = %v, want valid = %v", err, tc.valid)
			}
		})
	}
}
