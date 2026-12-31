//go:build linux || windows || darwin

package search

import (
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/Ha1baraA1/open-remote-mcp/internal/executor/fspolicy"
	"github.com/Ha1baraA1/open-remote-mcp/internal/hostfs"
	"github.com/Ha1baraA1/open-remote-mcp/internal/testutil"
)

type nativeTestDirEntry string

func (e nativeTestDirEntry) Name() string               { return string(e) }
func (e nativeTestDirEntry) IsDir() bool                { return false }
func (e nativeTestDirEntry) Type() fs.FileMode          { return 0 }
func (e nativeTestDirEntry) Info() (fs.FileInfo, error) { return nil, nil }

type nativeTestDirPage struct {
	entries []os.DirEntry
	err     error
}

type nativeTestDirReader struct {
	pages []nativeTestDirPage
	calls []int
}

func (r *nativeTestDirReader) ReadDir(n int) ([]os.DirEntry, error) {
	r.calls = append(r.calls, n)
	if len(r.pages) == 0 {
		return nil, io.EOF
	}
	page := r.pages[0]
	r.pages = r.pages[1:]
	return page.entries, page.err
}

func nativeTestEntries(names ...string) []os.DirEntry {
	entries := make([]os.DirEntry, len(names))
	for i, name := range names {
		entries[i] = nativeTestDirEntry(name)
	}
	return entries
}

func TestReadNativeDirFirst(t *testing.T) {
	readErr := errors.New("directory read failed")
	full := make([]os.DirEntry, nativeDirBatchSize)
	for i := range full {
		full[i] = nativeTestDirEntry("entry")
	}
	for _, tc := range []struct {
		name           string
		needIgnores    bool
		pages          []nativeTestDirPage
		wantCalls      []int
		wantEntries    int
		wantErr        error
		wantCandidates *[3]bool
	}{
		{
			name: "complete small directory", needIgnores: true,
			pages:     []nativeTestDirPage{{entries: nativeTestEntries("a", ".ignore", ".gitignore")}, {err: io.EOF}},
			wantCalls: []int{nativeDirBatchSize, 1}, wantEntries: 3, wantErr: io.EOF,
			wantCandidates: &[3]bool{false, true, true},
		},
		{
			name: "empty directory", needIgnores: true,
			pages: []nativeTestDirPage{{err: io.EOF}}, wantCalls: []int{nativeDirBatchSize},
			wantErr: io.EOF, wantCandidates: &[3]bool{},
		},
		{
			name: "entries with EOF", needIgnores: true,
			pages:     []nativeTestDirPage{{entries: nativeTestEntries(".rgignore"), err: io.EOF}},
			wantCalls: []int{nativeDirBatchSize}, wantEntries: 1, wantErr: io.EOF,
			wantCandidates: &[3]bool{true, false, false},
		},
		{
			name: "full batch stays bounded", needIgnores: true,
			pages: []nativeTestDirPage{{entries: full}}, wantCalls: []int{nativeDirBatchSize},
			wantEntries: nativeDirBatchSize,
		},
		{
			name: "short read is not EOF", needIgnores: true,
			pages:     []nativeTestDirPage{{entries: nativeTestEntries("a")}, {entries: nativeTestEntries("b")}},
			wantCalls: []int{nativeDirBatchSize, 1}, wantEntries: 2,
		},
		{
			name: "initial error remains unknown", needIgnores: true,
			pages:     []nativeTestDirPage{{entries: nativeTestEntries("a"), err: readErr}},
			wantCalls: []int{nativeDirBatchSize}, wantEntries: 1, wantErr: readErr,
		},
		{
			name: "probe error remains unknown", needIgnores: true,
			pages:     []nativeTestDirPage{{entries: nativeTestEntries("a")}, {entries: nativeTestEntries("b"), err: readErr}},
			wantCalls: []int{nativeDirBatchSize, 1}, wantEntries: 2, wantErr: readErr,
		},
		{
			name: "ignore disabled", needIgnores: false,
			pages:     []nativeTestDirPage{{entries: nativeTestEntries("a")}},
			wantCalls: []int{nativeDirBatchSize}, wantEntries: 1,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			reader := &nativeTestDirReader{pages: tc.pages}
			entries, err, candidates := readNativeDirFirst(reader, tc.needIgnores)
			if !reflect.DeepEqual(reader.calls, tc.wantCalls) || len(entries) != tc.wantEntries ||
				!errors.Is(err, tc.wantErr) || !reflect.DeepEqual(candidates, tc.wantCandidates) {
				t.Fatalf("calls=%v entries=%d err=%v candidates=%v; want calls=%v entries=%d err=%v candidates=%v",
					reader.calls, len(entries), err, candidates, tc.wantCalls, tc.wantEntries, tc.wantErr, tc.wantCandidates)
			}
		})
	}
}

func TestNativeIgnoreCandidatesCase(t *testing.T) {
	candidates := nativeIgnoreCandidates(nativeTestEntries(".GITIGNORE"))
	if candidates[2] != globCaseInsensitive() {
		t.Fatalf("case-insensitive candidate = %v, want %v", candidates[2], globCaseInsensitive())
	}
}

func TestIgnoreStackCandidateFiles(t *testing.T) {
	root := t.TempDir()
	for name, contents := range map[string]string{
		".rgignore":  "rg-only\n!shared\n",
		".ignore":    "ignore-only\nshared\n",
		".gitignore": "git-only\nshared\n",
	} {
		testutil.NoError(t, os.WriteFile(filepath.Join(root, name), []byte(contents), 0600))
	}
	p, err := fspolicy.New(fspolicy.Config{Workspace: root})
	testutil.NoError(t, err)
	defer p.Close()
	rootPath, err := p.Resolve(".")
	testutil.NoError(t, err)
	dir, err := hostfs.OpenDirResolved(root)
	testutil.NoError(t, err)
	defer dir.Close()
	for _, tc := range []struct {
		name       string
		candidates *[3]bool
		want       [4]bool
	}{
		{"unknown", nil, [4]bool{true, true, true, false}},
		{"all", &[3]bool{true, true, true}, [4]bool{true, true, true, false}},
		{"none", &[3]bool{}, [4]bool{}},
		{"rgignore", &[3]bool{true, false, false}, [4]bool{true, false, false, false}},
		{"ignore", &[3]bool{false, true, false}, [4]bool{false, true, false, true}},
		{"gitignore", &[3]bool{false, false, true}, [4]bool{false, false, true, true}},
		{"ignore-and-gitignore", &[3]bool{false, true, true}, [4]bool{false, true, true, true}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			stack := newIgnoreStack()
			pushed := stack.pushDirWithCandidates(dir, rootPath, "", p, p.SnapshotProtected(), tc.candidates)
			if want := tc.name != "none"; pushed != want {
				t.Fatalf("pushed = %v, want %v", pushed, want)
			}
			for i, name := range []string{"rg-only", "ignore-only", "git-only", "shared"} {
				if got := stack.isIgnored(name, name, false); got != tc.want[i] {
					t.Errorf("%s: ignored = %v, want %v", name, got, tc.want[i])
				}
			}
		})
	}
}
