package executor

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/Ha1baraA1/open-remote-mcp/internal/executor/fspolicy"
	searchengine "github.com/Ha1baraA1/open-remote-mcp/internal/executor/search"
	"github.com/Ha1baraA1/open-remote-mcp/internal/hostfs"
	"github.com/Ha1baraA1/open-remote-mcp/internal/testutil"
)

func TestIndependentRootsAcrossFileTools(t *testing.T) {
	base := t.TempDir()
	workspace, external, sibling := filepath.Join(base, "workspace"), filepath.Join(base, "external"), filepath.Join(base, "sibling")
	for _, dir := range []string{workspace, external, sibling} {
		testutil.NoError(t, os.Mkdir(dir, 0755))
	}
	alias := filepath.Join(base, "external-link")
	testutil.NoError(t, os.Symlink(external, alias))
	testWrite(t, filepath.Join(workspace, "notes/source.txt"), "workspace needle\n")
	testWrite(t, filepath.Join(external, "sub/source.txt"), "external needle\n")
	testWrite(t, filepath.Join(sibling, "secret.txt"), "secret needle\n")
	e := testExecutor(t, Config{Workspace: workspace, AllowedRoots: []string{workspace, alias, external}})
	if got, want := e.ReportedAllowedRoots(), []string{workspace, external}; !reflect.DeepEqual(got, want) {
		t.Fatalf("reported roots = %q, want %q", got, want)
	}
	invoke := func(name string, args map[string]any) any {
		t.Helper()
		result := callFileTool(t, t.Context(), e, name, args)
		if result.IsError {
			t.Fatalf("%s failed: %v", name, result.Value)
		}
		return result.Value
	}
	call := func(name string, args map[string]any) map[string]any {
		t.Helper()
		return invoke(name, args).(map[string]any)
	}
	newFile := filepath.Join(external, "new/parents/file.txt")
	created := call("write_file", map[string]any{"path": filepath.Join(alias, "new/parents/file.txt"), "content": "before needle\n", "if_absent": true})
	testutil.Requiref(t, created["path"] == newFile && created["created"] == true, "write result = %+v", created)
	if b, err := os.ReadFile(newFile); err != nil || string(b) != "before needle\n" {
		t.Fatalf("created file = %q, %v", b, err)
	}
	read := call("read_file", map[string]any{"path": filepath.Join(alias, "new/parents/file.txt")})
	testutil.Requiref(t, read["path"] == newFile && read["content"] == "before needle\n", "read result = %+v", read)
	testutil.Require(t, created["file_revision"] == read["file_revision"], "reading via a root alias changed the revision")
	edit := call("edit_file", map[string]any{"path": newFile, "if_revision": read["file_revision"], "old_text": "before", "new_text": "after"})
	testutil.Requiref(t, edit["path"] == newFile && strings.Contains(edit["diff"].(string), "--- a/new/parents/file.txt"), "edit result = %+v", edit)
	info := call("get_file_info", map[string]any{"path": newFile})
	testutil.Requiref(t, info["path"] == newFile && info["type"] == "file", "info result = %+v", info)
	listing := call("list_directory", map[string]any{"path": alias, "depth": 3})
	entries := listing["entries"].([]map[string]any)
	found := map[string]bool{}
	for _, entry := range entries {
		found[entry["path"].(string)] = true
	}
	for _, path := range []string{filepath.Join(external, "sub/source.txt"), newFile} {
		if !found[path] {
			t.Errorf("list did not include %q: %+v", path, entries)
		}
	}
	files := invoke("search_files", map[string]any{"path": alias, "pattern": "sub/*.txt"}).(searchengine.FileResult).Matches
	if want := []string{filepath.Join(external, "sub/source.txt")}; !reflect.DeepEqual(files, want) {
		t.Fatalf("directory search = %q, want %q", files, want)
	}
	single := invoke("search_files", map[string]any{"path": filepath.Join(alias, "sub/source.txt"), "pattern": "sub/*.txt"}).(searchengine.FileResult).Matches
	if want := []string{filepath.Join(external, "sub/source.txt")}; !reflect.DeepEqual(single, want) {
		t.Fatalf("single-file search = %q, want %q", single, want)
	}
	rows := invoke("search_content", map[string]any{"path": alias, "pattern": "needle", "glob": "sub/*.txt"}).(searchengine.ContentResult).Matches
	if len(rows) != 1 || rows[0].Path != filepath.Join(external, "sub/source.txt") || rows[0].Text != "external needle" {
		t.Fatalf("content search = %+v", rows)
	}
	excluded := invoke("search_content", map[string]any{"path": filepath.Join(alias, "sub/source.txt"), "pattern": "needle", "glob": "!sub/**"}).(searchengine.ContentResult).Matches
	testutil.Requiref(t, len(excluded) == 0, "single-file negative glob = %+v", excluded)
	move := call("move_file", map[string]any{"source": "notes/source.txt", "destination": filepath.Join(alias, "sub/moved.txt")})
	if move["source"] != filepath.Join(workspace, "notes/source.txt") || move["destination"] != filepath.Join(external, "sub/moved.txt") {
		t.Fatalf("move result = %+v", move)
	}
	move = call("move_file", map[string]any{"source": newFile, "destination": "notes/from-external.txt"})
	testutil.Requiref(t, move["source"] == newFile && move["destination"] == filepath.Join(workspace, "notes/from-external.txt"), "reverse move result = %+v", move)
	result := callFileTool(t, t.Context(), e, "read_file", map[string]any{"path": filepath.Join(sibling, "secret.txt")})
	testutil.Requiref(t, result.IsError, "unlisted sibling was read: %+v", result)
	result = callFileTool(t, t.Context(), e, "read_file", map[string]any{"path": "../external/sub/source.txt"})
	testutil.Requiref(t, result.IsError, "relative path escaped workspace: %+v", result)
}

func TestExternalRootRejectsLinksAndProtectedPaths(t *testing.T) {
	base := t.TempDir()
	workspace, external, sibling := filepath.Join(base, "workspace"), filepath.Join(base, "external"), filepath.Join(base, "sibling")
	for _, dir := range []string{workspace, external, sibling} {
		testutil.NoError(t, os.Mkdir(dir, 0755))
	}
	protected := filepath.Join(external, "protected", "secret.txt")
	testWrite(t, protected, "secret\n")
	testWrite(t, filepath.Join(sibling, "secret.txt"), "outside\n")
	testutil.NoError(t, os.Symlink(sibling, filepath.Join(external, "escape")))
	testutil.NoError(t, os.Link(protected, filepath.Join(external, "hardlink.txt")))
	e := testExecutor(t, Config{Workspace: workspace, AllowedRoots: []string{external}, DenyNames: []string{"private"}, DenyPaths: []string{protected}})
	for _, name := range []string{"protected/secret.txt", "hardlink.txt", "escape/secret.txt", "private/secret.txt"} {
		result := callFileTool(t, t.Context(), e, "read_file", map[string]any{"path": filepath.Join(external, name)})
		if !result.IsError {
			t.Errorf("read %q succeeded: %+v", name, result)
		}
	}
	for _, name := range []string{"protected/secret.txt", "escape/new/file.txt", "private/new/file.txt"} {
		result := callFileTool(t, t.Context(), e, "write_file", map[string]any{"path": filepath.Join(external, name), "content": "changed", "if_absent": true})
		if !result.IsError {
			t.Errorf("write %q succeeded: %+v", name, result)
		}
	}
	if b, err := os.ReadFile(protected); err != nil || string(b) != "secret\n" {
		t.Fatalf("protected file changed = %q, %v", b, err)
	}
	if _, err := os.Stat(filepath.Join(sibling, "new")); !os.IsNotExist(err) {
		t.Fatalf("created escaped parent: %v", err)
	}
}

func TestWalkDoesNotFollowConfiguredRootAlias(t *testing.T) {
	base := t.TempDir()
	workspace, parent, target := filepath.Join(base, "workspace"), filepath.Join(base, "parent"), filepath.Join(base, "target")
	for _, dir := range []string{workspace, parent, target} {
		testutil.NoError(t, os.Mkdir(dir, 0755))
	}
	testWrite(t, filepath.Join(parent, "ordinary.txt"), "parent\n")
	testWrite(t, filepath.Join(target, "visible.txt"), "target needle\n")
	alias := filepath.Join(parent, "configured-link")
	testutil.NoError(t, os.Symlink(target, alias))
	e := testExecutor(t, Config{Workspace: workspace, AllowedRoots: []string{parent, alias}})
	listing := callFileTool(t, t.Context(), e, "list_directory", map[string]any{"path": parent, "depth": 2})
	testutil.Requiref(t, !listing.IsError, "list failed: %+v", listing)
	entries := listing.Value.(map[string]any)["entries"].([]map[string]any)
	testutil.Requiref(t, len(entries) == 1 && entries[0]["path"] == filepath.Join(parent, "ordinary.txt"), "listing followed a root alias: %+v", entries)
	read := callFileTool(t, t.Context(), e, "read_file", map[string]any{"path": filepath.Join(alias, "visible.txt")})
	if read.IsError || read.Value.(map[string]any)["path"] != filepath.Join(target, "visible.txt") {
		t.Fatalf("direct root alias read failed: %+v", read)
	}
	search := callFileTool(t, t.Context(), e, "search_files", map[string]any{"path": alias, "pattern": "*.txt"})
	if search.IsError || !reflect.DeepEqual(search.Value.(searchengine.FileResult).Matches, []string{filepath.Join(target, "visible.txt")}) {
		t.Fatalf("direct root alias search failed: %+v", search)
	}
}

func TestWalkSkipsEntriesFromReplacedParent(t *testing.T) {
	base := t.TempDir()
	workspace := filepath.Join(base, "workspace")
	parent := filepath.Join(workspace, "sub")
	testWrite(t, filepath.Join(parent, "victim.txt"), "old")
	e := testExecutor(t, Config{Workspace: workspace})
	s := e.acquire()
	defer e.release(s)

	replaced := false
	state, err := s.walk(t.Context(), ".", 2, func(path fspolicy.Path, info hostfs.FileMeta) (bool, error) {
		if path.Display == parent && !replaced {
			if err := os.Rename(parent, filepath.Join(base, "moved")); err != nil {
				return false, err
			}
			if err := os.Mkdir(parent, 0755); err != nil {
				return false, err
			}
			if err := os.WriteFile(filepath.Join(parent, "victim.txt"), []byte("new"), 0600); err != nil {
				return false, err
			}
			replaced = true
		} else if path.Display == filepath.Join(parent, "victim.txt") && info.IsRegular {
			t.Error("walk listed an entry from the replaced parent")
		}
		return false, nil
	})
	testutil.NoError(t, err)
	testutil.Requiref(t, replaced && state.skipped != 0, "replacement was not skipped: replaced=%v, state=%+v", replaced, state)
}

func TestWalkRechecksProtectedPathsAfterRetargeting(t *testing.T) {
	for _, tc := range []struct {
		name       string
		victimName string
		directory  bool
		depth      int
	}{
		{name: "file", victimName: "victim.txt", depth: 2},
		{name: "directory", victimName: "victim", directory: true, depth: 3},
	} {
		t.Run(tc.name, func(t *testing.T) {
			base := t.TempDir()
			workspace := filepath.Join(base, "workspace")
			victim := filepath.Join(workspace, "sub", tc.victimName)
			initial := filepath.Join(base, "initial")
			protected := filepath.Join(base, "protected")
			if tc.directory {
				testWrite(t, filepath.Join(victim, "secret.txt"), "secret")
				testutil.NoError(t, os.Mkdir(initial, 0755))
			} else {
				testWrite(t, victim, "secret")
				testWrite(t, initial, "initial")
			}
			testutil.NoError(t, os.Symlink(initial, protected))
			e := testExecutor(t, Config{Workspace: workspace, DenyPaths: []string{protected}})
			s := e.acquire()
			defer e.release(s)

			retargeted, sawVictim := false, false
			state, err := s.walk(t.Context(), ".", tc.depth, func(path fspolicy.Path, _ hostfs.FileMeta) (bool, error) {
				switch path.Display {
				case filepath.Join(workspace, "sub"):
					if err := os.Remove(protected); err != nil {
						return false, err
					}
					if err := os.Symlink(victim, protected); err != nil {
						return false, err
					}
					retargeted = true
				case victim, filepath.Join(victim, "secret.txt"):
					sawVictim = true
				}
				return false, nil
			})
			testutil.NoError(t, err)
			if !retargeted || sawVictim || state.skipped != 1 {
				t.Fatalf("retargeted protected path was exposed: retargeted=%v, sawVictim=%v, state=%+v", retargeted, sawVictim, state)
			}
		})
	}
}

func TestListReachesNestedRootThroughDeniedDirectory(t *testing.T) {
	workspace := t.TempDir()
	nested := filepath.Join(workspace, "denied", "allowed")
	testWrite(t, filepath.Join(nested, "allowed.txt"), "allowed")
	testWrite(t, filepath.Join(workspace, "denied", "hidden.txt"), "hidden")
	e := testExecutor(t, Config{Workspace: workspace, AllowedRoots: []string{workspace, nested}, DenyNames: []string{"denied"}})
	result := callFileTool(t, t.Context(), e, "list_directory", map[string]any{"path": ".", "depth": 3})
	if result.IsError {
		t.Fatal(result.Value)
	}
	entries := result.Value.(map[string]any)["entries"].([]map[string]any)
	if len(entries) != 2 || entries[0]["path"] != nested || entries[1]["path"] != filepath.Join(nested, "allowed.txt") {
		t.Fatalf("unexpected listing through denied directory: %v", entries)
	}
}
