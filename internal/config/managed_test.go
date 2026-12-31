package config

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/Ha1baraA1/open-remote-mcp/internal/testutil"
)

func validManaged() ManagedConfig {
	return ManagedConfig{Workspace: "/home/alice/dev", Files: FilesConfig{AllowedRoots: []string{"/srv/data", "/home/alice/dev"}}}
}

func TestManagedNormalizeAndHash(t *testing.T) {
	a := validManaged()
	a.Files.DenyNames = []string{".git", ".env", ".git"}
	b := validManaged()
	b.Files.AllowedRoots = []string{"/home/alice/dev/", "/srv/data"}
	b.Files.DenyNames = []string{".env", ".git"}
	b.Terminal.LoginEnv = new(bool)
	*b.Terminal.LoginEnv = true
	b.Search.Engine = "auto"
	if a.Hash() == "" || a.Hash() != b.Hash() {
		t.Fatalf("equivalent configurations hash differently: %q %q", a.Hash(), b.Hash())
	}
	n := a.Normalize()
	if n.Terminal.Env == nil || n.Files.DenyPaths == nil || !n.Terminal.LoginEnvEnabled() || n.Search.Engine != SearchEngineAuto {
		t.Fatalf("defaults were not applied: %+v", n)
	}
	b.Terminal.LoginEnv = new(bool)
	testutil.Require(t, a.Hash() != b.Hash(), "login_env change did not alter the hash")
	win := ManagedConfig{Workspace: "c:/Users/Alice/dev", Files: FilesConfig{DenyNames: []string{"Secrets", "secrets"}}}.Normalize()
	testutil.Requiref(t, win.Workspace == `C:\Users\Alice\dev` && len(win.Files.DenyNames) == 1, "windows normalization: %+v", win)
}

func TestWindowsListNormalizationAndValidation(t *testing.T) {
	withDuplicates := ManagedConfig{
		Workspace: `C:\work`,
		Files: FilesConfig{
			AllowedRoots: []string{`C:\work\A`, `C:\work\B`, `c:\work\a`},
			DenyNames:    []string{".Env", ".Git", ".env", "Secret", "ſecret"},
		},
	}
	normalized := withDuplicates.Normalize()
	if !slices.Equal(normalized.Files.AllowedRoots, []string{`C:\work\A`, `C:\work\B`}) ||
		!slices.Equal(normalized.Files.DenyNames, []string{".Env", ".Git", "Secret"}) {
		t.Fatalf("incorrectly normalized lists: %+v", normalized.Files)
	}
	var verr ValidationError
	if err := withDuplicates.Validate(); !errors.As(err, &verr) {
		t.Fatalf("accepted duplicate Windows entries: %v", err)
	}
	for _, field := range []string{"files.allowed_roots", "files.deny_names"} {
		if !slices.ContainsFunc(verr, func(e FieldError) bool { return e.Field == field && e.Code == CodeDuplicate }) {
			t.Errorf("missing duplicate error for %s: %v", field, verr)
		}
	}
	testutil.Require(t, withDuplicates.Hash() == normalized.Hash(), "duplicates changed the canonical hash")
	reordered := withDuplicates.Clone()
	slices.Reverse(reordered.Files.AllowedRoots)
	slices.Reverse(reordered.Files.DenyNames)
	testutil.Require(t, withDuplicates.Hash() == reordered.Hash(), "entry order changed the canonical hash")
	linux := ManagedConfig{Workspace: "/work", Files: FilesConfig{DenyNames: []string{".Env", ".Git", ".env"}}}
	if err := linux.Validate(); err != nil || len(linux.Normalize().Files.DenyNames) != 3 {
		t.Fatalf("Linux names must remain case-sensitive: %v", err)
	}
}

func TestManagedValidate(t *testing.T) {
	testutil.NoError(t, validManaged().Validate())
	for name, mutate := range map[string]func(*ManagedConfig){
		"missing workspace": func(m *ManagedConfig) { m.Workspace = "" },
		"relative root":     func(m *ManagedConfig) { m.Files.AllowedRoots = []string{"data"} },
		"mixed platform":    func(m *ManagedConfig) { m.Files.DenyPaths = []string{`C:\secret`} },
		"path as deny name": func(m *ManagedConfig) { m.Files.DenyNames = []string{"a/b"} },
		"duplicate paths":   func(m *ManagedConfig) { m.Files.ReadonlyPaths = []string{"/a", "/a/"} },
		"rg with ignore rule": func(m *ManagedConfig) {
			m.Search = SearchConfig{Engine: SearchEngineRG, IgnoreRules: []SearchIgnoreRule{{Path: "x", Mode: SearchIgnoreSkip}}}
		},
		"rg with ignore file": func(m *ManagedConfig) {
			m.Search = SearchConfig{Engine: SearchEngineRG, IgnoreFiles: []SearchIgnoreFile{{Root: "/work", File: ".appignore"}}}
		},
		"relative shell":        func(m *ManagedConfig) { m.Terminal.Shell = "bash" },
		"reserved env":          func(m *ManagedConfig) { m.Terminal.Env = map[string]string{"REMOTE_MCP_X": "1"} },
		"bad env name":          func(m *ManagedConfig) { m.Terminal.Env = map[string]string{"A=B": "1"} },
		"bad reference":         func(m *ManagedConfig) { m.Terminal.Env = map[string]string{"A": "${env:REMOTE_MCP_TOKEN}"} },
		"unterminated ref":      func(m *ManagedConfig) { m.Terminal.Env = map[string]string{"A": "${env:HOME"} },
		"too many entries":      func(m *ManagedConfig) { m.Files.DenyNames = manyNames(MaxManagedList + 1) },
		"exceeds canonical cap": func(m *ManagedConfig) { m.Terminal.Env = bigEnv() },
	} {
		m := validManaged()
		mutate(&m)
		var verr ValidationError
		if err := m.Validate(); !errors.As(err, &verr) || len(verr) == 0 {
			t.Errorf("%s: accepted (%v)", name, err)
		}
	}
}

func manyNames(n int) []string {
	names := make([]string, n)
	for i := range names {
		names[i] = "n" + strings.Repeat("x", i%7) + string(rune('a'+i%26)) + string(rune('A'+i/26%26)) + string(rune('0'+i/676))
	}
	return names
}

func bigEnv() map[string]string {
	env := map[string]string{}
	for i := 0; i < 20; i++ {
		env["V"+string(rune('A'+i))] = strings.Repeat("x", MaxEnvValueBytes)
	}
	return env
}

func TestEnvRefsAndFields(t *testing.T) {
	m := validManaged()
	m.Terminal.Env = map[string]string{"PATH_EXTRA": "/opt/bin:${env:HOME}/bin", "TOKEN": "${env:GH_TOKEN}"}
	testutil.NoError(t, m.Validate())
	if got := strings.Join(m.EnvRefNames(), ","); got != "GH_TOKEN,HOME" {
		t.Fatalf("refs %q", got)
	}
	out, err := ExpandEnvRefs("a-${env:X}-${env:MISSING}-b", func(name string) (string, bool) {
		if name == "X" {
			return "1", true
		}
		return "", false
	})
	testutil.Requiref(t, err == nil && out == "a-1--b", "%q %v", out, err)
	if _, err := ExpandEnvRefs("${env:bad name}", nil); err == nil {
		t.Fatal("accepted a malformed reference")
	}
	if used := strings.Join(validManaged().UsedFields(), ","); used != "files.allowed_roots,workspace" {
		t.Fatalf("used fields %q", used)
	}
	raw := []byte(`{"workspace":"/w","files":{"deny_names":[]},"terminal":{"shell":""}}`)
	if got := strings.Join(PresentFields(raw), ","); got != "files.deny_names,terminal.shell,workspace" {
		t.Fatalf("present fields %q", got)
	}
	stripped := m.WithoutFields([]string{"terminal.env"})
	testutil.Requiref(t, len(stripped.Terminal.Env) == 0 && len(stripped.Files.AllowedRoots) == 2, "WithoutFields: %+v", stripped)
	if _, err := DecodeManaged([]byte(`{"workspace":"/w","unknown":1}`)); err == nil {
		t.Fatal("accepted an unknown field")
	}
	if _, err := DecodeManaged([]byte(`{"workspace":"/w"} {}`)); err == nil {
		t.Fatal("accepted trailing JSON")
	}
	if _, err := DecodeManaged([]byte(`{"workspace":"/w","terminal":{"SHELL":"","shell":"/bin/sh"}}`)); err == nil {
		t.Fatal("accepted a case-folded duplicate")
	}
}

func TestLocalRestrictions(t *testing.T) {
	r := &LocalRestrictions{
		RootBoundaries: []string{"/home/alice/dev"}, DenyNames: []string{".env"}, DenyPaths: []string{"/home/alice/dev/secrets"},
		ReadonlyPaths: []string{"/srv/data"}, DenyTools: []string{"run_command"}, Shells: []string{"/bin/bash"},
	}
	testutil.NoError(t, r.Validate(false))
	testutil.Require(t, (&LocalRestrictions{DenyTools: []string{"ping"}}).Validate(false) != nil, "accepted an unknown deny tool")
	m := ManagedConfig{Workspace: "/home/alice/dev/app", Files: FilesConfig{AllowedRoots: []string{"/home/alice/dev/app"}, DenyNames: []string{".git"}}, Terminal: TerminalConfig{Shell: "/bin/bash"}}
	testutil.NoError(t, r.CheckManaged(m))
	m.Files.AllowedRoots = []string{"/srv/data"}
	m.Terminal.Shell = "/usr/bin/zsh"
	var verr ValidationError
	if err := r.CheckManaged(m); !errors.As(err, &verr) || len(verr) != 2 {
		t.Fatalf("violations: %v", err)
	}
	files := EffectiveFiles(m.Files, r, false)
	if strings.Join(files.DenyNames, ",") != ".env,.git" || len(files.DenyPaths) != 1 || len(files.ReadonlyPaths) != 1 {
		t.Fatalf("union: %+v", files)
	}
	if (*LocalRestrictions)(nil).CheckManaged(m) != nil || !(*LocalRestrictions)(nil).ShellAllowed("/x") || r.ShellAllowed("/usr/bin/zsh") {
		t.Fatal("unexpected shell policy")
	}
}

func TestShellRestrictionsUseAgentPlatform(t *testing.T) {
	windows := &LocalRestrictions{Shells: []string{`C:\Program Files\PowerShell\pwsh.exe`}}
	path := `c:/program files/powershell/PWSH.EXE`
	if !windows.ShellAllowedForPlatform(path, true) || windows.ShellAllowedForPlatform(path, false) {
		t.Fatal("shell allowlist did not use the Agent platform")
	}
	if !ShellPathEqual(windows.Shells[0], path, true) || ShellPathEqual(windows.Shells[0], path, false) {
		t.Fatal("shell path comparison did not use the Agent platform")
	}
	managed := ManagedConfig{Workspace: `C:\work`, Terminal: TerminalConfig{Shell: path}}
	if err := windows.CheckManaged(managed); err != nil {
		t.Fatalf("Windows shell rejected: %v", err)
	}
	linux := &LocalRestrictions{Shells: []string{"/usr/bin/Bash"}}
	testutil.Require(t, !linux.ShellAllowedForPlatform("/usr/bin/bash", false), "Linux shell comparison ignored case")
}

func TestDarwinCaseFoldingPreservesAgnosticHash(t *testing.T) {
	withFoldDuplicates := ManagedConfig{
		Workspace: "/Users/alice/dev",
		Files: FilesConfig{
			AllowedRoots:  []string{"/Users/alice/dev", "/users/ALICE/DEV"},
			DenyNames:     []string{".env", ".ENV"},
			DenyPaths:     []string{"/Users/alice/dev/Keys", "/Users/alice/dev/keys"},
			ReadonlyPaths: []string{"/Users/alice/dev/ſhare", "/Users/alice/dev/Share"},
		},
	}
	// Normalize and Hash must remain platform-agnostic so Hub and Darwin Agent agree on ContentHash.
	normalized := withFoldDuplicates.Normalize()
	if len(normalized.Files.AllowedRoots) != 2 || len(normalized.Files.DenyNames) != 2 {
		t.Fatalf("Normalize folded POSIX entries without platform: %+v", normalized.Files)
	}
	testutil.NoError(t, ValidateManagedForPlatform(withFoldDuplicates, "linux"))

	var verr ValidationError
	if err := ValidateManagedForPlatform(withFoldDuplicates, "darwin"); !errors.As(err, &verr) {
		t.Fatalf("darwin accepted case-folded duplicate entries: %v", err)
	}
	for _, field := range []string{"files.allowed_roots", "files.deny_names", "files.deny_paths", "files.readonly_paths"} {
		if !slices.ContainsFunc(verr, func(e FieldError) bool { return e.Field == field && e.Code == CodeDuplicate }) {
			t.Errorf("missing duplicate error for %s: %v", field, verr)
		}
	}

	restrictions := &LocalRestrictions{
		RootBoundaries: []string{"/Users/Alice/Projects"},
		Shells:         []string{"/BIN/ZSH"},
	}
	validDarwin := ManagedConfig{
		Workspace: "/users/alice/projects/app",
		Files:     FilesConfig{AllowedRoots: []string{"/users/alice/PROJECTS/app"}},
		Terminal:  TerminalConfig{Shell: "/bin/zsh"},
	}
	testutil.NoError(t, ValidateManagedForPlatform(validDarwin, "darwin"))
	testutil.NoError(t, restrictions.CheckManagedForPlatform(validDarwin, "darwin"))
	if err := restrictions.CheckManagedForPlatform(validDarwin, "linux"); !errors.As(err, &verr) || len(verr) != 3 {
		t.Fatalf("linux CheckManagedForPlatform folded case: %v", err)
	}
}

func TestValidateHostBoundariesAndIsolation(t *testing.T) {
	home := t.TempDir()
	dev, other, ctl := filepath.Join(home, "dev"), filepath.Join(home, "other"), filepath.Join(home, ".config")
	for _, dir := range []string{dev, other, ctl} {
		testutil.NoError(t, os.MkdirAll(dir, 0700))
	}
	m := ManagedConfig{Workspace: dev}
	r := &LocalRestrictions{RootBoundaries: []string{dev}}
	testutil.NoError(t, ValidateHost(m, r, HostIsolation{Isolated: []string{filepath.Join(ctl, "agent.json")}}))
	m.Files.AllowedRoots = []string{dev, other}
	var verr ValidationError
	if err := ValidateHost(m, r, HostIsolation{}); !errors.As(err, &verr) || verr[0].Code != CodeOutsideBoundary {
		t.Fatalf("boundary: %v", err)
	}
	m.Files.AllowedRoots = []string{home}
	if err := ValidateHost(m, nil, HostIsolation{Isolated: []string{filepath.Join(ctl, "agent.json")}}); !errors.As(err, &verr) || verr[0].Code != CodeIsolatedPath {
		t.Fatalf("isolation: %v", err)
	}
	m.Workspace = filepath.Join(home, "missing")
	if err := ValidateHost(m, nil, HostIsolation{}); !errors.As(err, &verr) || verr[0].Code != CodeNotDirectory {
		t.Fatalf("workspace: %v", err)
	}
}

func TestValidateHostRejectsUnresolvableIsolatedPaths(t *testing.T) {
	home := t.TempDir()
	workspace := filepath.Join(home, "workspace")
	testutil.NoError(t, os.Mkdir(workspace, 0700))
	regular := filepath.Join(home, "regular")
	testutil.NoError(t, os.WriteFile(regular, nil, 0600))
	m := ManagedConfig{Workspace: workspace}
	if err := ValidateHost(m, nil, HostIsolation{Isolated: []string{filepath.Join(home, "new", "state.json")}}); err != nil {
		t.Fatalf("missing state path should be allowed: %v", err)
	}
	for name, path := range map[string]string{
		"relative":             "relative/agent.json",
		"non-directory parent": filepath.Join(regular, "agent.json"),
	} {
		t.Run(name, func(t *testing.T) {
			var verr ValidationError
			if err := ValidateHost(m, nil, HostIsolation{Isolated: []string{path}}); !errors.As(err, &verr) || len(verr) != 1 || verr[0].Code != CodeIsolatedPath {
				t.Fatalf("unresolvable path accepted: %v", err)
			}
		})
	}
	t.Run("dangling symlink", func(t *testing.T) {
		link := filepath.Join(home, "control-link")
		if err := os.Symlink(filepath.Join(workspace, "future"), link); err != nil {
			t.Skipf("symlinks unavailable: %v", err)
		}
		for _, path := range []string{link, filepath.Join(link, "state.json")} {
			var verr ValidationError
			if err := ValidateHost(m, nil, HostIsolation{Isolated: []string{path}}); !errors.As(err, &verr) || len(verr) != 1 || verr[0].Code != CodeIsolatedPath {
				t.Fatalf("dangling symlink %q accepted: %v", path, err)
			}
		}
	})
}

func TestRedactor(t *testing.T) {
	r, err := NewRedactor(RedactionConfig{ExtraKeys: []string{"Cookie"}, ExtraPatterns: []string{`corp-[0-9]{6}`}})
	testutil.NoError(t, err)
	for _, key := range []string{"GITHUB_TOKEN", "db_password", "ApiKey", "OAUTH_X", "my_cookie"} {
		if !r.SensitiveKey(key) {
			t.Errorf("%s was not sensitive", key)
		}
	}
	testutil.Require(t, !r.SensitiveKey("EDITOR") && !BuiltinRedactor().SensitiveKey("my_cookie"), "unexpected sensitive key")
	text := "a ghp_" + strings.Repeat("x", 30) + " b corp-123456 c AKIA" + strings.Repeat("A", 16)
	if got := r.Scrub(text); strings.Contains(got, "ghp_") || strings.Contains(got, "corp-") || strings.Contains(got, "AKIA") {
		t.Fatalf("scrub left credentials: %q", got)
	}
	testutil.Require(t, r.SensitiveText("-----BEGIN RSA PRIVATE KEY-----") && !r.SensitiveText("plain text"), "text detection")
	if _, err := NewRedactor(RedactionConfig{ExtraPatterns: []string{"("}}); err == nil {
		t.Fatal("accepted an invalid pattern")
	}
}
