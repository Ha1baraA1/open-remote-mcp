package config

import (
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/Ha1baraA1/open-remote-mcp/internal/device"
)

// Change is one difference between two configurations. Environment values
// never appear: a changed value is reported as changed without either side.
type Change struct {
	Field  string `json:"field"`
	Op     string `json:"op"`
	Before any    `json:"before,omitempty"`
	After  any    `json:"after,omitempty"`
}

func listChanges(field string, before, after []string, fold bool) []Change {
	has := func(list []string, item string) bool {
		return slices.ContainsFunc(list, func(s string) bool { return s == item || fold && strings.EqualFold(s, item) })
	}
	var changes []Change
	for _, item := range before {
		if !has(after, item) {
			changes = append(changes, Change{Field: field, Op: "remove", Before: item})
		}
	}
	for _, item := range after {
		if !has(before, item) {
			changes = append(changes, Change{Field: field, Op: "add", After: item})
		}
	}
	return changes
}

// Diff lists the differences from a to b in a stable order.
func Diff(a, b ReportedConfig) []Change {
	return DiffForPlatform(a, b, "")
}

// DiffForPlatform lists the differences from a to b using the named Agent OS's
// case-folding contract when platform is known.
func DiffForPlatform(a, b ReportedConfig, platform string) []Change {
	a, b = a.normalized(), b.normalized()
	sameOS := device.IsWindowsHostPath(b.Workspace) == device.IsWindowsHostPath(a.Workspace)
	caseFold := sameOS && (device.IsWindowsHostPath(b.Workspace) || device.CaseFoldPlatform(platform))
	var changes []Change
	if !ShellPathEqual(a.Workspace, b.Workspace, caseFold) {
		changes = append(changes, Change{Field: "workspace", Op: "change", Before: a.Workspace, After: b.Workspace})
	}
	changes = append(changes, listChanges("files.allowed_roots", a.Files.AllowedRoots, b.Files.AllowedRoots, caseFold)...)
	changes = append(changes, listChanges("files.deny_names", a.Files.DenyNames, b.Files.DenyNames, caseFold)...)
	changes = append(changes, listChanges("files.deny_paths", a.Files.DenyPaths, b.Files.DenyPaths, caseFold)...)
	changes = append(changes, listChanges("files.readonly_paths", a.Files.ReadonlyPaths, b.Files.ReadonlyPaths, caseFold)...)
	if !a.Search.Equal(b.Search) {
		changes = append(changes, Change{Field: "search", Op: "change", Before: a.Search, After: b.Search})
	}
	if !ShellPathEqual(a.Terminal.Shell, b.Terminal.Shell, caseFold) {
		changes = append(changes, Change{Field: "terminal.shell", Op: "change", Before: a.Terminal.Shell, After: b.Terminal.Shell})
	}
	if a.Terminal.LoginEnv != b.Terminal.LoginEnv {
		changes = append(changes, Change{Field: "terminal.login_env", Op: "change", Before: a.Terminal.LoginEnv, After: b.Terminal.LoginEnv})
	}
	names := slices.Collect(maps.Keys(a.Terminal.Env))
	names = slices.AppendSeq(names, maps.Keys(b.Terminal.Env))
	slices.Sort(names)
	for _, name := range slices.Compact(names) {
		before, had := a.Terminal.Env[name]
		after, has := b.Terminal.Env[name]
		field := "terminal.env." + name
		switch {
		case !had:
			changes = append(changes, Change{Field: field, Op: "add", After: after.Ref})
		case !has:
			changes = append(changes, Change{Field: field, Op: "remove", Before: before.Ref})
		case before != after:
			changes = append(changes, Change{Field: field, Op: "change", Before: before.Ref, After: after.Ref})
		}
	}
	return changes
}

// Equal compares two search configurations.
func (c SearchConfig) Equal(o SearchConfig) bool {
	if c.Engine == "" {
		c.Engine = SearchEngineAuto
	}
	if o.Engine == "" {
		o.Engine = SearchEngineAuto
	}
	return c.Engine == o.Engine && slices.Equal(c.IgnoreFiles, o.IgnoreFiles) && slices.Equal(c.IgnoreRules, o.IgnoreRules)
}

// Escalation is a change that gives the Agent's tools or terminal more reach.
type Escalation struct {
	Field  string `json:"field"`
	Detail string `json:"detail,omitempty"`
}

func effectiveRoots(r ReportedConfig) []string {
	if len(r.Files.AllowedRoots) > 0 {
		return r.Files.AllowedRoots
	}
	return []string{r.Workspace}
}

func coveredBy(paths []string, path string, caseFold bool) bool {
	return slices.ContainsFunc(paths, func(p string) bool { return device.PathWithinFold(p, path, caseFold) })
}

// Escalations lists what next widens relative to prev, as the Hub judges it
// before asking the user for confirmation. prev is what the Agent currently runs.
func Escalations(prev, next ReportedConfig) []Escalation {
	return EscalationsForPlatform(prev, next, "")
}

// EscalationsForPlatform lists what next widens relative to prev using the
// named Agent OS's case-folding contract when platform is known.
func EscalationsForPlatform(prev, next ReportedConfig, platform string) []Escalation {
	prev, next = prev.normalized(), next.normalized()
	sameOS := device.IsWindowsHostPath(next.Workspace) == device.IsWindowsHostPath(prev.Workspace)
	caseFold := sameOS && (device.IsWindowsHostPath(next.Workspace) || device.CaseFoldPlatform(platform))
	var out []Escalation
	prevRoots := effectiveRoots(prev)
	if !ShellPathEqual(next.Workspace, prev.Workspace, caseFold) && !coveredBy(prevRoots, next.Workspace, caseFold) {
		out = append(out, Escalation{Field: "workspace", Detail: next.Workspace})
	}
	for _, root := range effectiveRoots(next) {
		if !coveredBy(prevRoots, root, caseFold) {
			out = append(out, Escalation{Field: "files.allowed_roots", Detail: root})
		}
	}
	for _, name := range prev.Files.DenyNames {
		if !slices.ContainsFunc(next.Files.DenyNames, func(n string) bool { return n == name || caseFold && strings.EqualFold(n, name) }) {
			out = append(out, Escalation{Field: "files.deny_names", Detail: name})
		}
	}
	for _, path := range prev.Files.DenyPaths {
		if !coveredBy(next.Files.DenyPaths, path, caseFold) {
			out = append(out, Escalation{Field: "files.deny_paths", Detail: path})
		}
	}
	for _, path := range prev.Files.ReadonlyPaths {
		if !coveredBy(next.Files.ReadonlyPaths, path, caseFold) && !coveredBy(next.Files.DenyPaths, path, caseFold) {
			out = append(out, Escalation{Field: "files.readonly_paths", Detail: path})
		}
	}
	if !ShellPathEqual(next.Terminal.Shell, prev.Terminal.Shell, caseFold) {
		out = append(out, Escalation{Field: "terminal.shell", Detail: next.Terminal.Shell})
	}
	if next.Terminal.LoginEnv && !prev.Terminal.LoginEnv {
		out = append(out, Escalation{Field: "terminal.login_env"})
	}
	if !maps.Equal(prev.Terminal.Env, next.Terminal.Env) {
		out = append(out, Escalation{Field: "terminal.env", Detail: fmt.Sprintf("%d variable(s)", len(next.Terminal.Env))})
	}
	return out
}
