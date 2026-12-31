package proto

import (
	"errors"
	"reflect"
	"strings"
	"testing"

	"github.com/Ha1baraA1/open-remote-mcp/internal/config"
	"github.com/Ha1baraA1/open-remote-mcp/internal/device"
	"github.com/Ha1baraA1/open-remote-mcp/internal/testutil"
)

func validReport() AgentConfigReport {
	cfg := config.ManagedConfig{Workspace: "/home/a"}
	return AgentConfigReport{
		Capabilities: AgentCapabilities{
			ConfigSchema: config.ManagedSchema, ManagedFields: config.ManagedFields(),
			Shells: []device.Shell{{Path: "/bin/sh", Family: "posix", Source: "login", Auto: true, Supported: true}},
		},
		State: AgentConfigState{ManagedState: ManagedAbsent, ContentHash: cfg.Hash(), Effective: cfg.Report()},
	}
}

func TestAgentConfigReportValidation(t *testing.T) {
	testutil.Require(t, validReport().Valid(), "a valid report was rejected")
	for name, mutate := range map[string]func(*AgentConfigReport){
		"unknown state":          func(r *AgentConfigReport) { r.State.ManagedState = "x" },
		"managed without number": func(r *AgentConfigReport) { r.State.ManagedState = ManagedOK },
		"version without state":  func(r *AgentConfigReport) { r.State.ConfigVersion = 2 },
		"short hash":             func(r *AgentConfigReport) { r.State.ContentHash = "abc" },
		"relative workspace":     func(r *AgentConfigReport) { r.State.Effective.Workspace = "w" },
		"foreign shell":          func(r *AgentConfigReport) { r.Capabilities.Shells[0].Path = `C:\pwsh.exe` },
		"unknown apply mode":     func(r *AgentConfigReport) { r.Capabilities.ManagedFields[0].Apply = "later" },
		"bad restrictions": func(r *AgentConfigReport) {
			r.LocalRestrictions = &config.LocalRestrictions{DenyTools: []string{"ping"}}
		},
		"hashless secret": func(r *AgentConfigReport) { r.State.Effective.Terminal.Env = map[string]config.ReportedEnv{"A": {}} },
		"too many fallbacks": func(r *AgentConfigReport) {
			r.State.Fallbacks = make([]FieldFallback, 9)
		},
		"invalid fallback": func(r *AgentConfigReport) {
			r.State.Fallbacks = []FieldFallback{{Field: "terminal.shell", Reason: "shell unavailable"}}
		},
		"missing degraded detail": func(r *AgentConfigReport) { r.State.ManagedState = ManagedIncompatible },
		"unexpected degraded detail": func(r *AgentConfigReport) {
			r.State.Degraded = &DegradedDetail{Code: "unreadable"}
		},
		"invalid degraded detail": func(r *AgentConfigReport) {
			r.State.ManagedState = ManagedIncompatible
			r.State.Degraded = &DegradedDetail{
				Code: "undecodable", Errors: []config.FieldError{{Field: "terminal.shell", Code: config.CodeInvalid}},
			}
		},
		"foreign startup": func(r *AgentConfigReport) {
			startup := config.ManagedConfig{Workspace: `C:\work`}.Report()
			r.State.StartupConfig = &startup
		},
	} {
		report := validReport().Clone()
		mutate(&report)
		if report.Valid() {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestAgentConfigReportClone(t *testing.T) {
	newReport := func() AgentConfigReport {
		r := validReport()
		r.LocalRestrictions = &config.LocalRestrictions{
			RootBoundaries: []string{"/root"}, DenyNames: []string{"name"},
			DenyPaths: []string{"/denied"}, ReadonlyPaths: []string{"/readonly"},
			DenyTools: []string{"tool"}, AskTools: []string{"read_file"}, Shells: []string{"/bin/sh"},
		}
		r.State.Fallbacks = []FieldFallback{{Field: "terminal.shell", Reason: "shell_unavailable", Configured: "/bin/zsh", Effective: "/bin/sh"}}
		r.State.ManagedState = ManagedIncompatible
		r.State.Degraded = &DegradedDetail{
			Code: "restriction_violation", Errors: []config.FieldError{{Field: "terminal.shell", Code: config.CodeInvalid}},
		}
		startup := config.ManagedConfig{Workspace: "/startup", Terminal: config.TerminalConfig{Env: map[string]string{"KEY": "local"}}}.Report()
		r.State.StartupConfig = &startup
		r.State.Effective.Files = config.FilesConfig{
			AllowedRoots: []string{"/root"}, DenyNames: []string{"name"},
			DenyPaths: []string{"/denied"}, ReadonlyPaths: []string{"/readonly"},
		}
		r.State.Effective.Search.IgnoreFiles = []config.SearchIgnoreFile{{Root: "/root", File: ".gitignore"}}
		r.State.Effective.Search.IgnoreRules = []config.SearchIgnoreRule{{Path: "/root", Mode: config.SearchIgnoreRespect}}
		r.State.Effective.Terminal.Env = map[string]config.ReportedEnv{"KEY": {Ref: "${env:KEY}"}}
		return r
	}
	mutate := func(r *AgentConfigReport, value string) {
		r.Capabilities.ManagedFields[0].Name = value
		r.Capabilities.Shells[0].Path = value
		restrictions := r.LocalRestrictions
		restrictions.RootBoundaries[0] = value
		restrictions.DenyNames[0] = value
		restrictions.DenyPaths[0] = value
		restrictions.ReadonlyPaths[0] = value
		restrictions.DenyTools[0] = value
		restrictions.AskTools[0] = value
		restrictions.Shells[0] = value
		r.State.Fallbacks[0].Effective = value
		r.State.StartupConfig.Terminal.Env["KEY"] = config.ReportedEnv{Ref: value}
		r.State.Degraded.Errors[0].Message = value
		effective := &r.State.Effective
		effective.Files.AllowedRoots[0] = value
		effective.Files.DenyNames[0] = value
		effective.Files.DenyPaths[0] = value
		effective.Files.ReadonlyPaths[0] = value
		effective.Search.IgnoreFiles[0].Root = value
		effective.Search.IgnoreRules[0].Path = value
		effective.Terminal.Env["KEY"] = config.ReportedEnv{Ref: value}
	}

	original := newReport()
	clone := original.Clone()
	testutil.Require(t, reflect.DeepEqual(original, clone), "clone changed report contents")
	mutate(&clone, "clone")
	testutil.Require(t, reflect.DeepEqual(original, newReport()), "mutating clone changed original")
	cloneWant := newReport()
	mutate(&cloneWant, "clone")
	mutate(&original, "original")
	testutil.Require(t, reflect.DeepEqual(clone, cloneWant), "mutating original changed clone")
	if zero := (AgentConfigReport{}).Clone(); !reflect.DeepEqual(zero, AgentConfigReport{}) {
		t.Fatal("clone did not preserve nil fields")
	}
}

func TestConfigAckFieldErrorBounds(t *testing.T) {
	maxErrors := func(message string) []config.FieldError {
		errs := make([]config.FieldError, MaxConfigAckErrors)
		for i := range errs {
			errs[i] = config.FieldError{Code: config.CodeInvalid, Message: message}
		}
		return errs
	}
	for _, tc := range []struct {
		name   string
		errors []config.FieldError
		valid  bool
	}{
		{"empty field allowed", []config.FieldError{{Code: config.CodeInvalid}}, true},
		{"fields at limits", []config.FieldError{{Field: strings.Repeat("f", MaxConfigErrorFieldBytes), Code: strings.Repeat("c", MaxConfigErrorCodeBytes), Message: strings.Repeat("m", MaxConfigErrorMessageBytes)}}, true},
		{"field too long", []config.FieldError{{Field: strings.Repeat("f", MaxConfigErrorFieldBytes+1), Code: config.CodeInvalid}}, false},
		{"code missing", []config.FieldError{{Field: "workspace"}}, false},
		{"code too long", []config.FieldError{{Code: strings.Repeat("c", MaxConfigErrorCodeBytes+1)}}, false},
		{"message too long", []config.FieldError{{Code: config.CodeInvalid, Message: strings.Repeat("m", MaxConfigErrorMessageBytes+1)}}, false},
		{"message is bounded by bytes", []config.FieldError{{Code: config.CodeInvalid, Message: strings.Repeat("错", MaxConfigErrorMessageBytes/3+1)}}, false},
		{"maximum count", maxErrors(""), true},
		{"maximum count and message length", maxErrors(strings.Repeat("m", MaxConfigErrorMessageBytes)), true},
		{"too many errors", append(maxErrors(""), config.FieldError{Code: config.CodeInvalid}), false},
		{"later error too long", []config.FieldError{{Code: config.CodeInvalid}, {Code: config.CodeInvalid, Message: strings.Repeat("m", MaxConfigErrorMessageBytes+1)}}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ack := ConfigAck{Result: ConfigRejected, State: validReport().State, Errors: tc.errors}
			if got := ack.Valid(); got != tc.valid {
				t.Fatalf("Valid() = %v, want %v", got, tc.valid)
			}
		})
	}
	oversized := ConfigAck{Result: ConfigRejected, State: validReport().State, Errors: maxErrors(strings.Repeat("<", MaxConfigErrorMessageBytes))}
	testutil.Require(t, oversized.Valid(), "the fields fit their individual limits")
	if _, err := Encode(KindConfigAck, "request-1", &oversized); err == nil {
		t.Fatal("the frame exceeded the acknowledgement size limit")
	}
}

func TestConfigAckConditionalFields(t *testing.T) {
	current := validReport().State
	applied := current
	applied.ConfigVersion = 1
	applied.ManagedState = ManagedOK
	paths := &ResolvedPaths{Workspace: "/home/a", Shell: "/bin/sh"}
	fieldErrors := []config.FieldError{{Field: "terminal.shell", Code: config.CodeShellMissing}}
	for _, tc := range []struct {
		name  string
		ack   ConfigAck
		valid bool
	}{
		{"successful", ConfigAck{Result: ConfigOK, State: applied, AppliedPaths: paths, StaleSessions: 1}, true},
		{"missing applied paths", ConfigAck{Result: ConfigOK, State: applied}, false},
		{"success without applied version", ConfigAck{Result: ConfigOK, State: current, AppliedPaths: paths}, false},
		{"success with message", ConfigAck{Result: ConfigOK, State: applied, AppliedPaths: paths, Message: "unexpected"}, false},
		{"unconfirmed", ConfigAck{Result: ConfigUnconfirmed, State: applied, AppliedPaths: paths, Message: "state write unconfirmed"}, true},
		{"rejection with field errors", ConfigAck{Result: ConfigRejected, State: current, Errors: fieldErrors}, true},
		{"conflict with applied paths", ConfigAck{Result: ConfigConflict, State: current, AppliedPaths: paths}, false},
		{"conflict with field errors", ConfigAck{Result: ConfigConflict, State: current, Errors: fieldErrors}, false},
		{"conflict with stale sessions", ConfigAck{Result: ConfigConflict, State: current, StaleSessions: 1}, false},
		{"unavailable without current state", ConfigAck{Result: ConfigUnavailable}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := tc.ack.Valid(); got != tc.valid {
				t.Fatalf("Valid() = %v, want %v", got, tc.valid)
			}
		})
	}
}

func TestConfigMessagesAndSchemaNegotiation(t *testing.T) {
	cfg := config.ManagedConfig{Workspace: "/home/a"}.Normalize()
	publish := ConfigPublish{ConfigVersion: 3, BaseVersion: 2, BaseHash: cfg.Hash(), ConfigSchema: 1, ContentHash: cfg.Hash(), Content: cfg}
	testutil.Require(t, publish.Valid(), "valid publication rejected")
	for name, mutate := range map[string]func(*ConfigPublish){
		"no version":        func(p *ConfigPublish) { p.ConfigVersion = 0 },
		"negative base":     func(p *ConfigPublish) { p.BaseVersion = -1 },
		"equal version":     func(p *ConfigPublish) { p.BaseVersion = p.ConfigVersion },
		"older version":     func(p *ConfigPublish) { p.BaseVersion = p.ConfigVersion + 1 },
		"no schema":         func(p *ConfigPublish) { p.ConfigSchema = 0 },
		"bad hash":          func(p *ConfigPublish) { p.ContentHash = "zz" },
		"missing base hash": func(p *ConfigPublish) { p.BaseHash = "" },
		"bad base hash":     func(p *ConfigPublish) { p.BaseHash = "zz" },
		"bad content":       func(p *ConfigPublish) { p.Content.Workspace = "" },
		"ambiguous login environment": func(p *ConfigPublish) {
			p.Content.Terminal.LoginEnv = nil
		},
	} {
		p := publish
		mutate(&p)
		if p.Valid() {
			t.Errorf("%s: accepted", name)
		}
	}
	report := validReport()
	if report.Capabilities.SupportsField("terminal.env") != true || report.Capabilities.SupportsField("terminal.unknown") {
		t.Fatal("field negotiation")
	}
	if ack := (ConfigAck{Result: ConfigOK}); ack.Valid() {
		t.Fatal("a success acknowledgement without state or version was accepted")
	}
	for result, want := range map[string]error{ConfigConflict: ErrConfigConflict, ConfigIgnored: ErrConfigIgnored, ConfigSchema: ErrConfigSchema, ConfigRejected: ErrConfigRejected} {
		if got := ConfigResultError(result); !errors.Is(got, want) || ConfigErrorResult(want) != result {
			t.Errorf("%s: %v", result, got)
		}
	}
}
