package device

import (
	"encoding/json"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Ha1baraA1/open-remote-mcp/internal/testutil"
)

func TestWithDevicePreservesResultAndOverridesAgent(t *testing.T) {
	value := map[string]any{"device": "wrong", "exit_code": 0, "stdout": "output"}
	exitCode := 0
	meta := &ResultMeta{ExitCode: &exitCode, Truncated: true}
	result := WithDevice(Result{Value: value, IsError: true, Meta: meta}, "pc")
	raw, err := json.Marshal(result)
	testutil.NoError(t, err)
	var got struct {
		Value   map[string]any `json:"value"`
		IsError bool           `json:"is_error"`
		Meta    *ResultMeta    `json:"meta"`
	}
	testutil.NoError(t, json.Unmarshal(raw, &got))
	if !got.IsError || !reflect.DeepEqual(got.Meta, meta) || got.Value["device"] != "pc" || got.Value["stdout"] != "output" || got.Value["exit_code"] != float64(0) {
		t.Fatalf("invalid routed result: %s", raw)
	}
	testutil.Require(t, value["device"] == "wrong", "mutated the executor result")
}

func TestDeviceInfoDoesNotExposeOwner(t *testing.T) {
	encoded, err := json.Marshal(Info{ID: "pc", OwnerUserID: "alice"})
	if err != nil || strings.Contains(string(encoded), "alice") || strings.Contains(string(encoded), "OwnerUserID") {
		t.Fatalf("owner was serialized: %s (%v)", encoded, err)
	}
}

func TestDeviceIDValidation(t *testing.T) {
	for _, tc := range []struct {
		id   string
		want bool
	}{
		{"a", true},
		{"pc-01", true},
		{strings.Repeat("a", 32), true},
		{"", false},
		{strings.Repeat("a", 33), false},
		{"1pc", false},
		{"-pc", false},
		{"Pc", false},
		{"p_c", false},
		{"p c", false},
		{"p中", false},
		{"p\x00c", false},
	} {
		if got := ValidDeviceID(tc.id); got != tc.want {
			t.Errorf("ValidDeviceID(%q) = %v, want %v", tc.id, got, tc.want)
		}
	}
}

func TestHostPathValidation(t *testing.T) {
	for _, tc := range []struct {
		path    string
		windows bool
		valid   bool
	}{
		{"/home/user/文档", false, true},
		{"C:\\work\\file.txt", true, true},
		{"z:/work", true, true},
		{"/" + strings.Repeat("a", MaxHostPathLength-1), false, true},
		{"/" + strings.Repeat("a", MaxHostPathLength), false, false},
		{"C:relative", false, false},
		{"\\\\server\\share", false, false},
		{"relative/file", false, false},
		{"/bad\x00path", false, false},
		{"/bad\rpath", false, false},
		{"/bad\npath", false, false},
		{"/bad\xffpath", false, false},
	} {
		if got := IsWindowsHostPath(tc.path); got != tc.windows {
			t.Errorf("IsWindowsHostPath(%q) = %v, want %v", tc.path, got, tc.windows)
		}
		if got := ValidHostPath(tc.path); got != tc.valid {
			t.Errorf("ValidHostPath(%q) = %v, want %v", tc.path, got, tc.valid)
		}
	}
}

func TestToolNameSyntax(t *testing.T) {
	for _, tc := range []struct {
		name string
		want bool
	}{
		{"ping", true},
		{"read_file", true},
		{"Custom.Tool-1", true},
		{strings.Repeat("a", 128), true},
		{"", false},
		{strings.Repeat("a", 129), false},
		{"bad name", false},
		{"bad/name", false},
		{"中文", false},
	} {
		if got := ValidToolNameSyntax(tc.name); got != tc.want {
			t.Errorf("ValidToolNameSyntax(%q) = %v, want %v", tc.name, got, tc.want)
		}
	}
}

func TestWithDeviceResultShapes(t *testing.T) {
	for _, tc := range []struct {
		name  string
		value any
		want  map[string]any
	}{
		{"string map", map[string]string{"device": "untrusted", "output": "ok"}, map[string]any{"device": "pc", "output": "ok"}},
		{"raw map", map[string]json.RawMessage{"device": json.RawMessage(`"untrusted"`), "output": json.RawMessage(`"ok"`)}, map[string]any{"device": "pc", "output": "ok"}},
		{"object", struct {
			Device string `json:"device"`
			Output string `json:"output"`
		}{"untrusted", "ok"}, map[string]any{"device": "pc", "output": "ok"}},
		{"scalar", "ok", map[string]any{"device": "pc", "result": "ok"}},
		{"null", nil, map[string]any{"device": "pc", "result": nil}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			before, err := json.Marshal(tc.value)
			testutil.NoError(t, err)
			image := &Image{Data: []byte("image"), MIMEType: "image/png"}
			got := WithDevice(Result{Value: tc.value, Image: image, IsError: true}, "pc")
			encoded, err := json.Marshal(got.Value)
			testutil.NoError(t, err)
			var fields map[string]any
			testutil.NoError(t, json.Unmarshal(encoded, &fields))
			if !reflect.DeepEqual(fields, tc.want) || got.Image != image || !got.IsError {
				t.Fatalf("routed result = %+v, fields = %v, want %v", got, fields, tc.want)
			}
			after, err := json.Marshal(tc.value)
			testutil.Requiref(t, err == nil && string(after) == string(before), "original result mutated: before %s, after %s, error %v", before, after, err)
		})
	}

	got := WithDevice(Result{Value: make(chan int)}, "pc")
	if !got.IsError || !reflect.DeepEqual(got.Value, map[string]string{"device": "pc", "error": "tool result could not be encoded"}) {
		t.Fatalf("unencodable routed result = %+v", got)
	}
}

func TestRoutingFailureDoesNotExposeHostDetails(t *testing.T) {
	offline := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	devices := []Info{{ID: "pc", Description: "Desktop", Platform: "linux", Workspace: "/private", AllowedRoots: []string{"/private"}, Shell: "/private/shell", OfflineSince: &offline, Ask: []string{"read_file"}}}
	for _, tc := range []struct {
		name, status, id string
		wantOffline      bool
	}{
		{"matching offline device", "offline", "pc", true},
		{"different device", "offline", "other", false},
		{"non-offline status", "unknown_device", "pc", false},
		{"no device", "device_required", "", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			result := RoutingFailure("unavailable", tc.status, tc.id, devices)
			raw, err := json.Marshal(result.Value)
			testutil.NoError(t, err)
			var fields map[string]json.RawMessage
			testutil.NoError(t, json.Unmarshal(raw, &fields))
			if !result.IsError || (len(fields["offline_since"]) != 0) != tc.wantOffline || (len(fields["device"]) != 0) != (tc.id != "") {
				t.Fatalf("routing failure = %s, is_error = %v", raw, result.IsError)
			}
			if result.Meta == nil || result.Meta.Status != tc.status {
				t.Fatalf("routing failure metadata = %+v, want status %q", result.Meta, tc.status)
			}
			if string(fields["candidates"]) != `[{"id":"pc","description":"Desktop"}]` {
				t.Fatalf("unsafe candidates: %s", fields["candidates"])
			}
			if strings.Contains(string(raw), "private") || strings.Contains(string(raw), "read_file") || strings.Contains(string(raw), "linux") {
				t.Fatalf("routing failure exposed host details: %s", raw)
			}
		})
	}
	result := RoutingFailure("unavailable", "device_required", "", nil)
	encoded, err := json.Marshal(result.Value)
	testutil.Requiref(t, err == nil && strings.Contains(string(encoded), `"candidates":[]`), "empty candidates: %s, error %v", encoded, err)
}

func TestToolGroupsCoverEveryExecutionSurface(t *testing.T) {
	groups := ToolGroups()
	seen := make(map[string]bool)
	for _, group := range groups {
		for _, name := range group.Tools {
			testutil.Requiref(t, !seen[name] && ValidBuiltinToolName(name) && ValidDeviceOperation(name) && ValidPATAllowedTool(name), "duplicate or invalid grouped tool %q", name)
			seen[name] = true
		}
	}
	testutil.Requiref(t, len(groups) == 3 && len(seen) == 15 && !ValidBuiltinToolName("ping") && !ValidBuiltinToolName("unknown") &&
		!ValidBuiltinToolName("cap.k3s_logs") && ValidDeviceOperation("cap.k3s_logs") && ValidPATAllowedTool("run_capability") &&
		!ValidDeviceOperation("run_capability") && !ValidCapabilityName("cap.bad") && ValidCapabilityName("k3s_logs") &&
		IsCommandExecutionTool("run_command") && IsCommandExecutionTool("run_capability") && IsCommandExecutionTool("cap.k3s_logs") && !IsCommandExecutionTool("read_file"),
		"invalid Agent tool catalog: %+v", groups)
	groups[0].Tools[0] = "changed"
	testutil.Require(t, ToolGroups()[0].Tools[0] == "read_file", "a caller modified the shared policy catalog")
}

func TestPlatformDisabledTools(t *testing.T) {
	wantWin := []string{"session_start", "session_send", "session_read", "session_list", "session_kill"}
	if got := PlatformDisabledTools("windows"); !slices.Equal(got, wantWin) {
		t.Fatalf("PlatformDisabledTools(windows) = %v, want %v", got, wantWin)
	}
	if got := PlatformDisabledTools("linux"); len(got) != 0 {
		t.Fatalf("PlatformDisabledTools(linux) = %v, want empty", got)
	}
	if got := PlatformDisabledTools("darwin"); len(got) != 0 {
		t.Fatalf("PlatformDisabledTools(darwin) = %v, want empty", got)
	}
	if got := SessionToolNames(); !slices.Equal(got, wantWin) {
		t.Fatalf("SessionToolNames() = %v, want %v", got, wantWin)
	}
	wantTerminal := append([]string{"run_command"}, wantWin...)
	if got := TerminalToolNames(); !slices.Equal(got, wantTerminal) {
		t.Fatalf("TerminalToolNames() = %v, want %v", got, wantTerminal)
	}
}

func TestCapabilityManifestClosedInputSchema(t *testing.T) {
	baseManifest := func(schema string, params ...string) CapabilityManifest {
		return CapabilityManifest{
			Name:              "k3s_logs",
			Summary:           "Read pod logs",
			ParamsSummary:     params,
			InputSchema:       json.RawMessage(schema),
			MaxTimeoutSeconds: 30,
			ContractHash:      strings.Repeat("a", 64),
		}
	}

	validSchemas := []struct {
		name   string
		params []string
		schema string
	}{
		{"empty properties", nil, `{"type":"object","properties":{},"additionalProperties":false}`},
		{"all scalar types full keywords", []string{"namespace", "tail?", "previous?"}, `{
			"type":"object",
			"properties":{
				"namespace":{"type":"string","description":"Target namespace\n\tallowed","default":"prod","enum":["prod","staging"],"pattern":"^[a-z]+$","minLength":1,"maxLength":63},
				"tail":{"type":"integer","description":"Line count","default":100,"minimum":-10,"maximum":500},
				"previous":{"type":"boolean","description":"Previous container","default":false}
			},
			"required":["namespace"],
			"additionalProperties":false
		}`},
		{"minimal properties", []string{"pod?", "tail?", "flag?"}, `{"type":"object","properties":{"pod":{"type":"string","minLength":1,"maxLength":4096},"tail":{"type":"integer","minimum":0,"maximum":10},"flag":{"type":"boolean"}},"additionalProperties":false}`},
		{"empty string minLength zero", []string{"filter?"}, `{"type":"object","properties":{"filter":{"type":"string","minLength":0,"maxLength":1,"default":""}},"additionalProperties":false}`},
		{"unicode enum lengths in runes", []string{"filter?"}, `{"type":"object","properties":{"filter":{"type":"string","minLength":2,"maxLength":2,"enum":["测试"],"pattern":"^测.$"}},"additionalProperties":false}`},
	}
	for _, tc := range validSchemas {
		t.Run("valid/"+tc.name, func(t *testing.T) {
			if !baseManifest(tc.schema, tc.params...).Valid() {
				t.Fatalf("expected valid manifest schema to pass: %s", tc.schema)
			}
		})
	}

	var tooManyProps []string
	var tooManyParams []string
	for i := range MaxCapabilityParams + 1 {
		pname := string(rune('a'+i/10)) + string(rune('a'+i%10))
		tooManyProps = append(tooManyProps, `"`+pname+`":{"type":"string","minLength":1,"maxLength":16}`)
		tooManyParams = append(tooManyParams, pname+"?")
	}
	var enum33 []string
	for i := range MaxCapabilityEnumItems + 1 {
		enum33 = append(enum33, `"`+string(rune('a'+i/10))+string(rune('a'+i%10))+`"`)
	}

	invalidSchemas := []struct {
		name   string
		params []string
		schema string
	}{
		{"top-level title", nil, `{"type":"object","title":"secret","properties":{},"additionalProperties":false}`},
		{"top-level $comment", nil, `{"type":"object","$comment":"secret","properties":{},"additionalProperties":false}`},
		{"top-level examples", nil, `{"type":"object","examples":[{"a":"secret"}],"properties":{},"additionalProperties":false}`},
		{"top-level const", nil, `{"type":"object","const":{},"properties":{},"additionalProperties":false}`},
		{"top-level $defs", nil, `{"type":"object","$defs":{"x":{"type":"string"}},"properties":{},"additionalProperties":false}`},
		{"property title", []string{"pod?"}, `{"type":"object","properties":{"pod":{"type":"string","minLength":1,"maxLength":16,"title":"secret"}},"additionalProperties":false}`},
		{"property $comment", []string{"pod?"}, `{"type":"object","properties":{"pod":{"type":"string","minLength":1,"maxLength":16,"$comment":"secret"}},"additionalProperties":false}`},
		{"property examples", []string{"pod?"}, `{"type":"object","properties":{"pod":{"type":"string","minLength":1,"maxLength":16,"examples":["secret"]}},"additionalProperties":false}`},
		{"property const", []string{"pod?"}, `{"type":"object","properties":{"pod":{"type":"string","minLength":1,"maxLength":16,"const":"secret"}},"additionalProperties":false}`},
		{"property $defs", []string{"pod?"}, `{"type":"object","properties":{"pod":{"type":"string","minLength":1,"maxLength":16,"$defs":{}}},"additionalProperties":false}`},
		{"case-folded key", nil, `{"Type":"object","properties":{},"additionalProperties":false}`},
		{"duplicate key", nil, `{"type":"object","properties":{},"additionalProperties":true,"additionalProperties":false}`},
		{"missing properties", nil, `{"type":"object","additionalProperties":false}`},
		{"null properties", nil, `{"type":"object","properties":null,"additionalProperties":false}`},
		{"additionalProperties true", nil, `{"type":"object","properties":{},"additionalProperties":true}`},
		{"missing additionalProperties", nil, `{"type":"object","properties":{}}`},
		{"wrong top-level type", nil, `{"type":"string","properties":{},"additionalProperties":false}`},
		{"too many properties", tooManyParams, `{"type":"object","properties":{` + strings.Join(tooManyProps, ",") + `},"additionalProperties":false}`},
		{"invalid param name", []string{"BadName?"}, `{"type":"object","properties":{"BadName":{"type":"string","minLength":1,"maxLength":16}},"additionalProperties":false}`},
		{"null property", []string{"pod?"}, `{"type":"object","properties":{"pod":null},"additionalProperties":false}`},
		{"required missing from properties", []string{"pod?"}, `{"type":"object","properties":{"pod":{"type":"string","minLength":1,"maxLength":16}},"required":["other"],"additionalProperties":false}`},
		{"required duplicate", []string{"pod"}, `{"type":"object","properties":{"pod":{"type":"string","minLength":1,"maxLength":16}},"required":["pod","pod"],"additionalProperties":false}`},
		{"required null element", []string{"pod?"}, `{"type":"object","properties":{"pod":{"type":"string","minLength":1,"maxLength":16}},"required":[null],"additionalProperties":false}`},
		{"required null", nil, `{"type":"object","properties":{},"required":null,"additionalProperties":false}`},
		{"unsupported property type object", []string{"nested?"}, `{"type":"object","properties":{"nested":{"type":"object"}},"additionalProperties":false}`},
		{"unsupported property type array", []string{"items?"}, `{"type":"object","properties":{"items":{"type":"array"}},"additionalProperties":false}`},
		{"property description exceeds 500 bytes", []string{"pod?"}, `{"type":"object","properties":{"pod":{"type":"string","minLength":1,"maxLength":16,"description":"` + strings.Repeat("x", MaxCapabilityDescriptionBytes+1) + `"}},"additionalProperties":false}`},
		{"property description control char", []string{"pod?"}, `{"type":"object","properties":{"pod":{"type":"string","minLength":1,"maxLength":16,"description":"bad\u0007desc"}},"additionalProperties":false}`},
		{"property description CR control char", []string{"pod?"}, `{"type":"object","properties":{"pod":{"type":"string","minLength":1,"maxLength":16,"description":"bad\rdesc"}},"additionalProperties":false}`},
		{"string missing minLength", []string{"pod?"}, `{"type":"object","properties":{"pod":{"type":"string","maxLength":16}},"additionalProperties":false}`},
		{"string missing maxLength", []string{"pod?"}, `{"type":"object","properties":{"pod":{"type":"string","minLength":1}},"additionalProperties":false}`},
		{"string zero maxLength", []string{"pod?"}, `{"type":"object","properties":{"pod":{"type":"string","minLength":0,"maxLength":0}},"additionalProperties":false}`},
		{"string maxLength exceeds 4096", []string{"pod?"}, `{"type":"object","properties":{"pod":{"type":"string","minLength":1,"maxLength":4097}},"additionalProperties":false}`},
		{"string with minimum", []string{"pod?"}, `{"type":"object","properties":{"pod":{"type":"string","minLength":1,"maxLength":16,"minimum":1}},"additionalProperties":false}`},
		{"string with non-string default", []string{"pod?"}, `{"type":"object","properties":{"pod":{"type":"string","minLength":1,"maxLength":16,"default":123}},"additionalProperties":false}`},
		{"string with null default", []string{"pod?"}, `{"type":"object","properties":{"pod":{"type":"string","minLength":1,"maxLength":16,"default":null}},"additionalProperties":false}`},
		{"string with control char default", []string{"pod?"}, `{"type":"object","properties":{"pod":{"type":"string","minLength":1,"maxLength":16,"default":"bad\ndef"}},"additionalProperties":false}`},
		{"string with C1 control char default", []string{"pod?"}, `{"type":"object","properties":{"pod":{"type":"string","minLength":1,"maxLength":16,"default":"bad\u0085def"}},"additionalProperties":false}`},
		{"string default shorter than minLength", []string{"pod?"}, `{"type":"object","properties":{"pod":{"type":"string","minLength":3,"maxLength":16,"default":"ab"}},"additionalProperties":false}`},
		{"string default longer than maxLength", []string{"pod?"}, `{"type":"object","properties":{"pod":{"type":"string","minLength":1,"maxLength":3,"default":"abcd"}},"additionalProperties":false}`},
		{"string default exceeding 4096 bytes", []string{"pod?"}, `{"type":"object","properties":{"pod":{"type":"string","minLength":1,"maxLength":4096,"default":"` + strings.Repeat("中", 1366) + `"}},"additionalProperties":false}`},
		{"string default not in enum", []string{"pod?"}, `{"type":"object","properties":{"pod":{"type":"string","minLength":1,"maxLength":16,"enum":["prod","staging"],"default":"dev"}},"additionalProperties":false}`},
		{"string default mismatching pattern", []string{"pod?"}, `{"type":"object","properties":{"pod":{"type":"string","minLength":1,"maxLength":16,"pattern":"^[a-z]+$","default":"Prod1"}},"additionalProperties":false}`},
		{"string with empty enum", []string{"pod?"}, `{"type":"object","properties":{"pod":{"type":"string","minLength":1,"maxLength":16,"enum":[]}},"additionalProperties":false}`},
		{"string with enum exceeding 32 items", []string{"pod?"}, `{"type":"object","properties":{"pod":{"type":"string","minLength":1,"maxLength":16,"enum":[` + strings.Join(enum33, ",") + `]}},"additionalProperties":false}`},
		{"string with empty enum item", []string{"pod?"}, `{"type":"object","properties":{"pod":{"type":"string","minLength":0,"maxLength":16,"enum":[""]}},"additionalProperties":false}`},
		{"string with enum shorter than minLength", []string{"pod?"}, `{"type":"object","properties":{"pod":{"type":"string","minLength":2,"maxLength":4,"enum":["prod","测"]}},"additionalProperties":false}`},
		{"string with enum longer than maxLength", []string{"pod?"}, `{"type":"object","properties":{"pod":{"type":"string","minLength":1,"maxLength":4,"enum":["prod","staging"]}},"additionalProperties":false}`},
		{"string with enum mismatching pattern", []string{"pod?"}, `{"type":"object","properties":{"pod":{"type":"string","minLength":1,"maxLength":16,"enum":["prod","Dev"],"pattern":"^[a-z]+$"}},"additionalProperties":false}`},
		{"string with enum item exceeding 256 bytes", []string{"pod?"}, `{"type":"object","properties":{"pod":{"type":"string","minLength":1,"maxLength":512,"enum":["` + strings.Repeat("e", MaxCapabilityEnumItemBytes+1) + `"]}},"additionalProperties":false}`},
		{"string with duplicate enum item", []string{"pod?"}, `{"type":"object","properties":{"pod":{"type":"string","minLength":1,"maxLength":16,"enum":["prod","prod"]}},"additionalProperties":false}`},
		{"string with control char in enum item", []string{"pod?"}, `{"type":"object","properties":{"pod":{"type":"string","minLength":1,"maxLength":16,"enum":["prod\ndev"]}},"additionalProperties":false}`},
		{"string with non-string enum", []string{"pod?"}, `{"type":"object","properties":{"pod":{"type":"string","minLength":1,"maxLength":16,"enum":["a",1]}},"additionalProperties":false}`},
		{"string with null enum element", []string{"pod?"}, `{"type":"object","properties":{"pod":{"type":"string","minLength":1,"maxLength":16,"enum":["a",null]}},"additionalProperties":false}`},
		{"string with pattern exceeding 256 bytes", []string{"pod?"}, `{"type":"object","properties":{"pod":{"type":"string","minLength":1,"maxLength":16,"pattern":"` + strings.Repeat("a", MaxCapabilityPatternBytes+1) + `"}},"additionalProperties":false}`},
		{"string with uncompilable pattern", []string{"pod?"}, `{"type":"object","properties":{"pod":{"type":"string","minLength":1,"maxLength":16,"pattern":"[unclosed"}},"additionalProperties":false}`},
		{"string with negative minLength", []string{"pod?"}, `{"type":"object","properties":{"pod":{"type":"string","minLength":-1,"maxLength":16}},"additionalProperties":false}`},
		{"string with float minLength", []string{"pod?"}, `{"type":"object","properties":{"pod":{"type":"string","minLength":1.5,"maxLength":16}},"additionalProperties":false}`},
		{"string with minLength > maxLength", []string{"pod?"}, `{"type":"object","properties":{"pod":{"type":"string","minLength":5,"maxLength":2}},"additionalProperties":false}`},
		{"integer missing minimum", []string{"tail?"}, `{"type":"object","properties":{"tail":{"type":"integer","maximum":10}},"additionalProperties":false}`},
		{"integer missing maximum", []string{"tail?"}, `{"type":"object","properties":{"tail":{"type":"integer","minimum":0}},"additionalProperties":false}`},
		{"integer with pattern", []string{"tail?"}, `{"type":"object","properties":{"tail":{"type":"integer","minimum":0,"maximum":10,"pattern":"^[0-9]+$"}},"additionalProperties":false}`},
		{"integer with enum", []string{"tail?"}, `{"type":"object","properties":{"tail":{"type":"integer","minimum":0,"maximum":10,"enum":["1"]}},"additionalProperties":false}`},
		{"integer with string default", []string{"tail?"}, `{"type":"object","properties":{"tail":{"type":"integer","minimum":0,"maximum":10,"default":"10"}},"additionalProperties":false}`},
		{"integer with float default", []string{"tail?"}, `{"type":"object","properties":{"tail":{"type":"integer","minimum":0,"maximum":20,"default":10.5}},"additionalProperties":false}`},
		{"integer default below minimum", []string{"tail?"}, `{"type":"object","properties":{"tail":{"type":"integer","minimum":5,"maximum":10,"default":4}},"additionalProperties":false}`},
		{"integer default above maximum", []string{"tail?"}, `{"type":"object","properties":{"tail":{"type":"integer","minimum":5,"maximum":10,"default":11}},"additionalProperties":false}`},
		{"integer with float minimum", []string{"tail?"}, `{"type":"object","properties":{"tail":{"type":"integer","minimum":1.5,"maximum":10}},"additionalProperties":false}`},
		{"integer with minimum > maximum", []string{"tail?"}, `{"type":"object","properties":{"tail":{"type":"integer","minimum":10,"maximum":5}},"additionalProperties":false}`},
		{"boolean with minimum", []string{"flag?"}, `{"type":"object","properties":{"flag":{"type":"boolean","minimum":0}},"additionalProperties":false}`},
		{"boolean with pattern", []string{"flag?"}, `{"type":"object","properties":{"flag":{"type":"boolean","pattern":"true"}},"additionalProperties":false}`},
		{"boolean with string default", []string{"flag?"}, `{"type":"object","properties":{"flag":{"type":"boolean","default":"true"}},"additionalProperties":false}`},
		{"null description", []string{"pod?"}, `{"type":"object","properties":{"pod":{"type":"string","minLength":1,"maxLength":16,"description":null}},"additionalProperties":false}`},
		{"paramsSummary omits schema property", nil, `{"type":"object","properties":{"pod":{"type":"string","minLength":1,"maxLength":16}},"required":["pod"],"additionalProperties":false}`},
		{"paramsSummary includes undeclared property", []string{"pod", "ghost?"}, `{"type":"object","properties":{"pod":{"type":"string","minLength":1,"maxLength":16}},"required":["pod"],"additionalProperties":false}`},
		{"paramsSummary duplicate entry", []string{"pod", "pod"}, `{"type":"object","properties":{"pod":{"type":"string","minLength":1,"maxLength":16},"ns":{"type":"string","minLength":1,"maxLength":16}},"required":["pod","ns"],"additionalProperties":false}`},
		{"paramsSummary duplicate with optional suffix", []string{"pod", "pod?"}, `{"type":"object","properties":{"pod":{"type":"string","minLength":1,"maxLength":16},"ns":{"type":"string","minLength":1,"maxLength":16}},"required":["pod"],"additionalProperties":false}`},
		{"paramsSummary marks required param optional", []string{"pod?"}, `{"type":"object","properties":{"pod":{"type":"string","minLength":1,"maxLength":16}},"required":["pod"],"additionalProperties":false}`},
		{"paramsSummary marks optional param required", []string{"pod"}, `{"type":"object","properties":{"pod":{"type":"string","minLength":1,"maxLength":16}},"additionalProperties":false}`},
	}
	for _, tc := range invalidSchemas {
		t.Run("invalid/"+tc.name, func(t *testing.T) {
			if baseManifest(tc.schema, tc.params...).Valid() {
				t.Fatalf("expected invalid manifest schema to be rejected: %s", tc.schema)
			}
		})
	}
}
