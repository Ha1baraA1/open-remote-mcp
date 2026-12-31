package strictjson_test

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"

	"github.com/Ha1baraA1/open-remote-mcp/internal/strictjson"
	"github.com/Ha1baraA1/open-remote-mcp/internal/testutil"
)

type item struct {
	Path string `json:"path"`
}

type document struct {
	Issuer  string            `json:"issuer"`
	Search  string            `json:"search"`
	Version *string           `json:"version"`
	Env     map[string]string `json:"env"`
	Items   []*item           `json:"items"`
}

func TestDecodeBytesRejectsInvalidDocuments(t *testing.T) {
	for _, tc := range []struct {
		name, input string
	}{
		{"empty", ""},
		{"null root", "null"},
		{"array root", "[{}]"},
		{"string root", `"text"`},
		{"trailing object", "{} {}"},
		{"trailing invalid byte", "{}x"},
		{"invalid UTF-8", "{\"issuer\":\"\xff\"}"},
		{"trailing comma", `{"issuer":"example",}`},
		{"truncated", `{"issuer":"example"`},
		{"wrong type", `{"issuer":[]}`},
		{"unknown field", `{"unexpected":true}`},
		{"unknown nested field", `{"items":[{"unexpected":true}]}`},
		{"exact dup", `{"issuer":"first","issuer":"second"}`},
		{"case alias", `{"issuer":"first","Issuer":"second"}`},
		{"escaped alias", `{"issuer":"first","iss\u0075er":"second"}`},
		{"Unicode fold", `{"search":"first","ſearch":"second"}`},
		{"duplicate map key", `{"env":{"HOME":"first","HO\u004dE":"second"}}`},
		{"duplicate struct key in array", `{"items":[{"path":"first","PATH":"second"}]}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var dst document
			testutil.Require(t, strictjson.DecodeBytes([]byte(tc.input), &dst, strictjson.Options{}) != nil, "invalid JSON accepted")
		})
	}
}

func TestDecodeBytesPreservesCaseSensitiveMapKeys(t *testing.T) {
	var dst document
	raw := []byte(`{"Issuer":"test","env":{"home":"lower","HOME":"upper"},"items":[{"path":"first"},{"PATH":"second"}]}`)
	testutil.NoError(t, strictjson.DecodeBytes(raw, &dst, strictjson.Options{MaxBytes: 1}))
	if dst.Issuer != "test" || dst.Env["home"] != "lower" || dst.Env["HOME"] != "upper" ||
		len(dst.Items) != 2 || dst.Items[0].Path != "first" || dst.Items[1].Path != "second" {
		t.Fatalf("decoded document = %#v", dst)
	}
}

func TestDecodeBytesResolvesEmbeddedFields(t *testing.T) {
	type Embedded struct {
		Env map[string]string `json:"env"`
	}
	type Implicit struct {
		Value item
	}
	type Explicit struct {
		Settings map[string]string `json:"Value"`
	}
	var dst struct {
		*Embedded
		Implicit
		Explicit
	}
	opts := strictjson.Options{}
	raw := []byte(`{"ENV":{"name":"a","NAME":"b"},"value":{"path":"c","PATH":"d"}}`)
	testutil.NoError(t, strictjson.DecodeBytes(raw, &dst, opts))
	testutil.Requiref(t, dst.Embedded != nil && len(dst.Env) == 2 && len(dst.Settings) == 2, "decoded document = %#v", dst)
	testutil.Require(t, strictjson.DecodeBytes([]byte(`{"env":{},"ENV":{}}`), &dst, opts) != nil, "aliases for a promoted field accepted")
}

func TestDecodeBytesTracksMapValueTypes(t *testing.T) {
	var dst *map[string]*item
	testutil.NoError(t, strictjson.DecodeBytes([]byte(`{"key":{"path":"a"},"KEY":{"PATH":"b"}}`), &dst, strictjson.Options{}))
	testutil.Requiref(t, dst != nil && (*dst)["key"].Path == "a" && (*dst)["KEY"].Path == "b", "decoded map = %#v", dst)
	if err := strictjson.DecodeBytes([]byte(`{"key":{"path":"a","PATH":"b"}}`), &dst, strictjson.Options{}); err == nil {
		t.Fatal("duplicate case aliases in a typed map value accepted")
	}
}

func TestDecodeBytesPrefersExactFieldNames(t *testing.T) {
	var dst struct {
		Item item              `json:"data"`
		Map  map[string]string `json:"DATA"`
	}
	testutil.NoError(t, strictjson.DecodeBytes([]byte(`{"data":{"path":"a"},"DATA":{"path":"b","PATH":"c"}}`), &dst, strictjson.Options{}))
	testutil.Requiref(t, dst.Item.Path == "a" && len(dst.Map) == 2, "decoded document = %#v", dst)
	if err := strictjson.DecodeBytes([]byte(`{"DaTa":{"path":"a","PATH":"b"}}`), &dst, strictjson.Options{}); err == nil {
		t.Fatal("folded lookup failed to detect duplicate names in the first field")
	}
}

func TestDecodeBytesUnknownAndNullOptions(t *testing.T) {
	opts := strictjson.Options{AllowUnknownFields: true, RejectNullFields: []string{"issuer"}}
	for _, tc := range []struct {
		name, input string
		valid       bool
	}{
		{"ignore extension metadata", `{"issuer":"test","ext":{},"EXT":{},"version":null}`, true},
		{"missing issuer", `{}`, true},
		{"reject known null", `{"Issuer":null}`, false},
		{"reject known alias duplicate", `{"issuer":"a","Issuer":"b"}`, false},
		{"reject duplicate nested extension name", `{"extension":{"name":"a","name":"b"}}`, false},
		{"only check top-level null", `{"extension":{"issuer":null}}`, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dst := document{Version: new(string)}
			err := strictjson.DecodeBytes([]byte(tc.input), &dst, opts)
			if (err == nil) != tc.valid {
				t.Fatalf("DecodeBytes returned %v, valid = %t", err, tc.valid)
			}
			testutil.Requiref(t, tc.name != "ignore extension metadata" || (dst.Issuer == "test" && dst.Version == nil), "decoded document = %#v", dst)
		})
	}
}

func TestFieldRulesResolveNestedStructs(t *testing.T) {
	opts := strictjson.Options{FieldRules: strictjson.FieldRules{
		reflect.TypeFor[document](): {"issuer": strictjson.RequiredNullable, "version": strictjson.OptionalNonNull},
		reflect.TypeFor[item]():     {"path": strictjson.Required},
	}}
	for input, valid := range map[string]bool{
		`{"ISSUER":null}`: true,
		`{"issuer":"ok","version":"1","items":[{"PATH":""}],"env":{"path":"x"}}`: true,
		`{}`:                           false,
		`{"issuer":"","Version":null}`: false,
		`{"issuer":"","items":[{"path":"a"},{}]}`: false,
		`{"issuer":"","items":[{"Path":null}]}`:   false,
	} {
		if err := strictjson.DecodeBytes([]byte(input), new(document), opts); (err == nil) != valid {
			t.Errorf("DecodeBytes(%s) = %v, want valid=%t", input, err, valid)
		}
	}
}

func TestRejectNullValuesWithinSelectedFields(t *testing.T) {
	fields := strictjson.Options{FieldRules: strictjson.FieldRules{
		reflect.TypeFor[document](): {"items": strictjson.OptionalNonNullTree, "env": strictjson.OptionalNonNullTree},
	}}
	for _, input := range []string{
		`{"Items":null}`, `{"items":[null]}`, `{"items":[{"path":null}]}`, `{"env":{"MODE":null}}`,
	} {
		for _, opts := range []strictjson.Options{fields, {RejectNullValues: true}} {
			if err := strictjson.DecodeBytes([]byte(input), new(document), opts); err == nil {
				t.Errorf("accepted %s", input)
			}
		}
	}
	raw := []byte(`{"items":[{"path":""}],"version":null}`)
	testutil.NoError(t, strictjson.DecodeBytes(raw, new(document), fields))
	if err := strictjson.DecodeBytes(raw, new(document), strictjson.Options{RejectNullValues: true}); err == nil {
		t.Fatal("document-wide null rejection missed a sibling field")
	}
}

func TestDecodeBytesDepthCountsContainers(t *testing.T) {
	arrayAtDepth := func(depth int) []byte {
		items := strings.Repeat("[", depth-1) + "0" + strings.Repeat("]", depth-1)
		return []byte(`{"nested":` + items + "}")
	}
	for _, tc := range []struct {
		depth, limit int
		valid        bool
	}{
		{16, 0, true},
		{17, 0, false},
		{17, -1, false},
		{1, 1, true},
		{2, 1, false},
		{3, 3, true},
	} {
		var dst map[string]json.RawMessage
		err := strictjson.DecodeBytes(arrayAtDepth(tc.depth), &dst, strictjson.Options{MaxDepth: tc.limit})
		if (err == nil) != tc.valid {
			t.Errorf("depth %d with limit %d: returned %v, valid = %t", tc.depth, tc.limit, err, tc.valid)
		}
	}
}

func TestDecodeHTTP(t *testing.T) {
	for _, tc := range []struct {
		name, target, body string
		contentTypes       []string
		opts               strictjson.Options
		status             int
		code               string
	}{
		{
			name: "accept MIME parameters and body exactly at limit", target: "/", body: "{}",
			contentTypes: []string{"Application/JSON; charset=utf-8"}, opts: strictjson.Options{MaxBytes: 2},
		},
		{
			name: "reject missing media type", target: "/?q=1", body: "{}",
			status: http.StatusUnsupportedMediaType, code: "unsupported_media_type",
		},
		{
			name: "reject JSON suffix", target: "/", body: "{}",
			contentTypes: []string{"application/problem+json"},
			status:       http.StatusUnsupportedMediaType, code: "unsupported_media_type",
		},
		{
			name: "reject ambiguous media type", target: "/", body: "{}",
			contentTypes: []string{"application/json", "text/plain"},
			status:       http.StatusUnsupportedMediaType, code: "unsupported_media_type",
		},
		{
			name: "reject unexpected query", target: "/?q=1", body: "{}",
			contentTypes: []string{"application/json"},
			status:       http.StatusBadRequest, code: "invalid_request",
		},
		{
			name: "allow supported query", target: "/?q=1", body: "{}",
			contentTypes: []string{"application/json"}, opts: strictjson.Options{AllowQuery: true},
		},
		{
			name: "reject actual bytes over limit", target: "/", body: "{} ",
			contentTypes: []string{"application/json"}, opts: strictjson.Options{MaxBytes: 2},
			status: http.StatusRequestEntityTooLarge, code: "payload_too_large",
		},
		{
			name: "apply default 64 KiB limit", target: "/", body: "{}" + strings.Repeat(" ", 64<<10),
			contentTypes: []string{"application/json"},
			status:       http.StatusRequestEntityTooLarge, code: "payload_too_large",
		},
		{
			name: "classify invalid JSON", target: "/", body: "[]",
			contentTypes: []string{"application/json"},
			status:       http.StatusBadRequest, code: "invalid_request",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodPost, tc.target, strings.NewReader(tc.body))
			req.ContentLength = -1
			for _, contentType := range tc.contentTypes {
				req.Header.Add("Content-Type", contentType)
			}
			var dst document
			err := strictjson.DecodeHTTP(httptest.NewRecorder(), req, &dst, tc.opts)
			if tc.status == 0 {
				testutil.NoError(t, err)
				return
			}
			var classified *strictjson.Error
			if !errors.As(err, &classified) || classified.Status != tc.status || classified.Code != tc.code {
				t.Fatalf("DecodeHTTP returned %v, want status %d and code %q", err, tc.status, tc.code)
			}
		})
	}
}
