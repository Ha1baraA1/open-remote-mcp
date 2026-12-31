package autoreview

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Ha1baraA1/open-remote-mcp/internal/limits"
)

const (
	approved = `{"decision":"approve","reason_code":"within_policy"}`
	denied   = `{"decision":"deny","reason_code":"outside_scope"}`
	review   = `{"decision":"escalate","reason_code":"ambiguous_effect"}`
)

var protocols = []struct {
	name, path, format, request, images, stop, truncated, refusal, tool string
}{
	{
		OpenAIChatCompletions, "/chat/completions",
		`{"choices":[{"finish_reason":"stop","message":{"role":"assistant","content":%q}}]}`,
		`{"model":"test","store":false,"messages":[{"role":"system","content":"rules"},{"role":"user","content":[{"type":"text","text":"data"}%s]}]}`,
		`,{"type":"image_url","image_url":{"url":"data:image/png;base64,AQI="}},{"type":"image_url","image_url":{"url":"data:image/webp;base64,Aw=="}}`,
		`"stop"`, `"length"`, `"refusal":"declined",`, `"tool_calls":[{}],`,
	},
	{
		OpenAIResponses, "/responses",
		`{"status":"completed","output":[{"type":"message","role":"assistant","content":[{"type":"output_text","text":%q}]}]}`,
		`{"model":"test","store":false,"instructions":"rules","input":[{"role":"user","content":[{"type":"input_text","text":"data"}%s]}]}`,
		`,{"type":"input_image","image_url":"data:image/png;base64,AQI=","detail":"auto"},{"type":"input_image","image_url":"data:image/webp;base64,Aw==","detail":"auto"}`,
		`"completed"`, `"incomplete"`, `{"type":"refusal","refusal":"declined"},`, `{"type":"function_call"},`,
	},
	{
		AnthropicMessages, "/messages",
		`{"role":"assistant","stop_reason":"end_turn","content":[{"type":"text","text":%q}]}`,
		`{"model":"test","max_tokens":256,"system":[{"type":"text","text":"rules"}],"messages":[{"role":"user","content":[{"type":"text","text":"data"}%s]}]}`,
		`,{"type":"image","source":{"type":"base64","media_type":"image/png","data":"AQI="}},{"type":"image","source":{"type":"base64","media_type":"image/webp","data":"Aw=="}}`,
		`"end_turn"`, `"max_tokens"`, `{"type":"refusal"},`, `{"type":"tool_use"},`,
	},
}

func TestSDKRequests(t *testing.T) {
	for _, prefix := range []string{"OPENAI_", "ANTHROPIC_"} {
		t.Setenv(prefix+"API_KEY", "unrelated")
		t.Setenv(prefix+"BASE_URL", "https://ignored.invalid")
		t.Setenv(prefix+"CUSTOM_HEADERS", "X-Injected: do-not-forward")
	}
	t.Setenv("OPENAI_ORG_ID", "unrelated")
	t.Setenv("OPENAI_PROJECT_ID", "unrelated")
	t.Setenv("ANTHROPIC_AUTH_TOKEN", "unrelated")
	for _, p := range protocols {
		for _, scheme := range []struct {
			name  string
			serve func(http.Handler) *httptest.Server
		}{{"https", httptest.NewTLSServer}, {"http", httptest.NewServer}} {
			for _, withImages := range []bool{false, true} {
				t.Run(fmt.Sprintf("%s/%s/images=%t", p.name, scheme.name, withImages), func(t *testing.T) {
					input := Input{Instructions: "rules", Text: "data"}
					var images, apiKey, bearer, header string
					if withImages {
						input.Images = []Image{{"image/png", []byte{1, 2}}, {"image/webp", []byte{3}}}
						images, apiKey = p.images, "explicit"
						if p.name == AnthropicMessages {
							header = apiKey
						} else {
							bearer = "Bearer " + apiKey
						}
					}
					var calls atomic.Int32
					server := scheme.serve(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
						calls.Add(1)
						if r.Method != http.MethodPost || r.URL.RequestURI() != "/gateway/v1"+p.path || r.Header.Get("Content-Type") != "application/json" {
							t.Errorf("unexpected request %s %s", r.Method, r.URL.RequestURI())
						}
						if r.Header.Get("Authorization") != bearer || r.Header.Get("x-api-key") != header ||
							r.Header.Get("X-Injected") != "" || r.Header.Get("OpenAI-Organization") != "" || r.Header.Get("OpenAI-Project") != "" {
							t.Error("wrong auth or inherited process headers")
						}
						var got, want any
						body, err := io.ReadAll(r.Body)
						if err != nil || json.Unmarshal(body, &got) != nil || json.Unmarshal(fmt.Appendf(nil, p.request, images), &want) != nil ||
							!reflect.DeepEqual(got, want) {
							t.Errorf("unexpected SDK request %s", body)
						}
						w.Header().Set("Content-Type", "application/json")
						fmt.Fprintf(w, p.format, approved)
					}))
					defer server.Close()
					gate := New(Config{Protocol: p.name, BaseURL: server.URL + "/gateway", APIKey: apiKey, Model: "test"}, server.Client())
					got, err := gate.Review(t.Context(), input)
					if err != nil || got != (Verdict{"approve", "within_policy"}) || calls.Load() != 1 {
						t.Fatalf("Review = %+v, %v, requests = %d", got, err, calls.Load())
					}
				})
			}
		}
	}
}

func TestSDKResults(t *testing.T) {
	for _, p := range protocols {
		success := fmt.Sprintf(p.format, approved)
		parts, tools := `"content":[`, `"content":[`
		switch p.name {
		case OpenAIChatCompletions:
			parts, tools = `"message":{`, `"message":{`
		case OpenAIResponses:
			tools = `"output":[`
		}
		for _, tc := range []struct {
			name   string
			status int
			body   string
			want   Verdict
			err    error
		}{
			{"deny", 200, fmt.Sprintf(p.format, denied), Verdict{"deny", "outside_scope"}, nil},
			{"escalate", 200, fmt.Sprintf(p.format, review), Verdict{"escalate", "ambiguous_effect"}, nil},
			{"refusal", 200, strings.Replace(success, parts, parts+p.refusal, 1), Verdict{}, ErrInvalidOutput},
			{"tool_call", 200, strings.Replace(success, tools, tools+p.tool, 1), Verdict{}, ErrInvalidOutput},
			{"extra_choice_or_block", 200, strings.Replace(success, "]", ",{}]", 1), Verdict{}, ErrInvalidOutput},
			{"truncated", 200, strings.Replace(success, p.stop, p.truncated, 1), Verdict{}, ErrInvalidOutput},
			{"invalid_json", 200, fmt.Sprintf(p.format, "no"), Verdict{}, ErrInvalidOutput},
			{"bad_response", 200, success + "{}", Verdict{}, ErrInvalidOutput},
			{"empty", 200, "null", Verdict{}, ErrInvalidOutput},
			{"bad_request", 400, "private", Verdict{}, failure("upstream_bad_request")},
			{"auth", 401, `{"error":{"message":"private"}}`, Verdict{}, failure("upstream_auth")},
			{"forbidden", 403, "private", Verdict{}, failure("upstream_forbidden")},
			{"not_found", 404, "", Verdict{}, failure("upstream_not_found")},
			{"rate_limited", 429, `{"error":{"message":"private"}}`, Verdict{}, failure("upstream_rate_limited")},
			{"unavailable", 503, `{"error":{"message":"private"}}`, Verdict{}, failure("upstream_server_error")},
			{"unexpected_status", 302, success, Verdict{}, errUnavailable},
		} {
			t.Run(p.name+"/"+tc.name, func(t *testing.T) {
				var calls atomic.Int32
				server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					calls.Add(1)
					w.Header().Set("Content-Type", "application/json")
					w.WriteHeader(tc.status)
					io.WriteString(w, tc.body)
				}))
				defer server.Close()
				gate := New(Config{Protocol: p.name, BaseURL: server.URL, Model: "test"}, server.Client())
				got, err := gate.Review(t.Context(), Input{Instructions: "rules", Text: "data"})
				if !errors.Is(err, tc.err) || got != tc.want || calls.Load() != 1 {
					t.Errorf("Review = %+v, %v, requests = %d", got, err, calls.Load())
				}
			})
		}
	}
}

func TestSDKDeadline(t *testing.T) {
	for _, p := range protocols {
		t.Run(p.name, func(t *testing.T) {
			t.Parallel()
			release := make(chan struct{})
			var calls atomic.Int32
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls.Add(1)
				<-release
				w.Header().Set("Content-Type", "application/json")
				fmt.Fprintf(w, p.format, approved)
			}))
			defer server.Close()
			defer close(release)
			ctx, cancel := context.WithTimeout(t.Context(), time.Second)
			defer cancel()
			gate := New(Config{Protocol: p.name, BaseURL: server.URL, Model: "test"}, server.Client())
			got, err := gate.Review(ctx, Input{Instructions: "rules", Text: "data"})
			if !errors.Is(err, context.DeadlineExceeded) || got != (Verdict{}) || calls.Load() != 1 {
				t.Errorf("Review = %+v, %v, requests = %d", got, err, calls.Load())
			}
		})
	}
}

func TestRejectAmbiguousVerdicts(t *testing.T) {
	for _, output := range []string{
		`{"decision":"approve"}`,
		`{"decision":"approve","reason_code":"outside_scope"}`,
		`{"decision":"approve","reason_code":"within_policy","reason":"extra"}`,
		`{"decision":"approve","reason_code":"within_policy","decision":"approve"}`,
		`{"decision":"approve","reason_CODE":"within_policy"}`,
		`{"decision":"ignore","reason_code":"ambiguous_effect"}`,
		`{"decision":"escalate","reason_code":null}`,
		approved + " extra", approved + approved,
	} {
		t.Run(output, func(t *testing.T) {
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				fmt.Fprintf(w, protocols[0].format, output)
			}))
			defer server.Close()
			gate := New(Config{Protocol: OpenAIChatCompletions, BaseURL: server.URL, Model: "test"}, server.Client())
			got, err := gate.Review(t.Context(), Input{Instructions: "rules", Text: "data"})
			if !errors.Is(err, ErrInvalidOutput) || got != (Verdict{}) {
				t.Errorf("Review = %+v, %v", got, err)
			}
		})
	}
}

func TestRejectUnsupportedImagesBeforeRequest(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Error("input with unsupported images reached the upstream")
	}))
	defer server.Close()
	gate := New(Config{Protocol: OpenAIResponses, BaseURL: server.URL, Model: "test"}, server.Client())
	for _, images := range [][]Image{
		{{"image/gif", []byte{1}}},
		{{"image/jpeg", nil}},
		{{"image/webp", make([]byte, limits.ImageOutputBytes)}, {"image/png", []byte{1}}},
	} {
		if _, err := gate.Review(t.Context(), Input{Instructions: "rules", Text: "data", Images: images}); !errors.Is(err, ErrInvalidInput) {
			t.Errorf("Review = %v, want invalid input", err)
		}
	}
}

func TestNormalizeBaseURL(t *testing.T) {
	for _, raw := range []string{
		"https://gateway.example", "https://gateway.example:8443/ai", "https://[::1]/prefix/path",
		"http://gateway.svc.cluster.local/ai", "http://10.0.0.5", "http://127.0.0.1:9001",
		"http://[::1]/prefix", "http://[fd42::1234]", "http://100.64.1.2",
	} {
		if got, err := NormalizeBaseURL(raw + "///"); err != nil || got != raw {
			t.Errorf("NormalizeBaseURL(%q) = %q, %v", raw, got, err)
		}
	}
	for _, raw := range []string{
		"", "/root", "ftp://gateway", "https://", "https://gateway:0", "https://gateway:99999",
		"http://8.8.8.8", "http://[::ffff:8.8.8.8]", "http://[2001:4860::8888]", "https://0.0.0.0",
		"http://100.100.100.200", "https://169.254.169.254", "https://[fd00:ec2::254]",
		"http://METADATA.Google.Internal./prefix", "https://metadata.azure.internal", "http://metadata",
		"https://a:b@gateway", "https://gateway/a?key=a", "https://gateway?", "https://gateway#",
		"https://gateway/root/v1/", "https://gateway/v1/messages", "https://gateway/root/chat/completions",
		"https://gateway/%761/responses", "https://gateway/root/../prefix",
	} {
		if _, err := NormalizeBaseURL(raw); err == nil {
			t.Errorf("accepted %q", raw)
		}
	}
}
