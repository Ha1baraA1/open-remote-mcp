package integration

import (
	"bufio"
	"bytes"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"io"
	"maps"
	"math/big"
	mathrand "math/rand/v2"
	"mime"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/Ha1baraA1/open-remote-mcp/internal/config"
	"github.com/Ha1baraA1/open-remote-mcp/internal/device"
	"github.com/Ha1baraA1/open-remote-mcp/internal/limits"
	"github.com/Ha1baraA1/open-remote-mcp/internal/testutil"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	_ "github.com/jackc/pgx/v5/stdlib"
	"go.opentelemetry.io/otel/propagation"
)

const (
	testUsername = "integration-admin"
	testPassword = "integration-password-0123456789"
)

var binaryDir string

func TestMain(m *testing.M) {
	dir, err := os.MkdirTemp("", "remote-mcp-integration-bin-")
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	binaryDir = dir
	code := m.Run()
	if err := os.RemoveAll(dir); err != nil {
		fmt.Fprintf(os.Stderr, "remove integration binaries: %v\n", err)
		code = 1
	}
	os.Exit(code)
}

var hubBinary = raceBinary("hub")
var agentBinary = raceBinary("agent")

func raceBinary(name string) func(*testing.T) string {
	build := sync.OnceValues(func() (string, error) {
		path := filepath.Join(binaryDir, name)
		cmd := exec.Command("go", "build", "-race", "-o", path, "./cmd/"+name)
		cmd.Dir = ".."
		if output, err := cmd.CombinedOutput(); err != nil {
			return "", fmt.Errorf("build %s: %w\n%s", name, err, output)
		}
		return path, nil
	})
	return func(t *testing.T) string {
		t.Helper()
		path, err := build()
		testutil.NoError(t, err)
		return path
	}
}

func newBrowser(t *testing.T) *http.Client {
	t.Helper()
	jar, err := cookiejar.New(nil)
	testutil.NoError(t, err)
	return &http.Client{
		Jar: jar, Timeout: 15 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

func consoleRequest(client *http.Client, method, base, path string, value any, extraHeaders map[string]string) (int, http.Header, []byte, error) {
	headers := map[string]string{"Accept": "application/json"}
	if method != http.MethodGet && method != http.MethodHead {
		headers["Origin"] = base
	}
	var body io.Reader
	if value != nil {
		data, err := json.Marshal(value)
		if err != nil {
			return 0, nil, nil, err
		}
		body = bytes.NewReader(data)
		headers["Content-Type"] = "application/json"
	}
	for key, value := range extraHeaders {
		headers[http.CanonicalHeaderKey(key)] = value
	}
	return do(client, method, base+path, body, headers)
}

func proxyConsoleHeaders(reauth bool) map[string]string {
	headers := map[string]string{"Remote-User": testUsername}
	if reauth {
		headers["X-Console-Reauth-Confirm"] = "1"
	}
	return headers
}

func proxyDeviceHeaders(generation string) map[string]string {
	headers := proxyConsoleHeaders(true)
	headers["If-Match"] = `"` + generation + `"`
	return headers
}

type consoleDevice struct {
	ID, Generation, TargetVersion string
	Online                        bool
	AllowedRoots                  []string
	Agent                         *struct {
		Version, OS, Arch, Variant string
		CanUpdate                  bool
	}
	UpdateStatus *struct {
		LastAbort *struct{ Version, Stage, Reason string }
	}
	Telemetry *struct {
		LastHeartbeatAt time.Time
		RTTMs, MemBytes int64
	}
}

type consoleInventory struct {
	UpdatesConfigured bool
	Devices           []consoleDevice
}

func (inventory consoleInventory) device(t *testing.T, id string) consoleDevice {
	t.Helper()
	for _, d := range inventory.Devices {
		if d.ID == id {
			return d
		}
	}
	t.Fatalf("console omitted device %s", id)
	return consoleDevice{}
}

func readConsoleDevice(t *testing.T, client *http.Client, base, id string) consoleDevice {
	t.Helper()
	var inventory consoleInventory
	readConsoleJSON(t, client, base, "/api/devices", &inventory)
	return inventory.device(t, id)
}

func putConsolePolicy(t *testing.T, client *http.Client, base, scope, tool, mode string, actor map[string]string) {
	t.Helper()
	var matrix struct {
		Scopes []struct{ ID, Generation string }
		Groups []struct {
			Tools []struct {
				Name  string
				Cells []struct{ Scope, Revision string }
			}
		}
	}
	path := "/api/policies"
	if scope == "*" {
		path = "/api/admin/policies"
	}
	expectConsoleJSON(t, client, http.MethodGet, base, path, nil, actor, http.StatusOK, &matrix)
	headers := make(map[string]string)
	maps.Copy(headers, actor)
	if scope != "*" {
		path += "/" + scope
		for _, device := range matrix.Scopes {
			if device.ID == scope {
				headers["If-Match"] = `"` + device.Generation + `"`
			}
		}
	}
	var revision string
	for _, group := range matrix.Groups {
		for _, row := range group.Tools {
			if row.Name == tool {
				for _, cell := range row.Cells {
					if cell.Scope == scope {
						revision = cell.Revision
					}
				}
			}
		}
	}
	testutil.Requiref(t, revision != "", "missing policy revision for %s/%s", scope, tool)
	input := map[string][]map[string]any{"changes": {{
		"tool": tool, "mode": mode, "expectedRevision": revision,
		"syncHumanTimeoutSeconds": nil, "asyncHumanTimeoutSeconds": nil,
	}}}
	if mode == "auto" {
		input["changes"][0]["onTimeout"] = "deny"
	}
	status, response, body, err := consoleRequest(client, http.MethodPut, base, path, input, headers)
	testutil.Requiref(t, err == nil && status == http.StatusNoContent && len(body) == 0 &&
		response.Get("Cache-Control") == "no-store" && response.Get("Location") == "",
		"console policy update %s/%s: HTTP %d (%v)", scope, tool, status, err)
}

func consoleResponse(t *testing.T, client *http.Client, method, base, path string, value any, extraHeaders map[string]string, wantStatus int, media string, target any) (http.Header, []byte) {
	t.Helper()
	status, headers, body, err := consoleRequest(client, method, base, path, value, extraHeaders)
	if strings.HasSuffix(path, "/claim") {
		path = "secret claim"
	}
	testutil.Requiref(t, err == nil && status == wantStatus, "console API %s %s: HTTP %d, want %d (%v)", method, path, status, wantStatus, err)
	mediaType, _, err := mime.ParseMediaType(headers.Get("Content-Type"))
	if err != nil || mediaType != media || headers.Get("Cache-Control") != "no-store" || headers.Get("Location") != "" {
		t.Fatalf("console API %s %s: expected a non-cacheable %s response without a redirect", method, path, media)
	}
	if target != nil {
		if err := json.Unmarshal(body, target); err != nil {
			t.Fatalf("console API %s %s: decode response: %v", method, path, err)
		}
	} else if !json.Valid(body) {
		t.Fatalf("console API %s %s: invalid JSON response", method, path)
	}
	return headers, body
}

func expectConsoleJSON(t *testing.T, client *http.Client, method, base, path string, value any, extraHeaders map[string]string, wantStatus int, target any) []byte {
	t.Helper()
	_, body := consoleResponse(t, client, method, base, path, value, extraHeaders, wantStatus, "application/json", target)
	return body
}

type consoleProblem struct {
	Status            int `json:"status"`
	Type, Title, Code string
	Reauth            *struct {
		Mode        string
		HasPassword bool
		Providers   []struct{ ID, DisplayName string }
	}
}

func expectConsoleProblem(t *testing.T, client *http.Client, method, base, path string, value any, extraHeaders map[string]string, wantStatus int, wantCode string) consoleProblem {
	t.Helper()
	var problem consoleProblem
	consoleResponse(t, client, method, base, path, value, extraHeaders, wantStatus, "application/problem+json", &problem)
	if problem.Status != wantStatus || problem.Code != wantCode || problem.Type != "urn:rmcp:problem:"+wantCode || problem.Title == "" {
		t.Fatalf("console API %s: problem status=%d code=%q, want %d/%s", method, problem.Status, problem.Code, wantStatus, wantCode)
	}
	return problem
}

func readConsoleJSON(t *testing.T, client *http.Client, base, path string, target any) []byte {
	t.Helper()
	return expectConsoleJSON(t, client, http.MethodGet, base, path, nil, proxyConsoleHeaders(false), http.StatusOK, target)
}

type issuedConsoleSecret struct {
	DeviceID   string `json:"deviceId"`
	TokenID    string `json:"tokenId"`
	SecretKey  string `json:"secretKey"`
	SecretPath string `json:"secretPath"`
}

func claimConsoleSecret(t *testing.T, client *http.Client, base, kind, key string, extraHeaders map[string]string, target any) {
	t.Helper()
	testutil.Requiref(t, key != "", "console omitted the %s secret key", kind)
	path := "/api/" + kind + "-secrets/" + url.PathEscape(key) + "/claim"
	headers, _ := consoleResponse(t, client, http.MethodPost, base, path, struct{}{}, extraHeaders, http.StatusOK, "application/json", target)
	testutil.Requiref(t, headers.Get("Referrer-Policy") == "no-referrer", "claim %s secret: missing no-referrer policy", kind)
}

func issueDevice(t *testing.T, client *http.Client, base, id, description string, headers map[string]string) issuedConsoleSecret {
	t.Helper()
	var issued issuedConsoleSecret
	expectConsoleJSON(t, client, http.MethodPost, base, "/api/devices",
		map[string]string{"id": id, "description": description}, headers, http.StatusCreated, &issued)
	testutil.Requiref(t, issued.DeviceID == id && issued.SecretKey != "", "console omitted the credential for device %q", id)
	return issued
}

func claimDevice(t *testing.T, client *http.Client, base string, issued issuedConsoleSecret, headers map[string]string) string {
	t.Helper()
	var secret struct{ DeviceID, Token string }
	claimConsoleSecret(t, client, base, "device", issued.SecretKey, headers, &secret)
	if secret.DeviceID != issued.DeviceID || len(secret.Token) < 32 {
		t.Fatalf("credential API omitted a valid token for device %q", issued.DeviceID)
	}
	return secret.Token
}

func createConsoleDevice(t *testing.T, client *http.Client, base, id, description string) string {
	t.Helper()
	headers := proxyConsoleHeaders(false)
	issued := issueDevice(t, client, base, id, description, headers)
	return claimDevice(t, client, base, issued, headers)
}

func registerOAuthClient(t *testing.T, browser *http.Client, base, name string) string {
	t.Helper()
	payload, err := json.Marshal(map[string]any{
		"client_name": name, "redirect_uris": []string{"http://127.0.0.1/callback"},
		"token_endpoint_auth_method": "none", "grant_types": []string{"authorization_code", "refresh_token"},
	})
	testutil.NoError(t, err)
	status, _, body, err := do(browser, http.MethodPost, base+"/oauth/register", bytes.NewReader(payload), map[string]string{"Content-Type": "application/json"})
	var data struct {
		ClientID string `json:"client_id"`
	}
	if err != nil || status != http.StatusCreated || json.Unmarshal(body, &data) != nil || data.ClientID == "" {
		t.Fatalf("dynamic client registration failed: %d (%v)", status, err)
	}
	return data.ClientID
}

type accessClaims struct {
	UserID      string `json:"sub"`
	Audience    string `json:"aud"`
	GrantID     string `json:"grant_id"`
	GlobalEpoch *int64 `json:"ver"`
	UserEpoch   int64  `json:"uver"`
}

func readAccessClaims(t *testing.T, access string) accessClaims {
	t.Helper()
	parts := strings.Split(access, ".")
	testutil.Require(t, len(parts) == 3, "access token is missing JWT segments")
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	var claims accessClaims
	if err != nil || json.Unmarshal(payload, &claims) != nil || claims.UserID == "" || claims.GrantID == "" || claims.UserEpoch < 1 || claims.GlobalEpoch == nil {
		t.Fatal("access token lacks stable account, grant or epoch claims")
	}
	return claims
}

type authorization struct {
	client                        *http.Client
	base, clientID                string
	flowID, csrf, state, verifier string
}

func hiddenField(t *testing.T, body []byte, name string) string {
	t.Helper()
	matches := regexp.MustCompile(`name="` + regexp.QuoteMeta(name) + `" value="([^"]+)"`).FindSubmatch(body)
	testutil.Requiref(t, len(matches) == 2, "page has no %s: %s", name, body)
	return html.UnescapeString(string(matches[1]))
}

func beginAuthorization(t *testing.T, client *http.Client, base, clientID, state string) authorization {
	t.Helper()
	verifier := strings.Repeat("v", 64)
	digest := sha256.Sum256([]byte(verifier))
	query := url.Values{
		"client_id": {clientID}, "response_type": {"code"}, "redirect_uri": {"http://127.0.0.1/callback"},
		"scope": {"mcp:tools"}, "resource": {base + "/mcp"}, "state": {state},
		"code_challenge_method": {"S256"}, "code_challenge": {base64.RawURLEncoding.EncodeToString(digest[:])},
	}
	_, body := fetchPage(t, client, base+"/oauth/authorize?"+query.Encode(), http.StatusOK)
	return authorization{
		client: client, base: base, clientID: clientID, state: state, verifier: verifier,
		flowID: hiddenField(t, body, "flow_id"), csrf: hiddenField(t, body, "csrf_token"),
	}
}

func (flow authorization) login(t *testing.T, username, password string, want int) []byte {
	t.Helper()
	_, body := postForm(t, flow.client, flow.base+"/oauth/login", url.Values{
		"flow_id": {flow.flowID}, "csrf_token": {flow.csrf}, "username": {username}, "password": {password},
	}, want)
	return body
}

func (flow authorization) finishOIDC(t *testing.T, providerID string) tokens {
	t.Helper()
	headers, _ := postForm(t, flow.client, flow.base+"/oauth/login/oidc/"+providerID, url.Values{
		"flow_id": {flow.flowID}, "csrf_token": {flow.csrf},
	}, http.StatusSeeOther)
	headers, _ = fetchPage(t, flow.client, headers.Get("Location"), http.StatusFound)
	_, body := fetchPage(t, flow.client, headers.Get("Location"), http.StatusOK)
	return flow.consent(t, body)
}

func (flow authorization) consent(t *testing.T, body []byte) tokens {
	t.Helper()
	return flow.consentScope(t, body, device.AllDevicesScope())
}

func (flow authorization) consentScope(t *testing.T, body []byte, scope device.DeviceScope) tokens {
	t.Helper()
	client, base := flow.client, flow.base
	flowID, csrf := hiddenField(t, body, "flow_id"), hiddenField(t, body, "csrf_token")
	consent := url.Values{
		"flow_id":    {flowID},
		"csrf_token": {base64.RawURLEncoding.EncodeToString(make([]byte, 32))},
		"decision":   {"allow"},
		"scope_mode": {scope.Mode},
	}
	for id, rule := range scope.Devices {
		if scope.Mode == device.DeviceScopeSelected {
			consent.Set("device_"+id, "1")
		}
		if rule.Visibility != "" {
			consent.Set("visibility_"+id, rule.Visibility)
		}
	}
	postForm(t, client, base+"/oauth/consent", consent, http.StatusForbidden)
	consent.Set("csrf_token", csrf)
	headers, body := postForm(t, client, base+"/oauth/consent", consent, http.StatusOK)
	if !strings.HasPrefix(headers.Get("Content-Type"), "text/html") || headers.Get("Location") != "" {
		t.Fatal("consent: expected an HTML response without an HTTP redirect")
	}
	refresh := regexp.MustCompile(`<meta http-equiv="refresh" content="0;url=([^"]+)">`).FindSubmatch(body)
	link := regexp.MustCompile(`<a href="([^"]+)" rel="noreferrer">`).FindSubmatch(body)
	if len(refresh) != 2 || len(link) != 2 || !bytes.Equal(refresh[1], link[1]) {
		t.Fatal("consent return page must offer automatic navigation and a matching fallback link")
	}
	redirect, err := url.Parse(html.UnescapeString(string(refresh[1])))
	if err != nil || redirect.Host != "127.0.0.1" || redirect.Path != "/callback" || redirect.Query().Get("state") != flow.state ||
		redirect.Query().Get("code") == "" || redirect.Query().Get("iss") != base {
		t.Fatalf("consent navigation lost the callback, code, state or issuer: %v", err)
	}
	exchange := url.Values{
		"grant_type": {"authorization_code"}, "client_id": {flow.clientID}, "code": {redirect.Query().Get("code")},
		"code_verifier": {strings.Repeat("w", 64)}, "redirect_uri": {"http://127.0.0.1/callback"}, "resource": {base + "/mcp"},
	}
	postForm(t, client, base+"/oauth/token", exchange, http.StatusBadRequest)
	exchange.Set("code_verifier", flow.verifier)
	return exchangeTokens(t, client, base, exchange, http.StatusOK)
}

type tokens struct {
	Access  string `json:"access_token"`
	Refresh string `json:"refresh_token"`
}

func refresh(t *testing.T, client *http.Client, base, clientID, token string, want int) tokens {
	t.Helper()
	return exchangeTokens(t, client, base, url.Values{
		"grant_type": {"refresh_token"}, "client_id": {clientID}, "refresh_token": {token}, "resource": {base + "/mcp"},
	}, want)
}

func exchangeTokens(t *testing.T, client *http.Client, base string, values url.Values, want int) tokens {
	t.Helper()
	_, body := postForm(t, client, base+"/oauth/token", values, want)
	var value tokens
	if want == http.StatusOK && (json.Unmarshal(body, &value) != nil || value.Access == "" || value.Refresh == "") {
		t.Fatalf("%s: expected access and refresh tokens", values.Get("grant_type"))
	}
	return value
}

func fetchPage(t *testing.T, client *http.Client, target string, want int) (http.Header, []byte) {
	t.Helper()
	status, response, body, err := do(client, http.MethodGet, target, nil, nil)
	if err != nil || status != want {
		path, _, _ := strings.Cut(target, "?")
		t.Fatalf("GET %s returned %d, want %d (%v)", path, status, want, err)
	}
	return response, body
}

func postForm(t *testing.T, client *http.Client, target string, values url.Values, want ...int) (http.Header, []byte) {
	t.Helper()
	u, err := url.Parse(target)
	testutil.NoError(t, err)
	status, headers, body, err := do(client, http.MethodPost, target, strings.NewReader(values.Encode()), map[string]string{
		"Content-Type": "application/x-www-form-urlencoded",
		"Origin":       u.Scheme + "://" + u.Host,
	})
	if err != nil || !slices.Contains(want, status) {
		t.Fatalf("POST %s returned %d, want %v (%v)", u.Path, status, want, err)
	}
	return headers, body
}

func do(client *http.Client, method, target string, body io.Reader, headers map[string]string) (int, http.Header, []byte, error) {
	req, err := http.NewRequest(method, target, body)
	if err != nil {
		return 0, nil, nil, err
	}
	for key, value := range headers {
		req.Header.Set(key, value)
	}
	resp, err := client.Do(req)
	if err != nil {
		// Request URLs can carry a one-time reset or claim token.
		if e, ok := err.(*url.Error); ok {
			err = e.Err
		}
		return 0, nil, nil, err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, limits.ToolResultBytes*4))
	return resp.StatusCode, resp.Header, data, err
}

type rpcResult struct {
	IsError         bool            `json:"isError"`
	Structured      json.RawMessage `json:"structuredContent"`
	ProtocolVersion string          `json:"protocolVersion"`
	Instructions    string          `json:"instructions"`
	Tools           []struct {
		Name string `json:"name"`
	} `json:"tools"`
}

func callTool(ctx context.Context, client *http.Client, base, access string, id int, name string, args map[string]any, ready ...chan<- struct{}) (rpcResult, error) {
	return callRPC(ctx, client, base, access, id, "tools/call", map[string]any{"name": name, "arguments": args}, ready...)
}

func callRPC(ctx context.Context, client *http.Client, base, access string, id int, method string, params any, ready ...chan<- struct{}) (rpcResult, error) {
	request, err := json.Marshal(map[string]any{
		"jsonrpc": "2.0", "id": id, "method": method, "params": params,
	})
	if err != nil {
		return rpcResult{}, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, base+"/mcp", bytes.NewReader(request))
	if err != nil {
		return rpcResult{}, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	req.Header.Set("Authorization", "Bearer "+access)
	req.Header.Set("MCP-Protocol-Version", "2025-06-18")
	propagation.TraceContext{}.Inject(ctx, propagation.HeaderCarrier(req.Header))
	resp, err := client.Do(req)
	if err != nil {
		return rpcResult{}, err
	}
	defer resp.Body.Close()
	var reader io.Reader = resp.Body
	if len(ready) != 0 {
		if !strings.HasPrefix(resp.Header.Get("Content-Type"), "text/event-stream") {
			return rpcResult{}, fmt.Errorf("pending call did not produce an SSE stream: HTTP %d", resp.StatusCode)
		}
		buffered := bufio.NewReader(resp.Body)
		line, err := buffered.ReadString('\n')
		if err != nil || !strings.HasPrefix(line, ":") {
			return rpcResult{}, fmt.Errorf("pending call did not receive a keepalive: %q: %v", line, err)
		}
		ready[0] <- struct{}{}
		reader = io.MultiReader(strings.NewReader(line), buffered)
	}
	body, err := io.ReadAll(io.LimitReader(reader, limits.ToolResultBytes*4))
	if err != nil || resp.StatusCode != http.StatusOK {
		return rpcResult{}, fmt.Errorf("MCP HTTP %d: %s: %v", resp.StatusCode, body[:min(len(body), 2048)], err)
	}
	if strings.HasPrefix(resp.Header.Get("Content-Type"), "text/event-stream") {
		for line := range strings.SplitSeq(string(body), "\n") {
			if strings.HasPrefix(line, "data: ") {
				body = []byte(strings.TrimPrefix(line, "data: "))
			}
		}
	}
	var message struct {
		Result rpcResult       `json:"result"`
		Error  json.RawMessage `json:"error"`
	}
	if err := json.Unmarshal(body, &message); err != nil || len(message.Error) != 0 || method == "tools/call" && len(message.Result.Structured) == 0 {
		return rpcResult{}, fmt.Errorf("MCP response: %s: %v", body[:min(len(body), 2048)], err)
	}
	return message.Result, nil
}

func notify(t *testing.T, client *http.Client, base, access, message string) {
	t.Helper()
	status, _, response, err := do(client, http.MethodPost, base+"/mcp", strings.NewReader(message), map[string]string{
		"Content-Type": "application/json", "Accept": "application/json, text/event-stream",
		"Authorization": "Bearer " + access, "MCP-Protocol-Version": "2025-06-18",
	})
	testutil.Requiref(t, err == nil && status == http.StatusAccepted, "MCP notification: status=%d body=%s err=%v", status, response, err)
}

type toolOutcome struct {
	result rpcResult
	err    error
}

func startToolCall(ctx context.Context, client *http.Client, base, access string, id int, name string, args map[string]any) <-chan toolOutcome {
	done := make(chan toolOutcome, 1)
	go func() {
		result, err := callTool(ctx, client, base, access, id, name, args)
		done <- toolOutcome{result, err}
	}()
	return done
}

type toolFailure struct {
	Status     string
	Error      string
	Candidates []struct{ ID string }
}

func expectToolFailure(t *testing.T, client *http.Client, base, access string, id int, name string, args map[string]any, status string) toolFailure {
	t.Helper()
	result, err := callTool(t.Context(), client, base, access, id, name, args)
	var failure toolFailure
	if err != nil || !result.IsError || json.Unmarshal(result.Structured, &failure) != nil || status != "" && failure.Status != status {
		t.Fatalf("%s: want failure %q, got %s (%v)", name, status, result.Structured, err)
	}
	return failure
}

func assertContent(t *testing.T, client *http.Client, base, access, device, path, want string) string {
	t.Helper()
	result, err := callTool(t.Context(), client, base, access, 1, "read_file", map[string]any{"device": device, "path": path})
	var page struct {
		Content      string
		FileRevision string `json:"file_revision"`
	}
	if err != nil || result.IsError || json.Unmarshal(result.Structured, &page) != nil || !strings.Contains(page.Content, want) || page.FileRevision == "" {
		t.Fatalf("read_file on %s: %+v (%v), expected %q", device, result, err, want)
	}
	return page.FileRevision
}

func assertFileDenied(t *testing.T, client *http.Client, base, access, device, path string) {
	t.Helper()
	result, err := callTool(context.Background(), client, base, access, 1, "read_file", map[string]any{"device": device, "path": path})
	testutil.Requiref(t, err == nil && result.IsError, "read_file on %s should deny %s: %+v (%v)", device, path, result, err)
}

type listedDevice struct {
	ID           string
	Online       bool
	Ask          []string
	AllowedRoots json.RawMessage `json:"allowed_roots"`
}

func listDevices(client *http.Client, base, access string) ([]listedDevice, error) {
	result, err := callTool(context.Background(), client, base, access, 1, "list_devices", map[string]any{})
	var data struct{ Devices []listedDevice }
	if err != nil || result.IsError || json.Unmarshal(result.Structured, &data) != nil {
		return nil, fmt.Errorf("list_devices: %s (%v)", result.Structured, err)
	}
	for _, d := range data.Devices {
		if d.ID == "" {
			return nil, fmt.Errorf("list_devices: missing device id")
		}
	}
	return data.Devices, nil
}

func assertAllowedRoots(t *testing.T, client *http.Client, base, access, id string, want []string) {
	t.Helper()
	devices, err := listDevices(client, base, access)
	testutil.NoError(t, err)
	for _, d := range devices {
		if d.ID != id {
			continue
		}
		var got []string
		if (d.AllowedRoots == nil) != (want == nil) ||
			want != nil && (json.Unmarshal(d.AllowedRoots, &got) != nil || !slices.Equal(got, want)) {
			t.Fatalf("allowed_roots for %s: got %s, want %v", id, d.AllowedRoots, want)
		}
		return
	}
	t.Fatalf("device %s missing from list_devices", id)
}

func deviceOnline(client *http.Client, base, access, id string, online bool) bool {
	devices, err := listDevices(client, base, access)
	return err == nil && slices.ContainsFunc(devices, func(d listedDevice) bool { return d.ID == id && d.Online == online })
}

func assertDevice(t *testing.T, client *http.Client, base, access, id string, online bool) {
	t.Helper()
	testutil.Requiref(t, deviceOnline(client, base, access, id, online), "device %s did not have online=%v", id, online)
}

func assertUnauthorized(t *testing.T, client *http.Client, base, access string) {
	t.Helper()
	status, _, body, err := do(client, http.MethodPost, base+"/mcp", strings.NewReader(`{}`), map[string]string{
		"Content-Type": "application/json", "Accept": "application/json, text/event-stream", "Authorization": "Bearer " + access,
	})
	testutil.Requiref(t, err == nil && status == http.StatusUnauthorized, "revoked access token: status=%d body=%s err=%v", status, body, err)
}

type testIDP struct {
	*httptest.Server
	invalidSignature atomic.Bool
}

type idpOptions struct {
	clientID, secret, keyID, subject, accessToken string
	wantScopes                                    []string
	claims                                        map[string]any
}

func newIDP(t *testing.T) *testIDP {
	return newConfiguredIDP(t, idpOptions{
		clientID: "test-client", secret: "test-secret", keyID: "test-key",
		subject: "test-sub", accessToken: "test-upstream-token",
	})
}

func newConfiguredIDP(t *testing.T, opts idpOptions) *testIDP {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	testutil.NoError(t, err)
	var server *httptest.Server
	idp := &testIDP{}
	var mu sync.Mutex
	type upstreamCode struct{ nonce, challenge string }
	codes := make(map[string]upstreamCode)
	mux := http.NewServeMux()
	mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode(map[string]any{
			"issuer": server.URL, "authorization_endpoint": server.URL + "/authorize", "token_endpoint": server.URL + "/token",
			"jwks_uri": server.URL + "/keys", "response_types_supported": []string{"code"}, "subject_types_supported": []string{"public"},
			"id_token_signing_alg_values_supported": []string{"RS256"},
		})
	})
	mux.HandleFunc("/keys", func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode(map[string]any{"keys": []any{map[string]any{
			"kty": "RSA", "kid": opts.keyID, "use": "sig", "alg": "RS256",
			"n": base64.RawURLEncoding.EncodeToString(key.N.Bytes()), "e": base64.RawURLEncoding.EncodeToString(big.NewInt(int64(key.E)).Bytes()),
		}}})
	})
	mux.HandleFunc("/authorize", func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		redirect, err := url.Parse(q.Get("redirect_uri"))
		if err != nil || redirect.Scheme != "http" || redirect.Hostname() != "127.0.0.1" || q.Get("client_id") != opts.clientID || q.Get("nonce") == "" || q.Get("state") == "" || q.Get("code_challenge_method") != "S256" || q.Get("code_challenge") == "" {
			http.Error(w, "invalid test authorization", http.StatusBadRequest)
			return
		}
		for _, scope := range opts.wantScopes {
			if !slices.Contains(strings.Fields(q.Get("scope")), scope) {
				http.Error(w, "missing required scope "+scope, http.StatusBadRequest)
				return
			}
		}
		var random [16]byte
		if _, err := rand.Read(random[:]); err != nil {
			http.Error(w, "random failure", http.StatusInternalServerError)
			return
		}
		code := base64.RawURLEncoding.EncodeToString(random[:])
		mu.Lock()
		codes[code] = upstreamCode{nonce: q.Get("nonce"), challenge: q.Get("code_challenge")}
		mu.Unlock()
		params := redirect.Query()
		params.Set("code", code)
		params.Set("state", q.Get("state"))
		redirect.RawQuery = params.Encode()
		http.Redirect(w, r, redirect.String(), http.StatusFound)
	})
	mux.HandleFunc("/token", func(w http.ResponseWriter, r *http.Request) {
		if err := r.ParseForm(); err != nil {
			http.Error(w, "invalid test token request", http.StatusBadRequest)
			return
		}
		id, secret, _ := r.BasicAuth()
		if id == "" {
			id, secret = r.Form.Get("client_id"), r.Form.Get("client_secret")
		}
		mu.Lock()
		code := codes[r.Form.Get("code")]
		delete(codes, r.Form.Get("code"))
		mu.Unlock()
		verifier := sha256.Sum256([]byte(r.Form.Get("code_verifier")))
		if id != opts.clientID || secret != opts.secret || code.nonce == "" || base64.RawURLEncoding.EncodeToString(verifier[:]) != code.challenge {
			http.Error(w, "invalid test code", http.StatusBadRequest)
			return
		}
		encode := func(value any) string {
			b, _ := json.Marshal(value)
			return base64.RawURLEncoding.EncodeToString(b)
		}
		now := time.Now()
		claims := map[string]any{
			"iss": server.URL, "sub": opts.subject, "aud": opts.clientID, "iat": now.Unix(), "exp": now.Add(time.Hour).Unix(), "nonce": code.nonce,
		}
		maps.Copy(claims, opts.claims)
		unsigned := encode(map[string]any{"alg": "RS256", "kid": opts.keyID, "typ": "JWT"}) + "." + encode(claims)
		hash := sha256.Sum256([]byte(unsigned))
		signature, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, hash[:])
		if err != nil {
			http.Error(w, "test signing failed", http.StatusInternalServerError)
			return
		}
		if idp.invalidSignature.Load() {
			signature[0] ^= 1
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]any{
			"access_token": opts.accessToken, "token_type": "Bearer", "id_token": unsigned + "." + base64.RawURLEncoding.EncodeToString(signature),
		})
	})
	server = httptest.NewServer(mux)
	t.Cleanup(server.Close)
	idp.Server = server
	return idp
}

type lockedBuffer struct {
	mu     sync.Mutex
	buffer bytes.Buffer
}

func (b *lockedBuffer) Write(data []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buffer.Write(data)
}

func (b *lockedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buffer.String()
}

type process struct {
	cmd      *exec.Cmd
	logs     lockedBuffer
	done     chan struct{}
	err      error
	forced   bool
	stopOnce sync.Once
}

func startProcess(t *testing.T, env []string, binary string, args ...string) *process {
	return startProcessOwned(t, t, env, binary, args...)
}

// owner outlives any scenario that restarts a shared process.
func startProcessOwned(t, owner *testing.T, env []string, binary string, args ...string) *process {
	t.Helper()
	p := &process{cmd: exec.Command(binary, args...), done: make(chan struct{})}
	p.cmd.Env = env
	p.cmd.Stdout, p.cmd.Stderr = &p.logs, &p.logs
	testutil.NoError(t, p.cmd.Start())
	go func() { p.err = p.cmd.Wait(); close(p.done) }()
	owner.Cleanup(func() {
		p.stop()
		if p.forced || p.err != nil {
			owner.Errorf("process %s stopped unsuccessfully (forced=%v): %v\n%s", p.cmd.Path, p.forced, p.err, p.logs.String())
		}
	})
	return p
}

func (p *process) stop() {
	p.stopOnce.Do(func() {
		select {
		case <-p.done:
			return
		default:
		}
		_ = p.cmd.Process.Signal(os.Interrupt)
		select {
		case <-p.done:
		case <-time.After(5 * time.Second):
			p.forced = true
			_ = p.cmd.Process.Kill()
			<-p.done
		}
	})
}

func waitFor(t *testing.T, p *process, ready func() bool) {
	t.Helper()
	deadline := time.Now().Add(20 * time.Second)
	for time.Now().Before(deadline) {
		if ready() {
			return
		}
		if p != nil {
			select {
			case <-p.done:
				t.Fatalf("process exited: %v\n%s", p.err, p.logs.String())
			default:
			}
		}
		time.Sleep(50 * time.Millisecond)
	}
	if p != nil {
		t.Fatalf("timed out waiting for process\n%s", p.logs.String())
	}
	t.Fatal("timed out waiting for expected event")
}

var allocatedTestAddresses sync.Map

func freeAddr(t *testing.T) string {
	t.Helper()
	for range 64 {
		// Hub binds only after bootstrap. Avoid the default ephemeral range
		// where outgoing requests can reuse a port before the child starts.
		address := fmt.Sprintf("127.0.0.1:%d", 10000+mathrand.IntN(20000))
		listener, err := net.Listen("tcp", address)
		if errors.Is(err, syscall.EADDRINUSE) {
			continue
		}
		testutil.NoError(t, err)
		// A Hub starts after configuration is written, so concurrent tests must reserve distinct addresses.
		_, used := allocatedTestAddresses.LoadOrStore(address, struct{}{})
		testutil.NoError(t, listener.Close())
		if !used {
			return address
		}
	}
	t.Fatal("could not allocate a unique loopback address")
	return ""
}

func writeJSON(t *testing.T, path string, value any) string {
	t.Helper()
	data, err := json.Marshal(value)
	testutil.NoError(t, err)
	testutil.NoError(t, os.WriteFile(path, data, 0600))
	return path
}

func newHubConfig(t *testing.T, mcpAuthMode, consoleAuthMode string) config.HubConfig {
	t.Helper()
	listen := config.ListenConfig{
		Public: freeAddr(t), Agent: freeAddr(t), Admin: freeAddr(t), Console: freeAddr(t),
	}
	cfg := config.HubConfig{
		Listen:                listen,
		PublicURL:             "http://" + listen.Public,
		ConsoleOrigin:         "http://" + listen.Console,
		AgentWSURL:            "ws://" + listen.Agent + "/agent/connect",
		AllowInsecureLoopback: true,
		MCPAuthMode:           mcpAuthMode,
		ConsoleAuth:           config.ConsoleAuthConfig{Mode: consoleAuthMode},
	}
	if mcpAuthMode == config.MCPAuthModeOAuthAndPAT {
		cfg.OAuth = &config.OAuthConfig{AllowLoopbackRedirects: true}
	}
	return cfg
}

func testSecret(t *testing.T) string {
	t.Helper()
	var key [32]byte
	if _, err := rand.Read(key[:]); err != nil {
		t.Fatalf("generate integration secret: %v", err)
	}
	return base64.StdEncoding.EncodeToString(key[:])
}

type hubFixture struct {
	owner       *testing.T
	path, admin string
	env         map[string]string
}

// The same Hub config, database and secrets survive restarts across subtests.
func prepareHub(t *testing.T, cfg config.HubConfig, dir string) *hubFixture {
	t.Helper()
	h := &hubFixture{
		owner: t, path: filepath.Join(dir, "hub.json"), admin: cfg.Listen.Admin,
		env: map[string]string{
			"REMOTE_MCP_ADMIN_TOKEN":  testSecret(t),
			"REMOTE_MCP_DATABASE_URL": disposablePostgres(t),
			"XDG_STATE_HOME":          filepath.Join(dir, "state"),
		},
	}
	if cfg.MCPAuthMode == config.MCPAuthModeOAuthAndPAT {
		h.env["REMOTE_MCP_OAUTH_KEY"] = testSecret(t)
	}
	if cfg.ConsoleAuth.Mode == config.ConsoleAuthModeBuiltin {
		h.env["REMOTE_MCP_CONSOLE_SESSION_KEY"] = testSecret(t)
	}
	writeJSON(t, h.path, cfg)
	return h
}

func (h *hubFixture) bootstrapProxyAdmin(t *testing.T, withPassword bool) {
	t.Helper()
	cmd := exec.CommandContext(t.Context(), hubBinary(t), "-config", h.path,
		"-bootstrap-admin", "-proxy-username", testUsername)
	cmd.Env = isolatedEnv(h.env)
	if withPassword {
		cmd.Args = append(cmd.Args, "-username", testUsername, "-display-name", "Integration Admin")
		cmd.Stdin = strings.NewReader(testPassword + "\n")
	}
	if output, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("bootstrap integration administrator: %v\n%s", err, output)
	}
}

func (h *hubFixture) start(t *testing.T) *process {
	t.Helper()
	hub := startProcessOwned(t, h.owner, isolatedEnv(h.env), hubBinary(t), "-config", h.path)
	probe := &http.Client{Timeout: time.Second}
	waitFor(t, hub, func() bool {
		status, _, _, err := do(probe, http.MethodGet, "http://"+h.admin+"/readyz", nil, nil)
		return err == nil && status == http.StatusOK
	})
	return hub
}

func startTestAgent(t *testing.T, dir, workspace, id, endpoint, token string) *process {
	t.Helper()
	const tokenEnv = "REMOTE_MCP_AGENT_TOKEN"
	path := writeJSON(t, filepath.Join(dir, "agent.json"), config.AgentConfig{
		DeviceID: id, HubWSURL: endpoint, TokenEnv: tokenEnv,
		ManagedConfig: config.ManagedConfig{
			Workspace: workspace, Terminal: config.TerminalConfig{Shell: "/bin/bash", LoginEnv: new(false)},
		},
	})
	return startProcess(t, isolatedEnv(map[string]string{
		tokenEnv: token, "XDG_STATE_HOME": filepath.Join(dir, "agent-state"),
	}), agentBinary(t), "-config", path)
}

func isolatedEnv(values map[string]string) []string {
	var env []string
	for _, value := range os.Environ() {
		key, _, _ := strings.Cut(value, "=")
		if _, overridden := values[key]; !overridden && !strings.HasPrefix(key, "REMOTE_MCP_") && !strings.HasPrefix(key, "AGENT_RELEASE_SIGNING_") {
			env = append(env, value)
		}
	}
	for key, value := range values {
		env = append(env, key+"="+value)
	}
	return env
}

// Creating and dropping databases can wait for a checkpoint on a busy CI runner.
const postgresDatabaseDDLTimeout = 2 * time.Minute

func disposablePostgres(t *testing.T) string {
	t.Helper()
	dsn := os.Getenv("TEST_JOB_POSTGRES_DSN")
	if dsn == "" {
		if os.Getenv("REMOTE_MCP_TEST_POSTGRES") != "1" {
			t.Skip("set TEST_JOB_POSTGRES_DSN or enable disposable Docker with REMOTE_MCP_TEST_POSTGRES=1")
		}
		dsn = dockerPostgres(t)
	}
	parsed, err := url.Parse(dsn)
	if err != nil || parsed.Opaque != "" || (parsed.Scheme != "postgres" && parsed.Scheme != "postgresql") {
		t.Fatal("TEST_JOB_POSTGRES_DSN must be a PostgreSQL URL for a role with CREATEDB")
	}
	query, err := url.ParseQuery(parsed.RawQuery)
	testutil.Require(t, err == nil, "TEST_JOB_POSTGRES_DSN contains an invalid query string")
	admin, err := sql.Open("pgx", dsn)
	testutil.Requiref(t, err == nil, "open PostgreSQL admin connection: %v", err)
	t.Cleanup(func() {
		if err := admin.Close(); err != nil {
			t.Errorf("close PostgreSQL admin connection: %v", err)
		}
	})

	waitForPostgres18(t, admin)

	var random [16]byte
	if _, err := rand.Read(random[:]); err != nil {
		t.Fatalf("generate integration database name: %v", err)
	}
	name := "rmcp_integration_" + hex.EncodeToString(random[:])
	identifier := pgx.Identifier{name}.Sanitize()
	ctx, cancel := context.WithTimeout(t.Context(), postgresDatabaseDDLTimeout)
	_, createErr := admin.ExecContext(ctx, "CREATE DATABASE "+identifier+" TEMPLATE template0")
	cancel()
	var pgErr *pgconn.PgError
	testutil.Requiref(t, !errors.As(createErr, &pgErr) || pgErr.Code != "42P04", "integration database %s already exists: %v", name, createErr)
	// A connection failure can obscure a successful CREATE. Only a confirmed
	// name collision skips cleanup, since that database belongs to another caller.
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), postgresDatabaseDDLTimeout)
		defer cancel()
		if _, err := admin.ExecContext(ctx, "DROP DATABASE IF EXISTS "+identifier+" WITH (FORCE)"); err != nil {
			t.Errorf("drop isolated integration database %s: %v", name, err)
		}
	})
	testutil.Requiref(t, createErr == nil, "create isolated integration database %s (TEST_JOB_POSTGRES_DSN role needs CREATEDB): %v", name, createErr)
	query.Del("dbname")
	query.Del("database")
	parsed.RawQuery = query.Encode()
	parsed.Path, parsed.RawPath = "/"+name, ""
	return parsed.String()
}

func waitForPostgres18(t *testing.T, admin *sql.DB) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	for {
		var version int
		err := admin.QueryRowContext(ctx, "SHOW server_version_num").Scan(&version)
		if err == nil {
			testutil.Requiref(t, version/10000 == 18, "integration requires PostgreSQL 18, got server_version_num=%d", version)
			return
		}
		select {
		case <-ctx.Done():
			t.Fatalf("wait for PostgreSQL: %v", err)
		case <-time.After(100 * time.Millisecond):
		}
	}
}

func dockerPostgres(t *testing.T) string {
	t.Helper()
	const password = "integration-only-password"
	cmd := exec.CommandContext(t.Context(), "docker", "run", "--pull=never", "--rm", "-d", "-e", "POSTGRES_PASSWORD="+password, "-p", "127.0.0.1::5432", "postgres:18-alpine")
	output, err := cmd.CombinedOutput()
	testutil.Requiref(t, err == nil, "start disposable PostgreSQL: %v\n%s", err, output)
	id := strings.TrimSpace(string(output))
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if output, err := exec.CommandContext(ctx, "docker", "stop", "--time", "5", id).CombinedOutput(); err != nil {
			t.Errorf("stop disposable PostgreSQL: %v\n%s", err, output)
		}
	})
	output, err = exec.CommandContext(t.Context(), "docker", "port", id, "5432/tcp").CombinedOutput()
	testutil.Requiref(t, err == nil, "inspect disposable PostgreSQL port: %v\n%s", err, output)
	address := strings.TrimSpace(string(output))
	host, _, err := net.SplitHostPort(address)
	testutil.Requiref(t, err == nil && host == "127.0.0.1", "unexpected disposable PostgreSQL address: %q", address)
	return "postgres://postgres:" + password + "@" + address + "/postgres?sslmode=disable"
}
