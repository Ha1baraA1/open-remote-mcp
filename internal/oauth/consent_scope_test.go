package oauth

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"reflect"
	"regexp"
	"strings"
	"testing"

	"github.com/Ha1baraA1/open-remote-mcp/internal/device"
	"github.com/Ha1baraA1/open-remote-mcp/internal/store"
	"github.com/Ha1baraA1/open-remote-mcp/internal/testutil"
)

func TestConsentPageZeroJSDefaultsAndDeviceScopeEnforcement(t *testing.T) {
	s := revocationTestServer(t, true)
	ctx := context.Background()
	user := testUser(t, s)
	_, err := s.db.CreateDeviceOwned(ctx, "dev-visible", "Main workstation", user.ID)
	testutil.NoError(t, err)
	_, err = s.db.CreateDeviceOwned(ctx, "dev-hidden", "Hidden NAS", user.ID)
	testutil.NoError(t, err)
	testutil.NoError(t, s.db.SetDeviceMCPVisibilityOwned(ctx, "dev-hidden", false, user.ID))
	_, err = s.db.CreateDeviceOwned(ctx, "dev-disabled", "Retired box", user.ID)
	testutil.NoError(t, err)
	testutil.NoError(t, s.db.SetDeviceEnabledOwned(ctx, "dev-disabled", false, user.ID))

	other, err := s.db.CreateUser(ctx, store.User{Username: "bob", DisplayName: "Bob", PasswordHash: user.PasswordHash})
	testutil.NoError(t, err)
	_, err = s.db.CreateDeviceOwned(ctx, "bob-pc", "Bob workstation", other.ID)
	testutil.NoError(t, err)

	f := newLoginFixture(t, s)
	w := f.login(testPassword)
	if w.Code != http.StatusOK {
		t.Fatalf("login status=%d body=%s", w.Code, w.Body.String())
	}
	body := w.Body.String()
	lower := strings.ToLower(body)
	if strings.Contains(lower, "onchange=") || strings.Contains(lower, "onclick=") {
		t.Fatalf("consent HTML contained inline event handlers: %s", body)
	}
	csp := w.Header().Get("Content-Security-Policy")
	nonceMatch := regexp.MustCompile(`(?:^|;\s*)script-src 'nonce-([^']+)'(?:;|$)`).FindStringSubmatch(csp)
	if !strings.Contains(csp, "default-src 'none'") || len(nonceMatch) != 2 {
		t.Fatalf("unexpected CSP header: %q", csp)
	}
	scriptMatches := regexp.MustCompile(`(?is)<script\b([^>]*)>`).FindAllStringSubmatch(body, -1)
	if len(scriptMatches) != 1 || !strings.Contains(scriptMatches[0][1], `nonce="`+nonceMatch[1]+`"`) {
		t.Fatalf("consent script must carry the exact CSP nonce %q: %s", nonceMatch[1], body)
	}
	// Enabled visible & hidden devices render; disabled and foreign devices do not.
	if !strings.Contains(body, `name="device_dev-visible" value="1" checked`) {
		t.Fatalf("visible device not pre-checked: %s", body)
	}
	if !strings.Contains(body, `name="device_dev-hidden" value="1">`) {
		t.Fatalf("default-hidden device should not be pre-checked: %s", body)
	}
	if !strings.Contains(body, `name="visibility_dev-visible" aria-label="MCP list visibility for dev-visible">`) {
		t.Fatalf("checked device visibility select missing unique aria-label or unexpectedly disabled: %s", body)
	}
	if !strings.Contains(body, `name="visibility_dev-hidden" aria-label="MCP list visibility for dev-hidden" disabled>`) {
		t.Fatalf("unchecked device visibility select must carry unique aria-label and initial disabled attribute: %s", body)
	}
	if strings.Contains(body, `id="consent-device-filter"`) {
		t.Fatalf("scale filter toolbar should not render below 8 devices: %s", body)
	}
	if strings.Contains(body, "dev-disabled") || strings.Contains(body, "bob-pc") {
		t.Fatalf("disabled or foreign device rendered on consent page: %s", body)
	}
	if !strings.Contains(body, `name="scope_mode" value="selected" checked`) {
		t.Fatalf("selected mode must be the default: %s", body)
	}

	csrf := testHTMLAttribute(t, body, "input", "name", "csrf_token", "value")

	// Malformed form submissions return 400 invalid_request without consuming the flow.
	for _, bad := range []url.Values{
		{"flow_id": {f.flow.ID}, "csrf_token": {csrf}, "decision": {"allow"}},
		{"flow_id": {f.flow.ID}, "csrf_token": {csrf}, "decision": {"allow"}, "scope_mode": {"bogus"}},
		{"flow_id": {f.flow.ID}, "csrf_token": {csrf}, "decision": {"allow"}, "scope_mode": {"selected"}, "device_dev-visible": {"2"}},
		{"flow_id": {f.flow.ID}, "csrf_token": {csrf}, "decision": {"allow"}, "scope_mode": {"selected"}, "visibility_dev-visible": {"bogus"}},
		{"flow_id": {f.flow.ID}, "csrf_token": {csrf}, "decision": {"allow"}, "scope_mode": {"selected"}, "unexpected_field": {"1"}},
	} {
		assertOAuthError(t, f.post("/oauth/consent", bad, f.cookie, s.cfg.BaseURL), http.StatusBadRequest, "invalid_request")
	}

	// Cross-user or nonexistent device tampering is rejected with 403 access_denied in both selected and all+inherit modes.
	for _, tampered := range []url.Values{
		{"flow_id": {f.flow.ID}, "csrf_token": {csrf}, "decision": {"allow"}, "scope_mode": {"selected"}, "device_bob-pc": {"1"}},
		{"flow_id": {f.flow.ID}, "csrf_token": {csrf}, "decision": {"allow"}, "scope_mode": {"all"}, "visibility_bob-pc": {"inherit"}},
		{"flow_id": {f.flow.ID}, "csrf_token": {csrf}, "decision": {"allow"}, "scope_mode": {"all"}, "visibility_missing-pc": {"inherit"}},
	} {
		assertOAuthError(t, f.post("/oauth/consent", tampered, f.cookie, s.cfg.BaseURL), http.StatusForbidden, "access_denied")
	}

	// Valid selected submission with visibility override + unchecked device's select value ignored.
	f2 := newLoginFixture(t, s)
	w2 := f2.login(testPassword)
	csrf2 := testHTMLAttribute(t, w2.Body.String(), "input", "name", "csrf_token", "value")
	consentResp := f2.post("/oauth/consent", url.Values{
		"flow_id":                {f2.flow.ID},
		"csrf_token":             {csrf2},
		"decision":               {"allow"},
		"scope_mode":             {"selected"},
		"device_dev-hidden":      {"1"},
		"visibility_dev-hidden":  {"visible"},
		"visibility_dev-visible": {"inherit"},
	}, f2.cookie, s.cfg.BaseURL)
	if consentResp.Code != http.StatusOK {
		t.Fatalf("consent failed: %d %s", consentResp.Code, consentResp.Body.String())
	}
	redirectURL, err := url.Parse(testHTMLAttribute(t, consentResp.Body.String(), "a", "", "", "href"))
	testutil.NoError(t, err)
	tokens := revocationTokenRequest(t, s, url.Values{
		"grant_type":    {"authorization_code"},
		"code":          {redirectURL.Query().Get("code")},
		"code_verifier": {testVerifier},
		"redirect_uri":  {testRedirect},
	}, http.StatusOK)

	wantScope := device.DeviceScope{
		Mode: device.DeviceScopeSelected,
		Devices: map[string]device.DeviceScopeRule{
			"dev-hidden": {Visibility: device.VisibilityVisible},
		},
	}
	id, err := s.Authenticate(ctx, tokens.Access)
	if err != nil || !reflect.DeepEqual(id.DeviceScope, wantScope) {
		t.Fatalf("authenticated OAuth scope = %+v, want %+v (err=%v)", id.DeviceScope, wantScope, err)
	}

	// Updating the grant's device_scope takes effect immediately on the next Authenticate without reissuing JWT.
	narrowed := device.SelectedDevicesScope()
	changed, isNarrowed, err := s.db.SetOAuthGrantDeviceScopeOwned(ctx, id.GrantID, user.ID, narrowed)
	if err != nil || !changed || !isNarrowed {
		t.Fatalf("SetOAuthGrantDeviceScopeOwned: changed=%v narrowed=%v err=%v", changed, isNarrowed, err)
	}
	idAfter, err := s.Authenticate(ctx, tokens.Access)
	if err != nil || !reflect.DeepEqual(idAfter.DeviceScope, narrowed) {
		t.Fatalf("live OAuth scope after update = %+v, want %+v (err=%v)", idAfter.DeviceScope, narrowed, err)
	}

	// Deny decision skips scope_mode validation and redirects with error=access_denied.
	f3 := newLoginFixture(t, s)
	w3 := f3.login(testPassword)
	csrf3 := testHTMLAttribute(t, w3.Body.String(), "input", "name", "csrf_token", "value")
	denyResp := f3.post("/oauth/consent", url.Values{
		"flow_id": {f3.flow.ID}, "csrf_token": {csrf3}, "decision": {"deny"},
	}, f3.cookie, s.cfg.BaseURL)
	if denyResp.Code != http.StatusOK {
		t.Fatalf("deny status=%d body=%s", denyResp.Code, denyResp.Body.String())
	}
	denyTarget, err := url.Parse(testHTMLAttribute(t, denyResp.Body.String(), "a", "", "", "href"))
	if err != nil || denyTarget.Query().Get("error") != "access_denied" {
		t.Fatalf("unexpected deny redirect: %v (%v)", denyTarget, err)
	}
}

func TestConsentPageZeroDevicesAndScaleToolbarRendering(t *testing.T) {
	s := revocationTestServer(t, true)
	ctx := context.Background()
	user := testUser(t, s)

	// Zero enabled devices: empty-devices message AND none-selected risk warning both render.
	fZero := newLoginFixture(t, s)
	wZero := fZero.login(testPassword)
	if wZero.Code != http.StatusOK {
		t.Fatalf("zero-device login status=%d body=%s", wZero.Code, wZero.Body.String())
	}
	zeroBody := wZero.Body.String()
	if !strings.Contains(zeroBody, `class="empty-devices"`) {
		t.Fatalf("expected empty-devices paragraph when account has no enabled devices: %s", zeroBody)
	}
	if !strings.Contains(zeroBody, `class="none-selected-hint"`) ||
		!strings.Contains(zeroBody, "No devices are checked. If approved, this client will not be able to access any device.") {
		t.Fatalf("expected none-selected risk warning even when .Devices is empty: %s", zeroBody)
	}
	if strings.Contains(zeroBody, `id="consent-device-filter"`) {
		t.Fatalf("scale filter toolbar should not render for zero devices: %s", zeroBody)
	}

	// OAuth login failure echoes non-sensitive username and includes unified brand & notice-error styling.
	fFail := newLoginFixture(t, s)
	failResp := fFail.post("/oauth/login", url.Values{
		"flow_id":    {fFail.flow.ID},
		"csrf_token": {fFail.csrf},
		"username":   {"alice-retry"},
		"password":   {"wrong-password-1234"},
	}, fFail.cookie, s.cfg.BaseURL)
	if failResp.Code != http.StatusUnauthorized {
		t.Fatalf("failed oauth login status=%d body=%s", failResp.Code, failResp.Body.String())
	}
	failBody := failResp.Body.String()
	if !strings.Contains(failBody, `class="brand"`) ||
		!strings.Contains(failBody, `class="notice-error error"`) ||
		!strings.Contains(failBody, `value="alice-retry"`) {
		t.Fatalf("oauth login template missing unified brand/notice-error or username echo: %s", failBody)
	}

	// >= 8 enabled devices: progressive filter input, select-all / clear-selection buttons, and syncScopeUI script render.
	for i := 1; i <= 8; i++ {
		id := fmt.Sprintf("node-%02d", i)
		_, err := s.db.CreateDeviceOwned(ctx, id, fmt.Sprintf("Cluster worker %02d", i), user.ID)
		testutil.NoError(t, err)
	}
	fScale := newLoginFixture(t, s)
	wScale := fScale.login(testPassword)
	if wScale.Code != http.StatusOK {
		t.Fatalf("scale-device login status=%d body=%s", wScale.Code, wScale.Body.String())
	}
	scaleBody := wScale.Body.String()
	for _, needle := range []string{
		`id="consent-device-filter"`,
		`id="consent-select-all"`,
		`id="consent-clear-all"`,
		`id="consent-no-matches"`,
		`scrollbar-gutter: stable`,
		`max-height: 18rem`,
		`function syncScopeUI()`,
		`aria-label="MCP list visibility for node-08"`,
		`title="Cluster worker 08"`,
	} {
		if !strings.Contains(scaleBody, needle) {
			t.Fatalf("8-device consent page missing %q: %s", needle, scaleBody)
		}
	}
}
