package config

import (
	"strings"
	"testing"

	"github.com/Ha1baraA1/open-remote-mcp/internal/testutil"
)

func TestOutputRedactorBuiltins(t *testing.T) {
	r, err := NewOutputRedactor(OutputRedactionConfig{Phones: true, PublicIPs: true})
	testutil.NoError(t, err)
	for _, tc := range []struct{ in, want string }{
		{"电话13800138000；+86 139-1234-5678", "电话[redacted]；[redacted]"},
		{"010-12345678 0755-23456789 +1 202 555 0123", "[redacted] [redacted] [redacted]"},
		{"+1 (202) 555-0123 127.0.0.1 +12025550123 10.0.0.1", "[redacted] 127.0.0.1 [redacted] 10.0.0.1"},
		{"auth_token=Bearer bare-value ok", "auth_token=[redacted] ok"},
		{"id=113800138000 seq=1380013800001 2026-01-01", "id=113800138000 seq=1380013800001 2026-01-01"},
		{"https://8.8.8.8:443/ 1.1.1.1/32 [2606:4700:4700::1111]:53", "https://[redacted]:443/ [redacted]/32 [[redacted]]:53"},
		{"172.15.0.1 172.16.0.1 172.31.255.254 172.32.0.1", "[redacted] 172.16.0.1 172.31.255.254 [redacted]"},
		{"10.1.2.3 127.0.0.42:80 192.168.1.1 169.254.1.2 0.0.0.0", "10.1.2.3 127.0.0.42:80 192.168.1.1 169.254.1.2 0.0.0.0"},
		{"::1 :: fe80::1%eth0 fc00::a fd12::3 ::ffff:127.0.0.2 ::ffff:8.8.4.4", "::1 :: fe80::1%eth0 fc00::a fd12::3 ::ffff:127.0.0.2 [redacted]"},
		{"999.8.8.8 12:34:56 1000.1.2.3", "999.8.8.8 12:34:56 1000.1.2.3"},
		{"ip:2606:4700:4700::1111 ip:8.8.4.4:443", "ip:[redacted] ip:[redacted]:443"},
		{"192.0.2.1 198.51.100.42:8443 203.0.113.254/24 [2001:db8::a]:443 ::ffff:192.0.2.9", "192.0.2.1 198.51.100.42:8443 203.0.113.254/24 [2001:db8::a]:443 ::ffff:192.0.2.9"},
		{"password=unsafe session_token=xyz TOKEN=${env:HOST_TOKEN}", "password=[redacted] session_token=[redacted] TOKEN=${env:HOST_TOKEN}"},
		{`{"token":"secret","ip":"8.8.4.4","local":"10.0.0.2"}`, `{"token":"[redacted]","ip":"[redacted]","local":"10.0.0.2"}`},
		{"Bearer abcdef\nrmcp_pat_12345678901234567890 ghp_12345678901234567890 glpat-1234567890123456", "[redacted]\n[redacted] [redacted] [redacted]"},
		{"sk-12345678901234567890 -----BEGIN PRIVATE KEY-----\nabc\n-----END PRIVATE KEY-----", "[redacted] [redacted]"},
	} {
		if got := r.Scrub(tc.in); got != tc.want {
			t.Errorf("Scrub(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestOutputRedactorRuleScope(t *testing.T) {
	r, err := NewOutputRedactor(OutputRedactionConfig{
		PrivateIPs: true, Phones: true, Exceptions: []string{"127.0.0.1", "13800138000", "corp-123", "unsafe"},
		Rules: []OutputRule{
			{Pattern: `corp-[0-9]+`, Exceptions: []string{"corp-000", "corp-456"}},
			{Pattern: `corp-456`}, {Pattern: `ref=(?P<secret>\w+)`, Exceptions: []string{"demo"}},
			{Pattern: `abc`}, {Pattern: `bcdef`},
		},
	})
	testutil.NoError(t, err)
	in := "8.8.8.8 127.0.0.1 10.0.0.1 13800138000 13800138001 password=unsafe\ncorp-123 corp-000 corp-0001 corp-456 ref=demo ref=one abcdef"
	want := "8.8.8.8 127.0.0.1 [redacted] 13800138000 [redacted] password=[redacted]\n[redacted] corp-000 [redacted] [redacted] ref=demo ref=[redacted] [redacted]"
	if got := r.Scrub(in); got != want {
		t.Fatalf("scope or overlap mismatch: %q, want %q", got, want)
	}
}

func TestOutputRedactorValidationAndBounds(t *testing.T) {
	for _, cfg := range []OutputRedactionConfig{
		{Rules: []OutputRule{{Name: "line\nbreak", Pattern: "ok"}}},
		{Rules: []OutputRule{{Name: strings.Repeat("界", 65), Pattern: "ok"}}},
		{Rules: make([]OutputRule, 33)}, {Exceptions: []string{"a\nb"}},
		{Rules: []OutputRule{{Pattern: "("}}}, {Rules: []OutputRule{{Pattern: `a*`}}},
		{Rules: []OutputRule{{Pattern: strings.Repeat("a", 513)}}}, {Rules: []OutputRule{{Pattern: "ab", Exceptions: []string{""}}}},
	} {
		if _, err := NewOutputRedactor(cfg); err == nil {
			t.Errorf("accepted invalid configuration: %+v", cfg)
		}
	}
	r, err := NewOutputRedactor(OutputRedactionConfig{Rules: []OutputRule{{Pattern: `.`}, {Pattern: `.`}}})
	testutil.NoError(t, err)
	if got := r.Scrub(strings.Repeat("x", 70000)); got != redacted {
		t.Fatal("excessive replacements must mask the whole field")
	}
}

func TestDeviceOutputRedactorAddsButCannotWeakenBaseline(t *testing.T) {
	baseline, err := NewOutputRedactor(OutputRedactionConfig{
		PublicIPs: true, Phones: true, Exceptions: []string{"8.8.4.4"},
		Rules: []OutputRule{{Pattern: `abc`}, {Pattern: `tag=one (?P<secret>two)`}},
	})
	testutil.NoError(t, err)
	device, err := NewOutputRedactor(OutputRedactionConfig{
		PrivateIPs: true, Phones: true, Exceptions: []string{"8.8.8.8", "13800138000"},
		Rules: []OutputRule{{Name: "设备编号", Pattern: `bcdef`}, {Pattern: `abc`, Exceptions: []string{"abc"}}, {Pattern: `tag=(?P<secret>one)`}},
	})
	testutil.NoError(t, err)
	both := baseline.WithDeviceRules(device)
	for _, tc := range []struct{ input, want string }{
		{"abcdef abc tag=one two", "[redacted] [redacted] tag=[redacted] [redacted]"},
		{"8.8.4.4 8.8.8.8 127.0.0.1 13800138000", "8.8.4.4 [redacted] [redacted] [redacted]"},
		{`{"token":1234,"nested":{"password":[1,2]}}`, `{"token":"[redacted]","nested":{"password":"[redacted]"}}`},
		{`/?token=sensitive&secret=hidden`, `/?token=[redacted]&secret=[redacted]`},
	} {
		if got := both.Scrub(tc.input); got != tc.want {
			t.Errorf("Scrub(%q) = %q, want %q", tc.input, got, tc.want)
		}
	}
	if baseline.Scrub("abcdef") != "[redacted]def" || device.Scrub("abcdef") != "a[redacted]" {
		t.Fatal("composing rules mutated a shared matcher")
	}
}

func TestOutputRedactorIPAndPhoneBoundaries(t *testing.T) {
	pub, err := NewOutputRedactor(OutputRedactionConfig{Phones: true, PublicIPs: true})
	testutil.NoError(t, err)
	for _, tc := range []struct{ in, want string }{
		{"composer@2.4::IComposer/default", "composer@2.4::IComposer/default"},
		{"bluetooth.audio@2.1::IBluetoothAudioProvidersFactory/default", "bluetooth.audio@2.1::IBluetoothAudioProvidersFactory/default"},
		{"std::bad_alloc foo::default .divider::before $1::bigint a.xid::text", "std::bad_alloc foo::default .divider::before $1::bigint a.xid::text"},
		{"virtualizationmanager::crosvm UnixDisplayMode::Windowed", "virtualizationmanager::crosvm UnixDisplayMode::Windowed"},
		{"svc@1.2.3.4::ISvc/default 1.2.3.4.5 0.1.2.3.4.5.6.7", "svc@1.2.3.4::ISvc/default 1.2.3.4.5 0.1.2.3.4.5.6.7"},
		{"4:: 1:: a::b dead::beef ff02::1 224.0.0.1 2606:4700:4700::1111.example", "4:: 1:: a::b dead::beef ff02::1 224.0.0.1 2606:4700:4700::1111.example"},
		{"8.8.8.8. 2606:4700:4700::1111. 64:ff9b::8.8.8.8 64:ff9b:1::1", "[redacted]. [redacted]. [redacted] [redacted]"},
		{"192.0.1.1 192.0.2.1 192.0.3.1 198.51.99.1 198.51.100.1 198.51.101.1", "[redacted] 192.0.2.1 [redacted] [redacted] 198.51.100.1 [redacted]"},
		{"203.0.112.1 203.0.113.1 203.0.114.1 2001:db7::1 2001:db8:1::2 2001:db9::1 100.64.0.1", "[redacted] 203.0.113.1 [redacted] [redacted] 2001:db8:1::2 [redacted] [redacted]"},
		{"-rw-r--r-- 1 root root 1456789 1970-01-01 08:00 microdroid_initrd_debuggable.img", "-rw-r--r-- 1 root root 1456789 1970-01-01 08:00 microdroid_initrd_debuggable.img"},
		{"-rw-r--r-- 138 1234 2009-01-01 08:00 somefile", "-rw-r--r-- 138 1234 2009-01-01 08:00 somefile"},
		{"0755 20260418 01012345678 138-1234 5678 a13800138000f", "0755 20260418 01012345678 138-1234 5678 a13800138000f"},
		{"138 1234 5678 139-1234-5678 +86 010 12345678 +86-0755-23456789 021-12345678 0571-8765432", "[redacted] [redacted] [redacted] [redacted] [redacted] [redacted]"},
	} {
		if got := pub.Scrub(tc.in); got != tc.want {
			t.Errorf("public Scrub(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}

	priv, err := NewOutputRedactor(OutputRedactionConfig{PrivateIPs: true})
	testutil.NoError(t, err)
	for _, tc := range []struct{ in, want string }{
		{":: 0.0.0.0 ff02::1 224.0.0.1 4:: foo::1 192.0.2.1 198.51.100.1 203.0.113.1 2001:db8::1", ":: 0.0.0.0 ff02::1 224.0.0.1 4:: foo::1 192.0.2.1 198.51.100.1 203.0.113.1 2001:db8::1"},
		{"fe80::1 fe80::1%eth0 ::1 fc00::a ::ffff:127.0.0.2 127.0.0.1:8080", "[redacted] [redacted]%eth0 [redacted] [redacted] [redacted] [redacted]:8080"},
	} {
		if got := priv.Scrub(tc.in); got != tc.want {
			t.Errorf("private Scrub(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestOutputRedactorStandardCIDRs(t *testing.T) {
	public, err := NewOutputRedactor(OutputRedactionConfig{PublicIPs: true, PrivateIPs: true})
	testutil.NoError(t, err)
	explicit, err := NewOutputRedactor(OutputRedactionConfig{Rules: []OutputRule{
		{Pattern: `2000::/3`},
		{Pattern: `198\.51\.100\.[0-9]+`},
		{Pattern: `2001:db8::[0-9a-f]+`},
	}})
	testutil.NoError(t, err)
	const prefixes = "2000::/3, 64:ff9b::/96, 64:ff9b:1::/48, 2001:db8::/32"
	for _, tc := range []struct {
		r              *OutputRedactor
		path, in, want string
	}{
		{public, "", prefixes, prefixes},
		{public, "ip.json", `["2000::/3","2001:db8::/32","192.0.2.0/24"]`, `["2000::/3","2001:db8::/32","192.0.2.0/24"]`},
		{public, "ip.py", "net = '2000::/3' # 2001:db8::/32 198.51.100.7 203.0.113.9", "net = '2000::/3' # 2001:db8::/32 198.51.100.7 203.0.113.9"},
		{public, "ip.go", "/*64:ff9b::/96*/ 64:ff9b:1::/48", "/*64:ff9b::/96*/ 64:ff9b:1::/48"},
		{public, "ip.yaml", "2001:db8::/48 2001:db8::1/32 2001:db8::/32/4", "2001:db8::/48 2001:db8::1/32 2001:db8::/32/4"},
		{public, "ip.yaml", "2000:: 64:ff9b::/64 64:ff9b:1::1/128 2606:4700::/32", "[redacted] [redacted]/64 [redacted]/128 [redacted]/32"},
		{public, "", "2000::/30 64:ff9b::/96x 64:ff9b:1::/48/4", "[redacted]/30 [redacted]/96x [redacted]/48/4"},
		{public.WithDeviceRules(explicit), "ip.go", "2000::/3 64:ff9b::/96 198.51.100.7 203.0.113.9 2001:db8::a", "[redacted] 64:ff9b::/96 [redacted] 203.0.113.9 [redacted]"},
	} {
		if got, changed := tc.r.ScrubFileReport(tc.path, tc.in); got != tc.want || changed != (tc.in != tc.want) {
			t.Errorf("%s %q became %q, changed=%t, want %q", tc.path, tc.in, got, changed, tc.want)
		}
	}
}

func TestOutputRedactorSensitiveKeyPrecision(t *testing.T) {
	r, err := NewOutputRedactor(OutputRedactionConfig{})
	testutil.NoError(t, err)

	for _, key := range []string{
		"key", "sort_key", "primary_key", "hotkey", "keyboard", "public_key",
		"author", "authority", "auth_mode", "auth_type", "auth",
		"max_tokens", "maxTokens", "tokenizer", "token_count", "token_limit", "token_type", "token_url", "token_epoch",
		"_HEX_SECRET_RE", "passwordRegex", "CREDENTIAL_PATTERN", "password_len", "secret_count",
		"credential_type", "password_mode", "credentials_enabled", "is_password_valid", "hasSecret",
		"credential_interval_min", "passwordTimeoutSec", "api_key_ttl", "ssh_key_path", "credential_dir",
		"accesstoken_ttl", "has_api_key", "isPrivateKeyValid", "secret_file", "API_KEY_RETRIES",
		"cancellationToken", "CancellationToken", "cancellation_token", "CANCELLATION_TOKEN",
		"cancelToken", "cancel_token", "perLoadCancellationToken", "cancellationTokenValue", "cancel_token_1",
	} {
		if r.SensitiveKey(key) {
			t.Errorf("OutputRedactor falsely treated %q as sensitive", key)
		}
	}
	for _, key := range []string{
		"password", "passwd", "client_secret", "aws_credential", "aws_credentials", "Authorization", "Proxy-Authorization",
		"token", "TOKEN", "auth_token", "access_token", "accessToken", "GITHUB_TOKEN", "token_value", "tokenValue", "token_1", "token1",
		"api_key", "ApiKey", "APIKey", "x-api-key", "api key", "private_key", "aws_access_key_id", "token_key",
		"apikey", "privatekey", "authtoken", "accesstoken", "basicauth", "proxyauth",
		"basic_auth", "proxy_auth", "x-auth", "auth_header", "authHeader",
		"secret_key", "password_value", "credentialValue", "password_hash",
		"min_password", "secret_file_content", "credential_url", "api_key_uri", "secret_cancellation_token",
	} {
		if !r.SensitiveKey(key) {
			t.Errorf("OutputRedactor missed sensitive key %q", key)
		}
	}
	// Diagnostic BuiltinRedactor retains its broader substring behavior.
	testutil.Require(t, BuiltinRedactor().SensitiveKey("OAUTH_X") && BuiltinRedactor().SensitiveKey("key"), "BuiltinRedactor lost diagnostic key coverage")

	for _, tc := range []struct{ in, want string }{
		{"key=value sort_key=name primary_key=id hotkey=ctrl+c keyboard=us", "key=value sort_key=name primary_key=id hotkey=ctrl+c keyboard=us"},
		{"author=alice authority=example.com auth_mode=oidc auth_type=oauth", "author=alice authority=example.com auth_mode=oidc auth_type=oauth"},
		{"Author: alice <alice@example.com>", "Author: alice <alice@example.com>"},
		{"max_tokens=4096 tokenizer=cl100k token_count=42 token_limit=8192 token_type=jwt token_url=https://example.test token_epoch=3", "max_tokens=4096 tokenizer=cl100k token_count=42 token_limit=8192 token_type=jwt token_url=https://example.test token_epoch=3"},
		{`{"token_type":"bearer","token_url":"https://example.test"}`, `{"token_type":"bearer","token_url":"https://example.test"}`},
		{"foo=api, key=value x=1, auth=none", "foo=api, key=value x=1, auth=none"},
		{`{"max_tokens":"api_key=secret","key":"public","author":"alice"}`, `{"max_tokens":"api_key=[redacted]","key":"public","author":"alice"}`},
		{`max_auth="password=secret" http_x_auth=secret`, `max_auth="password=[redacted]" http_x_auth=[redacted]`},
		{`{"api key":"secret","private key":"secret","access token":"secret","token_count":42}`, `{"api key":"[redacted]","private key":"[redacted]","access token":"[redacted]","token_count":42}`},
		{"api_key=s1 ApiKey=s2 APIKey=s3 x-api-key: s4 private_key=s5 aws_access_key_id=s6", "api_key=[redacted] ApiKey=[redacted] APIKey=[redacted] x-api-key: [redacted] private_key=[redacted] aws_access_key_id=[redacted]"},
		{"token_value=s1 token_1=s2 basic_auth=s3 proxy_auth=s4 x-auth=s5 auth_header=s6", "token_value=[redacted] token_1=[redacted] basic_auth=[redacted] proxy_auth=[redacted] x-auth=[redacted] auth_header=[redacted]"},
		{"Authorization: Bearer secret-token user=alice", "Authorization: [redacted] user=alice"},
		{"https://example.test/?api_key=secret&key=public&author=alice&max_tokens=4096", "https://example.test/?api_key=[redacted]&key=public&author=alice&max_tokens=4096"},
	} {
		if got := r.Scrub(tc.in); got != tc.want {
			t.Errorf("Scrub(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestOutputRedactorMetadataAndLiterals(t *testing.T) {
	r, err := NewOutputRedactor(OutputRedactionConfig{
		PublicIPs: true, Rules: []OutputRule{{Pattern: `corp-\d+`}},
	})
	testutil.NoError(t, err)
	for _, input := range []string{
		`credential_interval_min=${BIUBIU_CREDENTIAL_INTERVAL_MIN:-20}`,
		"password_timeout_sec=30 api_key_ttl=3600 ssh_key_path=/etc/ssh/id credential_dir=/etc/foo accesstoken_ttl=600",
		"has_api_key=true password=false secret=null token: true",
		`{"password":null,"secret":false,"t\u006fken":true}`,
	} {
		if got, changed := r.ScrubFileReport("install-maintain.sh", input); changed || got != input {
			t.Errorf("%q became %q, changed=%t", input, got, changed)
		}
	}
	for _, tc := range []struct{ in, want string }{
		{"credential_interval_min=ghp_12345678901234567890", "credential_interval_min=[redacted]"},
		{"ssh_key_path=corp-123 api_key_ttl=8.8.8.8", "ssh_key_path=[redacted] api_key_ttl=[redacted]"},
		{"min_password=opaque secret_file_content=opaque", "min_password=[redacted] secret_file_content=[redacted]"},
		{"credential_url=https://u:p@host api_key_uri=opaque", "credential_url=[redacted] api_key_uri=[redacted]"},
		{`password="false" secret='null' token=123456`, `password="[redacted]" secret='[redacted]' token=[redacted]`},
		{`{"password":"true","secret":"null","token":1234}`, `{"password":"[redacted]","secret":"[redacted]","token":"[redacted]"}`},
		{"password=falsehood secret=TRUE token=null123", "password=[redacted] secret=[redacted] token=[redacted]"},
		{`API_SECRET=realvalue password=${PASSWORD:-opaque}`, "API_SECRET=[redacted] password=[redacted]"},
		{"https://example.test/?password=false", "https://example.test/?password=[redacted]"},
	} {
		if got, changed := r.ScrubFileReport("install-maintain.sh", tc.in); !changed || got != tc.want {
			t.Errorf("%q became %q, changed=%t, want %q", tc.in, got, changed, tc.want)
		}
	}
	const diagnostic = `credential_interval_min=20 api_key_ttl=60 password=false {"secret":null}`
	if got := BuiltinRedactor().Scrub(diagnostic); got != `credential_interval_min=[redacted] api_key_ttl=[redacted] password=[redacted] {"secret":"[redacted]"}` {
		t.Errorf("diagnostic redaction changed: %q", got)
	}
}

func TestOutputRedactorShellAndTemplateExemptions(t *testing.T) {
	const installerPath = "deploy/installer/linux/install.sh"
	r, err := NewOutputRedactor(OutputRedactionConfig{})
	testutil.NoError(t, err)

	for _, tc := range []struct{ path, in string }{
		{installerPath, `environment_token=${REMOTE_MCP_AGENT_TOKEN-}`},
		{installerPath, `environment_token="${REMOTE_MCP_AGENT_TOKEN-}"`},
		{installerPath, `token=${token%$'\n'}`},
		{installerPath, `token=${token%$'\r'}`},
		{installerPath, `token=${encoded:1:${#encoded}-2}`},
		{installerPath, `token=$saved`},
		{installerPath, `REMOTE_MCP_AGENT_TOKEN=$token`},
		{installerPath, `source_token=''`},
		{installerPath, `password=""`},
		{installerPath, `"TOKEN=$saved"`},
		{installerPath, `echo "${REMOTE_MCP_AGENT_TOKEN:-}"`},
		{"deploy/compose/init.sh", "POSTGRES_PASSWORD=${pg_pass}\nREMOTE_MCP_ADMIN_TOKEN=${admin_tok}"},
		{"deploy/compose/docker-compose.yml", "REMOTE_MCP_SECRET_ENCRYPTION_KEY: ${REMOTE_MCP_SECRET_ENCRYPTION_KEY:-}"},
		{".github/workflows/release.yml", `publish_token="$RELEASE_PUBLISH_TOKEN"`},
		{".github/workflows/release.yml", "permissions:\n  contents: write\n  id-token: write\n"},
		{".github/workflows/release.yml", "id-token: read\nid-token: none"},
		{".github/workflows/release.yml", "password: ${{ secrets.GITHUB_TOKEN }}"},
		{".github/workflows/release.yml", "GH_TOKEN: ${{ secrets.GITHUB_TOKEN }}"},
		{".github/workflows/release.yml", `password: "${{ secrets.GITHUB_TOKEN }}"`},
		{".github/workflows/release.yml", "token: ${{ steps.auth.outputs.token }}"},
		{"template.json", `{"password":"${{ secrets.GITHUB_TOKEN }}"}`},
	} {
		if got, changed := r.ScrubFileReport(tc.path, tc.in); changed || got != tc.in {
			t.Errorf("%s %q became %q, changed=%t", tc.path, tc.in, got, changed)
		}
	}

	for _, tc := range []struct{ path, in, want string }{
		{installerPath, `password=${PASSWORD:-opaque}`, `password=[redacted]`},
		{installerPath, `password=${PASSWORD-secret}`, `password=[redacted]`},
		{installerPath, `password=${PASSWORD:-123456}`, `password=[redacted]`},
		{installerPath, `password=${PASSWORD:=secret}`, `password=[redacted]`},
		{installerPath, `password=${PASSWORD:+secret}`, `password=[redacted]`},
		{installerPath, `token=${VAR}suffix`, `token=[redacted]`},
		{installerPath, `token=prefix${VAR}`, `token=[redacted]`},
		{installerPath, `token=$saved-extra`, `token=[redacted]`},
		{installerPath, `token=${token%secret}`, `token=[redacted]`},
		{installerPath, `token=${encoded:1:secret}`, `token=[redacted]`},
		{installerPath, `password='$mySecret123'`, `password='[redacted]'`},
		{installerPath, `'token=$saved'`, `'token=[redacted]'`},
		{installerPath, "token=`$saved`", "token=`[redacted]`"},
		{installerPath, `echo "${API_KEY:-s1}"`, `echo "${API_KEY:[redacted]}"`},
		{"deploy/compose/docker-compose.yml", `POSTGRES_PASSWORD: ${POSTGRES_PASSWORD:-my real secret}`, `POSTGRES_PASSWORD: [redacted]`},
		{"deploy/compose/docker-compose.yml", `POSTGRES_PASSWORD: ${POSTGRES_PASSWORD:?Run bash init.sh to generate .env}`, `POSTGRES_PASSWORD: [redacted]`},
		{"deploy/compose/docker-compose.yml", `POSTGRES_PASSWORD: ${POSTGRES_PASSWORD:?can't start} next=ok`, `POSTGRES_PASSWORD: [redacted] next=ok`},
		{".github/workflows/release.yml", `password: ${{ secrets.TOKEN || 'hardcoded secret' }}`, `password: [redacted]`},
		{".github/workflows/release.yml", `password: ${{ 'hardcoded secret' }}`, `password: [redacted]`},
		{".github/workflows/release.yml", `password: ${{ 'a }} b' }} next=ok`, `password: [redacted] next=ok`},
		{".github/workflows/release.yml", `password: ${{ secrets.GITHUB_TOKEN }}suffix`, `password: [redacted]`},
		{".github/workflows/release.yml", `"x password: ${{ unclosed" "y"`, `"x password: [redacted]" "y"`},
		{".github/workflows/release.yml", "password: ${{ unclosed\nnext=ok", "password: [redacted]\nnext=ok"},
		{".github/workflows/release.yml", `id-token: opaque`, `id-token: [redacted]`},
		{".github/workflows/release.yml", `id-token: "write"`, `id-token: "[redacted]"`},
		{".github/workflows/release.yml", `id-token=write`, `id-token=[redacted]`},
		{".github/workflows/release.yml", `token: write`, `token: [redacted]`},
		{".github/workflows/release.yml", `password: none`, `password: [redacted]`},
		{"config.json", `{"password":"$mySecret123","id-token":"write"}`, `{"password":"[redacted]","id-token":"[redacted]"}`},
		{"urls.txt", `https://example.test/?token=$saved`, `https://example.test/?token=[redacted]`},
	} {
		got, changed := r.ScrubFileReport(tc.path, tc.in)
		if !changed || got != tc.want {
			t.Errorf("%s %q became %q, changed=%t, want %q", tc.path, tc.in, got, changed, tc.want)
		}
		if again, againChanged := r.ScrubFileReport(tc.path, got); againChanged || again != got {
			t.Errorf("%s non-idempotent scrub: %q -> %q", tc.path, got, again)
		}
		if strings.Count(got, "\n") != strings.Count(tc.in, "\n") {
			t.Errorf("%s altered line breaks: %q -> %q", tc.path, tc.in, got)
		}
	}

	// Diagnostic BuiltinRedactor and ManagedConfig PureEnvRef contracts remain strict.
	const diagnostic = `token=$saved id-token: write password: ${{ secrets.GITHUB_TOKEN }}`
	if got := BuiltinRedactor().Scrub(diagnostic); got != `token=[redacted] id-token: [redacted] password: [redacted]` {
		t.Errorf("diagnostic redaction was relaxed: %q", got)
	}
	if PureEnvRef("$saved") || PureEnvRef("${{ secrets.GITHUB_TOKEN }}") {
		t.Fatal("PureEnvRef must remain restricted to ${env:NAME}")
	}
}

func TestOutputRedactorPathlessText(t *testing.T) {
	r, err := NewOutputRedactor(OutputRedactionConfig{})
	testutil.NoError(t, err)
	for _, input := range []string{
		`token := segment[tokStart:tokEnd]`,
		"token :=\n    segment[tokStart:tokEnd]",
		`for _, token := range tokens { secret := loadSecret(token) }`,
		`if token == "" || password == nil || secret != expected { return }`,
		`token::parse(input); token => token.trim(); token === other; token >= min; token <= max`,
		`func handle(secret: string, api_key: KeyType)`,
		"def handle(\n    secret: str,\n    api_key: KeyType,\n):",
		`_HEX_SECRET_RE = re.compile(r"[a-f0-9]+")`,
		`is_password_valid = check(input); hasSecret = true; credentials_enabled = false`,
		`map[string]struct{}{"password": {}, "secret": { }, "token": {}}`,
		"password: {}\nsecret: [ ]\ntoken={ }",
		"{\"password\": [ \n\t ], \"secret\": {\r\n}, \"t\\u006fken\":[]}",
		"`password=false` `password={}` `{\"password\":null}`",
		"`if password ==` `other`",
		`"if password ==" "other"`,
		"`password := \"\"` `other`",
		"+    public async UniTask LoadAsync(CancellationToken cancellationToken = default)\n+    CancellationToken cancelToken = perLoadCts.Token;",
	} {
		if got := r.Scrub(input); got != input {
			t.Errorf("rewrote pathless text %q as %q", input, got)
		}
	}
	for _, tc := range []struct{ in, want string }{
		{`password := "hunter2"`, `password := "[redacted]"`},
		{"password :=\n    \"hunter2\"", "password :=\n    \"[redacted]\""},
		{"if password ==\r\n    \"hunter2\" {", "if password ==\r\n    \"[redacted]\" {"},
		{"-password := \"a\"\n+password := \"b\"\n", "-password := \"[redacted]\"\n+password := \"[redacted]\"\n"},
		{"password := `two words`", "password := `[redacted]`"},
		{"`password := \"s1\"` `other`", "`password := \"[redacted]\"` `other`"},
		{"`password := \"unclosed` `other`", "`password := [redacted]` `other`"},
		{"`password=s1` `other`", "`password=[redacted]` `other`"},
		{`if password == "hunter2" || token!='two words' {`, `if password == "[redacted]" || token!='[redacted]' {`},
		{`if (password==="hunter2"&&token!=="s1")`, `if (password==="[redacted]"&&token!=="[redacted]")`},
		{`def check(password: str = "hunter2"):`, `def check(password: str = "[redacted]"):`},
		{`def check(password: Optional[str] = "hunter2"):`, `def check(password: Optional[str] = "[redacted]"):`},
		{`token := lookup(password="hunter2")`, `token := lookup(password="[redacted]")`},
		{`password=unsafe api_key=s1`, `password=[redacted] api_key=[redacted]`},
		{`password={}suffix api_key=[]s1`, `password=[redacted] api_key=[redacted]`},
		{`"PASSWORD={} private"`, `"PASSWORD=[redacted]"`},
		{"password: hunter2\n  api_key: s1\nsecret: string", "password: [redacted]\n  api_key: [redacted]\nsecret: [redacted]"},
		{`secret_key=unsafe password_value=s1 aws_access_key_id=abc`, `secret_key=[redacted] password_value=[redacted] aws_access_key_id=[redacted]`},
		{`cancellationToken = "ghp_12345678901234567890"`, `cancellationToken = "[redacted]"`},
		{`secret_cancellation_token=unsafe`, `secret_cancellation_token=[redacted]`},
		{`{"secret":{},"password":[1],"token":{"text":"s1"}}`, `{"secret":{},"password":"[redacted]","token":"[redacted]"}`},
		{`{"password_mode":"secret=unsafe"}`, `{"password_mode":"secret=[redacted]"}`},
		{`"password_mode=on secret=unsafe"`, `"password_mode=on secret=[redacted]"`},
		{`{"secret": [`, `{"secret": "[redacted]"`},
		{
			"`${API_KEY:-s1}`）；\n- `credential_interval_min=${M:-20}` `{\"password\":null,\"secret\":false}`",
			"`${API_KEY:[redacted]}`）；\n- `credential_interval_min=${M:-20}` `{\"password\":null,\"secret\":false}`",
		},
	} {
		if got := r.Scrub(tc.in); got != tc.want {
			t.Errorf("Scrub(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
	extra, err := NewOutputRedactor(OutputRedactionConfig{Rules: []OutputRule{{Pattern: `SECRET_RE=(?P<secret>\w+)`}}})
	testutil.NoError(t, err)
	for _, got := range []string{r.WithDeviceRules(extra).Scrub("SECRET_RE=opaque"), BuiltinRedactor().Scrub("SECRET_RE=opaque")} {
		if got != "SECRET_RE=[redacted]" {
			t.Errorf("metadata exception weakened explicit or diagnostic coverage: %q", got)
		}
	}
}

func TestOutputRedactorFileKeyScope(t *testing.T) {
	r, err := NewOutputRedactor(OutputRedactionConfig{})
	testutil.NoError(t, err)
	const source = "this.ticket = ticket;\nvar ticket = BeginRetirement();\nticket=s1\n" +
		"var accessToken = GetToken();\n// password=s1\n" +
		`{"secret":"s2","pass\u0077ord":"s3"}` + "\n/?api_key=s4\n"
	for _, path := range []string{"src/Receipt.cs", "test.CSX", "a.go", "a.rs", "a.ts", "a.tsx", "a.py", "view.qml", "a.js", "a.cpp"} {
		if got, changed := r.ScrubFileReport(path, source); changed || got != source {
			t.Errorf("%s changed source to %q, changed=%t", path, got, changed)
		}
	}
	const in = "-\ufeffpassword=s1\r\n+secret=s2\r\naccessToken: tokenVar\n" +
		`{"pass\u0077ord":"s3"}` + "\n/?api_key=s4"
	const want = "-\ufeffpassword=[redacted]\r\n+secret=[redacted]\r\naccessToken: [redacted]\n" +
		`{"pass\u0077ord":"[redacted]"}` + "\n/?api_key=[redacted]"
	for _, path := range []string{"", "config", "file.yml", "file.ini", "test.cs.json", ".env", "src.go/unknown.ext"} {
		if got, changed := r.ScrubFileReport(path, in); !changed || got != want {
			t.Errorf("%q became %q, changed=%t, want %q", path, got, changed, want)
		}
	}
}

func TestOutputRedactorSourceProtections(t *testing.T) {
	baseline, err := NewOutputRedactor(OutputRedactionConfig{
		Phones: true, PublicIPs: true, Exceptions: []string{"13800138000", "8.8.4.4"},
		Rules: []OutputRule{{Pattern: `ticket=(?P<secret>\w+)`, Exceptions: []string{"demo"}}},
	})
	testutil.NoError(t, err)
	device, err := NewOutputRedactor(OutputRedactionConfig{
		PrivateIPs: true, Rules: []OutputRule{{Pattern: `corp-\d+`}},
	})
	testutil.NoError(t, err)
	r := baseline.WithDeviceRules(device)
	for _, tc := range []struct{ in, want string }{
		{`var token = "ghp_12345678901234567890"; // Bearer abc`, `var token = "[redacted]"; // [redacted]`},
		{"-password=s1\n+password=sk-0123456789abcdef\n", "-password=s1\n+password=[redacted]\n"},
		{"-----BEGIN PRIVATE KEY-----\nbody\n-----END PRIVATE KEY-----", "[redacted]"},
		{"ticket=s1 ticket=demo corp-123", "ticket=[redacted] ticket=demo [redacted]"},
		{"13800138000 13800138001 8.8.4.4 8.8.8.8 10.0.0.1", "13800138000 [redacted] 8.8.4.4 [redacted] [redacted]"},
	} {
		if got, changed := r.ScrubFileReport("src/Receipt.cs", tc.in); !changed || got != tc.want {
			t.Errorf("%q became %q, changed=%t, want %q", tc.in, got, changed, tc.want)
		}
	}
}
