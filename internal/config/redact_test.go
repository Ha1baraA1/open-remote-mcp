package config

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/Ha1baraA1/open-remote-mcp/internal/testutil"
)

type redactionCase struct {
	name, input, want string
	sensitive         bool
}

func TestReviewRedactorRules(t *testing.T) {
	custom, err := NewReviewRedactor(RedactionConfig{
		ExtraKeys: []string{" cookie "}, ExtraPatterns: []string{`corp-[0-9]+`},
	})
	testutil.NoError(t, err)
	const code = `key := "id"; queryKey: "orders", author: "Ada", maxTokens: 42, hasSecret: true, API_KEY_TTL: 30, cancellationToken = default`
	for _, r := range []*Redactor{BuiltinReviewRedactor(), custom} {
		checkRedaction(t, r, []redactionCase{
			{"ordinary identifiers", code, code, false},
			{"credentials", `apiKey := "opaque"; TOKEN=value`, `apiKey := "[redacted]"; TOKEN=[redacted]`, true},
		})
		if r.SensitiveKey("author") || r.SensitiveKey("hasSecret") || r.SensitiveKey("API_KEY_TTL") || r.SensitiveKey("cancellationToken") || r.SensitiveKey("cancel_token") || !r.SensitiveKey("CLIENT_SECRET") {
			t.Fatal("review key classification differs from the built-in output rules")
		}
	}
	checkRedaction(t, custom, []redactionCase{
		{"extra key and pattern", "SESSION_COOKIE=opaque corp-42", "SESSION_COOKIE=[redacted] [redacted]", true},
		{"JSON key", `{"session cookie":"opaque","author":"Ada"}`, `{"session cookie":"[redacted]","author":"Ada"}`, true},
	})
	if !custom.SensitiveKey("SESSION_COOKIE") || BuiltinReviewRedactor().SensitiveText("SESSION_COOKIE=opaque corp-42") ||
		!BuiltinRedactor().SensitiveText(code) {
		t.Fatal("review overrides affected built-in or diagnostic rules")
	}
}

func TestBuiltinCredentialFormats(t *testing.T) {
	r := BuiltinRedactor()
	output, err := NewOutputRedactor(OutputRedactionConfig{})
	testutil.NoError(t, err)
	for _, token := range []string{
		"rmcp_pat_" + strings.Repeat("a", 43), "github_pat_" + strings.Repeat("B", 32),
		"ghp_12345678901234567890", "ghs_12345678901234567890", "glpat-0123456789abcdef",
		"AKIAABCDEFGHIJKLMNOP", "ASIA1234567890123456", "AIza" + strings.Repeat("a", 35),
		"sk-0123456789abcdef", "sk-proj-abc_def-0123456789", "sk-ant-api03-0123456789abcdef",
		"sk_live_0123456789abcdef", "rk_test_0123456789abcdef", "xoxb-1234567890-abcdEFghIjKl",
		"eyJ12345678.abc45678.abc12345", "bEaReR abcdef+/==",
	} {
		if got := r.Scrub("before " + token + " after"); got != "before [redacted] after" {
			t.Errorf("missed credential %q: %q", token, got)
		}
		if got, changed := output.ScrubFileReport("tokens.go", `value := "`+token+`"`); !changed || got != `value := "[redacted]"` {
			t.Errorf("missed credential in source %q: %q", token, got)
		}
	}
	const examples = "sk-xx sk-proj-demo ghp_example rmcp_pat_placeholder"
	if got := r.Scrub(examples); got != examples {
		t.Fatalf("short examples should be retained: %q", got)
	}
}

func TestBuiltinCredentialBoundaries(t *testing.T) {
	r := BuiltinRedactor()
	checkRedaction(t, r, []redactionCase{
		{"zygisk package name", "zygisk-12345678901234567890", "zygisk-12345678901234567890", false},
		{"task markdown file", "task-20260401-redaction-fix.md", "task-20260401-redaction-fix.md", false},
		{"pjsk identifier", "pjsk-12345678901234567890", "pjsk-12345678901234567890", false},
		{"lowercase kebab sk slug", "sk-readme-documentation-guide", "sk-readme-documentation-guide", false},
		{"prefixed github token", "foo_ghp_12345678901234567890", "foo_ghp_12345678901234567890", false},
		{"suffixed github token", "ghp_12345678901234567890_suffix", "ghp_12345678901234567890_suffix", false},
		{"hyphen-suffixed github token", "ghp_12345678901234567890-bar", "ghp_12345678901234567890-bar", false},
		{"prefixed rmcp pat", "foo-rmcp_pat_" + strings.Repeat("a", 20), "foo-rmcp_pat_" + strings.Repeat("a", 20), false},
		{"overlong aws key", "AKIAABCDEFGHIJKLMNOPXYZ", "AKIAABCDEFGHIJKLMNOPXYZ", false},
		{"prefixed aws key", "foo_AKIAABCDEFGHIJKLMNOP", "foo_AKIAABCDEFGHIJKLMNOP", false},
		{"overlong google key", "AIza" + strings.Repeat("a", 36), "AIza" + strings.Repeat("a", 36), false},
		{"suffixed slack token", "xoxb-1234567890-abcdEFghIjKl_suffix", "xoxb-1234567890-abcdEFghIjKl_suffix", false},
		{"prefixed jwt", "foo_eyJ12345678.abc45678.abc12345", "foo_eyJ12345678.abc45678.abc12345", false},
		{"known sk subprefixes lowercase", "sk-proj-abcdefghijklmnop sk-ant-abcdefghijklmnop sk-svcacct-abcdefghijklmnop sk-admin-abcdefghijklmnop sk-or-v1-abcdefghijklmnop", "[redacted] [redacted] [redacted] [redacted] [redacted]", true},
		{"sk with uppercase letter", "sk-Abcdefghijklmnop", "[redacted]", true},
		{"sk with trailing digit", "sk-abcdefghijklmnop1", "[redacted]", true},
		{"punctuation and utf8 boundaries", `密钥"sk-0123456789abcdef"/ghp_12345678901234567890.结束`, `密钥"[redacted]"/[redacted].结束`, true},
		{"invalid utf8 surrounding token", "\xffsk-0123456789abcdef\xff", "\xff[redacted]\xff", true},
		{"bearer with sk token", "before Bearer sk-0123456789abcdef after", "before [redacted] after", true},
		{"rejected prefix does not hide later token", "foo_eyJ12345678.sk-0123456789abcdef.abc12345", "foo_eyJ12345678.[redacted].abc12345", true},
	})

	// User-configured ExtraPatterns keep raw Go regex matching without added boundaries.
	custom, err := NewRedactor(RedactionConfig{ExtraPatterns: []string{`corp-[0-9]+`}})
	testutil.NoError(t, err)
	if got := custom.Scrub("mycorp-12345_tail"); got != "my[redacted]_tail" {
		t.Fatalf("extra pattern unexpectedly restricted by token boundaries: %q", got)
	}
}

func TestRedactorScrubsSensitiveAssignments(t *testing.T) {
	r, err := NewRedactor(RedactionConfig{
		ExtraKeys: []string{"cookie"}, ExtraPatterns: []string{`corp-[0-9]+`, `CORP_COOKIE`},
	})
	testutil.NoError(t, err)
	checkRedaction(t, r, []redactionCase{
		{"built-in key", "password=hunter2 user=alice", "password=[redacted] user=alice", true},
		{"extra key", "session_COOKIE=opaque, user=alice", "session_COOKIE=[redacted], user=alice", true},
		{"quoted value", `PASSWORD="one two" next=ok`, `PASSWORD="[redacted]" next=ok`, true},
		{"quoted assignment", `'PASSWORD=one two' next=ok`, `'PASSWORD=[redacted]' next=ok`, true},
		{"double-quoted assignment", `"TOKEN=one two" next=ok`, `"TOKEN=[redacted]" next=ok`, true},
		{"assignment in ordinary quoted value", `message="PASSWORD=one two"`, `message="PASSWORD=[redacted]"`, true},
		{"assignment in JSON string", `{"message":"PASSWORD=one two"}`, `{"message":"PASSWORD=[redacted]"}`, true},
		{"nested assignment", "error=PASSWORD=opaque", "error=PASSWORD=[redacted]", true},
		{"JSON keys", `{"password":"one two","session_cookie":"three","message":"ordinary"}`, `{"password":"[redacted]","session_cookie":"[redacted]","message":"ordinary"}`, true},
		{"JSON key containing spaces", `{"session cookie":"three","status":true}`, `{"session cookie":"[redacted]","status":true}`, true},
		{"JSON numeric value", `{"pin_secret":1234,"status":true}`, `{"pin_secret":"[redacted]","status":true}`, true},
		{"escaped quotes", `{"token":"one\"two"}`, `{"token":"[redacted]"}`, true},
		{"authorization bearer", "authorization: Bearer opaque-value user=alice", "authorization: [redacted] user=alice", true},
		{"authorization basic", "authorization: BASIC opaque-value user=alice", "authorization: [redacted] user=alice", true},
		{"multiple assignments", "PASSWORD=one TOKEN=two COOKIE=three", "PASSWORD=[redacted] TOKEN=[redacted] COOKIE=[redacted]", true},
		{"reference and ordinary value", `TOKEN=${env:MY_TOKEN} COOKIE="${env:CORP_COOKIE}" editor=vim`, `TOKEN=${env:MY_TOKEN} COOKIE="${env:CORP_COOKIE}" editor=vim`, false},
		{"reference in ordinary text", "${env:AKIAABCDEFGHIJKLMNOP} ${env:CORP_COOKIE}", "${env:AKIAABCDEFGHIJKLMNOP} ${env:CORP_COOKIE}", false},
		{"configured pattern", "corp-123 and ${env:CORP_COOKIE}", "[redacted] and ${env:CORP_COOKIE}", true},
		{"ordinary text", "the authorization failed and cookies taste good; EDITOR=vim", "the authorization failed and cookies taste good; EDITOR=vim", false},
		{"existing placeholder", "TOKEN=[redacted]", "TOKEN=[redacted]", false},
	})
}

func TestRedactorSensitiveValuesAndQueries(t *testing.T) {
	r, err := NewRedactor(RedactionConfig{ExtraKeys: []string{" cookie "}})
	testutil.NoError(t, err)
	testutil.Require(t, r.SensitiveKey("session_COOKIE"), "extra key was not trimmed")
	if _, err := NewRedactor(RedactionConfig{ExtraKeys: []string{" " + strings.Repeat("a", 64)}}); err == nil {
		t.Fatal("extra key exceeded the original 64-byte limit")
	}
	checkRedaction(t, r, []redactionCase{
		{"reference suffix", `TOKEN=${env:NAME}suffix`, `TOKEN=[redacted]`, true},
		{"placeholder suffix", `TOKEN=[redacted]suffix`, `TOKEN=[redacted]`, true},
		{"reference then brackets", `TOKEN=${env:NAME}]secret`, `TOKEN=[redacted]`, true},
		{"placeholder then brackets", `TOKEN=[redacted]]secret`, `TOKEN=[redacted]`, true},
		{"reference then brace", `TOKEN=${env:NAME}}secret`, `TOKEN=[redacted]`, true},
		{"reference then quote", `TOKEN=${env:NAME}"secret"`, `TOKEN=[redacted]`, true},
		{"reference then quoted space", `TOKEN=${env:NAME}" secret"`, `TOKEN=[redacted]`, true},
		{"placeholder then quoted space", `TOKEN=[redacted]' secret'`, `TOKEN=[redacted]`, true},
		{"quoted reference with suffix", `TOKEN="${env:NAME}"secret`, `TOKEN=[redacted]`, true},
		{"quoted value with suffix", `TOKEN="opaque"secret`, `TOKEN=[redacted]`, true},
		{"whole quoted reference with suffix", `"TOKEN=${env:NAME}"secret`, `"TOKEN=[redacted]"`, true},
		{"whole single quoted value with suffix", `'TOKEN=opaque'secret`, `'TOKEN=[redacted]'`, true},
		{"truncated quoted value", `TOKEN="opaque secret`, `TOKEN=[redacted]`, true},
		{"multiple references with suffix", `TOKEN=${env:A}${env:B}literal`, `TOKEN=[redacted]`, true},
		{"reference inside value", `TOKEN=prefix${env:A}literal`, `TOKEN=[redacted]`, true},
		{"pure reference", `TOKEN=${env:NAME}`, `TOKEN=${env:NAME}`, false},
		{"pure reference in brackets", `[TOKEN=${env:NAME}]`, `[TOKEN=${env:NAME}]`, false},
		{"pure placeholder", `TOKEN=[redacted]`, `TOKEN=[redacted]`, false},
		{"trimmed extra key", `session_cookie=opaque`, `session_cookie=[redacted]`, true},
		{"first query parameter", `https://example.test/path?password=opaque&user=alice`, `https://example.test/path?password=[redacted]&user=alice`, true},
		{"later query parameters", `https://example.test/path?user=alice&password=one&token=two&status=ok`, `https://example.test/path?user=alice&password=[redacted]&token=[redacted]&status=ok`, true},
		{"query fragment", `user=alice&password=one&token=two&status=ok`, `user=alice&password=[redacted]&token=[redacted]&status=ok`, true},
		{"escaped JSON query separator", `{"message":"https://example.test/?user=alice\u0026token=secret\u0026status=ok"}`, `{"message":"https://example.test/?user=alice\u0026token=[redacted]\u0026status=ok"}`, true},
		{"escaped JSON query key", `{"message":"https://example.test/?user=alice\u0026\u0074oken=secret"}`, `{"message":"https://example.test/?user=alice\u0026\u0074oken=[redacted]"}`, true},
		{"query placeholders", `https://example.test/?token=${env:NAME}&password=[redacted]&status=ok`, `https://example.test/?token=${env:NAME}&password=[redacted]&status=ok`, false},
		{"query placeholder suffix", `https://example.test/?token=${env:NAME}suffix&password=[redacted]suffix`, `https://example.test/?token=[redacted]&password=[redacted]`, true},
		{"question mark in query value", `https://example.test/?token=one?two&user=alice`, `https://example.test/?token=[redacted]&user=alice`, true},
		{"apostrophe in query value", `https://example.test/?password=one'two&user=alice`, `https://example.test/?password=[redacted]&user=alice`, true},
		{"escaped quote in JSON URL", `{"message":"https://example.test/?password=one\"two&token=three","status":true}`, `{"message":"https://example.test/?password=[redacted]&token=[redacted]","status":true}`, true},
		{"encoded query key", `https://example.test/?%70assword=opaque&user=alice`, `https://example.test/?%70assword=[redacted]&user=alice`, true},
		{"quoted query value", `https://example.test/?password="one two"&user=alice`, `https://example.test/?password="[redacted]"&user=alice`, true},
		{"quoted query value starting with space", `https://example.test/?password=" secret"&user=alice`, `https://example.test/?password="[redacted]"&user=alice`, true},
		{"escaped quoted query value", `{"message":"?password=\" secret\"&ok=x","status":"ok"}`, `{"message":"?password=[redacted]&ok=x","status":"ok"}`, true},
		{"truncated query quote in JSON", `{"message":"?password='","status":"ok"}`, `{"message":"?password=[redacted]","status":"ok"}`, true},
		{"quoted query value with suffix", `https://example.test/?password="visible"secret&user=alice`, `https://example.test/?password=[redacted]&user=alice`, true},
		{"truncated quoted query value", `https://example.test/?password="visible value&user=alice`, `https://example.test/?password=[redacted]`, true},
		{"URL in single quotes", `url='https://example.test/?password=opaque&user=alice'`, `url='https://example.test/?password=[redacted]&user=alice'`, true},
		{"empty query parameter", `https://example.test/?token=&password=opaque&user=alice`, `https://example.test/?token=&password=[redacted]&user=alice`, true},
		{"ampersand in ordinary value", `password=one&two&three`, `password=[redacted]`, true},
		{"ampersand and assignment in ordinary value", `password=one&other=two`, `password=[redacted]`, true},
		{"query in ordinary value", `password=foo?token=bar&SECRETTAIL`, `password=[redacted]`, true},
		{"unknown authorization scheme", `authorization: Negotiate opaque-value user=alice`, `authorization: [redacted] user=alice`, true},
		{"authorization with padded token", `Authorization: Custom abc/def== user=alice`, `Authorization: [redacted] user=alice`, true},
		{"authorization placeholder", `Authorization: [redacted] user=alice`, `Authorization: [redacted] user=alice`, false},
		{"authorization with single padded token", `Authorization: Custom abc= user=alice`, `Authorization: [redacted] user=alice`, true},
		{"authorization with quoted value", `Authorization: Token "opaque secret" user=alice`, `Authorization: [redacted] user=alice`, true},
		{"authorization quoted value with suffix", `Authorization: Token "opaque"secret user=alice`, `Authorization: [redacted] user=alice`, true},
		{"nonstandard authorization", `Authorization: Custom abc,opaque-secret`, `Authorization: [redacted]`, true},
		{"authorization with parameters", `Authorization: Digest username="alice", realm="example", response="opaque" user=alice`, `Authorization: [redacted] user=alice`, true},
		{"authorization with spaced quoted parameter", `Authorization: Digest response = "abc=secret" user=alice`, `Authorization: [redacted] user=alice`, true},
		{"authorization with semicolon parameter", `Authorization: AWS4-HMAC-SHA256 Credential=opaque/scope, SignedHeaders=host;x-amz-date, Signature=secret-signature user=alice`, `Authorization: [redacted] user=alice`, true},
		{"proxy authorization", `Proxy-Authorization: Custom opaque-value user=alice`, `Proxy-Authorization: [redacted] user=alice`, true},
		{"nested JSON object", `{"password":{"note":"secret","items":[{"value":"other"}]},"status":true}`, `{"password":"[redacted]","status":true}`, true},
		{"escaped JSON key", `{"pass\u0077ord":{"value":"secret"},"status":true}`, `{"pass\u0077ord":"[redacted]","status":true}`, true},
		{"escaped JSON key and other assignment", `{"\u006dessage":"PASSWORD=secret","pass\u0077ord":["secret"]}`, `{"\u006dessage":"PASSWORD=[redacted]","pass\u0077ord":"[redacted]"}`, true},
		{"nested JSON array", `{"password":["one",{"message":"two","token":"three"}],"status":true}`, `{"password":"[redacted]","status":true}`, true},
		{"multiline JSON array", "{\"password\"\n:\n[\"secret\"],\"status\":true}", "{\"password\"\n:\n\"[redacted]\",\"status\":true}", true},
		{"multiline JSON object", "{\"password\":\n{\"value\":\"secret\"},\"status\":true}", "{\"password\":\n\"[redacted]\",\"status\":true}", true},
		{"escaped JSON object", `{"password":{"message":"end } ] \\\" secret"},"status":true}`, `{"password":"[redacted]","status":true}`, true},
		{"assignment inside JSON string", `{"message":"x PASSWORD=abc","status":"ok"}`, `{"message":"x PASSWORD=[redacted]","status":"ok"}`, true},
		{"reference inside JSON string", `{"message":"x PASSWORD=${env:NAME}","status":"ok"}`, `{"message":"x PASSWORD=${env:NAME}","status":"ok"}`, false},
		{"escaped quote inside JSON assignment", `{"message":"x PASSWORD=alpha\"bravo","status":true}`, `{"message":"x PASSWORD=[redacted]","status":true}`, true},
		{"quoted JSON assignment with spaces", `{"message":"x PASSWORD=\"one two\" user=alice","ok":true}`, `{"message":"x PASSWORD=[redacted] user=alice","ok":true}`, true},
		{"adjacent quoted JSON fragments", `{"message":"x PASSWORD=prefix\"one two\"end user=alice"}`, `{"message":"x PASSWORD=[redacted] user=alice"}`, true},
		{"quoted suffix of reference", `{"message":"x PASSWORD=${env:NAME}\"one two\" user=test"}`, `{"message":"x PASSWORD=[redacted] user=test"}`, true},
		{"quoted suffix in URL", `{"message":"?token=prefix\"one two\"&ok=true"}`, `{"message":"?token=[redacted]&ok=true"}`, true},
		{"quoted JSON assignment with escaped quote", `{"message":"x TOKEN=\"one\\\" two\" end"}`, `{"message":"x TOKEN=[redacted] end"}`, true},
		{"quoted JSON query with escaped quote", `{"message":"?TOKEN=\"one\\\" two\"&ok=true"}`, `{"message":"?TOKEN=[redacted]&ok=true"}`, true},
		{"truncated quote inside JSON assignment", `{"message":"x token='","status":"ok"}`, `{"message":"x token=[redacted]","status":"ok"}`, true},
		{"embedded escaped quote and assignment", `{"message":" password=\"=password=","status":"ok"}`, `{"message":" password=[redacted]","status":"ok"}`, true},
		{"truncated JSON object", `before {"password":{"message":"secret"`, `before {"password":"[redacted]"`, true},
		{"truncated JSON string", `before {"password":"unterminated secret`, `before {"password":"[redacted]"`, true},
	})
}

func TestRedactorDelimiterBoundaries(t *testing.T) {
	r := BuiltinRedactor()

	singleLineCases := []redactionCase{
		// Paired quotes and backticks: dual spans, direct prefix, punctuation, non-ASCII, trailing backslash.
		{"backtick span dual", "`x password=s1` `y`", "`x password=[redacted]` `y`", true},
		{"backtick direct key", "`password=s1` `y`", "`password=[redacted]` `y`", true},
		{"double-quoted span dual", `"x password=s1" "y"`, `"x password=[redacted]" "y"`, true},
		{"single-quoted span dual", `'x password=s1' 'y'`, `'x password=[redacted]' 'y'`, true},
		{"colon inside double quotes", `"x password: s1" "y"`, `"x password: [redacted]" "y"`, true},
		{"colon inside single quotes", `'x password: s1' 'y'`, `'x password: [redacted]' 'y'`, true},
		{"quote followed by period and quote", `"x password=s1". "y"`, `"x password=[redacted]". "y"`, true},
		{"backtick followed by colon and backtick", "`x password=s1`: `y`", "`x password=[redacted]`: `y`", true},
		{"quote before non-ASCII punctuation and newline", "\"x password=s1\"）；\n\"y\"", "\"x password=[redacted]\"）；\n\"y\"", true},
		{"backslash before closing backtick", "`x password=s1\\` `y`", "`x password=[redacted]` `y`", true},

		// Empty RHS directly before closing delimiter must not flip parity or swallow lines.
		{"empty rhs in backticks", "`x password=` `y`", "`x password=` `y`", false},
		{"empty rhs in double quotes", `"x password=" "y"`, `"x password=" "y"`, false},
		{"empty rhs in single quotes", `'x password=' 'y'`, `'x password=' 'y'`, false},
		{"empty rhs before newline", "\"x password=\"\nnext=1", "\"x password=\"\nnext=1", false},
		{"empty whole double-quoted assignment", `"password=" "y"`, `"password=" "y"`, false},
		{"empty whole single-quoted assignment", `'password=' 'y'`, `'password=' 'y'`, false},
		{"empty whole-quoted before newline", "\"password=\"\nnext=1", "\"password=\"\nnext=1", false},
		{"empty colon rhs in quotes", `"password: " "y"`, `"password: " "y"`, false},

		// Whole-quoted assignments nested inside or beside other delimiters.
		{"whole double-quoted in backticks", "`\"password=s1\"` `y`", "`\"password=[redacted]\"` `y`", true},
		{"whole single-quoted in double quotes", `"'password=s1'" "y"`, `"'password=[redacted]'" "y"`, true},
		{"whole double-quoted in single quotes", `'"password=s1"' 'y'`, `'"password=[redacted]"' 'y'`, true},
		{"unclosed whole-quoted in backticks", "`\"password=unclosed` `y`", "`\"password=[redacted]` `y`", true},
		{"whole-quoted before non-ASCII and newline", "\"password=s1\"）；\n\"y\"", "\"password=[redacted]\"）；\n\"y\"", true},
		{"whole-quoted before period and quote", `"password=s1". "y"`, `"password=[redacted]". "y"`, true},
		{"unclosed whole-quoted stops at line end", "\"password=unclosed\nnext=1\"", "\"password=[redacted]\nnext=1\"", true},
		{"whole-quoted adjacent quote suffix", `"TOKEN=s1""extra"`, `"TOKEN=[redacted]"`, true},
		{"whole-quoted dot suffix", `"TOKEN=s1".extra`, `"TOKEN=[redacted]"`, true},
		{"empty whole-quoted with suffix", `"password="secret`, `"password=[redacted]"`, true},

		// Paired brackets and nested brackets.
		{"shell default in backticks", "`${API_KEY:-s1}` `y`", "`${API_KEY:[redacted]}` `y`", true},
		{"shell default in backticks before non-ASCII and newline", "`${API_KEY:-s1}`）\n`y`", "`${API_KEY:[redacted]}`）\n`y`", true},
		{"shell default in double quotes", `"${API_KEY:-s1}" "y"`, `"${API_KEY:[redacted]}" "y"`, true},
		{"shell default in parens", `(${API_KEY:-s1}) (y)`, `(${API_KEY:[redacted]}) (y)`, true},
		{"assignment in square brackets", `[TOKEN=s1] [y]`, `[TOKEN=[redacted]] [y]`, true},
		{"assignment in braces", `{a=1, TOKEN=s1} {b=2}`, `{a=1, TOKEN=[redacted]} {b=2}`, true},
		{"braces inside double quotes", `"{a=1, TOKEN=s1}" "y"`, `"{a=1, TOKEN=[redacted]}" "y"`, true},
		{"pure env ref in quoted braces", `"{a=1, TOKEN=${env:NAME}}"`, `"{a=1, TOKEN=${env:NAME}}"`, false},
		{"nested braces inside shell default", "`${API_KEY:-a{b}c}` `y`", "`${API_KEY:[redacted]}` `y`", true},
		{"nested square brackets", `[password=[s1]]`, `[password=[redacted]]`, true},
		{"unclosed quote suffix after bracket", `TOKEN=${env:NAME}]"s1"`, `TOKEN=[redacted]`, true},

		// Nested quotes, backtick values, and unclosed inner quotes.
		{"single-quoted value in double quotes", `"x password='a b'" "y"`, `"x password='[redacted]'" "y"`, true},
		{"double-quoted value in single quotes", `'x password="a b"' 'y'`, `'x password="[redacted]"' 'y'`, true},
		{"double-quoted value in backticks", "`x password=\"a b\"` `y`", "`x password=\"[redacted]\"` `y`", true},
		{"backtick assignment in double quotes", "\"`password=s1`\" \"`y`\"", "\"`password=[redacted]`\" \"`y`\"", true},
		{"unclosed double quote inside backticks", "`x password=\"unclosed` `y`", "`x password=[redacted]` `y`", true},
		{"unclosed single quote inside double quotes", "\"x password='unclosed\" \"y\"\nnext='ok'", "\"x password=[redacted]\" \"y\"\nnext='ok'", true},
		{"mid-value apostrophe inside double quotes", `"x password=a'b" "y"`, `"x password=[redacted]" "y"`, true},
		{"mid-value single-quoted fragment inside double quotes", `"x password=pre'a b'" "y"`, `"x password=[redacted]" "y"`, true},
		{"backtick value inside double quotes", "\"x password=`a b`\" \"y\"", "\"x password=`[redacted]`\" \"y\"", true},
		{"unclosed backtick value inside double quotes", "\"x password=`unclosed\" \"y\"", "\"x password=[redacted]\" \"y\"", true},
		{"standalone backtick value", "password=`a b` next=1", "password=`[redacted]` next=1", true},
		{"standalone backtick value with suffix", "password=`a b`suf next=1", "password=[redacted] next=1", true},
		{"unclosed backtick value stops at line end", "password=`unclosed\nnext=1", "password=[redacted]\nnext=1", true},
		{"unclosed mid-value quote stops at line end", "password=foo'bar baz\nnext=1", "password=[redacted]\nnext=1", true},

		// Authorization schemes inside quotes, backticks, and brackets.
		{"authorization in backticks", "`Authorization: Bearer s1` `y`", "`Authorization: [redacted]` `y`", true},
		{"authorization in double quotes", `"Authorization: Bearer s1" "y"`, `"Authorization: [redacted]" "y"`, true},
		{"authorization scheme only in backticks", "`Authorization: Bearer` `y`", "`Authorization: [redacted]` `y`", true},
		{"authorization scheme only in quotes", `"Authorization: Bearer" "y"`, `"Authorization: [redacted]" "y"`, true},
		{"authorization scheme with trailing space in quotes", `"Authorization: Bearer " "y"`, `"Authorization: [redacted] " "y"`, true},
		{"authorization digest in single quotes", `'Authorization: Digest u="a", r="s1"' 'y'`, `'Authorization: [redacted]' 'y'`, true},
		{"authorization unclosed param quote in backticks", "`Authorization: Digest r=\"unclosed` `y`", "`Authorization: [redacted]` `y`", true},
		{"authorization backslash before closing backtick", "`Authorization: Custom s1\\` `y`", "`Authorization: [redacted]` `y`", true},
		{"authorization unclosed quote stops at line end", "Authorization: Token \"unclosed\nnext=1", "Authorization: [redacted]\nnext=1", true},
		{"authorization in parens", `(Authorization: Bearer s1) (y)`, `(Authorization: [redacted]) (y)`, true},
		{"authorization in square brackets", `[Authorization: Bearer s1] [y]`, `[Authorization: [redacted]] [y]`, true},
		{"authorization in braces", `{Authorization: Bearer s1} {y}`, `{Authorization: [redacted]} {y}`, true},
		{"authorization bracket with attached quote suffix", `Authorization: Custom s1]"extra"`, `Authorization: [redacted]`, true},

		// Query parameters inside quotes, backticks, and brackets.
		{"query in backticks", "`https://example.test/?token=s1` `y`", "`https://example.test/?token=[redacted]` `y`", true},
		{"query backslash before closing backtick", "`https://example.test/?token=s1\\` `y`", "`https://example.test/?token=[redacted]` `y`", true},
		{"empty query in backticks", "`https://example.test/?token=` `y`", "`https://example.test/?token=` `y`", false},
		{"empty query in double quotes", `"https://example.test/?token=" "y"`, `"https://example.test/?token=" "y"`, false},
		{"empty query in single quotes", `'https://example.test/?token=' 'y'`, `'https://example.test/?token=' 'y'`, false},
		{"single-quoted query value in double quotes", `"https://example.test/?token='a b'" "y"`, `"https://example.test/?token='[redacted]'" "y"`, true},
		{"unclosed single-quoted query value in double quotes", `"https://example.test/?token='unclosed" "y"`, `"https://example.test/?token=[redacted]" "y"`, true},
		{"nested quotes around query url", `"'https://example.test/?token=s1'"`, `"'https://example.test/?token=[redacted]'"`, true},
		{"unclosed query quote stops at line end", "https://example.test/?token=\"unclosed\nnext=1", "https://example.test/?token=[redacted]\nnext=1", true},
		{"query in markdown link parens", `[doc](https://example.test/?token=s1)`, `[doc](https://example.test/?token=[redacted])`, true},
		{"query with balanced parens in markdown link", `[doc](https://example.test/?token=a(b))`, `[doc](https://example.test/?token=[redacted])`, true},
		{"query in square brackets", `[https://example.test/?token=s1]`, `[https://example.test/?token=[redacted]]`, true},
		{"query in braces", `{url: https://example.test/?token=s1}`, `{url: https://example.test/?token=[redacted]}`, true},

		// Apostrophes, prime marks, stray unmatched quotes (fail-closed), CRLF, and trailing backslash.
		{"contraction apostrophe before single-quoted value", `don't password='s1'`, `don't password='[redacted]'`, true},
		{"possessive apostrophe before single-quoted value", `users' password='s1'`, `users' password='[redacted]'`, true},
		{"inch prime before double-quoted value", `5" password="s1"`, `5" password="[redacted]"`, true},
		{"stray double quote before double-quoted value", `x " y password="s1"`, `x " y password="[redacted]"`, true},
		{"stray single quote before single-quoted value", `x ' y password='s1'`, `x ' y password='[redacted]'`, true},
		{"stray backtick before backtick value", "x ` y password=`s1`", "x ` y password=`[redacted]`", true},
		{"stray double quote before punctuation-led value", `x " y password="!s1"`, `x " y password="[redacted]"`, true},
		{"stray double quote before mid-value quote", `x " y password=pre"s1"`, `x " y password=[redacted]`, true},
		{"stray double quote before whole-quoted assignment", `x " y "password=s1"`, `x " y "password=[redacted]"`, true},
		{"stray double quote before quoted query value", `x " y https://example.test/?token="s1"&ok=1`, `x " y https://example.test/?token="[redacted]"&ok=1`, true},
		{"trailing backslash before LF", "password=a\"b\\\nnext=1", "password=[redacted]\nnext=1", true},
		{"trailing backslash before CRLF", "password=a\"b\\\r\nnext=1", "password=[redacted]\r\nnext=1", true},
		{"CRLF enclosing quote preservation", "\"x password=s1\"\r\n\"y\"", "\"x password=[redacted]\"\r\n\"y\"", true},
		{"multiple assignments inside one quote", `"x password=s1 token=s2" "y"`, `"x password=[redacted] token=[redacted]" "y"`, true},
		{"multiple shell defaults in one backtick span", "`${API_KEY:-s1} ${SECRET:-s2}` `y`", "`${API_KEY:[redacted]} ${SECRET:[redacted]}` `y`", true},
		{"log-prefixed JSON dual objects", `INFO {"message":"x password=s1"} {"other":"y"}`, `INFO {"message":"x password=[redacted]"} {"other":"y"}`, true},
		{"JSON embedded in markdown backticks", "`{\"message\":\"x password=s1\"}` `y`", "`{\"message\":\"x password=[redacted]\"}` `y`", true},
		{"JSON with escaped quote in markdown backticks", "`{\"message\":\"x password=\\\"s1\\\"\"}` `y`", "`{\"message\":\"x password=[redacted]\"}` `y`", true},
	}
	checkRedaction(t, r, singleLineCases)
	for _, tc := range singleLineCases {
		got := r.Scrub(tc.input)
		if strings.Count(got, "\n") != strings.Count(tc.input, "\n") || strings.Count(got, "\r\n") != strings.Count(tc.input, "\r\n") {
			t.Errorf("%s altered line breaks: %q -> %q", tc.name, tc.input, got)
		}
	}

	// Genuine multiline quoted secrets without an enclosing outer quote still scrub across lines.
	checkRedaction(t, r, []redactionCase{
		{"multiline double-quoted value", "PASSWORD=\"line1\nline2\"\nnext=1", "PASSWORD=\"[redacted]\"\nnext=1", true},
		{"multiline single-quoted value", "PASSWORD='line1\nline2'\nnext=1", "PASSWORD='[redacted]'\nnext=1", true},
		{"multiline value after apostrophe", "don't password=\"a\nb\"\nnext=1", "don't password=\"[redacted]\"\nnext=1", true},
	})

	// Combinatorial invariant check: outer delimiters x suffixes x assignment forms
	// must never panic, drop lines, swallow trailing sentinels, or leak the secret.
	t.Run("delimiter matrix invariants", func(t *testing.T) {
		type wrap struct{ open, close string }
		wraps := []wrap{
			{"`", "`"}, {`"`, `"`}, {"'", "'"},
			{"(", ")"}, {"[", "]"}, {"{", "}"},
		}
		suffixes := []string{
			" `tail_ok`", ` "tail_ok"`, ` 'tail_ok'`,
			"\ntail_ok=1", "\r\ntail_ok=1", "）；\ntail_ok=1",
		}
		forms := []struct {
			body   string
			secret string
		}{
			{"x password=s3cr3t_val", "s3cr3t_val"},
			{"password=s3cr3t_val", "s3cr3t_val"},
			{"password:s3cr3t_val", "s3cr3t_val"},
			{"password=", ""},
			{"${API_KEY:-s3cr3t_val}", "s3cr3t_val"},
			{"Authorization: Bearer s3cr3t_val", "s3cr3t_val"},
			{"https://example.test/?token=s3cr3t_val", "s3cr3t_val"},
			{"https://example.test/?token=", ""},
		}
		outRedactor, err := NewOutputRedactor(OutputRedactionConfig{})
		testutil.NoError(t, err)
		for _, w := range wraps {
			for _, f := range forms {
				for _, suf := range suffixes {
					in := w.open + f.body + w.close + suf
					for _, scrub := range []struct {
						name string
						fn   func(string) string
					}{
						{"builtin", r.Scrub},
						{"output", outRedactor.Scrub},
					} {
						got := scrub.fn(in)
						if f.secret != "" && strings.Contains(got, f.secret) {
							t.Errorf("%s leaked secret in Scrub(%q) = %q", scrub.name, in, got)
						}
						if !strings.Contains(got, "tail_ok") {
							t.Errorf("%s swallowed trailing sentinel in Scrub(%q) = %q", scrub.name, in, got)
						}
						if strings.Count(got, "\n") != strings.Count(in, "\n") || strings.Count(got, "\r\n") != strings.Count(in, "\r\n") {
							t.Errorf("%s changed line count in Scrub(%q) = %q", scrub.name, in, got)
						}
						if !strings.HasSuffix(got, w.close+suf) {
							t.Errorf("%s corrupted closing delimiter/suffix in Scrub(%q) = %q", scrub.name, in, got)
						}
						if again := scrub.fn(got); again != got {
							t.Errorf("%s non-idempotent Scrub(%q) -> %q -> %q", scrub.name, in, got, again)
						}
					}
				}
			}
		}
	})
}

func checkRedaction(t *testing.T, r *Redactor, cases []redactionCase) {
	t.Helper()
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := r.Scrub(tc.input)
			if got != tc.want {
				t.Fatalf("Scrub(%q) = %q, want %q", tc.input, got, tc.want)
			}
			if again := r.Scrub(got); again != got {
				t.Fatalf("second scrub changed output to %q", again)
			}
			if got := r.SensitiveText(tc.input); got != tc.sensitive {
				t.Fatalf("SensitiveText = %v, want %v", got, tc.sensitive)
			}
			testutil.Requiref(t, !json.Valid([]byte(tc.input)) || json.Valid([]byte(got)), "scrubbing made valid JSON invalid: %q", got)
		})
	}
}

func TestRedactorScrubsEntirePEMPrivateKey(t *testing.T) {
	r := BuiltinRedactor()
	key := "-----BEGIN RSA PRIVATE KEY-----\nPRIVATE-KEY-BODY\n-----END RSA PRIVATE KEY-----"
	if got := r.Scrub("before " + key + " after"); got != "before [redacted] after" {
		t.Fatalf("PEM key not fully scrubbed: %q", got)
	}
	partial := "before -----BEGIN PRIVATE KEY-----\nPRIVATE-KEY-BODY\nmissing footer"
	if got := r.Scrub(partial); got != "before [redacted]" || strings.Contains(got, "PRIVATE-KEY-BODY") {
		t.Fatalf("unterminated PEM key not fully scrubbed: %q", got)
	}
}
