package i18n

import (
	"net/http/httptest"
	"strings"
	"testing"
)

func TestNegotiate(t *testing.T) {
	cases := []struct {
		header   string
		fallback Locale
		want     Locale
	}{
		{"", ZhCN, ZhCN},
		{"", En, En},
		{"en-US,en;q=0.9,zh-CN;q=0.8", ZhCN, En},
		{"zh-CN,zh;q=0.9,en;q=0.8", En, ZhCN},
		{"fr-FR,en-GB;q=0.7,zh-Hans;q=0.9", En, ZhCN},
		{"en;q=0, zh-CN;q=0.5", En, ZhCN},
		{"en;q=NaN, zh-CN;q=0.5", En, ZhCN},
		{"en;q=NaN", ZhCN, ZhCN},
		{"en;q=+Inf, zh;q=0.5", En, ZhCN},
		{"en;q=-0.1, zh;q=1.1", En, En},
		{"fr;q=1, zh;q=0.7, en;q=0.7", En, ZhCN},
		{"en;v=one;q=0.2, zh;Q=0.9", En, ZhCN},
		{"ja-JP,ko;q=0.8", En, En},
		{"zh_CN", En, ZhCN},
	}
	for _, tc := range cases {
		if got := Negotiate(tc.header, tc.fallback); got != tc.want {
			t.Errorf("Negotiate(%q, %q) = %q, want %q", tc.header, tc.fallback, got, tc.want)
		}
	}
}

func TestNegotiateBoundsEntries(t *testing.T) {
	// The last accepted entry still participates in negotiation.
	header := strings.Repeat("fr,", maxAcceptLanguageEntries-1) + "zh;q=0.5,en"
	if got := Negotiate(header, En); got != ZhCN {
		t.Fatalf("Negotiate at entry limit = %q, want %q", got, ZhCN)
	}
	// Empty entries also count, so an attacker cannot bypass the limit.
	header = strings.Repeat(",", maxAcceptLanguageEntries) + "en"
	if got := Negotiate(header, ZhCN); got != ZhCN {
		t.Fatalf("Negotiate beyond entry limit = %q, want %q", got, ZhCN)
	}
}

func TestFromRequest(t *testing.T) {
	req := httptest.NewRequest("GET", "/", nil)
	req.Header.Set("Accept-Language", "en-US,en;q=0.9")
	if got := FromRequest(req); got != En {
		t.Fatalf("FromRequest = %q, want %q", got, En)
	}
	if got := FromRequest(nil); got != Default {
		t.Fatalf("FromRequest(nil) = %q, want %q", got, Default)
	}
}

func TestOAuthLoginTranslations(t *testing.T) {
	for _, field := range []string{
		"title", "heading", "description", "username", "password", "submit", "other_methods", "invalid_credentials",
	} {
		key := "oauth.login." + field
		en, zh := T(En, key), T(ZhCN, key)
		if en == "" || zh == "" || en == key || zh == key || en == zh {
			t.Errorf("%q must have two localized strings, got en=%q zh-CN=%q", key, en, zh)
		}
	}
	for _, field := range []string{
		"devices_label", "mode_selected", "mode_selected_hint", "mode_all", "mode_all_hint",
		"badge_hidden", "visibility_device_aria",
		"visibility_inherit_visible", "visibility_inherit_hidden", "visibility_visible", "visibility_hidden",
		"search_label", "search_placeholder", "select_all_enabled", "clear_selection", "no_matching_devices",
		"selection_summary", "selection_summary_filtered",
		"no_devices", "none_selected_hint", "hidden_note",
	} {
		key := "oauth.consent." + field
		en, zh := T(En, key), T(ZhCN, key)
		if en == "" || zh == "" || en == key || zh == key || en == zh {
			t.Errorf("%q must have two localized strings, got en=%q zh-CN=%q", key, en, zh)
		}
	}
}

func TestCatalogParity(t *testing.T) {
	base := catalogs[Default]
	if len(base) == 0 {
		t.Fatal("default catalog is empty")
	}
	for _, loc := range supported {
		catalog := catalogs[loc]
		if len(catalog) != len(base) {
			t.Errorf("locale %q keys mismatch with %q", loc, Default)
		}
		for key := range base {
			if _, ok := catalog[key]; !ok {
				t.Errorf("locale %q is missing key %q", loc, key)
			}
		}
		for key := range catalog {
			if msg := T(loc, key); msg == "" || msg == key {
				t.Errorf("locale %q key %q has invalid translation %q", loc, key, msg)
			}
		}
	}
}
