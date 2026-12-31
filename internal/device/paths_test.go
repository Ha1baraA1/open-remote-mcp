package device

import (
	"strings"
	"testing"
)

func TestPathWithinWindowsSimpleFold(t *testing.T) {
	for _, tc := range []struct {
		base, path string
		want       bool
	}{
		{`C:\`, `c:\projects`, true},
		{`C:\work\S`, `c:\WORK\ſ\child`, true},
		{`C:\work\ſ`, `c:\WORK\S\child`, true},
		{`C:\work\Σ`, `c:\work\ς`, true},
		{`C:\work\S`, `c:\work\ſibling`, false},
		{`C:\work`, `D:\work\child`, false},
		{`/work/S`, `/work/ſ/child`, false},
	} {
		if got := PathWithin(tc.base, tc.path); got != tc.want {
			t.Errorf("PathWithin(%q, %q) = %v, want %v", tc.base, tc.path, got, tc.want)
		}
	}
}

func TestFoldKeyMatchesEqualFold(t *testing.T) {
	for _, tc := range [][2]string{{"S", "ſ"}, {"Σ", "ς"}, {"K", "K"}, {"hello", "HELLO"}, {"s", "other"}} {
		if got, want := FoldKey(tc[0]) == FoldKey(tc[1]), strings.EqualFold(tc[0], tc[1]); got != want {
			t.Errorf("FoldKey equivalence for %q and %q = %v, want %v", tc[0], tc[1], got, want)
		}
	}
}

func TestPOSIXRelativeFoldAndPathWithinFold(t *testing.T) {
	for _, tc := range []struct {
		base, name, rel string
		ok              bool
	}{
		{"/", "/", ".", true},
		{"/", "/Users/alice", "Users/alice", true},
		{"/Users", "/", "", false},
		{"/Users/Alice/dev", "/users/alice/DEV", ".", true},
		{"/Users/Alice/dev", "/users/alice/DEV/app/main.go", "app/main.go", true},
		{"/Users/S", "/users/ſ/child", "child", true},
		{"/Users/ſ", "/users/S/child", "child", true},
		{"/Users/K", "/users/K", ".", true},
		{"/Users/K", "/users/K/child", "child", true},
		{"/Users/K", "/users/K/child", "child", true},
		{"/Users/S", "/users/ſibling", "", false},
		{"/Users/K", "/users/KExtra/child", "", false},
		{"/Users/K/child", "/users/K", "", false},
		{"Users/Alice", "/Users/Alice", "", false},
		{"/Users/Alice", "Users/Alice", "", false},
	} {
		got, ok := POSIXRelativeFold(tc.base, tc.name)
		if got != tc.rel || ok != tc.ok {
			t.Errorf("POSIXRelativeFold(%q, %q) = %q, %v; want %q, %v", tc.base, tc.name, got, ok, tc.rel, tc.ok)
		}
		if within := PathWithinFold(tc.base, tc.name, true); within != tc.ok && strings.HasPrefix(tc.base, "/") && strings.HasPrefix(tc.name, "/") {
			t.Errorf("PathWithinFold(%q, %q, true) = %v, want %v", tc.base, tc.name, within, tc.ok)
		}
	}
	if PathWithinFold("/Users/S", "/users/s/child", false) {
		t.Fatal("PathWithinFold folded POSIX path when caseFold=false")
	}
	if PathWithinFold("/Users/alice", `C:\Users\alice`, true) || PathWithinFold(`C:\Users\alice`, "/Users/alice", true) {
		t.Fatal("PathWithinFold matched paths across OS families")
	}
}
