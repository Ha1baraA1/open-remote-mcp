package fspolicy

import "testing"

func TestWindowsDeniedNamesUseSimpleFold(t *testing.T) {
	p := newWinPolicy(t, Config{Workspace: t.TempDir(), DenyNames: []string{"S", "Σ", "K"}})
	for _, name := range []string{"ſ", "ς", "K"} {
		if _, err := p.Resolve(name); err == nil {
			t.Errorf("Resolve(%q) accepted a fold-equivalent denied name", name)
		}
	}
}
