package fspolicy

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"
)

func BenchmarkCheckProtected(b *testing.B) {
	workspace := b.TempDir()
	protected := make([]string, 32)
	for i := range protected {
		protected[i] = filepath.Join(workspace, fmt.Sprintf("protected-%02d", i))
	}
	p, err := New(Config{Workspace: workspace, DenyPaths: protected})
	if err != nil {
		b.Fatal(err)
	}
	defer p.Close()
	const name = "visible.txt"
	if err := os.WriteFile(filepath.Join(workspace, name), nil, 0600); err != nil {
		b.Fatal(err)
	}
	path, err := p.Resolve(name)
	if err != nil {
		b.Fatal(err)
	}
	f, meta, finalPath, err := p.OpenRead(path)
	if err != nil {
		b.Fatal(err)
	}
	defer f.Close()
	for _, tc := range []struct {
		name  string
		check func() error
	}{
		{name: "prefix", check: func() error { return p.CheckPrefix(path, false) }},
		{name: "opened", check: func() error { return p.CheckOpened(path, meta, finalPath, false) }},
	} {
		b.Run(tc.name, func(b *testing.B) {
			for b.Loop() {
				if err := tc.check(); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}

func BenchmarkOpenRelative(b *testing.B) {
	workspace := b.TempDir()
	for _, name := range []string{"one", "one/two/three/four/five"} {
		if err := os.MkdirAll(filepath.Join(workspace, name), 0755); err != nil {
			b.Fatal(err)
		}
	}
	p, err := New(Config{Workspace: workspace})
	if err != nil {
		b.Fatal(err)
	}
	defer p.Close()
	for _, name := range []string{"one", "one/two/three/four/five"} {
		b.Run(name, func(b *testing.B) {
			path, err := p.Resolve(name)
			if err != nil {
				b.Fatal(err)
			}
			b.ReportAllocs()
			b.ResetTimer()
			for b.Loop() {
				dir, _, err := p.OpenDir(path)
				if err != nil {
					b.Fatal(err)
				}
				if err := dir.Close(); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}
