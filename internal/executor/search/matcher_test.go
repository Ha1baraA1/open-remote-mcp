//go:build linux || windows || darwin

package search

import (
	"bytes"
	"math/rand"
	"regexp"
	"testing"

	"github.com/Ha1baraA1/open-remote-mcp/internal/testutil"
)

func TestSearchMatcherPrefilter(t *testing.T) {
	tests := []struct {
		pattern string
		match   []byte
		miss    []byte
	}{
		{`^func `, []byte("func name()"), []byte("var name string")},
		{`\bfoo\b`, []byte("(foo)"), []byte("there is no match")},
		{`(?i)error`, []byte("an ErRoR occurred"), []byte("everything is fine")},
		{`\b[A-Z]{5,}_[A-Z]{5,}_[0-9]{3,}\b`, []byte("HELLO_WORLD_123"), []byte("hello_world_123")},
	}
	for _, tt := range tests {
		t.Run(tt.pattern, func(t *testing.T) {
			m, err := compileSearchMatcher(tt.pattern)
			testutil.NoError(t, err)
			if !m.matchLine(tt.match) || m.canSkipBlock(tt.match) {
				t.Fatalf("prefilter rejected matching input %q", tt.match)
			}
			if !m.canSkipBlock(tt.miss) {
				t.Fatalf("prefilter did not reject input %q", tt.miss)
			}
		})
	}
}

func TestSearchMatcherExactPrefilter(t *testing.T) {
	for _, tc := range []struct {
		pattern string
		exact   bool
	}{
		{`plain`, true},
		{`foo|bar`, true},
		{`(foo|bar)`, true},
		{`猫咪|犬只`, true},
		{`^foo$`, false},
		{`foo|^bar$`, false},
		{`(?:foo|bar)+`, false},
		{`(?:foo|bar){2}`, false},
		{`foo�bar`, false},
		{`(?i)foo`, false},
		{`foo|`, false},
	} {
		t.Run(tc.pattern, func(t *testing.T) {
			m, err := compileSearchMatcher(tc.pattern)
			testutil.NoError(t, err)
			exact := m.prefilter != nil && m.prefilter.exact
			if exact != tc.exact {
				t.Fatalf("exact prefilter = %v, want %v", exact, tc.exact)
			}
		})
	}
}

func TestSearchMatcherRegexpParity(t *testing.T) {
	patterns := []string{
		`^foo$`, `\Afoo\z`, `(?m)^foo$`, `\bfoo\b`, `\Bfoo\B`,
		`foo`, `foo|bar`, `(foo|bar)`, `猫咪|犬只`, `foo|foobar`, `foo|`, `(?:foo|bar)?`, `x*(foo|bar)?$`,
		`(?:foo|bar)+`, `(?:foo|bar){2}`, `foo|^bar$`, `\Qfoo.bar\E`,
		`^func `, `(?:foo|bar)\b`, `(?:\bfoo\b|^bar$)`, `(foo|bar){1,2}`,
		`(?i)error`, `(?i)ſerror`, `(?i)kerror`, `(?i)s`, `(?i)k`, `(?i)ss`,
		`(?i)(error|ſuper|kK)`, `(?i:hello)\b`, `(?i:foo)(?-i:bar)`,
		`�x|foo`, `\x{fffd}x|foo`, `foo�bar`, `�`, `(?:�x|foo)+`,
		`\b[A-Z]{5,}_[A-Z]{5,}_[0-9]{3,}\b`, `[a-z]{2,4}_end`, `[A-Z]{0,}_end`,
		`(?i)[a-z]{5,}_end`, `[\x{fffd}A-Z]{2,}_end`, `a{2,4}_`,
		``, `^$`, `\b`, `.*`, `(?:|foo)bar?`, `a?foo`, `a*foo`,
	}
	inputs := [][]byte{
		nil, []byte(""), []byte("foo"), []byte("xfoo"), []byte("foobar"), []byte("(foo)"),
		[]byte("foo\nbar"), []byte("func name()"), []byte("An eRrOr occurred"),
		[]byte("ſERROR"), []byte("KERROR"), []byte("ſ"), []byte("K"), []byte("sS"),
		[]byte("HELLO_WORLD_123"), []byte("short_WORLD_123"), []byte("hello_end"),
		[]byte("AA_end"), []byte("ſſ_end"), []byte("foo�bar"), []byte("�x"), []byte("猫咪"), []byte("犬只"),
		{0xff, 'x'}, {'f', 'o', 'o', 0xff, 'b', 'a', 'r'}, {0xef, 0xbf},
		{0xed, 0xa0, 0x80, 'x'}, {'a', 0xff, 'A', '_', 'e', 'n', 'd'},
	}
	rng := rand.New(rand.NewSource(1))
	fragments := [][]byte{
		[]byte("foo"), []byte("bar"), []byte("ERROR"), []byte("hello"),
		[]byte("HELLO_WORLD_123"), []byte("_end"), []byte("ſ"), []byte("K"),
		[]byte("�"), {0xff}, {0xc0}, {0x80}, {'\n'}, {' '}, {'_'},
	}
	for i := 0; i < 500; i++ {
		var input []byte
		for j := rng.Intn(8); j > 0; j-- {
			input = append(input, fragments[rng.Intn(len(fragments))]...)
		}
		inputs = append(inputs, input)
	}
	for _, pattern := range patterns {
		t.Run(pattern, func(t *testing.T) {
			m, err := compileSearchMatcher(pattern)
			testutil.NoError(t, err)
			re := regexp.MustCompile(pattern)
			for _, input := range inputs {
				assertSearchMatcherParity(t, m, re, input)
			}
		})
	}
}

func assertSearchMatcherParity(t *testing.T, matcher *searchMatcher, re *regexp.Regexp, line []byte) {
	t.Helper()
	want := re.Match(line)
	if got := matcher.matchLine(line); got != want {
		t.Fatalf("pattern %q, input %q (%x): matchLine=%v, regexp.Match=%v", re.String(), line, line, got, want)
	}
	if want && matcher.canSkipBlock(line) {
		t.Fatalf("pattern %q skipped matching input %q (%x)", re.String(), line, line)
	}
	if want {
		block := bytes.Join([][]byte{[]byte("prefix"), line, []byte("suffix")}, []byte{'\n'})
		if matcher.canSkipBlock(block) {
			t.Fatalf("pattern %q skipped block containing matching input %q (%x)", re.String(), line, line)
		}
	}
}

func FuzzSearchMatcherRegexpParity(f *testing.F) {
	for _, seed := range []struct {
		pattern string
		line    []byte
	}{
		{`^foo$`, []byte("foobar")},
		{`�x|foo`, []byte{0xff, 'x'}},
		{`(?i)ſerror`, []byte("ſERROR")},
		{`(?i)kerror`, []byte("KERROR")},
		{`(?:\bfoo\b|^bar$)`, []byte("bar")},
		{`\b[A-Z]{5,}_[A-Z]{5,}_[0-9]{3,}\b`, []byte("HELLO_WORLD_123")},
	} {
		f.Add(seed.pattern, seed.line)
	}
	f.Fuzz(func(t *testing.T, pattern string, line []byte) {
		if len(pattern) > 256 || len(line) > 4096 {
			t.Skip()
		}
		re, err := regexp.Compile(pattern)
		if err != nil {
			t.Skip()
		}
		matcher, err := compileSearchMatcher(pattern)
		testutil.NoError(t, err)
		assertSearchMatcherParity(t, matcher, re, line)
	})
}
