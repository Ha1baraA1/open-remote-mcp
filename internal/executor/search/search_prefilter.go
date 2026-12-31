//go:build linux || windows || darwin

package search

import (
	"bytes"
	"regexp/syntax"
	"strings"
	"unicode"
	"unicode/utf8"
)

// Each alternative is a necessary byte pattern for at least one regexp
// branch. Only an exact prefilter can decide a match without regexp.
type searchPrefilter struct {
	alternatives []searchPredicate
	score        int
	exact        bool
}

type searchPredicate struct {
	literal     []byte
	foldAnchors [][]byte
	foldOffset  int
	class       [2]uint64
	classMin    int
}

func (p *searchPrefilter) mayMatch(data []byte) bool {
	for i := range p.alternatives {
		if p.alternatives[i].mayMatch(data) {
			return true
		}
	}
	return false
}

func (p *searchPredicate) mayMatch(data []byte) bool {
	if p.classMin > 0 {
		for offset := 0; offset < len(data); {
			i := bytes.Index(data[offset:], p.literal)
			if i < 0 {
				return false
			}
			i += offset
			if i >= p.classMin {
				ok := true
				for _, c := range data[i-p.classMin : i] {
					if c >= utf8.RuneSelf || p.class[c/64]&(uint64(1)<<(c%64)) == 0 {
						ok = false
						break
					}
				}
				if ok {
					return true
				}
			}
			offset = i + 1
		}
		return false
	}
	if len(p.foldAnchors) == 0 {
		return bytes.Contains(data, p.literal)
	}
	for _, anchor := range p.foldAnchors {
		for offset := 0; offset < len(data); {
			i := bytes.Index(data[offset:], anchor)
			if i < 0 {
				break
			}
			i += offset
			start := i - p.foldOffset
			if start >= 0 && start+len(p.literal) <= len(data) {
				matched := true
				for j, want := range p.literal {
					if asciiLower(data[start+j]) != want {
						matched = false
						break
					}
				}
				if matched {
					return true
				}
			}
			offset = i + 1
		}
	}
	return false
}

// requiredSearchPrefilter only combines conditions which hold for every
// successful match. Unsupported and empty-matching nodes have no condition.
func requiredSearchPrefilter(re *syntax.Regexp) *searchPrefilter {
	switch re.Op {
	case syntax.OpLiteral:
		return literalSearchPrefilter(re)
	case syntax.OpCapture:
		return requiredSearchPrefilter(re.Sub[0])
	case syntax.OpPlus, syntax.OpRepeat:
		if re.Op == syntax.OpRepeat && re.Min == 0 {
			return nil
		}
		candidate := requiredSearchPrefilter(re.Sub[0])
		if candidate != nil {
			candidate.exact = false
		}
		return candidate
	case syntax.OpConcat:
		var best *searchPrefilter
		for i, sub := range re.Sub {
			candidate := requiredSearchPrefilter(sub)
			if candidate != nil && (best == nil || candidate.score > best.score) {
				best = candidate
			}
			if i > 0 {
				candidate = classLiteralPrefilter(re.Sub[i-1], sub)
				if candidate != nil && (best == nil || candidate.score > best.score) {
					best = candidate
				}
			}
		}
		if best != nil {
			best.exact = false
		}
		return best
	case syntax.OpAlternate:
		const maxAlternatives = 8
		var alternatives []searchPredicate
		score := int(^uint(0) >> 1)
		exact := true
		for _, sub := range re.Sub {
			candidate := requiredSearchPrefilter(sub)
			if candidate == nil || len(alternatives)+len(candidate.alternatives) > maxAlternatives {
				return nil
			}
			alternatives = append(alternatives, candidate.alternatives...)
			score = min(score, candidate.score)
			exact = exact && candidate.exact
		}
		if len(alternatives) > 0 {
			return &searchPrefilter{alternatives: alternatives, score: score, exact: exact}
		}
	}
	return nil
}

func literalSearchPrefilter(re *syntax.Regexp) *searchPrefilter {
	fold := re.Flags&syntax.FoldCase != 0
	var best *searchPrefilter
	start := 0
	for i := 0; i <= len(re.Rune); i++ {
		valid := i < len(re.Rune) && re.Rune[i] != utf8.RuneError
		if valid && fold {
			valid = asciiFoldOnly(re.Rune[i])
		}
		if valid {
			continue
		}
		if i > start {
			literal := []byte(string(re.Rune[start:i]))
			predicate := searchPredicate{literal: literal}
			if fold {
				for j := range literal {
					literal[j] = asciiLower(literal[j])
				}
				predicate.foldAnchors, predicate.foldOffset = foldedAnchors(literal)
			}
			// Invalid UTF-8 also matches RuneError, so partial literals cannot
			// decide a match. Folded literals remain conservative as well.
			exact := !fold && start == 0 && i == len(re.Rune)
			candidate := &searchPrefilter{alternatives: []searchPredicate{predicate}, score: len(literal), exact: exact}
			if best == nil || candidate.score > best.score {
				best = candidate
			}
		}
		start = i + 1
	}
	return best
}

// SimpleFold includes non-ASCII equivalents for some ASCII letters (S and K,
// for example). Such runes must split an ASCII-only folded candidate.
func asciiFoldOnly(r rune) bool {
	if r >= utf8.RuneSelf {
		return false
	}
	for next := unicode.SimpleFold(r); next != r; next = unicode.SimpleFold(next) {
		if next >= utf8.RuneSelf {
			return false
		}
	}
	return true
}

func asciiLower(c byte) byte {
	if c >= 'A' && c <= 'Z' {
		return c + ('a' - 'A')
	}
	return c
}

func foldedAnchors(literal []byte) ([][]byte, int) {
	width := min(2, len(literal))
	best, bestScore := 0, -1
	// This English-letter frequency order is only a speed heuristic: rarer
	// pairs and case-invariant bytes reduce full folded-literal comparisons.
	for i := 0; i+width <= len(literal); i++ {
		score := 0
		for _, c := range literal[i : i+width] {
			if rank := strings.IndexByte("etaoinshrdlucmfwypvbgkjqxz", c); rank >= 0 {
				score += rank
			} else {
				score += 26
			}
		}
		if score > bestScore {
			best, bestScore = i, score
		}
	}
	anchors := [][]byte{{}}
	for _, c := range literal[best : best+width] {
		n := len(anchors)
		for i := 0; i < n; i++ {
			anchors[i] = append(anchors[i], c)
			if c >= 'a' && c <= 'z' {
				variant := append([]byte(nil), anchors[i]...)
				variant[len(variant)-1] = c - ('a' - 'A')
				anchors = append(anchors, variant)
			}
		}
	}
	return anchors, best
}

// A repeated ASCII class immediately before a literal implies the literal
// must be preceded by at least Min class bytes; testing a bounded suffix is
// equivalent to testing a finite set of literal candidates.
func classLiteralPrefilter(left, right *syntax.Regexp) *searchPrefilter {
	if left.Op != syntax.OpRepeat || left.Min < 2 || left.Sub[0].Op != syntax.OpCharClass ||
		right.Op != syntax.OpLiteral || right.Flags&syntax.FoldCase != 0 || len(right.Rune) == 0 || right.Rune[0] == utf8.RuneError {
		return nil
	}
	p := searchPredicate{classMin: min(left.Min, 8)}
	for i := 0; i < len(left.Sub[0].Rune); i += 2 {
		lo, hi := left.Sub[0].Rune[i], left.Sub[0].Rune[i+1]
		if lo < 0 || hi >= utf8.RuneSelf {
			return nil
		}
		for c := lo; c <= hi; c++ {
			p.class[c/64] |= uint64(1) << (c % 64)
		}
	}
	end := 0
	for end < len(right.Rune) && right.Rune[end] != utf8.RuneError {
		end++
	}
	p.literal = []byte(string(right.Rune[:end]))
	return &searchPrefilter{alternatives: []searchPredicate{p}, score: p.classMin + len(p.literal)}
}
