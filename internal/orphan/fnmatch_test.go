package orphan

import (
	"strings"
	"testing"
)

// TestHoldPatternGoldenParity verifies the supported conservative fnmatch(0)
// subset against committed golden results generated with libc fnmatch(pattern,
// name, 0) under the C locale (glibc on Linux x86_64, C/POSIX locale). The
// subset deliberately excludes escapes, ^ negation, POSIX classes, and
// malformed brackets; unsupported patterns are asserted separately below.
func TestHoldPkgFnmatchParityTable(t *testing.T) {
	names := []string{"a", "b", "x", "z", "A", "0", "9", "-", "]", "!", "^", "*", "?", ".", "+", "|", "foo", "foobar", "ax", "bx", "abc", "a-c", "a.b", "a+b", "@a", "foo.bar", "foo bar", "libfoo.so", "libfoo.so.1", "]x", "-x", "a]x"}
	table := []struct {
		pattern string
		want    []bool
	}{
		{"foo*", []bool{false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, true, true, false, false, false, false, false, false, false, true, true, false, false, false, false, false}},
		{"*foo", []bool{false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, true, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false}},
		{"*foo*", []bool{false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, true, true, false, false, false, false, false, false, false, true, true, true, true, false, false, false}},
		{"f*o*o", []bool{false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, true, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false}},
		{"pkg", []bool{false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false}},
		{"?", []bool{true, true, true, true, true, true, true, true, true, true, true, true, true, true, true, true, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false}},
		{"???", []bool{false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, true, false, false, false, true, true, true, true, false, false, false, false, false, false, false, true}},
		{"a?c", []bool{false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, true, true, false, false, false, false, false, false, false, false, false, false}},
		{"*?*", []bool{true, true, true, true, true, true, true, true, true, true, true, true, true, true, true, true, true, true, true, true, true, true, true, true, true, true, true, true, true, true, true, true}},
		{"[ab]x", []bool{false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, true, true, false, false, false, false, false, false, false, false, false, false, false, false}},
		{"[!a]x", []bool{false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, true, false, false, false, false, false, false, false, false, false, true, true, false}},
		{"[a-z]x", []bool{false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, true, true, false, false, false, false, false, false, false, false, false, false, false, false}},
		{"[A-Za-z0-9]x", []bool{false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, true, true, false, false, false, false, false, false, false, false, false, false, false, false}},
		{"[!a-c]x", []bool{false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, true, true, false}},
		{"[]]x", []bool{false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, true, false, false}},
		{"[]a]x", []bool{false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, true, false, false, false, false, false, false, false, false, false, false, true, false, false}},
		{"[!]]x", []bool{false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, true, true, false, false, false, false, false, false, false, false, false, false, true, false}},
		{"[!]a]x", []bool{false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, true, false, false, false, false, false, false, false, false, false, false, true, false}},
		{"[-a]x", []bool{false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, true, false, false, false, false, false, false, false, false, false, false, false, true, false}},
		{"[a-]x", []bool{false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, true, false, false, false, false, false, false, false, false, false, false, false, true, false}},
		{"[]-]x", []bool{false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, true, true, false}},
		{"[!!]x", []bool{false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, true, true, false, false, false, false, false, false, false, false, false, true, true, false}},
		{"[!^]x", []bool{false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, true, true, false, false, false, false, false, false, false, false, false, true, true, false}},
		{"[a^]x", []bool{false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, true, false, false, false, false, false, false, false, false, false, false, false, false, false}},
		{"[*]x", []bool{false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false}},
		{"[?]x", []bool{false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false}},
		{"[!|]x", []bool{false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, true, true, false, false, false, false, false, false, false, false, false, true, true, false}},
		{"foo.bar", []bool{false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, true, false, false, false, false, false, false}},
		{"a+b", []bool{false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, true, false, false, false, false, false, false, false, false}},
		{"(a)", []bool{false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false}},
		{"^foo", []bool{false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false}},
		{"foo|bar", []bool{false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false}},
		{"$foo", []bool{false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false}},
		{".foo", []bool{false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false}},
		{"foo bar", []bool{false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, true, false, false, false, false, false}},
		{"[0-9][0-9]", []bool{false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false}},
		{"lib*.so*", []bool{false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, true, true, false, false, false}},
		{"x[!0-9]", []bool{false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false}},
		{"[a-c][x-z]?", []bool{false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false}},
		{"[.]foo", []bool{false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false}},
		{"[+]x", []bool{false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false}},
		{"[@_]x", []bool{false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false}},
		{"[a-]", []bool{true, false, false, false, false, false, false, true, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false}},
		{"[-]", []bool{false, false, false, false, false, false, false, true, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false}},
		{"[!-]", []bool{true, true, true, true, true, true, true, false, true, true, true, true, true, true, true, true, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false}},
		{"[!]]", []bool{true, true, true, true, true, true, true, true, false, true, true, true, true, true, true, true, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false}},
	}
	for _, tc := range table {
		compiled, err := CompileHoldPattern(tc.pattern)
		if err != nil {
			t.Fatalf("CompileHoldPattern(%q): %v", tc.pattern, err)
		}
		if compiled.String() != tc.pattern {
			t.Fatalf("HoldPattern.String() = %q, want %q", compiled.String(), tc.pattern)
		}
		for i, name := range names {
			if got := compiled.Match(name); got != tc.want[i] {
				t.Errorf("pattern %q name %q = %v, want %v", tc.pattern, name, got, tc.want[i])
			}
		}
	}
}

func TestHoldPatternCompileAndMatchHandle(t *testing.T) {
	matched, err := MatchHold("foo*", "foobar")
	part1RequireNoError(t, err)
	if !matched {
		t.Fatal("MatchHold(foo*, foobar) = false, want true")
	}
	matched, err = MatchHold("foo*", "bar")
	part1RequireNoError(t, err)
	if matched {
		t.Fatal("MatchHold(foo*, bar) = true, want false")
	}
	if _, err := MatchHold("[", "x"); err == nil {
		t.Fatal("MatchHold with invalid pattern succeeded")
	}
	if got := (HoldPattern{}).Match("anything"); got {
		t.Fatal("zero HoldPattern matched")
	}
	if got := (HoldPattern{}).String(); got != "" {
		t.Fatalf("zero HoldPattern.String() = %q, want empty", got)
	}
}

func TestHoldPatternUnsupportedAndInvalidFailClosed(t *testing.T) {
	unsupported := []string{
		`a\*`,
		`[\]]`,
		`[^a]`,
		`[[:alpha:]]`,
		`[[.a.]]`,
		`[[=a=]]`,
	}
	for _, pattern := range unsupported {
		_, err := CompileHoldPattern(pattern)
		part1RequireOrphanError(t, err, "config.syntax", reasonUnsupportedHoldPkgPattern)
	}

	invalid := []string{
		"",
		"[]",
		"[!]",
		"[",
		"[a",
		"[a[b]",
		"a]",
		"[z-a]",
		"[a--]",
		"[--a]",
		"[a-b-c]",
		"abc\n",
		"abc\x00",
		"abc\x7f",
		"café",
		strings.Repeat("a", MaxHoldPatternBytes+1),
	}
	for _, pattern := range invalid {
		_, err := CompileHoldPattern(pattern)
		part1RequireOrphanError(t, err, "config.syntax", reasonInvalidHoldPkgPattern)
	}
}

func TestCompileHoldPatternsCaps(t *testing.T) {
	compiled, err := CompileHoldPatterns(nil)
	part1RequireNoError(t, err)
	if compiled == nil || len(compiled) != 0 {
		t.Fatalf("CompileHoldPatterns(nil) = %#v, want non-nil empty", compiled)
	}

	ok := make([]string, MaxHoldPatterns)
	for i := range ok {
		ok[i] = "p" + string(rune('A'+i%26))
	}
	if _, err := CompileHoldPatterns(ok); err != nil {
		t.Fatalf("CompileHoldPatterns at count cap: %v", err)
	}
	over := append(append([]string(nil), ok...), "extra")
	_, err = CompileHoldPatterns(over)
	part1RequireOrphanError(t, err, "config.syntax", reasonInvalidHoldPkgPattern)

	if _, err := CompileHoldPatterns([]string{strings.Repeat("a", MaxHoldPatternBytes)}); err != nil {
		t.Fatalf("pattern at byte cap rejected: %v", err)
	}

	totalOK := []string{
		strings.Repeat("a", MaxHoldPatternBytes),
		strings.Repeat("b", MaxHoldPatternBytes),
		strings.Repeat("c", MaxHoldPatternBytes),
		strings.Repeat("d", MaxHoldPatternBytes),
		strings.Repeat("e", MaxHoldPatternBytes),
		strings.Repeat("f", MaxHoldPatternBytes),
		strings.Repeat("g", MaxHoldPatternBytes),
		strings.Repeat("h", MaxHoldPatternBytes),
		strings.Repeat("i", MaxHoldPatternBytes),
		strings.Repeat("j", MaxHoldPatternBytes),
		strings.Repeat("k", MaxHoldPatternBytes),
		strings.Repeat("l", MaxHoldPatternBytes),
		strings.Repeat("m", MaxHoldPatternBytes),
		strings.Repeat("n", MaxHoldPatternBytes),
		strings.Repeat("o", MaxHoldPatternBytes),
		strings.Repeat("p", MaxHoldPatternBytes),
	}
	if _, err := CompileHoldPatterns(totalOK); err != nil {
		t.Fatalf("patterns at total byte cap: %v", err)
	}
	overTotal := append(append([]string(nil), totalOK...), "x")
	_, err = CompileHoldPatterns(overTotal)
	part1RequireOrphanError(t, err, "config.syntax", reasonInvalidHoldPkgPattern)
}
