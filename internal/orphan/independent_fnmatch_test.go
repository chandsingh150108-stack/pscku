package orphan

import (
	"fmt"
	"strings"
	"testing"
)

// Golden match sets below were generated independently with libc fnmatch(y,
// name, 0) under LC_ALL=C using glibc on Linux x86_64. Only the documented
// conservative ASCII subset is exercised; unsupported constructs are asserted
// fail-closed separately.
func TestIndependentHoldPatternSupportedSubsetGoldenParity(t *testing.T) {
	names := []string{
		"a", "b", "c", "x", "y", "z", "A", "B", "Z", "0", "1", "5", "9", "_", "-", "]", "[", "!", "^", "*", "?", ".", " ",
		"foo", "bar", "baz", "foobar", "foo1", "foo12", "foo.bar", "foo-bar", "foo_bar", "foo bar", "fooXbar", "foobaz", "qux",
		"lib.so", "lib.so.1", "lib.so.x", "ax", "bx", "cx", "dx", "-x", "]x", "^x", "^a", "a]x", "a-b", "a_b", "a.b", "a b",
		"aXc", "abc", "axc", "a1", "A1a", "Z9_", "Ab1", "Zz9", "1aA", "5xZ", "xyz", "f?o", "f*o", "ab", "x]", "[x",
	}
	table := []struct {
		pattern string
		wanted  []string
	}{
		{"foo*bar", []string{"foobar", "foo.bar", "foo-bar", "foo_bar", "foo bar", "fooXbar"}},
		{"*.*", []string{".", "foo.bar", "lib.so", "lib.so.1", "lib.so.x", "a.b"}},
		{"lib.so.?", []string{"lib.so.1", "lib.so.x"}},
		{"[a-c]x", []string{"ax", "bx", "cx"}},
		{"[!a-c]x", []string{"dx", "-x", "]x", "^x", "[x"}},
		{"???", []string{"foo", "bar", "baz", "qux", "a]x", "a-b", "a_b", "a.b", "a b", "aXc", "abc", "axc", "A1a", "Z9_", "Ab1", "Zz9", "1aA", "5xZ", "xyz", "f?o", "f*o"}},
		{"foo[0-9]*", []string{"foo1", "foo12"}},
		{"[A-Z][a-z][0-9]", []string{"Ab1", "Zz9"}},
		{"[]-]?", []string{"-x", "]x"}},
		{"[!]]?", []string{"ax", "bx", "cx", "dx", "-x", "^x", "^a", "a1", "ab", "x]", "[x"}},
		{"[]a]?", []string{"ax", "]x", "a1", "ab"}},
		{"[!^]?", []string{"ax", "bx", "cx", "dx", "-x", "]x", "a1", "ab", "x]", "[x"}},
		{"[a^]?", []string{"ax", "^x", "^a", "a1", "ab"}},
		{"-?", []string{"-x"}},
		{"[-a]?", []string{"ax", "-x", "a1", "ab"}},
		{"[a-]?", []string{"ax", "-x", "a1", "ab"}},
		{"[A-Za-z0-9_]", []string{"a", "b", "c", "x", "y", "z", "A", "B", "Z", "0", "1", "5", "9", "_"}},
		{"foo bar", []string{"foo bar"}},
		{"*foo*bar*", []string{"foobar", "foo.bar", "foo-bar", "foo_bar", "foo bar", "fooXbar"}},
		{"f?o", []string{"foo", "f?o", "f*o"}},
		{"*", []string{
			"a", "b", "c", "x", "y", "z", "A", "B", "Z", "0", "1", "5", "9", "_", "-", "]", "[", "!", "^", "*", "?", ".", " ",
			"foo", "bar", "baz", "foobar", "foo1", "foo12", "foo.bar", "foo-bar", "foo_bar", "foo bar", "fooXbar", "foobaz", "qux",
			"lib.so", "lib.so.1", "lib.so.x", "ax", "bx", "cx", "dx", "-x", "]x", "^x", "^a", "a]x", "a-b", "a_b", "a.b", "a b",
			"aXc", "abc", "axc", "a1", "A1a", "Z9_", "Ab1", "Zz9", "1aA", "5xZ", "xyz", "f?o", "f*o", "ab", "x]", "[x",
		}},
		{"?", []string{"a", "b", "c", "x", "y", "z", "A", "B", "Z", "0", "1", "5", "9", "_", "-", "]", "[", "!", "^", "*", "?", ".", " "}},
		{"[a-z][a-z][a-z]", []string{"foo", "bar", "baz", "qux", "abc", "axc", "xyz"}},
		{"[!a-z]", []string{"A", "B", "Z", "0", "1", "5", "9", "_", "-", "]", "[", "!", "^", "*", "?", ".", " "}},
		{"[0-9]?[A-Z]", []string{"1aA", "5xZ"}},
		{"a[]-]b", []string{"a-b"}},
		{"a[!]]b", []string{"a-b", "a_b", "a.b", "a b"}},
		{"foo[!.]*", []string{"foobar", "foo1", "foo12", "foo-bar", "foo_bar", "foo bar", "fooXbar", "foobaz"}},
		{"^?", []string{"^x", "^a"}},
	}
	nameSet := make(map[string]struct{}, len(names))
	for _, name := range names {
		nameSet[name] = struct{}{}
	}

	for _, tc := range table {
		compiled, err := CompileHoldPattern(tc.pattern)
		if err != nil {
			t.Fatalf("CompileHoldPattern(%q): %v", tc.pattern, err)
		}
		if got := compiled.String(); got != tc.pattern {
			t.Fatalf("HoldPattern.String() = %q, want %q", got, tc.pattern)
		}
		wanted := make(map[string]bool, len(tc.wanted))
		for _, name := range tc.wanted {
			if _, ok := nameSet[name]; !ok {
				t.Fatalf("golden fixture error: %q is not in the name list", name)
			}
			wanted[name] = true
		}
		for _, name := range names {
			if got, want := compiled.Match(name), wanted[name]; got != want {
				t.Errorf("pattern %q name %q = %v, want %v (libc golden)", tc.pattern, name, got, want)
			}
		}
	}
}

func TestIndependentHoldPatternUnsupportedAndInvalidFailClosed(t *testing.T) {
	unsupported := []string{
		`a\b`,
		`foo\*`,
		`[\]]`,
		`[^abc]`,
		`[[:digit:]]`,
		`[[.a.]]`,
		`[[=a=]]`,
	}
	for _, pattern := range unsupported {
		_, err := CompileHoldPattern(pattern)
		oe := independentRequireError(t, err, "config.syntax", "unsupported_holdpkg_pattern")
		if oe.Field != "HoldPkg" {
			t.Fatalf("pattern %q Field = %q, want HoldPkg", pattern, oe.Field)
		}
		if oe.Error() != "orphan: config.syntax: unsupported_holdpkg_pattern" {
			t.Fatalf("pattern %q Error() = %q", pattern, oe.Error())
		}
	}

	invalid := []string{
		"",
		"[]",
		"[!]",
		"[",
		"[abc",
		"a[b",
		"abc]",
		"[z-a]",
		"[a--]",
		"[--z]",
		"[a-b-c]",
		"[a[b]",
		"abc\n",
		"abc\x00",
		"abc\x7f",
		"café",
		strings.Repeat("x", MaxHoldPatternBytes+1),
	}
	for _, pattern := range invalid {
		_, err := CompileHoldPattern(pattern)
		oe := independentRequireError(t, err, "config.syntax", "invalid_holdpkg_pattern")
		if oe.Field != "HoldPkg" {
			t.Fatalf("pattern %q Field = %q, want HoldPkg", pattern, oe.Field)
		}
		if oe.Error() != "orphan: config.syntax: invalid_holdpkg_pattern" {
			t.Fatalf("pattern %q Error() = %q", pattern, oe.Error())
		}
	}

	matched, err := MatchHold("lib*", "libfoo.so")
	if err != nil || !matched {
		t.Fatalf("MatchHold(lib*, libfoo.so) = (%v,%v), want (true,nil)", matched, err)
	}
	matched, err = MatchHold("lib*", "foo")
	if err != nil || matched {
		t.Fatalf("MatchHold(lib*, foo) = (%v,%v), want (false,nil)", matched, err)
	}
	matched, err = MatchHold("[", "x")
	if matched {
		t.Fatal("MatchHold invalid pattern matched")
	}
	independentRequireError(t, err, "config.syntax", "invalid_holdpkg_pattern")

	var zero HoldPattern
	if zero.Match("anything") {
		t.Fatal("zero HoldPattern matched")
	}
	if zero.String() != "" {
		t.Fatalf("zero HoldPattern.String() = %q, want empty", zero.String())
	}
}

func TestIndependentHoldPatternCapsAndBoundaries(t *testing.T) {
	compiled, err := CompileHoldPatterns(nil)
	if err != nil || len(compiled) != 0 {
		t.Fatalf("CompileHoldPatterns(nil) = (%d,%v), want empty nil error", len(compiled), err)
	}

	atCount := make([]string, MaxHoldPatterns)
	for i := range atCount {
		atCount[i] = fmt.Sprintf("p%02d", i)
	}
	if _, err := CompileHoldPatterns(atCount); err != nil {
		t.Fatalf("patterns at count cap rejected: %v", err)
	}
	overCount := append(append([]string(nil), atCount...), "extra")
	_, err = CompileHoldPatterns(overCount)
	independentRequireError(t, err, "config.syntax", "invalid_holdpkg_pattern")

	maxLenPattern := strings.Repeat("a", MaxHoldPatternBytes)
	if _, err := CompileHoldPattern(maxLenPattern); err != nil {
		t.Fatalf("pattern at byte cap rejected: %v", err)
	}
	_, err = CompileHoldPattern(maxLenPattern + "a")
	independentRequireError(t, err, "config.syntax", "invalid_holdpkg_pattern")

	totalOK := make([]string, 16)
	for i := range totalOK {
		totalOK[i] = strings.Repeat(string(rune('a'+i)), MaxHoldPatternBytes)
	}
	if len(totalOK) > MaxHoldPatterns {
		t.Fatalf("test fixture exceeds pattern count cap: %d", len(totalOK))
	}
	if _, err := CompileHoldPatterns(totalOK); err != nil {
		t.Fatalf("patterns at total byte cap rejected: %v", err)
	}
	overTotal := append(append([]string(nil), totalOK...), "z")
	_, err = CompileHoldPatterns(overTotal)
	independentRequireError(t, err, "config.syntax", "invalid_holdpkg_pattern")

	maxPattern, err := CompileHoldPattern(strings.Repeat("?", MaxHoldPatternBytes))
	if err != nil {
		t.Fatalf("CompileHoldPattern(256 ?): %v", err)
	}
	if !maxPattern.Match(strings.Repeat("z", MaxHoldPatternBytes)) {
		t.Fatal("256-char pattern failed to match 256-char name")
	}
	if maxPattern.Match(strings.Repeat("z", MaxHoldPatternBytes-1)) {
		t.Fatal("256-char pattern matched 255-char name")
	}
}
