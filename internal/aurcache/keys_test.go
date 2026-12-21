package aurcache_test

import (
	"errors"
	"fmt"
	"reflect"
	"strings"
	"testing"

	"pscku/internal/aurcache"
	"pscku/internal/aurmeta"
)

func TestSearchKeyGoldenVectors(t *testing.T) {
	cases := []struct {
		term string
		want string
	}{
		{"foo", "7d24c99cf873183c6601ad0a0a19484d0d817bc245175d6080abd03b5107c84d"},
		{"Foo", "fb7d854440dc29ea8cf348d80b36f17ba20a9afdb3ea1fd7760f64aaec65ccbc"},
		{"yay-bin", "364db128b8c64fc9c204de2b0c89de1c338f3be4fba1219ecc2101721fb45f53"},
		{"a+b", "543682d28ba2b4bafc991f5727b70dc06b97f30434effc75cf9b9b3332b2c45a"},
		{strings.Repeat("a", 256), "0b40357caf341d8e537ee55fecb41c3a9ef9b3efa6f809c411e287a945eaa0e6"},
	}
	for _, tc := range cases {
		got, err := aurcache.SearchKey(tc.term)
		if err != nil {
			t.Fatalf("SearchKey(%q) error: %v", tc.term, err)
		}
		if got != tc.want {
			t.Fatalf("SearchKey(%q) = %s, want %s", tc.term, got, tc.want)
		}
		if len(got) != 64 {
			t.Fatalf("SearchKey(%q) length = %d, want 64", tc.term, len(got))
		}
	}

	lower, err := aurcache.SearchKey("foo")
	if err != nil {
		t.Fatal(err)
	}
	upper, err := aurcache.SearchKey("Foo")
	if err != nil {
		t.Fatal(err)
	}
	if lower == upper {
		t.Fatal("search key derivation folded case")
	}

	// Minimum valid 2-byte term.
	if _, err := aurcache.SearchKey("a+"); err != nil {
		t.Fatalf("2-byte term rejected: %v", err)
	}
}

func TestSearchKeyValidation(t *testing.T) {
	cases := []struct {
		name string
		term string
	}{
		{"empty", ""},
		{"one byte", "a"},
		{"too long", strings.Repeat("a", 257)},
		{"leading dash", "-foo"},
		{"leading dot", ".foo"},
		{"space", "foo bar"},
		{"slash", "foo/bar"},
		{"backslash", "foo\\bar"},
		{"newline", "foo\nbar"},
		{"control", "foo\x01bar"},
		{"unicode", "päck"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			key, err := aurcache.SearchKey(tc.term)
			if key != "" {
				t.Fatalf("key = %q, want empty on error", key)
			}
			if err == nil {
				t.Fatal("expected error")
			}
			var ae *aurcache.Error
			if !errors.As(err, &ae) {
				t.Fatalf("error type = %T, want *aurcache.Error", err)
			}
			if ae.Code != "usage.invalid_argument" || ae.ExitCode() != 2 {
				t.Fatalf("code/exit = %s/%d", ae.Code, ae.ExitCode())
			}
			var me *aurmeta.Error
			if !errors.As(err, &me) {
				t.Fatalf("error does not retain aurmeta validation cause: %v", err)
			}
			if strings.Contains(err.Error(), "foo/bar") || strings.Contains(err.Error(), "päck") {
				t.Fatalf("error leaked invalid term: %q", err.Error())
			}
		})
	}
}

func TestInfoBatchKeyGoldenVectors(t *testing.T) {
	cases := []struct {
		batch []string
		want  string
	}{
		{[]string{"alpha"}, "655a8058d87fd0117ea5a32875e119752f4859e6b0a62844659ac98f791dc6bf"},
		{[]string{"alpha", "beta", "zeta"}, "020cd2a0cad180ab70599d888af5a54c028851587e3e68fdfc7ac536342dae7b"},
		{[]string{"only"}, "2f59fdd7edb936f77c92aff10d6f8ec9e83c3500c1ed2e44cf56e36b7d95ef98"},
		{[]string{"A", "a"}, "477dac0031dbd32cac8f3c53801775d785fc5ea321eccd114793d8b3a595373d"},
		{[]string{"+a", "@a", "A", "_a", "a"}, "26ab4b083e3c4112f741e9f93b1f0181e50951f1840a5abaa139fa44095fc8c0"},
		{[]string{"ab", "c"}, "ac448410058a61fb0ad3ec57d282ca1e703a9ba81f301544d50579ee4cad47a8"},
		{[]string{"a", "bc"}, "1e46a9bef02fcec268f1903f7ba35e441a9d5326cfe48ea081d3ca25fe63fd7d"},
	}
	for _, tc := range cases {
		got, err := aurcache.InfoBatchKey(tc.batch)
		if err != nil {
			t.Fatalf("InfoBatchKey(%v) error: %v", tc.batch, err)
		}
		if got != tc.want {
			t.Fatalf("InfoBatchKey(%v) = %s, want %s", tc.batch, got, tc.want)
		}
	}

	// Length-prefix prevents ambiguous concatenation collisions.
	abC := "ac448410058a61fb0ad3ec57d282ca1e703a9ba81f301544d50579ee4cad47a8"
	aBc := "1e46a9bef02fcec268f1903f7ba35e441a9d5326cfe48ea081d3ca25fe63fd7d"
	if abC == aBc {
		t.Fatal("length-prefixed batch keys collided")
	}
}

func TestInfoBatchKeyDomainSeparationAndIntegration(t *testing.T) {
	searchKey, err := aurcache.SearchKey("foo")
	if err != nil {
		t.Fatal(err)
	}
	infoKey, err := aurcache.InfoBatchKey([]string{"foo"})
	if err != nil {
		t.Fatal(err)
	}
	if searchKey == infoKey {
		t.Fatal("search and info keys collided for same token")
	}

	// Reordered and duplicate operands produce the same canonical batches
	// and therefore identical cache keys.
	batchesA, err := aurmeta.CanonicalInfoBatches([]string{"zeta", "alpha", "beta", "alpha"})
	if err != nil {
		t.Fatal(err)
	}
	batchesB, err := aurmeta.CanonicalInfoBatches([]string{"beta", "zeta", "alpha"})
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(batchesA, batchesB) {
		t.Fatalf("canonical batches differ: %v vs %v", batchesA, batchesB)
	}
	keyA, err := aurcache.InfoBatchKey(batchesA[0])
	if err != nil {
		t.Fatal(err)
	}
	keyB, err := aurcache.InfoBatchKey(batchesB[0])
	if err != nil {
		t.Fatal(err)
	}
	if keyA != keyB {
		t.Fatalf("reordered/duplicate targets changed batch key: %s vs %s", keyA, keyB)
	}
}

func TestInfoBatchKeyValidation(t *testing.T) {
	tooMany := make([]string, aurmeta.MaxInfoBatch+1)
	for i := range tooMany {
		tooMany[i] = fmt.Sprintf("pkg-%03d", i)
	}
	exact := tooMany[:aurmeta.MaxInfoBatch]

	cases := []struct {
		name  string
		batch []string
		code  string
	}{
		{"nil", nil, "usage.missing_argument"},
		{"empty", []string{}, "usage.missing_argument"},
		{"too many", tooMany, "usage.invalid_argument"},
		{"unsorted", []string{"beta", "alpha"}, "usage.invalid_argument"},
		{"duplicate", []string{"alpha", "alpha"}, "usage.invalid_argument"},
		{"empty name", []string{""}, "usage.invalid_target"},
		{"leading dash", []string{"-foo"}, "usage.invalid_target"},
		{"leading dot", []string{".foo"}, "usage.invalid_target"},
		{"slash", []string{"bad/name"}, "usage.invalid_target"},
		{"space", []string{"bad name"}, "usage.invalid_target"},
		{"unicode", []string{"päck"}, "usage.invalid_target"},
		{"overlong", []string{strings.Repeat("a", aurmeta.MaxPackageNameBytes+1)}, "usage.invalid_target"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			key, err := aurcache.InfoBatchKey(tc.batch)
			if key != "" {
				t.Fatalf("key = %q, want empty on error", key)
			}
			if err == nil {
				t.Fatal("expected error")
			}
			var ae *aurcache.Error
			if !errors.As(err, &ae) {
				t.Fatalf("error type = %T, want *aurcache.Error", err)
			}
			if ae.Code != tc.code || ae.ExitCode() != 2 {
				t.Fatalf("code/exit = %s/%d, want %s/2", ae.Code, ae.ExitCode(), tc.code)
			}
			if strings.Contains(err.Error(), "bad/name") || strings.Contains(err.Error(), "päck") {
				t.Fatalf("error leaked invalid target: %q", err.Error())
			}
		})
	}

	if key, err := aurcache.InfoBatchKey(exact); err != nil || len(key) != 64 {
		t.Fatalf("100-name batch key = %q, err = %v", key, err)
	}

	// A sorted batch exceeding the 4000-byte encoded query bound is not a
	// canonical batch.
	longNames := make([]string, 17)
	for i := range longNames {
		longNames[i] = fmt.Sprintf("%02d", i) + strings.Repeat("a", 253)
	}
	if key, err := aurcache.InfoBatchKey(longNames); err == nil || key != "" {
		t.Fatalf("over-query-bound batch key = %q, err = %v; want error", key, err)
	} else {
		acKeyErr := new(aurcache.Error)
		if !errors.As(err, &acKeyErr) || acKeyErr.Code != "usage.invalid_argument" || acKeyErr.ExitCode() != 2 {
			t.Fatalf("over-query-bound error = %T %v", err, err)
		}
	}
}
