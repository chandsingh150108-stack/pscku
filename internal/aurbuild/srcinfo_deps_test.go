package aurbuild

import (
	"reflect"
	"strings"
	"testing"
)

func parseSRCINFOForTest(t *testing.T, text string) *SRCINFO {
	t.Helper()
	info, err := ParseSRCINFO(strings.NewReader(text))
	if err != nil {
		t.Fatalf("ParseSRCINFO: %v", err)
	}
	return info
}

func TestExtractBuildDependenciesUnionArchAndSplit(t *testing.T) {
	info := parseSRCINFOForTest(t, `pkgbase = demo-base
pkgver = 1.0
pkgrel = 1
makedepends = base-build>=1.0
makedepends = base-build>=1.0
checkdepends = base-check
makedepends_x86_64 = arch-build-x86
checkdepends_x86_64 = arch-check-x86
makedepends_aarch64 = arch-build-arm
checkdepends_aarch64 = arch-check-arm
source = https://example.com/demo.tar.gz
pkgname = demo
makedepends = pkg-build=2.0
checkdepends = pkg-check<=3.0
makedepends_x86_64 = pkg-arch-build-x86
checkdepends_x86_64 = pkg-arch-check-x86
makedepends_aarch64 = pkg-arch-build-arm
pkgname = demo-extra
makedepends = extra-build>4.0
`)

	x86Expected := []Dependency{
		{Name: "pkg-arch-build-x86", Constraint: "", Kind: DependencyBuild, DeclaringPackage: "demo"},
		{Name: "pkg-build", Constraint: "=2.0", Kind: DependencyBuild, DeclaringPackage: "demo"},
		{Name: "arch-build-x86", Constraint: "", Kind: DependencyBuild, DeclaringPackage: "demo-base"},
		{Name: "base-build", Constraint: ">=1.0", Kind: DependencyBuild, DeclaringPackage: "demo-base"},
		{Name: "extra-build", Constraint: ">4.0", Kind: DependencyBuild, DeclaringPackage: "demo-extra"},
		{Name: "pkg-arch-check-x86", Constraint: "", Kind: DependencyCheck, DeclaringPackage: "demo"},
		{Name: "pkg-check", Constraint: "<=3.0", Kind: DependencyCheck, DeclaringPackage: "demo"},
		{Name: "arch-check-x86", Constraint: "", Kind: DependencyCheck, DeclaringPackage: "demo-base"},
		{Name: "base-check", Constraint: "", Kind: DependencyCheck, DeclaringPackage: "demo-base"},
	}

	for _, arch := range []string{"x86_64", "amd64"} {
		t.Run(arch, func(t *testing.T) {
			got, err := ExtractBuildDependencies(info, arch)
			if err != nil {
				t.Fatalf("ExtractBuildDependencies(%q): %v", arch, err)
			}
			if !reflect.DeepEqual(got, x86Expected) {
				t.Fatalf("dependencies mismatch\n got: %#v\nwant: %#v", got, x86Expected)
			}
		})
	}

	armExpected := []Dependency{
		{Name: "pkg-arch-build-arm", Constraint: "", Kind: DependencyBuild, DeclaringPackage: "demo"},
		{Name: "pkg-build", Constraint: "=2.0", Kind: DependencyBuild, DeclaringPackage: "demo"},
		{Name: "arch-build-arm", Constraint: "", Kind: DependencyBuild, DeclaringPackage: "demo-base"},
		{Name: "base-build", Constraint: ">=1.0", Kind: DependencyBuild, DeclaringPackage: "demo-base"},
		{Name: "extra-build", Constraint: ">4.0", Kind: DependencyBuild, DeclaringPackage: "demo-extra"},
		{Name: "pkg-check", Constraint: "<=3.0", Kind: DependencyCheck, DeclaringPackage: "demo"},
		{Name: "arch-check-arm", Constraint: "", Kind: DependencyCheck, DeclaringPackage: "demo-base"},
		{Name: "base-check", Constraint: "", Kind: DependencyCheck, DeclaringPackage: "demo-base"},
	}
	for _, arch := range []string{"aarch64", "arm64"} {
		t.Run(arch, func(t *testing.T) {
			got, err := ExtractBuildDependencies(info, arch)
			if err != nil {
				t.Fatalf("ExtractBuildDependencies(%q): %v", arch, err)
			}
			if !reflect.DeepEqual(got, armExpected) {
				t.Fatalf("dependencies mismatch\n got: %#v\nwant: %#v", got, armExpected)
			}
		})
	}

	noArchExpected := []Dependency{
		{Name: "pkg-build", Constraint: "=2.0", Kind: DependencyBuild, DeclaringPackage: "demo"},
		{Name: "base-build", Constraint: ">=1.0", Kind: DependencyBuild, DeclaringPackage: "demo-base"},
		{Name: "extra-build", Constraint: ">4.0", Kind: DependencyBuild, DeclaringPackage: "demo-extra"},
		{Name: "pkg-check", Constraint: "<=3.0", Kind: DependencyCheck, DeclaringPackage: "demo"},
		{Name: "base-check", Constraint: "", Kind: DependencyCheck, DeclaringPackage: "demo-base"},
	}
	got, err := ExtractBuildDependencies(info, "")
	if err != nil {
		t.Fatalf("ExtractBuildDependencies(\"\"): %v", err)
	}
	if !reflect.DeepEqual(got, noArchExpected) {
		t.Fatalf("dependencies mismatch\n got: %#v\nwant: %#v", got, noArchExpected)
	}
}

func TestExtractBuildDependenciesDedupesAndKeepsDistinctConstraints(t *testing.T) {
	info := &SRCINFO{
		Pkgbase: "zbase",
		MakeDepends: []string{
			"same>=1",
			"same>=1",
			"same>=2",
			"alpha",
		},
		Unknown: map[string][]string{
			"makedepends_x86_64": {"archdep", "archdep"},
		},
		Packages: []Package{
			{
				Name:        "apkg",
				MakeDepends: []string{"same>=1", "beta"},
				Unknown: map[string][]string{
					"makedepends_x86_64": {"archdep"},
				},
			},
		},
	}
	got, err := ExtractBuildDependencies(info, "x86_64")
	if err != nil {
		t.Fatalf("ExtractBuildDependencies: %v", err)
	}
	want := []Dependency{
		{Name: "archdep", Kind: DependencyBuild, DeclaringPackage: "apkg"},
		{Name: "beta", Kind: DependencyBuild, DeclaringPackage: "apkg"},
		{Name: "same", Constraint: ">=1", Kind: DependencyBuild, DeclaringPackage: "apkg"},
		{Name: "alpha", Kind: DependencyBuild, DeclaringPackage: "zbase"},
		{Name: "archdep", Kind: DependencyBuild, DeclaringPackage: "zbase"},
		{Name: "same", Constraint: ">=1", Kind: DependencyBuild, DeclaringPackage: "zbase"},
		{Name: "same", Constraint: ">=2", Kind: DependencyBuild, DeclaringPackage: "zbase"},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("dependencies mismatch\n got: %#v\nwant: %#v", got, want)
	}
}

func TestExtractBuildDependenciesConstraintsAndNames(t *testing.T) {
	info := &SRCINFO{
		Pkgbase: "base",
		MakeDepends: []string{
			"glibc",
			"libfoo>=1.2",
			"libbar<=2:3.4-5",
			"libbaz>0.9",
			"libqux<1.0",
			"libeq=1.2.3",
			"pkg+name@1_2.3",
		},
	}
	got, err := ExtractBuildDependencies(info, "")
	if err != nil {
		t.Fatalf("ExtractBuildDependencies: %v", err)
	}
	if len(got) != 7 {
		t.Fatalf("got %d dependencies, want 7: %#v", len(got), got)
	}
	byName := make(map[string]string, len(got))
	for _, dep := range got {
		byName[dep.Name] = dep.Constraint
	}
	want := map[string]string{
		"glibc":          "",
		"libfoo":         ">=1.2",
		"libbar":         "<=2:3.4-5",
		"libbaz":         ">0.9",
		"libqux":         "<1.0",
		"libeq":          "=1.2.3",
		"pkg+name@1_2.3": "",
	}
	if !reflect.DeepEqual(byName, want) {
		t.Fatalf("constraints mismatch\n got: %#v\nwant: %#v", byName, want)
	}
}

func TestExtractBuildDependenciesRejectsInvalidSyntax(t *testing.T) {
	cases := []string{
		"",
		" foo",
		"foo ",
		"foo bar",
		"foo\tbar",
		"foo\n",
		"foo\x00bar",
		"foo\x7fbar",
		"foo>=",
		"foo>",
		"foo<=",
		"foo=",
		"foo>= 1.0",
		"foo>=1.0<2.0",
		"foo>>1.0",
		"foo>=1.0;rm",
		"foo>=1.0,bar",
		"foo>=1.0\nbar",
		"-bad",
		".bad",
		"bad/name",
		"bad:name",
		"bad~name",
		"foo>=123456789012345678901234567890123456789012345678901234567890123456789012345678901234567890123456789012345678901234567890123456789012345678901234567890123456789012345678901234567890123456789012345678901234567890123456789012345678901234567890123456789012345678901234567890123456789012345678901234567890",
	}
	for _, raw := range cases {
		t.Run(raw, func(t *testing.T) {
			info := &SRCINFO{Pkgbase: "base", MakeDepends: []string{raw}}
			if got, err := ExtractBuildDependencies(info, ""); err == nil {
				t.Fatalf("expected error for %q, got %#v", raw, got)
			}
		})
	}
}

func TestExtractBuildDependenciesErrorsInSplitPackages(t *testing.T) {
	info := &SRCINFO{
		Pkgbase: "base",
		Packages: []Package{
			{Name: "ok"},
			{Name: "bad", CheckDepends: []string{"good", "bad>=1.0<2.0"}},
		},
	}
	if _, err := ExtractBuildDependencies(info, ""); err == nil {
		t.Fatal("expected error from split package invalid dependency")
	}
}

func TestExtractBuildDependenciesArchValidation(t *testing.T) {
	info := &SRCINFO{Pkgbase: "base"}

	for _, arch := range []string{"i686", "386", "armv7h", "arm", "riscv64", "X86_64", "x86_64 ", " x86_64", "x86_64\n", "\x00"} {
		t.Run("reject", func(t *testing.T) {
			if _, err := ExtractBuildDependencies(info, arch); err == nil {
				t.Fatalf("expected unsupported arch %q to be rejected", arch)
			}
		})
	}

	if _, err := ExtractBuildDependencies(nil, ""); err == nil {
		t.Fatal("expected nil SRCINFO to be rejected")
	}
}

func TestExtractBuildDependenciesEmptyIsDeterministic(t *testing.T) {
	info := &SRCINFO{Pkgbase: "base"}
	got, err := ExtractBuildDependencies(info, "x86_64")
	if err != nil {
		t.Fatalf("ExtractBuildDependencies: %v", err)
	}
	if len(got) != 0 {
		t.Fatalf("expected no dependencies, got %#v", got)
	}
	if got == nil {
		t.Fatal("expected non-nil empty dependency slice")
	}
}
