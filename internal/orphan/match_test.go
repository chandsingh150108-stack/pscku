package orphan

import (
	"strings"
	"testing"
)

func part1PkgWith(provides []Provision, deps []Dependency) Package {
	if provides == nil {
		provides = []Provision{}
	}
	if deps == nil {
		deps = []Dependency{}
	}
	return Package{
		Name:         "pkg",
		Version:      "1.2.3-1",
		Arch:         "x86_64",
		Reason:       ReasonDependency,
		Depends:      deps,
		OptionalDeps: []OptionalDependency{},
		Provides:     provides,
		BackupFiles:  []BackupFile{},
	}
}

func TestSatisfiesLiteralAndVersioned(t *testing.T) {
	pkg := Package{Name: "lib", Version: "2.1-3", Arch: "x86_64", Reason: ReasonDependency}

	cases := []struct {
		name      string
		dep       Dependency
		wantMatch bool
		wantProv  string
	}{
		{"unversioned literal", Dependency{Name: "lib"}, true, ""},
		{"exact version", Dependency{Name: "lib", Constraint: "=2.1-3"}, true, ""},
		{"bare equality", Dependency{Name: "lib", Constraint: "=2.1"}, true, ""},
		{"greater equal true", Dependency{Name: "lib", Constraint: ">=2.1-3"}, true, ""},
		{"greater equal false", Dependency{Name: "lib", Constraint: ">=2.2"}, false, ""},
		{"greater true", Dependency{Name: "lib", Constraint: ">2.0"}, true, ""},
		{"greater false", Dependency{Name: "lib", Constraint: ">2.1-3"}, false, ""},
		{"less true", Dependency{Name: "lib", Constraint: "<2.2"}, true, ""},
		{"less false", Dependency{Name: "lib", Constraint: "<2.1"}, false, ""},
		{"less equal true", Dependency{Name: "lib", Constraint: "<=2.1-3"}, true, ""},
		{"less equal false", Dependency{Name: "lib", Constraint: "<=2.1-2"}, false, ""},
		{"epoch lower false", Dependency{Name: "lib", Constraint: ">=1:1.0"}, false, ""},
		{"epoch greater true", Dependency{Name: "lib", Constraint: ">0:2.0"}, true, ""},
		{"epoch less", Dependency{Name: "lib", Constraint: "<1:1.0"}, true, ""},
		{"different name", Dependency{Name: "other"}, false, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			matched, prov, err := Satisfies(pkg, tc.dep)
			part1RequireNoError(t, err)
			if matched != tc.wantMatch || prov != tc.wantProv {
				t.Fatalf("Satisfies = (%v, %q), want (%v, %q)", matched, prov, tc.wantMatch, tc.wantProv)
			}
		})
	}
}

func TestSatisfiesProvidesSemantics(t *testing.T) {
	unversionedProv := part1PkgWith([]Provision{{Name: "virt"}, {Name: "other", Version: "1.0"}}, nil)
	versionedProv := part1PkgWith([]Provision{{Name: "virt", Version: "2.1"}, {Name: "second", Version: "2.0"}}, nil)

	cases := []struct {
		name      string
		pkg       Package
		dep       Dependency
		wantMatch bool
		wantProv  string
	}{
		{"unversioned dep unversioned prov", unversionedProv, Dependency{Name: "virt"}, true, "virt"},
		{"unversioned dep versioned prov", versionedProv, Dependency{Name: "virt"}, true, "virt=2.1"},
		{"versioned dep versioned prov true", versionedProv, Dependency{Name: "virt", Constraint: ">=2"}, true, "virt=2.1"},
		{"versioned dep versioned prov false", versionedProv, Dependency{Name: "virt", Constraint: ">=3"}, false, ""},
		{"versioned dep unversioned prov never matches", unversionedProv, Dependency{Name: "virt", Constraint: ">=1"}, false, ""},
		{"versioned dep exact provision", versionedProv, Dependency{Name: "virt", Constraint: "=2.1"}, true, "virt=2.1"},
		{"second versioned provision", versionedProv, Dependency{Name: "second", Constraint: ">=2"}, true, "second=2.0"},
		{"unrelated provision", versionedProv, Dependency{Name: "missing"}, false, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			matched, prov, err := Satisfies(tc.pkg, tc.dep)
			part1RequireNoError(t, err)
			if matched != tc.wantMatch || prov != tc.wantProv {
				t.Fatalf("Satisfies = (%v, %q), want (%v, %q)", matched, prov, tc.wantMatch, tc.wantProv)
			}
		})
	}
}

func TestSatisfiesLiteralFallsThroughToProvides(t *testing.T) {
	pkg := Package{
		Name:     "foo",
		Version:  "1.0",
		Arch:     "any",
		Reason:   ReasonDependency,
		Provides: []Provision{{Name: "foo", Version: "2.0"}},
	}
	matched, prov, err := Satisfies(pkg, Dependency{Name: "foo", Constraint: ">=2"})
	part1RequireNoError(t, err)
	if !matched || prov != "foo=2.0" {
		t.Fatalf("Satisfies = (%v, %q), want (true, foo=2.0)", matched, prov)
	}
}

func TestMatchingProvision(t *testing.T) {
	pkg := part1PkgWith([]Provision{
		{Name: "virt"},
		{Name: "virt", Version: "1.0"},
		{Name: "virt", Version: "2.5"},
	}, nil)

	prov, ok, err := MatchingProvision(pkg, Dependency{Name: "virt"})
	part1RequireNoError(t, err)
	if !ok || prov != (Provision{Name: "virt"}) {
		t.Fatalf("MatchingProvision unversioned = (%#v, %v), want first unversioned", prov, ok)
	}

	prov, ok, err = MatchingProvision(pkg, Dependency{Name: "virt", Constraint: ">=2"})
	part1RequireNoError(t, err)
	if !ok || prov != (Provision{Name: "virt", Version: "2.5"}) {
		t.Fatalf("MatchingProvision versioned = (%#v, %v), want 2.5", prov, ok)
	}

	prov, ok, err = MatchingProvision(pkg, Dependency{Name: "virt", Constraint: ">3"})
	part1RequireNoError(t, err)
	if ok || prov != (Provision{}) {
		t.Fatalf("MatchingProvision no match = (%#v, %v), want zero/false", prov, ok)
	}
}

func TestMatchingProvisionDoesNotMatchLiteralName(t *testing.T) {
	pkg := Package{Name: "lib", Version: "1.0", Provides: []Provision{}}
	prov, ok, err := MatchingProvision(pkg, Dependency{Name: "lib"})
	part1RequireNoError(t, err)
	if ok || prov != (Provision{}) {
		t.Fatalf("MatchingProvision literal = (%#v, %v), want zero/false", prov, ok)
	}
}

func TestSatisfiesSelfBehavior(t *testing.T) {
	// Matching itself is pure; the self-edge blocker is enforced by selection.
	pkg := Package{
		Name:     "self",
		Version:  "1.0-1",
		Arch:     "any",
		Reason:   ReasonDependency,
		Provides: []Provision{{Name: "self", Version: "1.0-1"}},
	}
	matched, prov, err := Satisfies(pkg, Dependency{Name: "self"})
	part1RequireNoError(t, err)
	if !matched || prov != "" {
		t.Fatalf("self literal = (%v, %q), want (true, empty)", matched, prov)
	}
	matched, prov, err = Satisfies(pkg, Dependency{Name: "self", Constraint: ">=1"})
	part1RequireNoError(t, err)
	if !matched || prov != "" {
		t.Fatalf("self versioned literal = (%v, %q), want (true, empty)", matched, prov)
	}
	// A dependency satisfied only by the package's own provides.
	onlyProv := Package{
		Name:     "selfprov",
		Version:  "1.0",
		Arch:     "any",
		Reason:   ReasonDependency,
		Provides: []Provision{{Name: "virtual", Version: "1.0"}},
	}
	matched, prov, err = Satisfies(onlyProv, Dependency{Name: "virtual", Constraint: "=1.0"})
	part1RequireNoError(t, err)
	if !matched || prov != "virtual=1.0" {
		t.Fatalf("self provide = (%v, %q), want (true, virtual=1.0)", matched, prov)
	}
}

func TestSatisfiesInvalidInputsFailClosed(t *testing.T) {
	validPkg := Package{Name: "lib", Version: "1.0", Provides: []Provision{{Name: "virt", Version: "2.0"}}}
	cases := []struct {
		name string
		pkg  Package
		dep  Dependency
	}{
		{"invalid dep name", validPkg, Dependency{Name: "bad/name"}},
		{"empty dep name", validPkg, Dependency{Name: ""}},
		{"invalid constraint operator", validPkg, Dependency{Name: "lib", Constraint: "~>1"}},
		{"missing constraint bound", validPkg, Dependency{Name: "lib", Constraint: ">="}},
		{"invalid constraint charset", validPkg, Dependency{Name: "lib", Constraint: ">=1!"}},
		{"invalid literal package version", Package{Name: "lib", Version: "bad!"}, Dependency{Name: "lib", Constraint: ">=1"}},
		{"invalid provision version versioned dep", Package{Name: "p", Version: "1", Provides: []Provision{{Name: "virt", Version: "bad!"}}}, Dependency{Name: "virt", Constraint: ">=1"}},
		{"invalid provision version unversioned dep", Package{Name: "p", Version: "1", Provides: []Provision{{Name: "virt", Version: "bad!"}}}, Dependency{Name: "virt"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			matched, prov, err := Satisfies(tc.pkg, tc.dep)
			if matched || prov != "" {
				t.Fatalf("Satisfies = (%v, %q), want false/empty on error", matched, prov)
			}
			part1RequireOrphanError(t, err, "policy.refused", reasonInstalledMetadataInvalid)
		})
	}
	// Invalid constraint is rejected even when no package could match.
	_, _, err := Satisfies(Package{Name: "unrelated", Version: "1"}, Dependency{Name: "other", Constraint: ">=1!"})
	part1RequireOrphanError(t, err, "policy.refused", reasonInstalledMetadataInvalid)
	_, _, err = MatchingProvision(Package{Name: "p", Provides: []Provision{{Name: "other"}}}, Dependency{Name: "other", Constraint: ">="})
	part1RequireOrphanError(t, err, "policy.refused", reasonInstalledMetadataInvalid)
}

func TestErrorBoundedNoRawContent(t *testing.T) {
	raw := "SECRET-RAW-CONTENT-" + strings.Repeat("x", 100)
	e := &Error{
		Code:    "policy.refused",
		Reason:  reasonInstalledMetadataInvalid,
		Subject: raw,
		Field:   raw,
		Details: map[string]any{"secret": raw},
	}
	msg := e.Error()
	if strings.Contains(msg, "SECRET") || strings.Contains(msg, strings.Repeat("x", 50)) {
		t.Fatalf("Error() leaked raw content: %q", msg)
	}
	if len(msg) > 160 {
		t.Fatalf("Error() unbounded length %d: %q", len(msg), msg)
	}
	bad := &Error{Code: raw, Reason: raw}
	if msg := bad.Error(); strings.Contains(msg, "SECRET") {
		t.Fatalf("Error() leaked unsafe code/reason: %q", msg)
	}
	var nilErr *Error
	if nilErr.Error() != "orphan: error" {
		t.Fatalf("nil Error() = %q", nilErr.Error())
	}
}
