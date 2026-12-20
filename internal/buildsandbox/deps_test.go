package buildsandbox

import (
	"errors"
	"reflect"
	"testing"
)

func TestFindUnmetDependenciesVersionAndProvides(t *testing.T) {
	installed := []InstalledPackage{
		{Name: "gcc", Version: "15-1"},
		{Name: "tool", Version: "2.5-1", Provides: []Provide{
			{Name: "virtual-unversioned"},
			{Name: "virtual-versioned", Version: "3.0"},
			{Name: "tool-alias", Version: "2.5"},
		}},
	}
	reqs := []Requirement{
		{Name: "gcc", Constraint: "", Kind: "build", DeclaringPackage: "app"},
		{Name: "gcc", Constraint: ">=13", Kind: "build", DeclaringPackage: "app"},
		{Name: "gcc", Constraint: "=15-1", Kind: "build", DeclaringPackage: "app"},
		{Name: "virtual-unversioned", Kind: "check", DeclaringPackage: "app"},
		{Name: "virtual-versioned", Constraint: ">=2", Kind: "build", DeclaringPackage: "app"},
		{Name: "virtual-versioned", Constraint: "<=3.0", Kind: "build", DeclaringPackage: "app"},
		{Name: "tool-alias", Constraint: "=2.5-1", Kind: "build", DeclaringPackage: "app"},
	}
	if got := FindUnmetDependencies(installed, reqs); len(got) != 0 {
		t.Fatalf("FindUnmetDependencies() = %+v, want no unmet dependencies", got)
	}
}

func TestFindUnmetDependenciesReasons(t *testing.T) {
	installed := []InstalledPackage{
		{Name: "gcc", Version: "15-1"},
		{Name: "badver", Version: "bad version!"},
		{Name: "provider", Version: "1-1", Provides: []Provide{
			{Name: "unversioned-only"},
			{Name: "badprovide", Version: "bad version!"},
		}},
	}
	reqs := []Requirement{
		{Name: "gcc", Constraint: ">=20", Kind: "build", DeclaringPackage: "a"},
		{Name: "missing", Kind: "check", DeclaringPackage: "a"},
		{Name: "unversioned-only", Constraint: ">=1", Kind: "build", DeclaringPackage: "a"},
		{Name: "badver", Constraint: ">=1", Kind: "build", DeclaringPackage: "a"},
		{Name: "badprovide", Constraint: ">=1", Kind: "check", DeclaringPackage: "a"},
		{Name: "gcc", Constraint: ">>1", Kind: "build", DeclaringPackage: "a"},
	}
	got := FindUnmetDependencies(installed, reqs)
	want := []UnmetDependency{
		{Name: "badver", Constraint: ">=1", Kind: "build", DeclaringPackage: "a", Reason: "invalid_version"},
		{Name: "gcc", Constraint: ">=20", Kind: "build", DeclaringPackage: "a", Reason: "version_unmet"},
		{Name: "gcc", Constraint: ">>1", Kind: "build", DeclaringPackage: "a", Reason: "invalid_version"},
		{Name: "unversioned-only", Constraint: ">=1", Kind: "build", DeclaringPackage: "a", Reason: "version_unmet"},
		{Name: "badprovide", Constraint: ">=1", Kind: "check", DeclaringPackage: "a", Reason: "invalid_version"},
		{Name: "missing", Constraint: "", Kind: "check", DeclaringPackage: "a", Reason: "missing"},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("FindUnmetDependencies() =\n%#v\nwant\n%#v", got, want)
	}
}

func TestFindUnmetDependenciesMultipleUnmetDedupAndSort(t *testing.T) {
	installed := []InstalledPackage{
		{Name: "present", Version: "1-1"},
		{Name: "split-base", Version: "1-1", Provides: []Provide{{Name: "split-common", Version: "1"}}},
	}
	reqs := []Requirement{
		{Name: "zzz", Constraint: ">=2", Kind: "check", DeclaringPackage: "pkg-b"},
		{Name: "missing-b", Kind: "build", DeclaringPackage: "pkg-b"},
		{Name: "missing-a", Kind: "build", DeclaringPackage: "pkg-a"},
		{Name: "missing-a", Kind: "build", DeclaringPackage: "pkg-a"},
		{Name: "split-common", Constraint: ">=2", Kind: "build", DeclaringPackage: "pkg-a"},
		{Name: "split-common", Kind: "check", DeclaringPackage: "pkg-a"},
		{Name: "present", Kind: "build", DeclaringPackage: "pkg-a"},
	}
	got := FindUnmetDependencies(installed, reqs)
	want := []UnmetDependency{
		{Name: "missing-a", Constraint: "", Kind: "build", DeclaringPackage: "pkg-a", Reason: "missing"},
		{Name: "split-common", Constraint: ">=2", Kind: "build", DeclaringPackage: "pkg-a", Reason: "version_unmet"},
		{Name: "missing-b", Constraint: "", Kind: "build", DeclaringPackage: "pkg-b", Reason: "missing"},
		{Name: "zzz", Constraint: ">=2", Kind: "check", DeclaringPackage: "pkg-b", Reason: "missing"},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("FindUnmetDependencies() =\n%#v\nwant\n%#v", got, want)
	}
}

func TestFindUnmetDependenciesUnversionedProvideRuby(t *testing.T) {
	installed := []InstalledPackage{
		{Name: "pkg", Version: "1-1", Provides: []Provide{{Name: "bare"}}},
	}
	if got := FindUnmetDependencies(installed, []Requirement{{Name: "bare", Kind: "build"}}); len(got) != 0 {
		t.Fatalf("unversioned provide did not satisfy unversioned requirement: %+v", got)
	}
	got := FindUnmetDependencies(installed, []Requirement{{Name: "bare", Constraint: ">=1", Kind: "build"}})
	if len(got) != 1 || got[0].Reason != "version_unmet" {
		t.Fatalf("unversioned provide satisfied versioned requirement: %+v", got)
	}
}

func TestFindUnmetDependenciesInstalledVersionEmpty(t *testing.T) {
	installed := []InstalledPackage{{Name: "noversion"}}
	got := FindUnmetDependencies(installed, []Requirement{{Name: "noversion", Constraint: ">=1", Kind: "build"}})
	if len(got) != 1 || got[0].Reason != "invalid_version" {
		t.Fatalf("empty installed version reason = %+v, want invalid_version", got)
	}
	if got := FindUnmetDependencies(installed, []Requirement{{Name: "noversion", Kind: "build"}}); len(got) != 0 {
		t.Fatalf("unversioned requirement should match by name: %+v", got)
	}
}

func TestDependencyIssuesExtractsCopy(t *testing.T) {
	if got := DependencyIssues(nil); got != nil {
		t.Fatalf("DependencyIssues(nil) = %+v, want nil", got)
	}
	if got := DependencyIssues(errors.New("plain")); got != nil {
		t.Fatalf("DependencyIssues(plain) = %+v, want nil", got)
	}
	unmet := []UnmetDependency{{Name: "x", Kind: "build", Reason: "missing"}}
	err := &Error{Kind: ErrDependencyUnmet, Code: "build.failed", Message: "unmet", Unmet: unmet}
	got := DependencyIssues(err)
	if !reflect.DeepEqual(got, unmet) {
		t.Fatalf("DependencyIssues() = %+v, want %+v", got, unmet)
	}
	got[0].Name = "mutated"
	if err.Unmet[0].Name != "x" {
		t.Fatalf("DependencyIssues returned aliased slice: %+v", err.Unmet)
	}
	wrapped := &Error{Kind: ErrBuildFailed, Code: "build.failed", Err: err}
	if got := DependencyIssues(wrapped); !reflect.DeepEqual(got, unmet) {
		t.Fatalf("DependencyIssues(wrapped) = %+v, want %+v", got, unmet)
	}
}
