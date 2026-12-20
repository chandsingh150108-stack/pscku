package aurbuild

import (
	"fmt"
	"sort"
	"strings"

	"pscku/internal/version"
)

// DependencyKind identifies whether a dependency is needed at build time or
// for the package's check() function.
type DependencyKind string

const (
	// DependencyBuild represents makedepends (and makedepends_<arch>).
	DependencyBuild DependencyKind = "build"
	// DependencyCheck represents checkdepends (and checkdepends_<arch>).
	DependencyCheck DependencyKind = "check"
)

// Dependency is a validated build- or check-time dependency declared by an
// SRCINFO file. Constraint is empty when unversioned, otherwise it contains
// the full operator and bound (for example ">=1.2").
type Dependency struct {
	Name             string
	Constraint       string
	Kind             DependencyKind
	DeclaringPackage string
}

// ExtractBuildDependencies returns the build-time and check-time dependencies
// declared by info, unioning base-level and per-package fields (including
// arch-suffixed makedepends_<arch>/checkdepends_<arch> keys retained in
// Unknown). arch accepts the Arch architecture names "x86_64" and "aarch64"
// (as well as the Go architecture aliases "amd64" and "arm64"); an empty arch
// skips all arch-specific fields. Other arch values are rejected.
//
// Each dependency is validated conservatively: names must satisfy
// ValidatePackageName, constraints must parse via version.ParseConstraint and
// must not contain whitespace. Exact duplicates are removed and the result is
// sorted by Kind, DeclaringPackage, Name, then Constraint.
func ExtractBuildDependencies(info *SRCINFO, arch string) ([]Dependency, error) {
	if info == nil {
		return nil, fmt.Errorf("aurbuild: nil SRCINFO")
	}
	archSuffix, err := normalizeAURArch(arch)
	if err != nil {
		return nil, err
	}

	deps := make([]Dependency, 0)
	seen := make(map[Dependency]struct{})
	add := func(declaring string, kind DependencyKind, values ...string) error {
		for _, raw := range values {
			dep, err := parseDependency(raw, kind, declaring)
			if err != nil {
				return fmt.Errorf("aurbuild: dependency for package %q: %w", declaring, err)
			}
			if _, ok := seen[dep]; ok {
				continue
			}
			seen[dep] = struct{}{}
			deps = append(deps, dep)
		}
		return nil
	}

	// Base-level fields.
	if err := add(info.Pkgbase, DependencyBuild, info.MakeDepends...); err != nil {
		return nil, err
	}
	if err := add(info.Pkgbase, DependencyCheck, info.CheckDepends...); err != nil {
		return nil, err
	}
	if archSuffix != "" {
		if err := add(info.Pkgbase, DependencyBuild, info.Unknown["makedepends_"+archSuffix]...); err != nil {
			return nil, err
		}
		if err := add(info.Pkgbase, DependencyCheck, info.Unknown["checkdepends_"+archSuffix]...); err != nil {
			return nil, err
		}
	}

	// Per-package (split) fields.
	for i := range info.Packages {
		pkg := &info.Packages[i]
		if err := add(pkg.Name, DependencyBuild, pkg.MakeDepends...); err != nil {
			return nil, err
		}
		if err := add(pkg.Name, DependencyCheck, pkg.CheckDepends...); err != nil {
			return nil, err
		}
		if archSuffix != "" {
			if err := add(pkg.Name, DependencyBuild, pkg.Unknown["makedepends_"+archSuffix]...); err != nil {
				return nil, err
			}
			if err := add(pkg.Name, DependencyCheck, pkg.Unknown["checkdepends_"+archSuffix]...); err != nil {
				return nil, err
			}
		}
	}

	sort.Slice(deps, func(i, j int) bool {
		a, b := deps[i], deps[j]
		if a.Kind != b.Kind {
			return a.Kind < b.Kind
		}
		if a.DeclaringPackage != b.DeclaringPackage {
			return a.DeclaringPackage < b.DeclaringPackage
		}
		if a.Name != b.Name {
			return a.Name < b.Name
		}
		return a.Constraint < b.Constraint
	})
	return deps, nil
}

// normalizeAURArch maps accepted architecture values to the suffix used in
// SRCINFO keys. An empty arch returns "" (skip arch-specific fields).
func normalizeAURArch(arch string) (string, error) {
	switch arch {
	case "":
		return "", nil
	case "x86_64", "amd64":
		return "x86_64", nil
	case "aarch64", "arm64":
		return "aarch64", nil
	default:
		return "", fmt.Errorf("aurbuild: unsupported architecture %q", arch)
	}
}

// parseDependency parses a single SRCINFO dependency entry such as
// "glibc>=2.38" into a validated Dependency. Whitespace and control bytes are
// rejected, as are malformed names and constraints.
func parseDependency(raw string, kind DependencyKind, declaring string) (Dependency, error) {
	if raw == "" {
		return Dependency{}, fmt.Errorf("empty dependency")
	}
	for i := 0; i < len(raw); i++ {
		if raw[i] <= ' ' || raw[i] == 0x7f {
			return Dependency{}, fmt.Errorf("dependency contains whitespace or control characters")
		}
	}

	name := raw
	constraint := ""
	if opIdx := strings.IndexAny(raw, "<>="); opIdx >= 0 {
		name = raw[:opIdx]
		constraint = raw[opIdx:]
	}
	if err := ValidatePackageName(name); err != nil {
		return Dependency{}, fmt.Errorf("invalid dependency name: %w", err)
	}
	if constraint != "" {
		if _, _, err := version.ParseConstraint(constraint); err != nil {
			return Dependency{}, fmt.Errorf("invalid dependency constraint for %q: %w", name, err)
		}
	}
	return Dependency{
		Name:             name,
		Constraint:       constraint,
		Kind:             kind,
		DeclaringPackage: declaring,
	}, nil
}
