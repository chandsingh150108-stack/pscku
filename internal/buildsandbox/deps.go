package buildsandbox

import (
	"errors"
	"sort"
	"strings"

	"pscku/internal/version"
)

// Dependency requirement kinds.
const (
	DependencyKindBuild = "build"
	DependencyKindCheck = "check"
)

// Dependency failure reasons reported in UnmetDependency.Reason.
const (
	DependencyReasonMissing        = "missing"
	DependencyReasonVersionUnmet   = "version_unmet"
	DependencyReasonInvalidVersion = "invalid_version"
)

// Requirement is one build or check dependency requirement declared by a
// package. Constraint is empty for an unversioned requirement, or a libalpm
// style version constraint such as ">=1.2" or "=3-1".
type Requirement struct {
	Name             string
	Constraint       string
	Kind             string // "build" or "check"
	DeclaringPackage string
}

// Provide is a package name (optionally versioned) provided by an installed
// package, as recorded in a pacman local database %PROVIDES% section.
type Provide struct {
	Name    string
	Version string
}

// InstalledPackage describes a package installed in the fixed rootfs template.
type InstalledPackage struct {
	Name     string
	Version  string
	Provides []Provide
}

// UnmetDependency is a structured description of a requirement that is not
// satisfied by the installed rootfs package set.
type UnmetDependency struct {
	Name             string
	Constraint       string
	Kind             string
	DeclaringPackage string
	Reason           string // "missing", "version_unmet", or "invalid_version"
}

// FindUnmetDependencies compares all requirements against the installed
// package set and returns every unmet requirement, deduplicated and sorted by
// Kind, DeclaringPackage, Name, and Constraint.
//
// A requirement matches an installed package by exact package name or by a
// %PROVIDES% entry name. An unversioned requirement is satisfied by any
// matching name or provide. A versioned requirement is satisfied by a matching
// installed package version or by a provide that carries a non-empty version,
// checked with internal/version.CheckConstraint. An unversioned provide never
// satisfies a versioned requirement. Invalid constraints or matching candidate
// versions report "invalid_version".
func FindUnmetDependencies(installed []InstalledPackage, reqs []Requirement) []UnmetDependency {
	var unmet []UnmetDependency
	seen := make(map[string]bool)
	for _, req := range reqs {
		reason := requirementUnmetReason(installed, req)
		if reason == "" {
			continue
		}
		u := UnmetDependency{
			Name:             req.Name,
			Constraint:       req.Constraint,
			Kind:             req.Kind,
			DeclaringPackage: req.DeclaringPackage,
			Reason:           reason,
		}
		key := strings.Join([]string{u.Name, u.Constraint, u.Kind, u.DeclaringPackage, u.Reason}, "\x00")
		if seen[key] {
			continue
		}
		seen[key] = true
		unmet = append(unmet, u)
	}
	sort.Slice(unmet, func(i, j int) bool {
		a, b := unmet[i], unmet[j]
		if a.Kind != b.Kind {
			return a.Kind < b.Kind
		}
		if a.DeclaringPackage != b.DeclaringPackage {
			return a.DeclaringPackage < b.DeclaringPackage
		}
		if a.Name != b.Name {
			return a.Name < b.Name
		}
		if a.Constraint != b.Constraint {
			return a.Constraint < b.Constraint
		}
		return a.Reason < b.Reason
	})
	return unmet
}

// requirementUnmetReason returns "" when req is satisfied, otherwise one of
// the dependency failure reasons.
func requirementUnmetReason(installed []InstalledPackage, req Requirement) string {
	if req.Constraint == "" {
		for _, pkg := range installed {
			if pkg.Name == req.Name {
				return ""
			}
			for _, provide := range pkg.Provides {
				if provide.Name == req.Name {
					return ""
				}
			}
		}
		return DependencyReasonMissing
	}

	if _, _, err := version.ParseConstraint(req.Constraint); err != nil {
		return DependencyReasonInvalidVersion
	}

	matched := false
	versionUnmet := false
	invalidVersion := false

	checkVersion := func(v string) (satisfied bool) {
		ok, err := version.CheckConstraint(v, req.Constraint)
		if err != nil {
			invalidVersion = true
			return false
		}
		if ok {
			return true
		}
		versionUnmet = true
		return false
	}

	for _, pkg := range installed {
		if pkg.Name == req.Name {
			matched = true
			if pkg.Version == "" {
				invalidVersion = true
				continue
			}
			if checkVersion(pkg.Version) {
				return ""
			}
		}
		for _, provide := range pkg.Provides {
			if provide.Name != req.Name {
				continue
			}
			matched = true
			// An unversioned provide does not satisfy a versioned dependency.
			if provide.Version == "" {
				versionUnmet = true
				continue
			}
			if checkVersion(provide.Version) {
				return ""
			}
		}
	}

	if !matched {
		return DependencyReasonMissing
	}
	if invalidVersion {
		return DependencyReasonInvalidVersion
	}
	if versionUnmet {
		return DependencyReasonVersionUnmet
	}
	return DependencyReasonMissing
}

// DependencyIssues extracts the structured unmet dependency list from err
// when err is (or wraps) a typed buildsandbox Error carrying Unmet entries.
// It returns a fresh copy so callers cannot mutate the error's slice.
func DependencyIssues(err error) []UnmetDependency {
	for err != nil {
		var typed *Error
		if !errors.As(err, &typed) {
			return nil
		}
		if len(typed.Unmet) > 0 {
			out := make([]UnmetDependency, len(typed.Unmet))
			copy(out, typed.Unmet)
			return out
		}
		err = typed.Err
	}
	return nil
}
