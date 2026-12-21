package orphan

import (
	"pscku/internal/pacparse"
	"pscku/internal/version"
)

// Satisfies reports whether pkg satisfies dep by literal name/version or any
// valid provides entry. It returns the matched provision raw spelling ("" for
// literal) for diagnostics. All matching packages are satisfiers; no provider
// choice is made.
func Satisfies(pkg Package, dep Dependency) (matched bool, matchedProvision string, err error) {
	if e := validateMatchDependency(dep); e != nil {
		return false, "", e
	}
	if pkg.Name == dep.Name {
		if dep.Constraint == "" {
			return true, "", nil
		}
		ok, checkErr := version.CheckConstraint(pkg.Version, dep.Constraint)
		if checkErr != nil {
			return false, "", metadataError("Version", pkg.Name)
		}
		if ok {
			return true, "", nil
		}
	}

	prov, ok, provErr := MatchingProvision(pkg, dep)
	if provErr != nil {
		return false, "", provErr
	}
	if !ok {
		return false, "", nil
	}
	return true, provisionSpelling(prov), nil
}

// MatchingProvision returns the first provides entry of pkg that satisfies dep
// under the versioned/unversioned provision rules. Literal package name
// satisfaction is not considered here.
func MatchingProvision(pkg Package, dep Dependency) (Provision, bool, error) {
	if e := validateMatchDependency(dep); e != nil {
		return Provision{}, false, e
	}
	for _, prov := range pkg.Provides {
		if prov.Name != dep.Name {
			continue
		}
		if prov.Version != "" {
			if _, _, parseErr := version.ParseConstraint("=" + prov.Version); parseErr != nil {
				return Provision{}, false, metadataError("Provides", pkg.Name)
			}
			if len(prov.Name)+1+len(prov.Version) > MaxProvisionTokenBytes {
				return Provision{}, false, metadataError("Provides", pkg.Name)
			}
		}
		if dep.Constraint == "" {
			return prov, true, nil
		}
		if prov.Version == "" {
			continue
		}
		ok, checkErr := version.CheckConstraint(prov.Version, dep.Constraint)
		if checkErr != nil {
			return Provision{}, false, metadataError("Provides", pkg.Name)
		}
		if ok {
			return prov, true, nil
		}
	}
	return Provision{}, false, nil
}

func validateMatchDependency(dep Dependency) *Error {
	if pacparse.ValidatePackageName(dep.Name) != nil {
		return metadataError("Depends On", "")
	}
	if dep.Constraint != "" && constraintProblem(dep.Constraint) {
		return metadataError("Depends On", "")
	}
	return nil
}

func provisionSpelling(prov Provision) string {
	if prov.Version == "" {
		return prov.Name
	}
	return prov.Name + "=" + prov.Version
}
