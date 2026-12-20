// Package planner implements a deterministic, pure transaction planner.
//
// It resolves package requests and their runtime dependencies against a list
// of available package candidates and an installed package map. The planner
// is intentionally independent of a particular package manager: callers inject
// version comparison and constraint matching through Options.
package planner

import (
	"fmt"
	"sort"
	"strings"
)

// Dependency describes a package requirement. Constraint is an optional
// version constraint such as ">=1.2" or "=2.0"; an empty Constraint means any
// version satisfies the dependency.
type Dependency struct {
	Name       string
	Constraint string
}

// Package is one candidate package from a source. Provides contains entries of
// the form "name" or "name=version". Depends, Conflicts, and Replaces use the
// same dependency-style constraint syntax as Dependency.
type Package struct {
	Name      string
	Version   string
	Source    string
	Provides  []string
	Depends   []Dependency
	Conflicts []Dependency
	Replaces  []Dependency
}

// Options customizes version and source handling. Compare must return a
// negative number when a is older than b, zero when they are equal, and a
// positive number when a is newer than b. Satisfies reports whether version
// satisfies constraint (for example "2.0", ">=1.0").
//
// Nil Compare and Satisfies functions are replaced with safe, deterministic
// lexical defaults. SourcePriority returns the priority of a package; larger
// values are preferred. A nil SourcePriority treats every package as having
// priority zero.
type Options struct {
	Compare        func(a, b string) int
	Satisfies      func(version, constraint string) bool
	SourcePriority func(Package) int
}

// Plan is the result of a successful resolution. Order is a topological order
// with dependencies before dependents. Unchanged contains the sorted names of
// installed packages that already satisfied a request or dependency.
type Plan struct {
	Order     []Package
	Unchanged []string
	Warnings  []string
}

// MissingDependencyError reports a request or dependency for which no
// satisfying candidate exists. RequiredBy is empty for an explicit request and
// names the dependent package for a transitive dependency.
type MissingDependencyError struct {
	Dependency Dependency
	Name       string
	Constraint string
	RequiredBy string
	Dependent  string
	Chain      []string
}

// Error implements error.
func (e *MissingDependencyError) Error() string {
	dep := formatDependency(e.Dependency)
	if dep == "" {
		dep = formatDependency(Dependency{Name: e.Name, Constraint: e.Constraint})
	}
	requiredBy := e.RequiredBy
	if requiredBy == "" {
		requiredBy = e.Dependent
	}
	if requiredBy != "" {
		return fmt.Sprintf("planner: missing dependency %s required by %s", dep, requiredBy)
	}
	return fmt.Sprintf("planner: package not found: %s", dep)
}

// PackageNotFoundError is an alias for a missing explicit request.
type PackageNotFoundError = MissingDependencyError

// DependencyCycleError reports a dependency cycle. Path is canonicalized to
// start at the lexicographically smallest member and closes by repeating the
// starting package (for example ["a", "b", "a"]).
type DependencyCycleError struct {
	Path []string
}

// CycleError is an alias for DependencyCycleError.
type CycleError = DependencyCycleError

// Error implements error.
func (e *DependencyCycleError) Error() string {
	return "planner: dependency cycle: " + strings.Join(e.Path, " -> ")
}

// ConflictError reports a conflict between selected packages or between a
// selected package and an installed package. Installed distinguishes the
// latter. OtherVersion is the version of the conflicting package when known.
type ConflictError struct {
	Package      string
	Conflict     Dependency
	Other        string
	OtherVersion string
	Installed    bool
}

// Error implements error.
func (e *ConflictError) Error() string {
	target := e.Other
	if e.OtherVersion != "" {
		target += " " + e.OtherVersion
	}
	if e.Installed {
		return fmt.Sprintf("planner: conflict: %s conflicts with installed package %s via %s", e.Package, target, formatDependency(e.Conflict))
	}
	return fmt.Sprintf("planner: conflict: %s conflicts with %s via %s", e.Package, target, formatDependency(e.Conflict))
}

// InvalidRequestError reports a malformed request string.
type InvalidRequestError struct {
	Request string
	Reason  string
}

// Error implements error.
func (e *InvalidRequestError) Error() string {
	return fmt.Sprintf("planner: invalid request %q: %s", e.Request, e.Reason)
}

// DefaultCompare compares strings lexicographically. It is used when
// Options.Compare is nil.
func DefaultCompare(a, b string) int {
	return strings.Compare(a, b)
}

// DefaultSatisfies parses a constraint using >=, <=, =, >, or < and compares
// it with version using DefaultCompare. A constraint without an operator is
// treated as an exact match.
func DefaultSatisfies(version, constraint string) bool {
	return defaultSatisfiesWithCompare(version, constraint, DefaultCompare)
}

type installedUse struct {
	dep       Dependency
	dependent string
}

type resolver struct {
	opts           Options
	compare        func(a, b string) int
	satisfies      func(version, constraint string) bool
	available      []Package
	installed      map[string]string
	selected       map[string]Package
	prereqs        map[string]map[string]struct{}
	unchanged      map[string]struct{}
	installedUsers map[string][]installedUse
}

// Resolve computes a deterministic transaction plan.
//
// Requests may be package names or names with constraints, for example "app"
// or "app>=2". Literal package candidates are considered before virtual
// providers. Among eligible candidates, higher SourcePriority wins, then the
// highest version according to Options.Compare; remaining ties are broken by
// source, name, version, and package metadata so the result does not depend on
// input slice order.
func Resolve(requests []string, available []Package, installed map[string]string, opts Options) (*Plan, error) {
	r := &resolver{
		opts:           opts,
		compare:        opts.Compare,
		satisfies:      opts.Satisfies,
		available:      available,
		installed:      installed,
		selected:       make(map[string]Package),
		prereqs:        make(map[string]map[string]struct{}),
		unchanged:      make(map[string]struct{}),
		installedUsers: make(map[string][]installedUse),
	}
	if r.compare == nil {
		r.compare = DefaultCompare
	}
	if r.satisfies == nil {
		cmp := r.compare
		r.satisfies = func(version, constraint string) bool {
			return defaultSatisfiesWithCompare(version, constraint, cmp)
		}
	}

	for _, raw := range requests {
		dep, err := parseRequest(raw)
		if err != nil {
			return nil, err
		}
		if err := r.resolveRequest(dep); err != nil {
			return nil, err
		}
	}

	if err := r.checkConflicts(); err != nil {
		return nil, err
	}
	if err := r.checkCycles(); err != nil {
		return nil, err
	}
	order, err := r.topologicalOrder()
	if err != nil {
		return nil, err
	}

	return &Plan{
		Order:     order,
		Unchanged: sortedSet(r.unchanged),
	}, nil
}

func parseRequest(raw string) (Dependency, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return Dependency{}, &InvalidRequestError{Request: raw, Reason: "empty request"}
	}
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case ' ', '\t', '\r', '\n':
			return Dependency{}, &InvalidRequestError{Request: raw, Reason: "whitespace is not allowed inside a request"}
		}
	}

	opPos := -1
	op := ""
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '<', '>':
			opPos = i
			if i+1 < len(s) && s[i+1] == '=' {
				op = s[i : i+2]
			} else {
				op = s[i : i+1]
			}
		case '=':
			opPos = i
			op = "="
		}
		if opPos >= 0 {
			break
		}
	}

	if opPos < 0 {
		return Dependency{Name: s}, nil
	}
	name := s[:opPos]
	constraint := s[opPos:]
	if name == "" {
		return Dependency{}, &InvalidRequestError{Request: raw, Reason: "missing package name"}
	}
	bound := constraint[len(op):]
	if bound == "" {
		return Dependency{}, &InvalidRequestError{Request: raw, Reason: "missing constraint version"}
	}
	if strings.ContainsAny(bound, "<>=") {
		return Dependency{}, &InvalidRequestError{Request: raw, Reason: "constraint contains multiple operators"}
	}
	return Dependency{Name: name, Constraint: constraint}, nil
}

func defaultSatisfiesWithCompare(version, constraint string, cmp func(a, b string) int) bool {
	constraint = strings.TrimSpace(constraint)
	if constraint == "" {
		return true
	}
	op := "="
	bound := constraint
	for _, candidate := range []string{">=", "<=", "=", ">", "<"} {
		if strings.HasPrefix(constraint, candidate) {
			op = candidate
			bound = constraint[len(candidate):]
			break
		}
	}
	if bound == "" {
		return false
	}
	c := cmp(version, bound)
	switch op {
	case "=":
		return c == 0
	case ">=":
		return c >= 0
	case "<=":
		return c <= 0
	case ">":
		return c > 0
	case "<":
		return c < 0
	default:
		return false
	}
}

func (r *resolver) constraintSatisfied(version, constraint string) bool {
	constraint = strings.TrimSpace(constraint)
	if constraint == "" {
		return true
	}
	return r.satisfies(version, constraint)
}

func (r *resolver) resolveRequest(dep Dependency) error {
	// A package selected earlier may already satisfy this request.
	if r.findSelectedSatisfier(dep) != "" {
		return nil
	}
	if _, changing := r.selected[dep.Name]; changing {
		return r.missingDependency(dep, "", nil)
	}
	if r.installedSatisfies(dep) {
		r.unchanged[dep.Name] = struct{}{}
		return nil
	}
	pkg, err := r.choose(dep, "", nil)
	if err != nil {
		return err
	}
	return r.addAndResolve(pkg, nil)
}

func (r *resolver) addAndResolve(pkg Package, chain []string) error {
	if existing, ok := r.selected[pkg.Name]; ok {
		if existing.Version == pkg.Version {
			return nil
		}
		return &MissingDependencyError{
			Dependency: Dependency{Name: pkg.Name},
			Name:       pkg.Name,
			RequiredBy: lastString(chain),
			Dependent:  lastString(chain),
			Chain:      append([]string(nil), chain...),
		}
	}
	r.selected[pkg.Name] = pkg
	// Selecting a package means it is changing, even if an earlier dependency
	// marked the installed version as unchanged.
	delete(r.unchanged, pkg.Name)
	// If an earlier dependency used the installed version, record the new edge
	// against the selected version and verify that it still satisfies the use.
	for _, use := range r.installedUsers[pkg.Name] {
		if !r.packageSatisfies(pkg, use.dep) {
			return r.missingDependency(use.dep, use.dependent, nil)
		}
		r.addEdge(pkg.Name, use.dependent)
	}
	delete(r.installedUsers, pkg.Name)
	nextChain := make([]string, 0, len(chain)+1)
	nextChain = append(nextChain, chain...)
	nextChain = append(nextChain, pkg.Name)

	for _, dep := range pkg.Depends {
		if err := r.resolveDependency(dep, pkg.Name, nextChain); err != nil {
			return err
		}
	}
	return nil
}

func (r *resolver) resolveDependency(dep Dependency, requester string, chain []string) error {
	if satisfier := r.findSelectedSatisfier(dep); satisfier != "" {
		r.addEdge(satisfier, requester)
		return nil
	}
	if _, changing := r.selected[dep.Name]; changing {
		// This package name is being changed by the transaction, so an older
		// installed version cannot satisfy the dependency.
		return r.missingDependency(dep, requester, chain)
	}
	if r.installedSatisfies(dep) {
		r.unchanged[dep.Name] = struct{}{}
		r.installedUsers[dep.Name] = append(r.installedUsers[dep.Name], installedUse{dep: dep, dependent: requester})
		return nil
	}

	pkg, err := r.choose(dep, requester, chain)
	if err != nil {
		return err
	}
	r.addEdge(pkg.Name, requester)
	return r.addAndResolve(pkg, chain)
}

func (r *resolver) installedSatisfies(dep Dependency) bool {
	version, ok := r.installed[dep.Name]
	if !ok {
		return false
	}
	return r.constraintSatisfied(version, dep.Constraint)
}

func (r *resolver) findSelectedSatisfier(dep Dependency) string {
	names := make([]string, 0, len(r.selected))
	for name := range r.selected {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		if r.packageSatisfies(r.selected[name], dep) {
			return name
		}
	}
	return ""
}

func (r *resolver) choose(dep Dependency, requester string, chain []string) (Package, error) {
	// Literal candidates take precedence over virtual providers.
	bestIndex := -1
	for i := range r.available {
		pkg := r.available[i]
		if pkg.Name != dep.Name {
			continue
		}
		if !r.constraintSatisfied(pkg.Version, dep.Constraint) {
			continue
		}
		if bestIndex < 0 || r.betterCandidate(pkg, i, r.available[bestIndex], bestIndex) {
			bestIndex = i
		}
	}
	if bestIndex < 0 {
		// Provider candidates are scanned only when no literal candidate matched.
		for i := range r.available {
			pkg := r.available[i]
			if pkg.Name == dep.Name {
				continue
			}
			if !r.providesDependency(pkg, dep) {
				continue
			}
			if bestIndex < 0 || r.betterCandidate(pkg, i, r.available[bestIndex], bestIndex) {
				bestIndex = i
			}
		}
	}
	if bestIndex < 0 {
		return Package{}, r.missingDependency(dep, requester, chain)
	}

	chosen := r.available[bestIndex]
	if existing, ok := r.selected[chosen.Name]; ok {
		if r.packageSatisfies(existing, dep) {
			return existing, nil
		}
		return Package{}, &MissingDependencyError{
			Dependency: dep,
			Name:       dep.Name,
			Constraint: dep.Constraint,
			RequiredBy: requester,
			Dependent:  requester,
			Chain:      append([]string(nil), chain...),
		}
	}
	return chosen, nil
}

func (r *resolver) missingDependency(dep Dependency, requester string, chain []string) error {
	return &MissingDependencyError{
		Dependency: dep,
		Name:       dep.Name,
		Constraint: dep.Constraint,
		RequiredBy: requester,
		Dependent:  requester,
		Chain:      append([]string(nil), chain...),
	}
}

func (r *resolver) betterCandidate(candidate Package, candidateIndex int, current Package, currentIndex int) bool {
	candidatePriority := r.sourcePriority(candidate)
	currentPriority := r.sourcePriority(current)
	if candidatePriority != currentPriority {
		return candidatePriority > currentPriority
	}
	if cmp := r.compare(candidate.Version, current.Version); cmp != 0 {
		return cmp > 0
	}

	// Remaining keys make ties independent of input order. Empty sources are
	// valid and sort deterministically as the empty string.
	if candidate.Source != current.Source {
		return candidate.Source < current.Source
	}
	if candidate.Name != current.Name {
		return candidate.Name < current.Name
	}
	if candidate.Version != current.Version {
		return candidate.Version < current.Version
	}
	if candidateKey, currentKey := packageTieKey(candidate), packageTieKey(current); candidateKey != currentKey {
		return candidateKey < currentKey
	}
	return candidateIndex < currentIndex
}

func (r *resolver) sourcePriority(pkg Package) int {
	if r.opts.SourcePriority == nil {
		return 0
	}
	return r.opts.SourcePriority(pkg)
}

func (r *resolver) packageSatisfies(pkg Package, dep Dependency) bool {
	if pkg.Name == dep.Name && r.constraintSatisfied(pkg.Version, dep.Constraint) {
		return true
	}
	return r.providesDependency(pkg, dep)
}

func (r *resolver) providesDependency(pkg Package, dep Dependency) bool {
	for _, entry := range pkg.Provides {
		if r.provideMatches(entry, dep) {
			return true
		}
	}
	return false
}

func (r *resolver) provideMatches(entry string, dep Dependency) bool {
	entry = strings.TrimSpace(entry)
	if entry == "" {
		return false
	}
	name := entry
	providedVersion := ""
	hasVersion := false
	if idx := strings.IndexByte(entry, '='); idx >= 0 {
		name = entry[:idx]
		providedVersion = entry[idx+1:]
		hasVersion = true
	}
	if name != dep.Name {
		return false
	}
	if strings.TrimSpace(dep.Constraint) == "" {
		return true
	}
	// An unversioned provide does not satisfy a versioned dependency.
	if !hasVersion || providedVersion == "" {
		return false
	}
	return r.constraintSatisfied(providedVersion, dep.Constraint)
}

func (r *resolver) addEdge(prerequisite, dependent string) {
	if r.prereqs[dependent] == nil {
		r.prereqs[dependent] = make(map[string]struct{})
	}
	r.prereqs[dependent][prerequisite] = struct{}{}
}

func (r *resolver) checkConflicts() error {
	names := sortedPackageNames(r.selected)

	// Selected/selected conflicts, checked in both directions.
	for i := 0; i < len(names); i++ {
		for j := i + 1; j < len(names); j++ {
			a := r.selected[names[i]]
			b := r.selected[names[j]]
			if a.Name == b.Name {
				continue
			}
			if conflict, ok := r.firstConflict(a, b); ok {
				return &ConflictError{
					Package:      a.Name,
					Conflict:     conflict,
					Other:        b.Name,
					OtherVersion: b.Version,
				}
			}
			if conflict, ok := r.firstConflict(b, a); ok {
				return &ConflictError{
					Package:      b.Name,
					Conflict:     conflict,
					Other:        a.Name,
					OtherVersion: a.Version,
				}
			}
		}
	}

	// Selected/installed conflicts. Replacing/upgrading the same package name
	// is not a conflict with itself.
	installedNames := make([]string, 0, len(r.installed))
	for name := range r.installed {
		installedNames = append(installedNames, name)
	}
	sort.Strings(installedNames)
	for _, selectedName := range names {
		pkg := r.selected[selectedName]
		for _, installedName := range installedNames {
			if installedName == pkg.Name {
				continue
			}
			installedPkg := Package{Name: installedName, Version: r.installed[installedName]}
			if conflict, ok := r.firstConflict(pkg, installedPkg); ok {
				return &ConflictError{
					Package:      pkg.Name,
					Conflict:     conflict,
					Other:        installedName,
					OtherVersion: r.installed[installedName],
					Installed:    true,
				}
			}
		}
	}
	return nil
}

func (r *resolver) firstConflict(owner, other Package) (Dependency, bool) {
	if owner.Name == other.Name {
		return Dependency{}, false
	}
	for _, conflict := range owner.Conflicts {
		if r.packageSatisfies(other, conflict) {
			return conflict, true
		}
	}
	return Dependency{}, false
}

func (r *resolver) checkCycles() error {
	names := sortedPackageNames(r.selected)
	color := make(map[string]int, len(names)) // 0 unvisited, 1 active, 2 done
	index := make(map[string]int, len(names))
	stack := make([]string, 0, len(names))

	var visit func(name string) ([]string, bool)
	visit = func(name string) ([]string, bool) {
		color[name] = 1
		index[name] = len(stack)
		stack = append(stack, name)

		for _, next := range r.sortedPrerequisites(name) {
			switch color[next] {
			case 0:
				if cycle, ok := visit(next); ok {
					return cycle, true
				}
			case 1:
				start := index[next]
				cycle := append([]string(nil), stack[start:]...)
				// Rotate so the lexicographically smallest member is first.
				minIndex := 0
				for i := 1; i < len(cycle); i++ {
					if cycle[i] < cycle[minIndex] {
						minIndex = i
					}
				}
				rotated := append([]string(nil), cycle[minIndex:]...)
				rotated = append(rotated, cycle[:minIndex]...)
				path := append(rotated, rotated[0])
				return path, true
			}
		}

		stack = stack[:len(stack)-1]
		delete(index, name)
		color[name] = 2
		return nil, false
	}

	for _, name := range names {
		if color[name] != 0 {
			continue
		}
		if cycle, ok := visit(name); ok {
			return &DependencyCycleError{Path: cycle}
		}
	}
	return nil
}

// sortedPrerequisites returns the selected packages that name depends on.
// Edges are stored as prerequisite -> dependent, so for cycle traversal we
// need the reverse view (dependent -> prerequisite).
func (r *resolver) sortedPrerequisites(name string) []string {
	prereqs := r.prereqs[name]
	if len(prereqs) == 0 {
		return nil
	}
	result := make([]string, 0, len(prereqs))
	for prereq := range prereqs {
		result = append(result, prereq)
	}
	sort.Strings(result)
	return result
}

func (r *resolver) topologicalOrder() ([]Package, error) {
	names := sortedPackageNames(r.selected)
	indegree := make(map[string]int, len(names))
	dependents := make(map[string][]string, len(names))
	for _, name := range names {
		indegree[name] = 0
	}
	for _, dependent := range names {
		for prerequisite := range r.prereqs[dependent] {
			indegree[dependent]++
			dependents[prerequisite] = append(dependents[prerequisite], dependent)
		}
	}
	for name := range dependents {
		sort.Strings(dependents[name])
	}

	ready := make([]string, 0, len(names))
	for _, name := range names {
		if indegree[name] == 0 {
			ready = append(ready, name)
		}
	}
	sort.Strings(ready)

	order := make([]Package, 0, len(names))
	for len(ready) > 0 {
		name := ready[0]
		ready = ready[1:]
		order = append(order, r.selected[name])

		for _, dependent := range dependents[name] {
			indegree[dependent]--
			if indegree[dependent] == 0 {
				ready = append(ready, dependent)
				sort.Strings(ready)
			}
		}
	}

	if len(order) != len(names) {
		// checkCycles should have caught this; keep the invariant explicit.
		return nil, &DependencyCycleError{Path: []string{}}
	}
	return order, nil
}

func formatDependency(dep Dependency) string {
	if dep.Name == "" {
		return ""
	}
	if dep.Constraint == "" {
		return dep.Name
	}
	return dep.Name + dep.Constraint
}

func sortedPackageNames(packages map[string]Package) []string {
	names := make([]string, 0, len(packages))
	for name := range packages {
		names = append(names, name)
	}
	sort.Strings(names)
	return names
}

func sortedSet(set map[string]struct{}) []string {
	if len(set) == 0 {
		return nil
	}
	values := make([]string, 0, len(set))
	for value := range set {
		values = append(values, value)
	}
	sort.Strings(values)
	return values
}

func lastString(values []string) string {
	if len(values) == 0 {
		return ""
	}
	return values[len(values)-1]
}

func packageTieKey(pkg Package) string {
	var b strings.Builder
	b.WriteString(pkg.Source)
	b.WriteByte(0)
	b.WriteString(pkg.Name)
	b.WriteByte(0)
	b.WriteString(pkg.Version)
	b.WriteByte(0)
	for _, provided := range pkg.Provides {
		b.WriteString(provided)
		b.WriteByte(1)
	}
	b.WriteByte(2)
	for _, dep := range pkg.Depends {
		b.WriteString(formatDependency(dep))
		b.WriteByte(1)
	}
	b.WriteByte(2)
	for _, conflict := range pkg.Conflicts {
		b.WriteString(formatDependency(conflict))
		b.WriteByte(1)
	}
	b.WriteByte(2)
	for _, replacement := range pkg.Replaces {
		b.WriteString(formatDependency(replacement))
		b.WriteByte(1)
	}
	return b.String()
}
