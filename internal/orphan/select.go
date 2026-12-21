package orphan

import (
	"encoding/json"
	"sort"
)

const reasonDependencyPreservationFailed = "dependency_preservation_failed"

// Select computes the deterministic pure orphan selection described in
// architecture v0.5 sections 6 and 7. It never mutates s or p.
func Select(s Snapshot, p Policy) (Selection, error) {
	// 1. Validate snapshot fields and snapshot-level caps.
	pkgs, syncNames, err := validateSnapshotForSelection(s)
	if err != nil {
		return Selection{}, err
	}

	// 2. Normalize and validate policy.
	policy, err := NormalizePolicy(p)
	if err != nil {
		return Selection{}, err
	}

	// 3. Compile HoldPkg patterns (fixed compile limits).
	patterns, err := compileSelectionHoldPatterns(s.HoldPkg)
	if err != nil {
		return Selection{}, err
	}

	// 4. Unknown install reason blocker.
	for _, pkg := range pkgs {
		if pkg.Reason == ReasonUnknown {
			return Selection{}, &Error{
				Code:    "policy.refused",
				Reason:  reasonInstalledReasonUnknown,
				Subject: safePackageSubject(pkg.Name),
			}
		}
	}

	// 5. Self-dependency blocker (literal or own provides).
	for _, pkg := range pkgs {
		for _, dep := range pkg.Depends {
			matched, _, satErr := Satisfies(pkg, dep)
			if satErr != nil {
				return Selection{}, satErr
			}
			if matched {
				return Selection{}, metadataError("Depends On", pkg.Name)
			}
		}
	}

	// 6. Missing keep target blocker.
	nameToIdx := make(map[string]int, len(pkgs))
	for i, pkg := range pkgs {
		nameToIdx[pkg.Name] = i
	}
	keepSet := make(map[string]struct{}, len(policy.Keep))
	var missingKeep []string
	for _, name := range policy.Keep {
		keepSet[name] = struct{}{}
		if _, ok := nameToIdx[name]; !ok {
			missingKeep = append(missingKeep, name)
		}
	}
	if len(missingKeep) > 0 {
		return Selection{}, &Error{
			Code:    "planner.package.not_found",
			Reason:  "keep_not_installed",
			Details: map[string]any{"targets": missingKeep},
		}
	}

	// 7. Build one-time literal and provided-name indexes.
	n := len(pkgs)
	literal := make(map[string]int, n)
	providers := make(map[string][]int, n)
	for i, pkg := range pkgs {
		literal[pkg.Name] = i
		for _, prov := range pkg.Provides {
			providers[prov.Name] = append(providers[prov.Name], i)
		}
	}
	for name, list := range providers {
		// Indices were appended in ascending package order; remove duplicates
		// caused by repeated identical provides entries within one package.
		deduped := list[:0]
		for _, idx := range list {
			if len(deduped) > 0 && deduped[len(deduped)-1] == idx {
				continue
			}
			deduped = append(deduped, idx)
		}
		providers[name] = deduped
	}

	syncSet := make(map[string]struct{}, len(syncNames))
	for _, name := range syncNames {
		syncSet[name] = struct{}{}
	}

	// HoldPkg matches and bounded matching work. All patterns are unique and
	// sorted, and packages are sorted, so matches are sorted and deterministic.
	holdMatches := make([][]string, n)
	var holdWork int64
	var provenanceEntries int64
	workCap := int64(MaxHoldMatchWork)
	for i, pkg := range pkgs {
		for _, pat := range patterns {
			cells := holdMatchCells(pat, pkg.Name)
			if cells > workCap-holdWork {
				return Selection{}, graphLimitError()
			}
			holdWork += cells
			if pat.Match(pkg.Name) {
				holdMatches[i] = append(holdMatches[i], pat.String())
				provenanceEntries++
				if provenanceEntries > MaxProvenanceEntries {
					return Selection{}, graphLimitError()
				}
			}
		}
	}

	// Build required-dependency edges q -> r for every installed satisfier r
	// of every dep d in q.Depends. Edges are unique per ordered package pair.
	adj := make([][]int, n)
	requiredByIdx := make([][]int, n)
	seen := make([]int, n)
	edgeCount := 0
	satisfiers := func(dep Dependency) ([]int, error) {
		litIdx, hasLit := literal[dep.Name]
		provIdxs := providers[dep.Name]
		if !hasLit && len(provIdxs) == 0 {
			return nil, nil
		}
		candidates := make([]int, 0, 1+len(provIdxs))
		if hasLit {
			candidates = append(candidates, litIdx)
		}
		candidates = append(candidates, provIdxs...)
		sort.Ints(candidates)
		out := make([]int, 0, len(candidates))
		prev := -1
		for _, idx := range candidates {
			if idx == prev {
				continue
			}
			prev = idx
			ok, _, satErr := Satisfies(pkgs[idx], dep)
			if satErr != nil {
				return nil, satErr
			}
			if ok {
				out = append(out, idx)
			}
		}
		return out, nil
	}

	for q, pkg := range pkgs {
		gen := q + 1
		qadj := make([]int, 0)
		for _, dep := range pkg.Depends {
			sat, satErr := satisfiers(dep)
			if satErr != nil {
				return Selection{}, satErr
			}
			for _, r := range sat {
				if seen[r] == gen {
					continue
				}
				seen[r] = gen
				qadj = append(qadj, r)
				edgeCount++
				if edgeCount > MaxDependencyEdges {
					return Selection{}, graphLimitError()
				}
			}
		}
		sort.Ints(qadj)
		adj[q] = qadj
		for _, r := range qadj {
			requiredByIdx[r] = append(requiredByIdx[r], q)
		}
	}

	// Optional dependency owners: all installed owners whose optdepends are
	// satisfied by each installed package. Descriptions never participate.
	optionalOwners := make([][]string, n)
	for _, pkg := range pkgs {
		for _, opt := range pkg.OptionalDeps {
			sat, satErr := satisfiers(Dependency{Name: opt.Name, Constraint: opt.Constraint})
			if satErr != nil {
				return Selection{}, satErr
			}
			for _, r := range sat {
				owners := optionalOwners[r]
				if len(owners) > 0 && owners[len(owners)-1] == pkg.Name {
					continue
				}
				optionalOwners[r] = append(owners, pkg.Name)
				provenanceEntries++
				if provenanceEntries > MaxProvenanceEntries {
					return Selection{}, graphLimitError()
				}
			}
		}
	}

	// Protected roots and forward Reach closure over required edges.
	reach := make([]bool, n)
	queue := make([]int, 0, n)
	for i, pkg := range pkgs {
		isRoot := false
		if pkg.Reason == ReasonExplicit {
			isRoot = true
		}
		if _, ok := keepSet[pkg.Name]; ok {
			isRoot = true
		}
		if len(holdMatches[i]) > 0 {
			isRoot = true
		}
		if !policy.IncludeForeign {
			if _, inSync := syncSet[pkg.Name]; !inSync {
				isRoot = true
			}
		}
		if !policy.IncludeOptional && len(optionalOwners[i]) > 0 {
			isRoot = true
		}
		if isRoot {
			reach[i] = true
			queue = append(queue, i)
		}
	}
	for head := 0; head < len(queue); head++ {
		q := queue[head]
		for _, r := range adj[q] {
			if !reach[r] {
				reach[r] = true
				queue = append(queue, r)
			}
		}
	}

	// required_by reason token: reachable from a protected root via at least
	// one edge (including a root that is also reached by another root).
	requiredByReach := make([]bool, n)
	for q := 0; q < n; q++ {
		if !reach[q] {
			continue
		}
		for _, r := range adj[q] {
			requiredByReach[r] = true
		}
	}

	// Candidates: dependency-reason packages outside Reach.
	candidateBool := make([]bool, n)
	candIndices := make([]int, 0)
	for i, pkg := range pkgs {
		if pkg.Reason == ReasonDependency && !reach[i] {
			candidateBool[i] = true
			candIndices = append(candIndices, i)
		}
	}

	if e := checkDependencyPreservation(pkgs, adj, reach, candidateBool); e != nil {
		return Selection{}, e
	}

	targetNames := make([]string, 0, len(candIndices))
	for _, idx := range candIndices {
		targetNames = append(targetNames, pkgs[idx].Name)
	}
	if e := checkSelectionTargets(targetNames); e != nil {
		return Selection{}, e
	}

	// Induced candidate graph and iterative SCC (Kosaraju, explicit stacks).
	m := len(candIndices)
	candPos := make([]int, n)
	for i := range candPos {
		candPos[i] = -1
	}
	for ci, idx := range candIndices {
		candPos[idx] = ci
	}
	cadj := make([][]int, m)
	cradj := make([][]int, m)
	for ci, idx := range candIndices {
		for _, r := range adj[idx] {
			if !candidateBool[r] {
				continue
			}
			cr := candPos[r]
			cadj[ci] = append(cadj[ci], cr)
			cradj[cr] = append(cradj[cr], ci)
		}
	}
	comp, compSizes := kosarajuIterative(cadj, cradj)
	incoming := make([]bool, m)
	for ci := range cadj {
		for _, cj := range cadj[ci] {
			incoming[cj] = true
		}
	}

	// Internal diagnostics are deterministic, planner.orphan.* only.
	warnings := make([]Warning, 0)
	emittedCycle := make([]bool, len(compSizes))
	for ci := 0; ci < m; ci++ {
		id := comp[ci]
		if compSizes[id] > 1 && !emittedCycle[id] {
			emittedCycle[id] = true
			warnings = append(warnings, Warning{
				Code:    "planner.orphan.cycle",
				Subject: pkgs[candIndices[ci]].Name,
				Reason:  "cycle",
			})
		}
	}
	if policy.IncludeOptional {
		for _, owners := range optionalOwners {
			if len(owners) > 0 {
				warnings = append(warnings, Warning{
					Code:   "planner.orphan.optional_protection_disabled",
					Reason: "include_optional",
				})
				break
			}
		}
	}
	sort.Slice(warnings, func(i, j int) bool {
		if warnings[i].Code != warnings[j].Code {
			return warnings[i].Code < warnings[j].Code
		}
		if warnings[i].Subject != warnings[j].Subject {
			return warnings[i].Subject < warnings[j].Subject
		}
		return warnings[i].Reason < warnings[j].Reason
	})

	// Public candidate DTOs, sorted bytewise by name (candIndices order).
	candidates := make([]Candidate, 0, m)
	for ci, idx := range candIndices {
		pkg := pkgs[idx]
		classification := CategorySeed
		if compSizes[comp[ci]] > 1 {
			classification = CategoryCycle
		} else if incoming[ci] {
			classification = CategoryCascade
		}
		requiredBy := make([]string, 0, len(requiredByIdx[idx]))
		for _, q := range requiredByIdx[idx] {
			requiredBy = append(requiredBy, pkgs[q].Name)
		}
		optionalOf := nonNilStrings(optionalOwners[idx])
		_, inSync := syncSet[pkg.Name]
		candidates = append(candidates, Candidate{
			Name:           pkg.Name,
			Version:        pkg.Version,
			Classification: classification,
			Reason:         "dependency",
			Foreign:        !inSync,
			Optional:       len(optionalOwners[idx]) > 0,
			OptionalOf:     optionalOf,
			RequiredBy:     requiredBy,
		})
	}

	// Protected DTOs, sorted bytewise by name (pkgs order).
	protected := make([]Protected, 0, n-len(candidates))
	provenance := make([]ProtectedProvenance, 0)
	for i, pkg := range pkgs {
		if candidateBool[i] {
			continue
		}
		reasons := make([]string, 0, 6)
		if pkg.Reason == ReasonExplicit {
			reasons = append(reasons, "explicit")
		}
		if _, ok := keepSet[pkg.Name]; ok {
			reasons = append(reasons, "keep")
		}
		if len(holdMatches[i]) > 0 {
			reasons = append(reasons, "hold")
		}
		if !policy.IncludeForeign {
			if _, inSync := syncSet[pkg.Name]; !inSync {
				reasons = append(reasons, "foreign")
			}
		}
		if !policy.IncludeOptional && len(optionalOwners[i]) > 0 {
			reasons = append(reasons, "optional")
		}
		if requiredByReach[i] {
			reasons = append(reasons, "required_by")
		}
		sort.Strings(reasons)

		requiredBy := make([]string, 0, len(requiredByIdx[i]))
		for _, q := range requiredByIdx[i] {
			if candidateBool[q] {
				continue
			}
			requiredBy = append(requiredBy, pkgs[q].Name)
		}
		protected = append(protected, Protected{
			Name:       pkg.Name,
			Version:    pkg.Version,
			Reasons:    reasons,
			RequiredBy: requiredBy,
			OptionalOf: nonNilStrings(optionalOwners[i]),
		})
		if len(holdMatches[i]) > 0 || len(optionalOwners[i]) > 0 {
			provenance = append(provenance, ProtectedProvenance{
				Package:        pkg.Name,
				HoldPatterns:   nonNilStrings(holdMatches[i]),
				OptionalOwners: nonNilStrings(optionalOwners[i]),
			})
		}
	}

	holdExclusions := make([]string, 0)
	for i, pkg := range pkgs {
		if pkg.Reason == ReasonDependency && len(holdMatches[i]) > 0 {
			holdExclusions = append(holdExclusions, pkg.Name)
		}
	}

	snapshotDigest, digestErr := SnapshotDigest(s, policy)
	if digestErr != nil {
		return Selection{}, asOrphanError(digestErr)
	}
	policyFingerprint, fpErr := PolicyFingerprint(policy)
	if fpErr != nil {
		return Selection{}, asOrphanError(fpErr)
	}

	sel := Selection{
		IncludeForeign:    policy.IncludeForeign,
		IncludeOptional:   policy.IncludeOptional,
		Keep:              nonNilStrings(policy.Keep),
		NoOp:              len(candidates) == 0,
		Candidates:        candidates,
		Protected:         protected,
		Provenance:        provenance,
		HoldExclusions:    holdExclusions,
		Warnings:          warnings,
		SnapshotDigest:    snapshotDigest,
		PolicyFingerprint: policyFingerprint,
	}
	if e := checkSelectionOutputSize(sel.Output()); e != nil {
		return Selection{}, e
	}
	return sel, nil
}

func validateSnapshotForSelection(s Snapshot) ([]Package, []string, error) {
	if s.Schema != SchemaSnapshot {
		return nil, nil, metadataError("schema", "")
	}
	if len(s.Packages) > MaxInstalledPackages {
		return nil, nil, graphLimitError()
	}
	pkgs := append([]Package(nil), s.Packages...)
	sort.Slice(pkgs, func(i, j int) bool { return pkgs[i].Name < pkgs[j].Name })

	relationTotal := 0
	for i, pkg := range pkgs {
		if i > 0 && pkg.Name == pkgs[i-1].Name {
			return nil, nil, metadataError("Name", pkg.Name)
		}
		if e := validatePackageFields(pkg); e != nil {
			return nil, nil, e
		}
		relationTotal += len(pkg.Depends) + len(pkg.OptionalDeps) + len(pkg.Provides)
	}
	if relationTotal > MaxRelationEntriesTotal {
		return nil, nil, graphLimitError()
	}
	syncNames, e := normalizeSyncNames(s.SyncNames)
	if e != nil {
		return nil, nil, e
	}
	if _, e := normalizeRepositories(s.Repositories); e != nil {
		return nil, nil, e
	}
	if _, e := normalizeArchitecture(s.Architecture); e != nil {
		return nil, nil, e
	}
	if e := validateDBPathField(s.DBPath); e != nil {
		return nil, nil, e
	}
	if e := validateFingerprintField(s.ConfigFingerprint, "config_fingerprint"); e != nil {
		return nil, nil, e
	}
	if e := validateFingerprintField(s.RootFingerprint, "root_fingerprint"); e != nil {
		return nil, nil, e
	}
	return pkgs, syncNames, nil
}

func compileSelectionHoldPatterns(raw []string) ([]HoldPattern, error) {
	ordered := append([]string(nil), raw...)
	sort.Strings(ordered)
	compiled, err := CompileHoldPatterns(ordered)
	if err != nil {
		return nil, err
	}
	out := make([]HoldPattern, 0, len(compiled))
	for _, pat := range compiled {
		if len(out) > 0 && out[len(out)-1].String() == pat.String() {
			continue
		}
		out = append(out, pat)
	}
	return out, nil
}

func holdMatchCells(pat HoldPattern, name string) int64 {
	atoms := int64(len(pat.atoms))
	if atoms < 1 {
		atoms = 1
	}
	return atoms * int64(len(name)+1)
}

func checkDependencyPreservation(pkgs []Package, adj [][]int, reach []bool, candidate []bool) *Error {
	for q := range adj {
		if !reach[q] {
			continue
		}
		for _, r := range adj[q] {
			if !reach[r] || candidate[r] {
				return &Error{
					Code:    "policy.refused",
					Reason:  reasonDependencyPreservationFailed,
					Subject: safePackageSubject(pkgs[q].Name),
				}
			}
		}
	}
	return nil
}

func kosarajuIterative(cadj, cradj [][]int) ([]int, []int) {
	n := len(cadj)
	visited := make([]bool, n)
	order := make([]int, 0, n)
	type frame struct {
		node int
		next int
	}
	stack := make([]frame, 0, n)
	for start := 0; start < n; start++ {
		if visited[start] {
			continue
		}
		visited[start] = true
		stack = append(stack, frame{node: start})
		for len(stack) > 0 {
			top := &stack[len(stack)-1]
			node := top.node
			if top.next < len(cadj[node]) {
				nb := cadj[node][top.next]
				top.next++
				if !visited[nb] {
					visited[nb] = true
					stack = append(stack, frame{node: nb})
				}
				continue
			}
			order = append(order, node)
			stack = stack[:len(stack)-1]
		}
	}

	comp := make([]int, n)
	for i := range comp {
		comp[i] = -1
	}
	sizes := make([]int, 0)
	nodeStack := make([]int, 0, n)
	for k := n - 1; k >= 0; k-- {
		start := order[k]
		if comp[start] != -1 {
			continue
		}
		id := len(sizes)
		count := 0
		comp[start] = id
		nodeStack = append(nodeStack[:0], start)
		for len(nodeStack) > 0 {
			node := nodeStack[len(nodeStack)-1]
			nodeStack = nodeStack[:len(nodeStack)-1]
			count++
			for _, nb := range cradj[node] {
				if comp[nb] == -1 {
					comp[nb] = id
					nodeStack = append(nodeStack, nb)
				}
			}
		}
		sizes = append(sizes, count)
	}
	return comp, sizes
}

func checkSelectionTargets(names []string) *Error {
	if len(names) > MaxSelectionTargets {
		return targetLimitError()
	}
	totalBytes := 0
	for _, name := range names {
		totalBytes += len(name)
		if totalBytes > MaxSelectionTargetBytes {
			return targetLimitError()
		}
	}
	return nil
}

func checkSelectionOutputSize(out Output) *Error {
	raw, err := json.Marshal(out)
	if err != nil {
		return graphLimitError()
	}
	if len(raw) > MaxSelectionOutputBytes {
		return graphLimitError()
	}
	return nil
}
