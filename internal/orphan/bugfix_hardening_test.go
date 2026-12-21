package orphan

import (
	"encoding/json"
	"fmt"
	"reflect"
	"strings"
	"testing"
)

func hardeningPkg(name string, reason InstallReason, deps []Dependency, provs []Provision) Package {
	if deps == nil {
		deps = []Dependency{}
	}
	if provs == nil {
		provs = []Provision{}
	}
	return Package{
		Name:         name,
		Version:      "1.0-1",
		Arch:         "x86_64",
		Reason:       reason,
		Depends:      deps,
		OptionalDeps: []OptionalDependency{},
		Provides:     provs,
		BackupFiles:  []BackupFile{},
	}
}

func hardeningSnapshot(pkgs []Package, syncNames, hold []string) Snapshot {
	if syncNames == nil {
		syncNames = []string{}
	}
	if hold == nil {
		hold = []string{}
	}
	return Snapshot{
		Schema:            SchemaSnapshot,
		Packages:          pkgs,
		SyncNames:         syncNames,
		Repositories:      []string{"core"},
		HoldPkg:           hold,
		Architecture:      []string{"x86_64"},
		DBPath:            "/var/lib/pacman",
		ConfigFingerprint: "sha256:cfg",
		RootFingerprint:   "sha256:root",
	}
}

func hardeningRequireError(t *testing.T, err error, code, reason string) *Error {
	t.Helper()
	if err == nil {
		t.Fatalf("expected error %s/%s, got nil", code, reason)
	}
	oe, ok := err.(*Error)
	if !ok {
		t.Fatalf("error type %T, want *Error: %v", err, err)
	}
	if oe.Code != code || oe.Reason != reason {
		t.Fatalf("error = %s/%s, want %s/%s", oe.Code, oe.Reason, code, reason)
	}
	return oe
}

const hardeningClassHoldPattern = "[ABCDEFGHIJKLMNOP]"

func hardeningLongName(prefix string, i int) string {
	base := fmt.Sprintf("%s%05d", prefix, i)
	return base + strings.Repeat("z", 255-len(base))
}

func hardeningClassHoldSnapshot(count int) Snapshot {
	pkgs := make([]Package, count)
	for i := range pkgs {
		pkgs[i] = hardeningPkg(hardeningLongName("h", i), ReasonExplicit, nil, nil)
	}
	return hardeningSnapshot(pkgs, nil, []string{hardeningClassHoldPattern})
}

// TestBugfixHoldPkgClassRangeWorkBoundary verifies bracket-class range work is
// charged per atom so class-heavy patterns cannot hide range scans behind the
// old atom-count-only estimate.
func TestBugfixHoldPkgClassRangeWorkBoundary(t *testing.T) {
	pattern, err := CompileHoldPattern(hardeningClassHoldPattern)
	if err != nil {
		t.Fatalf("CompileHoldPattern(%q): %v", hardeningClassHoldPattern, err)
	}
	if len(pattern.atoms) != 1 || pattern.atoms[0].kind != fnAtomClass {
		t.Fatalf("compiled atoms = %#v, want one class atom", pattern.atoms)
	}
	if got := len(pattern.atoms[0].ranges); got != 16 {
		t.Fatalf("class ranges = %d, want 16", got)
	}
	name := hardeningLongName("h", 0)
	wantCells := int64(len(name)+1) * int64(1+len(pattern.atoms[0].ranges))
	if cells := holdMatchCells(pattern, name); cells != wantCells {
		t.Fatalf("holdMatchCells = %d, want %d", cells, wantCells)
	}
	if pattern.Match(name) {
		t.Fatalf("class-heavy pattern unexpectedly matches %q", name)
	}
	accepted := int(int64(MaxHoldMatchWork) / wantCells)
	if wantCells*int64(accepted) > MaxHoldMatchWork || wantCells*int64(accepted+1) <= MaxHoldMatchWork {
		t.Fatalf("bad work boundary for %d cells", wantCells)
	}
	if accepted >= MaxInstalledPackages || accepted+1 > MaxInstalledPackages {
		t.Fatalf("fixture boundary %d/%d outside package cap", accepted, accepted+1)
	}

	sel, err := Select(hardeningClassHoldSnapshot(accepted), Policy{})
	if err != nil {
		t.Fatalf("accepted work boundary (%d packages): %v", accepted, err)
	}
	if len(sel.Candidates) != 0 || len(sel.Protected) != accepted {
		t.Fatalf("accepted boundary selection candidates=%d protected=%d", len(sel.Candidates), len(sel.Protected))
	}

	overSel, err := Select(hardeningClassHoldSnapshot(accepted+1), Policy{})
	hardeningRequireError(t, err, "policy.refused", reasonGraphLimitExceeded)
	if !reflect.DeepEqual(overSel, Selection{}) {
		t.Fatalf("over work boundary returned selection: %#v", overSel)
	}
}

func hardeningEscapedOutput() Output {
	return Output{
		IncludeForeign:  true,
		IncludeOptional: true,
		Keep:            []string{"alpha", "k<e>&\"y\"\\z", "sep\u2028end", "ctrl\x01"},
		NoOp:            false,
		Candidates: []Candidate{
			{
				Name:           "cand<1>&\"x\"\\y",
				Version:        "1.0-\"x\"",
				Classification: CategoryCycle,
				Reason:         "dependency",
				Foreign:        true,
				Optional:       true,
				OptionalOf:     []string{"own\t1", "own\n2"},
				RequiredBy:     []string{"req\\1", "req\x1f2", "line\r3"},
			},
			{
				Name:           "cand2",
				Version:        "1.0-1",
				Classification: CategorySeed,
				Reason:         "dependency",
				Foreign:        false,
				Optional:       false,
				OptionalOf:     []string{},
				RequiredBy:     []string{},
			},
		},
		Protected: []Protected{
			{
				Name:       "prot<1>\u2029",
				Version:    "2.0-\x00\x1f",
				Reasons:    []string{"explicit", "hold"},
				RequiredBy: []string{},
				OptionalOf: []string{"o<1>"},
			},
			{
				Name:       "prot2",
				Version:    "3.0-1",
				Reasons:    []string{},
				RequiredBy: []string{"r1", "r2", "r\n3"},
				OptionalOf: []string{},
			},
		},
	}
}

func hardeningConservativeOutput() Output {
	out := hardeningEscapedOutput()
	out.Keep = append(out.Keep, "bad\xff")
	out.Protected[0].Version = "2.0-\x7f"
	out.Candidates[0].RequiredBy = append(out.Candidates[0].RequiredBy, "bad\xfe")
	return out
}

// TestBugfixSelectionOutputAccountingMatchesJSON verifies the incremental
// byte accounting matches encoding/json exactly, including HTML-safe and
// invalid-UTF-8 escaping, and fails at the exact cap boundary.
func TestBugfixSelectionOutputAccountingMatchesJSON(t *testing.T) {
	exactStringCases := []string{
		"",
		"plain-ascii",
		"quote\"slash\\",
		"\b\f\n\r\t",
		"\x00\x01\x1f",
		"<tag>&stuff",
		"caf\u00e9",
		"\u2028\u2029",
		"ok\u2713",
		"valid\ufffdreplacement",
		"\u65e5\u672c\u8a9e",
	}
	for _, s := range exactStringCases {
		raw, err := json.Marshal(s)
		if err != nil {
			t.Fatalf("json.Marshal(%q): %v", s, err)
		}
		if got := jsonStringEncodedSize(s); got != int64(len(raw)) {
			t.Fatalf("jsonStringEncodedSize(%q) = %d, want %d", s, got, len(raw))
		}
	}
	conservativeStringCases := []string{
		"\x7f",
		"bad\xff\xfe-tail",
		"\xed\xa0\x80",
	}
	for _, s := range conservativeStringCases {
		raw, err := json.Marshal(s)
		if err != nil {
			t.Fatalf("json.Marshal(%q): %v", s, err)
		}
		got := jsonStringEncodedSize(s)
		if got < int64(len(raw)) {
			t.Fatalf("jsonStringEncodedSize(%q) = %d undercounts marshaled %d", s, got, len(raw))
		}
		if got > 6*int64(len(s))+2 {
			t.Fatalf("jsonStringEncodedSize(%q) = %d exceeds conservative bound", s, got)
		}
	}

	conservativeSample := hardeningConservativeOutput()
	conservativeRaw, err := json.Marshal(conservativeSample)
	if err != nil {
		t.Fatalf("json.Marshal(conservative sample): %v", err)
	}
	conservativeBudget := newSelectionOutputBudget()
	if !conservativeBudget.addJSONOutput(conservativeSample) {
		t.Fatalf("conservative sample rejected by budget")
	}
	if conservativeBudget.used < int64(len(conservativeRaw)) {
		t.Fatalf("conservative sample accounting = %d, marshaled %d", conservativeBudget.used, len(conservativeRaw))
	}

	sample := hardeningEscapedOutput()
	raw, err := json.Marshal(sample)
	if err != nil {
		t.Fatalf("json.Marshal(sample): %v", err)
	}
	budget := newSelectionOutputBudget()
	if !budget.addJSONOutput(sample) {
		t.Fatalf("sample output rejected by budget")
	}
	if budget.used != int64(len(raw)) {
		t.Fatalf("accounted output bytes = %d, want %d", budget.used, len(raw))
	}

	prov := ProtectedProvenance{
		Package:        "p<1>&",
		HoldPatterns:   []string{"*", "a<b\"c\\d"},
		OptionalOwners: []string{"owner\n1", ""},
	}
	provRaw, err := json.Marshal(prov)
	if err != nil {
		t.Fatalf("json.Marshal(prov): %v", err)
	}
	provBudget := newSelectionOutputBudget()
	if !provBudget.addJSONProtectedProvenance(prov) {
		t.Fatalf("provenance rejected by empty budget")
	}
	if provBudget.used != int64(len(provRaw)) {
		t.Fatalf("accounted provenance bytes = %d, want %d", provBudget.used, len(provRaw))
	}

	base := Output{
		IncludeForeign:  false,
		IncludeOptional: false,
		Keep:            []string{},
		NoOp:            true,
		Candidates:      []Candidate{},
		Protected: []Protected{{
			Name:       "p",
			Version:    "",
			Reasons:    []string{},
			RequiredBy: []string{},
			OptionalOf: []string{},
		}},
	}
	baseRaw, err := json.Marshal(base)
	if err != nil {
		t.Fatalf("json.Marshal(base): %v", err)
	}
	if len(baseRaw) >= MaxSelectionOutputBytes {
		t.Fatalf("base output unexpectedly large: %d", len(baseRaw))
	}
	version := strings.Repeat("a", MaxSelectionOutputBytes-len(baseRaw))
	base.Protected[0].Version = version
	exactRaw, err := json.Marshal(base)
	if err != nil {
		t.Fatalf("json.Marshal(exact): %v", err)
	}
	if len(exactRaw) != MaxSelectionOutputBytes {
		t.Fatalf("exact fixture length = %d, want %d", len(exactRaw), MaxSelectionOutputBytes)
	}
	exactBudget := newSelectionOutputBudget()
	if !exactBudget.addJSONOutput(base) {
		t.Fatalf("exact output boundary rejected")
	}
	if exactBudget.used != int64(MaxSelectionOutputBytes) {
		t.Fatalf("exact boundary used = %d, want %d", exactBudget.used, MaxSelectionOutputBytes)
	}
	base.Protected[0].Version = version + "a"
	overBudget := newSelectionOutputBudget()
	if overBudget.addJSONOutput(base) {
		t.Fatalf("over output boundary accepted")
	}
	if overBudget.used > int64(MaxSelectionOutputBytes) {
		t.Fatalf("over output boundary exceeded budget counter: %d", overBudget.used)
	}
}

func TestBugfixSelectionOutputBudgetIncrementalAbort(t *testing.T) {
	twoNames := Candidate{
		Name:           strings.Repeat("n", 255),
		Version:        "1.0-1",
		Classification: CategorySeed,
		Reason:         "dependency",
		OptionalOf:     []string{},
		RequiredBy: []string{
			strings.Repeat("r", 255),
			strings.Repeat("s", 255),
		},
	}
	sizeBudget := newSelectionOutputBudget()
	if !sizeBudget.addJSONCandidate(twoNames) {
		t.Fatalf("single candidate accounting failed")
	}
	entrySize := sizeBudget.used

	budget := newSelectionOutputBudget()
	if !budget.addJSONOutputHead(false, false, []string{}, true) {
		t.Fatalf("header accounting failed")
	}
	headerUsed := budget.used

	accepted := 0
	probes := 0
	for {
		probes++
		if accepted > 0 && !budget.add(1) {
			break
		}
		if !budget.addJSONCandidate(twoNames) {
			break
		}
		accepted++
		if probes > 100000 {
			t.Fatalf("budget failed to abort incrementally")
		}
	}

	remaining := int64(MaxSelectionOutputBytes) - headerUsed
	wantAccepted := 0
	for {
		need := entrySize
		if wantAccepted > 0 {
			need++
		}
		if need > remaining {
			break
		}
		remaining -= need
		wantAccepted++
	}
	if accepted == 0 || accepted != wantAccepted {
		t.Fatalf("incremental accepted = %d, want %d", accepted, wantAccepted)
	}
	if probes != accepted+1 {
		t.Fatalf("budget probes = %d, want %d (abort immediately after crossing)", probes, accepted+1)
	}
	if budget.used > int64(MaxSelectionOutputBytes) {
		t.Fatalf("budget counter exceeded cap: %d", budget.used)
	}
}

func hardeningOverOutputSnapshot(depCount, provCount int) Snapshot {
	nameOf := func(prefix string, i int, fill byte) string {
		base := fmt.Sprintf("%s%03d", prefix, i)
		return base + strings.Repeat(string(fill), 255-len(base))
	}
	pkgs := make([]Package, 0, depCount+provCount)
	sync := make([]string, 0, depCount+provCount)
	for i := 0; i < depCount; i++ {
		name := nameOf("d", i, 'a')
		pkgs = append(pkgs, hardeningPkg(name, ReasonExplicit, []Dependency{{Name: "virt"}}, nil))
		sync = append(sync, name)
	}
	for i := 0; i < provCount; i++ {
		name := nameOf("p", i, 'b')
		pkgs = append(pkgs, hardeningPkg(name, ReasonDependency, nil, []Provision{{Name: "virt"}}))
		sync = append(sync, name)
	}
	return hardeningSnapshot(pkgs, sync, nil)
}

// TestBugfixSelectionOutputCapAbort verifies oversized selections fail closed
// with the same graph_limit_exceeded error, while a smaller shape succeeds.
func TestBugfixSelectionOutputCapAbort(t *testing.T) {
	const underProviders = 32
	underSel, err := Select(hardeningOverOutputSnapshot(256, underProviders), Policy{})
	if err != nil {
		t.Fatalf("under-cap fixture rejected: %v", err)
	}
	if len(underSel.Candidates) != 0 || len(underSel.Protected) != 256+underProviders {
		t.Fatalf("under-cap selection candidates=%d protected=%d", len(underSel.Candidates), len(underSel.Protected))
	}
	if e := checkSelectionOutputSize(underSel.Output()); e != nil {
		t.Fatalf("under-cap output rejected by final check: %v", e)
	}

	// 256 dependers x 1024 providers reaches MaxDependencyEdges exactly and
	// would materialize well over MaxSelectionOutputBytes of protected
	// RequiredBy names; incremental accounting must abort before that.
	overSel, err := Select(hardeningOverOutputSnapshot(256, 1024), Policy{})
	hardeningRequireError(t, err, "policy.refused", reasonGraphLimitExceeded)
	if !reflect.DeepEqual(overSel, Selection{}) {
		t.Fatalf("over-output selection returned: %#v", overSel)
	}
}

func hardeningProvenanceOverSnapshot() Snapshot {
	// 64 distinct all-'*' patterns of lengths 32..63 and 65..96: 64 patterns,
	// 4096 total bytes, each compiled to a single star atom. Every package
	// matches every pattern.
	patterns := make([]string, 0, MaxHoldPatterns)
	total := 0
	add := func(length int) {
		patterns = append(patterns, strings.Repeat("*", length))
		total += length
	}
	for length := 32; length <= 63; length++ {
		add(length)
	}
	for length := 65; length <= 96; length++ {
		add(length)
	}
	if len(patterns) != MaxHoldPatterns || total != MaxHoldTotalPatternBytes {
		panic("provenance fixture pattern shape mismatch")
	}
	pkgCount := MaxProvenanceEntries / MaxHoldPatterns // 4096 packages x 64 matches exactly
	pkgs := make([]Package, pkgCount)
	sync := make([]string, pkgCount)
	for i := range pkgs {
		name := hardeningLongName("h", i)
		pkgs[i] = hardeningPkg(name, ReasonDependency, nil, nil)
		sync[i] = name
	}
	return hardeningSnapshot(pkgs, sync, patterns)
}

// TestBugfixSelectionProvenanceBudgetAbort verifies internal provenance is
// charged to the incremental materialization budget: public orphan output is
// under the cap here while protected hold-pattern provenance exceeds it.
func TestBugfixSelectionProvenanceBudgetAbort(t *testing.T) {
	sel, err := Select(hardeningProvenanceOverSnapshot(), Policy{})
	hardeningRequireError(t, err, "policy.refused", reasonGraphLimitExceeded)
	if !reflect.DeepEqual(sel, Selection{}) {
		t.Fatalf("over-provenance selection returned: %#v", sel)
	}
}
