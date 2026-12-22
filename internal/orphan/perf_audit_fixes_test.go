package orphan

import (
	"fmt"
	"math"
	"reflect"
	"strings"
	"testing"
	"time"

	"pscku/internal/pacparse"
)

func perfAuditPkg(name string, reason InstallReason, deps []Dependency, opts []OptionalDependency, provs []Provision) Package {
	if deps == nil {
		deps = []Dependency{}
	}
	if opts == nil {
		opts = []OptionalDependency{}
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
		OptionalDeps: opts,
		Provides:     provs,
		BackupFiles:  []BackupFile{},
	}
}

func perfAuditSnapshot(pkgs []Package, syncNames, hold []string) Snapshot {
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

func perfAuditSource(records []pacparse.InfoRecord, hold []string) SnapshotSource {
	return SnapshotSource{
		Records:           records,
		SyncNames:         []string{},
		Repositories:      []string{"core"},
		HoldPkg:           hold,
		Architecture:      []string{"x86_64"},
		DBPath:            "/var/lib/pacman",
		ConfigFingerprint: "sha256:cfg",
		RootFingerprint:   "sha256:root",
	}
}

func perfAuditRecord(name, version, arch string, depends []string) pacparse.InfoRecord {
	return pacparse.InfoRecord{
		Name:          name,
		Version:       version,
		Architecture:  arch,
		InstallReason: ReasonDependency,
		DependsOn:     depends,
	}
}

func TestPerfAuditNormalizePolicyRejectsCfAndInvalidUTF8(t *testing.T) {
	rawValues := []string{
		"pkg\u202esuffix", // RIGHT-TO-LEFT OVERRIDE (Cf)
		"pkg\u200bsuffix", // ZERO WIDTH SPACE (Cf)
		"pkg\u061csuffix", // ARABIC LETTER MARK (Cf)
		"\ufeffpkg",       // ZERO WIDTH NO-BREAK SPACE / BOM (Cf)
		"pkg\xffsuffix",   // invalid UTF-8
		"\xfe",
	}
	for _, raw := range rawValues {
		_, err := NormalizePolicy(Policy{Keep: []string{"ok", raw}})
		oe := part1RequireOrphanError(t, err, "usage.invalid_argument", reasonInvalidValue)
		if oe.Field != "keep" {
			t.Fatalf("raw %q Field = %q, want keep", raw, oe.Field)
		}
		if oe.Details["option"] != "--keep" || oe.Details["value_index"] != 2 || len(oe.Details) != 2 {
			t.Fatalf("raw %q details = %#v, want option/value_index=2", raw, oe.Details)
		}
	}
}

func TestPerfAuditNormalizePolicyValidationBeforeCaps(t *testing.T) {
	t.Run("malformed_after_occurrence_cap", func(t *testing.T) {
		keep := make([]string, MaxKeepOccurrences+1)
		for i := range keep {
			keep[i] = "a"
		}
		keep[len(keep)-1] = "bad/name"
		_, err := NormalizePolicy(Policy{Keep: keep})
		oe := part1RequireOrphanError(t, err, "usage.invalid_target", reasonInvalidTarget)
		if oe.Field != "keep" || oe.Details["option"] != "--keep" || oe.Details["value_index"] != MaxKeepOccurrences+1 || len(oe.Details) != 2 {
			t.Fatalf("error = %#v", oe)
		}

		keep[len(keep)-1] = "\u202e"
		_, err = NormalizePolicy(Policy{Keep: keep})
		oe = part1RequireOrphanError(t, err, "usage.invalid_argument", reasonInvalidValue)
		if oe.Field != "keep" || oe.Details["option"] != "--keep" || oe.Details["value_index"] != MaxKeepOccurrences+1 {
			t.Fatalf("Cf error = %#v", oe)
		}

		keep[len(keep)-1] = "bad\xff"
		_, err = NormalizePolicy(Policy{Keep: keep})
		oe = part1RequireOrphanError(t, err, "usage.invalid_argument", reasonInvalidValue)
		if oe.Details["value_index"] != MaxKeepOccurrences+1 {
			t.Fatalf("invalid UTF-8 error = %#v", oe)
		}
	})

	t.Run("malformed_after_raw_byte_cap", func(t *testing.T) {
		keep := make([]string, MaxKeepOccurrences)
		for i := 0; i < len(keep)-1; i++ {
			keep[i] = strings.Repeat("a", 65)
		}
		keep[len(keep)-1] = "bad/name"
		_, err := NormalizePolicy(Policy{Keep: keep})
		oe := part1RequireOrphanError(t, err, "usage.invalid_target", reasonInvalidTarget)
		if oe.Field != "keep" || oe.Details["option"] != "--keep" || oe.Details["value_index"] != MaxKeepOccurrences || len(oe.Details) != 2 {
			t.Fatalf("malformed byte-cap ordering error = %#v", oe)
		}

		keep[len(keep)-1] = "ok\u200b"
		_, err = NormalizePolicy(Policy{Keep: keep})
		oe = part1RequireOrphanError(t, err, "usage.invalid_argument", reasonInvalidValue)
		if oe.Details["value_index"] != MaxKeepOccurrences {
			t.Fatalf("Cf byte-cap ordering error = %#v", oe)
		}
	})

	t.Run("malformed_after_distinct_cap", func(t *testing.T) {
		keep := make([]string, MaxKeepEntries+1)
		for i := 0; i < len(keep)-1; i++ {
			keep[i] = fmt.Sprintf("p%03d", i)
		}
		keep[len(keep)-1] = "bad/name"
		_, err := NormalizePolicy(Policy{Keep: keep})
		oe := part1RequireOrphanError(t, err, "usage.invalid_target", reasonInvalidTarget)
		if oe.Details["value_index"] != MaxKeepEntries+1 {
			t.Fatalf("distinct-cap ordering error = %#v", oe)
		}
	})

	t.Run("cap_details_preserved", func(t *testing.T) {
		overOccurrences := make([]string, MaxKeepOccurrences+1)
		for i := range overOccurrences {
			overOccurrences[i] = "a"
		}
		_, err := NormalizePolicy(Policy{Keep: overOccurrences})
		oe := part1RequireOrphanError(t, err, "usage.invalid_argument", reasonTooManyValues)
		if oe.Field != "keep" || len(oe.Details) != 2 || oe.Details["option"] != "--keep" || oe.Details["reason"] != reasonTooManyValues {
			t.Fatalf("occurrence cap details = %#v", oe.Details)
		}

		exactBytes := make([]string, MaxKeepOccurrences)
		for i := range exactBytes {
			exactBytes[i] = strings.Repeat("a", 64)
		}
		if len(exactBytes)*64 != MaxKeepRawBytes {
			t.Fatal("bad raw-byte fixture")
		}
		if _, err := NormalizePolicy(Policy{Keep: exactBytes}); err != nil {
			t.Fatalf("exact raw-byte boundary rejected: %v", err)
		}
		overBytes := make([]string, MaxKeepOccurrences)
		for i := range overBytes {
			overBytes[i] = strings.Repeat("a", 65)
		}
		_, err = NormalizePolicy(Policy{Keep: overBytes})
		oe = part1RequireOrphanError(t, err, "usage.invalid_argument", reasonValueBytesExceeded)
		if oe.Field != "keep" || len(oe.Details) != 2 || oe.Details["option"] != "--keep" || oe.Details["reason"] != reasonValueBytesExceeded {
			t.Fatalf("raw-byte cap details = %#v", oe.Details)
		}

		overDistinct := make([]string, MaxKeepEntries+1)
		for i := range overDistinct {
			overDistinct[i] = fmt.Sprintf("p%03d", i)
		}
		_, err = NormalizePolicy(Policy{Keep: overDistinct})
		oe = part1RequireOrphanError(t, err, "usage.invalid_argument", reasonTooManyValues)
		if oe.Field != "keep" || len(oe.Details) != 2 || oe.Details["option"] != "--keep" || oe.Details["reason"] != reasonTooManyValues {
			t.Fatalf("distinct cap details = %#v", oe.Details)
		}
	})
}

func TestPerfAuditDuplicateMalformedPackageDeterminism(t *testing.T) {
	dup := perfAuditPkg("dupe", ReasonDependency, nil, nil, nil)
	dup2 := perfAuditPkg("dupe", ReasonExplicit, nil, nil, nil)
	bad := perfAuditPkg("aaa", ReasonDependency, nil, nil, nil)
	bad.Version = "" // malformed field sorted before duplicate
	pkgsForward := []Package{bad, dup, dup2}
	pkgsReverse := []Package{dup2, dup, bad}

	for name, pkgs := range map[string][]Package{"forward": pkgsForward, "reverse": pkgsReverse} {
		snap := perfAuditSnapshot(pkgs, []string{"aaa", "dupe", "zzz"}, nil)
		sel, err := Select(snap, Policy{})
		oe := part1RequireOrphanError(t, err, "policy.refused", reasonInstalledMetadataInvalid)
		if oe.Field != "Name" || oe.Subject != "dupe" {
			t.Fatalf("%s Select duplicate error = %#v", name, oe)
		}
		if !reflect.DeepEqual(sel, Selection{}) {
			t.Fatalf("%s Select returned selection", name)
		}
		_, err = SnapshotDigest(snap, Policy{})
		oe = part1RequireOrphanError(t, err, "policy.refused", reasonInstalledMetadataInvalid)
		if oe.Field != "Name" || oe.Subject != "dupe" {
			t.Fatalf("%s Digest duplicate error = %#v", name, oe)
		}
	}

	// Multiple duplicates: the smallest duplicated name wins deterministically.
	za := perfAuditPkg("zzz", ReasonDependency, nil, nil, nil)
	aa := perfAuditPkg("aaa", ReasonDependency, nil, nil, nil)
	malformed := perfAuditPkg("mmm", ReasonDependency, nil, nil, nil)
	malformed.Version = ""
	for name, pkgs := range map[string][]Package{
		"forward": {za, za, malformed, aa, aa},
		"reverse": {aa, aa, malformed, za, za},
	} {
		snap := perfAuditSnapshot(pkgs, []string{"aaa", "mmm", "zzz"}, nil)
		_, err := Select(snap, Policy{})
		oe := part1RequireOrphanError(t, err, "policy.refused", reasonInstalledMetadataInvalid)
		if oe.Field != "Name" || oe.Subject != "aaa" {
			t.Fatalf("%s smallest duplicate Select error = %#v", name, oe)
		}
		_, err = SnapshotDigest(snap, Policy{})
		oe = part1RequireOrphanError(t, err, "policy.refused", reasonInstalledMetadataInvalid)
		if oe.Field != "Name" || oe.Subject != "aaa" {
			t.Fatalf("%s smallest duplicate Digest error = %#v", name, oe)
		}
	}

	// Field validation is deterministic in sorted name order.
	badVersion := perfAuditPkg("zzz", ReasonDependency, nil, nil, nil)
	badVersion.Version = ""
	badArch := perfAuditPkg("aaa", ReasonDependency, nil, nil, nil)
	badArch.Arch = "None"
	for name, pkgs := range map[string][]Package{
		"forward": {badVersion, badArch},
		"reverse": {badArch, badVersion},
	} {
		snap := perfAuditSnapshot(pkgs, []string{"aaa", "zzz"}, nil)
		_, err := Select(snap, Policy{})
		oe := part1RequireOrphanError(t, err, "policy.refused", reasonInstalledMetadataInvalid)
		if oe.Field != "Architecture" || oe.Subject != "aaa" {
			t.Fatalf("%s sorted Select field error = %#v", name, oe)
		}
		_, err = SnapshotDigest(snap, Policy{})
		oe = part1RequireOrphanError(t, err, "policy.refused", reasonInstalledMetadataInvalid)
		if oe.Field != "Architecture" || oe.Subject != "aaa" {
			t.Fatalf("%s sorted Digest field error = %#v", name, oe)
		}
	}
}

func TestPerfAuditSnapshotFromRecordsDeterminism(t *testing.T) {
	t.Run("duplicate_raw_name_before_field_validation", func(t *testing.T) {
		makeRecords := func() []pacparse.InfoRecord {
			return []pacparse.InfoRecord{
				perfAuditRecord("mmm", "", "any", nil), // malformed version
				perfAuditRecord("dup", "", "any", nil), // malformed duplicate name
				perfAuditRecord("dup", "1.0-1", "any", nil),
			}
		}
		compare := func(name string, records []pacparse.InfoRecord) {
			recordsBefore := append([]pacparse.InfoRecord(nil), records...)
			src := perfAuditSource(records, nil)
			_, err := SnapshotFromRecords(src)
			oe := part1RequireOrphanError(t, err, "policy.refused", reasonInstalledMetadataInvalid)
			if oe.Field != "Name" || oe.Subject != "dup" {
				t.Fatalf("%s duplicate raw name error = %#v", name, oe)
			}
			if !reflect.DeepEqual(records, recordsBefore) || !reflect.DeepEqual(src.Records, recordsBefore) {
				t.Fatalf("%s SnapshotFromRecords mutated input records", name)
			}
		}
		forward := makeRecords()
		reverse := append([]pacparse.InfoRecord(nil), forward...)
		for i, j := 0, len(reverse)-1; i < j; i, j = i+1, j-1 {
			reverse[i], reverse[j] = reverse[j], reverse[i]
		}
		compare("forward", forward)
		compare("reverse", reverse)

		// Smallest duplicated raw name wins even with malformed fields present.
		records := []pacparse.InfoRecord{
			perfAuditRecord("zzz", "1.0-1", "any", nil),
			perfAuditRecord("aaa", "1.0-1", "any", nil),
			perfAuditRecord("zzz", "1.0-1", "any", nil),
			perfAuditRecord("mmm", "", "any", nil),
			perfAuditRecord("aaa", "1.0-1", "any", nil),
		}
		_, err := SnapshotFromRecords(perfAuditSource(records, nil))
		oe := part1RequireOrphanError(t, err, "policy.refused", reasonInstalledMetadataInvalid)
		if oe.Field != "Name" || oe.Subject != "aaa" {
			t.Fatalf("smallest duplicate raw name error = %#v", oe)
		}
	})

	t.Run("field_errors_processed_in_raw_name_order", func(t *testing.T) {
		forward := []pacparse.InfoRecord{
			perfAuditRecord("zzz", "", "any", nil),
			perfAuditRecord("aaa", "1.0-1", "None", nil),
		}
		reverse := []pacparse.InfoRecord{forward[1], forward[0]}
		for name, records := range map[string][]pacparse.InfoRecord{"forward": forward, "reverse": reverse} {
			_, err := SnapshotFromRecords(perfAuditSource(records, nil))
			oe := part1RequireOrphanError(t, err, "policy.refused", reasonInstalledMetadataInvalid)
			if oe.Field != "Architecture" || oe.Subject != "aaa" {
				t.Fatalf("%s field-order error = %#v", name, oe)
			}
		}
	})

	t.Run("relation_total_cap", func(t *testing.T) {
		makeRecords := func(extra bool) []pacparse.InfoRecord {
			records := make([]pacparse.InfoRecord, 0, 33)
			for i := 0; i < 32; i++ {
				deps := make([]string, MaxRelationEntriesPerPackage)
				for j := range deps {
					deps[j] = "ghost"
				}
				records = append(records, perfAuditRecord(fmt.Sprintf("r%03d", i), "1.0-1", "any", deps))
			}
			if extra {
				records = append(records, perfAuditRecord("r999", "1.0-1", "any", []string{"ghost"}))
			}
			return records
		}
		records := makeRecords(false)
		recordsBefore := append([]pacparse.InfoRecord(nil), records...)
		snap, err := SnapshotFromRecords(perfAuditSource(records, nil))
		if err != nil {
			t.Fatalf("exact relation cap rejected: %v", err)
		}
		if len(snap.Packages) != 32 {
			t.Fatalf("exact relation packages = %d, want 32", len(snap.Packages))
		}
		if !reflect.DeepEqual(records, recordsBefore) {
			t.Fatal("SnapshotFromRecords mutated records during successful build")
		}
		_, err = SnapshotFromRecords(perfAuditSource(makeRecords(true), nil))
		part1RequireOrphanError(t, err, "policy.refused", reasonGraphLimitExceeded)
	})
}

func TestPerfAuditDigestRelationCap(t *testing.T) {
	makeSnapshot := func(extra bool) Snapshot {
		pkgs := make([]Package, 0, 33)
		deps := make([]Dependency, MaxRelationEntriesPerPackage)
		for j := range deps {
			deps[j] = Dependency{Name: "ghost"}
		}
		for i := 0; i < 32; i++ {
			pkgs = append(pkgs, perfAuditPkg(fmt.Sprintf("r%03d", i), ReasonExplicit, deps, nil, nil))
		}
		if extra {
			pkgs = append(pkgs, perfAuditPkg("r999", ReasonExplicit, []Dependency{{Name: "ghost"}}, nil, nil))
		}
		return perfAuditSnapshot(pkgs, nil, nil)
	}
	if _, err := SnapshotDigest(makeSnapshot(false), Policy{}); err != nil {
		t.Fatalf("digest exact relation cap rejected: %v", err)
	}
	_, err := SnapshotDigest(makeSnapshot(true), Policy{})
	part1RequireOrphanError(t, err, "policy.refused", reasonGraphLimitExceeded)
}

func TestPerfAuditHoldPkgOrderDeterministic(t *testing.T) {
	type patternCase struct {
		name   string
		a, b   []string
		reason string
	}
	cases := []patternCase{
		{"invalid_before_unsupported", []string{"[", "[^a]"}, []string{"[^a]", "["}, reasonInvalidHoldPkgPattern},
		{"unsupported_selected_deterministically", []string{"\\", "[^a]"}, []string{"[^a]", "\\"}, reasonUnsupportedHoldPkgPattern},
	}
	basePkgs := []Package{
		perfAuditPkg("app", ReasonExplicit, nil, nil, nil),
		perfAuditPkg("dep", ReasonDependency, nil, nil, nil),
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			for order, patterns := range map[string][]string{"forward": tc.a, "reverse": tc.b} {
				original := append([]string(nil), patterns...)
				snap := perfAuditSnapshot(clonePerfAuditPackages(basePkgs), []string{"app", "dep"}, patterns)
				_, err := Select(snap, Policy{})
				oe := part1RequireOrphanError(t, err, "config.syntax", tc.reason)
				if oe.Field != "HoldPkg" {
					t.Fatalf("%s Select Field = %q", order, oe.Field)
				}
				if !reflect.DeepEqual(snap.HoldPkg, original) {
					t.Fatalf("%s Select mutated HoldPkg: %v want %v", order, snap.HoldPkg, original)
				}
				_, err = SnapshotDigest(snap, Policy{})
				oe = part1RequireOrphanError(t, err, "config.syntax", tc.reason)
				if oe.Field != "HoldPkg" {
					t.Fatalf("%s Digest Field = %q", order, oe.Field)
				}
				if !reflect.DeepEqual(snap.HoldPkg, original) {
					t.Fatalf("%s Digest mutated HoldPkg: %v want %v", order, snap.HoldPkg, original)
				}
				src := perfAuditSource([]pacparse.InfoRecord{
					perfAuditRecord("app", "1.0-1", "any", nil),
				}, patterns)
				_, err = SnapshotFromRecords(src)
				part1RequireOrphanError(t, err, "config.syntax", tc.reason)
				if !reflect.DeepEqual(src.HoldPkg, original) {
					t.Fatalf("%s SnapshotFromRecords mutated HoldPkg: %v want %v", order, src.HoldPkg, original)
				}
				compiled, err := compileSelectionHoldPatterns(patterns)
				if err == nil || compiled != nil {
					t.Fatalf("%s compileSelectionHoldPatterns = %v, %v", order, compiled, err)
				}
				if !reflect.DeepEqual(patterns, original) {
					t.Fatalf("%s compileSelectionHoldPatterns mutated input", order)
				}
				_, err = normalizeHoldPkg(patterns)
				oe = part1RequireOrphanError(t, err, "config.syntax", tc.reason)
				if !reflect.DeepEqual(patterns, original) {
					t.Fatalf("%s normalizeHoldPkg mutated input", order)
				}
			}
		})
	}
}

func clonePerfAuditPackages(pkgs []Package) []Package {
	out := make([]Package, len(pkgs))
	for i, pkg := range pkgs {
		out[i] = pkg
		out[i].Depends = append([]Dependency(nil), pkg.Depends...)
		out[i].OptionalDeps = append([]OptionalDependency(nil), pkg.OptionalDeps...)
		out[i].Provides = append([]Provision(nil), pkg.Provides...)
		out[i].BackupFiles = append([]BackupFile(nil), pkg.BackupFiles...)
	}
	return out
}

func TestPerfAuditSatisfierCacheDuplicateDependencyFast(t *testing.T) {
	const (
		dependers  = 16
		depsPerPkg = MaxRelationEntriesPerPackage
		providers  = 16368
	)
	deps := make([]Dependency, depsPerPkg)
	for i := range deps {
		deps[i] = Dependency{Name: "virt"}
	}
	pkgs := make([]Package, 0, dependers+providers)
	syncNames := make([]string, 0, dependers+providers)
	for i := 0; i < dependers; i++ {
		name := fmt.Sprintf("d%02d", i)
		pkgs = append(pkgs, perfAuditPkg(name, ReasonExplicit, deps, nil, nil))
		syncNames = append(syncNames, name)
	}
	for i := 0; i < providers; i++ {
		name := fmt.Sprintf("p%05d", i)
		pkgs = append(pkgs, perfAuditPkg(name, ReasonDependency, nil, nil, []Provision{{Name: "virt"}}))
		syncNames = append(syncNames, name)
	}
	snap := perfAuditSnapshot(pkgs, syncNames, nil)
	if len(snap.Packages) != MaxInstalledPackages {
		t.Fatalf("fixture packages = %d, want %d", len(snap.Packages), MaxInstalledPackages)
	}

	start := time.Now()
	sel, err := Select(snap, Policy{})
	elapsed := time.Since(start)
	if err != nil {
		t.Fatalf("cached duplicate dependency fixture failed: %v", err)
	}
	if len(sel.Candidates) != 0 || len(sel.Protected) != dependers+providers {
		t.Fatalf("selection candidates=%d protected=%d", len(sel.Candidates), len(sel.Protected))
	}
	provider := mustFindProtected(t, sel, "p00000")
	if len(provider.RequiredBy) != dependers {
		t.Fatalf("provider required_by = %d, want %d", len(provider.RequiredBy), dependers)
	}
	wantRequiredBy := make([]string, dependers)
	for i := range wantRequiredBy {
		wantRequiredBy[i] = fmt.Sprintf("d%02d", i)
	}
	if !reflect.DeepEqual(provider.RequiredBy, wantRequiredBy) {
		t.Fatalf("provider required_by = %v, want %v", provider.RequiredBy, wantRequiredBy)
	}
	if elapsed >= 2*time.Second {
		t.Fatalf("cached duplicate dependency fixture took %s, want < 2s", elapsed)
	}

	// Repeated selection must remain deterministic (including digests).
	selAgain, err := Select(snap, Policy{})
	if err != nil {
		t.Fatalf("repeated selection failed: %v", err)
	}
	if selAgain.SnapshotDigest != sel.SnapshotDigest || !reflect.DeepEqual(selAgain.Output(), sel.Output()) {
		t.Fatal("repeated selection changed output or digest")
	}
}

func TestPerfAuditDependencyMatchWorkCapFailsClosed(t *testing.T) {
	const providers = 16382
	// 4097 unique dependency keys x 16382 providers exceeds
	// MaxDependencyMatchWork (4096 x 16382 = 67,100,672 <= 67,108,864).
	pkgs := make([]Package, 0, MaxInstalledPackages)
	syncNames := make([]string, 0, MaxInstalledPackages)
	for i := 0; i < providers; i++ {
		name := fmt.Sprintf("p%05d", i)
		pkgs = append(pkgs, perfAuditPkg(name, ReasonDependency, nil, nil, []Provision{{Name: "virt"}}))
		syncNames = append(syncNames, name)
	}
	firstDeps := make([]Dependency, MaxRelationEntriesPerPackage)
	for i := range firstDeps {
		firstDeps[i] = Dependency{Name: "virt", Constraint: fmt.Sprintf(">=%d", i)}
	}
	pkgs = append(pkgs, perfAuditPkg("d0000", ReasonExplicit, firstDeps, nil, nil))
	syncNames = append(syncNames, "d0000")
	pkgs = append(pkgs, perfAuditPkg("d0001", ReasonExplicit, []Dependency{{Name: "virt", Constraint: fmt.Sprintf(">=%d", MaxRelationEntriesPerPackage)}}, nil, nil))
	syncNames = append(syncNames, "d0001")
	snap := perfAuditSnapshot(pkgs, syncNames, nil)
	if len(snap.Packages) != MaxInstalledPackages {
		t.Fatalf("fixture packages = %d, want %d", len(snap.Packages), MaxInstalledPackages)
	}

	start := time.Now()
	sel, err := Select(snap, Policy{})
	elapsed := time.Since(start)
	part1RequireOrphanError(t, err, "policy.refused", reasonGraphLimitExceeded)
	if !reflect.DeepEqual(sel, Selection{}) {
		t.Fatalf("over dependency work cap returned selection: %#v", sel)
	}
	if elapsed >= 2*time.Second {
		t.Fatalf("over dependency work cap took %s, want < 2s", elapsed)
	}
}

func TestPerfAuditDependencyMatchBudgetBoundaryAndOverflow(t *testing.T) {
	b := dependencyMatchBudget{limit: 10}
	if !b.add(4) || !b.add(4) || !b.add(2) {
		t.Fatalf("boundary additions rejected: %#v", b)
	}
	if b.used != 10 {
		t.Fatalf("used = %d, want 10", b.used)
	}
	if b.add(1) || b.used != 10 {
		t.Fatalf("over-boundary addition accepted: %#v", b)
	}
	if !b.add(0) || b.used != 10 {
		t.Fatalf("zero addition failed: %#v", b)
	}
	if b.add(-1) || b.used != 10 {
		t.Fatalf("negative addition accepted: %#v", b)
	}

	exact := newDependencyMatchBudget()
	if exact.limit != int64(MaxDependencyMatchWork) {
		t.Fatalf("default budget limit = %d", exact.limit)
	}
	if !exact.add(int64(MaxDependencyMatchWork)) || exact.used != int64(MaxDependencyMatchWork) {
		t.Fatalf("exact MaxDependencyMatchWork rejected: %#v", exact)
	}
	if exact.add(1) || exact.used != int64(MaxDependencyMatchWork) {
		t.Fatalf("over MaxDependencyMatchWork accepted: %#v", exact)
	}

	overflow := dependencyMatchBudget{limit: math.MaxInt64, used: math.MaxInt64 - 3}
	if !overflow.add(3) || overflow.used != math.MaxInt64 {
		t.Fatalf("max-int boundary rejected: %#v", overflow)
	}
	if overflow.add(1) || overflow.used != math.MaxInt64 {
		t.Fatalf("max-int overflow accepted: %#v", overflow)
	}
	huge := dependencyMatchBudget{limit: math.MaxInt64, used: 5}
	if huge.add(math.MaxInt64) || huge.used != 5 {
		t.Fatalf("huge delta overflow accepted: %#v", huge)
	}
	negLimit := dependencyMatchBudget{limit: -1}
	if negLimit.add(0) {
		t.Fatalf("negative limit accepted: %#v", negLimit)
	}
}
