package orphan

import (
	"reflect"
	"strings"
	"testing"

	"pscku/internal/pacparse"
)

func TestPackageFromInfoValidMappings(t *testing.T) {
	rec := pacparse.InfoRecord{
		Name:          "app",
		Version:       "1:2.3.4-5",
		Architecture:  "x86_64",
		InstallReason: ReasonExplicit,
		DependsOn:     []string{"lib>=2", "plain"},
		OptionalDeps:  []string{"opt>=1: optional feature [installed]", "tool [installed: 2.0]"},
		Provides:      []string{"app=1:2.3.4-5", "virt=2.1"},
		BackupFiles:   []string{"/etc/app.conf [modified]", "/usr/bin/app [unreadable]"},
	}
	pkg, err := PackageFromInfo(rec)
	part1RequireNoError(t, err)
	if pkg.Name != "app" || pkg.Version != "1:2.3.4-5" || pkg.Arch != "x86_64" || pkg.Reason != ReasonExplicit {
		t.Fatalf("pkg scalar fields = %#v", pkg)
	}
	wantDepends := []Dependency{{Name: "lib", Constraint: ">=2"}, {Name: "plain"}}
	if !reflect.DeepEqual(pkg.Depends, wantDepends) {
		t.Fatalf("Depends = %#v, want %#v", pkg.Depends, wantDepends)
	}
	wantOptional := []OptionalDependency{
		{Name: "opt", Constraint: ">=1", Description: "optional feature"},
		{Name: "tool"},
	}
	if !reflect.DeepEqual(pkg.OptionalDeps, wantOptional) {
		t.Fatalf("OptionalDeps = %#v, want %#v", pkg.OptionalDeps, wantOptional)
	}
	wantProvides := []Provision{{Name: "app", Version: "1:2.3.4-5"}, {Name: "virt", Version: "2.1"}}
	if !reflect.DeepEqual(pkg.Provides, wantProvides) {
		t.Fatalf("Provides = %#v, want %#v", pkg.Provides, wantProvides)
	}
	wantBackups := []BackupFile{{Path: "/etc/app.conf", State: "modified"}, {Path: "/usr/bin/app", State: "unreadable"}}
	if !reflect.DeepEqual(pkg.BackupFiles, wantBackups) {
		t.Fatalf("BackupFiles = %#v, want %#v", pkg.BackupFiles, wantBackups)
	}
}

func TestPackageFromInfoAllBackupStates(t *testing.T) {
	for _, state := range []string{"modified", "unmodified", "unreadable", "missing"} {
		rec := part1Record("p", "1.0-1", "any", ReasonDependency, nil, nil, nil, []string{"/etc/p.conf [" + state + "]"})
		pkg, err := PackageFromInfo(rec)
		part1RequireNoError(t, err)
		if len(pkg.BackupFiles) != 1 || pkg.BackupFiles[0].Path != "/etc/p.conf" || pkg.BackupFiles[0].State != state {
			t.Fatalf("state %q: BackupFiles = %#v", state, pkg.BackupFiles)
		}
	}
}

func TestPackageFromInfoEmptyListsNonNil(t *testing.T) {
	rec := part1Record("p", "1.0-1", "any", ReasonExplicit, nil, nil, nil, nil)
	pkg, err := PackageFromInfo(rec)
	part1RequireNoError(t, err)
	if pkg.Depends == nil || pkg.OptionalDeps == nil || pkg.Provides == nil || pkg.BackupFiles == nil {
		t.Fatalf("nil list field: %#v", pkg)
	}
	if len(pkg.Depends) != 0 || len(pkg.OptionalDeps) != 0 || len(pkg.Provides) != 0 || len(pkg.BackupFiles) != 0 {
		t.Fatalf("expected empty lists: %#v", pkg)
	}
}

func TestPackageFromInfoReasonMapping(t *testing.T) {
	cases := []struct {
		name string
		rec  pacparse.InfoRecord
		want InstallReason
	}{
		{"typed explicit", pacparse.InfoRecord{Name: "p", Version: "1", Architecture: "any", InstallReason: ReasonExplicit}, ReasonExplicit},
		{"typed dependency", pacparse.InfoRecord{Name: "p", Version: "1", Architecture: "any", InstallReason: ReasonDependency}, ReasonDependency},
		{"typed unknown", pacparse.InfoRecord{Name: "p", Version: "1", Architecture: "any", InstallReason: ReasonUnknown}, ReasonUnknown},
		{"rendered explicit", pacparse.InfoRecord{Name: "p", Version: "1", Architecture: "any", InstallReasonText: "Explicitly installed"}, ReasonExplicit},
		{"rendered dependency", pacparse.InfoRecord{Name: "p", Version: "1", Architecture: "any", InstallReasonText: "Installed as a dependency for another package"}, ReasonDependency},
		{"raw 0 explicit", pacparse.InfoRecord{Name: "p", Version: "1", Architecture: "any", InstallReasonText: "0"}, ReasonExplicit},
		{"raw 1 dependency", pacparse.InfoRecord{Name: "p", Version: "1", Architecture: "any", InstallReasonText: "1"}, ReasonDependency},
		{"raw unknown", pacparse.InfoRecord{Name: "p", Version: "1", Architecture: "any", InstallReasonText: "Unknown"}, ReasonUnknown},
		{"localized unknown", pacparse.InfoRecord{Name: "p", Version: "1", Architecture: "any", InstallReasonText: "Installé comme dépendance"}, ReasonUnknown},
		{"malformed enum", pacparse.InfoRecord{Name: "p", Version: "1", Architecture: "any", InstallReason: InstallReason("weird")}, ReasonUnknown},
		{"missing reason", pacparse.InfoRecord{Name: "p", Version: "1", Architecture: "any"}, ReasonUnknown},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			pkg, err := PackageFromInfo(tc.rec)
			part1RequireNoError(t, err)
			if pkg.Reason != tc.want {
				t.Fatalf("Reason = %q, want %q", pkg.Reason, tc.want)
			}
		})
	}
}

func TestPackageFromInfoRejectsMalformedMetadata(t *testing.T) {
	cases := []struct {
		name  string
		rec   pacparse.InfoRecord
		field string
	}{
		{"empty name", part1Record("", "1", "any", ReasonExplicit, nil, nil, nil, nil), "Name"},
		{"bad name slash", part1Record("bad/name", "1", "any", ReasonExplicit, nil, nil, nil, nil), "Name"},
		{"leading dash name", part1Record("-bad", "1", "any", ReasonExplicit, nil, nil, nil, nil), "Name"},
		{"empty version", part1Record("p", "", "any", ReasonExplicit, nil, nil, nil, nil), "Version"},
		{"bad version", part1Record("p", "1.0!", "any", ReasonExplicit, nil, nil, nil, nil), "Version"},
		{"empty arch", part1Record("p", "1", "", ReasonExplicit, nil, nil, nil, nil), "Architecture"},
		{"None arch", part1Record("p", "1", "None", ReasonExplicit, nil, nil, nil, nil), "Architecture"},
		{"bad arch char", part1Record("p", "1", "x86/64", ReasonExplicit, nil, nil, nil, nil), "Architecture"},
		{"too long arch", part1Record("p", "1", strings.Repeat("a", 65), ReasonExplicit, nil, nil, nil, nil), "Architecture"},
		{"invalid depends", part1Record("p", "1", "any", ReasonExplicit, []string{"lib>="}, nil, nil, nil), "Depends On"},
		{"invalid optional marker", part1Record("p", "1", "any", ReasonExplicit, nil, []string{"opt [installed: "}, nil, nil), "Optional Deps"},
		{"invalid optional version", part1Record("p", "1", "any", ReasonExplicit, nil, []string{"opt>=bad!"}, nil, nil), "Optional Deps"},
		{"invalid provides op", part1Record("p", "1", "any", ReasonExplicit, nil, nil, []string{"virt>=2"}, nil), "Provides"},
		{"invalid provides empty version", part1Record("p", "1", "any", ReasonExplicit, nil, nil, []string{"virt="}, nil), "Provides"},
		{"invalid backup suffix", part1Record("p", "1", "any", ReasonExplicit, nil, nil, nil, []string{"/etc/p.conf"}), "Backup Files"},
		{"unknown backup suffix", part1Record("p", "1", "any", ReasonExplicit, nil, nil, nil, []string{"/etc/p.conf [weird]"}), "Backup Files"},
		{"relative backup path", part1Record("p", "1", "any", ReasonExplicit, nil, nil, nil, []string{"etc/p.conf [modified]"}), "Backup Files"},
		{"unclean backup path", part1Record("p", "1", "any", ReasonExplicit, nil, nil, nil, []string{"/etc/../p.conf [modified]"}), "Backup Files"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := PackageFromInfo(tc.rec)
			oe := part1RequireOrphanError(t, err, "policy.refused", reasonInstalledMetadataInvalid)
			if oe.Field != tc.field {
				t.Fatalf("Field = %q, want %q", oe.Field, tc.field)
			}
			if strings.Contains(err.Error(), "bad/name") || strings.Contains(err.Error(), "/etc/") {
				t.Fatalf("Error() leaked raw input: %q", err.Error())
			}
		})
	}
}

func TestPackageFromInfoFromParseQii(t *testing.T) {
	input := "Name : demo\n" +
		"Version : 1.0-1\n" +
		"Architecture : x86_64\n" +
		"Provides : demo=1.0-1\n" +
		"Depends On : lib>=1\n" +
		"Optional Deps : opt: desc [installed]\n" +
		"Install Reason : Installed as a dependency for another package\n" +
		"Backup Files : /etc/demo.conf [missing]\n"
	records, err := pacparse.ParseQii(input)
	part1RequireNoError(t, err)
	if len(records) != 1 {
		t.Fatalf("records = %d, want 1", len(records))
	}
	pkg, err := PackageFromInfo(records[0])
	part1RequireNoError(t, err)
	if pkg.Name != "demo" || pkg.Reason != ReasonDependency || len(pkg.Provides) != 1 || len(pkg.Depends) != 1 || len(pkg.OptionalDeps) != 1 || len(pkg.BackupFiles) != 1 {
		t.Fatalf("pkg = %#v", pkg)
	}
	if pkg.OptionalDeps[0].Description != "desc" || pkg.BackupFiles[0].State != "missing" {
		t.Fatalf("pkg optional/backup = %#v / %#v", pkg.OptionalDeps, pkg.BackupFiles)
	}
}

func TestSnapshotFromRecordsCanonicalization(t *testing.T) {
	src := part1BaseSource()
	origRecords := append([]pacparse.InfoRecord(nil), src.Records...)
	origSync := append([]string(nil), src.SyncNames...)
	origRepos := append([]string(nil), src.Repositories...)
	origHold := append([]string(nil), src.HoldPkg...)
	origArch := append([]string(nil), src.Architecture...)

	snap, err := SnapshotFromRecords(src)
	part1RequireNoError(t, err)
	if snap.Schema != SchemaSnapshot {
		t.Fatalf("Schema = %q, want %q", snap.Schema, SchemaSnapshot)
	}
	if len(snap.Packages) != 2 || snap.Packages[0].Name != "app" || snap.Packages[1].Name != "lib" {
		t.Fatalf("Packages not sorted by name: %#v", snap.Packages)
	}
	part1RequireSliceEqual(t, "SyncNames", snap.SyncNames, []string{"app", "lib", "zlib"})
	part1RequireSliceEqual(t, "Repositories", snap.Repositories, []string{"extra", "core"})
	part1RequireSliceEqual(t, "HoldPkg", snap.HoldPkg, []string{"bar?", "foo*"})
	part1RequireSliceEqual(t, "Architecture", snap.Architecture, []string{"x86_64", "aarch64"})
	if snap.DBPath != src.DBPath || snap.ConfigFingerprint != src.ConfigFingerprint || snap.RootFingerprint != src.RootFingerprint {
		t.Fatalf("snapshot metadata mismatch: %#v", snap)
	}

	if !reflect.DeepEqual(src.Records, origRecords) || !reflect.DeepEqual(src.SyncNames, origSync) ||
		!reflect.DeepEqual(src.Repositories, origRepos) || !reflect.DeepEqual(src.HoldPkg, origHold) ||
		!reflect.DeepEqual(src.Architecture, origArch) {
		t.Fatal("SnapshotFromRecords mutated SnapshotSource")
	}
}

func TestSnapshotFromRecordsPreservesPackageRelationOrder(t *testing.T) {
	src := part1BaseSource()
	src.Records = []pacparse.InfoRecord{
		part1Record("p", "1.0-1", "any", ReasonDependency,
			[]string{"z>=1", "a"}, []string{"zopt: z", "aopt: a"},
			[]string{"zvirt=1", "avirt"}, []string{"/etc/z [modified]", "/etc/a [unmodified]"}),
	}
	snap, err := SnapshotFromRecords(src)
	part1RequireNoError(t, err)
	pkg := snap.Packages[0]
	if got, want := []string{pkg.Depends[0].Name, pkg.Depends[1].Name}, []string{"z", "a"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("Depends order = %v, want %v", got, want)
	}
	if got, want := []string{pkg.OptionalDeps[0].Name, pkg.OptionalDeps[1].Name}, []string{"zopt", "aopt"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("OptionalDeps order = %v, want %v", got, want)
	}
	if got, want := []string{pkg.Provides[0].Name, pkg.Provides[1].Name}, []string{"zvirt", "avirt"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("Provides order = %v, want %v", got, want)
	}
	if got, want := []string{pkg.BackupFiles[0].Path, pkg.BackupFiles[1].Path}, []string{"/etc/z", "/etc/a"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("BackupFiles order = %v, want %v", got, want)
	}
}

func TestSnapshotFromRecordsEmptyInputsNonNil(t *testing.T) {
	src := SnapshotSource{
		Records:           []pacparse.InfoRecord{},
		SyncNames:         nil,
		Repositories:      []string{"core"},
		HoldPkg:           nil,
		Architecture:      []string{"x86_64"},
		DBPath:            "/var/lib/pacman",
		ConfigFingerprint: "cfg",
		RootFingerprint:   "root",
	}
	snap, err := SnapshotFromRecords(src)
	part1RequireNoError(t, err)
	if snap.Packages == nil || snap.SyncNames == nil || snap.Repositories == nil || snap.HoldPkg == nil || snap.Architecture == nil {
		t.Fatalf("nil snapshot list: %#v", snap)
	}
	if len(snap.Packages) != 0 || len(snap.SyncNames) != 0 || len(snap.HoldPkg) != 0 {
		t.Fatalf("expected empty lists: %#v", snap)
	}
}

func TestSnapshotFromRecordsFailClosed(t *testing.T) {
	validRec := part1Record("p", "1.0-1", "any", ReasonDependency, nil, nil, nil, nil)
	withRecords := func(recs ...pacparse.InfoRecord) SnapshotSource {
		s := part1BaseSource()
		s.Records = recs
		return s
	}

	dup := withRecords(validRec, validRec)
	_, err := SnapshotFromRecords(dup)
	oe := part1RequireOrphanError(t, err, "policy.refused", reasonInstalledMetadataInvalid)
	if oe.Field != "Name" || oe.Subject != "p" {
		t.Fatalf("duplicate package error = %#v", oe)
	}

	badRec := withRecords(part1Record("p", "1.0-1", "None", ReasonDependency, nil, nil, nil, nil))
	_, err = SnapshotFromRecords(badRec)
	part1RequireOrphanError(t, err, "policy.refused", reasonInstalledMetadataInvalid)

	overPackages := make([]pacparse.InfoRecord, MaxInstalledPackages+1)
	for i := range overPackages {
		overPackages[i] = pacparse.InfoRecord{Name: "p", Version: "1", Architecture: "any", InstallReason: ReasonDependency}
	}
	_, err = SnapshotFromRecords(withRecords(overPackages...))
	part1RequireOrphanError(t, err, "policy.refused", reasonGraphLimitExceeded)

	syncCases := []SnapshotSource{}
	badSync := part1BaseSource()
	badSync.SyncNames = []string{"bad/name"}
	syncCases = append(syncCases, badSync)
	emptySyncName := part1BaseSource()
	emptySyncName.SyncNames = []string{""}
	syncCases = append(syncCases, emptySyncName)
	overSync := part1BaseSource()
	overSync.SyncNames = make([]string, pacparse.MaxNameListRecords+1)
	for i := range overSync.SyncNames {
		overSync.SyncNames[i] = "p"
	}
	syncCases = append(syncCases, overSync)
	for i, tc := range syncCases {
		_, err := SnapshotFromRecords(tc)
		if err == nil {
			t.Fatalf("sync case %d succeeded", i)
		}
		oe := part1RequireOrphanError(t, err, "policy.refused", reasonInstalledMetadataInvalid)
		if oe.Field != "sync_names" {
			t.Fatalf("sync case %d field = %q", i, oe.Field)
		}
	}

	badHoldUnsupported := part1BaseSource()
	badHoldUnsupported.HoldPkg = []string{"[^a]"}
	_, err = SnapshotFromRecords(badHoldUnsupported)
	part1RequireOrphanError(t, err, "config.syntax", reasonUnsupportedHoldPkgPattern)

	badHoldInvalid := part1BaseSource()
	badHoldInvalid.HoldPkg = []string{"["}
	_, err = SnapshotFromRecords(badHoldInvalid)
	part1RequireOrphanError(t, err, "config.syntax", reasonInvalidHoldPkgPattern)

	badHoldCount := part1BaseSource()
	badHoldCount.HoldPkg = make([]string, MaxHoldPatterns+1)
	for i := range badHoldCount.HoldPkg {
		badHoldCount.HoldPkg[i] = "a"
	}
	_, err = SnapshotFromRecords(badHoldCount)
	part1RequireOrphanError(t, err, "config.syntax", reasonInvalidHoldPkgPattern)

	badHoldBytes := part1BaseSource()
	badHoldBytes.HoldPkg = []string{strings.Repeat("a", MaxHoldPatternBytes), strings.Repeat("b", MaxHoldPatternBytes), strings.Repeat("c", MaxHoldPatternBytes), strings.Repeat("d", MaxHoldPatternBytes), strings.Repeat("e", MaxHoldPatternBytes), strings.Repeat("f", MaxHoldPatternBytes), strings.Repeat("g", MaxHoldPatternBytes), strings.Repeat("h", MaxHoldPatternBytes), strings.Repeat("i", MaxHoldPatternBytes), strings.Repeat("j", MaxHoldPatternBytes), strings.Repeat("k", MaxHoldPatternBytes), strings.Repeat("l", MaxHoldPatternBytes), strings.Repeat("m", MaxHoldPatternBytes), strings.Repeat("n", MaxHoldPatternBytes), strings.Repeat("o", MaxHoldPatternBytes), strings.Repeat("p", MaxHoldPatternBytes), "x"}
	_, err = SnapshotFromRecords(badHoldBytes)
	part1RequireOrphanError(t, err, "config.syntax", reasonInvalidHoldPkgPattern)

	badHoldNonASCII := part1BaseSource()
	badHoldNonASCII.HoldPkg = []string{"café"}
	_, err = SnapshotFromRecords(badHoldNonASCII)
	part1RequireOrphanError(t, err, "config.syntax", reasonInvalidHoldPkgPattern)

	metaCases := []struct {
		name string
		mut  func(*SnapshotSource)
	}{
		{"empty repositories", func(s *SnapshotSource) { s.Repositories = nil }},
		{"invalid repository", func(s *SnapshotSource) { s.Repositories = []string{"bad/repo"} }},
		{"duplicate repository", func(s *SnapshotSource) { s.Repositories = []string{"core", "core"} }},
		{"empty architecture", func(s *SnapshotSource) { s.Architecture = nil }},
		{"invalid architecture", func(s *SnapshotSource) { s.Architecture = []string{"None"} }},
		{"empty dbpath", func(s *SnapshotSource) { s.DBPath = "" }},
		{"relative dbpath", func(s *SnapshotSource) { s.DBPath = "var/lib/pacman" }},
		{"unclean dbpath", func(s *SnapshotSource) { s.DBPath = "/var/lib/../lib/pacman" }},
		{"control dbpath", func(s *SnapshotSource) { s.DBPath = "/var/lib/\x00pacman" }},
		{"empty config fingerprint", func(s *SnapshotSource) { s.ConfigFingerprint = "" }},
		{"space config fingerprint", func(s *SnapshotSource) { s.ConfigFingerprint = "sha256:cfg fp" }},
		{"empty root fingerprint", func(s *SnapshotSource) { s.RootFingerprint = "" }},
		{"control root fingerprint", func(s *SnapshotSource) { s.RootFingerprint = "root\x00" }},
	}
	for _, tc := range metaCases {
		t.Run(tc.name, func(t *testing.T) {
			src := part1BaseSource()
			tc.mut(&src)
			_, err := SnapshotFromRecords(src)
			part1RequireOrphanError(t, err, "policy.refused", reasonInstalledMetadataInvalid)
		})
	}
}

func TestNormalizePolicy(t *testing.T) {
	in := Policy{IncludeForeign: true, IncludeOptional: true, Keep: []string{"b", "a", "b"}}
	origKeep := append([]string(nil), in.Keep...)
	out, err := NormalizePolicy(in)
	part1RequireNoError(t, err)
	if !out.IncludeForeign || !out.IncludeOptional {
		t.Fatalf("flags not copied: %#v", out)
	}
	part1RequireSliceEqual(t, "Keep", out.Keep, []string{"a", "b"})
	if !reflect.DeepEqual(in.Keep, origKeep) {
		t.Fatal("NormalizePolicy mutated input Keep")
	}
	empty, err := NormalizePolicy(Policy{})
	part1RequireNoError(t, err)
	if empty.Keep == nil || len(empty.Keep) != 0 {
		t.Fatalf("nil keep normalization = %#v", empty.Keep)
	}

	invalidCases := []struct {
		name       string
		keep       []string
		wantCode   string
		wantReason string
	}{
		{"empty name", []string{"ok", ""}, "usage.invalid_argument", reasonInvalidValue},
		{"control name", []string{"a\x00b"}, "usage.invalid_argument", reasonInvalidValue},
		{"malformed name", []string{"ok", "bad/name"}, "usage.invalid_target", reasonInvalidTarget},
		{"leading dash", []string{"-pkg"}, "usage.invalid_target", reasonInvalidTarget},
		{"oversize name", []string{strings.Repeat("a", 256)}, "usage.invalid_target", reasonInvalidTarget},
	}
	for _, tc := range invalidCases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := NormalizePolicy(Policy{Keep: tc.keep})
			oe := part1RequireOrphanError(t, err, tc.wantCode, tc.wantReason)
			if oe.Details["option"] != "--keep" {
				t.Fatalf("details = %#v", oe.Details)
			}
			if _, ok := oe.Details["value_index"]; !ok {
				t.Fatalf("missing value_index in details %#v", oe.Details)
			}
		})
	}
}

func TestNormalizePolicyCaps(t *testing.T) {
	// MaxKeepOccurrences boundary with duplicates.
	atOccurrences := make([]string, MaxKeepOccurrences)
	for i := range atOccurrences {
		atOccurrences[i] = "a"
	}
	if _, err := NormalizePolicy(Policy{Keep: atOccurrences}); err != nil {
		t.Fatalf("occurrence cap boundary rejected: %v", err)
	}
	overOccurrences := append(append([]string(nil), atOccurrences...), "a")
	_, err := NormalizePolicy(Policy{Keep: overOccurrences})
	oe := part1RequireOrphanError(t, err, "usage.invalid_argument", reasonTooManyValues)
	if oe.Details["reason"] != reasonTooManyValues || oe.Details["option"] != "--keep" {
		t.Fatalf("details = %#v", oe.Details)
	}

	// MaxKeepRawBytes boundary: 1024 * 64 = 65536 bytes.
	name64 := strings.Repeat("a", 64)
	atBytes := make([]string, MaxKeepOccurrences)
	for i := range atBytes {
		atBytes[i] = name64
	}
	if _, err := NormalizePolicy(Policy{Keep: atBytes}); err != nil {
		t.Fatalf("raw bytes cap boundary rejected: %v", err)
	}
	name65 := strings.Repeat("b", 65)
	overBytes := make([]string, MaxKeepOccurrences)
	for i := range overBytes {
		overBytes[i] = name65
	}
	_, err = NormalizePolicy(Policy{Keep: overBytes})
	oe = part1RequireOrphanError(t, err, "usage.invalid_argument", reasonValueBytesExceeded)
	if oe.Details["reason"] != reasonValueBytesExceeded {
		t.Fatalf("details = %#v", oe.Details)
	}

	// MaxKeepEntries boundary after dedup.
	atEntries := make([]string, MaxKeepEntries)
	for i := range atEntries {
		atEntries[i] = "p" + part1Itoa(i)
	}
	if _, err := NormalizePolicy(Policy{Keep: atEntries}); err != nil {
		t.Fatalf("entry cap boundary rejected: %v", err)
	}
	overEntries := append(append([]string(nil), atEntries...), "p"+part1Itoa(MaxKeepEntries))
	_, err = NormalizePolicy(Policy{Keep: overEntries})
	oe = part1RequireOrphanError(t, err, "usage.invalid_argument", reasonTooManyValues)
	if oe.Details["reason"] != reasonTooManyValues {
		t.Fatalf("details = %#v", oe.Details)
	}
}

func part1Itoa(n int) string {
	if n == 0 {
		return "0"
	}
	digits := make([]byte, 0, 6)
	for n > 0 {
		digits = append(digits, byte('0'+n%10))
		n /= 10
	}
	for i, j := 0, len(digits)-1; i < j; i, j = i+1, j-1 {
		digits[i], digits[j] = digits[j], digits[i]
	}
	return string(digits)
}

func TestSelectionOutputAndTargetNames(t *testing.T) {
	sel := Selection{
		IncludeForeign:  true,
		IncludeOptional: true,
		Keep:            nil,
		Candidates: []Candidate{
			{Name: "z", Version: "1", Classification: CategoryCascade, Reason: "dependency"},
			{Name: "a", Version: "2", Classification: CategorySeed, Reason: "dependency", OptionalOf: nil, RequiredBy: nil},
		},
		Protected: []Protected{
			{Name: "p", Version: "3", Reasons: nil, RequiredBy: nil, OptionalOf: nil},
		},
	}
	out := sel.Output()
	if out.Keep == nil || out.Candidates == nil || out.Protected == nil {
		t.Fatalf("Output() has nil top-level arrays: %#v", out)
	}
	if out.Candidates[0].OptionalOf == nil || out.Candidates[0].RequiredBy == nil {
		t.Fatalf("Output() candidate has nil arrays: %#v", out.Candidates[0])
	}
	if out.Protected[0].Reasons == nil || out.Protected[0].RequiredBy == nil || out.Protected[0].OptionalOf == nil {
		t.Fatalf("Output() protected has nil arrays: %#v", out.Protected[0])
	}
	if out.Candidates[0].Name != "z" || out.Candidates[1].Name != "a" {
		t.Fatalf("Output() changed order: %#v", out.Candidates)
	}
	out.Candidates[0].Name = "mutated"
	if sel.Candidates[0].Name != "z" {
		t.Fatal("Output() did not copy candidates")
	}
	gotTargets := sel.TargetNames()
	wantTargets := []string{"a", "z"}
	if !reflect.DeepEqual(gotTargets, wantTargets) {
		t.Fatalf("TargetNames() = %#v, want %#v", gotTargets, wantTargets)
	}
	empty := Selection{}.TargetNames()
	if empty == nil || len(empty) != 0 {
		t.Fatalf("empty TargetNames() = %#v", empty)
	}
}
