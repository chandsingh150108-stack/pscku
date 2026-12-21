package orphan

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"reflect"
	"strings"
	"testing"
)

func part1ClonePolicy(p Policy) Policy {
	return Policy{
		IncludeForeign:  p.IncludeForeign,
		IncludeOptional: p.IncludeOptional,
		Keep:            append([]string(nil), p.Keep...),
	}
}

func part1ClonePackage(pkg Package) Package {
	out := pkg
	out.Depends = append([]Dependency(nil), pkg.Depends...)
	out.OptionalDeps = append([]OptionalDependency(nil), pkg.OptionalDeps...)
	out.Provides = append([]Provision(nil), pkg.Provides...)
	out.BackupFiles = append([]BackupFile(nil), pkg.BackupFiles...)
	return out
}

func part1CloneSnapshot(s Snapshot) Snapshot {
	out := s
	out.Packages = make([]Package, 0, len(s.Packages))
	for _, pkg := range s.Packages {
		out.Packages = append(out.Packages, part1ClonePackage(pkg))
	}
	out.SyncNames = append([]string(nil), s.SyncNames...)
	out.Repositories = append([]string(nil), s.Repositories...)
	out.HoldPkg = append([]string(nil), s.HoldPkg...)
	out.Architecture = append([]string(nil), s.Architecture...)
	return out
}

func part1RequireDigestShape(t *testing.T, name, digest string) {
	t.Helper()
	if !strings.HasPrefix(digest, "sha256:") {
		t.Fatalf("%s = %q, want sha256 prefix", name, digest)
	}
	if len(digest) != 71 {
		t.Fatalf("%s length = %d, want 71", name, len(digest))
	}
	for i := 7; i < len(digest); i++ {
		c := digest[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			t.Fatalf("%s has non-lowercase-hex byte %q: %q", name, c, digest)
		}
	}
}

func TestSnapshotDigestCanonicalDocumentAndDomain(t *testing.T) {
	snap := part1BaseSnapshot(t)
	policy := Policy{IncludeForeign: true, Keep: []string{"b", "a", "b"}}

	digest, err := SnapshotDigest(snap, policy)
	part1RequireNoError(t, err)
	part1RequireDigestShape(t, "SnapshotDigest", digest)

	pf, err := PolicyFingerprint(policy)
	part1RequireNoError(t, err)
	part1RequireDigestShape(t, "PolicyFingerprint", pf)
	if digest == pf {
		t.Fatal("snapshot digest equals policy fingerprint")
	}

	// Independently construct the expected canonical document and verify the
	// digest is SHA-256 over exact json.Marshal bytes including domain/schema.
	expected := canonicalSnapshotDocument{
		Domain: DomainDigest,
		Schema: SchemaSnapshot,
		Packages: []canonicalSnapshotPackage{
			{
				Name:         "app",
				Version:      "2.0-1",
				Arch:         "x86_64",
				Reason:       ReasonExplicit,
				Depends:      []Dependency{{Name: "lib", Constraint: ">=1"}},
				OptionalDeps: []OptionalDependency{{Name: "opt"}},
				Provides:     []Provision{{Name: "app", Version: "2.0-1"}},
			},
			{
				Name:         "lib",
				Version:      "1.0-1",
				Arch:         "x86_64",
				Reason:       ReasonDependency,
				Depends:      []Dependency{{Name: "dep", Constraint: ">=1"}},
				OptionalDeps: []OptionalDependency{{Name: "feat", Description: "desc"}},
				Provides:     []Provision{{Name: "virt", Version: "2.0"}},
			},
		},
		SyncNames:         []string{"app", "lib", "zlib"},
		Repositories:      []string{"extra", "core"},
		HoldPkg:           []string{"bar?", "foo*"},
		Architecture:      []string{"x86_64", "aarch64"},
		DBPath:            "/var/lib/pacman",
		ConfigFingerprint: "sha256:cfg",
		RootFingerprint:   "sha256:root",
		Policy: canonicalPolicyDocument{
			IncludeForeign: true,
			Keep:           []string{"a", "b"},
		},
	}
	raw, err := json.Marshal(expected)
	part1RequireNoError(t, err)
	text := string(raw)
	for _, token := range []string{
		`"domain":"pscku.orphan.digest.v1"`,
		`"schema":"pscku.orphan.snapshot.v1"`,
		`"db_path":"/var/lib/pacman"`,
		`"policy":{"include_foreign":true`,
	} {
		if !strings.Contains(text, token) {
			t.Fatalf("canonical snapshot JSON missing %s: %s", token, text)
		}
	}
	if strings.Contains(text, "backup") {
		t.Fatalf("canonical snapshot JSON unexpectedly contains backup data: %s", text)
	}
	sum := sha256.Sum256(raw)
	if want := "sha256:" + hex.EncodeToString(sum[:]); digest != want {
		t.Fatalf("SnapshotDigest = %s, want %s", digest, want)
	}

	expectedPolicy := canonicalPolicyFingerprintDocument{
		Domain:          DomainDigest,
		Schema:          SchemaPolicy,
		IncludeForeign:  true,
		IncludeOptional: false,
		Keep:            []string{"a", "b"},
	}
	praw, err := json.Marshal(expectedPolicy)
	part1RequireNoError(t, err)
	if !strings.Contains(string(praw), `"domain":"pscku.orphan.digest.v1"`) || !strings.Contains(string(praw), `"schema":"pscku.orphan.policy.v1"`) {
		t.Fatalf("canonical policy JSON missing domain/schema: %s", praw)
	}
	psum := sha256.Sum256(praw)
	if want := "sha256:" + hex.EncodeToString(psum[:]); pf != want {
		t.Fatalf("PolicyFingerprint = %s, want %s", pf, want)
	}
}

func TestDigestStabilityAcrossOrderAndBackupState(t *testing.T) {
	base := part1BaseSnapshot(t)
	basePolicy := Policy{IncludeForeign: false, IncludeOptional: true, Keep: []string{"b", "a", "b"}}
	baseDigest, err := SnapshotDigest(base, basePolicy)
	part1RequireNoError(t, err)
	baseFP, err := PolicyFingerprint(basePolicy)
	part1RequireNoError(t, err)

	// Reorder packages and package relation slices; change backup-only data.
	permuted := part1CloneSnapshot(base)
	permuted.Packages[0], permuted.Packages[1] = permuted.Packages[1], permuted.Packages[0]
	for i := range permuted.Packages {
		pkg := &permuted.Packages[i]
		part1ReverseDependencies(pkg.Depends)
		part1ReverseOptional(pkg.OptionalDeps)
		part1ReverseProvisions(pkg.Provides)
		// Backup metadata changes must not affect the digest.
		pkg.BackupFiles = []BackupFile{{Path: "/etc/other.conf", State: "unmodified"}}
	}
	permuted.SyncNames = []string{"zlib", "zlib", "lib", "app"}
	permuted.HoldPkg = []string{"foo*", "bar?", "foo*"}
	permuted.Repositories = []string{"extra", "core"}
	permuted.Architecture = []string{"x86_64", "aarch64"}
	permutedPolicy := Policy{IncludeForeign: false, IncludeOptional: true, Keep: []string{"a", "b", "a"}}

	gotDigest, err := SnapshotDigest(permuted, permutedPolicy)
	part1RequireNoError(t, err)
	if gotDigest != baseDigest {
		t.Fatalf("permuted digest = %s, want %s", gotDigest, baseDigest)
	}
	gotFP, err := PolicyFingerprint(permutedPolicy)
	part1RequireNoError(t, err)
	if gotFP != baseFP {
		t.Fatalf("permuted policy fingerprint = %s, want %s", gotFP, baseFP)
	}

	// Repeated calls are stable.
	again, err := SnapshotDigest(base, basePolicy)
	part1RequireNoError(t, err)
	if again != baseDigest {
		t.Fatalf("repeated digest = %s, want %s", again, baseDigest)
	}
}

func part1ReverseDependencies(in []Dependency) {
	for i, j := 0, len(in)-1; i < j; i, j = i+1, j-1 {
		in[i], in[j] = in[j], in[i]
	}
}

func part1ReverseOptional(in []OptionalDependency) {
	for i, j := 0, len(in)-1; i < j; i, j = i+1, j-1 {
		in[i], in[j] = in[j], in[i]
	}
}

func part1ReverseProvisions(in []Provision) {
	for i, j := 0, len(in)-1; i < j; i, j = i+1, j-1 {
		in[i], in[j] = in[j], in[i]
	}
}

func TestDigestChangeSensitivity(t *testing.T) {
	base := part1BaseSnapshot(t)
	basePolicy := Policy{Keep: []string{"app"}}
	baseDigest, err := SnapshotDigest(base, basePolicy)
	part1RequireNoError(t, err)
	baseFP, err := PolicyFingerprint(basePolicy)
	part1RequireNoError(t, err)

	snapshotMutations := []struct {
		name string
		mut  func(*Snapshot, *Policy)
	}{
		{"version", func(s *Snapshot, p *Policy) { s.Packages[0].Version = "9.9-9" }},
		{"arch", func(s *Snapshot, p *Policy) { s.Packages[0].Arch = "aarch64" }},
		{"reason", func(s *Snapshot, p *Policy) { s.Packages[0].Reason = ReasonDependency }},
		{"add package", func(s *Snapshot, p *Policy) {
			s.Packages = append(s.Packages, part1ClonePackage(s.Packages[0]))
			s.Packages[len(s.Packages)-1].Name = "newpkg"
		}},
		{"remove package", func(s *Snapshot, p *Policy) { s.Packages = s.Packages[:1] }},
		{"depends", func(s *Snapshot, p *Policy) {
			s.Packages[0].Depends = append(s.Packages[0].Depends, Dependency{Name: "extra"})
		}},
		{"depends constraint", func(s *Snapshot, p *Policy) { s.Packages[0].Depends[0].Constraint = ">=9" }},
		{"optional deps", func(s *Snapshot, p *Policy) {
			s.Packages[0].OptionalDeps = append(s.Packages[0].OptionalDeps, OptionalDependency{Name: "opt2"})
		}},
		{"optional description", func(s *Snapshot, p *Policy) { s.Packages[0].OptionalDeps[0].Description = "changed" }},
		{"provides", func(s *Snapshot, p *Policy) {
			s.Packages[0].Provides = append(s.Packages[0].Provides, Provision{Name: "more", Version: "1"})
		}},
		{"sync add", func(s *Snapshot, p *Policy) { s.SyncNames = append(s.SyncNames, "new") }},
		{"sync remove", func(s *Snapshot, p *Policy) { s.SyncNames = s.SyncNames[:1] }},
		{"repo order", func(s *Snapshot, p *Policy) {
			s.Repositories[0], s.Repositories[1] = s.Repositories[1], s.Repositories[0]
		}},
		{"repo change", func(s *Snapshot, p *Policy) { s.Repositories[0] = "community" }},
		{"holdpkg", func(s *Snapshot, p *Policy) { s.HoldPkg = append(s.HoldPkg, "baz*") }},
		{"architecture", func(s *Snapshot, p *Policy) { s.Architecture = []string{"x86_64"} }},
		{"dbpath", func(s *Snapshot, p *Policy) { s.DBPath = "/var/lib/pacman2" }},
		{"config fingerprint", func(s *Snapshot, p *Policy) { s.ConfigFingerprint = "sha256:cfg2" }},
		{"root fingerprint", func(s *Snapshot, p *Policy) { s.RootFingerprint = "sha256:root2" }},
		{"include foreign", func(s *Snapshot, p *Policy) { p.IncludeForeign = true }},
		{"include optional", func(s *Snapshot, p *Policy) { p.IncludeOptional = true }},
		{"keep add", func(s *Snapshot, p *Policy) { p.Keep = []string{"app", "lib"} }},
		{"keep remove", func(s *Snapshot, p *Policy) { p.Keep = nil }},
	}
	for _, tc := range snapshotMutations {
		t.Run(tc.name, func(t *testing.T) {
			snap := part1CloneSnapshot(base)
			policy := part1ClonePolicy(basePolicy)
			tc.mut(&snap, &policy)
			got, err := SnapshotDigest(snap, policy)
			part1RequireNoError(t, err)
			if got == baseDigest {
				t.Fatalf("%s mutation did not change snapshot digest %s", tc.name, got)
			}
		})
	}

	policyMutations := []struct {
		name string
		mut  func(*Policy)
	}{
		{"include foreign", func(p *Policy) { p.IncludeForeign = true }},
		{"include optional", func(p *Policy) { p.IncludeOptional = true }},
		{"keep add", func(p *Policy) { p.Keep = []string{"app", "lib"} }},
		{"keep remove", func(p *Policy) { p.Keep = nil }},
	}
	for _, tc := range policyMutations {
		t.Run("policy "+tc.name, func(t *testing.T) {
			policy := part1ClonePolicy(basePolicy)
			tc.mut(&policy)
			got, err := PolicyFingerprint(policy)
			part1RequireNoError(t, err)
			if got == baseFP {
				t.Fatalf("policy %s did not change fingerprint %s", tc.name, got)
			}
			snapDigest, err := SnapshotDigest(base, policy)
			part1RequireNoError(t, err)
			if snapDigest == baseDigest {
				t.Fatalf("policy %s did not change snapshot digest", tc.name)
			}
		})
	}

	// Snapshot-only mutations must not change the policy fingerprint.
	mutatedSnap := part1CloneSnapshot(base)
	mutatedSnap.Packages[0].Version = "9.9-9"
	mutatedFP, err := PolicyFingerprint(basePolicy)
	part1RequireNoError(t, err)
	if mutatedFP != baseFP {
		t.Fatal("policy fingerprint changed with snapshot-only mutation")
	}
}

func TestDigestExcludesBackupFiles(t *testing.T) {
	base := part1BaseSnapshot(t)
	policy := Policy{Keep: []string{"app"}}
	baseDigest, err := SnapshotDigest(base, policy)
	part1RequireNoError(t, err)

	changed := part1CloneSnapshot(base)
	changed.Packages[0].BackupFiles = []BackupFile{
		{Path: "/etc/other.conf", State: "unmodified"},
		{Path: "/usr/bin/other", State: "missing"},
	}
	got, err := SnapshotDigest(changed, policy)
	part1RequireNoError(t, err)
	if got != baseDigest {
		t.Fatalf("backup-only change altered digest: %s != %s", got, baseDigest)
	}
}

func TestDigestUnsortedPackagesAcceptedAndNormalized(t *testing.T) {
	base := part1BaseSnapshot(t)
	policy := Policy{Keep: []string{"app"}}
	baseDigest, err := SnapshotDigest(base, policy)
	part1RequireNoError(t, err)

	swapped := part1CloneSnapshot(base)
	swapped.Packages[0], swapped.Packages[1] = swapped.Packages[1], swapped.Packages[0]
	got, err := SnapshotDigest(swapped, policy)
	part1RequireNoError(t, err)
	if got != baseDigest {
		t.Fatalf("unsorted packages digest = %s, want %s", got, baseDigest)
	}
}

func TestDigestDoesNotMutateInputs(t *testing.T) {
	snap := part1BaseSnapshot(t)
	// Add non-canonical order/duplicates to detect in-place sorting.
	snap.Packages[0], snap.Packages[1] = snap.Packages[1], snap.Packages[0]
	snap.SyncNames = []string{"zlib", "app", "lib", "app"}
	snap.HoldPkg = []string{"foo*", "bar?", "foo*"}
	policy := Policy{IncludeForeign: true, Keep: []string{"b", "a", "b"}}
	snapBefore := part1CloneSnapshot(snap)
	policyBefore := part1ClonePolicy(policy)

	_, err := SnapshotDigest(snap, policy)
	part1RequireNoError(t, err)
	_, err = PolicyFingerprint(policy)
	part1RequireNoError(t, err)

	if !reflect.DeepEqual(snap, snapBefore) {
		t.Fatalf("SnapshotDigest mutated snapshot\n got=%#v\nwant=%#v", snap, snapBefore)
	}
	if !reflect.DeepEqual(policy, policyBefore) {
		t.Fatalf("digest calls mutated policy\n got=%#v\nwant=%#v", policy, policyBefore)
	}
}

func TestDigestFailClosed(t *testing.T) {
	base := part1BaseSnapshot(t)
	validPolicy := Policy{}

	badPolicy := Policy{Keep: []string{"bad/name"}}
	_, err := SnapshotDigest(base, badPolicy)
	part1RequireOrphanError(t, err, "usage.invalid_target", reasonInvalidTarget)
	_, err = PolicyFingerprint(badPolicy)
	part1RequireOrphanError(t, err, "usage.invalid_target", reasonInvalidTarget)

	badSchema := part1CloneSnapshot(base)
	badSchema.Schema = "wrong"
	_, err = SnapshotDigest(badSchema, validPolicy)
	part1RequireOrphanError(t, err, "policy.refused", reasonInstalledMetadataInvalid)

	dup := part1CloneSnapshot(base)
	dup.Packages = append(dup.Packages, part1ClonePackage(dup.Packages[0]))
	_, err = SnapshotDigest(dup, validPolicy)
	part1RequireOrphanError(t, err, "policy.refused", reasonInstalledMetadataInvalid)

	badDBPath := part1CloneSnapshot(base)
	badDBPath.DBPath = "relative"
	_, err = SnapshotDigest(badDBPath, validPolicy)
	part1RequireOrphanError(t, err, "policy.refused", reasonInstalledMetadataInvalid)

	badHold := part1CloneSnapshot(base)
	badHold.HoldPkg = []string{"[^a]"}
	_, err = SnapshotDigest(badHold, validPolicy)
	part1RequireOrphanError(t, err, "config.syntax", reasonUnsupportedHoldPkgPattern)
}
