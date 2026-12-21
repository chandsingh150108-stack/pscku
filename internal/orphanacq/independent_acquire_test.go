package orphanacq

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"syscall"
	"testing"
	"time"

	"pscku/internal/orphan"
	"pscku/internal/pacman"
	"pscku/internal/pacparse"
	"pscku/internal/planner"
	"pscku/internal/plannerbridge"
)

func indNewAcquirer(t *testing.T, runner pacman.Runner, cfg plannerbridge.ResolvedConfig, policy orphan.Policy) *Acquirer {
	t.Helper()
	acq, err := New(runner, cfg, policy)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if acq == nil {
		t.Fatal("New returned nil Acquirer")
	}
	return acq
}

func TestIndependentAcquireExactTwoQueriesAndSnapshotConsistency(t *testing.T) {
	db := indDBTree(t, "core", "extra")
	raw := indPacmanConfig(db, []string{"core", "extra"})
	raw.Options.Extra["HoldPkg"] = []string{"pacman glibc"}
	resolved := indResolve(t, raw)
	policy := indPolicy(true, true, "lib", "app")

	runner := newIndRunner()
	runner.enqueue(pacman.Result{Stdout: indValidQii()}, nil)
	runner.enqueue(pacman.Result{Stdout: indValidSlq()}, nil)
	acq := indNewAcquirer(t, runner, resolved, policy)

	before := indTreeState(t, db)
	res, err := acq.Acquire(context.Background())
	if err != nil {
		t.Fatalf("Acquire: %v", err)
	}
	if res == nil {
		t.Fatal("Acquire returned nil result")
	}
	after := indTreeState(t, db)
	if !reflect.DeepEqual(before, after) {
		t.Fatalf("Acquire changed DB tree:\nbefore=%v\nafter=%v", before, after)
	}
	indAssertNoDbLock(t, after)

	if runner.callCount() != 2 {
		t.Fatalf("runner calls = %d, want exactly 2", runner.callCount())
	}
	wantCalls := []indRunnerCall{
		{Name: "pacman", Args: []string{"-Qii", "--color", "never"}},
		{Name: "pacman", Args: []string{"-Slq", "--color", "never"}},
	}
	if got := runner.recordedCalls(); !reflect.DeepEqual(got, wantCalls) {
		t.Fatalf("runner calls = %#v, want %#v", got, wantCalls)
	}

	if !reflect.DeepEqual(res.Config, resolved) {
		t.Fatalf("Result.Config = %#v, want %#v", res.Config, resolved)
	}
	snap := res.Snapshot
	if snap.Schema != orphan.SchemaSnapshot {
		t.Fatalf("snapshot schema = %q, want %q", snap.Schema, orphan.SchemaSnapshot)
	}
	if len(snap.Packages) != 3 {
		t.Fatalf("snapshot packages = %d, want 3", len(snap.Packages))
	}
	names := []string{snap.Packages[0].Name, snap.Packages[1].Name, snap.Packages[2].Name}
	if !reflect.DeepEqual(names, []string{"app", "lib", "min"}) {
		t.Fatalf("snapshot package order = %#v, want bytewise sorted", names)
	}
	byName := make(map[string]orphan.Package, len(snap.Packages))
	for _, pkg := range snap.Packages {
		byName[pkg.Name] = pkg
	}
	app := byName["app"]
	if app.Version != "2.0-1" || app.Arch != "x86_64" || app.Reason != orphan.ReasonExplicit {
		t.Fatalf("app package = %#v", app)
	}
	if !reflect.DeepEqual(app.Depends, []orphan.Dependency{{Name: "lib", Constraint: ">=1.0"}}) {
		t.Fatalf("app.Depends = %#v", app.Depends)
	}
	if !reflect.DeepEqual(app.Provides, []orphan.Provision{{Name: "app", Version: "2.0-1"}, {Name: "app-alias"}}) {
		t.Fatalf("app.Provides = %#v", app.Provides)
	}
	if !reflect.DeepEqual(app.OptionalDeps, []orphan.OptionalDependency{{Name: "optlib", Description: "optional feature"}}) {
		t.Fatalf("app.OptionalDeps = %#v", app.OptionalDeps)
	}
	if !reflect.DeepEqual(app.BackupFiles, []orphan.BackupFile{{Path: "/etc/app.conf", State: "modified"}}) {
		t.Fatalf("app.BackupFiles = %#v", app.BackupFiles)
	}
	lib := byName["lib"]
	if lib.Version != "1.0-1" || lib.Arch != "x86_64" || lib.Reason != orphan.ReasonDependency {
		t.Fatalf("lib package = %#v", lib)
	}
	if !reflect.DeepEqual(lib.Provides, []orphan.Provision{{Name: "lib", Version: "1.0-1"}}) {
		t.Fatalf("lib.Provides = %#v", lib.Provides)
	}
	if lib.Depends == nil || lib.OptionalDeps == nil || lib.BackupFiles == nil {
		t.Fatalf("lib empty lists must be non-nil: %#v", lib)
	}
	if len(lib.Depends) != 0 || len(lib.OptionalDeps) != 0 || len(lib.BackupFiles) != 0 {
		t.Fatalf("lib None lists not empty: %#v", lib)
	}
	minPkg := byName["min"]
	if minPkg.Version != "3.0-1" || minPkg.Arch != "any" || minPkg.Reason != orphan.ReasonExplicit {
		t.Fatalf("min package = %#v", minPkg)
	}
	for field, list := range map[string]any{
		"depends":       minPkg.Depends,
		"optional_deps": minPkg.OptionalDeps,
		"provides":      minPkg.Provides,
		"backup_files":  minPkg.BackupFiles,
	} {
		rv := reflect.ValueOf(list)
		if rv.IsNil() {
			t.Fatalf("min.%s is nil, want non-nil empty slice", field)
		}
		if rv.Len() != 0 {
			t.Fatalf("min.%s len = %d, want 0", field, rv.Len())
		}
	}
	if !reflect.DeepEqual(snap.SyncNames, []string{"app", "lib", "min", "zlib"}) {
		t.Fatalf("SyncNames = %#v", snap.SyncNames)
	}
	if !reflect.DeepEqual(snap.Repositories, []string{"core", "extra"}) {
		t.Fatalf("Repositories = %#v", snap.Repositories)
	}
	if !reflect.DeepEqual(snap.HoldPkg, []string{"glibc", "pacman"}) {
		t.Fatalf("HoldPkg = %#v", snap.HoldPkg)
	}
	if !reflect.DeepEqual(snap.Architecture, resolved.AllowedArchitectures) || !reflect.DeepEqual(snap.Architecture, []string{"x86_64"}) {
		t.Fatalf("Architecture = %#v, want %#v", snap.Architecture, resolved.AllowedArchitectures)
	}
	if snap.DBPath != db {
		t.Fatalf("DBPath = %q, want %q", snap.DBPath, db)
	}
	if snap.ConfigFingerprint == "" || snap.RootFingerprint == "" {
		t.Fatalf("empty fingerprints: config=%q root=%q", snap.ConfigFingerprint, snap.RootFingerprint)
	}
	if snap.ConfigFingerprint != resolved.ConfigFingerprint || snap.RootFingerprint != resolved.Root.RootFingerprint {
		t.Fatalf("fingerprints snapshot=%q/%q resolved=%q/%q", snap.ConfigFingerprint, snap.RootFingerprint, resolved.ConfigFingerprint, resolved.Root.RootFingerprint)
	}

	wantDigest, err := orphan.SnapshotDigest(snap, policy)
	if err != nil {
		t.Fatalf("SnapshotDigest: %v", err)
	}
	if res.Installed.SnapshotID != wantDigest {
		t.Fatalf("Installed.SnapshotID = %q, want %q", res.Installed.SnapshotID, wantDigest)
	}
	wantInstalled, err := plannerbridge.BuildOrphanInstalledState(snap, policy)
	if err != nil {
		t.Fatalf("BuildOrphanInstalledState: %v", err)
	}
	if !reflect.DeepEqual(res.Installed, wantInstalled) {
		t.Fatalf("Installed = %#v, want %#v", res.Installed, wantInstalled)
	}
	if len(res.Installed.Packages) != 3 {
		t.Fatalf("installed packages = %d, want 3", len(res.Installed.Packages))
	}
	instNames := []string{res.Installed.Packages[0].Name, res.Installed.Packages[1].Name, res.Installed.Packages[2].Name}
	if !reflect.DeepEqual(instNames, []string{"app", "lib", "min"}) {
		t.Fatalf("installed package order = %#v", instNames)
	}
	instApp := res.Installed.Packages[0]
	if instApp.Version != "2.0-1" || instApp.Arch != "x86_64" || instApp.Reason != string(orphan.ReasonExplicit) {
		t.Fatalf("installed app = %#v", instApp)
	}
	if !reflect.DeepEqual(instApp.Provides, []string{"app=2.0-1", "app-alias"}) {
		t.Fatalf("installed app Provides = %#v", instApp.Provides)
	}
	if !reflect.DeepEqual(instApp.Depends, []planner.Dependency{{Name: "lib", Constraint: ">=1.0"}}) {
		t.Fatalf("installed app Depends = %#v", instApp.Depends)
	}
	if instApp.Conflicts != nil || instApp.Replaces != nil || instApp.SourceClass != "LOCAL" || instApp.SourceID != "" {
		t.Fatalf("installed app provenance = %#v", instApp)
	}
	instMin := res.Installed.Packages[2]
	if instMin.Provides == nil || instMin.Depends == nil {
		t.Fatalf("installed min empty lists must be non-nil: %#v", instMin)
	}
	if len(instMin.Provides) != 0 || len(instMin.Depends) != 0 {
		t.Fatalf("installed min lists not empty: %#v", instMin)
	}
	if instMin.Conflicts != nil || instMin.Replaces != nil || instMin.SourceClass != "LOCAL" || instMin.SourceID != "" {
		t.Fatalf("installed min provenance = %#v", instMin)
	}
}

func TestIndependentAcquireDigestBindingAndBackupExclusion(t *testing.T) {
	db := indDBTree(t, "core")
	resolved := indResolve(t, indPacmanConfig(db, []string{"core"}))
	run := func(t *testing.T, policy orphan.Policy, qii string) *Result {
		t.Helper()
		runner := newIndRunner()
		runner.enqueue(pacman.Result{Stdout: qii}, nil)
		runner.enqueue(pacman.Result{Stdout: indValidSlq()}, nil)
		acq := indNewAcquirer(t, runner, resolved, policy)
		res, err := acq.Acquire(context.Background())
		if err != nil {
			t.Fatalf("Acquire: %v", err)
		}
		return res
	}

	policyA := indPolicy(false, false, "min", "app")
	policySameNormalized := indPolicy(false, false, "app", "min")
	policyB := indPolicy(true, false, "min", "app")

	resA := run(t, policyA, indValidQii())
	resSame := run(t, policySameNormalized, indValidQii())
	resB := run(t, policyB, indValidQii())

	if !reflect.DeepEqual(resA.Snapshot, resSame.Snapshot) {
		t.Fatal("snapshot changed solely from keep ordering")
	}
	if resA.Installed.SnapshotID != resSame.Installed.SnapshotID {
		t.Fatalf("normalized policy digest differs: %q vs %q", resA.Installed.SnapshotID, resSame.Installed.SnapshotID)
	}
	if !reflect.DeepEqual(resA.Snapshot, resB.Snapshot) {
		t.Fatal("snapshot must not depend on policy")
	}
	if resA.Installed.SnapshotID == resB.Installed.SnapshotID {
		t.Fatalf("SnapshotID did not bind policy: %q", resA.Installed.SnapshotID)
	}
	for _, tc := range []struct {
		name   string
		res    *Result
		policy orphan.Policy
	}{
		{"keep order A", resA, policyA},
		{"keep order B", resSame, policySameNormalized},
		{"include foreign", resB, policyB},
	} {
		digest, err := orphan.SnapshotDigest(tc.res.Snapshot, tc.policy)
		if err != nil {
			t.Fatalf("%s digest: %v", tc.name, err)
		}
		if tc.res.Installed.SnapshotID != digest {
			t.Fatalf("%s SnapshotID = %q, want %q", tc.name, tc.res.Installed.SnapshotID, digest)
		}
		built, err := plannerbridge.BuildOrphanInstalledState(tc.res.Snapshot, tc.policy)
		if err != nil {
			t.Fatalf("%s build installed: %v", tc.name, err)
		}
		if !reflect.DeepEqual(tc.res.Installed, built) {
			t.Fatalf("%s Installed mismatch:\ngot=%#v\nwant=%#v", tc.name, tc.res.Installed, built)
		}
	}

	backupChanged := strings.Replace(indValidQii(), "/etc/app.conf [modified]", "/etc/app.conf [unmodified]", 1)
	if backupChanged == indValidQii() {
		t.Fatal("fixture replacement failed")
	}
	resBackup := run(t, policyA, backupChanged)
	if reflect.DeepEqual(resBackup.Snapshot, resA.Snapshot) {
		t.Fatal("snapshot did not record changed backup state")
	}
	foundBackup := false
	for _, pkg := range resBackup.Snapshot.Packages {
		if pkg.Name == "app" {
			foundBackup = len(pkg.BackupFiles) == 1 && pkg.BackupFiles[0].State == "unmodified"
			break
		}
	}
	if !foundBackup {
		t.Fatalf("changed backup state missing: %#v", resBackup.Snapshot.Packages)
	}
	if resBackup.Installed.SnapshotID != resA.Installed.SnapshotID {
		t.Fatalf("backup state changed SnapshotID: %q vs %q", resBackup.Installed.SnapshotID, resA.Installed.SnapshotID)
	}
	digestBase, err := orphan.SnapshotDigest(resA.Snapshot, policyA)
	if err != nil {
		t.Fatalf("digest base: %v", err)
	}
	digestBackup, err := orphan.SnapshotDigest(resBackup.Snapshot, policyA)
	if err != nil {
		t.Fatalf("digest backup: %v", err)
	}
	if digestBase != digestBackup {
		t.Fatalf("backup state changed SnapshotDigest: %q vs %q", digestBase, digestBackup)
	}
}

func TestIndependentAcquireCatalogMinimalFields(t *testing.T) {
	db := indDBTree(t, "zeta", "core")
	resolved := indResolve(t, indPacmanConfig(db, []string{"zeta", "core"}))
	runner := newIndRunner()
	runner.enqueue(pacman.Result{Stdout: indValidQii()}, nil)
	runner.enqueue(pacman.Result{Stdout: indValidSlq()}, nil)
	acq := indNewAcquirer(t, runner, resolved, orphan.Policy{})
	res, err := acq.Acquire(context.Background())
	if err != nil {
		t.Fatalf("Acquire: %v", err)
	}
	wantSources := []plannerbridge.SourceSnapshot{
		{ID: "zeta", State: plannerbridge.SourceValid},
		{ID: "core", State: plannerbridge.SourceValid},
	}
	for _, offline := range []bool{false, true} {
		name := "online"
		wantMode := "ONLINE"
		if offline {
			name = "offline"
			wantMode = "OFFLINE"
		}
		t.Run(name, func(t *testing.T) {
			catalog := plannerbridge.BuildOrphanCatalog(res.Config, res.Installed.SnapshotID, offline)
			if catalog.SnapshotID != res.Installed.SnapshotID {
				t.Fatalf("Catalog.SnapshotID = %q, want %q", catalog.SnapshotID, res.Installed.SnapshotID)
			}
			if catalog.AcquisitionMode != wantMode {
				t.Fatalf("AcquisitionMode = %q, want %q", catalog.AcquisitionMode, wantMode)
			}
			if catalog.Offline != offline {
				t.Fatalf("Offline = %v, want %v", catalog.Offline, offline)
			}
			if catalog.MissingMetadata || catalog.Stale {
				t.Fatalf("MissingMetadata=%v Stale=%v, want false/false", catalog.MissingMetadata, catalog.Stale)
			}
			if catalog.Packages == nil || len(catalog.Packages) != 0 {
				t.Fatalf("Packages = %#v, want non-nil empty", catalog.Packages)
			}
			if !reflect.DeepEqual(catalog.Sources, wantSources) {
				t.Fatalf("Sources = %#v, want %#v", catalog.Sources, wantSources)
			}
			raw, err := json.Marshal(catalog)
			if err != nil {
				t.Fatalf("marshal catalog: %v", err)
			}
			if !strings.Contains(string(raw), `"packages":[]`) {
				t.Fatalf("catalog JSON packages not empty array: %s", raw)
			}
		})
	}
}

func TestIndependentAcquireErrorMappings(t *testing.T) {
	validQii := indValidQii()
	validSlq := indValidSlq()
	duplicateQii := indQii(
		indQiiBlock("dup", "1.0-1", "x86_64", indReasonExplicit, "None", "None", "None", "None"),
		indQiiBlock("dup", "1.0-1", "x86_64", indReasonExplicit, "None", "None", "None", "None"),
	)

	cases := []struct {
		name       string
		qii        pacman.Result
		qiiErr     error
		slq        pacman.Result
		slqErr     error
		wantCode   string
		wantReason string
		wantCalls  int
		secrets    []string
	}{
		{
			name:       "qii nonzero exit",
			qii:        pacman.Result{Stdout: validQii, ExitCode: 1},
			slq:        pacman.Result{Stdout: validSlq},
			wantCode:   "source.unavailable",
			wantReason: "local_db_unavailable",
			wantCalls:  1,
		},
		{
			name:       "qii stderr on exit zero",
			qii:        pacman.Result{Stdout: validQii, Stderr: "SECRET_QII_STDERR", ExitCode: 0},
			slq:        pacman.Result{Stdout: validSlq},
			wantCode:   "source.unavailable",
			wantReason: "local_db_unavailable",
			wantCalls:  1,
			secrets:    []string{"SECRET_QII_STDERR"},
		},
		{
			name:       "qii runner error",
			qiiErr:     errors.New("SECRET_QII_RUNNER"),
			slq:        pacman.Result{Stdout: validSlq},
			wantCode:   "source.unavailable",
			wantReason: "local_db_unavailable",
			wantCalls:  1,
			secrets:    []string{"SECRET_QII_RUNNER"},
		},
		{
			name:       "qii malformed clean stderr",
			qii:        pacman.Result{Stdout: "SECRET_QII_MALFORMED_OUTPUT"},
			slq:        pacman.Result{Stdout: validSlq},
			wantCode:   "policy.refused",
			wantReason: "installed_metadata_invalid",
			wantCalls:  1,
			secrets:    []string{"SECRET_QII_MALFORMED_OUTPUT"},
		},
		{
			name:       "qii duplicate package",
			qii:        pacman.Result{Stdout: duplicateQii},
			slq:        pacman.Result{Stdout: validSlq},
			wantCode:   "policy.refused",
			wantReason: "installed_metadata_invalid",
			wantCalls:  1,
		},
		{
			name:       "slq nonzero exit",
			qii:        pacman.Result{Stdout: validQii},
			slq:        pacman.Result{Stdout: validSlq, ExitCode: 2},
			wantCode:   "source.unavailable",
			wantReason: "sync_db_unavailable",
			wantCalls:  2,
		},
		{
			name:       "slq stderr on exit zero",
			qii:        pacman.Result{Stdout: validQii},
			slq:        pacman.Result{Stdout: validSlq, Stderr: "SECRET_SLQ_STDERR", ExitCode: 0},
			wantCode:   "source.unavailable",
			wantReason: "sync_db_unavailable",
			wantCalls:  2,
			secrets:    []string{"SECRET_SLQ_STDERR"},
		},
		{
			name:       "slq runner error",
			qii:        pacman.Result{Stdout: validQii},
			slqErr:     errors.New("SECRET_SLQ_RUNNER"),
			wantCode:   "source.unavailable",
			wantReason: "sync_db_unavailable",
			wantCalls:  2,
			secrets:    []string{"SECRET_SLQ_RUNNER"},
		},
		{
			name:       "slq invalid name leading dash",
			qii:        pacman.Result{Stdout: validQii},
			slq:        pacman.Result{Stdout: "-SECRET_BAD_NAME\n"},
			wantCode:   "source.unavailable",
			wantReason: "sync_db_unavailable",
			wantCalls:  2,
			secrets:    []string{"SECRET_BAD_NAME"},
		},
		{
			name:       "slq invalid name whitespace",
			qii:        pacman.Result{Stdout: validQii},
			slq:        pacman.Result{Stdout: "SECRET bad name\n"},
			wantCode:   "source.unavailable",
			wantReason: "sync_db_unavailable",
			wantCalls:  2,
			secrets:    []string{"SECRET"},
		},
		{
			name:       "slq clean stderr control character malformed",
			qii:        pacman.Result{Stdout: validQii},
			slq:        pacman.Result{Stdout: "bad\x00SECRET_CTRL\n"},
			wantCode:   "policy.refused",
			wantReason: "installed_metadata_invalid",
			wantCalls:  2,
			secrets:    []string{"SECRET_CTRL"},
		},
		{
			name:       "slq clean stderr invalid utf8 malformed",
			qii:        pacman.Result{Stdout: validQii},
			slq:        pacman.Result{Stdout: "bad\xffSECRET_UTF8\n"},
			wantCode:   "policy.refused",
			wantReason: "installed_metadata_invalid",
			wantCalls:  2,
			secrets:    []string{"SECRET_UTF8"},
		},
		{
			name:       "slq clean stderr internal blank line malformed",
			qii:        pacman.Result{Stdout: validQii},
			slq:        pacman.Result{Stdout: "app\nSECRET_BLANK\n\nlib\n"},
			wantCode:   "policy.refused",
			wantReason: "installed_metadata_invalid",
			wantCalls:  2,
		},
	}

	wantFirst := indRunnerCall{Name: "pacman", Args: []string{"-Qii", "--color", "never"}}
	wantSecond := indRunnerCall{Name: "pacman", Args: []string{"-Slq", "--color", "never"}}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			db := indDBTree(t, "core")
			resolved := indResolve(t, indPacmanConfig(db, []string{"core"}))
			runner := newIndRunner()
			runner.enqueue(tc.qii, tc.qiiErr)
			runner.enqueue(tc.slq, tc.slqErr)
			acq := indNewAcquirer(t, runner, resolved, orphan.Policy{})
			before := indTreeState(t, db)
			res, err := acq.Acquire(context.Background())
			if res != nil {
				t.Fatalf("result = %#v, want nil on failure", res)
			}
			indRequireAcqError(t, err, tc.wantCode, tc.wantReason)
			if len(tc.secrets) > 0 {
				indAssertNoLeak(t, err, tc.secrets...)
			}
			if runner.callCount() != tc.wantCalls {
				t.Fatalf("runner calls = %d, want %d", runner.callCount(), tc.wantCalls)
			}
			calls := runner.recordedCalls()
			if tc.wantCalls >= 1 && !reflect.DeepEqual(calls[0], wantFirst) {
				t.Fatalf("first call = %#v, want %#v", calls[0], wantFirst)
			}
			if tc.wantCalls >= 2 && !reflect.DeepEqual(calls[1], wantSecond) {
				t.Fatalf("second call = %#v, want %#v", calls[1], wantSecond)
			}
			after := indTreeState(t, db)
			if !reflect.DeepEqual(before, after) {
				t.Fatalf("failed Acquire changed tree:\nbefore=%v\nafter=%v", before, after)
			}
			indAssertNoDbLock(t, after)
		})
	}

	t.Run("configured repo empty slq fails closed for both include foreign values", func(t *testing.T) {
		for _, includeForeign := range []bool{false, true} {
			db := indDBTree(t, "core")
			resolved := indResolve(t, indPacmanConfig(db, []string{"core"}))
			runner := newIndRunner()
			runner.enqueue(pacman.Result{Stdout: validQii}, nil)
			runner.enqueue(pacman.Result{Stdout: ""}, nil)
			acq := indNewAcquirer(t, runner, resolved, orphan.Policy{IncludeForeign: includeForeign})
			res, err := acq.Acquire(context.Background())
			if res != nil {
				t.Fatalf("includeForeign=%v result = %#v, want nil", includeForeign, res)
			}
			indRequireAcqError(t, err, "source.unavailable", "sync_db_unavailable")
			if runner.callCount() != 2 {
				t.Fatalf("includeForeign=%v runner calls = %d, want 2", includeForeign, runner.callCount())
			}
		}
	})

	t.Run("zero configured repositories fails before queries", func(t *testing.T) {
		for _, includeForeign := range []bool{false, true} {
			db := indDBTree(t)
			resolved := indResolve(t, indPacmanConfig(db, nil))
			runner := newIndRunner()
			runner.enqueue(pacman.Result{Stdout: validQii}, nil)
			runner.enqueue(pacman.Result{Stdout: validSlq}, nil)
			acq := indNewAcquirer(t, runner, resolved, orphan.Policy{IncludeForeign: includeForeign})
			before := indTreeState(t, db)
			res, err := acq.Acquire(context.Background())
			if res != nil {
				t.Fatalf("includeForeign=%v result = %#v, want nil", includeForeign, res)
			}
			indRequireAcqError(t, err, "source.unavailable", "sync_repository_missing")
			if runner.callCount() != 0 {
				t.Fatalf("includeForeign=%v runner calls = %d, want 0", includeForeign, runner.callCount())
			}
			if after := indTreeState(t, db); !reflect.DeepEqual(before, after) {
				t.Fatalf("zero-repo failure changed tree:\nbefore=%v\nafter=%v", before, after)
			}
			indAssertNoDbLock(t, indTreeState(t, db))
		}
	})
}

func TestIndependentAcquireMissingRunnerAndTool(t *testing.T) {
	db := indDBTree(t, "core")
	resolved := indResolve(t, indPacmanConfig(db, []string{"core"}))

	t.Run("New nil runner", func(t *testing.T) {
		acq, err := New(nil, resolved, orphan.Policy{})
		if acq != nil {
			t.Fatalf("New(nil) acq = %#v, want nil", acq)
		}
		indRequireAcqError(t, err, "environment.missing_tool", "runner_unavailable")
	})

	t.Run("nil runner field fails closed", func(t *testing.T) {
		acq := &Acquirer{Config: resolved, Policy: orphan.Policy{}}
		before := indTreeState(t, db)
		res, err := acq.Acquire(context.Background())
		if res != nil {
			t.Fatalf("result = %#v, want nil", res)
		}
		indRequireAcqError(t, err, "environment.missing_tool", "runner_unavailable")
		if after := indTreeState(t, db); !reflect.DeepEqual(before, after) {
			t.Fatalf("missing runner changed tree:\nbefore=%v\nafter=%v", before, after)
		}
		indAssertNoDbLock(t, indTreeState(t, db))
	})

	toolErrors := []struct {
		name string
		err  error
	}{
		{"exec.ErrNotFound wrapped", fmt.Errorf("start pacman: %w", exec.ErrNotFound)},
		{"os.ErrNotExist path error", &os.PathError{Op: "exec", Path: "/usr/bin/SECRET_PACMAN", Err: os.ErrNotExist}},
		{"syscall.ENOENT wrapped", fmt.Errorf("spawn: %w", syscall.ENOENT)},
	}
	for _, tc := range toolErrors {
		t.Run("qii missing tool "+tc.name, func(t *testing.T) {
			runner := newIndRunner()
			runner.enqueue(pacman.Result{}, tc.err)
			runner.enqueue(pacman.Result{Stdout: indValidSlq()}, nil)
			acq := indNewAcquirer(t, runner, resolved, orphan.Policy{})
			res, err := acq.Acquire(context.Background())
			if res != nil {
				t.Fatalf("result = %#v, want nil", res)
			}
			indRequireAcqError(t, err, "environment.missing_tool", "pacman_unavailable")
			indAssertNoLeak(t, err, "SECRET_PACMAN", "/usr/bin")
			if runner.callCount() != 1 {
				t.Fatalf("runner calls = %d, want 1", runner.callCount())
			}
		})
	}

	t.Run("slq missing tool after qii success", func(t *testing.T) {
		runner := newIndRunner()
		runner.enqueue(pacman.Result{Stdout: indValidQii()}, nil)
		runner.enqueue(pacman.Result{}, fmt.Errorf("slq spawn: %w", exec.ErrNotFound))
		acq := indNewAcquirer(t, runner, resolved, orphan.Policy{})
		res, err := acq.Acquire(context.Background())
		if res != nil {
			t.Fatalf("result = %#v, want nil", res)
		}
		indRequireAcqError(t, err, "environment.missing_tool", "pacman_unavailable")
		if runner.callCount() != 2 {
			t.Fatalf("runner calls = %d, want 2", runner.callCount())
		}
	})
}

func TestIndependentAcquireCancellationAndDeadlines(t *testing.T) {
	if acquisitionTimeout != 20*time.Second || queryTimeout != 10*time.Second {
		t.Fatalf("production defaults = %v/%v, want 20s/10s", acquisitionTimeout, queryTimeout)
	}

	newFixture := func(t *testing.T) (*Acquirer, *indRunner) {
		t.Helper()
		db := indDBTree(t, "core")
		resolved := indResolve(t, indPacmanConfig(db, []string{"core"}))
		runner := newIndRunner()
		acq := indNewAcquirer(t, runner, resolved, orphan.Policy{})
		return acq, runner
	}
	setTimeouts := func(t *testing.T, acquire, query time.Duration) {
		t.Helper()
		oldAcquire, oldQuery := acquisitionTimeout, queryTimeout
		t.Cleanup(func() {
			acquisitionTimeout, queryTimeout = oldAcquire, oldQuery
		})
		acquisitionTimeout, queryTimeout = acquire, query
	}

	t.Run("cancelled before first query", func(t *testing.T) {
		acq, runner := newFixture(t)
		runner.enqueue(pacman.Result{Stdout: indValidQii()}, nil)
		runner.enqueue(pacman.Result{Stdout: indValidSlq()}, nil)
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		res, err := acq.Acquire(ctx)
		if res != nil {
			t.Fatalf("result = %#v, want nil", res)
		}
		indRequireAcqError(t, err, "cancelled", "orphan_query_cancelled")
		indAssertNoLeak(t, err, "context canceled", "SECRET")
		if runner.callCount() != 0 {
			t.Fatalf("runner calls = %d, want 0", runner.callCount())
		}
	})

	t.Run("cancelled between queries prevents second query", func(t *testing.T) {
		acq, runner := newFixture(t)
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		runner.enqueueFunc(func(context.Context, int) (pacman.Result, error) {
			cancel()
			return pacman.Result{Stdout: indValidQii()}, nil
		})
		runner.enqueue(pacman.Result{Stdout: indValidSlq()}, nil)
		res, err := acq.Acquire(ctx)
		if res != nil {
			t.Fatalf("result = %#v, want nil", res)
		}
		indRequireAcqError(t, err, "cancelled", "orphan_query_cancelled")
		if runner.callCount() != 1 {
			t.Fatalf("runner calls = %d, want 1", runner.callCount())
		}
	})

	t.Run("cancelled during second query", func(t *testing.T) {
		acq, runner := newFixture(t)
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		runner.enqueue(pacman.Result{Stdout: indValidQii()}, nil)
		runner.enqueueFunc(func(context.Context, int) (pacman.Result, error) {
			cancel()
			return pacman.Result{}, context.Canceled
		})
		res, err := acq.Acquire(ctx)
		if res != nil {
			t.Fatalf("result = %#v, want nil", res)
		}
		indRequireAcqError(t, err, "cancelled", "orphan_query_cancelled")
		if runner.callCount() != 2 {
			t.Fatalf("runner calls = %d, want 2", runner.callCount())
		}
	})

	t.Run("runner context canceled maps cancelled", func(t *testing.T) {
		acq, runner := newFixture(t)
		runner.enqueue(pacman.Result{}, context.Canceled)
		runner.enqueue(pacman.Result{Stdout: indValidSlq()}, nil)
		res, err := acq.Acquire(context.Background())
		if res != nil {
			t.Fatalf("result = %#v, want nil", res)
		}
		indRequireAcqError(t, err, "cancelled", "orphan_query_cancelled")
		if runner.callCount() != 1 {
			t.Fatalf("runner calls = %d, want 1", runner.callCount())
		}
	})

	t.Run("caller deadline maps cancelled", func(t *testing.T) {
		acq, runner := newFixture(t)
		runner.enqueueFunc(func(ctx context.Context, _ int) (pacman.Result, error) {
			<-ctx.Done()
			return pacman.Result{}, ctx.Err()
		})
		runner.enqueue(pacman.Result{Stdout: indValidSlq()}, nil)
		ctx, cancel := context.WithTimeout(context.Background(), 80*time.Millisecond)
		defer cancel()
		res, err := acq.Acquire(ctx)
		if res != nil {
			t.Fatalf("result = %#v, want nil", res)
		}
		indRequireAcqError(t, err, "cancelled", "orphan_query_cancelled")
		if runner.callCount() != 1 {
			t.Fatalf("runner calls = %d, want 1", runner.callCount())
		}
	})

	t.Run("per-query internal deadline during qii maps local failure", func(t *testing.T) {
		setTimeouts(t, 2*time.Second, 80*time.Millisecond)
		acq, runner := newFixture(t)
		runner.enqueueFunc(func(ctx context.Context, _ int) (pacman.Result, error) {
			<-ctx.Done()
			return pacman.Result{}, ctx.Err()
		})
		runner.enqueue(pacman.Result{Stdout: indValidSlq()}, nil)
		res, err := acq.Acquire(context.Background())
		if res != nil {
			t.Fatalf("result = %#v, want nil", res)
		}
		indRequireAcqError(t, err, "source.unavailable", "local_db_unavailable")
		if runner.callCount() != 1 {
			t.Fatalf("runner calls = %d, want 1", runner.callCount())
		}
	})

	t.Run("per-query internal deadline during slq maps sync failure", func(t *testing.T) {
		setTimeouts(t, 2*time.Second, 80*time.Millisecond)
		acq, runner := newFixture(t)
		runner.enqueue(pacman.Result{Stdout: indValidQii()}, nil)
		runner.enqueueFunc(func(ctx context.Context, _ int) (pacman.Result, error) {
			<-ctx.Done()
			return pacman.Result{}, ctx.Err()
		})
		res, err := acq.Acquire(context.Background())
		if res != nil {
			t.Fatalf("result = %#v, want nil", res)
		}
		indRequireAcqError(t, err, "source.unavailable", "sync_db_unavailable")
		if runner.callCount() != 2 {
			t.Fatalf("runner calls = %d, want 2", runner.callCount())
		}
	})

	t.Run("total internal deadline during slq maps sync failure", func(t *testing.T) {
		setTimeouts(t, 500*time.Millisecond, 2*time.Second)
		acq, runner := newFixture(t)
		runner.enqueueFunc(func(ctx context.Context, _ int) (pacman.Result, error) {
			select {
			case <-time.After(100 * time.Millisecond):
				return pacman.Result{Stdout: indValidQii()}, nil
			case <-ctx.Done():
				return pacman.Result{}, ctx.Err()
			}
		})
		runner.enqueueFunc(func(ctx context.Context, _ int) (pacman.Result, error) {
			<-ctx.Done()
			return pacman.Result{}, ctx.Err()
		})
		res, err := acq.Acquire(context.Background())
		if res != nil {
			t.Fatalf("result = %#v, want nil", res)
		}
		indRequireAcqError(t, err, "source.unavailable", "sync_db_unavailable")
		if runner.callCount() != 2 {
			t.Fatalf("runner calls = %d, want 2", runner.callCount())
		}
	})
}

func TestIndependentAcquireOutputCapsOnFakeResults(t *testing.T) {
	if MaxQiiStdoutBytes != 16*1024*1024 {
		t.Fatalf("MaxQiiStdoutBytes = %d, want 16 MiB", MaxQiiStdoutBytes)
	}
	if MaxQiiStdoutBytes != pacparse.MaxQiiInputBytes {
		t.Fatalf("MaxQiiStdoutBytes = %d, want pacparse.MaxQiiInputBytes %d", MaxQiiStdoutBytes, pacparse.MaxQiiInputBytes)
	}
	if MaxQiiStderrBytes != 1*1024*1024 {
		t.Fatalf("MaxQiiStderrBytes = %d, want 1 MiB", MaxQiiStderrBytes)
	}
	if MaxSyncStdoutBytes != 4*1024*1024 {
		t.Fatalf("MaxSyncStdoutBytes = %d, want 4 MiB", MaxSyncStdoutBytes)
	}
	if MaxSyncStdoutBytes != pacparse.MaxNameListInputBytes {
		t.Fatalf("MaxSyncStdoutBytes = %d, want pacparse.MaxNameListInputBytes %d", MaxSyncStdoutBytes, pacparse.MaxNameListInputBytes)
	}
	if MaxSyncStderrBytes != 1*1024*1024 {
		t.Fatalf("MaxSyncStderrBytes = %d, want 1 MiB", MaxSyncStderrBytes)
	}

	cases := []struct {
		name       string
		qii        pacman.Result
		slq        pacman.Result
		wantCode   string
		wantReason string
		wantCalls  int
	}{
		{
			name:       "qii stdout over cap",
			qii:        pacman.Result{Stdout: strings.Repeat("a", MaxQiiStdoutBytes+1)},
			slq:        pacman.Result{Stdout: indValidSlq()},
			wantCode:   "source.unavailable",
			wantReason: "local_db_unavailable",
			wantCalls:  1,
		},
		{
			name:       "qii stdout exact cap malformed within cap",
			qii:        pacman.Result{Stdout: strings.Repeat("a", MaxQiiStdoutBytes)},
			slq:        pacman.Result{Stdout: indValidSlq()},
			wantCode:   "policy.refused",
			wantReason: "installed_metadata_invalid",
			wantCalls:  1,
		},
		{
			name:       "qii stderr exact cap",
			qii:        pacman.Result{Stdout: indValidQii(), Stderr: strings.Repeat("e", MaxQiiStderrBytes)},
			slq:        pacman.Result{Stdout: indValidSlq()},
			wantCode:   "source.unavailable",
			wantReason: "local_db_unavailable",
			wantCalls:  1,
		},
		{
			name:       "qii stderr over cap",
			qii:        pacman.Result{Stdout: indValidQii(), Stderr: strings.Repeat("e", MaxQiiStderrBytes+1)},
			slq:        pacman.Result{Stdout: indValidSlq()},
			wantCode:   "source.unavailable",
			wantReason: "local_db_unavailable",
			wantCalls:  1,
		},
		{
			name:       "slq stdout over cap",
			qii:        pacman.Result{Stdout: indValidQii()},
			slq:        pacman.Result{Stdout: strings.Repeat("a", MaxSyncStdoutBytes+1)},
			wantCode:   "source.unavailable",
			wantReason: "sync_db_unavailable",
			wantCalls:  2,
		},
		{
			name:       "slq stderr exact cap",
			qii:        pacman.Result{Stdout: indValidQii()},
			slq:        pacman.Result{Stdout: indValidSlq(), Stderr: strings.Repeat("e", MaxSyncStderrBytes)},
			wantCode:   "source.unavailable",
			wantReason: "sync_db_unavailable",
			wantCalls:  2,
		},
		{
			name:       "slq stderr over cap",
			qii:        pacman.Result{Stdout: indValidQii()},
			slq:        pacman.Result{Stdout: indValidSlq(), Stderr: strings.Repeat("e", MaxSyncStderrBytes+1)},
			wantCode:   "source.unavailable",
			wantReason: "sync_db_unavailable",
			wantCalls:  2,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			db := indDBTree(t, "core")
			resolved := indResolve(t, indPacmanConfig(db, []string{"core"}))
			runner := newIndRunner()
			runner.enqueue(tc.qii, nil)
			runner.enqueue(tc.slq, nil)
			acq := indNewAcquirer(t, runner, resolved, orphan.Policy{})
			res, err := acq.Acquire(context.Background())
			if res != nil {
				t.Fatalf("result = %#v, want nil", res)
			}
			indRequireAcqError(t, err, tc.wantCode, tc.wantReason)
			if runner.callCount() != tc.wantCalls {
				t.Fatalf("runner calls = %d, want %d", runner.callCount(), tc.wantCalls)
			}
		})
	}

	t.Run("slq stdout exact cap valid accepted", func(t *testing.T) {
		var b strings.Builder
		b.Grow(MaxSyncStdoutBytes)
		for i := 0; i < 16384; i++ {
			name := fmt.Sprintf("n%05d", i) + strings.Repeat("a", 249)
			if len(name) != 255 {
				t.Fatalf("generated name length = %d, want 255", len(name))
			}
			b.WriteString(name)
			b.WriteByte('\n')
		}
		slq := b.String()
		if len(slq) != MaxSyncStdoutBytes {
			t.Fatalf("generated slq length = %d, want %d", len(slq), MaxSyncStdoutBytes)
		}
		db := indDBTree(t, "core")
		resolved := indResolve(t, indPacmanConfig(db, []string{"core"}))
		runner := newIndRunner()
		runner.enqueue(pacman.Result{Stdout: indValidQii()}, nil)
		runner.enqueue(pacman.Result{Stdout: slq}, nil)
		acq := indNewAcquirer(t, runner, resolved, orphan.Policy{})
		res, err := acq.Acquire(context.Background())
		if err != nil {
			t.Fatalf("Acquire exact cap: %v", err)
		}
		if res == nil {
			t.Fatal("Acquire exact cap returned nil result")
		}
		if len(res.Snapshot.SyncNames) != 16384 {
			t.Fatalf("SyncNames count = %d, want 16384", len(res.Snapshot.SyncNames))
		}
		if runner.callCount() != 2 {
			t.Fatalf("runner calls = %d, want 2", runner.callCount())
		}
	})
}

func TestIndependentAcquireFreshnessOrderValidityAndDigestExclusion(t *testing.T) {
	repos := []string{"zeta", "core", "extra"}
	db := indDBTree(t, repos...)
	resolved := indResolve(t, indPacmanConfig(db, repos))
	policy := orphan.Policy{}
	run := func(t *testing.T) *Result {
		t.Helper()
		runner := newIndRunner()
		runner.enqueue(pacman.Result{Stdout: indValidQii()}, nil)
		runner.enqueue(pacman.Result{Stdout: indValidSlq()}, nil)
		acq := indNewAcquirer(t, runner, resolved, policy)
		res, err := acq.Acquire(context.Background())
		if err != nil {
			t.Fatalf("Acquire: %v", err)
		}
		return res
	}
	setMtimes := func(t *testing.T, times []time.Time) {
		t.Helper()
		for i, repo := range repos {
			p := filepath.Join(db, "sync", repo+".db")
			if err := os.Chtimes(p, times[i], times[i]); err != nil {
				t.Fatalf("chtimes %s: %v", repo, err)
			}
		}
	}
	mtimes1 := []time.Time{
		time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC),
		time.Date(2025, 6, 7, 8, 9, 10, 0, time.UTC),
		time.Date(2024, 11, 12, 13, 14, 15, 0, time.UTC),
	}
	setMtimes(t, mtimes1)
	first := run(t)
	if len(first.SyncObservations) != 3 {
		t.Fatalf("observations = %#v", first.SyncObservations)
	}
	for i, repo := range repos {
		obs := first.SyncObservations[i]
		if obs.Repo != repo {
			t.Fatalf("observation[%d].Repo = %q, want %q (configured order)", i, obs.Repo, repo)
		}
		if !obs.Valid || obs.FetchedAt.Location() != time.UTC {
			t.Fatalf("observation[%d] = %#v, want valid UTC", i, obs)
		}
		info, err := os.Lstat(filepath.Join(db, "sync", repo+".db"))
		if err != nil {
			t.Fatalf("lstat %s: %v", repo, err)
		}
		if !obs.FetchedAt.Equal(info.ModTime().UTC()) {
			t.Fatalf("observation[%d].FetchedAt = %v, want %v", i, obs.FetchedAt, info.ModTime().UTC())
		}
	}
	firstDigest, err := orphan.SnapshotDigest(first.Snapshot, policy)
	if err != nil {
		t.Fatalf("SnapshotDigest: %v", err)
	}
	if first.Installed.SnapshotID != firstDigest {
		t.Fatalf("SnapshotID = %q, want %q", first.Installed.SnapshotID, firstDigest)
	}

	mtimes2 := []time.Time{
		time.Date(2027, 3, 4, 5, 6, 7, 0, time.UTC),
		time.Date(2026, 8, 9, 10, 11, 12, 0, time.UTC),
		time.Date(2026, 10, 11, 12, 13, 14, 0, time.UTC),
	}
	setMtimes(t, mtimes2)
	second := run(t)
	if !reflect.DeepEqual(second.Snapshot, first.Snapshot) {
		t.Fatal("snapshot changed when only sync DB mtimes changed")
	}
	if second.Installed.SnapshotID != first.Installed.SnapshotID {
		t.Fatalf("SnapshotID changed with mtimes: %q vs %q", first.Installed.SnapshotID, second.Installed.SnapshotID)
	}
	secondDigest, err := orphan.SnapshotDigest(second.Snapshot, policy)
	if err != nil {
		t.Fatalf("second SnapshotDigest: %v", err)
	}
	if secondDigest != firstDigest {
		t.Fatalf("digest changed with mtimes: %q vs %q", secondDigest, firstDigest)
	}
	for i, repo := range repos {
		obs := second.SyncObservations[i]
		if obs.Repo != repo || !obs.Valid {
			t.Fatalf("second observation[%d] = %#v, want repo %q valid", i, obs, repo)
		}
		if obs.FetchedAt.Equal(first.SyncObservations[i].FetchedAt) {
			t.Fatalf("observation[%d].FetchedAt did not change after mtime update: %v", i, obs.FetchedAt)
		}
		info, err := os.Lstat(filepath.Join(db, "sync", repo+".db"))
		if err != nil {
			t.Fatalf("lstat second %s: %v", repo, err)
		}
		if !obs.FetchedAt.Equal(info.ModTime().UTC()) {
			t.Fatalf("second observation[%d].FetchedAt = %v, want %v", i, obs.FetchedAt, info.ModTime().UTC())
		}
	}

	t.Run("invalid epoch mtime does not change digest", func(t *testing.T) {
		extraPath := filepath.Join(db, "sync", "extra.db")
		epoch := time.Unix(0, 0)
		if err := os.Chtimes(extraPath, epoch, epoch); err != nil {
			t.Fatalf("chtimes extra epoch: %v", err)
		}
		actual, err := os.Lstat(extraPath)
		if err != nil {
			t.Fatalf("lstat extra: %v", err)
		}
		if actual.ModTime().Unix() > 0 {
			t.Skipf("filesystem did not retain epoch mtime: %v", actual.ModTime())
		}
		third := run(t)
		obs := third.SyncObservations
		if len(obs) != 3 || obs[0].Repo != "zeta" || obs[1].Repo != "core" || obs[2].Repo != "extra" {
			t.Fatalf("observations = %#v", obs)
		}
		if !obs[0].Valid || !obs[1].Valid || obs[2].Valid {
			t.Fatalf("validity = [%v %v %v], want [true true false]", obs[0].Valid, obs[1].Valid, obs[2].Valid)
		}
		if !obs[2].FetchedAt.Equal(actual.ModTime().UTC()) {
			t.Fatalf("extra FetchedAt = %v, want %v", obs[2].FetchedAt, actual.ModTime().UTC())
		}
		if !reflect.DeepEqual(third.Snapshot, first.Snapshot) {
			t.Fatal("snapshot changed with invalid mtime observation")
		}
		if third.Installed.SnapshotID != firstDigest {
			t.Fatalf("SnapshotID changed with invalid mtime: %q vs %q", third.Installed.SnapshotID, firstDigest)
		}
	})
}

func TestIndependentAcquireInjectedSeamsPreflightFirst(t *testing.T) {
	t.Run("seams used before runner calls", func(t *testing.T) {
		db := indDBTree(t, "core")
		resolved := indResolve(t, indPacmanConfig(db, []string{"core"}))
		runner := newIndRunner()
		var events []string
		runner.enqueueFunc(func(context.Context, int) (pacman.Result, error) {
			events = append(events, "run-qii")
			return pacman.Result{Stdout: indValidQii()}, nil
		})
		runner.enqueueFunc(func(context.Context, int) (pacman.Result, error) {
			events = append(events, "run-slq")
			return pacman.Result{Stdout: indValidSlq()}, nil
		})
		acq := indNewAcquirer(t, runner, resolved, orphan.Policy{})
		var lstatPaths, openPaths []string
		acq.Lstat = func(p string) (os.FileInfo, error) {
			events = append(events, "lstat:"+p)
			lstatPaths = append(lstatPaths, p)
			return os.Lstat(p)
		}
		acq.Open = func(p string) (*os.File, error) {
			events = append(events, "open:"+p)
			openPaths = append(openPaths, p)
			return productionOpen(p)
		}
		res, err := acq.Acquire(context.Background())
		if err != nil || res == nil {
			t.Fatalf("Acquire = %v, %v", res, err)
		}
		if len(lstatPaths) == 0 || len(openPaths) < 4 {
			t.Fatalf("injected seams not exercised: lstat=%d open=%d", len(lstatPaths), len(openPaths))
		}
		firstRun := -1
		for i, ev := range events {
			if ev == "run-qii" {
				firstRun = i
				break
			}
		}
		if firstRun < 0 {
			t.Fatalf("runner was not called: %#v", events)
		}
		for i, ev := range events[:firstRun] {
			if !strings.HasPrefix(ev, "lstat:") && !strings.HasPrefix(ev, "open:") {
				t.Fatalf("non-preflight event %q at %d before first query", ev, i)
			}
		}
		seenOpen := map[string]bool{}
		for _, p := range append(append([]string(nil), lstatPaths...), openPaths...) {
			if filepath.Base(p) == "db.lck" || strings.Contains(p, "db.lck") {
				t.Fatalf("preflight probed db.lck: %s", p)
			}
		}
		for _, p := range openPaths {
			seenOpen[p] = true
		}
		for _, required := range []string{
			filepath.Join(db, "local"),
			filepath.Join(db, "sync"),
			filepath.Join(db, "local", "ALPM_DB_VERSION"),
			filepath.Join(db, "sync", "core.db"),
		} {
			if !seenOpen[required] {
				t.Fatalf("Open seam did not visit %s; opened=%#v", required, openPaths)
			}
		}
	})

	t.Run("injected seam preflight failure prevents runner", func(t *testing.T) {
		db := indDBTree(t, "core")
		if err := os.Remove(filepath.Join(db, "local", "ALPM_DB_VERSION")); err != nil {
			t.Fatalf("remove marker: %v", err)
		}
		resolved := indResolve(t, indPacmanConfig(db, []string{"core"}))
		runner := newIndRunner()
		runner.enqueue(pacman.Result{Stdout: indValidQii()}, nil)
		runner.enqueue(pacman.Result{Stdout: indValidSlq()}, nil)
		acq := indNewAcquirer(t, runner, resolved, orphan.Policy{})
		var events []string
		acq.Lstat = func(p string) (os.FileInfo, error) {
			events = append(events, "lstat")
			return os.Lstat(p)
		}
		acq.Open = func(p string) (*os.File, error) {
			events = append(events, "open")
			return productionOpen(p)
		}
		before := indTreeState(t, db)
		res, err := acq.Acquire(context.Background())
		if res != nil {
			t.Fatalf("result = %#v, want nil", res)
		}
		indRequireAcqError(t, err, "source.unavailable", "local_db_version_invalid")
		if runner.callCount() != 0 {
			t.Fatalf("runner calls = %d, want 0", runner.callCount())
		}
		if len(events) == 0 {
			t.Fatal("injected seams were not called")
		}
		if after := indTreeState(t, db); !reflect.DeepEqual(before, after) {
			t.Fatalf("preflight failure changed tree:\nbefore=%v\nafter=%v", before, after)
		}
		indAssertNoDbLock(t, indTreeState(t, db))
	})

	t.Run("injected Open permission maps without chmod", func(t *testing.T) {
		db := indDBTree(t, "core")
		resolved := indResolve(t, indPacmanConfig(db, []string{"core"}))
		runner := newIndRunner()
		runner.enqueue(pacman.Result{Stdout: indValidQii()}, nil)
		runner.enqueue(pacman.Result{Stdout: indValidSlq()}, nil)
		acq := indNewAcquirer(t, runner, resolved, orphan.Policy{})
		acq.Open = func(p string) (*os.File, error) {
			if filepath.Base(p) == "core.db" {
				return nil, &os.PathError{Op: "open", Path: p, Err: syscall.EACCES}
			}
			return productionOpen(p)
		}
		before := indTreeState(t, db)
		res, err := acq.Acquire(context.Background())
		if res != nil {
			t.Fatalf("result = %#v, want nil", res)
		}
		indRequireAcqError(t, err, "environment.permission", "orphan_preflight_permission")
		indAssertNoLeak(t, err, db)
		if runner.callCount() != 0 {
			t.Fatalf("runner calls = %d, want 0", runner.callCount())
		}
		if after := indTreeState(t, db); !reflect.DeepEqual(before, after) {
			t.Fatalf("permission preflight changed tree:\nbefore=%v\nafter=%v", before, after)
		}
		indAssertNoDbLock(t, indTreeState(t, db))
	})
}

func TestIndependentAcquireRootAndDBPathGatesBeforeQueries(t *testing.T) {
	db := indDBTree(t, "core")
	base := indResolve(t, indPacmanConfig(db, []string{"core"}))
	cases := []struct {
		name       string
		mutate     func(*plannerbridge.ResolvedConfig)
		wantCode   string
		wantReason string
		secrets    []string
	}{
		{"root kind non-host", func(c *plannerbridge.ResolvedConfig) { c.Root.Kind = "ALT" }, "policy.root_override_denied", "alternate_root_unsupported", nil},
		{"root path non-host", func(c *plannerbridge.ResolvedConfig) { c.Root.RootPath = "/SECRET_ALT" }, "policy.root_override_denied", "alternate_root_unsupported", []string{"SECRET_ALT"}},
		{"host mutation disallowed", func(c *plannerbridge.ResolvedConfig) { c.Root.AllowsHostMutation = false }, "policy.root_override_denied", "alternate_root_unsupported", nil},
		{"relative dbpath", func(c *plannerbridge.ResolvedConfig) { c.Root.DBPath = "relative/SECRET_DB" }, "config.syntax", "pacman_config_syntax", []string{"SECRET_DB"}},
		{"unclean dbpath", func(c *plannerbridge.ResolvedConfig) { c.Root.DBPath = db + "/../SECRET_DB" }, "config.syntax", "pacman_config_syntax", []string{"SECRET_DB"}},
		{"empty dbpath", func(c *plannerbridge.ResolvedConfig) { c.Root.DBPath = "" }, "config.syntax", "pacman_config_syntax", nil},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := base
			tc.mutate(&cfg)
			runner := newIndRunner()
			runner.enqueue(pacman.Result{Stdout: indValidQii()}, nil)
			runner.enqueue(pacman.Result{Stdout: indValidSlq()}, nil)
			acq := indNewAcquirer(t, runner, cfg, orphan.Policy{})
			before := indTreeState(t, db)
			res, err := acq.Acquire(context.Background())
			if res != nil {
				t.Fatalf("result = %#v, want nil", res)
			}
			indRequireAcqError(t, err, tc.wantCode, tc.wantReason)
			indAssertNoLeak(t, err, append([]string{db}, tc.secrets...)...)
			if runner.callCount() != 0 {
				t.Fatalf("runner calls = %d, want 0", runner.callCount())
			}
			if after := indTreeState(t, db); !reflect.DeepEqual(before, after) {
				t.Fatalf("root/dbpath failure changed tree:\nbefore=%v\nafter=%v", before, after)
			}
			indAssertNoDbLock(t, indTreeState(t, db))
		})
	}
}
