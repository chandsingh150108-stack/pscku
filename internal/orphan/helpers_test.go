package orphan

import (
	"errors"
	"reflect"
	"testing"

	"pscku/internal/pacparse"
)

func part1RequireNoError(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
}

func part1RequireOrphanError(t *testing.T, err error, code, reason string) *Error {
	t.Helper()
	if err == nil {
		t.Fatalf("expected error code=%q reason=%q, got nil", code, reason)
	}
	var oe *Error
	if !errors.As(err, &oe) {
		t.Fatalf("error type = %T, want *orphan.Error: %v", err, err)
	}
	if oe.Code != code || oe.Reason != reason {
		t.Fatalf("error = %s/%s, want %s/%s", oe.Code, oe.Reason, code, reason)
	}
	return oe
}

func part1RequireSliceEqual(t *testing.T, name string, got, want []string) {
	t.Helper()
	if got == nil {
		t.Fatalf("%s is nil, want %#v", name, want)
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("%s = %#v, want %#v", name, got, want)
	}
}

func part1Record(name, version, arch string, reason InstallReason, deps, opts, provs, backups []string) pacparse.InfoRecord {
	return pacparse.InfoRecord{
		Name:          name,
		Version:       version,
		Architecture:  arch,
		InstallReason: reason,
		DependsOn:     deps,
		OptionalDeps:  opts,
		Provides:      provs,
		BackupFiles:   backups,
	}
}

func part1BaseSource() SnapshotSource {
	return SnapshotSource{
		Records: []pacparse.InfoRecord{
			part1Record("lib", "1.0-1", "x86_64", ReasonDependency,
				[]string{"dep>=1"}, []string{"feat: desc"}, []string{"virt=2.0"}, []string{"/etc/lib.conf [modified]"}),
			part1Record("app", "2.0-1", "x86_64", ReasonExplicit,
				[]string{"lib>=1"}, []string{"opt [installed]"}, []string{"app=2.0-1"}, []string{"/usr/bin/app [unreadable]"}),
		},
		SyncNames:         []string{"zlib", "app", "lib", "app"},
		Repositories:      []string{"extra", "core"},
		HoldPkg:           []string{"foo*", "bar?"},
		Architecture:      []string{"x86_64", "aarch64"},
		DBPath:            "/var/lib/pacman",
		ConfigFingerprint: "sha256:cfg",
		RootFingerprint:   "sha256:root",
	}
}

func part1BaseSnapshot(t *testing.T) Snapshot {
	t.Helper()
	s, err := SnapshotFromRecords(part1BaseSource())
	part1RequireNoError(t, err)
	return s
}
