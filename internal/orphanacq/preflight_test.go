package orphanacq

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"syscall"
	"testing"
	"time"

	"pscku/internal/orphan"
	"pscku/internal/pacman"
	"pscku/internal/plannerbridge"
)

func preflightConfig(t *testing.T, db string, repos ...string) plannerbridge.ResolvedConfig {
	t.Helper()
	return mustResolveTestConfig(t, testPacmanConfig(db, repos))
}

func TestPreflightReadOnlyTreeAndNoWrites(t *testing.T) {
	db := newValidDBTree(t, "core", "extra")
	cfg := preflightConfig(t, db, "core", "extra")
	before := snapshotTree(t, db)
	if err := CheckPreflight(cfg); err != nil {
		t.Fatalf("CheckPreflight: %v", err)
	}
	after := snapshotTree(t, db)
	if !reflect.DeepEqual(before, after) {
		t.Fatalf("preflight changed tree:\nbefore=%v\nafter=%v", before, after)
	}
	checkNoDbLock(t, after)

	// Failure path must not create directories, locks, or probe db.lck.
	if err := os.Remove(filepath.Join(db, "sync", "extra.db")); err != nil {
		t.Fatalf("remove extra db: %v", err)
	}
	beforeFailure := snapshotTree(t, db)
	err := CheckPreflight(cfg)
	requireAcqError(t, err, "source.unavailable", "sync_repository_missing")
	afterFailure := snapshotTree(t, db)
	if !reflect.DeepEqual(beforeFailure, afterFailure) {
		t.Fatalf("failed preflight changed tree:\nbefore=%v\nafter=%v", beforeFailure, afterFailure)
	}
	checkNoDbLock(t, afterFailure)
	if _, statErr := os.Lstat(filepath.Join(db, "db.lck")); !os.IsNotExist(statErr) {
		t.Fatalf("db.lck probe/stat error = %v, want not exist", statErr)
	}
}

func TestPreflightMissingUnsafeMalformedPaths(t *testing.T) {
	removePath := func(p string) func(string) {
		return func(db string) {
			if err := os.RemoveAll(filepath.Join(db, p)); err != nil {
				t.Fatalf("remove %s: %v", p, err)
			}
		}
	}
	writePath := func(p, content string) func(string) {
		return func(db string) {
			writeTestFile(t, filepath.Join(db, p), content, 0o644)
		}
	}
	mkdirPath := func(p string) func(string) {
		return func(db string) {
			if err := os.RemoveAll(filepath.Join(db, p)); err != nil {
				t.Fatalf("remove %s: %v", p, err)
			}
			if err := os.MkdirAll(filepath.Join(db, p), 0o755); err != nil {
				t.Fatalf("mkdir %s: %v", p, err)
			}
		}
	}

	cases := []struct {
		name       string
		repos      []string
		setup      func(string)
		mutate     func(*plannerbridge.ResolvedConfig)
		wantCode   string
		wantReason string
	}{
		{"missing local dir", []string{"core"}, removePath("local"), nil, "source.unavailable", "local_db_unavailable"},
		{"local symlink", []string{"core"}, func(db string) {
			if err := os.MkdirAll(filepath.Join(db, "real-local"), 0o755); err != nil {
				t.Fatalf("mkdir: %v", err)
			}
			writeTestFile(t, filepath.Join(db, "real-local", "ALPM_DB_VERSION"), "9\n", 0o644)
			if err := os.RemoveAll(filepath.Join(db, "local")); err != nil {
				t.Fatalf("remove local: %v", err)
			}
			if err := os.Symlink(filepath.Join(db, "real-local"), filepath.Join(db, "local")); err != nil {
				t.Fatalf("symlink local: %v", err)
			}
		}, nil, "source.unavailable", "local_db_unavailable"},
		{"local regular file", []string{"core"}, func(db string) {
			if err := os.RemoveAll(filepath.Join(db, "local")); err != nil {
				t.Fatalf("remove local: %v", err)
			}
			writeTestFile(t, filepath.Join(db, "local"), "x", 0o644)
		}, nil, "source.unavailable", "local_db_unavailable"},
		{"missing sync dir", []string{"core"}, removePath("sync"), nil, "source.unavailable", "sync_repository_missing"},
		{"sync symlink", []string{"core"}, func(db string) {
			if err := os.MkdirAll(filepath.Join(db, "real-sync"), 0o755); err != nil {
				t.Fatalf("mkdir: %v", err)
			}
			if err := os.RemoveAll(filepath.Join(db, "sync")); err != nil {
				t.Fatalf("remove sync: %v", err)
			}
			if err := os.Symlink(filepath.Join(db, "real-sync"), filepath.Join(db, "sync")); err != nil {
				t.Fatalf("symlink sync: %v", err)
			}
		}, nil, "source.unavailable", "sync_db_unavailable"},
		{"sync regular file", []string{"core"}, func(db string) {
			if err := os.RemoveAll(filepath.Join(db, "sync")); err != nil {
				t.Fatalf("remove sync: %v", err)
			}
			writeTestFile(t, filepath.Join(db, "sync"), "x", 0o644)
		}, nil, "source.unavailable", "sync_db_unavailable"},
		{"missing marker", []string{"core"}, removePath("local/ALPM_DB_VERSION"), nil, "source.unavailable", "local_db_version_invalid"},
		{"marker symlink", []string{"core"}, func(db string) {
			writeTestFile(t, filepath.Join(db, "real-marker"), "9\n", 0o644)
			if err := os.Remove(filepath.Join(db, "local", "ALPM_DB_VERSION")); err != nil {
				t.Fatalf("remove marker: %v", err)
			}
			if err := os.Symlink(filepath.Join(db, "real-marker"), filepath.Join(db, "local", "ALPM_DB_VERSION")); err != nil {
				t.Fatalf("symlink marker: %v", err)
			}
		}, nil, "source.unavailable", "local_db_version_invalid"},
		{"marker non-regular", []string{"core"}, mkdirPath("local/ALPM_DB_VERSION"), nil, "source.unavailable", "local_db_version_invalid"},
		{"marker empty", []string{"core"}, writePath("local/ALPM_DB_VERSION", ""), nil, "source.unavailable", "local_db_version_invalid"},
		{"marker 33 bytes", []string{"core"}, writePath("local/ALPM_DB_VERSION", strings.Repeat("9", 33)), nil, "source.unavailable", "local_db_version_invalid"},
		{"marker 19 digits", []string{"core"}, writePath("local/ALPM_DB_VERSION", strings.Repeat("9", 19)), nil, "source.unavailable", "local_db_version_invalid"},
		{"marker nondigit", []string{"core"}, writePath("local/ALPM_DB_VERSION", "9x"), nil, "source.unavailable", "local_db_version_invalid"},
		{"marker trailing space", []string{"core"}, writePath("local/ALPM_DB_VERSION", "9 "), nil, "source.unavailable", "local_db_version_invalid"},
		{"marker double newline", []string{"core"}, writePath("local/ALPM_DB_VERSION", "9\n\n"), nil, "source.unavailable", "local_db_version_invalid"},
		{"marker only newline", []string{"core"}, writePath("local/ALPM_DB_VERSION", "\n"), nil, "source.unavailable", "local_db_version_invalid"},
		{"marker unsupported zero", []string{"core"}, writePath("local/ALPM_DB_VERSION", "0"), nil, "source.unavailable", "local_db_unavailable"},
		{"marker unsupported version", []string{"core"}, writePath("local/ALPM_DB_VERSION", "8\n"), nil, "source.unavailable", "local_db_unavailable"},
		{"marker unsupported 18 digits", []string{"core"}, writePath("local/ALPM_DB_VERSION", strings.Repeat("1", 18)), nil, "source.unavailable", "local_db_unavailable"},
		{"zero configured repos", nil, nil, nil, "source.unavailable", "sync_repository_missing"},
		{"missing repo db", []string{"core"}, removePath("sync/core.db"), nil, "source.unavailable", "sync_repository_missing"},
		{"repo db symlink", []string{"core"}, func(db string) {
			writeTestFile(t, filepath.Join(db, "sync", "target.db"), "x", 0o644)
			if err := os.Remove(filepath.Join(db, "sync", "core.db")); err != nil {
				t.Fatalf("remove core db: %v", err)
			}
			if err := os.Symlink(filepath.Join(db, "sync", "target.db"), filepath.Join(db, "sync", "core.db")); err != nil {
				t.Fatalf("symlink repo db: %v", err)
			}
		}, nil, "source.unavailable", "sync_db_unavailable"},
		{"repo db is dir", []string{"core"}, mkdirPath("sync/core.db"), nil, "source.unavailable", "sync_db_unavailable"},
		{"repo db empty", []string{"core"}, writePath("sync/core.db", ""), nil, "source.unavailable", "sync_db_unavailable"},
		{"root kind alt", []string{"core"}, nil, func(c *plannerbridge.ResolvedConfig) { c.Root.Kind = "ALT" }, "policy.root_override_denied", "alternate_root_unsupported"},
		{"root path nonhost", []string{"core"}, nil, func(c *plannerbridge.ResolvedConfig) { c.Root.RootPath = "/alt" }, "policy.root_override_denied", "alternate_root_unsupported"},
		{"allows host mutation false", []string{"core"}, nil, func(c *plannerbridge.ResolvedConfig) { c.Root.AllowsHostMutation = false }, "policy.root_override_denied", "alternate_root_unsupported"},
		{"relative dbpath", []string{"core"}, nil, func(c *plannerbridge.ResolvedConfig) { c.Root.DBPath = "relative/db" }, "config.syntax", "pacman_config_syntax"},
		{"unclean dbpath", []string{"core"}, nil, func(c *plannerbridge.ResolvedConfig) { c.Root.DBPath = "/var/lib/../pacman" }, "config.syntax", "pacman_config_syntax"},
		{"empty dbpath", []string{"core"}, nil, func(c *plannerbridge.ResolvedConfig) { c.Root.DBPath = "" }, "config.syntax", "pacman_config_syntax"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			db := newValidDBTree(t, tc.repos...)
			if tc.setup != nil {
				tc.setup(db)
			}
			cfg := preflightConfig(t, db, tc.repos...)
			if tc.mutate != nil {
				tc.mutate(&cfg)
			}
			before := snapshotTree(t, db)
			err := CheckPreflight(cfg)
			ae := requireAcqError(t, err, tc.wantCode, tc.wantReason)
			after := snapshotTree(t, db)
			if !reflect.DeepEqual(before, after) {
				t.Fatalf("preflight failure changed tree:\nbefore=%v\nafter=%v", before, after)
			}
			checkNoDbLock(t, after)
			if strings.Contains(err.Error(), db) {
				t.Fatalf("error text leaked DB path: %v", err)
			}
			if strings.Contains(fmt.Sprint(ae.Details), db) || strings.Contains(ae.Subject, "/") || strings.Contains(ae.Field, "/") {
				t.Fatalf("error details/field leaked path: %#v", ae)
			}
			if tc.wantCode == "policy.root_override_denied" {
				wantDetails := map[string]any{"operation": "remove", "reason": "alternate_root_unsupported"}
				if !reflect.DeepEqual(ae.Details, wantDetails) {
					t.Fatalf("details = %#v, want exactly %#v", ae.Details, wantDetails)
				}
			}
		})
	}
}

func TestPreflightAcceptsValidMarkerForms(t *testing.T) {
	for _, tc := range []struct {
		name    string
		content string
	}{
		{"one byte digit", "9"},
		{"digit trailing lf", "9\n"},
		{"leading zero numeric", "09\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			db := newValidDBTree(t, "core")
			writeTestFile(t, filepath.Join(db, "local", "ALPM_DB_VERSION"), tc.content, 0o644)
			cfg := preflightConfig(t, db, "core")
			if err := CheckPreflight(cfg); err != nil {
				t.Fatalf("CheckPreflight: %v", err)
			}
		})
	}
}

func TestPreflightUnsupportedMarkerVersion(t *testing.T) {
	results := []struct {
		content string
		reason  string
	}{
		{"abc", "local_db_version_invalid"},
		{"9 9", "local_db_version_invalid"},
		{"9\n\n", "local_db_version_invalid"},
		{"", "local_db_version_invalid"},
		{"0", "local_db_unavailable"},
		{"1", "local_db_unavailable"},
		{"8\n", "local_db_unavailable"},
		{"10", "local_db_unavailable"},
		{strings.Repeat("9", 18), "local_db_unavailable"},
		{strings.Repeat("9", 19), "local_db_version_invalid"},
	}
	for _, tc := range results {
		t.Run(fmt.Sprintf("marker_%q", tc.content), func(t *testing.T) {
			db := newValidDBTree(t, "core")
			writeTestFile(t, filepath.Join(db, "local", "ALPM_DB_VERSION"), tc.content, 0o644)
			cfg := preflightConfig(t, db, "core")
			err := CheckPreflight(cfg)
			ae := requireAcqError(t, err, "source.unavailable", tc.reason)
			if strings.Contains(fmt.Sprint(ae.Details), tc.content) && tc.content != "" {
				t.Fatalf("error details leaked marker content: %#v", ae.Details)
			}
			if strings.Contains(err.Error(), tc.content) && tc.content != "" {
				t.Fatalf("error text leaked marker content: %v", err)
			}
		})
	}
}

func TestPreflightPermissionMapping(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("permission preflight tests require non-root euid (process is euid 0)")
	}
	cases := []struct {
		name    string
		target  string
		mode    os.FileMode
		restore os.FileMode
	}{
		{"local dir unreadable", "local", 0o000, 0o755},
		{"marker unreadable", "local/ALPM_DB_VERSION", 0o000, 0o644},
		{"sync dir unreadable", "sync", 0o000, 0o755},
		{"repo db unreadable", "sync/core.db", 0o000, 0o644},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			db := newValidDBTree(t, "core")
			cfg := preflightConfig(t, db, "core")
			target := filepath.Join(db, tc.target)
			if err := os.Chmod(target, tc.mode); err != nil {
				t.Fatalf("chmod %s: %v", target, err)
			}
			t.Cleanup(func() { _ = os.Chmod(target, tc.restore) })

			err := CheckPreflight(cfg)
			ae := requireAcqError(t, err, "environment.permission", "orphan_preflight_permission")
			if len(ae.Details) != 2 || ae.Details["operation"] != "remove" || ae.Details["reason"] != "orphan_preflight_permission" {
				t.Fatalf("details = %#v", ae.Details)
			}

			runner := newRecordingRunner()
			runner.enqueueResult(pacman.Result{Stdout: validQiiOutput()}, nil)
			runner.enqueueResult(pacman.Result{Stdout: validSlqOutput()}, nil)
			acq, err := New(runner, cfg, orphan.Policy{})
			if err != nil {
				t.Fatalf("New: %v", err)
			}
			res, err := acq.Acquire(context.Background())
			if res != nil {
				t.Fatalf("result = %#v, want nil", res)
			}
			requireAcqError(t, err, "environment.permission", "orphan_preflight_permission")
			if runner.callCount() != 0 {
				t.Fatalf("runner calls = %d, want 0", runner.callCount())
			}
		})
	}
}

func TestPreflightInjectedSeamsNoDbLockProbe(t *testing.T) {
	db := newValidDBTree(t, "core")
	cfg := preflightConfig(t, db, "core")
	acq, err := New(newRecordingRunner(), cfg, orphan.Policy{})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	var ltPaths, openPaths []string
	acq.Lstat = func(p string) (os.FileInfo, error) {
		ltPaths = append(ltPaths, p)
		return os.Lstat(p)
	}
	acq.Open = func(p string) (*os.File, error) {
		openPaths = append(openPaths, p)
		return productionOpen(p)
	}
	if err := CheckPreflightSeams(cfg, acq.Lstat, acq.Open); err != nil {
		t.Fatalf("seams preflight: %v", err)
	}
	if len(ltPaths) == 0 || len(openPaths) == 0 {
		t.Fatalf("injected seams not used: lstat=%d open=%d", len(ltPaths), len(openPaths))
	}
	for _, p := range append(append([]string{}, ltPaths...), openPaths...) {
		if filepath.Base(p) == "db.lck" {
			t.Fatalf("preflight probed db.lck: %s", p)
		}
	}

	acq.Lstat = func(p string) (os.FileInfo, error) {
		if filepath.Base(p) == "ALPM_DB_VERSION" {
			return nil, &os.PathError{Op: "lstat", Path: p, Err: syscall.EACCES}
		}
		return os.Lstat(p)
	}
	err = CheckPreflightSeams(cfg, acq.Lstat, acq.Open)
	requireAcqError(t, err, "environment.permission", "orphan_preflight_permission")
}

// CheckPreflightSeams mirrors preflight with explicit seams for tests in this
// package while production CheckPreflight always uses the production filesystem.
func CheckPreflightSeams(cfg plannerbridge.ResolvedConfig, lstat func(string) (os.FileInfo, error), open func(string) (*os.File, error)) error {
	_, err := preflight(cfg, lstat, open)
	return err
}

func TestValidSyncMtime(t *testing.T) {
	if validSyncMtime(time.Time{}) {
		t.Fatal("zero mtime must be invalid")
	}
	if validSyncMtime(time.Unix(0, 0)) {
		t.Fatal("epoch mtime must be invalid")
	}
	if validSyncMtime(time.Unix(-1, 0)) {
		t.Fatal("pre-epoch mtime must be invalid")
	}
	if !validSyncMtime(time.Unix(1, 0)) {
		t.Fatal("positive mtime must be valid")
	}
}
