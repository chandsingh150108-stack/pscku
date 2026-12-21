package orphanacq

import (
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"syscall"
	"testing"
	"time"

	"pscku/internal/plannerbridge"
)

func indPreflightConfig(t *testing.T, db string, repos ...string) plannerbridge.ResolvedConfig {
	t.Helper()
	return indResolve(t, indPacmanConfig(db, repos))
}

func TestIndependentPreflightReadOnlyNoLockNoWrites(t *testing.T) {
	db := indDBTree(t, "core", "extra")
	cfg := indPreflightConfig(t, db, "core", "extra")
	before := indTreeState(t, db)

	var touched []string
	lstat := func(p string) (os.FileInfo, error) {
		touched = append(touched, "lstat:"+p)
		return os.Lstat(p)
	}
	open := func(p string) (*os.File, error) {
		touched = append(touched, "open:"+p)
		return productionOpen(p)
	}
	obs, err := preflight(cfg, lstat, open)
	if err != nil {
		t.Fatalf("preflight: %v", err)
	}
	if len(obs) != 2 || obs[0].Repo != "core" || obs[1].Repo != "extra" {
		t.Fatalf("observations = %#v, want configured repo order", obs)
	}
	if after := indTreeState(t, db); !reflect.DeepEqual(before, after) {
		t.Fatalf("preflight changed tree:\nbefore=%v\nafter=%v", before, after)
	}
	after := indTreeState(t, db)
	indAssertNoDbLock(t, after)
	if len(touched) < 4 {
		t.Fatalf("injected seams were not exercised: %#v", touched)
	}
	for _, entry := range touched {
		p := strings.TrimPrefix(strings.TrimPrefix(entry, "lstat:"), "open:")
		if filepath.Base(p) == "db.lck" {
			t.Fatalf("preflight probed db.lck: %s", entry)
		}
		if strings.Contains(p, "db.lck") {
			t.Fatalf("preflight touched db.lck path: %s", entry)
		}
	}

	if err := CheckPreflight(cfg); err != nil {
		t.Fatalf("CheckPreflight: %v", err)
	}
	if afterProduction := indTreeState(t, db); !reflect.DeepEqual(before, afterProduction) {
		t.Fatalf("CheckPreflight changed tree:\nbefore=%v\nafter=%v", before, afterProduction)
	}
	indAssertNoDbLock(t, indTreeState(t, db))

	// Failure path must create no directories/locks and probe no db.lck.
	if err := os.Remove(filepath.Join(db, "sync", "extra.db")); err != nil {
		t.Fatalf("remove extra db: %v", err)
	}
	failBefore := indTreeState(t, db)
	var failTouched []string
	failLstat := func(p string) (os.FileInfo, error) {
		failTouched = append(failTouched, "lstat:"+p)
		return os.Lstat(p)
	}
	failOpen := func(p string) (*os.File, error) {
		failTouched = append(failTouched, "open:"+p)
		return productionOpen(p)
	}
	_, err = preflight(cfg, failLstat, failOpen)
	indRequireAcqError(t, err, "source.unavailable", "sync_repository_missing")
	failAfter := indTreeState(t, db)
	if !reflect.DeepEqual(failBefore, failAfter) {
		t.Fatalf("failed preflight changed tree:\nbefore=%v\nafter=%v", failBefore, failAfter)
	}
	indAssertNoDbLock(t, failAfter)
	for _, entry := range failTouched {
		if strings.Contains(entry, "db.lck") {
			t.Fatalf("failed preflight touched db.lck: %s", entry)
		}
	}
	err = CheckPreflight(cfg)
	indRequireAcqError(t, err, "source.unavailable", "sync_repository_missing")
	if after := indTreeState(t, db); !reflect.DeepEqual(failBefore, after) {
		t.Fatalf("failed CheckPreflight changed tree:\nbefore=%v\nafter=%v", failBefore, after)
	}
}

func TestIndependentPreflightMissingUnsafeMalformed(t *testing.T) {
	removeRel := func(rel string) func(string) {
		return func(db string) {
			if err := os.RemoveAll(filepath.Join(db, filepath.FromSlash(rel))); err != nil {
				t.Fatalf("remove %s: %v", rel, err)
			}
		}
	}
	writeRel := func(rel, content string) func(string) {
		return func(db string) {
			p := filepath.Join(db, filepath.FromSlash(rel))
			_ = os.RemoveAll(p)
			indWriteFile(t, p, content, 0o644)
		}
	}
	mkdirRel := func(rel string) func(string) {
		return func(db string) {
			p := filepath.Join(db, filepath.FromSlash(rel))
			_ = os.RemoveAll(p)
			if err := os.MkdirAll(p, 0o755); err != nil {
				t.Fatalf("mkdir %s: %v", rel, err)
			}
		}
	}
	symlinkLocal := func(db string) {
		if err := os.MkdirAll(filepath.Join(db, "real-local"), 0o755); err != nil {
			t.Fatalf("mkdir real-local: %v", err)
		}
		if err := os.RemoveAll(filepath.Join(db, "local")); err != nil {
			t.Fatalf("remove local: %v", err)
		}
		if err := os.Symlink(filepath.Join(db, "real-local"), filepath.Join(db, "local")); err != nil {
			t.Fatalf("symlink local: %v", err)
		}
	}
	symlinkSync := func(db string) {
		if err := os.MkdirAll(filepath.Join(db, "real-sync"), 0o755); err != nil {
			t.Fatalf("mkdir real-sync: %v", err)
		}
		if err := os.RemoveAll(filepath.Join(db, "sync")); err != nil {
			t.Fatalf("remove sync: %v", err)
		}
		if err := os.Symlink(filepath.Join(db, "real-sync"), filepath.Join(db, "sync")); err != nil {
			t.Fatalf("symlink sync: %v", err)
		}
	}
	symlinkMarker := func(db string) {
		indWriteFile(t, filepath.Join(db, "local", "real-marker"), "9\n", 0o644)
		marker := filepath.Join(db, "local", "ALPM_DB_VERSION")
		if err := os.Remove(marker); err != nil {
			t.Fatalf("remove marker: %v", err)
		}
		if err := os.Symlink(filepath.Join(db, "local", "real-marker"), marker); err != nil {
			t.Fatalf("symlink marker: %v", err)
		}
	}
	symlinkRepoDB := func(db string) {
		indWriteFile(t, filepath.Join(db, "sync", "target.db"), "target\n", 0o644)
		repoDB := filepath.Join(db, "sync", "core.db")
		if err := os.Remove(repoDB); err != nil {
			t.Fatalf("remove core db: %v", err)
		}
		if err := os.Symlink(filepath.Join(db, "sync", "target.db"), repoDB); err != nil {
			t.Fatalf("symlink repo db: %v", err)
		}
	}

	cases := []struct {
		name       string
		setup      func(string)
		wantReason string
		secrets    []string
	}{
		{"missing local dir", removeRel("local"), "local_db_unavailable", nil},
		{"local dir symlink", symlinkLocal, "local_db_unavailable", nil},
		{"local path regular file", func(db string) {
			if err := os.RemoveAll(filepath.Join(db, "local")); err != nil {
				t.Fatalf("remove local: %v", err)
			}
			indWriteFile(t, filepath.Join(db, "local"), "x", 0o644)
		}, "local_db_unavailable", nil},
		{"missing sync dir", removeRel("sync"), "sync_repository_missing", nil},
		{"sync dir symlink", symlinkSync, "sync_db_unavailable", nil},
		{"sync path regular file", func(db string) {
			if err := os.RemoveAll(filepath.Join(db, "sync")); err != nil {
				t.Fatalf("remove sync: %v", err)
			}
			indWriteFile(t, filepath.Join(db, "sync"), "x", 0o644)
		}, "sync_db_unavailable", nil},
		{"missing ALPM marker", removeRel("local/ALPM_DB_VERSION"), "local_db_version_invalid", nil},
		{"ALPM marker symlink", symlinkMarker, "local_db_version_invalid", nil},
		{"ALPM marker directory", mkdirRel("local/ALPM_DB_VERSION"), "local_db_version_invalid", nil},
		{"ALPM marker empty", writeRel("local/ALPM_DB_VERSION", ""), "local_db_version_invalid", nil},
		{"ALPM marker 33 bytes", writeRel("local/ALPM_DB_VERSION", strings.Repeat("9", 33)), "local_db_version_invalid", nil},
		{"ALPM marker 32 digits", writeRel("local/ALPM_DB_VERSION", strings.Repeat("9", 32)), "local_db_version_invalid", nil},
		{"ALPM marker 19 digits", writeRel("local/ALPM_DB_VERSION", strings.Repeat("9", 19)), "local_db_version_invalid", nil},
		{"ALPM marker newline only", writeRel("local/ALPM_DB_VERSION", "\n"), "local_db_version_invalid", nil},
		{"ALPM marker double newline", writeRel("local/ALPM_DB_VERSION", "9\n\n"), "local_db_version_invalid", nil},
		{"ALPM marker trailing space", writeRel("local/ALPM_DB_VERSION", "9 "), "local_db_version_invalid", nil},
		{"ALPM marker non-digit", writeRel("local/ALPM_DB_VERSION", "9x"), "local_db_version_invalid", nil},
		{"ALPM marker secret malformed", writeRel("local/ALPM_DB_VERSION", "SECRET_MARKER"), "local_db_version_invalid", []string{"SECRET_MARKER"}},
		{"ALPM marker unsupported zero", writeRel("local/ALPM_DB_VERSION", "0"), "local_db_unavailable", nil},
		{"ALPM marker unsupported eight", writeRel("local/ALPM_DB_VERSION", "8\n"), "local_db_unavailable", nil},
		{"ALPM marker 18-digit unsupported", writeRel("local/ALPM_DB_VERSION", "000000000000000008"), "local_db_unavailable", nil},
		{"missing repo db", removeRel("sync/core.db"), "sync_repository_missing", nil},
		{"repo db symlink", symlinkRepoDB, "sync_db_unavailable", nil},
		{"repo db directory", mkdirRel("sync/core.db"), "sync_db_unavailable", nil},
		{"repo db empty", writeRel("sync/core.db", ""), "sync_db_unavailable", nil},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			db := indDBTree(t, "core")
			tc.setup(db)
			cfg := indPreflightConfig(t, db, "core")
			before := indTreeState(t, db)
			var touched []string
			lstat := func(p string) (os.FileInfo, error) {
				touched = append(touched, p)
				return os.Lstat(p)
			}
			open := func(p string) (*os.File, error) {
				touched = append(touched, p)
				return productionOpen(p)
			}
			obs, err := preflight(cfg, lstat, open)
			if len(obs) != 0 {
				t.Fatalf("failed preflight returned observations: %#v", obs)
			}
			ae := indRequireAcqError(t, err, "source.unavailable", tc.wantReason)
			indAssertNoLeak(t, err, append([]string{db}, tc.secrets...)...)
			if ae.Subject != "" && strings.Contains(ae.Subject, "/") {
				t.Fatalf("error subject leaked path: %#v", ae)
			}
			if strings.Contains(ae.Field, "/") {
				t.Fatalf("error field leaked path: %#v", ae)
			}
			after := indTreeState(t, db)
			if !reflect.DeepEqual(before, after) {
				t.Fatalf("failed preflight changed tree:\nbefore=%v\nafter=%v", before, after)
			}
			indAssertNoDbLock(t, after)
			for _, p := range touched {
				if strings.Contains(p, "db.lck") {
					t.Fatalf("failed preflight probed db.lck: %s", p)
				}
			}
		})
	}

	t.Run("zero configured repositories", func(t *testing.T) {
		db := indDBTree(t)
		cfg := indPreflightConfig(t, db)
		before := indTreeState(t, db)
		calls := 0
		obs, err := preflight(cfg, func(p string) (os.FileInfo, error) {
			calls++
			return os.Lstat(p)
		}, func(p string) (*os.File, error) {
			calls++
			return productionOpen(p)
		})
		if len(obs) != 0 {
			t.Fatalf("observations = %#v, want nil", obs)
		}
		indRequireAcqError(t, err, "source.unavailable", "sync_repository_missing")
		if calls != 0 {
			t.Fatalf("preflight accessed filesystem with zero repos: %d calls", calls)
		}
		if after := indTreeState(t, db); !reflect.DeepEqual(before, after) {
			t.Fatalf("zero-repo preflight changed tree:\nbefore=%v\nafter=%v", before, after)
		}
		indAssertNoDbLock(t, indTreeState(t, db))
	})

	t.Run("missing DBPath is not created", func(t *testing.T) {
		dbPath := filepath.Join(t.TempDir(), "absent-db-dir")
		cfg := indPreflightConfig(t, dbPath, "core")
		obs, err := preflight(cfg, os.Lstat, productionOpen)
		if len(obs) != 0 {
			t.Fatalf("observations = %#v, want nil", obs)
		}
		indRequireAcqError(t, err, "source.unavailable", "local_db_unavailable")
		if _, statErr := os.Lstat(dbPath); !os.IsNotExist(statErr) {
			t.Fatalf("preflight created or touched DBPath: stat err = %v", statErr)
		}
		err = CheckPreflight(cfg)
		indRequireAcqError(t, err, "source.unavailable", "local_db_unavailable")
		if _, statErr := os.Lstat(dbPath); !os.IsNotExist(statErr) {
			t.Fatalf("CheckPreflight created or touched DBPath: stat err = %v", statErr)
		}
	})
}

func TestIndependentPreflightAcceptedMarkerBoundaries(t *testing.T) {
	contents := []struct {
		name    string
		content string
	}{
		{"single digit one byte", "9"},
		{"digit plus final LF", "9\n"},
		{"leading zero and LF", "09\n"},
		{"18-digit zero-padded match", "000000000000000009"},
		{"18-digit plus final LF", "000000000000000009\n"},
	}
	for _, tc := range contents {
		t.Run(tc.name, func(t *testing.T) {
			db := indDBTree(t, "core")
			indWriteFile(t, filepath.Join(db, "local", "ALPM_DB_VERSION"), tc.content, 0o644)
			cfg := indPreflightConfig(t, db, "core")
			obs, err := preflight(cfg, os.Lstat, productionOpen)
			if err != nil {
				t.Fatalf("preflight rejected accepted marker %q (len %d): %v", tc.content, len(tc.content), err)
			}
			if len(obs) != 1 || obs[0].Repo != "core" || !obs[0].Valid {
				t.Fatalf("observations = %#v", obs)
			}
		})
	}
}

func TestIndependentPreflightRootAndDBPathDefense(t *testing.T) {
	db := indDBTree(t, "core")
	base := indPreflightConfig(t, db, "core")
	cases := []struct {
		name       string
		mutate     func(*plannerbridge.ResolvedConfig)
		wantCode   string
		wantReason string
		secrets    []string
	}{
		{"root kind non-host", func(c *plannerbridge.ResolvedConfig) { c.Root.Kind = "ALT" }, "policy.root_override_denied", "alternate_root_unsupported", nil},
		{"root path non-host", func(c *plannerbridge.ResolvedConfig) { c.Root.RootPath = "/SECRET_MNT" }, "policy.root_override_denied", "alternate_root_unsupported", []string{"SECRET_MNT"}},
		{"host mutation disallowed", func(c *plannerbridge.ResolvedConfig) { c.Root.AllowsHostMutation = false }, "policy.root_override_denied", "alternate_root_unsupported", nil},
		{"relative dbpath", func(c *plannerbridge.ResolvedConfig) { c.Root.DBPath = "relative/SECRET_DB" }, "config.syntax", "pacman_config_syntax", []string{"SECRET_DB"}},
		{"unclean dbpath", func(c *plannerbridge.ResolvedConfig) { c.Root.DBPath = "/var/lib/../SECRET_DB" }, "config.syntax", "pacman_config_syntax", []string{"SECRET_DB"}},
		{"empty dbpath", func(c *plannerbridge.ResolvedConfig) { c.Root.DBPath = "" }, "config.syntax", "pacman_config_syntax", nil},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := base
			tc.mutate(&cfg)
			before := indTreeState(t, db)
			calls := 0
			obs, err := preflight(cfg, func(p string) (os.FileInfo, error) {
				calls++
				return os.Lstat(p)
			}, func(p string) (*os.File, error) {
				calls++
				return productionOpen(p)
			})
			if len(obs) != 0 {
				t.Fatalf("observations = %#v, want nil", obs)
			}
			ae := indRequireAcqError(t, err, tc.wantCode, tc.wantReason)
			indAssertNoLeak(t, err, append([]string{db}, tc.secrets...)...)
			if strings.Contains(fmt.Sprintf("%#v", ae), db) {
				t.Fatalf("error leaked db path: %#v", ae)
			}
			if calls != 0 {
				t.Fatalf("unsafe root/dbpath triggered filesystem calls: %d", calls)
			}
			if after := indTreeState(t, db); !reflect.DeepEqual(before, after) {
				t.Fatalf("root gate changed tree:\nbefore=%v\nafter=%v", before, after)
			}
		})
	}
}

func TestIndependentPreflightPermissionMapping(t *testing.T) {
	type permissionCase struct {
		name   string
		target string // relative to DBPath, slash-separated
		seam   string // "lstat" or "open"
		err    func(path string) error
	}
	pathErr := func(op string, errno error) func(string) error {
		return func(p string) error {
			return &os.PathError{Op: op, Path: p, Err: errno}
		}
	}
	wrapped := func(op string, errno error) func(string) error {
		return func(p string) error {
			return fmt.Errorf("injected: %w", &os.PathError{Op: op, Path: p, Err: errno})
		}
	}
	cases := []permissionCase{
		{"local dir lstat EACCES", "local", "lstat", pathErr("lstat", syscall.EACCES)},
		{"local dir open EPERM", "local", "open", pathErr("open", syscall.EPERM)},
		{"marker lstat EPERM", "local/ALPM_DB_VERSION", "lstat", pathErr("lstat", syscall.EPERM)},
		{"marker open os.ErrPermission", "local/ALPM_DB_VERSION", "open", pathErr("open", os.ErrPermission)},
		{"marker open wrapped EACCES", "local/ALPM_DB_VERSION", "open", wrapped("open", syscall.EACCES)},
		{"sync dir lstat EACCES", "sync", "lstat", pathErr("lstat", syscall.EACCES)},
		{"sync dir open EPERM", "sync", "open", pathErr("open", syscall.EPERM)},
		{"repo db lstat EACCES", "sync/core.db", "lstat", pathErr("lstat", syscall.EACCES)},
		{"repo db open EPERM", "sync/core.db", "open", pathErr("open", syscall.EPERM)},
		{"repo db open wrapped os.ErrPermission", "sync/core.db", "open", wrapped("open", os.ErrPermission)},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			db := indDBTree(t, "core")
			cfg := indPreflightConfig(t, db, "core")
			target := filepath.Join(db, filepath.FromSlash(tc.target))
			before := indTreeState(t, db)
			var visited []string
			lstat := func(p string) (os.FileInfo, error) {
				visited = append(visited, p)
				if tc.seam == "lstat" && p == target {
					return nil, tc.err(p)
				}
				return os.Lstat(p)
			}
			open := func(p string) (*os.File, error) {
				visited = append(visited, p)
				if tc.seam == "open" && p == target {
					return nil, tc.err(p)
				}
				return productionOpen(p)
			}
			obs, err := preflight(cfg, lstat, open)
			if len(obs) != 0 {
				t.Fatalf("permission failure returned observations: %#v", obs)
			}
			indRequireAcqError(t, err, "environment.permission", "orphan_preflight_permission")
			indAssertNoLeak(t, err, db)
			if after := indTreeState(t, db); !reflect.DeepEqual(before, after) {
				t.Fatalf("permission failure changed tree:\nbefore=%v\nafter=%v", before, after)
			}
			indAssertNoDbLock(t, indTreeState(t, db))
			for _, p := range visited {
				if strings.Contains(p, "db.lck") {
					t.Fatalf("permission preflight probed db.lck: %s", p)
				}
			}
		})
	}
}

func TestIndependentPreflightObservationsOrderValidity(t *testing.T) {
	repos := []string{"zeta", "core", "extra"}
	db := indDBTree(t, repos...)
	cfg := indPreflightConfig(t, db, repos...)
	if len(cfg.OfficialRepos) != len(repos) {
		t.Fatalf("resolved repos = %#v", cfg.OfficialRepos)
	}

	mtimes := []time.Time{
		time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC),
		time.Date(2025, 6, 7, 8, 9, 10, 0, time.UTC),
		time.Date(2024, 11, 12, 13, 14, 15, 0, time.UTC),
	}
	for i, repo := range repos {
		p := filepath.Join(db, "sync", repo+".db")
		if err := os.Chtimes(p, mtimes[i], mtimes[i]); err != nil {
			t.Fatalf("chtimes %s: %v", repo, err)
		}
	}
	obs, err := preflight(cfg, os.Lstat, productionOpen)
	if err != nil {
		t.Fatalf("preflight: %v", err)
	}
	if len(obs) != len(repos) {
		t.Fatalf("observations = %#v, want %d", obs, len(repos))
	}
	for i, repo := range repos {
		if obs[i].Repo != repo {
			t.Fatalf("observation[%d].Repo = %q, want %q (configured order)", i, obs[i].Repo, repo)
		}
		if !obs[i].Valid {
			t.Fatalf("observation[%d].Valid = false for positive mtime", i)
		}
		if obs[i].FetchedAt.Location() != time.UTC {
			t.Fatalf("observation[%d].FetchedAt location = %v, want UTC", i, obs[i].FetchedAt.Location())
		}
		info, statErr := os.Lstat(filepath.Join(db, "sync", repo+".db"))
		if statErr != nil {
			t.Fatalf("lstat %s: %v", repo, statErr)
		}
		if !obs[i].FetchedAt.Equal(info.ModTime().UTC()) {
			t.Fatalf("observation[%d].FetchedAt = %v, want %v", i, obs[i].FetchedAt, info.ModTime().UTC())
		}
	}

	// A changed positive mtime is reflected in FetchedAt and preserves order.
	updated := time.Date(2027, 2, 3, 4, 5, 6, 0, time.UTC)
	corePath := filepath.Join(db, "sync", "core.db")
	if err := os.Chtimes(corePath, updated, updated); err != nil {
		t.Fatalf("chtimes core update: %v", err)
	}
	obs2, err := preflight(cfg, os.Lstat, productionOpen)
	if err != nil {
		t.Fatalf("preflight after mtime change: %v", err)
	}
	for i := range repos {
		if obs2[i].Repo != obs[i].Repo || !obs2[i].Valid {
			t.Fatalf("observation order/valid changed: %#v", obs2)
		}
	}
	coreInfo, err := os.Lstat(corePath)
	if err != nil {
		t.Fatalf("lstat core updated: %v", err)
	}
	if !obs2[1].FetchedAt.Equal(coreInfo.ModTime().UTC()) {
		t.Fatalf("updated core FetchedAt = %v, want %v", obs2[1].FetchedAt, coreInfo.ModTime().UTC())
	}

	if validSyncMtime(time.Time{}) || validSyncMtime(time.Unix(0, 0)) || validSyncMtime(time.Unix(-1, 0)) {
		t.Fatal("zero/epoch/pre-epoch mtime must be invalid")
	}
	if !validSyncMtime(time.Unix(1, 0)) {
		t.Fatal("positive mtime must be valid")
	}

	t.Run("epoch mtime observation invalid", func(t *testing.T) {
		extraPath := filepath.Join(db, "sync", "extra.db")
		epoch := time.Unix(0, 0)
		if err := os.Chtimes(extraPath, epoch, epoch); err != nil {
			t.Fatalf("chtimes extra epoch: %v", err)
		}
		actual, err := os.Lstat(extraPath)
		if err != nil {
			t.Fatalf("lstat extra epoch: %v", err)
		}
		if actual.ModTime().Unix() > 0 {
			t.Skipf("filesystem did not retain epoch mtime: %v", actual.ModTime())
		}
		obs3, err := preflight(cfg, os.Lstat, productionOpen)
		if err != nil {
			t.Fatalf("preflight epoch: %v", err)
		}
		if len(obs3) != len(repos) {
			t.Fatalf("observations = %#v", obs3)
		}
		if obs3[2].Repo != "extra" || obs3[2].Valid {
			t.Fatalf("extra observation = %#v, want Repo=extra Valid=false", obs3[2])
		}
		if !obs3[2].FetchedAt.Equal(actual.ModTime().UTC()) {
			t.Fatalf("extra FetchedAt = %v, want %v", obs3[2].FetchedAt, actual.ModTime().UTC())
		}
		for i := 0; i < 2; i++ {
			if !obs3[i].Valid {
				t.Fatalf("positive mtime observation[%d] became invalid: %#v", i, obs3[i])
			}
		}
	})
}
