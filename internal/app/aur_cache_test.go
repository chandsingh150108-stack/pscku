package app

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"pscku/internal/aur"
	"pscku/internal/aurcache"
	"pscku/internal/aurmeta"
	"pscku/internal/cachemanage"
	"pscku/internal/cacherefs"
	"pscku/internal/cliargs"
	"pscku/internal/errs"
	"pscku/internal/jsonout"
	"pscku/internal/locks"
	"pscku/internal/pacman"
	"pscku/internal/paths"
	"pscku/internal/repair"
)

func cacheTestPaths(t *testing.T, e *testEnv) paths.Paths {
	t.Helper()
	p, err := paths.Resolve(envMap(e.env))
	if err != nil {
		t.Fatalf("paths.Resolve: %v", err)
	}
	return p
}

func cacheTestStore(t *testing.T, e *testEnv) *aurcache.Store {
	t.Helper()
	p := cacheTestPaths(t, e)
	stateRoot := p.CacheDir
	if p.StateAvailable && p.StateV1Dir != "" {
		stateRoot = p.StateV1Dir
	}
	lk, err := locks.NewRoots(p.CacheDir, stateRoot)
	if err != nil {
		t.Fatalf("locks.NewRoots: %v", err)
	}
	store, err := aurcache.NewStore(p.CacheDir, lk, e.deps.Now, nil)
	if err != nil {
		t.Fatalf("aurcache.NewStore: %v", err)
	}
	return store
}

func seedAURSearchCache(t *testing.T, e *testEnv, term string, rows []aur.Package, fetchedAt time.Time) {
	t.Helper()
	snap, err := aurcache.NormalizeSearch(rows)
	if err != nil {
		t.Fatalf("NormalizeSearch: %v", err)
	}
	key, err := aurcache.SearchKey(term)
	if err != nil {
		t.Fatalf("SearchKey: %v", err)
	}
	if _, err := cacheTestStore(t, e).Commit(context.Background(), aurcache.OpSearch, key, snap, fetchedAt); err != nil {
		t.Fatalf("seed search cache: %v", err)
	}
}

func seedAURInfoCache(t *testing.T, e *testEnv, batch []string, rows []aur.Package, fetchedAt time.Time) {
	t.Helper()
	snap, err := aurcache.NormalizeInfo(rows)
	if err != nil {
		t.Fatalf("NormalizeInfo: %v", err)
	}
	key, err := aurcache.InfoBatchKey(batch)
	if err != nil {
		t.Fatalf("InfoBatchKey: %v", err)
	}
	if _, err := cacheTestStore(t, e).Commit(context.Background(), aurcache.OpInfo, key, snap, fetchedAt); err != nil {
		t.Fatalf("seed info cache: %v", err)
	}
}

func snapshotTree(t *testing.T, root string) map[string]string {
	t.Helper()
	out := map[string]string{}
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			if os.IsNotExist(err) && path == root {
				return nil
			}
			return err
		}
		rel, relErr := filepath.Rel(root, path)
		if relErr != nil {
			return relErr
		}
		if rel == "." {
			return nil
		}
		info, lerr := os.Lstat(path)
		if lerr != nil {
			return lerr
		}
		if info.Mode()&os.ModeSymlink != 0 {
			target, _ := os.Readlink(path)
			out[rel] = fmt.Sprintf("symlink:%s", target)
			return nil
		}
		if info.IsDir() {
			out[rel+"/"] = fmt.Sprintf("dir:%04o", info.Mode().Perm())
			return nil
		}
		data, rerr := os.ReadFile(path)
		if rerr != nil {
			return rerr
		}
		sum := sha256.Sum256(data)
		out[rel] = fmt.Sprintf("file:%04o:%x", info.Mode().Perm(), sum)
		return nil
	})
	if err != nil && !os.IsNotExist(err) {
		t.Fatalf("snapshotTree(%q): %v", root, err)
	}
	return out
}

func assertTreeUnchanged(t *testing.T, label string, before, after map[string]string) {
	t.Helper()
	if len(before) != len(after) {
		t.Fatalf("%s changed tree size: before=%d after=%d\nbefore=%v\nafter=%v", label, len(before), len(after), before, after)
	}
	for k, v := range before {
		if after[k] != v {
			t.Fatalf("%s changed %s: before=%q after=%q", label, k, v, after[k])
		}
	}
}

func findAURFreshness(t *testing.T, data map[string]any) map[string]any {
	t.Helper()
	raw, ok := data["freshness"].([]any)
	if !ok {
		t.Fatalf("freshness missing/not array: %v", data)
	}
	var found map[string]any
	for _, r := range raw {
		f, ok := r.(map[string]any)
		if !ok {
			t.Fatalf("freshness entry = %v", r)
		}
		src, _ := f["source"].(map[string]any)
		if src["kind"] == "aur" {
			if found != nil {
				t.Fatalf("multiple AUR freshness entries: %v", raw)
			}
			found = f
		}
	}
	if found == nil {
		t.Fatalf("AUR freshness missing: %v", raw)
	}
	return found
}

func requireFreshnessFields(t *testing.T, f map[string]any, offline, stale bool, fetched string, age any) {
	t.Helper()
	src, _ := f["source"].(map[string]any)
	if src["kind"] != "aur" || src["id"] != "aur" {
		t.Fatalf("freshness source = %v", src)
	}
	if f["offline"] != offline || f["stale"] != stale {
		t.Fatalf("freshness offline/stale = %v/%v, want %v/%v", f["offline"], f["stale"], offline, stale)
	}
	if f["revision"] != nil {
		t.Fatalf("freshness revision = %v, want null", f["revision"])
	}
	if fetched == "" {
		if f["fetched_at"] != nil {
			t.Fatalf("freshness fetched_at = %v, want null", f["fetched_at"])
		}
	} else if f["fetched_at"] != fetched {
		t.Fatalf("freshness fetched_at = %v, want %s", f["fetched_at"], fetched)
	}
	switch want := age.(type) {
	case nil:
		if f["age_seconds"] != nil {
			t.Fatalf("freshness age_seconds = %v, want null", f["age_seconds"])
		}
	case float64:
		if f["age_seconds"] != want {
			t.Fatalf("freshness age_seconds = %v, want %v", f["age_seconds"], want)
		}
	case int:
		if f["age_seconds"] != float64(want) {
			t.Fatalf("freshness age_seconds = %v, want %d", f["age_seconds"], want)
		}
	default:
		t.Fatalf("unsupported age want %T", age)
	}
}

func emittedFailure(t *testing.T, command string, fail *appFailure) (map[string]any, string) {
	t.Helper()
	if fail == nil {
		t.Fatal("nil failure")
	}
	var stdout, stderr bytes.Buffer
	writer := jsonout.New(&stdout, &stderr, jsonout.Options{JSON: true, Verbose: true, NoColor: true})
	if err := writer.EmitError(command, fail.err); err != nil {
		t.Fatalf("EmitError: %v", err)
	}
	env := decodeEnvelope(t, stdout.String())
	return env, stdout.String() + stderr.String()
}

func TestCacheCommandsSkipConfigAndRootGates(t *testing.T) {
	t.Run("cache prune euid0 real and dry-run denied before config or stdin", func(t *testing.T) {
		for _, args := range [][]string{
			{"--json", "cache", "prune"},
			{"--json", "cache", "prune", "--dry-run"},
			{"--json", "cache", "prune", "--dry-run", "extra"},
		} {
			e := newTestEnv(t)
			e.euid = 0
			badConfig := filepath.Join(e.root, "bad-config.json")
			fileMode600(t, badConfig, `{"schema":"pscku.config.v1","secret":"config-secret"`)
			e.env["PSCKU_CONFIG"] = badConfig
			e.env["PSCKU_PROFILE"] = "no-such-profile"
			e.env["PSCKU_OFFLINE"] = "not-a-bool"
			reader := &countingReader{}
			e.deps.Stdin = reader
			code, out, errOut := e.run(args...)
			if code != 5 {
				t.Fatalf("cache prune euid0 args=%v exit=%d want 5 out=%s err=%s", args, code, out, errOut)
			}
			env := decodeEnvelope(t, out)
			if c := envelopeErrorCode(t, env); c != "policy.root_execution_denied" {
				t.Fatalf("cache prune euid0 args=%v code=%s", args, c)
			}
			details := envelopeErrorDetails(t, env)
			if details["command"] != "cache.prune" {
				t.Fatalf("cache prune euid0 details=%v", details)
			}
			if reader.reads != 0 {
				t.Fatalf("cache prune euid0 read stdin %d times", reader.reads)
			}
			if strings.Contains(out+errOut, "config-secret") {
				t.Fatalf("cache prune euid0 leaked config content: %s%s", out, errOut)
			}
			for _, p := range []string{
				filepath.Join(e.root, "cache"),
				filepath.Join(e.root, "state"),
				filepath.Join(e.root, "config", "pscku", "sources.json"),
			} {
				if _, err := os.Lstat(p); !os.IsNotExist(err) {
					t.Fatalf("cache prune euid0 created %s: %v", p, err)
				}
			}
		}
	})

	t.Run("cache status and verify root admission denies user-owned cache before config", func(t *testing.T) {
		for _, command := range []string{"status", "verify"} {
			e := newTestEnv(t)
			e.euid = 0
			badConfig := filepath.Join(e.root, "bad-config.json")
			fileMode600(t, badConfig, `{"schema":"pscku.config.v1","secret":"config-secret"`)
			e.env["PSCKU_CONFIG"] = badConfig
			code, out, _ := e.run("--json", "cache", command)
			if code != 5 {
				t.Fatalf("cache %s euid0 exit=%d want 5 out=%s", command, code, out)
			}
			env := decodeEnvelope(t, out)
			if c := envelopeErrorCode(t, env); c != "policy.root_execution_denied" {
				t.Fatalf("cache %s euid0 code=%s", command, c)
			}
			details := envelopeErrorDetails(t, env)
			if details["command"] != "cache."+command {
				t.Fatalf("cache %s euid0 details=%v", command, details)
			}
			if strings.Contains(out, "config-secret") {
				t.Fatalf("cache %s leaked config content", command)
			}
		}
	})

	t.Run("cache commands never load config or reject flags via cliargs", func(t *testing.T) {
		e := newTestEnv(t)
		badConfig := filepath.Join(e.root, "bad-config.json")
		fileMode600(t, badConfig, `{"schema":"pscku.config.v1","secret":"config-secret"`)
		e.env["PSCKU_CONFIG"] = badConfig
		e.env["PSCKU_PROFILE"] = "no-such-profile"
		e.env["PSCKU_OFFLINE"] = "not-a-bool"
		writeRawRegistry(t, e, `{"schema":"pscku.sources.v1","secret":"registry-secret"`)

		before := snapshotTree(t, e.root)
		for _, args := range [][]string{
			{"--json", "cache", "status"},
			{"--json", "cache", "verify"},
			{"--json", "cache", "prune", "--dry-run"},
		} {
			code, out, errOut := e.run(args...)
			if code == 3 || strings.Contains(out+errOut, "config-secret") || strings.Contains(out+errOut, "registry-secret") {
				t.Fatalf("cache args=%v loaded config/registry: exit=%d out=%s err=%s", args, code, out, errOut)
			}
			var env map[string]any
			if strings.HasPrefix(out, "{") {
				env = decodeEnvelope(t, out)
				if env["ok"] == false {
					errObj, _ := env["error"].(map[string]any)
					if c, _ := errObj["code"].(string); strings.HasPrefix(c, "config.") || c == "policy.root_execution_denied" {
						t.Fatalf("cache args=%v unexpected config/root error %s", args, c)
					}
				}
			}
		}
		assertTreeUnchanged(t, "cache commands non-root config skip", before, snapshotTree(t, e.root))

		for _, args := range [][]string{
			{"--json", "--config", badConfig, "cache", "status"},
			{"--json", "--no-config", "cache", "verify"},
			{"--json", "--profile", "x", "cache", "status"},
			{"--json", "--offline", "cache", "verify"},
			{"--json", "--root", e.root, "cache", "status"},
			{"--json", "--source", "aur", "cache", "status"},
			{"--json", "cache", "prune", "--yes"},
			{"--json", "cache", "prune", "--plan-digest", "sha256:" + strings.Repeat("a", 64)},
			{"--json", "cache", "verify", "--dry-run"},
			{"--json", "cache", "prune", "--kind", "pacman-repo"},
		} {
			code, out, _ := e.run(args...)
			if code != 2 {
				t.Fatalf("cache rejected args=%v exit=%d want 2 out=%s", args, code, out)
			}
			env := decodeEnvelope(t, out)
			c := envelopeErrorCode(t, env)
			if c != "usage.unsupported_flag" {
				t.Fatalf("cache rejected args=%v code=%s want usage.unsupported_flag", args, c)
			}
		}
		code, out, _ := e.run("--json", "cache")
		if code != 2 || envelopeErrorCode(t, decodeEnvelope(t, out)) != "usage.missing_argument" {
			t.Fatalf("missing cache subcommand exit=%d out=%s", code, out)
		}
	})

	t.Run("root admission path sets are exact", func(t *testing.T) {
		e := newTestEnv(t)
		p := cacheTestPaths(t, e)
		// Create existing lock files to verify they are enumerated.
		if err := os.MkdirAll(p.CacheLocksDir, 0o700); err != nil {
			t.Fatalf("mkdir cache locks: %v", err)
		}
		if err := os.Chmod(p.CacheLocksDir, 0o700); err != nil {
			t.Fatalf("chmod cache locks: %v", err)
		}
		lockA := filepath.Join(p.CacheLocksDir, "entry-"+strings.Repeat("a", 64)+".lock")
		lockB := filepath.Join(p.CacheLocksDir, "blob-"+strings.Repeat("b", 64)+".lock")
		for _, lockPath := range []string{lockA, lockB} {
			if err := os.WriteFile(lockPath, nil, 0o600); err != nil {
				t.Fatalf("write lock %s: %v", lockPath, err)
			}
			if err := os.Chmod(lockPath, 0o600); err != nil {
				t.Fatalf("chmod lock: %v", err)
			}
		}
		a := New(e.deps)
		pCacheSet := []string{
			p.CacheBase, p.CacheRoot, p.CacheDir, p.CacheBlobsDir, p.CacheEntriesDir,
			filepath.Join(p.CacheEntriesDir, "aur-rpc"), p.CacheTmpDir, p.CacheQuarantineDir,
			p.CacheLocksDir, filepath.Join(p.CacheDir, ".lock"), p.WorkspaceRoot, p.CacheGitDir,
			lockA, lockB,
		}
		contains := func(list []string, want string) bool {
			for _, got := range list {
				if got == want {
					return true
				}
			}
			return false
		}
		containsAny := func(list []string, wants []string) bool {
			for _, want := range wants {
				if contains(list, want) {
					return true
				}
			}
			return false
		}
		noConfigPaths := []string{p.SystemConfig, p.UserConfig, p.SourcesRegistry, p.ConfigDir}
		statePaths := []string{p.StateRoot, p.StateV1Dir, p.StateSourcesDir, p.StateKeyringsDir, p.StateLocksDir}
		for _, command := range []string{"cache.status", "cache.verify"} {
			list := a.rootReadOnlyPaths(p, command, cliargs.Options{})
			for _, want := range pCacheSet {
				if !contains(list, want) {
					t.Fatalf("%s paths missing %q: %v", command, want, list)
				}
			}
			if containsAny(list, noConfigPaths) {
				t.Fatalf("%s checked config paths: %v", command, list)
			}
			if containsAny(list, statePaths) {
				t.Fatalf("%s checked state paths: %v", command, list)
			}
		}
		for _, command := range []string{"aur.search", "aur.info"} {
			list := a.rootReadOnlyPaths(p, command, cliargs.Options{NoConfig: true})
			for _, want := range pCacheSet {
				if !contains(list, want) {
					t.Fatalf("%s --no-config missing cache path %q: %v", command, want, list)
				}
			}
			if containsAny(list, noConfigPaths) || containsAny(list, statePaths) {
				t.Fatalf("%s --no-config checked config/state paths: %v", command, list)
			}
			list = a.rootReadOnlyPaths(p, command, cliargs.Options{})
			if !contains(list, p.UserConfig) {
				t.Fatalf("%s with config missing config path: %v", command, list)
			}
			if containsAny(list, statePaths) {
				t.Fatalf("%s checked state paths: %v", command, list)
			}
		}
		autoNoConfig := a.rootReadOnlyPaths(p, "search", cliargs.Options{NoConfig: true})
		for _, want := range pCacheSet {
			if !contains(autoNoConfig, want) {
				t.Fatalf("auto search --no-config missing cache path %q: %v", want, autoNoConfig)
			}
		}
		if containsAny(autoNoConfig, noConfigPaths) || containsAny(autoNoConfig, statePaths) || contains(autoNoConfig, p.SourcesRegistry) {
			t.Fatalf("auto search --no-config checked config/registry/state paths: %v", autoNoConfig)
		}
		official := a.rootReadOnlyPaths(p, "search", cliargs.Options{SourceSet: true, Source: "official"})
		if containsAny(official, pCacheSet) {
			t.Fatalf("explicit official search checked AUR cache paths: %v", official)
		}
		external := a.rootReadOnlyPaths(p, "info", cliargs.Options{SourceSet: true, Source: "external"})
		for _, aurOnly := range []string{
			filepath.Join(p.CacheEntriesDir, "aur-rpc"), filepath.Join(p.CacheDir, ".lock"),
			p.CacheLocksDir, p.WorkspaceRoot, p.CacheGitDir, lockA, lockB,
		} {
			if contains(external, aurOnly) {
				t.Fatalf("explicit external info checked AUR-only cache path %q: %v", aurOnly, external)
			}
		}
		explicitAUR := a.rootReadOnlyPaths(p, "info", cliargs.Options{SourceSet: true, Source: "aur"})
		for _, want := range pCacheSet {
			if !contains(explicitAUR, want) {
				t.Fatalf("explicit aur info missing cache path %q: %v", want, explicitAUR)
			}
		}
		if containsAny(explicitAUR, statePaths) {
			t.Fatalf("explicit aur info checked state paths: %v", explicitAUR)
		}
	})

	t.Run("root admission missing cache beneath root admits status and ignores config state", func(t *testing.T) {
		if info, err := os.Lstat("/"); err != nil || !rootOwnedNonWritable(info) {
			t.Skip("host / is not root-owned non-writable")
		}
		missingCache := fmt.Sprintf("/pscku-root-admission-missing-cache-%d", time.Now().UnixNano())
		if _, err := os.Lstat(missingCache); !os.IsNotExist(err) {
			t.Skipf("%s unexpectedly exists", missingCache)
		}
		e := newTestEnv(t)
		e.euid = 0
		userOwnedConfig := filepath.Join(e.root, "config")
		userOwnedState := filepath.Join(e.root, "state")
		e.env["XDG_CACHE_HOME"] = missingCache
		e.env["XDG_CONFIG_HOME"] = userOwnedConfig
		e.env["XDG_STATE_HOME"] = userOwnedState
		e.env["HOME"] = filepath.Join(e.root, "home")
		a := New(e.deps)
		if fail := a.rootReadOnlyAdmission("cache.status", cliargs.Options{}); fail != nil {
			t.Fatalf("cache.status admission should ignore user-owned config/state and admit missing cache: %+v", fail)
		}
		if fail := a.rootReadOnlyAdmission("cache.verify", cliargs.Options{}); fail != nil {
			t.Fatalf("cache.verify admission should ignore user-owned config/state: %+v", fail)
		}
		if fail := a.rootReadOnlyAdmission("aur.search", cliargs.Options{NoConfig: true}); fail != nil {
			t.Fatalf("aur.search --no-config admission should ignore user-owned config/state: %+v", fail)
		}
		if fail := a.rootReadOnlyAdmission("search", cliargs.Options{NoConfig: true}); fail != nil {
			t.Fatalf("auto search --no-config admission should ignore user-owned config/state: %+v", fail)
		}
		fail := a.rootReadOnlyAdmission("aur.search", cliargs.Options{})
		if fail == nil || fail.err.Code != errs.CodePolicyRootExecutionDenied {
			t.Fatalf("aur.search with user-owned config admission = %+v, want policy.root_execution_denied", fail)
		}
		if fail.err.Details["command"] != "aur.search" {
			t.Fatalf("aur.search denial details = %v", fail.err.Details)
		}
	})

	t.Run("cache unavailable maps environment.state_unavailable without panic", func(t *testing.T) {
		if fail := mapError(paths.ErrCacheUnavailable); fail == nil || fail.err.Code != errs.CodeEnvironmentStateUnavailable || fail.exit != 3 {
			t.Fatalf("mapError(paths.ErrCacheUnavailable) = %+v", fail)
		}
		e := newTestEnv(t)
		delete(e.env, "HOME")
		delete(e.env, "XDG_CACHE_HOME")
		delete(e.env, "XDG_CONFIG_HOME")
		delete(e.env, "XDG_STATE_HOME")
		code, out, errOut := e.run("--json", "--no-config", "aur", "search", "foo")
		if code != 3 {
			t.Fatalf("aur search unavailable cache exit=%d want 3 out=%s err=%s", code, out, errOut)
		}
		env := decodeEnvelope(t, out)
		if c := envelopeErrorCode(t, env); c != "environment.state_unavailable" {
			t.Fatalf("unavailable cache code=%s", c)
		}
		if len(e.aur.searchCalls) != 0 {
			t.Fatalf("AUR client called without cache path")
		}
		e2 := newTestEnv(t)
		e2.euid = 0
		delete(e2.env, "HOME")
		delete(e2.env, "XDG_CACHE_HOME")
		delete(e2.env, "XDG_CONFIG_HOME")
		delete(e2.env, "XDG_STATE_HOME")
		code, out, _ = e2.run("--json", "--no-config", "aur", "search", "foo")
		if code != 3 {
			t.Fatalf("euid0 aur search without HOME exit=%d want 3 out=%s", code, out)
		}
		env = decodeEnvelope(t, out)
		if c := envelopeErrorCode(t, env); c != "environment.state_unavailable" {
			t.Fatalf("euid0 unavailable cache code=%s", c)
		}
	})
}

func TestAURCacheOnlineOfflineLifecycleAndHumanNote(t *testing.T) {
	e := newTestEnv(t)
	now := fixedNow
	e.deps.Now = func() time.Time { return now }
	item := aur.Package{ID: 1, Name: "alpha", PackageBase: "alpha", Version: "1-1", Description: "desc"}
	e.aur.searchFn = func(ctx context.Context, query string) ([]aur.Package, error) {
		if query != "foo" {
			return nil, nil
		}
		return []aur.Package{item}, nil
	}
	const fetched1 = "2026-12-20T10:00:00Z"

	// Online miss -> live fetch -> commit -> fresh response.
	code, out, errOut := e.run("--json", "aur", "search", "foo")
	if code != 0 {
		t.Fatalf("online aur search exit=%d err=%s", code, errOut)
	}
	env := decodeEnvelope(t, out)
	data := env["data"].(map[string]any)
	items := data["items"].([]any)
	if len(items) != 1 || items[0].(map[string]any)["name"] != "alpha" ||
		items[0].(map[string]any)["arch"] != "unknown" {
		t.Fatalf("online items = %v", items)
	}
	requireFreshnessFields(t, findAURFreshness(t, data), false, false, fetched1, 0)
	if len(e.aur.searchCalls) != 1 {
		t.Fatalf("online search calls=%d want 1", len(e.aur.searchCalls))
	}
	p := cacheTestPaths(t, e)
	if info, err := os.Lstat(p.CacheDir); err != nil || !info.IsDir() || info.Mode().Perm() != 0o700 {
		t.Fatalf("cache dir missing/unsafe after commit: %v %v", info, err)
	}

	// Fresh hit inside TTL: zero client calls, age computed.
	now = fixedNow.Add(30 * time.Second)
	code, out, errOut = e.run("--json", "aur", "search", "foo")
	if code != 0 {
		t.Fatalf("fresh hit exit=%d err=%s", code, errOut)
	}
	env = decodeEnvelope(t, out)
	data = env["data"].(map[string]any)
	requireFreshnessFields(t, findAURFreshness(t, data), false, false, fetched1, 30)
	if len(e.aur.searchCalls) != 1 {
		t.Fatalf("fresh hit called client: calls=%d", len(e.aur.searchCalls))
	}
	// Fresh online human output has no extra freshness line.
	code, out, errOut = e.run("aur", "search", "foo")
	if code != 0 {
		t.Fatalf("fresh human exit=%d err=%s", code, errOut)
	}
	if strings.Contains(out, "AUR freshness:") || !strings.Contains(out, "NAME") || !strings.Contains(out, "alpha") {
		t.Fatalf("fresh human output = %q", out)
	}

	// Expired entry refreshes live and commits new timestamp.
	now = fixedNow.Add(301 * time.Second)
	const fetched2 = "2026-12-20T10:05:01Z"
	code, out, errOut = e.run("--json", "aur", "search", "foo")
	if code != 0 {
		t.Fatalf("expired refresh exit=%d err=%s", code, errOut)
	}
	env = decodeEnvelope(t, out)
	data = env["data"].(map[string]any)
	requireFreshnessFields(t, findAURFreshness(t, data), false, false, fetched2, 0)
	if len(e.aur.searchCalls) != 2 {
		t.Fatalf("expired refresh calls=%d want 2", len(e.aur.searchCalls))
	}

	// Offline replay: zero client calls and zero writes; freshness labels honest.
	now = fixedNow.Add(701 * time.Second)
	before := snapshotTree(t, e.root)
	code, out, errOut = e.run("--offline", "--json", "aur", "search", "foo")
	if code != 0 {
		t.Fatalf("offline replay exit=%d err=%s", code, errOut)
	}
	env = decodeEnvelope(t, out)
	data = env["data"].(map[string]any)
	requireFreshnessFields(t, findAURFreshness(t, data), true, true, fetched2, 400)
	if len(e.aur.searchCalls) != 2 {
		t.Fatalf("offline replay invoked client: calls=%d", len(e.aur.searchCalls))
	}
	if strings.Contains(out, "AUR freshness:") {
		t.Fatalf("JSON output contains human freshness note: %s", out)
	}
	assertTreeUnchanged(t, "offline replay", before, snapshotTree(t, e.root))

	// Human note exact line after table and not suppressed by --quiet.
	const wantNote = "AUR freshness: offline=true stale=true fetched_at=" + fetched2 + " revision=null age_seconds=400"
	for _, args := range [][]string{
		{"--offline", "aur", "search", "foo"},
		{"--offline", "--quiet", "aur", "search", "foo"},
	} {
		code, out, errOut = e.run(args...)
		if code != 0 {
			t.Fatalf("human offline args=%v exit=%d err=%s", args, code, errOut)
		}
		lines := strings.Split(strings.TrimSuffix(out, "\n"), "\n")
		if len(lines) < 2 || lines[len(lines)-1] != wantNote {
			t.Fatalf("human offline args=%v output=%q want last line %q", args, out, wantNote)
		}
		if !strings.Contains(out, "alpha") || !strings.Contains(lines[0], "NAME") {
			t.Fatalf("human offline table missing: %q", out)
		}
		assertTreeUnchanged(t, "offline human replay", before, snapshotTree(t, e.root))
	}

	// Content corruption with valid layout is a miss/refetch online and
	// offline.metadata_unavailable offline without terms in output.
	var blobRel string
	for rel := range before {
		if strings.HasPrefix(rel, "cache/pscku/v1/blobs/sha256/") && !strings.HasSuffix(rel, "/") {
			blobRel = rel
			break
		}
	}
	if blobRel == "" {
		t.Fatalf("no blob file found in cache tree: %v", before)
	}
	blobPath := filepath.Join(e.root, filepath.FromSlash(blobRel))
	if err := os.Chmod(blobPath, 0o600); err != nil {
		t.Fatalf("chmod blob: %v", err)
	}
	if err := os.WriteFile(blobPath, []byte(`{"schema":"corrupt"}`), 0o600); err != nil {
		t.Fatalf("corrupt blob: %v", err)
	}
	if err := os.Chmod(blobPath, 0o400); err != nil {
		t.Fatalf("chmod blob readonly: %v", err)
	}
	code, out, errOut = e.run("--offline", "--json", "aur", "search", "foo")
	if code != 3 {
		t.Fatalf("offline corrupt exit=%d want 3 out=%s err=%s", code, out, errOut)
	}
	env = decodeEnvelope(t, out)
	if c := envelopeErrorCode(t, env); c != "offline.metadata_unavailable" {
		t.Fatalf("offline corrupt code=%s", c)
	}
	details := envelopeErrorDetails(t, env)
	if details["operation"] != "aur.search" || details["offline"] != true {
		t.Fatalf("offline corrupt details=%v", details)
	}
	if strings.Contains(out+errOut, "foo") {
		t.Fatalf("offline corrupt output leaked query term: %s%s", out, errOut)
	}
	if len(e.aur.searchCalls) != 2 {
		t.Fatalf("offline corrupt invoked client: calls=%d", len(e.aur.searchCalls))
	}

	// Online corrupt with valid layout is a miss/refetch.
	now = fixedNow.Add(800 * time.Second)
	const fetched3 = "2026-12-20T10:13:20Z"
	code, out, errOut = e.run("--json", "aur", "search", "foo")
	if code != 0 {
		t.Fatalf("online corrupt refetch exit=%d err=%s", code, errOut)
	}
	env = decodeEnvelope(t, out)
	data = env["data"].(map[string]any)
	requireFreshnessFields(t, findAURFreshness(t, data), false, false, fetched3, 0)
	if len(e.aur.searchCalls) != 3 {
		t.Fatalf("online corrupt refetch calls=%d want 3", len(e.aur.searchCalls))
	}
}

func TestAURCacheTransportFallbackFailureAndUnsafeLayout(t *testing.T) {
	t.Run("transport-only failure falls back to stale without rewrite", func(t *testing.T) {
		e := newTestEnv(t)
		now := fixedNow
		e.deps.Now = func() time.Time { return now }
		e.aur.searchFn = func(ctx context.Context, query string) ([]aur.Package, error) {
			return []aur.Package{{ID: 1, Name: "alpha", PackageBase: "alpha", Version: "1-1"}}, nil
		}
		if code, out, errOut := e.run("--json", "aur", "search", "foo"); code != 0 {
			t.Fatalf("seed online exit=%d out=%s err=%s", code, out, errOut)
		}
		now = fixedNow.Add(600 * time.Second)
		before := snapshotTree(t, e.root)
		e.aur.searchFn = func(ctx context.Context, query string) ([]aur.Package, error) {
			return nil, &aur.TransportError{Op: "search", Phase: "timeout", Timeout: true, Err: errors.New("raw transport secret")}
		}
		code, out, errOut := e.run("--json", "aur", "search", "foo")
		if code != 0 {
			t.Fatalf("transport fallback exit=%d out=%s err=%s", code, out, errOut)
		}
		env := decodeEnvelope(t, out)
		data := env["data"].(map[string]any)
		requireFreshnessFields(t, findAURFreshness(t, data), false, true, "2026-12-20T10:00:00Z", 600)
		if strings.Contains(out, "raw transport secret") {
			t.Fatalf("transport fallback leaked raw error: %s", out)
		}
		assertTreeUnchanged(t, "transport fallback", before, snapshotTree(t, e.root))

		// Non-transport failure never falls back and fails whole command.
		e.aur.searchFn = func(ctx context.Context, query string) ([]aur.Package, error) {
			return nil, &aur.APIError{StatusCode: 500, Message: "raw api secret https://user:pass@example.invalid/path"}
		}
		code, out, errOut = e.run("--json", "aur", "search", "foo")
		if code != 1 {
			t.Fatalf("non-transport failure exit=%d want 1 out=%s err=%s", code, out, errOut)
		}
		env = decodeEnvelope(t, out)
		if c := envelopeErrorCode(t, env); c != "upstream.failed" {
			t.Fatalf("non-transport code=%s", c)
		}
		if env["data"] != nil {
			t.Fatalf("non-transport failure returned data: %v", env["data"])
		}
		for _, forbidden := range []string{"raw api secret", "user:pass", "example.invalid", "foo"} {
			if strings.Contains(out+errOut, forbidden) {
				t.Fatalf("non-transport failure leaked %q: %s%s", forbidden, out, errOut)
			}
		}
		assertTreeUnchanged(t, "non-transport failure", before, snapshotTree(t, e.root))

		// Client-observed cancellation never falls back to stale cache.
		e.aur.searchFn = func(ctx context.Context, query string) ([]aur.Package, error) {
			return nil, fmt.Errorf("raw cancellation detail: %w", context.Canceled)
		}
		code, out, errOut = e.run("--json", "aur", "search", "foo")
		if code != 5 {
			t.Fatalf("cancelled client exit=%d want 5 out=%s err=%s", code, out, errOut)
		}
		env = decodeEnvelope(t, out)
		if c := envelopeErrorCode(t, env); c != errs.CodeCancelled {
			t.Fatalf("cancelled client code=%s", c)
		}
		if strings.Contains(out+errOut, "raw cancellation detail") {
			t.Fatalf("cancelled client leaked raw cause: %s%s", out, errOut)
		}
		assertTreeUnchanged(t, "cancelled client no fallback", before, snapshotTree(t, e.root))
	})

	t.Run("canceled context maps cancelled without cache writes", func(t *testing.T) {
		e := newTestEnv(t)
		e.aur.searchFn = func(ctx context.Context, query string) ([]aur.Package, error) {
			t.Fatalf("client called on canceled context")
			return nil, nil
		}
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		e.stdout.Reset()
		e.stderr.Reset()
		code := New(e.deps).Run(ctx, []string{"--json", "aur", "search", "foo"})
		out := e.stdout.String()
		if code != 5 {
			t.Fatalf("canceled context exit=%d want 5 out=%s", code, out)
		}
		env := decodeEnvelope(t, out)
		if c := envelopeErrorCode(t, env); c != errs.CodeCancelled {
			t.Fatalf("canceled context code=%s", c)
		}
		if _, err := os.Lstat(filepath.Join(e.root, "cache")); !os.IsNotExist(err) {
			t.Fatalf("canceled context created cache: %v", err)
		}
	})

	t.Run("offline missing and corrupt entries fail metadata_unavailable without terms", func(t *testing.T) {
		for _, tc := range []struct {
			name string
			args []string
			op   string
		}{
			{"info missing", []string{"--json", "--offline", "aur", "info", "secretpkg"}, "aur.info"},
			{"search missing", []string{"--json", "--offline", "aur", "search", "secretturm"}, "aur.search"},
			{"explicit aur info missing", []string{"--json", "--offline", "--source", "aur", "info", "secretpkg"}, "aur.info"},
			{"explicit aur search missing", []string{"--json", "--offline", "--source", "aur", "search", "secretturm"}, "aur.search"},
		} {
			t.Run(tc.name, func(t *testing.T) {
				e := newTestEnv(t)
				code, out, errOut := e.run(tc.args...)
				if code != 3 {
					t.Fatalf("exit=%d want 3 out=%s err=%s", code, out, errOut)
				}
				env := decodeEnvelope(t, out)
				if c := envelopeErrorCode(t, env); c != "offline.metadata_unavailable" {
					t.Fatalf("code=%s", c)
				}
				details := envelopeErrorDetails(t, env)
				if details["operation"] != tc.op || details["offline"] != true {
					t.Fatalf("details=%v", details)
				}
				if len(details) != 2 {
					t.Fatalf("offline details must be only operation/offline: %v", details)
				}
				if strings.Contains(out+errOut, "secretpkg") || strings.Contains(out+errOut, "secretturm") {
					t.Fatalf("offline error leaked target/term: %s%s", out, errOut)
				}
				if len(e.aur.searchCalls) != 0 || len(e.aur.infoCalls) != 0 {
					t.Fatalf("offline missing invoked AUR client")
				}
				if _, err := os.Lstat(filepath.Join(e.root, "cache")); !os.IsNotExist(err) {
					t.Fatalf("offline missing created cache: %v", err)
				}
			})
		}
	})

	t.Run("unsafe cache layout is environment.permission in online offline explicit and auto", func(t *testing.T) {
		for _, tc := range []struct {
			name      string
			args      []string
			wantCalls int
		}{
			{"explicit online", []string{"--json", "aur", "search", "foo"}, 0},
			{"explicit offline", []string{"--json", "--offline", "aur", "search", "foo"}, 0},
			{"global explicit aur", []string{"--json", "--source", "aur", "search", "foo"}, 0},
			{"auto online", []string{"--json", "--no-config", "search", "foo"}, 0},
		} {
			t.Run(tc.name, func(t *testing.T) {
				e := newTestEnv(t)
				p := cacheTestPaths(t, e)
				if err := os.MkdirAll(p.CacheDir, 0o755); err != nil {
					t.Fatalf("mkdir unsafe cache dir: %v", err)
				}
				if err := os.Chmod(p.CacheDir, 0o755); err != nil {
					t.Fatalf("chmod unsafe cache dir: %v", err)
				}
				e.runner.fn = func(ctx context.Context, name string, args ...string) (pacman.Result, error) {
					if containsArg(args, "-Ss") {
						return pacman.Result{ExitCode: 1}, nil
					}
					t.Fatalf("unexpected runner args: %v", args)
					return pacman.Result{}, nil
				}
				before := snapshotTree(t, e.root)
				code, out, errOut := e.run(tc.args...)
				if code != 3 {
					t.Fatalf("unsafe layout exit=%d want 3 out=%s err=%s", code, out, errOut)
				}
				env := decodeEnvelope(t, out)
				if c := envelopeErrorCode(t, env); c != "environment.permission" {
					t.Fatalf("unsafe layout code=%s", c)
				}
				if env["data"] != nil {
					t.Fatalf("unsafe layout returned data: %v", env["data"])
				}
				if len(e.aur.searchCalls) != tc.wantCalls {
					t.Fatalf("unsafe layout called client %d times", len(e.aur.searchCalls))
				}
				if strings.Contains(out+errOut, "foo") {
					t.Fatalf("unsafe layout leaked query term: %s%s", out, errOut)
				}
				assertTreeUnchanged(t, "unsafe layout", before, snapshotTree(t, e.root))
			})
		}
	})

	t.Run("auto online non-cache AUR failure becomes warning without leaks", func(t *testing.T) {
		e := newTestEnv(t)
		e.runner.fn = func(ctx context.Context, name string, args ...string) (pacman.Result, error) {
			if containsArg(args, "-Ss") {
				return pacman.Result{ExitCode: 1}, nil
			}
			t.Fatalf("unexpected runner args: %v", args)
			return pacman.Result{}, nil
		}
		e.aur.searchFn = func(ctx context.Context, query string) ([]aur.Package, error) {
			return nil, errors.New("raw-secret query=foo https://alice:topsecret@example.invalid token=tok123")
		}
		code, out, errOut := e.run("--json", "--no-config", "search", "foo")
		if code != 0 {
			t.Fatalf("auto warning exit=%d want 0 out=%s err=%s", code, out, errOut)
		}
		env := decodeEnvelope(t, out)
		warnings := env["warnings"].([]any)
		if len(warnings) != 1 {
			t.Fatalf("warnings=%v, want one AUR warning", warnings)
		}
		w, _ := warnings[0].(map[string]any)
		if w["code"] != "upstream.failed" {
			t.Fatalf("warning=%v", w)
		}
		for _, forbidden := range []string{"raw-secret", "alice", "topsecret", "example.invalid", "tok123", "query=foo"} {
			if strings.Contains(out+errOut, forbidden) {
				t.Fatalf("auto warning leaked %q: %s%s", forbidden, out, errOut)
			}
		}
	})
}

func TestAURCacheInfoOfflineResolutionAndAutoModes(t *testing.T) {
	newSeededEnv := func(t *testing.T) (*testEnv, time.Time) {
		e := newTestEnv(t)
		now := fixedNow
		e.deps.Now = func() time.Time { return now }
		e.aur.infoFn = func(ctx context.Context, names ...string) ([]aur.Package, error) {
			out := make([]aur.Package, 0, len(names))
			for _, name := range names {
				if name == "alpha" || name == "ambig" {
					out = append(out, aur.Package{ID: 1, Name: name, PackageBase: name, Version: "1-1", Description: "desc"})
				}
			}
			return out, nil
		}
		e.aur.searchFn = func(ctx context.Context, query string) ([]aur.Package, error) {
			if query == "foo" {
				return []aur.Package{{ID: 1, Name: "alpha", PackageBase: "alpha", Version: "1-1"}}, nil
			}
			return nil, nil
		}
		return e, now
	}

	t.Run("air info offline replay resolution errors and auto offline info", func(t *testing.T) {
		e, _ := newSeededEnv(t)
		// Seed via online app call for info alpha and search foo.
		if code, out, errOut := e.run("--json", "aur", "info", "alpha"); code != 0 {
			t.Fatalf("online info seed exit=%d out=%s err=%s", code, out, errOut)
		}
		if code, out, errOut := e.run("--json", "aur", "search", "foo"); code != 0 {
			t.Fatalf("online search seed exit=%d out=%s err=%s", code, out, errOut)
		}
		infoCalls := len(e.aur.infoCalls)
		searchCalls := len(e.aur.searchCalls)
		now := fixedNow.Add(500 * time.Second)
		e.deps.Now = func() time.Time { return now }

		// Offline aur info valid replay.
		before := snapshotTree(t, e.root)
		code, out, errOut := e.run("--offline", "--json", "aur", "info", "alpha")
		if code != 0 {
			t.Fatalf("offline aur info exit=%d err=%s", code, errOut)
		}
		env := decodeEnvelope(t, out)
		data := env["data"].(map[string]any)
		items := data["items"].([]any)
		if len(items) != 1 {
			t.Fatalf("offline info items=%v", items)
		}
		it := items[0].(map[string]any)
		if it["name"] != "alpha" || it["installed"] != false || it["installed_version"] != nil {
			t.Fatalf("offline info item=%v", it)
		}
		requireFreshnessFields(t, findAURFreshness(t, data), true, true, "2026-12-20T10:00:00Z", 500)
		if len(e.aur.infoCalls) != infoCalls {
			t.Fatalf("offline info called client")
		}
		assertTreeUnchanged(t, "offline aur info", before, snapshotTree(t, e.root))
		// Human note on aur info.
		code, out, errOut = e.run("--offline", "aur", "info", "alpha")
		if code != 0 {
			t.Fatalf("offline human info exit=%d err=%s", code, errOut)
		}
		const wantNote = "AUR freshness: offline=true stale=true fetched_at=2026-12-20T10:00:00Z revision=null age_seconds=500"
		lines := strings.Split(strings.TrimSuffix(out, "\n"), "\n")
		if len(lines) < 2 || lines[len(lines)-1] != wantNote || !strings.Contains(lines[0], "NAME") {
			t.Fatalf("offline human info output=%q", out)
		}

		// Explicit --source aur offline info and search.
		code, out, errOut = e.run("--json", "--offline", "--source", "aur", "info", "alpha")
		if code != 0 {
			t.Fatalf("explicit aur offline info exit=%d err=%s", code, errOut)
		}
		env = decodeEnvelope(t, out)
		data = env["data"].(map[string]any)
		it = data["items"].([]any)[0].(map[string]any)
		if src := it["source"].(map[string]any); src["kind"] != "aur" || it["installed"] != false {
			t.Fatalf("explicit aur info item=%v", it)
		}
		requireFreshnessFields(t, findAURFreshness(t, data), true, true, "2026-12-20T10:00:00Z", 500)

		code, out, errOut = e.run("--json", "--offline", "--source", "aur", "search", "foo")
		if code != 0 {
			t.Fatalf("explicit aur offline search exit=%d err=%s", code, errOut)
		}
		env = decodeEnvelope(t, out)
		data = env["data"].(map[string]any)
		requireFreshnessFields(t, findAURFreshness(t, data), true, true, "2026-12-20T10:00:00Z", 500)
		if len(e.aur.infoCalls) != infoCalls || len(e.aur.searchCalls) != searchCalls {
			t.Fatalf("explicit aur offline invoked client")
		}

		// Explicit official/external never read or write AUR cache.
		cacheBefore := snapshotTree(t, e.root)
		e.runner.fn = func(ctx context.Context, name string, args ...string) (pacman.Result, error) {
			if containsArg(args, "-Ss") {
				return pacman.Result{ExitCode: 1}, nil
			}
			if containsArg(args, "-Si") {
				return pacman.Result{ExitCode: 1, Stderr: "error: target not found\n"}, nil
			}
			t.Fatalf("unexpected runner args: %v", args)
			return pacman.Result{}, nil
		}
		for _, args := range [][]string{
			{"--json", "--offline", "--source", "official", "search", "foo"},
			{"--json", "--offline", "--source", "external", "search", "foo"},
		} {
			code, out, errOut = e.run(args...)
			if code != 0 {
				t.Fatalf("args=%v exit=%d want 0 out=%s err=%s", args, code, out, errOut)
			}
			env = decodeEnvelope(t, out)
			data = env["data"].(map[string]any)
			for _, f := range data["freshness"].([]any) {
				if f.(map[string]any)["source"].(map[string]any)["kind"] == "aur" {
					t.Fatalf("args=%v returned AUR freshness: %v", args, f)
				}
			}
			if len(e.aur.infoCalls) != infoCalls || len(e.aur.searchCalls) != searchCalls {
				t.Fatalf("args=%v invoked AUR client", args)
			}
			assertTreeUnchanged(t, "explicit non-AUR offline", cacheBefore, snapshotTree(t, e.root))
		}

		// Auto offline search contributes cached AUR items and freshness.
		code, out, errOut = e.run("--json", "--offline", "search", "foo")
		if code != 0 {
			t.Fatalf("auto offline search exit=%d err=%s", code, errOut)
		}
		env = decodeEnvelope(t, out)
		data = env["data"].(map[string]any)
		foundAUR := false
		for _, raw := range data["items"].([]any) {
			it := raw.(map[string]any)
			if src := it["source"].(map[string]any); src["kind"] == "aur" {
				foundAUR = true
				if it["name"] != "alpha" {
					t.Fatalf("auto offline AUR item=%v", it)
				}
			}
		}
		if !foundAUR {
			t.Fatalf("auto offline search missing cached AUR item: %v", data["items"])
		}
		requireFreshnessFields(t, findAURFreshness(t, data), true, true, "2026-12-20T10:00:00Z", 500)
		if len(env["warnings"].([]any)) != 0 {
			t.Fatalf("auto offline search valid cache warnings=%v", env["warnings"])
		}

		// Auto offline info resolves a cached AUR target.
		code, out, errOut = e.run("--json", "--offline", "info", "alpha")
		if code != 0 {
			t.Fatalf("auto offline info exit=%d err=%s", code, errOut)
		}
		env = decodeEnvelope(t, out)
		data = env["data"].(map[string]any)
		foundAUR = false
		for _, raw := range data["items"].([]any) {
			it := raw.(map[string]any)
			if src := it["source"].(map[string]any); src["kind"] == "aur" {
				foundAUR = true
				if it["name"] != "alpha" || it["installed"] != false {
					t.Fatalf("auto offline AUR info item=%v", it)
				}
			}
		}
		if !foundAUR {
			t.Fatalf("auto offline info missing cached AUR item: %v", data["items"])
		}
		requireFreshnessFields(t, findAURFreshness(t, data), true, true, "2026-12-20T10:00:00Z", 500)
	})

	t.Run("valid cached info resolution errors and offline auto unresolved", func(t *testing.T) {
		e, _ := newSeededEnv(t)
		// Seed valid snapshots for canonical batches that cannot fully resolve.
		seedAURInfoCache(t, e, []string{"alpha", "missing"}, []aur.Package{
			{ID: 1, Name: "alpha", PackageBase: "alpha", Version: "1-1"},
		}, fixedNow)
		seedAURInfoCache(t, e, []string{"ambig"}, []aur.Package{
			{ID: 1, Name: "ambig", PackageBase: "ambig-a", Version: "1-1"},
			{ID: 2, Name: "ambig", PackageBase: "ambig-b", Version: "1-1"},
		}, fixedNow)
		e.runner.fn = func(ctx context.Context, name string, args ...string) (pacman.Result, error) {
			if containsArg(args, "-Si") {
				return pacman.Result{ExitCode: 1, Stderr: "error: target not found\n"}, nil
			}
			if containsArg(args, "-Ss") || containsArg(args, "-Q") {
				return pacman.Result{ExitCode: 1}, nil
			}
			t.Fatalf("unexpected runner args: %v", args)
			return pacman.Result{}, nil
		}
		before := snapshotTree(t, e.root)
		code, out, errOut := e.run("--json", "--offline", "aur", "info", "alpha", "missing")
		if code != 4 {
			t.Fatalf("cached info missing exit=%d want 4 out=%s err=%s", code, out, errOut)
		}
		env := decodeEnvelope(t, out)
		if c := envelopeErrorCode(t, env); c != "package.not_found" {
			t.Fatalf("cached info missing code=%s", c)
		}
		code, out, errOut = e.run("--json", "--offline", "aur", "info", "ambig")
		if code != 5 {
			t.Fatalf("cached info ambiguous exit=%d want 5 out=%s err=%s", code, out, errOut)
		}
		env = decodeEnvelope(t, out)
		if c := envelopeErrorCode(t, env); c != "choice.required" {
			t.Fatalf("cached info ambiguous code=%s", c)
		}
		if len(e.aur.infoCalls) != 0 {
			t.Fatalf("offline cached resolution called client")
		}
		assertTreeUnchanged(t, "cached info resolution errors", before, snapshotTree(t, e.root))

		// Auto offline info unresolved preserves existing operation:"info" details.
		code, out, errOut = e.run("--json", "--offline", "info", "no-cache-target")
		if code != 3 {
			t.Fatalf("auto offline info unresolved exit=%d want 3 out=%s err=%s", code, out, errOut)
		}
		env = decodeEnvelope(t, out)
		if c := envelopeErrorCode(t, env); c != "offline.metadata_unavailable" {
			t.Fatalf("auto offline info unresolved code=%s", c)
		}
		details := envelopeErrorDetails(t, env)
		if details["operation"] != "info" || details["offline"] != true || len(details) != 2 {
			t.Fatalf("auto offline info unresolved details=%v", details)
		}
		if strings.Contains(out+errOut, "no-cache-target") {
			t.Fatalf("auto offline info leaked target: %s%s", out, errOut)
		}
		if len(e.aur.infoCalls) != 0 {
			t.Fatalf("auto offline info unresolved called client")
		}
	})

	t.Run("auto offline search missing cache skips with source.unavailable warning", func(t *testing.T) {
		e := newTestEnv(t)
		e.runner.fn = func(ctx context.Context, name string, args ...string) (pacman.Result, error) {
			if containsArg(args, "-Ss") {
				return pacman.Result{ExitCode: 1}, nil
			}
			t.Fatalf("unexpected runner args: %v", args)
			return pacman.Result{}, nil
		}
		before := snapshotTree(t, e.root)
		code, out, errOut := e.run("--json", "--offline", "--no-config", "search", "foo")
		if code != 0 {
			t.Fatalf("auto offline missing search exit=%d want 0 out=%s err=%s", code, out, errOut)
		}
		env := decodeEnvelope(t, out)
		warnings := env["warnings"].([]any)
		if len(warnings) != 1 {
			t.Fatalf("warnings=%v", warnings)
		}
		w := warnings[0].(map[string]any)
		if w["code"] != "source.unavailable" || !strings.Contains(w["message"].(string), "AUR metadata cache is unavailable offline") {
			t.Fatalf("warning=%v", w)
		}
		if len(e.aur.searchCalls) != 0 {
			t.Fatalf("auto offline missing search called client")
		}
		assertTreeUnchanged(t, "auto offline missing search", before, snapshotTree(t, e.root))
		if _, err := os.Lstat(filepath.Join(e.root, "cache")); !os.IsNotExist(err) {
			t.Fatalf("auto offline missing search created cache dir: %v", err)
		}
		// Human mode still prints warning on stderr and no AUR freshness note.
		code, out, errOut = e.run("--offline", "--no-config", "search", "foo")
		if code != 0 || !strings.HasPrefix(errOut, "pscku: warning: ") || strings.Contains(out, "AUR freshness:") {
			t.Fatalf("auto offline human exit=%d out=%q err=%q", code, out, errOut)
		}
	})
}

func TestAURCacheEuidZeroNoCacheWriteMode(t *testing.T) {
	t.Run("fresh hit and live fetch under euid0 write nothing", func(t *testing.T) {
		e := newTestEnv(t)
		now := fixedNow
		e.deps.Now = func() time.Time { return now }
		item := aur.Package{ID: 1, Name: "alpha", PackageBase: "alpha", Version: "1-1"}
		e.aur.searchFn = func(ctx context.Context, query string) ([]aur.Package, error) {
			return []aur.Package{item}, nil
		}
		if code, out, errOut := e.run("--json", "aur", "search", "foo"); code != 0 {
			t.Fatalf("seed online exit=%d out=%s err=%s", code, out, errOut)
		}
		if len(e.aur.searchCalls) != 1 {
			t.Fatalf("seed calls=%d", len(e.aur.searchCalls))
		}
		e.euid = 0
		p := cacheTestPaths(t, e)
		a := New(e.deps)
		inv := &invocation{app: a, opts: cliargs.Options{}, p: p}
		svc, fail := a.aurMetadataService(inv)
		if fail != nil {
			t.Fatalf("aurMetadataService euid0: %+v", fail)
		}
		before := snapshotTree(t, e.root)

		// Fresh hit past the 60s touch threshold still performs no touch write.
		now = fixedNow.Add(120 * time.Second)
		res, err := svc.Search(context.Background(), []string{"foo"})
		if err != nil {
			t.Fatalf("euid0 fresh hit error: %v", err)
		}
		if len(res.Items) != 1 || len(res.Freshness) != 1 || res.Freshness[0].Offline || res.Freshness[0].Stale {
			t.Fatalf("euid0 fresh hit result=%+v", res)
		}
		if len(e.aur.searchCalls) != 1 {
			t.Fatalf("euid0 fresh hit called client: %d", len(e.aur.searchCalls))
		}
		assertTreeUnchanged(t, "euid0 fresh hit", before, snapshotTree(t, e.root))

		// Expired entry triggers live fetch but no commit/touch/dir/file.
		now = fixedNow.Add(500 * time.Second)
		res, err = svc.Search(context.Background(), []string{"foo"})
		if err != nil {
			t.Fatalf("euid0 live fetch error: %v", err)
		}
		if len(res.Items) != 1 || len(e.aur.searchCalls) != 2 {
			t.Fatalf("euid0 live fetch result=%+v calls=%d", res, len(e.aur.searchCalls))
		}
		assertTreeUnchanged(t, "euid0 live fetch", before, snapshotTree(t, e.root))
	})

	t.Run("euid0 with absent cache fetches live without creating cache directories", func(t *testing.T) {
		e := newTestEnv(t)
		e.euid = 0
		now := fixedNow
		e.deps.Now = func() time.Time { return now }
		e.aur.searchFn = func(ctx context.Context, query string) ([]aur.Package, error) {
			return []aur.Package{{ID: 1, Name: "alpha", PackageBase: "alpha", Version: "1-1"}}, nil
		}
		a := New(e.deps)
		inv := &invocation{app: a, opts: cliargs.Options{}, p: cacheTestPaths(t, e)}
		svc, fail := a.aurMetadataService(inv)
		if fail != nil {
			t.Fatalf("aurMetadataService euid0 absent cache: %+v", fail)
		}
		res, err := svc.Search(context.Background(), []string{"foo"})
		if err != nil {
			t.Fatalf("euid0 absent cache search error: %v", err)
		}
		if len(res.Items) != 1 || res.Freshness[0].Offline || res.Freshness[0].Stale {
			t.Fatalf("euid0 absent cache result=%+v", res)
		}
		if len(e.aur.searchCalls) != 1 {
			t.Fatalf("euid0 absent cache calls=%d", len(e.aur.searchCalls))
		}
		if _, err := os.Lstat(filepath.Join(e.root, "cache")); !os.IsNotExist(err) {
			t.Fatalf("euid0 absent cache created cache: %v", err)
		}
		if _, err := os.Lstat(filepath.Join(e.root, "state")); !os.IsNotExist(err) {
			t.Fatalf("euid0 absent cache created state: %v", err)
		}
	})

	t.Run("euid0 offline replay is read-only zero-write", func(t *testing.T) {
		e := newTestEnv(t)
		now := fixedNow
		e.deps.Now = func() time.Time { return now }
		e.aur.searchFn = func(ctx context.Context, query string) ([]aur.Package, error) {
			return []aur.Package{{ID: 1, Name: "alpha", PackageBase: "alpha", Version: "1-1"}}, nil
		}
		if code, out, errOut := e.run("--json", "aur", "search", "foo"); code != 0 {
			t.Fatalf("seed online exit=%d out=%s err=%s", code, out, errOut)
		}
		e.euid = 0
		a := New(e.deps)
		inv := &invocation{app: a, opts: cliargs.Options{Offline: true}, p: cacheTestPaths(t, e)}
		svc, fail := a.aurMetadataService(inv)
		if fail != nil {
			t.Fatalf("aurMetadataService euid0 offline: %+v", fail)
		}
		now = fixedNow.Add(100 * time.Second)
		before := snapshotTree(t, e.root)
		res, err := svc.Search(context.Background(), []string{"foo"})
		if err != nil {
			t.Fatalf("euid0 offline search error: %v", err)
		}
		if len(res.Items) != 1 || len(res.Freshness) != 1 || !res.Freshness[0].Offline || !res.Freshness[0].Stale {
			t.Fatalf("euid0 offline result=%+v", res)
		}
		if len(e.aur.searchCalls) != 1 {
			t.Fatalf("euid0 offline invoked client: calls=%d", len(e.aur.searchCalls))
		}
		assertTreeUnchanged(t, "euid0 offline replay", before, snapshotTree(t, e.root))
	})
}

func TestAURReviewBuildInstallNeverTouchAURCache(t *testing.T) {
	e := newTestEnv(t)
	seedAURSearchCache(t, e, "foo", []aur.Package{{ID: 1, Name: "alpha", PackageBase: "alpha", Version: "1-1"}}, fixedNow)
	before := snapshotTree(t, e.root)
	for _, tc := range []struct {
		args     []string
		wantExit int
		wantCode string
	}{
		{[]string{"--json", "--offline", "aur", "review", "foo"}, 3, "source.unavailable"},
		{[]string{"--json", "--offline", "aur", "build", "foo"}, 3, "source.unavailable"},
		{[]string{"--json", "--offline", "aur", "install", "foo"}, 5, "policy.verified_staging_unavailable"},
	} {
		code, out, errOut := e.run(tc.args...)
		if code != tc.wantExit {
			t.Fatalf("args=%v exit=%d want %d out=%s err=%s", tc.args, code, tc.wantExit, out, errOut)
		}
		env := decodeEnvelope(t, out)
		if c := envelopeErrorCode(t, env); c != tc.wantCode {
			t.Fatalf("args=%v code=%s want %s", tc.args, c, tc.wantCode)
		}
		if len(e.aur.searchCalls) != 0 || len(e.aur.infoCalls) != 0 {
			t.Fatalf("args=%v invoked AUR metadata client", tc.args)
		}
		assertTreeUnchanged(t, "review/build/install cache isolation", before, snapshotTree(t, e.root))
	}
}

func TestCacheErrorMappingsAndPrivacy(t *testing.T) {
	cases := []struct {
		name       string
		err        error
		wantExit   int
		wantCode   string
		forbidden  []string
		checkExtra func(t *testing.T, fail *appFailure, env map[string]any)
	}{
		{
			name: "aurcache cache.limit exact details",
			err: &aurcache.Error{
				Code: "cache.limit", Operation: "aur.search", Limit: "entry_record",
				CapBytes: 16384, RequiredBytes: 20000, Reason: "entry_record_too_large",
				Err: errors.New("raw secret term foo https://user:pass@example.invalid"),
			},
			wantExit:  1,
			wantCode:  errs.CodeCacheLimit,
			forbidden: []string{"raw secret", "foo", "user:pass", "example.invalid", "entry_record_too_large"},
			checkExtra: func(t *testing.T, _ *appFailure, env map[string]any) {
				details := envelopeErrorDetails(t, env)
				if len(details) != 4 {
					t.Fatalf("cache.limit details keys=%v", details)
				}
				if details["operation"] != "aur.search" || details["limit"] != "entry_record" ||
					details["cap_bytes"] != float64(16384) || details["required_bytes"] != float64(20000) {
					t.Fatalf("cache.limit details=%v", details)
				}
			},
		},
		{
			name: "aurcache cache.limit class cap",
			err: &aurcache.Error{
				Code: "cache.limit", Operation: "aur.info", Limit: "class",
				CapBytes: 268435456, RequiredBytes: 268435457,
			},
			wantExit: 1, wantCode: errs.CodeCacheLimit,
			checkExtra: func(t *testing.T, _ *appFailure, env map[string]any) {
				details := envelopeErrorDetails(t, env)
				if details["operation"] != "aur.info" || details["limit"] != "class" ||
					details["cap_bytes"] != float64(268435456) || details["required_bytes"] != float64(268435457) {
					t.Fatalf("cache.limit class details=%v", details)
				}
			},
		},
		{
			name: "aurcache offline metadata",
			err: &aurcache.Error{
				Code: "offline.metadata_unavailable", Operation: "aur.info",
				Reason: "target=secretpkg", Err: errors.New("secretpkg raw"),
			},
			wantExit: 3, wantCode: errs.CodeOfflineMetadataUnavailable,
			forbidden: []string{"secretpkg", "raw"},
			checkExtra: func(t *testing.T, _ *appFailure, env map[string]any) {
				details := envelopeErrorDetails(t, env)
				if details["operation"] != "aur.info" || details["offline"] != true || len(details) != 2 {
					t.Fatalf("offline details=%v", details)
				}
			},
		},
		{
			name:      "aurcache permission",
			err:       &aurcache.Error{Code: "environment.permission", Operation: "aur.search", Reason: "unsafe_cache_layout", Err: errors.New("/secret/path token=abc")},
			wantExit:  3,
			wantCode:  errs.CodeEnvironmentPermission,
			forbidden: []string{"/secret/path", "token=abc"},
		},
		{
			name:      "aurcache lock busy",
			err:       &aurcache.Error{Code: "environment.lock_busy", Operation: "aur.info", Reason: "cache_maintenance_lock_failed", Err: errors.New("/secret/lock")},
			wantExit:  3,
			wantCode:  errs.CodeEnvironmentLockBusy,
			forbidden: []string{"/secret/lock"},
		},
		{
			name:      "aurcache io error",
			err:       &aurcache.Error{Code: "io.error", Operation: "aur.search", Reason: "write_entry_failed", Err: errors.New("disk secret")},
			wantExit:  1,
			wantCode:  errs.CodeIOError,
			forbidden: []string{"disk secret"},
		},
		{
			name:      "aurcache cancelled",
			err:       &aurcache.Error{Code: "cancelled", Operation: "aur.search", Reason: "context_cancelled", Err: context.Canceled},
			wantExit:  5,
			wantCode:  errs.CodeCancelled,
			forbidden: []string{"context canceled"},
		},
		{
			name:      "aurcache unknown code falls back runtime",
			err:       &aurcache.Error{Code: "weird.code", Operation: "aur.search", Reason: "x", Err: errors.New("secret raw")},
			wantExit:  1,
			wantCode:  errs.CodeRuntimeError,
			forbidden: []string{"secret raw"},
		},
		{
			name: "cachemanage cache.corrupt verify details preserved",
			err: &cachemanage.Error{
				Code: errs.CodeCacheCorrupt, Operation: "cache.verify",
				ScannedEntries: 3, CheckedEntries: 3, CheckedBlobs: 2, CheckedBytes: 16384,
				Findings: []cachemanage.Finding{{
					Code: "blob_digest_mismatch", Path: "blobs/sha256/" + strings.Repeat("a", 64),
					Message: "blob digest does not match path", Digest: strings.Repeat("a", 64),
				}},
				Reason: "findings",
				Err:    errors.New("raw cache secret"),
			},
			wantExit:  1,
			wantCode:  errs.CodeCacheCorrupt,
			forbidden: []string{"raw cache secret"},
			checkExtra: func(t *testing.T, _ *appFailure, env map[string]any) {
				details := envelopeErrorDetails(t, env)
				if details["checked_bytes"] != float64(16384) {
					t.Fatalf("cache.verify checked_bytes=%v", details["checked_bytes"])
				}
				if details["incomplete_scan"] != false {
					t.Fatalf("cache.verify details=%v", details)
				}
				if _, ok := details["findings"].([]any); !ok {
					t.Fatalf("cache.verify findings=%v", details["findings"])
				}
			},
		},
		{
			name: "cachemanage prune incomplete details",
			err: &cachemanage.Error{
				Code: errs.CodeCacheCorrupt, Operation: "cache.prune", IncompleteScan: true,
				ScannedEntries: 10000, ScanLimit: 10000, ReadLimit: 1 << 30, Reason: "scan_limit",
			},
			wantExit: 1, wantCode: errs.CodeCacheCorrupt,
			checkExtra: func(t *testing.T, _ *appFailure, env map[string]any) {
				details := envelopeErrorDetails(t, env)
				if details["operation"] != "cache.prune" || details["incomplete_scan"] != true ||
					details["scanned_entries"] != float64(10000) || details["scan_limit"] != float64(10000) ||
					details["read_limit"] != float64(1<<30) {
					t.Fatalf("prune details=%v", details)
				}
			},
		},
		{
			name:      "cachemanage permission and lock and cancel",
			err:       &cachemanage.Error{Code: errs.CodeEnvironmentPermission, Operation: "cache.verify", Reason: "unsafe_layout", Err: errors.New("/secret/path")},
			wantExit:  3,
			wantCode:  errs.CodeEnvironmentPermission,
			forbidden: []string{"/secret/path"},
		},
		{
			name:      "cachemanage state corrupt",
			err:       &cachemanage.Error{Code: errs.CodeStateCorrupt, Operation: "cache.prune", Reason: "state_snapshot_corrupt", Err: errors.New("secret state")},
			wantExit:  1,
			wantCode:  errs.CodeStateCorrupt,
			forbidden: []string{"secret state"},
		},
		{
			name:      "cacherefs state corrupt",
			err:       &cacherefs.Error{Code: errs.CodeStateCorrupt, Operation: "state.snapshot", Reason: "/secret/path", Err: errors.New("raw state secret")},
			wantExit:  1,
			wantCode:  errs.CodeStateCorrupt,
			forbidden: []string{"raw state secret"},
		},
		{
			name:     "cacherefs cancelled",
			err:      &cacherefs.Error{Code: errs.CodeCancelled, Operation: "state.snapshot", Reason: "context_cancelled", Err: context.Canceled},
			wantExit: 5,
			wantCode: errs.CodeCancelled,
		},
		{
			name:      "locks busy hides path and cause",
			err:       &locks.BusyError{Purpose: "secret-purpose", Path: "/secret/lock/path", Cause: errors.New("raw-cause-secret")},
			wantExit:  3,
			wantCode:  errs.CodeEnvironmentLockBusy,
			forbidden: []string{"secret-purpose", "/secret/lock/path", "raw-cause-secret"},
		},
		{
			name:      "locks unavailable hides path and cause",
			err:       &locks.UnavailableError{Purpose: "secret-purpose", Path: "/secret/lock/path", Err: errors.New("raw-cause-secret")},
			wantExit:  3,
			wantCode:  errs.CodeEnvironmentPermission,
			forbidden: []string{"secret-purpose", "/secret/lock/path", "raw-cause-secret"},
		},
		{
			name:      "repair state.corrupt mapping preserved",
			err:       &repair.Error{Code: errs.CodeStateCorrupt, Message: "existing repair state mapping", ExitCode: 1, Err: errors.New("raw-repair-secret")},
			wantExit:  1,
			wantCode:  errs.CodeStateCorrupt,
			forbidden: []string{"raw-repair-secret"},
			checkExtra: func(t *testing.T, _ *appFailure, env map[string]any) {
				errObj := env["error"].(map[string]any)
				if errObj["message"] != "existing repair state mapping" {
					t.Fatalf("repair message changed: %v", errObj)
				}
			},
		},
		{
			name:      "paths cache unavailable",
			err:       fmt.Errorf("wrap: %w", paths.ErrCacheUnavailable),
			wantExit:  3,
			wantCode:  errs.CodeEnvironmentStateUnavailable,
			forbidden: []string{"wrap:"},
		},
		{
			name:     "context cancelled before AUR mapping",
			err:      context.Canceled,
			wantExit: 5,
			wantCode: errs.CodeCancelled,
		},
		{
			name:     "context deadline before AUR mapping",
			err:      context.DeadlineExceeded,
			wantExit: 5,
			wantCode: errs.CodeCancelled,
		},
		{
			name: "aurmeta cancelled preserves operation details",
			err: &aurmeta.Error{
				ErrorCode: errs.CodeCancelled, ExitStatus: 5, Message: "AUR search was cancelled",
				Details: map[string]any{"operation": "aur.search", "reason": "context_cancelled"},
				Cause:   context.Canceled,
			},
			wantExit: 5, wantCode: errs.CodeCancelled,
			checkExtra: func(t *testing.T, _ *appFailure, env map[string]any) {
				details := envelopeErrorDetails(t, env)
				if details["operation"] != "aur.search" || details["reason"] != "context_cancelled" {
					t.Fatalf("cancel details=%v", details)
				}
			},
		},
		{
			name: "aurmeta non-cancel code wrapping cancellation maps cancelled",
			err: &aurmeta.Error{
				ErrorCode: "upstream.failed", ExitStatus: 1, Message: "AUR upstream search failed",
				Details: map[string]any{"operation": "aur.search"}, Cause: context.Canceled,
			},
			wantExit: 5, wantCode: errs.CodeCancelled,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fail := mapError(tc.err)
			if fail == nil {
				t.Fatal("mapError returned nil")
			}
			if fail.err.Code != tc.wantCode || fail.exit != tc.wantExit {
				t.Fatalf("mapped code/exit = %s/%d, want %s/%d", fail.err.Code, fail.exit, tc.wantCode, tc.wantExit)
			}
			env, combined := emittedFailure(t, "aur.search", fail)
			if code := envelopeErrorCode(t, env); code != tc.wantCode {
				t.Fatalf("emitted code=%s want %s", code, tc.wantCode)
			}
			if env["data"] != nil {
				t.Fatalf("failure data must be null: %v", env["data"])
			}
			for _, forbidden := range tc.forbidden {
				if strings.Contains(combined, forbidden) {
					t.Fatalf("mapped failure leaked %q: %s", forbidden, combined)
				}
			}
			if tc.checkExtra != nil {
				tc.checkExtra(t, fail, env)
			}
		})
	}

	t.Run("app integration privacy for query target and transport sentinels", func(t *testing.T) {
		e := newTestEnv(t)
		e.aur.searchFn = func(ctx context.Context, query string) ([]aur.Package, error) {
			return nil, errors.New("raw query=" + query + " url=https://alice:topsecret@example.invalid/path?token=tok123 target=secretpkg")
		}
		e.aur.infoFn = func(ctx context.Context, names ...string) ([]aur.Package, error) {
			return nil, errors.New("raw names=" + strings.Join(names, ",") + " url=https://alice:topsecret@example.invalid/path?token=tok123")
		}
		for _, args := range [][]string{
			{"--json", "aur", "search", "secretturm"},
			{"--json", "aur", "info", "secretpkg"},
		} {
			code, out, errOut := e.run(args...)
			if code != 1 {
				t.Fatalf("args=%v exit=%d want 1 out=%s err=%s", args, code, out, errOut)
			}
			env := decodeEnvelope(t, out)
			if c := envelopeErrorCode(t, env); c != "upstream.failed" {
				t.Fatalf("args=%v code=%s", args, c)
			}
			for _, forbidden := range []string{"secretturm", "secretpkg", "alice", "topsecret", "example.invalid", "tok123", "raw query", "raw names"} {
				if strings.Contains(out+errOut, forbidden) {
					t.Fatalf("args=%v leaked %q: %s%s", args, forbidden, out, errOut)
				}
			}
		}
		// Offline missing cache error also never echoes info targets.
		e2 := newTestEnv(t)
		code, out, errOut := e2.run("--json", "--offline", "aur", "info", "secretpkg")
		if code != 3 || strings.Contains(out+errOut, "secretpkg") {
			t.Fatalf("offline info privacy exit=%d out=%s err=%s", code, out, errOut)
		}
	})
}

func TestAURCacheHumanGlobalFreshnessNote(t *testing.T) {
	e := newTestEnv(t)
	now := fixedNow
	e.deps.Now = func() time.Time { return now }
	e.aur.searchFn = func(ctx context.Context, query string) ([]aur.Package, error) {
		return []aur.Package{{ID: 1, Name: "alpha", PackageBase: "alpha", Version: "1-1", Description: "desc"}}, nil
	}
	e.aur.infoFn = func(ctx context.Context, names ...string) ([]aur.Package, error) {
		return []aur.Package{{ID: 1, Name: "alpha", PackageBase: "alpha", Version: "1-1", Description: "desc"}}, nil
	}
	e.runner.fn = func(ctx context.Context, name string, args ...string) (pacman.Result, error) {
		if containsArg(args, "-Ss") {
			return pacman.Result{ExitCode: 1}, nil
		}
		if containsArg(args, "-Si") {
			return pacman.Result{ExitCode: 1, Stderr: "error: target not found\n"}, nil
		}
		t.Fatalf("unexpected runner args: %v", args)
		return pacman.Result{}, nil
	}
	if code, out, errOut := e.run("--json", "aur", "search", "foo"); code != 0 {
		t.Fatalf("seed search exit=%d out=%s err=%s", code, out, errOut)
	}
	if code, out, errOut := e.run("--json", "aur", "info", "alpha"); code != 0 {
		t.Fatalf("seed info exit=%d out=%s err=%s", code, out, errOut)
	}
	now = fixedNow.Add(90 * time.Second)
	const wantNote = "AUR freshness: offline=true stale=true fetched_at=2026-12-20T10:00:00Z revision=null age_seconds=90"
	for _, args := range [][]string{
		{"--offline", "search", "foo"},
		{"--offline", "info", "alpha"},
	} {
		code, out, errOut := e.run(args...)
		if code != 0 {
			t.Fatalf("global human args=%v exit=%d err=%s", args, code, errOut)
		}
		lines := strings.Split(strings.TrimSuffix(out, "\n"), "\n")
		if len(lines) < 2 || lines[len(lines)-1] != wantNote {
			t.Fatalf("global human args=%v output=%q want note %q", args, out, wantNote)
		}
		if !strings.Contains(lines[0], "SOURCE") || !strings.Contains(lines[0], "NAME") {
			t.Fatalf("global human args=%v header=%q", args, lines[0])
		}
	}
	// JSON mode must not contain the human freshness line.
	for _, args := range [][]string{
		{"--offline", "--json", "search", "foo"},
		{"--offline", "--json", "info", "alpha"},
	} {
		code, out, errOut := e.run(args...)
		if code != 0 {
			t.Fatalf("global JSON args=%v exit=%d err=%s", args, code, errOut)
		}
		if strings.Contains(out+errOut, "AUR freshness:") {
			t.Fatalf("global JSON args=%v contains human note: %s%s", args, out, errOut)
		}
	}
}

func TestAURCacheHumanFreshnessNoteUnknownFields(t *testing.T) {
	if got := formatAURFreshnessNote(dataFreshness{Source: sourceRef{Kind: "aur", ID: "aur"}, Offline: true, Stale: true}); got != "AUR freshness: offline=true stale=true fetched_at=unknown revision=null age_seconds=unknown" {
		t.Fatalf("unknown freshness note = %q", got)
	}
	ts := "2026-12-20T10:00:00Z"
	var age int64 = 5
	if got := formatAURFreshnessNote(dataFreshness{Source: sourceRef{Kind: "aur", ID: "aur"}, Offline: false, Stale: true, FetchedAt: &ts, AgeSeconds: &age}); got != "AUR freshness: offline=false stale=true fetched_at=2026-12-20T10:00:00Z revision=null age_seconds=5" {
		t.Fatalf("stale freshness note = %q", got)
	}
}

type countingReader struct {
	reads int
}

func (r *countingReader) Read(p []byte) (int, error) {
	r.reads++
	return 0, os.ErrClosed
}
