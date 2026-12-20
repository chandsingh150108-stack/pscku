package state

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"testing"
	"time"
)

func newTestStore(t *testing.T) (*Store, string) {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "nested", "state")
	path := filepath.Join(dir, "state.json")
	s, err := Open(path)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	return s, path
}

func assertMode(t *testing.T, path string, want os.FileMode) {
	t.Helper()
	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("stat %s: %v", path, err)
	}
	if got := info.Mode().Perm(); got != want {
		t.Fatalf("mode of %s = %o, want %o", path, got, want)
	}
}

func TestOpenCreatesDirectoryWith0700(t *testing.T) {
	s, path := newTestStore(t)
	assertMode(t, filepath.Dir(path), 0o700)

	// Open must not create the state file.
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("state file should not exist after Open, stat err = %v", err)
	}
	_ = s
}

func TestOpenErrors(t *testing.T) {
	if _, err := Open(""); err == nil {
		t.Fatal("Open with empty path should fail")
	}
	// Parent path is a regular file, not a directory.
	f := filepath.Join(t.TempDir(), "file")
	if err := os.WriteFile(f, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(filepath.Join(f, "state.json")); err == nil {
		t.Fatal("Open under a regular file should fail")
	}
}

func TestLoadMissingReturnsEmptyValidState(t *testing.T) {
	s, _ := newTestStore(t)
	st, err := s.Load()
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if st.SchemaVersion != CurrentSchemaVersion {
		t.Fatalf("schema version = %d, want %d", st.SchemaVersion, CurrentSchemaVersion)
	}
	if st.Installed == nil || len(st.Installed) != 0 {
		t.Fatalf("Installed = %#v, want empty non-nil map", st.Installed)
	}
	if len(st.Sources) != 0 {
		t.Fatalf("Sources = %#v, want empty", st.Sources)
	}
	if err := Validate(st); err != nil {
		t.Fatalf("empty default state must validate: %v", err)
	}
}

func TestUpdatePersistsAndReloads(t *testing.T) {
	s, path := newTestStore(t)
	now := time.Now().UTC().Truncate(time.Second)

	err := s.Update(func(st *State) error {
		st.Installed["ripgrep"] = InstalledPackage{
			Name:        "ripgrep",
			Version:     "14.1.0",
			Source:      "main",
			InstalledAt: now,
		}
		st.Sources = append(st.Sources, Source{Name: "main", URL: "https://example.test/repo", Kind: "git"})
		return nil
	})
	if err != nil {
		t.Fatalf("Update: %v", err)
	}

	assertMode(t, path, 0o600)
	assertMode(t, filepath.Dir(path), 0o700)
	assertMode(t, s.lockPath(), 0o600)

	// No temp files left behind.
	entries, err := os.ReadDir(filepath.Dir(path))
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, e := range entries {
		names = append(names, e.Name())
	}
	if len(names) != 2 {
		t.Fatalf("unexpected directory entries: %v", names)
	}

	st, err := s.Load()
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	pkg, ok := st.Installed["ripgrep"]
	if !ok {
		t.Fatalf("package missing: %#v", st.Installed)
	}
	if pkg.Name != "ripgrep" || pkg.Version != "14.1.0" || pkg.Source != "main" || !pkg.InstalledAt.Equal(now) {
		t.Fatalf("package = %#v, want name/version/source/time preserved", pkg)
	}
	if len(st.Sources) != 1 || st.Sources[0] != (Source{Name: "main", URL: "https://example.test/repo", Kind: "git"}) {
		t.Fatalf("sources = %#v", st.Sources)
	}

	// File content is valid JSON with schema_version.
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var raw map[string]any
	if err := json.Unmarshal(data, &raw); err != nil {
		t.Fatalf("persisted file is not valid JSON: %v", err)
	}
	if raw["schema_version"] != float64(CurrentSchemaVersion) {
		t.Fatalf("schema_version = %v", raw["schema_version"])
	}
}

func TestUpdateFunctionErrorDoesNotPersist(t *testing.T) {
	s, path := newTestStore(t)
	boom := errors.New("boom")
	err := s.Update(func(st *State) error {
		st.Sources = append(st.Sources, Source{Name: "temp"})
		return boom
	})
	if !errors.Is(err, boom) {
		t.Fatalf("Update err = %v, want boom", err)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("state file should not exist after failed update, stat err = %v", err)
	}
}

func TestUpdateInvalidStateDoesNotPersist(t *testing.T) {
	s, path := newTestStore(t)
	err := s.Update(func(st *State) error {
		st.Installed["a"] = InstalledPackage{Name: "b", Version: "1"}
		return nil
	})
	if err == nil {
		t.Fatal("Update should reject invalid state")
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("state file should not exist after invalid update, stat err = %v", err)
	}
	if err := s.Update(nil); err == nil {
		t.Fatal("Update(nil) should fail")
	}
}

func TestLoadCorruptReturnsErrorAndUpdatePreservesFile(t *testing.T) {
	s, path := newTestStore(t)
	corrupt := []byte("{not valid json")
	if err := os.WriteFile(path, corrupt, 0o600); err != nil {
		t.Fatal(err)
	}

	if _, err := s.Load(); err == nil {
		t.Fatal("Load should fail on corrupt JSON")
	}

	called := false
	err := s.Update(func(st *State) error {
		called = true
		return nil
	})
	if err == nil {
		t.Fatal("Update should fail on corrupt existing state")
	}
	if called {
		t.Fatal("update function must not be called when state is corrupt")
	}
	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != string(corrupt) {
		t.Fatalf("corrupt file was modified: %q", got)
	}
	assertMode(t, path, 0o600)
}

func TestLoadInvalidButWellFormedJSONReturnsError(t *testing.T) {
	s, path := newTestStore(t)
	cases := []string{
		`{"schema_version":2,"installed":{},"sources":[]}`,
		`{}`,
		`{"schema_version":1,"installed":{"x":{"name":"y","version":"1"}}}`,
		`[]`,
		``,
	}
	for _, c := range cases {
		if err := os.WriteFile(path, []byte(c), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := s.Load(); err == nil {
			t.Fatalf("Load(%q) should fail", c)
		}
	}
}

func TestLoadNormalizesNullCollections(t *testing.T) {
	s, path := newTestStore(t)
	if err := os.WriteFile(path, []byte(`{"schema_version":1,"installed":null,"sources":null}`), 0o600); err != nil {
		t.Fatal(err)
	}
	st, err := s.Load()
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if st.Installed == nil {
		t.Fatal("Installed should be normalized to non-nil")
	}
	if err := Validate(st); err != nil {
		t.Fatalf("Validate: %v", err)
	}
}

func TestValidate(t *testing.T) {
	valid := func() *State {
		st := EmptyState()
		st.Installed["pkg"] = InstalledPackage{Name: "pkg", Version: "1.0.0", Source: "main", InstalledAt: time.Now()}
		st.Sources = []Source{{Name: "main", URL: "https://example.test", Kind: "git"}}
		return st
	}
	if err := Validate(valid()); err != nil {
		t.Fatalf("valid state rejected: %v", err)
	}

	tests := []struct {
		name   string
		mutate func(*State)
		badNil bool
	}{
		{name: "nil state", badNil: true},
		{name: "zero schema", mutate: func(st *State) { st.SchemaVersion = 0 }},
		{name: "future schema", mutate: func(st *State) { st.SchemaVersion = CurrentSchemaVersion + 1 }},
		{name: "nil installed", mutate: func(st *State) { st.Installed = nil }},
		{name: "empty key", mutate: func(st *State) { st.Installed[""] = InstalledPackage{Name: "", Version: "1"} }},
		{name: "key mismatch", mutate: func(st *State) { st.Installed["pkg"] = InstalledPackage{Name: "other", Version: "1"} }},
		{name: "empty name", mutate: func(st *State) { st.Installed["pkg"] = InstalledPackage{Name: "", Version: "1"} }},
		{name: "empty version", mutate: func(st *State) { st.Installed["pkg"] = InstalledPackage{Name: "pkg", Version: ""} }},
		{name: "empty source name", mutate: func(st *State) { st.Sources = append(st.Sources, Source{URL: "u"}) }},
		{name: "duplicate source", mutate: func(st *State) { st.Sources = append(st.Sources, st.Sources[0]) }},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var st *State
			if !tc.badNil {
				st = valid()
				tc.mutate(st)
			}
			if err := Validate(st); err == nil {
				t.Fatal("expected validation error")
			}
		})
	}

	// InstalledAt and source URL/Kind are not required by validation.
	minimal := EmptyState()
	minimal.Installed["pkg"] = InstalledPackage{Name: "pkg", Version: "1"}
	minimal.Sources = []Source{{Name: "local"}}
	if err := Validate(minimal); err != nil {
		t.Fatalf("minimal state rejected: %v", err)
	}
}

func TestUpdateReloadsBeforeMutateAcrossStores(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "s")
	path := filepath.Join(dir, "state.json")
	s1, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	s2, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := s1.Update(func(st *State) error {
		st.Installed["a"] = InstalledPackage{Name: "a", Version: "1"}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if err := s2.Update(func(st *State) error {
		if _, ok := st.Installed["a"]; !ok {
			return errors.New("second store did not reload first store's update")
		}
		st.Installed["b"] = InstalledPackage{Name: "b", Version: "1"}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	st, err := s1.Load()
	if err != nil {
		t.Fatal(err)
	}
	if len(st.Installed) != 2 {
		t.Fatalf("expected 2 packages, got %#v", st.Installed)
	}
}

func TestConcurrentUpdatesSumIncrements(t *testing.T) {
	s, _ := newTestStore(t)
	const goroutines = 8
	const increments = 25
	const want = goroutines * increments

	seed := func(st *State) error {
		st.Installed["counter"] = InstalledPackage{Name: "counter", Version: "0", Source: "test"}
		return nil
	}
	if err := s.Update(seed); err != nil {
		t.Fatal(err)
	}

	var wg sync.WaitGroup
	errs := make(chan error, goroutines)
	for g := 0; g < goroutines; g++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < increments; i++ {
				err := s.Update(func(st *State) error {
					pkg, ok := st.Installed["counter"]
					if !ok {
						return errors.New("counter missing")
					}
					n, err := strconv.Atoi(pkg.Version)
					if err != nil {
						return err
					}
					pkg.Version = strconv.Itoa(n + 1)
					st.Installed["counter"] = pkg
					return nil
				})
				if err != nil {
					errs <- err
					return
				}
			}
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatalf("concurrent Update: %v", err)
	}

	st, err := s.Load()
	if err != nil {
		t.Fatal(err)
	}
	got, err := strconv.Atoi(st.Installed["counter"].Version)
	if err != nil {
		t.Fatal(err)
	}
	if got != want {
		t.Fatalf("counter = %d, want %d (lost updates)", got, want)
	}
	assertMode(t, s.Path(), 0o600)
}

func TestConcurrentUpdatesAcrossStores(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "multi")
	path := filepath.Join(dir, "state.json")
	const stores = 4
	const increments = 10
	const want = stores * increments

	first, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := first.Update(func(st *State) error {
		st.Installed["counter"] = InstalledPackage{Name: "counter", Version: "0"}
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	handles := []*Store{first}
	for i := 1; i < stores; i++ {
		h, err := Open(path)
		if err != nil {
			t.Fatal(err)
		}
		handles = append(handles, h)
	}

	var wg sync.WaitGroup
	errCh := make(chan error, stores)
	for _, h := range handles {
		wg.Add(1)
		go func(store *Store) {
			defer wg.Done()
			for i := 0; i < increments; i++ {
				if err := store.Update(func(st *State) error {
					pkg := st.Installed["counter"]
					n, err := strconv.Atoi(pkg.Version)
					if err != nil {
						return err
					}
					pkg.Version = strconv.Itoa(n + 1)
					st.Installed["counter"] = pkg
					return nil
				}); err != nil {
					errCh <- err
					return
				}
			}
		}(h)
	}
	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatalf("concurrent cross-store Update: %v", err)
	}

	st, err := first.Load()
	if err != nil {
		t.Fatal(err)
	}
	got, err := strconv.Atoi(st.Installed["counter"].Version)
	if err != nil {
		t.Fatal(err)
	}
	if got != want {
		t.Fatalf("counter = %d, want %d", got, want)
	}
}

func TestEmptyStateReturnsIndependentDefaults(t *testing.T) {
	a := EmptyState()
	b := EmptyState()
	if err := Validate(a); err != nil {
		t.Fatalf("EmptyState invalid: %v", err)
	}
	a.Installed["pkg"] = InstalledPackage{Name: "pkg", Version: "1"}
	a.Sources = append(a.Sources, Source{Name: "main"})
	if len(b.Installed) != 0 || len(b.Sources) != 0 {
		t.Fatalf("EmptyState instances must not share mutable collections: %#v", b)
	}
}

func TestOpenRejectsUnsafeParentDirectory(t *testing.T) {
	base := t.TempDir()

	insecure := filepath.Join(base, "insecure")
	if err := os.Mkdir(insecure, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(insecure, 0o777); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(filepath.Join(insecure, "state.json")); err == nil {
		t.Fatal("Open should reject group/world-writable parent directory")
	}

	target := filepath.Join(base, "target")
	if err := os.Mkdir(target, 0o700); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(base, "link")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(filepath.Join(link, "state.json")); err == nil {
		t.Fatal("Open should reject symlinked parent directory")
	}
}

func TestLoadRejectsSymlinkStateFileAndUpdatePreservesTarget(t *testing.T) {
	base := t.TempDir()
	targetPath := filepath.Join(base, "target.json")
	targetStore, err := Open(targetPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := targetStore.Update(func(st *State) error {
		st.Installed["pkg"] = InstalledPackage{Name: "pkg", Version: "1"}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	before, err := os.ReadFile(targetPath)
	if err != nil {
		t.Fatal(err)
	}

	linkPath := filepath.Join(base, "link.json")
	if err := os.Symlink(targetPath, linkPath); err != nil {
		t.Fatal(err)
	}
	linkStore, err := Open(linkPath)
	if err != nil {
		t.Fatalf("Open symlink path: %v", err)
	}
	if _, err := linkStore.Load(); err == nil {
		t.Fatal("Load should reject symlinked state file")
	}
	if err := linkStore.Update(func(st *State) error {
		st.Installed["pkg"] = InstalledPackage{Name: "pkg", Version: "2"}
		return nil
	}); err == nil {
		t.Fatal("Update should reject symlinked state file")
	}
	after, err := os.ReadFile(targetPath)
	if err != nil {
		t.Fatal(err)
	}
	if string(before) != string(after) {
		t.Fatalf("symlink target was modified:\nbefore=%s\nafter=%s", before, after)
	}
}

func TestLoadRejectsInsecureStateFileMode(t *testing.T) {
	base := t.TempDir()
	path := filepath.Join(base, "state.json")
	data, err := json.Marshal(EmptyState())
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, 0o660); err != nil {
		t.Fatal(err)
	}
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.Load(); err == nil {
		t.Fatal("Load should reject group/world-writable state file")
	}
	if err := s.Update(func(st *State) error {
		st.Sources = append(st.Sources, Source{Name: "main"})
		return nil
	}); err == nil {
		t.Fatal("Update should refuse to overwrite insecure state file")
	}
	if err := os.Chmod(path, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Load(); err != nil {
		t.Fatalf("Load after chmod: %v", err)
	}
}

func TestUpdateRejectsSymlinkLockFile(t *testing.T) {
	base := t.TempDir()
	path := filepath.Join(base, "state.json")
	lockPath := path + ".lock"
	sentinel := []byte("sentinel\n")
	target := filepath.Join(base, "lock-target")
	if err := os.WriteFile(target, sentinel, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, lockPath); err != nil {
		t.Fatal(err)
	}
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Update(func(st *State) error { return nil }); err == nil {
		t.Fatal("Update should reject symlinked lock file")
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("state file should not exist after failed lock, stat err = %v", err)
	}
	got, err := os.ReadFile(target)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != string(sentinel) {
		t.Fatalf("lock symlink target was modified: %q", got)
	}
}

func TestUpdateReplacesReadableStateFileWith0600(t *testing.T) {
	base := t.TempDir()
	path := filepath.Join(base, "state.json")
	data, err := json.Marshal(EmptyState())
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, 0o644); err != nil {
		t.Fatal(err)
	}
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Update(func(st *State) error {
		st.Installed["pkg"] = InstalledPackage{Name: "pkg", Version: "1"}
		return nil
	}); err != nil {
		t.Fatalf("Update: %v", err)
	}
	assertMode(t, path, 0o600)
}
