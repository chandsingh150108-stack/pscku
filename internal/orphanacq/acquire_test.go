package orphanacq

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"pscku/internal/orphan"
	"pscku/internal/pacman"
	"pscku/internal/pacmanconf"
	"pscku/internal/plannerbridge"
)

type runnerCall struct {
	Name string
	Args []string
}

type fakeRunFunc func(context.Context, int) (pacman.Result, error)

type recordingRunner struct {
	mu    sync.Mutex
	queue []fakeRunFunc
	calls []runnerCall
}

func newRecordingRunner() *recordingRunner {
	return &recordingRunner{}
}

func (r *recordingRunner) enqueueResult(res pacman.Result, err error) {
	r.enqueueFunc(func(context.Context, int) (pacman.Result, error) {
		return res, err
	})
}

func (r *recordingRunner) enqueueFunc(fn fakeRunFunc) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.queue = append(r.queue, fn)
}

func (r *recordingRunner) Run(ctx context.Context, name string, args ...string) (pacman.Result, error) {
	r.mu.Lock()
	r.calls = append(r.calls, runnerCall{Name: name, Args: append([]string(nil), args...)})
	call := len(r.calls)
	var fn fakeRunFunc
	if len(r.queue) > 0 {
		fn = r.queue[0]
		r.queue = r.queue[1:]
	}
	r.mu.Unlock()
	if fn == nil {
		return pacman.Result{}, errors.New("unexpected runner call")
	}
	return fn(ctx, call)
}

func (r *recordingRunner) recordedCalls() []runnerCall {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([]runnerCall, 0, len(r.calls))
	for _, c := range r.calls {
		out = append(out, runnerCall{Name: c.Name, Args: append([]string(nil), c.Args...)})
	}
	return out
}

func (r *recordingRunner) callCount() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.calls)
}

func qiiBlock(name, version, arch, reason, depends, provides, optional, backup string) string {
	lines := []string{
		"Name : " + name,
		"Version : " + version,
		"Architecture : " + arch,
		"Provides : " + provides,
		"Depends On : " + depends,
		"Optional Deps : " + optional,
		"Install Reason : " + reason,
		"Backup Files : " + backup,
	}
	return strings.Join(lines, "\n") + "\n"
}

func validQiiOutput() string {
	return qiiBlock("lib", "1.0-1", "x86_64", "Installed as a dependency for another package", "None", "lib=1.0-1", "None", "None") + "\n" +
		qiiBlock("app", "2.0-1", "x86_64", "Explicitly installed", "lib>=1.0", "app=2.0-1", "None", "None")
}

func validSlqOutput() string {
	return "zlib\napp\nlib\napp\n"
}

func writeTestFile(t *testing.T, path, content string, mode os.FileMode) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatalf("mkdir %s: %v", filepath.Dir(path), err)
	}
	if err := os.WriteFile(path, []byte(content), mode); err != nil {
		t.Fatalf("write %s: %v", path, err)
	}
}

func newValidDBTree(t *testing.T, repos ...string) string {
	t.Helper()
	db := t.TempDir()
	if err := os.MkdirAll(filepath.Join(db, "local"), 0o755); err != nil {
		t.Fatalf("mkdir local: %v", err)
	}
	if err := os.MkdirAll(filepath.Join(db, "sync"), 0o755); err != nil {
		t.Fatalf("mkdir sync: %v", err)
	}
	writeTestFile(t, filepath.Join(db, "local", "ALPM_DB_VERSION"), "9\n", 0o644)
	for _, repo := range repos {
		writeTestFile(t, filepath.Join(db, "sync", repo+".db"), "repo-db\n", 0o644)
	}
	return db
}

func testPacmanConfig(dbPath string, repos []string) *pacmanconf.Config {
	cfg := &pacmanconf.Config{
		Options: pacmanconf.Options{
			Architecture: []string{"x86_64"},
			RootDir:      "/",
			DBPath:       dbPath,
			Extra:        map[string][]string{},
		},
	}
	for _, repo := range repos {
		cfg.Repositories = append(cfg.Repositories, pacmanconf.Repository{
			Name:  repo,
			Extra: map[string][]string{},
		})
	}
	return cfg
}

func mustResolveTestConfig(t *testing.T, cfg *pacmanconf.Config) plannerbridge.ResolvedConfig {
	t.Helper()
	resolved, err := ResolveConfig(func() (*pacmanconf.Config, error) { return cfg, nil })
	if err != nil {
		t.Fatalf("ResolveConfig: %v", err)
	}
	return resolved
}

func requireAcqError(t *testing.T, err error, code, reason string) *Error {
	t.Helper()
	if err == nil {
		t.Fatalf("expected error %s/%s, got nil", code, reason)
	}
	var ae *Error
	if !errors.As(err, &ae) {
		t.Fatalf("error type = %T (%v), want *orphanacq.Error", err, err)
	}
	if ae.Code != code {
		t.Fatalf("error code = %q, want %q (err=%v)", ae.Code, code, err)
	}
	if ae.Reason != reason {
		t.Fatalf("error reason = %q, want %q (err=%v)", ae.Reason, reason, err)
	}
	if ae.Details["operation"] != "remove" {
		t.Fatalf("error details operation = %v, want remove", ae.Details["operation"])
	}
	if ae.Details["reason"] != reason {
		t.Fatalf("error details reason = %v, want %q", ae.Details["reason"], reason)
	}
	return ae
}

func assertRecordedCalls(t *testing.T, calls []runnerCall) {
	t.Helper()
	want := []runnerCall{
		{Name: "pacman", Args: []string{"-Qii", "--color", "never"}},
		{Name: "pacman", Args: []string{"-Slq", "--color", "never"}},
	}
	if !reflect.DeepEqual(calls, want) {
		t.Fatalf("recorded calls = %#v, want %#v", calls, want)
	}
}

func snapshotTree(t *testing.T, root string) map[string]string {
	t.Helper()
	out := make(map[string]string)
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, relErr := filepath.Rel(root, p)
		if relErr != nil {
			return relErr
		}
		if rel == "." {
			return nil
		}
		info, infoErr := d.Info()
		if infoErr != nil {
			return infoErr
		}
		switch {
		case d.Type()&os.ModeSymlink != 0:
			target, linkErr := os.Readlink(p)
			if linkErr != nil {
				return linkErr
			}
			out[rel] = "symlink:" + info.Mode().String() + ":" + target
		case d.IsDir():
			out[rel] = "dir:" + info.Mode().String()
		default:
			data, readErr := os.ReadFile(p)
			if readErr != nil {
				return readErr
			}
			out[rel] = fmt.Sprintf("file:%s:%d:%d:%s", info.Mode().String(), info.ModTime().UnixNano(), len(data), string(data))
		}
		return nil
	})
	if err != nil {
		t.Fatalf("snapshotTree(%s): %v", root, err)
	}
	return out
}

func checkNoDbLock(t *testing.T, tree map[string]string) {
	t.Helper()
	for rel := range tree {
		if filepath.Base(rel) == "db.lck" {
			t.Fatalf("unexpected db.lck in tree: %s", rel)
		}
	}
}

func TestOrphanSnapshotArgsExactReadOnly(t *testing.T) {
	db := newValidDBTree(t, "core", "extra")
	cfg := testPacmanConfig(db, []string{"core", "extra"})
	cfg.Options.Extra["HoldPkg"] = []string{"pacman glibc"}
	resolved := mustResolveTestConfig(t, cfg)
	policy := orphan.Policy{IncludeForeign: true, Keep: []string{"app"}}
	runner := newRecordingRunner()
	runner.enqueueResult(pacman.Result{Stdout: validQiiOutput()}, nil)
	runner.enqueueResult(pacman.Result{Stdout: validSlqOutput()}, nil)
	acq, err := New(runner, resolved, policy)
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	before := snapshotTree(t, db)
	res, err := acq.Acquire(context.Background())
	if err != nil {
		t.Fatalf("Acquire: %v", err)
	}
	after := snapshotTree(t, db)
	if !reflect.DeepEqual(before, after) {
		t.Fatalf("DB tree changed during acquisition:\nbefore=%v\nafter=%v", before, after)
	}
	checkNoDbLock(t, after)

	calls := runner.recordedCalls()
	if len(calls) != 2 {
		t.Fatalf("runner calls = %d, want exactly 2: %#v", len(calls), calls)
	}
	assertRecordedCalls(t, calls)
	forbidden := []string{"--", "-Sy", "-y", "-S", "-R", "-U", "-w", "--config", "--root", "--dbpath", "--cachedir", "--hookdir", "--gpgdir", "--logfile", "--noconfirm"}
	for _, c := range calls {
		for _, arg := range c.Args {
			for _, bad := range forbidden {
				if arg == bad || strings.HasPrefix(arg, bad+"=") {
					t.Fatalf("forbidden runner arg %q in call %#v", arg, c)
				}
			}
		}
	}

	if !reflect.DeepEqual(res.Config, resolved) {
		t.Fatalf("Result.Config = %#v, want %#v", res.Config, resolved)
	}
	snap := res.Snapshot
	if snap.Schema != orphan.SchemaSnapshot {
		t.Fatalf("snapshot schema = %q", snap.Schema)
	}
	if got := len(snap.Packages); got != 2 {
		t.Fatalf("snapshot packages = %d, want 2", got)
	}
	if snap.Packages[0].Name != "app" || snap.Packages[1].Name != "lib" {
		t.Fatalf("packages not sorted: %v, %v", snap.Packages[0].Name, snap.Packages[1].Name)
	}
	app := snap.Packages[0]
	if app.Version != "2.0-1" || app.Arch != "x86_64" || app.Reason != orphan.ReasonExplicit {
		t.Fatalf("app package = %#v", app)
	}
	if !reflect.DeepEqual(app.Depends, []orphan.Dependency{{Name: "lib", Constraint: ">=1.0"}}) {
		t.Fatalf("app depends = %#v", app.Depends)
	}
	if !reflect.DeepEqual(app.Provides, []orphan.Provision{{Name: "app", Version: "2.0-1"}}) {
		t.Fatalf("app provides = %#v", app.Provides)
	}
	lib := snap.Packages[1]
	if lib.Reason != orphan.ReasonDependency {
		t.Fatalf("lib reason = %q", lib.Reason)
	}
	if !reflect.DeepEqual(snap.SyncNames, []string{"app", "lib", "zlib"}) {
		t.Fatalf("SyncNames = %#v", snap.SyncNames)
	}
	if !reflect.DeepEqual(snap.Repositories, []string{"core", "extra"}) {
		t.Fatalf("Repositories = %#v", snap.Repositories)
	}
	if !reflect.DeepEqual(snap.HoldPkg, []string{"glibc", "pacman"}) {
		t.Fatalf("HoldPkg = %#v", snap.HoldPkg)
	}
	if !reflect.DeepEqual(snap.Architecture, []string{"x86_64"}) {
		t.Fatalf("Architecture = %#v", snap.Architecture)
	}
	if snap.DBPath != db {
		t.Fatalf("DBPath = %q, want %q", snap.DBPath, db)
	}
	if snap.ConfigFingerprint != resolved.ConfigFingerprint || snap.RootFingerprint != resolved.Root.RootFingerprint || snap.ConfigFingerprint == "" || snap.RootFingerprint == "" {
		t.Fatalf("fingerprints config=%q root=%q resolved=%q/%q", snap.ConfigFingerprint, snap.RootFingerprint, resolved.ConfigFingerprint, resolved.Root.RootFingerprint)
	}

	wantDigest, err := orphan.SnapshotDigest(snap, policy)
	if err != nil {
		t.Fatalf("SnapshotDigest: %v", err)
	}
	if res.Installed.SnapshotID != wantDigest {
		t.Fatalf("Installed.SnapshotID = %q, want %q", res.Installed.SnapshotID, wantDigest)
	}
	if len(res.Installed.Packages) != 2 {
		t.Fatalf("installed packages = %d, want 2", len(res.Installed.Packages))
	}
	instApp := res.Installed.Packages[0]
	if instApp.Name != "app" || instApp.Version != "2.0-1" || instApp.Arch != "x86_64" || instApp.Reason != string(orphan.ReasonExplicit) {
		t.Fatalf("installed app = %#v", instApp)
	}
	if !reflect.DeepEqual(instApp.Provides, []string{"app=2.0-1"}) {
		t.Fatalf("installed app provides = %#v", instApp.Provides)
	}
	if instApp.SourceClass != "LOCAL" || instApp.SourceID != "" || instApp.Conflicts != nil || instApp.Replaces != nil {
		t.Fatalf("installed app provenance = %#v", instApp)
	}
	if len(instApp.Depends) != 1 || instApp.Depends[0].Name != "lib" || instApp.Depends[0].Constraint != ">=1.0" {
		t.Fatalf("installed app depends = %#v", instApp.Depends)
	}

	if len(res.SyncObservations) != 2 {
		t.Fatalf("SyncObservations = %d, want 2", len(res.SyncObservations))
	}
	for i, repo := range []string{"core", "extra"} {
		obs := res.SyncObservations[i]
		if obs.Repo != repo || !obs.Valid {
			t.Fatalf("observation[%d] = %#v", i, obs)
		}
		if obs.FetchedAt.IsZero() || obs.FetchedAt.Location() != time.UTC {
			t.Fatalf("observation[%d].FetchedAt = %v, want UTC non-zero", i, obs.FetchedAt)
		}
		info, err := os.Lstat(filepath.Join(db, "sync", repo+".db"))
		if err != nil {
			t.Fatalf("lstat %s: %v", repo, err)
		}
		if !obs.FetchedAt.Equal(info.ModTime().UTC()) {
			t.Fatalf("observation[%d].FetchedAt = %v, want %v", i, obs.FetchedAt, info.ModTime().UTC())
		}
	}
}

func TestAcquireOrphanSnapshotSequenceAndShortCircuit(t *testing.T) {
	t.Run("qii nonzero prevents slq", func(t *testing.T) {
		db := newValidDBTree(t, "core")
		resolved := mustResolveTestConfig(t, testPacmanConfig(db, []string{"core"}))
		runner := newRecordingRunner()
		runner.enqueueResult(pacman.Result{Stdout: validQiiOutput(), ExitCode: 1}, nil)
		runner.enqueueResult(pacman.Result{Stdout: validSlqOutput()}, nil)
		acq, err := New(runner, resolved, orphan.Policy{})
		if err != nil {
			t.Fatalf("New: %v", err)
		}
		res, err := acq.Acquire(context.Background())
		if res != nil {
			t.Fatalf("result = %#v, want nil on failure", res)
		}
		ae := requireAcqError(t, err, "source.unavailable", "local_db_unavailable")
		if ae.Details["reason"] != "local_db_unavailable" || len(ae.Details) != 2 {
			t.Fatalf("details = %#v", ae.Details)
		}
		if runner.callCount() != 1 {
			t.Fatalf("runner calls = %d, want 1", runner.callCount())
		}
		calls := runner.recordedCalls()
		if !reflect.DeepEqual(calls[0], runnerCall{Name: "pacman", Args: []string{"-Qii", "--color", "never"}}) {
			t.Fatalf("first call = %#v", calls[0])
		}
	})

	t.Run("qii runner failure prevents slq and hides raw error", func(t *testing.T) {
		db := newValidDBTree(t, "core")
		resolved := mustResolveTestConfig(t, testPacmanConfig(db, []string{"core"}))
		runner := newRecordingRunner()
		runner.enqueueResult(pacman.Result{}, errors.New("runner secret detail"))
		acq, _ := New(runner, resolved, orphan.Policy{})
		_, err := acq.Acquire(context.Background())
		ae := requireAcqError(t, err, "source.unavailable", "local_db_unavailable")
		if strings.Contains(err.Error(), "secret") || strings.Contains(fmt.Sprint(ae.Details), "secret") {
			t.Fatalf("error leaked runner text: %v", err)
		}
		if runner.callCount() != 1 {
			t.Fatalf("runner calls = %d, want 1", runner.callCount())
		}
	})

	t.Run("slq nonzero after qii", func(t *testing.T) {
		db := newValidDBTree(t, "core")
		resolved := mustResolveTestConfig(t, testPacmanConfig(db, []string{"core"}))
		runner := newRecordingRunner()
		runner.enqueueResult(pacman.Result{Stdout: validQiiOutput()}, nil)
		runner.enqueueResult(pacman.Result{Stdout: validSlqOutput(), ExitCode: 2}, nil)
		acq, _ := New(runner, resolved, orphan.Policy{})
		res, err := acq.Acquire(context.Background())
		if res != nil {
			t.Fatalf("result = %#v, want nil", res)
		}
		requireAcqError(t, err, "source.unavailable", "sync_db_unavailable")
		if runner.callCount() != 2 {
			t.Fatalf("runner calls = %d, want 2", runner.callCount())
		}
		assertRecordedCalls(t, runner.recordedCalls())
	})

	t.Run("slq runner error after qii", func(t *testing.T) {
		db := newValidDBTree(t, "core")
		resolved := mustResolveTestConfig(t, testPacmanConfig(db, []string{"core"}))
		runner := newRecordingRunner()
		runner.enqueueResult(pacman.Result{Stdout: validQiiOutput()}, nil)
		runner.enqueueResult(pacman.Result{}, errors.New("slq secret"))
		acq, _ := New(runner, resolved, orphan.Policy{})
		_, err := acq.Acquire(context.Background())
		ae := requireAcqError(t, err, "source.unavailable", "sync_db_unavailable")
		if strings.Contains(err.Error(), "secret") || strings.Contains(fmt.Sprint(ae.Details), "secret") {
			t.Fatalf("error leaked runner text: %v", err)
		}
		if runner.callCount() != 2 {
			t.Fatalf("runner calls = %d, want 2", runner.callCount())
		}
	})
}

func TestAcquireOrphanSnapshotContextCancellation(t *testing.T) {
	t.Run("cancelled before first call", func(t *testing.T) {
		db := newValidDBTree(t, "core")
		resolved := mustResolveTestConfig(t, testPacmanConfig(db, []string{"core"}))
		runner := newRecordingRunner()
		runner.enqueueResult(pacman.Result{Stdout: validQiiOutput()}, nil)
		runner.enqueueResult(pacman.Result{Stdout: validSlqOutput()}, nil)
		acq, _ := New(runner, resolved, orphan.Policy{})
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		res, err := acq.Acquire(ctx)
		if res != nil {
			t.Fatalf("result = %#v, want nil", res)
		}
		ae := requireAcqError(t, err, "cancelled", "orphan_query_cancelled")
		if ae.Details["reason"] != "orphan_query_cancelled" || len(ae.Details) != 2 {
			t.Fatalf("details = %#v", ae.Details)
		}
		if runner.callCount() != 0 {
			t.Fatalf("runner calls = %d, want 0", runner.callCount())
		}
	})

	t.Run("cancelled between calls", func(t *testing.T) {
		db := newValidDBTree(t, "core")
		resolved := mustResolveTestConfig(t, testPacmanConfig(db, []string{"core"}))
		runner := newRecordingRunner()
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		runner.enqueueFunc(func(context.Context, int) (pacman.Result, error) {
			cancel()
			return pacman.Result{Stdout: validQiiOutput()}, nil
		})
		runner.enqueueResult(pacman.Result{Stdout: validSlqOutput()}, nil)
		acq, _ := New(runner, resolved, orphan.Policy{})
		res, err := acq.Acquire(ctx)
		if res != nil {
			t.Fatalf("result = %#v, want nil", res)
		}
		requireAcqError(t, err, "cancelled", "orphan_query_cancelled")
		if runner.callCount() != 1 {
			t.Fatalf("runner calls = %d, want exactly 1", runner.callCount())
		}
	})

	t.Run("cancelled during second call", func(t *testing.T) {
		db := newValidDBTree(t, "core")
		resolved := mustResolveTestConfig(t, testPacmanConfig(db, []string{"core"}))
		runner := newRecordingRunner()
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		runner.enqueueResult(pacman.Result{Stdout: validQiiOutput()}, nil)
		runner.enqueueFunc(func(context.Context, int) (pacman.Result, error) {
			cancel()
			return pacman.Result{}, context.Canceled
		})
		acq, _ := New(runner, resolved, orphan.Policy{})
		res, err := acq.Acquire(ctx)
		if res != nil {
			t.Fatalf("result = %#v, want nil", res)
		}
		requireAcqError(t, err, "cancelled", "orphan_query_cancelled")
		if runner.callCount() != 2 {
			t.Fatalf("runner calls = %d, want 2", runner.callCount())
		}
	})

	t.Run("runner context canceled maps cancelled", func(t *testing.T) {
		db := newValidDBTree(t, "core")
		resolved := mustResolveTestConfig(t, testPacmanConfig(db, []string{"core"}))
		runner := newRecordingRunner()
		runner.enqueueResult(pacman.Result{}, context.Canceled)
		runner.enqueueResult(pacman.Result{Stdout: validSlqOutput()}, nil)
		acq, _ := New(runner, resolved, orphan.Policy{})
		res, err := acq.Acquire(context.Background())
		if res != nil {
			t.Fatalf("result = %#v, want nil", res)
		}
		requireAcqError(t, err, "cancelled", "orphan_query_cancelled")
		if runner.callCount() != 1 {
			t.Fatalf("runner calls = %d, want 1", runner.callCount())
		}
	})

	t.Run("caller deadline maps cancelled", func(t *testing.T) {
		db := newValidDBTree(t, "core")
		resolved := mustResolveTestConfig(t, testPacmanConfig(db, []string{"core"}))
		runner := newRecordingRunner()
		runner.enqueueFunc(func(ctx context.Context, _ int) (pacman.Result, error) {
			<-ctx.Done()
			return pacman.Result{}, ctx.Err()
		})
		runner.enqueueResult(pacman.Result{Stdout: validSlqOutput()}, nil)
		acq, _ := New(runner, resolved, orphan.Policy{})
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Millisecond)
		defer cancel()
		res, err := acq.Acquire(ctx)
		if res != nil {
			t.Fatalf("result = %#v, want nil", res)
		}
		requireAcqError(t, err, "cancelled", "orphan_query_cancelled")
		if runner.callCount() != 1 {
			t.Fatalf("runner calls = %d, want 1", runner.callCount())
		}
	})
}

func TestAcquireOrphanSnapshotStderrFailClosed(t *testing.T) {
	t.Run("qii stderr on exit 0 fails", func(t *testing.T) {
		db := newValidDBTree(t, "core")
		resolved := mustResolveTestConfig(t, testPacmanConfig(db, []string{"core"}))
		runner := newRecordingRunner()
		runner.enqueueResult(pacman.Result{Stdout: validQiiOutput(), Stderr: "secret-stderr"}, nil)
		runner.enqueueResult(pacman.Result{Stdout: validSlqOutput()}, nil)
		acq, _ := New(runner, resolved, orphan.Policy{})
		res, err := acq.Acquire(context.Background())
		if res != nil {
			t.Fatalf("result = %#v, want nil", res)
		}
		ae := requireAcqError(t, err, "source.unavailable", "local_db_unavailable")
		for _, text := range []string{err.Error(), ae.Subject, ae.Field, fmt.Sprint(ae.Details)} {
			if strings.Contains(text, "secret-stderr") {
				t.Fatalf("stderr leaked in error: %q", text)
			}
		}
		if runner.callCount() != 1 {
			t.Fatalf("runner calls = %d, want 1", runner.callCount())
		}
	})

	t.Run("slq stderr on exit 0 fails", func(t *testing.T) {
		db := newValidDBTree(t, "core")
		resolved := mustResolveTestConfig(t, testPacmanConfig(db, []string{"core"}))
		runner := newRecordingRunner()
		runner.enqueueResult(pacman.Result{Stdout: validQiiOutput()}, nil)
		runner.enqueueResult(pacman.Result{Stdout: validSlqOutput(), Stderr: "slq-secret"}, nil)
		acq, _ := New(runner, resolved, orphan.Policy{})
		res, err := acq.Acquire(context.Background())
		if res != nil {
			t.Fatalf("result = %#v, want nil", res)
		}
		ae := requireAcqError(t, err, "source.unavailable", "sync_db_unavailable")
		if strings.Contains(err.Error(), "slq-secret") || strings.Contains(fmt.Sprint(ae.Details), "slq-secret") {
			t.Fatalf("stderr leaked in error: %v", err)
		}
		if runner.callCount() != 2 {
			t.Fatalf("runner calls = %d, want 2", runner.callCount())
		}
	})

	t.Run("whitespace stderr on exit 0 fails", func(t *testing.T) {
		db := newValidDBTree(t, "core")
		resolved := mustResolveTestConfig(t, testPacmanConfig(db, []string{"core"}))
		runner := newRecordingRunner()
		runner.enqueueResult(pacman.Result{Stdout: validQiiOutput(), Stderr: " \n"}, nil)
		runner.enqueueResult(pacman.Result{Stdout: validSlqOutput()}, nil)
		acq, _ := New(runner, resolved, orphan.Policy{})
		_, err := acq.Acquire(context.Background())
		requireAcqError(t, err, "source.unavailable", "local_db_unavailable")
	})

	t.Run("exit 0 empty stderr succeeds", func(t *testing.T) {
		db := newValidDBTree(t, "core")
		resolved := mustResolveTestConfig(t, testPacmanConfig(db, []string{"core"}))
		runner := newRecordingRunner()
		runner.enqueueResult(pacman.Result{Stdout: validQiiOutput(), Stderr: "", ExitCode: 0}, nil)
		runner.enqueueResult(pacman.Result{Stdout: validSlqOutput(), Stderr: "", ExitCode: 0}, nil)
		acq, _ := New(runner, resolved, orphan.Policy{})
		res, err := acq.Acquire(context.Background())
		if err != nil || res == nil {
			t.Fatalf("Acquire = %v, %v", res, err)
		}
	})
}

func TestAcquireOrphanSnapshotZeroReposAndEmptySyncFailClosed(t *testing.T) {
	t.Run("zero repos fails before queries", func(t *testing.T) {
		db := newValidDBTree(t)
		resolved := mustResolveTestConfig(t, testPacmanConfig(db, nil))
		runner := newRecordingRunner()
		for _, includeForeign := range []bool{false, true} {
			acq, err := New(runner, resolved, orphan.Policy{IncludeForeign: includeForeign})
			if err != nil {
				t.Fatalf("New: %v", err)
			}
			res, err := acq.Acquire(context.Background())
			if res != nil {
				t.Fatalf("result = %#v, want nil", res)
			}
			requireAcqError(t, err, "source.unavailable", "sync_repository_missing")
		}
		if runner.callCount() != 0 {
			t.Fatalf("runner calls = %d, want 0", runner.callCount())
		}
	})

	for _, tc := range []struct {
		name string
		slq  string
	}{
		{"empty slq", ""},
		{"invalid name leading dash", "-bad\n"},
		{"invalid name slash", "bad/name\n"},
		{"invalid name spaces", "bad name\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			db := newValidDBTree(t, "core")
			resolved := mustResolveTestConfig(t, testPacmanConfig(db, []string{"core"}))
			for _, includeForeign := range []bool{false, true} {
				runner := newRecordingRunner()
				runner.enqueueResult(pacman.Result{Stdout: validQiiOutput()}, nil)
				runner.enqueueResult(pacman.Result{Stdout: tc.slq}, nil)
				acq, _ := New(runner, resolved, orphan.Policy{IncludeForeign: includeForeign})
				res, err := acq.Acquire(context.Background())
				if res != nil {
					t.Fatalf("includeForeign=%v result = %#v, want nil", includeForeign, res)
				}
				requireAcqError(t, err, "source.unavailable", "sync_db_unavailable")
				if runner.callCount() != 2 {
					t.Fatalf("runner calls = %d, want 2", runner.callCount())
				}
			}
		})
	}
}

func TestAcquireOrphanSnapshotPerQueryCaps(t *testing.T) {
	t.Run("qii stdout over cap", func(t *testing.T) {
		db := newValidDBTree(t, "core")
		resolved := mustResolveTestConfig(t, testPacmanConfig(db, []string{"core"}))
		runner := newRecordingRunner()
		runner.enqueueResult(pacman.Result{Stdout: strings.Repeat("a", MaxQiiStdoutBytes+1)}, nil)
		runner.enqueueResult(pacman.Result{Stdout: validSlqOutput()}, nil)
		acq, _ := New(runner, resolved, orphan.Policy{})
		res, err := acq.Acquire(context.Background())
		if res != nil {
			t.Fatalf("result = %#v, want nil", res)
		}
		requireAcqError(t, err, "source.unavailable", "local_db_unavailable")
		if runner.callCount() != 1 {
			t.Fatalf("runner calls = %d, want 1", runner.callCount())
		}
	})

	t.Run("qii stderr over cap", func(t *testing.T) {
		db := newValidDBTree(t, "core")
		resolved := mustResolveTestConfig(t, testPacmanConfig(db, []string{"core"}))
		runner := newRecordingRunner()
		runner.enqueueResult(pacman.Result{Stdout: validQiiOutput(), Stderr: strings.Repeat("e", MaxQiiStderrBytes+1)}, nil)
		runner.enqueueResult(pacman.Result{Stdout: validSlqOutput()}, nil)
		acq, _ := New(runner, resolved, orphan.Policy{})
		_, err := acq.Acquire(context.Background())
		requireAcqError(t, err, "source.unavailable", "local_db_unavailable")
		if runner.callCount() != 1 {
			t.Fatalf("runner calls = %d, want 1", runner.callCount())
		}
	})

	t.Run("slq stdout over cap", func(t *testing.T) {
		db := newValidDBTree(t, "core")
		resolved := mustResolveTestConfig(t, testPacmanConfig(db, []string{"core"}))
		runner := newRecordingRunner()
		runner.enqueueResult(pacman.Result{Stdout: validQiiOutput()}, nil)
		runner.enqueueResult(pacman.Result{Stdout: strings.Repeat("a", MaxSyncStdoutBytes+1)}, nil)
		acq, _ := New(runner, resolved, orphan.Policy{})
		_, err := acq.Acquire(context.Background())
		requireAcqError(t, err, "source.unavailable", "sync_db_unavailable")
		if runner.callCount() != 2 {
			t.Fatalf("runner calls = %d, want 2", runner.callCount())
		}
	})

	t.Run("slq stderr over cap", func(t *testing.T) {
		db := newValidDBTree(t, "core")
		resolved := mustResolveTestConfig(t, testPacmanConfig(db, []string{"core"}))
		runner := newRecordingRunner()
		runner.enqueueResult(pacman.Result{Stdout: validQiiOutput()}, nil)
		runner.enqueueResult(pacman.Result{Stdout: validSlqOutput(), Stderr: strings.Repeat("e", MaxSyncStderrBytes+1)}, nil)
		acq, _ := New(runner, resolved, orphan.Policy{})
		_, err := acq.Acquire(context.Background())
		requireAcqError(t, err, "source.unavailable", "sync_db_unavailable")
	})

	t.Run("qii exact cap within cap malformed", func(t *testing.T) {
		db := newValidDBTree(t, "core")
		resolved := mustResolveTestConfig(t, testPacmanConfig(db, []string{"core"}))
		runner := newRecordingRunner()
		runner.enqueueResult(pacman.Result{Stdout: strings.Repeat("a", MaxQiiStdoutBytes)}, nil)
		runner.enqueueResult(pacman.Result{Stdout: validSlqOutput()}, nil)
		acq, _ := New(runner, resolved, orphan.Policy{})
		_, err := acq.Acquire(context.Background())
		requireAcqError(t, err, "policy.refused", "installed_metadata_invalid")
		if runner.callCount() != 1 {
			t.Fatalf("runner calls = %d, want 1", runner.callCount())
		}
	})

	t.Run("slq exact cap within cap malformed", func(t *testing.T) {
		db := newValidDBTree(t, "core")
		resolved := mustResolveTestConfig(t, testPacmanConfig(db, []string{"core"}))
		runner := newRecordingRunner()
		runner.enqueueResult(pacman.Result{Stdout: validQiiOutput()}, nil)
		runner.enqueueResult(pacman.Result{Stdout: strings.Repeat("a", MaxSyncStdoutBytes)}, nil)
		acq, _ := New(runner, resolved, orphan.Policy{})
		_, err := acq.Acquire(context.Background())
		requireAcqError(t, err, "policy.refused", "installed_metadata_invalid")
	})

	t.Run("within cap malformed output policy refused", func(t *testing.T) {
		for _, tc := range []struct {
			name string
			slq  string
		}{
			{"control char", "bad\x00name\n"},
			{"invalid utf8", "bad\xffname\n"},
			{"internal blank line", "app\n\nlib\n"},
		} {
			t.Run(tc.name, func(t *testing.T) {
				db := newValidDBTree(t, "core")
				resolved := mustResolveTestConfig(t, testPacmanConfig(db, []string{"core"}))
				runner := newRecordingRunner()
				runner.enqueueResult(pacman.Result{Stdout: validQiiOutput()}, nil)
				runner.enqueueResult(pacman.Result{Stdout: tc.slq}, nil)
				acq, _ := New(runner, resolved, orphan.Policy{})
				_, err := acq.Acquire(context.Background())
				requireAcqError(t, err, "policy.refused", "installed_metadata_invalid")
			})
		}
	})

	t.Run("duplicate qii package policy refused", func(t *testing.T) {
		db := newValidDBTree(t, "core")
		resolved := mustResolveTestConfig(t, testPacmanConfig(db, []string{"core"}))
		runner := newRecordingRunner()
		dup := qiiBlock("app", "1.0-1", "x86_64", "Explicitly installed", "None", "None", "None", "None")
		runner.enqueueResult(pacman.Result{Stdout: dup + "\n" + dup}, nil)
		runner.enqueueResult(pacman.Result{Stdout: validSlqOutput()}, nil)
		acq, _ := New(runner, resolved, orphan.Policy{})
		_, err := acq.Acquire(context.Background())
		requireAcqError(t, err, "policy.refused", "installed_metadata_invalid")
		if runner.callCount() != 1 {
			t.Fatalf("runner calls = %d, want 1", runner.callCount())
		}
	})
}

func TestAcquireFreshnessMtimesAndDigestExclusion(t *testing.T) {
	db := newValidDBTree(t, "core", "extra")
	resolved := mustResolveTestConfig(t, testPacmanConfig(db, []string{"core", "extra"}))
	tCore := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	tExtra := time.Date(2025, 12, 1, 0, 0, 0, 0, time.UTC)
	corePath := filepath.Join(db, "sync", "core.db")
	extraPath := filepath.Join(db, "sync", "extra.db")
	if err := os.Chtimes(corePath, tCore, tCore); err != nil {
		t.Fatalf("chtimes core: %v", err)
	}
	if err := os.Chtimes(extraPath, tExtra, tExtra); err != nil {
		t.Fatalf("chtimes extra: %v", err)
	}
	coreInfo, err := os.Lstat(corePath)
	if err != nil {
		t.Fatalf("lstat core: %v", err)
	}
	extraInfo, err := os.Lstat(extraPath)
	if err != nil {
		t.Fatalf("lstat extra: %v", err)
	}
	policy := orphan.Policy{IncludeOptional: true}

	run := func() *Result {
		t.Helper()
		runner := newRecordingRunner()
		runner.enqueueResult(pacman.Result{Stdout: validQiiOutput()}, nil)
		runner.enqueueResult(pacman.Result{Stdout: validSlqOutput()}, nil)
		acq, err := New(runner, resolved, policy)
		if err != nil {
			t.Fatalf("New: %v", err)
		}
		res, err := acq.Acquire(context.Background())
		if err != nil {
			t.Fatalf("Acquire: %v", err)
		}
		return res
	}

	first := run()
	if len(first.SyncObservations) != 2 {
		t.Fatalf("observations = %d", len(first.SyncObservations))
	}
	if first.SyncObservations[0].Repo != "core" || first.SyncObservations[1].Repo != "extra" {
		t.Fatalf("observations order = %#v", first.SyncObservations)
	}
	if !first.SyncObservations[0].Valid || !first.SyncObservations[0].FetchedAt.Equal(coreInfo.ModTime().UTC()) {
		t.Fatalf("core observation = %#v, want mtime %v", first.SyncObservations[0], coreInfo.ModTime().UTC())
	}
	if !first.SyncObservations[1].Valid || !first.SyncObservations[1].FetchedAt.Equal(extraInfo.ModTime().UTC()) {
		t.Fatalf("extra observation = %#v, want mtime %v", first.SyncObservations[1], extraInfo.ModTime().UTC())
	}

	epoch := time.Unix(0, 0)
	if err := os.Chtimes(extraPath, epoch, epoch); err != nil {
		t.Fatalf("chtimes epoch: %v", err)
	}
	actualEpoch, err := os.Lstat(extraPath)
	if err != nil {
		t.Fatalf("lstat extra epoch: %v", err)
	}
	if actualEpoch.ModTime().Unix() > 0 {
		t.Skipf("filesystem did not retain epoch mtime: %v", actualEpoch.ModTime())
	}
	second := run()
	if !second.SyncObservations[0].Valid {
		t.Fatalf("core observation valid = false, want true")
	}
	if second.SyncObservations[1].Valid {
		t.Fatalf("extra observation valid = true, want false for epoch mtime %v", actualEpoch.ModTime())
	}
	if first.Installed.SnapshotID != second.Installed.SnapshotID {
		t.Fatalf("snapshot ID changed with mtimes: %q vs %q", first.Installed.SnapshotID, second.Installed.SnapshotID)
	}
	if !reflect.DeepEqual(first.Snapshot, second.Snapshot) {
		t.Fatalf("snapshot changed with mtimes")
	}
	digest, err := orphan.SnapshotDigest(second.Snapshot, policy)
	if err != nil {
		t.Fatalf("SnapshotDigest: %v", err)
	}
	if digest != second.Installed.SnapshotID {
		t.Fatalf("SnapshotDigest = %q, want %q", digest, second.Installed.SnapshotID)
	}
}

func TestAcquireDeadlines(t *testing.T) {
	oldAcquire, oldQuery := acquisitionTimeout, queryTimeout
	t.Cleanup(func() {
		acquisitionTimeout, queryTimeout = oldAcquire, oldQuery
	})

	newFixture := func(t *testing.T, runner pacman.Runner) *Acquirer {
		t.Helper()
		db := newValidDBTree(t, "core")
		resolved := mustResolveTestConfig(t, testPacmanConfig(db, []string{"core"}))
		acq, err := New(runner, resolved, orphan.Policy{})
		if err != nil {
			t.Fatalf("New: %v", err)
		}
		return acq
	}

	t.Run("per-query internal deadline maps query failure", func(t *testing.T) {
		acquisitionTimeout, queryTimeout = 1*time.Second, 80*time.Millisecond
		runner := newRecordingRunner()
		runner.enqueueFunc(func(ctx context.Context, _ int) (pacman.Result, error) {
			<-ctx.Done()
			return pacman.Result{}, ctx.Err()
		})
		acq := newFixture(t, runner)
		start := time.Now()
		res, err := acq.Acquire(context.Background())
		if res != nil {
			t.Fatalf("result = %#v, want nil", res)
		}
		requireAcqError(t, err, "source.unavailable", "local_db_unavailable")
		if elapsed := time.Since(start); elapsed > time.Second {
			t.Fatalf("per-query deadline took %v", elapsed)
		}
		if runner.callCount() != 1 {
			t.Fatalf("runner calls = %d, want 1", runner.callCount())
		}
	})

	t.Run("total internal deadline during second query maps sync failure", func(t *testing.T) {
		acquisitionTimeout, queryTimeout = 100*time.Millisecond, 1*time.Second
		runner := newRecordingRunner()
		runner.enqueueResult(pacman.Result{Stdout: validQiiOutput()}, nil)
		runner.enqueueFunc(func(ctx context.Context, _ int) (pacman.Result, error) {
			<-ctx.Done()
			return pacman.Result{}, ctx.Err()
		})
		acq := newFixture(t, runner)
		res, err := acq.Acquire(context.Background())
		if res != nil {
			t.Fatalf("result = %#v, want nil", res)
		}
		requireAcqError(t, err, "source.unavailable", "sync_db_unavailable")
		if runner.callCount() != 2 {
			t.Fatalf("runner calls = %d, want 2", runner.callCount())
		}
	})

	t.Run("caller deadline remains cancelled", func(t *testing.T) {
		acquisitionTimeout, queryTimeout = 1*time.Second, 1*time.Second
		runner := newRecordingRunner()
		runner.enqueueFunc(func(ctx context.Context, _ int) (pacman.Result, error) {
			<-ctx.Done()
			return pacman.Result{}, ctx.Err()
		})
		acq := newFixture(t, runner)
		ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
		defer cancel()
		_, err := acq.Acquire(ctx)
		requireAcqError(t, err, "cancelled", "orphan_query_cancelled")
		if runner.callCount() != 1 {
			t.Fatalf("runner calls = %d, want 1", runner.callCount())
		}
	})
}

func TestAcquireUsesInjectedSeamsAndPreflightFirst(t *testing.T) {
	db := newValidDBTree(t, "core")
	resolved := mustResolveTestConfig(t, testPacmanConfig(db, []string{"core"}))
	runner := newRecordingRunner()
	runner.enqueueResult(pacman.Result{Stdout: validQiiOutput()}, nil)
	runner.enqueueResult(pacman.Result{Stdout: validSlqOutput()}, nil)
	acq, err := New(runner, resolved, orphan.Policy{})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	var mu sync.Mutex
	var opened []string
	acq.Lstat = func(p string) (os.FileInfo, error) { return os.Lstat(p) }
	acq.Open = func(p string) (*os.File, error) {
		mu.Lock()
		opened = append(opened, p)
		mu.Unlock()
		return productionOpen(p)
	}
	res, err := acq.Acquire(context.Background())
	if err != nil || res == nil {
		t.Fatalf("Acquire = %v, %v", res, err)
	}
	mu.Lock()
	openedCopy := append([]string(nil), opened...)
	mu.Unlock()
	if len(openedCopy) < 4 {
		t.Fatalf("Open seam calls = %#v, want local, sync, marker, repo db", openedCopy)
	}
	for _, p := range openedCopy {
		if filepath.Base(p) == "db.lck" {
			t.Fatalf("preflight probed db.lck: %s", p)
		}
	}

	t.Run("preflight failure prevents runner calls", func(t *testing.T) {
		if err := os.Remove(filepath.Join(db, "local", "ALPM_DB_VERSION")); err != nil {
			t.Fatalf("remove marker: %v", err)
		}
		runner2 := newRecordingRunner()
		runner2.enqueueResult(pacman.Result{Stdout: validQiiOutput()}, nil)
		runner2.enqueueResult(pacman.Result{Stdout: validSlqOutput()}, nil)
		acq2, _ := New(runner2, resolved, orphan.Policy{})
		res2, err := acq2.Acquire(context.Background())
		if res2 != nil {
			t.Fatalf("result = %#v, want nil", res2)
		}
		requireAcqError(t, err, "source.unavailable", "local_db_version_invalid")
		if runner2.callCount() != 0 {
			t.Fatalf("runner calls = %d, want 0", runner2.callCount())
		}
	})

	t.Run("injected open permission mapping", func(t *testing.T) {
		db2 := newValidDBTree(t, "core")
		resolved2 := mustResolveTestConfig(t, testPacmanConfig(db2, []string{"core"}))
		runner3 := newRecordingRunner()
		runner3.enqueueResult(pacman.Result{Stdout: validQiiOutput()}, nil)
		acq3, _ := New(runner3, resolved2, orphan.Policy{})
		acq3.Open = func(p string) (*os.File, error) {
			return nil, &os.PathError{Op: "open", Path: p, Err: os.ErrPermission}
		}
		_, err := acq3.Acquire(context.Background())
		requireAcqError(t, err, "environment.permission", "orphan_preflight_permission")
		if runner3.callCount() != 0 {
			t.Fatalf("runner calls = %d, want 0", runner3.callCount())
		}
	})
}

func TestAcquireRejectsMissingToolAndRunner(t *testing.T) {
	db := newValidDBTree(t, "core")
	resolved := mustResolveTestConfig(t, testPacmanConfig(db, []string{"core"}))
	if _, err := New(nil, resolved, orphan.Policy{}); err == nil {
		t.Fatal("New(nil) = nil error")
	} else {
		ae := requireAcqError(t, err, "environment.missing_tool", "runner_unavailable")
		if ae.Subject != "" || ae.Field != "" {
			t.Fatalf("New(nil) error carries subject/field: %#v", ae)
		}
	}

	runner := newRecordingRunner()
	runner.enqueueResult(pacman.Result{}, fmt.Errorf("wrapped: %w", exec.ErrNotFound))
	acq, err := New(runner, resolved, orphan.Policy{})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	res, err := acq.Acquire(context.Background())
	if res != nil {
		t.Fatalf("result = %#v, want nil", res)
	}
	requireAcqError(t, err, "environment.missing_tool", "pacman_unavailable")
	if runner.callCount() != 1 {
		t.Fatalf("runner calls = %d, want 1", runner.callCount())
	}
}

func TestAcquireRejectsNonHostRootAndBadDBPathBeforeQueries(t *testing.T) {
	db := newValidDBTree(t, "core")
	base := mustResolveTestConfig(t, testPacmanConfig(db, []string{"core"}))
	cases := []struct {
		name       string
		mutate     func(*plannerbridge.ResolvedConfig)
		wantCode   string
		wantReason string
	}{
		{"root kind", func(c *plannerbridge.ResolvedConfig) { c.Root.Kind = "ALT" }, "policy.root_override_denied", "alternate_root_unsupported"},
		{"root path", func(c *plannerbridge.ResolvedConfig) { c.Root.RootPath = "/mnt" }, "policy.root_override_denied", "alternate_root_unsupported"},
		{"allows host false", func(c *plannerbridge.ResolvedConfig) { c.Root.AllowsHostMutation = false }, "policy.root_override_denied", "alternate_root_unsupported"},
		{"relative dbpath", func(c *plannerbridge.ResolvedConfig) { c.Root.DBPath = "var/lib/pacman" }, "config.syntax", "pacman_config_syntax"},
		{"unclean dbpath", func(c *plannerbridge.ResolvedConfig) { c.Root.DBPath = db + "/../x" }, "config.syntax", "pacman_config_syntax"},
		{"empty dbpath", func(c *plannerbridge.ResolvedConfig) { c.Root.DBPath = "" }, "config.syntax", "pacman_config_syntax"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := base
			tc.mutate(&cfg)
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
			ae := requireAcqError(t, err, tc.wantCode, tc.wantReason)
			if tc.wantCode == "policy.root_override_denied" {
				wantDetails := map[string]any{"operation": "remove", "reason": "alternate_root_unsupported"}
				if !reflect.DeepEqual(ae.Details, wantDetails) {
					t.Fatalf("details = %#v, want exactly %#v", ae.Details, wantDetails)
				}
			}
			if runner.callCount() != 0 {
				t.Fatalf("runner calls = %d, want 0", runner.callCount())
			}
		})
	}
}

func TestAcquireResultUsesBuildOrphanCatalogHelper(t *testing.T) {
	db := newValidDBTree(t, "core", "extra")
	resolved := mustResolveTestConfig(t, testPacmanConfig(db, []string{"core", "extra"}))
	runner := newRecordingRunner()
	runner.enqueueResult(pacman.Result{Stdout: validQiiOutput()}, nil)
	runner.enqueueResult(pacman.Result{Stdout: validSlqOutput()}, nil)
	acq, _ := New(runner, resolved, orphan.Policy{})
	res, err := acq.Acquire(context.Background())
	if err != nil {
		t.Fatalf("Acquire: %v", err)
	}
	catalog := plannerbridge.BuildOrphanCatalog(res.Config, res.Installed.SnapshotID, true)
	if catalog.SnapshotID != res.Installed.SnapshotID || catalog.AcquisitionMode != "OFFLINE" || !catalog.Offline || catalog.MissingMetadata || catalog.Stale {
		t.Fatalf("catalog = %#v", catalog)
	}
	if len(catalog.Sources) != 2 || catalog.Sources[0].ID != "core" || catalog.Sources[1].ID != "extra" {
		t.Fatalf("catalog sources = %#v", catalog.Sources)
	}
	for _, src := range catalog.Sources {
		if src.State != plannerbridge.SourceValid {
			t.Fatalf("catalog source state = %#v", src)
		}
	}
	raw, err := json.Marshal(catalog)
	if err != nil {
		t.Fatalf("marshal catalog: %v", err)
	}
	if !strings.Contains(string(raw), `"packages":[]`) {
		t.Fatalf("catalog packages not empty: %s", raw)
	}
}
