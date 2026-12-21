package orphanacq

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"

	"pscku/internal/orphan"
	"pscku/internal/pacman"
	"pscku/internal/pacmanconf"
	"pscku/internal/plannerbridge"
)

type indRunnerCall struct {
	Name string
	Args []string
}

type indRunFunc func(context.Context, int) (pacman.Result, error)

// indRunner is an independent fake Runner that records every invocation and
// executes queued results/functions in order.
type indRunner struct {
	mu    sync.Mutex
	queue []indRunFunc
	calls []indRunnerCall
}

func newIndRunner() *indRunner {
	return &indRunner{}
}

func (r *indRunner) enqueue(res pacman.Result, err error) {
	r.enqueueFunc(func(context.Context, int) (pacman.Result, error) {
		return res, err
	})
}

func (r *indRunner) enqueueFunc(fn indRunFunc) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.queue = append(r.queue, fn)
}

func (r *indRunner) Run(ctx context.Context, name string, args ...string) (pacman.Result, error) {
	r.mu.Lock()
	r.calls = append(r.calls, indRunnerCall{Name: name, Args: append([]string(nil), args...)})
	callNo := len(r.calls)
	var fn indRunFunc
	if len(r.queue) > 0 {
		fn = r.queue[0]
		r.queue = r.queue[1:]
	}
	r.mu.Unlock()
	if fn == nil {
		return pacman.Result{}, fmt.Errorf("independent runner: unexpected call %d: %s %v", callNo, name, args)
	}
	return fn(ctx, callNo)
}

func (r *indRunner) recordedCalls() []indRunnerCall {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([]indRunnerCall, 0, len(r.calls))
	for _, c := range r.calls {
		out = append(out, indRunnerCall{Name: c.Name, Args: append([]string(nil), c.Args...)})
	}
	return out
}

func (r *indRunner) callCount() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.calls)
}

func indWriteFile(t *testing.T, path, content string, mode os.FileMode) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatalf("mkdir %s: %v", filepath.Dir(path), err)
	}
	if err := os.WriteFile(path, []byte(content), mode); err != nil {
		t.Fatalf("write %s: %v", path, err)
	}
}

func indDBTree(t *testing.T, repos ...string) string {
	t.Helper()
	db := t.TempDir()
	if err := os.MkdirAll(filepath.Join(db, "sync"), 0o755); err != nil {
		t.Fatalf("mkdir sync: %v", err)
	}
	indWriteFile(t, filepath.Join(db, "local", "ALPM_DB_VERSION"), "9\n", 0o644)
	for _, repo := range repos {
		indWriteFile(t, filepath.Join(db, "sync", repo+".db"), "sync-payload-"+repo+"\n", 0o644)
	}
	return db
}

func indPacmanConfig(dbPath string, repos []string) *pacmanconf.Config {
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

func indResolve(t *testing.T, cfg *pacmanconf.Config) plannerbridge.ResolvedConfig {
	t.Helper()
	resolved, err := ResolveConfig(func() (*pacmanconf.Config, error) { return cfg, nil })
	if err != nil {
		t.Fatalf("ResolveConfig: %v", err)
	}
	return resolved
}

func indRequireAcqError(t *testing.T, err error, code, reason string) *Error {
	t.Helper()
	if err == nil {
		t.Fatalf("expected error %s/%s, got nil", code, reason)
	}
	var ae *Error
	if !errors.As(err, &ae) || ae == nil {
		t.Fatalf("error type = %T (%v), want *orphanacq.Error", err, err)
	}
	if ae.Code != code || ae.Reason != reason {
		t.Fatalf("error = %s/%s (%v), want %s/%s", ae.Code, ae.Reason, err, code, reason)
	}
	wantDetails := map[string]any{"operation": "remove", "reason": reason}
	if !reflect.DeepEqual(ae.Details, wantDetails) {
		t.Fatalf("error details = %#v, want exactly %#v", ae.Details, wantDetails)
	}
	return ae
}

func indAssertNoLeak(t *testing.T, err error, secrets ...string) {
	t.Helper()
	var ae *Error
	if !errors.As(err, &ae) || ae == nil {
		t.Fatalf("error type = %T (%v), want *orphanacq.Error", err, err)
	}
	fields := []string{
		err.Error(),
		ae.Code,
		ae.Reason,
		ae.Subject,
		ae.Field,
		fmt.Sprintf("%#v", ae.Details),
	}
	for _, secret := range secrets {
		if secret == "" {
			continue
		}
		for _, field := range fields {
			if strings.Contains(field, secret) {
				t.Fatalf("error leaked %q in %q", secret, field)
			}
		}
	}
}

func indQiiBlock(name, version, arch, reason, provides, depends, optional, backup string) string {
	return "Name : " + name + "\n" +
		"Version : " + version + "\n" +
		"Architecture : " + arch + "\n" +
		"Provides : " + provides + "\n" +
		"Depends On : " + depends + "\n" +
		"Optional Deps : " + optional + "\n" +
		"Install Reason : " + reason + "\n" +
		"Backup Files : " + backup + "\n"
}

func indQii(blocks ...string) string {
	return strings.Join(blocks, "\n")
}

const (
	indReasonExplicit   = "Explicitly installed"
	indReasonDependency = "Installed as a dependency for another package"
)

func indValidQii() string {
	return indQii(
		indQiiBlock("min", "3.0-1", "any", indReasonExplicit, "None", "None", "None", "None"),
		indQiiBlock("app", "2.0-1", "x86_64", indReasonExplicit, "app=2.0-1  app-alias", "lib>=1.0", "optlib: optional feature [installed]", "/etc/app.conf [modified]"),
		indQiiBlock("lib", "1.0-1", "x86_64", indReasonDependency, "lib=1.0-1", "None", "None", "None"),
	)
}

func indValidSlq() string {
	return "zlib\napp\nmin\nlib\napp\n"
}

func indTreeState(t *testing.T, root string) map[string]string {
	t.Helper()
	out := make(map[string]string)
	err := filepath.WalkDir(root, func(p string, _ os.DirEntry, err error) error {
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
		info, infoErr := os.Lstat(p)
		if infoErr != nil {
			return infoErr
		}
		switch {
		case info.Mode()&os.ModeSymlink != 0:
			target, linkErr := os.Readlink(p)
			if linkErr != nil {
				return linkErr
			}
			out[rel] = "symlink:" + info.Mode().String() + ":" + target
		case info.IsDir():
			out[rel] = "dir:" + info.Mode().String()
		case info.Mode().IsRegular():
			data, readErr := os.ReadFile(p)
			if readErr != nil {
				return readErr
			}
			out[rel] = fmt.Sprintf("file:%s:%d:%s", info.Mode().String(), len(data), string(data))
		default:
			out[rel] = "other:" + info.Mode().String()
		}
		return nil
	})
	if err != nil {
		t.Fatalf("snapshot tree %s: %v", root, err)
	}
	return out
}

func indAssertNoDbLock(t *testing.T, state map[string]string) {
	t.Helper()
	for rel := range state {
		if filepath.Base(rel) == "db.lck" {
			t.Fatalf("unexpected db.lck in tree: %s", rel)
		}
	}
}

func indPolicy(foreign, optional bool, keep ...string) orphan.Policy {
	return orphan.Policy{
		IncludeForeign:  foreign,
		IncludeOptional: optional,
		Keep:            keep,
	}
}
