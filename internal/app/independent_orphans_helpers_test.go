package app

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"pscku/internal/pacmanconf"
)

// independentOrphanProbe wraps the existing app test environment with
// independent counters for every side-effect boundary the v0.5 orphan
// contracts prohibit before the relevant gate.
type independentOrphanProbe struct {
	t            *testing.T
	env          *testEnv
	lookupCalls  int
	lookupKeys   []string
	lstatCalls   int
	readDirCalls int
	loaderCalls  int
	runner       *orphanAppRunner
	stdin        *orphanTrackingReader
	sink         *orphanLogSink
}

func newIndependentOrphanProbe(t *testing.T) *independentOrphanProbe {
	t.Helper()
	e := orphanAppEnv(t)
	p := &independentOrphanProbe{t: t, env: e}

	baseLookup := e.deps.LookupEnv
	e.deps.LookupEnv = func(key string) (string, bool) {
		p.lookupCalls++
		p.lookupKeys = append(p.lookupKeys, key)
		return baseLookup(key)
	}
	e.deps.Lstat = func(path string) (os.FileInfo, error) {
		p.lstatCalls++
		return os.Lstat(path)
	}
	e.deps.ReadDir = func(path string) ([]os.DirEntry, error) {
		p.readDirCalls++
		return os.ReadDir(path)
	}

	p.stdin = newOrphanTrackingReader("")
	e.deps.Stdin = p.stdin
	p.sink = &orphanLogSink{}
	p.sink.install(e)

	// Fail closed if a test forgets to inject fixtures: never fall back to a
	// host config path or a host executable.
	p.useConfigError(errors.New("independent probe strict config loader was not set"))
	p.useRunner(newOrphanAppRunner())
	return p
}

func (p *independentOrphanProbe) useConfig(cfg *pacmanconf.Config, err error) {
	p.env.deps.LoadOrphanConfig = func() (*pacmanconf.Config, error) {
		p.loaderCalls++
		if err != nil {
			return nil, err
		}
		return cfg, nil
	}
}

func (p *independentOrphanProbe) useConfigError(err error) {
	p.useConfig(nil, err)
}

func (p *independentOrphanProbe) useRunner(r *orphanAppRunner) {
	p.runner = r
	p.env.deps.OrphanRunner = r
}

func (p *independentOrphanProbe) setStdin(input string) {
	p.stdin = newOrphanTrackingReader(input)
	p.env.deps.Stdin = p.stdin
}

func (p *independentOrphanProbe) snapshot() map[string]string {
	return snapshotTree(p.t, p.env.root)
}

func (p *independentOrphanProbe) runJSON(argv ...string) (int, map[string]any, string, string) {
	p.t.Helper()
	code, out, errOut := p.env.run(argv...)
	return code, decodeEnvelope(p.t, out), out, errOut
}

func (p *independentOrphanProbe) runContextJSON(ctx context.Context, argv ...string) (int, map[string]any, string, string) {
	p.t.Helper()
	p.env.stdout.Reset()
	p.env.stderr.Reset()
	a := New(p.env.deps)
	code := a.Run(ctx, argv)
	out := p.env.stdout.String()
	errOut := p.env.stderr.String()
	return code, decodeEnvelope(p.t, out), out, errOut
}

func independentRequireFailure(t *testing.T, code int, env map[string]any, wantExit int, wantCode string) {
	t.Helper()
	if code != wantExit {
		t.Fatalf("exit = %d, want %d (envelope=%v)", code, wantExit, env)
	}
	if got := envelopeErrorCode(t, env); got != wantCode {
		t.Fatalf("error code = %q, want %q (details=%v)", got, wantCode, envelopeErrorDetails(t, env))
	}
}

func independentRequireDetails(t *testing.T, env map[string]any, want map[string]any) {
	t.Helper()
	got := envelopeErrorDetails(t, env)
	if len(got) != len(want) {
		t.Fatalf("error details = %#v, want exact %#v", got, want)
	}
	for k, wv := range want {
		gv, ok := got[k]
		if !ok || !reflect.DeepEqual(gv, wv) {
			t.Fatalf("error details[%q] = %#v, want %#v (all=%#v)", k, gv, wv, got)
		}
	}
}

func independentRequireReason(t *testing.T, env map[string]any, wantReason string) {
	t.Helper()
	details := envelopeErrorDetails(t, env)
	if details["operation"] != "remove" || details["reason"] != wantReason {
		t.Fatalf("error details = %#v, want operation=remove reason=%q", details, wantReason)
	}
}

func (p *independentOrphanProbe) requireNoLookups(t *testing.T) {
	t.Helper()
	if p.lookupCalls != 0 {
		t.Fatalf("LookupEnv called %d times (%v), want 0", p.lookupCalls, p.lookupKeys)
	}
}

func (p *independentOrphanProbe) requireNoPathAdmission(t *testing.T) {
	t.Helper()
	if p.lstatCalls != 0 || p.readDirCalls != 0 {
		t.Fatalf("path admission seams called: lstat=%d readDir=%d, want 0", p.lstatCalls, p.readDirCalls)
	}
}

func (p *independentOrphanProbe) requireQuiescent(t *testing.T, before map[string]string, wantLoader, wantRunner int) {
	t.Helper()
	if p.loaderCalls != wantLoader {
		t.Fatalf("strict config loader calls = %d, want %d", p.loaderCalls, wantLoader)
	}
	gotRunner := 0
	if p.runner != nil {
		gotRunner = p.runner.callCount()
	}
	if gotRunner != wantRunner {
		t.Fatalf("orphan runner calls = %d, want %d", gotRunner, wantRunner)
	}
	if p.stdin.readCount() != 0 {
		t.Fatalf("stdin reads = %d, want 0", p.stdin.readCount())
	}
	if p.env.elev.callCount() != 0 {
		t.Fatalf("elevation calls = %d, want 0", p.env.elev.callCount())
	}
	if p.sink.factoryCount() != 0 {
		t.Fatalf("logger factory calls = %d, want 0", p.sink.factoryCount())
	}
	assertTreeUnchanged(t, "independent orphan tree", before, snapshotTree(t, p.env.root))
}

func independentWriteUnresolvedCheckpoint(t *testing.T, e *testEnv, id string) string {
	t.Helper()
	opDir := filepath.Join(e.root, "state", "pscku", "v1", "ops", id)
	if err := os.MkdirAll(opDir, 0o700); err != nil {
		t.Fatalf("mkdir unresolved op: %v", err)
	}
	if err := os.Chmod(opDir, 0o700); err != nil {
		t.Fatalf("chmod unresolved op: %v", err)
	}
	path := filepath.Join(opDir, "checkpoint.json")
	if err := os.WriteFile(path, []byte(`{"schema":"pscku.operation.checkpoint.v1","state":"partial","classification":"PARTIAL"}`), 0o600); err != nil {
		t.Fatalf("write unresolved checkpoint: %v", err)
	}
	if err := os.Chmod(path, 0o600); err != nil {
		t.Fatalf("chmod unresolved checkpoint: %v", err)
	}
	return path
}

func independentStdFixture(t *testing.T, p *independentOrphanProbe) {
	t.Helper()
	db := orphanDBFixture(t, "core")
	cfg := orphanConfigFixture(t, db, []string{"core"})
	runner := newOrphanAppRunner(orphanSnapshotFixture{
		QiiStdout: orphanStandardQii(),
		SlqStdout: orphanSlqFixture("app", "lib"),
	})
	p.useConfig(cfg, nil)
	p.useRunner(runner)
}

func independentDryRunInvocation(extra ...string) []string {
	argv := []string{"--json", "--dry-run", "remove", "--orphans"}
	return append(argv, extra...)
}
