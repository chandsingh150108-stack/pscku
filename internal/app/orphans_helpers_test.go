package app

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"pscku/internal/cliargs"
	"pscku/internal/logging"
	"pscku/internal/pacman"
	"pscku/internal/pacmanconf"
	"pscku/internal/plannerbridge"
)

// orphanQiiBlock renders one valid pacman -Qii record.
func orphanQiiBlock(name, version, arch, reason, depends, provides, optional, backup string) string {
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

// orphanQiiFixture joins -Qii records with the blank line block separator.
func orphanQiiFixture(blocks ...string) string {
	return strings.Join(blocks, "\n")
}

// orphanSlqFixture renders literal package names one per line.
func orphanSlqFixture(names ...string) string {
	var b strings.Builder
	for _, name := range names {
		b.WriteString(name)
		b.WriteByte('\n')
	}
	return b.String()
}

// orphanDBFixture creates a temp absolute local/sync pacman DB tree that
// passes read-only preflight without touching host paths.
func orphanDBFixture(t *testing.T, repos ...string) string {
	t.Helper()
	db := t.TempDir()
	local := filepath.Join(db, "local")
	syncDir := filepath.Join(db, "sync")
	if err := os.MkdirAll(local, 0o755); err != nil {
		t.Fatalf("mkdir local: %v", err)
	}
	if err := os.MkdirAll(syncDir, 0o755); err != nil {
		t.Fatalf("mkdir sync: %v", err)
	}
	if err := os.WriteFile(filepath.Join(local, "ALPM_DB_VERSION"), []byte("9\n"), 0o644); err != nil {
		t.Fatalf("write ALPM_DB_VERSION: %v", err)
	}
	for _, repo := range repos {
		if err := os.WriteFile(filepath.Join(syncDir, repo+".db"), []byte("synthetic-sync-db\n"), 0o644); err != nil {
			t.Fatalf("write sync db %s: %v", repo, err)
		}
	}
	return db
}

// orphanSetRepoMtime sets one configured sync DB file's mtime.
func orphanSetRepoMtime(t *testing.T, dbPath, repo string, at time.Time) {
	t.Helper()
	path := filepath.Join(dbPath, "sync", repo+".db")
	if err := os.Chtimes(path, at, at); err != nil {
		t.Fatalf("chtimes %s: %v", path, err)
	}
}

// orphanConfigFixture returns a strict host config fixture rooted at host /
// with the supplied absolute temp DBPath and configured repository order.
func orphanConfigFixture(t *testing.T, dbPath string, repos []string, holdPkg ...string) *pacmanconf.Config {
	t.Helper()
	cfg := &pacmanconf.Config{
		Options: pacmanconf.Options{
			Architecture: []string{"x86_64"},
			RootDir:      "/",
			DBPath:       dbPath,
			Extra:        map[string][]string{},
		},
	}
	if len(holdPkg) > 0 {
		cfg.Options.Extra["HoldPkg"] = []string{strings.Join(holdPkg, " ")}
	}
	for _, repo := range repos {
		cfg.Repositories = append(cfg.Repositories, pacmanconf.Repository{
			Name:  repo,
			Extra: map[string][]string{},
		})
	}
	return cfg
}

type orphanRecordedCall struct {
	name string
	args []string
}

type orphanSnapshotFixture struct {
	QiiStdout string
	SlqStdout string
	QiiResult pacman.Result
	SlqResult pacman.Result
	QiiErr    error
	SlqErr    error
	// QiiResult.Stdout/SlqResult.Stdout are ignored unless the corresponding
	// stdout field is empty.
}

// orphanAppRunner records exact query calls and returns per-snapshot fixture
// data. It never invokes host tools.
type orphanAppRunner struct {
	mu       sync.Mutex
	calls    []orphanRecordedCall
	fixtures []orphanSnapshotFixture
	fn       func(ctx context.Context, callIndex int, name string, args ...string) (pacman.Result, error)
	failure  error
}

func newOrphanAppRunner(fixtures ...orphanSnapshotFixture) *orphanAppRunner {
	return &orphanAppRunner{fixtures: append([]orphanSnapshotFixture(nil), fixtures...)}
}

func (r *orphanAppRunner) Run(ctx context.Context, name string, args ...string) (pacman.Result, error) {
	r.mu.Lock()
	callIndex := len(r.calls)
	r.calls = append(r.calls, orphanRecordedCall{name: name, args: append([]string(nil), args...)})
	fn := r.fn
	fixtures := append([]orphanSnapshotFixture(nil), r.fixtures...)
	r.mu.Unlock()
	if fn != nil {
		return fn(ctx, callIndex, name, args...)
	}
	if len(fixtures) == 0 {
		return pacman.Result{ExitCode: 1, Stderr: "unexpected orphan runner call"}, nil
	}
	if name != "pacman" {
		return pacman.Result{ExitCode: 1}, errors.New("unexpected query executable")
	}
	var wantArgs []string
	query := callIndex % 2
	if query == 0 {
		wantArgs = []string{"-Qii", "--color", "never"}
	} else {
		wantArgs = []string{"-Slq", "--color", "never"}
	}
	if len(args) != len(wantArgs) {
		return pacman.Result{ExitCode: 1}, errors.New("unexpected orphan query argv")
	}
	for i := range wantArgs {
		if args[i] != wantArgs[i] {
			return pacman.Result{ExitCode: 1}, errors.New("unexpected orphan query argv")
		}
	}
	snap := callIndex / 2
	if snap >= len(fixtures) {
		if len(fixtures) == 1 {
			snap = 0
		} else {
			snap = len(fixtures) - 1
		}
	}
	fix := fixtures[snap]
	if query == 0 {
		res := fix.QiiResult
		if res.Stdout == "" {
			res.Stdout = fix.QiiStdout
		}
		return res, fix.QiiErr
	}
	res := fix.SlqResult
	if res.Stdout == "" {
		res.Stdout = fix.SlqStdout
	}
	return res, fix.SlqErr
}

func (r *orphanAppRunner) recorded() []orphanRecordedCall {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([]orphanRecordedCall, len(r.calls))
	copy(out, r.calls)
	return out
}

func (r *orphanAppRunner) callCount() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.calls)
}

// orphanAppEnv creates a test environment with TTY enabled and no host
// config/pacman/helper access.
func orphanAppEnv(t *testing.T) *testEnv {
	t.Helper()
	e := newTestEnv(t)
	e.enableTTY()
	return e
}

// installOrphanFixture wires the injected strict config loader and orphan
// runner; no production config-path seam is introduced.
func installOrphanFixture(e *testEnv, cfg *pacmanconf.Config, runner pacman.Runner) {
	e.deps.LoadOrphanConfig = func() (*pacmanconf.Config, error) {
		return cfg, nil
	}
	e.deps.OrphanRunner = runner
}

func assertOrphanQueries(t *testing.T, runner *orphanAppRunner, wantSnapshots int) []orphanRecordedCall {
	t.Helper()
	calls := runner.recorded()
	if len(calls) != wantSnapshots*2 {
		t.Fatalf("orphan runner calls = %d, want %d: %+v", len(calls), wantSnapshots*2, calls)
	}
	for i, call := range calls {
		if call.name != "pacman" {
			t.Fatalf("call %d name = %q, want pacman", i, call.name)
		}
		want := []string{"-Qii", "--color", "never"}
		if i%2 == 1 {
			want = []string{"-Slq", "--color", "never"}
		}
		if len(call.args) != len(want) {
			t.Fatalf("call %d args = %v, want %v", i, call.args, want)
		}
		for j := range want {
			if call.args[j] != want[j] {
				t.Fatalf("call %d args = %v, want %v", i, call.args, want)
			}
		}
	}
	return calls
}

type orphanTrackingReader struct {
	mu    sync.Mutex
	reads int
	data  []byte
	pos   int
}

func newOrphanTrackingReader(input string) *orphanTrackingReader {
	return &orphanTrackingReader{data: []byte(input)}
}

func (r *orphanTrackingReader) Read(p []byte) (int, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.reads++
	if r.pos >= len(r.data) {
		return 0, io.EOF
	}
	n := copy(p, r.data[r.pos:])
	r.pos += n
	return n, nil
}

func (r *orphanTrackingReader) readCount() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.reads
}

type orphanLogSink struct {
	mu           sync.Mutex
	op           strings.Builder
	audit        strings.Builder
	factoryCalls int
	lastCfg      logging.Config
	factoryErr   error
	writeErr     error
	shortWrite   bool
}

func (s *orphanLogSink) newLogger(cfg logging.Config) (*logging.Logger, error) {
	s.mu.Lock()
	s.factoryCalls++
	s.lastCfg = cfg
	factoryErr := s.factoryErr
	s.mu.Unlock()
	if factoryErr != nil {
		return nil, factoryErr
	}
	return logging.New(logging.Config{
		Writer:       &orphanWriter{sink: s},
		AuditWriter:  &orphanWriter{sink: s, audit: true},
		Now:          cfg.Now,
		AppVersion:   cfg.AppVersion,
		Component:    cfg.Component,
		InvocationID: cfg.InvocationID,
		Level:        cfg.Level,
		Quiet:        cfg.Quiet,
	})
}

type orphanWriter struct {
	sink  *orphanLogSink
	audit bool
}

func (w *orphanWriter) Write(p []byte) (int, error) {
	w.sink.mu.Lock()
	defer w.sink.mu.Unlock()
	if w.sink.writeErr != nil {
		return 0, w.sink.writeErr
	}
	dst := &w.sink.op
	if w.audit {
		dst = &w.sink.audit
	}
	n, err := dst.Write(p)
	if w.sink.shortWrite {
		return n, io.ErrShortWrite
	}
	return n, err
}

func (s *orphanLogSink) install(e *testEnv) {
	e.deps.NewLogger = s.newLogger
}

func (s *orphanLogSink) factoryCount() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.factoryCalls
}

func (s *orphanLogSink) opText() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.op.String()
}

func (s *orphanLogSink) auditText() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.audit.String()
}

func (s *orphanLogSink) records(t *testing.T) []map[string]any {
	t.Helper()
	raw := s.opText()
	if raw == "" {
		return nil
	}
	if !strings.HasSuffix(raw, "\n") {
		t.Fatalf("log stream not newline terminated: %q", raw)
	}
	lines := strings.Split(strings.TrimSuffix(raw, "\n"), "\n")
	out := make([]map[string]any, 0, len(lines))
	for i, line := range lines {
		var rec map[string]any
		if err := json.Unmarshal([]byte(line), &rec); err != nil {
			t.Fatalf("decode log line %d %q: %v", i+1, line, err)
		}
		out = append(out, rec)
	}
	return out
}

func orphanErrorDetails(t *testing.T, env map[string]any) map[string]any {
	t.Helper()
	errObj, ok := env["error"].(map[string]any)
	if !ok {
		t.Fatalf("missing error object: %v", env)
	}
	details, ok := errObj["details"].(map[string]any)
	if !ok {
		t.Fatalf("missing error details: %v", errObj)
	}
	return details
}

func orphanWarningEntries(t *testing.T, env map[string]any) []map[string]any {
	t.Helper()
	raw, ok := env["warnings"].([]any)
	if !ok {
		t.Fatalf("warnings missing/not array: %v", env)
	}
	out := make([]map[string]any, 0, len(raw))
	for _, entry := range raw {
		m, ok := entry.(map[string]any)
		if !ok {
			t.Fatalf("warning entry = %v", entry)
		}
		out = append(out, m)
	}
	return out
}

func orphanDetailsEqual(t *testing.T, got map[string]any, want map[string]any) {
	t.Helper()
	if len(got) != len(want) {
		t.Fatalf("details = %#v, want %#v", got, want)
	}
	for k, v := range want {
		if got[k] != v {
			t.Fatalf("details = %#v, want %#v", got, want)
		}
	}
}

func orphanDependencyReason() string { return "Installed as a dependency for another package" }
func orphanExplicitReason() string   { return "Explicitly installed" }

func orphanStandardQii() string {
	return orphanQiiFixture(
		orphanQiiBlock("app", "1.0-1", "x86_64", orphanExplicitReason(), "None", "app=1.0-1", "None", "None"),
		orphanQiiBlock("lib", "1.0-1", "x86_64", orphanDependencyReason(), "None", "lib=1.0-1", "None", "None"),
	)
}

func orphanStandardFixture(t *testing.T) (string, *pacmanconf.Config, *orphanAppRunner) {
	t.Helper()
	db := orphanDBFixture(t, "core")
	cfg := orphanConfigFixture(t, db, []string{"core"})
	runner := newOrphanAppRunner(orphanSnapshotFixture{
		QiiStdout: orphanStandardQii(),
		SlqStdout: orphanSlqFixture("app", "lib"),
	})
	return db, cfg, runner
}

// orphanConfigLoaderCounter installs a config loader that counts invocations
// and returns cfg/err. A nil cfg with nil err simulates a missing config.
func orphanConfigLoaderCounter(e *testEnv, cfg *pacmanconf.Config, err error) *int {
	calls := new(int)
	e.deps.LoadOrphanConfig = func() (*pacmanconf.Config, error) {
		*calls++
		if err != nil {
			return nil, err
		}
		return cfg, nil
	}
	return calls
}

func cliargsOptionsOrphansRealForTest() cliargs.Options {
	return cliargs.Options{Orphans: true, Yes: true}
}

func plannerbridgeRequestOrphanForTest() plannerbridge.Request {
	spec, err := plannerbridge.ParseOrphanSelection(false, false, nil)
	if err != nil {
		panic(err)
	}
	req, err := plannerbridge.ParseRequest(plannerbridge.OperationRemove, nil, plannerbridge.ParseOptions{
		Selection: &spec,
	})
	if err != nil {
		panic(err)
	}
	return req
}

func plannerbridgePlanWithRemoveNames(names ...string) *plannerbridge.Plan {
	plan := &plannerbridge.Plan{Schema: plannerbridge.SchemaPlan, Status: plannerbridge.PlanResolved}
	for _, name := range names {
		plan.Nodes = append(plan.Nodes, plannerbridge.ResolvedNode{
			Name:    name,
			Action:  plannerbridge.ActionRemove,
			Version: "1.0-1",
		})
	}
	return plan
}
