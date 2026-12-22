package app

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"pscku/internal/cliargs"
	"pscku/internal/elevation"
	"pscku/internal/errs"
	"pscku/internal/logging"
	"pscku/internal/pacman"
	"pscku/internal/pacmanconf"
	"pscku/internal/plannerbridge"
)

const independentAppVersion = "0.5.0-independent-test"

// independentLogSink captures both operational and audit records without
// touching the filesystem, and supports deterministic factory/write faults.
type independentLogSink struct {
	mu           sync.Mutex
	op           bytes.Buffer
	audit        bytes.Buffer
	factoryCalls int
	lastCfg      logging.Config
	factoryErr   error
	writeErr     error
	shortWrite   bool
}

func (s *independentLogSink) install(e *testEnv) {
	e.deps.NewLogger = s.newLogger
}

func (s *independentLogSink) newLogger(cfg logging.Config) (*logging.Logger, error) {
	s.mu.Lock()
	s.factoryCalls++
	s.lastCfg = cfg
	factoryErr := s.factoryErr
	s.mu.Unlock()
	if factoryErr != nil {
		return nil, factoryErr
	}
	return logging.New(logging.Config{
		Writer:       &independentLogWriter{sink: s},
		AuditWriter:  &independentLogWriter{sink: s, audit: true},
		Now:          cfg.Now,
		AppVersion:   cfg.AppVersion,
		Component:    cfg.Component,
		InvocationID: cfg.InvocationID,
		Level:        cfg.Level,
		Quiet:        cfg.Quiet,
	})
}

type independentLogWriter struct {
	sink  *independentLogSink
	audit bool
}

func (w *independentLogWriter) Write(p []byte) (int, error) {
	w.sink.mu.Lock()
	defer w.sink.mu.Unlock()
	if w.sink.writeErr != nil {
		return 0, w.sink.writeErr
	}
	dst := &w.sink.op
	if w.audit {
		dst = &w.sink.audit
	}
	if w.sink.shortWrite {
		n := len(p) / 2
		if n == 0 && len(p) > 0 {
			n = 1
		}
		written, err := dst.Write(p[:n])
		if err != nil {
			return written, err
		}
		return written, io.ErrShortWrite
	}
	return dst.Write(p)
}

func (s *independentLogSink) factoryCount() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.factoryCalls
}

func (s *independentLogSink) opText() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.op.String()
}

func (s *independentLogSink) auditText() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.audit.String()
}

func (s *independentLogSink) config() logging.Config {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.lastCfg
}

func (s *independentLogSink) records(t *testing.T) []map[string]any {
	t.Helper()
	raw := s.opText()
	if raw == "" {
		return nil
	}
	if !strings.HasSuffix(raw, "\n") {
		t.Fatalf("operational log is not newline-terminated: %q", raw)
	}
	lines := strings.Split(strings.TrimSuffix(raw, "\n"), "\n")
	out := make([]map[string]any, 0, len(lines))
	for i, line := range lines {
		var rec map[string]any
		if err := json.Unmarshal([]byte(line), &rec); err != nil {
			t.Fatalf("decode operational log line %d %q: %v", i+1, line, err)
		}
		out = append(out, rec)
	}
	return out
}

var independentCommonLogKeys = []string{
	"schema_version", "ts", "level", "event", "app_version", "component",
	"invocation_id", "seq", "redaction_version",
}

func independentExactKeys(t *testing.T, rec map[string]any, extra ...string) {
	t.Helper()
	want := make(map[string]struct{}, len(independentCommonLogKeys)+len(extra))
	for _, key := range independentCommonLogKeys {
		want[key] = struct{}{}
	}
	for _, key := range extra {
		want[key] = struct{}{}
	}
	if len(rec) != len(want) {
		t.Fatalf("record keys = %v, want exactly %v", independentRecordKeys(rec), want)
	}
	for key := range rec {
		if _, ok := want[key]; !ok {
			t.Fatalf("unexpected field %q in record %v", key, rec)
		}
	}
}

func independentRecordKeys(rec map[string]any) []string {
	keys := make([]string, 0, len(rec))
	for key := range rec {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	return keys
}

func independentAssertCommon(t *testing.T, rec map[string]any, event string, seq int, level, appVersion, invocationID string) {
	t.Helper()
	if logging.SchemaVersion != "1" || logging.RedactionVersion != "1" {
		t.Fatalf("logging versions changed: schema=%q redaction=%q", logging.SchemaVersion, logging.RedactionVersion)
	}
	if rec["schema_version"] != logging.SchemaVersion {
		t.Fatalf("%s schema_version = %v, want %q", event, rec["schema_version"], logging.SchemaVersion)
	}
	if rec["redaction_version"] != logging.RedactionVersion {
		t.Fatalf("%s redaction_version = %v, want %q", event, rec["redaction_version"], logging.RedactionVersion)
	}
	if rec["event"] != event {
		t.Fatalf("event = %v, want %s", rec["event"], event)
	}
	if rec["seq"] != float64(seq) {
		t.Fatalf("%s seq = %v, want %d", event, rec["seq"], seq)
	}
	if rec["level"] != level {
		t.Fatalf("%s level = %v, want %s", event, rec["level"], level)
	}
	if rec["app_version"] != appVersion {
		t.Fatalf("%s app_version = %v, want %s", event, rec["app_version"], appVersion)
	}
	if rec["component"] != string(logging.ComponentCLI) {
		t.Fatalf("%s component = %v, want cli", event, rec["component"])
	}
	if rec["invocation_id"] != invocationID {
		t.Fatalf("%s invocation_id = %v, want %s", event, rec["invocation_id"], invocationID)
	}
	if ts, _ := rec["ts"].(string); ts == "" {
		t.Fatalf("%s missing timestamp", event)
	}
}

func independentInt(t *testing.T, rec map[string]any, key string) int64 {
	t.Helper()
	value, ok := rec[key]
	if !ok {
		t.Fatalf("missing %s in %v", key, rec)
	}
	f, ok := value.(float64)
	if !ok {
		t.Fatalf("%s = %v (%T), want integer", key, value, value)
	}
	return int64(f)
}

type independentTree struct {
	roots map[string]map[string]string
}

func independentTakeSnap(t *testing.T, roots ...string) independentTree {
	t.Helper()
	out := independentTree{roots: make(map[string]map[string]string, len(roots))}
	for _, root := range roots {
		if root == "" {
			continue
		}
		out.roots[root] = snapshotTree(t, root)
	}
	return out
}

func independentAssertTree(t *testing.T, label string, before independentTree) {
	t.Helper()
	for root, want := range before.roots {
		got := snapshotTree(t, root)
		assertTreeUnchanged(t, label+" root "+root, want, got)
	}
}

func independentAssertNoLogArtifacts(t *testing.T, e *testEnv) {
	t.Helper()
	p := logsTestPaths(t, e)
	paths := []string{
		p.LogsDir,
		p.LogFile,
		p.AuditLog,
		filepath.Join(p.LogsDir, "pscku.log.lock"),
		filepath.Join(p.LogsDir, "pscku-audit.log.lock"),
	}
	for _, path := range paths {
		if _, err := os.Lstat(path); !os.IsNotExist(err) {
			t.Fatalf("unexpected log artifact %q exists: %v", path, err)
		}
	}
}

func independentAssertSilent(t *testing.T, label string, e *testEnv, sink *independentLogSink, before independentTree) {
	t.Helper()
	if sink.factoryCount() != 0 {
		t.Fatalf("%s: logger factory calls = %d, want 0", label, sink.factoryCount())
	}
	if sink.opText() != "" || sink.auditText() != "" {
		t.Fatalf("%s: logs written on ineligible path: op=%q audit=%q", label, sink.opText(), sink.auditText())
	}
	independentAssertNoLogArtifacts(t, e)
	if e.elev.callCount() != 0 {
		t.Fatalf("%s: elevation calls = %d, want 0", label, e.elev.callCount())
	}
	independentAssertTree(t, label, before)
}

type independentRig struct {
	e      *testEnv
	db     string
	cfg    *pacmanconf.Config
	runner *orphanAppRunner
	sink   *independentLogSink
}

func independentNewRigAtDB(t *testing.T, db, qii, slq string, tweak func(*testEnv, *pacmanconf.Config)) *independentRig {
	t.Helper()
	e := orphanAppEnv(t)
	if db == "" {
		db = orphanDBFixture(t, "core")
		orphanSetRepoMtime(t, db, "core", fixedNow.Add(-time.Hour))
	}
	cfg := orphanConfigFixture(t, db, []string{"core"})
	if tweak != nil {
		tweak(e, cfg)
	}
	runner := newOrphanAppRunner(orphanSnapshotFixture{QiiStdout: qii, SlqStdout: slq})
	installOrphanFixture(e, cfg, runner)
	sink := &independentLogSink{}
	sink.install(e)
	return &independentRig{e: e, db: db, cfg: cfg, runner: runner, sink: sink}
}

func independentNewRig(t *testing.T, qii, slq string, tweak func(*testEnv, *pacmanconf.Config)) *independentRig {
	t.Helper()
	return independentNewRigAtDB(t, "", qii, slq, tweak)
}

func independentStandardRig(t *testing.T) *independentRig {
	t.Helper()
	return independentNewRig(t, orphanStandardQii(), orphanSlqFixture("app", "lib"), nil)
}

func independentCountEnvLookups(e *testEnv) *int {
	calls := new(int)
	orig := e.deps.LookupEnv
	e.deps.LookupEnv = func(key string) (string, bool) {
		*calls++
		if orig != nil {
			return orig(key)
		}
		v, ok := e.env[key]
		return v, ok
	}
	return calls
}

func independentTrackingStdin(e *testEnv, input string) *orphanTrackingReader {
	reader := newOrphanTrackingReader(input)
	e.deps.Stdin = reader
	return reader
}

func TestIndependentOrphanLoggingSuccessExactFourEvents(t *testing.T) {
	if logging.SchemaVersion != "1" || logging.RedactionVersion != "1" {
		t.Fatalf("logging schema/redaction versions changed: %q/%q", logging.SchemaVersion, logging.RedactionVersion)
	}
	const invocationID = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	clock := newMutateTestClock(fixedNow)
	e := orphanAppEnv(t)
	e.deps.Now = clock.Now
	e.deps.AppVersion = independentAppVersion
	e.deps.InvocationID = invocationID
	db := orphanDBFixture(t, "core")
	orphanSetRepoMtime(t, db, "core", fixedNow.Add(-time.Hour))
	cfg := orphanConfigFixture(t, db, []string{"core"})
	qii := orphanQiiFixture(
		orphanQiiBlock("zroot", "1.0-1", "x86_64", orphanExplicitReason(), "zdep", "zroot=1.0-1", "zopt: feature [installed]", "None"),
		orphanQiiBlock("zdep", "1.0-1", "x86_64", orphanDependencyReason(), "None", "zdep=1.0-1", "None", "None"),
		orphanQiiBlock("zopt", "1.0-1", "x86_64", orphanDependencyReason(), "None", "zopt=1.0-1", "None", "None"),
		orphanQiiBlock("zkeeper", "1.0-1", "x86_64", orphanDependencyReason(), "None", "zkeeper=1.0-1", "None", "None"),
		orphanQiiBlock("zalpha", "1.0-1", "x86_64", orphanDependencyReason(), "None", "zalpha=1.0-1", "None", "None"),
		orphanQiiBlock("zbeta", "1.0-1", "x86_64", orphanDependencyReason(), "None", "zbeta=1.0-1", "None", "None"),
		orphanQiiBlock("zgamma", "1.0-1", "x86_64", orphanDependencyReason(), "None", "zgamma=1.0-1", "None", "None"),
	)
	runner := newOrphanAppRunner(orphanSnapshotFixture{
		QiiStdout: qii,
		SlqStdout: orphanSlqFixture("zroot", "zdep", "zopt", "zkeeper", "zalpha", "zbeta", "zgamma"),
	})
	installOrphanFixture(e, cfg, runner)
	sink := &independentLogSink{}
	sink.install(e)
	e.elev.fn = func(ctx context.Context, req elevation.Request, streams elevation.Streams) (elevation.Result, error) {
		clock.Advance(250 * time.Millisecond)
		return elevation.Result{ExitCode: 0}, nil
	}
	before := independentTakeSnap(t, e.root, db)

	code, out, errOut := e.run("--json", "--yes", "--keep", "zkeeper", "remove", "--orphans")
	if code != 0 {
		t.Fatalf("exit=%d want 0 out=%q err=%q", code, out, errOut)
	}
	env := decodeEnvelope(t, out)
	data := env["data"].(map[string]any)
	removed := data["changes"].(map[string]any)["removed"].([]any)
	if len(removed) != 3 ||
		removed[0].(map[string]any)["name"] != "zalpha" ||
		removed[1].(map[string]any)["name"] != "zbeta" ||
		removed[2].(map[string]any)["name"] != "zgamma" {
		t.Fatalf("removed = %v", removed)
	}
	orphans := data["orphans"].(map[string]any)
	candidates := orphans["candidates"].([]any)
	if len(candidates) != 3 {
		t.Fatalf("candidates = %v", candidates)
	}
	protected := orphans["protected"].([]any)
	if len(protected) != 4 {
		t.Fatalf("protected = %v", protected)
	}
	keep := orphans["keep"].([]any)
	if len(keep) != 1 || keep[0] != "zkeeper" {
		t.Fatalf("keep = %v", keep)
	}
	assertOrphanQueries(t, runner, 2)
	if e.elev.callCount() != 1 {
		t.Fatalf("elevation calls = %d, want 1", e.elev.callCount())
	}
	operands := e.elev.calls[0].Operands
	if len(operands) != 3 || operands[0] != "zalpha" || operands[1] != "zbeta" || operands[2] != "zgamma" {
		t.Fatalf("elevation operands = %v", operands)
	}
	if sink.factoryCount() != 1 {
		t.Fatalf("logger factory calls = %d, want 1", sink.factoryCount())
	}
	if sink.auditText() != "" {
		t.Fatalf("audit sink received records on remove: %q", sink.auditText())
	}
	cfgSeen := sink.config()
	if cfgSeen.Dir != logsTestPaths(t, e).LogsDir || cfgSeen.Component != logging.ComponentCLI ||
		cfgSeen.AppVersion != independentAppVersion || cfgSeen.InvocationID != invocationID ||
		cfgSeen.Disabled || cfgSeen.Quiet || cfgSeen.Level != "" ||
		cfgSeen.Operational != (logging.Rotation{}) || cfgSeen.Audit != (logging.Rotation{}) {
		t.Fatalf("logger config = %+v", cfgSeen)
	}
	if cfgSeen.Euid == nil {
		t.Fatalf("logger config euid seam is nil")
	}
	if got, want := cfgSeen.Euid(), os.Geteuid(); got != want {
		t.Fatalf("logger config euid seam = %d, want %d", got, want)
	}

	recs := sink.records(t)
	if len(recs) != 4 {
		t.Fatalf("records = %d, want 4: %v", len(recs), recs)
	}
	wantEvents := []string{"command.start", "transaction.start", "transaction.finish", "command.finish"}
	for i, want := range wantEvents {
		independentAssertCommon(t, recs[i], want, i+1, "INFO", independentAppVersion, invocationID)
		if recs[i]["operation"] != "remove" {
			t.Fatalf("record %d operation = %v, want remove", i, recs[i]["operation"])
		}
		if recs[i]["target_count"] != float64(3) {
			t.Fatalf("record %d target_count = %v, want 3", i, recs[i]["target_count"])
		}
	}
	if recs[0]["ts"] != "2026-12-20T10:00:00.000Z" || recs[1]["ts"] != "2026-12-20T10:00:00.000Z" ||
		recs[2]["ts"] != "2026-12-20T10:00:00.250Z" || recs[3]["ts"] != "2026-12-20T10:00:00.250Z" {
		t.Fatalf("record timestamps = %q/%q/%q/%q", recs[0]["ts"], recs[1]["ts"], recs[2]["ts"], recs[3]["ts"])
	}
	independentExactKeys(t, recs[0], "operation", "target_count")
	independentExactKeys(t, recs[1], "operation", "backend", "target_count")
	independentExactKeys(t, recs[2], "operation", "backend", "target_count", "result", "duration_ms", "exit_code")
	independentExactKeys(t, recs[3], "operation", "target_count", "result", "duration_ms")
	if recs[1]["backend"] != "pacman" || recs[2]["backend"] != "pacman" {
		t.Fatalf("transaction backend = %v/%v, want pacman", recs[1]["backend"], recs[2]["backend"])
	}
	if recs[2]["result"] != "success" || recs[3]["result"] != "success" {
		t.Fatalf("finish results = %v/%v, want success", recs[2]["result"], recs[3]["result"])
	}
	if recs[2]["duration_ms"] != float64(250) || recs[3]["duration_ms"] != float64(250) {
		t.Fatalf("finish durations = %v/%v, want 250", recs[2]["duration_ms"], recs[3]["duration_ms"])
	}
	if recs[2]["exit_code"] != float64(0) {
		t.Fatalf("transaction exit_code = %v, want 0", recs[2]["exit_code"])
	}
	rawLogs := sink.opText() + sink.auditText()
	for _, forbidden := range []string{
		"zroot", "zdep", "zopt", "zkeeper", "zalpha", "zbeta", "zgamma",
		"target_names", "snapshot", "foreign", "optional", "keep", "plan",
	} {
		if strings.Contains(rawLogs, forbidden) {
			t.Fatalf("log leaked forbidden token %q: %s", forbidden, rawLogs)
		}
	}
	independentAssertNoLogArtifacts(t, e)
	independentAssertTree(t, "successful real orphan run with injected sink", before)
}

func TestIndependentOrphanLoggingIneligibleUsageHelpVersionAndGates(t *testing.T) {
	t.Run("help and version", func(t *testing.T) {
		cases := []struct {
			name string
			argv []string
			euid int
		}{
			{"help", []string{"--json", "help"}, os.Geteuid()},
			{"help remove", []string{"--json", "help", "remove"}, os.Geteuid()},
			{"remove help", []string{"--json", "remove", "--help"}, os.Geteuid()},
			{"remove orphans help", []string{"--json", "remove", "--orphans", "--help"}, os.Geteuid()},
			{"version", []string{"--json", "version"}, os.Geteuid()},
			{"root help ignored", []string{"--json", "remove", "--orphans", "--help"}, 0},
			{"version at euid 0", []string{"--json", "version"}, 0},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				e := orphanAppEnv(t)
				e.euid = tc.euid
				lookups := independentCountEnvLookups(e)
				sink := &independentLogSink{}
				sink.install(e)
				cfgCalls := new(int)
				e.deps.LoadOrphanConfig = func() (*pacmanconf.Config, error) {
					*cfgCalls++
					return nil, errors.New("must not load config")
				}
				runner := newOrphanAppRunner()
				e.deps.OrphanRunner = runner
				before := independentTakeSnap(t, e.root)
				code, out, errOut := e.run(tc.argv...)
				if code != 0 {
					t.Fatalf("exit=%d want 0 out=%q err=%q", code, out, errOut)
				}
				if out == "" {
					t.Fatalf("expected output for %v", tc.argv)
				}
				if errOut != "" {
					t.Fatalf("help/version stderr = %q, want empty", errOut)
				}
				independentAssertSilent(t, tc.name, e, sink, before)
				if *lookups != 0 {
					t.Fatalf("help/version env lookups = %d, want 0", *lookups)
				}
				if *cfgCalls != 0 || runner.callCount() != 0 {
					t.Fatalf("help/version side effects: config=%d runner=%d", *cfgCalls, runner.callCount())
				}
			})
		}
	})

	t.Run("pure usage errors and root applicability", func(t *testing.T) {
		cases := []struct {
			name     string
			argv     []string
			wantCode string
		}{
			{"unknown recursive flag", []string{"--json", "remove", "--orphans", "--recursive"}, errs.CodeUsageUnknownFlag},
			{"unknown no-save flag", []string{"--json", "remove", "--orphans", "--no-save"}, errs.CodeUsageUnknownFlag},
			{"duplicate orphans", []string{"--json", "remove", "--orphans", "--orphans"}, errs.CodeUsageConflict},
			{"include-foreign without orphans", []string{"--json", "remove", "--include-foreign"}, errs.CodeUsageMissingArgument},
			{"missing keep value", []string{"--json", "remove", "--orphans", "--keep"}, errs.CodeUsageMissingArgument},
			{"empty keep value", []string{"--json", "remove", "--orphans", "--keep="}, errs.CodeUsageInvalidArgument},
			{"root with orphans dry-run", []string{"--json", "--dry-run", "remove", "--orphans", "--root", "/nonexistent-alt-root"}, errs.CodeUsageUnsupportedFlag},
			{"root with orphans real", []string{"--json", "--yes", "remove", "--orphans", "--root", "/nonexistent-alt-root"}, errs.CodeUsageUnsupportedFlag},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				e := orphanAppEnv(t)
				lookups := independentCountEnvLookups(e)
				sink := &independentLogSink{}
				sink.install(e)
				cfgCalls := new(int)
				e.deps.LoadOrphanConfig = func() (*pacmanconf.Config, error) {
					*cfgCalls++
					return nil, errors.New("must not load config")
				}
				runner := newOrphanAppRunner()
				e.deps.OrphanRunner = runner
				stdin := independentTrackingStdin(e, "y\n")
				before := independentTakeSnap(t, e.root)
				code, out, errOut := e.run(tc.argv...)
				if code != 2 {
					t.Fatalf("exit=%d want 2 out=%q err=%q", code, out, errOut)
				}
				env := decodeEnvelope(t, out)
				if got := envelopeErrorCode(t, env); got != tc.wantCode {
					t.Fatalf("code=%s want %s details=%v", got, tc.wantCode, envelopeErrorDetails(t, env))
				}
				independentAssertSilent(t, tc.name, e, sink, before)
				if *lookups != 0 || *cfgCalls != 0 || runner.callCount() != 0 || stdin.readCount() != 0 {
					t.Fatalf("usage path side effects: lookups=%d config=%d runner=%d stdin=%d",
						*lookups, *cfgCalls, runner.callCount(), stdin.readCount())
				}
			})
		}
	})

	t.Run("euid0 is environment-free and silent", func(t *testing.T) {
		for _, argv := range [][]string{
			{"--json", "--dry-run", "remove", "--orphans"},
			{"--json", "--yes", "remove", "--orphans"},
		} {
			t.Run(strings.Join(argv, "_"), func(t *testing.T) {
				e := orphanAppEnv(t)
				e.euid = 0
				e.env["PSCKU_CANARY"] = "IND_EUID_ENV_SECRET"
				lookups := independentCountEnvLookups(e)
				sink := &independentLogSink{}
				sink.install(e)
				cfgCalls := new(int)
				e.deps.LoadOrphanConfig = func() (*pacmanconf.Config, error) {
					*cfgCalls++
					return nil, errors.New("must not load config")
				}
				runner := newOrphanAppRunner()
				e.deps.OrphanRunner = runner
				stdin := independentTrackingStdin(e, "y\n")
				before := independentTakeSnap(t, e.root)
				code, out, errOut := e.run(argv...)
				if code != 5 {
					t.Fatalf("exit=%d want 5 out=%q err=%q", code, out, errOut)
				}
				env := decodeEnvelope(t, out)
				if got := envelopeErrorCode(t, env); got != errs.CodePolicyRootExecutionDenied {
					t.Fatalf("code=%s details=%v", got, envelopeErrorDetails(t, env))
				}
				orphanDetailsEqual(t, envelopeErrorDetails(t, env), map[string]any{"command": "remove"})
				independentAssertSilent(t, "euid0", e, sink, before)
				if *lookups != 0 || *cfgCalls != 0 || runner.callCount() != 0 || stdin.readCount() != 0 {
					t.Fatalf("euid0 side effects: lookups=%d config=%d runner=%d stdin=%d",
						*lookups, *cfgCalls, runner.callCount(), stdin.readCount())
				}
				if strings.Contains(out+errOut, "IND_EUID_ENV_SECRET") {
					t.Fatalf("euid0 leaked env canary: out=%q err=%q", out, errOut)
				}
			})
		}
	})

	t.Run("dry-run success", func(t *testing.T) {
		rig := independentStandardRig(t)
		loaderCalls := orphanConfigLoaderCounter(rig.e, rig.cfg, nil)
		stdin := independentTrackingStdin(rig.e, "y\n")
		before := independentTakeSnap(t, rig.e.root, rig.db)
		code, out, errOut := rig.e.run("--json", "--dry-run", "remove", "--orphans")
		if code != 0 {
			t.Fatalf("exit=%d want 0 out=%q err=%q", code, out, errOut)
		}
		independentAssertSilent(t, "dry-run", rig.e, rig.sink, before)
		if *loaderCalls != 1 || rig.runner.callCount() != 2 || stdin.readCount() != 0 {
			t.Fatalf("dry-run side effects: loader=%d runner=%d stdin=%d", *loaderCalls, rig.runner.callCount(), stdin.readCount())
		}
	})

	t.Run("zero-candidate no-op dry-run and real", func(t *testing.T) {
		qii := orphanQiiFixture(
			orphanQiiBlock("app", "1.0-1", "x86_64", orphanExplicitReason(), "lib", "app=1.0-1", "None", "None"),
			orphanQiiBlock("lib", "1.0-1", "x86_64", orphanDependencyReason(), "None", "lib=1.0-1", "None", "None"),
		)
		for _, tc := range []struct {
			name      string
			argv      []string
			wantStdin int
		}{
			{"dry-run", []string{"--json", "--dry-run", "remove", "--orphans"}, 0},
			{"real", []string{"--json", "remove", "--orphans"}, 0},
		} {
			t.Run(tc.name, func(t *testing.T) {
				rig := independentNewRig(t, qii, orphanSlqFixture("app", "lib"), nil)
				stdin := independentTrackingStdin(rig.e, "y\n")
				before := independentTakeSnap(t, rig.e.root, rig.db)
				code, out, errOut := rig.e.run(tc.argv...)
				if code != 0 {
					t.Fatalf("exit=%d want 0 out=%q err=%q", code, out, errOut)
				}
				env := decodeEnvelope(t, out)
				orphans := env["data"].(map[string]any)["orphans"].(map[string]any)
				if orphans["no_op"] != true {
					t.Fatalf("no-op output orphans=%v", orphans)
				}
				independentAssertSilent(t, "no-op "+tc.name, rig.e, rig.sink, before)
				if rig.runner.callCount() != 2 || stdin.readCount() != tc.wantStdin {
					t.Fatalf("no-op side effects: runner=%d stdin=%d", rig.runner.callCount(), stdin.readCount())
				}
			})
		}
	})

	t.Run("offline gates", func(t *testing.T) {
		t.Run("CLI offline", func(t *testing.T) {
			rig := independentStandardRig(t)
			loaderCalls := orphanConfigLoaderCounter(rig.e, rig.cfg, nil)
			stdin := independentTrackingStdin(rig.e, "y\n")
			before := independentTakeSnap(t, rig.e.root, rig.db)
			code, out, errOut := rig.e.run("--json", "--offline", "--yes", "remove", "--orphans")
			if code != 3 {
				t.Fatalf("exit=%d want 3 out=%q err=%q", code, out, errOut)
			}
			env := decodeEnvelope(t, out)
			if got := envelopeErrorCode(t, env); got != errs.CodeOfflineRefused {
				t.Fatalf("code=%s", got)
			}
			independentAssertSilent(t, "CLI offline", rig.e, rig.sink, before)
			if *loaderCalls != 0 || rig.runner.callCount() != 0 || stdin.readCount() != 0 {
				t.Fatalf("CLI offline side effects: loader=%d runner=%d stdin=%d", *loaderCalls, rig.runner.callCount(), stdin.readCount())
			}
		})

		t.Run("effective config offline", func(t *testing.T) {
			e := orphanAppEnv(t)
			writeUserConfig(t, e, `{"schema":"pscku.config.v1","network":{"offline":true}}`)
			db := orphanDBFixture(t, "core")
			cfg := orphanConfigFixture(t, db, []string{"core"})
			loaderCalls := orphanConfigLoaderCounter(e, cfg, nil)
			runner := newOrphanAppRunner()
			e.deps.OrphanRunner = runner
			sink := &independentLogSink{}
			sink.install(e)
			before := independentTakeSnap(t, e.root, db)
			code, out, errOut := e.run("--json", "--yes", "remove", "--orphans")
			if code != 3 {
				t.Fatalf("exit=%d want 3 out=%q err=%q", code, out, errOut)
			}
			env := decodeEnvelope(t, out)
			if got := envelopeErrorCode(t, env); got != errs.CodeOfflineRefused {
				t.Fatalf("code=%s", got)
			}
			independentAssertSilent(t, "effective offline", e, sink, before)
			if *loaderCalls != 0 || runner.callCount() != 0 {
				t.Fatalf("effective offline side effects: loader=%d runner=%d", *loaderCalls, runner.callCount())
			}
		})
	})

	t.Run("non-TTY and no-input gates", func(t *testing.T) {
		cases := []struct {
			name  string
			setup func(*testEnv)
			argv  []string
		}{
			{"stdin not tty", func(e *testEnv) { e.deps.TTY.Stdin = false }, []string{"--json", "--yes", "remove", "--orphans"}},
			{"stderr not tty", func(e *testEnv) { e.deps.TTY.Stderr = false }, []string{"--json", "--yes", "remove", "--orphans"}},
			{"no-input", func(e *testEnv) {}, []string{"--json", "--yes", "--no-input", "remove", "--orphans"}},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				rig := independentStandardRig(t)
				tc.setup(rig.e)
				loaderCalls := orphanConfigLoaderCounter(rig.e, rig.cfg, nil)
				stdin := independentTrackingStdin(rig.e, "y\n")
				before := independentTakeSnap(t, rig.e.root, rig.db)
				code, out, errOut := rig.e.run(tc.argv...)
				if code != 5 {
					t.Fatalf("exit=%d want 5 out=%q err=%q", code, out, errOut)
				}
				env := decodeEnvelope(t, out)
				if got := envelopeErrorCode(t, env); got != errs.CodePolicyUnattendedUnsupported {
					t.Fatalf("code=%s details=%v", got, envelopeErrorDetails(t, env))
				}
				independentAssertSilent(t, tc.name, rig.e, rig.sink, before)
				if *loaderCalls != 0 || rig.runner.callCount() != 0 || stdin.readCount() != 0 {
					t.Fatalf("%s side effects: loader=%d runner=%d stdin=%d", tc.name, *loaderCalls, rig.runner.callCount(), stdin.readCount())
				}
			})
		}
	})

	t.Run("missing elevation boundary", func(t *testing.T) {
		rig := independentStandardRig(t)
		rig.e.deps.Elevation = nil
		loaderCalls := orphanConfigLoaderCounter(rig.e, rig.cfg, nil)
		stdin := independentTrackingStdin(rig.e, "y\n")
		before := independentTakeSnap(t, rig.e.root, rig.db)
		code, out, errOut := rig.e.run("--json", "--yes", "remove", "--orphans")
		if code != 3 {
			t.Fatalf("exit=%d want 3 out=%q err=%q", code, out, errOut)
		}
		env := decodeEnvelope(t, out)
		if got := envelopeErrorCode(t, env); got != errs.CodeElevationUnavailable {
			t.Fatalf("code=%s details=%v", got, envelopeErrorDetails(t, env))
		}
		independentAssertSilent(t, "missing elevation", rig.e, rig.sink, before)
		if *loaderCalls != 0 || rig.runner.callCount() != 0 || stdin.readCount() != 0 {
			t.Fatalf("missing elevation side effects: loader=%d runner=%d stdin=%d", *loaderCalls, rig.runner.callCount(), stdin.readCount())
		}
	})
}

func TestIndependentOrphanLoggingIneligibleErrorsAndRevalidation(t *testing.T) {
	t.Run("config load and syntax errors", func(t *testing.T) {
		cases := []struct {
			name       string
			setup      func(t *testing.T, rig *independentRig) (*pacmanconf.Config, error)
			wantExit   int
			wantCode   string
			wantReason string
			wantSecret string
		}{
			{
				name: "loader error",
				setup: func(t *testing.T, rig *independentRig) (*pacmanconf.Config, error) {
					return nil, errors.New("IND_CONFIG_LOAD_SECRET")
				},
				wantExit: 3, wantCode: errs.CodeConfigUnreadable, wantReason: "pacman_config_unreadable",
				wantSecret: "IND_CONFIG_LOAD_SECRET",
			},
			{
				name: "nil config",
				setup: func(t *testing.T, rig *independentRig) (*pacmanconf.Config, error) {
					return nil, nil
				},
				wantExit: 3, wantCode: errs.CodeConfigUnreadable, wantReason: "pacman_config_unreadable",
			},
			{
				name: "alternate RootDir",
				setup: func(t *testing.T, rig *independentRig) (*pacmanconf.Config, error) {
					rig.cfg.Options.RootDir = "/alt/IND_ROOT_CANARY"
					return rig.cfg, nil
				},
				wantExit: 5, wantCode: errs.CodePolicyRootOverrideDenied, wantReason: "alternate_root_unsupported",
				wantSecret: "IND_ROOT_CANARY",
			},
			{
				name: "relative DBPath",
				setup: func(t *testing.T, rig *independentRig) (*pacmanconf.Config, error) {
					rig.cfg.Options.DBPath = "relative/IND_DB_CANARY"
					return rig.cfg, nil
				},
				wantExit: 3, wantCode: errs.CodeConfigSyntax, wantReason: "pacman_config_syntax",
				wantSecret: "IND_DB_CANARY",
			},
			{
				name: "missing architecture",
				setup: func(t *testing.T, rig *independentRig) (*pacmanconf.Config, error) {
					rig.cfg.Options.Architecture = nil
					return rig.cfg, nil
				},
				wantExit: 3, wantCode: errs.CodeConfigSyntax, wantReason: "pacman_config_syntax",
			},
			{
				name: "invalid HoldPkg",
				setup: func(t *testing.T, rig *independentRig) (*pacmanconf.Config, error) {
					rig.cfg.Options.Extra["HoldPkg"] = []string{"["}
					return rig.cfg, nil
				},
				wantExit: 3, wantCode: errs.CodeConfigSyntax, wantReason: "invalid_holdpkg_pattern",
			},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				rig := independentNewRig(t, orphanStandardQii(), orphanSlqFixture("app", "lib"), nil)
				cfg, err := tc.setup(t, rig)
				rig.e.deps.LoadOrphanConfig = func() (*pacmanconf.Config, error) { return cfg, err }
				stdin := independentTrackingStdin(rig.e, "y\n")
				before := independentTakeSnap(t, rig.e.root, rig.db)
				code, out, errOut := rig.e.run("--json", "--dry-run", "remove", "--orphans")
				if code != tc.wantExit {
					t.Fatalf("exit=%d want %d out=%q err=%q", code, tc.wantExit, out, errOut)
				}
				env := decodeEnvelope(t, out)
				if got := envelopeErrorCode(t, env); got != tc.wantCode {
					t.Fatalf("code=%s want %s details=%v", got, tc.wantCode, envelopeErrorDetails(t, env))
				}
				details := envelopeErrorDetails(t, env)
				if details["operation"] != "remove" || details["reason"] != tc.wantReason {
					t.Fatalf("details=%v want reason %s", details, tc.wantReason)
				}
				independentAssertSilent(t, tc.name, rig.e, rig.sink, before)
				if rig.runner.callCount() != 0 || stdin.readCount() != 0 {
					t.Fatalf("config error side effects: runner=%d stdin=%d", rig.runner.callCount(), stdin.readCount())
				}
				if tc.wantSecret != "" && strings.Contains(out+errOut, tc.wantSecret) {
					t.Fatalf("raw config secret %q leaked: out=%q err=%q", tc.wantSecret, out, errOut)
				}
			})
		}
	})

	t.Run("preflight missing sync database", func(t *testing.T) {
		rig := independentStandardRig(t)
		rig.cfg.Repositories = append(rig.cfg.Repositories, pacmanconf.Repository{Name: "extra", Extra: map[string][]string{}})
		before := independentTakeSnap(t, rig.e.root, rig.db)
		code, out, errOut := rig.e.run("--json", "--dry-run", "remove", "--orphans")
		if code != 3 {
			t.Fatalf("exit=%d want 3 out=%q err=%q", code, out, errOut)
		}
		env := decodeEnvelope(t, out)
		if got := envelopeErrorCode(t, env); got != errs.CodeSourceUnavailable {
			t.Fatalf("code=%s", got)
		}
		details := envelopeErrorDetails(t, env)
		if details["operation"] != "remove" || details["reason"] != "sync_repository_missing" {
			t.Fatalf("details=%v", details)
		}
		independentAssertSilent(t, "preflight", rig.e, rig.sink, before)
		if rig.runner.callCount() != 0 {
			t.Fatalf("preflight runner calls = %d, want 0", rig.runner.callCount())
		}
	})

	t.Run("acquisition failure hides raw runner output", func(t *testing.T) {
		rig := independentStandardRig(t)
		rig.runner.fn = func(ctx context.Context, callIndex int, name string, args ...string) (pacman.Result, error) {
			return pacman.Result{ExitCode: 1, Stderr: "IND_RAW_RUNNER_SECRET"}, nil
		}
		before := independentTakeSnap(t, rig.e.root, rig.db)
		code, out, errOut := rig.e.run("--json", "--dry-run", "remove", "--orphans")
		if code != 3 {
			t.Fatalf("exit=%d want 3 out=%q err=%q", code, out, errOut)
		}
		env := decodeEnvelope(t, out)
		if got := envelopeErrorCode(t, env); got != errs.CodeSourceUnavailable {
			t.Fatalf("code=%s", got)
		}
		if details := envelopeErrorDetails(t, env); details["reason"] != "local_db_unavailable" {
			t.Fatalf("details=%v", details)
		}
		independentAssertSilent(t, "acquisition failure", rig.e, rig.sink, before)
		if rig.runner.callCount() != 1 {
			t.Fatalf("runner calls = %d, want 1", rig.runner.callCount())
		}
		if strings.Contains(out+errOut, "IND_RAW_RUNNER_SECRET") {
			t.Fatalf("raw runner stderr leaked: out=%q err=%q", out, errOut)
		}
	})

	t.Run("selection failure hides package names", func(t *testing.T) {
		qii := orphanQiiFixture(
			orphanQiiBlock("weirdINDPKG", "1.0-1", "x86_64", "Unknown", "None", "None", "None", "None"),
			orphanQiiBlock("other", "1.0-1", "x86_64", orphanDependencyReason(), "None", "None", "None", "None"),
		)
		rig := independentNewRig(t, qii, orphanSlqFixture("weirdINDPKG", "other"), nil)
		before := independentTakeSnap(t, rig.e.root, rig.db)
		code, out, errOut := rig.e.run("--json", "--dry-run", "remove", "--orphans")
		if code != 5 {
			t.Fatalf("exit=%d want 5 out=%q err=%q", code, out, errOut)
		}
		env := decodeEnvelope(t, out)
		if got := envelopeErrorCode(t, env); got != errs.CodePolicyRefused {
			t.Fatalf("code=%s", got)
		}
		details := envelopeErrorDetails(t, env)
		if details["operation"] != "remove" || details["reason"] != "installed_reason_unknown" {
			t.Fatalf("details=%v", details)
		}
		independentAssertSilent(t, "selection failure", rig.e, rig.sink, before)
		if strings.Contains(out+errOut, "weirdINDPKG") {
			t.Fatalf("selection failure leaked package name: out=%q err=%q", out, errOut)
		}
	})

	t.Run("keep errors", func(t *testing.T) {
		t.Run("malformed keep hides value", func(t *testing.T) {
			rig := independentStandardRig(t)
			before := independentTakeSnap(t, rig.e.root, rig.db)
			code, out, errOut := rig.e.run("--json", "--dry-run", "remove", "--orphans", "--keep=INDKEEP_SECRET/bad")
			if code != 2 {
				t.Fatalf("exit=%d want 2 out=%q err=%q", code, out, errOut)
			}
			env := decodeEnvelope(t, out)
			if got := envelopeErrorCode(t, env); got != errs.CodeUsageInvalidTarget {
				t.Fatalf("code=%s details=%v", got, envelopeErrorDetails(t, env))
			}
			details := envelopeErrorDetails(t, env)
			if len(details) != 2 || details["option"] != "--keep" || details["value_index"] != float64(1) {
				t.Fatalf("details=%v", details)
			}
			independentAssertSilent(t, "malformed keep", rig.e, rig.sink, before)
			if rig.runner.callCount() != 0 {
				t.Fatalf("malformed keep runner calls=%d", rig.runner.callCount())
			}
			if strings.Contains(out+errOut, "INDKEEP_SECRET") {
				t.Fatalf("malformed keep value leaked: out=%q err=%q", out, errOut)
			}
		})

		t.Run("missing installed keep", func(t *testing.T) {
			rig := independentStandardRig(t)
			before := independentTakeSnap(t, rig.e.root, rig.db)
			code, out, errOut := rig.e.run("--json", "--dry-run", "remove", "--orphans", "--keep", "zetaIND", "--keep", "alphaIND")
			if code != 4 {
				t.Fatalf("exit=%d want 4 out=%q err=%q", code, out, errOut)
			}
			env := decodeEnvelope(t, out)
			if got := envelopeErrorCode(t, env); got != errs.CodePackageNotFound {
				t.Fatalf("code=%s details=%v", got, envelopeErrorDetails(t, env))
			}
			details := envelopeErrorDetails(t, env)
			targets, ok := details["targets"].([]any)
			if !ok || len(details) != 2 || details["operation"] != "remove" || len(targets) != 2 ||
				targets[0] != "alphaIND" || targets[1] != "zetaIND" {
				t.Fatalf("details=%v", details)
			}
			independentAssertSilent(t, "missing keep", rig.e, rig.sink, before)
			if rig.runner.callCount() != 2 {
				t.Fatalf("missing keep runner calls=%d want 2", rig.runner.callCount())
			}
		})

		t.Run("raw keep occurrence cap", func(t *testing.T) {
			rig := independentStandardRig(t)
			argv := []string{"--json", "--dry-run", "remove", "--orphans"}
			for i := 0; i < 1025; i++ {
				argv = append(argv, "--keep", "dup")
			}
			before := independentTakeSnap(t, rig.e.root, rig.db)
			code, out, errOut := rig.e.run(argv...)
			if code != 2 {
				t.Fatalf("exit=%d want 2 out=%q err=%q", code, out, errOut)
			}
			env := decodeEnvelope(t, out)
			if got := envelopeErrorCode(t, env); got != errs.CodeUsageInvalidArgument {
				t.Fatalf("code=%s details=%v", got, envelopeErrorDetails(t, env))
			}
			details := envelopeErrorDetails(t, env)
			if len(details) != 2 || details["option"] != "--keep" || details["reason"] != "too_many_values" {
				t.Fatalf("details=%v", details)
			}
			independentAssertSilent(t, "keep cap", rig.e, rig.sink, before)
			if rig.runner.callCount() != 0 {
				t.Fatalf("keep cap runner calls=%d", rig.runner.callCount())
			}
		})
	})

	t.Run("supplied digest mismatch", func(t *testing.T) {
		rig := independentStandardRig(t)
		stdin := independentTrackingStdin(rig.e, "y\n")
		before := independentTakeSnap(t, rig.e.root, rig.db)
		code, out, errOut := rig.e.run("--json", "--plan-digest", "sha256:"+strings.Repeat("0", 64), "remove", "--orphans")
		if code != 5 {
			t.Fatalf("exit=%d want 5 out=%q err=%q", code, out, errOut)
		}
		env := decodeEnvelope(t, out)
		if got := envelopeErrorCode(t, env); got != errs.CodePlanStale {
			t.Fatalf("code=%s", got)
		}
		details := envelopeErrorDetails(t, env)
		if details["operation"] != "remove" || details["reason"] != "plan_digest_mismatch" {
			t.Fatalf("details=%v", details)
		}
		independentAssertSilent(t, "digest mismatch", rig.e, rig.sink, before)
		if rig.runner.callCount() != 2 || stdin.readCount() != 0 {
			t.Fatalf("digest mismatch side effects: runner=%d stdin=%d", rig.runner.callCount(), stdin.readCount())
		}
	})

	t.Run("revalidation failure", func(t *testing.T) {
		rig := independentStandardRig(t)
		rig.runner.fn = func(ctx context.Context, callIndex int, name string, args ...string) (pacman.Result, error) {
			if callIndex >= 2 {
				return pacman.Result{ExitCode: 1, Stderr: "IND_REVAL_RAW_SECRET"}, nil
			}
			if callIndex == 0 {
				return pacman.Result{Stdout: orphanStandardQii()}, nil
			}
			return pacman.Result{Stdout: orphanSlqFixture("app", "lib")}, nil
		}
		before := independentTakeSnap(t, rig.e.root, rig.db)
		code, out, errOut := rig.e.run("--json", "--yes", "remove", "--orphans")
		if code != 5 {
			t.Fatalf("exit=%d want 5 out=%q err=%q", code, out, errOut)
		}
		env := decodeEnvelope(t, out)
		if got := envelopeErrorCode(t, env); got != errs.CodePlanStale {
			t.Fatalf("code=%s", got)
		}
		details := envelopeErrorDetails(t, env)
		if details["operation"] != "remove" || details["reason"] != "revalidation_failed" {
			t.Fatalf("details=%v", details)
		}
		if _, ok := details["expected_plan_digest"].(string); !ok {
			t.Fatalf("missing expected_plan_digest in %v", details)
		}
		independentAssertSilent(t, "revalidation failure", rig.e, rig.sink, before)
		if rig.runner.callCount() != 3 {
			t.Fatalf("runner calls = %d, want 3", rig.runner.callCount())
		}
		if strings.Contains(out+errOut, "IND_REVAL_RAW_SECRET") {
			t.Fatalf("revalidation raw stderr leaked: out=%q err=%q", out, errOut)
		}
	})

	t.Run("revalidation digest drift", func(t *testing.T) {
		e := orphanAppEnv(t)
		db := orphanDBFixture(t, "core")
		orphanSetRepoMtime(t, db, "core", fixedNow.Add(-time.Hour))
		cfg := orphanConfigFixture(t, db, []string{"core"})
		secondQii := orphanQiiFixture(
			orphanQiiBlock("app", "1.0-1", "x86_64", orphanDependencyReason(), "None", "app=1.0-1", "None", "None"),
			orphanQiiBlock("lib", "1.0-1", "x86_64", orphanDependencyReason(), "None", "lib=1.0-1", "None", "None"),
		)
		runner := newOrphanAppRunner(
			orphanSnapshotFixture{QiiStdout: orphanStandardQii(), SlqStdout: orphanSlqFixture("app", "lib")},
			orphanSnapshotFixture{QiiStdout: secondQii, SlqStdout: orphanSlqFixture("app", "lib")},
		)
		installOrphanFixture(e, cfg, runner)
		sink := &independentLogSink{}
		sink.install(e)
		before := independentTakeSnap(t, e.root, db)
		code, out, errOut := e.run("--json", "--yes", "remove", "--orphans")
		if code != 5 {
			t.Fatalf("exit=%d want 5 out=%q err=%q", code, out, errOut)
		}
		env := decodeEnvelope(t, out)
		if got := envelopeErrorCode(t, env); got != errs.CodePlanStale {
			t.Fatalf("code=%s", got)
		}
		details := envelopeErrorDetails(t, env)
		if details["operation"] != "remove" || details["reason"] != "plan_context_drift" {
			t.Fatalf("details=%v", details)
		}
		expected, _ := details["expected_plan_digest"].(string)
		actual, _ := details["actual_plan_digest"].(string)
		if !orphanDigestRE.MatchString(expected) || !orphanDigestRE.MatchString(actual) || expected == actual {
			t.Fatalf("drift digests expected=%q actual=%q", expected, actual)
		}
		independentAssertSilent(t, "revalidation drift", e, sink, before)
		if runner.callCount() != 4 {
			t.Fatalf("runner calls = %d, want 4", runner.callCount())
		}
	})

	t.Run("cancellation during revalidation", func(t *testing.T) {
		e := orphanAppEnv(t)
		db := orphanDBFixture(t, "core")
		orphanSetRepoMtime(t, db, "core", fixedNow.Add(-time.Hour))
		cfg := orphanConfigFixture(t, db, []string{"core"})
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		runner := newOrphanAppRunner()
		runner.fn = func(runCtx context.Context, callIndex int, name string, args ...string) (pacman.Result, error) {
			if callIndex >= 2 {
				cancel()
				return pacman.Result{}, context.Canceled
			}
			if callIndex == 0 {
				return pacman.Result{Stdout: orphanStandardQii()}, nil
			}
			return pacman.Result{Stdout: orphanSlqFixture("app", "lib")}, nil
		}
		installOrphanFixture(e, cfg, runner)
		sink := &independentLogSink{}
		sink.install(e)
		before := independentTakeSnap(t, e.root, db)
		e.stdout.Reset()
		e.stderr.Reset()
		app := New(e.deps)
		code := app.Run(ctx, []string{"--json", "--yes", "remove", "--orphans"})
		if code != 5 {
			t.Fatalf("exit=%d want 5 out=%q err=%q", code, e.stdout.String(), e.stderr.String())
		}
		env := decodeEnvelope(t, e.stdout.String())
		if got := envelopeErrorCode(t, env); got != errs.CodeCancelled {
			t.Fatalf("code=%s", got)
		}
		independentAssertSilent(t, "revalidation cancellation", e, sink, before)
		if runner.callCount() != 3 {
			t.Fatalf("runner calls = %d, want 3", runner.callCount())
		}
	})

	t.Run("confirmation decline and EOF", func(t *testing.T) {
		for _, tc := range []struct {
			name  string
			input string
		}{
			{"decline", "n\n"},
			{"EOF", ""},
		} {
			t.Run(tc.name, func(t *testing.T) {
				rig := independentStandardRig(t)
				stdin := independentTrackingStdin(rig.e, tc.input)
				before := independentTakeSnap(t, rig.e.root, rig.db)
				code, out, errOut := rig.e.run("--json", "remove", "--orphans")
				if code != 5 {
					t.Fatalf("exit=%d want 5 out=%q err=%q", code, out, errOut)
				}
				env := decodeEnvelope(t, out)
				if got := envelopeErrorCode(t, env); got != errs.CodeCancelled {
					t.Fatalf("code=%s", got)
				}
				if !strings.Contains(errOut, "remove --orphans plan ") || !strings.Contains(errOut, "Apply remove plan ") {
					t.Fatalf("missing preview/prompt: %q", errOut)
				}
				independentAssertSilent(t, "confirmation "+tc.name, rig.e, rig.sink, before)
				if rig.runner.callCount() != 2 || stdin.readCount() == 0 {
					t.Fatalf("confirmation side effects: runner=%d stdin=%d", rig.runner.callCount(), stdin.readCount())
				}
			})
		}
	})

	t.Run("elevation request validation failure before boundary", func(t *testing.T) {
		e := orphanAppEnv(t)
		sink := &independentLogSink{}
		sink.install(e)
		app := New(e.deps)
		p := logsTestPaths(t, e)
		spec, err := plannerbridge.ParseOrphanSelection(false, false, nil)
		if err != nil {
			t.Fatalf("ParseOrphanSelection: %v", err)
		}
		req, err := plannerbridge.ParseRequest(plannerbridge.OperationRemove, nil, plannerbridge.ParseOptions{Selection: &spec})
		if err != nil {
			t.Fatalf("ParseRequest: %v", err)
		}
		inv := &invocation{app: app, opts: cliargs.Options{Orphans: true, Yes: true}, p: p}
		plan := &plannerbridge.Plan{
			Schema: plannerbridge.SchemaPlan,
			Status: plannerbridge.PlanResolved,
			Nodes: []plannerbridge.ResolvedNode{
				{Name: "dup", Action: plannerbridge.ActionRemove, Version: "1.0-1"},
				{Name: "dup", Action: plannerbridge.ActionRemove, Version: "1.0-1"},
			},
		}
		before := independentTakeSnap(t, e.root)
		out := app.executeOfficialMutation(context.Background(), inv, "remove", req, plan)
		if out.fail == nil || out.fail.err.Code != errs.CodeHelperRejected {
			t.Fatalf("execution outcome = %+v, want helper.rejected", out)
		}
		independentAssertNoLogArtifacts(t, e)
		if sink.factoryCount() != 0 || sink.opText() != "" || sink.auditText() != "" || e.elev.callCount() != 0 {
			t.Fatalf("invalid elevation request side effects: factory=%d op=%q audit=%q elev=%d",
				sink.factoryCount(), sink.opText(), sink.auditText(), e.elev.callCount())
		}
		independentAssertTree(t, "invalid elevation request", before)
	})
}

func independentIntPtr(v int) *int { return &v }

func independentAssertFinishRecords(t *testing.T, recs []map[string]any, targetCount int, result, errorCode string, exitCode *int, durationMS int64, level, appVersion, invocationID string) {
	t.Helper()
	wantEvents := []string{"command.start", "transaction.start", "transaction.finish", "command.finish"}
	if len(recs) != len(wantEvents) {
		t.Fatalf("records = %d, want 4: %v", len(recs), recs)
	}
	for i, want := range wantEvents {
		wantLevel := "INFO"
		if i >= 2 {
			wantLevel = level
		}
		independentAssertCommon(t, recs[i], want, i+1, wantLevel, appVersion, invocationID)
		if recs[i]["operation"] != "remove" {
			t.Fatalf("%s operation = %v, want remove", want, recs[i]["operation"])
		}
		if recs[i]["target_count"] != float64(targetCount) {
			t.Fatalf("%s target_count = %v, want %d", want, recs[i]["target_count"], targetCount)
		}
	}
	independentExactKeys(t, recs[0], "operation", "target_count")
	independentExactKeys(t, recs[1], "operation", "backend", "target_count")
	if recs[1]["backend"] != "pacman" {
		t.Fatalf("transaction.start backend = %v, want pacman", recs[1]["backend"])
	}
	txKeys := []string{"operation", "backend", "target_count", "result", "duration_ms"}
	cmdKeys := []string{"operation", "target_count", "result", "duration_ms"}
	if exitCode != nil {
		txKeys = append(txKeys, "exit_code")
	}
	if errorCode != "" {
		txKeys = append(txKeys, "error_code")
		cmdKeys = append(cmdKeys, "error_code")
	}
	independentExactKeys(t, recs[2], txKeys...)
	independentExactKeys(t, recs[3], cmdKeys...)
	if recs[2]["backend"] != "pacman" {
		t.Fatalf("transaction.finish backend = %v, want pacman", recs[2]["backend"])
	}
	for _, idx := range []int{2, 3} {
		if recs[idx]["result"] != result {
			t.Fatalf("record %d result = %v, want %s", idx, recs[idx]["result"], result)
		}
		if errorCode == "" {
			if _, ok := recs[idx]["error_code"]; ok {
				t.Fatalf("record %d unexpected error_code: %v", idx, recs[idx])
			}
		} else if recs[idx]["error_code"] != errorCode {
			t.Fatalf("record %d error_code = %v, want %s", idx, recs[idx]["error_code"], errorCode)
		}
		if got := independentInt(t, recs[idx], "duration_ms"); got != durationMS {
			t.Fatalf("record %d duration_ms = %d, want %d", idx, got, durationMS)
		}
	}
	if exitCode == nil {
		if _, ok := recs[2]["exit_code"]; ok {
			t.Fatalf("transaction.finish unexpected exit_code: %v", recs[2])
		}
	} else if recs[2]["exit_code"] != float64(*exitCode) {
		t.Fatalf("transaction.finish exit_code = %v, want %d", recs[2]["exit_code"], *exitCode)
	}
	if _, ok := recs[3]["exit_code"]; ok {
		t.Fatalf("command.finish must not include exit_code: %v", recs[3])
	}
	if recs[2]["ts"] == recs[0]["ts"] && durationMS > 0 {
		t.Fatalf("finish timestamp did not advance: %v", recs[2]["ts"])
	}
}

func TestIndependentOrphanLoggingPostBoundaryFinishRecords(t *testing.T) {
	const invocationID = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	cases := []struct {
		name         string
		advance      time.Duration
		run          func(context.Context, context.CancelFunc, *testEnv, *mutateTestClock, *fakeElevation)
		wantExit     int
		wantCode     string
		wantResult   string
		wantLogCode  string
		wantExitCode *int
		wantLevel    string
	}{
		{
			name:    "helper nonzero exit",
			advance: 80 * time.Millisecond,
			run: func(ctx context.Context, cancel context.CancelFunc, e *testEnv, clock *mutateTestClock, elev *fakeElevation) {
				elev.fn = func(ctx context.Context, req elevation.Request, streams elevation.Streams) (elevation.Result, error) {
					clock.Advance(80 * time.Millisecond)
					return elevation.Result{ExitCode: 7}, nil
				}
			},
			wantExit:     1,
			wantCode:     errs.CodeTransactionFailed,
			wantResult:   "failure",
			wantLogCode:  errs.CodeTransactionFailed,
			wantExitCode: independentIntPtr(7),
			wantLevel:    "WARN",
		},
		{
			name:    "elevation run error failure",
			advance: 55 * time.Millisecond,
			run: func(ctx context.Context, cancel context.CancelFunc, e *testEnv, clock *mutateTestClock, elev *fakeElevation) {
				elev.fn = func(ctx context.Context, req elevation.Request, streams elevation.Streams) (elevation.Result, error) {
					clock.Advance(55 * time.Millisecond)
					return elevation.Result{ExitCode: 42}, &elevation.Error{
						Kind: elevation.ErrExit, Code: errs.CodeTransactionFailed,
						Exit: errs.ExitRuntime, Op: "elevate", ProcessExit: 42,
					}
				}
			},
			wantExit:     1,
			wantCode:     errs.CodeTransactionFailed,
			wantResult:   "failure",
			wantLogCode:  errs.CodeTransactionFailed,
			wantExitCode: independentIntPtr(42),
			wantLevel:    "WARN",
		},
		{
			name:    "elevation cancellation error",
			advance: 27 * time.Millisecond,
			run: func(ctx context.Context, cancel context.CancelFunc, e *testEnv, clock *mutateTestClock, elev *fakeElevation) {
				elev.fn = func(ctx context.Context, req elevation.Request, streams elevation.Streams) (elevation.Result, error) {
					clock.Advance(27 * time.Millisecond)
					return elevation.Result{ExitCode: -1}, &elevation.Error{
						Kind: elevation.ErrCanceled, Code: errs.CodeCancelled,
						Exit: errs.ExitPolicy, Op: "elevate", ProcessExit: -1,
					}
				}
			},
			wantExit:    5,
			wantCode:    errs.CodeCancelled,
			wantResult:  "cancelled",
			wantLogCode: errs.CodeCancelled,
			wantLevel:   "WARN",
		},
		{
			name:    "context cancellation during elevation",
			advance: 33 * time.Millisecond,
			run: func(ctx context.Context, cancel context.CancelFunc, e *testEnv, clock *mutateTestClock, elev *fakeElevation) {
				elev.fn = func(ctx context.Context, req elevation.Request, streams elevation.Streams) (elevation.Result, error) {
					clock.Advance(33 * time.Millisecond)
					cancel()
					return elevation.Result{ExitCode: -1}, context.Canceled
				}
			},
			wantExit:    5,
			wantCode:    errs.CodeCancelled,
			wantResult:  "cancelled",
			wantLogCode: errs.CodeCancelled,
			wantLevel:   "WARN",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			clock := newMutateTestClock(fixedNow)
			rig := independentStandardRig(t)
			rig.e.deps.Now = clock.Now
			rig.e.deps.AppVersion = independentAppVersion
			rig.e.deps.InvocationID = invocationID
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			tc.run(ctx, cancel, rig.e, clock, rig.e.elev)
			before := independentTakeSnap(t, rig.e.root, rig.db)
			rig.e.stdout.Reset()
			rig.e.stderr.Reset()
			app := New(rig.e.deps)
			code := app.Run(ctx, []string{"--json", "--yes", "remove", "--orphans"})
			if code != tc.wantExit {
				t.Fatalf("exit=%d want %d out=%q err=%q", code, tc.wantExit, rig.e.stdout.String(), rig.e.stderr.String())
			}
			env := decodeEnvelope(t, rig.e.stdout.String())
			if got := envelopeErrorCode(t, env); got != tc.wantCode {
				t.Fatalf("code=%s want %s details=%v", got, tc.wantCode, envelopeErrorDetails(t, env))
			}
			if rig.e.elev.callCount() != 1 {
				t.Fatalf("elevation calls = %d, want 1", rig.e.elev.callCount())
			}
			if rig.sink.factoryCount() != 1 {
				t.Fatalf("logger factory calls = %d, want 1", rig.sink.factoryCount())
			}
			if rig.sink.auditText() != "" {
				t.Fatalf("audit sink received records: %q", rig.sink.auditText())
			}
			recs := rig.sink.records(t)
			independentAssertFinishRecords(t, recs, 1, tc.wantResult, tc.wantLogCode, tc.wantExitCode, tc.advance.Milliseconds(), tc.wantLevel, independentAppVersion, invocationID)
			logs := rig.sink.opText() + rig.sink.auditText()
			for _, forbidden := range []string{"lib", "target_names"} {
				if strings.Contains(logs, forbidden) {
					t.Fatalf("post-boundary failure log leaked %q: %s", forbidden, logs)
				}
			}
			independentAssertNoLogArtifacts(t, rig.e)
			independentAssertTree(t, "post-boundary failure", before)
		})
	}
}

func TestIndependentOrphanLoggingNonFatalSinkFailures(t *testing.T) {
	runSuccess := func(t *testing.T, db string, configure func(*independentLogSink)) (int, string, string, []string, *testEnv, *independentLogSink) {
		t.Helper()
		clock := newMutateTestClock(fixedNow)
		e := orphanAppEnv(t)
		e.deps.Now = clock.Now
		e.deps.AppVersion = independentAppVersion
		e.deps.InvocationID = "cccccccccccccccccccccccccccccccc"
		cfg := orphanConfigFixture(t, db, []string{"core"})
		runner := newOrphanAppRunner(orphanSnapshotFixture{
			QiiStdout: orphanStandardQii(),
			SlqStdout: orphanSlqFixture("app", "lib"),
		})
		installOrphanFixture(e, cfg, runner)
		sink := &independentLogSink{}
		sink.install(e)
		if configure != nil {
			configure(sink)
		}
		e.elev.fn = func(ctx context.Context, req elevation.Request, streams elevation.Streams) (elevation.Result, error) {
			clock.Advance(10 * time.Millisecond)
			return elevation.Result{ExitCode: 0}, nil
		}
		code, out, errOut := e.run("--json", "--yes", "remove", "--orphans")
		var operands []string
		if e.elev.callCount() > 0 {
			operands = append([]string(nil), e.elev.calls[0].Operands...)
		}
		return code, out, errOut, operands, e, sink
	}

	sharedDB := orphanDBFixture(t, "core")
	orphanSetRepoMtime(t, sharedDB, "core", fixedNow.Add(-time.Hour))
	controlCode, controlOut, controlErr, controlOperands, _, _ := runSuccess(t, sharedDB, nil)
	if controlCode != 0 {
		t.Fatalf("control exit=%d out=%q err=%q", controlCode, controlOut, controlErr)
	}
	if len(controlOperands) != 1 || controlOperands[0] != "lib" {
		t.Fatalf("control elevation operands = %v", controlOperands)
	}

	cases := []struct {
		name      string
		configure func(*independentLogSink)
		secret    string
		wantLogs  bool
	}{
		{"factory error", func(s *independentLogSink) { s.factoryErr = errors.New("IND_FACTORY_SECRET") }, "IND_FACTORY_SECRET", false},
		{"write error", func(s *independentLogSink) { s.writeErr = errors.New("IND_WRITE_SECRET") }, "IND_WRITE_SECRET", false},
		{"short writer", func(s *independentLogSink) { s.shortWrite = true }, "", true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			code, out, errOut, operands, e, sink := runSuccess(t, sharedDB, tc.configure)
			if code != controlCode || out != controlOut || errOut != controlErr {
				t.Fatalf("logging failure altered output/exit:\ncode=%d want %d\nout=%q\nwant=%q\nerr=%q\nwant=%q",
					code, controlCode, out, controlOut, errOut, controlErr)
			}
			if len(operands) != len(controlOperands) || (len(operands) > 0 && operands[0] != controlOperands[0]) {
				t.Fatalf("logging failure altered mutation operands: got=%v want=%v", operands, controlOperands)
			}
			if e.elev.callCount() != 1 {
				t.Fatalf("elevation calls = %d, want 1", e.elev.callCount())
			}
			if sink.factoryCount() != 1 {
				t.Fatalf("logger factory calls = %d, want 1", sink.factoryCount())
			}
			if !tc.wantLogs && (sink.opText() != "" || sink.auditText() != "") {
				t.Fatalf("sink failure unexpectedly wrote logs: op=%q audit=%q", sink.opText(), sink.auditText())
			}
			if sink.auditText() != "" {
				t.Fatalf("audit sink received records: %q", sink.auditText())
			}
			if tc.secret != "" && strings.Contains(out+errOut, tc.secret) {
				t.Fatalf("raw logging error leaked: out=%q err=%q", out, errOut)
			}
			env := decodeEnvelope(t, out)
			data := env["data"].(map[string]any)
			if data["completed"] != true || data["dry_run"] != false {
				t.Fatalf("completed data = %v", data)
			}
			independentAssertNoLogArtifacts(t, e)
		})
	}

	t.Run("write failure keeps helper failure outcome", func(t *testing.T) {
		clock := newMutateTestClock(fixedNow)
		e := orphanAppEnv(t)
		e.deps.Now = clock.Now
		e.deps.AppVersion = independentAppVersion
		e.deps.InvocationID = "dddddddddddddddddddddddddddddddd"
		cfg := orphanConfigFixture(t, sharedDB, []string{"core"})
		runner := newOrphanAppRunner(orphanSnapshotFixture{
			QiiStdout: orphanStandardQii(),
			SlqStdout: orphanSlqFixture("app", "lib"),
		})
		installOrphanFixture(e, cfg, runner)
		sink := &independentLogSink{}
		sink.install(e)
		sink.writeErr = errors.New("IND_FAILURE_WRITE_SECRET")
		e.elev.fn = func(ctx context.Context, req elevation.Request, streams elevation.Streams) (elevation.Result, error) {
			clock.Advance(20 * time.Millisecond)
			return elevation.Result{ExitCode: 9}, nil
		}
		code, out, errOut := e.run("--json", "--yes", "remove", "--orphans")
		if code != 1 {
			t.Fatalf("exit=%d want 1 out=%q err=%q", code, out, errOut)
		}
		env := decodeEnvelope(t, out)
		if got := envelopeErrorCode(t, env); got != errs.CodeTransactionFailed {
			t.Fatalf("code=%s", got)
		}
		if details := envelopeErrorDetails(t, env); details["helper_exit_code"] != float64(9) {
			t.Fatalf("details=%v", details)
		}
		if e.elev.callCount() != 1 {
			t.Fatalf("elevation calls=%d want 1", e.elev.callCount())
		}
		if sink.factoryCount() != 1 {
			t.Fatalf("logger factory calls=%d want 1", sink.factoryCount())
		}
		if sink.opText() != "" || sink.auditText() != "" {
			t.Fatalf("write failure unexpectedly wrote logs: op=%q audit=%q", sink.opText(), sink.auditText())
		}
		if strings.Contains(out+errOut, "IND_FAILURE_WRITE_SECRET") {
			t.Fatalf("raw sink failure leaked")
		}
		independentAssertNoLogArtifacts(t, e)
	})
}

func independentCollectTokens(value any, parentKey string, allowed map[string]bool, tokens []string, t *testing.T, path string) {
	t.Helper()
	switch v := value.(type) {
	case map[string]any:
		for key, child := range v {
			independentCollectTokens(child, key, allowed, tokens, t, path+"."+key)
		}
	case []any:
		for i, child := range v {
			independentCollectTokens(child, parentKey, allowed, tokens, t, fmt.Sprintf("%s[%d]", path, i))
		}
	case string:
		for _, token := range tokens {
			if strings.Contains(v, token) && !allowed[parentKey] {
				t.Fatalf("privacy canary %q leaked outside bounded package field at %s (%q=%q)", token, path, parentKey, v)
			}
		}
	}
}

func independentAssertNoTokens(t *testing.T, label, haystack string, tokens ...string) {
	t.Helper()
	for _, token := range tokens {
		if strings.Contains(haystack, token) {
			t.Fatalf("%s leaked %q: %s", label, token, haystack)
		}
	}
}

func TestIndependentOrphanLoggingPrivacyCanaries(t *testing.T) {
	const (
		envSecret     = "ZCANENV_SECRET_7"
		configSecret  = "ZCANCONFIG_SECRET_9"
		rawSecret     = "ZCANRAW_SECRET_8"
		optDescSecret = "ZCANOPTDESC_5"
		pkgExplicit   = "explicitZCANPKG1"
		pkgRequired   = "requiredZCANPKG2"
		pkgOptional   = "optionalZCANPKG3"
		pkgForeign    = "foreignZCANPKG4"
		pkgKeep       = "keepZCANPKG5"
		pkgTarget     = "targetZCANPKG6"
		invocationID  = "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee"
	)
	pkgTokens := []string{"ZCANPKG1", "ZCANPKG2", "ZCANPKG3", "ZCANPKG4", "ZCANPKG5", "ZCANPKG6"}
	secretTokens := []string{envSecret, configSecret, rawSecret, optDescSecret, "ZCANCONFIG", "ZCANENV", "ZCANRAW"}

	setupCanary := func(t *testing.T, qii, slq string) *independentRig {
		t.Helper()
		db := orphanDBFixture(t, "core")
		orphanSetRepoMtime(t, db, "core", fixedNow.Add(-time.Hour))
		cfgCache := orphanConfigFixture(t, db, []string{"core"})
		cfgCache.Options.CacheDir = "/var/cache/" + configSecret
		cfgCache.Options.GPGDir = "/etc/" + configSecret + "/gnupg"
		cfgCache.Options.HookDir = "/etc/" + configSecret + "/hooks"
		cfgCache.Options.Extra["X-Canary"] = []string{configSecret}
		cfgCache.Repositories[0].Servers = []string{"https://user:" + configSecret + "@mirror.invalid/repo"}
		rig := independentNewRigAtDB(t, db, qii, slq, func(e *testEnv, cfg *pacmanconf.Config) {
			e.env["PSCKU_SECRET_CANARY"] = envSecret
			e.env["PSCKU_TOKEN_CANARY"] = "ZCANENV_SECRET_7B"
			e.deps.AppVersion = independentAppVersion
			e.deps.InvocationID = invocationID
			*cfg = *cfgCache
		})
		return rig
	}

	canaryQii := orphanQiiFixture(
		orphanQiiBlock(pkgExplicit, "1.0-1", "x86_64", orphanExplicitReason(), pkgRequired, pkgExplicit+"=1.0-1", pkgOptional+": "+optDescSecret+" [installed]", "None"),
		orphanQiiBlock(pkgRequired, "1.0-1", "x86_64", orphanDependencyReason(), "None", pkgRequired+"=1.0-1", "None", "None"),
		orphanQiiBlock(pkgOptional, "1.0-1", "x86_64", orphanDependencyReason(), "None", pkgOptional+"=1.0-1", "None", "None"),
		orphanQiiBlock(pkgForeign, "1.0-1", "x86_64", orphanDependencyReason(), "None", pkgForeign+"=1.0-1", "None", "None"),
		orphanQiiBlock(pkgKeep, "1.0-1", "x86_64", orphanDependencyReason(), "None", pkgKeep+"=1.0-1", "None", "None"),
		orphanQiiBlock(pkgTarget, "1.0-1", "x86_64", orphanDependencyReason(), "None", pkgTarget+"=1.0-1", "None", "None"),
	)
	canarySlq := orphanSlqFixture(pkgExplicit, pkgRequired, pkgOptional, pkgKeep, pkgTarget)

	t.Run("success real output and logs", func(t *testing.T) {
		clock := newMutateTestClock(fixedNow)
		rig := setupCanary(t, canaryQii, canarySlq)
		rig.e.deps.Now = clock.Now
		rig.e.elev.fn = func(ctx context.Context, req elevation.Request, streams elevation.Streams) (elevation.Result, error) {
			clock.Advance(120 * time.Millisecond)
			return elevation.Result{ExitCode: 0}, nil
		}
		before := independentTakeSnap(t, rig.e.root, rig.db)
		code, out, errOut := rig.e.run("--json", "--yes", "--include-foreign", "--include-optional", "--keep", pkgKeep, "remove", "--orphans")
		if code != 0 {
			t.Fatalf("exit=%d want 0 out=%q err=%q", code, out, errOut)
		}
		env := decodeEnvelope(t, out)
		data := env["data"].(map[string]any)
		removed := data["changes"].(map[string]any)["removed"].([]any)
		gotRemoved := make([]string, 0, len(removed))
		for _, raw := range removed {
			entry := raw.(map[string]any)
			if len(entry) != 3 {
				t.Fatalf("removed entry has unexpected fields: %v", entry)
			}
			gotRemoved = append(gotRemoved, entry["name"].(string))
		}
		wantRemoved := []string{pkgForeign, pkgOptional, pkgTarget}
		if len(gotRemoved) != len(wantRemoved) {
			t.Fatalf("removed = %v, want %v", gotRemoved, wantRemoved)
		}
		for i := range wantRemoved {
			if gotRemoved[i] != wantRemoved[i] {
				t.Fatalf("removed = %v, want %v", gotRemoved, wantRemoved)
			}
		}
		orphans := data["orphans"].(map[string]any)
		if keep := orphans["keep"].([]any); len(keep) != 1 || keep[0] != pkgKeep {
			t.Fatalf("orphans.keep = %v", keep)
		}
		allowed := map[string]bool{"name": true, "optional_of": true, "required_by": true, "keep": true, "targets": true}
		independentCollectTokens(env, "", allowed, pkgTokens, t, "envelope")
		if rig.e.elev.callCount() != 1 {
			t.Fatalf("elevation calls = %d, want 1", rig.e.elev.callCount())
		}
		ops := rig.e.elev.calls[0].Operands
		if len(ops) != 3 || ops[0] != pkgForeign || ops[1] != pkgOptional || ops[2] != pkgTarget {
			t.Fatalf("elevation operands = %v", ops)
		}
		if rig.sink.factoryCount() != 1 || rig.sink.auditText() != "" {
			t.Fatalf("logger factory=%d audit=%q", rig.sink.factoryCount(), rig.sink.auditText())
		}
		recs := rig.sink.records(t)
		independentAssertFinishRecords(t, recs, 3, "success", "", independentIntPtr(0), 120, "INFO", independentAppVersion, invocationID)
		logs := rig.sink.opText() + rig.sink.auditText()
		independentAssertNoTokens(t, "log", logs, pkgTokens...)
		independentAssertNoTokens(t, "log", logs, secretTokens...)
		if strings.Contains(logs, "ZCAN") {
			t.Fatalf("log leaked unexpected canary: %s", logs)
		}
		independentAssertNoTokens(t, "stdout/stderr", out+errOut, secretTokens...)
		if strings.Contains(out+errOut, optDescSecret) {
			t.Fatalf("optional description leaked: %q %q", out, errOut)
		}
		independentAssertNoLogArtifacts(t, rig.e)
		independentAssertTree(t, "privacy success", before)
	})

	t.Run("human dry-run output", func(t *testing.T) {
		rig := setupCanary(t, canaryQii, canarySlq)
		before := independentTakeSnap(t, rig.e.root, rig.db)
		code, out, errOut := rig.e.run("--dry-run", "--include-foreign", "--include-optional", "--keep", pkgKeep, "remove", "--orphans")
		if code != 0 {
			t.Fatalf("exit=%d want 0 out=%q err=%q", code, out, errOut)
		}
		if !strings.Contains(out, pkgForeign) || !strings.Contains(out, pkgTarget) {
			t.Fatalf("human preview missing expected bounded package names: %q", out)
		}
		if strings.Contains(out, optDescSecret) {
			t.Fatalf("human preview leaked optional description: %q", out)
		}
		independentAssertNoTokens(t, "human stdout/stderr", out+errOut, secretTokens...)
		if errOut == "" || !strings.Contains(errOut, "[remove.include_foreign]") || !strings.Contains(errOut, "[remove.include_optional]") {
			t.Fatalf("unexpected warnings stderr: %q", errOut)
		}
		independentAssertSilent(t, "privacy human dry-run", rig.e, rig.sink, before)
	})

	t.Run("raw runner output failure and config loader failure", func(t *testing.T) {
		t.Run("raw runner stderr", func(t *testing.T) {
			rig := setupCanary(t, canaryQii, canarySlq)
			rig.runner.fn = func(ctx context.Context, callIndex int, name string, args ...string) (pacman.Result, error) {
				return pacman.Result{ExitCode: 0, Stderr: rawSecret}, nil
			}
			before := independentTakeSnap(t, rig.e.root, rig.db)
			code, out, errOut := rig.e.run("--json", "--dry-run", "remove", "--orphans", "--include-foreign", "--include-optional", "--keep", pkgKeep)
			if code != 3 {
				t.Fatalf("exit=%d want 3 out=%q err=%q", code, out, errOut)
			}
			env := decodeEnvelope(t, out)
			if got := envelopeErrorCode(t, env); got != errs.CodeSourceUnavailable {
				t.Fatalf("code=%s", got)
			}
			details := envelopeErrorDetails(t, env)
			independentAssertNoTokens(t, "error output", out+errOut, append(secretTokens, pkgTokens...)...)
			independentAssertNoTokens(t, "error details", fmt.Sprint(details), secretTokens...)
			independentAssertNoTokens(t, "error details", fmt.Sprint(details), pkgTokens...)
			independentAssertSilent(t, "privacy raw runner failure", rig.e, rig.sink, before)
		})

		t.Run("config loader error", func(t *testing.T) {
			rig := setupCanary(t, canaryQii, canarySlq)
			rig.e.deps.LoadOrphanConfig = func() (*pacmanconf.Config, error) {
				return nil, errors.New("ZCANCONFIGLOAD_SECRET")
			}
			before := independentTakeSnap(t, rig.e.root, rig.db)
			code, out, errOut := rig.e.run("--json", "--dry-run", "remove", "--orphans")
			if code != 3 {
				t.Fatalf("exit=%d want 3 out=%q err=%q", code, out, errOut)
			}
			env := decodeEnvelope(t, out)
			if got := envelopeErrorCode(t, env); got != errs.CodeConfigUnreadable {
				t.Fatalf("code=%s", got)
			}
			independentAssertNoTokens(t, "config failure output", out+errOut, append(secretTokens, pkgTokens...)...)
			independentAssertNoTokens(t, "config failure output", out+errOut, "ZCANCONFIGLOAD_SECRET")
			independentAssertSilent(t, "privacy config failure", rig.e, rig.sink, before)
		})

		t.Run("malformed keep value", func(t *testing.T) {
			rig := setupCanary(t, canaryQii, canarySlq)
			before := independentTakeSnap(t, rig.e.root, rig.db)
			code, out, errOut := rig.e.run("--json", "--dry-run", "remove", "--orphans", "--keep="+pkgKeep+"/bad")
			if code != 2 {
				t.Fatalf("exit=%d want 2 out=%q err=%q", code, out, errOut)
			}
			env := decodeEnvelope(t, out)
			if got := envelopeErrorCode(t, env); got != errs.CodeUsageInvalidTarget {
				t.Fatalf("code=%s", got)
			}
			independentAssertNoTokens(t, "keep failure output", out+errOut, secretTokens...)
			independentAssertNoTokens(t, "keep failure output", out+errOut, "ZCANPKG5")
			independentAssertNoTokens(t, "keep failure details", fmt.Sprint(envelopeErrorDetails(t, env)), "ZCANPKG5")
			independentAssertSilent(t, "privacy malformed keep", rig.e, rig.sink, before)
		})

		t.Run("selection error", func(t *testing.T) {
			qii := orphanQiiFixture(
				orphanQiiBlock(pkgTarget, "1.0-1", "x86_64", "Unknown", "None", "None", "None", "None"),
			)
			rig := setupCanary(t, qii, orphanSlqFixture(pkgTarget))
			before := independentTakeSnap(t, rig.e.root, rig.db)
			code, out, errOut := rig.e.run("--json", "--dry-run", "remove", "--orphans")
			if code != 5 {
				t.Fatalf("exit=%d want 5 out=%q err=%q", code, out, errOut)
			}
			env := decodeEnvelope(t, out)
			if got := envelopeErrorCode(t, env); got != errs.CodePolicyRefused {
				t.Fatalf("code=%s", got)
			}
			independentAssertNoTokens(t, "selection failure output", out+errOut, append(secretTokens, pkgTokens...)...)
			independentAssertNoTokens(t, "selection failure details", fmt.Sprint(envelopeErrorDetails(t, env)), append(secretTokens, pkgTokens...)...)
			independentAssertSilent(t, "privacy selection failure", rig.e, rig.sink, before)
		})
	})

	t.Run("real no-op preserves privacy", func(t *testing.T) {
		noOpQii := orphanQiiFixture(
			orphanQiiBlock(pkgExplicit, "1.0-1", "x86_64", orphanExplicitReason(), pkgRequired, pkgExplicit+"=1.0-1", "None", "None"),
			orphanQiiBlock(pkgRequired, "1.0-1", "x86_64", orphanDependencyReason(), "None", pkgRequired+"=1.0-1", "None", "None"),
		)
		rig := setupCanary(t, noOpQii, orphanSlqFixture(pkgExplicit, pkgRequired))
		stdin := independentTrackingStdin(rig.e, "y\n")
		before := independentTakeSnap(t, rig.e.root, rig.db)
		code, out, errOut := rig.e.run("--json", "remove", "--orphans")
		if code != 0 {
			t.Fatalf("exit=%d want 0 out=%q err=%q", code, out, errOut)
		}
		env := decodeEnvelope(t, out)
		orphans := env["data"].(map[string]any)["orphans"].(map[string]any)
		if orphans["no_op"] != true {
			t.Fatalf("no-op output = %v", orphans)
		}
		allowed := map[string]bool{"name": true, "optional_of": true, "required_by": true, "keep": true, "targets": true}
		independentCollectTokens(env, "", allowed, pkgTokens, t, "noop envelope")
		independentAssertNoTokens(t, "noop stdout/stderr", out+errOut, secretTokens...)
		independentAssertSilent(t, "privacy no-op", rig.e, rig.sink, before)
		if stdin.readCount() != 0 || rig.runner.callCount() != 2 {
			t.Fatalf("no-op side effects: stdin=%d runner=%d", stdin.readCount(), rig.runner.callCount())
		}
	})
}

func TestIndependentOrphanLoggingConcurrentInvocations(t *testing.T) {
	const workers = 6
	type worker struct {
		e      *testEnv
		sink   *independentLogSink
		before independentTree
		argv   []string
		name   string
		legacy string
		code   int
		out    string
		errOut string
	}
	// newTestEnv uses t.Setenv; create all environments and fixtures on the
	// test goroutine before starting concurrent invocations.
	workersList := make([]*worker, 0, workers)
	for i := 0; i < workers; i++ {
		prefix := fmt.Sprintf("w%02d", i)
		appName := prefix + "root"
		libA := prefix + "liba"
		libB := prefix + "libb"
		keepName := prefix + "keep"
		e := orphanAppEnv(t)
		clock := newMutateTestClock(fixedNow)
		e.deps.Now = clock.Now
		e.deps.AppVersion = independentAppVersion
		e.deps.InvocationID = fmt.Sprintf("%032x", i+1)
		db := orphanDBFixture(t, "core")
		orphanSetRepoMtime(t, db, "core", fixedNow.Add(-time.Hour))
		cfg := orphanConfigFixture(t, db, []string{"core"})
		qii := orphanQiiFixture(
			orphanQiiBlock(appName, "1.0-1", "x86_64", orphanExplicitReason(), "None", appName+"=1.0-1", "None", "None"),
			orphanQiiBlock(libA, "1.0-1", "x86_64", orphanDependencyReason(), "None", libA+"=1.0-1", "None", "None"),
			orphanQiiBlock(libB, "1.0-1", "x86_64", orphanDependencyReason(), "None", libB+"=1.0-1", "None", "None"),
			orphanQiiBlock(keepName, "1.0-1", "x86_64", orphanDependencyReason(), "None", keepName+"=1.0-1", "None", "None"),
		)
		runner := newOrphanAppRunner(orphanSnapshotFixture{
			QiiStdout: qii,
			SlqStdout: orphanSlqFixture(appName, libA, libB, keepName),
		})
		installOrphanFixture(e, cfg, runner)
		sink := &independentLogSink{}
		sink.install(e)
		e.elev.fn = func(ctx context.Context, req elevation.Request, streams elevation.Streams) (elevation.Result, error) {
			clock.Advance(15 * time.Millisecond)
			return elevation.Result{ExitCode: 0}, nil
		}
		before := independentTakeSnap(t, e.root, db)
		e.stdout.Reset()
		e.stderr.Reset()
		workersList = append(workersList, &worker{
			e:      e,
			sink:   sink,
			before: before,
			argv:   []string{"--json", "--yes", "--keep", keepName, "remove", "--orphans"},
			name:   libA,
			legacy: libB,
		})
	}

	var wg sync.WaitGroup
	for _, w := range workersList {
		w := w
		wg.Add(1)
		go func() {
			defer wg.Done()
			a := New(w.e.deps)
			w.code = a.Run(context.Background(), w.argv)
			w.out = w.e.stdout.String()
			w.errOut = w.e.stderr.String()
		}()
	}
	wg.Wait()

	for i, w := range workersList {
		t.Run(fmt.Sprintf("worker-%d", i), func(t *testing.T) {
			if w.code != 0 {
				t.Fatalf("exit=%d want 0 out=%q err=%q", w.code, w.out, w.errOut)
			}
			env := decodeEnvelope(t, w.out)
			removed := env["data"].(map[string]any)["changes"].(map[string]any)["removed"].([]any)
			if len(removed) != 2 ||
				removed[0].(map[string]any)["name"] != w.name ||
				removed[1].(map[string]any)["name"] != w.legacy {
				t.Fatalf("removed = %v, want [%s %s]", removed, w.name, w.legacy)
			}
			if w.sink.factoryCount() != 1 {
				t.Fatalf("logger factory calls = %d, want 1", w.sink.factoryCount())
			}
			if w.sink.auditText() != "" {
				t.Fatalf("audit sink received records: %q", w.sink.auditText())
			}
			recs := w.sink.records(t)
			independentAssertFinishRecords(t, recs, 2, "success", "", independentIntPtr(0), 15, "INFO", independentAppVersion, fmt.Sprintf("%032x", i+1))
			logs := w.sink.opText() + w.sink.auditText()
			for _, forbidden := range []string{w.name, w.legacy, "target_names"} {
				if strings.Contains(logs, forbidden) {
					t.Fatalf("concurrent worker log leaked %q: %s", forbidden, logs)
				}
			}
			for j, other := range workersList {
				if j == i {
					continue
				}
				if strings.Contains(w.out+w.errOut, other.name) || strings.Contains(w.out+w.errOut, other.legacy) {
					t.Fatalf("worker %d output contains worker %d package name", i, j)
				}
			}
			independentAssertNoLogArtifacts(t, w.e)
			independentAssertTree(t, "concurrent worker", w.before)
		})
	}
}
