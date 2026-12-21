package app

import (
	"strings"
	"testing"

	"pscku/internal/errs"
	"pscku/internal/pacmanconf"
)

func TestBugfixKeepUnicodeControlClassification(t *testing.T) {
	cases := []struct {
		name           string
		extra          []string
		wantCode       string
		wantDetails    map[string]any
		wantLoaderCall int
	}{
		{
			name:           "C1 control U+0085",
			extra:          []string{"--keep=keep\u0085secret"},
			wantCode:       errs.CodeUsageInvalidArgument,
			wantDetails:    map[string]any{"option": "--keep", "value_index": float64(1)},
			wantLoaderCall: 1,
		},
		{
			name:           "format control U+202E",
			extra:          []string{"--keep=keep\u202esecret"},
			wantCode:       errs.CodeUsageInvalidArgument,
			wantDetails:    map[string]any{"option": "--keep", "value_index": float64(1)},
			wantLoaderCall: 1,
		},
		{
			name:           "format control U+061C",
			extra:          []string{"--keep=keep\u061csecret"},
			wantCode:       errs.CodeUsageInvalidArgument,
			wantDetails:    map[string]any{"option": "--keep", "value_index": float64(1)},
			wantLoaderCall: 1,
		},
		{
			name:           "invalid UTF-8 byte",
			extra:          []string{"--keep=keep\xffsecret"},
			wantCode:       errs.CodeUsageInvalidArgument,
			wantDetails:    map[string]any{"option": "--keep", "value_index": float64(1)},
			wantLoaderCall: 1,
		},
		{
			name:           "invalid UTF-8 truncated sequence",
			extra:          []string{"--keep=keep\xc3secret"},
			wantCode:       errs.CodeUsageInvalidArgument,
			wantDetails:    map[string]any{"option": "--keep", "value_index": float64(1)},
			wantLoaderCall: 1,
		},
		{
			name:           "NUL control",
			extra:          []string{"--keep=keep\x00secret"},
			wantCode:       errs.CodeUsageInvalidArgument,
			wantDetails:    map[string]any{"option": "--keep", "argument_index": float64(5)},
			wantLoaderCall: 0,
		},
		{
			name:           "ASCII tab control",
			extra:          []string{"--keep=keep\tsecret"},
			wantCode:       errs.CodeUsageInvalidArgument,
			wantDetails:    map[string]any{"option": "--keep", "argument_index": float64(5)},
			wantLoaderCall: 0,
		},
		{
			name:           "ASCII DEL control",
			extra:          []string{"--keep=keep\x7fsecret"},
			wantCode:       errs.CodeUsageInvalidArgument,
			wantDetails:    map[string]any{"option": "--keep", "argument_index": float64(5)},
			wantLoaderCall: 0,
		},
		{
			name:           "ordinary malformed leading dash",
			extra:          []string{"--keep=-secret"},
			wantCode:       errs.CodeUsageInvalidTarget,
			wantDetails:    map[string]any{"option": "--keep", "value_index": float64(1)},
			wantLoaderCall: 1,
		},
		{
			name:           "ordinary malformed leading dot",
			extra:          []string{"--keep=.secret"},
			wantCode:       errs.CodeUsageInvalidTarget,
			wantDetails:    map[string]any{"option": "--keep", "value_index": float64(1)},
			wantLoaderCall: 1,
		},
		{
			name:           "ordinary malformed slash",
			extra:          []string{"--keep=bad/name"},
			wantCode:       errs.CodeUsageInvalidTarget,
			wantDetails:    map[string]any{"option": "--keep", "value_index": float64(1)},
			wantLoaderCall: 1,
		},
		{
			name:           "ordinary malformed space",
			extra:          []string{"--keep=bad name"},
			wantCode:       errs.CodeUsageInvalidTarget,
			wantDetails:    map[string]any{"option": "--keep", "value_index": float64(1)},
			wantLoaderCall: 1,
		},
		{
			name:           "ordinary malformed non-ASCII letter",
			extra:          []string{"--keep=p\u00e4ckage"},
			wantCode:       errs.CodeUsageInvalidTarget,
			wantDetails:    map[string]any{"option": "--keep", "value_index": float64(1)},
			wantLoaderCall: 1,
		},
		{
			name:           "ordinary malformed oversize",
			extra:          []string{"--keep=" + strings.Repeat("a", 256)},
			wantCode:       errs.CodeUsageInvalidTarget,
			wantDetails:    map[string]any{"option": "--keep", "value_index": float64(1)},
			wantLoaderCall: 1,
		},
		{
			name:           "control value index after valid occurrence",
			extra:          []string{"--keep=ok", "--keep=ok\u0085secret"},
			wantCode:       errs.CodeUsageInvalidArgument,
			wantDetails:    map[string]any{"option": "--keep", "value_index": float64(2)},
			wantLoaderCall: 1,
		},
		{
			name:           "malformed target index after valid duplicate",
			extra:          []string{"--keep=dup", "--keep=bad/name", "--keep=dup"},
			wantCode:       errs.CodeUsageInvalidTarget,
			wantDetails:    map[string]any{"option": "--keep", "value_index": float64(2)},
			wantLoaderCall: 1,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			e := orphanAppEnv(t)
			_, cfg, runner := orphanStandardFixture(t)
			loaderCalls := 0
			e.deps.LoadOrphanConfig = func() (*pacmanconf.Config, error) {
				loaderCalls++
				return cfg, nil
			}
			e.deps.OrphanRunner = runner
			stdin := newOrphanTrackingReader("y\n")
			e.deps.Stdin = stdin
			sink := &orphanLogSink{}
			sink.install(e)
			before := snapshotTree(t, e.root)

			argv := []string{"--json", "--dry-run", "remove", "--orphans"}
			argv = append(argv, tc.extra...)
			code, out, errOut := e.run(argv...)

			if code != errs.ExitUsage {
				t.Fatalf("exit=%d want %d out=%q err=%q", code, errs.ExitUsage, out, errOut)
			}
			env := decodeEnvelope(t, out)
			if got := envelopeErrorCode(t, env); got != tc.wantCode {
				t.Fatalf("code=%q want %q details=%v", got, tc.wantCode, envelopeErrorDetails(t, env))
			}
			orphanDetailsEqual(t, envelopeErrorDetails(t, env), tc.wantDetails)
			if loaderCalls != tc.wantLoaderCall {
				t.Fatalf("strict config loader calls=%d want %d", loaderCalls, tc.wantLoaderCall)
			}
			if runner.callCount() != 0 {
				t.Fatalf("orphan runner calls=%d want 0", runner.callCount())
			}
			if e.elev.callCount() != 0 {
				t.Fatalf("elevation calls=%d want 0", e.elev.callCount())
			}
			if sink.factoryCount() != 0 {
				t.Fatalf("logger factory calls=%d want 0", sink.factoryCount())
			}
			if stdin.readCount() != 0 {
				t.Fatalf("stdin reads=%d want 0", stdin.readCount())
			}
			assertTreeUnchanged(t, "keep validation", before, snapshotTree(t, e.root))
			if strings.Contains(out+errOut, "secret") {
				t.Fatalf("raw keep value leaked: out=%q err=%q", out, errOut)
			}
		})
	}
}
