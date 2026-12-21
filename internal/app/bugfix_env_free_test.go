package app

import (
	"strings"
	"testing"
)

// bugfixEnvFreeInstrument wraps e.deps.LookupEnv with a recorder so tests can
// prove pure parse/usage and help/version paths perform no environment lookups.
func bugfixEnvFreeInstrument(e *testEnv) *[]string {
	calls := []string{}
	baseLookup := e.deps.LookupEnv
	e.deps.LookupEnv = func(key string) (string, bool) {
		calls = append(calls, key)
		return baseLookup(key)
	}
	return &calls
}

func bugfixEnvFreeRun(t *testing.T, argv []string, ttyOn bool, colorEnv bool) ([]string, int, string, string) {
	t.Helper()
	e := newTestEnv(t)
	if ttyOn {
		e.enableTTY()
	}
	if colorEnv {
		// Would normally enable auto color on a TTY if the environment were
		// consulted; env-free emission must not consult it.
		e.env["NO_COLOR"] = ""
		e.env["TERM"] = "xterm-256color"
	}
	calls := bugfixEnvFreeInstrument(e)
	code, out, errOut := e.run(argv...)
	return *calls, code, out, errOut
}

func bugfixEnvFreeControl(t *testing.T, argv []string, ttyOn bool, colorEnv bool) (int, string, string) {
	t.Helper()
	e := newTestEnv(t)
	if ttyOn {
		e.enableTTY()
	}
	if colorEnv {
		e.env["NO_COLOR"] = ""
		e.env["TERM"] = "xterm-256color"
	}
	return e.run(argv...)
}

func bugfixEnvFreeRequireZero(t *testing.T, label string, calls []string) {
	t.Helper()
	if len(calls) != 0 {
		t.Fatalf("%s performed %d LookupEnv calls (%v), want 0", label, len(calls), calls)
	}
}

func bugfixEnvFreeSameResult(t *testing.T, label string, argv []string, ttyOn, colorEnv bool, wantExit int, gotOut, gotErr string) {
	t.Helper()
	ctrlCode, ctrlOut, ctrlErr := bugfixEnvFreeControl(t, argv, ttyOn, colorEnv)
	if gotOut != ctrlOut || gotErr != ctrlErr || wantExit != ctrlCode {
		t.Fatalf("%s output/exit changed: got exit=%d out=%q err=%q; control exit=%d out=%q err=%q",
			label, wantExit, gotOut, gotErr, ctrlCode, ctrlOut, ctrlErr)
	}
}

func TestBugfixPureUsageErrorsAreEnvFree(t *testing.T) {
	cases := []struct {
		name     string
		argv     []string
		wantCode string
	}{
		{"remove unknown flag", []string{"remove", "--orphans", "--bogus"}, "usage.unknown_flag"},
		{"remove repeated orphans conflict", []string{"remove", "--orphans", "--orphans"}, "usage.conflict"},
		{"remove repeated include conflict", []string{"remove", "--include-foreign", "--include-foreign"}, "usage.conflict"},
		{"remove quiet verbose conflict", []string{"--quiet", "--verbose", "remove", "--orphans", "--dry-run"}, "usage.conflict"},
		{"logs unknown command parse", []string{"logs", "bogus"}, "usage.unknown_command"},
		{"logs unknown flag", []string{"logs", "status", "--bogus"}, "usage.unknown_flag"},
		{"logs unsupported flag", []string{"logs", "purge", "--yes"}, "usage.unsupported_flag"},
		{"version operand refusal", []string{"version", "extra"}, "usage.invalid_argument"},
	}
	for _, tc := range cases {
		for _, ttyOn := range []bool{true, false} {
			for _, jsonMode := range []bool{false, true} {
				ttyLabel := "non-tty"
				if ttyOn {
					ttyLabel = "tty"
				}
				modeLabel := "human"
				if jsonMode {
					modeLabel = "json"
				}
				label := tc.name + "/" + ttyLabel + "/" + modeLabel
				t.Run(label, func(t *testing.T) {
					argv := append([]string(nil), tc.argv...)
					if jsonMode {
						argv = append([]string{"--json"}, argv...)
					}
					calls, code, out, errOut := bugfixEnvFreeRun(t, argv, ttyOn, false)
					bugfixEnvFreeRequireZero(t, label, calls)
					if code != 2 {
						t.Fatalf("%s exit=%d want 2 out=%q err=%q", label, code, out, errOut)
					}
					bugfixEnvFreeSameResult(t, label, argv, ttyOn, false, code, out, errOut)
					if jsonMode {
						env := decodeEnvelope(t, out)
						if got := envelopeErrorCode(t, env); got != tc.wantCode {
							t.Fatalf("%s error code=%q want %q (env=%v)", label, got, tc.wantCode, env)
						}
						return
					}
					if out != "" {
						t.Fatalf("%s human failure stdout=%q want empty", label, out)
					}
					if strings.Contains(errOut, "\x1b[") {
						t.Fatalf("%s env-free auto output unexpectedly colored: %q", label, errOut)
					}
					if !strings.Contains(errOut, "["+tc.wantCode+"]") {
						t.Fatalf("%s stderr=%q missing [%s]", label, errOut, tc.wantCode)
					}
				})
			}
		}
	}
}

func TestBugfixHelpVersionAreEnvFree(t *testing.T) {
	cases := []struct {
		name          string
		argv          []string
		wantJSONCmd   string
		wantHelpTopic string
	}{
		{"remove help flag", []string{"remove", "--help"}, "help", "remove"},
		{"help remove", []string{"help", "remove"}, "help", "remove"},
		{"remove help wins over unknown flag", []string{"remove", "--orphans", "--help", "--bogus"}, "help", "remove"},
		{"root help flag", []string{"--help"}, "help", "pscku"},
		{"root version flag", []string{"--version"}, "version", ""},
		{"version command", []string{"version"}, "version", ""},
		{"version with orphan flag", []string{"version", "--orphans"}, "version", ""},
	}
	for _, tc := range cases {
		for _, ttyOn := range []bool{true, false} {
			for _, jsonMode := range []bool{false, true} {
				ttyLabel := "non-tty"
				if ttyOn {
					ttyLabel = "tty"
				}
				modeLabel := "human"
				if jsonMode {
					modeLabel = "json"
				}
				label := tc.name + "/" + ttyLabel + "/" + modeLabel
				t.Run(label, func(t *testing.T) {
					argv := append([]string(nil), tc.argv...)
					if jsonMode {
						argv = append([]string{"--json"}, argv...)
					}
					calls, code, out, errOut := bugfixEnvFreeRun(t, argv, ttyOn, false)
					bugfixEnvFreeRequireZero(t, label, calls)
					if code != 0 || errOut != "" {
						t.Fatalf("%s exit=%d out=%q err=%q want exit 0 stderr empty", label, code, out, errOut)
					}
					bugfixEnvFreeSameResult(t, label, argv, ttyOn, false, code, out, errOut)
					if jsonMode {
						env := decodeEnvelope(t, out)
						if env["ok"] != true || env["command"] != tc.wantJSONCmd {
							t.Fatalf("%s envelope=%v want ok=true command=%q", label, env, tc.wantJSONCmd)
						}
						if tc.wantJSONCmd == "help" {
							data, ok := env["data"].(map[string]any)
							if !ok || data["topic"] != tc.wantHelpTopic {
								t.Fatalf("%s help data=%v want topic=%q", label, env["data"], tc.wantHelpTopic)
							}
						} else {
							data, ok := env["data"].(map[string]any)
							if !ok || data["name"] != "pscku" || data["version"] == "" {
								t.Fatalf("%s version data=%v", label, env["data"])
							}
						}
						return
					}
					if out == "" {
						t.Fatalf("%s human output empty", label)
					}
					if tc.wantJSONCmd == "help" && !strings.Contains(out, "Usage:") {
						t.Fatalf("%s help output missing Usage: %q", label, out)
					}
					if tc.wantJSONCmd == "version" && !strings.Contains(out, "pscku") {
						t.Fatalf("%s version output missing pscku: %q", label, out)
					}
				})
			}
		}
	}
}

func TestBugfixEnvFreeColorPrecedence(t *testing.T) {
	// Default auto color with TTY and color-capable environment stays env-free
	// and fails safe to plain output.
	calls, code, out, errOut := bugfixEnvFreeRun(t, []string{"remove", "--orphans", "--bogus"}, true, true)
	bugfixEnvFreeRequireZero(t, "color-capable auto parse error", calls)
	if code != 2 || out != "" || !strings.Contains(errOut, "[usage.unknown_flag]") {
		t.Fatalf("auto parse error exit=%d out=%q err=%q", code, out, errOut)
	}
	if strings.Contains(errOut, "\x1b[") {
		t.Fatalf("env-free auto parse error unexpectedly colored: %q", errOut)
	}
	bugfixEnvFreeSameResult(t, "color-capable auto parse error", []string{"remove", "--orphans", "--bogus"}, true, true, code, out, errOut)

	// Explicit --color=always still colors without consulting env.
	calls, code, out, errOut = bugfixEnvFreeRun(t, []string{"--color=always", "remove", "--orphans", "--bogus"}, true, true)
	bugfixEnvFreeRequireZero(t, "explicit always parse error", calls)
	if code != 2 || out != "" || !strings.Contains(errOut, "\x1b[31merror\x1b[0m") || !strings.Contains(errOut, "[usage.unknown_flag]") {
		t.Fatalf("always parse error exit=%d out=%q err=%q", code, out, errOut)
	}
	bugfixEnvFreeSameResult(t, "explicit always parse error", []string{"--color=always", "remove", "--orphans", "--bogus"}, true, true, code, out, errOut)

	// Help/version stay env-free in color-capable TTY environments too.
	for _, argv := range [][]string{
		{"remove", "--help"},
		{"help", "remove"},
		{"--version"},
		{"version"},
	} {
		calls, code, out, errOut := bugfixEnvFreeRun(t, argv, true, true)
		bugfixEnvFreeRequireZero(t, strings.Join(argv, " "), calls)
		if code != 0 || out == "" || errOut != "" {
			t.Fatalf("%v exit=%d out=%q err=%q", argv, code, out, errOut)
		}
		bugfixEnvFreeSameResult(t, strings.Join(argv, " "), argv, true, true, code, out, errOut)
	}
}

func TestBugfixNormalOperationalCommandsStillConsultEnv(t *testing.T) {
	e := newTestEnv(t)
	e.enableTTY()
	calls := bugfixEnvFreeInstrument(e)
	_, _, _ = e.run("logs", "status")
	seen := map[string]bool{}
	for _, key := range *calls {
		seen[key] = true
	}
	if len(*calls) == 0 || !(seen["HOME"] || seen["XDG_CONFIG_HOME"] || seen["XDG_STATE_HOME"] || seen["XDG_CACHE_HOME"]) {
		t.Fatalf("operational logs status performed LookupEnv calls=%v, want path resolution lookups", *calls)
	}
	if !seen["NO_COLOR"] || !seen["TERM"] {
		t.Fatalf("operational logs status LookupEnv calls=%v, want presentation color lookups preserved", *calls)
	}
}
