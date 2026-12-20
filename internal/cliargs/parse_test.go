package cliargs

import (
	"strings"
	"testing"
)

const (
	sha40      = "0123456789abcdef0123456789abcdef01234567"
	sha64      = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	planDigest = "sha256:ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"
	fp40       = "0123456789ABCDEF0123456789ABCDEF01234567"
	fp64       = "abcdefabcdefabcdefabcdefabcdefabcdefabcdefabcdefabcdefabcdefabcd"
)

func parseMustOK(t *testing.T, argv []string) *Result {
	t.Helper()
	res, err := Parse(argv)
	if err != nil {
		t.Fatalf("Parse(%q) unexpected error: code=%s msg=%s hint=%s", argv, err.Code, err.Message, err.Hint)
	}
	if res == nil {
		t.Fatalf("Parse(%q) returned nil result", argv)
	}
	return res
}

func parseMustErr(t *testing.T, argv []string, wantCode string, wantExit int) (*Result, *Error) {
	t.Helper()
	res, err := Parse(argv)
	if err == nil {
		t.Fatalf("Parse(%q) expected error %s, got success outcome=%s command=%s", argv, wantCode, res.Outcome, res.Command)
	}
	if res == nil {
		t.Fatalf("Parse(%q) returned nil result on error", argv)
	}
	if err.Code != wantCode {
		t.Fatalf("Parse(%q) code = %q, want %q (message=%q hint=%q)", argv, err.Code, wantCode, err.Message, err.Hint)
	}
	if err.ExitCode != wantExit {
		t.Fatalf("Parse(%q) exit = %d, want %d", argv, err.ExitCode, wantExit)
	}
	if err.Message == "" {
		t.Fatalf("Parse(%q) error message is empty", argv)
	}
	if err.Details == nil {
		t.Fatalf("Parse(%q) error details is nil", argv)
	}
	return res, err
}

func equalStrings(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func TestParseCommandsPlacementAndTerminator(t *testing.T) {
	tests := []struct {
		name         string
		argv         []string
		wantCommand  string
		wantPath     []string
		wantOperands []string
		wantTerm     bool
		wantJSON     bool
		wantIsGroup  bool
	}{
		{
			name:         "simple search operands",
			argv:         []string{"search", "foo", "bar"},
			wantCommand:  "search",
			wantPath:     []string{"search"},
			wantOperands: []string{"foo", "bar"},
		},
		{
			name:         "option before command",
			argv:         []string{"--json", "search", "foo"},
			wantCommand:  "search",
			wantPath:     []string{"search"},
			wantOperands: []string{"foo"},
			wantJSON:     true,
		},
		{
			name:         "option between command and operand",
			argv:         []string{"search", "--json", "foo"},
			wantCommand:  "search",
			wantPath:     []string{"search"},
			wantOperands: []string{"foo"},
			wantJSON:     true,
		},
		{
			name:         "option after operand",
			argv:         []string{"search", "foo", "--json"},
			wantCommand:  "search",
			wantPath:     []string{"search"},
			wantOperands: []string{"foo"},
			wantJSON:     true,
		},
		{
			name:        "group option between group and subcommand",
			argv:        []string{"source", "--json", "list"},
			wantCommand: "source.list",
			wantPath:    []string{"source", "list"},
			wantJSON:    true,
		},
		{
			name:         "group options after subcommand",
			argv:         []string{"aur", "build", "pkg", "--commit", sha40, "--allow-network"},
			wantCommand:  "aur.build",
			wantPath:     []string{"aur", "build"},
			wantOperands: []string{"pkg"},
		},
		{
			name:         "mutating options before command",
			argv:         []string{"--dry-run", "install", "foo"},
			wantCommand:  "install",
			wantPath:     []string{"install"},
			wantOperands: []string{"foo"},
		},
		{
			name:         "terminator before command still selects command",
			argv:         []string{"--", "search", "foo"},
			wantCommand:  "search",
			wantPath:     []string{"search"},
			wantOperands: []string{"foo"},
			wantTerm:     true,
		},
		{
			name:        "terminator before group subcommand",
			argv:        []string{"source", "--", "list"},
			wantCommand: "source.list",
			wantPath:    []string{"source", "list"},
			wantTerm:    true,
		},
		{
			name:         "options after terminator are operands",
			argv:         []string{"search", "--", "-term", "--json"},
			wantCommand:  "search",
			wantPath:     []string{"search"},
			wantOperands: []string{"-term", "--json"},
			wantTerm:     true,
		},
		{
			name:         "json before terminator applies while after is operand",
			argv:         []string{"search", "--json", "--", "--json"},
			wantCommand:  "search",
			wantPath:     []string{"search"},
			wantOperands: []string{"--json"},
			wantTerm:     true,
			wantJSON:     true,
		},
		{
			name:        "terminator only after command",
			argv:        []string{"list", "--"},
			wantCommand: "list",
			wantPath:    []string{"list"},
			wantTerm:    true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			res := parseMustOK(t, tt.argv)
			if res.Outcome != OutcomeExecute {
				t.Fatalf("outcome = %q, want execute", res.Outcome)
			}
			if res.Command != tt.wantCommand {
				t.Fatalf("command = %q, want %q", res.Command, tt.wantCommand)
			}
			if !equalStrings(res.CommandPath, tt.wantPath) {
				t.Fatalf("path = %q, want %q", res.CommandPath, tt.wantPath)
			}
			if !equalStrings(res.Operands, tt.wantOperands) {
				t.Fatalf("operands = %q, want %q", res.Operands, tt.wantOperands)
			}
			if res.Terminated != tt.wantTerm {
				t.Fatalf("terminated = %v, want %v", res.Terminated, tt.wantTerm)
			}
			if res.Options.JSON != tt.wantJSON {
				t.Fatalf("JSON = %v, want %v", res.Options.JSON, tt.wantJSON)
			}
			if res.Bare {
				t.Fatal("Bare should be false")
			}
		})
	}
}

func TestParseValueOptionsAndDefaults(t *testing.T) {
	t.Run("search common option values", func(t *testing.T) {
		res := parseMustOK(t, []string{
			"search",
			"--color", "always",
			"--profile=work_1",
			"--config", "relative/config.json",
			"--root", "/mnt/target",
			"--offline",
			"--source", "external",
			"--no-input",
			"--quiet",
			"foo",
		})
		o := res.Options
		if !o.ColorSet || o.Color != "always" {
			t.Fatalf("color = %q set=%v", o.Color, o.ColorSet)
		}
		if !o.ProfileSet || o.Profile != "work_1" {
			t.Fatalf("profile = %q set=%v", o.Profile, o.ProfileSet)
		}
		if !o.ConfigSet || o.Config != "relative/config.json" {
			t.Fatalf("config = %q set=%v", o.Config, o.ConfigSet)
		}
		if !o.RootSet || o.Root != "/mnt/target" {
			t.Fatalf("root = %q set=%v", o.Root, o.RootSet)
		}
		if !o.Offline || !o.NoInput || !o.Quiet || o.Verbose {
			t.Fatalf("boolean options parsed incorrectly: %+v", o)
		}
		if !o.SourceSet || o.Source != "external" {
			t.Fatalf("source = %q set=%v", o.Source, o.SourceSet)
		}
		if o.EffectiveColor() != "always" || o.EffectiveSource() != "external" || o.EffectiveKind() != "manifest" {
			t.Fatalf("effective values wrong: color=%q source=%q kind=%q", o.EffectiveColor(), o.EffectiveSource(), o.EffectiveKind())
		}
		if !equalStrings(res.Operands, []string{"foo"}) {
			t.Fatalf("operands = %q", res.Operands)
		}
	})

	t.Run("defaults when unset", func(t *testing.T) {
		res := parseMustOK(t, []string{"info", "pkg"})
		o := res.Options
		if o.ColorSet || o.SourceSet || o.KindSet {
			t.Fatalf("set flags should be false: %+v", o)
		}
		if o.EffectiveColor() != "auto" || o.EffectiveSource() != "auto" || o.EffectiveKind() != "manifest" {
			t.Fatalf("defaults wrong: color=%q source=%q kind=%q", o.EffectiveColor(), o.EffectiveSource(), o.EffectiveKind())
		}
	})

	t.Run("source add repeatable options and normalization", func(t *testing.T) {
		res := parseMustOK(t, []string{
			"--json",
			"source", "add", "example", "https://example.invalid/manifest.json",
			"--kind", "manifest",
			"--fingerprint", strings.ToLower(fp40),
			"--fingerprint=" + strings.ToLower(fp64),
			"--allowed-origin", "https://Example.invalid:443",
			"--allowed-origin=https://[::1]:8443",
			"--key-file", "/tmp/example-public-key.asc",
			"--key-file=keys/other-public-key.asc",
		})
		o := res.Options
		if !o.KindSet || o.Kind != "manifest" {
			t.Fatalf("kind = %q set=%v", o.Kind, o.KindSet)
		}
		wantFP := []string{fp40, strings.ToUpper(fp64)}
		if !equalStrings(o.Fingerprints, wantFP) {
			t.Fatalf("fingerprints = %q, want %q", o.Fingerprints, wantFP)
		}
		wantOrigins := []string{"https://Example.invalid:443", "https://[::1]:8443"}
		if !equalStrings(o.AllowedOrigins, wantOrigins) {
			t.Fatalf("origins = %q, want %q", o.AllowedOrigins, wantOrigins)
		}
		wantKeyFiles := []string{"/tmp/example-public-key.asc", "keys/other-public-key.asc"}
		if !equalStrings(o.KeyFiles, wantKeyFiles) {
			t.Fatalf("key files = %q, want %q", o.KeyFiles, wantKeyFiles)
		}
		if !o.JSON {
			t.Fatal("JSON should be true")
		}
	})

	t.Run("mutation options", func(t *testing.T) {
		res := parseMustOK(t, []string{
			"install", "foo",
			"--dry-run", "--yes",
			"--plan-digest=" + planDigest,
			"--offline", "--root=/mnt/target",
		})
		o := res.Options
		if !o.DryRun || !o.Yes || !o.DigestSet || o.PlanDigest != planDigest || !o.Offline || !o.RootSet || o.Root != "/mnt/target" {
			t.Fatalf("mutation options wrong: %+v", o)
		}
	})

	t.Run("repair pair and AUR options", func(t *testing.T) {
		res := parseMustOK(t, []string{
			"repair",
			"--acknowledge-operation=op-abc_1.2",
			"--resolution", "partial-accepted",
		})
		o := res.Options
		if !o.AcknowledgeSet || o.AcknowledgeOperation != "op-abc_1.2" || !o.ResolutionSet || o.Resolution != "partial-accepted" {
			t.Fatalf("repair options wrong: %+v", o)
		}

		res = parseMustOK(t, []string{"aur", "build", "pkg", "--commit=" + sha64, "--allow-network"})
		o = res.Options
		if !o.CommitSet || o.Commit != sha64 || !o.AllowNetwork {
			t.Fatalf("aur build options wrong: %+v", o)
		}

		res = parseMustOK(t, []string{"repair", "--checkpoint", "--quarantine", "--release-pins", "--cache-maintenance"})
		o = res.Options
		if !o.Checkpoint || !o.Quarantine || !o.ReleasePins || !o.CacheMaintenance {
			t.Fatalf("repair actions wrong: %+v", o)
		}
	})
}

func TestLeadingDashRuleAndBooleanRejection(t *testing.T) {
	t.Run("separate form rejects leading dash", func(t *testing.T) {
		cases := []struct {
			name string
			argv []string
			code string
		}{
			{"config path", []string{"search", "--config", "-x"}, CodeMissingArgument},
			{"root path", []string{"search", "--root", "-x"}, CodeMissingArgument},
			{"source value", []string{"search", "--source", "-x"}, CodeMissingArgument},
			{"plan digest", []string{"install", "--plan-digest", "-x"}, CodeMissingArgument},
			{"key file lone dash", []string{"source", "add", "id", "loc", "--key-file", "-", "--fingerprint", fp40}, CodeMissingArgument},
			{"option at end", []string{"search", "--config"}, CodeMissingArgument},
			{"next token is an option", []string{"search", "--config", "--json", "foo"}, CodeMissingArgument},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				res, err := parseMustErr(t, tc.argv, tc.code, ExitUsage)
				if tc.name == "next token is an option" {
					if !res.Options.JSON || !err.JSON {
						t.Fatalf("pre-scan JSON should still be true: res=%v err=%v", res.Options.JSON, err.JSON)
					}
				}
			})
		}
	})

	t.Run("equals form rejects leading dash where option forbids it", func(t *testing.T) {
		fpArg := []string{"source", "add", "id", "loc", "--fingerprint", fp40}
		cases := []struct {
			name string
			argv []string
		}{
			{"config", []string{"search", "--config=-x"}},
			{"root", []string{"search", "--root=-x"}},
			{"plan digest", []string{"install", "--plan-digest=-x"}},
			{"key file", append([]string{"--key-file=-x"}, fpArg...)},
			{"source enum", []string{"search", "--source=-x"}},
			{"color enum", []string{"search", "--color=-x"}},
			{"profile regex", []string{"search", "--profile=-x"}},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				parseMustErr(t, tc.argv, CodeInvalidArgument, ExitUsage)
			})
		}
	})

	t.Run("empty values rejected", func(t *testing.T) {
		specs := []string{"--color", "--config", "--profile", "--root", "--plan-digest", "--source", "--kind", "--fingerprint", "--allowed-origin", "--key-file", "--commit", "--acknowledge-operation", "--resolution"}
		for _, opt := range specs {
			argv := []string{"source", "add", "id", "loc", opt + "="}
			if opt != "--kind" && opt != "--fingerprint" && opt != "--allowed-origin" && opt != "--key-file" {
				argv = []string{"search", opt + "="}
			}
			t.Run(opt, func(t *testing.T) {
				parseMustErr(t, argv, CodeInvalidArgument, ExitUsage)
			})
		}
	})

	t.Run("all boolean flags reject equals value", func(t *testing.T) {
		for _, spec := range AllOptions() {
			if spec.Arity != OptionFlag {
				continue
			}
			t.Run(spec.Name, func(t *testing.T) {
				parseMustErr(t, []string{spec.Name + "=true"}, CodeInvalidArgument, ExitUsage)
			})
		}
		parseMustErr(t, []string{"-h=true"}, CodeInvalidArgument, ExitUsage)
	})
}

func TestRepeatedAndConflictingOptions(t *testing.T) {
	conflicts := []struct {
		name string
		argv []string
	}{
		{"repeated json", []string{"list", "--json", "--json"}},
		{"repeated value", []string{"list", "--color", "always", "--color", "never"}},
		{"repeated config", []string{"list", "--config", "a.json", "--config=b.json"}},
		{"repeated source", []string{"search", "foo", "--source", "official", "--source", "official"}},
		{"repeated boolean dry run", []string{"install", "foo", "--dry-run", "--dry-run"}},
		{"config and no-config", []string{"--config", "a.json", "--no-config", "list"}},
		{"profile and no-config", []string{"--profile", "work", "--no-config", "list"}},
		{"quiet and verbose", []string{"--quiet", "--verbose", "list"}},
		{"no-color and color always", []string{"--no-color", "--color=always", "list"}},
		{"color always and no-color", []string{"--color", "always", "--no-color", "list"}},
	}
	for _, tc := range conflicts {
		t.Run(tc.name, func(t *testing.T) {
			parseMustErr(t, tc.argv, CodeConflict, ExitUsage)
		})
	}

	allowed := [][]string{
		{"install", "foo", "--dry-run", "--yes"},
		{"install", "foo", "--dry-run", "--plan-digest", planDigest},
		{"install", "foo", "--yes", "--no-input"},
		{"search", "foo", "--json", "--color=always"},
		{"list", "--no-color", "--color=never"},
		{"list", "--no-color", "--color=auto"},
		{"list", "--config", "a.json", "--profile", "work"},
		{"source", "add", "id", "loc", "--fingerprint", fp40, "--fingerprint", fp64, "--allowed-origin", "https://a.invalid", "--allowed-origin=https://b.invalid", "--key-file", "/tmp/a.asc", "--key-file", "/tmp/b.asc"},
	}
	for _, argv := range allowed {
		res := parseMustOK(t, argv)
		if res.Outcome != OutcomeExecute {
			t.Fatalf("Parse(%q) outcome = %q", argv, res.Outcome)
		}
	}

	// Duplicates/conflicts are pure argv option checks and precede policy and
	// applicability recognitions.
	parseMustErr(t, []string{"--source", "external", "--source", "official", "install", "foo"}, CodeConflict, ExitUsage)
	parseMustErr(t, []string{"search", "--dry-run", "--dry-run", "foo"}, CodeConflict, ExitUsage)
	parseMustErr(t, []string{"--source", "external", "--quiet", "--verbose", "install", "foo"}, CodeConflict, ExitUsage)
	parseMustErr(t, []string{"source", "add", "id", "loc", "--fingerprint", fp40, "--kind", "pacman-repo", "--kind", "manifest"}, CodeConflict, ExitUsage)
}

func TestUnknownCommandsFlagsAndSuggestions(t *testing.T) {
	t.Run("unknown commands", func(t *testing.T) {
		res, err := parseMustErr(t, []string{"bogus"}, CodeUnknownCommand, ExitUsage)
		if res.Command != "" {
			t.Fatalf("command = %q, want empty for unresolved command", res.Command)
		}
		if err.Hint == "" {
			t.Fatal("expected hint for unknown command")
		}
		_, err = parseMustErr(t, []string{"instal"}, CodeUnknownCommand, ExitUsage)
		if !strings.Contains(err.Hint, "install") {
			t.Fatalf("hint = %q, want suggestion install", err.Hint)
		}
		parseMustErr(t, []string{"source", "bogus"}, CodeUnknownCommand, ExitUsage)
		runRes, _ := parseMustErr(t, []string{"aur", "lits"}, CodeUnknownCommand, ExitUsage)
		if runRes.Command != "" {
			t.Fatalf("unresolved subcommand command = %q, want empty", runRes.Command)
		}
		parseMustErr(t, []string{"source"}, CodeMissingArgument, ExitUsage)
		parseMustErr(t, []string{"aur"}, CodeMissingArgument, ExitUsage)
		parseMustErr(t, []string{"source", "--"}, CodeMissingArgument, ExitUsage)
	})

	t.Run("unknown flags and removed options", func(t *testing.T) {
		_, err := parseMustErr(t, []string{"list", "--bogus"}, CodeUnknownFlag, ExitUsage)
		if err.Hint == "" {
			t.Fatal("expected hint for unknown option")
		}
		_, err = parseMustErr(t, []string{"list", "--jso"}, CodeUnknownFlag, ExitUsage)
		if !strings.Contains(err.Hint, "--json") {
			t.Fatalf("hint = %q, want --json suggestion", err.Hint)
		}
		for _, removed := range []string{"--aur", "--no-aur", "--recursive", "--no-save", "--include-foreign", "--include-optional", "--allow-stale"} {
			_, err := parseMustErr(t, []string{"remove", "foo", removed}, CodeUnknownFlag, ExitUsage)
			if err.Hint == "" {
				t.Fatalf("%s has empty hint", removed)
			}
		}
		_, err = parseMustErr(t, []string{"list", "-q"}, CodeUnknownFlag, ExitUsage)
		if !strings.Contains(err.Hint, "-h") {
			t.Fatalf("short option hint = %q, want mention of -h", err.Hint)
		}
		parseMustErr(t, []string{"list", "-"}, CodeUnknownFlag, ExitUsage)
		parseMustErr(t, []string{"list", "-hv"}, CodeUnknownFlag, ExitUsage)
		parseMustErr(t, []string{"list", "--bogus=secretvalue"}, CodeUnknownFlag, ExitUsage)
	})

	t.Run("unknown option message does not echo equals value", func(t *testing.T) {
		_, err := parseMustErr(t, []string{"list", "--bogus=secretvalue"}, CodeUnknownFlag, ExitUsage)
		if strings.Contains(err.Message, "secretvalue") {
			t.Fatalf("message leaked value: %q", err.Message)
		}
	})

	t.Run("no command and option-only invocations", func(t *testing.T) {
		res, err := parseMustErr(t, []string{"--json"}, CodeNoCommand, ExitUsage)
		if !res.Options.JSON || !err.JSON {
			t.Fatalf("JSON pre-scan not preserved: res=%v err=%v", res.Options.JSON, err.JSON)
		}
		parseMustErr(t, []string{"--quiet"}, CodeNoCommand, ExitUsage)
		parseMustErr(t, []string{"--"}, CodeNoCommand, ExitUsage)
	})
}

func TestJSONPreScanAndBareInvocation(t *testing.T) {
	t.Run("json pre-scan on errors before and after terminator", func(t *testing.T) {
		res, err := parseMustErr(t, []string{"--json", "--bogus"}, CodeUnknownFlag, ExitUsage)
		if !res.Options.JSON || !err.JSON {
			t.Fatalf("pre-scan JSON not set: res=%v err=%v", res.Options.JSON, err.JSON)
		}
		res, err = parseMustErr(t, []string{"--bogus", "--json"}, CodeUnknownFlag, ExitUsage)
		if !res.Options.JSON || !err.JSON {
			t.Fatalf("pre-scan JSON not set when --json follows error: res=%v err=%v", res.Options.JSON, err.JSON)
		}
		res, err = parseMustErr(t, []string{"--json", "--", "--bogus"}, CodeUnknownCommand, ExitUsage)
		if !res.Options.JSON || !err.JSON {
			t.Fatalf("pre-scan JSON not set with terminator: res=%v err=%v", res.Options.JSON, err.JSON)
		}
		res = parseMustOK(t, []string{"search", "--", "--json"})
		if res.Options.JSON || res.JSONRequested() {
			t.Fatal("--json after -- must not enable JSON mode")
		}
		if !equalStrings(res.Operands, []string{"--json"}) {
			t.Fatalf("operands = %q", res.Operands)
		}
		res, err = parseMustErr(t, []string{"search", "--json=true"}, CodeInvalidArgument, ExitUsage)
		if res.Options.JSON || err.JSON {
			t.Fatal("--json=true is not a valid --json flag")
		}
		res, err = parseMustErr(t, []string{"--json=true", "search"}, CodeInvalidArgument, ExitUsage)
		if res.Options.JSON || err.JSON {
			t.Fatal("--json=true is not a valid --json flag")
		}
	})

	t.Run("json pre-scan with usage and policy errors", func(t *testing.T) {
		res, err := parseMustErr(t, []string{"--json", "install", "--source", "external", "foo"}, CodePolicySourceUnsupported, ExitPolicy)
		if !res.Options.JSON || !err.JSON {
			t.Fatal("JSON flag lost on policy error")
		}
		if res.Command != "install" {
			t.Fatalf("command = %q, want install", res.Command)
		}
		res, err = parseMustErr(t, []string{"--json", "bogus"}, CodeUnknownCommand, ExitUsage)
		if !res.Options.JSON || !err.JSON {
			t.Fatal("JSON flag lost on unknown command")
		}
		if res.Command != "" {
			t.Fatalf("command = %q, want empty", res.Command)
		}
	})

	t.Run("bare invocation", func(t *testing.T) {
		res := parseMustOK(t, nil)
		if res.Outcome != OutcomeBare || !res.Bare {
			t.Fatalf("nil argv outcome=%q bare=%v, want bare", res.Outcome, res.Bare)
		}
		if res.Bare == false || res.Command != "" || len(res.Operands) != 0 {
			t.Fatalf("bare result unexpected: %+v", res)
		}

		resTTY, err := ParseWithTerminals(nil, true, true)
		if err != nil {
			t.Fatalf("ParseWithTerminals(nil, true, true) error: %v", err)
		}
		if resTTY.Outcome != OutcomeHelp || resTTY.Help == nil || resTTY.Help.Topic != "pscku" || resTTY.Help.Kind != HelpRoot {
			t.Fatalf("interactive bare result = %+v help=%+v", resTTY, resTTY.Help)
		}

		nonTTY, err := ParseWithTerminals(nil, true, false)
		if err == nil || err.Code != CodeNoCommand || err.ExitCode != ExitUsage {
			t.Fatalf("non-TTY bare error = %+v", err)
		}
		if nonTTY == nil || nonTTY.Outcome != OutcomeBare || !nonTTY.Bare {
			t.Fatalf("non-TTY bare result = %+v", nonTTY)
		}

		// ResolveBare leaves non-bare results untouched.
		normal := parseMustOK(t, []string{"list"})
		same, err := ResolveBare(normal, false, false)
		if err != nil || same != normal {
			t.Fatalf("ResolveBare changed non-bare result: %+v %v", same, err)
		}

		// Only an actually empty argv is bare; option-only invocations are
		// usage.no_command even on terminals.
		_, err = ParseWithTerminals([]string{"--json"}, true, true)
		if err == nil || err.Code != CodeNoCommand || !err.JSON {
			t.Fatalf("option-only invocation error = %+v", err)
		}
	})
}

func TestHelpTopicsAndVersion(t *testing.T) {
	helpCases := []struct {
		name      string
		argv      []string
		topic     string
		kind      HelpKind
		command   string
		isGroup   bool
		wantJSON  bool
		checkText string
	}{
		{"root long help", []string{"--help"}, "pscku", HelpRoot, "", false, false, "pscku"},
		{"root short help", []string{"-h"}, "pscku", HelpRoot, "", false, false, "Usage:"},
		{"root help command", []string{"help"}, "pscku", HelpRoot, "help", false, false, "Usage:"},
		{"help group source", []string{"help", "source"}, "source", HelpGroup, "help", false, false, "source"},
		{"help group aur", []string{"help", "aur"}, "aur", HelpGroup, "help", false, false, "aur"},
		{"help space command", []string{"help", "source", "add"}, "source.add", HelpCommand, "help", false, false, "source add"},
		{"help space aur review", []string{"help", "aur", "review"}, "aur.review", HelpCommand, "help", false, false, "aur review"},
		{"help dotted source.add", []string{"help", "source.add"}, "source.add", HelpCommand, "help", false, false, "source add"},
		{"help dotted aur.review", []string{"help", "aur.review"}, "aur.review", HelpCommand, "help", false, false, "aur review"},
		{"group source --help", []string{"source", "--help"}, "source", HelpGroup, "source", true, false, "source"},
		{"group aur --help", []string{"aur", "--help"}, "aur", HelpGroup, "aur", true, false, "aur"},
		{"command source add --help", []string{"source", "add", "--help"}, "source.add", HelpCommand, "source.add", false, false, "source add"},
		{"command search -h", []string{"search", "-h"}, "search", HelpCommand, "search", false, false, "search"},
		{"help before command", []string{"--help", "search"}, "search", HelpCommand, "search", false, false, "search"},
		{"help wins over other flags and operands", []string{"search", "--help", "--bogus", "extra"}, "search", HelpCommand, "search", false, false, "search"},
		{"help with json", []string{"--json", "search", "--help"}, "search", HelpCommand, "search", false, true, "search"},
		{"help command with json", []string{"help", "--json", "source.add"}, "source.add", HelpCommand, "help", false, true, "source add"},
		{"help command after terminator", []string{"help", "--", "source", "add"}, "source.add", HelpCommand, "help", false, false, "source add"},
		{"help command after terminator dotted", []string{"help", "--", "aur.review"}, "aur.review", HelpCommand, "help", false, false, "aur review"},
	}
	for _, tc := range helpCases {
		t.Run(tc.name, func(t *testing.T) {
			res := parseMustOK(t, tc.argv)
			if res.Outcome != OutcomeHelp {
				t.Fatalf("outcome = %q, want help", res.Outcome)
			}
			if res.Command != tc.command {
				t.Fatalf("command = %q, want %q", res.Command, tc.command)
			}
			if res.IsGroup != tc.isGroup {
				t.Fatalf("isGroup = %v, want %v", res.IsGroup, tc.isGroup)
			}
			if res.Options.JSON != tc.wantJSON {
				t.Fatalf("JSON = %v, want %v", res.Options.JSON, tc.wantJSON)
			}
			if res.Help == nil {
				t.Fatal("Help is nil")
			}
			if res.Help.Topic != tc.topic || res.Help.Kind != tc.kind {
				t.Fatalf("help = topic %q kind %q, want %q %q", res.Help.Topic, res.Help.Kind, tc.topic, tc.kind)
			}
			if res.Help.Text == "" || !strings.Contains(res.Help.Text, tc.checkText) {
				t.Fatalf("help text missing %q:\n%s", tc.checkText, res.Help.Text)
			}
		})
	}

	t.Run("help errors", func(t *testing.T) {
		cases := []struct {
			name string
			argv []string
			code string
		}{
			{"unknown topic", []string{"help", "bogus"}, CodeUnknownCommand},
			{"unknown subcommand topic", []string{"help", "source", "bogus"}, CodeUnknownCommand},
			{"extra space token", []string{"help", "search", "extra"}, CodeInvalidArgument},
			{"extra group token", []string{"help", "source", "add", "extra"}, CodeInvalidArgument},
			{"extra dotted segment", []string{"help", "source.add.extra"}, CodeInvalidArgument},
			{"empty dotted segment", []string{"help", "source..add"}, CodeInvalidArgument},
			{"trailing dot", []string{"help", "source."}, CodeInvalidArgument},
			{"leading dot", []string{"help", ".source"}, CodeInvalidArgument},
			{"invalid character", []string{"help", "source/add"}, CodeInvalidArgument},
			{"mixed dotted and space", []string{"help", "source.add", "aur"}, CodeInvalidArgument},
			{"empty token", []string{"help", ""}, CodeInvalidArgument},
			{"unknown command with --help", []string{"bogus", "--help"}, CodeUnknownCommand},
			{"unknown subcommand with --help", []string{"source", "bogus", "--help"}, CodeUnknownCommand},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				decodeRes, err := parseMustErr(t, tc.argv, tc.code, ExitUsage)
				if tc.name != "unknown command with --help" && tc.name != "unknown subcommand with --help" {
					if decodeRes.Command != "help" {
						t.Fatalf("command = %q, want help", decodeRes.Command)
					}
				}
				if err.Hint == "" {
					t.Fatal("help error hint is empty")
				}
			})
		}
	})

	t.Run("version forms", func(t *testing.T) {
		cases := []struct {
			name    string
			argv    []string
			command string
			json    bool
		}{
			{"flag", []string{"--version"}, "", false},
			{"command", []string{"version"}, "version", false},
			{"flag with json", []string{"--version", "--json"}, "", true},
			{"flag after command", []string{"search", "--version"}, "search", false},
			{"flag ignores inapplicable operational flags", []string{"search", "--version", "--dry-run"}, "search", false},
			{"flag ignores pre-config policy", []string{"--source", "external", "install", "--version"}, "install", false},
			{"version command ignores operational flags", []string{"version", "--dry-run"}, "version", false},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				res := parseMustOK(t, tc.argv)
				if res.Outcome != OutcomeVersion {
					t.Fatalf("outcome = %q, want version", res.Outcome)
				}
				if res.Command != tc.command {
					t.Fatalf("command = %q, want %q", res.Command, tc.command)
				}
				if res.Options.JSON != tc.json {
					t.Fatalf("JSON = %v, want %v", res.Options.JSON, tc.json)
				}
			})
		}

		parseMustErr(t, []string{"bogus", "--version"}, CodeUnknownCommand, ExitUsage)
		parseMustErr(t, []string{"--version", "--bogus"}, CodeUnknownFlag, ExitUsage)

		// Help takes precedence over version when both are requested.
		res := parseMustOK(t, []string{"--help", "--version"})
		if res.Outcome != OutcomeHelp || res.Help == nil || res.Help.Topic != "pscku" {
			t.Fatalf("help+version outcome = %q help=%+v", res.Outcome, res.Help)
		}
		res = parseMustOK(t, []string{"version", "--help"})
		if res.Outcome != OutcomeHelp || res.Help == nil || res.Help.Topic != "version" {
			t.Fatalf("version --help outcome = %q help=%+v", res.Outcome, res.Help)
		}
	})
}

func TestApplicabilityMatrixEveryCommand(t *testing.T) {
	allowedBase := func(extra ...string) map[string]bool {
		m := make(map[string]bool)
		// All operational commands accept common output/input flags.
		for _, name := range []string{
			"--help", "--version", "--json", "--color", "--no-color",
			"--quiet", "--verbose", "--no-input",
		} {
			m[name] = true
		}
		for _, name := range extra {
			m[name] = true
		}
		return m
	}
	ignoredAll := func(allowed map[string]bool) map[string]bool {
		m := make(map[string]bool)
		for _, spec := range AllOptions() {
			if !allowed[spec.Name] {
				m[spec.Name] = true
			}
		}
		return m
	}

	type expect struct {
		allowed        map[string]bool
		ignored        map[string]bool
		sourceMutation bool
	}
	configGroup := []string{"--config", "--no-config", "--profile"}
	readOnlyRoot := []string{"--offline", "--root"}

	matrix := map[string]expect{}
	// search and info
	for _, command := range []string{"search", "info"} {
		allowed := allowedBase(append(append([]string{}, configGroup...), "--offline", "--root", "--source")...)
		matrix[command] = expect{allowed: allowed}
	}
	// mutations
	for _, command := range []string{"install", "remove", "upgrade"} {
		allowed := allowedBase(append(append([]string{}, configGroup...), "--offline", "--root", "--dry-run", "--yes", "--plan-digest")...)
		matrix[command] = expect{allowed: allowed, sourceMutation: true}
	}
	// read-only local database/doctor queries
	for _, command := range []string{"upgradeable", "list", "doctor"} {
		allowed := allowedBase(append(append([]string{}, configGroup...), readOnlyRoot...)...)
		matrix[command] = expect{allowed: allowed}
	}
	// source group
	matrix["source.add"] = expect{allowed: allowedBase(
		append(configGroup[:0:0], "--kind", "--fingerprint", "--allowed-origin", "--key-file")...,
	)}
	for _, command := range []string{"source.list", "source.remove", "source.enable", "source.disable"} {
		matrix[command] = expect{allowed: allowedBase()}
	}
	// aur group
	for _, command := range []string{"aur.search", "aur.info", "aur.install"} {
		allowed := allowedBase(append(append([]string{}, configGroup...), "--offline")...)
		matrix[command] = expect{allowed: allowed}
	}
	matrix["aur.review"] = expect{allowed: allowedBase(append(append([]string{}, configGroup...), "--offline", "--commit")...)}
	matrix["aur.build"] = expect{allowed: allowedBase(append(append([]string{}, configGroup...), "--offline", "--commit", "--allow-network")...)}
	// repair
	matrix["repair"] = expect{allowed: allowedBase(
		"--config", "--no-config", "--profile",
		"--checkpoint", "--quarantine", "--release-pins", "--cache-maintenance",
		"--acknowledge-operation", "--resolution",
	)}
	// help/version: common output flags allowed; all other operational flags ignored.
	for _, command := range []string{"help", "version"} {
		allowed := map[string]bool{
			"--help": true, "--version": true, "--json": true, "--color": true, "--no-color": true,
		}
		matrix[command] = expect{allowed: allowed, ignored: ignoredAll(allowed)}
	}

	commands := AllCommands()
	if len(commands) != 21 {
		t.Fatalf("command count = %d, want 21", len(commands))
	}
	if len(matrix) != len(commands) {
		t.Fatalf("matrix entries = %d, want %d", len(matrix), len(commands))
	}
	options := AllOptions()
	if len(options) != 29 {
		t.Fatalf("option count = %d, want 29", len(options))
	}

	for _, cmd := range commands {
		exp, ok := matrix[cmd.Dotted]
		if !ok {
			t.Fatalf("test matrix missing command %q", cmd.Dotted)
		}
		for _, opt := range options {
			got, known := ApplicabilityOf(opt.Name, cmd.Dotted)
			if !known {
				t.Fatalf("ApplicabilityOf(%q, %q) known=false", opt.Name, cmd.Dotted)
			}
			want := ApplicabilityUnsupported
			if exp.allowed[opt.Name] {
				want = ApplicabilityAllowed
			} else if opt.Name == "--source" && exp.sourceMutation {
				want = ApplicabilitySourceOnMutation
			} else if exp.ignored[opt.Name] {
				want = ApplicabilityIgnored
			}
			if got != want {
				t.Errorf("ApplicabilityOf(%q, %q) = %s, want %s", opt.Name, cmd.Dotted, got, want)
			}
		}
	}

	if _, ok := ApplicabilityOf("--bogus", "search"); ok {
		t.Fatal("unknown option should not be known")
	}
	if _, ok := ApplicabilityOf("--json", "bogus"); ok {
		t.Fatal("unknown command should not be known")
	}

	// End-to-end representative applicability errors for every documented
	// command group and local option family.
	unsupported := []struct {
		name string
		argv []string
	}{
		{"search rejects dry-run", []string{"search", "--dry-run", "foo"}},
		{"info rejects yes", []string{"info", "--yes", "foo"}},
		{"install rejects commit", []string{"install", "--commit", sha40, "foo"}},
		{"remove rejects allow-network", []string{"remove", "foo", "--allow-network"}},
		{"upgrade rejects kind", []string{"upgrade", "--kind", "manifest"}},
		{"upgradeable rejects source", []string{"upgradeable", "--source", "official"}},
		{"list accepts root", []string{"list", "--root", "/mnt"}},
		{"doctor accepts offline", []string{"doctor", "--offline"}},
		{"source list rejects config", []string{"source", "list", "--config", "a.json"}},
		{"source list rejects no-config", []string{"source", "list", "--no-config"}},
		{"source list rejects profile", []string{"source", "list", "--profile", "work"}},
		{"source list rejects offline", []string{"source", "list", "--offline"}},
		{"source list rejects root", []string{"source", "list", "--root", "/mnt"}},
		{"source list rejects source", []string{"source", "list", "--source", "official"}},
		{"source list rejects kind", []string{"source", "list", "--kind", "manifest"}},
		{"source add rejects offline", []string{"source", "add", "id", "loc", "--fingerprint", fp40, "--offline"}},
		{"source add rejects dry-run", []string{"source", "add", "id", "loc", "--fingerprint", fp40, "--dry-run"}},
		{"source add rejects yes", []string{"source", "add", "id", "loc", "--fingerprint", fp40, "--yes"}},
		{"source add rejects plan-digest", []string{"source", "add", "id", "loc", "--fingerprint", fp40, "--plan-digest", planDigest}},
		{"source remove rejects yes", []string{"source", "remove", "id", "--yes"}},
		{"aur search rejects root", []string{"aur", "search", "term", "--root", "/mnt"}},
		{"aur search rejects source", []string{"aur", "search", "term", "--source", "aur"}},
		{"aur search rejects allow-network", []string{"aur", "search", "term", "--allow-network"}},
		{"aur review rejects yes", []string{"aur", "review", "pkg", "--yes"}},
		{"aur review rejects allow-network", []string{"aur", "review", "pkg", "--allow-network"}},
		{"aur build rejects dry-run", []string{"aur", "build", "pkg", "--dry-run"}},
		{"aur build rejects root", []string{"aur", "build", "pkg", "--root", "/mnt"}},
		{"aur build rejects source", []string{"aur", "build", "pkg", "--source", "official"}},
		{"aur install rejects root", []string{"aur", "install", "pkg", "--root", "/mnt"}},
		{"repair rejects offline", []string{"repair", "--checkpoint", "--offline"}},
		{"repair rejects root", []string{"repair", "--checkpoint", "--root", "/mnt"}},
		{"repair rejects yes", []string{"repair", "--checkpoint", "--yes"}},
		{"repair rejects dry-run", []string{"repair", "--checkpoint", "--dry-run"}},
	}
	for _, tc := range unsupported {
		t.Run(tc.name, func(t *testing.T) {
			if strings.Contains(tc.name, "accepts") {
				parseMustOK(t, tc.argv)
				return
			}
			parseMustErr(t, tc.argv, CodeUnsupportedFlag, ExitUsage)
		})
	}

	// Supported representative invocations for local families.
	supported := [][]string{
		{"aur", "review", "pkg", "--commit", sha40},
		{"aur", "build", "pkg", "--commit", sha64, "--allow-network"},
		{"source", "add", "id", "loc", "--fingerprint", fp40, "--kind", "manifest", "--allowed-origin", "https://example.invalid", "--key-file", "/tmp/key.asc"},
		{"install", "foo", "--dry-run", "--yes", "--plan-digest", planDigest},
		{"repair", "--acknowledge-operation", "op-1", "--resolution", "no-change-verified"},
		{"version", "--dry-run"},
		{"help", "--dry-run"},
	}
	for _, argv := range supported {
		parseMustOK(t, argv)
	}

	// OptionsForCommand reflects the matrix and omits ignored/unsupported options.
	installOpts := OptionsForCommand("install")
	if !containsOptionNamed(installOpts, "--dry-run") || !containsOptionNamed(installOpts, "--source") {
		t.Fatal("install OptionsForCommand missing expected options")
	}
	if containsOptionNamed(installOpts, "--commit") || containsOptionNamed(installOpts, "--kind") {
		t.Fatal("install OptionsForCommand included unrelated option")
	}
	sourceListOpts := OptionsForCommand("source.list")
	if containsOptionNamed(sourceListOpts, "--config") || containsOptionNamed(sourceListOpts, "--kind") {
		t.Fatal("source.list OptionsForCommand should only contain common allowed options")
	}
	if OptionsForCommand("bogus") != nil {
		t.Fatal("OptionsForCommand unknown command should be nil")
	}
}

func containsOptionNamed(specs []OptionSpec, name string) bool {
	for _, spec := range specs {
		if spec.Name == name {
			return true
		}
	}
	return false
}

func TestDeterministicValidationOrderAndPreConfigRecognitions(t *testing.T) {
	t.Run("source mutation policy and unsupported cases", func(t *testing.T) {
		cases := []struct {
			name    string
			argv    []string
			code    string
			exit    int
			command string
		}{
			{"external install policy", []string{"--source", "external", "install", "foo"}, CodePolicySourceUnsupported, ExitPolicy, "install"},
			{"aur remove policy", []string{"--source=aur", "remove", "foo"}, CodePolicySourceUnsupported, ExitPolicy, "remove"},
			{"external upgrade policy", []string{"--source", "external", "upgrade"}, CodePolicySourceUnsupported, ExitPolicy, "upgrade"},
			{"official install unsupported", []string{"--source", "official", "install", "foo"}, CodeUnsupportedFlag, ExitUsage, "install"},
			{"auto upgrade unsupported", []string{"--source", "auto", "upgrade"}, CodeUnsupportedFlag, ExitUsage, "upgrade"},
			{"bogus value invalid", []string{"--source", "bogus", "install", "foo"}, CodeInvalidArgument, ExitUsage, "install"},
			{"source allowed for search", []string{"--source", "external", "search", "foo"}, "", 0, "search"},
			{"source official allowed for info", []string{"--source", "official", "info", "foo"}, "", 0, "info"},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				if tc.code == "" {
					res := parseMustOK(t, tc.argv)
					if res.Command != tc.command {
						t.Fatalf("command = %q, want %q", res.Command, tc.command)
					}
					return
				}
				res, _ := parseMustErr(t, tc.argv, tc.code, tc.exit)
				if res.Command != tc.command {
					t.Fatalf("command = %q, want %q", res.Command, tc.command)
				}
			})
		}
	})

	t.Run("kind recognition and unsupported policy", func(t *testing.T) {
		base := []string{"source", "add", "id", "loc", "--fingerprint", fp40}
		argv := append(append([]string{}, base...), "--kind", "pacman-repo")
		parseMustErr(t, argv, CodePolicySourceUnsupported, ExitPolicy)

		argv = append(append([]string{}, base...), "--kind=manifest")
		res := parseMustOK(t, argv)
		if res.Options.EffectiveKind() != "manifest" {
			t.Fatalf("effective kind = %q", res.Options.EffectiveKind())
		}

		argv = append(append([]string{}, base...), "--kind", "bogus")
		parseMustErr(t, argv, CodeInvalidArgument, ExitUsage)

		// Recognized-but-unsupported kind is a pre-config policy bucket even
		// before applicability is considered.
		parseMustErr(t, []string{"--kind", "pacman-repo", "search", "foo"}, CodePolicySourceUnsupported, ExitPolicy)
		parseMustErr(t, []string{"--kind", "bogus", "search", "foo"}, CodeInvalidArgument, ExitUsage)
		parseMustErr(t, []string{"--kind", "manifest", "search", "foo"}, CodeUnsupportedFlag, ExitUsage)
	})

	t.Run("syntax precedes policy and policy precedes applicability", func(t *testing.T) {
		res, err := parseMustErr(t, []string{"--json", "--source", "external", "install", "--bogus"}, CodeUnknownFlag, ExitUsage)
		if !err.JSON || !res.Options.JSON {
			t.Fatal("JSON flag should be preserved")
		}
		parseMustErr(t, []string{"--source", "external", "install", "--offline"}, CodePolicySourceUnsupported, ExitPolicy)
		parseMustErr(t, []string{"--source", "official", "install", "--offline"}, CodeUnsupportedFlag, ExitUsage)
		parseMustErr(t, []string{"--source", "external", "install", "--source", "official"}, CodeConflict, ExitUsage)
	})

	t.Run("help and version short-circuit policy", func(t *testing.T) {
		res := parseMustOK(t, []string{"--source", "external", "install", "--help"})
		if res.Outcome != OutcomeHelp || res.Help == nil || res.Help.Topic != "install" {
			t.Fatalf("help outcome = %q help=%+v", res.Outcome, res.Help)
		}
		res = parseMustOK(t, []string{"--source", "external", "install", "--version"})
		if res.Outcome != OutcomeVersion {
			t.Fatalf("version outcome = %q", res.Outcome)
		}
		res = parseMustOK(t, []string{"--source", "bogus", "install", "--help"})
		if res.Outcome != OutcomeHelp {
			t.Fatalf("help should ignore invalid operational flag values once path is valid: outcome=%q", res.Outcome)
		}
	})
}

func TestOptionDependenciesAndValueValidation(t *testing.T) {
	t.Run("repair required actions and pairing", func(t *testing.T) {
		parseMustErr(t, []string{"repair"}, CodeMissingArgument, ExitUsage)
		for _, action := range []string{"--checkpoint", "--quarantine", "--release-pins", "--cache-maintenance"} {
			res := parseMustOK(t, []string{"repair", action})
			if res.Command != "repair" {
				t.Fatalf("command = %q", res.Command)
			}
		}
		parseMustErr(t, []string{"repair", "--acknowledge-operation", "op-1"}, CodeMissingArgument, ExitUsage)
		parseMustErr(t, []string{"repair", "--resolution", "no-change-verified"}, CodeMissingArgument, ExitUsage)
		parseMustOK(t, []string{"repair", "--acknowledge-operation", "op-1", "--resolution", "no-change-verified"})
		parseMustOK(t, []string{"repair", "--checkpoint", "--acknowledge-operation", "op-1", "--resolution", "partial-accepted"})
		parseMustErr(t, []string{"repair", "--acknowledge-operation", ".hidden", "--resolution", "no-change-verified"}, CodeInvalidArgument, ExitUsage)
		parseMustErr(t, []string{"repair", "--acknowledge-operation", "op-1", "--resolution", "bogus"}, CodeInvalidArgument, ExitUsage)
		parseMustErr(t, []string{"repair", "--acknowledge-operation", strings.Repeat("a", 129), "--resolution", "no-change-verified"}, CodeInvalidArgument, ExitUsage)
		parseMustOK(t, []string{"repair", "--acknowledge-operation", strings.Repeat("a", 128), "--resolution", "administrator-will-repair"})
	})

	t.Run("source add requires fingerprint", func(t *testing.T) {
		parseMustErr(t, []string{"source", "add", "id", "https://example.invalid/manifest.json"}, CodeMissingArgument, ExitUsage)
		parseMustOK(t, []string{"source", "add", "id", "https://example.invalid/manifest.json", "--fingerprint", fp40})
		parseMustOK(t, []string{"source", "add", "id", "loc", "--fingerprint", strings.ToLower(fp64)})
		parseMustErr(t, []string{"source", "add", "id", "loc", "--fingerprint", "abcd"}, CodeInvalidArgument, ExitUsage)
		parseMustErr(t, []string{"source", "add", "id", "loc", "--fingerprint", strings.Repeat("g", 40)}, CodeInvalidArgument, ExitUsage)
	})

	t.Run("value validators", func(t *testing.T) {
		validCases := []struct {
			name  string
			argv  []string
			check func(t *testing.T, res *Result)
		}{
			{"profile max length", []string{"search", "--profile", "a1234567890123456789012345678901"}, nil},
			{"profile underscores hyphens", []string{"search", "--profile=work_1-test"}, nil},
			{"root simple", []string{"search", "--root", "/"}, nil},
			{"plan digest", []string{"install", "--plan-digest", planDigest}, nil},
			{"commit40", []string{"aur", "review", "pkg", "--commit", sha40}, nil},
			{"commit64", []string{"aur", "build", "pkg", "--commit", sha64}, nil},
			{"origin host", []string{"source", "add", "id", "loc", "--fingerprint", fp40, "--allowed-origin", "https://example.invalid"}, nil},
			{"origin port", []string{"source", "add", "id", "loc", "--fingerprint", fp40, "--allowed-origin", "https://example.invalid:6443"}, nil},
			{"origin ipv6", []string{"source", "add", "id", "loc", "--fingerprint", fp40, "--allowed-origin", "https://[2001:db8::1]:443"}, nil},
			{"key file relative", []string{"source", "add", "id", "loc", "--fingerprint", fp40, "--key-file", "keys/public.asc"}, nil},
			{"fingerprint normalizes", []string{"source", "add", "id", "loc", "--fingerprint", strings.ToLower(fp40)}, func(t *testing.T, res *Result) {
				if !equalStrings(res.Options.Fingerprints, []string{fp40}) {
					t.Fatalf("fingerprints = %q", res.Options.Fingerprints)
				}
			}},
		}
		for _, tc := range validCases {
			t.Run(tc.name, func(t *testing.T) {
				res := parseMustOK(t, tc.argv)
				if tc.check != nil {
					tc.check(t, res)
				}
			})
		}

		invalidCases := []struct {
			name string
			argv []string
		}{
			{"color enum", []string{"search", "--color", "pink"}},
			{"config dash", []string{"search", "--config=-"}},
			{"config URL", []string{"search", "--config", "https://example.invalid/config.json"}},
			{"config control", []string{"search", "--config", "a\x01b"}},
			{"profile uppercase", []string{"search", "--profile", "Work"}},
			{"profile starts dash", []string{"search", "--profile=-work"}},
			{"profile starts underscore", []string{"search", "--profile", "_work"}},
			{"profile too long", []string{"search", "--profile", strings.Repeat("a", 33)}},
			{"root relative", []string{"search", "--root", "mnt/target"}},
			{"root control", []string{"search", "--root", "/mnt/\x00target"}},
			{"plan digest no prefix", []string{"install", "--plan-digest", strings.Repeat("f", 64)}},
			{"plan digest uppercase", []string{"install", "--plan-digest", "sha256:" + strings.Repeat("F", 64)}},
			{"plan digest short", []string{"install", "--plan-digest", "sha256:" + strings.Repeat("f", 63)}},
			{"source enum", []string{"search", "--source", "local"}},
			{"kind enum", []string{"source", "add", "id", "loc", "--fingerprint", fp40, "--kind", "json"}},
			{"fingerprint short", []string{"source", "add", "id", "loc", "--fingerprint", "0123456789abcdef"}},
			{"fingerprint spaces", []string{"source", "add", "id", "loc", "--fingerprint", strings.Repeat("a", 40) + " "}},
			{"origin http", []string{"source", "add", "id", "loc", "--fingerprint", fp40, "--allowed-origin", "http://example.invalid"}},
			{"origin path", []string{"source", "add", "id", "loc", "--fingerprint", fp40, "--allowed-origin", "https://example.invalid/path"}},
			{"origin query", []string{"source", "add", "id", "loc", "--fingerprint", fp40, "--allowed-origin", "https://example.invalid?x=1"}},
			{"origin fragment", []string{"source", "add", "id", "loc", "--fingerprint", fp40, "--allowed-origin", "https://example.invalid#x"}},
			{"origin userinfo", []string{"source", "add", "id", "loc", "--fingerprint", fp40, "--allowed-origin", "https://user@example.invalid"}},
			{"origin backslash", []string{"source", "add", "id", "loc", "--fingerprint", fp40, "--allowed-origin", "https://example.invalid\\x"}},
			{"origin bad port zero", []string{"source", "add", "id", "loc", "--fingerprint", fp40, "--allowed-origin", "https://example.invalid:0"}},
			{"origin bad port high", []string{"source", "add", "id", "loc", "--fingerprint", fp40, "--allowed-origin", "https://example.invalid:65536"}},
			{"origin empty port", []string{"source", "add", "id", "loc", "--fingerprint", fp40, "--allowed-origin", "https://example.invalid:"}},
			{"origin empty host", []string{"source", "add", "id", "loc", "--fingerprint", fp40, "--allowed-origin", "https://"}},
			{"key file lone dash", []string{"source", "add", "id", "loc", "--fingerprint", fp40, "--key-file=--"}},
			{"key file too long", []string{"source", "add", "id", "loc", "--fingerprint", fp40, "--key-file", "/" + strings.Repeat("a", 4096)}},
			{"commit uppercase", []string{"aur", "review", "pkg", "--commit", strings.ToUpper(sha40)}},
			{"commit short", []string{"aur", "review", "pkg", "--commit", sha40[:12]}},
			{"resolution enum", []string{"repair", "--acknowledge-operation", "op-1", "--resolution", "done"}},
			{"operation id hyphen start", []string{"repair", "--acknowledge-operation=-op", "--resolution", "no-change-verified"}},
		}
		for _, tc := range invalidCases {
			t.Run(tc.name, func(t *testing.T) {
				parseMustErr(t, tc.argv, CodeInvalidArgument, ExitUsage)
			})
		}
	})
}

func TestHelpMetadataAndResolver(t *testing.T) {
	commands := AllCommands()
	wantCommands := []string{
		"search", "info", "install", "remove", "upgrade", "upgradeable", "list",
		"source.add", "source.list", "source.remove", "source.enable", "source.disable",
		"aur.search", "aur.info", "aur.review", "aur.build", "aur.install",
		"repair", "doctor", "version", "help",
	}
	if len(commands) != len(wantCommands) {
		t.Fatalf("commands = %d, want %d", len(commands), len(wantCommands))
	}
	seen := make(map[string]bool)
	rootText := ""
	for i, want := range wantCommands {
		spec := commands[i]
		if spec.Dotted != want {
			t.Fatalf("command[%d] = %q, want %q", i, spec.Dotted, want)
		}
		if seen[spec.Dotted] {
			t.Fatalf("duplicate command %q", spec.Dotted)
		}
		seen[spec.Dotted] = true
		if spec.Name != spec.Path[len(spec.Path)-1] {
			t.Fatalf("command %q Name=%q Path=%q inconsistent", spec.Dotted, spec.Name, spec.Path)
		}
		if spec.Summary == "" || spec.Usage == "" {
			t.Fatalf("command %q missing Summary/Usage", spec.Dotted)
		}
		if len(spec.Path) > 1 && spec.Group != spec.Path[0] {
			t.Fatalf("command %q Group=%q path=%q", spec.Dotted, spec.Group, spec.Path)
		}
	}

	groups := AllGroups()
	if len(groups) != 2 || groups[0].Name != "source" || groups[1].Name != "aur" {
		t.Fatalf("groups = %+v", groups)
	}
	wantSourceSubs := []string{"source.add", "source.list", "source.remove", "source.enable", "source.disable"}
	wantAURSubs := []string{"aur.search", "aur.info", "aur.review", "aur.build", "aur.install"}
	if !equalStrings(groups[0].Subcommands, wantSourceSubs) {
		t.Fatalf("source subcommands = %q", groups[0].Subcommands)
	}
	if !equalStrings(groups[1].Subcommands, wantAURSubs) {
		t.Fatalf("aur subcommands = %q", groups[1].Subcommands)
	}

	options := AllOptions()
	if len(options) != 29 {
		t.Fatalf("options = %d, want 29", len(options))
	}
	optNames := make(map[string]bool)
	shortCount := 0
	for _, opt := range options {
		if opt.Name == "" || opt.Description == "" {
			t.Fatalf("option metadata incomplete: %+v", opt)
		}
		if optNames[opt.Name] {
			t.Fatalf("duplicate option %q", opt.Name)
		}
		optNames[opt.Name] = true
		if opt.Short != "" {
			shortCount++
			if opt.Short != "-h" || opt.Name != "--help" {
				t.Fatalf("unexpected short option metadata: %+v", opt)
			}
		}
		if opt.Arity == OptionValue && opt.ValueName == "" {
			t.Fatalf("value option %q missing ValueName", opt.Name)
		}
		if opt.Repeatable && opt.Arity != OptionValue {
			t.Fatalf("repeatable option %q must take a value", opt.Name)
		}
	}
	if shortCount != 1 {
		t.Fatalf("short option count = %d, want 1 (-h)", shortCount)
	}
	for _, name := range []string{"--fingerprint", "--allowed-origin", "--key-file"} {
		spec, ok := LookupOption(name)
		if !ok || !spec.Repeatable {
			t.Fatalf("option %s should be repeatable", name)
		}
	}
	for _, opt := range options {
		wantRepeatable := opt.Name == "--fingerprint" || opt.Name == "--allowed-origin" || opt.Name == "--key-file"
		if opt.Repeatable != wantRepeatable {
			t.Fatalf("option %s repeatable = %v, want %v", opt.Name, opt.Repeatable, wantRepeatable)
		}
	}

	spec, ok := LookupOption("--help")
	if !ok || spec.Name != "--help" || spec.Short != "-h" {
		t.Fatalf("LookupOption --help = %+v ok=%v", spec, ok)
	}
	spec, ok = LookupOption("-h")
	if !ok || spec.Name != "--help" {
		t.Fatalf("LookupOption -h = %+v ok=%v", spec, ok)
	}
	if _, ok := LookupOption("--bogus"); ok {
		t.Fatal("LookupOption --bogus should be false")
	}
	if cmd, ok := LookupCommand([]string{"source", "add"}); !ok || cmd.Dotted != "source.add" {
		t.Fatalf("LookupCommand source add = %+v ok=%v", cmd, ok)
	}
	if cmd, ok := LookupCommandDotted("aur.build"); !ok || cmd.Dotted != "aur.build" {
		t.Fatalf("LookupCommandDotted aur.build = %+v ok=%v", cmd, ok)
	}
	if _, ok := LookupCommand([]string{"bogus"}); ok {
		t.Fatal("LookupCommand bogus should be false")
	}
	if g, ok := LookupGroup("source"); !ok || g.Name != "source" {
		t.Fatalf("LookupGroup source = %+v ok=%v", g, ok)
	}

	// Root help lists all top-level commands/groups and common options.
	root := makeHelpTopic(nil, HelpRoot)
	rootText = root.Text
	for _, name := range []string{"search", "info", "install", "remove", "upgrade", "upgradeable", "list", "source", "aur", "repair", "doctor", "version", "help"} {
		if !strings.Contains(rootText, name) {
			t.Fatalf("root help missing %q", name)
		}
	}
	for _, flag := range []string{"-h, --help", "--version", "--json", "--color", "--no-color", "--quiet", "--verbose", "--no-input", "--config", "--no-config", "--profile", "--offline", "--root"} {
		if !strings.Contains(rootText, flag) {
			t.Fatalf("root help missing common flag %q", flag)
		}
	}

	// Group help contains subcommands and common group options.
	sourceHelp := makeHelpTopic([]string{"source"}, HelpGroup)
	for _, sub := range []string{"add", "list", "remove", "enable", "disable"} {
		if !strings.Contains(sourceHelp.Text, sub) {
			t.Fatalf("source group help missing subcommand %q", sub)
		}
	}
	for _, flag := range []string{"-h, --help", "--json", "--quiet", "--verbose", "--no-input"} {
		if !strings.Contains(sourceHelp.Text, flag) {
			t.Fatalf("source group help missing %q", flag)
		}
	}
	if strings.Contains(sourceHelp.Text, "--root") || strings.Contains(sourceHelp.Text, "--config") {
		t.Fatalf("source group help should not advertise rejected flags:\n%s", sourceHelp.Text)
	}
	aurHelp := makeHelpTopic([]string{"aur"}, HelpGroup)
	for _, sub := range []string{"search", "info", "review", "build", "install"} {
		if !strings.Contains(aurHelp.Text, sub) {
			t.Fatalf("aur group help missing subcommand %q", sub)
		}
	}
	for _, flag := range []string{"--config", "--profile", "--offline", "--json"} {
		if !strings.Contains(aurHelp.Text, flag) {
			t.Fatalf("aur group help missing %q", flag)
		}
	}
	if strings.Contains(aurHelp.Text, "--root") || strings.Contains(aurHelp.Text, "--allow-network") {
		t.Fatalf("aur group help should only list options common to all subcommands:\n%s", aurHelp.Text)
	}

	// Every command resolves in space and dotted forms; command help lists
	// every option accepted by that command and no unsupported local options.
	for _, cmd := range commands {
		t.Run(cmd.Dotted, func(t *testing.T) {
			spaceArgs := append([]string(nil), cmd.Path...)
			spaceTopic, err := ResolveHelp(spaceArgs)
			if err != nil {
				t.Fatalf("ResolveHelp(%q) error: %v", spaceArgs, err)
			}
			if spaceTopic.Topic != cmd.Dotted || spaceTopic.Kind != HelpCommand {
				t.Fatalf("space topic = %q %q", spaceTopic.Topic, spaceTopic.Kind)
			}
			dottedTopic, err := ResolveHelp([]string{cmd.Dotted})
			if err != nil {
				t.Fatalf("ResolveHelp(%q) error: %v", cmd.Dotted, err)
			}
			if dottedTopic.Topic != cmd.Dotted || dottedTopic.Kind != HelpCommand {
				t.Fatalf("dotted topic = %q %q", dottedTopic.Topic, dottedTopic.Kind)
			}
			if spaceTopic.Text != dottedTopic.Text {
				t.Fatalf("help text differs between space and dotted forms for %q", cmd.Dotted)
			}
			again, _ := ResolveHelp(spaceArgs)
			if again.Text != spaceTopic.Text || again.Topic != spaceTopic.Topic {
				t.Fatal("ResolveHelp is not deterministic")
			}
			if !strings.Contains(spaceTopic.Text, cmd.Usage) {
				t.Fatalf("help for %q missing usage %q:\n%s", cmd.Dotted, cmd.Usage, spaceTopic.Text)
			}
			if strings.HasPrefix(cmd.Dotted, "source.") && strings.Contains(spaceTopic.Text, "--config") {
				t.Fatalf("source help for %q should not advertise --config", cmd.Dotted)
			}
			// Every option that OptionsForCommand reports should appear in the
			// help flags list (with its long name).
			for _, opt := range OptionsForCommand(cmd.Dotted) {
				if !strings.Contains(spaceTopic.Text, opt.Name) {
					t.Fatalf("help for %q missing option %q", cmd.Dotted, opt.Name)
				}
			}
			// Representative local option exclusions.
			switch cmd.Dotted {
			case "install":
				for _, flag := range []string{"--dry-run", "--yes", "--plan-digest", "--source"} {
					if !strings.Contains(spaceTopic.Text, flag) {
						t.Fatalf("install help missing %q", flag)
					}
				}
				if strings.Contains(spaceTopic.Text, "--commit") || strings.Contains(spaceTopic.Text, "--allow-network") {
					t.Fatal("install help includes AUR-only option")
				}
			case "source.add":
				for _, flag := range []string{"--kind", "--fingerprint", "--allowed-origin", "--key-file"} {
					if !strings.Contains(spaceTopic.Text, flag) {
						t.Fatalf("source add help missing %q", flag)
					}
				}
			case "source.list":
				if strings.Contains(spaceTopic.Text, "--kind") || strings.Contains(spaceTopic.Text, "--fingerprint") {
					t.Fatal("source list help includes source add-only option")
				}
			case "aur.build":
				for _, flag := range []string{"--commit", "--allow-network", "--offline"} {
					if !strings.Contains(spaceTopic.Text, flag) {
						t.Fatalf("aur build help missing %q", flag)
					}
				}
				if strings.Contains(spaceTopic.Text, "--root") {
					t.Fatal("aur build help includes rejected --root")
				}
			case "aur.search":
				if strings.Contains(spaceTopic.Text, "--commit") || strings.Contains(spaceTopic.Text, "--allow-network") {
					t.Fatal("aur search help includes invalid local option")
				}
			case "repair":
				for _, flag := range []string{"--checkpoint", "--quarantine", "--release-pins", "--cache-maintenance", "--acknowledge-operation", "--resolution"} {
					if !strings.Contains(spaceTopic.Text, flag) {
						t.Fatalf("repair help missing %q", flag)
					}
				}
			case "doctor":
				if strings.Contains(spaceTopic.Text, "--commit") || strings.Contains(spaceTopic.Text, "--checkpoint") {
					t.Fatal("doctor help includes unrelated local option")
				}
			}
		})
	}

	// ResolveHelp on groups and root direct forms.
	if topic, err := ResolveHelp(nil); err != nil || topic.Topic != "pscku" || topic.Kind != HelpRoot || topic.Path != nil {
		t.Fatalf("root ResolveHelp = %+v err=%v", topic, err)
	}
	if topic, err := ResolveHelp([]string{"source"}); err != nil || topic.Topic != "source" || topic.Kind != HelpGroup {
		t.Fatalf("source group ResolveHelp = %+v err=%v", topic, err)
	}
	if topic, err := ResolveHelp([]string{"aur"}); err != nil || topic.Topic != "aur" || topic.Kind != HelpGroup {
		t.Fatalf("aur group ResolveHelp = %+v err=%v", topic, err)
	}
}

func TestAllOptionMetadataApplicabilityCoverage(t *testing.T) {
	// Every option must be allowed or explicitly ignored for at least one
	// command, and every option has a canonical long name beginning with "--".
	for _, opt := range AllOptions() {
		if !strings.HasPrefix(opt.Name, "--") {
			t.Fatalf("option name %q does not use --long form", opt.Name)
		}
		covered := false
		for _, cmd := range AllCommands() {
			a, ok := ApplicabilityOf(opt.Name, cmd.Dotted)
			if !ok {
				t.Fatalf("ApplicabilityOf(%q,%q) not known", opt.Name, cmd.Dotted)
			}
			if a == ApplicabilityAllowed || a == ApplicabilityIgnored || a == ApplicabilitySourceOnMutation {
				covered = true
			}
		}
		if !covered {
			t.Fatalf("option %q has no applicable/ignored command", opt.Name)
		}
	}
}
