package cliargs

import (
	"strings"
	"testing"
)

func TestLogsGroupCLIContract(t *testing.T) {
	t.Run("metadata", func(t *testing.T) {
		want := []struct {
			dotted   string
			path     []string
			group    string
			summary  string
			usage    string
			mutating bool
		}{
			{
				"logs.status", []string{"logs", "status"}, "logs",
				"Show log layout, entry counts, and sizes read-only",
				"pscku logs status [options]", false,
			},
			{
				"logs.show", []string{"logs", "show"}, "logs",
				"Validate and display bounded log records read-only",
				"pscku logs show [options]", false,
			},
			{
				"logs.purge", []string{"logs", "purge"}, "logs",
				"Preview or confirm removal of canonical pscku log files",
				"pscku logs purge [--dry-run] [options]", true,
			},
		}
		for _, tc := range want {
			spec, ok := LookupCommandDotted(tc.dotted)
			if !ok {
				t.Fatalf("LookupCommandDotted(%q) not found", tc.dotted)
			}
			if !equalStrings(spec.Path, tc.path) || spec.Group != tc.group || spec.Usage != tc.usage {
				t.Fatalf("command %q metadata = %+v", tc.dotted, spec)
			}
			if spec.Summary != tc.summary {
				t.Fatalf("command %q Summary = %q, want %q", tc.dotted, spec.Summary, tc.summary)
			}
			if spec.Mutating != tc.mutating {
				t.Fatalf("command %q Mutating = %v, want %v", tc.dotted, spec.Mutating, tc.mutating)
			}
			if spec.Operands != "" {
				t.Fatalf("command %q Operands = %q, want empty", tc.dotted, spec.Operands)
			}
			if got, ok := LookupCommand(tc.path); !ok || got.Dotted != tc.dotted {
				t.Fatalf("LookupCommand(%q) = %+v ok=%v", tc.path, got, ok)
			}
		}

		group, ok := LookupGroup("logs")
		if !ok || group.Name != "logs" {
			t.Fatalf("LookupGroup(logs) = %+v ok=%v", group, ok)
		}
		if group.Summary != "Inspect or purge pscku user logs (status, show, purge)" {
			t.Fatalf("logs summary = %q", group.Summary)
		}
		if !equalStrings(group.Subcommands, []string{"logs.status", "logs.show", "logs.purge"}) {
			t.Fatalf("logs subcommands = %q", group.Subcommands)
		}

		// Command metadata order: logs.* after cache.prune and before repair.
		var dotted []string
		for _, cmd := range AllCommands() {
			dotted = append(dotted, cmd.Dotted)
		}
		cacheIdx, logsIdx, repairIdx := -1, -1, -1
		for i, name := range dotted {
			switch name {
			case "cache.prune":
				cacheIdx = i
			case "logs.status":
				logsIdx = i
			case "repair":
				repairIdx = i
			}
		}
		if cacheIdx < 0 || logsIdx != cacheIdx+1 || repairIdx != logsIdx+3 {
			t.Fatalf("logs command placement wrong: cache=%d logs=%d repair=%d (%v)", cacheIdx, logsIdx, repairIdx, dotted)
		}

		groups := AllGroups()
		if len(groups) != 4 || groups[3].Name != "logs" {
			t.Fatalf("groups = %+v", groups)
		}
	})

	t.Run("root help group order", func(t *testing.T) {
		root := makeHelpTopic(nil, HelpRoot)
		lines := strings.Split(root.Text, "\n")
		idx := map[string]int{}
		for i, line := range lines {
			trimmed := strings.TrimSpace(line)
			for _, name := range []string{"source", "aur", "cache", "logs", "repair"} {
				if strings.HasPrefix(trimmed, name+" ") {
					if _, exists := idx[name]; !exists {
						idx[name] = i
					}
				}
			}
		}
		for _, name := range []string{"source", "aur", "cache", "logs", "repair"} {
			if _, ok := idx[name]; !ok {
				t.Fatalf("root help missing %q line:\n%s", name, root.Text)
			}
		}
		if !(idx["source"] < idx["aur"] && idx["aur"] < idx["cache"] && idx["cache"] < idx["logs"] && idx["logs"] < idx["repair"]) {
			t.Fatalf("root help group order wrong: %v\n%s", idx, root.Text)
		}

		var logsLine string
		for _, line := range lines {
			if strings.HasPrefix(strings.TrimSpace(line), "logs ") {
				logsLine = line
				break
			}
		}
		for _, token := range []string{"logs", "status", "show", "purge"} {
			if !strings.Contains(logsLine, token) {
				t.Fatalf("root help logs line %q missing %q", logsLine, token)
			}
		}
	})

	t.Run("group help", func(t *testing.T) {
		for _, argv := range [][]string{
			{"logs", "--help"},
			{"logs", "-h"},
			{"help", "logs"},
		} {
			res := parseMustOK(t, argv)
			if res.Outcome != OutcomeHelp || res.Help == nil {
				t.Fatalf("Parse(%q) = %+v", argv, res)
			}
			if res.Help.Topic != "logs" || res.Help.Kind != HelpGroup {
				t.Fatalf("Parse(%q) topic=%q kind=%q", argv, res.Help.Topic, res.Help.Kind)
			}
			text := res.Help.Text
			wantUsage := "pscku logs <status|show|purge> [options] [--] [operands...]"
			if !strings.Contains(text, wantUsage) {
				t.Fatalf("logs group help missing usage %q:\n%s", wantUsage, text)
			}
			for _, sub := range []string{"status", "show", "purge"} {
				if !strings.Contains(text, sub) {
					t.Fatalf("logs group help missing subcommand %q", sub)
				}
			}
			for _, flag := range []string{"-h, --help", "--version", "--json", "--color", "--no-color", "--quiet", "--verbose", "--no-input"} {
				if !strings.Contains(text, flag) {
					t.Fatalf("logs group help missing presentation flag %q", flag)
				}
			}
			for _, flag := range []string{"--dry-run", "--yes", "--config", "--no-config", "--profile", "--offline", "--root", "--source", "--plan-digest", "--kind", "--commit", "--allow-network"} {
				if strings.Contains(text, flag) {
					t.Fatalf("logs group help should not advertise %q:\n%s", flag, text)
				}
			}
		}
	})

	t.Run("command help content", func(t *testing.T) {
		cases := []struct {
			topic  string
			forms  [][]string
			usage  string
			checks []string
			deny   []string
		}{
			{
				"logs.status",
				[][]string{
					{"help", "logs", "status"},
					{"help", "logs.status"},
					{"logs", "status", "--help"},
					{"logs", "status", "-h"},
				},
				"pscku logs status [options]",
				[]string{"Read-only command."},
				[]string{"--dry-run", "--yes", "--config", "--offline", "--root", "--source", "--kind", "--commit", "--allow-network"},
			},
			{
				"logs.show",
				[][]string{
					{"help", "logs", "show"},
					{"help", "logs.show"},
					{"logs", "show", "--help"},
					{"logs", "show", "-h"},
				},
				"pscku logs show [options]",
				[]string{"Read-only command."},
				[]string{"--dry-run", "--yes", "--config", "--offline", "--root", "--source", "--kind", "--commit", "--allow-network"},
			},
			{
				"logs.purge",
				[][]string{
					{"help", "logs", "purge"},
					{"help", "logs.purge"},
					{"logs", "purge", "--help"},
					{"logs", "purge", "-h"},
				},
				"pscku logs purge [--dry-run] [options]",
				[]string{"--dry-run", "mutating", "defaults to No", "no unattended purge mode"},
				[]string{"--yes", "--config", "--offline", "--root", "--source", "--kind", "--commit", "--allow-network"},
			},
		}
		for _, tc := range cases {
			t.Run(tc.topic, func(t *testing.T) {
				var firstText string
				for _, argv := range tc.forms {
					res := parseMustOK(t, argv)
					if res.Outcome != OutcomeHelp || res.Help == nil {
						t.Fatalf("Parse(%q) = %+v", argv, res)
					}
					if res.Help.Topic != tc.topic || res.Help.Kind != HelpCommand {
						t.Fatalf("Parse(%q) topic=%q kind=%q", argv, res.Help.Topic, res.Help.Kind)
					}
					text := res.Help.Text
					if firstText == "" {
						firstText = text
					} else if text != firstText {
						t.Fatalf("help text for %q differs across forms", tc.topic)
					}
					if !strings.Contains(text, tc.usage) {
						t.Fatalf("help for %q missing usage %q:\n%s", tc.topic, tc.usage, text)
					}
					for _, want := range tc.checks {
						if !strings.Contains(text, want) {
							t.Fatalf("help for %q missing %q:\n%s", tc.topic, want, text)
						}
					}
					for _, deny := range tc.deny {
						if strings.Contains(text, deny) {
							t.Fatalf("help for %q includes rejected %q:\n%s", tc.topic, deny, text)
						}
					}
				}
			})
		}

		// ResolveHelp space and dotted forms agree.
		for _, argv := range [][]string{
			{"logs", "status"},
			{"logs", "show"},
			{"logs", "purge"},
		} {
			space, err := ResolveHelp(argv)
			if err != nil {
				t.Fatalf("ResolveHelp(%q) error: %v", argv, err)
			}
			dotted, err := ResolveHelp([]string{strings.Join(argv, ".")})
			if err != nil {
				t.Fatalf("ResolveHelp(%q) error: %v", strings.Join(argv, "."), err)
			}
			if space.Text != dotted.Text || space.Topic != strings.Join(argv, ".") {
				t.Fatalf("help mismatch for %q", strings.Join(argv, "."))
			}
		}
	})
}

func TestLogsAcceptedFlags(t *testing.T) {
	common := []string{"--json", "--color=never", "--quiet", "--no-input"}

	for _, name := range []string{"status", "show", "purge"} {
		t.Run("logs."+name, func(t *testing.T) {
			variants := [][]string{
				{"logs", name},
				append(append([]string{}, []string{"logs", name}...), common...),
				{"--json", "logs", name},
				{"logs", name, "--no-color", "--verbose", "--json"},
				{"logs", name, "--color", "always"},
				{"logs", name, "--color=auto", "--no-input"},
				{"logs", "--json", name},
			}
			for _, argv := range variants {
				res := parseMustOK(t, argv)
				if res.Command != "logs."+name || res.Outcome != OutcomeExecute {
					t.Fatalf("Parse(%q) = %+v", argv, res)
				}
			}
		})
	}

	res := parseMustOK(t, append([]string{"logs", "purge", "--dry-run"}, common...))
	if !res.Options.DryRun || res.Command != "logs.purge" || res.Outcome != OutcomeExecute {
		t.Fatalf("logs purge dry-run result = %+v", res)
	}

	for _, argv := range [][]string{
		{"logs", "status", "--version"},
		{"logs", "show", "--version", "--dry-run"},
		{"logs", "purge", "--version", "--offline"},
		{"logs", "--version"},
		{"--verbose", "--version", "logs", "purge"},
	} {
		res := parseMustOK(t, argv)
		if res.Outcome != OutcomeVersion {
			t.Fatalf("Parse(%q) outcome = %q, want version", argv, res.Outcome)
		}
	}
}

func TestLogsRejectedFlags(t *testing.T) {
	t.Run("unsupported options per subcommand", func(t *testing.T) {
		for _, sub := range []string{"status", "show", "purge"} {
			argvCases := [][]string{
				{"logs", sub, "--yes"},
				{"logs", sub, "--plan-digest", planDigest},
				{"logs", sub, "--config", "a.json"},
				{"logs", sub, "--no-config"},
				{"logs", sub, "--profile", "work"},
				{"logs", sub, "--offline"},
				{"logs", sub, "--root", "/mnt"},
				{"logs", sub, "--source", "official"},
				{"logs", sub, "--source", "external"},
				{"logs", sub, "--source", "aur"},
				{"logs", sub, "--kind", "manifest"},
				{"logs", sub, "--kind", "pacman-repo"},
				{"logs", sub, "--fingerprint", fp40},
				{"logs", sub, "--allowed-origin", "https://example.invalid"},
				{"logs", sub, "--key-file", "/tmp/key.asc"},
				{"logs", sub, "--commit", sha40},
				{"logs", sub, "--allow-network"},
				{"logs", sub, "--checkpoint"},
				{"logs", sub, "--quarantine"},
				{"logs", sub, "--release-pins"},
				{"logs", sub, "--cache-maintenance"},
				{"logs", sub, "--acknowledge-operation", "op-1"},
				{"logs", sub, "--resolution", "no-change-verified"},
			}
			for _, argv := range argvCases {
				t.Run(strings.Join(argv, " "), func(t *testing.T) {
					res, err := parseMustErr(t, argv, CodeUnsupportedFlag, ExitUsage)
					if res.Command != "logs."+sub {
						t.Fatalf("command = %q, want logs.%s", res.Command, sub)
					}
					if err.Details["command"] != "logs."+sub {
						t.Fatalf("details command = %#v", err.Details["command"])
					}
					if err.Details["option"] == nil || err.Details["argument_index"] == nil {
						t.Fatalf("details incomplete: %#v", err.Details)
					}
					if err.Hint == "" {
						t.Fatal("hint is empty")
					}
				})
			}
		}
	})

	t.Run("dry-run rejected on status and show", func(t *testing.T) {
		for _, sub := range []string{"status", "show"} {
			for _, argv := range [][]string{
				{"logs", sub, "--dry-run"},
				{"--dry-run", "logs", sub},
				{"logs", "--dry-run", sub},
			} {
				res, _ := parseMustErr(t, argv, CodeUnsupportedFlag, ExitUsage)
				if res.Command != "logs."+sub {
					t.Fatalf("command = %q for %q", res.Command, argv)
				}
			}
		}
	})

	t.Run("source external and aur are usage errors not policy", func(t *testing.T) {
		for _, sub := range []string{"status", "show", "purge"} {
			for _, src := range []string{"external", "aur"} {
				for _, argv := range [][]string{
					{"logs", sub, "--source", src},
					{"--source", src, "logs", sub},
					{"--source=" + src, "logs", sub, "--dry-run"},
				} {
					res, err := parseMustErr(t, argv, CodeUnsupportedFlag, ExitUsage)
					if err.Code == CodePolicySourceUnsupported || err.ExitCode != ExitUsage {
						t.Fatalf("unexpected policy result for %q: %+v", argv, err)
					}
					if res.Command != "logs."+sub {
						t.Fatalf("command = %q for %q", res.Command, argv)
					}
				}
			}
		}
	})

	t.Run("kind pacman-repo parity exception with cache", func(t *testing.T) {
		for _, argv := range [][]string{
			{"logs", "status", "--kind", "pacman-repo"},
			{"logs", "show", "--kind=pacman-repo"},
			{"logs", "purge", "--dry-run", "--kind", "pacman-repo"},
			{"--kind", "pacman-repo", "logs", "purge"},
		} {
			res, err := parseMustErr(t, argv, CodeUnsupportedFlag, ExitUsage)
			if err.ExitCode != ExitUsage {
				t.Fatalf("exit = %d for %q", err.ExitCode, argv)
			}
			if res.Command == "" || !strings.HasPrefix(res.Command, "logs.") {
				t.Fatalf("command field = %q for %q", res.Command, argv)
			}
		}
		// Existing policy behavior for other non-cache, non-logs commands remains.
		parseMustErr(t, []string{"--kind", "pacman-repo", "search", "foo"}, CodePolicySourceUnsupported, ExitPolicy)
		parseMustErr(t, []string{"search", "--kind", "pacman-repo", "foo"}, CodePolicySourceUnsupported, ExitPolicy)
	})

	t.Run("logs-specific unsupported hints", func(t *testing.T) {
		_, err := parseMustErr(t, []string{"logs", "status", "--offline"}, CodeUnsupportedFlag, ExitUsage)
		if !strings.Contains(err.Hint, "presentation") || !strings.Contains(err.Hint, "logs purge") {
			t.Fatalf("logs status hint = %q", err.Hint)
		}
		_, err = parseMustErr(t, []string{"logs", "purge", "--yes"}, CodeUnsupportedFlag, ExitUsage)
		if !strings.Contains(err.Hint, "no unattended purge mode") {
			t.Fatalf("logs purge --yes hint = %q", err.Hint)
		}
		if strings.Contains(err.Hint, "cache") {
			t.Fatalf("logs purge hint mentions cache: %q", err.Hint)
		}
		_, err = parseMustErr(t, []string{"logs", "show", "--config", "a.json"}, CodeUnsupportedFlag, ExitUsage)
		if !strings.Contains(err.Hint, "presentation") {
			t.Fatalf("logs show config hint = %q", err.Hint)
		}
	})

	t.Run("unknown flags and invalid boolean values", func(t *testing.T) {
		for _, argv := range [][]string{
			{"logs", "status", "--bogus"},
			{"logs", "purge", "--bogus=secret"},
			{"logs", "show", "--tail", "10"},
			{"logs", "show", "--follow"},
			{"logs", "status", "--lines", "20"},
			{"logs", "purge", "--force"},
			{"logs", "purge", "--all"},
		} {
			_, err := parseMustErr(t, argv, CodeUnknownFlag, ExitUsage)
			if err.Hint == "" {
				t.Fatalf("unknown flag hint empty for %q", argv)
			}
		}
		for _, argv := range [][]string{
			{"logs", "status", "--json=true"},
			{"logs", "purge", "--dry-run=1"},
			{"logs", "purge", "--dry-run=true"},
			{"logs", "show", "--no-input=1"},
			{"logs", "status", "--quiet=yes"},
			{"logs", "status", "-h=true"},
		} {
			parseMustErr(t, argv, CodeInvalidArgument, ExitUsage)
		}
	})

	t.Run("repeats and conflicts precede applicability", func(t *testing.T) {
		for _, argv := range [][]string{
			{"logs", "status", "--json", "--json"},
			{"logs", "purge", "--dry-run", "--dry-run"},
			{"logs", "purge", "--color", "always", "--color", "never"},
			{"logs", "status", "--config", "a.json", "--no-config"},
			{"logs", "show", "--profile", "work", "--no-config"},
			{"logs", "purge", "--quiet", "--verbose"},
			{"logs", "status", "--no-color", "--color=always"},
			{"logs", "status", "--dry-run", "--dry-run", "--offline"},
			{"logs", "purge", "--dry-run", "--yes", "--yes"},
		} {
			parseMustErr(t, argv, CodeConflict, ExitUsage)
		}
	})
}

func TestLogsCommandPathErrors(t *testing.T) {
	t.Run("missing subcommand generic details", func(t *testing.T) {
		cases := []struct {
			name    string
			argv    []string
			wantIdx any
		}{
			{"bare logs", []string{"logs"}, 2},
			{"logs after terminator", []string{"logs", "--"}, 2},
			{"logs after json", []string{"--json", "logs"}, 3},
			{"logs after two options", []string{"--json", "--quiet", "logs"}, 4},
			{"logs with dry-run flag", []string{"logs", "--dry-run"}, 2},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				res, err := parseMustErr(t, tc.argv, CodeMissingArgument, ExitUsage)
				if res.Command != "logs" || !res.IsGroup {
					t.Fatalf("result = %+v", res)
				}
				if err.Details["command"] != "logs" {
					t.Fatalf("details command = %#v, want logs", err.Details["command"])
				}
				if err.Details["argument_index"] != tc.wantIdx {
					t.Fatalf("details argument_index = %#v, want %#v", err.Details["argument_index"], tc.wantIdx)
				}
				if len(err.Details) != 2 {
					t.Fatalf("details should be generic (command, argument_index): %#v", err.Details)
				}
			})
		}
	})

	t.Run("missing subcommand precedes applicability", func(t *testing.T) {
		for _, argv := range [][]string{
			{"logs", "--offline"},
			{"logs", "--config", "a.json"},
			{"logs", "--yes"},
			{"logs", "--source", "aur"},
			{"logs", "--kind", "pacman-repo"},
		} {
			res, err := parseMustErr(t, argv, CodeMissingArgument, ExitUsage)
			if res.Command != "logs" || err.Details["command"] != "logs" {
				t.Fatalf("result = %+v err=%+v for %q", res, err, argv)
			}
		}
	})

	t.Run("unknown subcommands and dotted tokens", func(t *testing.T) {
		for _, sub := range []string{"bogus", "statuz", "prune", "tail", "follow", "clear", "log"} {
			res, err := parseMustErr(t, []string{"logs", sub}, CodeUnknownCommand, ExitUsage)
			if res.Command != "" {
				t.Fatalf("unknown subcommand %q resolved command = %q, want empty", sub, res.Command)
			}
			if err.Hint == "" {
				t.Fatalf("unknown subcommand %q empty hint", sub)
			}
		}
		parseMustErr(t, []string{"logs", "prune"}, CodeUnknownCommand, ExitUsage)
		parseMustErr(t, []string{"logs", "tail"}, CodeUnknownCommand, ExitUsage)
		parseMustErr(t, []string{"logs", "bogus", "--help"}, CodeUnknownCommand, ExitUsage)
		parseMustErr(t, []string{"logs", "prune", "--help"}, CodeUnknownCommand, ExitUsage)
		for _, token := range []string{"logs.status", "logs.show", "logs.purge", "logs.bogus"} {
			res, _ := parseMustErr(t, []string{token}, CodeUnknownCommand, ExitUsage)
			if res.Command != "" {
				t.Fatalf("dotted token %q resolved command = %q, want empty", token, res.Command)
			}
		}
	})

	t.Run("operands are preserved for app rejection", func(t *testing.T) {
		cases := []struct {
			name         string
			argv         []string
			wantCommand  string
			wantOperands []string
			wantTerm     bool
		}{
			{"status extra", []string{"logs", "status", "extra"}, "logs.status", []string{"extra"}, false},
			{"show after terminator", []string{"logs", "show", "--", "extra"}, "logs.show", []string{"extra"}, true},
			{"purge operand", []string{"logs", "purge", "foo"}, "logs.purge", []string{"foo"}, false},
			{"purge dry-run operand", []string{"logs", "purge", "--dry-run", "foo", "bar"}, "logs.purge", []string{"foo", "bar"}, false},
			{"status multiple operands", []string{"logs", "status", "--json", "a", "b"}, "logs.status", []string{"a", "b"}, false},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				res := parseMustOK(t, tc.argv)
				if res.Outcome != OutcomeExecute || res.Command != tc.wantCommand {
					t.Fatalf("result = %+v", res)
				}
				if !equalStrings(res.Operands, tc.wantOperands) {
					t.Fatalf("operands = %q, want %q", res.Operands, tc.wantOperands)
				}
				if res.Terminated != tc.wantTerm {
					t.Fatalf("terminated = %v, want %v", res.Terminated, tc.wantTerm)
				}
			})
		}
	})

	t.Run("help and version short-circuits", func(t *testing.T) {
		res := parseMustOK(t, []string{"logs", "purge", "--help", "--bogus", "--offline", "extra"})
		if res.Outcome != OutcomeHelp || res.Help == nil || res.Help.Topic != "logs.purge" {
			t.Fatalf("logs purge help = %+v help=%+v", res, res.Help)
		}
		res = parseMustOK(t, []string{"logs", "--help", "--bogus"})
		if res.Outcome != OutcomeHelp || res.Help == nil || res.Help.Topic != "logs" || res.Help.Kind != HelpGroup {
			t.Fatalf("logs group help = %+v help=%+v", res, res.Help)
		}
		res = parseMustOK(t, []string{"logs", "status", "--help", "--bogus"})
		if res.Outcome != OutcomeHelp || res.Help == nil || res.Help.Topic != "logs.status" {
			t.Fatalf("logs status help = %+v help=%+v", res, res.Help)
		}
		res = parseMustOK(t, []string{"logs", "--version"})
		if res.Outcome != OutcomeVersion {
			t.Fatalf("logs --version outcome = %q", res.Outcome)
		}
		res = parseMustOK(t, []string{"logs", "show", "--version", "--dry-run"})
		if res.Outcome != OutcomeVersion || res.Command != "logs.show" {
			t.Fatalf("logs show version = %+v", res)
		}
		parseMustErr(t, []string{"logs", "status", "--version", "--bogus"}, CodeUnknownFlag, ExitUsage)
		parseMustErr(t, []string{"--version", "--bogus", "logs", "status"}, CodeUnknownFlag, ExitUsage)
		parseMustErr(t, []string{"logs", "bogus", "--version"}, CodeUnknownCommand, ExitUsage)
		parseMustErr(t, []string{"help", "logs.show", "--bogus"}, CodeUnknownFlag, ExitUsage)
	})

	t.Run("help topics resolve via ResolveHelp", func(t *testing.T) {
		for _, topic := range []string{"logs", "logs.status", "logs.show", "logs.purge"} {
			got, err := ResolveHelp([]string{topic})
			if err != nil {
				t.Fatalf("ResolveHelp(%q) error: %v", topic, err)
			}
			wantKind := HelpCommand
			if topic == "logs" {
				wantKind = HelpGroup
			}
			if got.Topic != topic || got.Kind != wantKind {
				t.Fatalf("ResolveHelp(%q) = %+v", topic, got)
			}
		}
		parseMustErr(t, []string{"help", "logs", "bogus"}, CodeUnknownCommand, ExitUsage)
		parseMustErr(t, []string{"help", "logs.bogus"}, CodeUnknownCommand, ExitUsage)
		parseMustErr(t, []string{"help", "logs", "status", "extra"}, CodeInvalidArgument, ExitUsage)
		parseMustErr(t, []string{"help", "logs.status.extra"}, CodeInvalidArgument, ExitUsage)
		parseMustErr(t, []string{"help", "logs..status"}, CodeInvalidArgument, ExitUsage)
	})

	t.Run("option metadata for logs commands", func(t *testing.T) {
		for _, cmd := range []string{"logs.status", "logs.show", "logs.purge"} {
			opts := OptionsForCommand(cmd)
			wantCommon := []string{"--help", "--version", "--json", "--color", "--no-color", "--quiet", "--verbose", "--no-input"}
			for _, name := range wantCommon {
				if !containsOptionNamed(opts, name) {
					t.Fatalf("%s missing allowed option %s", cmd, name)
				}
			}
			for _, name := range []string{"--config", "--no-config", "--profile", "--offline", "--root", "--source", "--yes", "--plan-digest", "--commit", "--allow-network", "--kind", "--fingerprint", "--allowed-origin", "--key-file", "--checkpoint", "--quarantine", "--release-pins", "--cache-maintenance", "--acknowledge-operation", "--resolution"} {
				if containsOptionNamed(opts, name) {
					t.Fatalf("%s unexpectedly includes %s", cmd, name)
				}
			}
			if cmd == "logs.purge" {
				if !containsOptionNamed(opts, "--dry-run") {
					t.Fatal("logs.purge missing allowed --dry-run")
				}
			} else if containsOptionNamed(opts, "--dry-run") {
				t.Fatalf("%s unexpectedly includes --dry-run", cmd)
			}
		}
	})

	t.Run("group common options exclude dry-run", func(t *testing.T) {
		group, ok := LookupGroup("logs")
		if !ok {
			t.Fatal("LookupGroup(logs) not found")
		}
		common := groupCommonOptions(group.Name)
		if containsOptionNamed(common, "--dry-run") {
			t.Fatal("logs group common options must not include --dry-run")
		}
		for _, name := range []string{"--help", "--version", "--json", "--color", "--no-color", "--quiet", "--verbose", "--no-input"} {
			if !containsOptionNamed(common, name) {
				t.Fatalf("logs group common options missing %s", name)
			}
		}
		for _, spec := range AllOptions() {
			if containsOptionNamed(common, spec.Name) {
				for _, cmd := range []string{"logs.status", "logs.show", "logs.purge"} {
					a, known := ApplicabilityOf(spec.Name, cmd)
					if !known || a != ApplicabilityAllowed {
						t.Fatalf("group common option %s not allowed on %s: %v %v", spec.Name, cmd, a, known)
					}
				}
			}
		}
	})
}
