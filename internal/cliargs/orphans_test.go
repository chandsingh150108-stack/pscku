package cliargs

import (
	"strings"
	"testing"
)

var orphanNewOptionNames = []string{"--orphans", "--include-foreign", "--include-optional", "--keep"}

func orphanRequireIntDetail(t *testing.T, err *Error, key string, want int) {
	t.Helper()
	got, ok := err.Details[key].(int)
	if !ok || got != want {
		t.Fatalf("details[%q] = %#v, want int %d (details=%#v)", key, err.Details[key], want, err.Details)
	}
}

func orphanOccurrence(t *testing.T, res *Result, name string, occurrence int) OptionOccurrence {
	t.Helper()
	seen := 0
	for _, occ := range res.Options.Occurrences {
		if occ.Name != name {
			continue
		}
		seen++
		if seen == occurrence {
			return occ
		}
	}
	t.Fatalf("occurrence %d of %s not found in %+v", occurrence, name, res.Options.Occurrences)
	return OptionOccurrence{}
}

func TestOrphansOptionsMetadataAndHelp(t *testing.T) {
	t.Run("exact option metadata", func(t *testing.T) {
		options := AllOptions()
		if len(options) != 33 {
			t.Fatalf("option count = %d, want 33", len(options))
		}
		want := []struct {
			name        string
			arity       OptionArity
			repeatable  bool
			valueName   string
			rejectDash  bool
			description string
		}{
			{
				"--orphans", OptionFlag, false, "", false,
				"Select the protected-root orphan cleanup mode on remove; takes zero operands and rejects --root.",
			},
			{
				"--include-foreign", OptionFlag, false, "", false,
				"Allow removal of foreign packages as an orphan-only opt-in; requires --orphans.",
			},
			{
				"--include-optional", OptionFlag, false, "", false,
				"Allow removal of optional dependencies as an orphan-only opt-in; requires --orphans.",
			},
			{
				"--keep", OptionValue, true, "<pkg>", true,
				"Protect exact installed package names as repeatable orphan-only roots; requires --orphans.",
			},
		}
		for _, w := range want {
			spec, ok := LookupOption(w.name)
			if !ok {
				t.Fatalf("LookupOption(%q) not found", w.name)
			}
			if spec.Name != w.name || spec.Arity != w.arity || spec.Repeatable != w.repeatable ||
				spec.ValueName != w.valueName || spec.RejectLeadingDash != w.rejectDash ||
				spec.Description != w.description {
				t.Fatalf("option %q metadata = %+v", w.name, spec)
			}
		}
		removeOpts := OptionsForCommand("remove")
		for _, name := range orphanNewOptionNames {
			if !containsOptionNamed(removeOpts, name) {
				t.Fatalf("OptionsForCommand(remove) missing %s", name)
			}
		}
		for _, cmd := range []string{
			"search", "info", "install", "upgrade", "upgradeable", "list",
			"source.add", "source.list", "source.remove", "source.enable", "source.disable",
			"aur.search", "aur.info", "aur.review", "aur.build", "aur.install",
			"cache.status", "cache.verify", "cache.prune",
			"logs.status", "logs.show", "logs.purge",
			"repair", "doctor", "version", "help",
		} {
			opts := OptionsForCommand(cmd)
			for _, name := range orphanNewOptionNames {
				if containsOptionNamed(opts, name) {
					t.Fatalf("OptionsForCommand(%q) unexpectedly includes %s", cmd, name)
				}
			}
		}
	})

	t.Run("command count and root help order unchanged", func(t *testing.T) {
		if len(AllCommands()) != 27 {
			t.Fatalf("command count = %d, want 27", len(AllCommands()))
		}
		root := makeHelpTopic(nil, HelpRoot)
		lines := strings.Split(root.Text, "\n")
		var order []string
		wantOrder := []string{
			"search", "info", "install", "remove", "upgrade", "upgradeable", "list",
			"source", "aur", "cache", "logs", "repair", "doctor", "version", "help",
		}
		for _, line := range lines {
			trimmed := strings.TrimSpace(line)
			for _, name := range wantOrder {
				if strings.HasPrefix(trimmed, name+" ") {
					order = append(order, name)
					break
				}
			}
		}
		if !equalStrings(order, wantOrder) {
			t.Fatalf("root help order = %v, want %v\n%s", order, wantOrder, root.Text)
		}
		removeLines := 0
		for _, line := range lines {
			if strings.HasPrefix(strings.TrimSpace(line), "remove ") {
				removeLines++
			}
		}
		if removeLines != 1 {
			t.Fatalf("root help remove lines = %d, want 1\n%s", removeLines, root.Text)
		}
		for _, name := range orphanNewOptionNames {
			if strings.Contains(root.Text, name) {
				t.Fatalf("root help unexpectedly advertises %s:\n%s", name, root.Text)
			}
		}
	})

	t.Run("remove help forms and exact usage lines", func(t *testing.T) {
		forms := [][]string{
			{"help", "remove"},
			{"remove", "--help"},
			{"remove", "-h"},
			{"remove", "--orphans", "--help"},
			{"--help", "remove"},
		}
		usageOrdinary := "pscku remove <pkg>... [options]"
		usageOrphans := "pscku remove --orphans [--include-foreign] [--include-optional] [--keep <pkg>]... [options]"
		var first string
		for _, argv := range forms {
			res := parseMustOK(t, argv)
			if res.Outcome != OutcomeHelp || res.Help == nil {
				t.Fatalf("Parse(%q) = %+v", argv, res)
			}
			if res.Help.Topic != "remove" || res.Help.Kind != HelpCommand {
				t.Fatalf("Parse(%q) help topic = %+v", argv, res.Help)
			}
			text := res.Help.Text
			if first == "" {
				first = text
			} else if text != first {
				t.Fatalf("remove help text differs for form %q", argv)
			}
			if !strings.Contains(text, "Usage:\n  "+usageOrdinary+"\n  "+usageOrphans+"\n") {
				t.Fatalf("remove help missing both usage lines:\n%s", text)
			}
			for _, want := range []string{
				"protected-root orphan cleanup mode",
				"takes zero operands",
				"orphan-only opt-in",
				"repeatable orphan-only",
				"requires --orphans",
				"read-only preview",
				"--orphans",
				"--include-foreign",
				"--include-optional",
				"--keep <pkg> (repeatable)",
			} {
				if !strings.Contains(text, want) {
					t.Fatalf("remove help missing %q:\n%s", want, text)
				}
			}
			for _, denied := range []string{
				"--recursive", "--no-save", "--noconfirm", "--nosave", "--nodeps", "-Rns",
			} {
				if strings.Contains(text, denied) {
					t.Fatalf("remove help advertises forbidden %q:\n%s", denied, text)
				}
			}
		}
		// Deterministic resolver text matches parsed help.
		topic, err := ResolveHelp([]string{"remove"})
		if err != nil || topic.Topic != "remove" || topic.Text != first {
			t.Fatalf("ResolveHelp(remove) = %+v err=%v", topic, err)
		}
	})

	t.Run("group help does not advertise new options", func(t *testing.T) {
		for _, group := range []string{"source", "aur", "cache", "logs"} {
			topic := makeHelpTopic([]string{group}, HelpGroup)
			for _, name := range orphanNewOptionNames {
				if strings.Contains(topic.Text, name) {
					t.Fatalf("%s group help advertises %s:\n%s", group, name, topic.Text)
				}
			}
		}
	})
}

func TestOrphansGrammarPlacementAndTerminator(t *testing.T) {
	t.Run("valid forms parse exact options", func(t *testing.T) {
		cases := []struct {
			name            string
			argv            []string
			orphans         bool
			includeForeign  bool
			includeOptional bool
			keep            []string
			operands        []string
			terminated      bool
		}{
			{"minimal", []string{"remove", "--orphans"}, true, false, false, nil, nil, false},
			{"options before command", []string{"--orphans", "remove"}, true, false, false, nil, nil, false},
			{"all mode flags", []string{"remove", "--orphans", "--include-foreign", "--include-optional"}, true, true, true, nil, nil, false},
			{"flags before command", []string{"--include-foreign", "--orphans", "--include-optional", "remove"}, true, true, true, nil, nil, false},
			{"keep separate", []string{"remove", "--orphans", "--keep", "foo"}, true, false, false, []string{"foo"}, nil, false},
			{"keep attached", []string{"remove", "--orphans", "--keep=foo"}, true, false, false, []string{"foo"}, nil, false},
			{"keep before command", []string{"--keep", "foo", "remove", "--orphans"}, true, false, false, []string{"foo"}, nil, false},
			{"keep attached before command", []string{"--keep=foo", "remove", "--orphans"}, true, false, false, []string{"foo"}, nil, false},
			{"duplicate keep values retained raw", []string{"remove", "--orphans", "--keep", "foo", "--keep=foo"}, true, false, false, []string{"foo", "foo"}, nil, false},
			{"malformed keep left for step9", []string{"remove", "--orphans", "--keep=-x"}, true, false, false, []string{"-x"}, nil, false},
			{"terminator ends options", []string{"remove", "--orphans", "--", "--keep", "foo"}, true, false, false, nil, []string{"--keep", "foo"}, true},
			{"terminator before orphans makes operand", []string{"remove", "--", "--orphans"}, false, false, false, nil, []string{"--orphans"}, true},
			{"terminator before command", []string{"--", "remove", "--orphans"}, false, false, false, nil, []string{"--orphans"}, true},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				res := parseMustOK(t, tc.argv)
				if res.Outcome != OutcomeExecute || res.Command != "remove" {
					t.Fatalf("result = %+v", res)
				}
				o := res.Options
				if o.Orphans != tc.orphans || o.IncludeForeign != tc.includeForeign || o.IncludeOptional != tc.includeOptional {
					t.Fatalf("options = %+v, want orphans=%v foreign=%v optional=%v", o, tc.orphans, tc.includeForeign, tc.includeOptional)
				}
				if !equalStrings(o.Keep, tc.keep) {
					t.Fatalf("keep = %q, want %q", o.Keep, tc.keep)
				}
				if !equalStrings(res.Operands, tc.operands) {
					t.Fatalf("operands = %q, want %q", res.Operands, tc.operands)
				}
				if res.Terminated != tc.terminated {
					t.Fatalf("terminated = %v, want %v", res.Terminated, tc.terminated)
				}
			})
		}
	})

	t.Run("parser syntax errors", func(t *testing.T) {
		cases := []struct {
			name    string
			argv    []string
			code    string
			wantOpt string
			wantIdx int
		}{
			{"keep separate leading dash", []string{"remove", "--orphans", "--keep", "-x"}, CodeMissingArgument, "--keep", 3},
			{"keep separate lone dash", []string{"remove", "--orphans", "--keep", "-"}, CodeMissingArgument, "--keep", 3},
			{"keep missing at end", []string{"remove", "--orphans", "--keep"}, CodeMissingArgument, "--keep", 3},
			{"keep next token option", []string{"remove", "--orphans", "--keep", "--dry-run"}, CodeMissingArgument, "--keep", 3},
			{"keep empty attached", []string{"remove", "--orphans", "--keep="}, CodeInvalidArgument, "--keep", 3},
			{"keep empty separate", []string{"remove", "--orphans", "--keep", ""}, CodeInvalidArgument, "--keep", 3},
			{"keep control tab", []string{"remove", "--orphans", "--keep", "foo\tbar"}, CodeInvalidArgument, "--keep", 3},
			{"keep control newline attached", []string{"remove", "--orphans", "--keep=foo\nbar"}, CodeInvalidArgument, "--keep", 3},
			{"keep NUL", []string{"remove", "--orphans", "--keep", "foo\x00bar"}, CodeInvalidArgument, "--keep", 3},
			{"keep ESC attached", []string{"remove", "--orphans", "--keep=foo\x1bbar"}, CodeInvalidArgument, "--keep", 3},
			{"keep delete", []string{"remove", "--orphans", "--keep=foo\x7fbar"}, CodeInvalidArgument, "--keep", 3},
			{"orphans boolean value", []string{"remove", "--orphans=true"}, CodeInvalidArgument, "--orphans", 2},
			{"include-foreign boolean value", []string{"remove", "--orphans", "--include-foreign=true"}, CodeInvalidArgument, "--include-foreign", 3},
			{"include-optional boolean value", []string{"remove", "--orphans", "--include-optional=1"}, CodeInvalidArgument, "--include-optional", 3},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				_, err := parseMustErr(t, tc.argv, tc.code, ExitUsage)
				if err.Details["option"] != tc.wantOpt {
					t.Fatalf("details option = %#v, want %q", err.Details["option"], tc.wantOpt)
				}
				orphanRequireIntDetail(t, err, "argument_index", tc.wantIdx)
			})
		}
	})

	t.Run("no panic on adversarial keep forms", func(t *testing.T) {
		for _, argv := range [][]string{
			{"remove", "--orphans", "--keep", "--"},
			{"remove", "--orphans", "--keep=--"},
			{"remove", "--orphans", "--keep", "-"},
			{"remove", "--orphans", "--keep=-"},
			{"remove", "--orphans", "--keep", "a=b"},
			{"remove", "--orphans", "--keep=a=b"},
		} {
			_, _ = Parse(argv)
		}
	})
}

func TestOrphansApplicabilityAndUnsupported(t *testing.T) {
	newOptionTokens := map[string][]string{
		"--orphans":          {"--orphans"},
		"--include-foreign":  {"--include-foreign"},
		"--include-optional": {"--include-optional"},
		"--keep":             {"--keep", "foo"},
	}

	t.Run("ApplicabilityOf matrix", func(t *testing.T) {
		for _, opt := range orphanNewOptionNames {
			for _, cmd := range AllCommands() {
				got, known := ApplicabilityOf(opt, cmd.Dotted)
				if !known {
					t.Fatalf("ApplicabilityOf(%q, %q) known=false", opt, cmd.Dotted)
				}
				want := ApplicabilityUnsupported
				switch cmd.Dotted {
				case "remove":
					want = ApplicabilityAllowed
				case "help", "version":
					want = ApplicabilityIgnored
				}
				if got != want {
					t.Fatalf("ApplicabilityOf(%q, %q) = %s, want %s", opt, cmd.Dotted, got, want)
				}
			}
		}
	})

	t.Run("unsupported on operational non-remove commands", func(t *testing.T) {
		base := []struct {
			name string
			argv []string
		}{
			{"search", []string{"search", "foo"}},
			{"info", []string{"info", "foo"}},
			{"install", []string{"install", "foo"}},
			{"upgrade", []string{"upgrade"}},
			{"upgradeable", []string{"upgradeable"}},
			{"list", []string{"list"}},
			{"source list", []string{"source", "list"}},
			{"source add", []string{"source", "add", "id", "loc", "--fingerprint", fp40}},
			{"aur search", []string{"aur", "search", "term"}},
			{"aur build", []string{"aur", "build", "pkg", "--commit", sha40}},
			{"cache status", []string{"cache", "status"}},
			{"logs show", []string{"logs", "show"}},
			{"repair checkpoint", []string{"repair", "--checkpoint"}},
			{"doctor", []string{"doctor"}},
		}
		for _, b := range base {
			for _, opt := range orphanNewOptionNames {
				tokens := newOptionTokens[opt]
				t.Run(b.name+"/"+opt, func(t *testing.T) {
					// Option before command.
					argv := append(append([]string{}, tokens...), b.argv...)
					_, err := parseMustErr(t, argv, CodeUnsupportedFlag, ExitUsage)
					if err.Details["option"] != opt {
						t.Fatalf("details option = %#v, want %q", err.Details["option"], opt)
					}
					if err.Details["command"] == "" {
						t.Fatalf("details command missing: %#v", err.Details)
					}
					orphanRequireIntDetail(t, err, "argument_index", 1)
					// Option after the command path.
					argv = append(append([]string{}, b.argv...), tokens...)
					_, err = parseMustErr(t, argv, CodeUnsupportedFlag, ExitUsage)
					if err.Details["option"] != opt {
						t.Fatalf("details option = %#v, want %q", err.Details["option"], opt)
					}
					orphanRequireIntDetail(t, err, "argument_index", len(b.argv)+1)
				})
			}
		}
	})

	t.Run("help and version ignore new options", func(t *testing.T) {
		cases := []struct {
			name    string
			argv    []string
			outcome Outcome
			topic   string
		}{
			{"root version flag", []string{"--orphans", "--include-foreign", "--include-optional", "--keep", "foo", "--version"}, OutcomeVersion, ""},
			{"version command", []string{"version", "--orphans", "--include-foreign", "--include-optional", "--keep", "foo"}, OutcomeVersion, ""},
			{"help root flag", []string{"remove", "--orphans", "--include-foreign", "--include-optional", "--keep", "foo", "--help"}, OutcomeHelp, "remove"},
			{"help command", []string{"help", "remove", "--orphans", "--include-foreign", "--include-optional", "--keep", "foo"}, OutcomeHelp, "remove"},
			{"help with unknown flag still wins", []string{"remove", "--orphans", "--help", "--bogus"}, OutcomeHelp, "remove"},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				res := parseMustOK(t, tc.argv)
				if res.Outcome != tc.outcome {
					t.Fatalf("outcome = %q, want %q", res.Outcome, tc.outcome)
				}
				if tc.topic != "" {
					if res.Help == nil || res.Help.Topic != tc.topic {
						t.Fatalf("help = %+v, want topic %q", res.Help, tc.topic)
					}
				}
			})
		}
	})

	t.Run("unknown version/help syntax still fails", func(t *testing.T) {
		parseMustErr(t, []string{"version", "--orphans", "--bogus"}, CodeUnknownFlag, ExitUsage)
		parseMustErr(t, []string{"help", "--orphans", "--bogus"}, CodeUnknownFlag, ExitUsage)
		parseMustErr(t, []string{"--version", "--orphans", "--bogus"}, CodeUnknownFlag, ExitUsage)
	})
}

func TestOrphansConflictAndDependencies(t *testing.T) {
	t.Run("duplicates and conflicts", func(t *testing.T) {
		cases := []struct {
			name   string
			argv   []string
			option string
			argIdx int
		}{
			{"repeated orphans", []string{"remove", "--orphans", "--orphans"}, "--orphans", 3},
			{"repeated orphans before command", []string{"--orphans", "--orphans", "remove"}, "--orphans", 2},
			{"repeated include-foreign", []string{"remove", "--orphans", "--include-foreign", "--include-foreign"}, "--include-foreign", 4},
			{"repeated include-optional", []string{"remove", "--orphans", "--include-optional", "--include-optional"}, "--include-optional", 4},
			{"repeated dry-run with orphan", []string{"remove", "--orphans", "--dry-run", "--dry-run"}, "--dry-run", 4},
			{"repeated root with orphan", []string{"remove", "--orphans", "--root", "/a", "--root", "/b"}, "--root", 5},
			{"config and no-config with orphan", []string{"remove", "--orphans", "--config", "a.json", "--no-config"}, "", 0},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				_, err := parseMustErr(t, tc.argv, CodeConflict, ExitUsage)
				if tc.option != "" {
					if err.Details["option"] != tc.option {
						t.Fatalf("details option = %#v, want %q", err.Details["option"], tc.option)
					}
					orphanRequireIntDetail(t, err, "argument_index", tc.argIdx)
				}
			})
		}
		parseMustErr(t, []string{"remove", "--orphans", "--quiet", "--verbose"}, CodeConflict, ExitUsage)
		parseMustErr(t, []string{"remove", "--orphans", "--no-color", "--color=always"}, CodeConflict, ExitUsage)
	})

	t.Run("keep duplicates are not conflicts", func(t *testing.T) {
		res := parseMustOK(t, []string{"remove", "--orphans", "--keep", "a", "--keep", "a", "--keep=b", "--keep=b"})
		if !equalStrings(res.Options.Keep, []string{"a", "a", "b", "b"}) {
			t.Fatalf("keep = %q", res.Options.Keep)
		}
		if len(res.Options.KeepArguments) != 4 {
			t.Fatalf("keep arguments = %+v", res.Options.KeepArguments)
		}
	})

	t.Run("dependent options without orphans", func(t *testing.T) {
		cases := []struct {
			name   string
			argv   []string
			option string
			argIdx int
		}{
			{"include-foreign", []string{"remove", "--include-foreign"}, "--include-foreign", 2},
			{"include-optional", []string{"remove", "--include-optional"}, "--include-optional", 2},
			{"keep", []string{"remove", "--keep", "foo"}, "--keep", 2},
			{"include-foreign before command", []string{"--include-foreign", "remove"}, "--include-foreign", 1},
			{"keep before command", []string{"--keep", "foo", "remove"}, "--keep", 1},
			{"earliest offending option", []string{"remove", "--keep", "foo", "--include-optional", "--include-foreign"}, "--keep", 2},
			{"earliest before command wins", []string{"--include-optional", "--keep", "foo", "remove"}, "--include-optional", 1},
			{"keep with operand still dependency error", []string{"remove", "foo", "--keep", "bar"}, "--keep", 3},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				res, err := parseMustErr(t, tc.argv, CodeMissingArgument, ExitUsage)
				if res.Command != "remove" {
					t.Fatalf("command = %q, want remove", res.Command)
				}
				if err.Details["command"] != "remove" {
					t.Fatalf("details command = %#v", err.Details["command"])
				}
				if err.Details["option"] != tc.option {
					t.Fatalf("details option = %#v, want %q", err.Details["option"], tc.option)
				}
				if err.Details["missing"] != "--orphans" {
					t.Fatalf("details missing = %#v, want --orphans", err.Details["missing"])
				}
				orphanRequireIntDetail(t, err, "argument_index", tc.argIdx)
			})
		}

		// Ordinary remove remains valid without orphans.
		res := parseMustOK(t, []string{"remove", "foo", "--dry-run"})
		if res.Options.Orphans || res.Options.IncludeForeign || res.Options.IncludeOptional || len(res.Options.Keep) != 0 {
			t.Fatalf("ordinary remove parsed orphan options: %+v", res.Options)
		}
	})

	t.Run("orphan takes operands but leaves rejection to step9", func(t *testing.T) {
		for _, tc := range []struct {
			argv         []string
			wantOperands []string
			wantIndexes  []int
		}{
			{[]string{"remove", "--orphans", "foo"}, []string{"foo"}, []int{3}},
			{[]string{"remove", "--orphans", "foo", "bar"}, []string{"foo", "bar"}, []int{3, 4}},
			{[]string{"remove", "--orphans", "--", "foo"}, []string{"foo"}, []int{4}},
			{[]string{"remove", "--", "--orphans"}, []string{"--orphans"}, []int{3}},
		} {
			res := parseMustOK(t, tc.argv)
			if !equalStrings(res.Operands, tc.wantOperands) {
				t.Fatalf("Parse(%q) operands = %q, want %q", tc.argv, res.Operands, tc.wantOperands)
			}
			if len(res.OperandIndexes) != len(tc.wantIndexes) {
				t.Fatalf("Parse(%q) operand indexes = %v, want %v", tc.argv, res.OperandIndexes, tc.wantIndexes)
			}
			for i := range tc.wantIndexes {
				if res.OperandIndexes[i] != tc.wantIndexes[i] {
					t.Fatalf("Parse(%q) operand index[%d] = %d, want %d", tc.argv, i, res.OperandIndexes[i], tc.wantIndexes[i])
				}
			}
		}
	})

	t.Run("source and kind policy precedes applicability and dependencies", func(t *testing.T) {
		for _, argv := range [][]string{
			{"--source", "external", "remove", "--orphans", "--include-foreign"},
			{"remove", "--orphans", "--source", "aur"},
			{"--source", "external", "remove", "--include-foreign"},
			{"remove", "--orphans", "--kind", "pacman-repo"},
			{"--kind", "pacman-repo", "remove", "--orphans"},
		} {
			parseMustErr(t, argv, CodePolicySourceUnsupported, ExitPolicy)
		}
		// --source official on remove is applicability, after dependency.
		parseMustErr(t, []string{"remove", "--source", "official"}, CodeUnsupportedFlag, ExitUsage)
	})

	t.Run("recursive and no-save remain unknown with orphans", func(t *testing.T) {
		for _, opt := range []string{"--recursive", "--no-save"} {
			_, err := parseMustErr(t, []string{"remove", "--orphans", opt}, CodeUnknownFlag, ExitUsage)
			if err.Details["option"] != opt {
				t.Fatalf("details option = %#v, want %q", err.Details["option"], opt)
			}
			orphanRequireIntDetail(t, err, "argument_index", 3)
			parseMustErr(t, []string{"remove", opt}, CodeUnknownFlag, ExitUsage)
			parseMustErr(t, []string{"remove", "--orphans", opt + "=secret"}, CodeUnknownFlag, ExitUsage)
		}
	})
}

func TestOrphansKeepValuesAndRawCaps(t *testing.T) {
	t.Run("parser retains raw keep values and occurrence indexes", func(t *testing.T) {
		argv := []string{
			"remove", "--orphans",
			"--keep", "Alpha_1",
			"--keep=@beta+2",
			"--keep", "Alpha_1",
			"--keep=.hidden",
			"--keep=-x",
		}
		res := parseMustOK(t, argv)
		want := []string{"Alpha_1", "@beta+2", "Alpha_1", ".hidden", "-x"}
		if !equalStrings(res.Options.Keep, want) {
			t.Fatalf("keep = %q, want %q", res.Options.Keep, want)
		}
		if len(res.Options.KeepArguments) != len(want) {
			t.Fatalf("keep arguments = %+v", res.Options.KeepArguments)
		}
		wantArgIndexes := []int{3, 5, 6, 8, 9}
		for i, ka := range res.Options.KeepArguments {
			if ka.Value != want[i] || ka.ValueIndex != i+1 || ka.ArgumentIndex != wantArgIndexes[i] {
				t.Fatalf("keep argument[%d] = %+v", i, ka)
			}
		}
		// Separate form has a value argument index; attached form reports 0.
		if res.Options.KeepArguments[0].ValueArgumentIndex != 4 {
			t.Fatalf("first keep value argument index = %d, want 4", res.Options.KeepArguments[0].ValueArgumentIndex)
		}
		if res.Options.KeepArguments[1].ValueArgumentIndex != 0 {
			t.Fatalf("attached keep value argument index = %d, want 0", res.Options.KeepArguments[1].ValueArgumentIndex)
		}
		occ := orphanOccurrence(t, res, "--keep", 3)
		if occ.Value != "Alpha_1" || occ.ArgumentIndex != 6 || occ.ValueIndex != 3 || occ.ValueArgumentIndex != 7 {
			t.Fatalf("third keep occurrence = %+v", occ)
		}
	})

	t.Run("valid grammar values are preserved verbatim", func(t *testing.T) {
		valid := []string{
			"a",
			"A",
			"0",
			"@",
			"_",
			"+",
			"pkg-name",
			"pkg.name",
			"pkg+name_1@2",
			strings.Repeat("a", 255),
		}
		var argv []string
		argv = append(argv, "remove", "--orphans")
		for _, v := range valid {
			argv = append(argv, "--keep="+v)
		}
		res := parseMustOK(t, argv)
		if !equalStrings(res.Options.Keep, valid) {
			t.Fatalf("keep = %q, want %q", res.Options.Keep, valid)
		}
	})

	t.Run("raw caps are retained for app step9 validation", func(t *testing.T) {
		// 1025 raw occurrences must parse without a parser error.
		argv := []string{"remove", "--orphans"}
		for i := 0; i < 1025; i++ {
			argv = append(argv, "--keep", "dup")
		}
		res := parseMustOK(t, argv)
		if len(res.Options.Keep) != 1025 || len(res.Options.KeepArguments) != 1025 {
			t.Fatalf("keep counts = %d/%d, want 1025", len(res.Options.Keep), len(res.Options.KeepArguments))
		}
		if res.Options.KeepArguments[1024].ValueIndex != 1025 {
			t.Fatalf("last keep value index = %d, want 1025", res.Options.KeepArguments[1024].ValueIndex)
		}

		// 257 distinct values must parse without a parser error.
		argv = []string{"remove", "--orphans"}
		for i := 0; i < 257; i++ {
			argv = append(argv, "--keep="+string(rune('a'+i%26))+strings.Repeat("x", i/26)+"p")
		}
		res = parseMustOK(t, argv)
		if len(res.Options.Keep) != 257 {
			t.Fatalf("distinct keep count = %d, want 257", len(res.Options.Keep))
		}

		// Raw byte sum above 65536 (including duplicates) must parse without
		// a parser error; caller validates at step 9 after config.
		value := strings.Repeat("b", 255)
		argv = []string{"remove", "--orphans"}
		for i := 0; i < 258; i++ {
			argv = append(argv, "--keep="+value)
		}
		res = parseMustOK(t, argv)
		if len(res.Options.Keep) != 258 {
			t.Fatalf("raw byte-cap keep count = %d, want 258", len(res.Options.Keep))
		}
		if len(res.Options.Keep)*len(value) <= 65536 {
			t.Fatal("test setup does not exceed raw byte cap")
		}
	})

	t.Run("invalid keep syntax at step1 stays parser-owned", func(t *testing.T) {
		for _, argv := range [][]string{
			{"remove", "--orphans", "--keep", "-x"},
			{"remove", "--orphans", "--keep", "-"},
			{"remove", "--orphans", "--keep="},
			{"remove", "--orphans", "--keep", "a\x01b"},
		} {
			_, _ = Parse(argv) // must not panic; errors covered above
		}
	})
}

func TestOrphansRootCombination(t *testing.T) {
	t.Run("root with orphans rejected at applicability", func(t *testing.T) {
		cases := []struct {
			name   string
			argv   []string
			argIdx int
		}{
			{"after flags", []string{"remove", "--orphans", "--root", "/mnt/target"}, 3},
			{"before orphans", []string{"remove", "--root", "/mnt/target", "--orphans"}, 2},
			{"before command", []string{"--root", "/mnt/target", "remove", "--orphans"}, 1},
			{"dry-run", []string{"remove", "--dry-run", "--orphans", "--root", "/mnt/target"}, 4},
			{"root before dry-run", []string{"remove", "--root=/mnt/target", "--dry-run", "--orphans"}, 2},
			{"with include flags", []string{"remove", "--orphans", "--include-foreign", "--root", "/mnt/target"}, 4},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				_, err := parseMustErr(t, tc.argv, CodeUnsupportedFlag, ExitUsage)
				if err.Details["command"] != "remove" {
					t.Fatalf("details command = %#v, want remove", err.Details["command"])
				}
				if err.Details["option"] != "--root" {
					t.Fatalf("details option = %#v, want --root", err.Details["option"])
				}
				orphanRequireIntDetail(t, err, "argument_index", tc.argIdx)
				if len(err.Details) != 3 {
					t.Fatalf("details should be bounded {command,option,argument_index}: %#v", err.Details)
				}
			})
		}
	})

	t.Run("parser syntax and duplicate errors precede root applicability", func(t *testing.T) {
		parseMustErr(t, []string{"remove", "--orphans", "--root"}, CodeMissingArgument, ExitUsage)
		parseMustErr(t, []string{"remove", "--orphans", "--root", "relative"}, CodeInvalidArgument, ExitUsage)
		parseMustErr(t, []string{"remove", "--orphans", "--root", "/a", "--root", "/b"}, CodeConflict, ExitUsage)
		parseMustErr(t, []string{"remove", "--orphans", "--root", "/a", "--bogus"}, CodeUnknownFlag, ExitUsage)
		parseMustOK(t, []string{"remove", "--orphans", "--root", "/a", "--help"})
		parseMustOK(t, []string{"remove", "--orphans", "--root", "/a", "--version"})
	})

	t.Run("ordinary remove retains root", func(t *testing.T) {
		for _, argv := range [][]string{
			{"remove", "foo", "--root", "/mnt/target"},
			{"remove", "--dry-run", "--root", "/mnt/target", "foo"},
			{"--root=/mnt/target", "remove", "--dry-run", "foo"},
		} {
			res := parseMustOK(t, argv)
			if !res.Options.RootSet || res.Options.Root != "/mnt/target" {
				t.Fatalf("Parse(%q) root = %q set=%v", argv, res.Options.Root, res.Options.RootSet)
			}
		}
	})
}

func TestOrphansValidationOrder(t *testing.T) {
	t.Run("parser phase exact precedence steps 1-5", func(t *testing.T) {
		cases := []struct {
			name string
			argv []string
			code string
			exit int
		}{
			// Step 1 syntax beats conflicts/policy/applicability/dependencies.
			{"unknown flag beats everything", []string{"--source", "external", "remove", "--orphans", "--orphans", "--bogus"}, CodeUnknownFlag, ExitUsage},
			{"boolean value beats duplicate", []string{"remove", "--orphans=true", "--orphans"}, CodeInvalidArgument, ExitUsage},
			// Step 2 conflicts beat policy/applicability/dependency.
			{"conflict beats source policy", []string{"--source", "external", "remove", "--orphans", "--orphans"}, CodeConflict, ExitUsage},
			{"conflict beats dependency", []string{"remove", "--include-foreign", "--include-foreign"}, CodeConflict, ExitUsage},
			// Step 3 pre-config policy beats applicability/dependency.
			{"source policy beats orphans applicability", []string{"--source", "external", "install", "--orphans"}, CodePolicySourceUnsupported, ExitPolicy},
			{"source policy beats root applicability", []string{"--source", "external", "remove", "--orphans", "--root", "/mnt/target"}, CodePolicySourceUnsupported, ExitPolicy},
			{"source policy beats dependency", []string{"--source", "external", "remove", "--include-foreign"}, CodePolicySourceUnsupported, ExitPolicy},
			{"kind policy beats orphans applicability", []string{"--kind", "pacman-repo", "install", "--orphans"}, CodePolicySourceUnsupported, ExitPolicy},
			// Step 4 applicability beats dependency.
			{"orphans unsupported on search beats keep dependency", []string{"search", "--keep", "foo"}, CodeUnsupportedFlag, ExitUsage},
			{"include unsupported on install", []string{"install", "--include-foreign"}, CodeUnsupportedFlag, ExitUsage},
			{"root with orphans beats include dependency", []string{"remove", "--root", "/mnt/target", "--orphans", "--include-foreign"}, CodeUnsupportedFlag, ExitUsage},
			// Step 5 dependency.
			{"include dependency", []string{"remove", "--include-foreign"}, CodeMissingArgument, ExitUsage},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				_, _ = parseMustErr(t, tc.argv, tc.code, tc.exit)
			})
		}
	})

	t.Run("help and version short-circuit ordering", func(t *testing.T) {
		// Help wins over other flags and duplicate/conflict checks once the
		// command path is valid.
		res := parseMustOK(t, []string{"remove", "--orphans", "--orphans", "--help", "--bogus"})
		if res.Outcome != OutcomeHelp || res.Help == nil || res.Help.Topic != "remove" {
			t.Fatalf("help precedence result = %+v help=%+v", res, res.Help)
		}
		// Unknown command still fails before help.
		parseMustErr(t, []string{"bogus", "--orphans", "--help"}, CodeUnknownCommand, ExitUsage)
		// Help/version still reject syntax errors.
		parseMustErr(t, []string{"remove", "--orphans", "--version", "--bogus"}, CodeUnknownFlag, ExitUsage)
		// Version short-circuits before duplicate/conflict checks as before.
		verRes := parseMustOK(t, []string{"--version", "--orphans", "--orphans"})
		if verRes.Outcome != OutcomeVersion {
			t.Fatalf("--version duplicate outcome = %q, want version", verRes.Outcome)
		}
	})

	t.Run("successful orphan parse leaves step9 validation to caller", func(t *testing.T) {
		// Malformed keep name, raw caps, and operands are all accepted by the
		// parser and preserved for app step9 validation after config.
		res := parseMustOK(t, []string{"remove", "--orphans", "operand", "--keep=-x", "--keep", "repo/pkg"})
		if res.Outcome != OutcomeExecute || res.Command != "remove" {
			t.Fatalf("result = %+v", res)
		}
		if !res.Options.Orphans {
			t.Fatal("Orphans = false")
		}
		if !equalStrings(res.Operands, []string{"operand"}) {
			t.Fatalf("operands = %q", res.Operands)
		}
		if len(res.OperandIndexes) != 1 || res.OperandIndexes[0] != 3 {
			t.Fatalf("operand indexes = %v, want [3]", res.OperandIndexes)
		}
		if !equalStrings(res.Options.Keep, []string{"-x", "repo/pkg"}) {
			t.Fatalf("keep = %q", res.Options.Keep)
		}
		if res.Options.KeepArguments[0].ValueIndex != 1 || res.Options.KeepArguments[1].ValueIndex != 2 {
			t.Fatalf("keep value indexes = %+v", res.Options.KeepArguments)
		}
	})
}

func TestOrphansOccurrenceAndArgumentIndexMetadata(t *testing.T) {
	t.Run("options before and after command keep argv indexes", func(t *testing.T) {
		res := parseMustOK(t, []string{
			"--keep=early", "--include-foreign",
			"remove", "--orphans",
			"--keep", "late", "--include-optional",
			"--dry-run",
		})
		if !res.Options.DryRun || !res.Options.Orphans || !res.Options.IncludeForeign || !res.Options.IncludeOptional {
			t.Fatalf("options = %+v", res.Options)
		}
		if !equalStrings(res.Options.Keep, []string{"early", "late"}) {
			t.Fatalf("keep = %q", res.Options.Keep)
		}
		cases := []struct {
			name   string
			occ    OptionOccurrence
			val    string
			argIdx int
			valIdx int
			valArg int
		}{
			{"early keep", orphanOccurrence(t, res, "--keep", 1), "early", 1, 1, 0},
			{"include-foreign", orphanOccurrence(t, res, "--include-foreign", 1), "", 2, 1, 0},
			{"orphans", orphanOccurrence(t, res, "--orphans", 1), "", 4, 1, 0},
			{"late keep", orphanOccurrence(t, res, "--keep", 2), "late", 5, 2, 6},
			{"include-optional", orphanOccurrence(t, res, "--include-optional", 1), "", 7, 1, 0},
			{"dry-run", orphanOccurrence(t, res, "--dry-run", 1), "", 8, 1, 0},
		}
		for _, tc := range cases {
			if tc.occ.Value != tc.val || tc.occ.ArgumentIndex != tc.argIdx ||
				tc.occ.ValueIndex != tc.valIdx || tc.occ.ValueArgumentIndex != tc.valArg {
				t.Fatalf("%s occurrence = %+v", tc.name, tc.occ)
			}
		}
	})

	t.Run("duplicate flag occurrences expose exact index", func(t *testing.T) {
		// On a failing parse, Result still carries metadata up to the failure.
		res, err := parseMustErr(t, []string{"remove", "--orphans", "--include-foreign", "--include-foreign"}, CodeConflict, ExitUsage)
		if err.Details["option"] != "--include-foreign" {
			t.Fatalf("details option = %#v", err.Details["option"])
		}
		orphanRequireIntDetail(t, err, "argument_index", 4)
		occ := orphanOccurrence(t, res, "--include-foreign", 2)
		if occ.ArgumentIndex != 4 || occ.ValueIndex != 2 {
			t.Fatalf("second include-foreign occurrence = %+v", occ)
		}
	})

	t.Run("operand indexes include terminator and command path", func(t *testing.T) {
		cases := []struct {
			argv     []string
			operands []string
			indexes  []int
		}{
			{[]string{"remove", "--orphans", "a", "b"}, []string{"a", "b"}, []int{3, 4}},
			{[]string{"remove", "--orphans", "--", "--keep", "a"}, []string{"--keep", "a"}, []int{4, 5}},
			{[]string{"--dry-run", "remove", "a"}, []string{"a"}, []int{3}},
			{[]string{"source", "add", "id", "loc", "--fingerprint", fp40}, []string{"id", "loc"}, []int{3, 4}},
		}
		for _, tc := range cases {
			res := parseMustOK(t, tc.argv)
			if !equalStrings(res.Operands, tc.operands) {
				t.Fatalf("Parse(%q) operands = %q, want %q", tc.argv, res.Operands, tc.operands)
			}
			if len(res.OperandIndexes) != len(tc.indexes) {
				t.Fatalf("Parse(%q) operand indexes = %v, want %v", tc.argv, res.OperandIndexes, tc.indexes)
			}
			for i := range tc.indexes {
				if res.OperandIndexes[i] != tc.indexes[i] {
					t.Fatalf("Parse(%q) operand index[%d] = %d, want %d", tc.argv, i, res.OperandIndexes[i], tc.indexes[i])
				}
			}
		}
	})
}
