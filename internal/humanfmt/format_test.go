package humanfmt

import (
	"bytes"
	"errors"
	"io"
	"strings"
	"testing"
	"unicode/utf8"
)

func render(t *testing.T, opts Options, fn func(*Printer) error) string {
	t.Helper()
	var buf bytes.Buffer
	p := New(&buf, opts)
	if err := fn(p); err != nil {
		t.Fatalf("render failed: %v", err)
	}
	return buf.String()
}

func TestEscapeTextControlsANSIAndInvalidUTF8(t *testing.T) {
	in := "\x1b[31mred\x1b[0m\nnext\tcol\r\x00\x07\x7f\u0085\u202e\ufeff\xff"
	got := EscapeText(in)
	want := `\x1b[31mred\x1b[0m\nnext\tcol\r\x00\x07\x7f\u0085\u202e\ufeff\xff`
	if got != want {
		t.Fatalf("EscapeText() = %q, want %q", got, want)
	}
	if strings.ContainsAny(got, "\x1b\n\r\t\x00\x07\x7f") {
		t.Fatalf("escaped text contains raw control characters: %q", got)
	}
	if !utf8.ValidString(got) {
		t.Fatalf("escaped text is not valid UTF-8: %q", got)
	}
	if plain := "café 漢字 🚀"; EscapeText(plain) != plain {
		t.Fatalf("printable unicode changed: %q", EscapeText(plain))
	}
	// OSC hyperlinks and CSI clears must not retain ESC.
	for _, payload := range []string{
		"\x1b]8;;https://example.invalid\x1b\\link",
		"\x1b[2J\x1b[H",
		"\u202aoverride\u202c",
	} {
		out := EscapeText(payload)
		if strings.ContainsRune(out, '\x1b') {
			t.Fatalf("payload %q retained ESC: %q", payload, out)
		}
	}
}

func TestTruncateUnicodeAndBounds(t *testing.T) {
	cases := []struct {
		in    string
		width int
		want  string
	}{
		{"abcdef", 4, "abc…"},
		{"abcdef", 6, "abcdef"},
		{"abcdef", 1, "…"},
		{"abcdef", 0, ""},
		{"abcdef", -3, ""},
		{"café", 4, "café"},
		{"café", 3, "ca…"},
		{"漢字テスト", 4, "漢字テ…"},
		{"🚀🚀🚀", 2, "🚀…"},
	}
	for _, tc := range cases {
		got := Truncate(tc.in, tc.width)
		if got != tc.want {
			t.Errorf("Truncate(%q, %d) = %q, want %q", tc.in, tc.width, got, tc.want)
		}
		if !utf8.ValidString(got) {
			t.Errorf("Truncate(%q, %d) produced invalid UTF-8", tc.in, tc.width)
		}
		if tc.width > 0 && utf8.RuneCountInString(got) > tc.width {
			t.Errorf("Truncate(%q, %d) exceeded width: %q", tc.in, tc.width, got)
		}
	}
}

func TestColorResolutionAndNoEnvSideEffects(t *testing.T) {
	t.Setenv("NO_COLOR", "1")
	t.Setenv("TERM", "dumb")
	t.Setenv("PSCKU_CANARY_SECRET", "ENV_CANARY_SECRET_do_not_render")

	cases := []struct {
		name string
		opts Options
		want bool
	}{
		{"default plain buffer", Options{}, false},
		{"auto tty ignores env", Options{Color: ColorAuto, TTY: true}, true},
		{"auto no-color", Options{Color: ColorAuto, TTY: true, NoColor: true}, false},
		{"auto dumb term", Options{Color: ColorAuto, TTY: true, Term: "dumb"}, false},
		{"auto non-tty", Options{Color: ColorAuto, TTY: false}, false},
		{"always overrides no-color and non-tty", Options{Color: ColorAlways, NoColor: true, Term: "dumb"}, true},
		{"never overrides tty", Options{Color: ColorNever, TTY: true}, false},
		{"json forces none", Options{Color: ColorAlways, JSON: true}, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := ResolveColor(tc.opts); got != tc.want {
				t.Fatalf("ResolveColor(%+v) = %v, want %v", tc.opts, got, tc.want)
			}
			var buf bytes.Buffer
			p := New(&buf, tc.opts)
			if p.ColorEnabled() != tc.want {
				t.Fatalf("ColorEnabled() = %v, want %v", p.ColorEnabled(), tc.want)
			}
			if err := p.WriteTable(Table{Headers: []string{"Name"}, Rows: [][]string{{"firefox"}}}); err != nil {
				t.Fatal(err)
			}
			out := buf.String()
			if !tc.want && strings.ContainsRune(out, '\x1b') {
				t.Fatalf("uncolored output contains ESC: %q", out)
			}
			if tc.want && !strings.Contains(out, ansiBold) {
				t.Fatalf("colored output lacks bold styling: %q", out)
			}
		})
	}

	// Ensure an environment canary is never incidentally read or rendered.
	out := render(t, Options{Color: ColorAuto, TTY: true}, func(p *Printer) error {
		return p.WriteList(List{Items: []string{"firefox"}})
	})
	if strings.Contains(out, "ENV_CANARY_SECRET") {
		t.Fatalf("output leaked environment canary: %q", out)
	}
}

func TestTableStableLayoutEscapingAndTruncation(t *testing.T) {
	opts := Options{MaxCellWidth: 12}
	table := Table{
		Headers: []string{"Name", "Description"},
		Rows: [][]string{
			{"firefox", "Fast, private web browser"},
			{"café", "漢字テストと🚀"},
		},
	}
	want := "Name     Description\n" +
		"firefox  Fast, priva…\n" +
		"café     漢字テストと🚀\n"
	got := render(t, opts, func(p *Printer) error { return p.WriteTable(table) })
	if got != want {
		t.Fatalf("table output mismatch:\ngot:\n%q\nwant:\n%q", got, want)
	}
	// Rendering is deterministic across repeated calls and preserves row order.
	for i := 0; i < 3; i++ {
		if again := render(t, opts, func(p *Printer) error { return p.WriteTable(table) }); again != got {
			t.Fatalf("non-deterministic render on pass %d", i)
		}
	}
	if !utf8.ValidString(got) {
		t.Fatalf("table output is not valid UTF-8: %q", got)
	}

	// Extra cells extend the table; short rows pad empty cells. Trailing
	// spaces are trimmed from each rendered line.
	got = render(t, Options{MaxCellWidth: 20}, func(p *Printer) error {
		return p.WriteTable(Table{
			Headers: []string{"A"},
			Rows:    [][]string{{"x", "extra"}, {}},
		})
	})
	want = "A\nx  extra\n\n"
	if got != want {
		t.Fatalf("ragged table = %q, want %q", got, want)
	}
}

func TestTableEscapesUntrustedTextAndBoundsCells(t *testing.T) {
	secret := "CANARY_SECRET_9f3a7c2e_long_value"
	opts := Options{MaxCellWidth: 32, MaxLineWidth: 20}
	table := Table{
		Headers: []string{"Name", "Description"},
		Rows: [][]string{
			{"pkg\x1b[31m", "line1\nline2\t\x1b[2J"},
			{"secret", secret},
		},
	}
	got := render(t, opts, func(p *Printer) error { return p.WriteTable(table) })
	if strings.ContainsRune(got, '\x1b') {
		t.Fatalf("uncolored table contains raw ESC: %q", got)
	}
	if strings.Count(got, "\n") != 3 {
		t.Fatalf("untrusted newline broke table layout: %q", got)
	}
	for _, want := range []string{`pkg\x1b[31m`, `line1\nline2\t\x1b[2J`} {
		if !strings.Contains(got, want) {
			t.Fatalf("escaped canary %q missing from output %q", want, got)
		}
	}
	if strings.Contains(got, secret) {
		t.Fatalf("unbounded secret cell leaked: %q", got)
	}
	if !strings.Contains(got, "…") {
		t.Fatalf("truncated cell lacks ellipsis: %q", got)
	}

	// Every rendered table line is bounded by MaxCellWidth*columns plus
	// separators for this two-column table.
	for _, line := range strings.Split(strings.TrimSuffix(got, "\n"), "\n") {
		if utf8.RuneCountInString(line) > 2*opts.MaxCellWidth+2+2 {
			t.Fatalf("line exceeded bounded width %d: %q", 2*opts.MaxCellWidth+4, line)
		}
	}
}

func TestTableUnicodeTruncationDoesNotSplitRunes(t *testing.T) {
	got := render(t, Options{MaxCellWidth: 4}, func(p *Printer) error {
		return p.WriteTable(Table{
			Headers: []string{"漢"},
			Rows: [][]string{
				{"漢字テスト"},
				{"🚀🚀🚀🚀🚀"},
			},
		})
	})
	want := "漢\n漢字テ…\n🚀🚀🚀…\n"
	if got != want {
		t.Fatalf("unicode table = %q, want %q", got, want)
	}
	if !utf8.ValidString(got) {
		t.Fatalf("invalid UTF-8 output: %q", got)
	}
}

func TestTableEmptyState(t *testing.T) {
	got := render(t, Options{}, func(p *Printer) error {
		return p.WriteTable(Table{Headers: []string{"Name"}, Rows: nil})
	})
	if got != "No results.\n" {
		t.Fatalf("empty table default = %q", got)
	}
	got = render(t, Options{}, func(p *Printer) error {
		return p.WriteTable(Table{Headers: []string{"Name"}, Empty: "No packages matched."})
	})
	if got != "No packages matched.\n" {
		t.Fatalf("empty table custom = %q", got)
	}
	got = render(t, Options{MaxCellWidth: 8}, func(p *Printer) error {
		return p.WriteTable(Table{Rows: [][]string{{}, {}}})
	})
	if got != "No results.\n" {
		t.Fatalf("degenerate empty table = %q", got)
	}
}

func TestListRenderingEmptyAndQuiet(t *testing.T) {
	opts := Options{MaxLineWidth: 20}
	got := render(t, opts, func(p *Printer) error {
		return p.WriteList(List{
			Title: "Results",
			Items: []string{"firefox", "café\t\x1b[31m"},
		})
	})
	want := "Results\n- firefox\n- café\\t\\x1b[31m\n"
	if got != want {
		t.Fatalf("list = %q, want %q", got, want)
	}

	quiet := opts
	quiet.Quiet = true
	got = render(t, quiet, func(p *Printer) error {
		return p.WriteList(List{Title: "Results", Items: []string{"firefox"}})
	})
	if got != "- firefox\n" {
		t.Fatalf("quiet list = %q", got)
	}

	got = render(t, Options{}, func(p *Printer) error {
		return p.WriteList(List{Title: "Results", Empty: "No packages installed."})
	})
	if got != "Results\nNo packages installed.\n" {
		t.Fatalf("empty list = %q", got)
	}
	got = render(t, Options{}, func(p *Printer) error { return p.WriteList(List{}) })
	if got != "No items.\n" {
		t.Fatalf("default empty list = %q", got)
	}
	got = render(t, opts, func(p *Printer) error {
		return p.WriteList(List{Items: []string{""}})
	})
	if got != "-\n" {
		t.Fatalf("empty list item = %q", got)
	}
}

func TestKeyValuesAlignmentEscapingAndEmpty(t *testing.T) {
	opts := Options{MaxLineWidth: 20, Quiet: true}
	got := render(t, opts, func(p *Printer) error {
		return p.WriteKeyValues(KeyValues{
			Title: "Details",
			Fields: []KeyValue{
				{Key: "name", Value: "firefox"},
				{Key: "version", Value: "128.0-1"},
				{Key: "description", Value: "Fast, private web browser"},
			},
		})
	})
	want := "name:" + strings.Repeat(" ", 8) + "firefox\n" +
		"version:" + strings.Repeat(" ", 5) + "128.0-1\n" +
		"description: Fast, private web b…\n"
	if got != want {
		t.Fatalf("key-values = %q, want %q", got, want)
	}

	got = render(t, Options{}, func(p *Printer) error {
		return p.WriteKeyValues(KeyValues{
			Title: "Details",
			Fields: []KeyValue{
				{Key: "bad\nkey", Value: "val\x1b[31m"},
			},
		})
	})
	want = "Details\nbad\\nkey: val\\x1b[31m\n"
	if got != want {
		t.Fatalf("escaped key-values = %q, want %q", got, want)
	}

	got = render(t, Options{}, func(p *Printer) error {
		return p.WriteKeyValues(KeyValues{Empty: "No metadata."})
	})
	if got != "No metadata.\n" {
		t.Fatalf("empty key-values = %q", got)
	}
	got = render(t, Options{}, func(p *Printer) error {
		return p.WriteKeyValues(KeyValues{Fields: []KeyValue{{Key: "empty", Value: ""}}})
	})
	if got != "empty:\n" {
		t.Fatalf("empty value = %q", got)
	}
}

func TestEmptyStateAndHeading(t *testing.T) {
	got := render(t, Options{}, func(p *Printer) error { return p.WriteEmpty(EmptyState{}) })
	if got != "No results.\n" {
		t.Fatalf("default empty state = %q", got)
	}
	got = render(t, Options{}, func(p *Printer) error {
		return p.WriteEmpty(EmptyState{Message: "Nothing here.", Hint: "try a wider search"})
	})
	if got != "Nothing here.\nhint: try a wider search\n" {
		t.Fatalf("empty state with hint = %q", got)
	}
	got = render(t, Options{Quiet: true}, func(p *Printer) error {
		return p.WriteEmpty(EmptyState{Message: "Nothing here.", Hint: "try a wider search"})
	})
	if got != "Nothing here.\n" {
		t.Fatalf("quiet empty state = %q", got)
	}
	got = render(t, Options{}, func(p *Printer) error {
		return p.WriteHeading("Title\x1b[31m\nInjected")
	})
	if strings.ContainsRune(got, '\x1b') || strings.Count(got, "\n") != 1 {
		t.Fatalf("heading not safely escaped: %q", got)
	}
	got = render(t, Options{Quiet: true}, func(p *Printer) error { return p.WriteHeading("Hidden") })
	if got != "" {
		t.Fatalf("quiet heading should be omitted: %q", got)
	}
}

func TestPreviewSummaryChangesWarningsAndFlags(t *testing.T) {
	prev := Preview{
		Title:                "Install plan",
		Summary:              "2 changes",
		Operation:            "install",
		DryRun:               true,
		PlanDigest:           "sha256:abc",
		RequiresConfirmation: true,
		Changes: []Change{
			{Action: "install", Target: "firefox", Version: "128.0-1", Source: "official:extra"},
			{Action: "upgrade", Target: "curl", FromVersion: "8.0-1", ToVersion: "8.1-1", Source: "official:core"},
		},
		ManualEffectFlags: []string{"hooks", ".pacnew"},
		Warnings: []Warning{
			{Code: "remove.backup_files", Message: "modified files may be saved as .pacsave"},
		},
	}

	opts := Options{MaxCellWidth: 24, MaxLineWidth: 100}
	got := render(t, opts, func(p *Printer) error { return p.WritePreview(prev) })
	want := "Install plan\n" +
		"2 changes\n" +
		"operation: install (dry run)\n" +
		"plan digest: sha256:abc\n" +
		"manual effects: hooks, .pacnew\n" +
		"ACTION   TARGET   VERSION         SOURCE\n" +
		"install  firefox  128.0-1         official:extra\n" +
		"upgrade  curl     8.0-1 -> 8.1-1  official:core\n" +
		"warning [remove.backup_files]: modified files may be saved as .pacsave\n"
	if got != want {
		t.Fatalf("preview mismatch:\ngot:\n%q\nwant:\n%q", got, want)
	}

	quietOpts := opts
	quietOpts.Quiet = true
	quiet := render(t, quietOpts, func(p *Printer) error { return p.WritePreview(prev) })
	if quiet != strings.TrimPrefix(got, "Install plan\n") {
		t.Fatalf("quiet preview should only omit the title: %q", quiet)
	}
	if !strings.Contains(quiet, "warning [remove.backup_files]") {
		t.Fatalf("quiet preview suppressed warning: %q", quiet)
	}

	verboseOpts := opts
	verboseOpts.Verbose = true
	verbose := render(t, verboseOpts, func(p *Printer) error { return p.WritePreview(prev) })
	if !strings.Contains(verbose, "requires confirmation: yes\n") {
		t.Fatalf("verbose preview missing confirmation detail: %q", verbose)
	}
	if strings.Index(verbose, "requires confirmation: yes\n") > strings.Index(verbose, "manual effects: hooks") {
		t.Fatalf("verbose confirmation line out of order: %q", verbose)
	}
}

func TestPreviewNoChangesWarningsAndEscaping(t *testing.T) {
	secret := "CANARY_SECRET_do_not_leak_0123456789"
	prev := Preview{
		Title:     "Remove plan\x1b[31m\ninjected",
		Operation: "remove",
		Changes: []Change{
			{Action: "remove", Target: secret, Version: "1.0-1", Source: "official\x1b[2J"},
		},
		Warnings: []Warning{{Code: "bad\ncode", Message: "bad\x1b[31m\nwarning"}},
	}
	got := render(t, Options{MaxCellWidth: 12, MaxLineWidth: 60}, func(p *Printer) error {
		return p.WritePreview(prev)
	})
	if strings.ContainsRune(got, '\x1b') {
		t.Fatalf("preview contains raw ESC: %q", got)
	}
	if strings.Contains(got, secret) {
		t.Fatalf("preview failed to bound secret target: %q", got)
	}
	if strings.Contains(got, "\ninjected\n") {
		t.Fatalf("untrusted newline broke preview layout: %q", got)
	}
	if strings.Count(got, "\n") != 5 {
		t.Fatalf("preview layout line count = %d, output %q", strings.Count(got, "\n"), got)
	}
	if !strings.Contains(got, `warning [bad\ncode]: bad\x1b[31m\nwarning`) {
		t.Fatalf("warning not escaped as expected: %q", got)
	}

	empty := render(t, Options{}, func(p *Printer) error {
		return p.WritePreview(Preview{Operation: "upgrade", Empty: "Nothing to do."})
	})
	if !strings.Contains(empty, "Nothing to do.\n") {
		t.Fatalf("preview empty state missing: %q", empty)
	}
	if strings.Contains(empty, "ACTION") {
		t.Fatalf("preview empty state should not show headers: %q", empty)
	}
	defaultEmpty := render(t, Options{}, func(p *Printer) error {
		return p.WritePreview(Preview{})
	})
	if defaultEmpty != "No changes.\n" {
		t.Fatalf("default preview empty = %q", defaultEmpty)
	}
}

func TestWarningsQuietColorAndBounding(t *testing.T) {
	warnings := []Warning{
		{Code: "metadata.stale", Message: "using existing sync databases"},
		{Code: "bad\x1b[31m", Message: "line1\nline2"},
	}
	got := render(t, Options{Quiet: true, MaxLineWidth: 80}, func(p *Printer) error {
		return p.WriteWarnings(warnings)
	})
	if !strings.Contains(got, "warning [metadata.stale]: using existing sync databases\n") {
		t.Fatalf("quiet suppressed warning: %q", got)
	}
	if strings.ContainsRune(got, '\x1b') {
		t.Fatalf("uncolored warning contains ESC: %q", got)
	}
	if !strings.Contains(got, `warning [bad\x1b[31m]: line1\nline2`) {
		t.Fatalf("warning escaping mismatch: %q", got)
	}
	bounded := render(t, Options{Quiet: true, MaxLineWidth: 16}, func(p *Printer) error {
		return p.WriteWarnings([]Warning{{Code: "metadata.stale", Message: strings.Repeat("x", 100)}})
	})
	for _, line := range strings.Split(strings.TrimSuffix(bounded, "\n"), "\n") {
		if utf8.RuneCountInString(line) > 16 {
			t.Fatalf("warning line exceeded bound: %q", line)
		}
	}
	if !strings.HasSuffix(strings.TrimSuffix(bounded, "\n"), "…") {
		t.Fatalf("bounded warning lacks ellipsis: %q", bounded)
	}

	var empty bytes.Buffer
	p := New(&empty, Options{})
	if err := p.WriteWarnings(nil); err != nil {
		t.Fatal(err)
	}
	if empty.Len() != 0 {
		t.Fatalf("empty warnings wrote output: %q", empty.String())
	}

	colored := render(t, Options{Color: ColorAlways}, func(p *Printer) error {
		return p.WriteWarnings([]Warning{{Code: "c", Message: "m"}})
	})
	if !strings.HasPrefix(colored, ansiYellow) || !strings.Contains(colored, ansiReset) {
		t.Fatalf("colored warning missing styles: %q", colored)
	}
}

func TestColorDoesNotAllowInputANSIESC(t *testing.T) {
	got := render(t, Options{Color: ColorAlways, MaxCellWidth: 40}, func(p *Printer) error {
		return p.WriteTable(Table{
			Headers: []string{"Name"},
			Rows:    [][]string{{"pkg\x1b[31mEVIL"}},
		})
	})
	if !strings.HasPrefix(got, ansiBold+"Name"+ansiReset+"\n") {
		t.Fatalf("header styling unexpected: %q", got)
	}
	row := strings.Split(strings.TrimSuffix(got, "\n"), "\n")[1]
	if row != `pkg\x1b[31mEVIL` {
		t.Fatalf("row = %q, want escaped literal text", row)
	}
	if strings.Count(got, "\x1b") != 2 {
		t.Fatalf("user input injected extra ANSI sequences: %q", got)
	}
}

func TestWriteDetailVerboseOnly(t *testing.T) {
	if got := render(t, Options{}, func(p *Printer) error { return p.WriteDetail("detail") }); got != "" {
		t.Fatalf("normal detail = %q", got)
	}
	if got := render(t, Options{Quiet: true, Verbose: true}, func(p *Printer) error { return p.WriteDetail("detail") }); got != "" {
		t.Fatalf("quiet detail = %q", got)
	}
	got := render(t, Options{Verbose: true}, func(p *Printer) error {
		return p.WriteDetail("detail\x1b[31m\nnext")
	})
	if got != `detail\x1b[31m\nnext`+"\n" {
		t.Fatalf("verbose detail = %q", got)
	}
}

func TestPreviewVerboseEmitsConfirmationAndEmptyFlags(t *testing.T) {
	got := render(t, Options{Verbose: true}, func(p *Printer) error {
		return p.WritePreview(Preview{
			Operation:            "upgrade",
			DryRun:               true,
			RequiresConfirmation: false,
			Changes:              []Change{{Action: "upgrade", Target: "curl", Version: "8.1-1"}},
		})
	})
	wantSubstrings := []string{
		"operation: upgrade (dry run)\n",
		"requires confirmation: no\n",
		"manual effects: (none)\n",
		"ACTION   TARGET  VERSION  SOURCE\n",
	}
	for _, want := range wantSubstrings {
		if !strings.Contains(got, want) {
			t.Fatalf("verbose preview missing %q in %q", want, got)
		}
	}
	normal := render(t, Options{}, func(p *Printer) error {
		return p.WritePreview(Preview{
			Operation:            "upgrade",
			DryRun:               true,
			RequiresConfirmation: false,
			Changes:              []Change{{Action: "upgrade", Target: "curl", Version: "8.1-1"}},
		})
	})
	if strings.Contains(normal, "requires confirmation") || strings.Contains(normal, "manual effects") {
		t.Fatalf("normal preview contained verbose-only metadata: %q", normal)
	}
}

func TestWriterErrorsAndNilWriter(t *testing.T) {
	failErr := errors.New("write failed")
	p := New(errorWriter{err: failErr}, Options{})
	if err := p.WritePreview(Preview{Title: "x", Changes: []Change{{Action: "install", Target: "a"}}}); !errors.Is(err, failErr) {
		t.Fatalf("error not propagated: %v", err)
	}

	sp := New(shortWriter{}, Options{})
	if err := sp.WriteEmpty(EmptyState{Message: "x"}); !errors.Is(err, io.ErrShortWrite) {
		t.Fatalf("short write not reported: %v", err)
	}

	np := New(nil, Options{})
	if err := np.WriteHeading("ignored"); err != nil {
		t.Fatalf("nil writer returned error: %v", err)
	}
}

type errorWriter struct{ err error }

func (w errorWriter) Write(p []byte) (int, error) { return 0, w.err }

type shortWriter struct{}

func (shortWriter) Write(p []byte) (int, error) { return len(p) - 1, nil }
