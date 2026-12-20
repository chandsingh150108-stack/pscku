// Package humanfmt provides deterministic, line-oriented human-readable
// rendering for pscku.
//
// The package is transport-neutral and side-effect free: callers inject the
// destination writer (for example stdout or stderr) and remain responsible for
// stream separation. It never reads environment variables, configuration,
// files, or terminal state, and it never probes for TTY capabilities. Callers
// pass those signals explicitly through Options.
//
// Layout is independent of terminal width. Untrusted text (package names,
// versions, descriptions, titles, warnings, and source identifiers) is escaped
// so control characters and ANSI escape sequences cannot reach the terminal,
// and every text field is bounded with a clear ellipsis. Output ordering is
// deterministic: renderers preserve caller order and never sort or use maps.
package humanfmt

import (
	"io"
	"strings"
	"unicode/utf8"
)

const (
	// DefaultMaxCellWidth bounds table cell text when Options.MaxCellWidth is
	// unset.
	DefaultMaxCellWidth = 48
	// DefaultMaxLineWidth bounds non-table text lines when
	// Options.MaxLineWidth is unset.
	DefaultMaxLineWidth = 100
	// Ellipsis marks truncated text. It is a single rune so truncation always
	// fits within the configured width.
	Ellipsis = "…"

	maxWidthLimit = 1024
)

const (
	ansiReset  = "\x1b[0m"
	ansiBold   = "\x1b[1m"
	ansiYellow = "\x1b[33m"

	hexDigits = "0123456789abcdef"
)

// ColorMode selects when ANSI color may be emitted.
type ColorMode int

const (
	// ColorAuto enables color only when Options.TTY is true, Options.NoColor
	// is false, and TERM is not "dumb". This is the zero-value default and
	// keeps plain byte buffers uncolored.
	ColorAuto ColorMode = iota
	// ColorNever disables color unconditionally.
	ColorNever
	// ColorAlways enables color even when the destination is not a TTY or
	// NO_COLOR is set. Options.JSON still disables color.
	ColorAlways
)

// Options configures presentation behavior. It contains no environment or
// terminal probing; every signal is supplied by the caller.
type Options struct {
	// Color is the effective color preference after CLI/config precedence.
	Color ColorMode
	// TTY reports whether the destination stream is an interactive terminal.
	TTY bool
	// NoColor reports whether NO_COLOR is non-empty.
	NoColor bool
	// Term is the destination TERM value; exactly "dumb" disables ColorAuto.
	Term string
	// JSON forces color off because JSON output is always uncolored.
	JSON bool
	// Quiet suppresses non-essential headings and hints. Requested data,
	// empty-state messages, previews, and warnings are never suppressed.
	Quiet bool
	// Verbose adds detail lines such as plan confirmation metadata. Quiet
	// takes precedence if both are set; CLI validation rejects that conflict.
	Verbose bool
	// MaxCellWidth bounds table cell text in runes. Values <= 0 use
	// DefaultMaxCellWidth; values above 1024 are clamped to 1024.
	MaxCellWidth int
	// MaxLineWidth bounds list items, key-value values, warnings, and preview
	// lines in runes. Values <= 0 use DefaultMaxLineWidth; values above 1024
	// are clamped to 1024.
	MaxLineWidth int
}

// ResolveColor returns whether color is enabled for opts. It applies the v1
// precedence: JSON forces color off; explicit ColorAlways/ColorNever wins;
// ColorAuto honors TTY, NO_COLOR, and TERM=dumb. Unknown ColorMode values are
// treated as disabled.
func ResolveColor(opts Options) bool {
	if opts.JSON {
		return false
	}
	switch opts.Color {
	case ColorAlways:
		return true
	case ColorNever:
		return false
	case ColorAuto:
		return opts.TTY && !opts.NoColor && opts.Term != "dumb"
	default:
		return false
	}
}

// Printer renders deterministic human output to an injected writer. A Printer
// performs no buffering beyond assembling one render call and is safe for
// sequential use.
type Printer struct {
	w     io.Writer
	opts  Options
	color bool
}

// New creates a Printer writing to w. A nil writer defaults to io.Discard.
// Options are normalized (bounded widths and resolved color state) at
// construction time.
func New(w io.Writer, opts Options) *Printer {
	if w == nil {
		w = io.Discard
	}
	opts = normalizeOptions(opts)
	return &Printer{
		w:     w,
		opts:  opts,
		color: ResolveColor(opts),
	}
}

// Options returns a copy of the normalized options used by the Printer.
func (p *Printer) Options() Options {
	return p.opts
}

// ColorEnabled reports whether the Printer emits ANSI styling.
func (p *Printer) ColorEnabled() bool {
	return p.color
}

func normalizeOptions(o Options) Options {
	if o.MaxCellWidth <= 0 {
		o.MaxCellWidth = DefaultMaxCellWidth
	} else if o.MaxCellWidth > maxWidthLimit {
		o.MaxCellWidth = maxWidthLimit
	}
	if o.MaxLineWidth <= 0 {
		o.MaxLineWidth = DefaultMaxLineWidth
	} else if o.MaxLineWidth > maxWidthLimit {
		o.MaxLineWidth = maxWidthLimit
	}
	return o
}

// EscapeText converts untrusted text into a single-line, terminal-safe
// representation. C0 controls, DEL, C1 controls, ESC (so no ANSI/OSC sequence
// can survive), Unicode line/paragraph separators, bidi controls, and invalid
// UTF-8 bytes are rendered as visible backslash escapes. Printable Unicode is
// preserved.
func EscapeText(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); {
		r, size := utf8.DecodeRuneInString(s[i:])
		if r == utf8.RuneError && size == 1 {
			writeHexByte(&b, s[i])
			i++
			continue
		}
		i += size
		switch {
		case r == '\n':
			b.WriteString(`\n`)
		case r == '\r':
			b.WriteString(`\r`)
		case r == '\t':
			b.WriteString(`\t`)
		case r < 0x20 || r == 0x7f:
			writeHexByte(&b, byte(r))
		case r >= 0x80 && r <= 0x9f:
			writeUnicodeEscape(&b, r)
		case isUnsafeFormatRune(r):
			writeUnicodeEscape(&b, r)
		default:
			b.WriteRune(r)
		}
	}
	return b.String()
}

func writeHexByte(b *strings.Builder, v byte) {
	b.WriteString(`\x`)
	b.WriteByte(hexDigits[v>>4])
	b.WriteByte(hexDigits[v&0x0f])
}

func writeUnicodeEscape(b *strings.Builder, r rune) {
	if r <= 0xffff {
		b.WriteString(`\u`)
		for shift := 12; shift >= 0; shift -= 4 {
			b.WriteByte(hexDigits[(r>>uint(shift))&0x0f])
		}
		return
	}
	b.WriteString(`\U`)
	for shift := 28; shift >= 0; shift -= 4 {
		b.WriteByte(hexDigits[(r>>uint(shift))&0x0f])
	}
}

func isUnsafeFormatRune(r rune) bool {
	switch r {
	case '\u061c', '\u200e', '\u200f', '\u2028', '\u2029', '\ufeff':
		return true
	}
	return (r >= '\u202a' && r <= '\u202e') || (r >= '\u2066' && r <= '\u2069')
}

// Truncate bounds s to maxWidth runes. If s is longer, the result is the
// leading maxWidth-1 runes followed by Ellipsis. A non-positive width returns
// the empty string. Truncation operates on runes, never splitting UTF-8
// sequences.
func Truncate(s string, maxWidth int) string {
	if maxWidth <= 0 {
		return ""
	}
	if utf8.RuneCountInString(s) <= maxWidth {
		return s
	}
	runes := []rune(s)
	if maxWidth == 1 {
		return Ellipsis
	}
	return string(runes[:maxWidth-1]) + Ellipsis
}

func runeWidth(s string) int {
	return utf8.RuneCountInString(s)
}

func (p *Printer) fitCell(s string) string {
	return Truncate(EscapeText(s), p.opts.MaxCellWidth)
}

func (p *Printer) fitLine(s string) string {
	return Truncate(EscapeText(s), p.opts.MaxLineWidth)
}

func (p *Printer) style(code, s string) string {
	if !p.color || s == "" {
		return s
	}
	return code + s + ansiReset
}

func (p *Printer) write(s string) error {
	if s == "" {
		return nil
	}
	n, err := io.WriteString(p.w, s)
	if err != nil {
		return err
	}
	if n != len(s) {
		return io.ErrShortWrite
	}
	return nil
}

// WriteHeading writes a bold, bounded heading unless Quiet is set or the
// heading is empty after trimming. Untrusted heading text is escaped.
func (p *Printer) WriteHeading(title string) error {
	if p.opts.Quiet {
		return nil
	}
	title = strings.TrimSpace(title)
	if title == "" {
		return nil
	}
	var b strings.Builder
	p.appendHeading(&b, title)
	return p.write(b.String())
}

func (p *Printer) appendHeading(b *strings.Builder, title string) {
	if p.opts.Quiet {
		return
	}
	title = strings.TrimSpace(title)
	if title == "" {
		return
	}
	line := p.fitLine(title)
	if line == "" {
		return
	}
	b.WriteString(p.style(ansiBold, line))
	b.WriteByte('\n')
}

// WriteDetail writes a bounded detail line only when Verbose is set and Quiet
// is not. Callers that use it for diagnostics remain responsible for writing
// those diagnostics to stderr.
func (p *Printer) WriteDetail(text string) error {
	if !p.opts.Verbose || p.opts.Quiet {
		return nil
	}
	line := p.fitLine(text)
	if line == "" {
		return nil
	}
	return p.write(line + "\n")
}

// EmptyState describes an empty result. Message is escaped and bounded; Hint
// is optional and suppressed by Quiet.
type EmptyState struct {
	Message string
	Hint    string
}

// WriteEmpty writes an empty-state message. An empty Message falls back to
// "No results.".
func (p *Printer) WriteEmpty(state EmptyState) error {
	var b strings.Builder
	p.appendEmpty(&b, state.Message, "No results.", state.Hint)
	return p.write(b.String())
}

func (p *Printer) appendEmpty(b *strings.Builder, message, fallback, hint string) {
	message = strings.TrimSpace(message)
	if message == "" {
		message = fallback
	}
	b.WriteString(p.fitLine(message))
	b.WriteByte('\n')
	if p.opts.Quiet {
		return
	}
	hint = strings.TrimSpace(hint)
	if hint != "" {
		b.WriteString("hint: ")
		b.WriteString(p.fitLine(hint))
		b.WriteByte('\n')
	}
}

// Table is a deterministic, fixed-layout table. Headers and Rows are rendered
// in the order supplied. Missing cells are padded with empty strings; extra
// cells widen the table with empty headers. When Rows is empty, Empty (or
// "No results.") is rendered instead of a header-only table.
type Table struct {
	Headers []string
	Rows    [][]string
	Empty   string
}

// WriteTable renders t with bounded, escaped cells and no dependency on
// terminal width.
func (p *Printer) WriteTable(t Table) error {
	var b strings.Builder
	if len(t.Rows) == 0 {
		p.appendEmpty(&b, t.Empty, "No results.", "")
		return p.write(b.String())
	}
	rendered := p.renderTable(t.Headers, t.Rows)
	if rendered == "" {
		p.appendEmpty(&b, t.Empty, "No results.", "")
		return p.write(b.String())
	}
	b.WriteString(rendered)
	return p.write(b.String())
}

// renderTable returns the rendered table or "" when there are no cells.
func (p *Printer) renderTable(headers []string, rows [][]string) string {
	cols := len(headers)
	for _, row := range rows {
		if len(row) > cols {
			cols = len(row)
		}
	}
	if cols == 0 {
		return ""
	}

	hasHeader := len(headers) > 0
	escHeaders := make([]string, cols)
	if hasHeader {
		for i := range escHeaders {
			if i < len(headers) {
				escHeaders[i] = p.fitCell(headers[i])
			}
		}
	}
	escRows := make([][]string, len(rows))
	widths := make([]int, cols)
	for i, row := range rows {
		escRow := make([]string, cols)
		for j := 0; j < cols; j++ {
			var cell string
			if j < len(row) {
				cell = p.fitCell(row[j])
			}
			escRow[j] = cell
			if w := runeWidth(cell); w > widths[j] {
				widths[j] = w
			}
		}
		escRows[i] = escRow
	}
	if hasHeader {
		for j, cell := range escHeaders {
			if w := runeWidth(cell); w > widths[j] {
				widths[j] = w
			}
		}
	}

	var b strings.Builder
	if hasHeader {
		b.WriteString(p.renderRow(escHeaders, widths, true))
		b.WriteByte('\n')
	}
	for _, row := range escRows {
		b.WriteString(p.renderRow(row, widths, false))
		b.WriteByte('\n')
	}
	return b.String()
}

func (p *Printer) renderRow(cells []string, widths []int, bold bool) string {
	var line strings.Builder
	for i, cell := range cells {
		styled := cell
		if bold {
			styled = p.style(ansiBold, cell)
		}
		line.WriteString(styled)
		if i < len(cells)-1 {
			if pad := widths[i] - runeWidth(cell); pad > 0 {
				line.WriteString(strings.Repeat(" ", pad))
			}
			line.WriteString("  ")
		}
	}
	return strings.TrimRight(line.String(), " ")
}

// List is a bulleted list with an optional heading. Items are rendered in the
// supplied order. When Items is empty, Empty (or "No items.") is rendered.
type List struct {
	Title string
	Items []string
	Empty string
}

// WriteList renders l with escaped, bounded items.
func (p *Printer) WriteList(l List) error {
	var b strings.Builder
	p.appendHeading(&b, l.Title)
	if len(l.Items) == 0 {
		p.appendEmpty(&b, l.Empty, "No items.", "")
		return p.write(b.String())
	}
	budget := p.opts.MaxLineWidth
	for _, item := range l.Items {
		text := Truncate(EscapeText(item), budget)
		if text == "" {
			b.WriteString("-\n")
			continue
		}
		b.WriteString("- ")
		b.WriteString(text)
		b.WriteByte('\n')
	}
	return p.write(b.String())
}

// KeyValue is one ordered key-value field.
type KeyValue struct {
	Key   string
	Value string
}

// KeyValues is an ordered key-value block. Keys are aligned to a stable width
// derived only from the supplied fields, bounded by MaxCellWidth. Values are
// bounded by MaxLineWidth.
type KeyValues struct {
	Title  string
	Fields []KeyValue
	Empty  string
}

// WriteKeyValues renders kv with escaped keys and values in supplied order.
func (p *Printer) WriteKeyValues(kv KeyValues) error {
	var b strings.Builder
	p.appendHeading(&b, kv.Title)
	if len(kv.Fields) == 0 {
		p.appendEmpty(&b, kv.Empty, "No details.", "")
		return p.write(b.String())
	}

	keys := make([]string, len(kv.Fields))
	values := make([]string, len(kv.Fields))
	keyWidth := 0
	for i, field := range kv.Fields {
		key := p.fitCell(field.Key)
		keys[i] = key
		values[i] = p.fitLine(field.Value)
		if w := runeWidth(key); w > keyWidth {
			keyWidth = w
		}
	}

	for i := range kv.Fields {
		key := keys[i]
		value := values[i]
		b.WriteString(p.style(ansiBold, key))
		b.WriteByte(':')
		if value != "" {
			b.WriteString(strings.Repeat(" ", keyWidth-runeWidth(key)+1))
			b.WriteString(value)
		}
		b.WriteByte('\n')
	}
	return p.write(b.String())
}

// Warning is a diagnostic warning rendered as
// "warning [code]: message". Code and Message are escaped and bounded.
type Warning struct {
	Code    string
	Message string
}

// WriteWarnings writes each warning in order. An empty slice writes nothing.
// Quiet never suppresses warnings.
func (p *Printer) WriteWarnings(warnings []Warning) error {
	if len(warnings) == 0 {
		return nil
	}
	var b strings.Builder
	for _, warning := range warnings {
		p.appendWarning(&b, warning)
	}
	return p.write(b.String())
}

func (p *Printer) appendWarning(b *strings.Builder, warning Warning) {
	code := p.fitCell(warning.Code)
	message := p.fitLine(warning.Message)
	label := "warning"
	if code != "" {
		label = label + " [" + code + "]"
	}
	line := label
	if message != "" {
		line = line + ": " + message
	}
	line = Truncate(line, p.opts.MaxLineWidth)
	if p.color {
		line = ansiYellow + line + ansiReset
	}
	b.WriteString(line)
	b.WriteByte('\n')
}

// Change describes one planned package change for Preview.
type Change struct {
	// Action is the canonical action token, for example "install",
	// "upgrade", or "remove".
	Action string
	// Target is the package name.
	Target string
	// Version is the package version for install/remove changes.
	Version string
	// FromVersion and ToVersion describe an upgrade when supplied. When both
	// are non-empty Version renders as "FromVersion -> ToVersion".
	FromVersion string
	ToVersion   string
	// Source is a human-readable source reference such as "official:extra".
	Source string
}

func (c Change) displayVersion() string {
	switch {
	case c.FromVersion != "" && c.ToVersion != "":
		return c.FromVersion + " -> " + c.ToVersion
	case c.ToVersion != "":
		return c.ToVersion
	case c.FromVersion != "":
		return c.FromVersion
	default:
		return c.Version
	}
}

// Preview is a deterministic summary of a resolved plan. It renders optional
// title/summary/metadata, an action/target/version/source table, manual effect
// flags, and warnings. Quiet suppresses the title and hint chatter but never
// changes, flags, or warnings. Verbose adds the confirmation metadata line.
type Preview struct {
	Title                string
	Summary              string
	Operation            string
	DryRun               bool
	PlanDigest           string
	RequiresConfirmation bool
	Changes              []Change
	ManualEffectFlags    []string
	Warnings             []Warning
	Empty                string
}

// WritePreview renders prev in a stable field and row order.
func (p *Printer) WritePreview(prev Preview) error {
	var b strings.Builder
	p.appendHeading(&b, prev.Title)

	if summary := strings.TrimSpace(prev.Summary); summary != "" {
		b.WriteString(Truncate(p.fitLine(summary), p.opts.MaxLineWidth))
		b.WriteByte('\n')
	}
	if prev.Operation != "" {
		op := p.fitCell(prev.Operation)
		if prev.DryRun {
			op += " (dry run)"
		}
		b.WriteString(Truncate("operation: "+op, p.opts.MaxLineWidth))
		b.WriteByte('\n')
	}
	if prev.PlanDigest != "" {
		digest := p.fitLine(prev.PlanDigest)
		b.WriteString(Truncate("plan digest: "+digest, p.opts.MaxLineWidth))
		b.WriteByte('\n')
	}

	verbose := p.opts.Verbose && !p.opts.Quiet
	if verbose {
		confirmation := "no"
		if prev.RequiresConfirmation {
			confirmation = "yes"
		}
		b.WriteString(Truncate("requires confirmation: "+confirmation, p.opts.MaxLineWidth))
		b.WriteByte('\n')
	}
	if len(prev.ManualEffectFlags) > 0 || verbose {
		flags := make([]string, len(prev.ManualEffectFlags))
		for i, flag := range prev.ManualEffectFlags {
			flags[i] = p.fitCell(flag)
		}
		line := "(none)"
		if len(flags) > 0 {
			line = strings.Join(flags, ", ")
		}
		b.WriteString(Truncate("manual effects: "+line, p.opts.MaxLineWidth))
		b.WriteByte('\n')
	}

	if len(prev.Changes) == 0 {
		p.appendEmpty(&b, prev.Empty, "No changes.", "")
	} else {
		rows := make([][]string, len(prev.Changes))
		for i, change := range prev.Changes {
			rows[i] = []string{
				change.Action,
				change.Target,
				change.displayVersion(),
				change.Source,
			}
		}
		if table := p.renderTable([]string{"ACTION", "TARGET", "VERSION", "SOURCE"}, rows); table != "" {
			b.WriteString(table)
		} else {
			p.appendEmpty(&b, prev.Empty, "No changes.", "")
		}
	}

	for _, warning := range prev.Warnings {
		p.appendWarning(&b, warning)
	}
	return p.write(b.String())
}
