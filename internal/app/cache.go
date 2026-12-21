package app

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"

	"pscku/internal/cachemanage"
	"pscku/internal/errs"
	"pscku/internal/jsonout"
	"pscku/internal/tty"
)

// cacheLimits returns the lifecycle limit configuration for cache commands.
// The zero value resolves to the fixed contract limits; tests may inject lower
// limits or fault seams through Deps.CacheLimits only.
func (a *App) cacheLimits() cachemanage.Limits {
	if a == nil {
		return cachemanage.Limits{}
	}
	return a.deps.CacheLimits
}

func cacheUnavailableFailure(command string) *appFailure {
	return newFailure(
		errs.CodeEnvironmentStateUnavailable,
		"pscku cache directory is unavailable",
		"ensure XDG_CACHE_HOME or HOME is set to a private absolute path",
		map[string]any{"operation": command, "reason": "cache_unavailable"},
		errs.ExitConfig,
	)
}

func cachePruneConsentFailure(reason string) *appFailure {
	return newFailure(
		errs.CodeConsentRequired,
		"interactive confirmation on a TTY is required for cache prune",
		"run pscku cache prune on an interactive stdin+stderr TTY without --no-input, or use --dry-run for a read-only preview",
		map[string]any{"operation": "cache.prune", "reason": reason},
		errs.ExitPolicy,
	)
}

func cachePruneCancelledFailure(reason string) *appFailure {
	return newFailure(
		errs.CodeCancelled,
		"cache prune was cancelled; no cache changes were made",
		"rerun pscku cache prune and confirm explicitly with y or yes",
		map[string]any{"operation": "cache.prune", "reason": reason},
		errs.ExitPolicy,
	)
}

func cachePruneTTYGateReason(env *tty.Environment, noInput bool) string {
	if env == nil || !env.StdinIsTTY() {
		return "stdin_not_tty"
	}
	if !env.StderrIsTTY() {
		return "stderr_not_tty"
	}
	if noInput {
		return "no_input"
	}
	if !env.CanPrompt() {
		return "prompt_unavailable"
	}
	return ""
}

// --- cache status -----------------------------------------------------------

func (a *App) cmdCacheStatus(ctx context.Context, inv *invocation, operands []string) outcome {
	if fail := requireNoOperands("cache.status", operands); fail != nil {
		return outcome{fail: fail}
	}
	if !inv.p.CacheAvailable || inv.p.CacheDir == "" {
		return outcome{fail: cacheUnavailableFailure("cache.status")}
	}
	report, err := cachemanage.Status(ctx, inv.p.CacheDir, a.cacheLimits())
	if err != nil {
		return outcome{fail: mapError(err)}
	}
	return outcome{
		data: report,
		human: func(w *jsonout.Writer) error {
			return w.WriteData(formatCacheStatusHuman(report))
		},
	}
}

func formatCacheStatusHuman(r cachemanage.StatusReport) string {
	if !r.Exists {
		return "No pscku cache found."
	}
	class := r.Classes.AURRPC
	areas := r.Areas
	var b strings.Builder
	fmt.Fprintf(&b, "Cache: present (truncated=%s, scanned_entries=%d, scan_limit=%d)\n",
		strconv.FormatBool(r.Truncated), r.ScannedEntries, r.ScanLimit)
	fmt.Fprintf(&b, "Total: %d files, %d bytes\n", r.TotalFiles, r.TotalBytes)
	fmt.Fprintf(&b, "AUR RPC: entries=%d valid_entries=%d invalid_entries=%d entry_bytes=%d referenced_blobs=%d referenced_blob_bytes=%d missing_blobs=%d total_bytes=%d cap_bytes=%d max_entry_bytes=%d over_cap=%s\n",
		class.Entries, class.ValidEntries, class.InvalidEntries, class.EntryBytes,
		class.ReferencedBlobs, class.ReferencedBlobBytes, class.MissingBlobs,
		class.TotalBytes, class.CapBytes, class.MaxEntryBytes, strconv.FormatBool(class.OverCap))
	fmt.Fprintf(&b, "Areas: blobs=%d files/%d bytes entries=%d files/%d bytes tmp=%d files/%d bytes quarantine=%d files/%d bytes locks=%d files/%d bytes other=%d files/%d bytes\n",
		areas.Blobs.Files, areas.Blobs.Bytes,
		areas.Entries.Files, areas.Entries.Bytes,
		areas.Tmp.Files, areas.Tmp.Bytes,
		areas.Quarantine.Files, areas.Quarantine.Bytes,
		areas.Locks.Files, areas.Locks.Bytes,
		areas.Other.Files, areas.Other.Bytes)
	return b.String()
}

// --- cache verify -----------------------------------------------------------

func (a *App) cmdCacheVerify(ctx context.Context, inv *invocation, operands []string) outcome {
	if fail := requireNoOperands("cache.verify", operands); fail != nil {
		return outcome{fail: fail}
	}
	if !inv.p.CacheAvailable || inv.p.CacheDir == "" {
		return outcome{fail: cacheUnavailableFailure("cache.verify")}
	}
	report, err := cachemanage.Verify(ctx, inv.p.CacheDir, a.cacheLimits())
	if err != nil {
		return outcome{fail: mapError(err)}
	}
	return outcome{
		data: report,
		human: func(w *jsonout.Writer) error {
			if !report.Exists {
				return w.WriteData("No pscku cache found.")
			}
			return w.WriteData(fmt.Sprintf(
				"Cache verification passed: entries=%d blobs=%d bytes=%d scanned_entries=%d.",
				report.CheckedEntries, report.CheckedBlobs, report.CheckedBytes, report.ScannedEntries))
		},
	}
}

// --- cache prune ------------------------------------------------------------

func (a *App) cmdCachePrune(ctx context.Context, inv *invocation, operands []string) outcome {
	if fail := requireNoOperands("cache.prune", operands); fail != nil {
		return outcome{fail: fail}
	}
	if inv.opts.DryRun {
		return a.cmdCachePruneDryRun(ctx, inv)
	}
	return a.cmdCachePruneReal(ctx, inv)
}

func cachePruneOutcome(report cachemanage.PruneReport) outcome {
	return outcome{
		data: report,
		human: func(w *jsonout.Writer) error {
			return w.WriteData(formatCachePruneSummary(report))
		},
	}
}

func (a *App) cmdCachePruneDryRun(ctx context.Context, inv *invocation) outcome {
	if !inv.p.CacheAvailable || inv.p.CacheDir == "" {
		return outcome{fail: cacheUnavailableFailure("cache.prune")}
	}
	preview, err := cachemanage.PreviewPrune(ctx, inv.p.CacheDir, inv.p.StateV1Dir, a.now(), a.cacheLimits())
	if err != nil {
		return outcome{fail: mapError(err)}
	}
	return cachePruneOutcome(cachemanage.PruneReport{
		DryRun:  true,
		Exists:  preview.Exists,
		Summary: preview.Summary,
	})
}

func (a *App) cmdCachePruneReal(ctx context.Context, inv *invocation) outcome {
	// Interactive TTY/consent gate precedes path resolution, scanning, preview
	// output, prompt display, and any stdin read.
	env := a.ttyEnv(inv.opts)
	if reason := cachePruneTTYGateReason(env, inv.opts.NoInput); reason != "" {
		return outcome{fail: cachePruneConsentFailure(reason)}
	}
	if !inv.p.CacheAvailable || inv.p.CacheDir == "" {
		return outcome{fail: cacheUnavailableFailure("cache.prune")}
	}
	if err := ctx.Err(); err != nil {
		return outcome{fail: cachePruneCancelledFailure("context_cancelled")}
	}
	preview, err := cachemanage.PreviewPrune(ctx, inv.p.CacheDir, inv.p.StateV1Dir, a.now(), a.cacheLimits())
	if err != nil {
		return outcome{fail: mapError(err)}
	}
	if err := ctx.Err(); err != nil {
		return outcome{fail: cachePruneCancelledFailure("context_cancelled")}
	}

	// Preview is stderr-only in both human and JSON modes; no locks are held
	// across the preview write or prompt.
	if _, werr := io.WriteString(a.writerErr(), formatCachePrunePreview(preview.Exists, preview.Summary)); werr != nil {
		return outcome{fail: newFailure(
			errs.CodeIOError,
			"cache prune preview could not be written",
			"check stderr availability and retry; no cache changes were made",
			map[string]any{"operation": "cache.prune"},
			errs.ExitRuntime,
		)}
	}

	capture := &cachePromptCapture{reader: env.Stdin}
	env.Stdin = capture
	confirmed, perr := env.Confirm(formatCachePrunePrompt(preview.Summary))
	if perr != nil {
		if errors.Is(perr, tty.ErrConsentRequired) {
			return outcome{fail: cachePruneConsentFailure("prompt_unavailable")}
		}
		if errors.Is(perr, tty.ErrCancelled) {
			return outcome{fail: cachePruneCancelledFailure(cachePruneCancelReason(perr, capture))}
		}
		return outcome{fail: newFailure(
			errs.CodeIOError,
			"cache prune prompt failed",
			"check interactive stdin/stderr availability and retry; no cache changes were made",
			map[string]any{"operation": "cache.prune"},
			errs.ExitRuntime,
		)}
	}
	if !confirmed {
		return outcome{fail: cachePruneCancelledFailure("declined")}
	}

	report, err := cachemanage.Prune(ctx, inv.p.CacheDir, inv.p.StateV1Dir, a.now(), a.cacheLimits(), preview)
	if err != nil {
		return outcome{fail: mapError(err)}
	}
	report.DryRun = false
	return cachePruneOutcome(report)
}

// cachePromptCapture records the bytes consumed by tty.Environment.Confirm so
// cancellation reasons can distinguish an empty line, an explicit decline, and
// other invalid input without changing the tty package contract.
type cachePromptCapture struct {
	reader io.Reader
	buf    []byte
}

func (c *cachePromptCapture) Read(p []byte) (int, error) {
	n, err := c.reader.Read(p)
	if n > 0 && len(c.buf) < 8192 {
		c.buf = append(c.buf, p[:n]...)
	}
	return n, err
}

func (c *cachePromptCapture) line() string {
	raw := c.buf
	if idx := bytes.IndexByte(raw, '\n'); idx >= 0 {
		raw = raw[:idx]
	}
	return strings.TrimSuffix(string(raw), "\r")
}

func cachePruneCancelReason(err error, capture *cachePromptCapture) string {
	var te *tty.Error
	if errors.As(err, &te) {
		switch te.Reason {
		case "input ended before a response was entered":
			return "eof"
		case "input line exceeds limit":
			return "overlong_input"
		case "input could not be read":
			return "invalid_input"
		case "confirmation requires y or yes":
			line := ""
			if capture != nil {
				line = capture.line()
			}
			switch {
			case line == "":
				return "empty_input"
			case strings.EqualFold(line, "n"), strings.EqualFold(line, "no"):
				return "declined"
			default:
				return "invalid_input"
			}
		}
	}
	if errors.Is(err, io.EOF) {
		return "eof"
	}
	return "invalid_input"
}

func formatCachePrunePrompt(s cachemanage.PruneSummary) string {
	return fmt.Sprintf(
		"Prune pscku cache (temp_files=%d, quarantine_entries=%d, corrupt_entries=%d, orphan_blobs=%d, evicted_aur_entries=%d)?",
		s.TempFiles, s.QuarantineEntries, s.CorruptEntries, s.OrphanBlobs, s.EvictedAUREntries)
}

func formatCachePrunePreview(exists bool, s cachemanage.PruneSummary) string {
	var b strings.Builder
	fmt.Fprintf(&b, "pscku cache prune plan (exists=%s):\n", strconv.FormatBool(exists))
	writeCachePruneSummaryLines(&b, s)
	return b.String()
}

func formatCachePruneSummary(report cachemanage.PruneReport) string {
	var b strings.Builder
	fmt.Fprintf(&b, "Cache prune (dry_run=%s, exists=%s)\n",
		strconv.FormatBool(report.DryRun), strconv.FormatBool(report.Exists))
	writeCachePruneSummaryLines(&b, report.Summary)
	return b.String()
}

func writeCachePruneSummaryLines(b *strings.Builder, s cachemanage.PruneSummary) {
	fmt.Fprintf(b, "temp_files: %d\n", s.TempFiles)
	fmt.Fprintf(b, "temp_bytes: %d\n", s.TempBytes)
	fmt.Fprintf(b, "quarantine_entries: %d\n", s.QuarantineEntries)
	fmt.Fprintf(b, "quarantine_bytes: %d\n", s.QuarantineBytes)
	fmt.Fprintf(b, "corrupt_entries: %d\n", s.CorruptEntries)
	fmt.Fprintf(b, "corrupt_entry_bytes: %d\n", s.CorruptEntryBytes)
	fmt.Fprintf(b, "orphan_blobs: %d\n", s.OrphanBlobs)
	fmt.Fprintf(b, "orphan_blob_bytes: %d\n", s.OrphanBlobBytes)
	fmt.Fprintf(b, "evicted_aur_entries: %d\n", s.EvictedAUREntries)
	fmt.Fprintf(b, "evicted_aur_entry_bytes: %d\n", s.EvictedAUREntryBytes)
	fmt.Fprintf(b, "evicted_aur_blob_bytes: %d\n", s.EvictedAURBlobBytes)
	fmt.Fprintf(b, "protected_blobs: %d\n", s.ProtectedBlobs)
	fmt.Fprintf(b, "remaining_aur_entries: %d\n", s.RemainingAUREntries)
	fmt.Fprintf(b, "remaining_aur_bytes: %d\n", s.RemainingAURBytes)
	fmt.Fprintf(b, "remaining_aur_over_cap: %s\n", strconv.FormatBool(s.RemainingAUROverCap))
}
