package logmanage

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"pscku/internal/cache"
)

const (
	// MaxScanEntries bounds directory entries examined in one scan.
	MaxScanEntries = 1024
	// MaxShowRecords bounds records returned by Show.
	MaxShowRecords = 512
	// MaxShowBytes bounds returned source bytes (including newlines) from Show.
	MaxShowBytes int64 = 8388608
	// MaxRecordBytes bounds one serialized JSONL record including newline.
	MaxRecordBytes int64 = 16384
	// PurgeMaxRevalidateBytes bounds preview preflight hashing and, separately,
	// under-lock revalidation hashing (<= 128 MiB total per invocation).
	PurgeMaxRevalidateBytes int64 = 67108864
	// DefaultLockWait is the aggregate real-purge lock wait default.
	DefaultLockWait = 2000 * time.Millisecond
	// LockWait is the aggregate real-purge lock wait bound.
	LockWait = 2000 * time.Millisecond

	// SatUint53 is the saturation bound for byte/count sums (2^53).
	SatUint53 int64 = 9007199254740992
)

// Limits carries fixed defaults plus optional test-only lower limits/seams.
// Zero or negative numeric values resolve to the fixed defaults; positive
// values below the default are honored for tests; values above the fixed
// default are clamped to the default. It is never populated from config, CLI,
// or environment.
type Limits struct {
	MaxScanEntries          int
	MaxShowRecords          int
	MaxShowBytes            int64
	MaxRecordBytes          int64
	PurgeMaxRevalidateBytes int64
	LockWait                time.Duration
	FSOps                   *cache.FSOps // nil -> cache.DefaultFSOps()
	Euid                    func() int   // nil -> os.Geteuid
}

// Options is the resolved option bundle for the additive real-purge
// stream-lock helper. Zero fields resolve to production defaults. All fields
// are exported because real-purge lock behavior is a package seam; Options is
// never serialized and carries no JSON tags.
type Options struct {
	Euid     func() int
	FSOps    *cache.FSOps
	LockWait time.Duration
}

// LockOptions resolves l into the lock-helper option bundle without mutating l.
func (l Limits) LockOptions() Options {
	euid := l.Euid
	if euid == nil {
		euid = os.Geteuid
	}
	ops := resolveOps(l.FSOps)
	return Options{
		Euid:     euid,
		FSOps:    &ops,
		LockWait: resolveDuration(l.LockWait, LockWait),
	}
}

type resolvedLimits struct {
	maxScanEntries          int
	maxShowRecords          int
	maxShowBytes            int64
	maxRecordBytes          int64
	purgeMaxRevalidateBytes int64
	lockWait                time.Duration
	euid                    int
	euidFn                  func() int
	ops                     cache.FSOps
	fs                      *fsRunner
}

func resolveLimits(l Limits) resolvedLimits {
	euidFn := l.Euid
	if euidFn == nil {
		euidFn = os.Geteuid
	}
	euid := euidFn()
	ops := resolveOps(l.FSOps)
	r := resolvedLimits{
		maxScanEntries:          resolveCount(l.MaxScanEntries, MaxScanEntries),
		maxShowRecords:          resolveCount(l.MaxShowRecords, MaxShowRecords),
		maxShowBytes:            resolveBytes(l.MaxShowBytes, MaxShowBytes),
		maxRecordBytes:          resolveBytes(l.MaxRecordBytes, MaxRecordBytes),
		purgeMaxRevalidateBytes: resolveBytes(l.PurgeMaxRevalidateBytes, PurgeMaxRevalidateBytes),
		lockWait:                resolveDuration(l.LockWait, LockWait),
		euid:                    euid,
		euidFn:                  euidFn,
		ops:                     ops,
	}
	r.fs = &fsRunner{ops: ops}
	return r
}

func resolveCount(v, def int) int {
	if v <= 0 || v > def {
		return def
	}
	return v
}

func resolveBytes(v, def int64) int64 {
	if v <= 0 || v > def {
		return def
	}
	return v
}

func resolveDuration(v, def time.Duration) time.Duration {
	if v <= 0 || v > def {
		return def
	}
	return v
}

func resolveOptions(opts Options) (Options, cache.FSOps, int) {
	euidFn := opts.Euid
	if euidFn == nil {
		euidFn = os.Geteuid
	}
	ops := resolveOps(opts.FSOps)
	return Options{
		Euid:     euidFn,
		FSOps:    &ops,
		LockWait: resolveDuration(opts.LockWait, LockWait),
	}, ops, euidFn()
}

func normalizeContext(ctx context.Context) context.Context {
	if ctx == nil {
		return context.Background()
	}
	return ctx
}

// satAdd adds two non-negative int64 values, saturating at SatUint53.
func satAdd(a, b int64) int64 {
	if a < 0 {
		a = 0
	}
	if b < 0 {
		b = 0
	}
	if a >= SatUint53 || b >= SatUint53 {
		return SatUint53
	}
	if a > SatUint53-b {
		return SatUint53
	}
	return a + b
}

// satByte normalizes a non-negative file size and saturates at SatUint53.
func satByte(size int64) int64 {
	if size <= 0 {
		return 0
	}
	if size > SatUint53 {
		return SatUint53
	}
	return size
}

func isAbsPath(p string) bool     { return filepath.IsAbs(p) }
func cleanPath(p string) string   { return filepath.Clean(p) }
func joinPath(a, b string) string { return filepath.Join(a, b) }
func basePath(p string) string    { return filepath.Base(p) }
func dirPath(p string) string     { return filepath.Dir(p) }

// usableLogsDir validates and lexically cleans logsDir. Empty, relative,
// over-long, or NUL/control-containing paths are rejected before any
// filesystem access.
func usableLogsDir(raw string) (string, bool) {
	if raw == "" || len(raw) > 4096 {
		return "", false
	}
	if !utf8.ValidString(raw) {
		return "", false
	}
	for _, r := range raw {
		if r == 0 || unicode.IsControl(r) {
			return "", false
		}
	}
	if strings.IndexByte(raw, 0) >= 0 {
		return "", false
	}
	if !filepath.IsAbs(raw) {
		return "", false
	}
	clean := filepath.Clean(raw)
	if clean == "" || clean == string(filepath.Separator) {
		return "", false
	}
	if !filepath.IsAbs(clean) {
		return "", false
	}
	return clean, true
}
