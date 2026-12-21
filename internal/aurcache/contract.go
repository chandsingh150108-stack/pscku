// Package aurcache defines the pure pscku v0.3 AUR metadata cache contract:
// fixed constants, typed cache errors, canonical cache-key derivation,
// normalized snapshot schema, and strict snapshot encoding/decoding.
//
// This package performs no filesystem, network, clock, environment, or lock
// I/O. Store/Service orchestration is implemented separately.
package aurcache

import (
	"errors"
	"fmt"
	"strings"
	"time"

	"pscku/internal/cacheentry"
)

const (
	// SnapshotSchemaV1 is the normalized AUR metadata snapshot schema
	// identifier stored in cache blobs.
	SnapshotSchemaV1 = "pscku.aur.snapshot.v1"
	// KeyDomainV1 is the domain-separation prefix for AUR RPC cache keys.
	KeyDomainV1 = "pscku.cache-key.aur-rpc.v1"
	// AURRPCOnlineTTL is the fixed online reuse TTL for AUR RPC metadata.
	AURRPCOnlineTTL = 300 * time.Second
	// LastUsedTouchInterval is the minimum age before an online cache hit
	// rewrites last_used_at.
	LastUsedTouchInterval = 60 * time.Second
	// MaxSearchSnapshotItems bounds normalized search snapshot items.
	MaxSearchSnapshotItems = 500
	// MaxInfoSnapshotItems bounds normalized info snapshot items.
	MaxInfoSnapshotItems = 4096
	// MaxPackageNameBytes bounds a normalized package/pkgbase name.
	MaxPackageNameBytes = 255
	// MaxVersionBytes bounds a normalized version string.
	MaxVersionBytes = 255
	// MaxDescriptionBytes bounds a normalized description string.
	MaxDescriptionBytes = 4096
)

// Op is the canonical AUR cache operation token.
type Op string

const (
	// OpSearch is the AUR search operation.
	OpSearch Op = "search"
	// OpInfo is the AUR info operation.
	OpInfo Op = "info"
)

// SnapshotItem is one normalized AUR package row retained in a snapshot.
type SnapshotItem struct {
	Name        string
	PackageBase string
	Version     string
	Description *string
}

// Snapshot is one normalized AUR metadata snapshot.
type Snapshot struct {
	Schema    string
	Operation Op
	Items     []SnapshotItem
}

// Loaded pairs a validated cache entry with its decoded snapshot.
type Loaded struct {
	Entry    cacheentry.Entry
	Snapshot Snapshot
}

// Error is a typed, sanitized aurcache error carrying a canonical pscku error
// code and bounded non-content details.
type Error struct {
	Code          string // canonical pscku error code
	Operation     string // "aur.search" | "aur.info"
	Limit         string // "entry_record" | "entry" | "class" | "scan" | ""
	CapBytes      int64
	RequiredBytes int64
	Reason        string // bounded reason token only
	Err           error
}

// Error returns a bounded description built only from the sanitized fields;
// the wrapped cause is intentionally not interpolated.
func (e *Error) Error() string {
	if e == nil {
		return "<nil>"
	}
	var b strings.Builder
	b.WriteString("aurcache: ")
	if e.Code != "" {
		b.WriteString(e.Code)
	} else {
		b.WriteString("error")
	}
	if e.Operation != "" {
		b.WriteString(" operation=")
		b.WriteString(e.Operation)
	}
	if e.Limit != "" {
		b.WriteString(" limit=")
		b.WriteString(e.Limit)
	}
	if e.CapBytes != 0 {
		fmt.Fprintf(&b, " cap_bytes=%d", e.CapBytes)
	}
	if e.RequiredBytes != 0 {
		fmt.Fprintf(&b, " required_bytes=%d", e.RequiredBytes)
	}
	if e.Reason != "" {
		b.WriteString(" reason=")
		b.WriteString(e.Reason)
	}
	return b.String()
}

// Unwrap returns the underlying cause for errors.Is/errors.As.
func (e *Error) Unwrap() error {
	if e == nil {
		return nil
	}
	return e.Err
}

// ExitCode returns the documented pscku exit status for the error code.
func (e *Error) ExitCode() int {
	if e == nil {
		return 0
	}
	return exitCodeFor(e.Code)
}

func exitCodeFor(code string) int {
	switch code {
	case "package.not_found",
		"repository.not_found",
		"source.not_found",
		"review.not_found",
		"dependency.unresolved",
		"state.operation_not_found":
		return 4
	case "consent.required",
		"choice.required",
		"review.required",
		"verification.failed",
		"policy.refused",
		"policy.holdpkg",
		"policy.root_override_denied",
		"policy.root_execution_denied",
		"policy.verified_staging_unavailable",
		"policy.unattended_unsupported",
		"policy.source_unsupported",
		"policy.metadata_unavailable",
		"policy.install_after_build_unsupported",
		"plan.stale",
		"state.unresolved_operation",
		"elevation.denied",
		"helper.rejected",
		"source.exists",
		"cancelled":
		return 5
	case "interrupted":
		return 130
	}
	switch {
	case strings.HasPrefix(code, "usage."):
		return 2
	case strings.HasPrefix(code, "config."),
		strings.HasPrefix(code, "environment."),
		strings.HasPrefix(code, "offline."),
		code == "source.unavailable",
		code == "elevation.unavailable",
		code == "sandbox.unavailable":
		return 3
	default:
		return 1
	}
}

var (
	// ErrMiss indicates an absent cache entry or snapshot blob.
	ErrMiss = errors.New("aurcache: cache miss")
	// ErrCorrupt indicates corrupt cached content with a valid layout.
	ErrCorrupt = errors.New("aurcache: corrupt cached content")
	// ErrUnsafeLayout indicates an unsafe cache layout or leaf.
	ErrUnsafeLayout = errors.New("aurcache: unsafe cache layout")
	// ErrLimit indicates a cache limit or cap was exceeded.
	ErrLimit = errors.New("aurcache: limit exceeded")
)
