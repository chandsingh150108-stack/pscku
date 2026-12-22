package pacmanconf

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"pscku/internal/orphan"
)

const (
	strictReasonSyntax             = "pacman_config_syntax"
	strictReasonInvalidHoldPkg     = "invalid_holdpkg_pattern"
	strictReasonUnsupportedHoldPkg = "unsupported_holdpkg_pattern"

	maxStrictTokenBytes   = 64
	maxStrictMessageBytes = 256
)

// ErrStrictSyntax is the sentinel wrapped by every StrictSyntaxError. It
// distinguishes strict parse/validation failures from file open/read errors.
var ErrStrictSyntax = errors.New("pacmanconf: strict config syntax error")

// StrictSyntaxError reports a strict-mode pacman.conf parse or validation
// failure. Its message is bounded and never includes raw configuration values
// or HoldPkg patterns. File open/read failures from LoadStrict are returned as
// ordinary errors (not StrictSyntaxError) so callers map them as unreadable.
type StrictSyntaxError struct {
	Field  string
	Reason string
	msg    string
}

// Error returns the bounded message for e.
func (e *StrictSyntaxError) Error() string {
	if e == nil || e.msg == "" {
		return ErrStrictSyntax.Error()
	}
	return e.msg
}

// Unwrap exposes the ErrStrictSyntax sentinel for errors.Is.
func (e *StrictSyntaxError) Unwrap() error {
	return ErrStrictSyntax
}

func boundedStrictToken(s, fallback string) string {
	if len(s) == 0 || len(s) > maxStrictTokenBytes {
		return fallback
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c >= 'a' && c <= 'z':
		case c >= 'A' && c <= 'Z':
		case c >= '0' && c <= '9':
		case c == '.', c == '_', c == '-':
		default:
			return fallback
		}
	}
	return s
}

func boundedStrictMessage(msg string) string {
	if msg == "" {
		return ErrStrictSyntax.Error()
	}
	out := make([]byte, 0, len(msg))
	for i := 0; i < len(msg) && len(out) < maxStrictMessageBytes; i++ {
		c := msg[i]
		if c == '\n' || c == '\r' || c == '\t' {
			c = ' '
		}
		if c < 0x20 || c == 0x7f {
			continue
		}
		out = append(out, c)
	}
	if len(out) == 0 {
		return ErrStrictSyntax.Error()
	}
	return string(out)
}

func newStrictSyntaxError(field, reason, msg string) *StrictSyntaxError {
	field = boundedStrictToken(field, "config")
	reason = boundedStrictToken(reason, strictReasonSyntax)
	return &StrictSyntaxError{
		Field:  field,
		Reason: reason,
		msg:    boundedStrictMessage(msg),
	}
}

func (p *parser) strictSyntax(field, msg string) error {
	return newStrictSyntaxError(field, strictReasonSyntax, "pacmanconf: "+msg)
}

// errf returns a sanitized, typed strict-syntax error in strict mode and the
// exact legacy message for ordinary Load/Parse callers otherwise.
func (p *parser) errf(field, strictMsg, format string, args ...any) error {
	if p.strict {
		return p.strictSyntax(field, strictMsg)
	}
	return fmt.Errorf(format, args...)
}

// strictIOError keeps open/read failures unclassified while dropping file
// paths from strict-mode error text.
func strictIOError(op string, err error) error {
	if err == nil {
		return nil
	}
	var pe *os.PathError
	if errors.As(err, &pe) && pe != nil && pe.Err != nil {
		return fmt.Errorf("%s pacman config: %w", op, pe.Err)
	}
	return fmt.Errorf("%s pacman config: %w", op, err)
}

// LoadStrict parses pacman.conf with strict orphan-mode validation:
// unmatched Include globs and duplicate repository section names are errors;
// non-absolute explicit DBPath, empty/missing Architecture (no host fallback),
// and HoldPkg patterns that fail compilation under internal/orphan's fnmatch
// compiler/caps are rejected. Parse/validation failures return a
// *StrictSyntaxError; file open/read failures remain ordinary errors. Existing
// Load behavior is unchanged.
func LoadStrict(path string) (*Config, error) {
	cfg, err := load(path, true)
	if err != nil {
		return nil, err
	}
	if err := validateStrict(cfg); err != nil {
		return nil, err
	}
	return cfg, nil
}

func validateStrict(cfg *Config) error {
	if dbPath := cfg.Options.DBPath; dbPath != "" && !filepath.IsAbs(dbPath) {
		return newStrictSyntaxError("db_path", strictReasonSyntax, "pacmanconf: DBPath must be absolute")
	}
	if len(cfg.Options.Architecture) == 0 {
		return newStrictSyntaxError("architecture", strictReasonSyntax, "pacmanconf: Architecture is required")
	}
	patterns := sortedStrictHoldPatterns(collectHoldPkg(cfg.Options.Extra))
	if _, err := orphan.CompileHoldPatterns(patterns); err != nil {
		reason := strictReasonSyntax
		var oe *orphan.Error
		if errors.As(err, &oe) && oe != nil {
			switch oe.Reason {
			case strictReasonInvalidHoldPkg, strictReasonUnsupportedHoldPkg:
				reason = oe.Reason
			}
		}
		return newStrictSyntaxError("HoldPkg", reason, "pacmanconf: HoldPkg: "+reason)
	}
	return nil
}

// collectHoldPkg mirrors the generic [options] HoldPkg collection used by the
// configuration adapter: case-insensitive key match, deterministic key order,
// and whitespace-separated patterns within each value.
func collectHoldPkg(extra map[string][]string) []string {
	var keys []string
	for key := range extra {
		if strings.EqualFold(key, "HoldPkg") {
			keys = append(keys, key)
		}
	}
	sort.Strings(keys)
	var patterns []string
	for _, key := range keys {
		for _, value := range extra[key] {
			patterns = append(patterns, strings.Fields(value)...)
		}
	}
	return patterns
}

func sortedStrictHoldPatterns(patterns []string) []string {
	if len(patterns) == 0 {
		return nil
	}
	ordered := append([]string(nil), patterns...)
	sort.Strings(ordered)
	return ordered
}
