// Package fakebin provides test-only helpers that create executable /bin/sh
// shim scripts with configurable stdout, stderr, exit codes, and a shared
// NUL-delimited argv log.
package fakebin

import (
	"bytes"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"sync"
)

// logFileName is stored in the shim directory. It is intentionally hidden and
// non-executable; shim names are validated so they can never collide with it.
const logFileName = ".fakebin-argv.log"

// Shims manages a directory of generated shim scripts and their shared log.
type Shims struct {
	mu      sync.Mutex
	dir     string
	logPath string
	added   map[string]struct{}
}

// New creates a Shims rooted at dir. The directory is created if needed, made
// absolute, and its shared argv log is reset to empty. If dir is empty a fresh
// temporary directory is created.
func New(dir string) (*Shims, error) {
	if dir == "" {
		tmp, err := os.MkdirTemp("", "fakebin-*")
		if err != nil {
			return nil, fmt.Errorf("fakebin: create temp dir: %w", err)
		}
		dir = tmp
	}
	absDir, err := filepath.Abs(dir)
	if err != nil {
		return nil, fmt.Errorf("fakebin: resolve dir %q: %w", dir, err)
	}
	if err := os.MkdirAll(absDir, 0o755); err != nil {
		return nil, fmt.Errorf("fakebin: create shim dir %q: %w", absDir, err)
	}
	logPath := filepath.Join(absDir, logFileName)
	f, err := os.OpenFile(logPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return nil, fmt.Errorf("fakebin: initialize log %q: %w", logPath, err)
	}
	if err := f.Close(); err != nil {
		return nil, fmt.Errorf("fakebin: initialize log %q: %w", logPath, err)
	}
	return &Shims{
		dir:     absDir,
		logPath: logPath,
		added:   make(map[string]struct{}),
	}, nil
}

// Add writes an executable shim named name. Invoking the shim appends
// (name, args...) to the shared NUL-delimited log, writes stdout to standard
// output, writes stderr to standard error, and exits with exitCode.
func (s *Shims) Add(name, stdout, stderr string, exitCode int) error {
	if err := validateName(name); err != nil {
		return err
	}
	if exitCode < 0 || exitCode > 255 {
		return fmt.Errorf("fakebin: exit code %d for shim %q is outside 0..255", exitCode, name)
	}
	if strings.IndexByte(stdout, 0) >= 0 || strings.IndexByte(stderr, 0) >= 0 {
		return fmt.Errorf("fakebin: output for shim %q must not contain NUL bytes", name)
	}

	script := buildScript(name, stdout, stderr, s.logPath, exitCode)
	path := filepath.Join(s.dir, name)

	s.mu.Lock()
	defer s.mu.Unlock()

	if _, ok := s.added[name]; ok {
		return fmt.Errorf("fakebin: shim %q already exists", name)
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o755)
	if err != nil {
		if errors.Is(err, fs.ErrExist) {
			return fmt.Errorf("fakebin: shim %q already exists", name)
		}
		return fmt.Errorf("fakebin: create shim %q: %w", name, err)
	}
	_, writeErr := f.WriteString(script)
	closeErr := f.Close()
	if writeErr != nil || closeErr != nil {
		_ = os.Remove(path)
		if writeErr != nil {
			return fmt.Errorf("fakebin: write shim %q: %w", name, writeErr)
		}
		return fmt.Errorf("fakebin: close shim %q: %w", name, closeErr)
	}
	// Ensure the executable bits regardless of the process umask.
	if err := os.Chmod(path, 0o755); err != nil {
		_ = os.Remove(path)
		return fmt.Errorf("fakebin: chmod shim %q: %w", name, err)
	}
	s.added[name] = struct{}{}
	return nil
}

// Path returns oldPath with the shim directory prepended using the OS path
// list separator. An empty oldPath yields just the shim directory.
func (s *Shims) Path(oldPath string) string {
	if oldPath == "" {
		return s.dir
	}
	return s.dir + string(os.PathListSeparator) + oldPath
}

// Log returns all logged invocations. Each record is the shim command name
// followed by its arguments. A missing or empty log yields no records.
func (s *Shims) Log() ([][]string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	data, err := os.ReadFile(s.logPath)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil, nil
		}
		return nil, fmt.Errorf("fakebin: read log: %w", err)
	}
	return parseLog(data)
}

// ClearLog removes all recorded invocations from the shared log.
func (s *Shims) ClearLog() error {
	s.mu.Lock()
	defer s.mu.Unlock()

	f, err := os.OpenFile(s.logPath, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return fmt.Errorf("fakebin: clear log: %w", err)
	}
	if err := f.Close(); err != nil {
		return fmt.Errorf("fakebin: clear log: %w", err)
	}
	return nil
}

func validateName(name string) error {
	if name == "" {
		return errors.New("fakebin: shim name must not be empty")
	}
	if len(name) > 255 {
		return fmt.Errorf("fakebin: shim name %q is too long", name)
	}
	if name == "." || name == ".." || strings.Contains(name, "..") {
		return fmt.Errorf("fakebin: invalid shim name %q: must not contain \"..\"", name)
	}
	if strings.ContainsAny(name, `/\`) {
		return fmt.Errorf("fakebin: invalid shim name %q: must not contain path separators", name)
	}
	first := name[0]
	if !isSafeNameStart(first) {
		return fmt.Errorf("fakebin: invalid shim name %q: first character must be a letter, digit, or underscore", name)
	}
	for i := 0; i < len(name); i++ {
		if !isSafeNameChar(name[i]) {
			return fmt.Errorf("fakebin: invalid shim name %q: unsafe character %q", name, name[i])
		}
	}
	return nil
}

func isSafeNameStart(c byte) bool {
	return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_'
}

func isSafeNameChar(c byte) bool {
	return isSafeNameStart(c) || c == '.' || c == '-' || c == '+'
}

// shellQuote returns s as a single-quoted POSIX shell word. Embedded single
// quotes are split out and re-quoted so arbitrary output (including newlines,
// $, backticks, and backslashes) is never interpreted by /bin/sh.
func shellQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

func buildScript(name, stdout, stderr, logPath string, exitCode int) string {
	var b strings.Builder
	b.WriteString("#!/bin/sh\n")
	// Emit each field NUL-terminated and terminate each record with an extra
	// NUL. Empty arguments are encoded as a single backslash and arguments
	// starting with a backslash are prefixed with one, so an empty field is
	// reserved exclusively for the record terminator.
	b.WriteString("{\n")
	fmt.Fprintf(&b, "printf '%%s\\0' %s\n", shellQuote(name))
	b.WriteString(`for __fakebin_arg in "$@"; do
  case "$__fakebin_arg" in
    '') printf '\\\0' ;;
    \\*) printf '\\%s\0' "$__fakebin_arg" ;;
    *) printf '%s\0' "$__fakebin_arg" ;;
  esac
done
`)
	b.WriteString("printf '\\0'\n")
	fmt.Fprintf(&b, "} >> %s\n", shellQuote(logPath))
	if stdout != "" {
		fmt.Fprintf(&b, "printf '%%s' %s\n", shellQuote(stdout))
	}
	if stderr != "" {
		fmt.Fprintf(&b, "printf '%%s' %s >&2\n", shellQuote(stderr))
	}
	fmt.Fprintf(&b, "exit %d\n", exitCode)
	return b.String()
}

// parseLog decodes records of the form name\0arg1\0...\0argN\0\0.
func parseLog(data []byte) ([][]string, error) {
	if len(data) == 0 {
		return nil, nil
	}
	fields := bytes.Split(data, []byte{0})
	var (
		records [][]string
		cur     []string
		started bool
	)
	for _, field := range fields {
		if len(field) == 0 {
			if started {
				records = append(records, cur)
				cur = nil
				started = false
			}
			continue
		}
		cur = append(cur, decodeField(string(field)))
		started = true
	}
	if started {
		return nil, errors.New("fakebin: malformed argv log: unterminated record")
	}
	return records, nil
}

// decodeField reverses the minimal escaping used for empty arguments and
// arguments that begin with a backslash.
func decodeField(field string) string {
	if field == `\` {
		return ""
	}
	if strings.HasPrefix(field, `\\`) {
		return field[1:]
	}
	return field
}
