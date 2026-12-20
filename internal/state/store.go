// Package state implements a small, crash-safe JSON state store for pscku.
//
// The state file is protected by an advisory lock on a sidecar ".lock" file
// and is always replaced atomically via a 0600 temporary file, fsync and
// rename. A missing state file is treated as an empty schema-v1 state; a
// corrupt state file is reported as an error and never overwritten.
package state

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sync"
	"syscall"
	"time"
)

// CurrentSchemaVersion is the only schema version understood by this package.
const CurrentSchemaVersion = 1

// InstalledPackage describes a single package recorded in the state file.
type InstalledPackage struct {
	Name        string    `json:"name"`
	Version     string    `json:"version"`
	Source      string    `json:"source"`
	InstalledAt time.Time `json:"installed_at"`
}

// Source describes a package source known to pscku.
type Source struct {
	Name string `json:"name"`
	URL  string `json:"url"`
	Kind string `json:"kind"`
}

// State is the persistent application state.
type State struct {
	SchemaVersion int                         `json:"schema_version"`
	Installed     map[string]InstalledPackage `json:"installed"`
	Sources       []Source                    `json:"sources"`
}

// EmptyState returns a valid, empty schema-v1 state.
func EmptyState() *State {
	return &State{
		SchemaVersion: CurrentSchemaVersion,
		Installed:     make(map[string]InstalledPackage),
		Sources:       []Source{},
	}
}

// Validate checks that st satisfies the state invariants.
func Validate(st *State) error {
	if st == nil {
		return errors.New("state: nil state")
	}
	if st.SchemaVersion != CurrentSchemaVersion {
		return fmt.Errorf("state: unsupported schema_version %d (want %d)", st.SchemaVersion, CurrentSchemaVersion)
	}
	if st.Installed == nil {
		return errors.New("state: installed map is nil")
	}
	for key, pkg := range st.Installed {
		if key == "" {
			return errors.New("state: installed package has empty key")
		}
		if pkg.Name == "" {
			return fmt.Errorf("state: installed package %q has empty name", key)
		}
		if key != pkg.Name {
			return fmt.Errorf("state: installed package key %q does not match name %q", key, pkg.Name)
		}
		if pkg.Version == "" {
			return fmt.Errorf("state: installed package %q has empty version", key)
		}
	}
	seenSources := make(map[string]struct{}, len(st.Sources))
	for i, src := range st.Sources {
		if src.Name == "" {
			return fmt.Errorf("state: source at index %d has empty name", i)
		}
		if _, dup := seenSources[src.Name]; dup {
			return fmt.Errorf("state: duplicate source name %q", src.Name)
		}
		seenSources[src.Name] = struct{}{}
	}
	return nil
}

// Store is a handle to a state file at a fixed path.
type Store struct {
	path string

	// mu serializes Update calls within this process. Cross-process
	// exclusion is provided by flock on the sidecar lock file.
	mu sync.Mutex
}

func checkOwnedByCurrentUser(path string, info os.FileInfo) error {
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return fmt.Errorf("state: inspect owner of %q: unsupported file info", path)
	}
	if euid := os.Geteuid(); int(st.Uid) != euid {
		return fmt.Errorf("state: %q is owned by uid %d, want %d", path, st.Uid, euid)
	}
	return nil
}

func checkPrivateDir(dir string) error {
	info, err := os.Lstat(dir)
	if err != nil {
		return err
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("state: directory %q is a symlink", dir)
	}
	if !info.IsDir() {
		return fmt.Errorf("state: parent path %q is not a directory", dir)
	}
	if perm := info.Mode().Perm(); perm&0o022 != 0 {
		return fmt.Errorf("state: directory %q has group/world write permissions (%04o)", dir, perm)
	}
	return checkOwnedByCurrentUser(dir, info)
}

func checkPrivateStateFile(path string, info os.FileInfo) error {
	if !info.Mode().IsRegular() {
		return fmt.Errorf("state: %q is not a regular file", path)
	}
	if perm := info.Mode().Perm(); perm&0o022 != 0 {
		return fmt.Errorf("state: %q has group/world write permissions (%04o)", path, perm)
	}
	return checkOwnedByCurrentUser(path, info)
}

// Open prepares a store rooted at path. Missing parent directories are
// created with mode 0700. Existing parents must be user-owned directories
// without group/world write permission and must not be symlinks. Open does
// not read or create the state file.
func Open(path string) (*Store, error) {
	if path == "" {
		return nil, errors.New("state: empty path")
	}
	dir := filepath.Dir(path)
	_, err := os.Lstat(dir)
	switch {
	case err == nil:
		if err := checkPrivateDir(dir); err != nil {
			return nil, err
		}
	case errors.Is(err, os.ErrNotExist):
		if mkErr := os.MkdirAll(dir, 0o700); mkErr != nil {
			return nil, fmt.Errorf("state: create directory %q: %w", dir, mkErr)
		}
		// MkdirAll is subject to umask; enforce the intended mode.
		if chErr := os.Chmod(dir, 0o700); chErr != nil {
			return nil, fmt.Errorf("state: chmod directory %q: %w", dir, chErr)
		}
		if err := checkPrivateDir(dir); err != nil {
			return nil, err
		}
	default:
		return nil, fmt.Errorf("state: stat directory %q: %w", dir, err)
	}
	return &Store{path: path}, nil
}

// Path returns the state file path.
func (s *Store) Path() string { return s.path }

func (s *Store) lockPath() string { return s.path + ".lock" }

// Load reads and validates the state file. If the file does not exist, it
// returns a fresh empty schema-v1 state and a nil error. Symlinked, non-regular,
// non-user-owned, or group/world-writable state files are rejected.
func (s *Store) Load() (*State, error) {
	f, err := os.OpenFile(s.path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return EmptyState(), nil
		}
		return nil, fmt.Errorf("state: read %q: %w", s.path, err)
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return nil, fmt.Errorf("state: stat %q: %w", s.path, err)
	}
	if err := checkPrivateStateFile(s.path, info); err != nil {
		return nil, err
	}
	data, err := io.ReadAll(f)
	if err != nil {
		return nil, fmt.Errorf("state: read %q: %w", s.path, err)
	}
	var st State
	if err := json.Unmarshal(data, &st); err != nil {
		return nil, fmt.Errorf("state: decode %q: %w", s.path, err)
	}
	if st.Installed == nil {
		st.Installed = make(map[string]InstalledPackage)
	}
	if st.Sources == nil {
		st.Sources = []Source{}
	}
	if err := Validate(&st); err != nil {
		return nil, err
	}
	return &st, nil
}

// Update atomically mutates the state. It acquires a cross-process flock and
// an in-process mutex, reloads the current state from disk, invokes fn, then
// validates and durably writes the result. If fn or validation fails, nothing
// is written. A corrupt existing state is never overwritten.
func (s *Store) Update(fn func(*State) error) error {
	if fn == nil {
		return errors.New("state: nil update function")
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	unlock, err := s.lock()
	if err != nil {
		return err
	}
	defer unlock()

	// Reload before mutating so concurrent writers never lose updates.
	st, err := s.Load()
	if err != nil {
		return err
	}
	if err := fn(st); err != nil {
		return err
	}
	if st == nil {
		return errors.New("state: update function set state to nil")
	}
	if err := Validate(st); err != nil {
		return err
	}
	return s.writeAtomic(st)
}

func (s *Store) lock() (func(), error) {
	lockPath := s.lockPath()
	f, err := os.OpenFile(lockPath, os.O_CREATE|os.O_RDWR|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0o600)
	if err != nil {
		return nil, fmt.Errorf("state: open lock %q: %w", lockPath, err)
	}
	info, err := f.Stat()
	if err != nil {
		f.Close()
		return nil, fmt.Errorf("state: stat lock %q: %w", lockPath, err)
	}
	if !info.Mode().IsRegular() {
		f.Close()
		return nil, fmt.Errorf("state: lock %q is not a regular file", lockPath)
	}
	if err := checkOwnedByCurrentUser(lockPath, info); err != nil {
		f.Close()
		return nil, err
	}
	if err := f.Chmod(0o600); err != nil {
		f.Close()
		return nil, fmt.Errorf("state: chmod lock %q: %w", lockPath, err)
	}
	for {
		err = syscall.Flock(int(f.Fd()), syscall.LOCK_EX)
		if err == nil {
			break
		}
		if err == syscall.EINTR {
			continue
		}
		f.Close()
		return nil, fmt.Errorf("state: lock %q: %w", s.lockPath(), err)
	}
	return func() {
		_ = syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
		_ = f.Close()
	}, nil
}

func (s *Store) writeAtomic(st *State) error {
	data, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return fmt.Errorf("state: encode: %w", err)
	}
	data = append(data, '\n')

	dir := filepath.Dir(s.path)
	tmp, err := os.CreateTemp(dir, ".state-*.tmp")
	if err != nil {
		return fmt.Errorf("state: create temp file: %w", err)
	}
	tmpName := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpName)
		}
	}()

	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("state: chmod temp file: %w", err)
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("state: write temp file: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("state: sync temp file: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("state: close temp file: %w", err)
	}
	if err := os.Rename(tmpName, s.path); err != nil {
		return fmt.Errorf("state: rename temp file: %w", err)
	}
	cleanup = false

	// Sync the directory so the rename itself is durable.
	d, err := os.Open(dir)
	if err != nil {
		return fmt.Errorf("state: open directory for sync: %w", err)
	}
	syncErr := d.Sync()
	closeErr := d.Close()
	if syncErr != nil {
		return fmt.Errorf("state: sync directory %q: %w", dir, syncErr)
	}
	if closeErr != nil {
		return fmt.Errorf("state: close directory %q: %w", dir, closeErr)
	}
	return nil
}
