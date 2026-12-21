package app

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"pscku/internal/cliargs"
	"pscku/internal/errs"
	"pscku/internal/paths"
)

func rootAdmissionPaths(t *testing.T) (map[string]string, paths.Paths) {
	t.Helper()
	root := t.TempDir()
	home := filepath.Join(root, "home")
	if err := os.MkdirAll(home, 0o700); err != nil {
		t.Fatalf("mkdir home: %v", err)
	}
	env := map[string]string{
		"HOME":            home,
		"XDG_CONFIG_HOME": filepath.Join(root, "config"),
		"XDG_STATE_HOME":  filepath.Join(root, "state"),
		"XDG_CACHE_HOME":  filepath.Join(root, "cache"),
	}
	p, err := paths.Resolve(envMap(env))
	if err != nil {
		t.Fatalf("paths.Resolve: %v", err)
	}
	if !p.CacheAvailable || p.CacheDir == "" || p.CacheLocksDir == "" {
		t.Fatalf("test cache paths unavailable: %+v", p)
	}
	return env, p
}

func rootAdmissionFakeInfo(mode os.FileMode, uid uint32) os.FileInfo {
	if mode == 0 {
		mode = os.ModeDir | 0o755
	}
	return rootAdmissionFakeFileInfo{mode: mode, sys: &syscall.Stat_t{Uid: uid}}
}

type rootAdmissionFakeDirEntry string

func (e rootAdmissionFakeDirEntry) Name() string      { return string(e) }
func (e rootAdmissionFakeDirEntry) IsDir() bool       { return false }
func (e rootAdmissionFakeDirEntry) Type() os.FileMode { return 0 }
func (e rootAdmissionFakeDirEntry) Info() (os.FileInfo, error) {
	return rootAdmissionFakeInfo(0o600, 0), nil
}

func TestRootCacheAdmissionDeniesKnownDirsBeforeReadDir(t *testing.T) {
	env, p := rootAdmissionPaths(t)
	cases := []struct {
		name     string
		override func(path string) (os.FileInfo, bool)
	}{
		{
			name: "locks_dir_not_root_owned",
			override: func(path string) (os.FileInfo, bool) {
				if path == p.CacheLocksDir {
					return rootAdmissionFakeInfo(os.ModeDir|0o700, 1000), true
				}
				return nil, false
			},
		},
		{
			name: "locks_dir_group_writable",
			override: func(path string) (os.FileInfo, bool) {
				if path == p.CacheLocksDir {
					return rootAdmissionFakeInfo(os.ModeDir|0o775, 0), true
				}
				return nil, false
			},
		},
		{
			name: "locks_dir_world_writable",
			override: func(path string) (os.FileInfo, bool) {
				if path == p.CacheLocksDir {
					return rootAdmissionFakeInfo(os.ModeDir|0o757, 0), true
				}
				return nil, false
			},
		},
		{
			name: "locks_dir_symlink",
			override: func(path string) (os.FileInfo, bool) {
				if path == p.CacheLocksDir {
					return rootAdmissionFakeInfo(os.ModeSymlink|0o777, 0), true
				}
				return nil, false
			},
		},
		{
			name: "entries_dir_denied_before_locks_enumeration",
			override: func(path string) (os.FileInfo, bool) {
				if path == p.CacheEntriesDir {
					return rootAdmissionFakeInfo(os.ModeDir|0o775, 0), true
				}
				return nil, false
			},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			readDirCalls := 0
			a := New(Deps{
				LookupEnv: envMap(env),
				Euid:      func() int { return 0 },
				Lstat: func(path string) (os.FileInfo, error) {
					if info, ok := tc.override(path); ok {
						return info, nil
					}
					return rootAdmissionFakeInfo(0, 0), nil
				},
				ReadDir: func(path string) ([]os.DirEntry, error) {
					readDirCalls++
					return []os.DirEntry{rootAdmissionFakeDirEntry("entry-lock")}, nil
				},
			})
			fail := a.rootReadOnlyAdmission("cache.status", cliargs.Options{})
			if fail == nil {
				t.Fatal("rootReadOnlyAdmission returned nil, want denial")
			}
			if fail.err.Code != errs.CodePolicyRootExecutionDenied {
				t.Fatalf("error code = %q, want %q", fail.err.Code, errs.CodePolicyRootExecutionDenied)
			}
			if fail.err.Details["command"] != "cache.status" {
				t.Fatalf("denial details = %v", fail.err.Details)
			}
			if readDirCalls != 0 {
				t.Fatalf("ReadDir called %d time(s) on denied directory, want 0", readDirCalls)
			}
		})
	}
}

func TestRootCacheAdmissionLocksDirHugeOrUnreadableFailsClosed(t *testing.T) {
	t.Run("huge_via_seam", func(t *testing.T) {
		env, p := rootAdmissionPaths(t)
		readDirCalls := 0
		entries := make([]os.DirEntry, 0, maxAdmittedCacheLockEntries+1)
		for i := 0; i < maxAdmittedCacheLockEntries+1; i++ {
			entries = append(entries, rootAdmissionFakeDirEntry(fmt.Sprintf("lock-%03d", i)))
		}
		lockEntryLstats := 0
		a := New(Deps{
			LookupEnv: envMap(env),
			Euid:      func() int { return 0 },
			Lstat: func(path string) (os.FileInfo, error) {
				if strings.HasPrefix(path, p.CacheLocksDir+string(filepath.Separator)) {
					lockEntryLstats++
				}
				return rootAdmissionFakeInfo(0, 0), nil
			},
			ReadDir: func(path string) ([]os.DirEntry, error) {
				readDirCalls++
				return entries, nil
			},
		})
		fail := a.rootReadOnlyAdmission("cache.status", cliargs.Options{})
		if fail == nil || fail.err.Code != errs.CodePolicyRootExecutionDenied {
			t.Fatalf("huge locks dir admission = %+v, want policy.root_execution_denied", fail)
		}
		if readDirCalls != 1 {
			t.Fatalf("ReadDir calls = %d, want 1 bounded attempt", readDirCalls)
		}
		if lockEntryLstats != 0 {
			t.Fatalf("per-lock Lstat calls = %d, want 0 after oversized denial", lockEntryLstats)
		}
	})

	t.Run("unreadable_via_seam", func(t *testing.T) {
		env, _ := rootAdmissionPaths(t)
		readDirCalls := 0
		a := New(Deps{
			LookupEnv: envMap(env),
			Euid:      func() int { return 0 },
			Lstat: func(path string) (os.FileInfo, error) {
				return rootAdmissionFakeInfo(0, 0), nil
			},
			ReadDir: func(path string) ([]os.DirEntry, error) {
				readDirCalls++
				return nil, errors.New("permission denied")
			},
		})
		fail := a.rootReadOnlyAdmission("cache.status", cliargs.Options{})
		if fail == nil || fail.err.Code != errs.CodePolicyRootExecutionDenied {
			t.Fatalf("unreadable locks dir admission = %+v, want policy.root_execution_denied", fail)
		}
		if readDirCalls != 1 {
			t.Fatalf("ReadDir calls = %d, want 1", readDirCalls)
		}
	})

	t.Run("production_bounded_huge", func(t *testing.T) {
		env, p := rootAdmissionPaths(t)
		if err := os.MkdirAll(p.CacheLocksDir, 0o700); err != nil {
			t.Fatalf("mkdir locks dir: %v", err)
		}
		if err := os.Chmod(p.CacheLocksDir, 0o700); err != nil {
			t.Fatalf("chmod locks dir: %v", err)
		}
		for i := 0; i < maxAdmittedCacheLockEntries+1; i++ {
			name := fmt.Sprintf("entry-%064x.lock", i)
			if err := os.WriteFile(filepath.Join(p.CacheLocksDir, name), nil, 0o600); err != nil {
				t.Fatalf("write lock %s: %v", name, err)
			}
		}
		a := New(Deps{
			LookupEnv: envMap(env),
			Euid:      func() int { return 0 },
			Lstat: func(path string) (os.FileInfo, error) {
				return rootAdmissionFakeInfo(0, 0), nil
			},
		})
		fail := a.rootReadOnlyAdmission("cache.verify", cliargs.Options{})
		if fail == nil || fail.err.Code != errs.CodePolicyRootExecutionDenied {
			t.Fatalf("production huge locks admission = %+v, want policy.root_execution_denied", fail)
		}
	})

	t.Run("production_unreadable", func(t *testing.T) {
		if os.Geteuid() == 0 {
			t.Skip("real root can read mode-0000 directories")
		}
		env, p := rootAdmissionPaths(t)
		if err := os.MkdirAll(p.CacheLocksDir, 0o700); err != nil {
			t.Fatalf("mkdir locks dir: %v", err)
		}
		if err := os.Chmod(p.CacheLocksDir, 0o000); err != nil {
			t.Fatalf("chmod locks dir: %v", err)
		}
		t.Cleanup(func() { _ = os.Chmod(p.CacheLocksDir, 0o700) })
		a := New(Deps{
			LookupEnv: envMap(env),
			Euid:      func() int { return 0 },
			Lstat: func(path string) (os.FileInfo, error) {
				return rootAdmissionFakeInfo(0, 0), nil
			},
		})
		fail := a.rootReadOnlyAdmission("cache.status", cliargs.Options{})
		if fail == nil || fail.err.Code != errs.CodePolicyRootExecutionDenied {
			t.Fatalf("unreadable locks admission = %+v, want policy.root_execution_denied", fail)
		}
	})
}

func TestRootCacheAdmissionAdmitsAndValidatesLockEntries(t *testing.T) {
	env, p := rootAdmissionPaths(t)
	lockA := "entry-" + strings.Repeat("a", 64) + ".lock"
	lockB := "blob-" + strings.Repeat("b", 64) + ".lock"
	lockAPath := filepath.Join(p.CacheLocksDir, lockA)
	lockBPath := filepath.Join(p.CacheLocksDir, lockB)

	t.Run("admitted_after_base_and_enumerates_bounded", func(t *testing.T) {
		var events []string
		readDirCalls := 0
		a := New(Deps{
			LookupEnv: envMap(env),
			Euid:      func() int { return 0 },
			Lstat: func(path string) (os.FileInfo, error) {
				events = append(events, "lstat:"+path)
				return rootAdmissionFakeInfo(0, 0), nil
			},
			ReadDir: func(path string) ([]os.DirEntry, error) {
				readDirCalls++
				events = append(events, "readdir:"+path)
				return []os.DirEntry{rootAdmissionFakeDirEntry(lockB), rootAdmissionFakeDirEntry(lockA)}, nil
			},
		})
		if fail := a.rootReadOnlyAdmission("cache.status", cliargs.Options{}); fail != nil {
			t.Fatalf("admission failed: %+v", fail)
		}
		if readDirCalls != 1 {
			t.Fatalf("ReadDir calls = %d, want 1", readDirCalls)
		}
		readDirIdx := -1
		locksDirIdx := -1
		for i, ev := range events {
			if ev == "readdir:"+p.CacheLocksDir {
				readDirIdx = i
			}
			if ev == "lstat:"+p.CacheLocksDir && locksDirIdx < 0 {
				locksDirIdx = i
			}
		}
		if readDirIdx < 0 || locksDirIdx < 0 || locksDirIdx > readDirIdx {
			t.Fatalf("locks dir was not admitted before ReadDir: locks=%d readdir=%d events=%v", locksDirIdx, readDirIdx, events)
		}
		seenA, seenB := false, false
		readDirPos := readDirIdx
		for i, ev := range events {
			if i <= readDirPos || !strings.HasPrefix(ev, "lstat:") {
				continue
			}
			if ev == "lstat:"+lockAPath {
				seenA = true
			}
			if ev == "lstat:"+lockBPath {
				seenB = true
			}
		}
		if !seenA || !seenB {
			t.Fatalf("existing lock paths were not admitted after enumeration: seenA=%v seenB=%v events=%v", seenA, seenB, events)
		}
	})

	t.Run("unsafe_lock_entry_denied_after_enumeration", func(t *testing.T) {
		for _, tc := range []struct {
			name string
			info os.FileInfo
		}{
			{"not_root_owned", rootAdmissionFakeInfo(os.ModeDir|0o700, 1000)},
			{"symlink", rootAdmissionFakeInfo(os.ModeSymlink|0o777, 0)},
			{"group_writable", rootAdmissionFakeInfo(0o664, 0)},
		} {
			t.Run(tc.name, func(t *testing.T) {
				readDirCalls := 0
				a := New(Deps{
					LookupEnv: envMap(env),
					Euid:      func() int { return 0 },
					Lstat: func(path string) (os.FileInfo, error) {
						if path == lockAPath {
							return tc.info, nil
						}
						return rootAdmissionFakeInfo(0, 0), nil
					},
					ReadDir: func(path string) ([]os.DirEntry, error) {
						readDirCalls++
						return []os.DirEntry{rootAdmissionFakeDirEntry(lockA)}, nil
					},
				})
				fail := a.rootReadOnlyAdmission("cache.status", cliargs.Options{})
				if fail == nil || fail.err.Code != errs.CodePolicyRootExecutionDenied {
					t.Fatalf("unsafe lock admission = %+v, want policy.root_execution_denied", fail)
				}
				if readDirCalls != 1 {
					t.Fatalf("ReadDir calls = %d, want 1", readDirCalls)
				}
			})
		}
	})

	t.Run("missing_locks_dir_admitted_without_entries", func(t *testing.T) {
		env2, _ := rootAdmissionPaths(t)
		readDirCalls := 0
		a := New(Deps{
			LookupEnv: envMap(env2),
			Euid:      func() int { return 0 },
			Lstat: func(path string) (os.FileInfo, error) {
				return rootAdmissionFakeInfo(0, 0), nil
			},
			ReadDir: func(path string) ([]os.DirEntry, error) {
				readDirCalls++
				return nil, os.ErrNotExist
			},
		})
		if fail := a.rootReadOnlyAdmission("cache.status", cliargs.Options{}); fail != nil {
			t.Fatalf("missing locks dir admission failed: %+v", fail)
		}
		if readDirCalls != 1 {
			t.Fatalf("ReadDir calls = %d, want 1", readDirCalls)
		}
	})
}

func TestRootReadOnlyPathsEuidZeroOnlyEnumeratesAfterAdmission(t *testing.T) {
	env, p := rootAdmissionPaths(t)
	lockA := "entry-" + strings.Repeat("c", 64) + ".lock"
	lockAPath := filepath.Join(p.CacheLocksDir, lockA)
	contains := func(list []string, want string) bool {
		for _, got := range list {
			if got == want {
				return true
			}
		}
		return false
	}
	noConfig := []string{p.SystemConfig, p.UserConfig, p.SourcesRegistry, p.ConfigDir}
	statePaths := []string{p.StateRoot, p.StateV1Dir, p.StateSourcesDir, p.StateKeyringsDir, p.StateLocksDir}

	t.Run("denied_locks_dir_not_enumerated", func(t *testing.T) {
		readDirCalls := 0
		a := New(Deps{
			LookupEnv: envMap(env),
			Euid:      func() int { return 0 },
			Lstat: func(path string) (os.FileInfo, error) {
				if path == p.CacheLocksDir {
					return rootAdmissionFakeInfo(os.ModeDir|0o775, 0), nil
				}
				return rootAdmissionFakeInfo(0, 0), nil
			},
			ReadDir: func(path string) ([]os.DirEntry, error) {
				readDirCalls++
				return []os.DirEntry{rootAdmissionFakeDirEntry(lockA)}, nil
			},
		})
		list := a.rootReadOnlyPaths(p, "cache.status", cliargs.Options{})
		if !contains(list, p.CacheLocksDir) || !contains(list, p.CacheEntriesDir) || !contains(list, p.CacheDir) {
			t.Fatalf("known cache paths missing: %v", list)
		}
		if contains(list, lockAPath) {
			t.Fatalf("denied locks dir entry enumerated: %v", list)
		}
		if readDirCalls != 0 {
			t.Fatalf("ReadDir calls = %d, want 0", readDirCalls)
		}
		for _, pth := range append(noConfig, statePaths...) {
			if contains(list, pth) {
				t.Fatalf("cache.status checked config/state path %q: %v", pth, list)
			}
		}
	})

	t.Run("admitted_locks_dir_includes_entries", func(t *testing.T) {
		readDirCalls := 0
		a := New(Deps{
			LookupEnv: envMap(env),
			Euid:      func() int { return 0 },
			Lstat: func(path string) (os.FileInfo, error) {
				return rootAdmissionFakeInfo(0, 0), nil
			},
			ReadDir: func(path string) ([]os.DirEntry, error) {
				readDirCalls++
				return []os.DirEntry{rootAdmissionFakeDirEntry(lockA)}, nil
			},
		})
		list := a.rootReadOnlyPaths(p, "cache.verify", cliargs.Options{})
		if !contains(list, lockAPath) {
			t.Fatalf("admitted lock path missing: %v", list)
		}
		if readDirCalls != 1 {
			t.Fatalf("ReadDir calls = %d, want 1", readDirCalls)
		}
		for _, pth := range append(noConfig, statePaths...) {
			if contains(list, pth) {
				t.Fatalf("cache.verify checked config/state path %q: %v", pth, list)
			}
		}
	})
}
