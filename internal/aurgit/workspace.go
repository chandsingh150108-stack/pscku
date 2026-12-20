package aurgit

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"

	"pscku/internal/aurreview"
)

const (
	openDirFlags  = syscall.O_RDONLY | syscall.O_DIRECTORY | syscall.O_CLOEXEC | syscall.O_NOFOLLOW
	openFileFlags = syscall.O_WRONLY | syscall.O_CREAT | syscall.O_EXCL | syscall.O_NOFOLLOW | syscall.O_CLOEXEC
)

// Workspace is a fresh private bare Git repository with private home, tmp, and
// config directories. All methods are safe for concurrent use.
type Workspace struct {
	runner  Runner
	pkgbase string
	commit  string
	origin  CommitOrigin

	dir       string
	repoDir   string
	homeDir   string
	tmpDir    string
	configDir string
	env       []string

	mu     sync.RWMutex
	closed bool

	treeMu   sync.Mutex
	lastTree Tree
}

func mkdirPrivate(path string) error {
	if err := os.Mkdir(path, 0o700); err != nil {
		return err
	}
	return os.Chmod(path, 0o700)
}

func newWorkspace(pkgbase string, r Runner, root string) (*Workspace, error) {
	if r == nil {
		r = ExecRunner{}
	}
	prefixPkg := pkgbase
	if len(prefixPkg) > 32 {
		prefixPkg = prefixPkg[:32]
	}
	prefix := "aurgit-" + prefixPkg + "-"

	var dir string
	var err error
	if root != "" {
		absRoot, absErr := filepath.Abs(root)
		if absErr != nil {
			return nil, newError(CodeIOError, "workspace", pkgbase, "", "resolve workspace root", absErr)
		}
		if mkErr := os.MkdirAll(absRoot, 0o700); mkErr != nil {
			return nil, newError(CodeIOError, "workspace", pkgbase, "", "create workspace root", mkErr)
		}
		info, statErr := os.Stat(absRoot)
		if statErr != nil {
			return nil, newError(CodeIOError, "workspace", pkgbase, "", "stat workspace root", statErr)
		}
		if !info.IsDir() {
			return nil, newError(CodeIOError, "workspace", pkgbase, "", "workspace root is not a directory", nil)
		}
		dir, err = os.MkdirTemp(absRoot, prefix)
	} else {
		dir, err = os.MkdirTemp("", prefix)
	}
	if err != nil {
		return nil, newError(CodeIOError, "workspace", pkgbase, "", "create workspace", err)
	}

	cleanup := func(cause error) (*Workspace, error) {
		if rmErr := os.RemoveAll(dir); rmErr != nil {
			return nil, errors.Join(cause, newError(CodeIOError, "workspace", pkgbase, "", "cleanup workspace", rmErr))
		}
		return nil, cause
	}

	if err := os.Chmod(dir, 0o700); err != nil {
		return cleanup(newError(CodeIOError, "workspace", pkgbase, "", "secure workspace", err))
	}
	dir = filepath.Clean(dir)
	homeDir := filepath.Join(dir, "home")
	tmpDir := filepath.Join(dir, "tmp")
	configDir := filepath.Join(dir, "config")
	repoDir := filepath.Join(dir, "repo.git")
	for _, d := range []string{homeDir, tmpDir, configDir, repoDir} {
		if err := mkdirPrivate(d); err != nil {
			return cleanup(newError(CodeIOError, "workspace", pkgbase, "", "create private workspace directory", err))
		}
	}
	w := &Workspace{
		runner:    r,
		pkgbase:   pkgbase,
		dir:       dir,
		repoDir:   repoDir,
		homeDir:   homeDir,
		tmpDir:    tmpDir,
		configDir: configDir,
		env:       controlledEnv(homeDir, tmpDir, configDir),
	}
	return w, nil
}

// Pkgbase returns the validated AUR package base name.
func (w *Workspace) Pkgbase() string {
	if w == nil {
		return ""
	}
	return w.pkgbase
}

// Commit returns the exact verified commit SHA fetched into the workspace.
func (w *Workspace) Commit() string {
	if w == nil {
		return ""
	}
	w.mu.RLock()
	defer w.mu.RUnlock()
	return w.commit
}

// CommitOrigin reports whether the commit was explicit or resolved from HEAD.
func (w *Workspace) CommitOrigin() CommitOrigin {
	if w == nil {
		return ""
	}
	w.mu.RLock()
	defer w.mu.RUnlock()
	return w.origin
}

// Dir returns the private workspace directory path.
func (w *Workspace) Dir() string {
	if w == nil {
		return ""
	}
	return w.dir
}

func cloneTree(t Tree) Tree {
	out := Tree{Commit: t.Commit}
	if t.Files != nil {
		out.Files = append([]TreeFile(nil), t.Files...)
	}
	return out
}

// Tree returns the most recently read validated tree, if any.
func (w *Workspace) Tree() Tree {
	if w == nil {
		return Tree{}
	}
	w.treeMu.Lock()
	defer w.treeMu.Unlock()
	return cloneTree(w.lastTree)
}

func (w *Workspace) storeTree(t Tree) {
	w.treeMu.Lock()
	w.lastTree = cloneTree(t)
	w.treeMu.Unlock()
}

// Close removes the entire workspace directory. It is idempotent.
func (w *Workspace) Close() error {
	if w == nil {
		return nil
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.closed {
		return nil
	}
	if err := os.RemoveAll(w.dir); err != nil {
		return newError(CodeIOError, "close", w.pkgbase, "", "remove workspace", err)
	}
	w.closed = true
	return nil
}

func (w *Workspace) checkCommit(ctx context.Context, commit string) (bool, error) {
	res, err := runGit(ctx, w.runner, w.repoDir, w.env, TimeoutLocal, maxControlOutput, maxControlOutput,
		"rev-parse", "--verify", "--end-of-options", commit+"^{commit}")
	if err != nil {
		return false, wrapGitErr(err, CodeRuntimeError, "verify_commit", w.pkgbase, commit, "git verification failed")
	}
	if res.ExitCode != 0 {
		return false, nil
	}
	line, ok := parseSingleLine(res.Stdout)
	if !ok || line != commit {
		return false, newError(CodeVerificationFailed, "verify_commit", w.pkgbase, commit, "commit resolution mismatch", nil)
	}
	typRes, err := runGit(ctx, w.runner, w.repoDir, w.env, TimeoutLocal, maxControlOutput, maxControlOutput,
		"cat-file", "-t", commit)
	if err != nil {
		return false, wrapGitErr(err, CodeRuntimeError, "verify_commit", w.pkgbase, commit, "git verification failed")
	}
	if typRes.ExitCode != 0 {
		return false, newError(CodeVerificationFailed, "verify_commit", w.pkgbase, commit, "commit object type check failed", nil)
	}
	typ, ok := parseSingleLine(typRes.Stdout)
	if !ok || typ != "commit" {
		return false, newError(CodeVerificationFailed, "verify_commit", w.pkgbase, commit, "object is not a commit", nil)
	}
	return true, nil
}

// TryFetchCommit checks locally, then attempts exact and fallback branch fetch
// for commit. It returns false,nil when the requested commit is still absent.
func (w *Workspace) TryFetchCommit(ctx context.Context, commit string) (bool, error) {
	if w == nil {
		return false, newError(CodeRuntimeError, "try_fetch", "", commit, "nil workspace", nil)
	}
	if ctx == nil {
		return false, newError(CodeRuntimeError, "try_fetch", w.pkgbase, commit, "nil context", nil)
	}
	if err := aurreview.ValidateCommit(commit); err != nil {
		return false, newError(CodeVerificationFailed, "try_fetch", w.pkgbase, commit, "invalid commit", err)
	}

	w.mu.Lock()
	defer w.mu.Unlock()
	if w.closed {
		return false, newError(CodeRuntimeError, "try_fetch", w.pkgbase, commit, "workspace closed", nil)
	}

	present, err := w.checkCommit(ctx, commit)
	if err != nil {
		return false, err
	}
	if present {
		return true, nil
	}

	url := aurGitURL(w.pkgbase)
	res, err := runGit(ctx, w.runner, w.repoDir, w.env, TimeoutFetch, maxControlOutput, maxControlOutput,
		fetchExactArgs(url, commit)...)
	if err != nil {
		return false, wrapGitErr(err, CodeUpstreamFailed, "try_fetch", w.pkgbase, commit, "git fetch failed")
	}
	if res.ExitCode != 0 {
		fb, fbErr := runGit(ctx, w.runner, w.repoDir, w.env, TimeoutFetch, maxControlOutput, maxControlOutput,
			fetchFallbackArgs(url)...)
		if fbErr != nil {
			return false, wrapGitErr(fbErr, CodeUpstreamFailed, "try_fetch", w.pkgbase, commit, "git fetch failed")
		}
		_ = fb
	}
	present, err = w.checkCommit(ctx, commit)
	if err != nil {
		return false, err
	}
	return present, nil
}

func filesEqual(a, b []aurreview.File) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i].Path != b[i].Path || a[i].Mode != b[i].Mode || a[i].SHA256 != b[i].SHA256 {
			return false
		}
	}
	return true
}

// Materialized is a private directory tree written from a reviewed commit.
type Materialized struct {
	Dir   string
	Files []aurreview.File

	mu     sync.Mutex
	closed bool
}

// Close removes the materialized directory. It is idempotent.
func (m *Materialized) Close() error {
	if m == nil {
		return nil
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed {
		return nil
	}
	if m.Dir != "" {
		if err := os.RemoveAll(m.Dir); err != nil {
			return newError(CodeIOError, "materialized.close", "", "", "remove materialized directory", err)
		}
	}
	m.closed = true
	return nil
}

func writeAllFD(fd int, data []byte) error {
	for len(data) > 0 {
		n, err := syscall.Write(fd, data)
		if err != nil {
			if errors.Is(err, syscall.EINTR) {
				continue
			}
			return err
		}
		if n <= 0 {
			return errors.New("aurgit: short write")
		}
		data = data[n:]
	}
	return nil
}

func openDirChain(rootFd int, dirs []string) (int, error) {
	cur, err := syscall.Openat(rootFd, ".", openDirFlags, 0)
	if err != nil {
		return -1, err
	}
	for _, part := range dirs {
		next, err := syscall.Openat(cur, part, openDirFlags, 0)
		if errors.Is(err, syscall.ENOENT) {
			if mkErr := syscall.Mkdirat(cur, part, 0o700); mkErr != nil && !errors.Is(mkErr, syscall.EEXIST) {
				_ = syscall.Close(cur)
				return -1, mkErr
			}
			next, err = syscall.Openat(cur, part, openDirFlags, 0)
		}
		if err != nil {
			_ = syscall.Close(cur)
			return -1, err
		}
		if chErr := syscall.Fchmod(next, 0o700); chErr != nil {
			_ = syscall.Close(next)
			_ = syscall.Close(cur)
			return -1, chErr
		}
		_ = syscall.Close(cur)
		cur = next
	}
	return cur, nil
}

func (w *Workspace) materializeTree(ctx context.Context, rootFd int, commit string, tree Tree) error {
	for _, file := range tree.Files {
		if err := ctx.Err(); err != nil {
			return newError(CodeCancelled, "materialize", w.pkgbase, commit, "context cancelled", err)
		}
		content, err := w.readBlobLocked(ctx, commit, file.OID, MaxTreeBlobBytes, "materialize", true)
		if err != nil {
			return err
		}
		sum := sha256.Sum256(content)
		if int64(len(content)) != file.Size || hex.EncodeToString(sum[:]) != file.SHA256 {
			return newError(CodeVerificationFailed, "materialize", w.pkgbase, commit, "blob content mismatch", nil)
		}
		var mode uint32
		switch file.Mode {
		case aurreview.ModeRegular:
			mode = 0o600
		case aurreview.ModeExecutable:
			mode = 0o700
		default:
			return verificationError("materialize", w.pkgbase, commit, "unsupported file mode", nil)
		}

		parts := strings.Split(file.Path, "/")
		if len(parts) == 0 || parts[len(parts)-1] == "" {
			return verificationError("materialize", w.pkgbase, commit, "unsafe materialize path", nil)
		}
		base := parts[len(parts)-1]
		parentFd, err := openDirChain(rootFd, parts[:len(parts)-1])
		if err != nil {
			return newError(CodeIOError, "materialize", w.pkgbase, commit, "create destination directory", err)
		}
		fd, err := syscall.Openat(parentFd, base, openFileFlags, mode)
		if err != nil {
			_ = syscall.Close(parentFd)
			if errors.Is(err, syscall.EEXIST) || errors.Is(err, syscall.ELOOP) {
				return verificationError("materialize", w.pkgbase, commit, "unsafe destination file", err)
			}
			return newError(CodeIOError, "materialize", w.pkgbase, commit, "create destination file", err)
		}
		if err := syscall.Fchmod(fd, mode); err != nil {
			_ = syscall.Close(fd)
			_ = syscall.Close(parentFd)
			return newError(CodeIOError, "materialize", w.pkgbase, commit, "set destination file mode", err)
		}
		if err := writeAllFD(fd, content); err != nil {
			_ = syscall.Close(fd)
			_ = syscall.Close(parentFd)
			return newError(CodeIOError, "materialize", w.pkgbase, commit, "write destination file", err)
		}
		if err := syscall.Close(fd); err != nil {
			_ = syscall.Close(parentFd)
			return newError(CodeIOError, "materialize", w.pkgbase, commit, "close destination file", err)
		}
		if err := syscall.Close(parentFd); err != nil {
			return newError(CodeIOError, "materialize", w.pkgbase, commit, "close destination directory", err)
		}
	}
	return nil
}

// Materialize writes the exact validated commit tree into a fresh destDir.
// destDir must not exist and its parent must be a private directory owned by
// the current user. On any error destDir is removed.
func (w *Workspace) Materialize(ctx context.Context, destDir, commit string) (mat *Materialized, retErr error) {
	if w == nil {
		return nil, newError(CodeRuntimeError, "materialize", "", commit, "nil workspace", nil)
	}
	if ctx == nil {
		return nil, newError(CodeRuntimeError, "materialize", w.pkgbase, commit, "nil context", nil)
	}
	if err := aurreview.ValidateCommit(commit); err != nil {
		return nil, newError(CodeVerificationFailed, "materialize", w.pkgbase, commit, "invalid commit", err)
	}
	if destDir == "" {
		return nil, newError(CodeVerificationFailed, "materialize", w.pkgbase, commit, "empty destination directory", nil)
	}
	absDest, err := filepath.Abs(destDir)
	if err != nil {
		return nil, newError(CodeIOError, "materialize", w.pkgbase, commit, "resolve destination directory", err)
	}
	dest := filepath.Clean(absDest)
	base := filepath.Base(dest)
	if dest == string(filepath.Separator) || base == "." || base == ".." || base == string(filepath.Separator) {
		return nil, newError(CodeVerificationFailed, "materialize", w.pkgbase, commit, "invalid destination directory", nil)
	}

	w.mu.RLock()
	defer w.mu.RUnlock()
	if w.closed {
		return nil, newError(CodeRuntimeError, "materialize", w.pkgbase, commit, "workspace closed", nil)
	}

	parent := filepath.Dir(dest)
	pinfo, err := os.Lstat(parent)
	if err != nil {
		return nil, newError(CodeIOError, "materialize", w.pkgbase, commit, "stat destination parent", err)
	}
	if pinfo.Mode()&os.ModeSymlink != 0 || !pinfo.IsDir() || pinfo.Mode().Perm()&0o077 != 0 {
		return nil, newError(CodeVerificationFailed, "materialize", w.pkgbase, commit, "destination parent is not private", nil)
	}
	if st, ok := pinfo.Sys().(*syscall.Stat_t); ok && int(st.Uid) != os.Geteuid() {
		return nil, newError(CodeVerificationFailed, "materialize", w.pkgbase, commit, "destination parent is not owned by current user", nil)
	}
	if _, err := os.Lstat(dest); err == nil {
		return nil, newError(CodeVerificationFailed, "materialize", w.pkgbase, commit, "destination already exists", nil)
	} else if !os.IsNotExist(err) {
		return nil, newError(CodeIOError, "materialize", w.pkgbase, commit, "stat destination", err)
	}
	if err := ctx.Err(); err != nil {
		return nil, newError(CodeCancelled, "materialize", w.pkgbase, commit, "context cancelled", err)
	}

	tree, err := w.readTreeLocked(ctx, commit)
	if err != nil {
		return nil, err
	}
	w.storeTree(tree)

	if err := os.Mkdir(dest, 0o700); err != nil {
		if errors.Is(err, os.ErrExist) {
			return nil, newError(CodeVerificationFailed, "materialize", w.pkgbase, commit, "destination already exists", nil)
		}
		return nil, newError(CodeIOError, "materialize", w.pkgbase, commit, "create destination directory", err)
	}
	created := true
	success := false
	defer func() {
		if created && !success {
			if rmErr := os.RemoveAll(dest); rmErr != nil {
				var ae *Error
				if errors.As(retErr, &ae) && ae != nil {
					ae.Err = errors.Join(ae.Err, rmErr)
				} else if retErr != nil {
					retErr = errors.Join(retErr, rmErr)
				}
			}
		}
	}()

	rootFd, err := syscall.Open(dest, openDirFlags, 0)
	if err != nil {
		return nil, newError(CodeIOError, "materialize", w.pkgbase, commit, "open destination directory", err)
	}
	if err := syscall.Fchmod(rootFd, 0o700); err != nil {
		_ = syscall.Close(rootFd)
		return nil, newError(CodeIOError, "materialize", w.pkgbase, commit, "set destination directory mode", err)
	}
	writeErr := w.materializeTree(ctx, rootFd, commit, tree)
	closeErr := syscall.Close(rootFd)
	if writeErr != nil {
		return nil, writeErr
	}
	if closeErr != nil {
		return nil, newError(CodeIOError, "materialize", w.pkgbase, commit, "close destination directory", closeErr)
	}

	snap, err := aurreview.SnapshotFiles(dest)
	if err != nil {
		return nil, newError(CodeVerificationFailed, "materialize", w.pkgbase, commit, "materialized snapshot failed", err)
	}
	if !filesEqual(snap, tree.ApprovalFiles()) {
		return nil, newError(CodeVerificationFailed, "materialize", w.pkgbase, commit, "materialized snapshot mismatch", nil)
	}
	files := append([]aurreview.File(nil), snap...)
	success = true
	return &Materialized{Dir: dest, Files: files}, nil
}
