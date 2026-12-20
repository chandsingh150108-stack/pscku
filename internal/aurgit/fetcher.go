package aurgit

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"time"

	"pscku/internal/aurbuild"
	"pscku/internal/aurreview"
)

const (
	// TimeoutLSRemote bounds git ls-remote resolution.
	TimeoutLSRemote = 30 * time.Second
	// TimeoutFetch bounds each git fetch command.
	TimeoutFetch = 2 * time.Minute
	// TimeoutLocal bounds local repository commands (init, verify, ls-tree,
	// cat-file).
	TimeoutLocal = 30 * time.Second

	maxControlOutput int64 = 1 << 20 // 1 MiB for control/status output
	maxResolveStderr int64 = 1 << 20
)

const aurBaseURL = "https://aur.archlinux.org/"

// fixedGitConfigArgs are the mandatory fixed configuration overrides placed
// before every Git subcommand.
const (
	fixedConfigCoreHooksPath  = "core.hooksPath=/dev/null"
	fixedConfigSubmoduleRec   = "submodule.recurse=false"
	fixedConfigProtocolAllow  = "protocol.allow=never"
	fixedConfigProtocolHTTPS  = "protocol.https.allow=always"
	fixedConfigCredentialHelp = "credential.helper="
	fixedConfigAttributesFile = "core.attributesFile=/dev/null"
)

// gitArgs prepends the fixed -c overrides to sub.
func gitArgs(sub ...string) []string {
	out := make([]string, 0, 12+len(sub))
	out = append(out,
		"-c", fixedConfigCoreHooksPath,
		"-c", fixedConfigSubmoduleRec,
		"-c", fixedConfigProtocolAllow,
		"-c", fixedConfigProtocolHTTPS,
		"-c", fixedConfigCredentialHelp,
		"-c", fixedConfigAttributesFile,
	)
	out = append(out, sub...)
	return out
}

// controlledEnv builds the complete child environment from scratch. No
// inherited caller variables are included.
func controlledEnv(home, tmp, config string) []string {
	return []string{
		"PATH=/usr/bin",
		"HOME=" + home,
		"TMPDIR=" + tmp,
		"XDG_CONFIG_HOME=" + config,
		"LC_ALL=C",
		"LANG=C",
		"GIT_CONFIG_NOSYSTEM=1",
		"GIT_CONFIG_GLOBAL=/dev/null",
		"GIT_CONFIG_SYSTEM=/dev/null",
		"GIT_TERMINAL_PROMPT=0",
		"GIT_ASKPASS=/bin/false",
		"SSH_ASKPASS=/bin/false",
		"GIT_SSH_COMMAND=/bin/false",
		"GIT_PAGER=cat",
		"GIT_ALLOW_PROTOCOL=https",
	}
}

func aurGitURL(pkgbase string) string {
	return aurBaseURL + pkgbase + ".git"
}

// FetchRequest describes one controlled AUR repository fetch.
type FetchRequest struct {
	// Pkgbase is the validated AUR package base name.
	Pkgbase string
	// Commit is an exact full commit SHA, or empty to resolve remote HEAD.
	Commit string
	// Root is an optional existing/created parent directory for the private
	// workspace. Empty uses the system default temporary directory.
	Root string
	// Offline fails closed without creating a workspace or invoking Git.
	Offline bool
}

// CommitOrigin reports how the workspace commit was chosen.
type CommitOrigin string

const (
	// CommitExplicit means the caller supplied an exact commit SHA.
	CommitExplicit CommitOrigin = "explicit"
	// CommitResolvedHead means the commit was resolved from remote HEAD.
	CommitResolvedHead CommitOrigin = "resolved_head"
)

// Fetcher retrieves exact commits into fresh private workspaces using a fixed
// Git runner.
type Fetcher struct {
	Runner Runner
}

// NewFetcher returns a Fetcher using r. A nil runner selects ExecRunner.
func NewFetcher(r Runner) *Fetcher {
	return &Fetcher{Runner: r}
}

func (f *Fetcher) runner() Runner {
	if f == nil || f.Runner == nil {
		return ExecRunner{}
	}
	return f.Runner
}

// withTimeout applies d only when ctx has no earlier deadline.
func withTimeout(ctx context.Context, d time.Duration) (context.Context, context.CancelFunc) {
	if deadline, ok := ctx.Deadline(); ok && time.Until(deadline) <= d {
		return ctx, func() {}
	}
	return context.WithTimeout(ctx, d)
}

// runGit invokes the fixed Git runner with mandatory config overrides, the
// supplied exact environment, explicit timeout, and bounded outputs.
func runGit(ctx context.Context, r Runner, dir string, env []string, timeout time.Duration, maxOut, maxErr int64, sub ...string) (Result, error) {
	if ctx == nil {
		return Result{}, newError(CodeRuntimeError, "git", "", "", "nil context", nil)
	}
	if err := ctx.Err(); err != nil {
		return Result{}, newError(CodeCancelled, "git", "", "", "context cancelled before git", err)
	}
	if r == nil {
		r = ExecRunner{}
	}
	runCtx, cancel := withTimeout(ctx, timeout)
	defer cancel()
	inv := Invocation{
		Dir:            dir,
		Env:            append([]string(nil), env...),
		Args:           gitArgs(sub...),
		MaxStdoutBytes: maxOut,
		MaxStderrBytes: maxErr,
	}
	res, err := r.Run(runCtx, inv)
	if err != nil {
		if runCtx.Err() != nil || ctx.Err() != nil ||
			errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
			return Result{}, newError(CodeCancelled, "git", "", "", "git command cancelled", err)
		}
		return Result{}, err
	}
	return res, nil
}

// wrapGitErr normalizes a runner error into a typed *Error. Cancellation and a
// missing Git executable keep their distinct codes; other runner errors fall
// back to fallback unless they are already typed.
func wrapGitErr(err error, fallbackCode, op, pkgbase, commit, fallbackReason string) error {
	if err == nil {
		return nil
	}
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return newError(CodeCancelled, op, pkgbase, commit, "operation cancelled", err)
	}
	var ae *Error
	if errors.As(err, &ae) && ae != nil {
		switch ae.Code {
		case CodeCancelled:
			return newError(CodeCancelled, op, pkgbase, commit, "operation cancelled", err)
		case CodeMissingTool:
			return newError(CodeMissingTool, op, pkgbase, commit, "git executable unavailable", err)
		default:
			if ae.Code != "" {
				return newError(ae.Code, op, pkgbase, commit, ae.Reason, err)
			}
		}
	}
	return newError(fallbackCode, op, pkgbase, commit, fallbackReason, err)
}

func isFullLowerHexSHA(s string) bool {
	if len(s) != 40 && len(s) != 64 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') {
			continue
		}
		return false
	}
	return true
}

// parseSingleLine decodes a single output line, allowing one optional trailing
// newline and rejecting embedded CR, NUL, or additional lines.
func parseSingleLine(data []byte) (string, bool) {
	if len(data) == 0 {
		return "", false
	}
	if bytes.IndexByte(data, 0) >= 0 || bytes.IndexByte(data, '\r') >= 0 {
		return "", false
	}
	if data[len(data)-1] == '\n' {
		data = data[:len(data)-1]
	}
	if len(data) == 0 || bytes.IndexByte(data, '\n') >= 0 {
		return "", false
	}
	return string(data), true
}

func parseLSRemoteHead(stdout []byte) (string, bool) {
	line, ok := parseSingleLine(stdout)
	if !ok {
		return "", false
	}
	parts := bytes.Split([]byte(line), []byte{'\t'})
	if len(parts) != 2 || string(parts[1]) != "HEAD" {
		return "", false
	}
	sha := string(parts[0])
	if !isFullLowerHexSHA(sha) {
		return "", false
	}
	return sha, true
}

// ResolveHead queries the fixed AUR URL for the current remote HEAD commit.
func (f *Fetcher) ResolveHead(ctx context.Context, pkgbase string) (string, error) {
	if ctx == nil {
		return "", newError(CodeRuntimeError, "resolve_head", pkgbase, "", "nil context", nil)
	}
	if err := aurbuild.ValidatePackageName(pkgbase); err != nil {
		return "", newError(CodeVerificationFailed, "resolve_head", pkgbase, "", "invalid package name", err)
	}
	if err := ctx.Err(); err != nil {
		return "", newError(CodeCancelled, "resolve_head", pkgbase, "", "context cancelled", err)
	}

	root, err := os.MkdirTemp("", "aurgit-lsremote-")
	if err != nil {
		return "", newError(CodeIOError, "resolve_head", pkgbase, "", "create private directory", err)
	}
	if err := os.Chmod(root, 0o700); err != nil {
		_ = os.RemoveAll(root)
		return "", newError(CodeIOError, "resolve_head", pkgbase, "", "secure private directory", err)
	}
	home := filepath.Join(root, "home")
	tmp := filepath.Join(root, "tmp")
	config := filepath.Join(root, "config")
	for _, d := range []string{home, tmp, config} {
		if err := mkdirPrivate(d); err != nil {
			_ = os.RemoveAll(root)
			return "", newError(CodeIOError, "resolve_head", pkgbase, "", "create private subdirectory", err)
		}
	}
	env := controlledEnv(home, tmp, config)

	sha, resolveErr := resolveHeadAt(ctx, f.runner(), root, env, pkgbase)
	cleanupErr := os.RemoveAll(root)
	if resolveErr != nil {
		if cleanupErr != nil {
			var ae *Error
			if errors.As(resolveErr, &ae) && ae != nil {
				ae.Err = errors.Join(ae.Err, cleanupErr)
			}
		}
		return "", resolveErr
	}
	if cleanupErr != nil {
		return "", newError(CodeIOError, "resolve_head", pkgbase, "", "remove private directory", cleanupErr)
	}
	return sha, nil
}

func resolveHeadAt(ctx context.Context, r Runner, dir string, env []string, pkgbase string) (string, error) {
	url := aurGitURL(pkgbase)
	res, err := runGit(ctx, r, dir, env, TimeoutLSRemote, maxControlOutput, maxResolveStderr,
		"ls-remote", "--", url, "HEAD")
	if err != nil {
		return "", wrapGitErr(err, CodeUpstreamFailed, "resolve_head", pkgbase, "", "git ls-remote failed")
	}
	if res.ExitCode != 0 {
		return "", newError(CodeUpstreamFailed, "resolve_head", pkgbase, "", "git ls-remote failed", nil)
	}
	if int64(len(res.Stdout)) > maxControlOutput {
		return "", newError(CodeUpstreamFailed, "resolve_head", pkgbase, "", "ls-remote output exceeds limit", nil)
	}
	sha, ok := parseLSRemoteHead(res.Stdout)
	if !ok {
		return "", newError(CodeUpstreamFailed, "resolve_head", pkgbase, "", "unexpected ls-remote output", nil)
	}
	return sha, nil
}

func fetchExactArgs(url, commit string) []string {
	return []string{
		"fetch",
		"--no-tags",
		"--no-write-fetch-head",
		"--no-recurse-submodules",
		"--depth=1",
		"--",
		url,
		commit,
	}
}

func fetchFallbackArgs(url string) []string {
	return []string{
		"fetch",
		"--no-tags",
		"--no-write-fetch-head",
		"--no-recurse-submodules",
		"--depth=1",
		"--",
		url,
		"+refs/heads/*:refs/pscku/heads/*",
	}
}

// Fetch resolves or verifies the requested commit and retrieves it into a fresh
// private workspace. The exact requested commit object is verified before
// returning; branch tips are never substituted.
func (f *Fetcher) Fetch(ctx context.Context, req FetchRequest) (ws *Workspace, retErr error) {
	if ctx == nil {
		return nil, newError(CodeRuntimeError, "fetch", req.Pkgbase, req.Commit, "nil context", nil)
	}
	if err := aurbuild.ValidatePackageName(req.Pkgbase); err != nil {
		return nil, newError(CodeVerificationFailed, "fetch", req.Pkgbase, req.Commit, "invalid package name", err)
	}
	if req.Commit != "" {
		if err := aurreview.ValidateCommit(req.Commit); err != nil {
			return nil, newError(CodeVerificationFailed, "fetch", req.Pkgbase, req.Commit, "invalid commit", err)
		}
	}
	if req.Offline {
		return nil, newError(CodeSourceUnavailable, "fetch", req.Pkgbase, req.Commit,
			"offline mode: no cached AUR git workspace", nil)
	}
	if err := ctx.Err(); err != nil {
		return nil, newError(CodeCancelled, "fetch", req.Pkgbase, req.Commit, "context cancelled", err)
	}

	w, err := newWorkspace(req.Pkgbase, f.runner(), req.Root)
	if err != nil {
		return nil, err
	}
	defer func() {
		if retErr != nil {
			if cerr := w.Close(); cerr != nil {
				var ae *Error
				if errors.As(retErr, &ae) && ae != nil {
					ae.Err = errors.Join(ae.Err, cerr)
				} else {
					retErr = errors.Join(retErr, cerr)
				}
			}
			ws = nil
		}
	}()

	initRes, err := runGit(ctx, w.runner, w.repoDir, w.env, TimeoutLocal, maxControlOutput, maxControlOutput,
		"init", "--bare", "--quiet")
	if err != nil {
		return nil, wrapGitErr(err, CodeRuntimeError, "fetch", req.Pkgbase, req.Commit, "git init failed")
	}
	if initRes.ExitCode != 0 {
		return nil, newError(CodeRuntimeError, "fetch", req.Pkgbase, req.Commit, "git init failed", nil)
	}

	commit := req.Commit
	origin := CommitExplicit
	if commit == "" {
		sha, err := resolveHeadAt(ctx, w.runner, w.repoDir, w.env, req.Pkgbase)
		if err != nil {
			return nil, err
		}
		commit = sha
		origin = CommitResolvedHead
	}

	url := aurGitURL(req.Pkgbase)
	fetchRes, err := runGit(ctx, w.runner, w.repoDir, w.env, TimeoutFetch, maxControlOutput, maxControlOutput,
		fetchExactArgs(url, commit)...)
	if err != nil {
		return nil, wrapGitErr(err, CodeUpstreamFailed, "fetch", req.Pkgbase, commit, "git fetch failed")
	}
	if fetchRes.ExitCode != 0 {
		fallbackRes, err := runGit(ctx, w.runner, w.repoDir, w.env, TimeoutFetch, maxControlOutput, maxControlOutput,
			fetchFallbackArgs(url)...)
		if err != nil {
			return nil, wrapGitErr(err, CodeUpstreamFailed, "fetch", req.Pkgbase, commit, "git fetch failed")
		}
		_ = fallbackRes
	}

	present, err := w.checkCommit(ctx, commit)
	if err != nil {
		if origin == CommitResolvedHead && CodeOf(err) == CodeVerificationFailed {
			return nil, newError(CodeUpstreamFailed, "fetch", req.Pkgbase, commit,
				"resolved HEAD commit missing or changed after fetch", err)
		}
		return nil, err
	}
	if !present {
		if origin == CommitResolvedHead {
			return nil, newError(CodeUpstreamFailed, "fetch", req.Pkgbase, commit,
				"resolved HEAD commit missing or changed after fetch", nil)
		}
		return nil, newError(CodeReviewNotFound, "fetch", req.Pkgbase, commit,
			"requested commit not found", nil)
	}

	w.commit = commit
	w.origin = origin
	return w, nil
}
