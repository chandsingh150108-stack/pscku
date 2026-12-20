package aurgit

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"sort"
	"strings"

	"pscku/internal/aurreview"
)

const (
	// MaxTreeEntries bounds the number of files in one Git tree.
	MaxTreeEntries = 10000
	// MaxTreePathBytes bounds each tree file path.
	MaxTreePathBytes = 4096
	// MaxTreePathDepth bounds the number of slash-separated path components.
	MaxTreePathDepth = 256
	// MaxTreeBlobBytes bounds one file blob (64 MiB).
	MaxTreeBlobBytes int64 = 64 << 20
	// MaxTreeTotalBytes bounds the sum of all tree blobs (256 MiB).
	MaxTreeTotalBytes int64 = 256 << 20
	// MaxLsTreeBytes bounds raw ls-tree -r -z output (64 MiB).
	MaxLsTreeBytes int64 = 64 << 20
)

// TreeFile is one validated regular file entry from a Git commit tree.
type TreeFile struct {
	Path   string
	Mode   string
	OID    string
	SHA256 string
	Size   int64
}

// Tree is a fully validated commit tree with deterministic path byte ordering.
type Tree struct {
	Commit string
	Files  []TreeFile
}

// ApprovalFiles converts the tree to the corresponding aurreview file list
// (path, git-style mode, and SHA-256 content digest only).
func (t Tree) ApprovalFiles() []aurreview.File {
	out := make([]aurreview.File, len(t.Files))
	for i, f := range t.Files {
		out[i] = aurreview.File{
			Path:   f.Path,
			Mode:   f.Mode,
			SHA256: f.SHA256,
		}
	}
	return out
}

type treeEntry struct {
	Path string
	Mode string
	Type string
	OID  string
}

func parseTreeEntries(data []byte, op, pkgbase, commit string) ([]treeEntry, error) {
	if len(data) == 0 {
		return nil, nil
	}
	entries := make([]treeEntry, 0, 64)
	seen := make(map[string]struct{}, 64)
	start := 0
	for start < len(data) {
		rel := bytes.IndexByte(data[start:], 0)
		if rel < 0 {
			return nil, verificationError(op, pkgbase, commit, "malformed ls-tree output", nil)
		}
		record := data[start : start+rel]
		start += rel + 1
		if len(record) == 0 {
			return nil, verificationError(op, pkgbase, commit, "malformed ls-tree output", nil)
		}
		tab := bytes.IndexByte(record, '\t')
		if tab <= 0 || tab >= len(record)-1 {
			return nil, verificationError(op, pkgbase, commit, "malformed ls-tree output", nil)
		}
		header := string(record[:tab])
		path := string(record[tab+1:])
		fields := strings.Split(header, " ")
		if len(fields) != 3 || fields[0] == "" || fields[1] == "" || fields[2] == "" {
			return nil, verificationError(op, pkgbase, commit, "malformed ls-tree output", nil)
		}
		mode, typ, oid := fields[0], fields[1], fields[2]
		if typ != "blob" {
			return nil, verificationError(op, pkgbase, commit, "unsupported tree entry type", nil)
		}
		if mode != aurreview.ModeRegular && mode != aurreview.ModeExecutable {
			return nil, verificationError(op, pkgbase, commit, "unsupported tree entry mode", nil)
		}
		if !isFullLowerHexSHA(oid) {
			return nil, verificationError(op, pkgbase, commit, "invalid tree object id", nil)
		}
		if len(path) == 0 || len(path) > MaxTreePathBytes {
			return nil, verificationError(op, pkgbase, commit, "tree path exceeds limit", nil)
		}
		if strings.Count(path, "/")+1 > MaxTreePathDepth {
			return nil, verificationError(op, pkgbase, commit, "tree path depth exceeds limit", nil)
		}
		if err := aurreview.ValidatePath(path); err != nil {
			return nil, verificationError(op, pkgbase, commit, "unsafe tree path", err)
		}
		if _, dup := seen[path]; dup {
			return nil, verificationError(op, pkgbase, commit, "duplicate tree path", nil)
		}
		if len(entries) >= MaxTreeEntries {
			return nil, verificationError(op, pkgbase, commit, "tree entry limit exceeded", nil)
		}
		seen[path] = struct{}{}
		entries = append(entries, treeEntry{Path: path, Mode: mode, Type: typ, OID: oid})
	}
	sort.Slice(entries, func(i, j int) bool { return entries[i].Path < entries[j].Path })
	return entries, nil
}

func (w *Workspace) listTreeLocked(ctx context.Context, commit, op string) ([]treeEntry, error) {
	res, err := runGit(ctx, w.runner, w.repoDir, w.env, TimeoutLocal, MaxLsTreeBytes, maxControlOutput,
		"ls-tree", "-r", "-z", "--full-tree", commit)
	if err != nil {
		if errors.Is(err, errOutputLimit) {
			return nil, verificationError(op, w.pkgbase, commit, "ls-tree output exceeds limit", nil)
		}
		return nil, wrapGitErr(err, CodeRuntimeError, op, w.pkgbase, commit, "git ls-tree failed")
	}
	if res.ExitCode != 0 {
		return nil, newError(CodeReviewNotFound, op, w.pkgbase, commit, "commit tree not found", nil)
	}
	if int64(len(res.Stdout)) > MaxLsTreeBytes {
		return nil, verificationError(op, w.pkgbase, commit, "ls-tree output exceeds limit", nil)
	}
	return parseTreeEntries(res.Stdout, op, w.pkgbase, commit)
}

func (w *Workspace) readBlobLocked(ctx context.Context, commit, oid string, maxBytes int64, op string, treeDiag bool) ([]byte, error) {
	res, err := runGit(ctx, w.runner, w.repoDir, w.env, TimeoutLocal, maxBytes, maxControlOutput,
		"cat-file", "blob", oid)
	if err != nil {
		if errors.Is(err, errOutputLimit) {
			return nil, verificationError(op, w.pkgbase, commit, "blob exceeds size limit", nil)
		}
		return nil, wrapGitErr(err, CodeRuntimeError, op, w.pkgbase, commit, "git cat-file failed")
	}
	if res.ExitCode != 0 {
		return nil, newError(CodeVerificationFailed, op, w.pkgbase, commit, "git cat-file failed", nil)
	}
	if int64(len(res.Stdout)) > maxBytes {
		if treeDiag {
			return nil, verificationError(op, w.pkgbase, commit, "blob exceeds size limit", nil)
		}
		return nil, newError(CodeVerificationFailed, op, w.pkgbase, commit, "blob exceeds size limit", nil)
	}
	return res.Stdout, nil
}

func (w *Workspace) readTreeLocked(ctx context.Context, commit string) (Tree, error) {
	entries, err := w.listTreeLocked(ctx, commit, "read_tree")
	if err != nil {
		return Tree{}, err
	}
	files := make([]TreeFile, 0, len(entries))
	var total int64
	for _, entry := range entries {
		if err := ctx.Err(); err != nil {
			return Tree{}, newError(CodeCancelled, "read_tree", w.pkgbase, commit, "context cancelled", err)
		}
		data, err := w.readBlobLocked(ctx, commit, entry.OID, MaxTreeBlobBytes, "read_tree", true)
		if err != nil {
			return Tree{}, err
		}
		size := int64(len(data))
		total += size
		if total > MaxTreeTotalBytes {
			return Tree{}, verificationError("read_tree", w.pkgbase, commit, "tree total size exceeds limit", nil)
		}
		sum := sha256.Sum256(data)
		files = append(files, TreeFile{
			Path:   entry.Path,
			Mode:   entry.Mode,
			OID:    entry.OID,
			SHA256: hex.EncodeToString(sum[:]),
			Size:   size,
		})
	}
	return Tree{Commit: commit, Files: files}, nil
}

// ReadTree lists and hashes every blob in the given commit tree. Unsafe modes,
// paths, duplicates, malformed entries, and resource-limit violations fail
// closed with verification.failed (diagnostic planner.review.unsafe_tree).
func (w *Workspace) ReadTree(ctx context.Context, commit string) (Tree, error) {
	if w == nil {
		return Tree{}, newError(CodeRuntimeError, "read_tree", "", commit, "nil workspace", nil)
	}
	if ctx == nil {
		return Tree{}, newError(CodeRuntimeError, "read_tree", w.pkgbase, commit, "nil context", nil)
	}
	if err := aurreview.ValidateCommit(commit); err != nil {
		return Tree{}, newError(CodeVerificationFailed, "read_tree", w.pkgbase, commit, "invalid commit", err)
	}
	w.mu.RLock()
	defer w.mu.RUnlock()
	if w.closed {
		return Tree{}, newError(CodeRuntimeError, "read_tree", w.pkgbase, commit, "workspace closed", nil)
	}
	tree, err := w.readTreeLocked(ctx, commit)
	if err != nil {
		return Tree{}, err
	}
	w.storeTree(tree)
	return tree, nil
}

// ReadFile reads one validated file from the exact commit with a hard output
// bound. The returned slice is an independent copy.
func (w *Workspace) ReadFile(ctx context.Context, commit, path string, maxBytes int64) ([]byte, error) {
	if w == nil {
		return nil, newError(CodeRuntimeError, "read_file", "", commit, "nil workspace", nil)
	}
	if ctx == nil {
		return nil, newError(CodeRuntimeError, "read_file", w.pkgbase, commit, "nil context", nil)
	}
	if err := aurreview.ValidateCommit(commit); err != nil {
		return nil, newError(CodeVerificationFailed, "read_file", w.pkgbase, commit, "invalid commit", err)
	}
	if err := aurreview.ValidatePath(path); err != nil {
		return nil, newError(CodeVerificationFailed, "read_file", w.pkgbase, commit, "invalid path", err)
	}
	if maxBytes <= 0 {
		return nil, newError(CodeVerificationFailed, "read_file", w.pkgbase, commit, "invalid maximum size", nil)
	}
	if maxBytes > MaxTreeBlobBytes {
		maxBytes = MaxTreeBlobBytes
	}

	w.mu.RLock()
	defer w.mu.RUnlock()
	if w.closed {
		return nil, newError(CodeRuntimeError, "read_file", w.pkgbase, commit, "workspace closed", nil)
	}
	entries, err := w.listTreeLocked(ctx, commit, "read_file")
	if err != nil {
		return nil, err
	}
	var found *treeEntry
	for i := range entries {
		if entries[i].Path == path {
			found = &entries[i]
			break
		}
	}
	if found == nil {
		return nil, newError(CodeReviewNotFound, "read_file", w.pkgbase, commit, "path not found in commit", nil)
	}
	data, err := w.readBlobLocked(ctx, commit, found.OID, maxBytes, "read_file", false)
	if err != nil {
		return nil, err
	}
	out := make([]byte, len(data))
	copy(out, data)
	return out, nil
}
