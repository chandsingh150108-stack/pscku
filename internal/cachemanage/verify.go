package cachemanage

import (
	"context"
	"errors"
	"sort"
	"strings"
	"syscall"

	"pscku/internal/aurcache"
	"pscku/internal/cacheentry"
	"pscku/internal/locks"
)

const (
	findingEntryInvalidJSON      = "entry_invalid_json"
	findingEntrySchema           = "entry_schema"
	findingEntryKeyMismatch      = "entry_key_mismatch"
	findingEntryBounds           = "entry_bounds"
	findingEntryBlobMissing      = "entry_blob_missing"
	findingEntryBlobSizeMismatch = "entry_blob_size_mismatch"
	findingBlobInvalidName       = "blob_invalid_name"
	findingBlobUnsafe            = "blob_unsafe"
	findingBlobDigestMismatch    = "blob_digest_mismatch"
	findingSnapshotInvalidJSON   = "snapshot_invalid_json"
	findingSnapshotSchema        = "snapshot_schema"
	findingSnapshotBounds        = "snapshot_bounds"
	findingUnexpectedEntry       = "unexpected_entry"
	findingUnsafeSymlink         = "unsafe_symlink"
	findingLayoutUnsafe          = "layout_unsafe"
)

func findingMessage(code string) string {
	switch code {
	case findingEntryInvalidJSON:
		return "entry record is not valid JSON"
	case findingEntrySchema:
		return "entry record schema or field is invalid"
	case findingEntryKeyMismatch:
		return "entry key or path binding does not match"
	case findingEntryBounds:
		return "entry record or combined size exceeds bounds"
	case findingEntryBlobMissing:
		return "referenced blob is missing"
	case findingEntryBlobSizeMismatch:
		return "entry size does not match referenced blob size"
	case findingBlobInvalidName:
		return "blob path or name is not canonical"
	case findingBlobUnsafe:
		return "blob file layout is unsafe"
	case findingBlobDigestMismatch:
		return "blob digest does not match path"
	case findingSnapshotInvalidJSON:
		return "snapshot is not valid JSON"
	case findingSnapshotSchema:
		return "snapshot schema or operation is invalid"
	case findingSnapshotBounds:
		return "snapshot items or fields exceed bounds"
	case findingUnexpectedEntry:
		return "unexpected cache entry"
	case findingUnsafeSymlink:
		return "cache path is a symlink"
	case findingLayoutUnsafe:
		return "cache path layout is unsafe"
	default:
		return "cache verification finding"
	}
}

func classifyEntryError(err error) string {
	s := err.Error()
	switch {
	case strings.Contains(s, "malformed JSON"), strings.Contains(s, "must be a JSON object"),
		strings.Contains(s, "malformed JSON object key"), strings.Contains(s, "trailing data"),
		strings.Contains(s, "empty entry record"), strings.Contains(s, "byte-order mark"),
		strings.Contains(s, "not valid UTF-8"):
		return findingEntryInvalidJSON
	case strings.Contains(s, "exceeds 16384"), strings.Contains(s, "per-entry byte cap"),
		strings.Contains(s, "size must be between"), strings.Contains(s, "legacy entry size must not be negative"),
		strings.Contains(s, "exceeds 8388608"):
		return findingEntryBounds
	case strings.Contains(s, "entry kind does not match"), strings.Contains(s, "legacy entry key is malformed"):
		return findingEntrySchema
	case strings.Contains(s, "key does not match"), strings.Contains(s, "key must be 64 lowercase hex"):
		return findingEntryKeyMismatch
	default:
		return findingEntrySchema
	}
}

func classifySnapshotError(err error) string {
	reason := ""
	var ae *aurcache.Error
	if errors.As(err, &ae) {
		reason = ae.Reason
	}
	switch reason {
	case "invalid_schema", "invalid_operation":
		return findingSnapshotSchema
	case "too_many_items", "empty_items", "invalid_name", "invalid_pkgbase",
		"invalid_version", "invalid_description", "items_not_canonical", "too_large":
		return findingSnapshotBounds
	default:
		return findingSnapshotInvalidJSON
	}
}

type verifyBlobState struct {
	rel          string
	digest       string
	metaSafe     bool
	unsafe       bool
	hashed       bool
	digestOK     bool
	size         int64
	snapshotCode string
}

type verifyBlobCandidate struct {
	digest string
	rel    string
	meta   fileMeta
}

type verifyValidEntry struct {
	rel         string
	legacy      bool
	digest      string
	entrySize   int64
	recordBytes int64
}

type verifyState struct {
	ctx     context.Context
	fs      *fsRunner
	lim     resolvedLimits
	report  VerifyReport
	budget  readBudget
	rawFind []Finding
	seen    map[string]bool

	incomplete          bool
	stop                bool
	unsafeBlobsPath     bool
	unsafeShardPrefixes map[string]bool
	blobStates          map[string]*verifyBlobState
	blobCandidates      []verifyBlobCandidate
	validEntries        []verifyValidEntry
}

func (vs *verifyState) addFinding(code, rel, digest string) {
	path := sanitizeFindingPath(rel)
	key := path + "\x00" + code
	if vs.seen[key] {
		return
	}
	vs.seen[key] = true
	dg := ""
	if validLowerHexString(digest, 64) {
		dg = digest
	}
	vs.rawFind = append(vs.rawFind, Finding{
		Code:    code,
		Path:    path,
		Message: findingMessage(code),
		Digest:  dg,
	})
}

func (vs *verifyState) blobState(digest string) *verifyBlobState {
	st := vs.blobStates[digest]
	if st == nil {
		st = &verifyBlobState{digest: digest}
		vs.blobStates[digest] = st
	}
	return st
}

// beginChild checks context, scan entry budget, and depth before visiting a
// child entry at depth currentDepth+1. It returns false when the scan must
// stop (incomplete limit or context error recorded in vs).
func (vs *verifyState) beginChild(currentDepth int) (bool, *Error) {
	if cerr := wrapContextErr(vs.ctx, opVerify); cerr != nil {
		return false, cerr
	}
	if vs.incomplete || vs.stop {
		return false, nil
	}
	if currentDepth+1 > vs.lim.maxScanDepth || vs.report.ScannedEntries >= vs.lim.maxScanEntries {
		vs.incomplete = true
		vs.stop = true
		return false, nil
	}
	return true, nil
}

func (vs *verifyState) validateKnownDir(meta fileMeta, rel string) bool {
	if meta.symlink() {
		vs.addFinding(findingUnsafeSymlink, rel, "")
		return false
	}
	if !isPrivateDirMeta(meta) {
		vs.addFinding(findingLayoutUnsafe, rel, "")
		return false
	}
	return true
}

func (vs *verifyState) openKnownDir(parentFD int, parentLabel, name, rel string) (int, bool, *Error) {
	fd, err := vs.fs.openAt(parentFD, parentLabel, name, dirOpenFlags, 0)
	if err != nil {
		if errors.Is(err, syscall.ENOENT) {
			return -1, false, nil
		}
		if isUnsafeDirError(err) {
			vs.addFinding(unsafeInternalFindingCode(err), rel, "")
			return -1, false, nil
		}
		return -1, false, newError(codeIOError, opVerify, "open_dir", err)
	}
	return fd, true, nil
}

// Verify performs a bounded zero-write integrity verification of the cache.
func Verify(ctx context.Context, cacheRoot string, limits Limits) (VerifyReport, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	lim := resolveLimits(limits)
	if cerr := wrapContextErr(ctx, opVerify); cerr != nil {
		return VerifyReport{}, cerr
	}
	rootFD, exists, oerr := openRootDir(cacheRoot)
	if oerr != nil {
		return VerifyReport{}, withOp(oerr, opVerify)
	}
	if !exists {
		return VerifyReport{Exists: false, Verified: true}, nil
	}
	defer syscall.Close(rootFD)

	vs := &verifyState{
		ctx:                 ctx,
		fs:                  lim.fs,
		lim:                 lim,
		budget:              readBudget{max: lim.maxReadBytes},
		seen:                make(map[string]bool),
		unsafeShardPrefixes: make(map[string]bool),
		blobStates:          make(map[string]*verifyBlobState),
	}
	vs.report.Exists = true

	// Validate/acquire an existing safe .lock without creating it. Unsafe locks
	// are internal findings, not environment.permission.
	var lock *locks.Lock
	lockMeta, lockExists, lerr := vs.fs.lstatAt(rootFD, ".", ".lock")
	if lerr != nil {
		if isUnsafeDirError(lerr) {
			vs.addFinding(unsafeInternalFindingCode(lerr), ".lock", "")
		} else {
			return VerifyReport{}, newError(codeIOError, opVerify, "inspect_entry", lerr)
		}
	}
	if lerr == nil && lockExists {
		switch {
		case lockMeta.symlink():
			vs.addFinding(findingUnsafeSymlink, ".lock", "")
		case !isStrictLockMeta(lockMeta):
			vs.addFinding(findingLayoutUnsafe, ".lock", "")
		default:
			clean, verr := validateRootPath(cacheRoot)
			if verr != nil {
				return VerifyReport{}, verr
			}
			mgr, merr := locks.NewRoots(clean, clean)
			if merr == nil {
				lk, aerr := mgr.AcquireExisting(mgr.GlobalMaintenancePath(), locks.Shared, locks.Options{
					Wait:    locks.DefaultShortWait,
					Purpose: opVerify,
				})
				if aerr == nil {
					lock = lk
				} else if errors.Is(aerr, locks.ErrBusy) {
					return VerifyReport{}, newError(codeEnvironmentLockBusy, opVerify, "maintenance_lock_busy", aerr)
				} else if !errors.Is(aerr, locks.ErrAbsent) {
					vs.addFinding(findingLayoutUnsafe, ".lock", "")
				}
			}
		}
	}
	release := func(prior *Error) *Error {
		if lock != nil {
			if rerr := lock.Release(); rerr != nil && prior == nil {
				prior = newError(codeIOError, opVerify, "lock_release", rerr)
			}
		}
		return prior
	}

	runErr := vs.scanRoot(rootFD)
	if runErr != nil {
		return VerifyReport{}, release(runErr)
	}

	if !vs.incomplete && !vs.stop {
		runErr = vs.hashBlobs(rootFD)
		if runErr != nil {
			return VerifyReport{}, release(runErr)
		}
	}
	if !vs.incomplete && !vs.stop {
		vs.finalizeEntries()
	}

	report := vs.report
	if len(vs.rawFind) == 0 && !vs.incomplete {
		report.Verified = true
		if rerr := release(nil); rerr != nil {
			return VerifyReport{}, rerr
		}
		return report, nil
	}
	report.Verified = false
	findings := append([]Finding(nil), vs.rawFind...)
	sort.Slice(findings, func(i, j int) bool {
		if findings[i].Path != findings[j].Path {
			return findings[i].Path < findings[j].Path
		}
		return findings[i].Code < findings[j].Code
	})
	truncated := false
	if len(findings) > vs.lim.maxFindings {
		findings = findings[:vs.lim.maxFindings]
		truncated = true
	}
	if findings == nil {
		findings = []Finding{}
	}
	verr := &Error{
		Code:              codeCacheCorrupt,
		Operation:         opVerify,
		IncompleteScan:    vs.incomplete,
		ScannedEntries:    report.ScannedEntries,
		ScanLimit:         vs.lim.maxScanEntries,
		CheckedEntries:    report.CheckedEntries,
		CheckedBlobs:      report.CheckedBlobs,
		CheckedBytes:      report.CheckedBytes,
		Findings:          findings,
		FindingsTruncated: truncated,
		Reason:            "verify_findings",
	}
	if vs.incomplete {
		verr.Reason = "incomplete_scan"
	}
	if rerr := release(nil); rerr != nil {
		return VerifyReport{}, rerr
	}
	return report, verr
}

func unsafeInternalFindingCode(err error) string {
	if errors.Is(err, syscall.ELOOP) || errors.Is(err, syscall.ENOTDIR) {
		return findingUnsafeSymlink
	}
	return findingLayoutUnsafe
}

func (vs *verifyState) listDir(dirFD int, childDepth int) ([]string, *Error) {
	remaining := vs.lim.maxScanEntries - vs.report.ScannedEntries
	if remaining < 0 {
		remaining = 0
	}
	maxNames := remaining + 1
	if childDepth > vs.lim.maxScanDepth && maxNames > 1 {
		maxNames = 1
	}
	names, err := listDirNames(dirFD, maxNames)
	if err != nil {
		return nil, newError(codeIOError, opVerify, "list_dir", err)
	}
	return names, nil
}

func (vs *verifyState) scanRoot(rootFD int) *Error {
	names, lerr := vs.listDir(rootFD, 1)
	if lerr != nil {
		return lerr
	}
	for _, name := range names {
		ok, cerr := vs.beginChild(0)
		if cerr != nil {
			return cerr
		}
		if !ok {
			return nil
		}
		meta, exists, lerr := vs.fs.lstatAt(rootFD, ".", name)
		if lerr != nil {
			if isUnsafeDirError(lerr) {
				vs.addFinding(unsafeInternalFindingCode(lerr), name, "")
				if name == "blobs" {
					vs.unsafeBlobsPath = true
				}
				continue
			}
			return newError(codeIOError, opVerify, "inspect_entry", lerr)
		}
		if !exists {
			continue
		}
		vs.report.ScannedEntries++
		rel := name
		switch name {
		case ".lock":
			// Validated before scanning (finding already recorded if unsafe).
		case "usage.json":
			if meta.symlink() {
				vs.addFinding(findingUnsafeSymlink, rel, "")
			} else if !isStrictEntryMeta(meta) {
				vs.addFinding(findingLayoutUnsafe, rel, "")
			}
		case "blobs":
			if !vs.validateKnownDir(meta, rel) {
				vs.unsafeBlobsPath = true
				continue
			}
			fd, ok, oerr := vs.openKnownDir(rootFD, ".", name, rel)
			if oerr != nil {
				return oerr
			}
			if !ok {
				vs.unsafeBlobsPath = true
				continue
			}
			serr := vs.scanBlobs(fd, rel, 1)
			vs.fs.closeIgnore(fd, rel, rel)
			if serr != nil {
				return serr
			}
			if vs.stop {
				return nil
			}
		case "entries":
			if !vs.validateKnownDir(meta, rel) {
				continue
			}
			fd, ok, oerr := vs.openKnownDir(rootFD, ".", name, rel)
			if oerr != nil {
				return oerr
			}
			if !ok {
				continue
			}
			serr := vs.scanEntries(fd, rel, 1)
			vs.fs.closeIgnore(fd, rel, rel)
			if serr != nil {
				return serr
			}
			if vs.stop {
				return nil
			}
		case "tmp", "quarantine", "workspaces", "git":
			// Opaque/disposable directories: validate top-level metadata only.
			// Their contents are not findings and are not descended or counted.
			vs.validateKnownDir(meta, rel)
		case "locks":
			if !vs.validateKnownDir(meta, rel) {
				continue
			}
			fd, ok, oerr := vs.openKnownDir(rootFD, ".", name, rel)
			if oerr != nil {
				return oerr
			}
			if !ok {
				continue
			}
			serr := vs.scanOpaqueDir(fd, rel, 1)
			vs.fs.closeIgnore(fd, rel, rel)
			if serr != nil {
				return serr
			}
			if vs.stop {
				return nil
			}
		default:
			vs.addFinding(findingUnexpectedEntry, rel, "")
		}
	}
	return nil
}

func (vs *verifyState) scanBlobs(dirFD int, relPrefix string, dirDepth int) *Error {
	names, lerr := vs.listDir(dirFD, dirDepth+1)
	if lerr != nil {
		return lerr
	}
	for _, name := range names {
		ok, cerr := vs.beginChild(dirDepth)
		if cerr != nil {
			return cerr
		}
		if !ok {
			return nil
		}
		meta, exists, lerr := vs.fs.lstatAt(dirFD, relPrefix, name)
		if lerr != nil {
			if isUnsafeDirError(lerr) {
				rel := joinRel(relPrefix, name)
				vs.addFinding(unsafeInternalFindingCode(lerr), rel, "")
				if name == "sha256" {
					vs.unsafeBlobsPath = true
				}
				continue
			}
			return newError(codeIOError, opVerify, "inspect_entry", lerr)
		}
		if !exists {
			continue
		}
		vs.report.ScannedEntries++
		rel := joinRel(relPrefix, name)
		if name != "sha256" {
			vs.addFinding(findingBlobInvalidName, rel, "")
			continue
		}
		if meta.symlink() {
			vs.addFinding(findingUnsafeSymlink, rel, "")
			vs.unsafeBlobsPath = true
			continue
		}
		if !isPrivateDirMeta(meta) {
			vs.addFinding(findingLayoutUnsafe, rel, "")
			vs.unsafeBlobsPath = true
			continue
		}
		fd, ok, oerr := vs.openKnownDir(dirFD, relPrefix, name, rel)
		if oerr != nil {
			return oerr
		}
		if !ok {
			if vs.incomplete {
				return nil
			}
			vs.unsafeBlobsPath = true
			continue
		}
		serr := vs.scanSha256(fd, rel, dirDepth+1)
		vs.fs.closeIgnore(fd, rel, rel)
		if serr != nil {
			return serr
		}
		if vs.stop {
			return nil
		}
	}
	return nil
}

func (vs *verifyState) scanSha256(dirFD int, relPrefix string, dirDepth int) *Error {
	names, lerr := vs.listDir(dirFD, dirDepth+1)
	if lerr != nil {
		return lerr
	}
	for _, name := range names {
		ok, cerr := vs.beginChild(dirDepth)
		if cerr != nil {
			return cerr
		}
		if !ok {
			return nil
		}
		meta, exists, lerr := vs.fs.lstatAt(dirFD, relPrefix, name)
		if lerr != nil {
			if isUnsafeDirError(lerr) {
				rel := joinRel(relPrefix, name)
				vs.addFinding(unsafeInternalFindingCode(lerr), rel, "")
				if validLowerHexString(name, 2) {
					vs.unsafeShardPrefixes[name] = true
				}
				continue
			}
			return newError(codeIOError, opVerify, "inspect_entry", lerr)
		}
		if !exists {
			continue
		}
		vs.report.ScannedEntries++
		rel := joinRel(relPrefix, name)
		if !validLowerHexString(name, 2) {
			vs.addFinding(findingBlobInvalidName, rel, "")
			continue
		}
		if meta.symlink() {
			vs.addFinding(findingUnsafeSymlink, rel, "")
			vs.unsafeShardPrefixes[name] = true
			continue
		}
		if !isPrivateDirMeta(meta) {
			vs.addFinding(findingLayoutUnsafe, rel, "")
			vs.unsafeShardPrefixes[name] = true
			continue
		}
		fd, ok, oerr := vs.openKnownDir(dirFD, relPrefix, name, rel)
		if oerr != nil {
			return oerr
		}
		if !ok {
			if vs.incomplete {
				return nil
			}
			vs.unsafeShardPrefixes[name] = true
			continue
		}
		serr := vs.scanShard(fd, rel, name, dirDepth+1)
		vs.fs.closeIgnore(fd, rel, rel)
		if serr != nil {
			return serr
		}
		if vs.stop {
			return nil
		}
	}
	return nil
}

func (vs *verifyState) scanShard(dirFD int, relPrefix, prefix string, dirDepth int) *Error {
	names, lerr := vs.listDir(dirFD, dirDepth+1)
	if lerr != nil {
		return lerr
	}
	for _, name := range names {
		ok, cerr := vs.beginChild(dirDepth)
		if cerr != nil {
			return cerr
		}
		if !ok {
			return nil
		}
		meta, exists, lerr := vs.fs.lstatAt(dirFD, relPrefix, name)
		if lerr != nil {
			if isUnsafeDirError(lerr) {
				rel := joinRel(relPrefix, name)
				digest := ""
				if validLowerHexString(name, 62) {
					digest = prefix + name
					st := vs.blobState(digest)
					st.rel = rel
					st.digest = digest
					st.unsafe = true
				}
				vs.addFinding(unsafeInternalFindingCode(lerr), rel, digest)
				continue
			}
			return newError(codeIOError, opVerify, "inspect_entry", lerr)
		}
		if !exists {
			continue
		}
		vs.report.ScannedEntries++
		rel := joinRel(relPrefix, name)
		if !validLowerHexString(name, 62) {
			vs.addFinding(findingBlobInvalidName, rel, "")
			continue
		}
		digest := prefix + name
		st := vs.blobState(digest)
		st.rel = rel
		st.digest = digest
		if meta.symlink() || !isStrictBlobMeta(meta) {
			st.unsafe = true
			vs.addFinding(findingBlobUnsafe, rel, digest)
			continue
		}
		st.metaSafe = true
		vs.blobCandidates = append(vs.blobCandidates, verifyBlobCandidate{digest: digest, rel: rel, meta: meta})
	}
	return nil
}

// scanOpaqueDir traverses the contents of known opaque directories (tmp,
// quarantine, locks, workspaces, git) solely for bounded scan accounting. It
// never emits findings and never follows symlinks.
func (vs *verifyState) scanOpaqueDir(dirFD int, relPrefix string, dirDepth int) *Error {
	names, lerr := vs.listDir(dirFD, dirDepth+1)
	if lerr != nil {
		return lerr
	}
	for _, name := range names {
		ok, cerr := vs.beginChild(dirDepth)
		if cerr != nil {
			return cerr
		}
		if !ok {
			return nil
		}
		meta, exists, lerr := vs.fs.lstatAt(dirFD, relPrefix, name)
		if lerr != nil {
			if isUnsafeDirError(lerr) {
				vs.addFinding(unsafeInternalFindingCode(lerr), joinRel(relPrefix, name), "")
				continue
			}
			return newError(codeIOError, opVerify, "inspect_entry", lerr)
		}
		if !exists {
			continue
		}
		vs.report.ScannedEntries++
		if !meta.dir() || meta.symlink() {
			continue
		}
		rel := joinRel(relPrefix, name)
		childFD, oerr := vs.fs.openAt(dirFD, relPrefix, name, dirOpenFlags, 0)
		if oerr != nil {
			if errors.Is(oerr, syscall.ENOENT) {
				continue
			}
			if isUnsafeDirError(oerr) {
				vs.addFinding(unsafeInternalFindingCode(oerr), rel, "")
				continue
			}
			return newError(codeIOError, opVerify, "open_dir", oerr)
		}
		serr := vs.scanOpaqueDir(childFD, rel, dirDepth+1)
		vs.fs.closeIgnore(childFD, rel, rel)
		if serr != nil {
			return serr
		}
		if vs.stop {
			return nil
		}
	}
	return nil
}

func (vs *verifyState) scanEntries(dirFD int, relPrefix string, dirDepth int) *Error {
	names, lerr := vs.listDir(dirFD, dirDepth+1)
	if lerr != nil {
		return lerr
	}
	for _, name := range names {
		ok, cerr := vs.beginChild(dirDepth)
		if cerr != nil {
			return cerr
		}
		if !ok {
			return nil
		}
		meta, exists, lerr := vs.fs.lstatAt(dirFD, relPrefix, name)
		if lerr != nil {
			if isUnsafeDirError(lerr) {
				vs.addFinding(unsafeInternalFindingCode(lerr), joinRel(relPrefix, name), "")
				continue
			}
			return newError(codeIOError, opVerify, "inspect_entry", lerr)
		}
		if !exists {
			continue
		}
		vs.report.ScannedEntries++
		rel := joinRel(relPrefix, name)
		if name == "aur-rpc" {
			if !vs.validateKnownDir(meta, rel) {
				continue
			}
			fd, ok, oerr := vs.openKnownDir(dirFD, relPrefix, name, rel)
			if oerr != nil {
				return oerr
			}
			if !ok {
				if vs.incomplete {
					return nil
				}
				continue
			}
			serr := vs.scanAURRPCEntries(fd, rel, dirDepth+1)
			vs.fs.closeIgnore(fd, rel, rel)
			if serr != nil {
				return serr
			}
			if vs.stop {
				return nil
			}
			continue
		}
		if strings.HasSuffix(name, ".json") {
			if perr := vs.processEntryCandidate(dirFD, relPrefix, name, rel, true); perr != nil {
				return perr
			}
			if vs.stop {
				return nil
			}
			continue
		}
		vs.addFinding(findingUnexpectedEntry, rel, "")
	}
	return nil
}

func (vs *verifyState) scanAURRPCEntries(dirFD int, relPrefix string, dirDepth int) *Error {
	names, lerr := vs.listDir(dirFD, dirDepth+1)
	if lerr != nil {
		return lerr
	}
	for _, name := range names {
		ok, cerr := vs.beginChild(dirDepth)
		if cerr != nil {
			return cerr
		}
		if !ok {
			return nil
		}
		_, exists, lerr := vs.fs.lstatAt(dirFD, relPrefix, name)
		if lerr != nil {
			if isUnsafeDirError(lerr) {
				vs.addFinding(unsafeInternalFindingCode(lerr), joinRel(relPrefix, name), "")
				continue
			}
			return newError(codeIOError, opVerify, "inspect_entry", lerr)
		}
		if !exists {
			continue
		}
		vs.report.ScannedEntries++
		rel := joinRel(relPrefix, name)
		if perr := vs.processEntryCandidate(dirFD, relPrefix, name, rel, false); perr != nil {
			return perr
		}
		if vs.stop {
			return nil
		}
	}
	return nil
}

func (vs *verifyState) processEntryCandidate(parentFD int, parentLabel, name, rel string, legacy bool) *Error {
	vs.report.CheckedEntries++
	meta, exists, lerr := vs.fs.lstatAt(parentFD, parentLabel, name)
	if lerr != nil {
		if isUnsafeDirError(lerr) {
			vs.addFinding(unsafeInternalFindingCode(lerr), rel, "")
			return nil
		}
		return newError(codeIOError, opVerify, "inspect_entry", lerr)
	}
	if !exists {
		return nil
	}
	if meta.symlink() {
		vs.addFinding(findingUnsafeSymlink, rel, "")
		return nil
	}
	if !meta.regular() {
		vs.addFinding(findingLayoutUnsafe, rel, "")
		return nil
	}
	if !isStrictEntryMeta(meta) {
		vs.addFinding(findingLayoutUnsafe, rel, "")
		return nil
	}
	key := ""
	if !legacy {
		if !strings.HasSuffix(name, ".json") {
			vs.addFinding(findingEntryKeyMismatch, rel, "")
			return nil
		}
		key = strings.TrimSuffix(name, ".json")
		if !validLowerHexString(key, 64) {
			vs.addFinding(findingEntryKeyMismatch, rel, "")
			return nil
		}
	}
	if meta.size > cacheentry.MaxEntryRecordBytes {
		vs.addFinding(findingEntryBounds, rel, "")
		return nil
	}
	if meta.size > vs.budget.remaining() {
		vs.incomplete = true
		vs.stop = true
		return nil
	}
	fd, oerr := vs.fs.openAt(parentFD, parentLabel, name, fileROFlags, 0)
	if oerr != nil {
		if errors.Is(oerr, syscall.ENOENT) {
			vs.addFinding(findingLayoutUnsafe, rel, "")
			return nil
		}
		if isUnsafeDirError(oerr) {
			vs.addFinding(unsafeInternalFindingCode(oerr), rel, "")
			return nil
		}
		return newError(codeIOError, opVerify, "open_entry", oerr)
	}
	fm, ferr := vs.fs.fstatFD(fd)
	if ferr != nil {
		vs.fs.closeIgnore(fd, parentLabel, name)
		return newError(codeIOError, opVerify, "stat_entry", ferr)
	}
	if !isStrictEntryMeta(fm) || fm.dev != meta.dev || fm.ino != meta.ino || fm.size != meta.size {
		vs.fs.closeIgnore(fd, parentLabel, name)
		vs.addFinding(findingLayoutUnsafe, rel, "")
		return nil
	}
	data, rerr := readFDExact(vs.fs, fd, meta.size, &vs.budget, vs.ctx)
	cerr := vs.fs.close(fd, parentLabel, name)
	if rerr != nil {
		if ce, ok := rerr.(*Error); ok {
			return ce
		}
		if errors.Is(rerr, errIncompleteLimit) {
			vs.incomplete = true
			vs.stop = true
			return nil
		}
		if errors.Is(rerr, errReadTooLarge) {
			vs.addFinding(findingEntryBounds, rel, "")
			return nil
		}
		return newError(codeIOError, opVerify, "read_entry", rerr)
	}
	if cerr != nil {
		return newError(codeIOError, opVerify, "close_entry", cerr)
	}
	if int64(len(data)) != meta.size {
		vs.addFinding(findingEntryBounds, rel, "")
		return nil
	}
	if legacy {
		le, perr := cacheentry.ParseLegacyEntry(data)
		if perr != nil {
			vs.addFinding(classifyEntryError(perr), rel, "")
			return nil
		}
		vs.validEntries = append(vs.validEntries, verifyValidEntry{
			rel: rel, legacy: true, digest: le.Digest, entrySize: le.Size, recordBytes: int64(len(data)),
		})
		return nil
	}
	e, perr := cacheentry.ParseNewEntry(data, cacheentry.KindAURRPC, key)
	if perr != nil {
		vs.addFinding(classifyEntryError(perr), rel, "")
		return nil
	}
	vs.validEntries = append(vs.validEntries, verifyValidEntry{
		rel: rel, legacy: false, digest: e.Digest, entrySize: e.Size, recordBytes: int64(len(data)),
	})
	return nil
}

func (vs *verifyState) hashBlobs(rootFD int) *Error {
	referenced := make(map[string]bool, len(vs.validEntries))
	for _, ve := range vs.validEntries {
		referenced[ve.digest] = true
	}
	for _, cand := range vs.blobCandidates {
		if cerr := wrapContextErr(vs.ctx, opVerify); cerr != nil {
			return cerr
		}
		if vs.incomplete || vs.stop {
			return nil
		}
		st := vs.blobState(cand.digest)
		if cand.meta.size > vs.budget.remaining() {
			vs.incomplete = true
			vs.stop = true
			return nil
		}
		fd, fm, state, unsafeCause, oerr := openCanonicalBlobFileDetailed(vs.fs, rootFD, cand.digest, opVerify)
		if oerr != nil {
			return oerr
		}
		if state != blobSafe {
			if state == blobUnsafe {
				st.unsafe = true
				if unsafeCause != nil {
					vs.addFinding(unsafeInternalFindingCode(unsafeCause), cand.rel, cand.digest)
				} else {
					vs.addFinding(findingBlobUnsafe, cand.rel, cand.digest)
				}
			}
			continue
		}
		capture := referenced[cand.digest] && fm.size <= cacheentry.MaxEntryBytes
		observed, data, total, herr := hashFD(vs.fs, fd, fm.size, capture, &vs.budget, vs.ctx)
		closeErr := vs.fs.close(fd, cand.rel, cand.digest)
		if herr != nil {
			if errors.Is(herr, errIncompleteLimit) {
				vs.incomplete = true
				vs.stop = true
				return nil
			}
			if ce, ok := herr.(*Error); ok && ce.Code == codeCancelled {
				return ce
			}
			return newError(codeIOError, opVerify, "read_blob", herr)
		}
		if closeErr != nil {
			return newError(codeIOError, opVerify, "close_blob", closeErr)
		}
		vs.report.CheckedBlobs++
		vs.report.CheckedBytes += total
		st.hashed = true
		st.size = total
		st.digestOK = observed == cand.digest
		if !st.digestOK {
			vs.addFinding(findingBlobDigestMismatch, cand.rel, cand.digest)
			continue
		}
		if capture {
			if _, derr := aurcache.DecodeSnapshotAny(data); derr != nil {
				st.snapshotCode = classifySnapshotError(derr)
			}
		}
	}
	return nil
}

func (vs *verifyState) finalizeEntries() {
	for _, ve := range vs.validEntries {
		st := vs.blobStates[ve.digest]
		if st == nil || (!st.metaSafe && !st.unsafe) {
			if vs.unsafeBlobsPath || (len(ve.digest) >= 2 && vs.unsafeShardPrefixes[ve.digest[:2]]) {
				continue
			}
			vs.addFinding(findingEntryBlobMissing, ve.rel, "")
			continue
		}
		if st.unsafe || !st.metaSafe {
			continue
		}
		if !st.hashed {
			continue
		}
		if st.size != ve.entrySize {
			vs.addFinding(findingEntryBlobSizeMismatch, ve.rel, "")
			continue
		}
		if !st.digestOK {
			continue
		}
		if !ve.legacy && st.snapshotCode != "" {
			vs.addFinding(st.snapshotCode, ve.rel, "")
		}
	}
}

// openCanonicalBlobFile opens a canonical blob for content reading while
// validating every intermediate directory and the final fd as private 0400.
func openCanonicalBlobFile(fs *fsRunner, rootFd int, digest, op string) (int, fileMeta, blobMetaState, *Error) {
	fd, fm, state, _, err := openCanonicalBlobFileDetailed(fs, rootFd, digest, op)
	return fd, fm, state, err
}

// openCanonicalBlobFileDetailed additionally returns the underlying unsafe
// open error (when any) so callers can classify an injected or transient
// internal unsafe path as layout_unsafe/unsafe_symlink rather than a top-level
// environment.permission failure.
func openCanonicalBlobFileDetailed(fs *fsRunner, rootFd int, digest, op string) (int, fileMeta, blobMetaState, error, *Error) {
	if !validLowerHexString(digest, 64) {
		return -1, fileMeta{}, blobAbsent, nil, nil
	}
	prefix := digest[:2]
	rest := digest[2:]
	cur := rootFd
	var owned []int
	closeAll := func() {
		for i := len(owned) - 1; i >= 0; i-- {
			fs.closeIgnore(owned[i], ".", ".")
		}
	}
	defer closeAll()
	for _, part := range []string{"blobs", "sha256", prefix} {
		fd, err := fs.openAt(cur, ".", part, dirOpenFlags, 0)
		if err != nil {
			if errors.Is(err, syscall.ENOENT) {
				return -1, fileMeta{}, blobAbsent, nil, nil
			}
			if isUnsafeDirError(err) {
				return -1, fileMeta{}, blobUnsafe, err, nil
			}
			return -1, fileMeta{}, blobAbsent, nil, newError(codeIOError, op, "open_blob_dir", err)
		}
		m, ferr := fs.fstatFD(fd)
		if ferr != nil {
			fs.closeIgnore(fd, ".", part)
			return -1, fileMeta{}, blobAbsent, nil, newError(codeIOError, op, "stat_blob_dir", ferr)
		}
		if !isPrivateDirMeta(m) {
			fs.closeIgnore(fd, ".", part)
			return -1, fileMeta{}, blobUnsafe, nil, nil
		}
		owned = append(owned, fd)
		cur = fd
	}
	fd, err := fs.openAt(cur, "blobs/sha256/"+prefix, rest, fileROFlags, 0)
	if err != nil {
		if errors.Is(err, syscall.ENOENT) {
			return -1, fileMeta{}, blobAbsent, nil, nil
		}
		if isUnsafeDirError(err) {
			return -1, fileMeta{}, blobUnsafe, err, nil
		}
		return -1, fileMeta{}, blobAbsent, nil, newError(codeIOError, op, "open_blob", err)
	}
	m, ferr := fs.fstatFD(fd)
	if ferr != nil {
		fs.closeIgnore(fd, "blobs/sha256/"+prefix, rest)
		return -1, fileMeta{}, blobAbsent, nil, newError(codeIOError, op, "stat_blob", ferr)
	}
	if !isStrictBlobMeta(m) {
		fs.closeIgnore(fd, "blobs/sha256/"+prefix, rest)
		return -1, fileMeta{}, blobUnsafe, nil, nil
	}
	return fd, m, blobSafe, nil, nil
}
