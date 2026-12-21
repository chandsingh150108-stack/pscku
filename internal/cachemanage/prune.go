package cachemanage

import (
	"context"
	"errors"
	"os"
	"sort"
	"strings"
	"syscall"
	"time"

	"pscku/internal/aurcache"
	"pscku/internal/cacheentry"
	"pscku/internal/cacherefs"
	"pscku/internal/locks"
)

const (
	planKindFile    = "file"
	planKindSymlink = "symlink"
	planKindOther   = "other"
	planKindDir     = "dir"

	planCategoryTemp       = "temp"
	planCategoryQuarantine = "quarantine"
	planCategoryCorrupt    = "corrupt"
	planCategoryOrphan     = "orphan"
	planCategoryEvictEntry = "evict_entry"
	planCategoryEvictBlob  = "evict_blob"
)

type planRegularResult struct {
	summary PruneSummary
	items   []prunePlanItem
}

type pruneBlobCandidate struct {
	digest string
	rel    string
	size   int64
	meta   fileMeta
}

type pruneValidAUREntry struct {
	rel          string
	key          string
	digest       string
	blobSize     int64
	recordBytes  int64
	recordDigest string
	createdAt    time.Time
	fetchedAt    time.Time
	lastUsedAt   time.Time
	meta         fileMeta
}

type snapshotCheckResult struct {
	checked bool
	valid   bool
	unsafe  bool
}

type prunePlanner struct {
	ctx     context.Context
	fs      *fsRunner
	rootFD  int
	lim     resolvedLimits
	refs    map[string]bool
	scanned int
	budget  readBudget
	summary PruneSummary

	tempItems       []prunePlanItem
	quarantineItems []prunePlanItem
	corruptItems    []prunePlanItem
	orphanItems     []prunePlanItem
	evictEntryItems []prunePlanItem
	evictBlobItems  []prunePlanItem

	blobCandidates   []pruneBlobCandidate
	blobMeta         map[string]fileMeta
	validAUREntries  []pruneValidAUREntry
	validReferenced  map[string]bool
	legacyReferenced map[string]bool
	snapshotCache    map[string]snapshotCheckResult
	protectedCounted map[string]bool
}

func (p *prunePlanner) incomplete(reason string, cause error) *Error {
	return pruneIncompleteError(p.scanned, p.lim, reason, cause)
}

func (p *prunePlanner) beginVisit(childDepth int) *Error {
	if cerr := wrapContextErr(p.ctx, opPrune); cerr != nil {
		return cerr
	}
	if childDepth > p.lim.maxScanDepth {
		return p.incomplete("depth_limit", nil)
	}
	if p.scanned >= p.lim.maxScanEntries {
		return p.incomplete("scan_limit", nil)
	}
	return nil
}

func (p *prunePlanner) openFixedTop(name string) (int, bool, *Error) {
	fd, err := p.fs.openAt(p.rootFD, ".", name, dirOpenFlags, 0)
	if err != nil {
		if errors.Is(err, syscall.ENOENT) {
			return -1, false, nil
		}
		if isUnsafeDirError(err) {
			return -1, false, newError(codeEnvironmentPermission, opPrune, "unsafe_layout", err)
		}
		return -1, false, newError(codeIOError, opPrune, "open_dir", err)
	}
	m, ferr := p.fs.fstatFD(fd)
	if ferr != nil {
		p.fs.closeIgnore(fd, name, name)
		return -1, false, newError(codeIOError, opPrune, "stat_dir", ferr)
	}
	if !isPrivateDirMeta(m) {
		p.fs.closeIgnore(fd, name, name)
		return -1, false, newError(codeEnvironmentPermission, opPrune, "unsafe_layout", nil)
	}
	return fd, true, nil
}

func (p *prunePlanner) lstatOrErr(dirFD int, dirLabel, name string) (fileMeta, bool, *Error) {
	meta, exists, err := p.fs.lstatAt(dirFD, dirLabel, name)
	if err != nil {
		if isUnsafeDirError(err) {
			return fileMeta{}, false, newError(codeEnvironmentPermission, opPrune, "unsafe_layout", err)
		}
		return fileMeta{}, false, newError(codeIOError, opPrune, "inspect_entry", err)
	}
	return meta, exists, nil
}

func (p *prunePlanner) listOrErr(dirFD int, childDepth int) ([]string, *Error) {
	remaining := p.lim.maxScanEntries - p.scanned
	if remaining < 0 {
		remaining = 0
	}
	maxNames := remaining + 1
	if childDepth > p.lim.maxScanDepth && maxNames > 1 {
		maxNames = 1
	}
	names, err := listDirNames(dirFD, maxNames)
	if err != nil {
		return nil, newError(codeIOError, opPrune, "list_dir", err)
	}
	return names, nil
}

func (p *prunePlanner) openPlanDir(parentFD int, parentLabel, name, rel string, meta fileMeta) (int, bool, *Error) {
	if !isPrivateDirMeta(meta) {
		return -1, false, nil
	}
	fd, err := p.fs.openAt(parentFD, parentLabel, name, dirOpenFlags, 0)
	if err != nil {
		if errors.Is(err, syscall.ENOENT) {
			return -1, false, nil
		}
		if isUnsafeDirError(err) {
			return -1, false, nil
		}
		return -1, false, newError(codeIOError, opPrune, "open_dir", err)
	}
	m, ferr := p.fs.fstatFD(fd)
	if ferr != nil {
		p.fs.closeIgnore(fd, rel, rel)
		return -1, false, newError(codeIOError, opPrune, "stat_dir", ferr)
	}
	if !isPrivateDirMeta(m) {
		p.fs.closeIgnore(fd, rel, rel)
		return -1, false, nil
	}
	return fd, true, nil
}

func (p *prunePlanner) planRegularFile(parentFD int, parentLabel, name, rel, category string, meta fileMeta) (prunePlanItem, *Error) {
	if meta.size > p.budget.remaining() {
		return prunePlanItem{}, p.incomplete("read_limit", nil)
	}
	fd, err := p.fs.openAt(parentFD, parentLabel, name, fileROFlags, 0)
	if err != nil {
		if errors.Is(err, syscall.ENOENT) {
			return prunePlanItem{}, newError(codeIOError, opPrune, "plan_read", err)
		}
		if isUnsafeDirError(err) {
			return prunePlanItem{}, newError(codeIOError, opPrune, "plan_read", err)
		}
		return prunePlanItem{}, newError(codeIOError, opPrune, "plan_read", err)
	}
	fm, ferr := p.fs.fstatFD(fd)
	if ferr != nil {
		p.fs.closeIgnore(fd, parentLabel, name)
		return prunePlanItem{}, newError(codeIOError, opPrune, "plan_stat", ferr)
	}
	if !fm.regular() || fm.dev != meta.dev || fm.ino != meta.ino || fm.size != meta.size {
		p.fs.closeIgnore(fd, parentLabel, name)
		return prunePlanItem{}, newError(codeEnvironmentPermission, opPrune, "unsafe_layout", nil)
	}
	digest, _, total, herr := hashFD(p.fs, fd, meta.size, false, &p.budget, p.ctx)
	cerr := p.fs.close(fd, parentLabel, name)
	if herr != nil {
		if errors.Is(herr, errIncompleteLimit) {
			return prunePlanItem{}, p.incomplete("read_limit", nil)
		}
		if ce, ok := herr.(*Error); ok {
			return prunePlanItem{}, ce
		}
		return prunePlanItem{}, newError(codeIOError, opPrune, "plan_read", herr)
	}
	if cerr != nil {
		return prunePlanItem{}, newError(codeIOError, opPrune, "plan_close", cerr)
	}
	if total != meta.size {
		return prunePlanItem{}, newError(codeIOError, opPrune, "plan_read", nil)
	}
	return prunePlanItem{relPath: rel, kind: planKindFile, category: category, size: meta.size, digest: digest, meta: meta}, nil
}

func isTempName(name string) bool {
	const prefix = "pscku-tmp-"
	if !strings.HasPrefix(name, prefix) {
		return false
	}
	return validLowerHexString(name[len(prefix):], 32)
}

func isQuarantineName(name string) bool {
	if strings.HasPrefix(name, "q-") {
		if validLowerHexString(name[2:], 16) {
			return true
		}
		// q-<12hex>-<unixnanos 1..20 digits>-<4hex>
		if len(name) < 21 {
			return false
		}
		rest := name[2:]
		if len(rest) < 12+1+1+1+4 {
			return false
		}
		if !validLowerHexString(rest[:12], 12) {
			return false
		}
		if rest[12] != '-' {
			return false
		}
		rest = rest[13:]
		idx := strings.IndexByte(rest, '-')
		if idx < 1 || idx > 20 {
			return false
		}
		for i := 0; i < idx; i++ {
			if rest[i] < '0' || rest[i] > '9' {
				return false
			}
		}
		suffix := rest[idx+1:]
		if len(suffix) != 4 && len(suffix) != 8 {
			return false
		}
		return validLowerHexString(suffix, len(suffix))
	}
	return false
}

func isRecognizedNewEntryName(name string) (string, bool) {
	if len(name) != 64+5 || !strings.HasSuffix(name, ".json") {
		return "", false
	}
	key := name[:64]
	if !validLowerHexString(key, 64) {
		return "", false
	}
	return key, true
}

func canonicalBlobRel(digest string) string {
	return "blobs/sha256/" + digest[:2] + "/" + digest[2:]
}

// ---------------------------------------------------------------------------
// Tree scans
// ---------------------------------------------------------------------------

func (p *prunePlanner) scanBlobsTree() *Error {
	fd, exists, err := p.openFixedTop("blobs")
	if err != nil {
		return err
	}
	if !exists {
		return nil
	}
	defer p.fs.closeIgnore(fd, "blobs", "blobs")
	names, err := p.listOrErr(fd, 2)
	if err != nil {
		return err
	}
	for _, name := range names {
		if verr := p.beginVisit(2); verr != nil {
			return verr
		}
		meta, ok, lerr := p.lstatOrErr(fd, "blobs", name)
		if lerr != nil {
			return lerr
		}
		if !ok {
			continue
		}
		p.scanned++
		if name != "sha256" || !isPrivateDirMeta(meta) {
			continue
		}
		shaFD, ok, oerr := p.openPlanDir(fd, "blobs", name, "blobs/sha256", meta)
		if oerr != nil {
			return oerr
		}
		if !ok {
			continue
		}
		serr := p.scanSha256Tree(shaFD)
		p.fs.closeIgnore(shaFD, "blobs/sha256", "blobs/sha256")
		if serr != nil {
			return serr
		}
	}
	return nil
}

func (p *prunePlanner) scanSha256Tree(dirFD int) *Error {
	names, err := p.listOrErr(dirFD, 3)
	if err != nil {
		return err
	}
	for _, name := range names {
		if verr := p.beginVisit(3); verr != nil {
			return verr
		}
		meta, ok, lerr := p.lstatOrErr(dirFD, "blobs/sha256", name)
		if lerr != nil {
			return lerr
		}
		if !ok {
			continue
		}
		p.scanned++
		if !validLowerHexString(name, 2) {
			continue
		}
		if !isPrivateDirMeta(meta) {
			return newError(codeEnvironmentPermission, opPrune, "unsafe_layout", nil)
		}
		rel := "blobs/sha256/" + name
		shardFD, ok, oerr := p.openPlanDir(dirFD, "blobs/sha256", name, rel, meta)
		if oerr != nil {
			return oerr
		}
		if !ok {
			continue
		}
		serr := p.scanShardTree(shardFD, name)
		p.fs.closeIgnore(shardFD, rel, rel)
		if serr != nil {
			return serr
		}
	}
	return nil
}

func (p *prunePlanner) scanShardTree(dirFD int, prefix string) *Error {
	relPrefix := "blobs/sha256/" + prefix
	names, err := p.listOrErr(dirFD, 4)
	if err != nil {
		return err
	}
	for _, name := range names {
		if verr := p.beginVisit(4); verr != nil {
			return verr
		}
		meta, ok, lerr := p.lstatOrErr(dirFD, relPrefix, name)
		if lerr != nil {
			return lerr
		}
		if !ok {
			continue
		}
		p.scanned++
		if !validLowerHexString(name, 62) {
			continue
		}
		if !isStrictBlobMeta(meta) {
			continue
		}
		digest := prefix + name
		if p.blobMeta != nil {
			p.blobMeta[digest] = meta
		}
		p.blobCandidates = append(p.blobCandidates, pruneBlobCandidate{
			digest: digest,
			rel:    relPrefix + "/" + name,
			size:   meta.size,
			meta:   meta,
		})
	}
	return nil
}

func (p *prunePlanner) scanTmp() *Error {
	fd, exists, err := p.openFixedTop("tmp")
	if err != nil {
		return err
	}
	if !exists {
		return nil
	}
	defer p.fs.closeIgnore(fd, "tmp", "tmp")
	names, err := p.listOrErr(fd, 2)
	if err != nil {
		return err
	}
	for _, name := range names {
		if verr := p.beginVisit(2); verr != nil {
			return verr
		}
		meta, ok, lerr := p.lstatOrErr(fd, "tmp", name)
		if lerr != nil {
			return lerr
		}
		if !ok {
			continue
		}
		p.scanned++
		if name == "db.lck" || !isTempName(name) {
			continue
		}
		rel := "tmp/" + name
		switch {
		case meta.symlink():
			p.tempItems = append(p.tempItems, prunePlanItem{relPath: rel, kind: planKindSymlink, category: planCategoryTemp, size: meta.size, meta: meta})
			p.summary.TempFiles++
		case meta.regular():
			item, perr := p.planRegularFile(fd, "tmp", name, rel, planCategoryTemp, meta)
			if perr != nil {
				return perr
			}
			p.tempItems = append(p.tempItems, item)
			p.summary.TempFiles++
			p.summary.TempBytes += meta.size
		case meta.dir():
			if !isPrivateDirMeta(meta) {
				continue
			}
			items, bytes, removable, derr := p.collectTempDir(fd, "tmp", name, rel, 2)
			if derr != nil {
				return derr
			}
			if !removable {
				continue
			}
			p.tempItems = append(p.tempItems, items...)
			p.tempItems = append(p.tempItems, prunePlanItem{relPath: rel, kind: planKindDir, category: planCategoryTemp, size: meta.size, meta: meta})
			p.summary.TempFiles++
			p.summary.TempBytes += bytes
		default:
			p.tempItems = append(p.tempItems, prunePlanItem{relPath: rel, kind: planKindOther, category: planCategoryTemp, size: meta.size, meta: meta})
			p.summary.TempFiles++
		}
	}
	return nil
}

// collectTempDir validates a recognized private temp directory. Only children
// whose basenames also match the temp pattern are removable; any db.lck or
// unknown/nonmatching child causes the whole directory to be preserved.
func (p *prunePlanner) collectTempDir(parentFD int, parentLabel, name, rel string, dirDepth int) ([]prunePlanItem, int64, bool, *Error) {
	fd, ok, oerr := p.openPlanDir(parentFD, parentLabel, name, rel, fileMeta{typ: syscall.S_IFDIR, perm: 0o700, uid: uint32(os.Geteuid())})
	if oerr != nil {
		return nil, 0, false, oerr
	}
	if !ok {
		return nil, 0, false, nil
	}
	defer p.fs.closeIgnore(fd, rel, rel)
	names, lerr := p.listOrErr(fd, dirDepth+1)
	if lerr != nil {
		return nil, 0, false, lerr
	}
	var items []prunePlanItem
	var bytes int64
	for _, child := range names {
		if verr := p.beginVisit(dirDepth + 1); verr != nil {
			return nil, 0, false, verr
		}
		meta, ok, e := p.lstatOrErr(fd, rel, child)
		if e != nil {
			return nil, 0, false, e
		}
		if !ok {
			continue
		}
		p.scanned++
		childRel := rel + "/" + child
		if child == "db.lck" || !isTempName(child) {
			return nil, 0, false, nil
		}
		switch {
		case meta.symlink():
			items = append(items, prunePlanItem{relPath: childRel, kind: planKindSymlink, category: planCategoryTemp, size: meta.size, meta: meta})
		case meta.regular():
			item, perr := p.planRegularFile(fd, rel, child, childRel, planCategoryTemp, meta)
			if perr != nil {
				return nil, 0, false, perr
			}
			items = append(items, item)
			bytes += meta.size
		case meta.dir():
			if !isPrivateDirMeta(meta) {
				return nil, 0, false, nil
			}
			childItems, childBytes, removable, derr := p.collectTempDir(fd, rel, child, childRel, dirDepth+1)
			if derr != nil {
				return nil, 0, false, derr
			}
			if !removable {
				return nil, 0, false, nil
			}
			items = append(items, childItems...)
			items = append(items, prunePlanItem{relPath: childRel, kind: planKindDir, category: planCategoryTemp, size: meta.size, meta: meta})
			bytes += childBytes
		default:
			items = append(items, prunePlanItem{relPath: childRel, kind: planKindOther, category: planCategoryTemp, size: meta.size, meta: meta})
		}
	}
	return items, bytes, true, nil
}

func (p *prunePlanner) scanQuarantine() *Error {
	fd, exists, err := p.openFixedTop("quarantine")
	if err != nil {
		return err
	}
	if !exists {
		return nil
	}
	defer p.fs.closeIgnore(fd, "quarantine", "quarantine")
	names, err := p.listOrErr(fd, 2)
	if err != nil {
		return err
	}
	for _, name := range names {
		if verr := p.beginVisit(2); verr != nil {
			return verr
		}
		meta, ok, lerr := p.lstatOrErr(fd, "quarantine", name)
		if lerr != nil {
			return lerr
		}
		if !ok {
			continue
		}
		p.scanned++
		if !isQuarantineName(name) {
			continue
		}
		rel := "quarantine/" + name
		switch {
		case meta.symlink():
			p.quarantineItems = append(p.quarantineItems, prunePlanItem{relPath: rel, kind: planKindSymlink, category: planCategoryQuarantine, size: meta.size, meta: meta})
			p.summary.QuarantineEntries++
		case meta.regular():
			item, perr := p.planRegularFile(fd, "quarantine", name, rel, planCategoryQuarantine, meta)
			if perr != nil {
				return perr
			}
			p.quarantineItems = append(p.quarantineItems, item)
			p.summary.QuarantineEntries++
			p.summary.QuarantineBytes += meta.size
		case meta.dir():
			if !isPrivateDirMeta(meta) {
				continue
			}
			items, bytes, removable, derr := p.collectQuarantineDir(fd, "quarantine", name, rel, 2)
			if derr != nil {
				return derr
			}
			if !removable {
				continue
			}
			p.quarantineItems = append(p.quarantineItems, items...)
			p.quarantineItems = append(p.quarantineItems, prunePlanItem{relPath: rel, kind: planKindDir, category: planCategoryQuarantine, size: meta.size, meta: meta})
			p.summary.QuarantineEntries++
			p.summary.QuarantineBytes += bytes
		default:
			p.quarantineItems = append(p.quarantineItems, prunePlanItem{relPath: rel, kind: planKindOther, category: planCategoryQuarantine, size: meta.size, meta: meta})
			p.summary.QuarantineEntries++
		}
	}
	return nil
}

// collectQuarantineDir validates a recognized private quarantine directory.
// Its payload entries (reason.json/item/etc.) are removable except a db.lck
// sentinel or an unsafe non-private nested directory, which preserve the
// containing entry untouched.
func (p *prunePlanner) collectQuarantineDir(parentFD int, parentLabel, name, rel string, dirDepth int) ([]prunePlanItem, int64, bool, *Error) {
	fd, ok, oerr := p.openPlanDir(parentFD, parentLabel, name, rel, fileMeta{typ: syscall.S_IFDIR, perm: 0o700, uid: uint32(os.Geteuid())})
	if oerr != nil {
		return nil, 0, false, oerr
	}
	if !ok {
		return nil, 0, false, nil
	}
	defer p.fs.closeIgnore(fd, rel, rel)
	names, lerr := p.listOrErr(fd, dirDepth+1)
	if lerr != nil {
		return nil, 0, false, lerr
	}
	var items []prunePlanItem
	var bytes int64
	for _, child := range names {
		if verr := p.beginVisit(dirDepth + 1); verr != nil {
			return nil, 0, false, verr
		}
		meta, ok, e := p.lstatOrErr(fd, rel, child)
		if e != nil {
			return nil, 0, false, e
		}
		if !ok {
			continue
		}
		p.scanned++
		childRel := rel + "/" + child
		if child == "db.lck" {
			return nil, 0, false, nil
		}
		switch {
		case meta.symlink():
			items = append(items, prunePlanItem{relPath: childRel, kind: planKindSymlink, category: planCategoryQuarantine, size: meta.size, meta: meta})
		case meta.regular():
			item, perr := p.planRegularFile(fd, rel, child, childRel, planCategoryQuarantine, meta)
			if perr != nil {
				return nil, 0, false, perr
			}
			items = append(items, item)
			bytes += meta.size
		case meta.dir():
			if !isPrivateDirMeta(meta) {
				return nil, 0, false, nil
			}
			childItems, childBytes, removable, derr := p.collectQuarantineDir(fd, rel, child, childRel, dirDepth+1)
			if derr != nil {
				return nil, 0, false, derr
			}
			if !removable {
				return nil, 0, false, nil
			}
			items = append(items, childItems...)
			items = append(items, prunePlanItem{relPath: childRel, kind: planKindDir, category: planCategoryQuarantine, size: meta.size, meta: meta})
			bytes += childBytes
		default:
			items = append(items, prunePlanItem{relPath: childRel, kind: planKindOther, category: planCategoryQuarantine, size: meta.size, meta: meta})
		}
	}
	return items, bytes, true, nil
}

func (p *prunePlanner) emptyOwnedDirectory(parentFD int, parentLabel, name, rel string, meta fileMeta) (bool, *Error) {
	if !isPrivateDirMeta(meta) {
		return false, nil
	}
	fd, err := p.fs.openAt(parentFD, parentLabel, name, dirOpenFlags, 0)
	if err != nil {
		if errors.Is(err, syscall.ENOENT) || isUnsafeDirError(err) {
			return false, nil
		}
		return false, newError(codeIOError, opPrune, "inspect_entry_dir", err)
	}
	defer p.fs.closeIgnore(fd, rel, rel)
	fm, ferr := p.fs.fstatFD(fd)
	if ferr != nil {
		return false, newError(codeIOError, opPrune, "stat_entry_dir", ferr)
	}
	if !isPrivateDirMeta(fm) || fm.dev != meta.dev || fm.ino != meta.ino {
		return false, nil
	}
	names, lerr := listDirNames(fd, 1)
	if lerr != nil {
		return false, newError(codeIOError, opPrune, "list_entry_dir", lerr)
	}
	return len(names) == 0, nil
}

func (p *prunePlanner) scanEntries() *Error {
	fd, exists, err := p.openFixedTop("entries")
	if err != nil {
		return err
	}
	if !exists {
		return nil
	}
	defer p.fs.closeIgnore(fd, "entries", "entries")
	names, err := p.listOrErr(fd, 2)
	if err != nil {
		return err
	}
	for _, name := range names {
		if verr := p.beginVisit(2); verr != nil {
			return verr
		}
		meta, ok, lerr := p.lstatOrErr(fd, "entries", name)
		if lerr != nil {
			return lerr
		}
		if !ok {
			continue
		}
		p.scanned++
		if name == cacheentry.KindAURRPC {
			if !isPrivateDirMeta(meta) {
				continue
			}
			rel := "entries/aur-rpc"
			aurFD, ok, oerr := p.openPlanDir(fd, "entries", name, rel, meta)
			if oerr != nil {
				return oerr
			}
			if !ok {
				continue
			}
			serr := p.scanAURRPC(aurFD)
			p.fs.closeIgnore(aurFD, rel, rel)
			if serr != nil {
				return serr
			}
			continue
		}
		if !strings.HasSuffix(name, ".json") {
			continue
		}
		rel := "entries/" + name
		if perr := p.handleEntryCandidate(fd, "entries", name, rel, meta, true, ""); perr != nil {
			return perr
		}
	}
	return nil
}

func (p *prunePlanner) scanAURRPC(dirFD int) *Error {
	names, err := p.listOrErr(dirFD, 3)
	if err != nil {
		return err
	}
	for _, name := range names {
		if verr := p.beginVisit(3); verr != nil {
			return verr
		}
		meta, ok, lerr := p.lstatOrErr(dirFD, "entries/aur-rpc", name)
		if lerr != nil {
			return lerr
		}
		if !ok {
			continue
		}
		p.scanned++
		key, recognized := isRecognizedNewEntryName(name)
		if !recognized {
			continue
		}
		rel := "entries/aur-rpc/" + name
		if perr := p.handleEntryCandidate(dirFD, "entries/aur-rpc", name, rel, meta, false, key); perr != nil {
			return perr
		}
	}
	return nil
}

func (p *prunePlanner) addCorruptRegular(rel string, meta fileMeta, digest string) {
	p.corruptItems = append(p.corruptItems, prunePlanItem{relPath: rel, kind: planKindFile, category: planCategoryCorrupt, size: meta.size, digest: digest, meta: meta})
	p.summary.CorruptEntries++
	p.summary.CorruptEntryBytes += meta.size
}

func (p *prunePlanner) addCorruptNonRegular(rel, kind string, meta fileMeta) {
	p.corruptItems = append(p.corruptItems, prunePlanItem{relPath: rel, kind: kind, category: planCategoryCorrupt, size: meta.size, meta: meta})
	p.summary.CorruptEntries++
}

func (p *prunePlanner) handleEntryCandidate(parentFD int, parentLabel, name, rel string, meta fileMeta, legacy bool, key string) *Error {
	if meta.symlink() {
		p.addCorruptNonRegular(rel, planKindSymlink, meta)
		return nil
	}
	if !meta.regular() {
		if meta.dir() {
			empty, eerr := p.emptyOwnedDirectory(parentFD, parentLabel, name, rel, meta)
			if eerr != nil {
				return eerr
			}
			if empty {
				p.addCorruptNonRegular(rel, planKindDir, meta)
			}
			return nil
		}
		p.addCorruptNonRegular(rel, planKindOther, meta)
		return nil
	}
	if !isStrictEntryMeta(meta) {
		// Unsafe regular metadata layout is preserved, never treated as corrupt.
		return nil
	}
	if meta.size > cacheentry.MaxEntryRecordBytes {
		item, perr := p.planRegularFile(parentFD, parentLabel, name, rel, planCategoryCorrupt, meta)
		if perr != nil {
			return perr
		}
		p.corruptItems = append(p.corruptItems, item)
		p.summary.CorruptEntries++
		p.summary.CorruptEntryBytes += meta.size
		return nil
	}
	if meta.size > p.budget.remaining() {
		return p.incomplete("read_limit", nil)
	}
	fd, oerr := p.fs.openAt(parentFD, parentLabel, name, fileROFlags, 0)
	if oerr != nil {
		if errors.Is(oerr, syscall.ENOENT) || isUnsafeDirError(oerr) {
			return nil
		}
		return newError(codeIOError, opPrune, "read_entry", oerr)
	}
	fm, ferr := p.fs.fstatFD(fd)
	if ferr != nil {
		p.fs.closeIgnore(fd, parentLabel, name)
		return newError(codeIOError, opPrune, "stat_entry", ferr)
	}
	if !isStrictEntryMeta(fm) || fm.dev != meta.dev || fm.ino != meta.ino || fm.size != meta.size {
		p.fs.closeIgnore(fd, parentLabel, name)
		return nil
	}
	data, rerr := readFDExact(p.fs, fd, meta.size, &p.budget, p.ctx)
	cerr := p.fs.close(fd, parentLabel, name)
	if rerr != nil {
		if ce, ok := rerr.(*Error); ok {
			return ce
		}
		if errors.Is(rerr, errIncompleteLimit) {
			return p.incomplete("read_limit", nil)
		}
		if errors.Is(rerr, errReadTooLarge) {
			item, perr := p.planRegularFile(parentFD, parentLabel, name, rel, planCategoryCorrupt, meta)
			if perr != nil {
				return perr
			}
			p.corruptItems = append(p.corruptItems, item)
			p.summary.CorruptEntries++
			p.summary.CorruptEntryBytes += meta.size
			return nil
		}
		return newError(codeIOError, opPrune, "read_entry", rerr)
	}
	if cerr != nil {
		return newError(codeIOError, opPrune, "close_entry", cerr)
	}
	if int64(len(data)) != meta.size {
		item, perr := p.planRegularFile(parentFD, parentLabel, name, rel, planCategoryCorrupt, meta)
		if perr != nil {
			return perr
		}
		p.corruptItems = append(p.corruptItems, item)
		p.summary.CorruptEntries++
		p.summary.CorruptEntryBytes += meta.size
		return nil
	}
	recordDigest := sha256Hex(data)
	if legacy {
		le, perr := cacheentry.ParseLegacyEntry(data)
		if perr != nil {
			p.addCorruptRegular(rel, meta, recordDigest)
			return nil
		}
		state, blobSize, lerr := lookupCanonicalBlob(p.fs, p.rootFD, le.Digest, opPrune)
		if lerr != nil {
			return lerr
		}
		if state == blobUnsafe {
			// A valid entry whose referenced canonical blob has an unsafe static
			// layout is preserved together with the blob; prune only removes
			// allowlisted corrupt metadata (missing blob or size mismatch).
			return nil
		}
		if state != blobSafe || blobSize != le.Size {
			p.addCorruptRegular(rel, meta, recordDigest)
			return nil
		}
		p.validReferenced[le.Digest] = true
		p.legacyReferenced[le.Digest] = true
		return nil
	}
	e, perr := cacheentry.ParseNewEntry(data, cacheentry.KindAURRPC, key)
	if perr != nil {
		p.addCorruptRegular(rel, meta, recordDigest)
		return nil
	}
	state, blobSize, lerr := lookupCanonicalBlob(p.fs, p.rootFD, e.Digest, opPrune)
	if lerr != nil {
		return lerr
	}
	if state == blobUnsafe {
		// Preserve the valid entry and unsafe static-layout blob.
		return nil
	}
	if state != blobSafe || blobSize != e.Size {
		p.addCorruptRegular(rel, meta, recordDigest)
		return nil
	}
	ok, unsafe, serr := p.snapshotValid(e.Digest, e.Size)
	if serr != nil {
		return serr
	}
	if unsafe {
		return nil
	}
	if !ok {
		p.addCorruptRegular(rel, meta, recordDigest)
		return nil
	}
	p.validReferenced[e.Digest] = true
	p.validAUREntries = append(p.validAUREntries, pruneValidAUREntry{
		rel:          rel,
		key:          key,
		digest:       e.Digest,
		blobSize:     blobSize,
		recordBytes:  meta.size,
		recordDigest: recordDigest,
		createdAt:    e.CreatedAt,
		fetchedAt:    e.FetchedAt,
		lastUsedAt:   e.LastUsedAt,
		meta:         meta,
	})
	return nil
}

func (p *prunePlanner) snapshotValid(digest string, size int64) (bool, bool, *Error) {
	if cached, ok := p.snapshotCache[digest]; ok && cached.checked {
		return cached.valid, cached.unsafe, nil
	}
	fd, fm, state, oerr := openCanonicalBlobFile(p.fs, p.rootFD, digest, opPrune)
	if oerr != nil {
		return false, false, oerr
	}
	if state != blobSafe {
		unsafe := state == blobUnsafe
		p.snapshotCache[digest] = snapshotCheckResult{checked: true, valid: false, unsafe: unsafe}
		return false, unsafe, nil
	}
	if fm.size != size {
		p.fs.closeIgnore(fd, "blobs/sha256/"+digest[:2], digest[2:])
		p.snapshotCache[digest] = snapshotCheckResult{checked: true, valid: false}
		return false, false, nil
	}
	if size > p.budget.remaining() {
		p.fs.closeIgnore(fd, "blobs/sha256/"+digest[:2], digest[2:])
		return false, false, p.incomplete("read_limit", nil)
	}
	data, rerr := readFDExact(p.fs, fd, size, &p.budget, p.ctx)
	cerr := p.fs.close(fd, "blobs/sha256/"+digest[:2], digest[2:])
	if rerr != nil {
		if ce, ok := rerr.(*Error); ok {
			return false, false, ce
		}
		if errors.Is(rerr, errIncompleteLimit) {
			return false, false, p.incomplete("read_limit", nil)
		}
		if errors.Is(rerr, errReadTooLarge) {
			p.snapshotCache[digest] = snapshotCheckResult{checked: true, valid: false}
			return false, false, nil
		}
		return false, false, newError(codeIOError, opPrune, "read_snapshot", rerr)
	}
	if cerr != nil {
		return false, false, newError(codeIOError, opPrune, "close_snapshot", cerr)
	}
	valid := int64(len(data)) == size
	if valid {
		if _, derr := aurcache.DecodeSnapshotAny(data); derr != nil {
			valid = false
		}
	}
	p.snapshotCache[digest] = snapshotCheckResult{checked: true, valid: valid}
	return valid, false, nil
}

func (p *prunePlanner) planOrphans() {
	for _, cand := range p.blobCandidates {
		if p.validReferenced[cand.digest] {
			continue
		}
		if p.refs[cand.digest] {
			if !p.protectedCounted[cand.digest] {
				p.protectedCounted[cand.digest] = true
				p.summary.ProtectedBlobs++
			}
			continue
		}
		p.orphanItems = append(p.orphanItems, prunePlanItem{
			relPath:  cand.rel,
			kind:     planKindFile,
			category: planCategoryOrphan,
			size:     cand.size,
			digest:   cand.digest,
			meta:     cand.meta,
		})
		p.summary.OrphanBlobs++
		p.summary.OrphanBlobBytes += cand.size
	}
}

func (p *prunePlanner) planLRU() *Error {
	entries := p.validAUREntries
	uniqueBlob := make(map[string]int64)
	refCount := make(map[string]int)
	var classBytes int64
	for _, e := range entries {
		classBytes += e.recordBytes
		if _, ok := uniqueBlob[e.digest]; !ok {
			uniqueBlob[e.digest] = e.blobSize
		}
		refCount[e.digest]++
	}
	for _, sz := range uniqueBlob {
		classBytes += sz
	}
	evicted := make(map[string]bool)
	if classBytes > cacheentry.MetadataClassCapBytes {
		order := append([]pruneValidAUREntry(nil), entries...)
		sort.Slice(order, func(i, j int) bool {
			a, b := order[i], order[j]
			if !a.lastUsedAt.Equal(b.lastUsedAt) {
				return a.lastUsedAt.Before(b.lastUsedAt)
			}
			if !a.fetchedAt.Equal(b.fetchedAt) {
				return a.fetchedAt.Before(b.fetchedAt)
			}
			return a.key < b.key
		})
		for _, e := range order {
			if classBytes <= cacheentry.MetadataClassCapBytes {
				break
			}
			if evicted[e.rel] {
				continue
			}
			evicted[e.rel] = true
			p.evictEntryItems = append(p.evictEntryItems, prunePlanItem{
				relPath:  e.rel,
				kind:     planKindFile,
				category: planCategoryEvictEntry,
				size:     e.recordBytes,
				digest:   e.recordDigest,
				meta:     e.meta,
			})
			p.summary.EvictedAUREntries++
			p.summary.EvictedAUREntryBytes += e.recordBytes
			classBytes -= e.recordBytes
			refCount[e.digest]--
			if refCount[e.digest] == 0 {
				classBytes -= uniqueBlob[e.digest]
				if !p.legacyReferenced[e.digest] {
					if p.refs[e.digest] {
						if !p.protectedCounted[e.digest] {
							p.protectedCounted[e.digest] = true
							p.summary.ProtectedBlobs++
						}
					} else {
						p.evictBlobItems = append(p.evictBlobItems, prunePlanItem{
							relPath:  canonicalBlobRel(e.digest),
							kind:     planKindFile,
							category: planCategoryEvictBlob,
							size:     uniqueBlob[e.digest],
							digest:   e.digest,
							meta:     p.blobMeta[e.digest],
						})
						p.summary.EvictedAURBlobBytes += uniqueBlob[e.digest]
					}
				}
			}
		}
	}
	if classBytes > cacheentry.MetadataClassCapBytes {
		return &Error{Code: codeCacheLimit, Operation: opPrune, Reason: "cap_unsatisfiable"}
	}
	remUnique := make(map[string]int64)
	var remBytes int64
	var remaining int64
	for _, e := range entries {
		if evicted[e.rel] {
			continue
		}
		remaining++
		remBytes += e.recordBytes
		if _, ok := remUnique[e.digest]; !ok {
			remUnique[e.digest] = uniqueBlob[e.digest]
		}
	}
	for _, sz := range remUnique {
		remBytes += sz
	}
	p.summary.RemainingAUREntries = remaining
	p.summary.RemainingAURBytes = remBytes
	p.summary.RemainingAUROverCap = remBytes > cacheentry.MetadataClassCapBytes
	return nil
}

func (p *prunePlanner) allPlanItems() []prunePlanItem {
	total := len(p.tempItems) + len(p.quarantineItems) + len(p.corruptItems) +
		len(p.orphanItems) + len(p.evictEntryItems) + len(p.evictBlobItems)
	out := make([]prunePlanItem, 0, total)
	out = append(out, p.tempItems...)
	out = append(out, p.quarantineItems...)
	out = append(out, p.corruptItems...)
	out = append(out, p.orphanItems...)
	out = append(out, p.evictEntryItems...)
	out = append(out, p.evictBlobItems...)
	return out
}

// buildPrunePlan computes the deterministic preview/execution plan under a
// held cache maintenance lock. It is strictly read-only.
func buildPrunePlan(ctx context.Context, rootFD int, stateRefs map[string]bool, lim resolvedLimits) (planRegularResult, *Error) {
	p := &prunePlanner{
		ctx:              ctx,
		fs:               lim.fs,
		rootFD:           rootFD,
		lim:              lim,
		refs:             stateRefs,
		budget:           readBudget{max: lim.maxReadBytes},
		validReferenced:  make(map[string]bool),
		legacyReferenced: make(map[string]bool),
		snapshotCache:    make(map[string]snapshotCheckResult),
		protectedCounted: make(map[string]bool),
		blobMeta:         make(map[string]fileMeta),
	}
	if err := validateFixedCacheLayout(p.fs, rootFD, opPrune); err != nil {
		return planRegularResult{}, err
	}
	if err := p.scanBlobsTree(); err != nil {
		return planRegularResult{}, err
	}
	if err := p.scanTmp(); err != nil {
		return planRegularResult{}, err
	}
	if err := p.scanQuarantine(); err != nil {
		return planRegularResult{}, err
	}
	if err := p.scanEntries(); err != nil {
		return planRegularResult{}, err
	}
	p.planOrphans()
	if err := p.planLRU(); err != nil {
		return planRegularResult{}, err
	}
	return planRegularResult{summary: p.summary, items: p.allPlanItems()}, nil
}

// ---------------------------------------------------------------------------
// State reference snapshot mapping
// ---------------------------------------------------------------------------

func cacherefsLimitsFrom(lim resolvedLimits) cacherefs.Limits {
	return cacherefs.Limits{
		MaxScanEntries: lim.maxScanEntries,
		MaxScanDepth:   lim.maxScanDepth,
		MaxReadBytes:   lim.maxReadBytes,
	}
}

func stateRefsFor(ctx context.Context, stateRoot string, now time.Time, lim resolvedLimits) (map[string]bool, *Error) {
	refs, err := cacherefs.SnapshotUnderExistingStateLock(ctx, stateRoot, now, cacherefsLimitsFrom(lim))
	if err != nil {
		return nil, mapStateSnapshotError(err, lim)
	}
	out := make(map[string]bool, len(refs.Digests))
	for d := range refs.Digests {
		out[d] = true
	}
	return out, nil
}

func mapStateSnapshotError(err error, lim resolvedLimits) *Error {
	var ce *cacherefs.Error
	if errors.As(err, &ce) {
		switch ce.Reason {
		case "scan_limit", "read_limit", "depth_limit":
			if ce.Code == codeStateCorrupt {
				out := pruneIncompleteError(ce.ScannedEntries, lim, ce.Reason, err)
				if ce.ScanLimit > 0 {
					out.ScanLimit = ce.ScanLimit
				}
				if ce.ReadLimit > 0 {
					out.ReadLimit = ce.ReadLimit
				}
				return out
			}
		}
		switch ce.Code {
		case codeStateCorrupt, codeEnvironmentPermission, codeEnvironmentLockBusy,
			codeEnvironmentStateUnav, codeCancelled, codeIOError:
			return &Error{Code: ce.Code, Operation: opPrune, Reason: boundedToken(ce.Reason, 64), Err: err}
		default:
			return newError(codeIOError, opPrune, "state_snapshot", err)
		}
	}
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return newError(codeCancelled, opPrune, "context_cancelled", err)
	}
	return newError(codeIOError, opPrune, "state_snapshot", err)
}

// ---------------------------------------------------------------------------
// PreviewPrune
// ---------------------------------------------------------------------------

// PreviewPrune computes a zero-write deterministic prune preview. An absent
// cache root returns exists=false with zero summary without reading state or
// creating any lock/directory. It never creates cache/state locks or files.
func PreviewPrune(ctx context.Context, cacheRoot, stateRoot string, now time.Time, limits Limits) (*PrunePreview, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	lim := resolveLimits(limits)
	if cerr := wrapContextErr(ctx, opPrune); cerr != nil {
		return nil, cerr
	}
	rootFD, exists, oerr := openRootDir(cacheRoot)
	if oerr != nil {
		return nil, withOp(oerr, opPrune)
	}
	if !exists {
		return &PrunePreview{Exists: false}, nil
	}
	defer syscall.Close(rootFD)

	lk, lerr := acquireExistingCacheLock(ctx, cacheRoot, opPrune)
	if lerr != nil {
		return nil, lerr
	}
	if pre := validateFixedCacheLayout(lim.fs, rootFD, opPrune); pre != nil {
		return nil, releaseLock(lk, opPrune, pre)
	}
	refs, serr := stateRefsFor(ctx, stateRoot, now, lim)
	if serr != nil {
		return nil, releaseLock(lk, opPrune, serr)
	}
	if cerr := wrapContextErr(ctx, opPrune); cerr != nil {
		return nil, releaseLock(lk, opPrune, cerr)
	}
	plan, perr := buildPrunePlan(ctx, rootFD, refs, lim)
	if perr != nil {
		return nil, releaseLock(lk, opPrune, perr)
	}
	if relErr := releaseLock(lk, opPrune, nil); relErr != nil {
		return nil, relErr
	}
	return &PrunePreview{Exists: true, Summary: plan.summary, plan: plan.items}, nil
}

// ---------------------------------------------------------------------------
// Prune (real confirmed execution)
// ---------------------------------------------------------------------------

func samePlanTarget(a, b prunePlanItem) bool {
	if a.kind != b.kind || a.category != b.category || a.size != b.size || a.digest != b.digest {
		return false
	}
	return a.meta.typ == b.meta.typ && a.meta.perm == b.meta.perm &&
		a.meta.size == b.meta.size && a.meta.uid == b.meta.uid &&
		a.meta.nlink == b.meta.nlink && a.meta.dev == b.meta.dev &&
		a.meta.ino == b.meta.ino
}

func planMatches(confirmed, actual []prunePlanItem) bool {
	byPath := make(map[string]prunePlanItem, len(confirmed))
	for _, it := range confirmed {
		if _, dup := byPath[it.relPath]; dup {
			return false
		}
		byPath[it.relPath] = it
	}
	seen := make(map[string]bool, len(actual))
	for _, it := range actual {
		if seen[it.relPath] {
			return false
		}
		seen[it.relPath] = true
		c, ok := byPath[it.relPath]
		if !ok {
			return false
		}
		if !samePlanTarget(c, it) {
			return false
		}
	}
	return true
}

func planItemIsBlob(it prunePlanItem) bool {
	return it.category == planCategoryOrphan || it.category == planCategoryEvictBlob
}

func planItemAllowed(it prunePlanItem, parts []string) bool {
	for _, part := range parts {
		if part == "" || part == "." || part == ".." {
			return false
		}
	}
	switch it.category {
	case planCategoryTemp:
		if len(parts) < 2 || parts[0] != "tmp" {
			return false
		}
		for _, part := range parts[1:] {
			if !isTempName(part) {
				return false
			}
		}
		return true
	case planCategoryQuarantine:
		if len(parts) < 2 || parts[0] != "quarantine" || !isQuarantineName(parts[1]) {
			return false
		}
		for _, part := range parts[2:] {
			if part == "db.lck" {
				return false
			}
		}
		return true
	case planCategoryCorrupt:
		if len(parts) == 2 && parts[0] == "entries" {
			return strings.HasSuffix(parts[1], ".json")
		}
		if len(parts) == 3 && parts[0] == "entries" && parts[1] == "aur-rpc" {
			_, ok := isRecognizedNewEntryName(parts[2])
			return ok
		}
		return false
	case planCategoryOrphan, planCategoryEvictBlob:
		if len(parts) != 4 || parts[0] != "blobs" || parts[1] != "sha256" {
			return false
		}
		if !validLowerHexString(parts[2], 2) || !validLowerHexString(parts[3], 62) {
			return false
		}
		return it.kind == planKindFile && it.digest == parts[2]+parts[3]
	case planCategoryEvictEntry:
		if len(parts) != 3 || parts[0] != "entries" || parts[1] != "aur-rpc" {
			return false
		}
		_, ok := isRecognizedNewEntryName(parts[2])
		return ok
	default:
		return false
	}
}

const (
	leafValid = iota
	leafVanished
	leafChanged
)

func sameLeafMeta(a, b fileMeta) bool {
	return a.typ == b.typ && a.perm == b.perm && a.size == b.size &&
		a.uid == b.uid && a.nlink == b.nlink && a.dev == b.dev && a.ino == b.ino
}

// revalidatePlanLeaf verifies the current leaf fd-relative without following
// symlinks against the planned identity before any unlink.
func revalidatePlanLeaf(fs *fsRunner, parentFD int, parentLabel, base string, it prunePlanItem, meta fileMeta, ctx context.Context) (int, *Error) {
	switch it.kind {
	case planKindFile:
		if planItemIsBlob(it) {
			if !meta.regular() {
				return leafChanged, nil
			}
			if !isStrictBlobMeta(meta) {
				return leafChanged, newError(codeEnvironmentPermission, opPrune, "unsafe_layout", nil)
			}
			if meta.dev != it.meta.dev || meta.ino != it.meta.ino || meta.size != it.size {
				return leafChanged, nil
			}
			fd, err := fs.openAt(parentFD, parentLabel, base, fileROFlags, 0)
			if err != nil {
				if errors.Is(err, syscall.ENOENT) {
					return leafVanished, nil
				}
				if isUnsafeDirError(err) {
					return leafChanged, nil
				}
				return leafValid, newError(codeIOError, opPrune, "delete_verify", err)
			}
			fm, ferr := fs.fstatFD(fd)
			if ferr != nil {
				fs.closeIgnore(fd, parentLabel, base)
				return leafValid, newError(codeIOError, opPrune, "delete_verify", ferr)
			}
			cerr := fs.close(fd, parentLabel, base)
			if !fm.regular() {
				return leafChanged, nil
			}
			if !isStrictBlobMeta(fm) {
				return leafChanged, newError(codeEnvironmentPermission, opPrune, "unsafe_layout", nil)
			}
			if cerr != nil {
				return leafValid, newError(codeIOError, opPrune, "delete_verify", cerr)
			}
			if fm.dev != it.meta.dev || fm.ino != it.meta.ino || fm.size != it.size {
				return leafChanged, nil
			}
			return leafValid, nil
		}
		if !meta.regular() {
			return leafChanged, nil
		}
		if !sameLeafMeta(meta, it.meta) {
			return leafChanged, nil
		}
		fd, err := fs.openAt(parentFD, parentLabel, base, fileROFlags, 0)
		if err != nil {
			if errors.Is(err, syscall.ENOENT) {
				return leafVanished, nil
			}
			if isUnsafeDirError(err) {
				return leafChanged, nil
			}
			return leafValid, newError(codeIOError, opPrune, "delete_verify", err)
		}
		fm, ferr := fs.fstatFD(fd)
		if ferr != nil {
			fs.closeIgnore(fd, parentLabel, base)
			return leafValid, newError(codeIOError, opPrune, "delete_verify", ferr)
		}
		if !fm.regular() || !sameLeafMeta(fm, it.meta) {
			fs.closeIgnore(fd, parentLabel, base)
			return leafChanged, nil
		}
		budget := readBudget{max: it.size}
		digest, _, total, herr := hashFD(fs, fd, it.size, false, &budget, ctx)
		cerr := fs.close(fd, parentLabel, base)
		if herr != nil {
			if ce, ok := herr.(*Error); ok && ce.Code == codeCancelled {
				return leafValid, ce
			}
			if errors.Is(herr, errIncompleteLimit) {
				return leafChanged, nil
			}
			return leafValid, newError(codeIOError, opPrune, "delete_verify", herr)
		}
		if cerr != nil {
			return leafValid, newError(codeIOError, opPrune, "delete_verify", cerr)
		}
		if total != it.size || digest != it.digest {
			return leafChanged, nil
		}
		return leafValid, nil
	case planKindSymlink:
		if !meta.symlink() {
			return leafChanged, nil
		}
		if !sameLeafMeta(meta, it.meta) {
			return leafChanged, nil
		}
		return leafValid, nil
	case planKindDir:
		if !meta.dir() {
			return leafChanged, nil
		}
		if !isPrivateDirMeta(meta) {
			return leafChanged, newError(codeEnvironmentPermission, opPrune, "unsafe_layout", nil)
		}
		if meta.dev != it.meta.dev || meta.ino != it.meta.ino ||
			meta.perm != it.meta.perm || meta.uid != it.meta.uid {
			return leafChanged, nil
		}
		return leafValid, nil
	case planKindOther:
		if meta.regular() || meta.dir() || meta.symlink() {
			return leafChanged, nil
		}
		if !sameLeafMeta(meta, it.meta) {
			return leafChanged, nil
		}
		return leafValid, nil
	default:
		return leafValid, newError(codeEnvironmentPermission, opPrune, "unsafe_layout", nil)
	}
}

func subtractSkippedItem(summary *PruneSummary, it prunePlanItem) {
	parts := strings.Split(it.relPath, "/")
	topLevel := len(parts) == 2
	switch it.category {
	case planCategoryTemp:
		if topLevel {
			summary.TempFiles--
		}
		if it.kind == planKindFile {
			summary.TempBytes -= it.size
		}
	case planCategoryQuarantine:
		if topLevel {
			summary.QuarantineEntries--
		}
		if it.kind == planKindFile {
			summary.QuarantineBytes -= it.size
		}
	case planCategoryCorrupt:
		summary.CorruptEntries--
		if it.kind == planKindFile {
			summary.CorruptEntryBytes -= it.size
		}
	case planCategoryOrphan:
		summary.OrphanBlobs--
		summary.OrphanBlobBytes -= it.size
	case planCategoryEvictEntry:
		summary.EvictedAUREntries--
		summary.EvictedAUREntryBytes -= it.size
	case planCategoryEvictBlob:
		summary.EvictedAURBlobBytes -= it.size
	}
}

// inspectConfirmedUnplanned inspects a confirmed preview item that is absent
// from the re-plan. It returns leafVanished when genuinely gone, leafValid when
// the same target still exists unchanged (for example because new state
// protection removed it from the plan), and leafChanged when the path now
// holds a different target.
func inspectConfirmedUnplanned(fs *fsRunner, rootFD int, it prunePlanItem, ctx context.Context) (int, *Error) {
	parts := strings.Split(it.relPath, "/")
	if len(parts) < 2 || !planItemAllowed(it, parts) {
		return leafChanged, nil
	}
	cur := rootFD
	var owned []int
	closeAll := func() {
		for i := len(owned) - 1; i >= 0; i-- {
			fs.closeIgnore(owned[i], ".", ".")
		}
	}
	defer closeAll()
	parentLabel := "."
	for i, comp := range parts[:len(parts)-1] {
		fd, err := fs.openAt(cur, parentLabel, comp, dirOpenFlags, 0)
		if err != nil {
			if errors.Is(err, syscall.ENOENT) {
				return leafVanished, nil
			}
			if isUnsafeDirError(err) {
				return leafValid, newError(codeEnvironmentPermission, opPrune, "unsafe_layout", err)
			}
			return leafValid, newError(codeIOError, opPrune, "inspect_path", err)
		}
		m, ferr := fs.fstatFD(fd)
		if ferr != nil {
			fs.closeIgnore(fd, parentLabel, comp)
			return leafValid, newError(codeIOError, opPrune, "inspect_path", ferr)
		}
		if !isPrivateDirMeta(m) {
			fs.closeIgnore(fd, parentLabel, comp)
			return leafValid, newError(codeEnvironmentPermission, opPrune, "unsafe_layout", nil)
		}
		owned = append(owned, fd)
		cur = fd
		parentLabel = strings.Join(parts[:i+1], "/")
	}
	meta, exists, lerr := fs.lstatAt(cur, parentLabel, parts[len(parts)-1])
	if lerr != nil {
		if isUnsafeDirError(lerr) {
			return leafValid, newError(codeEnvironmentPermission, opPrune, "unsafe_layout", lerr)
		}
		return leafValid, newError(codeIOError, opPrune, "inspect_path", lerr)
	}
	if !exists {
		return leafVanished, nil
	}
	return revalidatePlanLeaf(fs, cur, parentLabel, parts[len(parts)-1], it, meta, ctx)
}

// removePlanItem revalidates a planned target fd-relatively immediately before
// unlink and skips it if it vanished (ENOENT). Any changed/unconfirmed target
// aborts with plan_changed and any unsafe layout aborts with
// environment.permission without further deletion.
func removePlanItem(fs *fsRunner, rootFD int, it prunePlanItem, ctx context.Context) (bool, *Error) {
	parts := strings.Split(it.relPath, "/")
	if len(parts) < 2 || !planItemAllowed(it, parts) {
		return false, newError(codeEnvironmentPermission, opPrune, "unsafe_layout", nil)
	}
	cur := rootFD
	var owned []int
	closeAll := func() {
		for i := len(owned) - 1; i >= 0; i-- {
			fs.closeIgnore(owned[i], ".", ".")
		}
	}
	defer closeAll()
	parentLabel := "."
	for i, comp := range parts[:len(parts)-1] {
		if cerr := wrapContextErr(ctx, opPrune); cerr != nil {
			return false, cerr
		}
		fd, err := fs.openAt(cur, parentLabel, comp, dirOpenFlags, 0)
		if err != nil {
			if errors.Is(err, syscall.ENOENT) {
				return false, nil
			}
			if isUnsafeDirError(err) {
				return false, newError(codeEnvironmentPermission, opPrune, "unsafe_layout", err)
			}
			return false, newError(codeIOError, opPrune, "delete_path", err)
		}
		m, ferr := fs.fstatFD(fd)
		if ferr != nil {
			fs.closeIgnore(fd, parentLabel, comp)
			return false, newError(codeIOError, opPrune, "delete_path", ferr)
		}
		if !isPrivateDirMeta(m) {
			fs.closeIgnore(fd, parentLabel, comp)
			return false, newError(codeEnvironmentPermission, opPrune, "unsafe_layout", nil)
		}
		owned = append(owned, fd)
		cur = fd
		parentLabel = strings.Join(parts[:i+1], "/")
	}
	base := parts[len(parts)-1]
	if cerr := wrapContextErr(ctx, opPrune); cerr != nil {
		return false, cerr
	}
	meta, exists, lerr := fs.lstatAt(cur, parentLabel, base)
	if lerr != nil {
		if isUnsafeDirError(lerr) {
			return false, newError(codeEnvironmentPermission, opPrune, "unsafe_layout", lerr)
		}
		return false, newError(codeIOError, opPrune, "delete_path", lerr)
	}
	if !exists {
		return false, nil
	}
	state, verr := revalidatePlanLeaf(fs, cur, parentLabel, base, it, meta, ctx)
	if verr != nil {
		return false, verr
	}
	if state == leafVanished {
		return false, nil
	}
	if state == leafChanged {
		return false, &Error{Code: codeCancelled, Operation: opPrune, Reason: "plan_changed"}
	}
	flags := 0
	if it.kind == planKindDir {
		flags = atRemovedir
	}
	err := fs.unlinkAt(cur, parentLabel, base, flags)
	if err != nil {
		if errors.Is(err, syscall.ENOENT) {
			return false, nil
		}
		return false, newError(codeIOError, opPrune, "delete_failed", err)
	}
	if serr := fs.fsyncDir(cur, parentLabel); serr != nil {
		return true, newError(codeIOError, opPrune, "delete_sync", serr)
	}
	return true, nil
}

// Prune executes a confirmed prune under the exclusive cache maintenance
// lock. It creates only a missing cache .lock inside an existing private
// cache root, snapshots state refs read-only (never creating state locks),
// re-plans under the exclusive lock, aborts on any drift, and deletes only
// confirmed matching items dirfd-relatively with directory fsyncs.
func Prune(ctx context.Context, cacheRoot, stateRoot string, now time.Time, limits Limits, confirmed *PrunePreview) (PruneReport, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	lim := resolveLimits(limits)
	if cerr := wrapContextErr(ctx, opPrune); cerr != nil {
		return PruneReport{}, cerr
	}
	rootFD, exists, oerr := openRootDir(cacheRoot)
	if oerr != nil {
		return PruneReport{}, withOp(oerr, opPrune)
	}
	if !exists {
		return PruneReport{DryRun: false, Exists: false}, nil
	}
	if pre := validateFixedCacheLayout(lim.fs, rootFD, opPrune); pre != nil {
		syscall.Close(rootFD)
		return PruneReport{}, pre
	}
	syscall.Close(rootFD)
	if confirmed == nil {
		return PruneReport{}, &Error{Code: codeUsageInvalid, Operation: opPrune, Reason: "confirmation_required"}
	}

	clean, verr := validateRootPath(cacheRoot)
	if verr != nil {
		return PruneReport{}, verr
	}
	mgr, merr := locks.NewRoots(clean, clean)
	if merr != nil {
		return PruneReport{}, newError(codeEnvironmentStateUnav, opPrune, "invalid_cache_root", merr)
	}
	lk, aerr := mgr.AcquireInExistingRoot(mgr.GlobalMaintenancePath(), locks.Exclusive, locks.Options{
		Wait:    locks.DefaultShortWait,
		Purpose: opPrune,
	})
	if aerr != nil {
		if errors.Is(aerr, locks.ErrBusy) {
			return PruneReport{}, newError(codeEnvironmentLockBusy, opPrune, "maintenance_lock_busy", aerr)
		}
		return PruneReport{}, newError(codeEnvironmentPermission, opPrune, "unsafe_lock", aerr)
	}
	release := func(prior *Error) *Error {
		if rerr := lk.Release(); rerr != nil && prior == nil {
			prior = newError(codeIOError, opPrune, "lock_release", rerr)
		}
		return prior
	}
	if cerr := wrapContextErr(ctx, opPrune); cerr != nil {
		return PruneReport{}, release(cerr)
	}

	// Re-open the root after acquiring the exclusive lock and validate layout.
	rootFD, exists, oerr = openRootDir(cacheRoot)
	if oerr != nil {
		return PruneReport{}, release(withOp(oerr, opPrune))
	}
	if !exists {
		return PruneReport{DryRun: false, Exists: false}, release(nil)
	}
	defer syscall.Close(rootFD)
	if pre := validateFixedCacheLayout(lim.fs, rootFD, opPrune); pre != nil {
		return PruneReport{}, release(pre)
	}

	// Existing state.lock shared O_RDONLY only (never created); release before
	// any cache scanning/deletion (SnapshotUnderExistingStateLock does).
	refs, serr := stateRefsFor(ctx, stateRoot, now, lim)
	if serr != nil {
		return PruneReport{}, release(serr)
	}
	if cerr := wrapContextErr(ctx, opPrune); cerr != nil {
		return PruneReport{}, release(cerr)
	}

	plan, perr := buildPrunePlan(ctx, rootFD, refs, lim)
	if perr != nil {
		return PruneReport{}, release(perr)
	}
	if !confirmed.Exists {
		// A cache root that was absent in the confirmed preview has appeared.
		return PruneReport{}, release(&Error{Code: codeCancelled, Operation: opPrune, Reason: "plan_changed"})
	}
	if !planMatches(confirmed.plan, plan.items) {
		return PruneReport{}, release(&Error{Code: codeCancelled, Operation: opPrune, Reason: "plan_changed"})
	}
	replanned := make(map[string]bool, len(plan.items))
	for _, it := range plan.items {
		replanned[it.relPath] = true
	}
	for _, confirmedItem := range confirmed.plan {
		if replanned[confirmedItem.relPath] {
			continue
		}
		state, cerr := inspectConfirmedUnplanned(lim.fs, rootFD, confirmedItem, ctx)
		if cerr != nil {
			return PruneReport{}, release(cerr)
		}
		if state == leafChanged {
			return PruneReport{}, release(&Error{Code: codeCancelled, Operation: opPrune, Reason: "plan_changed"})
		}
	}
	if cerr := wrapContextErr(ctx, opPrune); cerr != nil {
		return PruneReport{}, release(cerr)
	}
	actual := plan.summary
	for _, it := range plan.items {
		if cerr := wrapContextErr(ctx, opPrune); cerr != nil {
			return PruneReport{}, release(cerr)
		}
		removed, derr := removePlanItem(lim.fs, rootFD, it, ctx)
		if derr != nil {
			return PruneReport{}, release(derr)
		}
		if !removed {
			subtractSkippedItem(&actual, it)
		}
	}
	if cerr := wrapContextErr(ctx, opPrune); cerr != nil {
		return PruneReport{}, release(cerr)
	}
	if rerr := release(nil); rerr != nil {
		return PruneReport{}, rerr
	}
	return PruneReport{DryRun: false, Exists: true, Summary: actual}, nil
}
