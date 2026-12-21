package logmanage

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"syscall"
)

const (
	privateDirPerm  = 0o700
	privateFilePerm = 0o600
	specialBits     = syscall.S_ISUID | syscall.S_ISGID | syscall.S_ISVTX
)

type entryMeta struct {
	mode  uint32
	size  int64
	uid   uint32
	gid   uint32
	nlink uint64
	dev   uint64
	ino   uint64
}

func metaFromStat(st *syscall.Stat_t) entryMeta {
	return entryMeta{
		mode:  st.Mode,
		size:  st.Size,
		uid:   st.Uid,
		gid:   st.Gid,
		nlink: uint64(st.Nlink),
		dev:   uint64(st.Dev),
		ino:   uint64(st.Ino),
	}
}

func (m entryMeta) regular() bool { return m.mode&syscall.S_IFMT == syscall.S_IFREG }
func (m entryMeta) dir() bool     { return m.mode&syscall.S_IFMT == syscall.S_IFDIR }

func (m entryMeta) privateFile(euid int) bool {
	if !m.regular() || int(m.uid) != euid {
		return false
	}
	if m.mode&0o777 != privateFilePerm || m.mode&specialBits != 0 {
		return false
	}
	return m.nlink == 1
}

func (m entryMeta) privateDir(euid int) bool {
	if !m.dir() || int(m.uid) != euid {
		return false
	}
	if m.mode&0o777 != privateDirPerm || m.mode&specialBits != 0 {
		return false
	}
	return true
}

// sameSnapshot compares identity/type/mode/owner/nlink/size snapshot fields.
func (m entryMeta) sameSnapshot(o entryMeta) bool {
	return m.dev == o.dev && m.ino == o.ino && m.mode == o.mode &&
		m.uid == o.uid && m.nlink == o.nlink && m.size == o.size
}

func statTFromInfo(fi os.FileInfo) (*syscall.Stat_t, bool) {
	if fi == nil {
		return nil, false
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok || st == nil {
		return nil, false
	}
	return st, true
}

// validateAncestors inspects every existing component from / to clean without
// following symlinks. Missing components with no unsafe existing prefix report
// absence. Any unsafe existing component or stat error returns
// environment.permission with logs_dir_unsafe.
func validateAncestors(ctx context.Context, fs *fsRunner, clean string, euid int, op string) (bool, entryMeta, *Error) {
	trimmed := strings.TrimPrefix(clean, string(filepath.Separator))
	paths := []string{string(filepath.Separator)}
	cur := string(filepath.Separator)
	if trimmed != "" {
		for _, part := range strings.Split(trimmed, string(filepath.Separator)) {
			if part == "" {
				continue
			}
			cur = filepath.Join(cur, part)
			paths = append(paths, cur)
		}
	}
	parent := filepath.Dir(clean)
	parentIsPscku := filepath.Base(parent) == "pscku"
	var final entryMeta
	for idx, p := range paths {
		if cerr := checkContext(ctx, op); cerr != nil {
			return false, entryMeta{}, cerr
		}
		fi, lerr := fs.lstat(p, "ancestor")
		if lerr != nil {
			if errors.Is(lerr, syscall.ENOENT) || errors.Is(lerr, os.ErrNotExist) {
				return false, entryMeta{}, nil
			}
			return false, entryMeta{}, newPermissionErr(op, reasonLogsDirUnsafe, lerr)
		}
		if fi == nil {
			return false, entryMeta{}, newPermissionErr(op, reasonLogsDirUnsafe, nil)
		}
		mode := fi.Mode()
		if mode&os.ModeSymlink != 0 || !mode.IsDir() {
			return false, entryMeta{}, newPermissionErr(op, reasonLogsDirUnsafe, nil)
		}
		isFinal := idx == len(paths)-1
		isParentPscku := parentIsPscku && p == parent && !isFinal
		if isFinal || isParentPscku {
			st, ok := statTFromInfo(fi)
			if !ok {
				return false, entryMeta{}, newPermissionErr(op, reasonLogsDirUnsafe, nil)
			}
			m := metaFromStat(st)
			if !m.privateDir(euid) {
				return false, entryMeta{}, newPermissionErr(op, reasonLogsDirUnsafe, nil)
			}
			if isFinal {
				final = m
			}
		} else {
			if mode.Perm()&0o022 != 0 && mode&os.ModeSticky == 0 {
				return false, entryMeta{}, newPermissionErr(op, reasonLogsDirUnsafe, nil)
			}
		}
	}
	return true, final, nil
}

type dirHandle struct {
	fd  int
	dev uint64
	ino uint64
}

func (d *dirHandle) identity() dirIdentity {
	if d == nil {
		return dirIdentity{}
	}
	return dirIdentity{dev: d.dev, ino: d.ino}
}

// openLogsDir validates the path/ancestors and opens an existing logs dir
// read-only with O_NOFOLLOW, fstat-verifying private 0700 metadata and the
// lstat identity.
func openLogsDir(ctx context.Context, fs *fsRunner, clean string, euid int, op string) (*dirHandle, bool, *Error) {
	exists, final, err := validateAncestors(ctx, fs, clean, euid, op)
	if err != nil {
		return nil, false, err
	}
	if !exists {
		return nil, false, nil
	}
	if cerr := checkContext(ctx, op); cerr != nil {
		return nil, false, cerr
	}
	fd, oerr := fs.openAt(atFDCWD, "logs", clean, "logs", dirOpenFlags, 0)
	if oerr != nil {
		if errors.Is(oerr, syscall.ENOENT) {
			exists2, _, err2 := validateAncestors(ctx, fs, clean, euid, op)
			if err2 != nil {
				return nil, false, err2
			}
			if !exists2 {
				return nil, false, nil
			}
		}
		return nil, false, newPermissionErr(op, reasonLogsDirUnsafe, oerr)
	}
	var st syscall.Stat_t
	if ferr := fs.fstat(fd, "logs", "logs", &st); ferr != nil {
		fs.closeIgnore(fd, "logs", "logs")
		return nil, false, newPermissionErr(op, reasonLogsDirUnsafe, ferr)
	}
	meta := metaFromStat(&st)
	if !meta.privateDir(euid) || meta.dev != final.dev || meta.ino != final.ino {
		fs.closeIgnore(fd, "logs", "logs")
		return nil, false, newPermissionErr(op, reasonLogsDirUnsafe, nil)
	}
	if cerr := checkContext(ctx, op); cerr != nil {
		fs.closeIgnore(fd, "logs", "logs")
		return nil, false, cerr
	}
	return &dirHandle{fd: fd, dev: meta.dev, ino: meta.ino}, true, nil
}

type entryKind int

const (
	entryUnknown entryKind = iota
	entryLog
	entryLock
)

type entryClass struct {
	kind     entryKind
	stream   Stream
	rotation bool
	idx      uint64
}

var canonicalRotationRe = regexp.MustCompile(`^[1-9][0-9]{0,17}$`)

func classifyEntry(name string) entryClass {
	switch name {
	case "pscku.log":
		return entryClass{kind: entryLog, stream: StreamOperational}
	case "pscku.log.lock":
		return entryClass{kind: entryLock, stream: StreamOperational}
	case "pscku-audit.log":
		return entryClass{kind: entryLog, stream: StreamAudit}
	case "pscku-audit.log.lock":
		return entryClass{kind: entryLock, stream: StreamAudit}
	}
	checkRotation := func(prefix string, stream Stream) (entryClass, bool) {
		if !strings.HasPrefix(name, prefix) {
			return entryClass{}, false
		}
		suffix := name[len(prefix):]
		if !canonicalRotationRe.MatchString(suffix) {
			return entryClass{}, false
		}
		idx, err := strconv.ParseUint(suffix, 10, 64)
		if err != nil {
			return entryClass{}, false
		}
		return entryClass{kind: entryLog, stream: stream, rotation: true, idx: idx}, true
	}
	if c, ok := checkRotation("pscku.log.", StreamOperational); ok {
		return c
	}
	if c, ok := checkRotation("pscku-audit.log.", StreamAudit); ok {
		return c
	}
	return entryClass{kind: entryUnknown}
}

func parseDirentNames(buf []byte) ([]string, error) {
	var names []string
	names, _, err := appendDirentNamesBounded(buf, names, 0, false)
	if err != nil {
		return nil, err
	}
	return names, nil
}

// appendDirentNamesBounded parses raw dirent records from buf into names,
// stopping as soon as one more named entry than maxNames would be examined.
// It processes at most the remaining limit+1 raw named entries and never
// inspects records after the overflow is observed. A maxNames <= 0 means
// unbounded.
func appendDirentNamesBounded(buf []byte, names []string, maxNames int, skipDots bool) ([]string, bool, error) {
	off := 0
	for off < len(buf) {
		if off+19 > len(buf) {
			return nil, false, errors.New("logmanage: short dirent")
		}
		reclen := int(binary.NativeEndian.Uint16(buf[off+16 : off+18]))
		if reclen < 19 || off+reclen > len(buf) {
			return nil, false, errors.New("logmanage: invalid dirent")
		}
		nameStart := off + 19
		nameEnd := off + reclen
		for i := nameStart; i < nameEnd; i++ {
			if buf[i] == 0 {
				nameEnd = i
				break
			}
		}
		if nameEnd > nameStart {
			name := string(buf[nameStart:nameEnd])
			if !skipDots || (name != "." && name != "..") {
				if maxNames > 0 && len(names) >= maxNames {
					return names, true, nil
				}
				names = append(names, name)
			}
		}
		off += reclen
	}
	return names, false, nil
}

// readDirNamesBounded streaming-enumerates at most maxScanNames examined
// entries; observing one more named entry reports truncated without reading
// further.
func readDirNamesBounded(ctx context.Context, fs *fsRunner, dirfd, maxScanNames int, op string) ([]string, bool, *Error) {
	if maxScanNames <= 0 {
		maxScanNames = MaxScanEntries
	}
	buf := make([]byte, 4096)
	names := make([]string, 0, 64)
	for {
		if cerr := checkContext(ctx, op); cerr != nil {
			return nil, false, cerr
		}
		n, rerr := fs.readDirent(dirfd, "logs", buf)
		if n > 0 {
			var perr error
			var truncated bool
			names, truncated, perr = appendDirentNamesBounded(buf[:n], names, maxScanNames, true)
			if perr != nil {
				return nil, false, newIOError(op, perr)
			}
			if truncated {
				sort.Strings(names)
				return names, true, nil
			}
		}
		if rerr != nil {
			if errors.Is(rerr, io.EOF) {
				break
			}
			if errors.Is(rerr, syscall.EINTR) {
				continue
			}
			return nil, false, newIOError(op, rerr)
		}
		if n == 0 {
			break
		}
	}
	sort.Strings(names)
	return names, false, nil
}

type entryCloseError struct{ err error }

func (e *entryCloseError) Error() string { return e.err.Error() }
func (e *entryCloseError) Unwrap() error { return e.err }

func classifyMetaError(op, permissionReason string, err error) *Error {
	var ce *entryCloseError
	if errors.As(err, &ce) {
		return classifyContentOpError(op, permissionReason, ce.err)
	}
	return newPermissionErr(op, permissionReason, err)
}

// classifyVanishedEntry maps an ENOENT observed on a recognized entry after
// dirent enumeration. Purge preflight drift is plan_changed; status/show
// report the race as an I/O failure for the exact operation.
func classifyVanishedEntry(op string) *Error {
	if op == opPurge {
		return newCancelledErr(opPurge, reasonPlanChanged)
	}
	return newIOError(op, syscall.ENOENT)
}

func statEntryAt(fs *fsRunner, dirfd int, name string) (entryMeta, bool, error) {
	fd, err := fs.openAt(dirfd, "logs", name, name, metaOpenFlags, 0)
	if err != nil {
		if errors.Is(err, syscall.ENOENT) {
			return entryMeta{}, false, nil
		}
		return entryMeta{}, false, err
	}
	var st syscall.Stat_t
	if ferr := fs.fstat(fd, "logs", name, &st); ferr != nil {
		fs.closeIgnore(fd, "logs", name)
		return entryMeta{}, false, ferr
	}
	if cerr := fs.close(fd, "logs", name); cerr != nil {
		return entryMeta{}, false, &entryCloseError{err: cerr}
	}
	return metaFromStat(&st), true, nil
}

type scannedLog struct {
	stream   Stream
	name     string
	rotation bool
	idx      uint64
	meta     entryMeta
}

type scanData struct {
	logs    []scannedLog
	locks   [2]lockSnapshot
	unknown int
}

func streamIndex(s Stream) int {
	if s == StreamAudit {
		return 1
	}
	return 0
}

func collectEntries(ctx context.Context, fs *fsRunner, dirfd int, names []string, euid int, op string) (*scanData, *Error) {
	data := &scanData{logs: make([]scannedLog, 0, 8)}
	for _, name := range names {
		if cerr := checkContext(ctx, op); cerr != nil {
			return nil, cerr
		}
		class := classifyEntry(name)
		switch class.kind {
		case entryUnknown:
			data.unknown++
		case entryLock:
			meta, exists, err := statEntryAt(fs, dirfd, name)
			if err != nil {
				return nil, classifyMetaError(op, reasonLockUnsafe, err)
			}
			if !exists {
				return nil, classifyVanishedEntry(op)
			}
			if !meta.privateFile(euid) {
				return nil, newPermissionErr(op, reasonLockUnsafe, nil)
			}
			data.locks[streamIndex(class.stream)] = lockSnapshot{exists: true, meta: meta}
		case entryLog:
			meta, exists, err := statEntryAt(fs, dirfd, name)
			if err != nil {
				return nil, classifyMetaError(op, reasonEntryUnsafe, err)
			}
			if !exists {
				return nil, classifyVanishedEntry(op)
			}
			if !meta.privateFile(euid) {
				return nil, newPermissionErr(op, reasonEntryUnsafe, nil)
			}
			data.logs = append(data.logs, scannedLog{
				stream:   class.stream,
				name:     name,
				rotation: class.rotation,
				idx:      class.idx,
				meta:     meta,
			})
		}
	}
	return data, nil
}

// orderLogs returns deterministic show/plan order: operational then audit,
// descending numeric rotations, then active base file last.
func orderLogs(logs []scannedLog) []scannedLog {
	out := make([]scannedLog, 0, len(logs))
	for _, stream := range []Stream{StreamOperational, StreamAudit} {
		var rots []scannedLog
		var active *scannedLog
		for i := range logs {
			if logs[i].stream != stream {
				continue
			}
			if logs[i].rotation {
				rots = append(rots, logs[i])
			} else {
				a := logs[i]
				active = &a
			}
		}
		sort.Slice(rots, func(i, j int) bool {
			if rots[i].idx != rots[j].idx {
				return rots[i].idx > rots[j].idx
			}
			return rots[i].name < rots[j].name
		})
		out = append(out, rots...)
		if active != nil {
			out = append(out, *active)
		}
	}
	return out
}
