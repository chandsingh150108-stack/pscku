package logging

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"

	"pscku/internal/paths"
)

const oPath = 0x200000 // Linux O_PATH; used for side-effect-free metadata inspection.

var canonicalRotationRe = regexp.MustCompile(`^[1-9][0-9]{0,17}$`)

var (
	errLogDirInvalid  = errors.New("logging: invalid log directory")
	errLogDirUnsafe   = errors.New("logging: insecure log directory")
	errLogDirPrepare  = errors.New("logging: prepare log directory failed")
	errLogScanLimit   = errors.New("logging: log directory entry limit exceeded")
	errLogScanFailed  = errors.New("logging: read log directory failed")
	errEntryUnsafe    = errors.New("logging: unsafe log entry")
	errEntryVanished  = errors.New("logging: log entry vanished")
	errLockFailed     = errors.New("logging: lock failed")
	errLockWait       = errors.New("logging: lock wait timed out")
	errSyncFailed     = errors.New("logging: sync log failed")
	errWriteFailed    = errors.New("logging: write log failed")
	errRotateFailed   = errors.New("logging: rotate log failed")
	errRetentionError = errors.New("logging: remove old rotated log failed")
)

type fileID struct {
	dev uint64
	ino uint64
}

type validatedDir struct {
	file *os.File
	id   fileID
}

func (d *validatedDir) close() {
	if d != nil && d.file != nil {
		_ = d.file.Close()
		d.file = nil
	}
}

type entryMeta struct {
	st      syscall.Stat_t
	id      fileID
	modTime time.Time
}

type rotationEntry struct {
	idx  uint64
	meta entryMeta
}

type streamScan struct {
	active    *entryMeta
	rotations map[string]rotationEntry
}

type lockHandle struct {
	fd int
	id fileID
}

func (h *lockHandle) release() {
	if h == nil || h.fd < 0 {
		return
	}
	_ = syscall.Flock(h.fd, syscall.LOCK_UN)
	_ = syscall.Close(h.fd)
	h.fd = -1
}

func cleanLogDir(dir string) (string, error) {
	if dir == "" {
		return "", errors.New("logging: empty log directory")
	}
	if !filepath.IsAbs(dir) {
		return "", errors.New("logging: log directory must be absolute")
	}
	clean, ok := paths.UsableAbsolutePath(dir)
	if !ok || clean == string(filepath.Separator) {
		return "", errLogDirInvalid
	}
	return clean, nil
}

func lstatRaw(path string) (syscall.Stat_t, error) {
	var st syscall.Stat_t
	for {
		err := syscall.Lstat(path, &st)
		if err == syscall.EINTR {
			continue
		}
		return st, err
	}
}

func fstatRaw(fd int, st *syscall.Stat_t) error {
	for {
		err := syscall.Fstat(fd, st)
		if err == syscall.EINTR {
			continue
		}
		return err
	}
}

func statIsDir(st *syscall.Stat_t) bool {
	return st.Mode&syscall.S_IFMT == syscall.S_IFDIR
}

func statIsRegular(st *syscall.Stat_t) bool {
	return st.Mode&syscall.S_IFMT == syscall.S_IFREG
}

func specialModeBits(mode uint32) bool {
	return mode&(syscall.S_ISUID|syscall.S_ISGID|syscall.S_ISVTX) != 0
}

func checkPrivateDirStat(st *syscall.Stat_t, uid int) error {
	if !statIsDir(st) || int(st.Uid) != uid {
		return errLogDirUnsafe
	}
	if st.Mode&0o777 != 0o700 || specialModeBits(st.Mode) {
		return errLogDirUnsafe
	}
	return nil
}

func checkPrivateFileStat(st *syscall.Stat_t, uid int) error {
	if !statIsRegular(st) || int(st.Uid) != uid {
		return errEntryUnsafe
	}
	if st.Mode&0o777 != 0o600 || specialModeBits(st.Mode) || st.Nlink != 1 {
		return errEntryUnsafe
	}
	return nil
}

// validateLogsDir validates the existing directory chain without following
// symlinks. Non-pscku ancestors may be ordinary directories but must not be
// group/world writable unless sticky. The immediate parent (state root) and
// the final logs directory must be private 0700 directories owned by uid with
// no special mode bits.
func validateLogsDir(dir string, uid int) (fileID, error) {
	clean, err := cleanLogDir(dir)
	if err != nil {
		return fileID{}, err
	}
	trimmed := strings.TrimPrefix(clean, string(filepath.Separator))
	parts := strings.Split(trimmed, string(filepath.Separator))
	n := len(parts)
	cur := string(filepath.Separator)
	var id fileID
	for i, part := range parts {
		cur = filepath.Join(cur, part)
		st, lerr := lstatRaw(cur)
		if lerr != nil {
			return fileID{}, errLogDirUnsafe
		}
		if !statIsDir(&st) {
			return fileID{}, errLogDirUnsafe
		}
		if i < n-1 {
			if st.Mode&0o022 != 0 && st.Mode&syscall.S_ISVTX == 0 {
				return fileID{}, errLogDirUnsafe
			}
		}
		if i == n-1 {
			id = fileID{dev: st.Dev, ino: st.Ino}
		}
	}
	if err := paths.CheckPrivateDirForUID(clean, uid); err != nil {
		return fileID{}, errLogDirUnsafe
	}
	parent := filepath.Dir(clean)
	if filepath.Base(parent) == paths.AppName {
		if err := paths.CheckPrivateDirForUID(parent, uid); err != nil {
			return fileID{}, errLogDirUnsafe
		}
	}
	return id, nil
}

func ensureLogsDir(dir string, uid int) error {
	clean, err := cleanLogDir(dir)
	if err != nil {
		return err
	}
	parent := filepath.Dir(clean)
	if filepath.Base(parent) == paths.AppName {
		if _, lerr := lstatRaw(parent); lerr == nil {
			if cerr := paths.CheckPrivateDirForUID(parent, uid); cerr != nil {
				return errLogDirUnsafe
			}
		} else if !errors.Is(lerr, syscall.ENOENT) {
			return errLogDirUnsafe
		}
	}
	if err := paths.EnsurePrivateDirForUID(clean, uid); err != nil {
		return errLogDirPrepare
	}
	if _, err := validateLogsDir(clean, uid); err != nil {
		return err
	}
	d, err := openValidatedDir(clean, uid)
	if err != nil {
		return err
	}
	d.close()
	return nil
}

func openValidatedDir(dir string, uid int) (*validatedDir, error) {
	clean, err := cleanLogDir(dir)
	if err != nil {
		return nil, err
	}
	id, err := validateLogsDir(clean, uid)
	if err != nil {
		return nil, err
	}
	fd, err := syscall.Open(clean, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if err != nil {
		return nil, errLogDirUnsafe
	}
	var st syscall.Stat_t
	if err := fstatRaw(fd, &st); err != nil {
		_ = syscall.Close(fd)
		return nil, errLogDirUnsafe
	}
	if err := checkPrivateDirStat(&st, uid); err != nil {
		_ = syscall.Close(fd)
		return nil, err
	}
	if st.Dev != id.dev || st.Ino != id.ino {
		_ = syscall.Close(fd)
		return nil, errLogDirUnsafe
	}
	f := os.NewFile(uintptr(fd), "")
	if f == nil {
		_ = syscall.Close(fd)
		return nil, errLogDirUnsafe
	}
	return &validatedDir{file: f, id: id}, nil
}

func revalidateValidatedDir(d *validatedDir, dir string, uid int) error {
	if d == nil || d.file == nil {
		return errLogDirUnsafe
	}
	fresh, err := openValidatedDir(dir, uid)
	if err != nil {
		return err
	}
	freshID := fresh.id
	fresh.close()
	if freshID != d.id {
		return errLogDirUnsafe
	}
	var st syscall.Stat_t
	if err := fstatRaw(int(d.file.Fd()), &st); err != nil {
		return errLogDirUnsafe
	}
	if err := checkPrivateDirStat(&st, uid); err != nil {
		return err
	}
	if st.Dev != d.id.dev || st.Ino != d.id.ino {
		return errLogDirUnsafe
	}
	return nil
}

func readDirNamesBounded(f *os.File) ([]string, error) {
	names := make([]string, 0, 64)
	for {
		remaining := MaxScanEntries + 1 - len(names)
		if remaining <= 0 {
			return nil, errLogScanLimit
		}
		batch, err := f.Readdirnames(remaining)
		if len(batch) > 0 {
			names = append(names, batch...)
			if len(names) > MaxScanEntries {
				return nil, errLogScanLimit
			}
		}
		if err != nil {
			if errors.Is(err, io.EOF) {
				return names, nil
			}
			return nil, errLogScanFailed
		}
		if len(batch) == 0 {
			return names, nil
		}
	}
}

func preflightScan(dir string, uid int) error {
	pre, err := openValidatedDir(dir, uid)
	if err != nil {
		return err
	}
	defer pre.close()
	_, err = readDirNamesBounded(pre.file)
	return err
}

func statAt(dirfd int, name string) (syscall.Stat_t, bool, error) {
	fd, err := syscall.Openat(dirfd, name, oPath|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if err != nil {
		if errors.Is(err, syscall.ENOENT) {
			return syscall.Stat_t{}, false, nil
		}
		return syscall.Stat_t{}, false, errEntryUnsafe
	}
	var st syscall.Stat_t
	ferr := fstatRaw(fd, &st)
	_ = syscall.Close(fd)
	if ferr != nil {
		return syscall.Stat_t{}, false, errEntryUnsafe
	}
	return st, true, nil
}

func openContentAt(dirfd int, name string, flags int, mode uint32) (int, error) {
	full := flags | syscall.O_NOFOLLOW | syscall.O_CLOEXEC | syscall.O_NONBLOCK
	for {
		fd, err := syscall.Openat(dirfd, name, full, mode)
		if errors.Is(err, syscall.EINTR) {
			continue
		}
		return fd, err
	}
}

func fchmodRaw(fd int, mode uint32) error {
	for {
		err := syscall.Fchmod(fd, mode)
		if errors.Is(err, syscall.EINTR) {
			continue
		}
		return err
	}
}

func fsyncRaw(fd int) error {
	if err := syscall.Fsync(fd); err != nil {
		return errSyncFailed
	}
	return nil
}

func writeAllRaw(fd int, p []byte) error {
	for len(p) > 0 {
		n, err := syscall.Write(fd, p)
		if n > 0 {
			p = p[n:]
		}
		if err != nil {
			if errors.Is(err, syscall.EINTR) {
				continue
			}
			return errWriteFailed
		}
		if n <= 0 {
			return errWriteFailed
		}
	}
	return nil
}

func preadFullRaw(fd int, buf []byte, off int64) error {
	for len(buf) > 0 {
		n, err := syscall.Pread(fd, buf, off)
		if n > 0 {
			buf = buf[n:]
			off += int64(n)
		}
		if err != nil {
			if errors.Is(err, syscall.EINTR) {
				continue
			}
			return errEntryUnsafe
		}
		if n <= 0 {
			return errEntryUnsafe
		}
	}
	return nil
}

func acquireFlockBounded(fd int, wait time.Duration) error {
	if wait <= 0 || wait > MaxLockWait {
		wait = MaxLockWait
	}
	deadline := time.Now().Add(wait)
	for {
		err := syscall.Flock(fd, syscall.LOCK_EX|syscall.LOCK_NB)
		if err == nil {
			return nil
		}
		if errors.Is(err, syscall.EINTR) {
			if !time.Now().Before(deadline) {
				return errLockWait
			}
			continue
		}
		if errors.Is(err, syscall.EWOULDBLOCK) || errors.Is(err, syscall.EAGAIN) {
			remaining := time.Until(deadline)
			if remaining <= 0 {
				return errLockWait
			}
			sleep := remaining
			if sleep > 5*time.Millisecond {
				sleep = 5 * time.Millisecond
			}
			time.Sleep(sleep)
			continue
		}
		return errLockFailed
	}
}

func releaseLockFD(fd int) {
	if fd < 0 {
		return
	}
	_ = syscall.Flock(fd, syscall.LOCK_UN)
	_ = syscall.Close(fd)
}

func (s *streamSink) acquireLock(dir *validatedDir, uid int) (*lockHandle, error) {
	name := s.name + ".lock"
	dirfd := int(dir.file.Fd())
	fd := -1
	for attempt := 0; attempt < 4; attempt++ {
		st, exists, err := statAt(dirfd, name)
		if err != nil {
			return nil, err
		}
		if exists {
			if err := checkPrivateFileStat(&st, uid); err != nil {
				return nil, err
			}
			f, oerr := openContentAt(dirfd, name, syscall.O_RDWR, 0)
			if oerr != nil {
				if errors.Is(oerr, syscall.ENOENT) {
					continue
				}
				return nil, errLockFailed
			}
			var fst syscall.Stat_t
			if err := fstatRaw(f, &fst); err != nil {
				_ = syscall.Close(f)
				return nil, errLockFailed
			}
			if err := checkPrivateFileStat(&fst, uid); err != nil {
				_ = syscall.Close(f)
				return nil, err
			}
			if fst.Dev != st.Dev || fst.Ino != st.Ino {
				_ = syscall.Close(f)
				return nil, errLockFailed
			}
			fd = f
			break
		}
		f, oerr := openContentAt(dirfd, name, syscall.O_RDWR|syscall.O_CREAT|syscall.O_EXCL, 0600)
		if oerr != nil {
			if errors.Is(oerr, syscall.EEXIST) {
				continue
			}
			return nil, errLockFailed
		}
		// A newly created lock sidecar is persistent and must never be unlinked.
		if err := fchmodRaw(f, 0600); err != nil {
			_ = syscall.Close(f)
			return nil, errLockFailed
		}
		var fst syscall.Stat_t
		if err := fstatRaw(f, &fst); err != nil {
			_ = syscall.Close(f)
			return nil, errLockFailed
		}
		if err := checkPrivateFileStat(&fst, uid); err != nil {
			_ = syscall.Close(f)
			return nil, err
		}
		if err := fsyncRaw(dirfd); err != nil {
			_ = syscall.Close(f)
			return nil, err
		}
		fd = f
		break
	}
	if fd < 0 {
		return nil, errLockFailed
	}
	if err := acquireFlockBounded(fd, s.lockWait); err != nil {
		_ = syscall.Close(fd)
		return nil, err
	}
	var fst syscall.Stat_t
	if err := fstatRaw(fd, &fst); err != nil {
		releaseLockFD(fd)
		return nil, errLockFailed
	}
	if err := checkPrivateFileStat(&fst, uid); err != nil {
		releaseLockFD(fd)
		return nil, err
	}
	return &lockHandle{fd: fd, id: fileID{dev: fst.Dev, ino: fst.Ino}}, nil
}

func revalidateLock(h *lockHandle, uid int) error {
	if h == nil || h.fd < 0 {
		return errLockFailed
	}
	var st syscall.Stat_t
	if err := fstatRaw(h.fd, &st); err != nil {
		return errLockFailed
	}
	if err := checkPrivateFileStat(&st, uid); err != nil {
		return err
	}
	if st.Dev != h.id.dev || st.Ino != h.id.ino {
		return errLockFailed
	}
	return nil
}

func makeEntryMeta(st syscall.Stat_t) entryMeta {
	return entryMeta{
		st:      st,
		id:      fileID{dev: st.Dev, ino: st.Ino},
		modTime: time.Unix(st.Mtim.Sec, st.Mtim.Nsec),
	}
}

func (s *streamSink) scanLocked(main *validatedDir, uid int) (*streamScan, error) {
	scanDir, err := openValidatedDir(s.dir, uid)
	if err != nil {
		return nil, err
	}
	defer scanDir.close()
	if scanDir.id != main.id {
		return nil, errLogDirUnsafe
	}
	names, err := readDirNamesBounded(scanDir.file)
	if err != nil {
		return nil, err
	}
	dirfd := int(scanDir.file.Fd())
	scan := &streamScan{rotations: make(map[string]rotationEntry)}
	lockName := s.name + ".lock"
	prefix := s.name + "."
	for _, name := range names {
		switch {
		case name == s.name:
			st, exists, serr := statAt(dirfd, name)
			if serr != nil {
				return nil, serr
			}
			if !exists {
				return nil, errEntryUnsafe
			}
			if err := checkPrivateFileStat(&st, uid); err != nil {
				return nil, err
			}
			meta := makeEntryMeta(st)
			scan.active = &meta
		case name == lockName:
			st, exists, serr := statAt(dirfd, name)
			if serr != nil {
				return nil, serr
			}
			if !exists {
				return nil, errEntryUnsafe
			}
			if err := checkPrivateFileStat(&st, uid); err != nil {
				return nil, err
			}
		case strings.HasPrefix(name, prefix):
			suffix := strings.TrimPrefix(name, prefix)
			if !canonicalRotationRe.MatchString(suffix) {
				continue
			}
			idx, perr := strconv.ParseUint(suffix, 10, 64)
			if perr != nil {
				continue
			}
			st, exists, serr := statAt(dirfd, name)
			if serr != nil {
				return nil, serr
			}
			if !exists {
				return nil, errEntryUnsafe
			}
			if err := checkPrivateFileStat(&st, uid); err != nil {
				return nil, err
			}
			scan.rotations[name] = rotationEntry{idx: idx, meta: makeEntryMeta(st)}
		default:
			// Unknown/noncanonical entries are ignored and never opened or
			// validated as rotations.
		}
	}
	return scan, nil
}

func validateEntryIdentity(dirfd int, name string, uid int, want fileID) error {
	st, exists, err := statAt(dirfd, name)
	if err != nil {
		return err
	}
	if !exists {
		return errEntryUnsafe
	}
	if err := checkPrivateFileStat(&st, uid); err != nil {
		return err
	}
	if st.Dev != want.dev || st.Ino != want.ino {
		return errEntryUnsafe
	}
	return nil
}

func openActiveForAppend(dirfd int, name string, uid int, want fileID) (int, error) {
	fd, err := openContentAt(dirfd, name, syscall.O_RDWR|syscall.O_APPEND, 0)
	if err != nil {
		return -1, errEntryUnsafe
	}
	var st syscall.Stat_t
	if err := fstatRaw(fd, &st); err != nil {
		_ = syscall.Close(fd)
		return -1, errEntryUnsafe
	}
	if err := checkPrivateFileStat(&st, uid); err != nil {
		_ = syscall.Close(fd)
		return -1, err
	}
	if st.Dev != want.dev || st.Ino != want.ino {
		_ = syscall.Close(fd)
		return -1, errEntryUnsafe
	}
	return fd, nil
}

func createActiveFile(dirfd int, name string, uid int) (int, error) {
	fd, err := openContentAt(dirfd, name, syscall.O_RDWR|syscall.O_CREAT|syscall.O_EXCL|syscall.O_APPEND, 0600)
	if err != nil {
		return -1, errors.New("logging: create log file failed")
	}
	if err := fchmodRaw(fd, 0600); err != nil {
		_ = syscall.Close(fd)
		return -1, errors.New("logging: chmod log file failed")
	}
	var st syscall.Stat_t
	if err := fstatRaw(fd, &st); err != nil {
		_ = syscall.Close(fd)
		return -1, errEntryUnsafe
	}
	if err := checkPrivateFileStat(&st, uid); err != nil {
		_ = syscall.Close(fd)
		return -1, err
	}
	return fd, nil
}

func trailingNextSeq(fd int, size int64) (uint64, error) {
	if size <= 0 {
		return 1, nil
	}
	window := int64(MaxRecordBytes + 2)
	if size < window {
		window = size
	}
	buf := make([]byte, int(window))
	if err := preadFullRaw(fd, buf, size-window); err != nil {
		return 0, errors.New("logging: read log tail failed")
	}
	if len(buf) == 0 || buf[len(buf)-1] != '\n' {
		return 0, errors.New("logging: invalid trailing log record")
	}
	content := buf[:len(buf)-1]
	idx := bytes.LastIndexByte(content, '\n')
	var line []byte
	if idx >= 0 {
		line = content[idx+1:]
	} else {
		if size > int64(len(buf)) {
			return 0, errors.New("logging: invalid trailing log record")
		}
		line = content
	}
	if len(line) == 0 || len(line)+1 > MaxRecordBytes {
		return 0, errors.New("logging: invalid trailing log record")
	}
	withNL := make([]byte, len(line)+1)
	copy(withNL, line)
	withNL[len(line)] = '\n'
	seq, err := validateStrictRecord(withNL)
	if err != nil {
		return 0, errors.New("logging: invalid trailing log record")
	}
	if seq == ^uint64(0) {
		return 0, errors.New("logging: sequence overflow")
	}
	return seq + 1, nil
}

type retentionCandidate struct {
	name string
	idx  uint64
	meta entryMeta
}

func (s *streamSink) appendFile(l *Logger, level Level, event Event, f Fields) error {
	uid := s.euid()
	if uid < 0 {
		return errLogDirUnsafe
	}

	// Bounded preflight scan before creating a missing lock sidecar.
	if err := preflightScan(s.dir, uid); err != nil {
		return err
	}

	dir, err := openValidatedDir(s.dir, uid)
	if err != nil {
		return err
	}
	defer dir.close()
	dirfd := int(dir.file.Fd())

	lock, err := s.acquireLock(dir, uid)
	if err != nil {
		return err
	}
	defer lock.release()

	revalidate := func() error {
		if err := revalidateValidatedDir(dir, s.dir, uid); err != nil {
			return err
		}
		return revalidateLock(lock, uid)
	}

	if err := revalidate(); err != nil {
		return err
	}
	scan, err := s.scanLocked(dir, uid)
	if err != nil {
		return err
	}

	now := l.now()

	activeFD := -1
	defer func() {
		if activeFD >= 0 {
			_ = syscall.Close(activeFD)
		}
	}()
	var activeMeta entryMeta
	var activeSize int64
	nextSeq := uint64(1)
	if scan.active != nil {
		activeMeta = *scan.active
		activeSize = activeMeta.st.Size
		if activeSize < 0 {
			return errEntryUnsafe
		}
		fd, oerr := openActiveForAppend(dirfd, s.name, uid, activeMeta.id)
		if oerr != nil {
			return oerr
		}
		activeFD = fd
		var st syscall.Stat_t
		if err := fstatRaw(activeFD, &st); err != nil {
			return errEntryUnsafe
		}
		if err := checkPrivateFileStat(&st, uid); err != nil {
			return err
		}
		if st.Dev != activeMeta.id.dev || st.Ino != activeMeta.id.ino || st.Size != activeSize {
			return errEntryUnsafe
		}
		if activeSize > 0 {
			seq, serr := trailingNextSeq(activeFD, activeSize)
			if serr != nil {
				return serr
			}
			nextSeq = seq
		}
	}

	line, err := l.buildRecord(level, event, f, nextSeq, now)
	if err != nil {
		return err
	}
	lineLen := int64(len(line) + 1)
	if lineLen > s.rotation.MaxBytes {
		return errors.New("logging: record exceeds rotation limit")
	}
	needsRotate := scan.active != nil && activeSize > 0 && activeSize+lineLen > s.rotation.MaxBytes

	var retention []retentionCandidate
	for name, re := range scan.rotations {
		expired := s.rotation.MaxAge > 0 && now.Sub(re.meta.modTime) > s.rotation.MaxAge
		excess := re.idx >= uint64(s.rotation.MaxFiles)
		if expired || excess {
			retention = append(retention, retentionCandidate{name: name, idx: re.idx, meta: re.meta})
		}
	}
	sort.Slice(retention, func(i, j int) bool { return retention[i].name < retention[j].name })
	removed := make(map[string]bool, len(retention))

	if len(retention) > 0 {
		if err := revalidate(); err != nil {
			return err
		}
		// Validate every retention target before performing any unlink.
		for _, c := range retention {
			if err := validateEntryIdentity(dirfd, c.name, uid, c.meta.id); err != nil {
				return err
			}
		}
		removedAny := false
		retFail := func(err error) error {
			if removedAny {
				if serr := fsyncRaw(dirfd); serr != nil {
					return serr
				}
			}
			return err
		}
		for _, c := range retention {
			if err := revalidate(); err != nil {
				return retFail(err)
			}
			if err := validateEntryIdentity(dirfd, c.name, uid, c.meta.id); err != nil {
				return retFail(err)
			}
			uerr := syscall.Unlinkat(dirfd, c.name)
			if uerr != nil {
				if errors.Is(uerr, syscall.ENOENT) {
					removed[c.name] = true
					continue
				}
				return retFail(errRetentionError)
			}
			removed[c.name] = true
			removedAny = true
		}
		if removedAny {
			if err := fsyncRaw(dirfd); err != nil {
				return err
			}
		}
	}

	if needsRotate {
		if activeFD >= 0 {
			_ = syscall.Close(activeFD)
			activeFD = -1
		}
		if err := revalidate(); err != nil {
			return err
		}
		if err := s.rotateLocked(dirfd, uid, scan, activeMeta, removed, revalidate); err != nil {
			return err
		}
		line, err = l.buildRecord(level, event, f, 1, now)
		if err != nil {
			return err
		}
		lineLen = int64(len(line) + 1)
		if lineLen > s.rotation.MaxBytes {
			return errors.New("logging: record exceeds rotation limit")
		}
	}

	payload := make([]byte, len(line)+1)
	copy(payload, line)
	payload[len(line)] = '\n'

	if activeFD >= 0 {
		if err := revalidate(); err != nil {
			return err
		}
		var st syscall.Stat_t
		if err := fstatRaw(activeFD, &st); err != nil {
			return errEntryUnsafe
		}
		if err := checkPrivateFileStat(&st, uid); err != nil {
			return err
		}
		if st.Dev != activeMeta.id.dev || st.Ino != activeMeta.id.ino || st.Size != activeSize {
			return errEntryUnsafe
		}
		if err := writeAllRaw(activeFD, payload); err != nil {
			return err
		}
		if err := fsyncRaw(activeFD); err != nil {
			return err
		}
		closeErr := syscall.Close(activeFD)
		activeFD = -1
		if closeErr != nil {
			return errors.New("logging: close log failed")
		}
		return nil
	}

	// Create the active file (absent or fresh after rotation) and append the line.
	if err := revalidate(); err != nil {
		return err
	}
	fd, err := createActiveFile(dirfd, s.name, uid)
	if err != nil {
		return err
	}
	activeFD = fd
	writeErr := writeAllRaw(activeFD, payload)
	var syncErr error
	if writeErr == nil {
		syncErr = fsyncRaw(activeFD)
	}
	closeErr := syscall.Close(activeFD)
	activeFD = -1
	dirErr := fsyncRaw(dirfd)
	switch {
	case writeErr != nil:
		return writeErr
	case syncErr != nil:
		return syncErr
	case closeErr != nil:
		return errors.New("logging: close log failed")
	case dirErr != nil:
		return dirErr
	}
	return nil
}

func (s *streamSink) rotateLocked(dirfd int, uid int, scan *streamScan, activeMeta entryMeta, removed map[string]bool, revalidate func() error) error {
	maxFiles := s.rotation.MaxFiles

	// Validate all rotation sources and the active target before any mutation.
	if err := validateEntryIdentity(dirfd, s.name, uid, activeMeta.id); err != nil {
		return err
	}
	for i := 1; i < maxFiles; i++ {
		name := fmt.Sprintf("%s.%d", s.name, i)
		if re, ok := scan.rotations[name]; ok && !removed[name] {
			if err := validateEntryIdentity(dirfd, name, uid, re.meta.id); err != nil {
				return err
			}
		}
	}

	mutated := false
	fail := func(err error) error {
		if mutated {
			if serr := fsyncRaw(dirfd); serr != nil {
				return serr
			}
		}
		return err
	}

	if maxFiles <= 1 {
		if err := revalidate(); err != nil {
			return fail(err)
		}
		if err := validateEntryIdentity(dirfd, s.name, uid, activeMeta.id); err != nil {
			return fail(err)
		}
		uerr := syscall.Unlinkat(dirfd, s.name)
		if uerr != nil {
			if errors.Is(uerr, syscall.ENOENT) {
				return nil
			}
			return fail(errRotateFailed)
		}
		mutated = true
		if serr := fsyncRaw(dirfd); serr != nil {
			return serr
		}
		return nil
	}

	oldestName := fmt.Sprintf("%s.%d", s.name, maxFiles-1)
	if re, ok := scan.rotations[oldestName]; ok && !removed[oldestName] {
		if err := revalidate(); err != nil {
			return fail(err)
		}
		if err := validateEntryIdentity(dirfd, oldestName, uid, re.meta.id); err != nil {
			return fail(err)
		}
		uerr := syscall.Unlinkat(dirfd, oldestName)
		if uerr != nil && !errors.Is(uerr, syscall.ENOENT) {
			return fail(errRotateFailed)
		}
		if uerr == nil {
			mutated = true
		}
	}

	for i := maxFiles - 2; i >= 1; i-- {
		srcName := fmt.Sprintf("%s.%d", s.name, i)
		re, ok := scan.rotations[srcName]
		if !ok || removed[srcName] {
			continue
		}
		if err := revalidate(); err != nil {
			return fail(err)
		}
		if err := validateEntryIdentity(dirfd, srcName, uid, re.meta.id); err != nil {
			return fail(err)
		}
		dstName := fmt.Sprintf("%s.%d", s.name, i+1)
		if _, exists, serr := statAt(dirfd, dstName); serr != nil {
			return fail(serr)
		} else if exists {
			return fail(errRotateFailed)
		}
		if rerr := syscall.Renameat(dirfd, srcName, dirfd, dstName); rerr != nil {
			return fail(errRotateFailed)
		}
		mutated = true
	}

	if err := revalidate(); err != nil {
		return fail(err)
	}
	if err := validateEntryIdentity(dirfd, s.name, uid, activeMeta.id); err != nil {
		return fail(err)
	}
	dst1 := s.name + ".1"
	if _, exists, serr := statAt(dirfd, dst1); serr != nil {
		return fail(serr)
	} else if exists {
		return fail(errRotateFailed)
	}
	if rerr := syscall.Renameat(dirfd, s.name, dirfd, dst1); rerr != nil {
		return fail(errRotateFailed)
	}
	mutated = true
	if serr := fsyncRaw(dirfd); serr != nil {
		return serr
	}
	return nil
}
