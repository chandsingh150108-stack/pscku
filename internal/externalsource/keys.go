package externalsource

import (
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"syscall"
)

const (
	maxManagedKeyringEntries = 8
	maxManagedKeyringBytes   = 16 << 20
)

// isolatedKeyring is a fresh private GPG homedir holding a private copy of
// exactly one managed public keyring file. Production verification never
// points GPG at the managed keyring directory directly.
type isolatedKeyring struct {
	Homedir  string
	RingFile string
	RingName string
}

func (k isolatedKeyring) remove() {
	if k.Homedir != "" {
		_ = os.RemoveAll(k.Homedir)
	}
}

func keyringVerifyErr(message string, cause error) *Error {
	return errf(CodeVerificationFailed, "", message, "", StageVerify, cause)
}

func isSecretKeyringName(name string) bool {
	switch name {
	case "private-keys-v1.d", "private-keys-v1.d.gpg", "secring.gpg":
		return true
	default:
		return false
	}
}

func isPublicKeyringName(name string) bool {
	return name == "pubring.kbx" || name == "pubring.gpg"
}

// prepareIsolatedKeyring validates the managed private keyring directory,
// selects exactly one public ring file (pubring.kbx or pubring.gpg), and copies
// that ring file as a 0600 file into a fresh 0700 temporary homedir. The
// returned homedir is suitable for sigverify.VerifyDetached; callers must
// invoke remove after verification.
func prepareIsolatedKeyring(ctx context.Context, sourceID, keyringDir string) (isolatedKeyring, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return isolatedKeyring{}, cancelledError(StageVerify, sourceID, err)
	}
	if err := validateCleanAbsolutePath("keyring dir", keyringDir); err != nil {
		return isolatedKeyring{}, keyringVerifyErr("managed keyring path is invalid", err)
	}

	dirFd, err := openDirNoFollow(keyringDir)
	if err != nil {
		switch {
		case errors.Is(err, syscall.ENOENT):
			return isolatedKeyring{}, keyringVerifyErr("managed keyring directory is missing", err)
		case errors.Is(err, syscall.ELOOP), errors.Is(err, syscall.ENOTDIR):
			return isolatedKeyring{}, keyringVerifyErr("managed keyring path is unsafe", err)
		default:
			return isolatedKeyring{}, keyringVerifyErr("cannot open managed keyring directory", err)
		}
	}
	defer closeFDIgnore(dirFd)

	st, err := sysFstat(dirFd)
	if err != nil {
		return isolatedKeyring{}, keyringVerifyErr("cannot inspect managed keyring directory", err)
	}
	if st.Mode&syscall.S_IFMT != syscall.S_IFDIR {
		return isolatedKeyring{}, keyringVerifyErr("managed keyring path is not a directory", nil)
	}
	if st.Mode&0o7777 != 0o700 {
		return isolatedKeyring{}, keyringVerifyErr("managed keyring directory must be mode 0700", nil)
	}
	if int(st.Uid) != os.Geteuid() {
		return isolatedKeyring{}, keyringVerifyErr("managed keyring directory owner mismatch", nil)
	}

	listFd, err := sysOpenatRetry(dirFd, ".", syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_CLOEXEC, 0)
	if err != nil {
		return isolatedKeyring{}, keyringVerifyErr("cannot list managed keyring directory", err)
	}
	listFile := os.NewFile(uintptr(listFd), "keyring")
	if listFile == nil {
		_ = syscall.Close(listFd)
		return isolatedKeyring{}, keyringVerifyErr("invalid managed keyring directory descriptor", nil)
	}
	names, listErr := listFile.Readdirnames(maxManagedKeyringEntries)
	closeErr := listFile.Close()
	if listErr != nil && !errors.Is(listErr, io.EOF) {
		return isolatedKeyring{}, keyringVerifyErr("cannot list managed keyring directory", listErr)
	}
	if closeErr != nil {
		return isolatedKeyring{}, keyringVerifyErr("cannot close managed keyring directory", closeErr)
	}
	if len(names) >= maxManagedKeyringEntries {
		return isolatedKeyring{}, keyringVerifyErr("managed keyring contains too many entries", nil)
	}

	var (
		ringName  string
		ringBytes []byte
		ringCount int
	)
	for _, name := range names {
		if err := ctx.Err(); err != nil {
			return isolatedKeyring{}, cancelledError(StageVerify, sourceID, err)
		}
		if isSecretKeyringName(name) {
			return isolatedKeyring{}, keyringVerifyErr("managed keyring contains secret key material", nil)
		}
		if !isPublicKeyringName(name) && name != "trustdb.gpg" {
			return isolatedKeyring{}, keyringVerifyErr("managed keyring contains an unexpected entry", nil)
		}
		entryFd, err := sysOpenatRetry(dirFd, name,
			syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC|syscall.O_NONBLOCK, 0)
		if err != nil {
			if errors.Is(err, syscall.ELOOP) {
				return isolatedKeyring{}, keyringVerifyErr("managed keyring entry is a symlink", err)
			}
			return isolatedKeyring{}, keyringVerifyErr("cannot open managed keyring entry", err)
		}
		est, err := sysFstat(entryFd)
		if err != nil {
			_ = syscall.Close(entryFd)
			return isolatedKeyring{}, keyringVerifyErr("cannot inspect managed keyring entry", err)
		}
		if est.Mode&syscall.S_IFMT != syscall.S_IFREG {
			_ = syscall.Close(entryFd)
			return isolatedKeyring{}, keyringVerifyErr("managed keyring entry is not a regular file", nil)
		}
		if est.Nlink != 1 {
			_ = syscall.Close(entryFd)
			return isolatedKeyring{}, keyringVerifyErr("managed keyring entry must have exactly one link", nil)
		}
		if int(est.Uid) != os.Geteuid() {
			_ = syscall.Close(entryFd)
			return isolatedKeyring{}, keyringVerifyErr("managed keyring entry owner mismatch", nil)
		}
		if est.Mode&0o7777 != 0o600 {
			_ = syscall.Close(entryFd)
			return isolatedKeyring{}, keyringVerifyErr("managed keyring entry must be mode 0600", nil)
		}
		if est.Size < 0 || est.Size > maxManagedKeyringBytes {
			_ = syscall.Close(entryFd)
			return isolatedKeyring{}, keyringVerifyErr("managed keyring entry exceeds size limit", nil)
		}
		if isPublicKeyringName(name) {
			ringCount++
			if ringCount > 1 {
				_ = syscall.Close(entryFd)
				return isolatedKeyring{}, keyringVerifyErr("managed keyring must contain exactly one public ring file", nil)
			}
			data, readErr := readKeyringEntry(entryFd, est.Size)
			if readErr != nil {
				return isolatedKeyring{}, readErr
			}
			ringName = name
			ringBytes = data
			continue
		}
		// trustdb.gpg is allowed but never copied into the verification homedir.
		_ = syscall.Close(entryFd)
	}
	if ringCount != 1 || ringName == "" {
		return isolatedKeyring{}, keyringVerifyErr("managed keyring has no public ring file", nil)
	}

	if err := ctx.Err(); err != nil {
		return isolatedKeyring{}, cancelledError(StageVerify, sourceID, err)
	}
	tmpDir, err := os.MkdirTemp("", "pscku-externalsource-keyring-")
	if err != nil {
		return isolatedKeyring{}, keyringVerifyErr("cannot create private verification homedir", err)
	}
	iso := isolatedKeyring{
		Homedir:  tmpDir,
		RingFile: filepath.Join(tmpDir, ringName),
		RingName: ringName,
	}
	success := false
	defer func() {
		if !success {
			iso.remove()
		}
	}()
	if err := os.Chmod(tmpDir, 0o700); err != nil {
		return isolatedKeyring{}, keyringVerifyErr("cannot secure private verification homedir", err)
	}
	tmpFd, err := openDirNoFollow(tmpDir)
	if err != nil {
		return isolatedKeyring{}, keyringVerifyErr("cannot open private verification homedir", err)
	}
	defer closeFDIgnore(tmpFd)
	tst, err := sysFstat(tmpFd)
	if err != nil {
		return isolatedKeyring{}, keyringVerifyErr("cannot inspect private verification homedir", err)
	}
	if tst.Mode&syscall.S_IFMT != syscall.S_IFDIR || tst.Mode&0o7777 != 0o700 ||
		int(tst.Uid) != os.Geteuid() {
		return isolatedKeyring{}, keyringVerifyErr("private verification homedir is not private", nil)
	}

	ringFd, err := sysOpenatRetry(tmpFd, ringName,
		syscall.O_WRONLY|syscall.O_CREAT|syscall.O_EXCL|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0o600)
	if err != nil {
		return isolatedKeyring{}, keyringVerifyErr("cannot create isolated keyring file", err)
	}
	ringClosed := false
	defer func() {
		if !ringClosed {
			_ = syscall.Close(ringFd)
		}
	}()
	if err := syscall.Fchmod(ringFd, 0o600); err != nil {
		return isolatedKeyring{}, keyringVerifyErr("cannot secure isolated keyring file", err)
	}
	rst, err := sysFstat(ringFd)
	if err != nil {
		return isolatedKeyring{}, keyringVerifyErr("cannot inspect isolated keyring file", err)
	}
	if rst.Mode&syscall.S_IFMT != syscall.S_IFREG || rst.Mode&0o7777 != 0o600 ||
		rst.Nlink != 1 || int(rst.Uid) != os.Geteuid() {
		return isolatedKeyring{}, keyringVerifyErr("isolated keyring file is not private", nil)
	}
	if err := sysWriteAll(ringFd, ringBytes); err != nil {
		return isolatedKeyring{}, keyringVerifyErr("cannot write isolated keyring file", err)
	}
	if err := sysFsync(ringFd); err != nil {
		return isolatedKeyring{}, keyringVerifyErr("cannot sync isolated keyring file", err)
	}
	if err := syscall.Close(ringFd); err != nil {
		ringClosed = true
		return isolatedKeyring{}, keyringVerifyErr("cannot close isolated keyring file", err)
	}
	ringClosed = true
	success = true
	return iso, nil
}

func readKeyringEntry(fd int, expectedSize int64) ([]byte, error) {
	file := os.NewFile(uintptr(fd), "keyring")
	if file == nil {
		_ = syscall.Close(fd)
		return nil, keyringVerifyErr("invalid managed keyring file descriptor", nil)
	}
	data, err := io.ReadAll(io.LimitReader(file, maxManagedKeyringBytes+1))
	closeErr := file.Close()
	if err != nil {
		return nil, keyringVerifyErr("cannot read managed keyring file", err)
	}
	if closeErr != nil {
		return nil, keyringVerifyErr("cannot close managed keyring file", closeErr)
	}
	if int64(len(data)) > maxManagedKeyringBytes {
		return nil, keyringVerifyErr("managed keyring file exceeds size limit", nil)
	}
	if int64(len(data)) != expectedSize {
		return nil, keyringVerifyErr("managed keyring file changed while reading", nil)
	}
	return data, nil
}
