package buildsandbox

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"syscall"
	"unicode/utf8"
)

const (
	// Default artifact policy limits.
	defaultMaxArtifacts  = 128
	defaultMaxFileBytes  = int64(4) << 30  // 4 GiB
	defaultMaxTotalBytes = int64(16) << 30 // 16 GiB
	defaultMaxLogBytes   = int64(64) << 20 // 64 MiB

	// Upper bounds that keep policy values sane and avoid arithmetic overflow.
	maxReasonableArtifacts = 1 << 20
	maxReasonableBytes     = int64(1) << 50 // 1 PiB

	// maxScannedArtifactEntries caps directory entries inspected in the
	// untrusted build output directory.
	maxScannedArtifactEntries = 512
)

// standardMakepkgExtensions lists the package archive extensions produced by
// makepkg (an uncompressed .pkg.tar and its standard compression variants).
var standardMakepkgExtensions = []string{
	".pkg.tar",
	".pkg.tar.gz",
	".pkg.tar.bz2",
	".pkg.tar.xz",
	".pkg.tar.zst",
	".pkg.tar.lrz",
	".pkg.tar.lzo",
	".pkg.tar.lz4",
	".pkg.tar.lz",
	".pkg.tar.Z",
}

// Artifact is a validated regular package artifact copied out of a build.
type Artifact struct {
	Filename string `json:"filename"`
	SHA256   string `json:"sha256"`
	Size     int64  `json:"size"`
}

// ArtifactPolicy constrains untrusted build output collection.
type ArtifactPolicy struct {
	PackageNames  []string
	Extensions    []string
	MaxArtifacts  int
	MaxFileBytes  int64
	MaxTotalBytes int64
	MaxLogBytes   int64
}

// DefaultArtifactPolicy returns the concrete v1 artifact collection policy for
// the given package names and the standard makepkg package extensions.
func DefaultArtifactPolicy(packageNames []string) ArtifactPolicy {
	names := append([]string(nil), packageNames...)
	exts := append([]string(nil), standardMakepkgExtensions...)
	return ArtifactPolicy{
		PackageNames:  names,
		Extensions:    exts,
		MaxArtifacts:  defaultMaxArtifacts,
		MaxFileBytes:  defaultMaxFileBytes,
		MaxTotalBytes: defaultMaxTotalBytes,
		MaxLogBytes:   defaultMaxLogBytes,
	}
}

// CollectArtifacts validates and hashes regular package artifacts in dir.
// It is fail-closed on unsafe output: symlinks, directories, devices, FIFOs,
// sockets, unexpected files, invalid names/extensions, oversized files, and
// missing artifacts are rejected. Regular .log files within MaxLogBytes are
// ignored. Results are sorted by Filename.
func CollectArtifacts(dir string, policy ArtifactPolicy) ([]Artifact, error) {
	if err := validateArtifactPolicy(policy); err != nil {
		return nil, artifactOutputError("invalid artifact policy", err)
	}

	dirFile, err := os.OpenFile(dir, os.O_RDONLY|syscall.O_DIRECTORY|syscall.O_CLOEXEC|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return nil, artifactOutputError("build output directory is unavailable or unsafe", err)
	}
	defer dirFile.Close()

	dirInfo, err := dirFile.Stat()
	if err != nil {
		return nil, artifactOutputError("cannot inspect build output directory", err)
	}
	if !dirInfo.IsDir() {
		return nil, artifactOutputError("build output path is not a directory", nil)
	}

	names, err := dirFile.Readdirnames(maxScannedArtifactEntries + 1)
	if len(names) > maxScannedArtifactEntries {
		return nil, artifactOutputError(fmt.Sprintf("build output contains more than %d entries", maxScannedArtifactEntries), nil)
	}
	if err != nil && !errors.Is(err, io.EOF) {
		return nil, artifactOutputError("cannot read build output directory", err)
	}
	sort.Strings(names)

	artifacts := make([]Artifact, 0, len(names))
	var total int64
	for _, name := range names {
		if err := validateArtifactBasename(name); err != nil {
			return nil, artifactOutputError(fmt.Sprintf("build output contains unsafe filename %q", sanitizeText(name, maxErrorCauseBytes)), err)
		}
		path := filepath.Join(dir, name)
		linfo, err := os.Lstat(path)
		if err != nil {
			return nil, artifactOutputError(fmt.Sprintf("cannot inspect build output entry %q", sanitizeText(name, maxErrorCauseBytes)), err)
		}
		if linfo.Mode()&os.ModeSymlink != 0 || !linfo.Mode().IsRegular() {
			return nil, artifactOutputError(fmt.Sprintf("build output entry %q is not a regular file", sanitizeText(name, maxErrorCauseBytes)), nil)
		}

		if strings.HasSuffix(name, ".log") {
			if linfo.Size() > policy.MaxLogBytes {
				return nil, artifactOutputError(fmt.Sprintf("build log %q exceeds %d bytes", sanitizeText(name, maxErrorCauseBytes), policy.MaxLogBytes), nil)
			}
			continue
		}

		if !hasAllowedArtifactExtension(name, policy.Extensions) {
			return nil, artifactOutputError(fmt.Sprintf("build output entry %q has an unexpected extension", sanitizeText(name, maxErrorCauseBytes)), nil)
		}
		if len(policy.PackageNames) > 0 && !matchesPackagePrefix(name, policy.PackageNames) {
			return nil, artifactOutputError(fmt.Sprintf("build output entry %q does not match an expected package name", sanitizeText(name, maxErrorCauseBytes)), nil)
		}

		size := linfo.Size()
		if size < 1 || size > policy.MaxFileBytes {
			return nil, artifactOutputError(fmt.Sprintf("build artifact %q has invalid size %d", sanitizeText(name, maxErrorCauseBytes), size), nil)
		}
		if len(artifacts)+1 > policy.MaxArtifacts {
			return nil, artifactOutputError(fmt.Sprintf("build output exceeds maximum of %d artifacts", policy.MaxArtifacts), nil)
		}
		if size > policy.MaxTotalBytes-total {
			return nil, artifactOutputError(fmt.Sprintf("build output exceeds maximum total size of %d bytes", policy.MaxTotalBytes), nil)
		}

		artifact, err := hashArtifactFile(path, name, linfo, size, policy.MaxFileBytes)
		if err != nil {
			return nil, err
		}
		total += artifact.Size
		artifacts = append(artifacts, artifact)
	}

	if len(artifacts) == 0 {
		return nil, artifactOutputError("build produced no package artifacts", nil)
	}
	sort.Slice(artifacts, func(i, j int) bool {
		return artifacts[i].Filename < artifacts[j].Filename
	})
	return artifacts, nil
}

func hashArtifactFile(path, name string, linfo os.FileInfo, wantSize, maxFileBytes int64) (Artifact, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC|syscall.O_NONBLOCK, 0)
	if err != nil {
		return Artifact{}, artifactOutputError(fmt.Sprintf("cannot safely open build artifact %q", sanitizeText(name, maxErrorCauseBytes)), err)
	}
	finfo, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return Artifact{}, artifactOutputError(fmt.Sprintf("cannot inspect opened build artifact %q", sanitizeText(name, maxErrorCauseBytes)), err)
	}
	if !finfo.Mode().IsRegular() {
		_ = f.Close()
		return Artifact{}, artifactOutputError(fmt.Sprintf("build artifact %q is not a regular file", sanitizeText(name, maxErrorCauseBytes)), nil)
	}
	st, ok := finfo.Sys().(*syscall.Stat_t)
	if !ok {
		_ = f.Close()
		return Artifact{}, artifactOutputError("cannot inspect build artifact link metadata", nil)
	}
	if st.Nlink != 1 {
		_ = f.Close()
		return Artifact{}, artifactOutputError(fmt.Sprintf("build artifact %q has %d hard links; one link is required", sanitizeText(name, maxErrorCauseBytes), st.Nlink), nil)
	}
	if !os.SameFile(linfo, finfo) {
		_ = f.Close()
		return Artifact{}, artifactOutputError(fmt.Sprintf("build artifact %q changed during validation", sanitizeText(name, maxErrorCauseBytes)), nil)
	}
	if finfo.Size() != wantSize {
		_ = f.Close()
		return Artifact{}, artifactOutputError(fmt.Sprintf("build artifact %q changed size during validation", sanitizeText(name, maxErrorCauseBytes)), nil)
	}

	h := sha256.New()
	n, copyErr := io.Copy(h, io.LimitReader(f, maxFileBytes+1))
	closeErr := f.Close()
	if copyErr != nil {
		return Artifact{}, artifactOutputError(fmt.Sprintf("cannot read build artifact %q", sanitizeText(name, maxErrorCauseBytes)), copyErr)
	}
	if closeErr != nil {
		return Artifact{}, artifactOutputError(fmt.Sprintf("cannot close build artifact %q", sanitizeText(name, maxErrorCauseBytes)), closeErr)
	}
	if n < 1 || n > maxFileBytes {
		return Artifact{}, artifactOutputError(fmt.Sprintf("build artifact %q exceeds size limit %d", sanitizeText(name, maxErrorCauseBytes), maxFileBytes), nil)
	}
	if n != wantSize {
		return Artifact{}, artifactOutputError(fmt.Sprintf("build artifact %q size changed while reading", sanitizeText(name, maxErrorCauseBytes)), nil)
	}
	return Artifact{
		Filename: name,
		SHA256:   hex.EncodeToString(h.Sum(nil)),
		Size:     n,
	}, nil
}

func validateArtifactPolicy(policy ArtifactPolicy) error {
	if policy.MaxArtifacts <= 0 || policy.MaxArtifacts > maxReasonableArtifacts {
		return errors.New("MaxArtifacts must be positive and within a reasonable upper bound")
	}
	if policy.MaxFileBytes <= 0 || policy.MaxFileBytes > maxReasonableBytes {
		return errors.New("MaxFileBytes must be positive and within a reasonable upper bound")
	}
	if policy.MaxTotalBytes <= 0 || policy.MaxTotalBytes > maxReasonableBytes {
		return errors.New("MaxTotalBytes must be positive and within a reasonable upper bound")
	}
	if policy.MaxLogBytes <= 0 || policy.MaxLogBytes > maxReasonableBytes {
		return errors.New("MaxLogBytes must be positive and within a reasonable upper bound")
	}
	if len(policy.Extensions) == 0 {
		return errors.New("Extensions must not be empty")
	}
	for _, ext := range policy.Extensions {
		if err := validateArtifactExtension(ext); err != nil {
			return err
		}
	}
	for _, name := range policy.PackageNames {
		if !validDependencyName(name) {
			return errors.New("PackageNames contains an invalid package name")
		}
	}
	return nil
}

func validateArtifactExtension(ext string) error {
	if len(ext) < 2 || ext[0] != '.' || len(ext) > 64 {
		return errors.New("artifact extension must start with '.' and be 2..64 bytes")
	}
	for i := 1; i < len(ext); i++ {
		c := ext[i]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') {
			continue
		}
		switch c {
		case '.', '_', '+', '-':
			continue
		default:
			return errors.New("artifact extension contains invalid characters")
		}
	}
	if strings.Contains(ext, "..") {
		return errors.New("artifact extension contains '..'")
	}
	return nil
}

func validateArtifactBasename(name string) error {
	if name == "" || name == "." || name == ".." {
		return errors.New("invalid artifact filename")
	}
	if !utf8.ValidString(name) || hasControlChar(name) {
		return errors.New("artifact filename contains control or invalid characters")
	}
	if strings.ContainsAny(name, `/\`) || filepath.Base(name) != name {
		return errors.New("artifact filename must be a basename")
	}
	if strings.Contains(name, "..") {
		return errors.New("artifact filename contains '..'")
	}
	return nil
}

func hasAllowedArtifactExtension(name string, extensions []string) bool {
	for _, ext := range extensions {
		if len(name) > len(ext) && strings.HasSuffix(name, ext) {
			return true
		}
	}
	return false
}

func matchesPackagePrefix(name string, packageNames []string) bool {
	for _, pkg := range packageNames {
		if strings.HasPrefix(name, pkg+"-") {
			return true
		}
	}
	return false
}

func artifactOutputError(msg string, err error) error {
	return &Error{
		Kind:       ErrBuildFailed,
		Code:       "build.failed",
		Diagnostic: "build.output_invalid",
		Message:    msg,
		Err:        err,
	}
}
