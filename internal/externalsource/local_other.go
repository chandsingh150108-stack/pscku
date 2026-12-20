//go:build !linux

package externalsource

import "context"

// LocalFilesystem is the production LocalReader placeholder for non-Linux
// platforms. Local source directory reading is only implemented for Linux.
type LocalFilesystem struct{}

// NewLocalReader returns a non-Linux reader that fails closed as unavailable.
func NewLocalReader() LocalReader { return LocalFilesystem{} }

// DefaultLocalReader fails closed on non-Linux platforms.
var DefaultLocalReader LocalReader = LocalFilesystem{}

// ReadFile implements LocalReader and reports local source reading unavailable.
func (LocalFilesystem) ReadFile(ctx context.Context, root, name string, maxBytes int64) ([]byte, error) {
	return nil, errf(CodeSourceUnavailable, "", "local source filesystem reader is unavailable on this platform", "", StageFetch, nil)
}
