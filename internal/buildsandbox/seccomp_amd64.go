//go:build amd64

package buildsandbox

// nativeSeccompArch reports the host architecture string for the compiled
// per-architecture seccomp filter support. The amd64 syscall table is
// defined in seccomp.go so the pure filter builder can produce both amd64 and
// arm64 filters from any host architecture.
func nativeSeccompArch() string { return "amd64" }
