//go:build !amd64 && !arm64

package buildsandbox

import "runtime"

// nativeSeccompArch reports the unsupported host architecture so the runner
// fails closed with sandbox.unavailable / build.seccomp_unsupported_arch.
func nativeSeccompArch() string { return runtime.GOARCH }
