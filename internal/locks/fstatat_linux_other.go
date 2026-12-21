//go:build linux && !amd64 && !arm64

package locks

const (
	sysFstatatTrap      uintptr = 0
	sysFstatatSupported         = false
)
