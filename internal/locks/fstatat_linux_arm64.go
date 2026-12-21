//go:build linux && arm64

package locks

import "syscall"

const (
	sysFstatatTrap      = uintptr(syscall.SYS_FSTATAT)
	sysFstatatSupported = true
)
