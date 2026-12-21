//go:build linux && amd64

package locks

import "syscall"

const (
	sysFstatatTrap      = uintptr(syscall.SYS_NEWFSTATAT)
	sysFstatatSupported = true
)
