package buildsandbox

import (
	"encoding/binary"
	"fmt"
)

// Classic BPF (cBPF) constants used by the fixed seccomp filter.
//
// A seccomp filter program is an array of Linux "struct sock_filter" records,
// each encoded as 8 little-endian bytes: code u16, jt u8, jf u8, k u32.
const (
	seccompInsnSize      = 8
	seccompMaxInsns      = 4096 // BPF_MAXINSNS
	seccompDataNrOffset  = 0
	seccompDataArchOff   = 4
	seccompX32SyscallBit = 0x40000000

	bpfLD  = 0x00
	bpfW   = 0x00
	bpfABS = 0x20

	bpfJMP = 0x05
	bpfJEQ = 0x10
	bpfJGE = 0x30
	bpfK   = 0x00
	bpfRET = 0x06

	bpfOpLoadWordAbs = bpfLD | bpfW | bpfABS
	bpfOpJumpEq      = bpfJMP | bpfJEQ | bpfK
	bpfOpJumpGe      = bpfJMP | bpfJGE | bpfK
	bpfOpRet         = bpfRET | bpfK

	seccompRetKillProcess = 0x80000000
	seccompRetErrno       = 0x00050000
	seccompRetAllow       = 0x7fff0000
	seccompErrnoEPERM     = 1
)

// seccompAuditArchAmd64 is AUDIT_ARCH_X86_64 from linux/audit.h.
const seccompAuditArchAmd64 uint32 = 0xC000003E

// seccompAuditArchArm64 is AUDIT_ARCH_AARCH64 from linux/audit.h
// (EM_AARCH64=183=0xB7 | __AUDIT_ARCH_64BIT|__AUDIT_ARCH_LE).
const seccompAuditArchArm64 uint32 = 0xC00000B7

// The per-architecture syscall deny-list tables are kept in the portable
// seccomp file because Go constrains files named *_amd64.go / *_arm64.go to
// their native GOARCH, while BuildSeccompFilter must remain pure and support
// both target architectures from any host. Each table contains only its own
// architecture's verified syscall numbers.
//
// amd64 syscall numbers were verified against Go's GOROOT
// syscall/zsysnum_linux_amd64.go and the GOROOT vendored
// golang.org/x/sys/unix zsysnum_linux_amd64.go (the former predates syscalls
// newer than the 3.0 baseline; every number was also checked against the
// GOROOT vendored zsysnum and linux/audit.h constants).
var amd64DeniedSyscalls = []uint32{
	101, // ptrace
	155, // pivot_root
	165, // mount
	166, // umount2
	167, // swapon
	168, // swapoff
	169, // reboot
	170, // sethostname
	171, // setdomainname
	175, // init_module
	176, // delete_module
	246, // kexec_load
	248, // add_key
	249, // request_key
	250, // keyctl
	272, // unshare
	298, // perf_event_open
	303, // name_to_handle_at
	304, // open_by_handle_at
	308, // setns
	310, // process_vm_readv
	311, // process_vm_writev
	312, // kcmp
	313, // finit_module
	320, // kexec_file_load
	321, // bpf
	323, // userfaultfd
	425, // io_uring_setup
	426, // io_uring_enter
	427, // io_uring_register
}

// arm64 syscall numbers were verified against Go's GOROOT
// syscall/zsysnum_linux_arm64.go and the GOROOT vendored
// golang.org/x/sys/unix zsysnum_linux_arm64.go, plus the system
// asm-generic/unistd.h header.
var arm64DeniedSyscalls = []uint32{
	39,  // umount2
	40,  // mount
	41,  // pivot_root
	97,  // unshare
	104, // kexec_load
	105, // init_module
	106, // delete_module
	117, // ptrace
	142, // reboot
	161, // sethostname
	162, // setdomainname
	217, // add_key
	218, // request_key
	219, // keyctl
	224, // swapon
	225, // swapoff
	241, // perf_event_open
	264, // name_to_handle_at
	265, // open_by_handle_at
	268, // setns
	270, // process_vm_readv
	271, // process_vm_writev
	272, // kcmp
	273, // finit_module
	280, // bpf
	282, // userfaultfd
	294, // kexec_file_load
	425, // io_uring_setup
	426, // io_uring_enter
	427, // io_uring_register
}

// seccompUnsupportedArchError returns the fail-closed error for an
// architecture without a fixed seccomp filter table. The filter is never
// skipped or replaced by a permissive program.
func seccompUnsupportedArchError(arch string) error {
	msg := "seccomp filter is unsupported on this architecture"
	if arch != "" {
		msg += ": " + sanitizeText(arch, maxArgEchoBytes)
	}
	return &Error{
		Kind:       ErrSandboxUnavailable,
		Code:       "sandbox.unavailable",
		Diagnostic: "build.seccomp_unsupported_arch",
		Message:    msg,
	}
}

type seccompInsn struct {
	code uint16
	jt   uint8
	jf   uint8
	k    uint32
}

type seccompArchSpec struct {
	auditArch uint32
	rejectX32 bool
	deniedNrs []uint32
}

func seccompSpecForArch(arch string) (seccompArchSpec, bool) {
	switch arch {
	case "amd64":
		return seccompArchSpec{
			auditArch: seccompAuditArchAmd64,
			rejectX32: true,
			deniedNrs: amd64DeniedSyscalls,
		}, true
	case "arm64":
		return seccompArchSpec{
			auditArch: seccompAuditArchArm64,
			rejectX32: false,
			deniedNrs: arm64DeniedSyscalls,
		}, true
	default:
		return seccompArchSpec{}, false
	}
}

// BuildSeccompFilter returns the fixed classic BPF seccomp deny-list filter for
// arch as raw little-endian struct sock_filter bytes suitable for bwrap
// --seccomp on a readable file descriptor.
//
// The filter validates seccomp_data.arch first and kills the process on an
// architecture mismatch, rejects the x32 syscall range on amd64, returns EPERM
// for the fixed deny-list of namespace/mount/module/kexec/ptrace/process_vm/
// keyring/bpf/io_uring/userfaultfd/file-handle/perf_event syscalls, and allows
// everything else. Only amd64 and arm64 are supported; any other architecture
// fails closed with sandbox.unavailable (diagnostic build.seccomp_unsupported_arch,
// exit 3). The builder is pure and deterministic.
func BuildSeccompFilter(arch string) ([]byte, error) {
	spec, ok := seccompSpecForArch(arch)
	if !ok {
		return nil, seccompUnsupportedArchError(arch)
	}
	insns := buildSeccompInsns(spec)
	if len(insns) > seccompMaxInsns {
		return nil, seccompCompileError("compiled seccomp filter exceeds the 4096 instruction limit")
	}
	raw := make([]byte, len(insns)*seccompInsnSize)
	if len(raw)%seccompInsnSize != 0 {
		return nil, seccompCompileError("compiled seccomp filter byte length is not a multiple of 8")
	}
	for i, insn := range insns {
		off := i * seccompInsnSize
		binary.LittleEndian.PutUint16(raw[off:off+2], insn.code)
		raw[off+2] = insn.jt
		raw[off+3] = insn.jf
		binary.LittleEndian.PutUint32(raw[off+4:off+8], insn.k)
	}
	return raw, nil
}

// buildSeccompInsns builds the fixed program layout:
//
//	LD  seccomp_data.arch
//	JEQ expected_arch -> continue, else RET KILL_PROCESS
//	LD  seccomp_data.nr
//	[JGE 0x40000000 -> RET KILL_PROCESS] (amd64 x32 range only)
//	JEQ denied_nr[0]  -> RET ERRNO|EPERM, else continue
//	...
//	JEQ denied_nr[n]  -> RET ERRNO|EPERM, else continue
//	RET ALLOW
//	RET ERRNO|EPERM
//	RET KILL_PROCESS
func buildSeccompInsns(spec seccompArchSpec) []seccompInsn {
	denied := spec.deniedNrs
	// Upper bound before building allows exact jump-offset patching.
	insns := make([]seccompInsn, 0, len(denied)+7)
	insns = append(insns,
		seccompInsn{code: bpfOpLoadWordAbs, k: seccompDataArchOff},
	)
	archJump := len(insns)
	insns = append(insns, seccompInsn{code: bpfOpJumpEq, k: spec.auditArch})
	insns = append(insns, seccompInsn{code: bpfOpRet, k: seccompRetKillProcess})
	insns = append(insns,
		seccompInsn{code: bpfOpLoadWordAbs, k: seccompDataNrOffset},
	)

	var x32Jump int
	if spec.rejectX32 {
		x32Jump = len(insns)
		insns = append(insns, seccompInsn{code: bpfOpJumpGe, k: seccompX32SyscallBit})
	}

	denyStart := len(insns)
	for range denied {
		insns = append(insns, seccompInsn{code: bpfOpJumpEq})
	}
	insns = append(insns, seccompInsn{code: bpfOpRet, k: seccompRetAllow})
	errnoIdx := len(insns)
	insns = append(insns, seccompInsn{code: bpfOpRet, k: seccompRetErrno | seccompErrnoEPERM})
	killIdx := len(insns)
	insns = append(insns, seccompInsn{code: bpfOpRet, k: seccompRetKillProcess})

	// Arch match skips the single KILL_PROCESS instruction.
	insns[archJump].jt = 1
	insns[archJump].jf = 0
	if spec.rejectX32 {
		insns[x32Jump].jt = jumpOffset(x32Jump, killIdx)
		insns[x32Jump].jf = 0
	}
	for i, nr := range denied {
		idx := denyStart + i
		insns[idx].k = nr
		insns[idx].jt = jumpOffset(idx, errnoIdx)
		insns[idx].jf = 0
	}
	return insns
}

func jumpOffset(from, to int) uint8 {
	if to <= from {
		return 0
	}
	delta := to - from - 1
	if delta > 255 {
		// The fixed deny-list is far smaller than 255 instructions; clamp is
		// unreachable for the fixed tables and the builder bounds check above
		// fails closed if a future table breaks this invariant.
		panic(fmt.Sprintf("buildsandbox: seccomp jump offset %d exceeds u8", delta))
	}
	return uint8(delta)
}

func seccompCompileError(msg string) error {
	return &Error{
		Kind:       ErrSandboxUnavailable,
		Code:       "sandbox.unavailable",
		Diagnostic: "build.seccomp_compile_failed",
		Message:    msg,
	}
}
