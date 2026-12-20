package buildsandbox

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"reflect"
	"sort"
	"testing"
)

const (
	goldenAmd64Hex = "2000000004000000150001003e0000c006000000000000802000000000000000350020000000004015001e006500000015001d009b00000015001c00a500000015001b00a600000015001a00a700000015001900a800000015001800a900000015001700aa00000015001600ab00000015001500af00000015001400b000000015001300f600000015001200f800000015001100f900000015001000fa00000015000f001001000015000e002a01000015000d002f01000015000c003001000015000b003401000015000a003601000015000900370100001500080038010000150007003901000015000600400100001500050041010000150004004301000015000300a901000015000200aa01000015000100ab010000060000000000ff7f06000000010005000600000000000080"
	goldenAmd64SHA = "12c29c88a81810d3258e48530ecbba5ae504d3add00fcdc386a08bae0d526b67"
	goldenArm64Hex = "200000000400000015000100b70000c00600000000000080200000000000000015001e002700000015001d002800000015001c002900000015001b006100000015001a00680000001500190069000000150018006a0000001500170075000000150016008e00000015001500a100000015001400a200000015001300d900000015001200da00000015001100db00000015001000e000000015000f00e100000015000e00f100000015000d000801000015000c000901000015000b000c01000015000a000e010000150009000f010000150008001001000015000700110100001500060018010000150005001a010000150004002601000015000300a901000015000200aa01000015000100ab010000060000000000ff7f06000000010005000600000000000080"
	goldenArm64SHA = "00bbe86d615d4e2899fbf208abe3b411abd111c192c6be632c40c5ce52a17328"
)

func decodeSeccompInsns(t *testing.T, raw []byte) []seccompInsn {
	t.Helper()
	if len(raw) == 0 || len(raw)%seccompInsnSize != 0 {
		t.Fatalf("filter byte length %d is not a positive multiple of %d", len(raw), seccompInsnSize)
	}
	out := make([]seccompInsn, len(raw)/seccompInsnSize)
	for i := range out {
		off := i * seccompInsnSize
		out[i] = seccompInsn{
			code: binary.LittleEndian.Uint16(raw[off : off+2]),
			jt:   raw[off+2],
			jf:   raw[off+3],
			k:    binary.LittleEndian.Uint32(raw[off+4 : off+8]),
		}
	}
	return out
}

// runSeccompFilter interprets the subset of cBPF emitted by the builder.
func runSeccompFilter(t *testing.T, raw []byte, arch, nr uint32) uint32 {
	t.Helper()
	insns := decodeSeccompInsns(t, raw)
	var a uint32
	pc := 0
	for steps := 0; steps <= len(insns); steps++ {
		if pc < 0 || pc >= len(insns) {
			t.Fatalf("program counter %d out of range (len %d)", pc, len(insns))
		}
		ins := insns[pc]
		switch ins.code {
		case bpfOpLoadWordAbs:
			switch ins.k {
			case seccompDataNrOffset:
				a = nr
			case seccompDataArchOff:
				a = arch
			default:
				t.Fatalf("unexpected load offset %d", ins.k)
			}
			pc++
		case bpfOpJumpEq:
			if a == ins.k {
				pc += 1 + int(ins.jt)
			} else {
				pc += 1 + int(ins.jf)
			}
		case bpfOpJumpGe:
			if a >= ins.k {
				pc += 1 + int(ins.jt)
			} else {
				pc += 1 + int(ins.jf)
			}
		case bpfOpRet:
			return ins.k
		default:
			t.Fatalf("unexpected instruction code 0x%x at pc %d", ins.code, pc)
		}
	}
	t.Fatalf("filter did not return")
	return 0
}

func TestBuildSeccompFilterGolden(t *testing.T) {
	tests := []struct {
		arch    string
		wantHex string
		wantSHA string
		wantLen int
	}{
		{arch: "amd64", wantHex: goldenAmd64Hex, wantSHA: goldenAmd64SHA, wantLen: 38},
		{arch: "arm64", wantHex: goldenArm64Hex, wantSHA: goldenArm64SHA, wantLen: 37},
	}
	for _, tc := range tests {
		t.Run(tc.arch, func(t *testing.T) {
			raw, err := BuildSeccompFilter(tc.arch)
			if err != nil {
				t.Fatalf("BuildSeccompFilter(%q) error = %v", tc.arch, err)
			}
			if len(raw)%seccompInsnSize != 0 {
				t.Fatalf("byte length %d is not a multiple of 8", len(raw))
			}
			if got := len(raw) / seccompInsnSize; got != tc.wantLen {
				t.Fatalf("instruction count = %d, want %d", got, tc.wantLen)
			}
			if got := hex.EncodeToString(raw); got != tc.wantHex {
				t.Fatalf("filter hex mismatch for %s:\n got %s\nwant %s", tc.arch, got, tc.wantHex)
			}
			sum := sha256.Sum256(raw)
			if got := hex.EncodeToString(sum[:]); got != tc.wantSHA {
				t.Fatalf("filter sha256 = %s, want %s", got, tc.wantSHA)
			}
			again, err := BuildSeccompFilter(tc.arch)
			if err != nil {
				t.Fatalf("second BuildSeccompFilter(%q) error = %v", tc.arch, err)
			}
			if !bytes.Equal(raw, again) {
				t.Fatalf("BuildSeccompFilter(%q) is not deterministic", tc.arch)
			}
		})
	}
}

func TestBuildSeccompFilterProgramBounds(t *testing.T) {
	for _, arch := range []string{"amd64", "arm64"} {
		raw, err := BuildSeccompFilter(arch)
		if err != nil {
			t.Fatalf("BuildSeccompFilter(%q) error = %v", arch, err)
		}
		if len(raw) == 0 {
			t.Fatalf("BuildSeccompFilter(%q) returned empty filter", arch)
		}
		if len(raw)%seccompInsnSize != 0 {
			t.Fatalf("BuildSeccompFilter(%q) byte length %d not multiple of 8", arch, len(raw))
		}
		insns := decodeSeccompInsns(t, raw)
		if len(insns) > seccompMaxInsns {
			t.Fatalf("BuildSeccompFilter(%q) has %d instructions, limit %d", arch, len(insns), seccompMaxInsns)
		}
		// Every branch target must remain inside the program.
		for i, ins := range insns {
			switch ins.code {
			case bpfOpJumpEq, bpfOpJumpGe:
				if target := i + 1 + int(ins.jt); target >= len(insns) {
					t.Fatalf("%s instruction %d jt target %d out of range", arch, i, target)
				}
				if target := i + 1 + int(ins.jf); target >= len(insns) {
					t.Fatalf("%s instruction %d jf target %d out of range", arch, i, target)
				}
			}
		}
	}
}

func TestSeccompArchValidationLayout(t *testing.T) {
	tests := []struct {
		arch      string
		auditArch uint32
		rejectX32 bool
	}{
		{arch: "amd64", auditArch: seccompAuditArchAmd64, rejectX32: true},
		{arch: "arm64", auditArch: seccompAuditArchArm64, rejectX32: false},
	}
	for _, tc := range tests {
		t.Run(tc.arch, func(t *testing.T) {
			raw, err := BuildSeccompFilter(tc.arch)
			if err != nil {
				t.Fatalf("BuildSeccompFilter(%q) error = %v", tc.arch, err)
			}
			insns := decodeSeccompInsns(t, raw)
			if len(insns) < 5 {
				t.Fatalf("program too short: %d", len(insns))
			}
			// Load seccomp_data.arch from offset 4.
			if insns[0].code != bpfOpLoadWordAbs || insns[0].k != seccompDataArchOff {
				t.Fatalf("insn[0] = %+v, want load word abs offset 4", insns[0])
			}
			// Branch on expected audit arch; mismatch falls through to kill.
			if insns[1].code != bpfOpJumpEq || insns[1].k != tc.auditArch || insns[1].jt != 1 || insns[1].jf != 0 {
				t.Fatalf("insn[1] = %+v, want JEQ audit arch with jt=1 jf=0", insns[1])
			}
			if insns[2].code != bpfOpRet || insns[2].k != seccompRetKillProcess {
				t.Fatalf("insn[2] = %+v, want RET KILL_PROCESS on arch mismatch", insns[2])
			}
			// Load syscall nr from offset 0.
			if insns[3].code != bpfOpLoadWordAbs || insns[3].k != seccompDataNrOffset {
				t.Fatalf("insn[3] = %+v, want load word abs offset 0", insns[3])
			}
			if tc.rejectX32 {
				if insns[4].code != bpfOpJumpGe || insns[4].k != seccompX32SyscallBit {
					t.Fatalf("amd64 insn[4] = %+v, want JGE x32 bit threshold", insns[4])
				}
				target := 4 + 1 + int(insns[4].jt)
				if target >= len(insns) || insns[target].code != bpfOpRet || insns[target].k != seccompRetKillProcess {
					t.Fatalf("amd64 x32 branch target %d = %+v, want RET KILL_PROCESS", target, insns[target])
				}
			} else {
				if insns[4].code != bpfOpJumpEq {
					t.Fatalf("arm64 insn[4] = %+v, want first deny JEQ (no x32 check)", insns[4])
				}
			}
		})
	}
}

func TestSeccompDenySyscallNumbersPresentPerArch(t *testing.T) {
	amd64Names := map[string]uint32{
		"mount":             165,
		"umount2":           166,
		"pivot_root":        155,
		"swapon":            167,
		"swapoff":           168,
		"reboot":            169,
		"sethostname":       170,
		"setdomainname":     171,
		"init_module":       175,
		"finit_module":      313,
		"delete_module":     176,
		"kexec_load":        246,
		"kexec_file_load":   320,
		"add_key":           248,
		"request_key":       249,
		"keyctl":            250,
		"unshare":           272,
		"setns":             308,
		"ptrace":            101,
		"process_vm_readv":  310,
		"process_vm_writev": 311,
		"kcmp":              312,
		"bpf":               321,
		"userfaultfd":       323,
		"io_uring_setup":    425,
		"io_uring_enter":    426,
		"io_uring_register": 427,
		"name_to_handle_at": 303,
		"open_by_handle_at": 304,
		"perf_event_open":   298,
	}
	arm64Names := map[string]uint32{
		"mount":             40,
		"umount2":           39,
		"pivot_root":        41,
		"swapon":            224,
		"swapoff":           225,
		"reboot":            142,
		"sethostname":       161,
		"setdomainname":     162,
		"init_module":       105,
		"finit_module":      273,
		"delete_module":     106,
		"kexec_load":        104,
		"kexec_file_load":   294,
		"add_key":           217,
		"request_key":       218,
		"keyctl":            219,
		"unshare":           97,
		"setns":             268,
		"ptrace":            117,
		"process_vm_readv":  270,
		"process_vm_writev": 271,
		"kcmp":              272,
		"bpf":               280,
		"userfaultfd":       282,
		"io_uring_setup":    425,
		"io_uring_enter":    426,
		"io_uring_register": 427,
		"name_to_handle_at": 264,
		"open_by_handle_at": 265,
		"perf_event_open":   241,
	}
	tests := []struct {
		arch  string
		names map[string]uint32
	}{
		{arch: "amd64", names: amd64Names},
		{arch: "arm64", names: arm64Names},
	}
	for _, tc := range tests {
		t.Run(tc.arch, func(t *testing.T) {
			raw, err := BuildSeccompFilter(tc.arch)
			if err != nil {
				t.Fatalf("BuildSeccompFilter(%q) error = %v", tc.arch, err)
			}
			insns := decodeSeccompInsns(t, raw)
			got := map[uint32]bool{}
			for i, ins := range insns {
				if i >= 4 && ins.code == bpfOpJumpEq && ins.k != seccompAuditArchAmd64 && ins.k != seccompAuditArchArm64 {
					got[ins.k] = true
				}
			}
			var want []uint32
			for name, nr := range tc.names {
				want = append(want, nr)
				if !got[nr] {
					t.Errorf("%s filter missing deny syscall %s (%d)", tc.arch, name, nr)
				}
				// Interpreter check: every required deny nr returns EPERM.
				audit := seccompAuditArchAmd64
				if tc.arch == "arm64" {
					audit = seccompAuditArchArm64
				}
				if ret := runSeccompFilter(t, raw, audit, nr); ret != (seccompRetErrno | seccompErrnoEPERM) {
					t.Errorf("%s syscall %s (%d) action = 0x%x, want ERRNO|EPERM", tc.arch, name, nr, ret)
				}
			}
			sort.Slice(want, func(i, j int) bool { return want[i] < want[j] })
			var gotList []uint32
			for nr := range got {
				gotList = append(gotList, nr)
			}
			sort.Slice(gotList, func(i, j int) bool { return gotList[i] < gotList[j] })
			if !reflect.DeepEqual(gotList, want) {
				t.Fatalf("%s deny list = %v, want %v", tc.arch, gotList, want)
			}
		})
	}
}

func TestSeccompFilterSemantics(t *testing.T) {
	amd64Filter, err := BuildSeccompFilter("amd64")
	if err != nil {
		t.Fatalf("amd64 filter error = %v", err)
	}
	arm64Filter, err := BuildSeccompFilter("arm64")
	if err != nil {
		t.Fatalf("arm64 filter error = %v", err)
	}
	const errnoEPERM = seccompRetErrno | seccompErrnoEPERM

	// Architecture mismatch kills the process.
	if got := runSeccompFilter(t, amd64Filter, seccompAuditArchArm64, 0); got != seccompRetKillProcess {
		t.Errorf("amd64 filter wrong arch action = 0x%x, want KILL_PROCESS", got)
	}
	if got := runSeccompFilter(t, arm64Filter, seccompAuditArchAmd64, 63); got != seccompRetKillProcess {
		t.Errorf("arm64 filter wrong arch action = 0x%x, want KILL_PROCESS", got)
	}
	// x32 syscall range is rejected on amd64.
	for _, nr := range []uint32{seccompX32SyscallBit, seccompX32SyscallBit | 1, 0xffffffff} {
		if got := runSeccompFilter(t, amd64Filter, seccompAuditArchAmd64, nr); got != seccompRetKillProcess {
			t.Errorf("amd64 x32 nr 0x%x action = 0x%x, want KILL_PROCESS", nr, got)
		}
	}
	// Normal syscalls are allowed.
	for _, nr := range []uint32{0, 1, 257} {
		if got := runSeccompFilter(t, amd64Filter, seccompAuditArchAmd64, nr); got != seccompRetAllow {
			t.Errorf("amd64 allowed nr %d action = 0x%x, want ALLOW", nr, got)
		}
	}
	for _, nr := range []uint32{0, 63, 64} {
		if got := runSeccompFilter(t, arm64Filter, seccompAuditArchArm64, nr); got != seccompRetAllow {
			t.Errorf("arm64 allowed nr %d action = 0x%x, want ALLOW", nr, got)
		}
	}
	// Representative denied syscalls return EPERM.
	for _, nr := range []uint32{165, 272, 321, 425} {
		if got := runSeccompFilter(t, amd64Filter, seccompAuditArchAmd64, nr); got != errnoEPERM {
			t.Errorf("amd64 denied nr %d action = 0x%x, want ERRNO|EPERM", nr, got)
		}
	}
	for _, nr := range []uint32{40, 97, 280, 425} {
		if got := runSeccompFilter(t, arm64Filter, seccompAuditArchArm64, nr); got != errnoEPERM {
			t.Errorf("arm64 denied nr %d action = 0x%x, want ERRNO|EPERM", nr, got)
		}
	}
	// Tables are arch-specific: amd64 mount=165 is allowed on arm64 and arm64
	// mount=40 is allowed on amd64.
	if got := runSeccompFilter(t, arm64Filter, seccompAuditArchArm64, 165); got != seccompRetAllow {
		t.Errorf("arm64 filter nr 165 action = 0x%x, want ALLOW (amd64-only deny)", got)
	}
	if got := runSeccompFilter(t, amd64Filter, seccompAuditArchAmd64, 40); got != seccompRetAllow {
		t.Errorf("amd64 filter nr 40 action = 0x%x, want ALLOW (arm64-only deny)", got)
	}
}

func TestBuildSeccompFilterUnsupportedArch(t *testing.T) {
	for _, arch := range []string{"", "386", "x86_64", "aarch64", "riscv64", "arm", "AMD64", "arm64v8"} {
		t.Run(arch, func(t *testing.T) {
			raw, err := BuildSeccompFilter(arch)
			if err == nil {
				t.Fatalf("BuildSeccompFilter(%q) succeeded, want fail-closed error", arch)
			}
			if raw != nil {
				t.Fatalf("BuildSeccompFilter(%q) returned bytes on error", arch)
			}
			var be *Error
			if !errors.As(err, &be) {
				t.Fatalf("error %T is not *Error: %v", err, err)
			}
			if !errors.Is(err, ErrSandboxUnavailable) {
				t.Errorf("error does not wrap ErrSandboxUnavailable: %v", err)
			}
			if be.Kind != ErrSandboxUnavailable {
				t.Errorf("Kind = %v, want ErrSandboxUnavailable", be.Kind)
			}
			if be.Code != "sandbox.unavailable" {
				t.Errorf("Code = %q, want sandbox.unavailable", be.Code)
			}
			if be.Diagnostic != "build.seccomp_unsupported_arch" {
				t.Errorf("Diagnostic = %q, want build.seccomp_unsupported_arch", be.Diagnostic)
			}
			if be.ExitCode() != 3 {
				t.Errorf("ExitCode() = %d, want 3", be.ExitCode())
			}
		})
	}
}
