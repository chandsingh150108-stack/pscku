// Command pscku-helper is pscku's fixed root-owned, non-setuid privileged
// helper. It accepts only the closed v1 helper request grammar from
// internal/helperproto, requires euid 0, appends a bounded structured
// pre-launch audit record to the fixed root-owned audit sink, and executes
// only the fixed absolute /usr/bin/pacman with the canonical argument vector
// produced by helperproto.Request.PacmanArgs.
//
// The helper never uses a shell, never inherits the caller's environment or
// working directory, never accepts caller-selected paths or pacman overrides,
// and never creates, opens, locks, or deletes pacman's db.lck. pacman's stdout
// and stderr are both mapped to the helper's stderr so pscku stdout remains
// reserved for requested data or one JSON envelope.
package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unsafe"

	"pscku/internal/elevation"
	"pscku/internal/helperproto"
)

const (
	// PacmanPath is the only executable this helper may launch.
	PacmanPath = "/usr/bin/pacman"

	// AuditDir and AuditFileName identify the fixed root-owned helper audit
	// sink. The production path is never caller-selected.
	AuditDir      = "/var/log/pscku"
	AuditFileName = "helper-audit.jsonl"
	AuditPath     = AuditDir + "/" + AuditFileName

	// AuditSchema identifies the structured JSONL audit record schema.
	AuditSchema = "pscku.helper.audit.v1"

	// AuditDirMode and AuditFileMode are the exact required permissions for
	// the fixed audit directory and file.
	AuditDirMode  = os.FileMode(0o700)
	AuditFileMode = os.FileMode(0o600)

	// MaxAuditRecordBytes bounds one encoded audit line (including its
	// trailing newline). It matches the protocol wire bound and comfortably
	// contains a maximum-size valid request with all validated targets.
	MaxAuditRecordBytes = helperproto.MaxWireBytes

	// HelperExitTransactionFailed is the deterministic helper exit status for
	// a pacman child that was started but did not exit successfully. It is
	// deliberately outside 0, 1, 64, 65, 75, 126, and 127 so the elevation
	// client maps it to transaction.failed instead of confusing it with
	// auth/policy failure, helper rejection, busy, or elevator semantics.
	HelperExitTransactionFailed = 66

	// ExitRejected, ExitProtocolError, and ExitBusy reuse the helper-owned
	// exit codes defined by internal/elevation.
	ExitRejected      = elevation.HelperExitRejected
	ExitProtocolError = elevation.HelperExitProtocolError
	ExitBusy          = elevation.HelperExitBusy

	maxHelperMessageBytes = 255
)

const (
	auditEventPreLaunch  = "pre_launch"
	auditEventCompletion = "completion"

	auditDecisionAccepted = "accepted"
	auditDecisionDenied   = "denied"

	outcomeSuccess     = "success"
	outcomeSpawnFailed = "spawn_failed"
	outcomeSpawnBusy   = "spawn_busy"
	outcomeChildExit   = "child_exit"
	outcomeChildSignal = "child_signal"
)

const (
	reasonNotRoot          = "not_root"
	reasonInvalidRequest   = "invalid_request"
	reasonMappingFailed    = "mapping_failed"
	reasonAuditUnavailable = "audit_unavailable"
	reasonSpawnFailed      = "spawn_failed"
	reasonSpawnBusy        = "spawn_busy"
)

var errAuditUnavailable = errors.New("helper: audit unavailable")
var errSpawnFailed = errors.New("helper: spawn unavailable")

// AuditRecord is one bounded, structured helper audit event. Only validated
// request fields and closed reason/outcome tokens are ever placed in it; raw
// invalid input, caller environment, child output, and underlying errors are
// never included.
type AuditRecord struct {
	Schema      string   `json:"schema"`
	Timestamp   string   `json:"ts"`
	Event       string   `json:"event"`
	Protocol    int      `json:"protocol_version"`
	Action      string   `json:"action,omitempty"`
	Targets     []string `json:"targets"`
	TargetCount int      `json:"target_count"`
	Decision    string   `json:"decision"`
	Reason      string   `json:"reason,omitempty"`
	ErrorCode   string   `json:"error_code,omitempty"`
	Command     string   `json:"command,omitempty"`
	ArgvDigest  string   `json:"argv_digest,omitempty"`
	Outcome     string   `json:"outcome,omitempty"`
	ExitCode    *int     `json:"exit_code,omitempty"`
	Signal      *int     `json:"signal,omitempty"`
	DurationMS  *int64   `json:"duration_ms,omitempty"`
}

// AuditSink appends one bounded audit record. The production implementation is
// FileAuditSink; tests inject fakes and never touch /var/log.
type AuditSink interface {
	Write(record AuditRecord) error
}

// FileAuditSink appends bounded JSONL records to a private root-owned file.
// Production uses the fixed AuditDir/AuditFileName constants and ExpectedUID
// 0; tests use a temporary private directory owned by the test process.
type FileAuditSink struct {
	Dir         string
	FileName    string
	ExpectedUID int
}

// Command is the complete, sanitized child invocation specification.
type Command struct {
	Path   string
	Args   []string
	Env    []string
	Dir    string
	Stdin  io.Reader
	Stdout io.Writer
	Stderr io.Writer
}

// Result describes a runner outcome. Started is false only when no child
// process was started. ExitCode and Signal are meaningful when Started is
// true; Signal is nonzero when the child was terminated by a signal.
type Result struct {
	Started  bool
	ExitCode int
	Signal   syscall.Signal
}

// Runner executes one fully specified child command. Implementations must not
// use a shell or inherit the caller's environment. Tests inject fakes and
// never execute a real pacman/sudo process.
type Runner interface {
	Run(cmd Command) (Result, error)
}

// RunnerFunc adapts a function to Runner.
type RunnerFunc func(cmd Command) (Result, error)

// Run implements Runner.
func (f RunnerFunc) Run(cmd Command) (Result, error) {
	if f == nil {
		return Result{}, errSpawnFailed
	}
	return f(cmd)
}

// Dependencies are the injectable seams used by Run. Production main supplies
// real euid, ExecRunner, the fixed FileAuditSink, os.Stdin/os.Stderr, and
// time.Now. Nil seams fail closed: nil Euid is treated as non-root, nil Audit
// prevents any spawn, nil CheckTTY rejects unattended invocation, and nil
// Runner reports a spawn failure.
type Dependencies struct {
	Euid     func() int
	Runner   Runner
	Audit    AuditSink
	Stdin    io.Reader
	Stderr   io.Writer
	Now      func() time.Time
	CheckTTY func() bool
}

// ExecRunner is the production Runner. It uses os/exec directly (never a
// shell), requires the fixed pacman path and working directory, supplies only
// the command's explicit environment, and marks inherited file descriptors
// close-on-exec before starting the child.
type ExecRunner struct{}

// Run implements Runner.
func (ExecRunner) Run(cmd Command) (Result, error) {
	if cmd.Path != PacmanPath || cmd.Dir != elevation.WorkingDirectory {
		return Result{}, errSpawnFailed
	}
	if err := markInheritedFDsCloseOnExec(); err != nil {
		return Result{}, errSpawnFailed
	}
	c := exec.Command(cmd.Path, cmd.Args...)
	c.Dir = cmd.Dir
	env := make([]string, len(cmd.Env))
	copy(env, cmd.Env)
	c.Env = env
	c.Stdin = cmd.Stdin
	c.Stdout = cmd.Stdout
	c.Stderr = cmd.Stderr

	if err := c.Start(); err != nil {
		return Result{}, err
	}
	if err := c.Wait(); err != nil {
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			if ws, ok := exitErr.Sys().(syscall.WaitStatus); ok {
				if ws.Signaled() {
					return Result{Started: true, ExitCode: -1, Signal: ws.Signal()}, nil
				}
				return Result{Started: true, ExitCode: ws.ExitStatus()}, nil
			}
			return Result{Started: true, ExitCode: exitErr.ExitCode()}, nil
		}
		return Result{Started: true, ExitCode: -1}, err
	}
	return Result{Started: true, ExitCode: 0}, nil
}

// FixedEnvironment returns a fresh copy of the fixed child environment
// allowlist. The caller's environment is never read or passed through.
func FixedEnvironment() []string {
	return []string{
		"LC_ALL=C",
		"LANG=C",
		"PATH=" + elevation.FixedPathValue,
	}
}

func productionDependencies() Dependencies {
	return Dependencies{
		Euid:   os.Geteuid,
		Runner: ExecRunner{},
		Audit: &FileAuditSink{
			Dir:         AuditDir,
			FileName:    AuditFileName,
			ExpectedUID: 0,
		},
		Stdin:    os.Stdin,
		Stderr:   os.Stderr,
		Now:      time.Now,
		CheckTTY: productionTTYCheck,
	}
}

// productionTTYCheck requires both stdin and stderr to be interactive
// terminals. The helper is the authoritative privileged boundary and must not
// rely solely on the unprivileged caller to preserve pacman prompts.
func productionTTYCheck() bool {
	return isTerminalFD(os.Stdin.Fd()) && isTerminalFD(os.Stderr.Fd())
}

func isTerminalFD(fd uintptr) bool {
	var termios syscall.Termios
	_, _, errno := syscall.Syscall(syscall.SYS_IOCTL, fd, uintptr(syscall.TCGETS), uintptr(unsafe.Pointer(&termios)))
	return errno == 0
}

func main() {
	os.Exit(Run(os.Args[1:], productionDependencies()))
}

// Run validates argv, writes the mandatory pre-launch audit record, and
// executes pacman through the injected runner. It returns the helper process
// exit status: 0 on pacman success, 64 for rejection/policy refusal, 65 for
// protocol/mapping/spawn failure, 75 for spawn busy, and 66 when a started
// pacman child exits unsuccessfully or is signaled.
func Run(args []string, deps Dependencies) int {
	now := deps.Now
	if now == nil {
		now = time.Now
	}
	stderr := deps.Stderr
	if stderr == nil {
		stderr = io.Discard
	}

	if deps.Euid == nil || deps.Euid() != 0 {
		recordDenied(deps.Audit, now(), reasonNotRoot, "")
		writeBoundedError(stderr, rejectionLine(reasonNotRoot))
		return ExitRejected
	}

	req, err := helperproto.DecodeArgs(args)
	if err != nil {
		recordDenied(deps.Audit, now(), reasonInvalidRequest, helperProtoErrorCode(err))
		writeBoundedError(stderr, rejectionLine(reasonInvalidRequest))
		return ExitRejected
	}

	pacmanArgs, err := req.PacmanArgs()
	if err != nil || !pacmanArgsMatch(req, pacmanArgs) {
		code := reasonMappingFailed
		if err != nil {
			code = helperProtoErrorCode(err)
		}
		recordDenied(deps.Audit, now(), reasonMappingFailed, code)
		writeBoundedError(stderr, rejectionLine(reasonMappingFailed))
		return ExitProtocolError
	}

	if deps.CheckTTY == nil || !deps.CheckTTY() {
		recordDenied(deps.Audit, now(), "unattended_unsupported", "policy.unattended_unsupported")
		writeBoundedError(stderr, rejectionLine("unattended_unsupported"))
		return ExitRejected
	}

	cmd := Command{
		Path:   PacmanPath,
		Args:   pacmanArgs,
		Env:    FixedEnvironment(),
		Dir:    elevation.WorkingDirectory,
		Stdin:  deps.Stdin,
		Stdout: stderr,
		Stderr: stderr,
	}

	targets := cloneTargets(req.Operands)
	accepted := AuditRecord{
		Schema:      AuditSchema,
		Timestamp:   formatTimestamp(now()),
		Event:       auditEventPreLaunch,
		Protocol:    helperproto.ProtocolVersion,
		Action:      string(req.Action),
		Targets:     targets,
		TargetCount: len(targets),
		Decision:    auditDecisionAccepted,
		Command:     cmd.Path,
		ArgvDigest:  commandDigest(cmd.Path, cmd.Args),
	}

	if deps.Audit == nil {
		writeBoundedError(stderr, rejectionLine(reasonAuditUnavailable))
		return ExitRejected
	}
	if err := deps.Audit.Write(accepted); err != nil {
		writeBoundedError(stderr, rejectionLine(reasonAuditUnavailable))
		return ExitRejected
	}

	if deps.Runner == nil {
		writeCompletionAudit(deps.Audit, accepted, now(), outcomeSpawnFailed, nil, nil, 0)
		writeBoundedError(stderr, rejectionLine(reasonSpawnFailed))
		return ExitProtocolError
	}

	started := now()
	res, runErr := deps.Runner.Run(cmd)
	finished := now()
	durationMS := finished.Sub(started).Milliseconds()
	if durationMS < 0 {
		durationMS = 0
	}

	if runErr != nil && !res.Started {
		if errors.Is(runErr, syscall.EBUSY) || errors.Is(runErr, syscall.ETXTBSY) {
			writeCompletionAudit(deps.Audit, accepted, finished, outcomeSpawnBusy, nil, nil, durationMS)
			writeBoundedError(stderr, busyLine(reasonSpawnBusy))
			return ExitBusy
		}
		writeCompletionAudit(deps.Audit, accepted, finished, outcomeSpawnFailed, nil, nil, durationMS)
		writeBoundedError(stderr, rejectionLine(reasonSpawnFailed))
		return ExitProtocolError
	}
	if !res.Started {
		writeCompletionAudit(deps.Audit, accepted, finished, outcomeSpawnFailed, nil, nil, durationMS)
		writeBoundedError(stderr, rejectionLine(reasonSpawnFailed))
		return ExitProtocolError
	}

	if res.Signal != 0 {
		sig := int(res.Signal)
		writeCompletionAudit(deps.Audit, accepted, finished, outcomeChildSignal, nil, &sig, durationMS)
		writeBoundedError(stderr, transactionLine("signal="+strconv.Itoa(sig)))
		return HelperExitTransactionFailed
	}

	if runErr != nil {
		var exitPtr *int
		detail := "wait_failed"
		if res.ExitCode > 0 {
			code := res.ExitCode
			exitPtr = &code
			detail = "exit_code=" + strconv.Itoa(code)
		}
		writeCompletionAudit(deps.Audit, accepted, finished, outcomeChildExit, exitPtr, nil, durationMS)
		writeBoundedError(stderr, transactionLine(detail))
		return HelperExitTransactionFailed
	}

	if res.ExitCode != 0 {
		code := res.ExitCode
		writeCompletionAudit(deps.Audit, accepted, finished, outcomeChildExit, &code, nil, durationMS)
		writeBoundedError(stderr, transactionLine("exit_code="+strconv.Itoa(code)))
		return HelperExitTransactionFailed
	}

	zero := 0
	writeCompletionAudit(deps.Audit, accepted, finished, outcomeSuccess, &zero, nil, durationMS)
	return 0
}

func helperProtoErrorCode(err error) string {
	var pe *helperproto.Error
	if errors.As(err, &pe) && pe != nil && pe.Code != "" {
		return string(pe.Code)
	}
	return reasonInvalidRequest
}

// pacmanArgsMatch verifies the exact fixed mapping as defense in depth on top
// of helperproto.PacmanArgs's own validation.
func pacmanArgsMatch(req helperproto.Request, args []string) bool {
	var prefix []string
	switch req.Action {
	case helperproto.ActionInstall:
		prefix = []string{"-S", "--needed", "--color", "never", "--"}
	case helperproto.ActionRemove:
		prefix = []string{"-R", "--color", "never", "--"}
	case helperproto.ActionFullUpgrade:
		if len(args) != 3 || args[0] != "-Syu" || args[1] != "--color" || args[2] != "never" {
			return false
		}
		return len(req.Operands) == 0
	default:
		return false
	}
	if len(args) != len(prefix)+len(req.Operands) {
		return false
	}
	for i := range prefix {
		if args[i] != prefix[i] {
			return false
		}
	}
	for i, op := range req.Operands {
		if args[len(prefix)+i] != op {
			return false
		}
	}
	return true
}

func recordDenied(sink AuditSink, ts time.Time, reason, errorCode string) {
	if sink == nil {
		return
	}
	rec := AuditRecord{
		Schema:      AuditSchema,
		Timestamp:   formatTimestamp(ts),
		Event:       auditEventPreLaunch,
		Protocol:    helperproto.ProtocolVersion,
		Targets:     []string{},
		TargetCount: 0,
		Decision:    auditDecisionDenied,
		Reason:      reason,
		ErrorCode:   errorCode,
	}
	_ = sink.Write(rec)
}

func writeCompletionAudit(sink AuditSink, base AuditRecord, ts time.Time, outcome string, exitCode, signal *int, durationMS int64) {
	if sink == nil {
		return
	}
	rec := base
	rec.Timestamp = formatTimestamp(ts)
	rec.Event = auditEventCompletion
	rec.Targets = cloneTargets(base.Targets)
	rec.Outcome = outcome
	rec.ExitCode = cloneInt(exitCode)
	rec.Signal = cloneInt(signal)
	d := durationMS
	if d < 0 {
		d = 0
	}
	rec.DurationMS = &d
	_ = sink.Write(rec)
}

func cloneInt(in *int) *int {
	if in == nil {
		return nil
	}
	v := *in
	return &v
}

func cloneTargets(in []string) []string {
	out := make([]string, len(in))
	copy(out, in)
	return out
}

func formatTimestamp(t time.Time) string {
	return t.UTC().Format("2006-01-02T15:04:05.000Z")
}

func commandDigest(path string, args []string) string {
	h := sha256.New()
	_, _ = h.Write([]byte(path))
	for _, arg := range args {
		_, _ = h.Write([]byte{0})
		_, _ = h.Write([]byte(arg))
	}
	return "sha256:" + hex.EncodeToString(h.Sum(nil))
}

func rejectionLine(reason string) string {
	return elevation.CodeHelperRejected + ": " + reason
}

func busyLine(reason string) string {
	return elevation.CodeEnvironmentLockBusy + ": " + reason
}

func transactionLine(detail string) string {
	return elevation.CodeTransactionFailed + ": " + detail
}

func writeBoundedError(w io.Writer, line string) {
	if w == nil {
		return
	}
	line = strings.Map(func(r rune) rune {
		if r == '\r' || r == '\n' {
			return -1
		}
		return r
	}, line)
	if len(line) > maxHelperMessageBytes {
		line = line[:maxHelperMessageBytes]
	}
	_, _ = io.WriteString(w, line+"\n")
}

// Write appends one bounded JSONL audit record to the private file. The
// directory and file must already satisfy fixed root ownership, exact 0700 /
// 0600 permissions, regular non-symlink type, and single-link constraints;
// failures fail closed without spawning.
func (s *FileAuditSink) Write(record AuditRecord) error {
	if s == nil {
		return errAuditUnavailable
	}
	if err := s.validateConfig(); err != nil {
		return errAuditUnavailable
	}
	payload, err := encodeAuditRecord(record)
	if err != nil {
		return errAuditUnavailable
	}
	dirCreated, err := s.ensurePrivateDir()
	if err != nil {
		return errAuditUnavailable
	}
	path := filepath.Join(s.Dir, s.FileName)
	f, created, err := s.openAuditFile(path)
	if err != nil {
		return errAuditUnavailable
	}
	closed := false
	defer func() {
		if !closed {
			_ = f.Close()
		}
	}()
	if created {
		if err := f.Chmod(AuditFileMode); err != nil {
			return errAuditUnavailable
		}
	}
	if err := verifyAuditFile(f, s.ExpectedUID); err != nil {
		return errAuditUnavailable
	}
	if err := flockExclusive(f); err != nil {
		return errAuditUnavailable
	}
	locked := true
	defer func() {
		if locked {
			_ = syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
		}
	}()
	if err := writeFull(f, payload); err != nil {
		return errAuditUnavailable
	}
	if err := f.Sync(); err != nil {
		return errAuditUnavailable
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_UN); err != nil {
		return errAuditUnavailable
	}
	locked = false
	if err := f.Close(); err != nil {
		return errAuditUnavailable
	}
	closed = true
	if created {
		if err := syncDir(s.Dir); err != nil {
			return errAuditUnavailable
		}
	}
	if dirCreated {
		if err := syncDir(filepath.Dir(s.Dir)); err != nil {
			return errAuditUnavailable
		}
	}
	return nil
}

func (s *FileAuditSink) validateConfig() error {
	if !filepath.IsAbs(s.Dir) {
		return errAuditUnavailable
	}
	if s.FileName == "" || s.FileName == "." || s.FileName == ".." || filepath.Base(s.FileName) != s.FileName || strings.ContainsAny(s.FileName, `/\`) {
		return errAuditUnavailable
	}
	if s.ExpectedUID < 0 || os.Geteuid() != s.ExpectedUID {
		return errAuditUnavailable
	}
	return nil
}

func (s *FileAuditSink) ensurePrivateDir() (bool, error) {
	info, err := os.Lstat(s.Dir)
	created := false
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			return false, errAuditUnavailable
		}
		mkErr := os.Mkdir(s.Dir, AuditDirMode)
		if mkErr == nil {
			created = true
			if chErr := os.Chmod(s.Dir, AuditDirMode); chErr != nil {
				return false, errAuditUnavailable
			}
		} else if !errors.Is(mkErr, os.ErrExist) {
			return false, errAuditUnavailable
		}
		info, err = os.Lstat(s.Dir)
		if err != nil {
			return false, errAuditUnavailable
		}
	}
	if err := verifyAuditDir(info, s.ExpectedUID); err != nil {
		return false, errAuditUnavailable
	}
	return created, nil
}

func verifyAuditDir(info os.FileInfo, expectedUID int) error {
	if info == nil || info.Mode()&os.ModeSymlink != 0 || !info.IsDir() || info.Mode().Perm() != AuditDirMode {
		return errAuditUnavailable
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok || int(st.Uid) != expectedUID {
		return errAuditUnavailable
	}
	return nil
}

func (s *FileAuditSink) openAuditFile(path string) (*os.File, bool, error) {
	createFlags := os.O_WRONLY | os.O_APPEND | os.O_CREATE | os.O_EXCL | syscall.O_NOFOLLOW | syscall.O_CLOEXEC
	f, err := os.OpenFile(path, createFlags, AuditFileMode)
	if err == nil {
		return f, true, nil
	}
	if !errors.Is(err, os.ErrExist) {
		return nil, false, errAuditUnavailable
	}
	appendFlags := os.O_WRONLY | os.O_APPEND | syscall.O_NOFOLLOW | syscall.O_CLOEXEC
	f, err = os.OpenFile(path, appendFlags, 0)
	if err != nil {
		return nil, false, errAuditUnavailable
	}
	return f, false, nil
}

func verifyAuditFile(f *os.File, expectedUID int) error {
	info, err := f.Stat()
	if err != nil {
		return errAuditUnavailable
	}
	if !info.Mode().IsRegular() || info.Mode().Perm() != AuditFileMode {
		return errAuditUnavailable
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok || int(st.Uid) != expectedUID || st.Nlink != 1 {
		return errAuditUnavailable
	}
	return nil
}

func flockExclusive(f *os.File) error {
	for {
		err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX)
		if err == nil {
			return nil
		}
		if err == syscall.EINTR {
			continue
		}
		return err
	}
}

func writeFull(f *os.File, payload []byte) error {
	for len(payload) > 0 {
		n, err := f.Write(payload)
		if err != nil {
			return err
		}
		if n <= 0 {
			return io.ErrShortWrite
		}
		payload = payload[n:]
	}
	return nil
}

func syncDir(dir string) error {
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	syncErr := d.Sync()
	closeErr := d.Close()
	if syncErr != nil || closeErr != nil {
		return errAuditUnavailable
	}
	return nil
}

func encodeAuditRecord(record AuditRecord) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(record); err != nil {
		return nil, errAuditUnavailable
	}
	data := bytes.TrimSuffix(buf.Bytes(), []byte("\n"))
	if len(data) == 0 || len(data)+1 > MaxAuditRecordBytes {
		return nil, errAuditUnavailable
	}
	if bytes.IndexAny(data, "\r\n") >= 0 {
		return nil, errAuditUnavailable
	}
	out := make([]byte, 0, len(data)+1)
	out = append(out, data...)
	out = append(out, '\n')
	return out, nil
}

func markInheritedFDsCloseOnExec() error {
	entries, err := os.ReadDir("/proc/self/fd")
	if err != nil {
		return err
	}
	for _, ent := range entries {
		fd, convErr := strconv.Atoi(ent.Name())
		if convErr != nil || fd <= 2 {
			continue
		}
		syscall.CloseOnExec(fd)
	}
	return nil
}
