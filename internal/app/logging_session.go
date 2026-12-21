package app

import (
	"os"
	"path/filepath"
	"regexp"
	"sync"
	"time"

	"pscku/internal/buildinfo"
	"pscku/internal/errs"
	"pscku/internal/logging"
)

// logSession is a per-invocation lazy structured-logging session. It never
// inspects unexported fields of logging.Logger and swallows every failure.
type logSession struct {
	mu       sync.Mutex
	app      *App
	inv      *invocation
	init     bool
	inactive bool
	lg       *logging.Logger
}

// logSession lazily allocates the wrapper without calling the logger factory.
func (inv *invocation) logSession() *logSession {
	if inv == nil {
		return nil
	}
	if inv.log == nil {
		inv.log = &logSession{app: inv.app, inv: inv}
	}
	return inv.log
}

// ensure returns the invocation logger, constructing it at most once after
// the eligibility gate. Any ineligibility or construction failure makes the
// session silently inactive for the rest of the invocation.
func (s *logSession) ensure() *logging.Logger {
	if s == nil || s.app == nil || s.inv == nil {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.init {
		return s.lg
	}
	s.init = true
	if s.inactive {
		return nil
	}
	if !s.eligibleLocked() {
		s.inactive = true
		return nil
	}
	a := s.app
	cfg := logging.Config{
		Dir:          s.inv.p.LogsDir,
		Component:    logging.ComponentCLI,
		AppVersion:   a.logAppVersion(),
		InvocationID: a.deps.InvocationID,
		Now:          a.now,
		Euid:         a.deps.Euid,
		Operational:  logging.Rotation{},
		Audit:        logging.Rotation{},
		Level:        "",
		Quiet:        false,
		Disabled:     false,
		LockWait:     0,
	}
	factory := a.deps.NewLogger
	if factory == nil {
		factory = logging.New
	}
	lg, err := factory(cfg)
	if err != nil || lg == nil {
		s.inactive = true
		s.lg = nil
		return nil
	}
	s.lg = lg
	return s.lg
}

func (s *logSession) eligibleLocked() bool {
	a := s.app
	euid := a.deps.Euid
	if euid == nil {
		euid = os.Geteuid
	}
	if euid() == 0 {
		return false
	}
	p := s.inv.p
	if !p.StateAvailable || p.LogsDir == "" {
		return false
	}
	if filepath.Dir(p.LogFile) != p.LogsDir || filepath.Dir(p.AuditLog) != p.LogsDir {
		return false
	}
	return true
}

func (a *App) logAppVersion() string {
	if a != nil && a.deps.AppVersion != "" {
		return a.deps.AppVersion
	}
	return buildinfo.VersionString()
}

// --- typed allowlist projection wrapper methods -----------------------------

const maxLogNumeric = int64(1 << 53)

var (
	logOperationSet = map[string]struct{}{
		"install": {}, "remove": {}, "upgrade": {},
		"source.add": {}, "source.remove": {}, "source.enable": {}, "source.disable": {},
		"repair": {},
	}
	logResultSet = map[string]struct{}{
		"success": {}, "failure": {}, "cancelled": {},
	}
	logErrorCodeRe  = regexp.MustCompile(`^[a-z][a-z0-9_-]*(\.[a-z0-9_-]+)*$`)
	logPackageRe    = regexp.MustCompile(`^[A-Za-z0-9@._+/-]{1,128}$`)
	logCommitRe     = regexp.MustCompile(`^([0-9a-f]{40}|[0-9a-f]{64})$`)
	logApprovalIDRe = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

func validLogOperation(op string) bool {
	_, ok := logOperationSet[op]
	return ok
}

func validLogFinishResult(result string) bool {
	_, ok := logResultSet[result]
	return ok
}

func validLogErrorCode(code string) bool {
	return code != "" && len(code) <= logging.MaxFieldBytes && logErrorCodeRe.MatchString(code)
}

func validLogPackageBase(v string) bool {
	return logPackageRe.MatchString(v)
}

func validLogCommit(v string) bool {
	return logCommitRe.MatchString(v)
}

func validLogCount(v int) bool {
	return v >= 0 && int64(v) <= maxLogNumeric
}

func validLogDuration(p *int64) bool {
	if p == nil || *p < 0 {
		return true
	}
	return *p <= maxLogNumeric
}

func logDurationField(p *int64) *int64 {
	if p == nil || *p < 0 {
		return nil
	}
	v := *p
	return &v
}

// logExitCodeField validates and copies an optional exit code; negative values
// are omitted defensively and out-of-range values drop the record.
func logExitCodeField(p *int) (*int, bool) {
	if p == nil {
		return nil, true
	}
	if *p < 0 {
		return nil, true
	}
	if int64(*p) > maxLogNumeric {
		return nil, false
	}
	v := *p
	return &v, true
}

func logTargetCountField(v int) (*int, bool) {
	if !validLogCount(v) {
		return nil, false
	}
	out := v
	return &out, true
}

func (s *logSession) commandStart(operation string, targetCount int) {
	if !validLogOperation(operation) {
		return
	}
	tc, ok := logTargetCountField(targetCount)
	if !ok {
		return
	}
	lg := s.ensure()
	if lg == nil {
		return
	}
	_ = lg.Info(logging.EventCommandStart, logging.Fields{
		Operation:   operation,
		TargetCount: tc,
	})
}

func (s *logSession) commandFinish(operation string, targetCount int, result, errorCode string, durationMS *int64) {
	if !validLogOperation(operation) || !validLogFinishResult(result) || !validLogDuration(durationMS) {
		return
	}
	if result != "success" && !validLogErrorCode(errorCode) {
		return
	}
	tc, ok := logTargetCountField(targetCount)
	if !ok {
		return
	}
	fields := logging.Fields{
		Operation:   operation,
		TargetCount: tc,
		Result:      result,
		DurationMS:  logDurationField(durationMS),
	}
	if result != "success" {
		fields.ErrorCode = errorCode
	}
	lg := s.ensure()
	if lg == nil {
		return
	}
	if result == "success" {
		_ = lg.Info(logging.EventCommandFinish, fields)
	} else {
		_ = lg.Warn(logging.EventCommandFinish, fields)
	}
}

func (s *logSession) transactionStart(operation string, targetCount int) {
	if !validLogOperation(operation) {
		return
	}
	tc, ok := logTargetCountField(targetCount)
	if !ok {
		return
	}
	lg := s.ensure()
	if lg == nil {
		return
	}
	_ = lg.Info(logging.EventTransactionStart, logging.Fields{
		Operation:   operation,
		Backend:     "pacman",
		TargetCount: tc,
	})
}

func (s *logSession) transactionFinish(operation string, targetCount int, result, errorCode string, durationMS *int64, exitCode *int) {
	if !validLogOperation(operation) || !validLogFinishResult(result) || !validLogDuration(durationMS) {
		return
	}
	if result != "success" && !validLogErrorCode(errorCode) {
		return
	}
	tc, ok := logTargetCountField(targetCount)
	if !ok {
		return
	}
	ec, ok := logExitCodeField(exitCode)
	if !ok {
		return
	}
	fields := logging.Fields{
		Operation:   operation,
		Backend:     "pacman",
		TargetCount: tc,
		Result:      result,
		DurationMS:  logDurationField(durationMS),
		ExitCode:    ec,
	}
	if result != "success" {
		fields.ErrorCode = errorCode
	}
	lg := s.ensure()
	if lg == nil {
		return
	}
	if result == "success" {
		_ = lg.Info(logging.EventTransactionFinish, fields)
	} else {
		_ = lg.Warn(logging.EventTransactionFinish, fields)
	}
}

func (s *logSession) buildStart(pkgbase, commit string) {
	if !validLogPackageBase(pkgbase) || !validLogCommit(commit) {
		return
	}
	lg := s.ensure()
	if lg == nil {
		return
	}
	_ = lg.Info(logging.EventBuildStart, logging.Fields{
		Sandbox:     "bwrap",
		PackageBase: pkgbase,
		Commit:      commit,
	})
}

func (s *logSession) buildFinish(pkgbase, commit, result, errorCode string, durationMS *int64, exitCode *int, artifactCount *int) {
	if !validLogPackageBase(pkgbase) || !validLogCommit(commit) ||
		!validLogFinishResult(result) || !validLogDuration(durationMS) {
		return
	}
	if result != "success" && !validLogErrorCode(errorCode) {
		return
	}
	ec, ok := logExitCodeField(exitCode)
	if !ok {
		return
	}
	var ac *int
	if result == "success" {
		if artifactCount == nil || *artifactCount < 1 || int64(*artifactCount) > maxLogNumeric {
			return
		}
		v := *artifactCount
		ac = &v
	}
	logRetained := false
	fields := logging.Fields{
		Sandbox:       "bwrap",
		PackageBase:   pkgbase,
		Commit:        commit,
		Result:        result,
		DurationMS:    logDurationField(durationMS),
		ExitCode:      ec,
		ArtifactCount: ac,
		LogRetained:   &logRetained,
	}
	if result != "success" {
		fields.ErrorCode = errorCode
	}
	lg := s.ensure()
	if lg == nil {
		return
	}
	if result == "success" {
		_ = lg.Info(logging.EventBuildFinish, fields)
	} else {
		_ = lg.Warn(logging.EventBuildFinish, fields)
	}
}

func (s *logSession) approvalChanged(action, approvalKind, approvalID, pkgbase, commit string) {
	if action != "approve" || approvalKind != "aur_review" {
		return
	}
	if !logApprovalIDRe.MatchString(approvalID) || !validLogPackageBase(pkgbase) || !validLogCommit(commit) {
		return
	}
	lg := s.ensure()
	if lg == nil {
		return
	}
	_ = lg.Info(logging.EventApprovalChanged, logging.Fields{
		Action:       action,
		ApprovalKind: approvalKind,
		ApprovalID:   approvalID,
		PackageBase:  pkgbase,
		Commit:       commit,
	})
}

// --- timing, outcome, and exit-code helpers ---------------------------------

// elapsedMS returns nil when end is before start, otherwise milliseconds.
func elapsedMS(start, end time.Time) *int64 {
	d := end.Sub(start)
	if d < 0 {
		return nil
	}
	ms := d.Milliseconds()
	return &ms
}

// classifyFinishResult maps a final error using the existing mapError path.
func classifyFinishResult(err error) (result, errorCode string) {
	if err == nil {
		return "success", ""
	}
	code := ""
	if fail := mapError(err); fail != nil && fail.err.Code != "" {
		code = fail.err.Code
	}
	if !validLogErrorCode(code) {
		code = errs.CodeRuntimeError
	}
	if code == errs.CodeCancelled {
		return "cancelled", code
	}
	return "failure", code
}

// includeExitCode applies contract rules for helper/build child statuses.
func includeExitCode(exit int, runErr error) *int {
	if runErr == nil {
		if exit < 0 {
			return nil
		}
		v := exit
		return &v
	}
	if exit > 0 {
		v := exit
		return &v
	}
	return nil
}
