//go:build !linux

package buildsandbox

import (
	"context"
	"time"
)

// DefaultBuildTimeout is the hard wall-clock limit applied to a sandboxed
// build when the caller context has no earlier deadline.
const DefaultBuildTimeout = 30 * time.Minute

// BuildResult reports the outcome of a sandboxed build invocation.
type BuildResult struct {
	ExitCode int
	TimedOut bool
	Duration time.Duration
}

// InvocationRunner executes a fully constructed, validated sandbox
// Invocation.
type InvocationRunner interface {
	RunInvocation(ctx context.Context, inv Invocation) (BuildResult, error)
}

// BwrapRunner is the production sandbox runner. On non-Linux platforms the
// sandbox is unavailable and RunInvocation fails closed.
type BwrapRunner struct{}

// NewBwrapRunner returns a runner that reports sandbox.unavailable on
// non-Linux platforms.
func NewBwrapRunner() *BwrapRunner {
	return &BwrapRunner{}
}

// RunInvocation always fails closed on non-Linux platforms.
func (r *BwrapRunner) RunInvocation(ctx context.Context, inv Invocation) (BuildResult, error) {
	if ctx == nil {
		return BuildResult{}, invalidRequestError("nil context")
	}
	return BuildResult{}, sandboxUnavailableError("sandbox is only supported on Linux", nil)
}
