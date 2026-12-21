package orphanacq

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"pscku/internal/orphan"
	"pscku/internal/pacman"
	"pscku/internal/pacmanconf"
)

func TestErrorStringBoundedAndNoLeak(t *testing.T) {
	var nilErr *Error
	if got := nilErr.Error(); got != "orphanacq: error" {
		t.Fatalf("nil Error() = %q", got)
	}

	e := &Error{
		Code:    "source.unavailable",
		Reason:  "local_db_unavailable",
		Subject: "SECRET_SUBJECT",
		Field:   "SECRET_FIELD",
		Details: map[string]any{"operation": "remove", "reason": "local_db_unavailable", "secret": "SECRET_DETAIL"},
	}
	if got, want := e.Error(), "orphanacq: source.unavailable: local_db_unavailable"; got != want {
		t.Fatalf("Error() = %q, want %q", got, want)
	}
	if strings.Contains(e.Error(), "SECRET") {
		t.Fatalf("Error() leaked fields: %s", e.Error())
	}

	invalid := &Error{Code: "bad code / SECRET", Reason: strings.Repeat("a", maxErrorTokenBytes+1), Subject: "SECRET"}
	if got := invalid.Error(); strings.Contains(got, "SECRET") || strings.Contains(got, "bad code") || strings.Contains(got, strings.Repeat("a", 10)) {
		t.Fatalf("invalid tokens leaked: %q", got)
	}
	if got := (&Error{Code: "policy.refused"}).Error(); got != "orphanacq: policy.refused" {
		t.Fatalf("code-only Error() = %q", got)
	}
	if got := (&Error{Reason: "hold_candidate"}).Error(); got != "orphanacq: hold_candidate" {
		t.Fatalf("reason-only Error() = %q", got)
	}
	if got := (&Error{}).Error(); got != "orphanacq: refused" {
		t.Fatalf("empty Error() = %q", got)
	}
	if got := (&Error{Code: "policy.refused", Reason: "installed_metadata_invalid"}).Error(); got != "orphanacq: policy.refused: installed_metadata_invalid" {
		t.Fatalf("valid tokens Error() = %q", got)
	}
}

func assertNoSecretInError(t *testing.T, err error, secrets ...string) {
	t.Helper()
	var ae *Error
	if !errors.As(err, &ae) {
		t.Fatalf("error type = %T (%v), want *orphanacq.Error", err, err)
	}
	texts := []string{err.Error(), ae.Code, ae.Reason, ae.Subject, ae.Field, fmt.Sprint(ae.Details)}
	for _, secret := range secrets {
		for _, text := range texts {
			if strings.Contains(text, secret) {
				t.Fatalf("error leaked %q in %q", secret, text)
			}
		}
	}
}

func TestAcquireErrorsNeverLeakRawOutputOrSecrets(t *testing.T) {
	newAcq := func(t *testing.T, runner pacman.Runner) *Acquirer {
		t.Helper()
		db := newValidDBTree(t, "core")
		resolved := mustResolveTestConfig(t, testPacmanConfig(db, []string{"core"}))
		acq, err := New(runner, resolved, orphan.Policy{})
		if err != nil {
			t.Fatalf("New: %v", err)
		}
		return acq
	}

	t.Run("qii stderr secret", func(t *testing.T) {
		runner := newRecordingRunner()
		runner.enqueueResult(pacman.Result{Stdout: validQiiOutput(), Stderr: "TOP_SECRET_STDERR"}, nil)
		runner.enqueueResult(pacman.Result{Stdout: validSlqOutput()}, nil)
		_, err := newAcq(t, runner).Acquire(context.Background())
		requireAcqError(t, err, "source.unavailable", "local_db_unavailable")
		assertNoSecretInError(t, err, "TOP_SECRET_STDERR")
	})

	t.Run("qii malformed stdout secret", func(t *testing.T) {
		runner := newRecordingRunner()
		runner.enqueueResult(pacman.Result{Stdout: "Top Secret Stdout\n"}, nil)
		runner.enqueueResult(pacman.Result{Stdout: validSlqOutput()}, nil)
		_, err := newAcq(t, runner).Acquire(context.Background())
		requireAcqError(t, err, "policy.refused", "installed_metadata_invalid")
		assertNoSecretInError(t, err, "Top Secret Stdout")
	})

	t.Run("slq malformed stdout secret", func(t *testing.T) {
		runner := newRecordingRunner()
		runner.enqueueResult(pacman.Result{Stdout: validQiiOutput()}, nil)
		runner.enqueueResult(pacman.Result{Stdout: "bad\x00TOP_SECRET_SLQ\n"}, nil)
		_, err := newAcq(t, runner).Acquire(context.Background())
		requireAcqError(t, err, "policy.refused", "installed_metadata_invalid")
		assertNoSecretInError(t, err, "TOP_SECRET_SLQ")
	})

	t.Run("runner error secret", func(t *testing.T) {
		runner := newRecordingRunner()
		runner.enqueueResult(pacman.Result{}, errors.New("TOP_SECRET_RUNNER_ERROR"))
		_, err := newAcq(t, runner).Acquire(context.Background())
		requireAcqError(t, err, "source.unavailable", "local_db_unavailable")
		assertNoSecretInError(t, err, "TOP_SECRET_RUNNER_ERROR")
	})

	t.Run("config error secret", func(t *testing.T) {
		_, err := ResolveConfig(func() (*pacmanconf.Config, error) {
			return nil, errors.New("TOP_SECRET_CONFIG_ERROR")
		})
		requireAcqError(t, err, "config.unreadable", "pacman_config_unreadable")
		assertNoSecretInError(t, err, "TOP_SECRET_CONFIG_ERROR")
	})

	t.Run("marker content secret", func(t *testing.T) {
		db := newValidDBTree(t, "core")
		marker := filepath.Join(db, "local", "ALPM_DB_VERSION")
		if err := os.WriteFile(marker, []byte("TOP_SECRET_MARKER"), 0o644); err != nil {
			t.Fatalf("write marker: %v", err)
		}
		resolved := mustResolveTestConfig(t, testPacmanConfig(db, []string{"core"}))
		runner := newRecordingRunner()
		runner.enqueueResult(pacman.Result{Stdout: validQiiOutput()}, nil)
		runner.enqueueResult(pacman.Result{Stdout: validSlqOutput()}, nil)
		acq, _ := New(runner, resolved, orphan.Policy{})
		_, err := acq.Acquire(context.Background())
		requireAcqError(t, err, "source.unavailable", "local_db_version_invalid")
		assertNoSecretInError(t, err, "TOP_SECRET_MARKER", marker)
		if runner.callCount() != 0 {
			t.Fatalf("runner calls = %d, want 0", runner.callCount())
		}
	})

	t.Run("root override exact details", func(t *testing.T) {
		cfg := testPacmanConfig("/var/lib/pacman", []string{"core"})
		cfg.Options.RootDir = "/TOP_SECRET_ALT"
		_, err := ResolveConfig(func() (*pacmanconf.Config, error) { return cfg, nil })
		ae := requireAcqError(t, err, "policy.root_override_denied", "alternate_root_unsupported")
		want := map[string]any{"operation": "remove", "reason": "alternate_root_unsupported"}
		if !reflect.DeepEqual(ae.Details, want) {
			t.Fatalf("details = %#v, want exactly %#v", ae.Details, want)
		}
		assertNoSecretInError(t, err, "TOP_SECRET_ALT")
	})
}

func TestErrorMappingExactDetails(t *testing.T) {
	cases := []struct {
		name   string
		err    *Error
		code   string
		reason string
	}{
		{"query local", queryFailureError("local_db_unavailable"), "source.unavailable", "local_db_unavailable"},
		{"query sync", queryFailureError("sync_db_unavailable"), "source.unavailable", "sync_db_unavailable"},
		{"metadata", metadataInvalidError(), "policy.refused", "installed_metadata_invalid"},
		{"permission", preflightPermissionError(), "environment.permission", "orphan_preflight_permission"},
		{"runner missing", missingToolError("runner_unavailable"), "environment.missing_tool", "runner_unavailable"},
		{"pacman missing", missingToolError("pacman_unavailable"), "environment.missing_tool", "pacman_unavailable"},
		{"cancelled", cancelledError(), "cancelled", "orphan_query_cancelled"},
		{"config unreadable", configUnreadableError(), "config.unreadable", "pacman_config_unreadable"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if tc.err.Code != tc.code || tc.err.Reason != tc.reason {
				t.Fatalf("error = %#v, want %s/%s", tc.err, tc.code, tc.reason)
			}
			want := map[string]any{"operation": "remove", "reason": tc.reason}
			if !reflect.DeepEqual(tc.err.Details, want) {
				t.Fatalf("details = %#v, want exactly %#v", tc.err.Details, want)
			}
			if !strings.Contains(tc.err.Error(), tc.code) || !strings.Contains(tc.err.Error(), tc.reason) {
				t.Fatalf("Error() = %q", tc.err.Error())
			}
		})
	}

	root := rootOverrideError()
	wantRoot := map[string]any{"operation": "remove", "reason": "alternate_root_unsupported"}
	if root.Code != "policy.root_override_denied" || root.Reason != "alternate_root_unsupported" || !reflect.DeepEqual(root.Details, wantRoot) {
		t.Fatalf("root override error = %#v", root)
	}
	syntax := configSyntaxError("pacman_config_syntax", "db_path")
	if syntax.Code != "config.syntax" || syntax.Reason != "pacman_config_syntax" || syntax.Field != "db_path" {
		t.Fatalf("config syntax error = %#v", syntax)
	}
}
