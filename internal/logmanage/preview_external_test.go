package logmanage_test

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"pscku/internal/logmanage"
)

func mkPrivate(t *testing.T, path string) {
	t.Helper()
	if err := os.MkdirAll(path, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, 0o700); err != nil {
		t.Fatal(err)
	}
}

func newExternalLayout(t *testing.T, present bool) (base, logsDir string) {
	t.Helper()
	base = t.TempDir()
	state := filepath.Join(base, "state")
	mkPrivate(t, state)
	pscku := filepath.Join(state, "pscku")
	mkPrivate(t, pscku)
	logsDir = filepath.Join(pscku, "logs")
	if present {
		mkPrivate(t, logsDir)
	}
	return base, logsDir
}

func writeExternalLog(t *testing.T, logsDir, name string, data []byte) {
	t.Helper()
	p := filepath.Join(logsDir, name)
	if err := os.WriteFile(p, data, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(p, 0o600); err != nil {
		t.Fatal(err)
	}
}

func snapshotExternal(t *testing.T, base string) map[string]string {
	t.Helper()
	out := map[string]string{}
	err := filepath.Walk(base, func(path string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(base, path)
		if info.Mode()&os.ModeSymlink != 0 {
			target, _ := os.Readlink(path)
			out[rel] = "link:" + target
			return nil
		}
		if info.IsDir() {
			out[rel] = "dir:" + info.Mode().Perm().String()
			return nil
		}
		data, rerr := os.ReadFile(path)
		if rerr != nil {
			out[rel] = "unreadable"
			return nil
		}
		out[rel] = info.Mode().Perm().String() + ":" + string(data)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func requireCancelledPlan(t *testing.T, err error) {
	t.Helper()
	var le *logmanage.Error
	if !errors.As(err, &le) {
		t.Fatalf("err = %v, want *logmanage.Error", err)
	}
	if le.Code != "cancelled" || le.Operation != "logs.purge" || le.Reason != "plan_changed" {
		t.Fatalf("error = %+v", le)
	}
	d := le.Details()
	want := map[string]any{"operation": "logs.purge", "reason": "plan_changed"}
	if !reflect.DeepEqual(d, want) {
		t.Fatalf("details = %#v want %#v", d, want)
	}
}

func TestExternalPurgePreviewOpacityShape(t *testing.T) {
	typ := reflect.TypeOf(logmanage.PurgePreview{})
	if typ.NumField() != 3 {
		t.Fatalf("PurgePreview fields = %d, want 3", typ.NumField())
	}
	exported := map[string]bool{}
	for i := 0; i < typ.NumField(); i++ {
		f := typ.Field(i)
		if f.PkgPath == "" {
			exported[f.Name] = true
		} else if f.Name != "state" {
			t.Fatalf("unexpected unexported field %q", f.Name)
		}
	}
	if !exported["Exists"] || !exported["Summary"] || len(exported) != 2 {
		t.Fatalf("exported fields = %v", exported)
	}
}

func TestExternalNilZeroAndForgedPreviewFailClosed(t *testing.T) {
	base, logsDir := newExternalLayout(t, true)
	writeExternalLog(t, logsDir, "pscku.log", []byte("abc"))
	writeExternalLog(t, logsDir, "pscku.log.1", []byte("defg"))
	before := snapshotExternal(t, base)

	zero := logmanage.PurgePreview{}
	forged := logmanage.PurgePreview{
		Exists: true,
		Summary: logmanage.PurgeSummary{
			OperationalFiles: 2, OperationalBytes: 7, TotalFiles: 2, TotalBytes: 7,
		},
	}
	cases := []struct {
		name    string
		preview *logmanage.PurgePreview
	}{
		{"nil", nil},
		{"zero", &zero},
		{"forged", &forged},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := logmanage.Purge(context.Background(), logsDir, logmanage.Limits{}, tc.preview)
			requireCancelledPlan(t, err)
			if got := snapshotExternal(t, base); !reflect.DeepEqual(got, before) {
				t.Fatalf("forged preview mutated tree: before=%v after=%v", before, got)
			}
		})
	}
}

func TestExternalForeignPreviewRejectedZeroWrite(t *testing.T) {
	_, logsA := newExternalLayout(t, true)
	writeExternalLog(t, logsA, "pscku.log", []byte("a"))
	previewA, err := logmanage.PreviewPurge(context.Background(), logsA, logmanage.Limits{})
	if err != nil {
		t.Fatalf("preview A: %v", err)
	}
	baseB, logsB := newExternalLayout(t, true)
	writeExternalLog(t, logsB, "pscku.log", []byte("bb"))
	beforeB := snapshotExternal(t, baseB)
	_, err = logmanage.Purge(context.Background(), logsB, logmanage.Limits{}, &previewA)
	requireCancelledPlan(t, err)
	if got := snapshotExternal(t, baseB); !reflect.DeepEqual(got, beforeB) {
		t.Fatalf("foreign preview mutated B: before=%v after=%v", beforeB, got)
	}
	if _, err := os.Lstat(filepath.Join(logsB, "pscku.log.lock")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("foreign preview created lock in B: %v", err)
	}
}

func TestExternalExportedPreviewMutationIgnoredAndValueCopyValid(t *testing.T) {
	base, logsDir := newExternalLayout(t, true)
	writeExternalLog(t, logsDir, "pscku.log", []byte("abc"))
	writeExternalLog(t, logsDir, "pscku.log.1", []byte("defg"))
	writeExternalLog(t, logsDir, "pscku-audit.log", []byte("audit"))
	writeExternalLog(t, filepath.Join(logsDir), "keep.txt", []byte("keep"))

	preview, err := logmanage.PreviewPurge(context.Background(), logsDir, logmanage.Limits{})
	if err != nil {
		t.Fatalf("preview: %v", err)
	}
	if !preview.Exists || preview.Summary.TotalFiles != 3 || preview.Summary.TotalBytes != 12 {
		t.Fatalf("preview summary = %+v", preview.Summary)
	}
	if _, err := os.Lstat(filepath.Join(logsDir, "pscku.log.lock")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("preview created a lock: %v", err)
	}

	// Value copy is valid; mutating exported fields must not alter the plan.
	copied := preview
	copied.Exists = false
	copied.Summary = logmanage.PurgeSummary{
		OperationalFiles: 999, OperationalBytes: 999999, TotalFiles: 999,
		TotalBytes: 999999, UnknownEntriesPreserved: 77, LocksCreated: 9,
	}
	report, err := logmanage.Purge(context.Background(), logsDir, logmanage.Limits{}, &copied)
	if err != nil {
		t.Fatalf("purge copy: %v", err)
	}
	if report.DryRun || !report.Exists {
		t.Fatalf("report = %+v", report)
	}
	want := logmanage.PurgeSummary{
		OperationalFiles:        2,
		OperationalBytes:        3 + 4,
		AuditFiles:              1,
		AuditBytes:              5,
		TotalFiles:              3,
		TotalBytes:              12,
		VanishedFiles:           0,
		VanishedBytes:           0,
		UnknownEntriesPreserved: 1,
		LocksCreated:            2,
	}
	if report.Summary != want {
		t.Fatalf("report summary = %+v, want %+v", report.Summary, want)
	}
	for _, name := range []string{"pscku.log", "pscku.log.1", "pscku-audit.log"} {
		if _, err := os.Lstat(filepath.Join(logsDir, name)); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("%s not removed: %v", name, err)
		}
	}
	if data, err := os.ReadFile(filepath.Join(logsDir, "keep.txt")); err != nil || string(data) != "keep" {
		t.Fatalf("unknown keep.txt altered: %q, %v", data, err)
	}
	for _, name := range []string{"pscku.log.lock", "pscku-audit.log.lock"} {
		fi, err := os.Lstat(filepath.Join(logsDir, name))
		if err != nil || fi.Mode().Perm() != 0o600 {
			t.Fatalf("lock %s = %v, %v", name, fi, err)
		}
	}
	_ = base
}

func TestExternalZeroPreviewOnAbsentLogsDirZeroWrite(t *testing.T) {
	base, logsDir := newExternalLayout(t, false)
	before := snapshotExternal(t, base)
	zero := logmanage.PurgePreview{}
	_, err := logmanage.Purge(context.Background(), logsDir, logmanage.Limits{}, &zero)
	requireCancelledPlan(t, err)
	if got := snapshotExternal(t, base); !reflect.DeepEqual(got, before) {
		t.Fatalf("zero preview absent created paths: %v", got)
	}
}
