package app

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"pscku/internal/paths"
)

func TestScanUnresolvedStateStates(t *testing.T) {
	for _, tc := range []struct {
		name    string
		body    string
		wantLen int
		wantErr bool
	}{
		{"opsjournal partial", `{"schema":"pscku.operation.checkpoint.v1","state":"partial","classification":"PARTIAL"}`, 1, false},
		{"opsjournal acknowledged", `{"schema":"pscku.operation.checkpoint.v1","state":"acknowledged","classification":"PARTIAL"}`, 0, false},
		{"opsjournal resolved", `{"schema":"pscku.operation.checkpoint.v1","state":"resolved","classification":"UNKNOWN_NEEDS_REVIEW"}`, 0, false},
		{"repair unresolved", `{"schema":"pscku.operation.checkpoint.v1","unresolved":true,"classification":"PARTIAL"}`, 1, false},
		{"repair resolved", `{"schema":"pscku.operation.checkpoint.v1","unresolved":false,"classification":"PARTIAL"}`, 0, false},
		{"missing checkpoint", "", 0, true},
		{"bad schema", `{"schema":"wrong","state":"partial"}`, 0, true},
		{"invalid state", `{"schema":"pscku.operation.checkpoint.v1","state":"weird"}`, 0, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			opDir := filepath.Join(root, "ops", "op-one")
			if err := os.MkdirAll(opDir, 0o700); err != nil {
				t.Fatal(err)
			}
			if tc.body != "" {
				if err := os.WriteFile(filepath.Join(opDir, "checkpoint.json"), []byte(tc.body), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			got, err := scanUnresolvedState(paths.Paths{StateAvailable: true, StateV1Dir: root})
			if (err != nil) != tc.wantErr {
				t.Fatalf("err = %v, wantErr %v", err, tc.wantErr)
			}
			if len(got) != tc.wantLen {
				t.Fatalf("unresolved = %+v, want %d", got, tc.wantLen)
			}
		})
	}
}

func TestResolvePacmanArchitecturesExpandsAuto(t *testing.T) {
	got := resolvePacmanArchitectures([]string{"auto"})
	if len(got) != 1 || got[0] == "auto" || got[0] == "" {
		t.Fatalf("auto = %#v, want concrete host arch", got)
	}
	if runtime.GOARCH == "amd64" && got[0] != "x86_64" {
		t.Fatalf("host arch mapping = %#v, want x86_64", got)
	}
	got = resolvePacmanArchitectures([]string{"auto", "any"})
	if len(got) != 2 || got[0] == "auto" || got[1] != "any" {
		t.Fatalf("auto+any = %#v", got)
	}
}
