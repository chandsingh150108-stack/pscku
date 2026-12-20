package app

import (
	"runtime"
	"testing"
)

func TestResolvePacmanArchitecturesExpandsAuto(t *testing.T) {
	got := resolvePacmanArchitectures([]string{"auto"}, "x86_64")
	if len(got) != 1 || got[0] != "x86_64" {
		t.Fatalf("auto with observed arch = %#v, want [x86_64]", got)
	}
	got = resolvePacmanArchitectures([]string{"auto"}, "")
	if len(got) != 1 || got[0] == "auto" || got[0] == "" {
		t.Fatalf("auto without observed arch = %#v, want concrete host arch", got)
	}
	if runtime.GOARCH == "amd64" && got[0] != "x86_64" {
		t.Fatalf("host arch mapping = %#v, want x86_64", got)
	}
}
