package config

import (
	"strings"
	"testing"
)

func TestRegressionInvalidXDGAndExplicitPaths(t *testing.T) {
	if got, ok := userConfigPath(func(k string) (string, bool) {
		switch k {
		case "XDG_CONFIG_HOME":
			return "/tmp/bad\npath", true
		case "HOME":
			return "/home/tester", true
		}
		return "", false
	}); !ok || got != "/home/tester/.config/pscku/config.json" {
		t.Fatalf("invalid XDG did not fall back to HOME: %q ok=%v", got, ok)
	}
	long := "/tmp/" + strings.Repeat("a", maxConfigPathBytes)
	if got, ok := userConfigPath(func(k string) (string, bool) {
		switch k {
		case "XDG_CONFIG_HOME":
			return long, true
		case "HOME":
			return "/home/tester", true
		}
		return "", false
	}); !ok || got != "/home/tester/.config/pscku/config.json" {
		t.Fatalf("overlong XDG did not fall back to HOME: %q ok=%v", got, ok)
	}
	for _, bad := range []string{"-", "/tmp/bad\nconfig", "https://example.invalid/config", "file:relative.json", "a:b.json", long} {
		if validExplicitConfigPath(bad) {
			t.Fatalf("explicit config path %q accepted", bad)
		}
	}
}
