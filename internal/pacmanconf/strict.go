package pacmanconf

import (
	"errors"
	"fmt"
	"path/filepath"
	"sort"
	"strings"

	"pscku/internal/orphan"
)

// LoadStrict parses pacman.conf with strict orphan-mode validation:
// unmatched Include globs and duplicate repository section names are errors;
// non-absolute explicit DBPath, empty/missing Architecture (no host fallback),
// and HoldPkg patterns that fail compilation under internal/orphan's fnmatch
// compiler/caps are rejected. Existing Load behavior is unchanged.
func LoadStrict(path string) (*Config, error) {
	cfg, err := load(path, true)
	if err != nil {
		return nil, err
	}
	if err := validateStrict(cfg); err != nil {
		return nil, err
	}
	return cfg, nil
}

func validateStrict(cfg *Config) error {
	if dbPath := cfg.Options.DBPath; dbPath != "" && !filepath.IsAbs(dbPath) {
		return errors.New("pacmanconf: DBPath must be absolute")
	}
	if len(cfg.Options.Architecture) == 0 {
		return errors.New("pacmanconf: Architecture is required")
	}
	patterns := collectHoldPkg(cfg.Options.Extra)
	if _, err := orphan.CompileHoldPatterns(patterns); err != nil {
		return fmt.Errorf("pacmanconf: HoldPkg: %w", err)
	}
	return nil
}

// collectHoldPkg mirrors the generic [options] HoldPkg collection used by the
// configuration adapter: case-insensitive key match, deterministic key order,
// and whitespace-separated patterns within each value.
func collectHoldPkg(extra map[string][]string) []string {
	var keys []string
	for key := range extra {
		if strings.EqualFold(key, "HoldPkg") {
			keys = append(keys, key)
		}
	}
	sort.Strings(keys)
	var patterns []string
	for _, key := range keys {
		for _, value := range extra[key] {
			patterns = append(patterns, strings.Fields(value)...)
		}
	}
	return patterns
}
