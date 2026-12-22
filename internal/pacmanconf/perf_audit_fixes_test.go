package pacmanconf

import (
	"errors"
	"path/filepath"
	"reflect"
	"testing"
)

func TestPerfAuditStrictHoldPkgCompileOrderDeterministic(t *testing.T) {
	variants := [][]string{{"[", "[^a]"}, {"[^a]", "["}}

	t.Run("validateStrict", func(t *testing.T) {
		for _, patterns := range variants {
			cfg := &Config{Options: Options{
				Architecture: []string{"x86_64"},
				Extra:        map[string][]string{"HoldPkg": append([]string(nil), patterns...)},
			}}
			before := append([]string(nil), patterns...)
			err := validateStrict(cfg)
			se := requireStrictSyntaxError(t, err, "invalid_holdpkg_pattern")
			if se.Field != "HoldPkg" {
				t.Fatalf("Field = %q, want HoldPkg", se.Field)
			}
			if !reflect.DeepEqual(cfg.Options.Extra["HoldPkg"], before) {
				t.Fatalf("validateStrict mutated input: got %#v, want %#v", cfg.Options.Extra["HoldPkg"], before)
			}
		}
	})

	for i, entry := range []string{
		"HoldPkg = [ [^a]\n",
		"HoldPkg = [^a] [\n",
	} {
		t.Run("LoadStrict order "+string(rune('0'+i)), func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "pacman.conf")
			writeFile(t, path, "[options]\nArchitecture = x86_64\n"+entry)
			_, err := LoadStrict(path)
			if err == nil {
				t.Fatal("LoadStrict accepted invalid HoldPkg")
			}
			if !errors.Is(err, ErrStrictSyntax) {
				t.Fatalf("error = %v does not wrap ErrStrictSyntax", err)
			}
			se := requireStrictSyntaxError(t, err, "invalid_holdpkg_pattern")
			if se.Field != "HoldPkg" {
				t.Fatalf("Field = %q, want HoldPkg", se.Field)
			}
		})
	}

	in := []string{"[^a]", "["}
	got := sortedStrictHoldPatterns(in)
	if !reflect.DeepEqual(in, []string{"[^a]", "["}) {
		t.Fatalf("sortedStrictHoldPatterns mutated input: %#v", in)
	}
	if !reflect.DeepEqual(got, []string{"[", "[^a]"}) {
		t.Fatalf("sortedStrictHoldPatterns = %#v, want sorted copy", got)
	}
}
