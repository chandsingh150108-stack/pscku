package app

import (
	"encoding/json"
	"io"
	"reflect"
	"sort"
	"strings"
	"testing"
	"time"

	"pscku/internal/pacmanconf"
)

// independentJSONObject preserves JSON object member order for contract tests.
type independentJSONObject struct {
	Keys   []string
	Values map[string]any
}

// independentDecodeOrderedJSON decodes one JSON document while preserving
// object member order at every nesting level.
func independentDecodeOrderedJSON(t *testing.T, raw string) any {
	t.Helper()
	dec := json.NewDecoder(strings.NewReader(raw))
	value, err := independentDecodeJSONValue(t, dec)
	if err != nil {
		t.Fatalf("decode ordered JSON %q: %v", raw, err)
	}
	if tok, err := dec.Token(); err != io.EOF {
		t.Fatalf("trailing JSON token %v err=%v in %q", tok, err, raw)
	}
	return value
}

func independentDecodeJSONValue(t *testing.T, dec *json.Decoder) (any, error) {
	t.Helper()
	tok, err := dec.Token()
	if err != nil {
		return nil, err
	}
	delim, ok := tok.(json.Delim)
	if !ok {
		return tok, nil
	}
	switch delim {
	case '{':
		obj := &independentJSONObject{Values: map[string]any{}}
		for dec.More() {
			keyTok, err := dec.Token()
			if err != nil {
				return nil, err
			}
			key, ok := keyTok.(string)
			if !ok {
				t.Fatalf("JSON object key is not string: %v", keyTok)
			}
			obj.Keys = append(obj.Keys, key)
			val, err := independentDecodeJSONValue(t, dec)
			if err != nil {
				return nil, err
			}
			obj.Values[key] = val
		}
		end, err := dec.Token()
		if err != nil {
			return nil, err
		}
		if end != json.Delim('}') {
			t.Fatalf("JSON object end = %v, want }", end)
		}
		return obj, nil
	case '[':
		arr := []any{}
		for dec.More() {
			val, err := independentDecodeJSONValue(t, dec)
			if err != nil {
				return nil, err
			}
			arr = append(arr, val)
		}
		end, err := dec.Token()
		if err != nil {
			return nil, err
		}
		if end != json.Delim(']') {
			t.Fatalf("JSON array end = %v, want ]", end)
		}
		return arr, nil
	default:
		t.Fatalf("unexpected JSON delimiter %v", delim)
		return nil, nil
	}
}

func independentValueAt(t *testing.T, root any, path ...any) any {
	t.Helper()
	cur := root
	for i, step := range path {
		switch key := step.(type) {
		case string:
			obj, ok := cur.(*independentJSONObject)
			if !ok {
				t.Fatalf("path step %d (%q): value is %T, want object", i, key, cur)
			}
			value, ok := obj.Values[key]
			if !ok {
				t.Fatalf("path step %d: missing key %q in %v", i, key, obj.Keys)
			}
			cur = value
		case int:
			arr, ok := cur.([]any)
			if !ok {
				t.Fatalf("path step %d ([%d]): value is %T, want array", i, key, cur)
			}
			if key < 0 || key >= len(arr) {
				t.Fatalf("path step %d: index %d out of range %d", i, key, len(arr))
			}
			cur = arr[key]
		default:
			t.Fatalf("unsupported path step %T", step)
		}
	}
	return cur
}

// independentAssertObjectFields verifies the exact object field set with no
// duplicates. JSON object member order is not semantically significant.
func independentAssertObjectFields(t *testing.T, root any, path []any, want ...string) {
	t.Helper()
	value := independentValueAt(t, root, path...)
	obj, ok := value.(*independentJSONObject)
	if !ok {
		t.Fatalf("value at %v is %T, want object", path, value)
	}
	gotSorted := append([]string(nil), obj.Keys...)
	wantSorted := append([]string(nil), want...)
	sort.Strings(gotSorted)
	sort.Strings(wantSorted)
	if !reflect.DeepEqual(gotSorted, wantSorted) {
		t.Fatalf("object fields at %v = %v, want %v", path, obj.Keys, want)
	}
}

// independentPreviewDigest returns the plan digest from the first line of a
// human orphan preview/no-op output.
func independentPreviewDigest(t *testing.T, text string) string {
	t.Helper()
	lines := strings.Split(text, "\n")
	if len(lines) == 0 {
		t.Fatalf("empty human output")
	}
	const prefix = "remove --orphans plan "
	if !strings.HasPrefix(lines[0], prefix) {
		t.Fatalf("first preview line %q lacks prefix %q", lines[0], prefix)
	}
	digest := strings.TrimPrefix(lines[0], prefix)
	if !orphanDigestRE.MatchString(digest) {
		t.Fatalf("preview digest %q is not sha256:<64 hex>", digest)
	}
	return digest
}

func independentRichQii() string {
	// Blocks are intentionally out of bytewise name order to verify
	// deterministic sorted output independent of snapshot input order.
	return orphanQiiFixture(
		orphanQiiBlock("tool", "1.0-1", "x86_64", orphanDependencyReason(), "None", "tool=1.0-1", "None", "None"),
		orphanQiiBlock("leaf", "1.0-1", "x86_64", orphanDependencyReason(), "None", "leaf=1.0-1", "None", "None"),
		orphanQiiBlock("app", "1.0-1", "x86_64", orphanExplicitReason(), "dep", "app=1.0-1", "tool: optional helper", "/etc/app.conf [modified]"),
		orphanQiiBlock("cycb", "1.0-1", "x86_64", orphanDependencyReason(), "cyca", "cycb=1.0-1", "None", "None"),
		orphanQiiBlock("lib", "1.0-1", "x86_64", orphanDependencyReason(), "leaf", "lib=1.0-1", "None", "None"),
		orphanQiiBlock("holdlib", "1.0-1", "x86_64", orphanDependencyReason(), "None", "holdlib=1.0-1", "None", "None"),
		orphanQiiBlock("flib", "1.0-1", "x86_64", orphanDependencyReason(), "None", "flib=1.0-1", "None", "None"),
		orphanQiiBlock("dep", "1.0-1", "x86_64", orphanDependencyReason(), "None", "dep=1.0-1", "None", "None"),
		orphanQiiBlock("keeplib", "1.0-1", "x86_64", orphanDependencyReason(), "None", "keeplib=1.0-1", "None", "None"),
		orphanQiiBlock("cyca", "1.0-1", "x86_64", orphanDependencyReason(), "cycb", "cyca=1.0-1", "None", "None"),
	)
}

func independentRichSlq() string {
	// Order is intentionally not bytewise: canonical output must still sort.
	return orphanSlqFixture("tool", "lib", "cycb", "app", "leaf", "dep", "holdlib", "cyca", "keeplib")
}

type independentRichFixture struct {
	db     string
	cfg    *pacmanconf.Config
	runner *orphanAppRunner
}

func newIndependentRichFixture(t *testing.T) *independentRichFixture {
	t.Helper()
	db := orphanDBFixture(t, "extra", "core")
	orphanSetRepoMtime(t, db, "extra", fixedNow.Add(-24*time.Hour))
	orphanSetRepoMtime(t, db, "core", fixedNow.Add(-24*time.Hour-time.Second))
	cfg := orphanConfigFixture(t, db, []string{"extra", "core"}, "hold*")
	runner := newOrphanAppRunner(orphanSnapshotFixture{
		QiiStdout: independentRichQii(),
		SlqStdout: independentRichSlq(),
	})
	return &independentRichFixture{db: db, cfg: cfg, runner: runner}
}

func (f *independentRichFixture) install(e *testEnv) {
	installOrphanFixture(e, f.cfg, f.runner)
}

func independentRichOrphansOutput() map[string]any {
	return map[string]any{
		"include_foreign":  true,
		"include_optional": true,
		"keep":             []any{"app", "keeplib"},
		"no_op":            false,
		"candidates": []any{
			map[string]any{
				"name": "cyca", "version": "1.0-1", "classification": "cycle", "reason": "dependency",
				"foreign": false, "optional": false, "optional_of": []any{}, "required_by": []any{"cycb"},
			},
			map[string]any{
				"name": "cycb", "version": "1.0-1", "classification": "cycle", "reason": "dependency",
				"foreign": false, "optional": false, "optional_of": []any{}, "required_by": []any{"cyca"},
			},
			map[string]any{
				"name": "flib", "version": "1.0-1", "classification": "seed", "reason": "dependency",
				"foreign": true, "optional": false, "optional_of": []any{}, "required_by": []any{},
			},
			map[string]any{
				"name": "leaf", "version": "1.0-1", "classification": "cascade", "reason": "dependency",
				"foreign": false, "optional": false, "optional_of": []any{}, "required_by": []any{"lib"},
			},
			map[string]any{
				"name": "lib", "version": "1.0-1", "classification": "seed", "reason": "dependency",
				"foreign": false, "optional": false, "optional_of": []any{}, "required_by": []any{},
			},
			map[string]any{
				"name": "tool", "version": "1.0-1", "classification": "seed", "reason": "dependency",
				"foreign": false, "optional": true, "optional_of": []any{"app"}, "required_by": []any{},
			},
		},
		"protected": []any{
			map[string]any{
				"name": "app", "version": "1.0-1",
				"reasons": []any{"explicit", "keep"}, "required_by": []any{}, "optional_of": []any{},
			},
			map[string]any{
				"name": "dep", "version": "1.0-1",
				"reasons": []any{"required_by"}, "required_by": []any{"app"}, "optional_of": []any{},
			},
			map[string]any{
				"name": "holdlib", "version": "1.0-1",
				"reasons": []any{"hold"}, "required_by": []any{}, "optional_of": []any{},
			},
			map[string]any{
				"name": "keeplib", "version": "1.0-1",
				"reasons": []any{"keep"}, "required_by": []any{}, "optional_of": []any{},
			},
		},
	}
}

func independentRichArgs() []string {
	return []string{"--keep", "keeplib", "--keep", "app", "--keep", "keeplib", "--include-optional", "--include-foreign"}
}

func independentRichCompletedRemoved() []any {
	return []any{
		map[string]any{"name": "cyca", "version": "1.0-1", "source": nil},
		map[string]any{"name": "cycb", "version": "1.0-1", "source": nil},
		map[string]any{"name": "flib", "version": "1.0-1", "source": nil},
		map[string]any{"name": "leaf", "version": "1.0-1", "source": nil},
		map[string]any{"name": "lib", "version": "1.0-1", "source": nil},
		map[string]any{"name": "tool", "version": "1.0-1", "source": nil},
	}
}

func independentRichDryRunRemoved() []any {
	return []any{
		map[string]any{"name": "cyca", "version": "1.0-1", "source": nil, "action": "remove"},
		map[string]any{"name": "cycb", "version": "1.0-1", "source": nil, "action": "remove"},
		map[string]any{"name": "flib", "version": "1.0-1", "source": nil, "action": "remove"},
		map[string]any{"name": "leaf", "version": "1.0-1", "source": nil, "action": "remove"},
		map[string]any{"name": "lib", "version": "1.0-1", "source": nil, "action": "remove"},
		map[string]any{"name": "tool", "version": "1.0-1", "source": nil, "action": "remove"},
	}
}

func independentRichPreview(digest string) string {
	return "remove --orphans plan " + digest + "\n" +
		"include_foreign=true include_optional=true keep=app,keeplib\n" +
		"will remove (6):\n" +
		"  cyca 1.0-1 classification=cycle reason=dependency foreign=false optional=false optional_of=- required_by=cycb\n" +
		"  cycb 1.0-1 classification=cycle reason=dependency foreign=false optional=false optional_of=- required_by=cyca\n" +
		"  flib 1.0-1 classification=seed reason=dependency foreign=true optional=false optional_of=- required_by=-\n" +
		"  leaf 1.0-1 classification=cascade reason=dependency foreign=false optional=false optional_of=- required_by=lib\n" +
		"  lib 1.0-1 classification=seed reason=dependency foreign=false optional=false optional_of=- required_by=-\n" +
		"  tool 1.0-1 classification=seed reason=dependency foreign=false optional=true optional_of=app required_by=-\n" +
		"protected (4):\n" +
		"  app 1.0-1 reasons=explicit,keep required_by=- optional_of=-\n" +
		"  dep 1.0-1 reasons=required_by required_by=app optional_of=-\n" +
		"  holdlib 1.0-1 reasons=hold required_by=- optional_of=-\n" +
		"  keeplib 1.0-1 reasons=keep required_by=- optional_of=-\n" +
		"hold exclusions: holdlib\n" +
		"opt-in: --include-foreign permits removal of foreign packages\n" +
		"opt-in: --include-optional permits removal of optional dependencies\n" +
		"backup: modified backup files may be saved as .pacsave during removal\n"
}

func independentRichWarningsStderr() string {
	return "pscku: warning: using existing sync databases; orphan classification may be stale; refresh is never automatic [metadata.stale]\n" +
		"pscku: warning: --include-foreign allows removal of foreign packages [remove.include_foreign]\n" +
		"pscku: warning: --include-optional allows removal of optional dependencies [remove.include_optional]\n" +
		"pscku: warning: one or more dependency packages matching HoldPkg were protected [remove.hold_excluded]\n" +
		"pscku: warning: modified backup files may be saved as .pacsave during removal [remove.backup_files]\n"
}

func independentRichWarningCodes() []string {
	return []string{
		"metadata.stale",
		"remove.include_foreign",
		"remove.include_optional",
		"remove.hold_excluded",
		"remove.backup_files",
	}
}

// independentCandidateFixture builds count uniform dependency-reason candidates
// with all names present in the configured sync list and no protected roots.
func independentCandidateFixture(t *testing.T, count int) (string, []string, *orphanAppRunner, *pacmanconf.Config) {
	t.Helper()
	db := orphanDBFixture(t, "core")
	orphanSetRepoMtime(t, db, "core", fixedNow.Add(-time.Hour))
	cfg := orphanConfigFixture(t, db, []string{"core"})
	blocks := make([]string, 0, count)
	names := make([]string, 0, count)
	for i := 0; i < count; i++ {
		name := independentCandidateName(i)
		names = append(names, name)
		blocks = append(blocks, orphanQiiBlock(name, "1.0-1", "x86_64", orphanDependencyReason(),
			"None", name+"=1.0-1", "None", "None"))
	}
	runner := newOrphanAppRunner(orphanSnapshotFixture{
		QiiStdout: orphanQiiFixture(blocks...),
		SlqStdout: orphanSlqFixture(names...),
	})
	return db, names, runner, cfg
}

func independentCandidateName(i int) string {
	// Format width 4 keeps bytewise numeric ordering for boundary fixtures.
	return "p" + independentZeroPad4(i)
}

func independentZeroPad4(i int) string {
	digits := [4]byte{'0', '0', '0', '0'}
	for pos := 3; pos >= 0 && i > 0; pos-- {
		digits[pos] = byte('0' + i%10)
		i /= 10
	}
	return string(digits[:])
}

// independentFreshStandardFixture reuses the standard app fixture with a fresh
// sync-DB mtime so freshness warnings do not mask unrelated assertions.
func independentFreshStandardFixture(t *testing.T) (string, *pacmanconf.Config, *orphanAppRunner) {
	t.Helper()
	db, cfg, runner := orphanStandardFixture(t)
	orphanSetRepoMtime(t, db, "core", fixedNow.Add(-time.Hour))
	return db, cfg, runner
}
