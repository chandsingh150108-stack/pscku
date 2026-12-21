package repair

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
)

func openTestListDir(t *testing.T, dir string) *fsDir {
	t.Helper()
	f, err := os.Open(dir)
	if err != nil {
		t.Fatalf("open %s: %v", dir, err)
	}
	d := &fsDir{file: f, path: dir}
	t.Cleanup(func() { _ = d.close() })
	return d
}

func TestListNamesSortedBoundedDeterministic(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "many")
	mkdirPrivate(t, dir)
	const total = 700
	for i := total - 1; i >= 0; i-- {
		writeRaw(t, filepath.Join(dir, fmt.Sprintf("entry-%04d", i)), nil)
	}

	d := openTestListDir(t, dir)
	names, err := d.listNamesSorted(context.Background(), 10)
	if err != nil {
		t.Fatalf("bounded list: %v", err)
	}
	if len(names) != 10 {
		t.Fatalf("bounded list returned %d names, want 10", len(names))
	}
	if !sort.StringsAreSorted(names) {
		t.Fatalf("bounded list is not sorted: %v", names)
	}

	d2 := openTestListDir(t, dir)
	all, err := d2.listNamesSorted(context.Background(), total+1)
	if err != nil {
		t.Fatalf("full list: %v", err)
	}
	if len(all) != total {
		t.Fatalf("full list returned %d names, want %d", len(all), total)
	}
	if !sort.StringsAreSorted(all) {
		t.Fatalf("full list is not sorted")
	}
	full := make(map[string]bool, len(all))
	for _, name := range all {
		full[name] = true
	}
	for _, name := range names {
		if !full[name] {
			t.Fatalf("bounded list returned unexpected name %q", name)
		}
	}

	d3 := openTestListDir(t, dir)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := d3.listNamesSorted(ctx, 10); !IsCode(err, CodeCancelled) {
		t.Fatalf("cancelled list error = %v, want code %s", err, CodeCancelled)
	}
}

func TestScanEntryLimitBoundsDirectoryEnumeration(t *testing.T) {
	const limit = 10
	const entries = 300

	createMany := func(t *testing.T, dir, pattern string) {
		t.Helper()
		mkdirPrivate(t, dir)
		for i := 0; i < entries; i++ {
			writeRaw(t, filepath.Join(dir, fmt.Sprintf(pattern, i)), []byte("x"))
		}
	}

	checkLimit := func(t *testing.T, err error) {
		t.Helper()
		re := requireCode(t, err, CodeIOError, 1)
		if want := fmt.Sprintf("scan exceeded bounded entry limit %d", limit); !strings.Contains(re.Message, want) {
			t.Fatalf("limit error message = %q, want substring %q", re.Message, want)
		}
	}

	t.Run("state_ops", func(t *testing.T) {
		f := newFixture(t)
		createMany(t, filepath.Join(f.state, "ops"), "bad@%03d")
		before := snapshotTree(t, f.state)
		opts := Options{StateRoot: f.state, Checkpoint: true, CheckOnly: true, MaxEntries: limit, Now: fixedClock}
		_, err := Run(context.Background(), opts)
		checkLimit(t, err)
		assertSnapshotsEqual(t, "state after op enumeration limit", before, snapshotTree(t, f.state))

		_, err2 := Run(context.Background(), opts)
		checkLimit(t, err2)
	})

	t.Run("state_pins", func(t *testing.T) {
		f := newFixture(t)
		createMany(t, filepath.Join(f.state, "pins"), "pin-%03d.json")
		before := snapshotTree(t, f.state)
		_, err := Run(context.Background(), Options{
			StateRoot: f.state, ReleasePins: true, CheckOnly: true, MaxEntries: limit, Now: fixedClock,
		})
		checkLimit(t, err)
		assertSnapshotsEqual(t, "state after pin enumeration limit", before, snapshotTree(t, f.state))
	})

	t.Run("cache_tmp", func(t *testing.T) {
		f := newFixture(t)
		createMany(t, filepath.Join(f.cache, "tmp"), "t%03d.tmp")
		beforeCache := snapshotTree(t, f.cache)
		beforePacman := snapshotTree(t, f.pacman)
		_, err := Run(context.Background(), Options{
			StateRoot: f.state, CacheRoot: f.cache, CacheMaintenance: true, CheckOnly: true, MaxEntries: limit, Now: fixedClock,
		})
		checkLimit(t, err)
		assertSnapshotsEqual(t, "cache after tmp enumeration limit", beforeCache, snapshotTree(t, f.cache))
		assertSnapshotsEqual(t, "pacman after tmp enumeration limit", beforePacman, snapshotTree(t, f.pacman))
	})
}
