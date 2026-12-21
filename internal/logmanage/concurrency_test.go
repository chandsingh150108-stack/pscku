package logmanage

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"testing"
)

func TestConcurrentReadOnlyOperations(t *testing.T) {
	base, _, logsDir := makeLogsLayout(t, true)
	var body string
	for i := 1; i <= 20; i++ {
		body += appStartLine(i)
	}
	writeLog(t, logsDir, "pscku.log", []byte(body))
	writeLog(t, logsDir, "pscku.log.1", []byte(appStartLine(100)))
	writeLog(t, logsDir, "pscku-audit.log", []byte(appStartLine(200)))
	writeLock(t, logsDir, "pscku.log.lock")
	writeLock(t, logsDir, "pscku-audit.log.lock")
	writeFileMode(t, filepath.Join(logsDir, "unknown.txt"), []byte("u"), 0o600)
	before := snapshotTree(t, base)

	var wg sync.WaitGroup
	errCh := make(chan error, 64)
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for i := 0; i < 10; i++ {
				switch (id + i) % 3 {
				case 0:
					rep, err := Status(context.Background(), logsDir, Limits{})
					if err != nil {
						errCh <- fmt.Errorf("status: %w", err)
						return
					}
					if rep.ScannedEntries != 6 || rep.Streams.Operational.ActiveBytes != int64(len(body)) {
						errCh <- fmt.Errorf("status inconsistent: %+v", rep)
						return
					}
				case 1:
					rep, err := Show(context.Background(), logsDir, Limits{})
					if err != nil {
						errCh <- fmt.Errorf("show: %w", err)
						return
					}
					if rep.ReturnedRecords != 22 {
						errCh <- fmt.Errorf("show records = %d", rep.ReturnedRecords)
						return
					}
				case 2:
					rep, err := PreviewPurge(context.Background(), logsDir, Limits{})
					if err != nil {
						errCh <- fmt.Errorf("preview: %w", err)
						return
					}
					if rep.Summary.TotalFiles != 3 {
						errCh <- fmt.Errorf("preview total files = %d", rep.Summary.TotalFiles)
						return
					}
				}
			}
		}(g)
	}
	wg.Wait()
	close(errCh)
	for err := range errCh {
		if err != nil {
			t.Fatal(err)
		}
	}
	assertTreeEqual(t, before, snapshotTree(t, base))
}

func TestConcurrentPurgesSerialize(t *testing.T) {
	_, _, logsDir := makeLogsLayout(t, true)
	const leaves = 8
	for i := 1; i <= leaves; i++ {
		writeLog(t, logsDir, fmt.Sprintf("pscku.log.%d", i), []byte(fmt.Sprintf("leaf-%02d", i)))
	}
	writeLock(t, logsDir, "pscku.log.lock")
	writeLock(t, logsDir, "pscku-audit.log.lock")
	writeFileMode(t, filepath.Join(logsDir, "keep.txt"), []byte("keep"), 0o600)
	p1 := mustPurgePreview(t, logsDir, Limits{})
	p2 := mustPurgePreview(t, logsDir, Limits{})

	type result struct {
		rep PurgeReport
		err error
	}
	results := make(chan result, 2)
	var wg sync.WaitGroup
	for _, p := range []*PurgePreview{&p1, &p2} {
		wg.Add(1)
		go func(pv *PurgePreview) {
			defer wg.Done()
			rep, err := Purge(context.Background(), logsDir, Limits{}, pv)
			results <- result{rep: rep, err: err}
		}(p)
	}
	wg.Wait()
	close(results)

	var removed int64
	var vanished int64
	for r := range results {
		if r.err != nil {
			var le *Error
			if !errors.As(r.err, &le) {
				t.Fatalf("non-typed err: %v", r.err)
			}
			switch le.Code {
			case codeEnvironmentLockBusy, codeCancelled:
				// Allowed serialization outcomes.
			default:
				t.Fatalf("unexpected concurrent purge error: %+v", le)
			}
			continue
		}
		if !r.rep.Exists {
			continue
		}
		removed += r.rep.Summary.TotalFiles
		vanished += r.rep.Summary.VanishedFiles
	}
	if removed != leaves {
		t.Fatalf("total actual removals = %d, want %d (vanished=%d)", removed, leaves, vanished)
	}
	if vanished != leaves && vanished != 0 {
		t.Fatalf("unexpected vanished sum = %d", vanished)
	}
	for i := 1; i <= leaves; i++ {
		name := fmt.Sprintf("pscku.log.%d", i)
		if _, err := os.Lstat(filepath.Join(logsDir, name)); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("%s still exists: %v", name, err)
		}
	}
	if _, err := os.Lstat(filepath.Join(logsDir, "keep.txt")); err != nil {
		t.Fatalf("unknown removed: %v", err)
	}
	for _, name := range []string{"pscku.log.lock", "pscku-audit.log.lock"} {
		fi, err := os.Lstat(filepath.Join(logsDir, name))
		if err != nil || fi.Mode().Perm() != 0o600 {
			t.Fatalf("lock %s = %v, %v", name, fi, err)
		}
	}
}

func TestConcurrentReadsDuringPurgeTolerateContractCodes(t *testing.T) {
	_, _, logsDir := makeLogsLayout(t, true)
	const leaves = 24
	for i := 1; i <= leaves; i++ {
		writeLog(t, logsDir, fmt.Sprintf("pscku.log.%d", i), []byte(appStartLine(i)))
	}
	writeLock(t, logsDir, "pscku.log.lock")
	writeLock(t, logsDir, "pscku-audit.log.lock")
	writeFileMode(t, filepath.Join(logsDir, "keep.txt"), []byte("keep"), 0o600)
	preview := mustPurgePreview(t, logsDir, Limits{})

	start := make(chan struct{})
	errCh := make(chan error, 64)
	var wg sync.WaitGroup
	allowed := func(err error, op string) error {
		if err == nil {
			return nil
		}
		var le *Error
		if !errors.As(err, &le) {
			return fmt.Errorf("%s non-typed error: %w", op, err)
		}
		switch le.Code {
		case codeLogsCorrupt, codeIOError, codeEnvironmentPermission, codeCancelled, codeEnvironmentLockBusy:
			return nil
		default:
			return fmt.Errorf("%s unexpected code %s", op, le.Code)
		}
	}
	for g := 0; g < 4; g++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			<-start
			for i := 0; i < 15; i++ {
				switch (id + i) % 3 {
				case 0:
					_, err := Status(context.Background(), logsDir, Limits{})
					if e := allowed(err, "status"); e != nil {
						errCh <- e
						return
					}
				case 1:
					_, err := Show(context.Background(), logsDir, Limits{})
					if e := allowed(err, "show"); e != nil {
						errCh <- e
						return
					}
				case 2:
					_, err := PreviewPurge(context.Background(), logsDir, Limits{})
					if e := allowed(err, "preview"); e != nil {
						errCh <- e
						return
					}
				}
			}
		}(g)
	}
	close(start)
	var purgeErr error
	var rep PurgeReport
	done := make(chan struct{})
	go func() {
		rep, purgeErr = Purge(context.Background(), logsDir, Limits{}, &preview)
		close(done)
	}()
	<-done
	wg.Wait()
	close(errCh)
	for err := range errCh {
		if err != nil {
			t.Fatal(err)
		}
	}
	if purgeErr != nil {
		t.Fatalf("purge failed: %v", purgeErr)
	}
	if rep.Summary.TotalFiles != leaves {
		t.Fatalf("purge removed %d, want %d", rep.Summary.TotalFiles, leaves)
	}
	if _, err := os.Lstat(filepath.Join(logsDir, "keep.txt")); err != nil {
		t.Fatalf("unknown removed: %v", err)
	}
}
