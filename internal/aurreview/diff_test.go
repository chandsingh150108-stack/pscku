package aurreview

import (
	"bytes"
	"reflect"
	"strings"
	"testing"
)

const (
	diffHashA = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	diffHashB = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	diffHashC = "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"
)

func diffFile(path, mode, hash string) File {
	return File{Path: path, Mode: mode, SHA256: hash}
}

func diffFind(t *testing.T, diff Diff, path string) FileDiff {
	t.Helper()
	for _, fd := range diff.Files {
		if fd.Path == path {
			return fd
		}
	}
	t.Fatalf("diff missing path %q", path)
	return FileDiff{}
}

func TestDiffFilesAddedModifiedDeletedModeRenameDeterministic(t *testing.T) {
	prior := []File{
		diffFile("mod.txt", ModeRegular, diffHashA),
		diffFile("mode.sh", ModeRegular, diffHashA),
		diffFile("del.txt", ModeRegular, diffHashA),
		diffFile("rename-old.txt", ModeRegular, diffHashA),
	}
	current := []File{
		diffFile("rename-new.txt", ModeRegular, diffHashA),
		diffFile("mode.sh", ModeExecutable, diffHashA),
		diffFile("mod.txt", ModeRegular, diffHashB),
		diffFile("new.txt", ModeRegular, diffHashB),
	}
	priorContent := map[string][]byte{
		"mod.txt":        []byte("one\ntwo\n"),
		"mode.sh":        []byte("#!/bin/sh\n"),
		"del.txt":        []byte("deleted\n"),
		"rename-old.txt": []byte("same\n"),
	}
	currentContent := map[string][]byte{
		"rename-new.txt": []byte("same\n"),
		"mode.sh":        []byte("#!/bin/sh\n"),
		"mod.txt":        []byte("one\nTWO\nthree\n"),
		"new.txt":        []byte("hello\nworld\n"),
	}
	opts := DefaultDiffOptions()
	got, err := DiffFiles(prior, current, priorContent, currentContent, opts)
	if err != nil {
		t.Fatalf("DiffFiles() error = %v", err)
	}
	if len(got.Files) != 6 {
		t.Fatalf("len(Files) = %d, want 6: %+v", len(got.Files), got.Files)
	}
	wantOrder := []string{"del.txt", "mod.txt", "mode.sh", "new.txt", "rename-new.txt", "rename-old.txt"}
	for i, path := range wantOrder {
		if got.Files[i].Path != path {
			t.Fatalf("Files[%d].Path = %q, want %q", i, got.Files[i].Path, path)
		}
	}

	del := diffFind(t, got, "del.txt")
	if len(del.Changes) != 1 || del.Changes[0].Kind != ChangeDeleted {
		t.Fatalf("del changes = %+v", del.Changes)
	}
	if del.Unified != "" || !strings.Contains(del.Omitted, "file deleted") || !strings.Contains(del.Omitted, diffHashA) {
		t.Fatalf("deleted file diff = %+v", del)
	}

	mod := diffFind(t, got, "mod.txt")
	if len(mod.Changes) != 1 || mod.Changes[0].Kind != ChangeModified {
		t.Fatalf("mod changes = %+v", mod.Changes)
	}
	if mod.AddedLines != 2 || mod.RemovedLines != 1 {
		t.Fatalf("mod line counts = +%d -%d, want +2 -1", mod.AddedLines, mod.RemovedLines)
	}
	for _, want := range []string{
		"--- a/mod.txt\n", "+++ b/mod.txt\n", "@@ -1,2 +1,3 @@\n",
		" one\n", "-two\n", "+TWO\n", "+three\n",
	} {
		if !strings.Contains(mod.Unified, want) {
			t.Errorf("mod unicode diff missing %q:\n%s", want, mod.Unified)
		}
	}

	mode := diffFind(t, got, "mode.sh")
	if len(mode.Changes) != 1 || mode.Changes[0].Kind != ChangeModeChanged {
		t.Fatalf("mode changes = %+v", mode.Changes)
	}
	if mode.Unified != "" || !strings.Contains(mode.Omitted, "mode changed 100644 -> 100755") {
		t.Fatalf("mode-only diff = %+v", mode)
	}

	added := diffFind(t, got, "new.txt")
	if len(added.Changes) != 1 || added.Changes[0].Kind != ChangeAdded {
		t.Fatalf("added changes = %+v", added.Changes)
	}
	if added.AddedLines != 2 || added.RemovedLines != 0 {
		t.Fatalf("added line counts = +%d -%d", added.AddedLines, added.RemovedLines)
	}
	for _, want := range []string{"--- /dev/null\n", "+++ b/new.txt\n", "@@ -0,0 +1,2 @@\n", "+hello\n", "+world\n"} {
		if !strings.Contains(added.Unified, want) {
			t.Errorf("added unified missing %q:\n%s", want, added.Unified)
		}
	}

	renameNew := diffFind(t, got, "rename-new.txt")
	renameOld := diffFind(t, got, "rename-old.txt")
	if len(renameNew.Changes) != 1 || renameNew.Changes[0].Kind != ChangeAdded {
		t.Fatalf("rename-new changes = %+v", renameNew.Changes)
	}
	if len(renameOld.Changes) != 1 || renameOld.Changes[0].Kind != ChangeDeleted {
		t.Fatalf("rename-old changes = %+v", renameOld.Changes)
	}

	// Reversing input order must not change output.
	revPrior := []File{prior[3], prior[2], prior[1], prior[0]}
	revCurrent := []File{current[3], current[2], current[1], current[0]}
	got2, err := DiffFiles(revPrior, revCurrent, priorContent, currentContent, opts)
	if err != nil {
		t.Fatalf("DiffFiles(reversed) error = %v", err)
	}
	if !reflect.DeepEqual(got, got2) {
		t.Fatalf("DiffFiles not deterministic:\n%+v\n%+v", got, got2)
	}
}

func TestDiffFilesContextLinesAndModePlusContent(t *testing.T) {
	prior := []File{diffFile("f.txt", ModeRegular, diffHashA), diffFile("both.sh", ModeRegular, diffHashA)}
	current := []File{diffFile("f.txt", ModeRegular, diffHashB), diffFile("both.sh", ModeExecutable, diffHashB)}
	oldLines := "1\n2\n3\n4\n5\n6\n7\n8\n9\n10\n"
	newLines := "1\n2\n3\n4\nX\n6\n7\n8\n9\n10\n"
	priorContent := map[string][]byte{"f.txt": []byte(oldLines), "both.sh": []byte("a\n")}
	currentContent := map[string][]byte{"f.txt": []byte(newLines), "both.sh": []byte("b\n")}
	opts := DefaultDiffOptions()
	opts.ContextLines = 1
	diff, err := DiffFiles(prior, current, priorContent, currentContent, opts)
	if err != nil {
		t.Fatalf("DiffFiles() error = %v", err)
	}
	fd := diffFind(t, diff, "f.txt")
	if !strings.Contains(fd.Unified, "@@ -4,3 +4,3 @@\n") || !strings.Contains(fd.Unified, " 4\n-5\n+X\n 6\n") {
		t.Fatalf("context=1 diff unexpected:\n%s", fd.Unified)
	}
	if strings.Contains(fd.Unified, " 3\n") || strings.Contains(fd.Unified, " 7\n") {
		t.Fatalf("context=1 diff includes too much context:\n%s", fd.Unified)
	}
	both := diffFind(t, diff, "both.sh")
	if len(both.Changes) != 2 {
		t.Fatalf("both changes = %+v, want modified and mode_changed", both.Changes)
	}
	if !strings.Contains(both.Unified, "-a\n+b\n") || !strings.Contains(both.Omitted, "mode changed 100644 -> 100755") {
		t.Fatalf("both diff = %+v", both)
	}
}

func TestDiffFilesBinaryAndNoNewline(t *testing.T) {
	prior := []File{diffFile("mod.bin", ModeRegular, diffHashA), diffFile("new.bin", ModeRegular, diffHashA), diffFile("nonewline.txt", ModeRegular, diffHashA)}
	current := []File{diffFile("mod.bin", ModeRegular, diffHashB), diffFile("new.bin", ModeRegular, diffHashB), diffFile("nonewline.txt", ModeRegular, diffHashC)}
	priorContent := map[string][]byte{
		"mod.bin":       []byte("text\n"),
		"new.bin":       []byte{0xff, 0xfe},
		"nonewline.txt": []byte("a"),
	}
	currentContent := map[string][]byte{
		"mod.bin":       []byte{0x00, 0x01},
		"new.bin":       []byte("new\x00binary"),
		"nonewline.txt": []byte("b"),
	}
	diff, err := DiffFiles(prior, current, priorContent, currentContent, DefaultDiffOptions())
	if err != nil {
		t.Fatalf("DiffFiles() error = %v", err)
	}
	for _, path := range []string{"mod.bin", "new.bin"} {
		fd := diffFind(t, diff, path)
		if !fd.Binary || fd.Unified != "" {
			t.Fatalf("%s binary diff = %+v", path, fd)
		}
		if !strings.Contains(fd.Omitted, "binary or non-UTF-8") || !strings.Contains(fd.Omitted, diffHashB) {
			t.Fatalf("%s omitted notice = %q", path, fd.Omitted)
		}
		if strings.ContainsAny(fd.Omitted, "\x00\xff") {
			t.Fatalf("%s omitted leaks raw binary bytes: %q", path, fd.Omitted)
		}
	}
	nn := diffFind(t, diff, "nonewline.txt")
	if !strings.Contains(nn.Unified, "-a\n\\ No newline at end of file\n+b\n\\ No newline at end of file\n") {
		t.Fatalf("no-newline diff unexpected:\n%s", nn.Unified)
	}
}

func TestDiffFilesEscapesControlsAndANSI(t *testing.T) {
	current := []File{diffFile("script.sh", ModeExecutable, diffHashB)}
	content := "safe\x1b[31mred\x1b[0m\x07\x7f\u0085\tend\n"
	diff, err := DiffFiles(nil, current, nil, map[string][]byte{"script.sh": []byte(content)}, DefaultDiffOptions())
	if err != nil {
		t.Fatalf("DiffFiles() error = %v", err)
	}
	fd := diffFind(t, diff, "script.sh")
	if !strings.Contains(fd.Unified, `+safe\x1b[31mred\x1b[0m\x07\x7f\u0085`+"\tend\n") {
		t.Fatalf("escaped diff unexpected:\n%s", fd.Unified)
	}
	for _, forbidden := range []rune{'\x1b', '\x07', '\x7f', '\u0085'} {
		if strings.ContainsRune(fd.Unified, forbidden) {
			t.Fatalf("Unified contains raw control %U:\n%s", forbidden, fd.Unified)
		}
	}
}

func TestDiffFilesLimitsFailClosed(t *testing.T) {
	prior := []File{diffFile("a.txt", ModeRegular, diffHashA), diffFile("b.txt", ModeRegular, diffHashA)}
	current := []File{diffFile("a.txt", ModeRegular, diffHashB), diffFile("b.txt", ModeRegular, diffHashB)}
	priorContent := map[string][]byte{"a.txt": []byte("old\n"), "b.txt": []byte("old\n")}
	currentContent := map[string][]byte{"a.txt": []byte("new\n"), "b.txt": []byte("new\n")}

	t.Run("per-file input limit", func(t *testing.T) {
		big := bytes.Repeat([]byte("a"), maxDiffFileBytes+1)
		cur := []File{diffFile("big.txt", ModeRegular, diffHashB)}
		_, err := DiffFiles(nil, cur, nil, map[string][]byte{"big.txt": big}, DefaultDiffOptions())
		if err == nil || !strings.Contains(err.Error(), "exceeds") {
			t.Fatalf("error = %v, want per-file limit error", err)
		}
	})
	t.Run("total input limit", func(t *testing.T) {
		opts := DefaultDiffOptions()
		opts.MaxInputBytes = 4
		_, err := DiffFiles(prior, current, priorContent, currentContent, opts)
		if err == nil || !strings.Contains(err.Error(), "total input") {
			t.Fatalf("error = %v, want total input error", err)
		}
	})
	t.Run("output bytes limit", func(t *testing.T) {
		opts := DefaultDiffOptions()
		opts.MaxOutputBytes = 10
		got, err := DiffFiles(prior, current, priorContent, currentContent, opts)
		if err == nil || !strings.Contains(err.Error(), "byte limit") {
			t.Fatalf("error = %v, want output byte limit error", err)
		}
		if len(got.Files) != 0 {
			t.Fatalf("failed diff must not return partial files: %+v", got)
		}
	})
	t.Run("output lines limit", func(t *testing.T) {
		opts := DefaultDiffOptions()
		opts.MaxLines = 1
		if _, err := DiffFiles(prior, current, priorContent, currentContent, opts); err == nil || !strings.Contains(err.Error(), "line limit") {
			t.Fatalf("error = %v, want output line limit error", err)
		}
	})
	t.Run("missing content", func(t *testing.T) {
		if _, err := DiffFiles(prior, current, map[string][]byte{"a.txt": []byte("old\n")}, currentContent, DefaultDiffOptions()); err == nil {
			t.Fatal("missing prior content must error")
		}
		if _, err := DiffFiles(prior, current, priorContent, map[string][]byte{"a.txt": []byte("new\n")}, DefaultDiffOptions()); err == nil {
			t.Fatal("missing current content must error")
		}
	})
	t.Run("negative option", func(t *testing.T) {
		opts := DefaultDiffOptions()
		opts.ContextLines = -1
		if _, err := DiffFiles(prior, current, priorContent, currentContent, opts); err == nil {
			t.Fatal("negative ContextLines must error")
		}
	})
}

func TestDiffFilesLargeRewriteIsCompleteNotTruncated(t *testing.T) {
	var oldBuf, newBuf strings.Builder
	for i := 0; i < 600; i++ {
		oldBuf.WriteString("old line ")
		oldBuf.WriteByte(byte('a' + i%26))
		oldBuf.WriteString("\n")
		newBuf.WriteString("new line ")
		newBuf.WriteByte(byte('a' + i%26))
		newBuf.WriteString("\n")
	}
	prior := []File{diffFile("big.txt", ModeRegular, diffHashA)}
	current := []File{diffFile("big.txt", ModeRegular, diffHashB)}
	diff, err := DiffFiles(prior, current,
		map[string][]byte{"big.txt": []byte(oldBuf.String())},
		map[string][]byte{"big.txt": []byte(newBuf.String())},
		DefaultDiffOptions())
	if err != nil {
		t.Fatalf("DiffFiles() error = %v", err)
	}
	fd := diffFind(t, diff, "big.txt")
	if fd.AddedLines != 600 || fd.RemovedLines != 600 {
		t.Fatalf("large rewrite counts = +%d -%d, want +600 -600", fd.AddedLines, fd.RemovedLines)
	}
	if fd.Omitted != "" {
		t.Fatalf("large rewrite silently omitted content: %q", fd.Omitted)
	}
	if !strings.HasSuffix(fd.Unified, "+new line b\n") {
		t.Fatalf("large rewrite output incomplete (len %d)", len(fd.Unified))
	}
}
