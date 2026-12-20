package aurreview

import (
	"bytes"
	"fmt"
	"strings"
	"unicode/utf8"
)

const (
	// maxDiffFileBytes bounds the content bytes inspected for one file.
	maxDiffFileBytes = 1 << 20 // 1 MiB
	// maxMyersEditDistance bounds the Myers exact-diff search. If two blocks
	// differ by more than this number of edits, the renderer falls back to a
	// complete delete/add block, which is still a valid unified diff and is
	// never truncated.
	maxMyersEditDistance = 512
)

// DiffOptions bounds unified diff generation. Non-positive byte/line limits
// select the defaults from DefaultDiffOptions; a zero ContextLines means no
// context lines.
type DiffOptions struct {
	ContextLines   int
	MaxInputBytes  int64
	MaxOutputBytes int
	MaxLines       int
}

// DefaultDiffOptions returns the concrete default diff bounds.
func DefaultDiffOptions() DiffOptions {
	return DiffOptions{
		ContextLines:   3,
		MaxInputBytes:  16 << 20, // 16 MiB
		MaxOutputBytes: 4 << 20,  // 4 MiB
		MaxLines:       100000,
	}
}

func normalizeDiffOptions(opts DiffOptions) (DiffOptions, error) {
	def := DefaultDiffOptions()
	if opts.ContextLines < 0 {
		return DiffOptions{}, fmt.Errorf("aurreview: diff: ContextLines must not be negative")
	}
	if opts.MaxInputBytes < 0 || opts.MaxOutputBytes < 0 || opts.MaxLines < 0 {
		return DiffOptions{}, fmt.Errorf("aurreview: diff: limits must not be negative")
	}
	if opts.MaxInputBytes == 0 {
		opts.MaxInputBytes = def.MaxInputBytes
	}
	if opts.MaxOutputBytes == 0 {
		opts.MaxOutputBytes = def.MaxOutputBytes
	}
	if opts.MaxLines == 0 {
		opts.MaxLines = def.MaxLines
	}
	return opts, nil
}

// FileDiff is the deterministic diff presentation for one path. Omitted holds
// explicit notices (binary content, deletion, mode change); it is never used
// for silent truncation.
type FileDiff struct {
	Path         string
	Changes      []Change
	Binary       bool
	Unified      string
	AddedLines   int
	RemovedLines int
	Omitted      string
}

// Diff is the complete bounded diff result, ordered by path.
type Diff struct {
	Files []FileDiff
}

// DiffFiles compares prior and current file sets via CompareFiles and renders a
// bounded, deterministic per-path diff. Added and modified text files produce a
// unified diff; deletions and mode-only changes produce explicit notices;
// binary or invalid-UTF-8 content produces a hash-only notice. Input and output
// limits are enforced fail-closed: exceeding any limit returns an error and no
// partial Diff.
func DiffFiles(prior, current []File, priorContent, currentContent map[string][]byte, opts DiffOptions) (Diff, error) {
	opts, err := normalizeDiffOptions(opts)
	if err != nil {
		return Diff{}, err
	}
	comparison, err := CompareFiles(prior, current)
	if err != nil {
		return Diff{}, fmt.Errorf("aurreview: diff: %w", err)
	}

	type pathChanges struct {
		path    string
		changes []Change
	}
	groups := make([]pathChanges, 0)
	for _, change := range comparison.Changes {
		if len(groups) == 0 || groups[len(groups)-1].path != change.Path {
			groups = append(groups, pathChanges{path: change.Path})
		}
		groups[len(groups)-1].changes = append(groups[len(groups)-1].changes, change)
	}

	var inputBytes int64
	var outputBytes, outputLines int
	files := make([]FileDiff, 0, len(groups))
	for _, group := range groups {
		limit := &diffOutputLimiter{
			maxBytes: opts.MaxOutputBytes - outputBytes,
			maxLines: opts.MaxLines - outputLines,
		}
		fd, err := diffOnePath(group.path, group.changes, priorContent, currentContent,
			opts.ContextLines, opts.MaxInputBytes, &inputBytes, limit)
		if err != nil {
			return Diff{}, fmt.Errorf("aurreview: diff: %w", err)
		}
		outputBytes += limit.bytes
		outputLines += limit.lines
		files = append(files, fd)
	}
	return Diff{Files: files}, nil
}

// diffOutputLimiter tracks rendered bytes and newline-terminated lines against
// a bounded budget.
type diffOutputLimiter struct {
	bytes    int
	lines    int
	maxBytes int
	maxLines int
}

func (l *diffOutputLimiter) add(text string, sink *strings.Builder) error {
	if len(text) > l.maxBytes-l.bytes {
		return fmt.Errorf("output exceeds byte limit")
	}
	nl := strings.Count(text, "\n")
	if nl > l.maxLines-l.lines {
		return fmt.Errorf("output exceeds line limit")
	}
	l.bytes += len(text)
	l.lines += nl
	if sink != nil {
		sink.WriteString(text)
	}
	return nil
}

func diffOnePath(
	path string,
	changes []Change,
	priorContent, currentContent map[string][]byte,
	contextLines int,
	maxInputBytes int64,
	inputBytes *int64,
	limit *diffOutputLimiter,
) (FileDiff, error) {
	fd := FileDiff{Path: path, Changes: append([]Change(nil), changes...)}
	var added, modified, deleted, modeChanged bool
	var priorFile, currentFile *File
	for _, change := range changes {
		switch change.Kind {
		case ChangeAdded:
			added = true
		case ChangeModified:
			modified = true
		case ChangeDeleted:
			deleted = true
		case ChangeModeChanged:
			modeChanged = true
		}
		if change.Prior != nil {
			priorFile = change.Prior
		}
		if change.Current != nil {
			currentFile = change.Current
		}
	}

	consume := func(data []byte, label string) error {
		if int64(len(data)) > maxDiffFileBytes {
			return fmt.Errorf("%s content exceeds %d bytes", label, maxDiffFileBytes)
		}
		if int64(len(data)) > maxInputBytes-*inputBytes {
			return fmt.Errorf("total input exceeds %d bytes", maxInputBytes)
		}
		*inputBytes += int64(len(data))
		return nil
	}

	var notices []string
	if added || modified {
		var oldData, newData []byte
		if added {
			data, ok := currentContent[path]
			if !ok {
				return FileDiff{}, fmt.Errorf("missing current content for added file %q", path)
			}
			if err := consume(data, "added file "+path); err != nil {
				return FileDiff{}, err
			}
			newData = data
		} else {
			old, oldOK := priorContent[path]
			if !oldOK {
				return FileDiff{}, fmt.Errorf("missing prior content for modified file %q", path)
			}
			if err := consume(old, "prior file "+path); err != nil {
				return FileDiff{}, err
			}
			cur, curOK := currentContent[path]
			if !curOK {
				return FileDiff{}, fmt.Errorf("missing current content for modified file %q", path)
			}
			if err := consume(cur, "current file "+path); err != nil {
				return FileDiff{}, err
			}
			oldData, newData = old, cur
		}
		if isBinaryContent(newData) || (!added && isBinaryContent(oldData)) {
			fd.Binary = true
			priorHash := ""
			if priorFile != nil {
				priorHash = priorFile.SHA256
			}
			currentHash := ""
			if currentFile != nil {
				currentHash = currentFile.SHA256
			}
			if added {
				notices = append(notices, fmt.Sprintf(
					"binary or non-UTF-8 file added (sha256 %s); content diff omitted", currentHash))
			} else {
				notices = append(notices, fmt.Sprintf(
					"binary or non-UTF-8 content (prior sha256 %s, current sha256 %s); content diff omitted",
					priorHash, currentHash))
			}
		} else {
			unified, addedLines, removedLines, err := buildUnifiedDiff(
				path, oldData, newData, added, contextLines, limit)
			if err != nil {
				return FileDiff{}, err
			}
			fd.Unified = unified
			fd.AddedLines = addedLines
			fd.RemovedLines = removedLines
		}
	} else if deleted {
		priorMode, priorHash := "", ""
		if priorFile != nil {
			priorMode, priorHash = priorFile.Mode, priorFile.SHA256
		}
		notices = append(notices, fmt.Sprintf(
			"file deleted (prior mode %s, sha256 %s); content not shown", priorMode, priorHash))
	}

	if modeChanged {
		priorMode, currentMode := "", ""
		if priorFile != nil {
			priorMode = priorFile.Mode
		}
		if currentFile != nil {
			currentMode = currentFile.Mode
		}
		notices = append(notices, fmt.Sprintf("mode changed %s -> %s", priorMode, currentMode))
	}

	if len(notices) > 0 {
		fd.Omitted = strings.Join(notices, "; ")
		if err := limit.add(fd.Omitted+"\n", nil); err != nil {
			return FileDiff{}, err
		}
	}
	return fd, nil
}

func isBinaryContent(data []byte) bool {
	return bytes.IndexByte(data, 0) >= 0 || !utf8.Valid(data)
}

type diffLine struct {
	text    string
	newline bool
}

func splitDiffLines(data []byte) []diffLine {
	if len(data) == 0 {
		return nil
	}
	lines := make([]diffLine, 0, bytes.Count(data, []byte{'\n'})+1)
	start := 0
	for i, b := range data {
		if b != '\n' {
			continue
		}
		lines = append(lines, diffLine{text: string(data[start:i]), newline: true})
		start = i + 1
	}
	if start < len(data) {
		lines = append(lines, diffLine{text: string(data[start:]), newline: false})
	}
	return lines
}

type diffOp struct {
	kind    byte
	text    string
	newline bool
}

func sameDiffLine(a, b diffLine) bool {
	return a.text == b.text && a.newline == b.newline
}

func buildUnifiedDiff(
	path string,
	oldData, newData []byte,
	added bool,
	contextLines int,
	limit *diffOutputLimiter,
) (string, int, int, error) {
	oldLines := splitDiffLines(oldData)
	newLines := splitDiffLines(newData)
	if added {
		oldLines = nil
	}

	var out strings.Builder
	escapedPath := escapeDiffText(path)
	if added {
		if err := limit.add("--- /dev/null\n", &out); err != nil {
			return "", 0, 0, err
		}
	} else {
		if err := limit.add("--- a/"+escapedPath+"\n", &out); err != nil {
			return "", 0, 0, err
		}
	}
	if err := limit.add("+++ b/"+escapedPath+"\n", &out); err != nil {
		return "", 0, 0, err
	}

	ops := computeDiffOps(oldLines, newLines)
	addedCount, removedCount := 0, 0
	for _, op := range ops {
		switch op.kind {
		case '+':
			addedCount++
		case '-':
			removedCount++
		}
	}
	if len(ops) == 0 {
		return out.String(), 0, 0, nil
	}

	oldPos := make([]int, len(ops)+1)
	newPos := make([]int, len(ops)+1)
	for i, op := range ops {
		oldPos[i+1] = oldPos[i]
		newPos[i+1] = newPos[i]
		switch op.kind {
		case ' ':
			oldPos[i+1]++
			newPos[i+1]++
		case '-':
			oldPos[i+1]++
		case '+':
			newPos[i+1]++
		}
	}

	type hunkRange struct{ start, end int }
	ranges := make([]hunkRange, 0)
	for i, op := range ops {
		if op.kind == ' ' {
			continue
		}
		start := i - contextLines
		if start < 0 {
			start = 0
		}
		end := i + contextLines + 1
		if end > len(ops) {
			end = len(ops)
		}
		if n := len(ranges); n > 0 && start <= ranges[n-1].end {
			if end > ranges[n-1].end {
				ranges[n-1].end = end
			}
			continue
		}
		ranges = append(ranges, hunkRange{start: start, end: end})
	}

	for _, hunk := range ranges {
		oldCount, newCount := 0, 0
		for _, op := range ops[hunk.start:hunk.end] {
			switch op.kind {
			case ' ':
				oldCount++
				newCount++
			case '-':
				oldCount++
			case '+':
				newCount++
			}
		}
		oldStart := oldPos[hunk.start] + 1
		if oldCount == 0 {
			oldStart = oldPos[hunk.start]
		}
		newStart := newPos[hunk.start] + 1
		if newCount == 0 {
			newStart = newPos[hunk.start]
		}
		header := fmt.Sprintf("@@ -%d,%d +%d,%d @@\n", oldStart, oldCount, newStart, newCount)
		if err := limit.add(header, &out); err != nil {
			return "", 0, 0, err
		}
		for _, op := range ops[hunk.start:hunk.end] {
			line := string(op.kind) + escapeDiffText(op.text) + "\n"
			if err := limit.add(line, &out); err != nil {
				return "", 0, 0, err
			}
			if !op.newline {
				if err := limit.add("\\ No newline at end of file\n", &out); err != nil {
					return "", 0, 0, err
				}
			}
		}
	}
	return out.String(), addedCount, removedCount, nil
}

// escapeDiffText replaces C0/C1/DEL control characters with visible escapes
// while preserving tabs and printable UTF-8 text.
func escapeDiffText(s string) string {
	return escapeControlString(s, true)
}

func computeDiffOps(oldLines, newLines []diffLine) []diffOp {
	prefix := 0
	for prefix < len(oldLines) && prefix < len(newLines) && sameDiffLine(oldLines[prefix], newLines[prefix]) {
		prefix++
	}
	suffix := 0
	for suffix < len(oldLines)-prefix && suffix < len(newLines)-prefix &&
		sameDiffLine(oldLines[len(oldLines)-1-suffix], newLines[len(newLines)-1-suffix]) {
		suffix++
	}

	ops := make([]diffOp, 0, len(oldLines)+len(newLines))
	for i := 0; i < prefix; i++ {
		ops = append(ops, diffOp{kind: ' ', text: oldLines[i].text, newline: oldLines[i].newline})
	}
	oldMid := oldLines[prefix : len(oldLines)-suffix]
	newMid := newLines[prefix : len(newLines)-suffix]
	if middle, ok := myersDiff(oldMid, newMid, maxMyersEditDistance); ok {
		ops = append(ops, middle...)
	} else {
		for _, line := range oldMid {
			ops = append(ops, diffOp{kind: '-', text: line.text, newline: line.newline})
		}
		for _, line := range newMid {
			ops = append(ops, diffOp{kind: '+', text: line.text, newline: line.newline})
		}
	}
	for i := len(oldLines) - suffix; i < len(oldLines); i++ {
		ops = append(ops, diffOp{kind: ' ', text: oldLines[i].text, newline: oldLines[i].newline})
	}
	return ops
}

// myersDiff computes a shortest edit script for a and b when its edit distance
// is at most maxD. It returns ok=false when the distance exceeds maxD.
func myersDiff(a, b []diffLine, maxD int) ([]diffOp, bool) {
	n, m := len(a), len(b)
	if n == 0 {
		ops := make([]diffOp, 0, m)
		for _, line := range b {
			ops = append(ops, diffOp{kind: '+', text: line.text, newline: line.newline})
		}
		return ops, true
	}
	if m == 0 {
		ops := make([]diffOp, 0, n)
		for _, line := range a {
			ops = append(ops, diffOp{kind: '-', text: line.text, newline: line.newline})
		}
		return ops, true
	}
	if maxD > n+m {
		maxD = n + m
	}
	offset := maxD + 1
	v := make([]int32, 2*maxD+3)
	trace := make([][]int32, 0, maxD+1)
	found := -1
	for d := 0; d <= maxD && found < 0; d++ {
		for k := -d; k <= d; k += 2 {
			var x int
			if k == -d || (k != d && v[offset+k-1] < v[offset+k+1]) {
				x = int(v[offset+k+1])
			} else {
				x = int(v[offset+k-1]) + 1
			}
			y := x - k
			for x < n && y < m && sameDiffLine(a[x], b[y]) {
				x++
				y++
			}
			v[offset+k] = int32(x)
			if x >= n && y >= m {
				found = d
				break
			}
		}
		snap := make([]int32, len(v))
		copy(snap, v)
		trace = append(trace, snap)
	}
	if found < 0 {
		return nil, false
	}

	x, y := n, m
	rev := make([]diffOp, 0, n+m)
	for d := found; d > 0; d-- {
		prev := trace[d-1]
		k := x - y
		var prevK int
		if k == -d || (k != d && prev[offset+k-1] < prev[offset+k+1]) {
			prevK = k + 1
		} else {
			prevK = k - 1
		}
		prevX := int(prev[offset+prevK])
		prevY := prevX - prevK
		for x > prevX && y > prevY {
			x--
			y--
			rev = append(rev, diffOp{kind: ' ', text: a[x].text, newline: a[x].newline})
		}
		if x > prevX {
			x--
			rev = append(rev, diffOp{kind: '-', text: a[x].text, newline: a[x].newline})
		} else {
			y--
			rev = append(rev, diffOp{kind: '+', text: b[y].text, newline: b[y].newline})
		}
	}
	for x > 0 && y > 0 {
		x--
		y--
		rev = append(rev, diffOp{kind: ' ', text: a[x].text, newline: a[x].newline})
	}
	for i, j := 0, len(rev)-1; i < j; i, j = i+1, j-1 {
		rev[i], rev[j] = rev[j], rev[i]
	}
	return rev, true
}
