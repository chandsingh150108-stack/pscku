package orphan

import (
	"encoding/json"
	"fmt"
	"reflect"
	"sort"
	"strings"
	"testing"
)

func fuzzSyntheticSnapshot(data []byte) (Snapshot, Policy) {
	pos := 0
	next := func() byte {
		if pos >= len(data) {
			pos++
			return 0
		}
		b := data[pos]
		pos++
		return b
	}
	n := 1 + int(next()%8)
	names := make([]string, n)
	for i := range names {
		names[i] = fmt.Sprintf("p%d", i)
	}
	pkgs := make([]Package, n)
	for i := 0; i < n; i++ {
		p := Package{
			Name:         names[i],
			Version:      "1.0-1",
			Arch:         "x86_64",
			Reason:       ReasonDependency,
			Depends:      []Dependency{},
			OptionalDeps: []OptionalDependency{},
			Provides:     []Provision{},
			BackupFiles:  []BackupFile{},
		}
		switch next() % 8 {
		case 0, 1:
			p.Reason = ReasonExplicit
		case 2:
			p.Reason = ReasonUnknown
		default:
			p.Reason = ReasonDependency
		}
		switch next() % 8 {
		case 5:
			p.Version = "2.0-1"
		case 6:
			p.Version = ""
		case 7:
			p.Version = "1.0 1"
		}
		if next()%8 == 7 {
			p.Arch = "None"
		}
		for j := 0; j < int(next()%3); j++ {
			provName := names[int(next())%n]
			switch next() % 3 {
			case 0:
				provName = "virt0"
			case 1:
				provName = "virt1"
			}
			prov := Provision{Name: provName}
			switch next() % 8 {
			case 4, 5:
				prov.Version = "2.0"
			case 6:
				prov.Version = "1.0"
			case 7:
				prov.Version = "1 2"
			}
			p.Provides = append(p.Provides, prov)
		}
		for j := 0; j < int(next()%3); j++ {
			dep := Dependency{Name: names[int(next())%n]}
			switch next() % 4 {
			case 0:
				dep.Name = "virt0"
			case 1:
				dep.Name = "virt1"
			case 2:
				dep.Name = "missing"
			}
			switch next() % 8 {
			case 4, 5:
				dep.Constraint = ">=1"
			case 6:
				dep.Constraint = "=1.0-1"
			case 7:
				dep.Constraint = "??"
			}
			p.Depends = append(p.Depends, dep)
		}
		for j := 0; j < int(next()%3); j++ {
			opt := OptionalDependency{Name: names[int(next())%n]}
			switch next() % 4 {
			case 0:
				opt.Name = "virt0"
			case 1:
				opt.Name = "virt1"
			case 2:
				opt.Name = "opt0"
			}
			switch next() % 8 {
			case 4:
				opt.Constraint = ">=1"
			case 5:
				opt.Constraint = "=1.0-1"
			}
			switch next() % 4 {
			case 1:
				opt.Description = "desc"
			case 2:
				opt.Description = "feature: nested"
			}
			p.OptionalDeps = append(p.OptionalDeps, opt)
		}
		if next()%4 == 0 {
			states := []string{"modified", "unmodified", "unreadable", "missing"}
			p.BackupFiles = append(p.BackupFiles, BackupFile{
				Path:  fmt.Sprintf("/etc/p%d.conf", i),
				State: states[int(next())%len(states)],
			})
		}
		pkgs[i] = p
	}
	holdChoices := []string{"p0*", "p*", "foo?", "[a-z]x", `foo\bar`, "foo[", ""}
	var hold []string
	for j := 0; j < int(next()%3); j++ {
		hold = append(hold, holdChoices[int(next())%len(holdChoices)])
	}
	var sync []string
	for _, name := range names {
		if next()%2 == 0 {
			sync = append(sync, name)
		}
	}
	if next()%32 == 0 {
		sync = append(sync, "bad name")
	}
	var keep []string
	if next()%4 == 0 {
		keep = append(keep, names[int(next())%n])
	}
	if next()%16 == 0 {
		keep = append(keep, "missing")
	}
	policy := Policy{
		IncludeForeign:  next()%2 == 0,
		IncludeOptional: next()%2 == 0,
		Keep:            keep,
	}
	return capSnapshot(pkgs, sync, hold), policy
}

func fuzzCheckSelection(t *testing.T, snap Snapshot, policy Policy, sel Selection) {
	t.Helper()
	if sel.Candidates == nil || sel.Protected == nil || sel.Provenance == nil ||
		sel.HoldExclusions == nil || sel.Warnings == nil || sel.Keep == nil {
		t.Fatalf("selection has nil slice")
	}
	if sel.NoOp != (len(sel.Candidates) == 0) {
		t.Fatalf("NoOp mismatch")
	}
	syncSet := map[string]struct{}{}
	for _, s := range snap.SyncNames {
		syncSet[s] = struct{}{}
	}
	candNames := make([]string, 0, len(sel.Candidates))
	candSet := map[string]bool{}
	for _, c := range sel.Candidates {
		candNames = append(candNames, c.Name)
		candSet[c.Name] = true
		if c.Reason != "dependency" {
			t.Fatalf("candidate reason = %q", c.Reason)
		}
		switch c.Classification {
		case CategorySeed, CategoryCascade, CategoryCycle:
		default:
			t.Fatalf("bad classification %q", c.Classification)
		}
		if c.Optional != (len(c.OptionalOf) > 0) {
			t.Fatalf("optional flag mismatch")
		}
		if c.OptionalOf == nil || c.RequiredBy == nil {
			t.Fatalf("candidate nil arrays")
		}
		if c.Classification == CategorySeed && len(c.RequiredBy) != 0 {
			t.Fatalf("seed has required_by")
		}
		if c.Classification == CategoryCascade && len(c.RequiredBy) == 0 {
			t.Fatalf("cascade has empty required_by")
		}
		_, inSync := syncSet[c.Name]
		if c.Foreign != !inSync {
			t.Fatalf("candidate foreign mismatch")
		}
		if !policy.IncludeForeign && c.Foreign {
			t.Fatalf("foreign candidate while excluded")
		}
		if !policy.IncludeOptional && c.Optional {
			t.Fatalf("optional candidate while excluded")
		}
		for i := 1; i < len(c.OptionalOf); i++ {
			if c.OptionalOf[i-1] >= c.OptionalOf[i] {
				t.Fatalf("optional_of not sorted unique")
			}
		}
		for i := 1; i < len(c.RequiredBy); i++ {
			if c.RequiredBy[i-1] >= c.RequiredBy[i] {
				t.Fatalf("required_by not sorted unique")
			}
		}
	}
	for _, c := range sel.Candidates {
		for _, rn := range c.RequiredBy {
			if !candSet[rn] {
				t.Fatalf("candidate required_by non-candidate")
			}
		}
	}
	if !sort.StringsAreSorted(candNames) {
		t.Fatalf("candidates not sorted")
	}
	for i := 1; i < len(candNames); i++ {
		if candNames[i-1] == candNames[i] {
			t.Fatalf("duplicate candidate")
		}
	}
	protNames := make([]string, 0, len(sel.Protected))
	for _, p := range sel.Protected {
		protNames = append(protNames, p.Name)
		if candSet[p.Name] {
			t.Fatalf("protected also candidate")
		}
		if p.Reasons == nil || p.RequiredBy == nil || p.OptionalOf == nil {
			t.Fatalf("protected nil arrays")
		}
		for i, token := range p.Reasons {
			if i > 0 && p.Reasons[i-1] >= token {
				t.Fatalf("reasons not sorted unique")
			}
			switch token {
			case "explicit", "foreign", "hold", "keep", "optional", "required_by":
			default:
				t.Fatalf("bad reason token %q", token)
			}
		}
		for i := 1; i < len(p.RequiredBy); i++ {
			if p.RequiredBy[i-1] >= p.RequiredBy[i] {
				t.Fatalf("protected required_by not sorted unique")
			}
		}
		for i := 1; i < len(p.OptionalOf); i++ {
			if p.OptionalOf[i-1] >= p.OptionalOf[i] {
				t.Fatalf("protected optional_of not sorted unique")
			}
		}
	}
	if !sort.StringsAreSorted(protNames) {
		t.Fatalf("protected not sorted")
	}
	for i := 1; i < len(protNames); i++ {
		if protNames[i-1] == protNames[i] {
			t.Fatalf("duplicate protected")
		}
	}
	if len(protNames)+len(candNames) != len(snap.Packages) {
		t.Fatalf("partition size mismatch")
	}
	for _, w := range sel.Warnings {
		if !strings.HasPrefix(w.Code, "planner.orphan.") {
			t.Fatalf("bad internal warning code %q", w.Code)
		}
	}
	if !strings.HasPrefix(sel.SnapshotDigest, "sha256:") || len(sel.SnapshotDigest) != 71 {
		t.Fatalf("bad snapshot digest")
	}
	if !strings.HasPrefix(sel.PolicyFingerprint, "sha256:") || len(sel.PolicyFingerprint) != 71 {
		t.Fatalf("bad policy fingerprint")
	}
	patterns, err := CompileHoldPatterns(snap.HoldPkg)
	if err != nil {
		t.Fatalf("selection succeeded with invalid HoldPkg: %v", err)
	}
	for _, c := range sel.Candidates {
		for _, pat := range patterns {
			if pat.Match(c.Name) {
				t.Fatalf("candidate %q matches hold pattern %q", c.Name, pat.String())
			}
		}
	}
	out := sel.Output()
	if out.Candidates == nil || out.Protected == nil || out.Keep == nil {
		t.Fatalf("output nil arrays")
	}
	raw, err := json.Marshal(out)
	if err != nil {
		t.Fatalf("output marshal failed: %v", err)
	}
	if len(raw) > MaxSelectionOutputBytes {
		t.Fatalf("output exceeds cap")
	}
}

func fuzzReverseSnapshot(snap Snapshot) Snapshot {
	out := fxCloneSnapshot(snap)
	for i, j := 0, len(out.Packages)-1; i < j; i, j = i+1, j-1 {
		out.Packages[i], out.Packages[j] = out.Packages[j], out.Packages[i]
	}
	for i := range out.Packages {
		p := &out.Packages[i]
		for a, b := 0, len(p.Depends)-1; a < b; a, b = a+1, b-1 {
			p.Depends[a], p.Depends[b] = p.Depends[b], p.Depends[a]
		}
		for a, b := 0, len(p.OptionalDeps)-1; a < b; a, b = a+1, b-1 {
			p.OptionalDeps[a], p.OptionalDeps[b] = p.OptionalDeps[b], p.OptionalDeps[a]
		}
		for a, b := 0, len(p.Provides)-1; a < b; a, b = a+1, b-1 {
			p.Provides[a], p.Provides[b] = p.Provides[b], p.Provides[a]
		}
	}
	for i, j := 0, len(out.SyncNames)-1; i < j; i, j = i+1, j-1 {
		out.SyncNames[i], out.SyncNames[j] = out.SyncNames[j], out.SyncNames[i]
	}
	for i, j := 0, len(out.HoldPkg)-1; i < j; i, j = i+1, j-1 {
		out.HoldPkg[i], out.HoldPkg[j] = out.HoldPkg[j], out.HoldPkg[i]
	}
	return out
}

func FuzzDetectOrphanPlan(f *testing.F) {
	f.Add([]byte{})
	f.Add([]byte{1, 0, 0, 0, 0, 0, 0, 0})
	f.Add([]byte{1, 2, 0, 0})
	f.Add([]byte{2, 0, 1, 0, 4, 4, 0, 0})
	f.Add([]byte{3, 2, 0, 1, 4, 4, 0, 1, 4, 4})
	f.Add([]byte("R-03"))
	f.Add([]byte("R-04"))
	f.Add([]byte("R-05"))
	f.Add([]byte("R-06"))
	f.Add([]byte("R-08"))
	f.Add([]byte("R-14"))
	f.Add([]byte("R-20"))
	f.Fuzz(func(t *testing.T, data []byte) {
		snap, policy := fuzzSyntheticSnapshot(data)
		sel, err := Select(snap, policy)
		rev := fuzzReverseSnapshot(snap)
		if err != nil {
			oe, ok := err.(*Error)
			if !ok {
				t.Fatalf("error type %T, want *Error", err)
			}
			if oe.Code == "" || oe.Reason == "" {
				t.Fatalf("error missing code/reason: %#v", oe)
			}
			if !reflect.DeepEqual(sel, Selection{}) {
				t.Fatalf("error returned selection")
			}
			sel2, err2 := Select(rev, policy)
			if err2 == nil {
				t.Fatalf("reordered input succeeded after error")
			}
			oe2, ok := err2.(*Error)
			if !ok {
				t.Fatalf("reordered error type %T", err2)
			}
			if oe.Code != oe2.Code || oe.Reason != oe2.Reason || oe.Subject != oe2.Subject || oe.Field != oe2.Field {
				t.Fatalf("reordered error differs: %#v vs %#v", oe, oe2)
			}
			if !reflect.DeepEqual(sel2, Selection{}) {
				t.Fatalf("reordered error returned selection")
			}
			return
		}
		fuzzCheckSelection(t, snap, policy, sel)
		sel2, err2 := Select(rev, policy)
		if err2 != nil {
			t.Fatalf("reordered input failed: %v", err2)
		}
		if !reflect.DeepEqual(sel, sel2) {
			t.Fatalf("reordered selection differs")
		}
		raw1, _ := json.Marshal(sel.Output())
		raw2, _ := json.Marshal(sel2.Output())
		if string(raw1) != string(raw2) {
			t.Fatalf("reordered output differs")
		}
	})
}

func FuzzHoldPattern(f *testing.F) {
	f.Add("foo*", "foobar")
	f.Add("[a-z]?", "abc")
	f.Add("a[b-]c", "abc")
	f.Add("[!a]x", "bx")
	f.Add(".hidden", "x.hidden")
	f.Add(`foo\bar`, "foo")
	f.Add("[z-a]", "x")
	f.Add("", "")
	f.Add(strings.Repeat("a", MaxHoldPatternBytes+1), "a")
	f.Add("?*", "")
	f.Fuzz(func(t *testing.T, pattern, name string) {
		if len(name) > 1024 {
			name = name[:1024]
		}
		pat, err := CompileHoldPattern(pattern)
		if err != nil {
			oe, ok := err.(*Error)
			if !ok {
				t.Fatalf("compile error type %T", err)
			}
			if oe.Code != "config.syntax" {
				t.Fatalf("compile error code %q", oe.Code)
			}
			if oe.Reason != reasonInvalidHoldPkgPattern && oe.Reason != reasonUnsupportedHoldPkgPattern {
				t.Fatalf("compile error reason %q", oe.Reason)
			}
			matched, merr := MatchHold(pattern, name)
			if merr == nil || matched {
				t.Fatalf("unsupported pattern matched or lacked error")
			}
			return
		}
		if pat.String() != pattern {
			t.Fatalf("pattern String mismatch")
		}
		if len(pat.atoms) > MaxHoldPatternBytes {
			t.Fatalf("too many atoms")
		}
		m1 := pat.Match(name)
		m2 := pat.Match(name)
		if m1 != m2 {
			t.Fatalf("Match nondeterministic")
		}
		mh, err := MatchHold(pattern, name)
		if err != nil {
			t.Fatalf("MatchHold failed for supported pattern: %v", err)
		}
		if mh != m1 {
			t.Fatalf("MatchHold disagrees with Match")
		}
	})
}
