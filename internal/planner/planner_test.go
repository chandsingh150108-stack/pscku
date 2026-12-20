package planner

import (
	"errors"
	"reflect"
	"strconv"
	"strings"
	"testing"
)

func TestResolveScenarios(t *testing.T) {
	t.Parallel()

	opts := Options{Compare: testCompare, Satisfies: testSatisfies}

	tests := []struct {
		name          string
		requests      []string
		available     []Package
		installed     map[string]string
		opts          Options
		wantOrder     []string
		wantUnchanged []string
		wantErrKind   string
		check         func(t *testing.T, plan *Plan, err error)
	}{
		{
			name:     "chain",
			requests: []string{"app"},
			available: []Package{
				{Name: "app", Version: "1.0", Source: "core", Depends: []Dependency{{Name: "lib", Constraint: ">=1.0"}}},
				{Name: "lib", Version: "1.0", Source: "core", Depends: []Dependency{{Name: "base"}}},
				{Name: "base", Version: "1.0", Source: "core"},
			},
			opts:      opts,
			wantOrder: []string{"base", "lib", "app"},
		},
		{
			name:     "diamond",
			requests: []string{"d"},
			available: []Package{
				{Name: "d", Version: "1.0", Source: "core", Depends: []Dependency{{Name: "b"}, {Name: "a"}}},
				{Name: "b", Version: "1.0", Source: "core", Depends: []Dependency{{Name: "c"}}},
				{Name: "a", Version: "1.0", Source: "core", Depends: []Dependency{{Name: "c"}}},
				{Name: "c", Version: "1.0", Source: "core"},
			},
			opts:      opts,
			wantOrder: []string{"c", "a", "b", "d"},
		},
		{
			name:     "virtual provide with version constraint",
			requests: []string{"virt>=2.0"},
			available: []Package{
				{Name: "beta", Version: "10.0", Source: "extra", Provides: []string{"virt=1.0"}},
				{Name: "virt", Version: "1.0", Source: "core"},
				{Name: "alpha", Version: "9.9", Source: "core", Provides: []string{"virt=2.0"}},
			},
			opts:      opts,
			wantOrder: []string{"alpha"},
		},
		{
			name:     "virtual provide unversioned matches unversioned request",
			requests: []string{"virt"},
			available: []Package{
				{Name: "provider", Version: "1.0", Source: "core", Provides: []string{"virt"}},
			},
			opts:      opts,
			wantOrder: []string{"provider"},
		},
		{
			name:     "virtual provide unversioned does not satisfy versioned request",
			requests: []string{"virt>=1.0"},
			available: []Package{
				{Name: "provider", Version: "1.0", Source: "core", Provides: []string{"virt"}},
			},
			opts:        opts,
			wantErrKind: "missing",
		},
		{
			name:     "literal candidate beats virtual provider",
			requests: []string{"virt"},
			available: []Package{
				{Name: "provider", Version: "9.0", Source: "core", Provides: []string{"virt=9.0"}},
				{Name: "virt", Version: "1.0", Source: "core"},
			},
			opts:      opts,
			wantOrder: []string{"virt"},
		},
		{
			name:     "highest version selection",
			requests: []string{"foo>=1.0"},
			available: []Package{
				{Name: "foo", Version: "2.0", Source: "core"},
				{Name: "foo", Version: "10.0", Source: "core"},
				{Name: "foo", Version: "1.0", Source: "core"},
			},
			opts:      opts,
			wantOrder: []string{"foo"},
			check: func(t *testing.T, plan *Plan, err error) {
				t.Helper()
				if err != nil {
					t.Fatalf("unexpected error: %v", err)
				}
				if got := plan.Order[0].Version; got != "10.0" {
					t.Fatalf("selected version = %q, want 10.0", got)
				}
			},
		},
		{
			name:     "source priority beats version",
			requests: []string{"foo"},
			available: []Package{
				{Name: "foo", Version: "1.0", Source: "official"},
				{Name: "foo", Version: "2.0", Source: "aur"},
			},
			opts: Options{
				Compare:   testCompare,
				Satisfies: testSatisfies,
				SourcePriority: func(p Package) int {
					switch p.Source {
					case "official":
						return 10
					case "aur":
						return 1
					default:
						return 0
					}
				},
			},
			wantOrder: []string{"foo"},
			check: func(t *testing.T, plan *Plan, err error) {
				t.Helper()
				if err != nil {
					t.Fatalf("unexpected error: %v", err)
				}
				if got := plan.Order[0].Source; got != "official" {
					t.Fatalf("selected source = %q, want official", got)
				}
			},
		},
		{
			name:     "installed package skips request even when newer available",
			requests: []string{"foo"},
			available: []Package{
				{Name: "foo", Version: "2.0", Source: "core"},
			},
			installed:     map[string]string{"foo": "1.0"},
			opts:          opts,
			wantUnchanged: []string{"foo"},
		},
		{
			name:     "installed package satisfies dependency",
			requests: []string{"app"},
			available: []Package{
				{Name: "app", Version: "1.0", Source: "core", Depends: []Dependency{{Name: "lib", Constraint: ">=1.0"}}},
				{Name: "lib", Version: "2.0", Source: "core"},
			},
			installed:     map[string]string{"lib": "1.5"},
			opts:          opts,
			wantOrder:     []string{"app"},
			wantUnchanged: []string{"lib"},
		},
		{
			name:     "installed package not satisfying constraint is replaced",
			requests: []string{"foo>=2.0"},
			available: []Package{
				{Name: "foo", Version: "2.0", Source: "core"},
			},
			installed: map[string]string{"foo": "1.0"},
			opts:      opts,
			wantOrder: []string{"foo"},
			check: func(t *testing.T, plan *Plan, err error) {
				t.Helper()
				if err != nil {
					t.Fatalf("unexpected error: %v", err)
				}
				if got := plan.Order[0].Version; got != "2.0" {
					t.Fatalf("selected version = %q, want 2.0", got)
				}
				if len(plan.Unchanged) != 0 {
					t.Fatalf("unchanged = %v, want empty", plan.Unchanged)
				}
			},
		},
		{
			name:     "selected upgrade replaces earlier installed dependency",
			requests: []string{"app", "lib>=2"},
			available: []Package{
				{Name: "app", Version: "1.0", Source: "core", Depends: []Dependency{{Name: "lib", Constraint: ">=1.0"}}},
				{Name: "lib", Version: "2.0", Source: "core"},
			},
			installed: map[string]string{"lib": "1.0"},
			opts:      opts,
			wantOrder: []string{"lib", "app"},
		},
		{
			name:     "conflict between selected packages",
			requests: []string{"a", "b"},
			available: []Package{
				{Name: "a", Version: "1.0", Source: "core", Conflicts: []Dependency{{Name: "b", Constraint: "<2.0"}}},
				{Name: "b", Version: "1.0", Source: "core"},
			},
			opts:        opts,
			wantErrKind: "conflict-inner",
		},
		{
			name:     "conflict with installed package",
			requests: []string{"a"},
			available: []Package{
				{Name: "a", Version: "1.0", Source: "core", Conflicts: []Dependency{{Name: "b", Constraint: ">=1.0"}}},
			},
			installed:   map[string]string{"b": "1.0"},
			opts:        opts,
			wantErrKind: "conflict-installed",
		},
		{
			name:     "missing transitive dependency",
			requests: []string{"app"},
			available: []Package{
				{Name: "app", Version: "1.0", Source: "core", Depends: []Dependency{{Name: "missing", Constraint: ">=2.0"}}},
			},
			opts:        opts,
			wantErrKind: "missing",
		},
		{
			name:     "dependency cycle",
			requests: []string{"b"},
			available: []Package{
				{Name: "a", Version: "1.0", Source: "core", Depends: []Dependency{{Name: "b"}}},
				{Name: "b", Version: "1.0", Source: "core", Depends: []Dependency{{Name: "a"}}},
			},
			opts:        opts,
			wantErrKind: "cycle",
		},
		{
			name:     "deterministic topological order independent of request order",
			requests: []string{"r", "q", "p"},
			available: []Package{
				{Name: "r", Version: "1.0", Source: "core"},
				{Name: "p", Version: "1.0", Source: "core"},
				{Name: "q", Version: "1.0", Source: "core"},
			},
			opts:      opts,
			wantOrder: []string{"p", "q", "r"},
		},
		{
			name:     "nil source tiebreak is deterministic",
			requests: []string{"same"},
			available: []Package{
				{Name: "same", Version: "1.0", Source: "z-source"},
				{Name: "same", Version: "1.0", Source: ""},
			},
			opts:      opts,
			wantOrder: []string{"same"},
			check: func(t *testing.T, plan *Plan, err error) {
				t.Helper()
				if err != nil {
					t.Fatalf("unexpected error: %v", err)
				}
				if got := plan.Order[0].Source; got != "" {
					t.Fatalf("selected source = %q, want empty source tiebreak", got)
				}
			},
		},
		{
			name:     "default compare and satisfies functions are safe",
			requests: []string{"foo>=1.0"},
			available: []Package{
				{Name: "foo", Version: "1.0", Source: "core"},
				{Name: "foo", Version: "2.0", Source: "core"},
			},
			opts:      Options{},
			wantOrder: []string{"foo"},
			check: func(t *testing.T, plan *Plan, err error) {
				t.Helper()
				if err != nil {
					t.Fatalf("unexpected error: %v", err)
				}
				if got := plan.Order[0].Version; got != "2.0" {
					t.Fatalf("selected version = %q, want 2.0", got)
				}
			},
		},
	}

	for _, tc := range tests {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			plan, err := Resolve(tc.requests, tc.available, tc.installed, tc.opts)

			if tc.wantErrKind != "" {
				if err == nil {
					t.Fatalf("Resolve() error = nil, want %s error", tc.wantErrKind)
				}
				if plan != nil {
					t.Fatalf("Resolve() plan = %#v, want nil on error", plan)
				}
				assertErrorKind(t, err, tc.wantErrKind)
				return
			}
			if err != nil {
				t.Fatalf("Resolve() unexpected error: %v", err)
			}
			if plan == nil {
				t.Fatal("Resolve() returned nil plan")
			}

			gotOrder := packageNames(plan.Order)
			if !reflect.DeepEqual(gotOrder, tc.wantOrder) {
				t.Fatalf("Order = %v, want %v", gotOrder, tc.wantOrder)
			}
			if !reflect.DeepEqual(plan.Unchanged, tc.wantUnchanged) {
				t.Fatalf("Unchanged = %v, want %v", plan.Unchanged, tc.wantUnchanged)
			}
			if len(plan.Warnings) != 0 {
				t.Fatalf("Warnings = %v, want empty", plan.Warnings)
			}
			if tc.check != nil {
				tc.check(t, plan, err)
			}
		})
	}
}

func TestResolveDeterministicAcrossAvailableOrder(t *testing.T) {
	t.Parallel()

	requests := []string{"app"}
	opts := Options{Compare: testCompare, Satisfies: testSatisfies}
	forward := []Package{
		{Name: "app", Version: "1.0", Source: "core", Depends: []Dependency{{Name: "lib"}, {Name: "virt", Constraint: ">=1.0"}}},
		{Name: "lib", Version: "1.0", Source: "core"},
		{Name: "p1", Version: "1.0", Source: "core", Provides: []string{"virt=2.0"}},
		{Name: "p2", Version: "2.0", Source: "core", Provides: []string{"virt=2.0"}},
	}
	reversed := make([]Package, len(forward))
	for i := range forward {
		reversed[len(forward)-1-i] = forward[i]
	}

	first, err := Resolve(requests, forward, nil, opts)
	if err != nil {
		t.Fatalf("forward Resolve() error: %v", err)
	}
	second, err := Resolve(requests, reversed, nil, opts)
	if err != nil {
		t.Fatalf("reversed Resolve() error: %v", err)
	}
	if !reflect.DeepEqual(first, second) {
		t.Fatalf("plans differ when available order changes:\nfirst:  %#v\nsecond: %#v", first, second)
	}
}

func TestResolveInvalidRequest(t *testing.T) {
	t.Parallel()

	for _, request := range []string{"", "foo bar", ">=1.0", "foo>=", "foo>=1<2"} {
		request := request
		t.Run(request, func(t *testing.T) {
			plan, err := Resolve([]string{request}, nil, nil, Options{})
			if err == nil {
				t.Fatalf("Resolve(%q) error = nil, want invalid request error", request)
			}
			if plan != nil {
				t.Fatalf("Resolve(%q) plan = %#v, want nil", request, plan)
			}
			var invalid *InvalidRequestError
			if !errors.As(err, &invalid) {
				t.Fatalf("Resolve(%q) error = %T, want *InvalidRequestError", request, err)
			}
		})
	}
}

func assertErrorKind(t *testing.T, err error, kind string) {
	t.Helper()
	switch kind {
	case "missing":
		var missing *MissingDependencyError
		if !errors.As(err, &missing) {
			t.Fatalf("error = %T (%v), want *MissingDependencyError", err, err)
		}
		if missing.Name == "" || missing.Dependency.Name == "" {
			t.Fatalf("missing error has empty dependency details: %#v", missing)
		}
		if strings.Contains(missing.Error(), "missing dependency") && missing.RequiredBy == "" {
			t.Fatalf("transitive missing error has empty RequiredBy: %#v", missing)
		}
	case "cycle":
		var cycle *DependencyCycleError
		if !errors.As(err, &cycle) {
			t.Fatalf("error = %T (%v), want *DependencyCycleError", err, err)
		}
		if want := []string{"a", "b", "a"}; !reflect.DeepEqual(cycle.Path, want) {
			t.Fatalf("cycle path = %v, want %v", cycle.Path, want)
		}
		if !strings.Contains(err.Error(), "a -> b -> a") {
			t.Fatalf("cycle error = %q, want path text", err.Error())
		}
	case "conflict-inner":
		var conflict *ConflictError
		if !errors.As(err, &conflict) {
			t.Fatalf("error = %T (%v), want *ConflictError", err, err)
		}
		if conflict.Installed {
			t.Fatalf("conflict Installed = true, want false: %#v", conflict)
		}
		if conflict.Package == "" || conflict.Other == "" || conflict.Conflict.Name == "" {
			t.Fatalf("conflict error missing details: %#v", conflict)
		}
	case "conflict-installed":
		var conflict *ConflictError
		if !errors.As(err, &conflict) {
			t.Fatalf("error = %T (%v), want *ConflictError", err, err)
		}
		if !conflict.Installed {
			t.Fatalf("conflict Installed = false, want true: %#v", conflict)
		}
		if conflict.Other != "b" || conflict.OtherVersion != "1.0" {
			t.Fatalf("conflict other = %q %q, want b 1.0", conflict.Other, conflict.OtherVersion)
		}
	default:
		t.Fatalf("unknown error kind %q", kind)
	}
}

func packageNames(packages []Package) []string {
	if len(packages) == 0 {
		return nil
	}
	names := make([]string, 0, len(packages))
	for _, pkg := range packages {
		names = append(names, pkg.Name)
	}
	return names
}

func testCompare(a, b string) int {
	as := strings.Split(a, ".")
	bs := strings.Split(b, ".")
	n := len(as)
	if len(bs) > n {
		n = len(bs)
	}
	for i := 0; i < n; i++ {
		av, bv := 0, 0
		if i < len(as) {
			av, _ = strconv.Atoi(as[i])
		}
		if i < len(bs) {
			bv, _ = strconv.Atoi(bs[i])
		}
		if av < bv {
			return -1
		}
		if av > bv {
			return 1
		}
	}
	return 0
}

func testSatisfies(version, constraint string) bool {
	if constraint == "" {
		return true
	}
	op := "="
	bound := constraint
	for _, candidate := range []string{">=", "<=", "=", ">", "<"} {
		if strings.HasPrefix(constraint, candidate) {
			op = candidate
			bound = constraint[len(candidate):]
			break
		}
	}
	cmp := testCompare(version, bound)
	switch op {
	case "=":
		return cmp == 0
	case ">=":
		return cmp >= 0
	case "<=":
		return cmp <= 0
	case ">":
		return cmp > 0
	case "<":
		return cmp < 0
	default:
		return false
	}
}
