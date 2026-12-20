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
		wantWarnings  []string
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
			wantErrKind: "missing-explicit",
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
			name:     "provider ambiguity is typed error by default",
			requests: []string{"virt>=1.0"},
			available: []Package{
				{Name: "alpha", Version: "1.0", Source: "core", Provides: []string{"virt=2.0"}},
				{Name: "beta", Version: "2.0", Source: "core", Provides: []string{"virt=2.0"}},
			},
			opts:        opts,
			wantErrKind: "ambiguous",
			check: func(t *testing.T, plan *Plan, err error) {
				t.Helper()
				var ambiguous *ProviderAmbiguityError
				if !errors.As(err, &ambiguous) {
					t.Fatalf("error = %T, want *ProviderAmbiguityError", err)
				}
				if ambiguous.Code() != "planner.provider.ambiguous" {
					t.Fatalf("Code() = %q, want planner.provider.ambiguous", ambiguous.Code())
				}
				if len(ambiguous.Candidates) != 2 {
					t.Fatalf("Candidates = %#v, want 2 candidates", ambiguous.Candidates)
				}
				if ambiguous.Candidates[0].Name != "beta" || ambiguous.Candidates[1].Name != "alpha" {
					t.Fatalf("Candidates order = %v, want [beta alpha]", packageNames(ambiguous.Candidates))
				}
			},
		},
		{
			name:     "transitive provider ambiguity reports requester and chain",
			requests: []string{"app"},
			available: []Package{
				{Name: "app", Version: "1.0", Source: "core", Depends: []Dependency{{Name: "virt", Constraint: ">=1.0"}}},
				{Name: "alpha", Version: "1.0", Source: "core", Provides: []string{"virt=2.0"}},
				{Name: "beta", Version: "1.0", Source: "core", Provides: []string{"virt=2.0"}},
			},
			opts:        opts,
			wantErrKind: "ambiguous",
			check: func(t *testing.T, plan *Plan, err error) {
				t.Helper()
				var ambiguous *ProviderAmbiguityError
				if !errors.As(err, &ambiguous) {
					t.Fatalf("error = %T, want *ProviderAmbiguityError", err)
				}
				if ambiguous.RequiredBy != "app" || ambiguous.Dependent != "app" {
					t.Fatalf("ambiguity requester = %q/%q, want app", ambiguous.RequiredBy, ambiguous.Dependent)
				}
				if !reflect.DeepEqual(ambiguous.Chain, []string{"app"}) {
					t.Fatalf("Chain = %v, want [app]", ambiguous.Chain)
				}
			},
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
			name:     "exact version constraint selects matching candidate",
			requests: []string{"foo=2.0"},
			available: []Package{
				{Name: "foo", Version: "1.0", Source: "core"},
				{Name: "foo", Version: "2.0", Source: "core"},
				{Name: "foo", Version: "3.0", Source: "core"},
			},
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
			},
		},
		{
			name:     "conflict matches virtual provider",
			requests: []string{"a", "b"},
			available: []Package{
				{Name: "a", Version: "1.0", Source: "core", Conflicts: []Dependency{{Name: "virt"}}},
				{Name: "b", Version: "1.0", Source: "core", Provides: []string{"virt=1.0"}},
			},
			opts:        opts,
			wantErrKind: "conflict-inner",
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
			name:        "missing explicit request",
			requests:    []string{"missing"},
			opts:        opts,
			wantErrKind: "missing-explicit",
		},
		{
			name:     "missing transitive dependency",
			requests: []string{"app"},
			available: []Package{
				{Name: "app", Version: "1.0", Source: "core", Depends: []Dependency{{Name: "missing", Constraint: ">=2.0"}}},
			},
			opts:        opts,
			wantErrKind: "missing",
			check: func(t *testing.T, plan *Plan, err error) {
				t.Helper()
				var missing *MissingDependencyError
				if !errors.As(err, &missing) {
					t.Fatalf("error = %T, want *MissingDependencyError", err)
				}
				if missing.RequiredBy != "app" || missing.Dependent != "app" {
					t.Fatalf("missing requester = %q/%q, want app", missing.RequiredBy, missing.Dependent)
				}
				if missing.Name != "missing" || missing.Constraint != ">=2.0" {
					t.Fatalf("missing dependency = %q %q, want missing >=2.0", missing.Name, missing.Constraint)
				}
				if !reflect.DeepEqual(missing.Chain, []string{"app"}) {
					t.Fatalf("missing chain = %v, want [app]", missing.Chain)
				}
			},
		},
		{
			name:     "dependency cycle warns with path and deterministic group order",
			requests: []string{"b"},
			available: []Package{
				{Name: "a", Version: "1.0", Source: "core", Depends: []Dependency{{Name: "b"}}},
				{Name: "b", Version: "1.0", Source: "core", Depends: []Dependency{{Name: "a"}}},
			},
			opts:         opts,
			wantOrder:    []string{"a", "b"},
			wantWarnings: []string{"planner.cycle.runtime: a -> b -> a"},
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
		{
			name:     "self conflict is warning not blocking",
			requests: []string{"selfconf"},
			available: []Package{
				{Name: "selfconf", Version: "1.0", Source: "core", Conflicts: []Dependency{{Name: "selfconf"}}},
			},
			opts:         opts,
			wantOrder:    []string{"selfconf"},
			wantWarnings: []string{"planner.metadata.self_conflict: selfconf"},
		},
		{
			name:     "self provide is warning not blocking",
			requests: []string{"selfprov"},
			available: []Package{
				{Name: "selfprov", Version: "1.0", Source: "core", Provides: []string{"selfprov=1.0"}},
			},
			opts:         opts,
			wantOrder:    []string{"selfprov"},
			wantWarnings: []string{"planner.metadata.self_provide: selfprov"},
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
				if tc.check != nil {
					tc.check(t, plan, err)
				}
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
			if !reflect.DeepEqual(plan.Warnings, tc.wantWarnings) {
				t.Fatalf("Warnings = %v, want %v", plan.Warnings, tc.wantWarnings)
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

func TestResolveProviderAmbiguityDeterministicAcrossAvailableOrder(t *testing.T) {
	t.Parallel()

	requests := []string{"app"}
	opts := Options{
		Compare:   testCompare,
		Satisfies: testSatisfies,
		SourcePriority: func(p Package) int {
			switch p.Source {
			case "official":
				return 2
			case "extra":
				return 1
			default:
				return 0
			}
		},
	}
	forward := []Package{
		{Name: "app", Version: "1.0", Source: "official", Depends: []Dependency{{Name: "virt", Constraint: ">=1.0"}}},
		{Name: "alpha", Version: "1.0", Source: "official", Provides: []string{"virt=2.0"}},
		{Name: "beta", Version: "5.0", Source: "extra", Provides: []string{"virt=2.0"}},
	}
	reversed := make([]Package, len(forward))
	for i := range forward {
		reversed[len(forward)-1-i] = forward[i]
	}

	firstPlan, firstErr := Resolve(requests, forward, nil, opts)
	secondPlan, secondErr := Resolve(requests, reversed, nil, opts)
	if firstPlan != nil || secondPlan != nil {
		t.Fatalf("plans = %#v/%#v, want nil on ambiguity", firstPlan, secondPlan)
	}
	if firstErr == nil || secondErr == nil {
		t.Fatalf("errors = %v/%v, want typed ambiguity errors", firstErr, secondErr)
	}
	var firstAmbiguous, secondAmbiguous *ProviderAmbiguityError
	if !errors.As(firstErr, &firstAmbiguous) || !errors.As(secondErr, &secondAmbiguous) {
		t.Fatalf("errors = %T/%T, want *ProviderAmbiguityError", firstErr, secondErr)
	}
	if !reflect.DeepEqual(firstAmbiguous.Candidates, secondAmbiguous.Candidates) {
		t.Fatalf("candidate order depends on available order:\nfirst:  %v\nsecond: %v",
			packageNames(firstAmbiguous.Candidates), packageNames(secondAmbiguous.Candidates))
	}
	if got := packageNames(firstAmbiguous.Candidates); !reflect.DeepEqual(got, []string{"alpha", "beta"}) {
		t.Fatalf("candidate order = %v, want [alpha beta] by source priority", got)
	}
}

func TestResolveRuntimeCyclesWarnAndOrderDeterministically(t *testing.T) {
	t.Parallel()

	opts := Options{Compare: testCompare, Satisfies: testSatisfies}

	tests := []struct {
		name         string
		requests     []string
		available    []Package
		wantOrder    []string
		wantWarnings []string
	}{
		{
			name:     "three-node cycle path starts at smallest name",
			requests: []string{"a"},
			available: []Package{
				{Name: "a", Version: "1.0", Source: "core", Depends: []Dependency{{Name: "b"}}},
				{Name: "b", Version: "1.0", Source: "core", Depends: []Dependency{{Name: "c"}}},
				{Name: "c", Version: "1.0", Source: "core", Depends: []Dependency{{Name: "a"}}},
			},
			wantOrder:    []string{"a", "b", "c"},
			wantWarnings: []string{"planner.cycle.runtime: a -> b -> c -> a"},
		},
		{
			name:     "cycle group precedes external dependents",
			requests: []string{"x", "y"},
			available: []Package{
				{Name: "x", Version: "1.0", Source: "core", Depends: []Dependency{{Name: "a"}}},
				{Name: "y", Version: "1.0", Source: "core", Depends: []Dependency{{Name: "b"}}},
				{Name: "a", Version: "1.0", Source: "core", Depends: []Dependency{{Name: "b"}}},
				{Name: "b", Version: "1.0", Source: "core", Depends: []Dependency{{Name: "a"}}},
			},
			wantOrder:    []string{"a", "b", "x", "y"},
			wantWarnings: []string{"planner.cycle.runtime: a -> b -> a"},
		},
		{
			name:     "self dependency cycle",
			requests: []string{"a"},
			available: []Package{
				{Name: "a", Version: "1.0", Source: "core", Depends: []Dependency{{Name: "a"}}},
			},
			wantOrder:    []string{"a"},
			wantWarnings: []string{"planner.cycle.runtime: a -> a"},
		},
	}

	for _, tc := range tests {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			plan, err := Resolve(tc.requests, tc.available, nil, opts)
			if err != nil {
				t.Fatalf("Resolve() unexpected error: %v", err)
			}
			if got := packageNames(plan.Order); !reflect.DeepEqual(got, tc.wantOrder) {
				t.Fatalf("Order = %v, want %v", got, tc.wantOrder)
			}
			if !reflect.DeepEqual(plan.Warnings, tc.wantWarnings) {
				t.Fatalf("Warnings = %v, want %v", plan.Warnings, tc.wantWarnings)
			}
			if len(plan.Unchanged) != 0 {
				t.Fatalf("Unchanged = %v, want empty", plan.Unchanged)
			}
		})
	}
}

func TestResolveSplitVirtualConstraintWarning(t *testing.T) {
	t.Parallel()

	plan, err := Resolve(
		[]string{"app1", "app2"},
		[]Package{
			{Name: "app1", Version: "1.0", Source: "core", Depends: []Dependency{{Name: "virt", Constraint: ">=3"}}},
			{Name: "app2", Version: "1.0", Source: "core", Depends: []Dependency{{Name: "virt", Constraint: "<=2"}}},
			{Name: "p1", Version: "1.0", Source: "core", Provides: []string{"virt=3"}},
			{Name: "p2", Version: "1.0", Source: "core", Provides: []string{"virt=2"}},
		},
		nil,
		Options{Compare: testCompare, Satisfies: testSatisfies},
	)
	if err != nil {
		t.Fatalf("Resolve() unexpected error: %v", err)
	}
	if got := packageNames(plan.Order); !reflect.DeepEqual(got, []string{"p1", "app1", "p2", "app2"}) {
		t.Fatalf("Order = %v, want [p1 app1 p2 app2]", got)
	}
	wantWarnings := []string{"planner.dependency.split_virtual_constraints: virt"}
	if !reflect.DeepEqual(plan.Warnings, wantWarnings) {
		t.Fatalf("Warnings = %v, want %v", plan.Warnings, wantWarnings)
	}
}

func TestInvalidRequestCanonicalCodes(t *testing.T) {
	t.Parallel()

	tests := []struct {
		request  string
		wantCode string
	}{
		{request: "foo bar", wantCode: "planner.input.invalid_name"},
		{request: "-foo", wantCode: "planner.input.invalid_name"},
		{request: "foo>=", wantCode: "planner.constraint.invalid"},
		{request: "foo>=1<2", wantCode: "planner.constraint.invalid"},
		{request: "foo=1=2", wantCode: "planner.constraint.invalid"},
	}
	for _, tc := range tests {
		tc := tc
		t.Run(tc.request, func(t *testing.T) {
			t.Parallel()
			plan, err := Resolve([]string{tc.request}, nil, nil, Options{})
			if err == nil || plan != nil {
				t.Fatalf("Resolve(%q) = (%#v, %v), want nil plan and error", tc.request, plan, err)
			}
			var invalid *InvalidRequestError
			if !errors.As(err, &invalid) {
				t.Fatalf("Resolve(%q) error = %T, want *InvalidRequestError", tc.request, err)
			}
			if got := invalid.Code(); got != tc.wantCode {
				t.Fatalf("Resolve(%q) Code() = %q, want %q", tc.request, got, tc.wantCode)
			}
		})
	}
}

func TestResolveInvalidRequest(t *testing.T) {
	t.Parallel()

	for _, request := range []string{
		"",
		" ",
		"foo bar",
		" foo",
		"foo ",
		"-foo",
		".foo",
		"-",
		"/tmp/foo",
		">=1.0",
		"foo>=",
		"foo>=1<2",
		"foo=1=2",
		"foo\x00",
		"foo>=1\x00",
		"fóó",
	} {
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

func TestOptionsAndPackageExposeNoPolicyOverrides(t *testing.T) {
	t.Parallel()

	optionFields := structFieldNames(reflect.TypeOf(Options{}))
	wantOptionFields := []string{"Compare", "Satisfies", "SourcePriority"}
	if !reflect.DeepEqual(optionFields, wantOptionFields) {
		t.Fatalf("Options fields = %v, want %v (no policy-override knobs)", optionFields, wantOptionFields)
	}

	packageFields := structFieldNames(reflect.TypeOf(Package{}))
	wantPackageFields := []string{"Name", "Version", "Source", "Provides", "Depends", "Conflicts", "Replaces"}
	if !reflect.DeepEqual(packageFields, wantPackageFields) {
		t.Fatalf("Package fields = %v, want %v (no HoldPkg policy applied to install resolution)", packageFields, wantPackageFields)
	}
}

func structFieldNames(t reflect.Type) []string {
	names := make([]string, 0, t.NumField())
	for i := 0; i < t.NumField(); i++ {
		names = append(names, t.Field(i).Name)
	}
	return names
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
		if missing.Code() != "planner.dependency.missing" {
			t.Fatalf("Code() = %q, want planner.dependency.missing", missing.Code())
		}
	case "missing-explicit":
		var missing *MissingDependencyError
		if !errors.As(err, &missing) {
			t.Fatalf("error = %T (%v), want *MissingDependencyError", err, err)
		}
		if missing.RequiredBy != "" || missing.Dependent != "" {
			t.Fatalf("explicit missing error has requester: %#v", missing)
		}
		if missing.Code() != "planner.package.not_found" {
			t.Fatalf("Code() = %q, want planner.package.not_found", missing.Code())
		}
	case "ambiguous":
		var ambiguous *ProviderAmbiguityError
		if !errors.As(err, &ambiguous) {
			t.Fatalf("error = %T (%v), want *ProviderAmbiguityError", err, err)
		}
		if ambiguous.Name == "" || ambiguous.Dependency.Name == "" {
			t.Fatalf("ambiguity error has empty dependency details: %#v", ambiguous)
		}
		if len(ambiguous.Candidates) < 2 {
			t.Fatalf("ambiguity error has %d candidates, want at least 2", len(ambiguous.Candidates))
		}
		if !strings.Contains(err.Error(), "planner.provider.ambiguous") {
			t.Fatalf("ambiguity error = %q, want canonical code", err.Error())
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
		if conflict.Code() != "planner.conflict.inner" {
			t.Fatalf("Code() = %q, want planner.conflict.inner", conflict.Code())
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
		if conflict.Code() != "planner.conflict.outer" {
			t.Fatalf("Code() = %q, want planner.conflict.outer", conflict.Code())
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
