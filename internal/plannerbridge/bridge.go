// Package plannerbridge connects the baseline pacman configuration parser,
// version comparator, and pure transaction planner into v0.1 dry-run plan
// construction.
//
// The bridge is pure and in-memory: it performs no I/O, network access,
// package-manager invocation, cache/state writes, prompting, or elevation.
// Official repositories are the only source class. Requests are parsed
// strictly, planning inputs are adapted from injected fixtures, and the
// resulting plan carries canonical request/context/plan digests, typed
// diagnostics with CLI exit-code hints, offline/stale gate results, and
// removal-only HoldPkg warnings.
package plannerbridge

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"path"
	"path/filepath"
	"sort"
	"strings"

	"pscku/internal/orphan"
	"pscku/internal/pacmanconf"
	"pscku/internal/planner"
	ver "pscku/internal/version"
)

const (
	// SchemaRequest is the canonical transaction request schema identifier.
	SchemaRequest = "pscku.transaction.request.v1"
	// SchemaPlan is the canonical transaction plan schema identifier.
	SchemaPlan = "pscku.plan.v1"
	// SchemaSources is the canonical external source registry schema identifier.
	SchemaSources = "pscku.sources.v1"

	stageResolve        = "RESOLVE"
	stageFetch          = "FETCH"
	stageVerify         = "VERIFY"
	stageBuild          = "BUILD"
	stageElevateInstall = "ELEVATE_INSTALL"
	stageRecordState    = "RECORD_STATE"

	stageStatusComplete        = "COMPLETE"
	stageStatusPlanned         = "PLANNED"
	stageStatusNotApplicable   = "NOT_APPLICABLE"
	stageStatusBlockedDeferred = "BLOCKED_DEFERRED"

	severityWarning = "warning"
	severityError   = "error"

	phaseInstall = "INSTALL"
	phaseRemove  = "REMOVE"

	viaLiteral       = "LITERAL"
	viaProvides      = "PROVIDES"
	viaNotApplicable = "NOT_APPLICABLE"

	reasonExplicitTarget = "EXPLICIT_TARGET"
	reasonDependency     = "DEPENDENCY"
	reasonSysupgrade     = "SYSUPGRADE"
	reasonReplacement    = "REPLACEMENT"

	selectionPolicyOrder    = "POLICY_ORDER"
	selectionExplicitSelect = "EXPLICIT_SELECTOR"
	selectionReplacement    = "REPLACEMENT"
)

// Operation is the transaction operation kind.
type Operation string

const (
	OperationInstall     Operation = "INSTALL"
	OperationUpgrade     Operation = "UPGRADE"
	OperationRemove      Operation = "REMOVE"
	OperationFullUpgrade Operation = "FULL_UPGRADE"
)

// Action is one planned package operation.
type Action string

const (
	ActionInstall       Action = "INSTALL"
	ActionUpgrade       Action = "UPGRADE"
	ActionRemove        Action = "REMOVE"
	ActionReplaceAdd    Action = "REPLACE_ADD"
	ActionReplaceRemove Action = "REPLACE_REMOVE"
)

// PlanStatus is the overall plan status.
type PlanStatus string

const (
	PlanResolved PlanStatus = "RESOLVED"
	PlanBlocked  PlanStatus = "BLOCKED"
)

// ExecutionDisposition describes whether v1 can execute the plan.
type ExecutionDisposition string

const (
	DispositionExecutableV1           ExecutionDisposition = "EXECUTABLE_V1"
	DispositionBlockedDeferredStaging ExecutionDisposition = "BLOCKED_DEFERRED_VERIFIED_STAGING"
)

// RootIdentity is the resolved root/database/cache/hook identity included in
// plan context and digests.
type RootIdentity struct {
	Kind               string   `json:"kind"`
	RootPath           string   `json:"root_path"`
	DBPath             string   `json:"db_path_canonical"`
	CacheDir           string   `json:"cache_dir_canonical"`
	DBLockPath         string   `json:"db_lock_path_canonical"`
	HookDirs           []string `json:"hook_dirs"`
	AllowsHostMutation bool     `json:"allows_host_mutation"`
	RootFingerprint    string   `json:"root_fingerprint"`
}

// KeyringIdentity identifies the read-only resolved keyring provenance.
type KeyringIdentity struct {
	GPGDir         string `json:"gpgdir"`
	KeyringVersion string `json:"keyring_version"`
}

// FixedPolicyV1 holds the fixed v1 planner policy. Callers cannot override
// these values.
type FixedPolicyV1 struct {
	ProviderAmbiguity                string `json:"provider_ambiguity"`
	RuntimeCyclePolicy               string `json:"runtime_cycle_policy"`
	BuildCyclePolicy                 string `json:"build_cycle_policy"`
	ConflictRemoval                  string `json:"conflict_removal"`
	IgnoredExplicit                  string `json:"ignored_explicit"`
	OriginChange                     string `json:"origin_change"`
	SourceOverride                   string `json:"source_override"`
	ValidateBeforeExecute            string `json:"validate_before_execute"`
	Downgrade                        string `json:"downgrade"`
	Reinstall                        string `json:"reinstall"`
	RecursiveRemove                  string `json:"recursive_remove"`
	NoSaveRemove                     string `json:"no_save_remove"`
	LocalAurExternalArtifactInstall  string `json:"local_aur_external_artifact_install"`
	AlternateRootMutation            string `json:"alternate_root_mutation"`
	RequireInteractiveTTYForMutation bool   `json:"require_interactive_tty_for_mutation"`
	HoldRemovalNoninteractive        string `json:"hold_removal_noninteractive"`
	OfflineMutation                  string `json:"offline_mutation"`
	StaleMetadataForNewPlan          string `json:"stale_metadata_for_new_plan"`
}

// DefaultPolicyV1 returns the fixed v1 planner policy constants.
func DefaultPolicyV1() FixedPolicyV1 {
	return FixedPolicyV1{
		ProviderAmbiguity:                "REQUIRE_EXPLICIT",
		RuntimeCyclePolicy:               "WARN_AND_ORDER",
		BuildCyclePolicy:                 "REJECT",
		ConflictRemoval:                  "NO_HIDDEN_REMOVAL",
		IgnoredExplicit:                  "FAIL_CLOSED",
		OriginChange:                     "FAIL_CLOSED",
		SourceOverride:                   "EXPLICIT_SELECTOR_ONLY",
		ValidateBeforeExecute:            "MANDATORY_ALWAYS_TRUE",
		Downgrade:                        "UNSUPPORTED",
		Reinstall:                        "UNSUPPORTED",
		RecursiveRemove:                  "UNSUPPORTED",
		NoSaveRemove:                     "UNSUPPORTED",
		LocalAurExternalArtifactInstall:  "DEFERRED_FAIL_CLOSED",
		AlternateRootMutation:            "DENY",
		RequireInteractiveTTYForMutation: true,
		HoldRemovalNoninteractive:        "PLANNER_API_REFUSED",
		OfflineMutation:                  "REFUSE",
		StaleMetadataForNewPlan:          "REFUSE",
	}
}

// FixedPolicyFingerprintV1 returns the canonical digest of the fixed v1 policy.
func FixedPolicyFingerprintV1() string {
	return hashJSON(DefaultPolicyV1())
}

// TargetSpec is a parsed official package target. v0.1 request parsing accepts
// package names and optional repo/name qualification for installs; constraints,
// paths, option-like strings, and group targets are rejected.
type TargetSpec struct {
	Raw      string `json:"-"`
	Name     string `json:"name"`
	Repo     string `json:"repo,omitempty"`
	Selector string `json:"selector"`
	Explicit bool   `json:"explicit"`
}

// Request is a validated transaction request.
type Request struct {
	Schema           string         `json:"schema"`
	Operation        Operation      `json:"operation"`
	Targets          []TargetSpec   `json:"targets"`
	DryRun           bool           `json:"dry_run"`
	Offline          bool           `json:"offline"`
	NonInteractive   bool           `json:"non_interactive"`
	ConsentConfirmed bool           `json:"consent_confirmed"`
	Selection        *SelectionSpec `json:"selection,omitempty"`
}

// ParseOptions configures request parsing.
type ParseOptions struct {
	DryRun           bool
	Offline          bool
	NonInteractive   bool
	ConsentConfirmed bool
	// Groups optionally identifies known group names so group targets can be
	// rejected explicitly with usage.invalid_target.
	Groups    map[string]struct{}
	Selection *SelectionSpec
}

// ParseOperation normalizes a CLI operation name into an Operation.
func ParseOperation(raw string) (Operation, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "install":
		return OperationInstall, nil
	case "upgrade":
		return OperationUpgrade, nil
	case "remove":
		return OperationRemove, nil
	case "full-upgrade", "full_upgrade", "full upgrade":
		return OperationFullUpgrade, nil
	default:
		return "", newTypedError("usage.invalid_argument", "resolve", "unsupported operation "+raw, "", map[string]any{"operation": raw}, "use install, remove, or upgrade")
	}
}

// ParseRequest validates raw targets and constructs a Request. It rejects
// option-like strings, paths, version constraints, group targets, and
// repository qualification where v1 does not allow it.
func ParseRequest(op Operation, rawTargets []string, opts ParseOptions) (Request, error) {
	if err := validateOperation(op); err != nil {
		return Request{}, err
	}
	req := Request{
		Schema:           SchemaRequest,
		Operation:        op,
		DryRun:           opts.DryRun,
		Offline:          opts.Offline,
		NonInteractive:   opts.NonInteractive,
		ConsentConfirmed: opts.ConsentConfirmed,
	}
	if opts.Selection != nil {
		if op != OperationRemove {
			return Request{}, newTypedError("usage.invalid_argument", "resolve", "orphan selection is only valid for remove", string(op), map[string]any{"operation": string(op)}, "use --orphans only with remove")
		}
		if len(rawTargets) != 0 {
			return Request{}, newTypedError("usage.invalid_argument", "resolve", "orphan remove does not accept operands", "", map[string]any{"operation": "remove", "option": "--orphans"}, "run remove --orphans without package operands")
		}
		if opts.Selection.Mode != SelectionModeOrphans {
			return Request{}, newTypedError("usage.invalid_argument", "resolve", "unsupported orphan selection mode", string(opts.Selection.Mode), map[string]any{"operation": "remove", "field": "mode"}, "use ORPHANS selection mode")
		}
		spec, err := ParseOrphanSelection(opts.Selection.Orphans.IncludeForeign, opts.Selection.Orphans.IncludeOptional, opts.Selection.Orphans.Keep)
		if err != nil {
			return Request{}, err
		}
		req.Selection = &spec
		req.Targets = []TargetSpec{}
		return req, nil
	}
	if op == OperationFullUpgrade {
		if len(rawTargets) != 0 {
			return Request{}, newTypedError("usage.invalid_argument", "resolve", "full-upgrade does not accept operands", "", map[string]any{"operation": string(op), "targets": append([]string(nil), rawTargets...)}, "run upgrade without targets")
		}
		return req, nil
	}
	if len(rawTargets) == 0 {
		return Request{}, newTypedError("usage.missing_argument", "resolve", "at least one package target is required", "", map[string]any{"operation": string(op)}, "supply one or more package names")
	}
	seen := make(map[string]struct{}, len(rawTargets))
	req.Targets = make([]TargetSpec, 0, len(rawTargets))
	for _, raw := range rawTargets {
		target, err := parseTarget(op, raw, opts.Groups)
		if err != nil {
			return Request{}, err
		}
		key := target.Repo + "\x00" + target.Name
		if _, dup := seen[key]; dup {
			return Request{}, newTypedError("usage.invalid_argument", "resolve", "duplicate package target "+raw, raw, map[string]any{"target": raw, "name": target.Name}, "remove the duplicate target")
		}
		seen[key] = struct{}{}
		req.Targets = append(req.Targets, target)
	}
	return req, nil
}

func validateOperation(op Operation) error {
	switch op {
	case OperationInstall, OperationUpgrade, OperationRemove, OperationFullUpgrade:
		return nil
	default:
		return newTypedError("usage.invalid_argument", "resolve", "unsupported operation "+string(op), string(op), map[string]any{"operation": string(op)}, "use install, remove, or upgrade")
	}
}

func parseTarget(op Operation, raw string, groups map[string]struct{}) (TargetSpec, error) {
	if raw == "" {
		return TargetSpec{}, newTypedError("usage.invalid_target", "resolve", "empty package target", "", map[string]any{"target": raw}, "supply a package name")
	}
	if len(raw) > 255 {
		return TargetSpec{}, newTypedError("usage.invalid_target", "resolve", "package target exceeds 255 bytes", "", map[string]any{"target": raw}, "supply a shorter package name")
	}
	for i := 0; i < len(raw); i++ {
		b := raw[i]
		if b < 0x21 || b > 0x7e {
			return TargetSpec{}, newTypedError("usage.invalid_target", "resolve", "package target contains whitespace, control, or non-ASCII bytes", "", map[string]any{"target": raw}, "supply a valid package name")
		}
	}
	if raw == "-" || raw[0] == '-' || raw[0] == '.' {
		return TargetSpec{}, newTypedError("usage.invalid_target", "resolve", "option-like or dot-prefixed targets are not allowed", raw, map[string]any{"target": raw}, "supply a package name without leading '-' or '.'")
	}
	if strings.ContainsAny(raw, "<>=") {
		return TargetSpec{}, newTypedError("planner.constraint.invalid", "resolve", "version constraints are not supported for v0.1 bridge targets", raw, map[string]any{"target": raw}, "supply a bare package name")
	}
	if strings.Contains(raw, "\\") {
		return TargetSpec{}, newTypedError("usage.invalid_target", "resolve", "path-like package targets are not allowed", raw, map[string]any{"target": raw}, "supply a package name")
	}
	repo := ""
	name := raw
	if strings.Contains(raw, "/") {
		if op != OperationInstall {
			return TargetSpec{}, newTypedError("usage.invalid_target", "resolve", "repository-qualified targets are only supported for install", raw, map[string]any{"target": raw}, "supply an exact package name")
		}
		parts := strings.Split(raw, "/")
		if len(parts) != 2 || parts[0] == "" || parts[1] == "" {
			return TargetSpec{}, newTypedError("usage.invalid_target", "resolve", "path-like package targets are not allowed", raw, map[string]any{"target": raw}, "use repo/name with exactly one slash")
		}
		if err := validateRepoSegment(parts[0]); err != nil {
			return TargetSpec{}, newTypedError("usage.invalid_target", "resolve", "invalid repository name: "+err.Error(), raw, map[string]any{"target": raw}, "supply a valid repository name")
		}
		repo = parts[0]
		name = parts[1]
	}
	if err := validatePackageName(name); err != nil {
		return TargetSpec{}, newTypedError("usage.invalid_target", "resolve", err.Error(), raw, map[string]any{"target": raw}, "supply a valid package name")
	}
	if groups != nil {
		if _, isGroup := groups[name]; isGroup {
			return TargetSpec{}, newTypedError("usage.invalid_target", "resolve", "group targets are not supported in v1", raw, map[string]any{"target": raw, "group": name}, "list the packages explicitly instead of a group")
		}
	}
	return TargetSpec{
		Raw:      raw,
		Name:     name,
		Repo:     repo,
		Selector: "OFFICIAL",
		Explicit: true,
	}, nil
}

func validatePackageName(name string) error {
	if name == "" {
		return errors.New("missing package name")
	}
	if name == "-" {
		return fmt.Errorf("invalid package name %q", name)
	}
	if name[0] == '-' || name[0] == '.' {
		return fmt.Errorf("package name must not start with '-' or '.'")
	}
	for i := 0; i < len(name); i++ {
		if !isNameChar(name[i]) {
			return fmt.Errorf("invalid package name %q", name)
		}
	}
	return nil
}

func validateRepoSegment(name string) error {
	if name == "" {
		return errors.New("empty repository name")
	}
	if name == "." || name == ".." {
		return fmt.Errorf("invalid repository name %q", name)
	}
	if name[0] == '-' || name[0] == '.' {
		return fmt.Errorf("repository name must not start with '-' or '.'")
	}
	for i := 0; i < len(name); i++ {
		if !isNameChar(name[i]) {
			return fmt.Errorf("invalid repository name %q", name)
		}
	}
	return nil
}

func isNameChar(b byte) bool {
	return (b >= 'a' && b <= 'z') ||
		(b >= 'A' && b <= 'Z') ||
		(b >= '0' && b <= '9') ||
		b == '@' || b == '.' || b == '_' || b == '+' || b == '-'
}

// Repo is one ordered official repository record from pacman-conf.
type Repo struct {
	Name     string   `json:"name"`
	Usage    []string `json:"usage,omitempty"`
	SigLevel []string `json:"siglevel,omitempty"`
}

// ResolvedConfig is the effective v1 planning configuration.
type ResolvedConfig struct {
	Schema                    string          `json:"schema"`
	OfficialRepos             []Repo          `json:"official_repos"`
	Architecture              string          `json:"architecture"`
	AllowedArchitectures      []string        `json:"allowed_architectures"`
	IgnorePkg                 []string        `json:"ignore_pkg,omitempty"`
	IgnoreGroup               []string        `json:"ignore_group,omitempty"`
	HoldPkg                   []string        `json:"hold_pkg,omitempty"`
	Offline                   bool            `json:"offline"`
	Root                      RootIdentity    `json:"root"`
	Keyring                   KeyringIdentity `json:"keyring"`
	ConfigFingerprint         string          `json:"config_fingerprint"`
	PolicyFingerprint         string          `json:"policy_fingerprint"`
	SourceRegistryFingerprint string          `json:"source_registry_fingerprint"`
}

// InstalledPackage is one installed package record supplied by the caller.
type InstalledPackage struct {
	Name        string               `json:"name"`
	Version     string               `json:"version"`
	Arch        string               `json:"arch,omitempty"`
	Reason      string               `json:"reason,omitempty"`
	Provides    []string             `json:"provides,omitempty"`
	Depends     []planner.Dependency `json:"depends,omitempty"`
	Conflicts   []planner.Dependency `json:"conflicts,omitempty"`
	Replaces    []planner.Dependency `json:"replaces,omitempty"`
	SourceClass string               `json:"source_class,omitempty"`
	SourceID    string               `json:"source_id,omitempty"`
}

// InstalledState is the caller-owned read-only installed fixture.
type InstalledState struct {
	SnapshotID string             `json:"snapshot_id"`
	DBStatus   string             `json:"db_consistency,omitempty"`
	Packages   []InstalledPackage `json:"packages"`
}

// InstalledAdapter is the validated planner-facing installed state.
type InstalledAdapter struct {
	SnapshotID string
	Versions   map[string]string
	Packages   map[string]InstalledPackage
	Sorted     []InstalledPackage
}

// SourceState is a source snapshot validation state.
type SourceState string

const (
	SourceValid    SourceState = "VALID"
	SourceInvalid  SourceState = "INVALID"
	SourceMissing  SourceState = "MISSING"
	SourceStale    SourceState = "STALE"
	SourceDisabled SourceState = "DISABLED"
)

// SourceSnapshot is one source's acquisition/validation provenance.
type SourceSnapshot struct {
	ID                        string      `json:"id"`
	State                     SourceState `json:"state"`
	Stale                     bool        `json:"stale,omitempty"`
	StaleReason               string      `json:"stale_reason,omitempty"`
	Revision                  string      `json:"revision,omitempty"`
	VerificationStatus        string      `json:"verification_status,omitempty"`
	ManifestDigest            string      `json:"manifest_digest,omitempty"`
	SignatureDigest           string      `json:"signature_digest,omitempty"`
	TrustedSignerFingerprints []string    `json:"trusted_signer_fingerprints,omitempty"`
	EffectiveSigLevel         string      `json:"effective_siglevel,omitempty"`
}

// Candidate is one official catalog package fixture.
type Candidate struct {
	Repo           string               `json:"repo"`
	Name           string               `json:"name"`
	Version        string               `json:"version"`
	Arch           string               `json:"arch"`
	Depends        []planner.Dependency `json:"depends,omitempty"`
	Provides       []string             `json:"provides,omitempty"`
	Conflicts      []planner.Dependency `json:"conflicts,omitempty"`
	Replaces       []planner.Dependency `json:"replaces,omitempty"`
	Groups         []string             `json:"groups,omitempty"`
	MetadataStatus string               `json:"metadata_status,omitempty"`
}

// Catalog is a frozen caller-acquired official catalog snapshot.
type Catalog struct {
	SnapshotID                string           `json:"snapshot_id"`
	AcquisitionMode           string           `json:"acquisition_mode,omitempty"`
	ConfigFingerprint         string           `json:"config_fingerprint,omitempty"`
	PolicyFingerprint         string           `json:"policy_fingerprint,omitempty"`
	SourceRegistrySchema      string           `json:"source_registry_schema,omitempty"`
	SourceRegistryFingerprint string           `json:"source_registry_fingerprint,omitempty"`
	Architecture              string           `json:"architecture,omitempty"`
	AllowedArchitectures      []string         `json:"allowed_architectures,omitempty"`
	Root                      RootIdentity     `json:"root,omitempty"`
	Keyring                   KeyringIdentity  `json:"keyring,omitempty"`
	Offline                   bool             `json:"offline,omitempty"`
	Stale                     bool             `json:"stale,omitempty"`
	StaleReason               string           `json:"stale_reason,omitempty"`
	MissingMetadata           bool             `json:"missing_metadata,omitempty"`
	Sources                   []SourceSnapshot `json:"sources,omitempty"`
	Packages                  []Candidate      `json:"packages"`
}

// UnresolvedOperation summarizes a prior unresolved transaction.
type UnresolvedOperation struct {
	OperationID    string `json:"operation_id"`
	Classification string `json:"classification"`
}

// GateHooks are optional pure callbacks evaluated before the default
// offline/stale gate rules. They may append diagnostics but cannot suppress the
// fixed default checks.
type GateHooks struct {
	Offline func(req Request, input Input) []Diagnostic
	Stale   func(req Request, input Input) []Diagnostic
}

// Input is the full pure planning input.
type Input struct {
	Config               ResolvedConfig
	Catalog              Catalog
	Installed            InstalledState
	UnresolvedOperations []UnresolvedOperation
	Hooks                GateHooks
	Orphan               *OrphanContext `json:"orphan,omitempty"`
}

// AdaptedPackage is a planner.Package plus bridge provenance metadata.
type AdaptedPackage struct {
	Package  planner.Package `json:"package"`
	Arch     string          `json:"arch"`
	Groups   []string        `json:"groups,omitempty"`
	RepoRank int             `json:"repo_rank"`
}

// CatalogAdapter is the validated planner-facing official catalog.
type CatalogAdapter struct {
	Packages       []planner.Package
	Entries        []AdaptedPackage
	SourcePriority map[string]int
	SourceRanks    map[string]int
	Disallowed     []Candidate
	Diagnostics    []Diagnostic
}

// Severity constants mirror the public diagnostic shape.
const (
	SeverityWarning = "warning"
	SeverityError   = "error"
)

// Diagnostic is the canonical public diagnostic shape.
type Diagnostic struct {
	Severity  string         `json:"severity"`
	Code      string         `json:"code"`
	Stage     string         `json:"stage"`
	Message   string         `json:"message"`
	Subject   string         `json:"subject,omitempty"`
	Details   map[string]any `json:"details,omitempty"`
	Hint      string         `json:"hint,omitempty"`
	Retryable string         `json:"retryable,omitempty"`
}

// ErrorHint is the deterministic CLI mapping for a diagnostic code.
type ErrorHint struct {
	CLICode  string
	Family   string
	ExitCode int
}

// TypedError carries a structured diagnostic plus its CLI error-code/exit hint.
type TypedError struct {
	Diagnostic Diagnostic
	Hint       ErrorHint
}

// Error implements error.
func (e *TypedError) Error() string {
	if e == nil {
		return "<nil>"
	}
	if e.Diagnostic.Message != "" {
		return e.Diagnostic.Code + ": " + e.Diagnostic.Message
	}
	return e.Diagnostic.Code
}

// Code returns the planner/stage diagnostic code.
func (e *TypedError) Code() string {
	if e == nil {
		return ""
	}
	return e.Diagnostic.Code
}

// ExitCode returns the mapped CLI exit code hint.
func (e *TypedError) ExitCode() int {
	if e == nil {
		return 0
	}
	return e.Hint.ExitCode
}

// CLICode returns the mapped CLI error code hint.
func (e *TypedError) CLICode() string {
	if e == nil {
		return ""
	}
	return e.Hint.CLICode
}

// Family returns the mapped CLI error family hint.
func (e *TypedError) Family() string {
	if e == nil {
		return ""
	}
	return e.Hint.Family
}

// ClassifyCode maps a planner/stage diagnostic code to its documented CLI error
// code, family, and exit code.
func ClassifyCode(code string) ErrorHint {
	switch {
	case strings.HasPrefix(code, "usage."):
		return ErrorHint{CLICode: code, Family: "usage", ExitCode: 2}
	case code == "planner.input.invalid_name":
		return ErrorHint{CLICode: "usage.invalid_target", Family: "usage", ExitCode: 2}
	case code == "planner.constraint.invalid", code == "planner.version.invalid":
		return ErrorHint{CLICode: "usage.invalid_argument", Family: "usage", ExitCode: 2}
	case code == "planner.metadata.invalid", code == "planner.arch.invalid",
		code == "planner.source.invalid", code == "planner.source.missing",
		code == "planner.source.disabled", code == "planner.source.stale":
		return ErrorHint{CLICode: "source.unavailable", Family: "environment", ExitCode: 3}
	case code == "planner.external.metadata_unavailable", code == "planner.replace.metadata_unavailable",
		code == "policy.metadata_unavailable":
		return ErrorHint{CLICode: "policy.metadata_unavailable", Family: "policy", ExitCode: 5}
	case code == "planner.source.not_found":
		return ErrorHint{CLICode: "repository.not_found", Family: "not_found", ExitCode: 4}
	case code == "planner.package.not_found":
		return ErrorHint{CLICode: "package.not_found", Family: "not_found", ExitCode: 4}
	case code == "planner.dependency.missing", code == "planner.dependency.subtree_failed",
		code == "planner.dependency.duplicate_name", code == "planner.dependency.reverse_missing":
		return ErrorHint{CLICode: "dependency.unresolved", Family: "not_found", ExitCode: 4}
	case code == "planner.policy.ignored_explicit":
		return ErrorHint{CLICode: "policy.refused", Family: "policy", ExitCode: 5}
	case code == "planner.hold.refused", code == "policy.holdpkg":
		return ErrorHint{CLICode: "policy.holdpkg", Family: "policy", ExitCode: 5}
	case code == "planner.metadata.unsupported_arch", code == "planner.metadata.candidate_skipped",
		code == "planner.dependency.ignored", code == "planner.hold.target",
		code == "planner.replace.ignored", code == "planner.replace.declined",
		code == "planner.source.usage_excluded", code == "planner.source.shadowing",
		code == "planner.source.selector_override", code == "planner.version.downgrade_unsupported",
		code == "planner.dependency.split_virtual_constraints", code == "planner.cycle.runtime":
		return ErrorHint{CLICode: code, Family: "warning", ExitCode: 0}
	case code == "planner.provider.ambiguous", code == "planner.choice.required", code == "choice.required":
		return ErrorHint{CLICode: "choice.required", Family: "policy", ExitCode: 5}
	case code == "planner.conflict.inner", code == "planner.conflict.outer",
		code == "planner.replace.blocked", code == "planner.replace.ambiguous_source",
		code == "planner.source.origin_change", code == "planner.cycle.build",
		code == "policy.refused":
		return ErrorHint{CLICode: "policy.refused", Family: "policy", ExitCode: 5}
	case strings.HasPrefix(code, "planner.action."):
		return ErrorHint{CLICode: "policy.refused", Family: "policy", ExitCode: 5}
	case code == "planner.plan.stale", code == "planner.plan.digest_mismatch":
		return ErrorHint{CLICode: "plan.stale", Family: "policy", ExitCode: 5}
	case code == "planner.review.required":
		return ErrorHint{CLICode: "review.required", Family: "policy", ExitCode: 5}
	case code == "planner.review.not_found":
		return ErrorHint{CLICode: "review.not_found", Family: "not_found", ExitCode: 4}
	case code == "planner.review.invalid_approval", code == "verify.approval_mismatch":
		return ErrorHint{CLICode: "verification.failed", Family: "policy", ExitCode: 5}
	case code == "planner.consent.required", code == "consent.required":
		return ErrorHint{CLICode: "consent.required", Family: "policy", ExitCode: 5}
	case code == "planner.recovery.unresolved_operation":
		return ErrorHint{CLICode: "state.unresolved_operation", Family: "policy", ExitCode: 5}
	case code == "planner.recovery.operation_not_found", code == "state.operation_not_found":
		return ErrorHint{CLICode: "state.operation_not_found", Family: "not_found", ExitCode: 4}
	case code == "offline.refused":
		return ErrorHint{CLICode: "offline.refused", Family: "environment", ExitCode: 3}
	case code == "offline.metadata_unavailable":
		return ErrorHint{CLICode: "offline.metadata_unavailable", Family: "environment", ExitCode: 3}
	case strings.HasPrefix(code, "policy."):
		return ErrorHint{CLICode: code, Family: "policy", ExitCode: 5}
	case strings.HasPrefix(code, "config."):
		return ErrorHint{CLICode: code, Family: "environment", ExitCode: 3}
	case code == "planner.build.dependency_unmet", code == "build.dependency_unmet",
		code == "build.failed", code == "build.timeout", code == "build.output_invalid":
		return ErrorHint{CLICode: "build.failed", Family: "runtime", ExitCode: 1}
	case code == "build.sandbox_unavailable":
		return ErrorHint{CLICode: "sandbox.unavailable", Family: "environment", ExitCode: 3}
	case code == "elevation.unavailable":
		return ErrorHint{CLICode: "elevation.unavailable", Family: "environment", ExitCode: 3}
	case code == "elevation.denied", code == "helper.rejected", code == "helper.protocol_error",
		code == "cancelled":
		return ErrorHint{CLICode: code, Family: "policy", ExitCode: 5}
	case code == "install.lock_busy":
		return ErrorHint{CLICode: "environment.lock_busy", Family: "environment", ExitCode: 3}
	case code == "install.signature_failed":
		return ErrorHint{CLICode: "verification.failed", Family: "policy", ExitCode: 5}
	case code == "install.prepare_failed", code == "install.download_failed", code == "install.commit_failed",
		code == "transaction.failed", code == "install.partial", code == "transaction.partial",
		code == "transaction.unknown", code == "transaction.unknown_needs_review",
		code == "transaction.interrupted", code == "journal.write_failed", code == "cache.unwritable",
		code == "record.bookkeeping_failed", code == "journal.corrupt", code == "journal.event_gap",
		code == "state.unsupported_fs", code == "cache.corrupt", code == "cache.quarantine",
		code == "record.reconciliation_failed", code == "fetch.network", code == "fetch.size_exceeded",
		code == "fetch.io":
		return ErrorHint{CLICode: cliRuntimeCode(code), Family: "runtime", ExitCode: 1}
	case code == "internal.invariant":
		return ErrorHint{CLICode: "runtime.error", Family: "runtime", ExitCode: 1}
	default:
		return ErrorHint{CLICode: code, Family: "runtime", ExitCode: 1}
	}
}

func cliRuntimeCode(code string) string {
	switch code {
	case "journal.write_failed", "cache.unwritable", "record.bookkeeping_failed", "fetch.io":
		return "io.error"
	case "journal.corrupt", "journal.event_gap", "state.unsupported_fs", "cache.corrupt", "cache.quarantine":
		return "state.corrupt"
	case "record.reconciliation_failed":
		return "runtime.error"
	case "fetch.network", "fetch.size_exceeded":
		return "upstream.failed"
	case "install.partial":
		return "transaction.partial"
	case "transaction.unknown_needs_review":
		return "transaction.unknown"
	case "install.prepare_failed", "install.download_failed", "install.commit_failed":
		return "transaction.failed"
	default:
		return code
	}
}

// HintForDiagnostic returns the CLI hint for a diagnostic. Warnings are
// non-failing (exit 0) by contract.
func HintForDiagnostic(d Diagnostic) ErrorHint {
	if d.Severity == SeverityWarning {
		return ErrorHint{CLICode: d.Code, Family: "warning", ExitCode: 0}
	}
	return ClassifyCode(d.Code)
}

func newDiagnostic(severity, code, stage, message, subject string, details map[string]any, hint, retryable string) Diagnostic {
	return Diagnostic{
		Severity:  severity,
		Code:      code,
		Stage:     stage,
		Message:   message,
		Subject:   subject,
		Details:   details,
		Hint:      hint,
		Retryable: retryable,
	}
}

func newTypedError(code, stage, message, subject string, details map[string]any, hint string) *TypedError {
	diag := newDiagnostic(severityError, code, stage, message, subject, details, hint, "none")
	return &TypedError{Diagnostic: diag, Hint: HintForDiagnostic(diag)}
}

func typedErrorFromDiagnostic(d Diagnostic) *TypedError {
	return &TypedError{Diagnostic: d, Hint: HintForDiagnostic(d)}
}

func hashBytes(b []byte) string {
	sum := sha256.Sum256(b)
	return "sha256:" + hex.EncodeToString(sum[:])
}

func hashJSON(v any) string {
	b, err := json.Marshal(v)
	if err != nil {
		b = []byte(fmt.Sprintf("%#v", v))
	}
	return hashBytes(b)
}

// Fingerprint computes the canonical digest of the root identity fields.
func (r RootIdentity) Fingerprint() string {
	return hashJSON(rootFingerprintDoc(r))
}

type rootFingerprintDocument struct {
	Kind               string   `json:"kind"`
	RootPath           string   `json:"root_path"`
	DBPath             string   `json:"db_path_canonical"`
	CacheDir           string   `json:"cache_dir_canonical"`
	DBLockPath         string   `json:"db_lock_path_canonical"`
	HookDirs           []string `json:"hook_dirs"`
	AllowsHostMutation bool     `json:"allows_host_mutation"`
}

func rootFingerprintDoc(r RootIdentity) rootFingerprintDocument {
	kind := r.Kind
	if kind == "" {
		kind = "HOST"
	}
	hooks := make([]string, 0, len(r.HookDirs))
	for _, h := range r.HookDirs {
		if h == "" {
			continue
		}
		hooks = append(hooks, cleanPath(h))
	}
	return rootFingerprintDocument{
		Kind:               kind,
		RootPath:           cleanPathOr(r.RootPath, "/"),
		DBPath:             cleanPath(r.DBPath),
		CacheDir:           cleanPath(r.CacheDir),
		DBLockPath:         cleanPath(r.DBLockPath),
		HookDirs:           hooks,
		AllowsHostMutation: kind == "HOST",
	}
}

func canonicalRoot(r RootIdentity) RootIdentity {
	doc := rootFingerprintDoc(r)
	out := RootIdentity{
		Kind:               doc.Kind,
		RootPath:           doc.RootPath,
		DBPath:             doc.DBPath,
		CacheDir:           doc.CacheDir,
		DBLockPath:         doc.DBLockPath,
		HookDirs:           doc.HookDirs,
		AllowsHostMutation: doc.AllowsHostMutation,
	}
	out.RootFingerprint = hashJSON(doc)
	return out
}

func cleanPath(p string) string {
	if p == "" {
		return ""
	}
	return filepath.Clean(p)
}

func cleanPathOr(p, fallback string) string {
	if p == "" {
		return fallback
	}
	return cleanPath(p)
}

// AdaptPacmanConfig converts a parsed pacman configuration into the resolved
// v1 planning configuration. IgnorePkg, IgnoreGroup, and HoldPkg are read from
// pacman's generic [options] entries; HoldPkg remains removal-only.
func AdaptPacmanConfig(cfg *pacmanconf.Config) (ResolvedConfig, error) {
	if cfg == nil {
		return ResolvedConfig{}, newTypedError("config.syntax", "resolve", "nil pacman configuration", "", nil, "load a valid pacman.conf")
	}
	archs := make([]string, 0, len(cfg.Options.Architecture))
	for _, a := range cfg.Options.Architecture {
		a = strings.TrimSpace(a)
		if a != "" {
			archs = append(archs, a)
		}
	}
	if len(archs) == 0 {
		return ResolvedConfig{}, newTypedError("planner.metadata.invalid", "resolve", "resolved configuration has no Architecture", "", map[string]any{"field": "architecture"}, "configure Architecture in pacman.conf")
	}
	repos := make([]Repo, 0, len(cfg.Repositories))
	seenRepos := make(map[string]struct{}, len(cfg.Repositories))
	for _, r := range cfg.Repositories {
		if err := validateRepoSegment(r.Name); err != nil {
			return ResolvedConfig{}, newTypedError("config.syntax", "resolve", "invalid repository name: "+err.Error(), r.Name, map[string]any{"repo": r.Name}, "fix the repository section name")
		}
		if _, dup := seenRepos[r.Name]; dup {
			return ResolvedConfig{}, newTypedError("config.syntax", "resolve", "duplicate repository name "+r.Name, r.Name, map[string]any{"repo": r.Name}, "remove the duplicate repository section")
		}
		seenRepos[r.Name] = struct{}{}
		repos = append(repos, Repo{
			Name:     r.Name,
			Usage:    append([]string(nil), r.Usage...),
			SigLevel: append([]string(nil), r.SigLevel...),
		})
	}

	rootPath := cfg.Options.RootDir
	if rootPath == "" {
		rootPath = "/"
	}
	rootPath = cleanPath(rootPath)
	if !filepath.IsAbs(rootPath) {
		return ResolvedConfig{}, newTypedError("config.syntax", "resolve", "RootDir must be an absolute path", rootPath, map[string]any{"root": rootPath}, "use an absolute RootDir")
	}
	dbPath := cfg.Options.DBPath
	if dbPath == "" {
		dbPath = filepath.Join(rootPath, "var/lib/pacman")
	} else if !filepath.IsAbs(dbPath) {
		dbPath = filepath.Join(rootPath, dbPath)
	}
	cacheDir := cfg.Options.CacheDir
	if cacheDir == "" {
		cacheDir = filepath.Join(rootPath, "var/cache/pacman/pkg")
	} else if !filepath.IsAbs(cacheDir) {
		cacheDir = filepath.Join(rootPath, cacheDir)
	}
	dbPath = cleanPath(dbPath)
	cacheDir = cleanPath(cacheDir)
	var hooks []string
	if cfg.Options.HookDir != "" {
		hookDir := cfg.Options.HookDir
		if !filepath.IsAbs(hookDir) {
			hookDir = filepath.Join(rootPath, hookDir)
		}
		hooks = []string{cleanPath(hookDir)}
	}
	root := canonicalRoot(RootIdentity{
		Kind:               "HOST",
		RootPath:           rootPath,
		DBPath:             dbPath,
		CacheDir:           cacheDir,
		DBLockPath:         filepath.Join(dbPath, "db.lck"),
		HookDirs:           hooks,
		AllowsHostMutation: true,
	})
	keyring := KeyringIdentity{GPGDir: cleanPath(cfg.Options.GPGDir)}
	out := ResolvedConfig{
		Schema:               "pscku.config.planner.v1",
		OfficialRepos:        repos,
		Architecture:         archs[0],
		AllowedArchitectures: archs,
		IgnorePkg:            sortedUnique(multiOption(cfg.Options.Extra, "IgnorePkg")),
		IgnoreGroup:          sortedUnique(multiOption(cfg.Options.Extra, "IgnoreGroup")),
		HoldPkg:              sortedUnique(multiOption(cfg.Options.Extra, "HoldPkg")),
		Root:                 root,
		Keyring:              keyring,
		SourceRegistryFingerprint: hashJSON(struct {
			Schema string `json:"schema"`
			Repos  []Repo `json:"repos"`
		}{Schema: SchemaSources, Repos: repos}),
	}
	out.ConfigFingerprint = computeConfigFingerprint(out)
	out.PolicyFingerprint = FixedPolicyFingerprintV1()
	return out, nil
}

func multiOption(extra map[string][]string, key string) []string {
	if len(extra) == 0 {
		return nil
	}
	keys := make([]string, 0, len(extra))
	for k := range extra {
		if strings.EqualFold(k, key) {
			keys = append(keys, k)
		}
	}
	sort.Strings(keys)
	var out []string
	for _, k := range keys {
		for _, value := range extra[k] {
			out = append(out, strings.Fields(value)...)
		}
	}
	return out
}

// AdaptInstalled validates and normalizes installed state into the version map
// consumed by internal/planner plus indexed package metadata.
func AdaptInstalled(state InstalledState) (InstalledAdapter, error) {
	adapter := InstalledAdapter{
		SnapshotID: state.SnapshotID,
		Versions:   make(map[string]string, len(state.Packages)),
		Packages:   make(map[string]InstalledPackage, len(state.Packages)),
		Sorted:     make([]InstalledPackage, 0, len(state.Packages)),
	}
	for _, pkg := range state.Packages {
		if err := validatePackageName(pkg.Name); err != nil {
			return InstalledAdapter{}, newTypedError("planner.metadata.invalid", "resolve", "invalid installed package name: "+err.Error(), pkg.Name, map[string]any{"name": pkg.Name}, "repair the installed package metadata")
		}
		if err := validateVersionToken(pkg.Version); err != nil {
			return InstalledAdapter{}, newTypedError("planner.version.invalid", "resolve", "invalid installed package version: "+err.Error(), pkg.Name, map[string]any{"name": pkg.Name, "version": pkg.Version}, "repair the installed package version")
		}
		if pkg.Arch != "" {
			if err := validatePackageName(pkg.Arch); err != nil {
				return InstalledAdapter{}, newTypedError("planner.metadata.invalid", "resolve", "invalid installed package arch: "+err.Error(), pkg.Name, map[string]any{"name": pkg.Name, "arch": pkg.Arch}, "repair the installed package arch")
			}
		}
		if err := validateRelations(pkg.Depends); err != nil {
			return InstalledAdapter{}, newTypedError("planner.metadata.invalid", "resolve", "invalid installed dependency: "+err.Error(), pkg.Name, map[string]any{"name": pkg.Name}, "repair installed dependency metadata")
		}
		if err := validateRelations(pkg.Conflicts); err != nil {
			return InstalledAdapter{}, newTypedError("planner.metadata.invalid", "resolve", "invalid installed conflict: "+err.Error(), pkg.Name, map[string]any{"name": pkg.Name}, "repair installed conflict metadata")
		}
		if err := validateRelations(pkg.Replaces); err != nil {
			return InstalledAdapter{}, newTypedError("planner.metadata.invalid", "resolve", "invalid installed replace: "+err.Error(), pkg.Name, map[string]any{"name": pkg.Name}, "repair installed replace metadata")
		}
		if err := validateProvides(pkg.Provides); err != nil {
			return InstalledAdapter{}, newTypedError("planner.metadata.invalid", "resolve", "invalid installed provides: "+err.Error(), pkg.Name, map[string]any{"name": pkg.Name}, "repair installed provides metadata")
		}
		if _, dup := adapter.Packages[pkg.Name]; dup {
			return InstalledAdapter{}, newTypedError("planner.metadata.invalid", "resolve", "duplicate installed package "+pkg.Name, pkg.Name, map[string]any{"name": pkg.Name}, "repair the installed package database")
		}
		norm := normalizeInstalledPackage(pkg)
		adapter.Versions[norm.Name] = norm.Version
		adapter.Packages[norm.Name] = norm
		adapter.Sorted = append(adapter.Sorted, norm)
	}
	sort.Slice(adapter.Sorted, func(i, j int) bool { return adapter.Sorted[i].Name < adapter.Sorted[j].Name })
	return adapter, nil
}

func normalizeInstalledPackage(pkg InstalledPackage) InstalledPackage {
	out := pkg
	out.Provides = append([]string(nil), pkg.Provides...)
	out.Depends = append([]planner.Dependency(nil), pkg.Depends...)
	out.Conflicts = append([]planner.Dependency(nil), pkg.Conflicts...)
	out.Replaces = append([]planner.Dependency(nil), pkg.Replaces...)
	return out
}

func validateVersionToken(v string) error {
	if v == "" {
		return errors.New("empty version")
	}
	_, _, err := ver.ParseConstraint("=" + v)
	return err
}

func validateRelations(rels []planner.Dependency) error {
	for _, dep := range rels {
		if err := validatePackageName(dep.Name); err != nil {
			return err
		}
		if dep.Constraint != "" {
			if _, _, err := ver.ParseConstraint(dep.Constraint); err != nil {
				return err
			}
		}
	}
	return nil
}

func validateProvides(provides []string) error {
	for _, raw := range provides {
		entry := strings.TrimSpace(raw)
		if entry == "" {
			return errors.New("empty provision")
		}
		if strings.ContainsAny(entry, "<>") {
			return fmt.Errorf("provision %q uses an invalid operator", raw)
		}
		name := entry
		providedVersion := ""
		if idx := strings.IndexByte(entry, '='); idx >= 0 {
			name = entry[:idx]
			providedVersion = entry[idx+1:]
			if providedVersion == "" {
				return fmt.Errorf("provision %q has empty version", raw)
			}
			if strings.IndexByte(providedVersion, '=') >= 0 {
				return fmt.Errorf("provision %q has multiple '='", raw)
			}
			if err := validateVersionToken(providedVersion); err != nil {
				return fmt.Errorf("provision %q: %w", raw, err)
			}
		}
		if err := validatePackageName(name); err != nil {
			return fmt.Errorf("provision %q: %w", raw, err)
		}
	}
	return nil
}

// AdaptCatalog validates official catalog candidates, filters by architecture,
// enforces duplicate literal-name integrity per repository, and returns
// planner packages in deterministic pacman-conf source order.
func AdaptCatalog(cfg ResolvedConfig, catalog Catalog) (CatalogAdapter, error) {
	if err := validateResolvedConfig(cfg, true); err != nil {
		return CatalogAdapter{}, err
	}
	repoRank := make(map[string]int, len(cfg.OfficialRepos))
	priority := make(map[string]int, len(cfg.OfficialRepos))
	for i, repo := range cfg.OfficialRepos {
		repoRank[repo.Name] = i
		priority[repo.Name] = len(cfg.OfficialRepos) - i
	}
	sourceStates := make(map[string]SourceState, len(catalog.Sources))
	for _, src := range catalog.Sources {
		if _, known := repoRank[src.ID]; !known {
			return CatalogAdapter{}, newTypedError("planner.source.not_found", "resolve", "catalog source snapshot references unknown repository "+src.ID, src.ID, map[string]any{"source": src.ID}, "provide a snapshot for a configured official repository")
		}
		if _, dup := sourceStates[src.ID]; dup {
			return CatalogAdapter{}, newTypedError("planner.metadata.invalid", "resolve", "duplicate source snapshot for "+src.ID, src.ID, map[string]any{"source": src.ID}, "repair the source snapshot")
		}
		sourceStates[src.ID] = src.State
	}
	seenIdentity := make(map[string]struct{}, len(catalog.Packages))
	adapter := CatalogAdapter{
		SourcePriority: priority,
		SourceRanks:    repoRank,
		Packages:       make([]planner.Package, 0, len(catalog.Packages)),
		Entries:        make([]AdaptedPackage, 0, len(catalog.Packages)),
	}
	type stagedEntry struct {
		entry AdaptedPackage
		key   string
	}
	staged := make([]stagedEntry, 0, len(catalog.Packages))
	for _, cand := range catalog.Packages {
		rank, ok := repoRank[cand.Repo]
		if !ok {
			return CatalogAdapter{}, newTypedError("planner.source.not_found", "resolve", "candidate references unknown repository "+cand.Repo, cand.Name, map[string]any{"repo": cand.Repo, "name": cand.Name}, "provide candidates only from configured official repositories")
		}
		if err := validateCandidate(cand); err != nil {
			return CatalogAdapter{}, newTypedError("planner.metadata.invalid", "resolve", "invalid candidate metadata: "+err.Error(), cand.Name, map[string]any{"repo": cand.Repo, "name": cand.Name, "version": cand.Version}, "repair or refresh the official catalog snapshot")
		}
		if state, exists := sourceStates[cand.Repo]; exists {
			switch state {
			case SourceDisabled, SourceInvalid, SourceMissing:
				continue
			}
		}
		identity := cand.Repo + "\x00" + cand.Name
		if _, dup := seenIdentity[identity]; dup {
			return CatalogAdapter{}, newTypedError("planner.metadata.invalid", "resolve", "duplicate literal package name "+cand.Name+" in repository "+cand.Repo, cand.Name, map[string]any{"repo": cand.Repo, "name": cand.Name}, "repair duplicate package entries in the official repository")
		}
		seenIdentity[identity] = struct{}{}
		if cand.Arch != "any" && cand.Arch != cfg.Architecture {
			adapter.Disallowed = append(adapter.Disallowed, cloneCandidate(cand))
			continue
		}
		pkg := planner.Package{
			Name:      cand.Name,
			Version:   cand.Version,
			Source:    cand.Repo,
			Provides:  append([]string(nil), cand.Provides...),
			Depends:   append([]planner.Dependency(nil), cand.Depends...),
			Conflicts: append([]planner.Dependency(nil), cand.Conflicts...),
			Replaces:  append([]planner.Dependency(nil), cand.Replaces...),
		}
		entry := AdaptedPackage{
			Package:  pkg,
			Arch:     cand.Arch,
			Groups:   sortedUnique(cand.Groups),
			RepoRank: rank,
		}
		staged = append(staged, stagedEntry{entry: entry, key: candidateSortKey(rank, cand)})
	}
	sort.Slice(staged, func(i, j int) bool { return staged[i].key < staged[j].key })
	for _, item := range staged {
		adapter.Entries = append(adapter.Entries, item.entry)
		adapter.Packages = append(adapter.Packages, item.entry.Package)
	}
	return adapter, nil
}

func validateCandidate(cand Candidate) error {
	if err := validateRepoSegment(cand.Repo); err != nil {
		return err
	}
	if err := validatePackageName(cand.Name); err != nil {
		return err
	}
	if err := validateVersionToken(cand.Version); err != nil {
		return err
	}
	if cand.Arch == "" {
		return errors.New("missing architecture")
	}
	if err := validatePackageName(cand.Arch); err != nil {
		return err
	}
	if err := validateRelations(cand.Depends); err != nil {
		return err
	}
	if err := validateRelations(cand.Conflicts); err != nil {
		return err
	}
	if err := validateRelations(cand.Replaces); err != nil {
		return err
	}
	if err := validateProvides(cand.Provides); err != nil {
		return err
	}
	switch cand.MetadataStatus {
	case "", "COMPLETE":
	case "INVALID", "IDENTITY_ONLY":
		return fmt.Errorf("metadata_status %s is not usable for official resolution", cand.MetadataStatus)
	default:
		return fmt.Errorf("unknown metadata_status %q", cand.MetadataStatus)
	}
	for _, g := range cand.Groups {
		if g == "" {
			return errors.New("empty group name")
		}
	}
	return nil
}

func cloneCandidate(cand Candidate) Candidate {
	out := cand
	out.Depends = append([]planner.Dependency(nil), cand.Depends...)
	out.Provides = append([]string(nil), cand.Provides...)
	out.Conflicts = append([]planner.Dependency(nil), cand.Conflicts...)
	out.Replaces = append([]planner.Dependency(nil), cand.Replaces...)
	out.Groups = append([]string(nil), cand.Groups...)
	return out
}

func candidateSortKey(rank int, cand Candidate) string {
	return fmt.Sprintf("%06d\x00%s\x00%s\x00%s\x00%s\x00%s\x00%s\x00%s\x00%s\x00%s",
		rank, cand.Name, cand.Arch, cand.Version, cand.Repo, cand.MetadataStatus,
		relationKey(cand.Depends), relationKey(cand.Conflicts), relationKey(cand.Replaces),
		strings.Join(cand.Provides, "\x01")+"\x02"+strings.Join(sortedUnique(cand.Groups), "\x01"))
}

func relationKey(rels []planner.Dependency) string {
	parts := make([]string, 0, len(rels))
	for _, rel := range rels {
		parts = append(parts, rel.Name+rel.Constraint)
	}
	return strings.Join(parts, "\x01")
}

// CompareVersions compares Arch versions using internal/version (vercmp).
func CompareVersions(a, b string) int {
	return ver.Compare(a, b)
}

// SatisfiesConstraint checks a version constraint using internal/version. An
// empty constraint matches any non-empty version (unversioned relation).
func SatisfiesConstraint(versionValue, constraint string) bool {
	if strings.TrimSpace(constraint) == "" {
		return versionValue != ""
	}
	_, _, err := ver.ParseConstraint(constraint)
	if err != nil {
		return false
	}
	ok, err := ver.CheckConstraint(versionValue, constraint)
	return err == nil && ok
}

func plannerOptions(priority map[string]int) planner.Options {
	return planner.Options{
		Compare:   CompareVersions,
		Satisfies: SatisfiesConstraint,
		SourcePriority: func(pkg planner.Package) int {
			return priority[pkg.Source]
		},
	}
}

// ConvertPlannerError converts a planner error into a typed diagnostic and CLI
// exit-code hint.
func ConvertPlannerError(err error) *TypedError {
	if err == nil {
		return nil
	}
	var missing *planner.MissingDependencyError
	if errors.As(err, &missing) {
		dep := planner.Dependency{Name: missing.Name, Constraint: missing.Constraint}
		if dep.Name == "" {
			dep = missing.Dependency
		}
		subject := dep.Name
		if dep.Constraint != "" {
			subject += dep.Constraint
		}
		code := missing.Code()
		details := map[string]any{
			"dependency":  dep.Name,
			"constraint":  dep.Constraint,
			"required_by": missing.RequiredBy,
			"chain":       append([]string(nil), missing.Chain...),
		}
		if missing.RequiredBy == "" && missing.Dependent == "" {
			details["target"] = dep.Name
		}
		hint := "run 'pscku search " + dep.Name + "' or check the target spelling"
		if code == "planner.dependency.missing" {
			hint = "a required dependency has no eligible candidate in the configured official repositories"
		}
		diag := newDiagnostic(severityError, code, stageResolve, missing.Error(), subject, details, hint, "after_replan")
		return typedErrorFromDiagnostic(diag)
	}
	var ambiguous *planner.ProviderAmbiguityError
	if errors.As(err, &ambiguous) {
		dep := ambiguous.Dependency
		if dep.Name == "" {
			dep = planner.Dependency{Name: ambiguous.Name, Constraint: ambiguous.Constraint}
		}
		candidates := make([]string, 0, len(ambiguous.Candidates))
		for _, cand := range ambiguous.Candidates {
			candidates = append(candidates, cand.Name+" "+cand.Version+" ["+cand.Source+"]")
		}
		details := map[string]any{
			"dependency":  dep.Name,
			"constraint":  dep.Constraint,
			"required_by": ambiguous.RequiredBy,
			"chain":       append([]string(nil), ambiguous.Chain...),
			"candidates":  candidates,
		}
		diag := newDiagnostic(severityError, ambiguous.Code(), stageResolve, ambiguous.Error(), dep.Name, details, "supply an explicit resolved provider choice; v1 never auto-selects among multiple providers", "none")
		return typedErrorFromDiagnostic(diag)
	}
	var conflict *planner.ConflictError
	if errors.As(err, &conflict) {
		details := map[string]any{
			"package":          conflict.Package,
			"conflict_name":    conflict.Conflict.Name,
			"conflict_version": conflict.Conflict.Constraint,
			"other":            conflict.Other,
			"other_version":    conflict.OtherVersion,
			"installed":        conflict.Installed,
		}
		diag := newDiagnostic(severityError, conflict.Code(), stageResolve, conflict.Error(), conflict.Package, details, "v1 does not permit hidden conflict removal; remove or replace the conflicting package explicitly", "after_replan")
		return typedErrorFromDiagnostic(diag)
	}
	var cycle *planner.DependencyCycleError
	if errors.As(err, &cycle) {
		details := map[string]any{"cycle_path": append([]string(nil), cycle.Path...)}
		diag := newDiagnostic(severityWarning, cycle.Code(), stageResolve, cycle.Error(), strings.Join(cycle.Path, " -> "), details, "runtime dependency cycles are ordered deterministically under v1 WARN_AND_ORDER", "none")
		return typedErrorFromDiagnostic(diag)
	}
	var invalid *planner.InvalidRequestError
	if errors.As(err, &invalid) {
		details := map[string]any{"request": invalid.Request, "reason": invalid.Reason}
		diag := newDiagnostic(severityError, invalid.Code(), stageResolve, invalid.Error(), invalid.Request, details, "supply a valid package name", "none")
		return typedErrorFromDiagnostic(diag)
	}
	var coder interface{ Code() string }
	if errors.As(err, &coder) {
		code := coder.Code()
		diag := newDiagnostic(severityError, code, stageResolve, err.Error(), "", map[string]any{"error": err.Error()}, "resolve the reported planner error and replan", "after_replan")
		return typedErrorFromDiagnostic(diag)
	}
	diag := newDiagnostic(severityError, "internal.invariant", stageResolve, err.Error(), "", map[string]any{"error": err.Error()}, "this indicates an internal planner invariant failure", "none")
	return typedErrorFromDiagnostic(diag)
}

func validateResolvedConfig(cfg ResolvedConfig, requireArchitecture bool) error {
	seen := make(map[string]struct{}, len(cfg.OfficialRepos))
	for _, repo := range cfg.OfficialRepos {
		if err := validateRepoSegment(repo.Name); err != nil {
			return newTypedError("config.syntax", stageResolve, "invalid repository name: "+err.Error(), repo.Name, map[string]any{"repo": repo.Name}, "fix the repository configuration")
		}
		if _, dup := seen[repo.Name]; dup {
			return newTypedError("config.syntax", stageResolve, "duplicate repository name "+repo.Name, repo.Name, map[string]any{"repo": repo.Name}, "remove the duplicate repository")
		}
		seen[repo.Name] = struct{}{}
	}
	if requireArchitecture && strings.TrimSpace(cfg.Architecture) == "" {
		return newTypedError("planner.metadata.invalid", stageResolve, "resolved configuration has no architecture", "", map[string]any{"field": "architecture"}, "configure Architecture from pacman-conf")
	}
	if cfg.Root.Kind != "" && cfg.Root.Kind != "HOST" && cfg.Root.Kind != "ALTERNATE_ROOT" {
		return newTypedError("config.syntax", stageResolve, "invalid root kind "+cfg.Root.Kind, "", map[string]any{"kind": cfg.Root.Kind}, "use HOST or ALTERNATE_ROOT")
	}
	for _, patterns := range [][]string{cfg.IgnorePkg, cfg.IgnoreGroup, cfg.HoldPkg} {
		for _, pattern := range patterns {
			if _, err := path.Match(pattern, ""); err != nil {
				return newTypedError("config.syntax", stageResolve, "invalid package glob pattern "+pattern, pattern, map[string]any{"pattern": pattern}, "fix the glob pattern in configuration")
			}
		}
	}
	return nil
}

func validateRequestShape(req Request) error {
	if req.Schema != "" && req.Schema != SchemaRequest {
		return newTypedError("usage.invalid_argument", stageResolve, "unsupported request schema "+req.Schema, req.Schema, map[string]any{"schema": req.Schema}, "use "+SchemaRequest)
	}
	if err := validateOperation(req.Operation); err != nil {
		return err
	}
	if req.Selection != nil && req.Operation != OperationRemove {
		return newTypedError("usage.invalid_argument", stageResolve, "orphan selection is only valid for remove", string(req.Operation), map[string]any{"operation": string(req.Operation)}, "use --orphans only with remove")
	}
	if req.Selection != nil && req.Operation == OperationRemove {
		if len(req.Targets) != 0 {
			return newTypedError("usage.invalid_argument", stageResolve, "orphan remove does not accept operands", "", map[string]any{"operation": "remove", "option": "--orphans"}, "run remove --orphans without package operands")
		}
		if err := validateOrphanSelectionSpec(*req.Selection); err != nil {
			return err
		}
		return nil
	}
	if req.Operation == OperationFullUpgrade {
		if len(req.Targets) != 0 {
			return newTypedError("usage.invalid_argument", stageResolve, "full-upgrade does not accept operands", "", map[string]any{"operation": string(req.Operation)}, "remove targets from full-upgrade")
		}
		return nil
	}
	if len(req.Targets) == 0 {
		return newTypedError("usage.missing_argument", stageResolve, "at least one package target is required", "", map[string]any{"operation": string(req.Operation)}, "supply one or more package targets")
	}
	for _, target := range req.Targets {
		if target.Raw != "" {
			parsed, err := parseTarget(req.Operation, target.Raw, nil)
			if err != nil {
				return err
			}
			if parsed.Name != target.Name || parsed.Repo != target.Repo {
				return newTypedError("usage.invalid_target", stageResolve, "target fields do not match raw target", target.Raw, map[string]any{"target": target.Raw}, "re-parse the request")
			}
		} else {
			if err := validatePackageName(target.Name); err != nil {
				return newTypedError("usage.invalid_target", stageResolve, err.Error(), target.Name, map[string]any{"target": target.Name}, "supply a valid package name")
			}
			if target.Repo != "" {
				if req.Operation != OperationInstall {
					return newTypedError("usage.invalid_target", stageResolve, "repository-qualified targets are only supported for install", target.Name, map[string]any{"target": target.Name, "repo": target.Repo}, "supply an exact package name")
				}
				if err := validateRepoSegment(target.Repo); err != nil {
					return newTypedError("usage.invalid_target", stageResolve, err.Error(), target.Name, map[string]any{"target": target.Name, "repo": target.Repo}, "supply a valid repository name")
				}
			}
		}
	}
	return nil
}

// RequestDigest computes the canonical SHA-256 digest of request-defining
// semantic fields (excluding raw display strings and consent plan-digest refs).
func RequestDigest(req Request) (string, error) {
	canon := canonicalRequest(req)
	b, err := json.Marshal(canon)
	if err != nil {
		return "", err
	}
	return hashBytes(b), nil
}

// canonicalRequest hashes only semantic plan identity (operation, targets,
// and source-offline semantics). Invocation controls such as dry-run,
// non-interactive, and consent-confirmed flags are deliberately excluded so a
// digest previewed with --dry-run stays valid for the real mutation of the
// same resolved plan.
func canonicalRequest(req Request) any {
	schema := req.Schema
	if schema == "" {
		schema = SchemaRequest
	}
	targets := make([]TargetSpec, 0, len(req.Targets))
	for _, target := range req.Targets {
		selector := target.Selector
		if selector == "" {
			selector = "OFFICIAL"
		}
		targets = append(targets, TargetSpec{
			Name:     target.Name,
			Repo:     target.Repo,
			Selector: selector,
			Explicit: target.Explicit,
		})
	}
	if req.Selection != nil {
		keep := sortedUnique(req.Selection.Orphans.Keep)
		return struct {
			Schema       string                        `json:"schema"`
			Operation    Operation                     `json:"operation"`
			Targets      []TargetSpec                  `json:"targets"`
			Offline      bool                          `json:"offline"`
			Selection    *canonicalOrphanSelectionSpec `json:"selection,omitempty"`
			OrphanDomain string                        `json:"orphan_domain,omitempty"`
		}{
			Schema:    schema,
			Operation: req.Operation,
			Targets:   targets,
			Offline:   false,
			Selection: &canonicalOrphanSelectionSpec{
				Mode: SelectionModeOrphans,
				Orphans: OrphanOptions{
					IncludeForeign:  req.Selection.Orphans.IncludeForeign,
					IncludeOptional: req.Selection.Orphans.IncludeOptional,
					Keep:            keep,
				},
			},
			OrphanDomain: orphanRequestDomain,
		}
	}
	return struct {
		Schema    string       `json:"schema"`
		Operation Operation    `json:"operation"`
		Targets   []TargetSpec `json:"targets"`
		Offline   bool         `json:"offline"`
	}{
		Schema:    schema,
		Operation: req.Operation,
		Targets:   targets,
		Offline:   req.Offline,
	}
}

type canonicalConfigDoc struct {
	Schema                    string          `json:"schema"`
	OfficialRepos             []Repo          `json:"official_repos"`
	Architecture              string          `json:"architecture"`
	AllowedArchitectures      []string        `json:"allowed_architectures"`
	IgnorePkg                 []string        `json:"ignore_pkg"`
	IgnoreGroup               []string        `json:"ignore_group"`
	HoldPkg                   []string        `json:"hold_pkg"`
	Offline                   bool            `json:"offline"`
	Root                      RootIdentity    `json:"root"`
	Keyring                   KeyringIdentity `json:"keyring"`
	ConfigFingerprint         string          `json:"config_fingerprint,omitempty"`
	PolicyFingerprint         string          `json:"policy_fingerprint"`
	SourceRegistryFingerprint string          `json:"source_registry_fingerprint"`
}

func canonicalConfig(cfg ResolvedConfig, includeFingerprint bool) canonicalConfigDoc {
	repos := make([]Repo, 0, len(cfg.OfficialRepos))
	for _, repo := range cfg.OfficialRepos {
		repos = append(repos, Repo{
			Name:     repo.Name,
			Usage:    append([]string(nil), repo.Usage...),
			SigLevel: append([]string(nil), repo.SigLevel...),
		})
	}
	policyFP := cfg.PolicyFingerprint
	if policyFP == "" {
		policyFP = FixedPolicyFingerprintV1()
	}
	doc := canonicalConfigDoc{
		Schema:                    cfg.Schema,
		OfficialRepos:             repos,
		Architecture:              cfg.Architecture,
		AllowedArchitectures:      append([]string(nil), cfg.AllowedArchitectures...),
		IgnorePkg:                 sortedUnique(cfg.IgnorePkg),
		IgnoreGroup:               sortedUnique(cfg.IgnoreGroup),
		HoldPkg:                   sortedUnique(cfg.HoldPkg),
		Offline:                   cfg.Offline,
		Root:                      canonicalRoot(cfg.Root),
		Keyring:                   cfg.Keyring,
		PolicyFingerprint:         policyFP,
		SourceRegistryFingerprint: cfg.SourceRegistryFingerprint,
	}
	if includeFingerprint {
		if cfg.ConfigFingerprint != "" {
			doc.ConfigFingerprint = cfg.ConfigFingerprint
		} else {
			doc.ConfigFingerprint = computeConfigFingerprint(cfg)
		}
	}
	return doc
}

func computeConfigFingerprint(cfg ResolvedConfig) string {
	doc := canonicalConfig(cfg, false)
	return hashJSON(doc)
}

type canonicalSource struct {
	ID                        string      `json:"id"`
	State                     SourceState `json:"state"`
	Stale                     bool        `json:"stale"`
	StaleReason               string      `json:"stale_reason"`
	Revision                  string      `json:"revision"`
	VerificationStatus        string      `json:"verification_status"`
	ManifestDigest            string      `json:"manifest_digest"`
	SignatureDigest           string      `json:"signature_digest"`
	TrustedSignerFingerprints []string    `json:"trusted_signer_fingerprints"`
	EffectiveSigLevel         string      `json:"effective_siglevel"`
}

type canonicalCandidate struct {
	Repo           string               `json:"repo"`
	Name           string               `json:"name"`
	Version        string               `json:"version"`
	Arch           string               `json:"arch"`
	Depends        []planner.Dependency `json:"depends"`
	Provides       []string             `json:"provides"`
	Conflicts      []planner.Dependency `json:"conflicts"`
	Replaces       []planner.Dependency `json:"replaces"`
	Groups         []string             `json:"groups"`
	MetadataStatus string               `json:"metadata_status"`
}

type canonicalCatalogDoc struct {
	SnapshotID                string               `json:"snapshot_id"`
	AcquisitionMode           string               `json:"acquisition_mode"`
	ConfigFingerprint         string               `json:"config_fingerprint"`
	PolicyFingerprint         string               `json:"policy_fingerprint"`
	SourceRegistrySchema      string               `json:"source_registry_schema"`
	SourceRegistryFingerprint string               `json:"source_registry_fingerprint"`
	Architecture              string               `json:"architecture"`
	AllowedArchitectures      []string             `json:"allowed_architectures"`
	Root                      RootIdentity         `json:"root"`
	Keyring                   KeyringIdentity      `json:"keyring"`
	Offline                   bool                 `json:"offline"`
	Stale                     bool                 `json:"stale"`
	StaleReason               string               `json:"stale_reason"`
	MissingMetadata           bool                 `json:"missing_metadata"`
	Sources                   []canonicalSource    `json:"sources"`
	Packages                  []canonicalCandidate `json:"packages"`
}

func canonicalCatalog(cfg ResolvedConfig, catalog Catalog) canonicalCatalogDoc {
	rank := make(map[string]int, len(cfg.OfficialRepos))
	for i, repo := range cfg.OfficialRepos {
		rank[repo.Name] = i
	}
	sources := make([]canonicalSource, 0, len(catalog.Sources))
	seenSources := make(map[string]struct{}, len(catalog.Sources))
	for _, src := range catalog.Sources {
		if _, dup := seenSources[src.ID]; dup {
			continue
		}
		seenSources[src.ID] = struct{}{}
		sources = append(sources, canonicalSource{
			ID:                        src.ID,
			State:                     src.State,
			Stale:                     src.Stale,
			StaleReason:               src.StaleReason,
			Revision:                  src.Revision,
			VerificationStatus:        src.VerificationStatus,
			ManifestDigest:            src.ManifestDigest,
			SignatureDigest:           src.SignatureDigest,
			TrustedSignerFingerprints: sortedUnique(src.TrustedSignerFingerprints),
			EffectiveSigLevel:         src.EffectiveSigLevel,
		})
	}
	sort.Slice(sources, func(i, j int) bool {
		ri, iok := rank[sources[i].ID]
		rj, jok := rank[sources[j].ID]
		if !iok {
			ri = len(rank) + 1
		}
		if !jok {
			rj = len(rank) + 1
		}
		if ri != rj {
			return ri < rj
		}
		return sources[i].ID < sources[j].ID
	})
	type keyedCandidate struct {
		key  string
		cand canonicalCandidate
	}
	keyed := make([]keyedCandidate, 0, len(catalog.Packages))
	for _, cand := range catalog.Packages {
		docs := canonicalCandidate{
			Repo:           cand.Repo,
			Name:           cand.Name,
			Version:        cand.Version,
			Arch:           cand.Arch,
			Depends:        append([]planner.Dependency(nil), cand.Depends...),
			Provides:       append([]string(nil), cand.Provides...),
			Conflicts:      append([]planner.Dependency(nil), cand.Conflicts...),
			Replaces:       append([]planner.Dependency(nil), cand.Replaces...),
			Groups:         sortedUnique(cand.Groups),
			MetadataStatus: cand.MetadataStatus,
		}
		r, ok := rank[cand.Repo]
		if !ok {
			r = len(rank) + 1
		}
		key := candidateSortKey(r, cand) + "\x00" + cand.Repo
		keyed = append(keyed, keyedCandidate{key: key, cand: docs})
	}
	sort.Slice(keyed, func(i, j int) bool { return keyed[i].key < keyed[j].key })
	pkgs := make([]canonicalCandidate, 0, len(keyed))
	for _, item := range keyed {
		pkgs = append(pkgs, item.cand)
	}
	return canonicalCatalogDoc{
		SnapshotID:                catalog.SnapshotID,
		AcquisitionMode:           catalog.AcquisitionMode,
		ConfigFingerprint:         catalog.ConfigFingerprint,
		PolicyFingerprint:         catalog.PolicyFingerprint,
		SourceRegistrySchema:      catalog.SourceRegistrySchema,
		SourceRegistryFingerprint: catalog.SourceRegistryFingerprint,
		Architecture:              catalog.Architecture,
		AllowedArchitectures:      append([]string(nil), catalog.AllowedArchitectures...),
		Root:                      canonicalRoot(catalog.Root),
		Keyring:                   catalog.Keyring,
		Offline:                   catalog.Offline,
		Stale:                     catalog.Stale,
		StaleReason:               catalog.StaleReason,
		MissingMetadata:           catalog.MissingMetadata,
		Sources:                   sources,
		Packages:                  pkgs,
	}
}

// ContextDigest computes the canonical SHA-256 digest over normalized
// config, catalog, installed state, root identity, fixed policy, and
// unresolved-operation context.
func ContextDigest(input Input) (string, error) {
	policy := DefaultPolicyV1()
	policyFP := FixedPolicyFingerprintV1()
	packages := append([]InstalledPackage(nil), input.Installed.Packages...)
	sort.Slice(packages, func(i, j int) bool {
		return installedSortKey(packages[i]) < installedSortKey(packages[j])
	})
	unresolved := append([]UnresolvedOperation(nil), input.UnresolvedOperations...)
	sort.Slice(unresolved, func(i, j int) bool {
		if unresolved[i].OperationID != unresolved[j].OperationID {
			return unresolved[i].OperationID < unresolved[j].OperationID
		}
		return unresolved[i].Classification < unresolved[j].Classification
	})
	cfg := input.Config
	catalog := input.Catalog
	var orphanCtx *canonicalOrphanContextDoc
	installedCanon := canonicalInstalledPackages(packages)
	if input.Orphan != nil {
		cfg.Offline = false
		catalog = Catalog{}
		installedCanon = canonicalInstalledPackagesOrphan(packages)
		oc, err := canonicalOrphanContext(input.Orphan.Snapshot, input.Orphan.Policy)
		if err != nil {
			return "", err
		}
		orphanCtx = &oc
	}
	doc := struct {
		Schema               string                      `json:"schema"`
		Config               canonicalConfigDoc          `json:"config"`
		Catalog              canonicalCatalogDoc         `json:"catalog"`
		InstalledSnapshotID  string                      `json:"installed_snapshot_id"`
		InstalledDBStatus    string                      `json:"installed_db_consistency"`
		Installed            []canonicalInstalledPackage `json:"installed"`
		Policy               FixedPolicyV1               `json:"policy"`
		PolicyFingerprint    string                      `json:"policy_fingerprint"`
		UnresolvedOperations []UnresolvedOperation       `json:"unresolved_operations"`
		Orphan               *canonicalOrphanContextDoc  `json:"orphan,omitempty"`
	}{
		Schema:               "pscku.plan.context.v1",
		Config:               canonicalConfig(cfg, true),
		Catalog:              canonicalCatalog(cfg, catalog),
		InstalledSnapshotID:  input.Installed.SnapshotID,
		InstalledDBStatus:    input.Installed.DBStatus,
		Installed:            installedCanon,
		Policy:               policy,
		PolicyFingerprint:    policyFP,
		UnresolvedOperations: unresolved,
		Orphan:               orphanCtx,
	}
	b, err := json.Marshal(doc)
	if err != nil {
		return "", err
	}
	return hashBytes(b), nil
}

type canonicalInstalledPackage struct {
	Name        string               `json:"name"`
	Version     string               `json:"version"`
	Arch        string               `json:"arch"`
	Reason      string               `json:"reason"`
	Provides    []string             `json:"provides"`
	Depends     []planner.Dependency `json:"depends"`
	Conflicts   []planner.Dependency `json:"conflicts"`
	Replaces    []planner.Dependency `json:"replaces"`
	SourceClass string               `json:"source_class"`
	SourceID    string               `json:"source_id"`
}

func canonicalInstalledPackages(pkgs []InstalledPackage) []canonicalInstalledPackage {
	out := make([]canonicalInstalledPackage, 0, len(pkgs))
	for _, pkg := range pkgs {
		out = append(out, canonicalInstalledPackage{
			Name:        pkg.Name,
			Version:     pkg.Version,
			Arch:        pkg.Arch,
			Reason:      pkg.Reason,
			Provides:    append([]string(nil), pkg.Provides...),
			Depends:     append([]planner.Dependency(nil), pkg.Depends...),
			Conflicts:   append([]planner.Dependency(nil), pkg.Conflicts...),
			Replaces:    append([]planner.Dependency(nil), pkg.Replaces...),
			SourceClass: pkg.SourceClass,
			SourceID:    pkg.SourceID,
		})
	}
	return out
}

func canonicalInstalledPackagesOrphan(pkgs []InstalledPackage) []canonicalInstalledPackage {
	out := canonicalInstalledPackages(pkgs)
	for i := range out {
		provides := append([]string{}, out[i].Provides...)
		sort.Strings(provides)
		out[i].Provides = provides
		depends := append([]planner.Dependency{}, out[i].Depends...)
		sort.Slice(depends, func(a, b int) bool {
			if depends[a].Name != depends[b].Name {
				return depends[a].Name < depends[b].Name
			}
			return depends[a].Constraint < depends[b].Constraint
		})
		out[i].Depends = depends
		conflicts := append([]planner.Dependency{}, out[i].Conflicts...)
		sort.Slice(conflicts, func(a, b int) bool {
			if conflicts[a].Name != conflicts[b].Name {
				return conflicts[a].Name < conflicts[b].Name
			}
			return conflicts[a].Constraint < conflicts[b].Constraint
		})
		out[i].Conflicts = conflicts
		replaces := append([]planner.Dependency{}, out[i].Replaces...)
		sort.Slice(replaces, func(a, b int) bool {
			if replaces[a].Name != replaces[b].Name {
				return replaces[a].Name < replaces[b].Name
			}
			return replaces[a].Constraint < replaces[b].Constraint
		})
		out[i].Replaces = replaces
	}
	return out
}

func installedSortKey(pkg InstalledPackage) string {
	return pkg.Name + "\x00" + pkg.Version + "\x00" + pkg.Arch + "\x00" + pkg.Reason + "\x00" +
		pkg.SourceClass + "\x00" + pkg.SourceID + "\x00" + strings.Join(pkg.Provides, "\x01") + "\x00" +
		relationKey(pkg.Depends) + "\x00" + relationKey(pkg.Conflicts) + "\x00" + relationKey(pkg.Replaces)
}

// Staleness is the plan's offline/stale labeling.
type Staleness struct {
	Offline bool     `json:"offline"`
	Stale   bool     `json:"stale"`
	Reasons []string `json:"reasons"`
}

// PackageRef is an immutable selected-package handle.
type PackageRef struct {
	SourceRank int    `json:"source_rank"`
	SourceID   string `json:"source_id"`
	Name       string `json:"name"`
	Version    string `json:"version"`
	Arch       string `json:"arch"`
}

// ResolvedNode is one selected package operation node.
type ResolvedNode struct {
	NodeID           string     `json:"node_id"`
	PackageRef       PackageRef `json:"package_ref"`
	Name             string     `json:"name"`
	Version          string     `json:"version"`
	Arch             string     `json:"arch"`
	Action           Action     `json:"action"`
	Reason           string     `json:"reason"`
	SourceKind       string     `json:"source_kind"`
	SourceID         string     `json:"source_id"`
	SourceRank       int        `json:"source_rank"`
	Via              string     `json:"via"`
	MatchedProvision string     `json:"matched_provision,omitempty"`
	SelectionReason  string     `json:"selection_reason"`
	InstalledVersion string     `json:"installed_version,omitempty"`
	ActionComparison string     `json:"action_comparison,omitempty"`
	OrphanCategory   string     `json:"orphan_category,omitempty"`
}

// PlannedAction is the ordered execution action for one or more nodes.
type PlannedAction struct {
	Action                   Action   `json:"action"`
	NodeIDs                  []string `json:"node_ids"`
	Prerequisites            []string `json:"prerequisites,omitempty"`
	Phase                    string   `json:"phase"`
	RequiresElevation        bool     `json:"requires_elevation"`
	ExplicitApprovalRequired bool     `json:"explicit_approval_required"`
	TTYRequired              bool     `json:"tty_required"`
	HoldPkg                  bool     `json:"holdpkg,omitempty"`
	BlockedReason            string   `json:"blocked_reason,omitempty"`
}

// DependencyEdge represents one runtime prerequisite edge.
type DependencyEdge struct {
	FromNode         string `json:"from_node"`
	ToNode           string `json:"to_node"`
	Kind             string `json:"kind"`
	RawConstraint    string `json:"raw_constraint"`
	SatisfiedVia     string `json:"satisfied_via"`
	MatchedProvision string `json:"matched_provision,omitempty"`
}

// PlanGroup is a deterministic topological or cyclic SCC group.
type PlanGroup struct {
	GroupID      string   `json:"group_id"`
	NodeIDs      []string `json:"node_ids"`
	Cyclic       bool     `json:"cyclic"`
	CycleMembers []string `json:"cycle_members,omitempty"`
}

// StagePlan is one dry-run stage entry.
type StagePlan struct {
	Name              string   `json:"name"`
	Status            string   `json:"status"`
	Reason            string   `json:"reason,omitempty"`
	RequiresElevation bool     `json:"requires_elevation,omitempty"`
	Items             []string `json:"items,omitempty"`
	BlockedReason     string   `json:"blocked_reason,omitempty"`
}

// Plan is the canonical transaction plan result.
type Plan struct {
	Schema                 string               `json:"schema"`
	PlanDigest             string               `json:"plan_digest,omitempty"`
	RequestDigest          string               `json:"request_digest"`
	ContextDigest          string               `json:"context_digest"`
	Status                 PlanStatus           `json:"status"`
	ExecutionDisposition   ExecutionDisposition `json:"execution_disposition"`
	AuthorizesHostMutation bool                 `json:"authorizes_host_mutation"`
	RootIdentity           RootIdentity         `json:"root_identity"`
	Offline                bool                 `json:"offline"`
	Staleness              Staleness            `json:"staleness"`
	Nodes                  []ResolvedNode       `json:"nodes"`
	Actions                []PlannedAction      `json:"actions"`
	Edges                  []DependencyEdge     `json:"edges"`
	Groups                 []PlanGroup          `json:"groups"`
	Stages                 []StagePlan          `json:"stages"`
	Diagnostics            []Diagnostic         `json:"diagnostics"`
	Unchanged              []string             `json:"unchanged"`
	HoldPkg                bool                 `json:"holdpkg,omitempty"`
	orphanSelection        bool
}

// CanonicalPlanBytes returns the canonical JSON encoding of the semantic plan
// excluding the plan_digest field itself and invocation-only authorization
// state. Authorization is re-evaluated for the live request and must not make
// a dry-run preview digest differ from the real mutation it previews.
func CanonicalPlanBytes(plan Plan) ([]byte, error) {
	copyPlan := plan
	copyPlan.PlanDigest = ""
	copyPlan.AuthorizesHostMutation = false
	if copyPlan.orphanSelection {
		copyPlan.Offline = false
		copyPlan.Staleness = Staleness{Reasons: []string{}}
	}
	return json.Marshal(copyPlan)
}

// ComputePlanDigest computes the canonical SHA-256 plan digest.
func ComputePlanDigest(plan Plan) (string, error) {
	b, err := CanonicalPlanBytes(plan)
	if err != nil {
		return "", err
	}
	return hashBytes(b), nil
}

// Resolve performs pure dry-run-style resolution over the injected input. A
// blocked plan is still returned for inspection together with the first
// blocking TypedError; a resolved plan returns a nil error.
func Resolve(req Request, input Input) (*Plan, error) {
	plan, _, err := resolveWithSelection(req, input)
	return plan, err
}

func resolveWithSelection(req Request, input Input) (*Plan, *orphan.Selection, error) {
	reqDigest, err := RequestDigest(req)
	if err != nil {
		return nil, nil, newTypedError("internal.invariant", stageResolve, err.Error(), "", nil, "request digest encoding failed")
	}
	ctxDigest, err := ContextDigest(input)
	if err != nil {
		var orphanErr *orphan.Error
		if input.Orphan != nil {
			if req.Selection != nil && errors.As(err, &orphanErr) {
				diag := diagnosticFromOrphanError(orphanErr)
				plan := buildBlockedPlan(req, input, reqDigest, "", []Diagnostic{diag})
				return plan, nil, typedErrorFromDiagnostic(diag)
			}
			diag := orphanInvariantDiagnostic("inconsistent orphan planning context")
			plan := buildBlockedPlan(req, input, reqDigest, "", []Diagnostic{diag})
			return plan, nil, typedErrorFromDiagnostic(diag)
		}
		return nil, nil, newTypedError("internal.invariant", stageResolve, err.Error(), "", nil, "context digest encoding failed")
	}
	if err := validateRequestShape(req); err != nil {
		var typed *TypedError
		if errors.As(err, &typed) {
			plan := buildBlockedPlan(req, input, reqDigest, ctxDigest, []Diagnostic{typed.Diagnostic})
			return plan, nil, typed
		}
		return nil, nil, err
	}
	diagnostics := evaluateGates(req, input)
	if hasBlocking(diagnostics) {
		plan := buildBlockedPlan(req, input, reqDigest, ctxDigest, diagnostics)
		return plan, nil, firstBlockingError(diagnostics)
	}
	if req.Operation == OperationRemove {
		if req.Selection != nil {
			return resolveRemoveOrphansResult(req, input, reqDigest, ctxDigest, diagnostics)
		}
		plan, err := resolveRemove(req, input, reqDigest, ctxDigest, diagnostics)
		return plan, nil, err
	}
	plan, err := resolveSync(req, input, reqDigest, ctxDigest, diagnostics)
	return plan, nil, err
}

func evaluateGates(req Request, input Input) []Diagnostic {
	diagnostics := make([]Diagnostic, 0)
	if input.Hooks.Offline != nil {
		diagnostics = append(diagnostics, input.Hooks.Offline(req, input)...)
	}
	if input.Hooks.Stale != nil {
		diagnostics = append(diagnostics, input.Hooks.Stale(req, input)...)
	}
	offline := req.Offline || input.Config.Offline || input.Catalog.Offline
	if offline && !req.DryRun {
		diagnostics = append(diagnostics, newDiagnostic(
			severityError, "offline.refused", stageResolve,
			"mutating transactions are refused in offline mode",
			string(req.Operation),
			map[string]any{"operation": string(req.Operation), "offline": true},
			"re-run online or use --dry-run with cached metadata",
			"none",
		))
	}
	if req.DryRun && offline && input.Catalog.MissingMetadata {
		diagnostics = append(diagnostics, newDiagnostic(
			severityError, "offline.metadata_unavailable", stageResolve,
			"required cached metadata is unavailable in offline mode",
			input.Catalog.SnapshotID,
			map[string]any{"offline": true, "missing_metadata": true},
			"refresh metadata while online or provide a verified cached snapshot",
			"after_replan",
		))
	}
	if req.Operation != OperationRemove {
		if input.Catalog.MissingMetadata && !(req.DryRun && offline) {
			diagnostics = append(diagnostics, newDiagnostic(
				severityError, "planner.source.missing", stageResolve,
				"official catalog metadata is missing",
				input.Catalog.SnapshotID,
				map[string]any{"snapshot_id": input.Catalog.SnapshotID},
				"acquire a current official metadata snapshot",
				"after_replan",
			))
		}
		if input.Catalog.Stale && !(req.Operation == OperationFullUpgrade && req.DryRun) {
			diagnostics = append(diagnostics, newDiagnostic(
				severityError, "planner.source.stale", stageResolve,
				"official catalog metadata is stale and cannot be used for a new plan",
				input.Catalog.SnapshotID,
				map[string]any{"snapshot_id": input.Catalog.SnapshotID, "stale_reason": input.Catalog.StaleReason},
				"refresh official metadata and replan",
				"after_replan",
			))
		} else if input.Catalog.Stale {
			diagnostics = append(diagnostics, newDiagnostic(
				severityWarning, "planner.source.stale", stageResolve,
				"official sync databases are stale; this full-upgrade dry-run is advisory",
				input.Catalog.SnapshotID,
				map[string]any{"snapshot_id": input.Catalog.SnapshotID, "stale_reason": input.Catalog.StaleReason},
				"refresh metadata before any real upgrade",
				"after_replan",
			))
		}
		repoRank := make(map[string]int, len(input.Config.OfficialRepos))
		for i, repo := range input.Config.OfficialRepos {
			repoRank[repo.Name] = i
		}
		sources := append([]SourceSnapshot(nil), input.Catalog.Sources...)
		sort.Slice(sources, func(i, j int) bool {
			ri, iok := repoRank[sources[i].ID]
			rj, jok := repoRank[sources[j].ID]
			if !iok {
				ri = len(repoRank) + 1
			}
			if !jok {
				rj = len(repoRank) + 1
			}
			if ri != rj {
				return ri < rj
			}
			return sources[i].ID < sources[j].ID
		})
		for _, src := range sources {
			staleSource := src.Stale || src.State == SourceStale
			switch {
			case src.State == SourceDisabled:
				continue
			case src.State == SourceInvalid:
				diagnostics = append(diagnostics, newDiagnostic(
					severityError, "planner.source.invalid", stageResolve,
					"official source snapshot is invalid: "+src.ID,
					src.ID,
					map[string]any{"source": src.ID, "state": string(src.State), "verification_status": src.VerificationStatus},
					"refresh or repair the official metadata source",
					"after_replan",
				))
			case src.State == SourceMissing:
				diagnostics = append(diagnostics, newDiagnostic(
					severityError, "planner.source.missing", stageResolve,
					"official source snapshot is missing: "+src.ID,
					src.ID,
					map[string]any{"source": src.ID, "state": string(src.State)},
					"refresh the official metadata source",
					"after_replan",
				))
			case staleSource:
				if req.Operation == OperationFullUpgrade && req.DryRun {
					diagnostics = append(diagnostics, newDiagnostic(
						severityWarning, "planner.source.stale", stageResolve,
						"official source snapshot is stale; this full-upgrade dry-run is advisory",
						src.ID,
						map[string]any{"source": src.ID, "stale_reason": src.StaleReason},
						"refresh metadata before any real upgrade",
						"after_replan",
					))
				} else {
					diagnostics = append(diagnostics, newDiagnostic(
						severityError, "planner.source.stale", stageResolve,
						"official source snapshot is stale: "+src.ID,
						src.ID,
						map[string]any{"source": src.ID, "stale_reason": src.StaleReason},
						"refresh the official metadata source and replan",
						"after_replan",
					))
				}
			}
		}
	}
	if len(input.UnresolvedOperations) > 0 {
		ids := make([]string, 0, len(input.UnresolvedOperations))
		for _, op := range input.UnresolvedOperations {
			ids = append(ids, op.OperationID)
		}
		sort.Strings(ids)
		details := map[string]any{"operation_ids": ids}
		if req.DryRun {
			diagnostics = append(diagnostics, newDiagnostic(
				severityWarning, "planner.recovery.unresolved_operation", stageResolve,
				"prior unresolved operations block new mutations; this preview remains read-only",
				ids[0],
				details,
				"inspect with 'pscku doctor' and resolve with 'pscku repair'",
				"none",
			))
		} else {
			diagnostics = append(diagnostics, newDiagnostic(
				severityError, "planner.recovery.unresolved_operation", stageResolve,
				"prior unresolved operations block new mutation plans",
				ids[0],
				details,
				"inspect with 'pscku doctor' and resolve with 'pscku repair'",
				"none",
			))
		}
	}
	if req.Selection == nil && canonicalRoot(input.Config.Root).Kind == "ALTERNATE_ROOT" && !req.DryRun {
		diagnostics = append(diagnostics, newDiagnostic(
			severityError, "policy.root_override_denied", stageResolve,
			"alternate-root plans are read-only and cannot authorize host mutation",
			canonicalRoot(input.Config.Root).RootPath,
			map[string]any{"root_kind": "ALTERNATE_ROOT", "root_path": canonicalRoot(input.Config.Root).RootPath},
			"re-run without --root for a real mutation",
			"none",
		))
	}
	return diagnostics
}

func resolveRemove(req Request, input Input, reqDigest, ctxDigest string, diagnostics []Diagnostic) (*Plan, error) {
	if req.Selection != nil {
		plan, _, err := resolveRemoveOrphansResult(req, input, reqDigest, ctxDigest, diagnostics)
		return plan, err
	}
	if input.Orphan != nil {
		diag := orphanInvariantDiagnostic("orphan context supplied for ordinary remove")
		plan := buildBlockedPlan(req, input, reqDigest, ctxDigest, append(diagnostics, diag))
		return plan, typedErrorFromDiagnostic(diag)
	}
	if err := validateResolvedConfig(input.Config, false); err != nil {
		var typed *TypedError
		if errors.As(err, &typed) {
			diagnostics = append(diagnostics, typed.Diagnostic)
			plan := buildBlockedPlan(req, input, reqDigest, ctxDigest, diagnostics)
			return plan, typed
		}
		return nil, err
	}
	installed, err := AdaptInstalled(input.Installed)
	if err != nil {
		var typed *TypedError
		if errors.As(err, &typed) {
			diagnostics = append(diagnostics, typed.Diagnostic)
			plan := buildBlockedPlan(req, input, reqDigest, ctxDigest, diagnostics)
			return plan, typed
		}
		return nil, err
	}
	root := canonicalRoot(input.Config.Root)
	nodes := make([]ResolvedNode, 0, len(req.Targets))
	actions := make([]PlannedAction, 0, len(req.Targets))
	unchanged := make([]string, 0)
	holdFlag := false
	seenTargets := make(map[string]struct{}, len(req.Targets))
	for _, target := range req.Targets {
		if _, dup := seenTargets[target.Name]; dup {
			continue
		}
		seenTargets[target.Name] = struct{}{}
		inst, exists := installed.Packages[target.Name]
		if !exists {
			diagnostics = append(diagnostics, newDiagnostic(
				severityError, "planner.package.not_found", stageResolve,
				"installed package not found: "+target.Name,
				target.Name,
				map[string]any{"target": target.Name, "operation": string(OperationRemove)},
				"check the installed package name with 'pscku list'",
				"after_replan",
			))
			continue
		}
		held, err := matchesGlob(input.Config.HoldPkg, target.Name)
		if err != nil {
			typed := newTypedError("config.syntax", stageResolve, "invalid HoldPkg pattern: "+err.Error(), target.Name, map[string]any{"pattern": target.Name}, "fix HoldPkg in pacman.conf")
			plan := buildBlockedPlan(req, input, reqDigest, ctxDigest, append(diagnostics, typed.Diagnostic))
			return plan, typed
		}
		if held {
			holdFlag = true
			if req.NonInteractive {
				diagnostics = append(diagnostics, newDiagnostic(
					severityError, "planner.hold.refused", stageResolve,
					"removal of HoldPkg-protected package "+target.Name+" requires an interactive TTY",
					target.Name,
					map[string]any{"target": target.Name, "holdpkg": true},
					"re-run interactively; pacman's preserved HoldPkg prompt cannot be bypassed",
					"none",
				))
			} else {
				diagnostics = append(diagnostics, newDiagnostic(
					severityWarning, "planner.hold.target", stageResolve,
					"removal target "+target.Name+" matches HoldPkg; pacman's preserved HoldPkg prompt remains final",
					target.Name,
					map[string]any{"target": target.Name, "holdpkg": true},
					"pacman will prompt for held packages; --yes cannot pre-answer it",
					"none",
				))
			}
		}
		sourceKind := inst.SourceClass
		sourceID := inst.SourceID
		if sourceKind == "" {
			sourceKind = "LOCAL"
		}
		node := ResolvedNode{
			PackageRef: PackageRef{
				SourceRank: -1,
				SourceID:   sourceID,
				Name:       inst.Name,
				Version:    inst.Version,
				Arch:       inst.Arch,
			},
			Name:            inst.Name,
			Version:         inst.Version,
			Arch:            inst.Arch,
			Action:          ActionRemove,
			Reason:          reasonExplicitTarget,
			SourceKind:      sourceKind,
			SourceID:        sourceID,
			SourceRank:      -1,
			Via:             viaNotApplicable,
			SelectionReason: selectionPolicyOrder,
		}
		node.NodeID = makeNodeID(node.Name, node.Action, node.SourceID, node.Version, node.Arch)
		nodes = append(nodes, node)
		actions = append(actions, PlannedAction{
			Action:            ActionRemove,
			NodeIDs:           []string{node.NodeID},
			Phase:             phaseRemove,
			RequiresElevation: true,
			TTYRequired:       true,
			HoldPkg:           held,
		})
	}
	sortDiagnostics(diagnostics)
	status := PlanResolved
	var blocking *TypedError
	if hasBlocking(diagnostics) {
		status = PlanBlocked
		blocking = firstBlockingError(diagnostics)
	}
	plan := finalizePlan(req, input, reqDigest, ctxDigest, root, status, nodes, actions, nil, nil, stagesFor(status, req, len(nodes) > 0), diagnostics, unchanged, holdFlag)
	if blocking != nil {
		return plan, blocking
	}
	return plan, nil
}

func resolveSync(req Request, input Input, reqDigest, ctxDigest string, diagnostics []Diagnostic) (*Plan, error) {
	if err := validateResolvedConfig(input.Config, true); err != nil {
		var typed *TypedError
		if errors.As(err, &typed) {
			plan := buildBlockedPlan(req, input, reqDigest, ctxDigest, append(diagnostics, typed.Diagnostic))
			return plan, typed
		}
		return nil, err
	}
	adapter, err := AdaptCatalog(input.Config, input.Catalog)
	if err != nil {
		var typed *TypedError
		if errors.As(err, &typed) {
			plan := buildBlockedPlan(req, input, reqDigest, ctxDigest, append(diagnostics, typed.Diagnostic))
			return plan, typed
		}
		return nil, err
	}
	diagnostics = append(diagnostics, adapter.Diagnostics...)
	installed, err := AdaptInstalled(input.Installed)
	if err != nil {
		var typed *TypedError
		if errors.As(err, &typed) {
			plan := buildBlockedPlan(req, input, reqDigest, ctxDigest, append(diagnostics, typed.Diagnostic))
			return plan, typed
		}
		return nil, err
	}
	root := canonicalRoot(input.Config.Root)

	// Validate repository-qualified targets and detect explicit-repo overrides.
	explicitTargetNames := make(map[string]struct{})
	explicitByRepo := make(map[string]string)
	repoIndex := make(map[string]int, len(input.Config.OfficialRepos))
	for i, repo := range input.Config.OfficialRepos {
		repoIndex[repo.Name] = i
	}
	for _, target := range req.Targets {
		explicitTargetNames[target.Name] = struct{}{}
		if target.Repo != "" {
			idx, ok := repoIndex[target.Repo]
			if !ok {
				diagnostics = append(diagnostics, newDiagnostic(
					severityError, "planner.source.not_found", stageResolve,
					"repository not found in resolved configuration: "+target.Repo,
					target.Repo,
					map[string]any{"repo": target.Repo, "target": target.Name},
					"use a repository configured in pacman.conf",
					"after_replan",
				))
				continue
			}
			if prev, dup := explicitByRepo[target.Name]; dup && prev != target.Repo {
				diagnostics = append(diagnostics, newDiagnostic(
					severityError, "planner.dependency.duplicate_name", stageResolve,
					"target "+target.Name+" is qualified with multiple repositories",
					target.Name,
					map[string]any{"name": target.Name, "repos": sortedUnique([]string{prev, target.Repo})},
					"specify the target once",
					"after_replan",
				))
				continue
			}
			explicitByRepo[target.Name] = target.Repo
			if !repoUsageAllows(input.Config.OfficialRepos[idx], req.Operation) {
				diagnostics = append(diagnostics, newDiagnostic(
					severityWarning, "planner.source.selector_override", stageResolve,
					"explicit repository selector temporarily overrides Usage exclusion for "+target.Repo,
					target.Repo,
					map[string]any{"repo": target.Repo, "target": target.Name, "operation": string(req.Operation)},
					"explicit repo/name selector is recorded as an override",
					"none",
				))
			}
		}
	}
	if req.Operation == OperationUpgrade {
		for _, target := range req.Targets {
			if _, exists := installed.Packages[target.Name]; !exists {
				diagnostics = append(diagnostics, newDiagnostic(
					severityError, "planner.package.not_found", stageResolve,
					"upgrade target is not installed: "+target.Name,
					target.Name,
					map[string]any{"target": target.Name, "operation": string(OperationUpgrade)},
					"targeted upgrades require an installed package name",
					"after_replan",
				))
			}
		}
	}
	if hasBlocking(diagnostics) {
		plan := buildBlockedPlan(req, input, reqDigest, ctxDigest, diagnostics)
		return plan, firstBlockingError(diagnostics)
	}

	// Check explicit ignored targets (IgnorePkg / IgnoreGroup) and filter ignored
	// candidates from dependency/provider resolution with warning-only skips.
	for _, target := range req.Targets {
		if ignoredByPkg, _ := matchesGlob(input.Config.IgnorePkg, target.Name); ignoredByPkg {
			diagnostics = append(diagnostics, newDiagnostic(
				severityError, "planner.policy.ignored_explicit", stageResolve,
				"explicit target "+target.Name+" matches IgnorePkg",
				target.Name,
				map[string]any{"target": target.Name, "rule": "IgnorePkg"},
				"v1 does not allow overriding ignored explicit targets",
				"none",
			))
			continue
		}
		for _, entry := range adapter.Entries {
			if entry.Package.Name != target.Name {
				continue
			}
			if target.Repo != "" && entry.Package.Source != target.Repo {
				continue
			}
			for _, group := range entry.Groups {
				if ignored, _ := matchesGlob(input.Config.IgnoreGroup, group); ignored {
					diagnostics = append(diagnostics, newDiagnostic(
						severityError, "planner.policy.ignored_explicit", stageResolve,
						"explicit target "+target.Name+" belongs to ignored group "+group,
						target.Name,
						map[string]any{"target": target.Name, "group": group, "rule": "IgnoreGroup"},
						"v1 does not allow overriding ignored explicit targets",
						"none",
					))
					break
				}
			}
		}
	}

	// Check explicit targets that only have wrong-architecture candidates.
	for _, target := range req.Targets {
		allowedFound := false
		for _, entry := range adapter.Entries {
			if entry.Package.Name == target.Name && (target.Repo == "" || entry.Package.Source == target.Repo) {
				allowedFound = true
				break
			}
		}
		if allowedFound {
			continue
		}
		var disallowed *Candidate
		for i := range adapter.Disallowed {
			cand := adapter.Disallowed[i]
			if cand.Name == target.Name && (target.Repo == "" || cand.Repo == target.Repo) {
				disallowed = &cand
				break
			}
		}
		if disallowed != nil {
			diagnostics = append(diagnostics, newDiagnostic(
				severityError, "planner.arch.invalid", stageResolve,
				"selected candidate architecture is not allowed: "+disallowed.Arch,
				target.Name,
				map[string]any{"name": target.Name, "arch": disallowed.Arch, "allowed_architectures": allowedArchitectures(input.Config)},
				"use a candidate built for the configured architecture",
				"after_replan",
			))
		}
	}
	if hasBlocking(diagnostics) {
		plan := buildBlockedPlan(req, input, reqDigest, ctxDigest, diagnostics)
		return plan, firstBlockingError(diagnostics)
	}

	// Build the source-ordered, usage/ignore-filtered available set.
	available := make([]AdaptedPackage, 0, len(adapter.Entries))
	usageExcludedReported := make(map[string]struct{})
	ignoreReported := make(map[string]struct{})
	for _, entry := range adapter.Entries {
		repoOK := true
		if idx, ok := repoIndex[entry.Package.Source]; ok {
			override := false
			if _, qualifiedName := explicitByRepo[entry.Package.Name]; qualifiedName {
				override = true
			}
			if !repoUsageAllows(input.Config.OfficialRepos[idx], req.Operation) && !override {
				repoOK = false
				if _, reported := usageExcludedReported[entry.Package.Source]; !reported {
					usageExcludedReported[entry.Package.Source] = struct{}{}
					diagnostics = append(diagnostics, newDiagnostic(
						severityWarning, "planner.source.usage_excluded", stageResolve,
						"repository "+entry.Package.Source+" excludes "+string(req.Operation)+" by Usage",
						entry.Package.Source,
						map[string]any{"repo": entry.Package.Source, "operation": string(req.Operation)},
						"explicit repo/name targeting may override Usage for install",
						"none",
					))
				}
			}
		}
		if !repoOK {
			continue
		}
		if _, explicit := explicitTargetNames[entry.Package.Name]; explicit {
			if targetRepo, qualified := explicitByRepo[entry.Package.Name]; qualified && entry.Package.Source != targetRepo {
				continue
			}
		}
		ignored := false
		if matched, _ := matchesGlob(input.Config.IgnorePkg, entry.Package.Name); matched {
			ignored = true
		}
		if !ignored {
			for _, group := range entry.Groups {
				if matched, _ := matchesGlob(input.Config.IgnoreGroup, group); matched {
					ignored = true
					break
				}
			}
		}
		if ignored {
			key := entry.Package.Source + "\x00" + entry.Package.Name + "\x00" + entry.Package.Version
			if _, reported := ignoreReported[key]; !reported {
				ignoreReported[key] = struct{}{}
				diagnostics = append(diagnostics, newDiagnostic(
					severityWarning, "planner.dependency.ignored", stageResolve,
					"skipping ignored candidate "+entry.Package.Name+" from "+entry.Package.Source,
					entry.Package.Name,
					map[string]any{"name": entry.Package.Name, "source": entry.Package.Source, "version": entry.Package.Version},
					"ignored dependency/provider candidates are skipped in v1",
					"none",
				))
			}
			continue
		}
		available = append(available, entry)
	}

	// Determine requests after pre-checking explicit target equality/downgrade.
	// FULL_UPGRADE performs an advisory sysupgrade scan first.
	requests := make([]string, 0, len(req.Targets))
	preUnchanged := make([]string, 0)
	excludedFromInstalled := make(map[string]struct{})
	upgradeReasons := make(map[string]string)
	replaceRemovals := make([]string, 0)
	if req.Operation == OperationFullUpgrade {
		upgradeNames, replacers, unchangedOld, scanDiags := planSysupgrade(input, installed, available)
		diagnostics = append(diagnostics, scanDiags...)
		for _, name := range upgradeNames {
			requests = append(requests, name)
			excludedFromInstalled[name] = struct{}{}
			upgradeReasons[name] = reasonSysupgrade
		}
		for _, replacer := range replacers {
			requests = append(requests, replacer.newName)
			excludedFromInstalled[replacer.newName] = struct{}{}
			excludedFromInstalled[replacer.oldName] = struct{}{}
			upgradeReasons[replacer.newName] = reasonReplacement
			replaceRemovals = append(replaceRemovals, replacer.oldName)
		}
		preUnchanged = append(preUnchanged, unchangedOld...)
	} else {
		for _, target := range req.Targets {
			var selected *AdaptedPackage
			repoQualified := explicitByRepo[target.Name]
			for i := range available {
				entry := &available[i]
				if entry.Package.Name != target.Name {
					continue
				}
				if repoQualified != "" && entry.Package.Source != repoQualified {
					continue
				}
				selected = entry
				break
			}
			if selected == nil {
				requests = append(requests, target.Name)
				excludedFromInstalled[target.Name] = struct{}{}
				continue
			}
			inst, isInstalled := installed.Packages[target.Name]
			if isInstalled {
				cmp := ver.Compare(selected.Package.Version, inst.Version)
				switch {
				case cmp == 0:
					preUnchanged = append(preUnchanged, target.Name)
					continue
				case cmp < 0:
					diagnostics = append(diagnostics, newDiagnostic(
						severityError, "planner.action.downgrade_unsupported", stageResolve,
						"downgrade of "+target.Name+" is unsupported in v1",
						target.Name,
						map[string]any{"name": target.Name, "installed_version": inst.Version, "candidate_version": selected.Package.Version, "source": selected.Package.Source},
						"v1 does not support downgrades or reinstalls",
						"none",
					))
					continue
				default:
					requests = append(requests, target.Name)
					excludedFromInstalled[target.Name] = struct{}{}
				}
			} else {
				requests = append(requests, target.Name)
				excludedFromInstalled[target.Name] = struct{}{}
			}
		}
	}
	if hasBlocking(diagnostics) {
		plan := buildBlockedPlan(req, input, reqDigest, ctxDigest, diagnostics)
		return plan, firstBlockingError(diagnostics)
	}

	availablePlanner := make([]planner.Package, 0, len(available))
	entryByKey := make(map[string]AdaptedPackage, len(available))
	for _, entry := range available {
		availablePlanner = append(availablePlanner, entry.Package)
		entryByKey[packageKey(entry.Package.Source, entry.Package.Name, entry.Package.Version)] = entry
	}
	installedVersions := make(map[string]string, len(installed.Versions))
	for name, versionValue := range installed.Versions {
		if _, exclude := excludedFromInstalled[name]; exclude {
			continue
		}
		installedVersions[name] = versionValue
	}
	plannerPlan, resolveErr := planner.Resolve(requests, availablePlanner, installedVersions, plannerOptions(adapter.SourcePriority))
	if resolveErr != nil {
		typed := ConvertPlannerError(resolveErr)
		diagnostics = append(diagnostics, typed.Diagnostic)
		plan := buildBlockedPlan(req, input, reqDigest, ctxDigest, diagnostics)
		return plan, typed
	}
	if plannerPlan != nil {
		for _, warning := range plannerPlan.Warnings {
			diagnostics = append(diagnostics, convertPlannerWarning(warning))
		}
	}

	// Build selected-package metadata index and nodes.
	selectedByName := make(map[string]planner.Package, len(plannerPlan.Order))
	for _, pkg := range plannerPlan.Order {
		selectedByName[pkg.Name] = pkg
	}
	unchanged := append(preUnchanged, plannerPlan.Unchanged...)
	unchanged = sortedUnique(unchanged)

	nodes := make([]ResolvedNode, 0, len(selectedByName)+len(replaceRemovals))
	nodeByName := make(map[string]ResolvedNode, len(selectedByName))
	providedProvision := computeProvidedProvisions(selectedByName, req.Targets, requests)
	for _, pkg := range plannerPlan.Order {
		entry, ok := entryByKey[packageKey(pkg.Source, pkg.Name, pkg.Version)]
		arch := ""
		rank := -1
		if ok {
			arch = entry.Arch
			rank = entry.RepoRank
		}
		inst, isInstalled := installed.Packages[pkg.Name]
		action := ActionInstall
		comparison := "ABSENT"
		reason := reasonDependency
		selectionReason := selectionPolicyOrder
		if _, isExplicit := explicitTargetNames[pkg.Name]; isExplicit {
			reason = reasonExplicitTarget
			if repo := explicitByRepo[pkg.Name]; repo != "" {
				selectionReason = selectionExplicitSelect
			}
		}
		if overrideReason, ok := upgradeReasons[pkg.Name]; ok {
			if overrideReason == reasonReplacement {
				action = ActionReplaceAdd
				reason = reasonReplacement
				selectionReason = selectionReplacement
			} else {
				reason = reasonSysupgrade
			}
		}
		if isInstalled {
			cmp := ver.Compare(pkg.Version, inst.Version)
			switch {
			case cmp > 0:
				if action != ActionReplaceAdd {
					action = ActionUpgrade
				}
				comparison = "NEWER"
			case cmp == 0:
				comparison = "EQUAL"
			default:
				comparison = "OLDER"
			}
		}
		if action == ActionReplaceAdd {
			comparison = "ABSENT"
		}
		node := ResolvedNode{
			PackageRef: PackageRef{
				SourceRank: rank,
				SourceID:   pkg.Source,
				Name:       pkg.Name,
				Version:    pkg.Version,
				Arch:       arch,
			},
			Name:             pkg.Name,
			Version:          pkg.Version,
			Arch:             arch,
			Action:           action,
			Reason:           reason,
			SourceKind:       "OFFICIAL",
			SourceID:         pkg.Source,
			SourceRank:       rank,
			Via:              viaLiteral,
			SelectionReason:  selectionReason,
			ActionComparison: comparison,
		}
		if provision, matched := providedProvision[pkg.Name]; matched {
			node.Via = viaProvides
			node.MatchedProvision = provision
		}
		if isInstalled {
			node.InstalledVersion = inst.Version
		}
		node.NodeID = makeNodeID(node.Name, node.Action, node.SourceID, node.Version, node.Arch)
		nodes = append(nodes, node)
		nodeByName[pkg.Name] = node
	}
	for _, oldName := range sortedUnique(replaceRemovals) {
		inst, ok := installed.Packages[oldName]
		if !ok {
			continue
		}
		node := ResolvedNode{
			PackageRef: PackageRef{
				SourceRank: -1,
				SourceID:   inst.SourceID,
				Name:       inst.Name,
				Version:    inst.Version,
				Arch:       inst.Arch,
			},
			Name:             inst.Name,
			Version:          inst.Version,
			Arch:             inst.Arch,
			Action:           ActionReplaceRemove,
			Reason:           reasonReplacement,
			SourceKind:       inst.SourceClass,
			SourceID:         inst.SourceID,
			SourceRank:       -1,
			Via:              viaNotApplicable,
			SelectionReason:  selectionReplacement,
			InstalledVersion: inst.Version,
			ActionComparison: "EQUAL",
		}
		if node.SourceKind == "" {
			node.SourceKind = "LOCAL"
		}
		node.NodeID = makeNodeID(node.Name, node.Action, node.SourceID, node.Version, node.Arch)
		nodes = append(nodes, node)
		nodeByName[inst.Name] = node
	}

	edges := buildEdges(plannerPlan, nodeByName, selectedByName)
	prereqs := make(map[string][]string)
	for _, edge := range edges {
		prereqs[edge.ToNode] = append(prereqs[edge.ToNode], edge.FromNode)
	}
	for id := range prereqs {
		prereqs[id] = sortedUnique(prereqs[id])
	}
	actions := make([]PlannedAction, 0, len(nodes))
	for _, node := range nodes {
		phase := phaseInstall
		if node.Action == ActionRemove || node.Action == ActionReplaceRemove {
			phase = phaseRemove
		}
		actions = append(actions, PlannedAction{
			Action:            node.Action,
			NodeIDs:           []string{node.NodeID},
			Prerequisites:     prereqs[node.NodeID],
			Phase:             phase,
			RequiresElevation: true,
			TTYRequired:       true,
		})
	}
	groups := buildGroups(plannerPlan, nodeByName, diagnostics)
	sortDiagnostics(diagnostics)
	status := PlanResolved
	var blocking *TypedError
	if hasBlocking(diagnostics) {
		status = PlanBlocked
		blocking = firstBlockingError(diagnostics)
	}
	plan := finalizePlan(req, input, reqDigest, ctxDigest, root, status, nodes, actions, edges, groups, stagesFor(status, req, len(nodes) > 0), diagnostics, unchanged, false)
	if blocking != nil {
		return plan, blocking
	}
	return plan, nil
}

type replacementChoice struct {
	newName string
	oldName string
}

func planSysupgrade(input Input, installed InstalledAdapter, available []AdaptedPackage) ([]string, []replacementChoice, []string, []Diagnostic) {
	diagnostics := make([]Diagnostic, 0)
	byRepo := make(map[string][]AdaptedPackage)
	for _, entry := range available {
		byRepo[entry.Package.Source] = append(byRepo[entry.Package.Source], entry)
	}
	upgrades := make([]string, 0)
	replacers := make([]replacementChoice, 0)
	unchanged := make([]string, 0)
	for _, inst := range installed.Sorted {
		for _, repo := range input.Config.OfficialRepos {
			entries := byRepo[repo.Name]
			if len(entries) == 0 {
				continue
			}
			var rawReplacers []AdaptedPackage
			for _, entry := range entries {
				for _, replace := range entry.Package.Replaces {
					if replace.Name == inst.Name && SatisfiesConstraint(inst.Version, replace.Constraint) {
						rawReplacers = append(rawReplacers, entry)
						break
					}
				}
			}
			if len(rawReplacers) > 0 {
				choices := make([]replacementChoice, 0, len(rawReplacers))
				for _, entry := range rawReplacers {
					choices = append(choices, replacementChoice{newName: entry.Package.Name, oldName: inst.Name})
				}
				sort.Slice(choices, func(i, j int) bool { return choices[i].newName < choices[j].newName })
				replacers = append(replacers, choices...)
				break
			}
			var literal *AdaptedPackage
			for i := range entries {
				if entries[i].Package.Name == inst.Name {
					literal = &entries[i]
					break
				}
			}
			if literal != nil {
				cmp := ver.Compare(literal.Package.Version, inst.Version)
				switch {
				case cmp > 0:
					upgrades = append(upgrades, inst.Name)
				case cmp == 0:
					unchanged = append(unchanged, inst.Name)
				default:
					diagnostics = append(diagnostics, newDiagnostic(
						severityWarning, "planner.version.downgrade_unsupported", stageResolve,
						"full-upgrade will not downgrade "+inst.Name,
						inst.Name,
						map[string]any{"name": inst.Name, "installed_version": inst.Version, "candidate_version": literal.Package.Version, "source": literal.Package.Source},
						"v1 full-upgrade only warns and does not downgrade",
						"after_replan",
					))
				}
				break
			}
		}
	}
	return upgrades, replacers, unchanged, diagnostics
}

func computeProvidedProvisions(selected map[string]planner.Package, targets []TargetSpec, requests []string) map[string]string {
	requirements := make([]planner.Dependency, 0, len(targets)+len(requests)+8)
	for _, target := range targets {
		requirements = append(requirements, planner.Dependency{Name: target.Name})
	}
	for _, reqName := range requests {
		requirements = append(requirements, planner.Dependency{Name: reqName})
	}
	names := make([]string, 0, len(selected))
	for name := range selected {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		for _, dep := range selected[name].Depends {
			requirements = append(requirements, dep)
		}
	}
	out := make(map[string]string)
	for _, dep := range requirements {
		if _, literal := selected[dep.Name]; literal {
			continue
		}
		for _, name := range names {
			pkg := selected[name]
			if pkg.Name == dep.Name {
				continue
			}
			if provision, ok := matchingProvision(pkg.Provides, dep); ok {
				if _, already := out[pkg.Name]; !already {
					out[pkg.Name] = provision
				}
				break
			}
		}
	}
	return out
}

func buildEdges(plan *planner.Plan, nodeByName map[string]ResolvedNode, selected map[string]planner.Package) []DependencyEdge {
	if plan == nil {
		return []DependencyEdge{}
	}
	edges := make([]DependencyEdge, 0)
	seen := make(map[string]struct{})
	names := make([]string, 0, len(selected))
	for name := range selected {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, dependerName := range names {
		depender := selected[dependerName]
		dependerNode, ok := nodeByName[dependerName]
		if !ok {
			continue
		}
		for _, dep := range depender.Depends {
			satisfierName := ""
			via := viaLiteral
			matched := ""
			if candidate, literal := selected[dep.Name]; literal && SatisfiesConstraint(candidate.Version, dep.Constraint) {
				satisfierName = dep.Name
			} else {
				for _, candidateName := range names {
					candidate := selected[candidateName]
					if candidate.Name == dep.Name {
						continue
					}
					if provision, ok := matchingProvision(candidate.Provides, dep); ok {
						satisfierName = candidateName
						via = viaProvides
						matched = provision
						break
					}
				}
			}
			if satisfierName == "" {
				continue
			}
			satisfierNode, ok := nodeByName[satisfierName]
			if !ok {
				continue
			}
			rawConstraint := dep.Name + dep.Constraint
			key := satisfierNode.NodeID + "\x00" + dependerNode.NodeID + "\x00" + "RUNTIME" + "\x00" + rawConstraint
			if _, dup := seen[key]; dup {
				continue
			}
			seen[key] = struct{}{}
			edges = append(edges, DependencyEdge{
				FromNode:         satisfierNode.NodeID,
				ToNode:           dependerNode.NodeID,
				Kind:             "RUNTIME",
				RawConstraint:    rawConstraint,
				SatisfiedVia:     via,
				MatchedProvision: matched,
			})
		}
	}
	sort.Slice(edges, func(i, j int) bool {
		if edges[i].FromNode != edges[j].FromNode {
			return edges[i].FromNode < edges[j].FromNode
		}
		if edges[i].ToNode != edges[j].ToNode {
			return edges[i].ToNode < edges[j].ToNode
		}
		if edges[i].RawConstraint != edges[j].RawConstraint {
			return edges[i].RawConstraint < edges[j].RawConstraint
		}
		return edges[i].SatisfiedVia < edges[j].SatisfiedVia
	})
	return edges
}

func matchingProvision(provides []string, dep planner.Dependency) (string, bool) {
	for _, raw := range provides {
		entry := strings.TrimSpace(raw)
		if entry == "" {
			continue
		}
		name := entry
		providedVersion := ""
		hasVersion := false
		if idx := strings.IndexByte(entry, '='); idx >= 0 {
			name = entry[:idx]
			providedVersion = entry[idx+1:]
			hasVersion = true
		}
		if name != dep.Name {
			continue
		}
		if strings.TrimSpace(dep.Constraint) == "" {
			return entry, true
		}
		if !hasVersion || providedVersion == "" {
			continue
		}
		if SatisfiesConstraint(providedVersion, dep.Constraint) {
			return entry, true
		}
	}
	return "", false
}

func buildGroups(plan *planner.Plan, nodeByName map[string]ResolvedNode, diagnostics []Diagnostic) []PlanGroup {
	if plan == nil {
		return []PlanGroup{}
	}
	cycleMembersByName := make(map[string]string)
	cycleIDByKey := make(map[string]string)
	for _, diag := range diagnostics {
		if diag.Code != "planner.cycle.runtime" || diag.Severity != severityWarning {
			continue
		}
		path, ok := diag.Details["cycle_path"].([]string)
		if !ok || len(path) == 0 {
			continue
		}
		members := sortedUnique(path)
		key := strings.Join(members, "\x00")
		groupID, exists := cycleIDByKey[key]
		if !exists {
			groupID = "group-" + shortHash("cycle\x00"+key)
			cycleIDByKey[key] = groupID
		}
		for _, member := range members {
			cycleMembersByName[member] = groupID
		}
	}
	groups := make([]PlanGroup, 0)
	emitted := make(map[string]struct{})
	for _, pkg := range plan.Order {
		node, ok := nodeByName[pkg.Name]
		if !ok {
			continue
		}
		if groupID, cyclic := cycleMembersByName[pkg.Name]; cyclic {
			if _, done := emitted[groupID]; done {
				continue
			}
			emitted[groupID] = struct{}{}
			members := make([]string, 0)
			for name, id := range cycleMembersByName {
				if id == groupID {
					members = append(members, name)
				}
			}
			sort.Strings(members)
			nodeIDs := make([]string, 0, len(members))
			for _, name := range members {
				if memberNode, ok := nodeByName[name]; ok {
					nodeIDs = append(nodeIDs, memberNode.NodeID)
				}
			}
			groups = append(groups, PlanGroup{
				GroupID:      groupID,
				NodeIDs:      nodeIDs,
				Cyclic:       true,
				CycleMembers: members,
			})
			continue
		}
		groups = append(groups, PlanGroup{
			GroupID: "group-" + node.NodeID,
			NodeIDs: []string{node.NodeID},
			Cyclic:  false,
		})
	}
	grouped := make(map[string]struct{})
	for _, group := range groups {
		for _, id := range group.NodeIDs {
			grouped[id] = struct{}{}
		}
	}
	extraIDs := make([]string, 0)
	for _, node := range nodeByName {
		if node.Action == ActionReplaceRemove {
			if _, done := grouped[node.NodeID]; !done {
				extraIDs = append(extraIDs, node.NodeID)
			}
		}
	}
	sort.Strings(extraIDs)
	for _, id := range sortedUnique(extraIDs) {
		groups = append(groups, PlanGroup{GroupID: "group-" + id, NodeIDs: []string{id}})
	}
	return groups
}

func convertPlannerWarning(warning string) Diagnostic {
	code := warning
	message := warning
	if idx := strings.Index(warning, ": "); idx > 0 {
		code = warning[:idx]
		message = warning[idx+2:]
	}
	details := map[string]any{}
	subject := ""
	if code == "planner.cycle.runtime" {
		parts := strings.Split(message, " -> ")
		details["cycle_path"] = parts
		subject = message
	} else if idx := strings.Index(message, ":"); idx >= 0 {
		subject = strings.TrimSpace(message[idx+1:])
	}
	return newDiagnostic(severityWarning, code, stageResolve, message, subject, details, "", "none")
}

func stagesFor(status PlanStatus, req Request, hasChanges bool) []StagePlan {
	resolved := status == PlanResolved
	elevate := StagePlan{Name: stageElevateInstall, Status: stageStatusPlanned, RequiresElevation: true}
	record := StagePlan{Name: stageRecordState, Status: stageStatusPlanned}
	if !resolved {
		elevate = StagePlan{Name: stageElevateInstall, Status: stageStatusNotApplicable, Reason: "plan blocked"}
		record = StagePlan{Name: stageRecordState, Status: stageStatusNotApplicable, Reason: "plan blocked"}
	} else if !hasChanges {
		elevate = StagePlan{Name: stageElevateInstall, Status: stageStatusNotApplicable, Reason: "no planned changes"}
		record = StagePlan{Name: stageRecordState, Status: stageStatusNotApplicable, Reason: "no planned changes"}
	}
	return []StagePlan{
		{Name: stageResolve, Status: stageStatusComplete},
		{Name: stageFetch, Status: stageStatusNotApplicable, Reason: "official packages are pacman-owned"},
		{Name: stageVerify, Status: stageStatusNotApplicable, Reason: "official packages are pacman-owned"},
		{Name: stageBuild, Status: stageStatusNotApplicable, Reason: "binary sources only"},
		elevate,
		record,
	}
}

func finalizePlan(req Request, input Input, reqDigest, ctxDigest string, root RootIdentity, status PlanStatus, nodes []ResolvedNode, actions []PlannedAction, edges []DependencyEdge, groups []PlanGroup, stages []StagePlan, diagnostics []Diagnostic, unchanged []string, hold bool) *Plan {
	sortDiagnostics(diagnostics)
	if nodes == nil {
		nodes = []ResolvedNode{}
	}
	if actions == nil {
		actions = []PlannedAction{}
	}
	if edges == nil {
		edges = []DependencyEdge{}
	}
	if groups == nil {
		groups = []PlanGroup{}
	}
	if stages == nil {
		stages = []StagePlan{}
	}
	if diagnostics == nil {
		diagnostics = []Diagnostic{}
	}
	unchanged = sortedUnique(unchanged)
	staleness := computeStaleness(req, input)
	offline := staleness.Offline
	authorizes := status == PlanResolved && !req.DryRun && !offline && root.Kind != "ALTERNATE_ROOT" && root.AllowsHostMutation
	plan := &Plan{
		Schema:                 SchemaPlan,
		RequestDigest:          reqDigest,
		ContextDigest:          ctxDigest,
		Status:                 status,
		ExecutionDisposition:   DispositionExecutableV1,
		AuthorizesHostMutation: authorizes,
		RootIdentity:           root,
		Offline:                offline,
		Staleness:              staleness,
		Nodes:                  nodes,
		Actions:                actions,
		Edges:                  edges,
		Groups:                 groups,
		Stages:                 stages,
		Diagnostics:            diagnostics,
		Unchanged:              unchanged,
		HoldPkg:                hold,
		orphanSelection:        req.Selection != nil && req.Operation == OperationRemove,
	}
	digest, err := ComputePlanDigest(*plan)
	if err == nil {
		plan.PlanDigest = digest
	}
	return plan
}

func buildBlockedPlan(req Request, input Input, reqDigest, ctxDigest string, diagnostics []Diagnostic) *Plan {
	root := canonicalRoot(input.Config.Root)
	sortDiagnostics(diagnostics)
	return finalizePlan(req, input, reqDigest, ctxDigest, root, PlanBlocked, nil, nil, nil, nil, stagesFor(PlanBlocked, req, false), diagnostics, nil, false)
}

func computeStaleness(req Request, input Input) Staleness {
	offline := req.Offline || input.Config.Offline || input.Catalog.Offline
	stale := input.Catalog.Stale
	reasons := make([]string, 0)
	if input.Catalog.Stale && input.Catalog.StaleReason != "" {
		reasons = append(reasons, input.Catalog.StaleReason)
	}
	for _, src := range input.Catalog.Sources {
		if src.Stale || src.State == SourceStale {
			stale = true
			if src.StaleReason != "" {
				reasons = append(reasons, src.StaleReason)
			}
		}
	}
	return Staleness{Offline: offline, Stale: stale, Reasons: sortedUnique(reasons)}
}

func repoUsageAllows(repo Repo, op Operation) bool {
	if len(repo.Usage) == 0 {
		return true
	}
	want := "Install"
	if op == OperationUpgrade || op == OperationFullUpgrade {
		want = "Upgrade"
	}
	for _, usage := range repo.Usage {
		if strings.EqualFold(usage, "All") || strings.EqualFold(usage, want) {
			return true
		}
	}
	return false
}

func matchesGlob(patterns []string, name string) (bool, error) {
	for _, pattern := range patterns {
		matched, err := path.Match(pattern, name)
		if err != nil {
			return false, err
		}
		if matched {
			return true, nil
		}
	}
	return false, nil
}

func allowedArchitectures(cfg ResolvedConfig) []string {
	if len(cfg.AllowedArchitectures) > 0 {
		return append([]string(nil), cfg.AllowedArchitectures...)
	}
	if cfg.Architecture != "" {
		return []string{cfg.Architecture}
	}
	return nil
}

func packageKey(source, name, versionValue string) string {
	return source + "\x00" + name + "\x00" + versionValue
}

func makeNodeID(name string, action Action, source, versionValue, arch string) string {
	return "node-" + shortHash(name+"\x00"+string(action)+"\x00"+source+"\x00"+versionValue+"\x00"+arch)
}

func shortHash(input string) string {
	sum := sha256.Sum256([]byte(input))
	return hex.EncodeToString(sum[:8])
}

func sortedUnique(values []string) []string {
	if len(values) == 0 {
		return []string{}
	}
	seen := make(map[string]struct{}, len(values))
	out := make([]string, 0, len(values))
	for _, v := range values {
		if _, dup := seen[v]; dup {
			continue
		}
		seen[v] = struct{}{}
		out = append(out, v)
	}
	sort.Strings(out)
	return out
}

func hasBlocking(diagnostics []Diagnostic) bool {
	for _, diag := range diagnostics {
		if diag.Severity == severityError {
			return true
		}
	}
	return false
}

func firstBlockingError(diagnostics []Diagnostic) *TypedError {
	sortDiagnostics(diagnostics)
	for _, diag := range diagnostics {
		if diag.Severity == severityError {
			return typedErrorFromDiagnostic(diag)
		}
	}
	return nil
}

func sortDiagnostics(diagnostics []Diagnostic) {
	sort.SliceStable(diagnostics, func(i, j int) bool {
		ei := diagnostics[i].Severity == severityError
		ej := diagnostics[j].Severity == severityError
		if ei != ej {
			return ei
		}
		if diagnostics[i].Code != diagnostics[j].Code {
			return diagnostics[i].Code < diagnostics[j].Code
		}
		if diagnostics[i].Subject != diagnostics[j].Subject {
			return diagnostics[i].Subject < diagnostics[j].Subject
		}
		return diagnostics[i].Message < diagnostics[j].Message
	})
}
