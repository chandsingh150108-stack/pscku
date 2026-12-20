package app

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"pscku/internal/errs"
	"pscku/internal/external"
	"pscku/internal/externalsource"
	"pscku/internal/jsonout"
	"pscku/internal/manifestcatalog"
	"pscku/internal/paths"
	"pscku/internal/sourceregistry"
)

type externalCatalogResult struct {
	catalog *manifestcatalog.Catalog
}

type externalCodedError struct {
	code  string
	cause error
}

func (e *externalCodedError) Error() string { return e.code }
func (e *externalCodedError) Code() string  { return e.code }
func (e *externalCodedError) Unwrap() error { return e.cause }

func externalCodeFromError(err error) string {
	if err == nil {
		return errs.CodeSourceUnavailable
	}
	var ee *externalsource.Error
	if errors.As(err, &ee) && ee != nil {
		return normalizeExternalCode(ee.Code)
	}
	var coder interface{ Code() string }
	if errors.As(err, &coder) {
		return normalizeExternalCode(coder.Code())
	}
	return errs.CodeSourceUnavailable
}

func normalizeExternalCode(raw string) string {
	if raw == "" {
		return errs.CodeSourceUnavailable
	}
	if errs.IsCanonicalCode(raw) {
		return raw
	}
	switch raw {
	case manifestcatalog.CodePlannerExternalMetadataUnavailable:
		return errs.CodePolicyMetadataUnavailable
	case "planner.metadata.invalid", "planner.source.invalid", "planner.source.missing",
		"planner.source.disabled", "planner.source.stale":
		return errs.CodeSourceUnavailable
	default:
		return errs.CodeSourceUnavailable
	}
}

func wrapExternalLoadError(err error) error {
	if err == nil {
		return nil
	}
	if coded, ok := err.(*externalCodedError); ok && coded != nil {
		return err
	}
	return &externalCodedError{code: externalCodeFromError(err), cause: err}
}

func externalErrorMessage(code string) string {
	switch code {
	case errs.CodeVerificationFailed:
		return "external source verification failed"
	case errs.CodeOfflineMetadataUnavailable:
		return "no verified cached external source metadata is available offline"
	case errs.CodeSourceUnavailable:
		return "external source metadata is unavailable"
	case errs.CodeStateCorrupt:
		return "external source state is corrupt or insecure"
	case errs.CodeIOError:
		return "external source I/O operation failed"
	case errs.CodeEnvironmentLockBusy:
		return "external source lock is busy"
	case errs.CodeCancelled:
		return "operation was canceled"
	default:
		return "external source metadata lookup failed"
	}
}

func externalErrorHint(code string) string {
	switch code {
	case errs.CodeVerificationFailed:
		return "verify the configured fingerprints and signed manifest"
	case errs.CodeOfflineMetadataUnavailable:
		return "run without --offline or prefetch verified cached metadata"
	case errs.CodeSourceUnavailable:
		return "inspect configured external sources with 'pscku source list'"
	case errs.CodeStateCorrupt:
		return "inspect pscku-owned source state before retrying"
	case errs.CodeEnvironmentLockBusy:
		return "wait for the concurrent pscku source operation to finish and retry"
	default:
		return ""
	}
}

func normalizeExternalStage(stage string) string {
	switch stage {
	case errs.StageResolve, errs.StageFetch, errs.StageVerify, errs.StageBuild,
		errs.StageElevateInstall, errs.StageRecordState, errs.StageAll:
		return stage
	default:
		return errs.StageResolve
	}
}

func externalDiagnosticSourceID(d manifestcatalog.Diagnostic) string {
	if d.Details != nil {
		switch ref := d.Details["source"].(type) {
		case manifestcatalog.SourceRef:
			if ref.ID != "" {
				return ref.ID
			}
		case sourceRef:
			if ref.ID != "" {
				return ref.ID
			}
		case map[string]any:
			if id, ok := ref["id"].(string); ok {
				return id
			}
		}
	}
	if strings.HasPrefix(d.Subject, "source:") {
		return strings.TrimPrefix(d.Subject, "source:")
	}
	return ""
}

func externalDiagnosticDetails(d manifestcatalog.Diagnostic) map[string]any {
	details := map[string]any{}
	if d.Details != nil {
		for k, v := range d.Details {
			details[k] = v
		}
	}
	if _, ok := details["source"]; !ok {
		if id := externalDiagnosticSourceID(d); id != "" {
			details["source"] = sourceRef{Kind: "external", ID: id}
		}
	}
	return details
}

func externalDiagnosticsToErrs(diags []manifestcatalog.Diagnostic) []errs.Diagnostic {
	out := make([]errs.Diagnostic, 0, len(diags))
	for _, d := range diags {
		code := normalizeExternalCode(d.Code)
		subject := d.Subject
		id := externalDiagnosticSourceID(d)
		if subject == "" && id != "" {
			subject = "source:" + id
		}
		msg := externalErrorMessage(code)
		if id != "" {
			msg = fmt.Sprintf("external source %q: %s", id, msg)
		}
		severity := d.Severity
		if severity != errs.SeverityWarning && severity != errs.SeverityError {
			severity = errs.SeverityError
		}
		nd := errs.NewDiagnostic(severity, code, normalizeExternalStage(d.Stage), msg)
		if subject != "" {
			nd = nd.WithSubject(subject)
		}
		if details := externalDiagnosticDetails(d); len(details) > 0 {
			nd = nd.WithDetails(details)
		}
		out = append(out, *nd)
	}
	return out
}

func chooseExternalFailureCode(diags []manifestcatalog.Diagnostic) string {
	if len(diags) == 0 {
		return errs.CodeSourceUnavailable
	}
	codes := make([]string, 0, len(diags))
	for _, d := range diags {
		codes = append(codes, normalizeExternalCode(d.Code))
	}
	priority := []string{
		errs.CodeVerificationFailed,
		errs.CodeOfflineMetadataUnavailable,
		errs.CodeSourceUnavailable,
		errs.CodeStateCorrupt,
		errs.CodeEnvironmentLockBusy,
		errs.CodeIOError,
		errs.CodeCancelled,
	}
	for _, want := range priority {
		for _, code := range codes {
			if code == want {
				return want
			}
		}
	}
	return codes[0]
}

func externalFailureFromDiagnostics(diags []manifestcatalog.Diagnostic) *appFailure {
	code := chooseExternalFailureCode(diags)
	details := map[string]any{
		"diagnostics": externalDiagnosticsToErrs(diags),
	}
	return newFailure(code, externalErrorMessage(code), externalErrorHint(code), details, errs.ExitForCode(code))
}

func externalWarningsFromDiagnostics(diags []manifestcatalog.Diagnostic) []jsonout.Warning {
	converted := externalDiagnosticsToErrs(diags)
	warnings := make([]jsonout.Warning, 0, len(converted))
	for _, d := range converted {
		warnings = append(warnings, jsonout.Warning{Code: d.Code, Message: d.Message})
	}
	return warnings
}

func mapExternalError(err error) *appFailure {
	if err == nil {
		return nil
	}
	var ee *externalsource.Error
	if errors.As(err, &ee) && ee != nil {
		code := normalizeExternalCode(ee.Code)
		details := map[string]any{}
		diagDetails := map[string]any{}
		if ee.SourceID != "" {
			ref := sourceRef{Kind: "external", ID: ee.SourceID}
			details["source"] = ref
			diagDetails["source"] = ref
		}
		if ee.Diagnostic != "" {
			details["diagnostic"] = ee.Diagnostic
			diagDetails["diagnostic"] = ee.Diagnostic
		}
		stage := normalizeExternalStage(ee.Stage)
		nd := errs.NewErrorDiagnostic(code, stage, externalErrorMessage(code))
		if ee.SourceID != "" {
			nd = nd.WithSubject("source:" + ee.SourceID)
		}
		if len(diagDetails) > 0 {
			nd = nd.WithDetails(diagDetails)
		}
		details["diagnostics"] = []errs.Diagnostic{*nd}
		return newFailure(code, externalErrorMessage(code), externalErrorHint(code), details, errs.ExitForCode(code))
	}
	var mcInvalid *manifestcatalog.InvalidInputError
	if errors.As(err, &mcInvalid) && mcInvalid != nil {
		code := errs.CodeUsageInvalidArgument
		message := "invalid search query or argument"
		hint := "supply valid literal search terms and package targets"
		if mcInvalid.Code() == errs.CodeUsageInvalidTarget {
			code = errs.CodeUsageInvalidTarget
			message = "invalid package target"
			hint = "supply valid bare package names without repository qualification"
		}
		details := map[string]any{}
		if mcInvalid.Field != "" {
			details["field"] = mcInvalid.Field
		}
		if mcInvalid.Index >= 0 {
			details["index"] = mcInvalid.Index
		}
		return newFailure(code, message, hint, details, errs.ExitForCode(code))
	}
	var mcNotFound *manifestcatalog.NotFoundError
	if errors.As(err, &mcNotFound) && mcNotFound != nil {
		details := map[string]any{}
		if mcNotFound.Target != "" {
			details["targets"] = []string{mcNotFound.Target}
		}
		return newFailure(errs.CodePackageNotFound, "requested package metadata was not found", "verify package names and repositories", details, errs.ExitNotFound)
	}
	var mcSource *manifestcatalog.SourceError
	if errors.As(err, &mcSource) && mcSource != nil {
		code := normalizeExternalCode(mcSource.Code())
		details := map[string]any{"source": sourceRef{Kind: "external", ID: mcSource.Source.ID}}
		return newFailure(code, externalErrorMessage(code), externalErrorHint(code), details, errs.ExitForCode(code))
	}
	var mcOffline *manifestcatalog.OfflineMetadataError
	if errors.As(err, &mcOffline) && mcOffline != nil {
		details := map[string]any{"source": sourceRef{Kind: "external", ID: mcOffline.Source.ID}}
		return newFailure(errs.CodeOfflineMetadataUnavailable, externalErrorMessage(errs.CodeOfflineMetadataUnavailable), externalErrorHint(errs.CodeOfflineMetadataUnavailable), details, errs.ExitForCode(errs.CodeOfflineMetadataUnavailable))
	}
	var mcMetadata *manifestcatalog.InvalidMetadataError
	if errors.As(err, &mcMetadata) && mcMetadata != nil {
		code := errs.CodeSourceUnavailable
		details := map[string]any{"source": sourceRef{Kind: "external", ID: mcMetadata.Source.ID}}
		return newFailure(code, externalErrorMessage(code), externalErrorHint(code), details, errs.ExitForCode(code))
	}
	return nil
}

func noConfigExternalFailure() *appFailure {
	ref := sourceRef{Kind: "external", ID: "external"}
	diag := errs.NewErrorDiagnostic("planner.source.disabled", errs.StageResolve, "external sources are disabled by --no-config")
	diag = diag.WithSubject("source:external")
	diag = diag.WithDetails(map[string]any{"source": ref})
	details := map[string]any{
		"source":      "external",
		"diagnostics": []errs.Diagnostic{*diag},
	}
	return newFailure(
		errs.CodeSourceUnavailable,
		"external source metadata lookup is disabled by --no-config",
		"run without --no-config to use configured external sources",
		details,
		errs.ExitConfig,
	)
}

func (a *App) validateExternalSource(ctx context.Context, inv *invocation, sourceID, configSHA string) (bool, error) {
	if ctx != nil {
		if err := ctx.Err(); err != nil {
			return false, err
		}
	}
	if inv == nil || !inv.p.ConfigAvailable || inv.p.SourcesRegistry == "" {
		return false, paths.ErrConfigUnavailable
	}
	store, err := sourceregistry.Open(inv.p.SourcesRegistry)
	if err != nil {
		return false, err
	}
	sources, err := store.List()
	if err != nil {
		return false, err
	}
	for _, src := range sources {
		if src.ID != sourceID {
			continue
		}
		if !src.Enabled {
			return false, nil
		}
		converted, err := a.externalSourceFromRegistry(inv, src)
		if err != nil {
			return false, err
		}
		fp, err := externalsource.ConfigFingerprint(converted)
		if err != nil {
			return false, err
		}
		return fp == configSHA, nil
	}
	return false, nil
}

func (a *App) externalSourceFromRegistry(inv *invocation, src sourceregistry.Source) (externalsource.Source, error) {
	statePath, err := inv.p.SourceStatePath(src.ID)
	if err != nil {
		return externalsource.Source{}, err
	}
	keyringDir, err := inv.p.SourceKeyringDir(src.ID)
	if err != nil {
		return externalsource.Source{}, err
	}
	return externalsource.Source{
		ID:             src.ID,
		Location:       src.Location,
		Fingerprints:   append([]string(nil), src.Fingerprints...),
		AllowedOrigins: append([]string(nil), src.AllowedOrigins...),
		Limits: external.Limits{
			ManifestBytes:   src.Limits.ManifestBytes,
			SignatureBytes:  src.Limits.SignatureBytes,
			MaxPackages:     src.Limits.MaxPackages,
			MaxPackageBytes: src.Limits.MaxPackageBytes,
		},
		StatePath:  statePath,
		KeyringDir: keyringDir,
	}, nil
}

func (a *App) newExternalLoader(inv *invocation) (externalsource.Loader, error) {
	if a.deps.ExternalServices == nil {
		return nil, &externalsource.Error{
			Code:    externalsource.CodeSourceUnavailable,
			Message: "external source metadata service is not configured",
		}
	}
	validate := func(ctx context.Context, sourceID, configSHA string) (bool, error) {
		return a.validateExternalSource(ctx, inv, sourceID, configSHA)
	}
	loader, err := a.deps.ExternalServices(inv.p, inv.effectiveOffline(), a.now, validate)
	if err != nil {
		return nil, err
	}
	if loader == nil {
		return nil, &externalsource.Error{
			Code:    externalsource.CodeSourceUnavailable,
			Message: "external source metadata service is unavailable",
		}
	}
	return loader, nil
}

type externalCatalogLoader struct {
	app     *App
	inv     *invocation
	loader  externalsource.Loader
	regByID map[string]sourceregistry.Source
	offline bool
}

func (l *externalCatalogLoader) Load(ctx context.Context, req manifestcatalog.LoadRequest) (*manifestcatalog.LoadedSource, error) {
	if l == nil || l.loader == nil || l.app == nil || l.inv == nil {
		return nil, wrapExternalLoadError(&externalsource.Error{Code: externalsource.CodeSourceUnavailable, Message: "external source loader is unavailable"})
	}
	reg, ok := l.regByID[req.Source.ID]
	if !ok {
		return nil, wrapExternalLoadError(&manifestcatalog.SourceError{
			Source:   manifestcatalog.SourceRef{Kind: manifestcatalog.SourceKindExternal, ID: req.Source.ID},
			CodeName: externalsource.CodeSourceUnavailable,
		})
	}
	src, err := l.app.externalSourceFromRegistry(l.inv, reg)
	if err != nil {
		return nil, wrapExternalLoadError(err)
	}
	snap, err := l.loader.Load(ctx, externalsource.Request{
		Source:                 src,
		Offline:                l.offline,
		AllowTransportFallback: true,
	})
	if err != nil {
		return nil, wrapExternalLoadError(err)
	}
	return externalsource.ToLoadedSource(snap), nil
}

func (a *App) loadExternalCatalog(ctx context.Context, inv *invocation) (*externalCatalogResult, *appFailure) {
	store, storeFail := a.sourceStore(inv)
	if storeFail != nil {
		return nil, storeFail
	}
	registrySources, err := store.List()
	if err != nil {
		return nil, mapError(err)
	}
	catSources := make([]manifestcatalog.Source, 0, len(registrySources))
	regByID := make(map[string]sourceregistry.Source, len(registrySources))
	enabled := 0
	for _, src := range registrySources {
		catSources = append(catSources, manifestcatalog.Source{
			ID:               src.ID,
			Location:         src.Location,
			Enabled:          src.Enabled,
			StalenessSeconds: src.Limits.StalenessSeconds,
		})
		regByID[src.ID] = src
		if src.Enabled {
			enabled++
		}
	}

	var loader externalsource.Loader
	var loaderErr error
	if enabled > 0 {
		loader, loaderErr = a.newExternalLoader(inv)
	}

	var mcLoader manifestcatalog.Loader
	switch {
	case enabled == 0:
		mcLoader = manifestcatalog.LoaderFunc(func(context.Context, manifestcatalog.LoadRequest) (*manifestcatalog.LoadedSource, error) {
			return nil, wrapExternalLoadError(&externalsource.Error{Code: externalsource.CodeSourceUnavailable, Message: "no enabled external sources"})
		})
	case loaderErr != nil:
		err := loaderErr
		mcLoader = manifestcatalog.LoaderFunc(func(context.Context, manifestcatalog.LoadRequest) (*manifestcatalog.LoadedSource, error) {
			return nil, wrapExternalLoadError(err)
		})
	default:
		mcLoader = &externalCatalogLoader{
			app:     a,
			inv:     inv,
			loader:  loader,
			regByID: regByID,
			offline: inv.effectiveOffline(),
		}
	}

	cat, err := manifestcatalog.NewCatalog(ctx, catSources, mcLoader, manifestcatalog.Options{
		Offline: inv.effectiveOffline(),
		Now:     a.now,
	})
	if err != nil {
		return nil, mapError(err)
	}
	return &externalCatalogResult{catalog: cat}, nil
}

func freshnessFromCatalog(in manifestcatalog.DataFreshness) dataFreshness {
	out := dataFreshness{
		Source:   mapSourceRef(in.Source.Kind, in.Source.ID),
		Offline:  in.Offline,
		Stale:    in.Stale,
		Revision: in.Revision,
	}
	if in.FetchedAt != nil {
		v := *in.FetchedAt
		out.FetchedAt = &v
	}
	if in.AgeSeconds != nil {
		v := *in.AgeSeconds
		out.AgeSeconds = &v
	}
	return out
}

func freshnessSliceFromCatalog(in []manifestcatalog.DataFreshness) []dataFreshness {
	out := make([]dataFreshness, 0, len(in))
	for _, f := range in {
		out = append(out, freshnessFromCatalog(f))
	}
	return out
}

type installedLookup struct {
	loaded   bool
	packages map[string]string
	fail     *appFailure
}

func (a *App) installedPackages(ctx context.Context, inv *invocation, root string, cache *installedLookup) (map[string]string, *appFailure) {
	if cache == nil {
		cache = &installedLookup{}
	}
	if cache.loaded {
		return cache.packages, cache.fail
	}
	cache.loaded = true
	var packages map[string]string
	if a.deps.InstalledPackages != nil {
		got, err := a.deps.InstalledPackages(ctx, root)
		if err != nil {
			cache.fail = mapError(err)
			return nil, cache.fail
		}
		packages = got
	} else {
		svc, fail := a.officialService(inv, root)
		if fail != nil {
			cache.fail = fail
			return nil, fail
		}
		data, err := svc.List(ctx)
		if err != nil {
			cache.fail = mapError(err)
			return nil, cache.fail
		}
		packages = make(map[string]string, len(data.Items))
		for _, item := range data.Items {
			packages[item.Name] = item.Version
		}
	}
	if packages == nil {
		packages = map[string]string{}
	}
	cache.packages = packages
	return packages, nil
}

func infoItemsFromCatalog(in []manifestcatalog.InfoItem) []infoItem {
	out := make([]infoItem, 0, len(in))
	for _, it := range in {
		out = append(out, infoItem{
			Name:             it.Name,
			Version:          it.Version,
			Arch:             it.Arch,
			Description:      it.Description,
			Source:           mapSourceRef(it.Source.Kind, it.Source.ID),
			Installed:        it.Installed,
			InstalledVersion: it.InstalledVersion,
		})
	}
	return out
}

func (a *App) infoExternal(ctx context.Context, inv *invocation, targets []string, root string) outcome {
	result, loadFail := a.loadExternalCatalog(ctx, inv)
	if loadFail != nil {
		return outcome{fail: loadFail}
	}
	diags := result.catalog.Diagnostics()
	if len(diags) > 0 {
		return outcome{fail: externalFailureFromDiagnostics(diags)}
	}
	// Resolve all targets before querying installed state so a missing target
	// reports package.not_found with no partial result or unnecessary host I/O.
	if _, err := result.catalog.Info(targets, nil); err != nil {
		return outcome{fail: mapError(err)}
	}
	cache := &installedLookup{}
	installed, instFail := a.installedPackages(ctx, inv, root, cache)
	if instFail != nil {
		return outcome{fail: instFail}
	}
	res, err := result.catalog.Info(targets, installed)
	if err != nil {
		return outcome{fail: mapError(err)}
	}
	return infoOutcome(infoItemsFromCatalog(res.Items), freshnessSliceFromCatalog(res.Freshness), nil)
}

// externalSearchContribution loads the external catalog and returns its search
// items/freshness. In explicit mode any source problem fails the whole command.
// In auto mode failed sources become warnings and successful sources still
// contribute candidates.
func (a *App) externalSearchContribution(ctx context.Context, inv *invocation, terms []string, explicit string, warnings *[]jsonout.Warning) (items []searchItem, freshness []dataFreshness, fail *appFailure) {
	result, loadFail := a.loadExternalCatalog(ctx, inv)
	if loadFail != nil {
		return nil, nil, loadFail
	}
	diags := result.catalog.Diagnostics()
	if len(diags) > 0 {
		if explicit == "external" {
			return nil, nil, externalFailureFromDiagnostics(diags)
		}
		if warnings != nil {
			*warnings = append(*warnings, externalWarningsFromDiagnostics(diags)...)
		}
	}
	res, err := result.catalog.Search(terms)
	if err != nil {
		return nil, nil, mapError(err)
	}
	items = make([]searchItem, 0, len(res.Items))
	for _, it := range res.Items {
		items = append(items, searchItem{
			Name:        it.Name,
			Version:     it.Version,
			Arch:        it.Arch,
			Description: it.Description,
			Source:      mapSourceRef(it.Source.Kind, it.Source.ID),
		})
	}
	return items, freshnessSliceFromCatalog(res.Freshness), nil
}
