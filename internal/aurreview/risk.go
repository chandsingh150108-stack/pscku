package aurreview

import (
	"fmt"
	"sort"
	"strings"
	"unicode/utf8"

	"pscku/internal/aurbuild"
)

// RiskSeverity classifies a review risk finding.
type RiskSeverity string

const (
	// RiskSeverityHigh marks behavior with direct code-execution or integrity impact.
	RiskSeverityHigh RiskSeverity = "high"
	// RiskSeverityMedium marks behavior requiring additional review attention.
	RiskSeverityMedium RiskSeverity = "medium"
	// RiskSeverityLow marks informational anomalies.
	RiskSeverityLow RiskSeverity = "low"
)

// Risk finding codes.
const (
	RiskCodeInstallFile          = "file.install"
	RiskCodeHook                 = "file.hook"
	RiskCodePatch                = "file.patch"
	RiskCodeExecutable           = "file.executable"
	RiskCodeShebang              = "file.shebang"
	RiskCodeSkipChecksum         = "srcinfo.skip_checksum"
	RiskCodeWeakChecksum         = "srcinfo.weak_checksum"
	RiskCodeChecksumCount        = "srcinfo.checksum_count_mismatch"
	RiskCodeVCSSource            = "srcinfo.vcs_source"
	RiskCodeLocalSource          = "srcinfo.local_source"
	RiskCodeValidPGPKeys         = "srcinfo.validpgpkeys"
	RiskCodeInstallField         = "srcinfo.install_field"
	RiskCodeChangelogField       = "srcinfo.changelog_field"
	RiskCodeUnknownKey           = "srcinfo.unknown_key"
	maxRiskMessageSourceRunesLen = 160
)

// RiskFinding is one deterministic, non-resolving review risk highlight.
type RiskFinding struct {
	Code     string
	Severity RiskSeverity
	Path     string
	Line     int
	Message  string
}

// RiskInput is the complete pure input for risk highlighting.
type RiskInput struct {
	Files    []File
	Contents map[string][]byte
	SRCINFO  *aurbuild.SRCINFO
	Facts    aurbuild.RiskFacts
}

func riskFactsZero(f aurbuild.RiskFacts) bool {
	return len(f.Sources) == 0 &&
		len(f.ValidPGPKeys) == 0 &&
		len(f.InstallScripts) == 0 &&
		len(f.Changelog) == 0 &&
		len(f.Checksums) == 0 &&
		len(f.UnknownKeys) == 0
}

// HighlightRisks produces deterministic, sorted risk findings for files,
// contents, and SRCINFO facts. Messages never include raw URL credentials,
// query strings, or fragments. No shell, network, or filesystem access occurs.
func HighlightRisks(input RiskInput) []RiskFinding {
	facts := input.Facts
	if input.SRCINFO != nil && riskFactsZero(facts) {
		facts = aurbuild.RiskFactsFromSRCINFO(input.SRCINFO)
	}

	findings := make([]RiskFinding, 0)
	seen := make(map[RiskFinding]struct{})
	add := func(f RiskFinding) {
		if _, ok := seen[f]; ok {
			return
		}
		seen[f] = struct{}{}
		findings = append(findings, f)
	}

	files := append([]File(nil), input.Files...)
	sort.SliceStable(files, func(i, j int) bool {
		if files[i].Path != files[j].Path {
			return files[i].Path < files[j].Path
		}
		if files[i].Mode != files[j].Mode {
			return files[i].Mode < files[j].Mode
		}
		return files[i].SHA256 < files[j].SHA256
	})

	for _, file := range files {
		base := file.Path
		if slash := strings.LastIndexByte(base, '/'); slash >= 0 {
			base = base[slash+1:]
		}
		lowerBase := strings.ToLower(base)
		if strings.HasSuffix(lowerBase, ".install") {
			add(RiskFinding{
				Code:     RiskCodeInstallFile,
				Severity: RiskSeverityHigh,
				Path:     file.Path,
				Message:  "PKGBUILD install script present (runs package-manager hook code)",
			})
		}
		if strings.HasSuffix(lowerBase, ".hook") || pathHasDirSegment(file.Path, "hooks") {
			add(RiskFinding{
				Code:     RiskCodeHook,
				Severity: RiskSeverityHigh,
				Path:     file.Path,
				Message:  "ALPM hook file or hooks/ entry present (can execute commands)",
			})
		}
		if pathHasDirSegment(file.Path, "patches") && (strings.HasSuffix(lowerBase, ".diff") || strings.HasSuffix(lowerBase, ".patch")) {
			add(RiskFinding{
				Code:     RiskCodePatch,
				Severity: RiskSeverityMedium,
				Path:     file.Path,
				Message:  "source patch under patches/ requires review",
			})
		}
		content := input.Contents[file.Path]
		hasShebang := len(content) >= 2 && content[0] == '#' && content[1] == '!'
		if file.Mode == ModeExecutable {
			message := "executable file (mode 100755)"
			if hasShebang {
				message += " with shebang"
			}
			add(RiskFinding{
				Code:     RiskCodeExecutable,
				Severity: RiskSeverityMedium,
				Path:     file.Path,
				Message:  message,
			})
		} else if hasShebang {
			add(RiskFinding{
				Code:     RiskCodeShebang,
				Severity: RiskSeverityMedium,
				Path:     file.Path,
				Message:  "file starts with a shebang script header",
			})
		}
	}

	const srcinfoPath = ".SRCINFO"

	// Install and changelog SRCINFO fields.
	for _, field := range facts.InstallScripts {
		add(RiskFinding{
			Code:     RiskCodeInstallField,
			Severity: RiskSeverityMedium,
			Path:     srcinfoPath,
			Message: fmt.Sprintf("SRCINFO install field for package %s references %s",
				boundRiskLabel(field.Package), boundRedactedValue(field.Value)),
		})
	}
	for _, field := range facts.Changelog {
		add(RiskFinding{
			Code:     RiskCodeChangelogField,
			Severity: RiskSeverityMedium,
			Path:     srcinfoPath,
			Message: fmt.Sprintf("SRCINFO changelog field for package %s references %s",
				boundRiskLabel(field.Package), boundRedactedValue(field.Value)),
		})
	}
	for _, field := range facts.ValidPGPKeys {
		add(RiskFinding{
			Code:     RiskCodeValidPGPKeys,
			Severity: RiskSeverityMedium,
			Path:     srcinfoPath,
			Message: fmt.Sprintf("SRCINFO validpgpkeys for package %s trusts key %s",
				boundRiskLabel(field.Package), boundRiskLabel(field.Value)),
		})
	}

	// Source counts per declaring package and exact source key for mismatch checks.
	sourceKeyCounts := make(map[string]map[string]int)
	for _, source := range facts.Sources {
		if sourceKeyCounts[source.Package] == nil {
			sourceKeyCounts[source.Package] = make(map[string]int)
		}
		sourceKeyCounts[source.Package][source.Key]++
	}
	sourceTotalCounts := make(map[string]int)
	for packageName, keys := range sourceKeyCounts {
		total := 0
		for _, count := range keys {
			total += count
		}
		sourceTotalCounts[packageName] = total
	}

	// Checksums: SKIP sentinel, weak algorithms, and count mismatches when source
	// counts are determinable.
	for _, checksum := range facts.Checksums {
		if checksumHasSkip(checksum.Values) {
			add(RiskFinding{
				Code:     RiskCodeSkipChecksum,
				Severity: RiskSeverityHigh,
				Path:     srcinfoPath,
				Message: fmt.Sprintf("SKIP checksum in %s for package %s",
					boundRiskLabel(checksum.Key), boundRiskLabel(checksum.Package)),
			})
		}
		switch strings.ToLower(checksum.Algorithm) {
		case "md5", "sha1", "sha224":
			add(RiskFinding{
				Code:     RiskCodeWeakChecksum,
				Severity: RiskSeverityHigh,
				Path:     srcinfoPath,
				Message: fmt.Sprintf("weak checksum algorithm %s declared in %s for package %s",
					boundRiskLabel(strings.ToLower(checksum.Algorithm)),
					boundRiskLabel(checksum.Key), boundRiskLabel(checksum.Package)),
			})
		}
		expected, determinable := expectedSourceCount(checksum, sourceKeyCounts, sourceTotalCounts)
		if determinable && expected != len(checksum.Values) {
			add(RiskFinding{
				Code:     RiskCodeChecksumCount,
				Severity: RiskSeverityMedium,
				Path:     srcinfoPath,
				Message: fmt.Sprintf("checksum count mismatch in %s for package %s: %d values for %d sources",
					boundRiskLabel(checksum.Key), boundRiskLabel(checksum.Package),
					len(checksum.Values), expected),
			})
		}
	}

	// Source classification and redacted descriptions.
	for _, source := range facts.Sources {
		class := aurbuild.ClassifySource(source.Value)
		switch class.Kind {
		case aurbuild.SourceKindVCS:
			add(RiskFinding{
				Code:     RiskCodeVCSSource,
				Severity: RiskSeverityMedium,
				Path:     srcinfoPath,
				Message: fmt.Sprintf("VCS source for package %s: %s",
					boundRiskLabel(source.Package), boundRedactedValue(source.Value)),
			})
		case aurbuild.SourceKindLocal:
			add(RiskFinding{
				Code:     RiskCodeLocalSource,
				Severity: RiskSeverityHigh,
				Path:     srcinfoPath,
				Message: fmt.Sprintf("local or filesystem source for package %s: %s",
					boundRiskLabel(source.Package), boundRedactedValue(source.Value)),
			})
		}
	}

	for _, key := range facts.UnknownKeys {
		add(RiskFinding{
			Code:     RiskCodeUnknownKey,
			Severity: RiskSeverityLow,
			Path:     srcinfoPath,
			Message:  "unrecognized SRCINFO key: " + boundRiskLabel(key),
		})
	}

	sort.SliceStable(findings, func(i, j int) bool {
		return compareRiskFindings(findings[i], findings[j]) < 0
	})
	return findings
}

func pathHasDirSegment(path, segment string) bool {
	for _, part := range strings.Split(path, "/") {
		if part == segment {
			return true
		}
	}
	return false
}

func checksumHasSkip(values []string) bool {
	for _, value := range values {
		if value == "SKIP" {
			return true
		}
	}
	return false
}

func expectedSourceCount(
	checksum aurbuild.ChecksumField,
	byKey map[string]map[string]int,
	totals map[string]int,
) (int, bool) {
	keys := byKey[checksum.Package]
	if len(keys) == 0 {
		return 0, false
	}
	if checksum.Architecture == "" {
		count, ok := keys["source"]
		if !ok {
			return 0, false
		}
		return count, true
	}
	archKey := "source_" + checksum.Architecture
	archCount, hasArch := keys[archKey]
	baseCount := keys["source"]
	if !hasArch && baseCount == 0 {
		return 0, false
	}
	return baseCount + archCount, true
}

// redactSource returns a URL/source representation without userinfo, query, or
// fragment. For local no-scheme entries it returns only the query/fragment-free
// path. It never resolves or contacts the source.
func redactSource(raw string) string {
	class := aurbuild.ClassifySource(raw)
	switch {
	case class.Scheme != "" && class.Host != "":
		return class.Scheme + "://" + class.Host + class.Path
	case class.Scheme != "" && class.HasUser:
		return class.Scheme + "://<redacted>" + class.Path
	case class.Scheme != "" && class.Path != "":
		return class.Scheme + ":" + class.Path
	case class.Scheme != "":
		return class.Scheme + ":"
	default:
		return class.Path
	}
}

func boundRedactedValue(value string) string {
	return boundRiskLabel(value)
}

func boundRiskLabel(s string) string {
	s = escapeSingleLine(redactSource(s))
	if utf8.RuneCountInString(s) <= maxRiskMessageSourceRunesLen {
		return s
	}
	cut := 0
	for i := range s {
		if cut == maxRiskMessageSourceRunesLen {
			return s[:i] + "..."
		}
		cut++
	}
	return s
}
