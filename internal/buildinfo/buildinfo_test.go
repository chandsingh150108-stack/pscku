package buildinfo

import (
	"encoding/json"
	"runtime"
	"strings"
	"testing"
)

// setBuildVars overrides the link-time variables for the duration of a test
// and restores their prior values afterwards.
func setBuildVars(t *testing.T, version, commit, date, goVersion string) {
	t.Helper()
	oldVersion, oldCommit, oldDate, oldGoVersion := Version, Commit, Date, GoVersion
	t.Cleanup(func() {
		Version, Commit, Date, GoVersion = oldVersion, oldCommit, oldDate, oldGoVersion
	})
	Version, Commit, Date, GoVersion = version, commit, date, goVersion
}

func expectedGoVersion() string {
	if v := normalizeIfSet(runtime.Version()); v != "" {
		return v
	}
	return Unknown
}

func TestDefaults(t *testing.T) {
	if Version != "0.4.0" {
		t.Fatalf("default Version = %q, want %q", Version, "0.4.0")
	}
	if Commit != "" {
		t.Errorf("default Commit = %q, want empty", Commit)
	}
	if Date != "" {
		t.Errorf("default Date = %q, want empty", Date)
	}
	if GoVersion != "" {
		t.Errorf("default GoVersion = %q, want empty", GoVersion)
	}

	info := Info()
	if info.Name != Name {
		t.Errorf("Info().Name = %q, want %q", info.Name, Name)
	}
	if info.Version != "0.4.0" {
		t.Errorf("Info().Version = %q, want %q", info.Version, "0.4.0")
	}
	if info.Commit != Unknown {
		t.Errorf("Info().Commit = %q, want %q", info.Commit, Unknown)
	}
	if info.Date != Unknown {
		t.Errorf("Info().Date = %q, want %q", info.Date, Unknown)
	}
	if want := expectedGoVersion(); info.GoVersion != want {
		t.Errorf("Info().GoVersion = %q, want %q", info.GoVersion, want)
	}

	if got := VersionString(); got != "0.4.0" {
		t.Errorf("VersionString() = %q, want %q", got, "0.4.0")
	}
	if got, want := Text(), "pscku 0.4.0"; got != want {
		t.Errorf("Text() = %q, want %q", got, want)
	}
	if strings.ContainsAny(Text(), "\r\n") {
		t.Errorf("Text() contains a line break: %q", Text())
	}

	gotData := Data()
	wantData := VersionData{Name: "pscku", Version: "0.4.0"}
	if gotData != wantData {
		t.Errorf("Data() = %#v, want %#v", gotData, wantData)
	}
}

func TestInjectedValues(t *testing.T) {
	setBuildVars(t, "1.2.3", "abc123", "2026-01-02T03:04:05Z", "go1.23.0")

	info := Info()
	want := BuildInfo{
		Name:      "pscku",
		Version:   "1.2.3",
		Commit:    "abc123",
		Date:      "2026-01-02T03:04:05Z",
		GoVersion: "go1.23.0",
	}
	if info != want {
		t.Errorf("Info() = %#v, want %#v", info, want)
	}
	if got := VersionString(); got != "1.2.3" {
		t.Errorf("VersionString() = %q, want %q", got, "1.2.3")
	}
	if got := info.VersionString(); got != "1.2.3" {
		t.Errorf("Info().VersionString() = %q, want %q", got, "1.2.3")
	}

	wantText := "pscku 1.2.3 (commit abc123, built 2026-01-02T03:04:05Z)"
	if got := Text(); got != wantText {
		t.Errorf("Text() = %q, want %q", got, wantText)
	}
	if got := info.Text(); got != wantText {
		t.Errorf("Info().Text() = %q, want %q", got, wantText)
	}
}

func TestOptionalMetadataRendering(t *testing.T) {
	tests := []struct {
		name    string
		commit  string
		date    string
		want    string
		comment string
	}{
		{
			name:   "neither",
			commit: "",
			date:   "",
			want:   "pscku 1.2.3",
		},
		{
			name:   "commit only",
			commit: "deadbeef",
			date:   "",
			want:   "pscku 1.2.3 (commit deadbeef)",
		},
		{
			name:   "date only",
			commit: "",
			date:   "2026-01-02T03:04:05Z",
			want:   "pscku 1.2.3 (built 2026-01-02T03:04:05Z)",
		},
		{
			name:   "commit and date",
			commit: "deadbeef",
			date:   "2026-01-02T03:04:05Z",
			want:   "pscku 1.2.3 (commit deadbeef, built 2026-01-02T03:04:05Z)",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			setBuildVars(t, "1.2.3", tt.commit, tt.date, "go1.23.0")
			if got := Text(); got != tt.want {
				t.Errorf("Text() = %q, want %q", got, tt.want)
			}
			if got := Info().Text(); got != tt.want {
				t.Errorf("Info().Text() = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestUnknownPlaceholders(t *testing.T) {
	setBuildVars(t, " \t ", "\n", "   ", "")

	info := Info()
	if info.Name != "pscku" {
		t.Errorf("Info().Name = %q, want %q", info.Name, "pscku")
	}
	if info.Version != Unknown {
		t.Errorf("Info().Version = %q, want %q", info.Version, Unknown)
	}
	if info.Commit != Unknown {
		t.Errorf("Info().Commit = %q, want %q", info.Commit, Unknown)
	}
	if info.Date != Unknown {
		t.Errorf("Info().Date = %q, want %q", info.Date, Unknown)
	}
	if want := expectedGoVersion(); info.GoVersion != want {
		t.Errorf("Info().GoVersion = %q, want %q", info.GoVersion, want)
	}

	if got := VersionString(); got != Unknown {
		t.Errorf("VersionString() = %q, want %q", got, Unknown)
	}
	if got, want := Text(), "pscku unknown"; got != want {
		t.Errorf("Text() = %q, want %q", got, want)
	}
	if got, want := Data(), (VersionData{Name: "pscku", Version: Unknown}); got != want {
		t.Errorf("Data() = %#v, want %#v", got, want)
	}
}

func TestWhitespaceNormalization(t *testing.T) {
	setBuildVars(t, " 1.2.3 ", "abc\n123", "2026-01-02\t03:04:05Z", " go1.24.0 ")

	info := Info()
	if info.Version != "1.2.3" {
		t.Errorf("Info().Version = %q, want %q", info.Version, "1.2.3")
	}
	if info.Commit != "abc 123" {
		t.Errorf("Info().Commit = %q, want %q", info.Commit, "abc 123")
	}
	if info.Date != "2026-01-02 03:04:05Z" {
		t.Errorf("Info().Date = %q, want %q", info.Date, "2026-01-02 03:04:05Z")
	}
	if info.GoVersion != "go1.24.0" {
		t.Errorf("Info().GoVersion = %q, want %q", info.GoVersion, "go1.24.0")
	}

	wantText := "pscku 1.2.3 (commit abc 123, built 2026-01-02 03:04:05Z)"
	if got := Text(); got != wantText {
		t.Errorf("Text() = %q, want %q", got, wantText)
	}
	if strings.ContainsAny(Text(), "\r\n") {
		t.Errorf("Text() contains a line break: %q", Text())
	}
}

func TestJSONDataShapeAndDeterminism(t *testing.T) {
	setBuildVars(t, "1.2.3", "abc123", "2026-01-02T03:04:05Z", "go1.23.0")

	const wantJSON = `{"name":"pscku","version":"1.2.3"}`
	info := Info()
	for i := 0; i < 10; i++ {
		got, err := json.Marshal(Data())
		if err != nil {
			t.Fatalf("json.Marshal(Data()) error: %v", err)
		}
		if string(got) != wantJSON {
			t.Fatalf("json.Marshal(Data()) = %s, want %s", got, wantJSON)
		}

		gotInfo, err := json.Marshal(info)
		if err != nil {
			t.Fatalf("json.Marshal(Info()) error: %v", err)
		}
		if string(gotInfo) != wantJSON {
			t.Fatalf("json.Marshal(Info()) = %s, want %s", gotInfo, wantJSON)
		}

		gotMethod, err := json.Marshal(info.Data())
		if err != nil {
			t.Fatalf("json.Marshal(Info().Data()) error: %v", err)
		}
		if string(gotMethod) != wantJSON {
			t.Fatalf("json.Marshal(Info().Data()) = %s, want %s", gotMethod, wantJSON)
		}

		if gotText := Text(); gotText != info.Text() {
			t.Fatalf("Text() = %q, differs from Info().Text() = %q", gotText, info.Text())
		}
	}
}

func TestZeroValueMethods(t *testing.T) {
	var info BuildInfo
	if got, want := info.VersionString(), Unknown; got != want {
		t.Errorf("BuildInfo{}.VersionString() = %q, want %q", got, want)
	}
	if got, want := info.Text(), "unknown unknown"; got != want {
		t.Errorf("BuildInfo{}.Text() = %q, want %q", got, want)
	}
	if got, want := info.Data(), (VersionData{Name: Unknown, Version: Unknown}); got != want {
		t.Errorf("BuildInfo{}.Data() = %#v, want %#v", got, want)
	}
}
