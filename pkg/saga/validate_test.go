package saga

import (
	"cmp"
	"slices"
	"strings"
	"testing"

	"github.com/draugr-dev/draugr/pkg/sarif"
)

func TestValidateErrors(t *testing.T) {
	cases := []struct {
		name string
		yaml string
		want string
	}{
		{
			name: "component without name",
			yaml: "release:\n  version: '1'\ncomponents:\n  - repositories:\n     - url: u\n",
			want: "name is required",
		},
		{
			name: "duplicate component",
			yaml: "release:\n  version: '1'\ncomponents:\n  - name: a\n  - name: a\n",
			want: "duplicate component name",
		},
		{
			name: "repository missing url",
			yaml: "release:\n  version: '1'\ncomponents:\n  - name: a\n    repositories:\n     - revision: r\n",
			want: "repositories[0].url is required",
		},
		{
			name: "image missing ref",
			yaml: "release:\n  version: '1'\ncomponents:\n  - name: a\n    images:\n     - {}\n",
			want: "images[0].image is required",
		},
		{
			name: "host missing url",
			yaml: "release:\n  version: '1'\ncomponents:\n  - name: a\n    hosts:\n     - name: h\n",
			want: "hosts[0].url is required",
		},
		{
			name: "malformed image digest",
			yaml: "release:\n  version: '1'\ncomponents:\n  - name: a\n    images:\n     - image: repo/x:1\n       digest: notadigest\n",
			want: "images[0].digest \"notadigest\" must be of the form algorithm:hex",
		},
		{
			name: "invalid exposure",
			yaml: "release:\n  version: '1'\ncomponents:\n  - name: a\n    exposure: web\n",
			want: "invalid exposure \"web\"",
		},
		{
			name: "invalid criticality",
			yaml: "release:\n  version: '1'\ncomponents:\n  - name: a\n    criticality: bc9\n",
			want: "invalid criticality \"bc9\"",
		},
		{
			name: "invalid upgrade policy",
			yaml: "release:\n  version: '1'\nconfig:\n  fixes:\n    upgrade: minors\ncomponents:\n  - name: a\n",
			want: "config.fixes.upgrade \"minors\" is not patch, minor or major",
		},
		{
			name: "invalid component upgrade policy",
			yaml: "release:\n  version: '1'\ncomponents:\n  - name: a\n    fixes:\n      upgrade: semver\n",
			want: "fixes.upgrade \"semver\" is not patch, minor or major",
		},
		{
			name: "invalid ships",
			yaml: "release:\n  version: '1'\ncomponents:\n  - name: a\n    ships: archives\n    images:\n     - image: repo/x:1\n",
			want: "ships \"archives\" is not images",
		},
		{
			name: "ships images with no images",
			yaml: "release:\n  version: '1'\ncomponents:\n  - name: a\n    ships: images\n",
			want: "ships: images needs at least one entry under images; declare the images, or remove ships",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := Load([]byte(tc.yaml))
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("err = %v, want contains %q", err, tc.want)
			}
		})
	}
}

func TestValidateAcceptsValidClassification(t *testing.T) {
	yaml := "release:\n  version: '1'\ncomponents:\n  - name: a\n    exposure: public\n    criticality: critical\n"
	m, err := Load([]byte(yaml))
	if err != nil {
		t.Fatalf("valid classification should load, got %v", err)
	}
	if m.Components[0].Exposure != ExposurePublic || m.Components[0].Criticality != CriticalityCritical {
		t.Fatalf("classification not parsed: %+v", m.Components[0])
	}
}

func TestValidateAcceptsImageDigest(t *testing.T) {
	yaml := "release:\n  version: '1'\ncomponents:\n  - name: a\n    images:\n     - image: repo/x:1\n       digest: sha256:9b2a4c\n"
	m, err := Load([]byte(yaml))
	if err != nil {
		t.Fatalf("valid digest should load, got %v", err)
	}
	if got := m.Components[0].Images[0].Digest; got != "sha256:9b2a4c" {
		t.Fatalf("digest not parsed, got %q", got)
	}
}

func TestClassificationOptional(t *testing.T) {
	// A component with no exposure/criticality is valid (unclassified).
	m, err := Load([]byte("release:\n  version: '1'\ncomponents:\n  - name: a\n"))
	if err != nil {
		t.Fatal(err)
	}
	if m.Components[0].Exposure != "" || m.Components[0].Criticality != "" {
		t.Fatalf("unset classification should be empty, got %+v", m.Components[0])
	}
}

func TestExposureCriticalityValid(t *testing.T) {
	for _, e := range Exposures {
		if !e.Valid() {
			t.Errorf("%q should be valid", e)
		}
	}
	for _, c := range Criticalities {
		if !c.Valid() {
			t.Errorf("%q should be valid", c)
		}
	}
	if Exposure("").Valid() || Exposure("re5").Valid() {
		t.Error("empty/unknown exposure should be invalid")
	}
	if Criticality("").Valid() || Criticality("bc0").Valid() {
		t.Error("empty/unknown criticality should be invalid")
	}
}

func TestValidateReportsAndPublishers(t *testing.T) {
	yaml := "release:\n  version: '1'\nconfig:\n  publishers:\n    - kind: file\n      dir: ./out\n      reports:\n        - format: sarif\n        - format: markdown\n"
	m, err := Load([]byte(yaml))
	if err != nil {
		t.Fatalf("valid publishers should load, got %v", err)
	}
	if got := m.Config.Publishers[0].Reports; len(got) != 2 || got[0].Format != "sarif" {
		t.Fatalf("reports not parsed: %+v", got)
	}
	if len(m.Config.Publishers) != 1 || m.Config.Publishers[0].Kind != "file" || m.Config.Publishers[0].Dir != "./out" {
		t.Fatalf("publishers not parsed: %+v", m.Config.Publishers)
	}
}

func TestValidateReportsPublishersRequireFields(t *testing.T) {
	yaml := "release:\n  version: '1'\nconfig:\n  publishers:\n    - dir: ./out\n      reports:\n        - format: ''\n"
	_, err := Load([]byte(yaml))
	if err == nil {
		t.Fatal("expected errors for empty report format and missing publisher kind")
	}
	for _, want := range []string{"config.publishers[0].reports[0].format is required", "config.publishers[0].kind is required"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error missing %q: %v", want, err)
		}
	}
}

func TestValidateAggregatesMultiple(t *testing.T) {
	// A malformed project name AND a duplicate component name => both reported.
	_, err := Load([]byte("project: Not_A_Slug\ncomponents:\n  - name: a\n  - name: a\n"))
	if err == nil {
		t.Fatal("expected errors")
	}
	msg := err.Error()
	if !strings.Contains(msg, "Not_A_Slug") || !strings.Contains(msg, "duplicate") {
		t.Fatalf("expected aggregated errors, got: %v", msg)
	}
}

func TestValidateSBOMFormat(t *testing.T) {
	base := func(f SBOMFormat) *Model {
		return &Model{
			Release: Release{Version: "1"},
			Config:  Config{SBOM: &SBOMConfig{Enabled: true, Format: f}},
		}
	}
	for _, f := range SBOMFormats {
		if err := base(f).Validate(); err != nil {
			t.Errorf("format %q should validate: %v", f, err)
		}
	}
	// Empty means "the default", which callers resolve. It must not be rejected here.
	if err := base("").Validate(); err != nil {
		t.Errorf("an unset format should validate: %v", err)
	}
	// syft-json is a real Syft format we deliberately don't offer, vendor-specific rather than an
	// interchange standard. So it has to be rejected, not quietly passed through to Syft.
	err := base("syft-json").Validate()
	if err == nil {
		t.Fatal("want an error for an unsupported format")
	}
	// Naming the alternatives is the difference between a fixable error and a search.
	for _, want := range []string{"spdx-json", "cyclonedx-json"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error should name %q: %v", want, err)
		}
	}
}

func TestSBOMConfigRoundTripsThroughLoad(t *testing.T) {
	m, err := Load([]byte("project: x\nrelease:\n  version: \"1\"\nconfig:\n  sbom:\n    enabled: true\n    format: cyclonedx-json\n"))
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if m.Config.SBOM == nil || !m.Config.SBOM.Enabled || m.Config.SBOM.Format != SBOMCycloneDXJSON {
		t.Errorf("sbom config = %+v", m.Config.SBOM)
	}
}

func TestExcludeRuleMatching(t *testing.T) {
	cases := []struct {
		name        string
		rule        ExcludeRule
		uri, ruleID string
		want        bool
	}{
		{"directory prefix", ExcludeRule{Paths: []string{"examples/"}}, "examples/a/b.yml", "any", true},
		{"directory prefix misses sibling", ExcludeRule{Paths: []string{"examples/"}}, "examplesx/b.yml", "any", false},
		{"exact path", ExcludeRule{Paths: []string{"test/fixture.go"}}, "test/fixture.go", "any", true},
		{"glob", ExcludeRule{Paths: []string{"*.md"}}, "README.md", "any", true},
		{"glob does not cross directories", ExcludeRule{Paths: []string{"*.md"}}, "docs/README.md", "any", false},
		{"rule only", ExcludeRule{Rules: []string{"private-key"}}, "anywhere.go", "private-key", true},
		{"rule only misses others", ExcludeRule{Rules: []string{"private-key"}}, "anywhere.go", "aws-key", false},
		// Both set is an AND. The alternative would silently widen "ignore this rule in the
		// fixture" into "ignore this rule everywhere", which is the dangerous reading.
		{"both must match", ExcludeRule{Paths: []string{"test/f.go"}, Rules: []string{"k"}}, "test/f.go", "k", true},
		{"both: wrong path", ExcludeRule{Paths: []string{"test/f.go"}, Rules: []string{"k"}}, "src/f.go", "k", false},
		{"both: wrong rule", ExcludeRule{Paths: []string{"test/f.go"}, Rules: []string{"k"}}, "test/f.go", "j", false},
		{"empty rule matches nothing", ExcludeRule{}, "a", "b", false},
		// An image finding has no file path. A path rule must not sweep it up by accident.
		{"no location", ExcludeRule{Paths: []string{"*"}}, "", "k", false},
	}
	for _, c := range cases {
		if got := c.rule.Matches(c.uri, c.ruleID); got != c.want {
			t.Errorf("%s: Matches(%q, %q) = %v, want %v", c.name, c.uri, c.ruleID, got, c.want)
		}
	}
}

func TestValidateExclude(t *testing.T) {
	base := func(e ExcludeRule) *Model {
		return &Model{Release: Release{Version: "1"}, Config: Config{Exclude: []ExcludeRule{e}}}
	}
	if err := base(ExcludeRule{Paths: []string{"examples/"}, Reason: "templates"}).Validate(); err != nil {
		t.Errorf("a well-formed exclusion should validate: %v", err)
	}
	// A reason is what makes an exclusion reviewable rather than an oversight.
	err := base(ExcludeRule{Paths: []string{"examples/"}}).Validate()
	if err == nil || !strings.Contains(err.Error(), "reason is required") {
		t.Errorf("want a missing-reason error, got %v", err)
	}
	if err := base(ExcludeRule{Paths: []string{"x"}, Reason: "   "}).Validate(); err == nil {
		t.Error("whitespace is not a reason")
	}
	// Neither selector would match everything.
	err = base(ExcludeRule{Reason: "because"}).Validate()
	if err == nil || !strings.Contains(err.Error(), "suppress everything") {
		t.Errorf("want a no-selector error, got %v", err)
	}
	if err := base(ExcludeRule{Paths: []string{""}, Reason: "r"}).Validate(); err == nil {
		t.Error("an empty path should be rejected")
	}
}

func TestExcludeRuleWildcards(t *testing.T) {
	// A compound license id: the package itself contains slashes, which is exactly why `*` has
	// to cross separators here.
	const lic = "license/GPL-3.0-only/github.com/somelib/thing"

	cases := []struct {
		pattern string
		ruleID  string
		want    bool
	}{
		{"license/GPL-3.0-only/*", lic, true}, // this license, any package
		{"license/*", lic, true},              // every license finding
		{lic, lic, true},                      // exact, no wildcard
		{"license/MIT/*", lic, false},         // different license
		{"license/GPL-3.0-only/github.com/somelib/thing", lic, true},
		{"*/somelib/*", lic, true},     // wildcard on both sides
		{"license/*/thing", lic, true}, // suffix anchored
		{"license/*/other", lic, false},
		// Existing exact ids keep working, no scanner emits a literal `*`.
		{"private-key", "private-key", true},
		{"private-key", "aws-key", false},
		{"CVE-2019-*", "CVE-2019-20477", true},
		{"CVE-2020-*", "CVE-2019-20477", false},
		// A bare wildcard matches anything, which is why the suppression count exists.
		{"*", "anything-at-all", true},
		// Empty pattern must not match a non-empty id.
		{"", "x", false},
	}
	for _, c := range cases {
		got := ExcludeRule{Rules: []string{c.pattern}}.Matches("any/path", c.ruleID)
		if got != c.want {
			t.Errorf("pattern %q vs %q = %v, want %v", c.pattern, c.ruleID, got, c.want)
		}
	}
}

func TestExcludeRuleWildcardDoesNotOverreach(t *testing.T) {
	// The suffix must actually be present, not merely implied by the prefix matching.
	if (ExcludeRule{Rules: []string{"license/*/GPL-3.0-only"}}).Matches("p", "license/foo/GPL-3.0-only-extra") {
		t.Error("a trailing wildcard segment must anchor at the end")
	}
	// Overlapping literal segments must consume in order.
	if !(ExcludeRule{Rules: []string{"a*b*c"}}).Matches("p", "a-b-c") {
		t.Error("multiple wildcards should match in order")
	}
	if (ExcludeRule{Rules: []string{"a*b*c"}}).Matches("p", "a-c-b") {
		t.Error("segments out of order should not match")
	}
}

func TestExcludeRulePathsStillUsePathSemantics(t *testing.T) {
	// Paths are paths: `*` stops at a separator, so `*.md` does not sweep up every markdown
	// file in the tree. Only rule ids get the cross-separator wildcard.
	if (ExcludeRule{Paths: []string{"*.md"}}).Matches("docs/README.md", "r") {
		t.Error("a path glob should not cross directory separators")
	}
	if !(ExcludeRule{Paths: []string{"*.md"}}).Matches("README.md", "r") {
		t.Error("a path glob should still match in the top level")
	}
}

func TestValidateGateControls(t *testing.T) {
	// With a failOn, because a per-control threshold refines a severity gate and needs one to
	// refine; that rule has its own test below.
	base := func(controls map[string]string) *Model {
		return &Model{Release: Release{Version: "1"},
			Config: Config{Gate: &GateConfig{FailOn: "high", Controls: controls}}}
	}
	// The bands the report prints, which is the vocabulary a threshold is written in.
	if err := base(map[string]string{"licenses": "critical", "sast": "low"}).Validate(); err != nil {
		t.Errorf("severity bands should pass: %v", err)
	}
	// The SARIF levels a gate used to take. Still accepted, because a descriptor written against
	// the older vocabulary should keep working rather than fail on the day it is next validated.
	if err := base(map[string]string{"licenses": "error", "sast": "note"}).Validate(); err != nil {
		t.Errorf("the levels a gate used to take should still pass: %v", err)
	}
	err := base(map[string]string{"licenses": "urgent"}).Validate()
	if err == nil {
		t.Fatal("want an error for a word that is neither a band nor a level")
	}
	// The message names the bands rather than every accepted spelling: the older words work, but
	// telling somebody making a fresh mistake about them teaches the wrong vocabulary.
	for _, want := range []string{"critical", "high", "medium", "low"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error should name %q: %v", want, err)
		}
	}
	if !strings.Contains(err.Error(), "licenses") {
		t.Errorf("error should name the offending control: %v", err)
	}
}

// A descriptor key that matches nothing is the quiet kind of wrong: the scan runs, reports a
// verdict, and does less than its author asked for. Both shapes below are that key.
func TestValidateRejectsUnusableControllerKeys(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name     string
		settings ControllerSettings
		want     []string
	}{
		{
			name:     "hyphenated scanner key",
			settings: ControllerSettings{"kube-bench-job": map[string]any{"enabled": true}},
			want:     []string{"camelCase", "kubeBenchJob"},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			m := &Model{
				Release: Release{Version: "1.0"},
				Config:  Config{Controls: map[string]ControllerSettings{"kubernetes": tc.settings}},
			}
			err := m.Validate()
			if err == nil {
				t.Fatal("want an error")
			}
			for _, w := range tc.want {
				if !strings.Contains(err.Error(), w) {
					t.Errorf("error should mention %q, got: %v", w, err)
				}
			}
		})
	}
}

// removedControllerKeys is empty today, so the mechanism is exercised with an entry of its own
// rather than with whatever legacy happens to be listed.
//
// It exists for the setting whose replacement is a different shape rather than a new name, the "no
// such scanner key" error can list what a control accepts, but it cannot explain that one setting
// became three blocks. Untested, an empty map is indistinguishable from a dead one, and the day it
// is needed is not the day to find out it stopped working.
func TestRemovedControllerKeysExplainTheReplacement(t *testing.T) {
	removedControllerKeys["kubernetes"] = map[string]string{
		"mode": "per-scanner blocks: `kubeBenchJob: { enabled: true }`",
	}
	t.Cleanup(func() { delete(removedControllerKeys, "kubernetes") })

	m := &Model{
		Release: Release{Version: "1.0"},
		Config: Config{Controls: map[string]ControllerSettings{
			"kubernetes": {"mode": "job"},
		}},
	}
	err := m.Validate()
	if err == nil {
		t.Fatal("a removed setting was accepted")
	}
	for _, want := range []string{"was removed", "kubeBenchJob"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error should mention %q: %v", want, err)
		}
	}
}

// The convention applies to a component's own controller block too, or half the descriptor is
// unchecked.
func TestValidateChecksComponentControllerKeys(t *testing.T) {
	t.Parallel()
	m := &Model{
		Release: Release{Version: "1.0"},
		Components: []Component{{
			Name:     "web",
			Controls: map[string]ControllerSettings{"tls": {"draugr-tls": map[string]any{"enabled": false}}},
		}},
	}
	err := m.Validate()
	if err == nil || !strings.Contains(err.Error(), "draugrTls") {
		t.Errorf("want an error naming draugrTls, got: %v", err)
	}
}

// camelCase keys are the point; they must not be flagged.
func TestValidateAcceptsCamelCaseControllerKeys(t *testing.T) {
	t.Parallel()
	m := &Model{
		Release: Release{Version: "1.0"},
		Config: Config{Controls: map[string]ControllerSettings{
			"kubernetes": {"enabled": true, "kubeBenchJob": map[string]any{"enabled": true}},
		}},
	}
	if err := m.Validate(); err != nil {
		t.Errorf("camelCase keys should validate, got: %v", err)
	}
}

func TestExploitabilityConfigRoundTripsThroughLoad(t *testing.T) {
	m, err := Load([]byte("project: x\nrelease:\n  version: \"1\"\n" +
		"config:\n  exploitability:\n    kev: cache\n    epss: auto\n" +
		"    epssThreshold: 0.1\n    maxAge: 168h\n    advisories: [npm, crates.io]\n"))
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	x := m.Config.Exploitability
	if x == nil || x.KEV != "cache" || x.EPSS != FeedSourceAuto || x.MaxAge != "168h" ||
		!slices.Equal(x.Advisories, []AdvisoryEcosystem{AdvisoryNpm, AdvisoryCrates}) {
		t.Fatalf("exploitability config = %+v", x)
	}
	if x.EPSSThreshold == nil || *x.EPSSThreshold != 0.1 {
		t.Errorf("threshold = %v, want 0.1", x.EPSSThreshold)
	}
}

func TestExploitabilityThresholdZeroIsNotAbsent(t *testing.T) {
	// Zero disables the EPSS bump while leaving KEV in force, which is a thing someone might
	// mean. It has to survive the round trip as a set value rather than as "unspecified".
	m, err := Load([]byte("project: x\nrelease:\n  version: \"1\"\n" +
		"config:\n  exploitability:\n    kev: cache\n    epssThreshold: 0\n"))
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if x := m.Config.Exploitability; x == nil || x.EPSSThreshold == nil || *x.EPSSThreshold != 0 {
		t.Errorf("a deliberate zero was lost: %+v", x)
	}
}

func TestExploitabilityConfigValidation(t *testing.T) {
	cases := []struct {
		name, yaml, want string
	}{
		{
			"threshold above one",
			"config:\n  exploitability:\n    epssThreshold: 1.5\n",
			"probability",
		},
		{
			"negative threshold",
			"config:\n  exploitability:\n    epssThreshold: -0.1\n",
			"probability",
		},
		{
			"maxAge is not a duration",
			"config:\n  exploitability:\n    maxAge: \"3 days\"\n",
			"not a duration",
		},
		{
			"an ecosystem with no advisories feed",
			"config:\n  exploitability:\n    kev: cache\n    advisories: [maven]\n",
			`config.exploitability.advisories "maven" is not an ecosystem Draugr reads advisories for (want npm, pypi, crates.io or go)`,
		},
		{
			"an ecosystem twice",
			"config:\n  exploitability:\n    epss: cache\n    advisories: [npm, npm]\n",
			`config.exploitability.advisories lists "npm" twice`,
		},
		{
			"advisories with neither kev nor epss",
			"config:\n  exploitability:\n    advisories: [npm]\n",
			"config.exploitability.advisories needs config.exploitability.kev or epss, which match the CVEs it finds",
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			_, err := Load([]byte("project: x\nrelease:\n  version: \"1\"\n" + c.yaml))
			if err == nil {
				t.Fatal("accepted")
			}
			if !strings.Contains(err.Error(), c.want) {
				t.Errorf("error should say %q: %v", c.want, err)
			}
		})
	}

	// A path is not checkable here: a shared descriptor may name a file this machine does not
	// have, which is a scan-time error rather than a validation one.
	if _, err := Load([]byte("project: x\nrelease:\n  version: \"1\"\n" +
		"config:\n  exploitability:\n    kev: ./kev.json\n    maxAge: 24h\n")); err != nil {
		t.Errorf("a file path should validate: %v", err)
	}
}

// A report may declare the band it was narrowed to; anything that is not a band is refused.
//
// Refused rather than ignored: the value decides what a code-scanning upload contains, and a typo
// that silently means "complete" is a reviewer quietly getting every finding in the repository
// back again, with nothing to say why.
func TestValidateReportMinPriority(t *testing.T) {
	for _, band := range []string{"P1", "P4"} {
		m := &Model{
			Release: Release{Version: "1"},
			Config: Config{Publishers: []PublisherConfig{{Kind: "file", Dir: "./out",
				Reports: []ReportConfig{{Format: "sarif", MinPriority: band}}}}},
		}
		if err := m.Validate(); err != nil {
			t.Errorf("%s rejected: %v", band, err)
		}
	}
	m := &Model{
		Release: Release{Version: "1"},
		Config: Config{Publishers: []PublisherConfig{{Kind: "file", Dir: "./out",
			Reports: []ReportConfig{{Format: "sarif", MinPriority: "urgent"}}}}},
	}
	err := m.Validate()
	if err == nil {
		t.Fatal("a value that is not a priority band was accepted")
	}
	for _, want := range []string{"minPriority", "urgent", "P1"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error should mention %q: %v", want, err)
		}
	}
	// Unset stays the common case and must not be reported.
	clean := &Model{
		Release: Release{Version: "1"},
		Config: Config{Publishers: []PublisherConfig{{Kind: "file", Dir: "./out",
			Reports: []ReportConfig{{Format: "sarif"}}}}},
	}
	if err := clean.Validate(); err != nil {
		t.Errorf("a report with no band was rejected: %v", err)
	}
}

// TestValidateHostAuth covers the block whose whole purpose is that a credential cannot be written
// into a committed file, so every way of getting it wrong has to be caught at load.
func TestValidateHostAuth(t *testing.T) {
	for _, c := range []struct {
		name string
		auth *HostAuth
		want string
	}{
		{"absent is fine", nil, ""},
		{"bearer", &HostAuth{Type: "bearer", TokenEnv: "TOK"}, ""},
		{"named header", &HostAuth{Type: "header", Header: "X-API-Key", TokenEnv: "TOK"}, ""},
		{"header without a name", &HostAuth{Type: "header", TokenEnv: "TOK"}, "header is required"},
		{"bearer with a name", &HostAuth{Type: "bearer", Header: "X", TokenEnv: "TOK"}, "not used with type"},
		{"no type", &HostAuth{TokenEnv: "TOK"}, "type is required"},
		{"unknown type", &HostAuth{Type: "oauth", TokenEnv: "TOK"}, "not a kind Draugr supports"},
		{"no variable", &HostAuth{Type: "bearer"}, "tokenEnv is required"},
	} {
		t.Run(c.name, func(t *testing.T) {
			errs := validateHostAuth(c.auth, "hosts[0].auth")
			assertValidation(t, errs, c.want)
		})
	}
}

// TestValidateHostSpec covers the block that decides which requests a scan may send.
func TestValidateHostSpec(t *testing.T) {
	for _, c := range []struct {
		name string
		spec *HostSpec
		want string
	}{
		{"absent is fine", nil, ""},
		{"read-only", &HostSpec{Path: "openapi.yaml"}, ""},
		{"writes named", &HostSpec{Path: "openapi.yaml", Methods: []string{"get", "post"}}, ""},
		// One spelling, the schema's. An editor rejects `GET`, so Draugr does too, and says how to
		// write it.
		{"uppercase", &HostSpec{Path: "openapi.yaml", Methods: []string{"GET"}}, `"GET" must be lowercase: get`},
		{"no path", &HostSpec{Methods: []string{"get"}}, "path is required"},
		// Not "no restriction": it describes a scan that sends nothing, which is a descriptor
		// quietly not working.
		{"empty list", &HostSpec{Path: "openapi.yaml", Methods: []string{}}, "would scan nothing"},
		{"unknown method", &HostSpec{Path: "openapi.yaml", Methods: []string{"fetch"}},
			"not an HTTP method Draugr will exercise"},
	} {
		t.Run(c.name, func(t *testing.T) {
			assertValidation(t, validateHostSpec(c.spec, "hosts[0].spec"), c.want)
		})
	}
}

func assertValidation(t *testing.T, errs []error, want string) {
	t.Helper()
	if want == "" {
		if len(errs) != 0 {
			t.Fatalf("expected no error, got %v", errs)
		}
		return
	}
	if len(errs) == 0 {
		t.Fatalf("expected an error mentioning %q", want)
	}
	var flat string
	for _, e := range errs {
		flat += e.Error() + "\n"
	}
	if !strings.Contains(flat, want) {
		t.Errorf("errors should mention %q, got:\n%s", want, flat)
	}
}

// TestValidateGateFailOnPriority: a band nobody can rank would widen or narrow the gate silently,
// depending on which way the comparison fell.
func TestValidateGateFailOnPriority(t *testing.T) {
	base := func(p string) *Model {
		return &Model{Release: Release{Version: "1"},
			Config: Config{Gate: &GateConfig{FailOnPriority: p}}}
	}
	for _, ok := range []string{"", "P1", "P4"} {
		if err := base(ok).Validate(); err != nil {
			t.Errorf("%q should be a valid priority gate: %v", ok, err)
		}
	}
	err := base("p1").Validate()
	if err == nil {
		t.Fatal("a lower-case band should not be accepted silently")
	}
	if !strings.Contains(err.Error(), "P1") {
		t.Errorf("the error should name the bands: %v", err)
	}
}

// TestAGateAsksOneQuestion holds the exclusivity where a descriptor states it.
//
// Refused rather than resolved by a precedence: whichever lost would sit in a reviewed file doing
// nothing, and somebody reading a failing build would have two candidates for why.
func TestAGateAsksOneQuestion(t *testing.T) {
	with := func(g *GateConfig) error {
		return (&Model{Release: Release{Version: "1"}, Config: Config{Gate: g}}).Validate()
	}
	err := with(&GateConfig{FailOn: "high", FailOnPriority: "P1"})
	if err == nil {
		t.Fatal("a descriptor setting both gates was accepted")
	}
	// The message has to say what to do, not only that something is wrong: somebody who wrote
	// both wanted both, and the answer is that one field now takes either vocabulary.
	for _, want := range []string{"failOn", "failOnPriority", "one decision", "P1", "critical"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("message does not mention %q: %v", want, err)
		}
	}
	// Either one alone is fine, and so is neither: nothing named is the default gate.
	for _, g := range []*GateConfig{
		{FailOn: "critical"},
		{FailOnPriority: "P2"},
		{},
	} {
		if err := with(g); err != nil {
			t.Errorf("%+v should be valid: %v", g, err)
		}
	}
	// A per-control threshold with nothing to refine.
	if err := with(&GateConfig{Controls: map[string]string{"licenses": "critical"}}); err == nil {
		t.Error("per-control thresholds were accepted with no gate to refine")
	}
	// One run, one vocabulary. A severity under a band gate is a second question asked of one
	// control, which is where two keys left the reader.
	mixed := with(&GateConfig{FailOn: "P1", Controls: map[string]string{"licenses": "critical"}})
	if mixed == nil {
		t.Error("a severity threshold was accepted under a band gate")
	}
	// And the matching pair is fine, in either vocabulary.
	for _, g := range []*GateConfig{
		{FailOn: "P1", Controls: map[string]string{"licenses": "P2"}},
		{FailOn: "high", Controls: map[string]string{"licenses": "critical"}},
	} {
		if err := with(g); err != nil {
			t.Errorf("%+v should be valid: %v", g, err)
		}
	}
	// The band spelling of failOn, which is new: one field, either vocabulary.
	if err := with(&GateConfig{FailOn: "P2"}); err != nil {
		t.Errorf("failOn should take a band: %v", err)
	}
	// An unparseable failOn is caught like any other threshold.
	if err := with(&GateConfig{FailOn: "urgent"}); err == nil {
		t.Error("config.gate.failOn accepted a word that is not a threshold")
	}
}

// The gate on new findings takes failOn's vocabulary, validated the same way, and is a question
// about a different set of findings, so its vocabulary need not match failOn's.
func TestTheGateOnNewFindingsIsValidatedLikeFailOn(t *testing.T) {
	with := func(g *GateConfig) error {
		return (&Model{Release: Release{Version: "1"}, Config: Config{Gate: g}}).Validate()
	}
	for _, g := range []*GateConfig{
		{FailOnNew: "P2"},
		{FailOnNew: "high"},
		{FailOnNew: "error"},
		{FailOn: "P1", FailOnNew: "high"},
		{FailOn: "critical", FailOnNew: "P3"},
	} {
		if err := with(g); err != nil {
			t.Errorf("%+v should be valid: %v", g, err)
		}
	}
	err := with(&GateConfig{FailOnNew: "urgent"})
	if err == nil {
		t.Fatal("config.gate.failOnNew accepted a word that is not a threshold")
	}
	for _, want := range []string{"config.gate.failOnNew", `"urgent"`, "P1, P2, P3, P4", "critical, high, medium, low"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("message does not mention %q: %v", want, err)
		}
	}
}

// ResolvedNew reads the gate on new findings in whichever vocabulary it was written, and reports
// none for a block that sets none, for no block, and for a word that is not a threshold.
func TestResolvedNewReadsEitherVocabulary(t *testing.T) {
	for _, c := range []struct {
		gate      *GateConfig
		wantKind  GateKind
		wantValue string
	}{
		{nil, GateNone, ""},
		{&GateConfig{}, GateNone, ""},
		{&GateConfig{FailOnNew: "p2"}, GatePriority, "P2"},
		{&GateConfig{FailOnNew: "high"}, GateSeverity, "high"},
		{&GateConfig{FailOnNew: "warning"}, GateSeverity, "medium"},
		{&GateConfig{FailOnNew: "urgent"}, GateNone, ""},
	} {
		kind, value := c.gate.ResolvedNew()
		if kind != c.wantKind || value != c.wantValue {
			t.Errorf("%+v.ResolvedNew() = %v %q, want %v %q", c.gate, kind, value, c.wantKind, c.wantValue)
		}
	}
}

// A descriptor with no release is a whole one. The version labels the reports and nothing a scan
// finds or decides depends on it.
func TestAReleaseIsOptional(t *testing.T) {
	for name, doc := range map[string]string{
		"no release":            "project: x\n",
		"a release, no version": "project: x\nrelease: {}\n",
	} {
		if _, err := Load([]byte(doc)); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// The issue fields are refused at load when a run could not act on them: a split or band nobody
// defined, a select that narrows nothing, a label the forge's filter would split in two, and a
// branch pattern path.Match cannot read.
func TestValidateIssueFields(t *testing.T) {
	for _, c := range []struct {
		name string
		cfg  PublisherConfig
		want string
	}{
		{"everything set", PublisherConfig{Kind: "github-issue", Label: "security", Split: SplitComponent,
			MinPriority: "P2", Branches: []string{"main", "release/*"},
			Select: &PublisherSelect{Controls: []string{"sca"}}}, ""},
		{"split none", PublisherConfig{Kind: "github-issue", Split: SplitNone}, ""},
		{"unknown split", PublisherConfig{Kind: "github-issue", Split: "team"}, `split is "team", but a split is`},
		{"unknown band", PublisherConfig{Kind: "github-issue", MinPriority: "high"}, `minPriority is "high"`},
		{"empty select", PublisherConfig{Kind: "github-issue", Select: &PublisherSelect{}}, "select names no components"},
		{"empty label map", PublisherConfig{Kind: "github-issue", Select: &PublisherSelect{Labels: map[string]string{}}}, "select names no components"},
		{"comma in label", PublisherConfig{Kind: "github-issue", Label: "a,b"}, "cannot hold a comma"},
		{"bad branch pattern", PublisherConfig{Kind: "github-issue", Branches: []string{"release/["}}, "is not a valid pattern"},
		{"every fact", PublisherConfig{Kind: "github-issue", LabelBy: LabelFacts}, ""},
		{"no facts", PublisherConfig{Kind: "github-issue", LabelBy: LabelBy{}}, ""},
		{"unknown fact", PublisherConfig{Kind: "github-issue", LabelBy: LabelBy{"severity"}}, `labelBy: "severity" is not a fact`},
		{"fact twice", PublisherConfig{Kind: "github-issue", LabelBy: LabelBy{"control", "control"}}, `labelBy names "control" twice`},
		{"label shaped like a fact", PublisherConfig{Kind: "github-issue", Label: "Draugr:Priority:P1"}, "named like the labels labelBy keeps"},
		{"item label shaped like a fact", PublisherConfig{Kind: "github-issue", Item: &IssueItem{Labels: []string{"draugr:incomplete"}}}, "named like the labels labelBy keeps"},
		{"label sharing the prefix", PublisherConfig{Kind: "github-issue", Label: "draugr:images"}, ""},
		{"semicolon in an Azure tag", PublisherConfig{Kind: "azure-work-item", Label: "a;b"}, "a tag cannot hold a semicolon"},
		{"semicolon in a GitHub label", PublisherConfig{Kind: "github-issue", Label: "a;b"}, ""},
		{"Azure item", PublisherConfig{Kind: "azure-work-item", Item: &IssueItem{Tags: []string{"sec"}, Priority: new(4),
			Fields: map[string]string{"Custom.Team": "web"}}}, ""},
		{"priority 0", PublisherConfig{Kind: "azure-work-item", Item: &IssueItem{Priority: new(0)}}, "item.priority is 0, but a work item's priority is 1 to 4"},
		{"priority 5", PublisherConfig{Kind: "azure-work-item", Item: &IssueItem{Priority: new(5)}}, "item.priority is 5"},
		{"separator in a tag", PublisherConfig{Kind: "azure-work-item", Item: &IssueItem{Tags: []string{"a,b"}}}, `item.tags: "a,b" holds a semicolon or a comma`},
		{"tag shaped like a fact", PublisherConfig{Kind: "azure-work-item", Item: &IssueItem{Tags: []string{"draugr:priority:P1"}}}, "named like the labels labelBy keeps"},
		{"unnamed field", PublisherConfig{Kind: "azure-work-item", Item: &IssueItem{Fields: map[string]string{"": "x"}}}, "names a field with no name"},
		{"owned field", PublisherConfig{Kind: "azure-work-item", Item: &IssueItem{Fields: map[string]string{"system.title": "x"}}},
			"item.fields sets system.title, which the publisher writes"},
		{"field another key sets", PublisherConfig{Kind: "azure-work-item", Item: &IssueItem{Fields: map[string]string{"System.AssignedTo": "x"}}},
			"item.fields sets System.AssignedTo; set it with item.assignedTo"},
		{"children per action", PublisherConfig{Kind: "github-issue", Children: ChildrenActions, MaxChildren: new(20)}, ""},
		{"children per control, split by component", PublisherConfig{Kind: "gitlab-issue", Children: ChildrenControls,
			Split: SplitComponent}, ""},
		{"children none", PublisherConfig{Kind: "azure-work-item", Children: ChildrenNone}, ""},
		{"unknown children", PublisherConfig{Kind: "github-issue", Children: "findings"},
			`children is "findings", but children is none, actions or controls`},
		{"maxChildren 0", PublisherConfig{Kind: "github-issue", Children: ChildrenActions, MaxChildren: new(0)}, "maxChildren is 0, but it is 1 to 100"},
		{"maxChildren 101", PublisherConfig{Kind: "github-issue", Children: ChildrenActions, MaxChildren: new(101)}, "maxChildren is 101"},
		{"maxChildren without children", PublisherConfig{Kind: "github-issue", MaxChildren: new(5)}, "and children is none"},
		{"children per control, split by control", PublisherConfig{Kind: "github-issue", Children: ChildrenControls,
			Split: SplitControl}, "one child repeating it"},
		{"children under a GitLab task", PublisherConfig{Kind: "gitlab-issue", Children: ChildrenActions,
			Item: &IssueItem{Type: "task"}}, "a GitLab task has no children"},
	} {
		t.Run(c.name, func(t *testing.T) {
			m := &Model{Release: Release{Version: "1"}, Config: Config{Publishers: []PublisherConfig{c.cfg}}}
			err := m.Validate()
			switch {
			case c.want == "" && err != nil:
				t.Fatalf("rejected: %v", err)
			case c.want != "" && (err == nil || !strings.Contains(err.Error(), c.want)):
				t.Fatalf("want an error containing %q, got %v", c.want, err)
			}
		})
	}
}

func TestChildLimitIsMaxChildrenOrTheCeiling(t *testing.T) {
	if got := (PublisherConfig{}).ChildLimit(); got != MaxChildrenLimit {
		t.Errorf("unset: %d, want %d", got, MaxChildrenLimit)
	}
	if got := (PublisherConfig{MaxChildren: new(20)}).ChildLimit(); got != 20 {
		t.Errorf("maxChildren 20: %d", got)
	}
}

// A supplier VEX source is one document. Naming none leaves nothing to read; naming two leaves the
// run to pick, and a pick nobody made either excuses findings nobody excused or excuses none.
func TestAVEXSourceNamesExactlyOneDocument(t *testing.T) {
	for _, tc := range []struct {
		name   string
		source VEXSource
		want   string
	}{
		{"a path", VEXSource{Path: "vex/openvex.json"}, ""},
		{"a url", VEXSource{URL: "https://supplier.example/vex.json"}, ""},
		{"a repository", VEXSource{Repository: &VEXRepository{URL: "https://github.com/s/r", Path: "vex.json"}}, ""},
		{"nothing", VEXSource{}, "needs one of path, url or repository"},
		{"two places", VEXSource{Path: "a.json", URL: "https://s.example/a.json"}, "names more than one"},
		{"not http", VEXSource{URL: "ftp://s.example/a.json"}, "must be http(s)"},
		{"a repository with no url", VEXSource{Repository: &VEXRepository{Path: "vex.json"}}, "repository.url is required"},
		{"a repository with no path", VEXSource{Repository: &VEXRepository{URL: "https://github.com/s/r"}}, "repository.path is required"},
		{"a path outside the repository", VEXSource{Repository: &VEXRepository{URL: "u", Path: "../vex.json"}}, "must be inside the repository"},
		{"an absolute path", VEXSource{Repository: &VEXRepository{URL: "u", Path: "/etc/vex.json"}}, "must be inside the repository"},
	} {
		// Both homes a source can have, the project's and a component's, under the same rule.
		for where, m := range map[string]*Model{
			"config.vexSources": {Release: Release{Version: "1"}, Config: Config{VEXSources: []VEXSource{tc.source}}},
			"components[].vex":  {Release: Release{Version: "1"}, Components: []Component{{Name: "api", VEX: []VEXSource{tc.source}}}},
		} {
			err := m.Validate()
			switch {
			case tc.want == "" && err != nil:
				t.Errorf("%s in %s: %v", tc.name, where, err)
			case tc.want != "" && (err == nil || !strings.Contains(err.Error(), tc.want)):
				t.Errorf("%s in %s: error %v, want %q", tc.name, where, err, tc.want)
			}
		}
	}
}

// A misspelled operatedBy would read as "self", so the findings a managed control plane cannot act
// on stay at the top of the list. Refused, naming the values it has.
func TestAClusterOperatedByIsOneOfItsValues(t *testing.T) {
	m := &Model{Release: Release{Version: "1"},
		Clusters: map[string]Cluster{"prod": {OperatedBy: OperatedByProvider}, "dev": {OperatedBy: "managed"}}}
	err := m.Validate()
	if err == nil || !strings.Contains(err.Error(), `clusters.dev.operatedBy "managed" is not`) ||
		strings.Contains(err.Error(), "clusters.prod") {
		t.Errorf("error %v, want only dev refused", err)
	}
}

func TestOrListReadsAsAChoice(t *testing.T) {
	for want, values := range map[string][]string{
		"":                                  nil,
		"public":                            {"public"},
		"public or internal":                {"public", "internal"},
		"public, authenticated or internal": {"public", "authenticated", "internal"},
	} {
		if got := OrList(values); got != want {
			t.Errorf("OrList(%v) = %q, want %q", values, got, want)
		}
	}
}

// TestAComponentsUpgradePolicyOverridesTheProjects: the component's own, else the project's, else
// major, which is what leaves the fix list as it was until a team sets one.
func TestAComponentsUpgradePolicyOverridesTheProjects(t *testing.T) {
	minor := Config{Fixes: &FixesConfig{Upgrade: UpgradeMinor}}
	for _, c := range []struct {
		comp Component
		cfg  Config
		want UpgradeStep
		from string
	}{
		{Component{}, Config{}, UpgradeMajor, ""},
		{Component{}, minor, UpgradeMinor, "config.fixes.upgrade"},
		{Component{Name: "web", Fixes: &FixesConfig{Upgrade: UpgradePatch}}, minor, UpgradePatch, `components["web"].fixes.upgrade`},
		{Component{Fixes: &FixesConfig{}}, minor, UpgradeMinor, "config.fixes.upgrade"},
	} {
		if got := c.comp.UpgradePolicy(c.cfg); got != c.want {
			t.Errorf("UpgradePolicy(%+v, %+v) = %q, want %q", c.comp.Fixes, c.cfg.Fixes, got, c.want)
		}
		if got := c.comp.UpgradePolicyFrom(c.cfg); got != c.from {
			t.Errorf("UpgradePolicyFrom(%+v, %+v) = %q, want %q", c.comp.Fixes, c.cfg.Fixes, got, c.from)
		}
	}
}

// A kind of caveat this build does not report would be a rule in a reviewed descriptor that never
// fires, so it is refused, as is a kind listed twice.
func TestValidateGateFailOnCaveats(t *testing.T) {
	with := func(kinds ...CaveatKind) error {
		return (&Model{Release: Release{Version: "1"}, Config: Config{Gate: &GateConfig{FailOnCaveats: kinds}}}).Validate()
	}
	if err := with(CaveatKinds...); err != nil {
		t.Errorf("every kind should be accepted: %v", err)
	}
	err := with("unread")
	if err == nil || !strings.Contains(err.Error(), `config.gate.failOnCaveats[0] is "unread"`) ||
		!strings.Contains(err.Error(), "unbound-imports or uncommitted-files") {
		t.Errorf("err = %v, want the bad kind refused, naming every kind", err)
	}
	if err := with(CaveatUnreadFiles, CaveatUnreadFiles); err == nil || !strings.Contains(err.Error(), "twice") {
		t.Errorf("err = %v, want a kind listed twice refused", err)
	}
	if CaveatKind("").Valid() {
		t.Error("an empty kind is not a kind")
	}
}

// An import needs a control and a file, and one file imported twice into a control would count
// every finding twice.
func TestValidateImports(t *testing.T) {
	with := func(imps ...Import) error {
		return (&Model{Release: Release{Version: "1"}, Components: []Component{{Name: "api", Imports: imps}}}).Validate()
	}
	if err := with(Import{Control: "sast", File: "a.sarif"}, Import{Control: "sca", File: "a.sarif"}); err != nil {
		t.Errorf("one file into two controls should be accepted: %v", err)
	}
	for _, c := range []struct {
		imps []Import
		want string
	}{
		{[]Import{{File: "a.sarif"}}, "control is required"},
		{[]Import{{Control: "sast"}}, "file or source is required"},
		{[]Import{{Control: "sast", File: "a.sarif"}, {Control: "sast", File: "a.sarif"}}, "a.sarif is imported into sast twice"},
		{[]Import{{Control: "sast", File: "a.sarif", Suppressions: "ignore"}}, `imports[0]: suppressions "ignore" is not honor or count`},
	} {
		if err := with(c.imps...); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("err = %v, want %q", err, c.want)
		}
	}
}

// An import reads a file or a source, never both. A source is one Draugr reads, takes none of the keys
// only a file reads, and in a component of several repositories names the one whose alerts it reads,
// once per repository; a file takes none of the keys only a source reads.
func TestValidateImportSources(t *testing.T) {
	two := []Repository{{URL: "https://github.com/acme/api"}, {URL: "https://github.com/acme/web"}}
	with := func(repos []Repository, imps ...Import) error {
		return (&Model{Release: Release{Version: "1"}, Components: []Component{{Name: "api", Repositories: repos, Imports: imps}}}).Validate()
	}
	one := []Repository{{URL: "https://github.com/acme/api"}, {URL: "https://github.com/acme/api", Paths: []string{"web/"}}}
	for _, c := range []struct {
		repos []Repository
		imps  []Import
	}{
		{one, []Import{{Control: "sast", Source: ImportSourceGitHubCodeScanning}}},
		{one, []Import{{Control: "sca", Source: ImportSourceGitHubDependabot, TokenEnv: "GH_TOKEN", Suppressions: ImportSuppressionsCount}}},
		{two, []Import{{Control: "sast", Source: ImportSourceGitHubCodeScanning, Repository: "acme/api"},
			{Control: "sast", Source: ImportSourceGitHubCodeScanning, Repository: "acme/web"}}},
		{two, []Import{{Control: "sast", Source: ImportSourceGitHubCodeScanning, Repository: "acme/api"},
			{Control: "sast", File: "api.sarif"}}},
		{one, []Import{{Control: "sast", Source: ImportSourceSonarQube, Project: "acme_api", TokenEnv: "SQ_TOKEN"}}},
		{two, []Import{{Control: "sast", Source: ImportSourceSonarQube, Project: "acme_api", Repository: "acme/api"},
			{Control: "sast", Source: ImportSourceSonarQube, Project: "acme_web", Repository: "acme/web"}}},
	} {
		if err := with(c.repos, c.imps...); err != nil {
			t.Errorf("%+v refused: %v", c.imps, err)
		}
	}
	for _, c := range []struct {
		repos []Repository
		imp   Import
		want  string
	}{
		{one, Import{Control: "sast", File: "a.sarif", Source: ImportSourceGitHubCodeScanning}, "imports[0]: names both file and source"},
		{one, Import{Control: "sast", Source: "gitlab-sast"}, `imports[0].source "gitlab-sast" is not one of github-code-scanning, github-dependabot, sonarqube`},
		{one, Import{Control: "sast", Source: "GitHub-Code-Scanning"}, "imports[0].source"},
		{one, Import{Control: "sast", Source: ImportSourceGitHubCodeScanning, Format: "sarif"}, "imports[0].format is read only with file"},
		{one, Import{Control: "sast", Source: ImportSourceGitHubCodeScanning, Commit: "abc1234"}, "imports[0].commit is read only with file"},
		{one, Import{Control: "sast", Source: ImportSourceGitHubCodeScanning,
			Severity: &ImportSeverity{Property: "p", Values: map[string]string{"a": "high"}}}, "imports[0].severity is read only with file"},
		{one, Import{Control: "sca", Source: ImportSourceGitHubDependabot,
			Converter: &ImportConverter{Name: "npm-audit", Contract: 1}}, "imports[0].converter is read only with file"},
		{one, Import{Control: "sast", Source: ImportSourceGitHubCodeScanning, Repository: "acme"}, `imports[0].repository "acme" is not owner/name`},
		{one, Import{Control: "sast", File: "a.sarif", TokenEnv: "GH_TOKEN"}, "imports[0].tokenEnv is read only with source"},
		{one, Import{Control: "sast", File: "a.sarif", Repository: "acme/api"}, "imports[0].repository is read only with source"},
		{one, Import{Control: "sast", File: "a.sarif", Project: "acme_api"}, "imports[0].project is read only with source"},
		{one, Import{Control: "sast", Source: ImportSourceSonarQube}, "imports[0].project is required with source sonarqube"},
		{one, Import{Control: "sast", Source: ImportSourceGitHubCodeScanning, Project: "acme_api"},
			"imports[0].project is read only with source sonarqube, and this import reads github-code-scanning"},
		{one, Import{Control: "sca", Source: ImportSourceSonarQube, Project: "acme_api"},
			"imports[0]: source sonarqube reads sast findings, not sca. Import it into sast"},
		{two, Import{Control: "sast", Source: ImportSourceSonarQube, Project: "acme_api"}, "imports[0]: the component declares 2 repositories"},
		{two, Import{Control: "sast", Source: ImportSourceGitHubCodeScanning}, "imports[0]: the component declares 2 repositories. " +
			"Name the one whose alerts to read with repository: owner/name, one import per repository"},
	} {
		if err := with(c.repos, c.imp); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("err = %v, want %q", err, c.want)
		}
	}
	twice := []Import{{Control: "sast", Source: ImportSourceGitHubCodeScanning, Repository: "acme/api"},
		{Control: "sast", Source: ImportSourceGitHubCodeScanning, Repository: "Acme/API"}}
	if err := with(two, twice...); err == nil || !strings.Contains(err.Error(), "github-code-scanning Acme/API is imported into sast twice") {
		t.Errorf("err = %v, want one source read twice into one control refused", err)
	}
	sonarTwice := []Import{{Control: "sast", Source: ImportSourceSonarQube, Project: "acme_api"},
		{Control: "sast", Source: ImportSourceSonarQube, Project: "acme_api"}}
	if err := with(one, sonarTwice...); err == nil || !strings.Contains(err.Error(), "sonarqube acme_api is imported into sast twice") {
		t.Errorf("err = %v, want one project read twice into one control refused", err)
	}
	sonarTwo := []Import{{Control: "sast", Source: ImportSourceSonarQube, Project: "acme_api"},
		{Control: "sast", Source: ImportSourceSonarQube, Project: "acme_api_legacy"}}
	if err := with(one, sonarTwo...); err != nil {
		t.Errorf("two projects of one repository refused: %v", err)
	}
}

// Two descriptions naming one source for one repository describe one import, and a merge keeps one.
func TestMergingKeepsOneImportOfASource(t *testing.T) {
	imp := Import{Control: "sast", Source: ImportSourceGitHubCodeScanning, Repository: "acme/api"}
	other := imp
	other.Repository = "acme/web"
	got := unionImports([]Import{imp}, []Import{imp, other})
	if len(got) != 2 || got[1].Repository != "acme/web" {
		t.Errorf("merged %+v, want the source once per repository", got)
	}
	if n := (Import{Source: ImportSourceGitHubDependabot, Repository: "acme/api"}).Name(); n != "github-dependabot acme/api" {
		t.Errorf("Name() = %q", n)
	}
}

// An import's format is one Draugr reads, named in lowercase, and a severity mapping, which names a
// SARIF property, is refused beside a tool's own JSON rather than ignored.
func TestValidateImportFormat(t *testing.T) {
	with := func(imp Import) error {
		imp.Control, imp.File = cmp.Or(imp.Control, "sca"), "reports/tool.json"
		return (&Model{Release: Release{Version: "1"}, Components: []Component{{Name: "api", Imports: []Import{imp}}}}).Validate()
	}
	mapping := &ImportSeverity{Property: "impact", Values: map[string]string{"Major": "high"}}
	for _, imp := range []Import{{}, {Format: "sarif"}, {Format: "trivy-json"}, {Format: "trivy-json", Control: "images"}, {Format: "govulncheck-json"}, {Format: "grype-json"},
		{Format: "osv-scanner-json"}, {Format: "sarif", Severity: mapping},
		{Format: "checkmarx-one-json", Control: "iac", Suppressions: ImportSuppressionsCount}, {Format: "mend-json"},
		{Format: "twistcli-json", Control: "images"}, {Format: "aqua-json", Control: "images"},
		{Format: "semgrep-json", Control: "sast"}, {Format: "semgrep-json", Control: "sca"}} {
		if err := with(imp); err != nil {
			t.Errorf("format %q refused: %v", imp.Format, err)
		}
	}
	for _, c := range []struct {
		imp  Import
		want string
	}{
		{Import{Format: "sarif-2.0"}, `imports[0].format "sarif-2.0" is not one of sarif, trivy-json, govulncheck-json, grype-json, osv-scanner-json, veracode-pipeline-json, ` +
			`gitlab-sast, gitlab-dependency-scanning, jfrog-simple-json, checkmarx-one-json, mend-json, twistcli-json, aqua-json, semgrep-json, snyk-json, draugr-converter`},
		{Import{Format: "grype-json", Severity: mapping}, "imports[0].severity maps a SARIF property, and a grype-json file"},
		{Import{Format: "OSV-Scanner-JSON"}, `imports[0].format "OSV-Scanner-JSON" must be lowercase: osv-scanner-json`},
		{Import{Format: "osv-scanner-json", Severity: mapping}, "imports[0].severity maps a SARIF property, and an osv-scanner-json " +
			"file is rated by the score and severity it states. Remove severity"},
		{Import{Format: "osv-scanner-json", Suppressions: ImportSuppressionsHonor}, "imports[0].suppressions has nothing to apply to, " +
			"since OSV-Scanner leaves what its configuration ignores out of the file. Remove it"},
		{Import{Format: "osv-scanner-json", Suppressions: ImportSuppressionsCount}, "imports[0].suppressions has nothing to apply to"},
		{Import{Format: "veracode-pipeline-json", Severity: mapping}, "imports[0].severity maps a SARIF property, and a " +
			"veracode-pipeline-json file is rated by the severity Veracode states. Remove severity"},
		{Import{Format: "veracode-pipeline-json", Control: "sast", Suppressions: ImportSuppressionsCount}, "imports[0].suppressions has nothing to " +
			"apply to, since a Pipeline Scan file records no suppression. Remove it"},
		{Import{Format: "gitlab-sast", Control: "sast", Severity: mapping}, "imports[0].severity maps a SARIF property, and a " +
			"gitlab-sast file is rated by the severity it states. Remove severity"},
		{Import{Format: "gitlab-sast", Control: "sast", Suppressions: ImportSuppressionsHonor}, "imports[0].suppressions has nothing to " +
			"apply to, since a GitLab report records no suppression. Remove it"},
		{Import{Format: "gitlab-dependency-scanning", Severity: mapping}, "imports[0].severity maps a SARIF property, " +
			"and a gitlab-dependency-scanning file is rated by the severity it states. Remove severity"},
		{Import{Format: "gitlab-dependency-scanning", Suppressions: ImportSuppressionsCount}, "imports[0].suppressions has " +
			"nothing to apply to, since a GitLab report records no suppression. Remove it"},
		{Import{Format: "jfrog-simple-json", Severity: mapping}, "imports[0].severity maps a SARIF property, " +
			"and a jfrog-simple-json file is rated by the severity it states. Remove severity"},
		{Import{Format: "jfrog-simple-json", Suppressions: ImportSuppressionsHonor}, "imports[0].suppressions has " +
			"nothing to apply to, since JFrog's simple-json records no suppression. Remove it"},
		{Import{Format: "checkmarx-one-json", Control: "sast", Severity: mapping}, "imports[0].severity maps a SARIF " +
			"property, and a checkmarx-one-json file is rated by the severity it states. Remove severity"},
		{Import{Format: "checkmarx-one-json", Control: "secrets"}, "imports[0]: a checkmarx-one-json file holds no " +
			"secrets results; import it into sast, sca or iac"},
		{Import{Format: "mend-json", Severity: mapping}, "imports[0].severity maps a SARIF property, " +
			"and a mend-json file is rated by the severity it states. Remove severity"},
		{Import{Format: "mend-json", Suppressions: ImportSuppressionsCount}, "imports[0].suppressions has " +
			"nothing to apply to, since Mend's dependency JSON records no suppression. Remove it"},
		{Import{Format: "mend-json", Control: "sast"}, "imports[0]: a mend-json file holds no sast results; import it into sca"},
		{Import{Format: "twistcli-json", Control: "images", Severity: mapping}, "imports[0].severity maps a SARIF property, " +
			"and a twistcli-json file is rated by the severity it states. Remove severity"},
		{Import{Format: "twistcli-json", Control: "images", Suppressions: ImportSuppressionsCount}, "imports[0].suppressions has " +
			"nothing to apply to, since twistcli's JSON records no suppression. Remove it"},
		{Import{Format: "twistcli-json", Control: "sca"}, "imports[0]: a twistcli-json file holds no sca results; " +
			"import it into images"},
		{Import{Format: "aqua-json", Control: "images", Severity: mapping}, "imports[0].severity maps a SARIF property, " +
			"and an aqua-json file is rated by the severity it states. Remove severity"},
		{Import{Format: "aqua-json", Control: "images", Suppressions: ImportSuppressionsCount}, "imports[0].suppressions has " +
			"nothing to apply to, since Aqua's scanner JSON records no suppression. Remove it"},
		{Import{Format: "aqua-json", Control: "sca"}, "imports[0]: an aqua-json file holds no sca results; " +
			"import it into images"},
		{Import{Format: "semgrep-json", Control: "sast", Severity: mapping}, "imports[0].severity maps a SARIF property, " +
			"and a semgrep-json file is rated as Draugr's own run of its tool rates it. Remove severity"},
		{Import{Format: "semgrep-json", Control: "sca", Suppressions: ImportSuppressionsCount}, "imports[0].suppressions has " +
			"nothing to apply to, since Semgrep leaves what a nosemgrep comment suppressed out of its JSON. Remove it"},
		{Import{Format: "semgrep-json", Control: "secrets"}, "imports[0]: a semgrep-json file holds no secrets results; " +
			"import it into sast or sca"},
		{Import{Format: "trivy-json", Control: "secrets"}, "imports[0]: a trivy-json file holds no secrets results; import it into sca or images"},
		{Import{Format: "govulncheck-json", Control: "sast"}, "imports[0]: a govulncheck-json file holds no sast results; import it into sca"},
		{Import{Format: "grype-json", Control: "images"}, "imports[0]: a grype-json file holds no images results; import it into sca"},
		{Import{Format: "osv-scanner-json", Control: "licenses"}, "imports[0]: an osv-scanner-json file holds no licenses results; import it into sca"},
		{Import{Format: "veracode-pipeline-json"}, "imports[0]: a veracode-pipeline-json file holds no sca results; import it into sast"},
		{Import{Format: "gitlab-sast"}, "imports[0]: a gitlab-sast file holds no sca results; import it into sast"},
		{Import{Format: "gitlab-dependency-scanning", Control: "sast"}, "imports[0]: a gitlab-dependency-scanning file holds no sast results; import it into sca"},
		{Import{Format: "jfrog-simple-json", Control: "images"}, "imports[0]: a jfrog-simple-json file holds no images results; import it into sca, sast, secrets or iac"},
		{Import{Format: "Trivy-JSON"}, `imports[0].format "Trivy-JSON" must be lowercase: trivy-json`},
		{Import{Format: "trivy-json", Severity: mapping}, "imports[0].severity maps a SARIF property, and a trivy-json file is rated " +
			"as Draugr's own run of its tool rates it. Remove severity"},
	} {
		if err := with(c.imp); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("format %q: err = %v, want %q", c.imp.Format, err, c.want)
		}
	}
	if got := (Import{}).ReadFormat(); got != ImportFormatSARIF {
		t.Errorf("ReadFormat of an import naming none = %q, want sarif", got)
	}
}

// What an import does with the findings its file set aside is honor or count, and absent is honor.
// A misspelled value is refused rather than read as either: read as honor it would set aside findings
// somebody meant to count, and read as count it would put back findings somebody meant to accept.
func TestValidateImportSuppressions(t *testing.T) {
	with := func(s ImportSuppressions) error {
		imp := Import{Control: "sast", File: "a.sarif", Suppressions: s}
		return (&Model{Release: Release{Version: "1"}, Components: []Component{{Name: "api", Imports: []Import{imp}}}}).Validate()
	}
	for _, s := range []ImportSuppressions{"", ImportSuppressionsHonor, ImportSuppressionsCount} {
		if err := with(s); err != nil {
			t.Errorf("suppressions %q was refused: %v", s, err)
		}
	}
	for _, s := range []ImportSuppressions{"Honor", "off", "true"} {
		if err := with(s); err == nil || !strings.Contains(err.Error(), "is not honor or count") {
			t.Errorf("suppressions %q: err = %v, want a refusal naming honor or count", s, err)
		}
	}
	if !ImportSuppressions("").Honored() || !ImportSuppressionsHonor.Honored() || ImportSuppressionsCount.Honored() {
		t.Error("absent and honor honor the file's suppressions, and count does not")
	}
}

// A severity mapping is refused where it cannot rate as written. A word that is not a severity is an
// error rather than a default, since a misspelled band would rate the findings it names wrongly
// without anyone being told.
func TestValidateImportSeverity(t *testing.T) {
	with := func(s ImportSeverity) error {
		imp := Import{Control: "sast", File: "a.sarif", Severity: &s}
		return (&Model{Release: Release{Version: "1"}, Components: []Component{{Name: "api", Imports: []Import{imp}}}}).Validate()
	}
	good := ImportSeverity{Property: "impact", Values: map[string]string{"Blocker": "critical", "Major": "high", "Minor": "medium", "3": "low"}}
	if err := with(good); err != nil {
		t.Errorf("a valid mapping was refused: %v", err)
	}
	for _, c := range []struct {
		name string
		s    ImportSeverity
		want string
	}{
		{"no property", ImportSeverity{Values: map[string]string{"Major": "high"}}, "imports[0].severity.property is empty"},
		{"no values", ImportSeverity{Property: "impact"}, "imports[0].severity.values is empty"},
		{"not a severity", ImportSeverity{Property: "impact", Values: map[string]string{"Major": "severe"}},
			`imports[0].severity.values["Major"]: "severe" is not a severity: use critical, high, medium, low`},
		{"a level, not a severity", ImportSeverity{Property: "impact", Values: map[string]string{"Major": "error"}},
			`"error" is not a severity`},
		{"a capitalized band", ImportSeverity{Property: "impact", Values: map[string]string{"Major": "High"}},
			`"High" is not a severity`},
		{"one value twice", ImportSeverity{Property: "impact", Values: map[string]string{"Major": "high", "major ": "low"}},
			`"Major" and "major " match the same value`},
		{"one number twice", ImportSeverity{Property: "impact", Values: map[string]string{"3": "high", "3.0": "low"}},
			`"3" and "3.0" match the same value`},
		{"an empty value", ImportSeverity{Property: "impact", Values: map[string]string{" ": "high"}},
			"remove the empty key"},
	} {
		if err := with(c.s); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: err = %v, want %q", c.name, err, c.want)
		}
	}
}

// SeverityOf matches a value regardless of case and space, a number by value, and names nothing for
// a value the mapping does not list.
func TestImportSeverityOf(t *testing.T) {
	m := ImportSeverity{Property: "impact", Values: map[string]string{"Major": "high", "3.0": "low"}}
	for value, want := range map[string]sarif.Severity{" MAJOR": sarif.SeverityHigh, "3": sarif.SeverityLow, "3.00": sarif.SeverityLow} {
		if got, ok := m.SeverityOf(value); !ok || got != want {
			t.Errorf("SeverityOf(%q) = %q, %v, want %q", value, got, ok, want)
		}
	}
	if got, ok := m.SeverityOf("Minor"); ok {
		t.Errorf("SeverityOf(Minor) = %q, want no severity", got)
	}
}

func TestValidateAcceptsShipsImages(t *testing.T) {
	yaml := "release:\n  version: '1'\ncomponents:\n  - name: a\n    ships: images\n    images:\n     - image: repo/x:1\n"
	m, err := Load([]byte(yaml))
	if err != nil {
		t.Fatalf("ships: images with an image should load, got %v", err)
	}
	if m.Components[0].Ships != ShipsImages {
		t.Fatalf("ships not parsed: %q", m.Components[0].Ships)
	}
}
