package report

import (
	"bytes"
	"flag"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/draugr-dev/draugr/internal/ignorehint"
	"github.com/draugr-dev/draugr/internal/scaffold"
	"github.com/draugr-dev/draugr/pkg/engine"
	"github.com/draugr-dev/draugr/pkg/norn"
	"github.com/draugr-dev/draugr/pkg/plugin"
	"github.com/draugr-dev/draugr/pkg/saga"
	"github.com/draugr-dev/draugr/pkg/sarif"
	"github.com/draugr-dev/draugr/pkg/sbom"
	"github.com/draugr-dev/draugr/pkg/skald"
	"github.com/draugr-dev/draugr/pkg/tui"
	"github.com/draugr-dev/draugr/pkg/vex"
)

// update rewrites the golden files instead of comparing against them:
//
//	go test ./pkg/report -update
var update = flag.Bool("update", false, "rewrite the console golden files")

// The console layout is copied by hand into four documents, and captured verbatim into the
// demo screenshot and the home page's terminal fragment. None of those notice when it changes. The assertions elsewhere in this package check that
// particular strings are present, which is the wrong shape for a *layout*: column widths, blank
// lines and ordering are exactly what a reader compares against their own terminal, and exactly
// what a `strings.Contains` check cannot see.
//
// So the whole frame is pinned. Any change to it fails here, at the pull request that made it, with
// a list of the artifacts that now disagree. See goldenMismatch below. Regenerating is one flag;
// the point is that it can't happen by accident.
func TestConsoleGolden(t *testing.T) {
	for _, tc := range []struct {
		name string
		data Data
		// columns is the terminal's width, empty for none.
		columns string
	}{
		{"full", goldenFullData(), ""},
		{"clean", goldenCleanData(), ""},
		{"enriched", goldenEnrichedData(), ""},
		// The default the CLI actually renders. The three above pin `--group none`, which is still
		// reachable and still worth pinning, but a golden that covers only the path most people never
		// take is a golden that does not describe the product.
		{"grouped", goldenGroupedData(), ""},
		// --evidence, which is the auditor's view: the same run with what stands behind it.
		{"evidence", goldenEvidenceData(), ""},
		// --view compact. Nothing pinned it, so it was rewritten and no test noticed.
		{"compact", goldenCompactData(), ""},
		// --view verdict, what a public repository's Actions log prints: the answer and where the
		// findings went, and no finding.
		{"verdict", goldenVerdictData(), ""},
		// A run with no descriptor: what it read from the tree, and the scanners the tree called for
		// that could not run here.
		{"zero-config", goldenZeroConfigData(), ""},
		// Images named by digest that a registry refused, on an ordinary terminal and a wide one: the
		// errors block fits the width it is printed on.
		{"errors-80", goldenErrorsData(), "80"},
		{"errors-120", goldenErrorsData(), "120"},
		// The same run as zero-config on an ordinary terminal, its FOUND rows as the demo's tree gives
		// them: a list too long for its column keeps the paths that fit whole and counts the rest.
		{"zero-config-80", goldenZeroConfigNarrowData(), "80"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			// No terminal width, whatever the shell running the tests thinks. The compact listing
			// trims itself to the width it is given, and a golden that moved with the window would
			// pin the window rather than the layout.
			t.Setenv("COLUMNS", tc.columns)
			var b bytes.Buffer
			if err := (consoleReporter{}).Render(&b, tc.data); err != nil {
				t.Fatal(err)
			}
			assertGolden(t, filepath.Join("testdata", "console-"+tc.name+".golden"), b.Bytes())
		})
	}
}

func assertGolden(t *testing.T, path string, got []byte) {
	t.Helper()
	if *update {
		if err := os.WriteFile(path, got, 0o600); err != nil {
			t.Fatal(err)
		}
		t.Logf("wrote %s", path)
		return
	}
	want, err := os.ReadFile(path) // #nosec G304 -- a fixed path under testdata/
	if err != nil {
		t.Fatalf("read golden: %v (run: go test ./pkg/report -update)", err)
	}
	if !bytes.Equal(got, want) {
		t.Errorf("%s\n--- want ---\n%s\n--- got ---\n%s", goldenMismatch(path), want, got)
	}
}

// goldenMismatch names the artifacts that a console-layout change invalidates. The failure is
// the only moment anyone is looking at this, so it carries the checklist rather than a doc
// pointing at one.
func goldenMismatch(path string) string {
	return "console output changed, " + path + " is stale.\n\n" +
		"If the change is intended, regenerate and refresh what copies this layout:\n" +
		"  1. go test ./pkg/report -update\n" +
		goldenPastesSteps()
}

// goldenPastesSteps is what follows accepting a new golden. The test holding the pastes to the goldens
// prints it alone, because whoever sees that failure has already run -update.
func goldenPastesSteps() string {
	return "  2. make examples          # real output from the demo sandbox, to paste into docs\n" +
		"  3. update what quotes or describes the layout:\n" +
		"     pasted, and pinned by TestEveryPasteOfTheConsoleIsTracked:\n" +
		"       docs/concepts/verdict-and-gating.md,\n" +
		"       docs/getting-started/first-saga.md, docs/getting-started/quickstart.md,\n" +
		"       docs/getting-started/tutorial.md,\n" +
		"       docs/guides/importing-sarif.md, docs/guides/monorepos.md,\n" +
		"       docs/guides/pre-commit.md,\n" +
		"       docs/reference/cli.md,\n" +
		"       internal/controllers/iac.md, internal/controllers/cloud.md,\n" +
		"       internal/controllers/secrets.md, internal/controllers/sast.md\n" +
		"     described rather than pasted, so only a shape change reaches them:\n" +
		"       docs/concepts/principles.md, docs/concepts/what-to-fix-first.md,\n" +
		"       docs/guides/findings-in-your-editor.md, docs/guides/caching-and-performance.md\n" +
		"  4. make pastes-refreshed  # run last: stores a digest of the goldens as your statement that step 3 is done\n" +
		"  5. in the draugr.dev repo, when this ships: grep -rlE 'console|WHAT TO DO|FIX FIRST' src/content src/pages\n" +
		"  6. nothing for docs/assets/scan.svg here: the release pull request redraws it (RELEASE=X.Y.Z make screenshot)\n"
}

// goldenFullData exercises every element of the frame at once: a failing verdict with a release,
// priority counts, controls spanning all four severity bands, a control that errored, the
// suppression and SBOM evidence lines, a rule id long enough to be shortened, more findings than
// the table shows, findings attributed to two different components, and a scanner's account of
// what it measured.
//
// Every element, because an element the fixture omits is an element the golden does not pin. And
// the layout is copied into six documents, two blog posts and a screenshot that nothing else
// checks.
func goldenFullData() Data {
	sca := []sarif.Result{
		{RuleID: "CVE-2019-20477", Level: sarif.LevelError, Score: 9.8, HasScore: true, Priority: "P1",
			Tool: "trivy", Component: "payments", Location: sarif.Location{URI: "app/requirements.txt", StartLine: 4},
			Message: "PyYAML: command execution through python/object/apply constructor in FullLoader"},
		{RuleID: "CVE-2019-10906", Level: sarif.LevelError, Score: 8.6, HasScore: true, Priority: "P1",
			Tool: "trivy", Component: "payments", Location: sarif.Location{URI: "app/requirements.txt", StartLine: 5},
			Message: "python-jinja2: str.format_map allows sandbox escape",
			// Several fixed versions, one per maintained branch, which is what trivy reports for a
			// stdlib advisory. Unbounded it ran the row past the terminal; pinned here so it stays
			// a phrase.
			Package: &sarif.Package{Name: "jinja2", Version: "2.10",
				FixedVersion: "2.10.1, 2.11.3, 3.0.0-rc.1", Ecosystem: "pip"}},
		{RuleID: "CVE-2018-1000656", Level: sarif.LevelWarning, Score: 7.5, HasScore: true, Priority: "P2",
			Tool: "trivy", Component: "internal-tool", Location: sarif.Location{URI: "app/requirements.txt", StartLine: 2},
			Message: "python-flask: Denial of Service via crafted JSON file"},
		{RuleID: "CVE-2020-28493", Level: sarif.LevelNote, Priority: "P4", Tool: "trivy", Component: "payments",
			Location: sarif.Location{URI: "app/requirements.txt", StartLine: 5}, Message: "jinja2: ReDoS",
			// The same library as the P1 above, with a different fix. Two advisories, one upgrade, so the
			// golden pins that they fold into one row, and that the row keeps the worse of the two bands
			// rather than the later one.
			Package: &sarif.Package{Name: "jinja2", Version: "2.10", FixedVersion: "2.11.3", Ecosystem: "pip"}},
	}
	iac := []sarif.Result{
		{RuleID: "DS-0002", Level: sarif.LevelError, Score: 8.0, HasScore: true, Priority: "P1",
			Tool: "trivy", Component: "payments", Location: sarif.Location{URI: "app/Dockerfile", StartLine: 1},
			Message: "Image user should not be 'root'"},
		{RuleID: "KSV-0014", Level: sarif.LevelWarning, Score: 5.5, HasScore: true, Priority: "P3",
			Tool: "trivy", Location: sarif.Location{URI: "deploy/pod.yaml", StartLine: 8},
			Message: "Root file system is not read-only"},
	}
	sast := []sarif.Result{
		{RuleID: "python.flask.security.injection.tainted-sql-string.tainted-sql-string",
			Level: sarif.LevelError, Priority: "P2", Tool: "Semgrep OSS",
			Location: sarif.Location{URI: "app/main.py", StartLine: 42},
			Message:  "Detected user input flowing into a raw SQL string"},
		// A second scanner on the same line, imported as Bandit's file, so the line is one action
		// listing both scanners' rules under a title quoting one of them.
		{RuleID: "B608", Level: sarif.LevelWarning, Priority: "P3", Tool: "Bandit",
			Location: sarif.Location{URI: "app/main.py", StartLine: 42},
			Message:  "Possible SQL injection vector through string-based query construction."},
	}
	// A rule whose title names it and nothing more, so the scanner's description of the rule is
	// the line under it.
	secrets := []sarif.Result{
		{RuleID: "private-key", Level: sarif.LevelError, Priority: "P2", Tool: "gitleaks", Component: "payments",
			Location: sarif.Location{URI: "app/config.pem", StartLine: 1},
			Message:  "private-key has detected secret for file app/config.pem."},
	}
	licenses := []sarif.Result{
		{RuleID: "license/GPL-3.0-only/some-lib", Level: sarif.LevelWarning, Priority: "P3",
			Tool: "trivy-license", Location: sarif.Location{URI: "go.mod", StartLine: 17},
			Message: "some-lib is GPL-3.0-only. Copyleft."},
	}
	run := engine.Result{
		Controls: map[string]plugin.ControlResult{
			"sca": {Control: "sca", Report: sarif.Report{Tool: "trivy", Results: sca}},
			"iac": {Control: "iac", Report: sarif.Report{Tool: "trivy", Results: iac,
				Provenance: []sarif.Provenance{{Tool: "trivy", Version: "0.69.3"}}}},
			"sast": {Control: "sast", Report: sarif.Report{Tool: "semgrep", Results: sast}},
			"secrets": {Control: "secrets", Report: sarif.Report{Tool: "gitleaks", Results: secrets,
				Rules: map[string]sarif.Rule{"private-key": {
					ShortDescription: "Identified a Private Key, which may compromise cryptographic security."}}}},
			"licenses": {Control: "licenses", Report: sarif.Report{Tool: "trivy-license", Results: suppressedLicenses(licenses),
				Provenance: []sarif.Provenance{{Tool: "trivy-license", Version: "0.69.3",
					Fields: []sarif.Field{{Key: "policy", Value: "deny copyleft"}}}}}},
		},
		ScanErrors: map[string][]string{"dast": {"nuclei: executable file not found in $PATH"}},
		// secrets declares a context floor and ran, so the Signals block has a floor row even with
		// no feed and no reachability analysis: the most common block a real run prints.
		ContextFloors: []string{"secrets"},
		// A run that saved work both ways: some jobs answered from the cache, one shared a scan
		// with an identical job. Both appear on every real cached run, so the layout the docs
		// copy has to include them.
		Stats: engine.Stats{
			Jobs: 11, Scans: 6, CacheHits: 4, Deduped: 1,
			Concurrency: 8, Duration: 34500 * time.Millisecond,
		},
		Suppressed: 2,
		// A rule whose date passed and a rule that matched nothing, which are the two ways a
		// descriptor can claim a decision it is not making. They render in different places and at
		// different weights, so a fixture carrying neither pins the easy half of the block.
		LapsedExclusions: []saga.ExcludeRule{{
			Rules: []string{"CVE-2021-0001"}, Expires: "2026-01-31",
			Reason: "waiting on the upstream release", Source: "draugr.saga.yaml", Line: 31,
		}},
		UnmatchedExclusions: []saga.ExcludeRule{{
			Paths: []string{"tests*"}, Reason: "test files that are not deployed",
		}},
		UnmatchedClaims: []vex.Claim{{
			Vulnerability: "CVE-2023-45803", PURL: "pkg:pypi/urllib3",
		}},
		SBOMs: []sbom.Document{{Format: "spdx-json"}, {Format: "spdx-json"}},
	}
	verdict := norn.Result{Verdict: norn.Fail, Controls: []norn.ControlOutcome{
		{Control: "iac", Verdict: norn.Fail, Counts: sarif.Counts{Error: 1, Warning: 1}},
		{Control: "licenses", Verdict: norn.Pass, Counts: sarif.Counts{Warning: 1}},
		{Control: "sast", Verdict: norn.Fail, Counts: sarif.Counts{Error: 1, Warning: 1}},
		{Control: "sca", Verdict: norn.Fail, Counts: sarif.Counts{Error: 2, Warning: 1, Note: 1}},
		{Control: "secrets", Verdict: norn.Fail, Counts: sarif.Counts{Error: 1}},
	}}
	return Data{
		Project: "draugr-demo",
		Release: saga.Release{Version: "0.0.0"},
		Run:     run,
		Verdict: verdict,
		TopN:    6, // fewer than the findings above, so the truncation line is pinned too
		// A failing component, a clean one, and findings belonging to neither, the three states the
		// breakdown has to render, including the clean row, which is the one a reader takes back to their
		// team.
		Components: []ComponentVerdict{
			{Name: "payments", Verdict: norn.Fail, Controls: []string{"sca", "secrets"},
				Priorities: [4]int{3, 3, 1, 0}, Findings: 7},
			{Name: "internal-tool", Verdict: norn.Pass},
		},
		UnattributedFindings: 3,
		Descriptor:           goldenExclusions(),
	}
}

// goldenZeroConfigData is a scan of a directory with no descriptor, of the kind the demo produces
// with Go off PATH: the FOUND section `draugr init` would print for the tree, worded for the run,
// with the two Go scanners it called for written off and listed as not-checked caveats.
func goldenZeroConfigData() Data {
	sca := []sarif.Result{
		{RuleID: "CVE-2019-20477", Level: sarif.LevelError, Score: 9.8, HasScore: true, Priority: "P1",
			Tool: "trivy", Component: "demo", Location: sarif.Location{URI: "app/requirements.txt", StartLine: 4},
			Message: "PyYAML: command execution through python/object/apply constructor in FullLoader",
			Package: &sarif.Package{Name: "PyYAML", Version: "5.1", FixedVersion: "5.2", Ecosystem: "pip"}},
	}
	iac := []sarif.Result{
		{RuleID: "DS-0002", Level: sarif.LevelError, Score: 8.0, HasScore: true, Priority: "P1",
			Tool: "trivy", Component: "demo", Location: sarif.Location{URI: "app/Dockerfile", StartLine: 1},
			Message: "Image user should not be 'root'"},
	}
	return Data{
		Project: "demo",
		Run: engine.Result{Controls: map[string]plugin.ControlResult{
			"sca":     {Control: "sca", Report: sarif.Report{Tool: "trivy", Results: sca}},
			"iac":     {Control: "iac", Report: sarif.Report{Tool: "trivy", Results: iac}},
			"sast":    {Control: "sast", Report: sarif.Report{Tool: "semgrep"}},
			"secrets": {Control: "secrets", Report: sarif.Report{Tool: "gitleaks"}},
		}},
		Verdict: norn.Result{Verdict: norn.Fail, Controls: []norn.ControlOutcome{
			{Control: "iac", Verdict: norn.Fail}, {Control: "sast", Verdict: norn.Pass},
			{Control: "sca", Verdict: norn.Fail}, {Control: "secrets", Verdict: norn.Pass},
		}},
		Unclassified: true,
		NoDescriptor: true,
		Found: []Found{
			{Kind: "python", Files: "app/requirements.txt", Did: "sca"},
			{Kind: "go", Files: "checkout/go.mod", Did: "sca · gosec off · govulncheck off"},
			{Kind: "npm", Files: "web/package-lock.json · web/package.json", Did: "sca"},
			{Kind: "copied JavaScript", Files: "app/static/js/jquery.min.js · web/static/js/jquery.min.js", Did: "retirejs"},
			{Kind: "Kubernetes", Files: "deploy/pod.yaml", Did: "iac"},
			{Kind: "Dockerfile", Files: "app/Dockerfile", Did: "iac · images off"},
		},
		Unexamined: []Unexamined{
			{Component: "demo", Files: "checkout/go.mod", Why: "gosec needs Go"},
			{Component: "demo", Files: "checkout/go.mod", Why: "govulncheck needs Go"},
		},
	}
}

// goldenZeroConfigNarrowData is goldenZeroConfigData with the FOUND rows a scan of the demo's tree
// prints, with the full path list on each row. The last row's first path is one cell too long to sit beside
// its count at 80 columns. Like the demo's tree, it holds two files over Semgrep's size limit, which
// the caveats count, name and give one reason for.
func goldenZeroConfigNarrowData() Data {
	d := goldenZeroConfigData()
	found := func(kind, did string, paths ...string) Found {
		return Found{Kind: kind, Files: scaffold.PathList(paths), Paths: paths, Did: did}
	}
	d.Found = []Found{
		found("python", "sca", "app/requirements.txt"),
		found("go", "sca · gosec · govulncheck", "checkout/go.mod"),
		found("npm", "sca", "web/package-lock.json", "web/package.json", "worker/package-lock.json", "worker/package.json"),
		found("copied JavaScript", "retirejs", "app/static/js/jquery.min.js", "web/static/js/jquery.min.js"),
		found("Kubernetes", "iac", "deploy/pod.yaml"),
		found("Dockerfile", "iac · images off", "app/Dockerfile"),
		found("SARIF", "imports off", "reports/bandit.sarif"),
		found("SARIF from CI", "imports off", ".github/workflows/draugr.yml", ".github/workflows/refresh-demo.yml"),
	}
	d.Unexamined = nil
	const oversize = "over 1 MB, not scanned · split it if it is source" + ignorehint.Or
	d.Run.Inputs = []engine.InputCoverage{{Component: "demo", Control: "sast", Scanners: []string{"semgrep"},
		Unread: []engine.UnreadInput{
			{Repository: "demo", Path: ".draugr/out/report.html", Reason: oversize},
			{Repository: "demo", Path: ".draugr/out/sbom-project.cdx.json", Reason: oversize},
		}}}
	return d
}

// goldenCleanData pins the other frame users see: nothing found, and the report has to say so
// without implying more than it checked.
// goldenErrorsData is a run that could not reach most of what it was given: three images named by
// digest on a registry that wants a login, one of them declared by two components, an image on a
// second registry that declines the credential this machine holds, and a repository that does not
// exist, beside an image that was read.
func goldenErrorsData() Data {
	d := refusedRun()
	d.Project = "mesh-platform"
	d.Run.Controls = map[string]plugin.ControlResult{
		"images": {Control: "images", Report: sarif.Report{Tool: "trivy"}},
		"sca":    {Control: "sca", Report: sarif.Report{Tool: "trivy"}},
	}
	d.Run.ScanErrors = map[string][]string{}
	for _, o := range d.Run.Targets {
		if o.Status != engine.TargetFailed {
			continue
		}
		control := "images"
		if o.Kind == "repository" {
			control = "sca"
		}
		d.Run.ScanErrors[control] = append(d.Run.ScanErrors[control], o.Detail)
		for _, c := range o.Components {
			d.Run.Stats.Failures = append(d.Run.Stats.Failures,
				engine.Unscanned{Control: control, Component: c, Kind: o.Kind, Target: o.Target, Detail: o.Detail})
		}
	}
	d.Verdict = norn.Result{Verdict: norn.Fail, Controls: []norn.ControlOutcome{
		{Control: "images", Verdict: norn.Pass}, {Control: "sca", Verdict: norn.Pass},
	}}
	d.Components = []ComponentVerdict{
		{Name: "billing", Verdict: norn.Pass, Declared: map[string]int{"image": 1, "repository": 1},
			Unscanned: failuresOf(d, "billing")},
		{Name: "ingress", Verdict: norn.Pass, Declared: map[string]int{"image": 2}, Unscanned: failuresOf(d, "ingress")},
		{Name: "mesh", Verdict: norn.Pass, Declared: map[string]int{"image": 3}, Unscanned: failuresOf(d, "mesh")},
	}
	return d
}

// failuresOf is what the run could not read of one component's targets.
func failuresOf(d Data, component string) []engine.Unscanned {
	var out []engine.Unscanned
	for _, f := range d.Run.Stats.Failures {
		if f.Component == component {
			out = append(out, f)
		}
	}
	return out
}

func goldenCleanData() Data {
	return Data{
		Project: "my-app",
		Release: saga.Release{Version: "1.0"},
		Run: engine.Result{Controls: map[string]plugin.ControlResult{
			"images": {Control: "images", Report: sarif.Report{Tool: "trivy"}},
		}},
		Verdict: norn.Result{Verdict: norn.Pass, Controls: []norn.ControlOutcome{
			{Control: "images", Verdict: norn.Pass},
		}},
	}
}

// suppressedLicenses appends the two set-aside findings the Suppressed count refers to, set aside
// by exclusions at two lines: one whose git history names a commit and one in a shallow clone
// whose history is unavailable, because the decisions block renders them differently and an
// element the fixture omits is an element the golden does not pin.
func suppressedLicenses(base []sarif.Result) []sarif.Result {
	return append(append([]sarif.Result{}, base...),
		sarif.Result{RuleID: "license/GPL-3.0-only/x", Level: sarif.LevelWarning,
			Location: sarif.Location{URI: "go.mod"},
			Suppression: &sarif.Suppression{Kind: "external",
				Justification: "legal reviewed; we do not distribute", Source: "draugr.saga.yaml", Line: 22}},
		sarif.Result{RuleID: "license/GPL-3.0-only/y", Level: sarif.LevelWarning,
			Location: sarif.Location{URI: "go.mod"},
			Suppression: &sarif.Suppression{Kind: "external", Justification: "same package tree",
				Source: "draugr.saga.yaml", Line: 26}})
}

// goldenExclusions is the descriptor block's account of the two exclusions above: git's record of
// each line, as a scan records it.
func goldenExclusions() *skald.DescriptorRef {
	return &skald.DescriptorRef{Exclusions: []skald.Exclusion{
		{Source: "draugr.saga.yaml", Line: 22, Reason: "legal reviewed; we do not distribute",
			GitHistory: &saga.LineHistory{Path: "draugr.saga.yaml",
				Commit: "4f2a9c1e0b3d5f7a9c1e0b3d5f7a9c1e0b3d5f7a", Author: "Ada Lovelace",
				Date: "2026-09-14T10:02:11+02:00"}},
		{Source: "draugr.saga.yaml", Line: 26, Reason: "same package tree",
			GitHistory: &saga.LineHistory{Path: "draugr.saga.yaml",
				Unavailable: "the line is older than the shallow clone's history; fetch full history"}},
		{Source: "draugr.saga.yaml", Line: 31, Reason: "waiting on the upstream release"},
	}}
}

// goldenEnrichedData is a run whose severities were raised by exploitability data.
//
// A separate case rather than a change to "full" on purpose: the layout in "full" is the one
// quoted in the README, the docs and the demo screenshot, and enrichment is off by default, so
// none of those should move because this shipped. If this case ever has to edit "full", that is
// the signal to go and refresh them.
func goldenEnrichedData() Data {
	fetched := time.Date(2026, 8, 1, 9, 12, 0, 0, time.UTC)
	sca := []sarif.Result{
		{RuleID: "CVE-2024-3094", Level: sarif.LevelError, Score: 8.1, HasScore: true, Priority: "P1",
			Tool: "trivy", Location: sarif.Location{URI: "go.mod", StartLine: 12},
			Message: "xz: malicious code in the upstream tarballs",
			Package: &sarif.Package{Name: "github.com/ulikunitz/xz", Version: "0.5.11", FixedVersion: "0.5.12"},
			Escalation: &sarif.Escalation{
				From: sarif.SeverityHigh, To: sarif.SeverityCritical,
				Signal: "kev", Detail: "on KEV", AsOf: "2026-08-01",
			}},
		{RuleID: "CVE-2019-20477", Level: sarif.LevelWarning, Score: 6.5, HasScore: true, Priority: "P1",
			Tool: "trivy", Location: sarif.Location{URI: "app/requirements.txt", StartLine: 4},
			Message: "PyYAML: command execution through python/object/apply constructor",
			Package: &sarif.Package{Name: "PyYAML", Version: "3.13", FixedVersion: "5.2"},
			Escalation: &sarif.Escalation{
				From: sarif.SeverityMedium, To: sarif.SeverityHigh,
				Signal: "epss", Detail: "EPSS 0.87", AsOf: "2026-08-02",
			}},
		// Not everything moves. A run where every row carries a note would not show that the
		// note means something.
		{RuleID: "CVE-2018-1000656", Level: sarif.LevelWarning, Score: 7.5, HasScore: true, Priority: "P2",
			Tool: "trivy", Location: sarif.Location{URI: "app/requirements.txt", StartLine: 2},
			Message: "python-flask: Denial of Service via crafted JSON file",
			Package: &sarif.Package{Name: "flask", Version: "0.12.2", FixedVersion: "0.12.3"}},
	}
	run := engine.Result{
		Controls: map[string]plugin.ControlResult{
			"sca": {Control: "sca", Report: sarif.Report{Tool: "trivy", Results: sca}},
		},
	}
	return Data{
		Project: "acme-api",
		Release: saga.Release{Version: "1.4.0"},
		Run:     run,
		Verdict: norn.Result{Verdict: norn.Fail, Controls: []norn.ControlOutcome{
			{Control: "sca", Verdict: norn.Fail, Counts: sarif.Counts{Error: 2, Warning: 1}},
		}},
		Exploitability: []FeedProvenance{
			{Name: "kev", URL: "https://www.cisa.gov/…/known_exploited_vulnerabilities.json",
				FetchedAt: fetched, SHA256: "15b44d7c9c5713e2f5b1a0c4d8e93a76b1c0f2d3e4a5b6c7d8e9f0a1b2c3d4e5"},
			// Three days old against a 24-hour bar: the report says so, not just the log of the
			// run that produced it.
			{Name: "epss", URL: "https://epss.empiricalsecurity.com/epss_scores-current.csv.gz",
				FetchedAt: fetched.Add(-72 * time.Hour), SHA256: "41c20e9dc3cf8a71e0d2b3c4f5a6978899aabbccddeeff00112233445566778", Stale: true},
		},
	}
}

// goldenGroupedData is the full fixture rendered the way `draugr scan` renders it.
func goldenGroupedData() Data {
	d := goldenFullData()
	d.View = ViewActions
	// Two per list, fewer than the code list holds, so a list's "and N more" line is pinned too.
	d.TopN = 2
	return d
}

// goldenEvidenceData is the full fixture rendered with --evidence.
// goldenCompactData is the dense listing: one line per finding, for a reader who already knows
// what they are looking at.
func goldenCompactData() Data {
	d := goldenGroupedData()
	d.View = ViewCompact
	// The findings cut, not the grouped view's per-list one.
	d.TopN = goldenFullData().TopN
	return d
}

func goldenEvidenceData() Data {
	d := goldenGroupedData()
	d.Evidence = true
	// One verified build and one Draugr cannot vouch for, because the evidence block renders them
	// on separate rows and nothing else exercises that path. It went unrendered in every golden
	// until a real scan showed the row printing its own label beside the column's.
	d.Tools = []ToolBuild{
		{Name: "trivy", Version: "0.69.3", Level: "pinned"},
		{Name: "semgrep", Version: "1.169.0", Level: "external",
			Reason: "found on PATH; Draugr can install a pinned build"},
	}
	d.Run.Stats.Data = []engine.ScannerData{
		{Tool: "trivy", DataState: plugin.DataState{Name: "vulnerability database", Version: "schema 2",
			Published:  time.Date(2026, 10, 10, 18, 59, 50, 0, time.UTC),
			Downloaded: time.Date(2026, 10, 11, 0, 2, 0, 0, time.UTC)}},
		{Tool: "retire", DataState: plugin.DataState{Name: "advisory database",
			Downloaded: time.Date(2026, 10, 11, 15, 38, 29, 0, time.UTC)}},
	}
	// A descriptor of every kind of source: the root, a fragment, and a configuration file at each
	// level that supplied a control default. The Descriptor section and the evidence row are the
	// only places a run under --evidence names them, and nothing else pins either.
	desc := *goldenExclusions()
	desc.Digest = "sha256:5768228be713b4eb379bbd06d25aab6300d2cdecced48dab21717761f5062e2f"
	desc.Sources = []skald.DescriptorSource{
		{Path: "draugr.saga.yaml", Root: true,
			Digest: "sha256:21f1945335b5ecefd4eb7d7139635e2a047d2e9aefebf26657590734d92e989d"},
		{Path: "security/exclusions.saga-fragment.yaml",
			Digest: "sha256:8ba02e9af9a5c0b1d2e3f405162738495a6b7c8d9e0f1a2b3c4d5e6f708192a3"},
		{Path: "~/.draugr/config.yaml", Config: "machine",
			Digest: "sha256:ada4ea46d4fc76f6faa97f581e88833b0da9a9c97b6505315d6e82a681f30193"},
		{Path: "./draugr.config.yaml", Config: "project",
			Digest: "sha256:5053be34ab493cdd9ca2bde27b38e02ce2525aa5779ace5e324ae872abd7572f"},
	}
	desc.Contributed = map[string][]string{
		"secrets.gitleaks.config":  {"~/.draugr/config.yaml"},
		"secrets.gitleaks.history": {"./draugr.config.yaml"},
	}
	d.Descriptor = &desc
	return d
}

// pastesConsoleOutput is every markdown file that quotes what the console prints, and the list the
// golden's failure message tells a reader to refresh.
//
// A file quoting the layout with nothing tracking it is how two pages came to show output the
// renderer had stopped producing. Neither was in the checklist, so neither was refreshed, and
// nothing failed: a stale paste is valid markdown that reads correctly to everybody who does not
// run the command beside it.
//
// A page may leave this list by describing the shape instead of pasting a run, which is what a
// concept page usually wants anyway. It may not leave it by staying pasted and unlisted.
var pastesConsoleOutput = map[string]bool{
	"docs/concepts/verdict-and-gating.md": true,
	"docs/getting-started/first-saga.md":  true,
	"docs/getting-started/quickstart.md":  true,
	"docs/getting-started/tutorial.md":    true,
	"docs/guides/importing-sarif.md":      true,
	"docs/guides/monorepos.md":            true,
	"docs/guides/pre-commit.md":           true,
	"docs/guides/provenance.md":           true,
	"docs/reference/cli.md":               true,
	"internal/controllers/iac.md":         true,
	"internal/controllers/cloud.md":       true,
	"internal/controllers/secrets.md":     true,
	"internal/controllers/sast.md":        true,
}

// consoleShapes are strings only this renderer produces, so a fence carrying one is a paste rather
// than a shell session or a scanner's own output.
var consoleShapes = []string{
	"DRAUGR  ", "FIX FIRST", "WHAT TO DO", "CONTROLS", "COMPONENTS", "MEASURED AGAINST",
	"CAVEATS  do not fail the run", "targets not reached", "NOT CHECKED", "REACHABILITY",
	"raised from ", "lowered from ",
	"suppressed by config.exclude",
}

func TestEveryPasteOfTheConsoleIsTracked(t *testing.T) {
	root := filepath.Join("..", "..")
	var docs, pasted []string
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			// The changelog records what output looked like at a release, which is the one place
			// a stale paste is the correct content.
			if d.Name() == ".git" || d.Name() == "node_modules" || d.Name() == "changelog.d" {
				return fs.SkipDir
			}
			return nil
		}
		if filepath.Ext(path) != ".md" {
			return nil
		}
		rel, relErr := filepath.Rel(root, path)
		if relErr != nil {
			return relErr
		}
		rel = filepath.ToSlash(rel)
		if rel == "CHANGELOG.md" {
			return nil
		}
		docs = append(docs, rel)
		return nil
	})
	if err != nil {
		t.Fatalf("walking the repository: %v", err)
	}

	// Read after the walk rather than inside it, so nothing here opens a path the walk is still
	// resolving.
	for _, rel := range docs {
		// #nosec G304 -- a path this test collected from this repository's own tree.
		body, readErr := os.ReadFile(filepath.Join(root, rel))
		if readErr != nil {
			t.Fatalf("reading %s: %v", rel, readErr)
		}
		if fencedConsole(string(body)) {
			pasted = append(pasted, rel)
		}
	}

	for _, rel := range pasted {
		if !pastesConsoleOutput[rel] {
			t.Errorf("%s pastes console output and nothing tracks it.\n"+
				"Either describe the shape instead of pasting a run, which is what a concept page\n"+
				"usually wants, or add it to pastesConsoleOutput and to the checklist in\n"+
				"goldenMismatch so a layout change reaches it.", rel)
		}
	}
	for rel := range pastesConsoleOutput {
		if !slices.Contains(pasted, rel) {
			t.Errorf("%s is listed as pasting console output and no longer does. Remove it from\n"+
				"pastesConsoleOutput and from the checklist in goldenMismatch, so the list stays\n"+
				"the set of files a layout change actually invalidates.", rel)
		}
	}
}

// retiredShapes are strings this renderer used to produce and does not any more, wherever they
// appear inside a fenced block.
//
// The paste tracking says which documents quote a run; nothing said whether what they quote is
// still what the tool prints, and a document holding a layout from two releases ago reads as
// current to everybody except the person who changed it. These are cheap to check and they are
// exactly what goes stale.
var retiredShapes = []string{
	"Draugr · ", "Priorities:", "Fix first (", "Fix first · ",
	"↑ ranked as ", "↓ ranked as ", "more finding(s)", "NOT MEASURED",
	"UNREAD  dependency files and Terraform modules",
}

// retiredHeadings are the section labels this renderer used to write, matched on the whole line.
//
// On the whole line because the words are ordinary: a Go struct literal and an MCP answer both say
// "Controls:" and neither is quoting this renderer. What made them headings was standing alone.
var retiredHeadings = []string{
	"Controls:", "Components:", "Reachability:", "Measured against:", "Not measured:",
	"Not checked:",
}

// TestNoPasteShowsAShapeTheRendererRetired reads every fenced block in the repository, not only the
// ones tracked as pastes: a block quoting a layout old enough carries none of the strings that
// identify a paste today, so the tracking cannot see it and this is what does.
func TestNoPasteShowsAShapeTheRendererRetired(t *testing.T) {
	for rel, body := range documents(t) {
		inFence := false
		for i, line := range strings.Split(body, "\n") {
			if strings.HasPrefix(strings.TrimSpace(line), "```") ||
				strings.HasPrefix(strings.TrimSpace(line), "~~~") {
				inFence = !inFence
				continue
			}
			if !inFence {
				continue
			}
			stale := ""
			for _, shape := range retiredShapes {
				if strings.Contains(line, shape) {
					stale = shape
				}
			}
			for _, heading := range retiredHeadings {
				if strings.TrimSpace(line) == heading {
					stale = heading
				}
			}
			if stale == "" {
				continue
			}
			t.Errorf("%s:%d quotes %q, which this renderer no longer prints:\n  %s\n"+
				"Refresh it from a real run (make examples). If the shape is gone for good, take it\n"+
				"out of retiredShapes so the list stays what a stale document would be holding.",
				rel, i+1, stale, strings.TrimSpace(line))
		}
	}
}

// consolePasteWidth is how wide a quoted run may be.
//
// The same width every sentence Draugr prints is held to, and about what a code block shows before
// it scrolls sideways in a README on github.com. Past it the columns on the right are off the
// screen, and the rightmost is the one carrying what to do about the finding, so the example
// teaches the opposite of what it was pasted to teach.
//
// A real run is allowed to be wider than this; a pasted example is not. Choose a narrower run.
const consolePasteWidth = 96

// TestAPastedRunFitsWhereItIsRead holds every quoted run to that width.
func TestAPastedRunFitsWhereItIsRead(t *testing.T) {
	placeholder := regexp.MustCompile(`<[a-z][^>]*>`)
	for rel, body := range documents(t) {
		inFence, fence, at := false, []string{}, 0
		for i, line := range strings.Split(body, "\n") {
			if strings.HasPrefix(strings.TrimSpace(line), "```") ||
				strings.HasPrefix(strings.TrimSpace(line), "~~~") {
				if inFence && pastesARun(fence, placeholder) {
					for n, quoted := range fence {
						if w := utf8.RuneCountInString(quoted); w > consolePasteWidth {
							t.Errorf("%s:%d is %d cells wide, past the %d a reader sees:\n  %s",
								rel, at+n+1, w, consolePasteWidth, quoted)
						}
					}
				}
				inFence, fence, at = !inFence, nil, i+1
				continue
			}
			if inFence {
				fence = append(fence, line)
			}
		}
	}
}

// documents reads every markdown file in the repository, keyed by its path.
//
// The changelog records what output looked like at a release, which is the one place a stale paste
// is the correct content.
func documents(t *testing.T) map[string]string {
	t.Helper()
	root := filepath.Join("..", "..")
	out, found := map[string]string{}, []string{}
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if d.Name() == ".git" || d.Name() == "node_modules" || d.Name() == "changelog.d" {
				return fs.SkipDir
			}
			return nil
		}
		if filepath.Ext(path) != ".md" {
			return nil
		}
		rel, relErr := filepath.Rel(root, path)
		if relErr != nil {
			return relErr
		}
		rel = filepath.ToSlash(rel)
		if rel == "CHANGELOG.md" {
			return nil
		}
		found = append(found, rel)
		return nil
	})
	if err != nil {
		t.Fatalf("walking the repository: %v", err)
	}
	// Read after the walk rather than inside it, so nothing here opens a path the walk is still
	// resolving.
	for _, rel := range found {
		// #nosec G304 -- a path this test collected from this repository's own tree.
		body, readErr := os.ReadFile(filepath.Join(root, rel))
		if readErr != nil {
			t.Fatalf("reading %s: %v", rel, readErr)
		}
		out[rel] = string(body)
	}
	return out
}

// fencedConsole reports whether a fenced block in this document pastes a run.
//
// A block written as a schematic does not count, and is recognized by its placeholders. A layout
// change does not invalidate `<band>  <the action>  <control> · <n> findings`, which is the whole
// reason to write one: it says what the shape is without claiming to be a scan.
func fencedConsole(doc string) bool {
	placeholder := regexp.MustCompile(`<[a-z][^>]*>`)
	var fence []string
	inFence := false
	for _, line := range strings.Split(doc, "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "```") || strings.HasPrefix(trimmed, "~~~") {
			if inFence && pastesARun(fence, placeholder) {
				return true
			}
			inFence = !inFence
			fence = nil
			continue
		}
		if inFence {
			fence = append(fence, line)
		}
	}
	return inFence && pastesARun(fence, placeholder)
}

// printedPlaceholders are angle-bracketed words the renderer itself prints, so a real run carries
// them and they say nothing about whether a block is a schematic.
var printedPlaceholders = append([]string{"draugr explain <rule>", "--report html -o <dir>", "from a run with -o <dir>"},
	excludeEntry...)

func pastesARun(fence []string, placeholder *regexp.Regexp) bool {
	carries := false
	for _, line := range fence {
		probe := line
		for _, printed := range printedPlaceholders {
			probe = strings.ReplaceAll(probe, printed, "")
		}
		if placeholder.MatchString(probe) {
			return false
		}
		for _, shape := range consoleShapes {
			if strings.Contains(line, shape) {
				carries = true
			}
		}
	}
	return carries
}

// explain reads the run's report, so the TRY row offering it says what it needs on a run that wrote
// none, and says no more on a run that wrote one: the reader's next command must be one that works.
func TestTryOffersExplainWithTheReportItReads(t *testing.T) {
	without := renderConsole(t, goldenFullData())
	if !strings.Contains(without, "what a rule means and how to fix it, from .draugr/out") {
		t.Errorf("a run that wrote no report offers explain bare:\n%s", without)
	}
	with := renderConsole(t, withReports(goldenFullData(), ".draugr/out", "json", "sarif"))
	if !strings.Contains(with, "what a rule means and how to fix it\n") || strings.Contains(with, "from .draugr/out") {
		t.Errorf("a run that wrote a report where explain looks asks for one:\n%s", with)
	}
	// Written somewhere explain does not look, the row names the file to hand it.
	elsewhere := renderConsole(t, withReports(goldenFullData(), "out", "json", "sarif"))
	if !strings.Contains(elsewhere, "draugr explain <rule> -r out/results.sarif") {
		t.Errorf("a run that wrote its report elsewhere offers explain without it:\n%s", elsewhere)
	}
	for _, d := range []Data{withReports(goldenFullData(), ".draugr/out", "json", "sarif"),
		withReports(goldenFullData(), "out", "json", "sarif"), goldenFullData()} {
		if got := renderConsole(t, d); strings.Contains(got, explainReadsSays) {
			t.Errorf("a run with nothing to add to --report for explain is offered a run:\n%s", got)
		}
	}
}

// A run with no -o whose descriptor's file publisher writes the SARIF names that file, and sends the
// reader to .draugr/out only when nothing this run wrote is anywhere else.
func TestTryOffersExplainWithTheSARIFAPublisherWrites(t *testing.T) {
	d := goldenFullData()
	d.PublishedSARIF = filepath.Join("elsewhere", "out", "results.sarif")
	got := renderConsole(t, d)
	if !strings.Contains(got, "draugr explain <rule> -r elsewhere/out/results.sarif") || strings.Contains(got, "from .draugr/out") {
		t.Errorf("a run whose publisher wrote the SARIF elsewhere sends explain to .draugr/out:\n%s", got)
	}
	// Written where explain looks, under the name it looks for, the row needs no -r.
	d.PublishedSARIF = filepath.Join(".draugr", "out", "results.sarif")
	got = renderConsole(t, d)
	if !strings.Contains(got, "what a rule means and how to fix it\n") || strings.Contains(got, " -r ") {
		t.Errorf("a run whose publisher wrote where explain looks is given -r:\n%s", got)
	}
	// Renamed, explain does not find it by itself.
	d.PublishedSARIF = filepath.Join(".draugr", "out", "app.sarif")
	if got = renderConsole(t, d); !strings.Contains(got, "draugr explain <rule> -r .draugr/out/app.sarif") {
		t.Errorf("a renamed SARIF is offered without -r:\n%s", got)
	}
	// -o is what the run wrote itself, and the console names that.
	d = withReports(goldenFullData(), "out", "json", "sarif")
	d.PublishedSARIF = filepath.Join("elsewhere", "out", "results.sarif")
	if got = renderConsole(t, d); !strings.Contains(got, "draugr explain <rule> -r out/results.sarif") {
		t.Errorf("a run with -o is sent to its publisher's copy:\n%s", got)
	}
}

// A run that wrote reports with -o but left sarif out of --report has no file for explain to read,
// so TRY gives the run that writes it, keeping the formats and the directory the reader chose, ahead
// of the explain row that reads it. Both where explain looks without -r and where it does not.
func TestTryGivesTheRunExplainNeedsWhenTheReportsLeaveOutSarif(t *testing.T) {
	for _, c := range []struct {
		dir     string
		formats []string
		want    []string
	}{
		{"out", []string{"html"}, []string{
			"--report html,sarif -o out " + explainReadsSays,
			"draugr explain <rule> -r out/results.sarif what a rule means and how to fix it",
		}},
		{".draugr/out", []string{"json", "html"}, []string{
			"--report json,html,sarif -o .draugr/out " + explainReadsSays,
			"draugr explain <rule> what a rule means and how to fix it",
		}},
	} {
		rows := tryRows(renderConsole(t, withReports(goldenFullData(), c.dir, c.formats...)))
		i := slices.IndexFunc(rows, func(r string) bool { return strings.HasPrefix(r, "--report ") })
		if i < 0 || i+len(c.want) > len(rows) || !slices.Equal(rows[i:i+len(c.want)], c.want) {
			t.Errorf("-o %s --report %s: TRY = %q, want it to hold %q", c.dir, strings.Join(c.formats, ","), rows, c.want)
		}
	}
}

// Each palette pinned in full color, on the run the CLI renders by default. The goldens above are
// plain text, which is what a pipe gets, so without these a palette could lose a role's color, or
// draw one role in another's, with every golden still passing.
func TestConsoleGoldenInEachPalette(t *testing.T) {
	for _, pal := range tui.Palettes() {
		t.Run(string(pal), func(t *testing.T) {
			t.Setenv("COLUMNS", "")
			paint := tui.FullColorPainter().In(pal)
			var b bytes.Buffer
			if err := (consoleReporter{paint: &paint}).Render(&b, goldenGroupedData()); err != nil {
				t.Fatal(err)
			}
			assertGolden(t, filepath.Join("testdata", "palette-"+string(pal)+".golden"), b.Bytes())
		})
	}
}

// A golden rendered at a width is held to it: a row never wraps, so a line wider than the terminal
// is one the terminal breaks wherever the column runs out, often mid-word. The golden alone would
// pin such a line as the layout rather than catch it.
func TestANarrowGoldenFitsItsWidth(t *testing.T) {
	paths, err := filepath.Glob(filepath.Join("testdata", "console-*-80.golden"))
	if err != nil || len(paths) == 0 {
		t.Fatalf("no 80-column goldens found (%v)", err)
	}
	for _, path := range paths {
		b, err := os.ReadFile(path) // #nosec G304 -- a fixed pattern under testdata/
		if err != nil {
			t.Fatal(err)
		}
		for i, line := range strings.Split(string(b), "\n") {
			if n := utf8.RuneCountInString(line); n > 80 {
				t.Errorf("%s:%d is %d columns wide on an 80-column terminal: %q", path, i+1, n, line)
			}
		}
	}
}
