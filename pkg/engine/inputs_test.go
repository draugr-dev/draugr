package engine

import (
	"context"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/draugr-dev/draugr/internal/manifests"
	"github.com/draugr-dev/draugr/pkg/plugin"
	"github.com/draugr-dev/draugr/pkg/saga"
	"github.com/draugr-dev/draugr/pkg/sarif"
)

// inputScanner reports, for each repository, the inputs a test gives it.
type inputScanner struct {
	name   string
	inputs map[string][]sarif.Input
}

func (s inputScanner) Info() plugin.ScannerInfo {
	return plugin.ScannerInfo{
		Name: s.name, Controls: []string{"sca"}, TargetKinds: []plugin.TargetKind{plugin.TargetRepository},
	}
}

func (s inputScanner) Scan(_ context.Context, target plugin.Target, _ plugin.Config) (sarif.Report, error) {
	repo, _ := target.(plugin.RepositoryTarget)
	var out []sarif.Input
	for _, in := range s.inputs[repo.URL] {
		in.Scanner, in.Repository = s.name, repo.URL
		out = append(out, in)
	}
	return sarif.Report{Tool: s.name, Inputs: out}, nil
}

// inputController plans every scanner over every repository a component declares.
type inputController struct{ scanners []string }

func (c inputController) Info() plugin.ControllerInfo {
	return plugin.ControllerInfo{Name: "sca", Scope: plugin.ScopeComponent, DefaultScanners: c.scanners}
}

func (c inputController) Plan(_ saga.Model, comp *saga.Component) ([]plugin.ScanJob, error) {
	if comp == nil {
		return nil, nil
	}
	var jobs []plugin.ScanJob
	for _, r := range comp.Repositories {
		for _, s := range c.scanners {
			jobs = append(jobs, plugin.ScanJob{Scanner: s, Target: plugin.RepositoryTarget{URL: r.URL}})
		}
	}
	return jobs, nil
}

func (c inputController) Aggregate(reports []sarif.Report) (plugin.ControlResult, error) {
	return plugin.ControlResult{Control: "sca", Report: sarif.Merge(reports...)}, nil
}

// Two components, two repositories each side of a shared one, and two scanners. Every way the
// coverage could collapse is present: a file one scanner read and the other did not, which is
// recorded as that scanner's miss and is not unread, the same path in two repositories, and one
// repository scanned once for two components.
func TestRunReportsWhatNoScanOfAComponentRead(t *testing.T) {
	trivy := inputScanner{name: "trivy-fs", inputs: map[string][]sarif.Input{
		"api": {
			{Path: "requirements.txt", Packages: 4},
			{Path: "requirements-dev.txt", Unread: "no packages read"},
			{Path: "pyproject.toml", Unread: "no lockfile"},
		},
		"web":    {{Path: "package.json", Unread: "no lockfile"}},
		"shared": {{Path: "go.mod", Packages: 9}},
	}}
	grype := inputScanner{name: "grype-fs", inputs: map[string][]sarif.Input{
		"api": {
			{Path: "requirements.txt", Packages: 4},
			{Path: "requirements-dev.txt", Packages: 2},
			{Path: "pyproject.toml", Unread: "no lockfile"},
		},
		"web": {{Path: "package.json", Unread: "no lockfile"}},
	}}
	reg := NewRegistry()
	reg.RegisterController(inputController{scanners: []string{"trivy-fs", "grype-fs"}})
	reg.RegisterScanner(trivy)
	reg.RegisterScanner(grype)
	model := saga.Model{
		Config: saga.Config{Controls: map[string]saga.ControllerSettings{"sca": {"enabled": true}}},
		Components: []saga.Component{
			{Name: "backend", Repositories: []saga.Repository{{URL: "api"}, {URL: "shared"}}},
			{Name: "frontend", Repositories: []saga.Repository{{URL: "web"}, {URL: "shared"}}},
		},
	}
	res, err := New(reg).Run(context.Background(), model)
	if err != nil {
		t.Fatal(err)
	}
	want := []InputCoverage{
		{
			Component: "backend", Control: "sca", Scanners: []string{"grype-fs", "trivy-fs"}, Read: 3,
			Unread: []UnreadInput{{Repository: "api", Path: "pyproject.toml", Reason: "no lockfile"}},
			Missed: []MissedInput{{Repository: "api", Path: "requirements-dev.txt", Scanner: "trivy-fs", Reason: "no packages read"}},
		},
		{
			Component: "frontend", Control: "sca", Scanners: []string{"grype-fs", "trivy-fs"}, Read: 1,
			Unread: []UnreadInput{{Repository: "web", Path: "package.json", Reason: "no lockfile"}},
		},
	}
	if !reflect.DeepEqual(res.Inputs, want) {
		t.Errorf("Inputs =\n%+v\nwant\n%+v", res.Inputs, want)
	}
}

// A scan that read every dependency file says so: coverage with a count and nothing unread, which
// is a different statement from no coverage at all.
func TestRunSaysWhenEveryFileWasRead(t *testing.T) {
	reg := NewRegistry()
	reg.RegisterController(inputController{scanners: []string{"trivy-fs"}})
	reg.RegisterScanner(inputScanner{name: "trivy-fs", inputs: map[string][]sarif.Input{
		"api": {{Path: "go.mod", Packages: 9}},
	}})
	model := saga.Model{
		Config:     saga.Config{Controls: map[string]saga.ControllerSettings{"sca": {"enabled": true}}},
		Components: []saga.Component{{Name: "api", Repositories: []saga.Repository{{URL: "api"}}}},
	}
	res, err := New(reg).Run(context.Background(), model)
	if err != nil {
		t.Fatal(err)
	}
	want := []InputCoverage{{Component: "api", Control: "sca", Scanners: []string{"trivy-fs"}, Read: 1}}
	if !reflect.DeepEqual(res.Inputs, want) {
		t.Errorf("Inputs = %+v, want %+v", res.Inputs, want)
	}
}

func TestStampingInputsLeavesTheCachedReportAlone(t *testing.T) {
	e := &Engine{}
	cached := sarif.Report{Inputs: []sarif.Input{{Scanner: "trivy-fs", Path: "go.mod"}}}
	got := e.stampJobFields(cached, PlannedJob{Component: "api"})
	if got.Inputs[0].Component != "api" {
		t.Errorf("stamped input = %+v", got.Inputs[0])
	}
	if cached.Inputs[0].Component != "" {
		t.Errorf("the cached report was mutated: %+v", cached.Inputs[0])
	}
}

// A scanner that read a file in one pass and listed it unread in another read it; only another
// scanner's miss is recorded. Among one scanner's reasons for a file, and among the reasons for a
// file no scanner read, a reason naming a cause is kept over "no packages read".
func TestInputCoverageCountsAScannerThatReadAFileAsHavingReadIt(t *testing.T) {
	byCtl := map[string][]sarif.Report{"sca": {
		{Inputs: []sarif.Input{
			{Scanner: "a", Component: "c", Repository: "r", Path: "x", Packages: 2},
			{Scanner: "a", Component: "c", Repository: "r", Path: "x", Unread: "not parsed: y"},
			{Scanner: "a", Component: "c", Repository: "r", Path: "z", Packages: 1},
			{Scanner: "a", Component: "c", Repository: "r", Path: "w", Unread: "not parsed: v"},
		}},
		{Inputs: []sarif.Input{
			{Scanner: "b", Component: "c", Repository: "r", Path: "x", Packages: 2},
			{Scanner: "b", Component: "c", Repository: "r", Path: "z", Unread: "no packages read"},
			{Scanner: "b", Component: "c", Repository: "r", Path: "z", Unread: "not parsed: y"},
			{Scanner: "b", Component: "c", Repository: "r", Path: "w", Unread: "no packages read"},
		}},
	}}
	want := []InputCoverage{{Component: "c", Control: "sca", Scanners: []string{"a", "b"}, Read: 2,
		Unread: []UnreadInput{{Repository: "r", Path: "w", Reason: "not parsed: v"}},
		Missed: []MissedInput{{Repository: "r", Path: "z", Scanner: "b", Reason: "not parsed: y"}}}}
	if got := inputCoverage(byCtl); !reflect.DeepEqual(got, want) {
		t.Errorf("coverage =\n%+v\nwant\n%+v", got, want)
	}
}

// The reason is stable whichever scanner finished first.
func TestInputCoveragePrefersOneReasonDeterministically(t *testing.T) {
	byCtl := map[string][]sarif.Report{"sca": {
		{Inputs: []sarif.Input{{Scanner: "b", Component: "c", Path: "x", Unread: "no packages read"}}},
		{Inputs: []sarif.Input{{Scanner: "a", Component: "c", Path: "x", Unread: "no lockfile"}}},
	}}
	got := inputCoverage(byCtl)
	if len(got) != 1 || len(got[0].Unread) != 1 || got[0].Unread[0].Reason != "no lockfile" {
		t.Errorf("coverage = %+v", got)
	}
}

// A file a scanner read in part is counted as read and listed with what was not read, unless
// another scanner of the control read all of it. Two components, each with its own repository and
// the same path in it, so neither component's answer stands for the other's.
func TestInputCoverageListsAFileReadInPart(t *testing.T) {
	const partly = "1 requirement not pinned: urllib3"
	byCtl := map[string][]sarif.Report{"sca": {
		{Inputs: []sarif.Input{
			{Scanner: "trivy-fs", Component: "api", Repository: "api", Path: "requirements.txt", Packages: 1, Unread: partly},
			{Scanner: "trivy-fs", Component: "worker", Repository: "worker", Path: "requirements.txt", Packages: 1, Unread: partly},
			{Scanner: "trivy-fs", Component: "worker", Repository: "worker", Path: "requirements-dev.txt", Unread: "no packages read"},
			{Scanner: "trivy-fs", Component: "worker", Repository: "worker", Path: "requirements/test.txt", Unread: "no pinned versions"},
		}},
		{Inputs: []sarif.Input{
			// Grype read every requirement of worker's file, and only part of api's.
			{Scanner: "grype-fs", Component: "api", Repository: "api", Path: "requirements.txt", Packages: 1, Unread: partly},
			{Scanner: "grype-fs", Component: "worker", Repository: "worker", Path: "requirements.txt", Packages: 2},
			{Scanner: "grype-fs", Component: "worker", Repository: "worker", Path: "requirements-dev.txt", Packages: 3,
				Unread: "2 requirements not pinned: torch, transformers"},
			{Scanner: "grype-fs", Component: "worker", Repository: "worker", Path: "requirements/test.txt", Unread: "no pinned versions"},
		}},
	}}
	want := []InputCoverage{
		{Component: "api", Control: "sca", Scanners: []string{"grype-fs", "trivy-fs"}, Read: 1,
			Unread: []UnreadInput{{Repository: "api", Path: "requirements.txt", Reason: partly, Partly: true}}},
		{Component: "worker", Control: "sca", Scanners: []string{"grype-fs", "trivy-fs"}, Read: 2,
			Unread: []UnreadInput{
				// Read in part by one scanner and not at all by the other: what was read in part
				// says what was left.
				{Repository: "worker", Path: "requirements-dev.txt", Reason: "2 requirements not pinned: torch, transformers", Partly: true},
				{Repository: "worker", Path: "requirements/test.txt", Reason: "no pinned versions"},
			},
			// Trivy read nothing of a file Grype read in part: a record of Trivy's gap.
			Missed: []MissedInput{{Repository: "worker", Path: "requirements-dev.txt", Scanner: "trivy-fs", Reason: "no packages read"}}},
	}
	if got := inputCoverage(byCtl); !reflect.DeepEqual(got, want) {
		t.Errorf("coverage =\n%+v\nwant\n%+v", got, want)
	}
}

// Where two scanners read one pom.xml in part, the reason naming what clears it is shown over
// Grype's, which names none, whichever scanner reported first and whichever sorts lower. Two
// components in two repositories, one per order; a third has Grype's reason alone, and keeps it.
func TestInputCoveragePrefersAReasonTheReaderCanAct(t *testing.T) {
	const trivy = "transitive dependencies not resolved, run mvn dependency:resolve"
	grype := string(manifests.TransitiveNotReadByGrype)
	pom := func(scanner, comp, reason string) sarif.Input {
		return sarif.Input{Scanner: scanner, Component: comp, Repository: comp, Path: "pom.xml", Packages: 2, Unread: reason}
	}
	byCtl := map[string][]sarif.Report{"sca": {
		{Inputs: []sarif.Input{pom("grype-fs", "api", grype), pom("trivy-fs", "worker", trivy), pom("grype-fs", "web", grype)}},
		{Inputs: []sarif.Input{pom("trivy-fs", "api", trivy), pom("grype-fs", "worker", grype)}},
	}}
	got := inputCoverage(byCtl)
	want := map[string]string{"api": trivy, "worker": trivy, "web": grype}
	for _, c := range got {
		if len(c.Unread) != 1 || c.Unread[0].Reason != want[c.Component] {
			t.Errorf("%s: unread %+v, want %q", c.Component, c.Unread, want[c.Component])
		}
	}
	if len(got) != len(want) {
		t.Errorf("coverage for %d components, want %d: %+v", len(got), len(want), got)
	}
}

// A go.mod whose module govulncheck could not load is listed although Trivy read its packages,
// because reading them is not the analysis. Two components, each with its own repository: in one
// the module failed, in the other it loaded, and Trivy's read stands there.
func TestInputCoverageListsAFileAnAnalysisDidNotCover(t *testing.T) {
	const failed = "not loaded by govulncheck: main.go:3:2: undefined: Assets"
	byCtl := map[string][]sarif.Report{"sca": {
		{Inputs: []sarif.Input{
			{Scanner: "trivy-fs", Component: "api", Repository: "api", Path: "tools/go.mod", Packages: 4},
			{Scanner: "trivy-fs", Component: "worker", Repository: "worker", Path: "tools/go.mod", Packages: 4},
		}},
		{Inputs: []sarif.Input{
			{Scanner: "govulncheck", Component: "api", Repository: "api", Path: "tools/go.mod", Unread: failed, Analysis: true},
		}},
	}}
	want := []InputCoverage{
		{Component: "api", Control: "sca", Scanners: []string{"govulncheck", "trivy-fs"}, Read: 1,
			Unread: []UnreadInput{{Repository: "api", Path: "tools/go.mod", Reason: failed}}},
		{Component: "worker", Control: "sca", Scanners: []string{"trivy-fs"}, Read: 1},
	}
	if got := inputCoverage(byCtl); !reflect.DeepEqual(got, want) {
		t.Errorf("coverage =\n%+v\nwant\n%+v", got, want)
	}
}

// An analysis that covered a file answers for one that did not: two imported govulncheck files, one
// run in each Go module, each name the other's module as not analyzed and their own as analyzed, and
// together cover both. One alone leaves the other module listed. An analyzed file reads no packages,
// so it is not counted as read, and a scope it alone accounts for adds nothing.
func TestInputCoverageListsAModuleNoAnalysisCovered(t *testing.T) {
	const notAnalyzed = "Run and import: govulncheck -C test/loadtest -format json ./..."
	trivy := sarif.Report{Inputs: []sarif.Input{
		{Scanner: "trivy-fs", Component: "api", Repository: "api", Path: "go.mod", Packages: 4},
		{Scanner: "trivy-fs", Component: "api", Repository: "api", Path: "test/loadtest/go.mod", Packages: 2},
	}}
	rootFile := sarif.Report{Inputs: []sarif.Input{
		{Scanner: "import", Component: "api", Repository: "api", Path: "go.mod", Analysis: true},
		{Scanner: "import", Component: "api", Repository: "api", Path: "test/loadtest/go.mod", Analysis: true, Unread: notAnalyzed},
	}}
	loadtestFile := sarif.Report{Inputs: []sarif.Input{
		{Scanner: "import", Component: "api", Repository: "api", Path: "go.mod", Analysis: true, Unread: notAnalyzed},
		{Scanner: "import", Component: "api", Repository: "api", Path: "test/loadtest/go.mod", Analysis: true},
	}}

	one := inputCoverage(map[string][]sarif.Report{"sca": {trivy, rootFile}})
	want := []InputCoverage{{Component: "api", Control: "sca", Scanners: []string{"import", "trivy-fs"}, Read: 2,
		Unread: []UnreadInput{{Repository: "api", Path: "test/loadtest/go.mod", Reason: notAnalyzed}}}}
	if !reflect.DeepEqual(one, want) {
		t.Errorf("one file: coverage =\n%+v\nwant\n%+v", one, want)
	}

	both := inputCoverage(map[string][]sarif.Report{"sca": {trivy, rootFile, loadtestFile}})
	want = []InputCoverage{{Component: "api", Control: "sca", Scanners: []string{"import", "trivy-fs"}, Read: 2}}
	if !reflect.DeepEqual(both, want) {
		t.Errorf("a file per module: coverage =\n%+v\nwant\n%+v", both, want)
	}

	analyzedOnly := sarif.Report{Inputs: []sarif.Input{{Scanner: "import", Component: "web", Repository: "web", Path: "go.mod", Analysis: true}}}
	if got := inputCoverage(map[string][]sarif.Report{"sca": {analyzedOnly}}); len(got) != 0 {
		t.Errorf("a scope only analyses covered: coverage = %+v, want none", got)
	}
}

// A line KICS skips for a kics-scan comment, in a file Trivy checked, is KICS's gap and not the iac
// control's: the file is not unread, and the gap is recorded against KICS. Where Trivy did not check
// the file, it is unread for the control. Two repositories of one component, one of each.
func TestAFileOneIaCScannerSkippedAndTheOtherCheckedIsNotUnread(t *testing.T) {
	const skipped = "kics-scan ignore-line comment; KICS did not check what it marks"
	byCtl := map[string][]sarif.Report{"iac": {
		{Inputs: []sarif.Input{
			{Scanner: "trivy-config", Component: "shop", Repository: "web", Path: "k8s/web.yaml"},
		}},
		{Inputs: []sarif.Input{
			{Scanner: "kics", Component: "shop", Repository: "web", Path: "k8s/web.yaml", Unread: skipped},
			{Scanner: "kics", Component: "shop", Repository: "jobs", Path: "k8s/job.yaml", Unread: skipped},
		}},
	}}
	want := []InputCoverage{{Component: "shop", Control: "iac", Scanners: []string{"kics", "trivy-config"}, Read: 1,
		Unread: []UnreadInput{{Repository: "jobs", Path: "k8s/job.yaml", Reason: skipped}},
		Missed: []MissedInput{{Repository: "web", Path: "k8s/web.yaml", Scanner: "kics", Reason: skipped}}}}
	if got := inputCoverage(byCtl); !reflect.DeepEqual(got, want) {
		t.Errorf("coverage =\n%+v\nwant\n%+v", got, want)
	}
}

// A file an earlier run wrote is folded into DraugrOutput and never into Unread, so neither the
// caveats nor the gate see it. Where another scanner of the control accounts for the file, read or
// not, its account stands.
func TestAnEarlierRunsReportIsFoldedApartFromTheUnreadFiles(t *testing.T) {
	const own = "Draugr's own report from an earlier run, over 1 MB, not scanned"
	semgrep := sarif.Report{Inputs: []sarif.Input{
		{Scanner: "semgrep", Component: "web", Path: ".draugr/out/report.html", Unread: own, DraugrOutput: true},
		{Scanner: "semgrep", Component: "web", Path: ".draugr/out/report.json", Unread: own, DraugrOutput: true},
		{Scanner: "semgrep", Component: "web", Path: "out/report.html", Unread: own, DraugrOutput: true},
		{Scanner: "semgrep", Component: "web", Path: "big.js", Unread: "over 1 MB, not scanned"},
	}}
	other := sarif.Report{Inputs: []sarif.Input{
		{Scanner: "gosec", Component: "web", Path: "out/report.html", Unread: "no Go packages"},
	}}
	got := inputCoverage(map[string][]sarif.Report{"sast": {semgrep, other}})
	if len(got) != 1 {
		t.Fatalf("coverage = %+v, want one scope", got)
	}
	want := []UnreadInput{{Path: ".draugr/out/report.html", Reason: own}, {Path: ".draugr/out/report.json", Reason: own}}
	if !slices.Equal(got[0].DraugrOutput, want) {
		t.Errorf("DraugrOutput = %+v, want %+v", got[0].DraugrOutput, want)
	}
	for _, u := range got[0].Unread {
		if strings.HasPrefix(u.Path, ".draugr/") {
			t.Errorf("Unread lists Draugr's own report %+v", u)
		}
	}
	if len(got[0].Unread) != 2 {
		t.Errorf("Unread = %+v, want big.js and gosec's account of out/report.html", got[0].Unread)
	}
}

// Two scans of one file say how far it is unread only where they agree.
func TestAnUnreadFilesExtentIsTheOneEveryScanGives(t *testing.T) {
	in := func(scanner, path string, e sarif.Extent) sarif.Input {
		return sarif.Input{Scanner: scanner, Component: "web", Path: path, Unread: "why", Extent: e}
	}
	got := inputCoverage(map[string][]sarif.Report{"sast": {
		{Inputs: []sarif.Input{in("a", "agree", sarif.ExtentNoCode), in("a", "differ", sarif.ExtentNoCode), in("a", "silent", "")}},
		{Inputs: []sarif.Input{in("b", "agree", sarif.ExtentNoCode), in("b", "differ", sarif.ExtentNotTraced), in("b", "silent", sarif.ExtentNoCode)}},
	}})
	extents := map[string]sarif.Extent{}
	for _, u := range got[0].Unread {
		extents[u.Path] = u.Extent
	}
	if want := (map[string]sarif.Extent{"agree": sarif.ExtentNoCode, "differ": "", "silent": ""}); !reflect.DeepEqual(extents, want) {
		t.Errorf("extents %v, want %v", extents, want)
	}
}
