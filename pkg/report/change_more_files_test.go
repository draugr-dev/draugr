package report_test

import (
	"fmt"
	"strings"
	"testing"

	"github.com/draugr-dev/draugr/pkg/diff"
	"github.com/draugr-dev/draugr/pkg/report"
	"github.com/draugr-dev/draugr/pkg/sarif"
	"github.com/draugr-dev/draugr/pkg/skald"
)

// inFiles is one flaw in a package, counted in the first file and held in the others.
func inFiles(rule, component, name, band string, files ...string) []sarif.Result {
	var out []sarif.Result
	for i, file := range files {
		r := changeResult("sca", "trivy", rule, component, goldenAPIRepo, file, 3, band, "a known flaw", nil)
		if name != "" {
			r.Package = &sarif.Package{Name: name, Version: "1.0.0"}
		}
		if i == 0 {
			for _, other := range files[1:] {
				if r.Correlation == nil {
					r.Correlation = &sarif.Correlation{}
				}
				r.Correlation.AlsoFoundBy = append(r.Correlation.AlsoFoundBy,
					sarif.Observation{Tool: "trivy", RuleID: rule, Location: other})
			}
		} else {
			r.Correlation = &sarif.Correlation{CountedUnder: "trivy"}
		}
		out = append(out, r)
	}
	return out
}

// moreFilesData is a run judged on a change whose only news is flaws in more files.
func moreFilesData(base, head []sarif.Result) report.Data {
	compared := diff.Compare(sarif.Report{Results: base}, sarif.Report{Results: head})
	compared.Gate = diff.Gate{FailOnPriority: "P2"}
	d := statesData()
	sca := d.Run.Controls["sca"]
	sca.Report.Results = head
	d.Run.Controls["sca"] = sca
	sast := d.Run.Controls["sast"]
	sast.Report.Results = nil
	d.Run.Controls["sast"] = sast
	d.Gate.New = &skald.NewFindings{Base: d.Gate.New.Base}
	d.Change = diff.ScanView{Result: compared}
	return d
}

func flaws(sets ...[]sarif.Result) []sarif.Result {
	var out []sarif.Result
	for _, s := range sets {
		out = append(out, s...)
	}
	return out
}

const (
	docsLock = "docs/package-lock.json"
	appLock  = "package-lock.json"
)

// A flaw the change put in one more file is not new, so nothing else in the report says it. The
// section gives a row per package, with the files on each side and a count that leads to its findings,
// and the finding's own row says which file was added.
func TestAReportNamesTheFilesAKnownFlawWasAddedTo(t *testing.T) {
	d := moreFilesData(
		flaws(inFiles("CVE-1", "api", "jquery", "P2", docsLock), inFiles("CVE-2", "api", "jquery", "P3", docsLock),
			inFiles("CVE-3", "web", "lodash", "P1", docsLock)),
		flaws(inFiles("CVE-1", "api", "jquery", "P2", docsLock, appLock), inFiles("CVE-2", "api", "jquery", "P3", docsLock, appLock),
			inFiles("CVE-3", "web", "lodash", "P1", appLock, docsLock)))

	md := renderAs(t, "markdown", d)
	for _, want := range []string{
		"**Known flaws this change adds to more files**",
		"| Package | Component | Added in | Already in | Findings | By band |",
		"| lodash 1.0.0 | web | package-lock.json | docs/package-lock.json | 1 | 1 P1 |\n" +
			"| jquery 1.0.0 | api | package-lock.json | docs/package-lock.json | 2 | 1 P2 · 1 P3 |",
	} {
		if !strings.Contains(md, want) {
			t.Errorf("the markdown report is missing %q in\n%s", want, md)
		}
	}

	page := renderAs(t, "html", d)
	key := "jquery 1.0.0|api|package-lock.json|docs/package-lock.json"
	for _, want := range []string{
		`<h3 class="sub-h">Known flaws this change adds to more files</h3>`,
		`<td>jquery 1.0.0</td><td>api</td><td>package-lock.json</td><td>docs/package-lock.json</td><td><a class="chg-go" href="#findings-h" data-state="more" data-more="` + key + `"`,
		"added in package-lock.json, already in docs/package-lock.json",
		// The finding is listed under the file the change added, so the row does not name it twice.
		"added here, already in docs/package-lock.json",
	} {
		if !strings.Contains(page, want) {
			t.Errorf("the HTML report is missing %q", want)
		}
	}
	if n := strings.Count(page, `data-change="unchanged" data-more="`+key+`"`); n != 2 {
		t.Errorf("%d findings answer to jquery's count, want its 2", n)
	}
}

// One component needs no column, a flaw with no package stands under its rule, and the packages past
// the cut are counted, with a way to every finding.
func TestTheAddedFilesAreCutToTheMostUrgentPackages(t *testing.T) {
	var base, head []sarif.Result
	for i := range 7 {
		name := fmt.Sprintf("pkg%d", i)
		if i == 0 {
			name = ""
		}
		rule := fmt.Sprintf("CVE-%d", i)
		base = append(base, inFiles(rule, "api", name, "P2", docsLock)...)
		head = append(head, inFiles(rule, "api", name, "P2", docsLock, appLock)...)
	}
	d := moreFilesData(base, head)
	md, page := renderAs(t, "markdown", d), renderAs(t, "html", d)
	for _, want := range []string{"| Package | Added in | Already in |", "| CVE-0 | package-lock.json |", "_…and 2 more packages, in the HTML report's Findings_"} {
		if !strings.Contains(md, want) {
			t.Errorf("the markdown report is missing %q in\n%s", want, md)
		}
	}
	if !strings.Contains(page, "2 more packages. <a") || !strings.Contains(page, ">All 7 findings</a>") {
		t.Error("the HTML report does not count the packages it left out, or gives no way to them")
	}
}

// A change that adds no flaw to another file says nothing about it.
func TestAReportWithNoAddedFilesHasNoSection(t *testing.T) {
	d := statesData()
	for _, format := range []string{"markdown", "html"} {
		if strings.Contains(renderAs(t, format, d), "Known flaws this change adds") {
			t.Errorf("the %s report has the section with nothing in it", format)
		}
	}
}
