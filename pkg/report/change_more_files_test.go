package report_test

import (
	"fmt"
	"regexp"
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
		"**Known flaws in more files**",
		"| Package | Component | Added in | Already in | Findings | By band |",
		"| lodash 1.0.0 | web | package-lock.json | docs/package-lock.json | 1 | 1 P1 |\n" +
			"| jquery 1.0.0 | api | package-lock.json | docs/package-lock.json | 2 | 1 P2 · 1 P3 |",
	} {
		if !strings.Contains(md, want) {
			t.Errorf("the markdown report is missing %q in\n%s", want, md)
		}
	}

	page := renderAs(t, "html", d)
	m := regexp.MustCompile(`data-more="([0-9a-f]{16})" data-title="jquery 1.0.0 in`).FindStringSubmatch(page)
	if m == nil {
		t.Fatal("jquery's count does not lead to its findings")
	}
	key := m[1]
	for _, want := range []string{
		`<h3 class="sub-h">Known flaws in more files</h3>`,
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
	for _, want := range []string{"| Package | Added in | Already in |", "| CVE-0 | package-lock.json |", "_…and 2 more rows, in the HTML report's Findings_"} {
		if !strings.Contains(md, want) {
			t.Errorf("the markdown report is missing %q in\n%s", want, md)
		}
	}
	if !strings.Contains(page, "2 more rows. <a") || !strings.Contains(page, ">All 7 findings in more files</a>") {
		t.Error("the HTML report does not count the packages it left out, or gives no way to them")
	}
}

// A change that adds no flaw to another file says nothing about it.
func TestAReportWithNoAddedFilesHasNoSection(t *testing.T) {
	d := statesData()
	for _, format := range []string{"markdown", "html"} {
		if strings.Contains(renderAs(t, format, d), "Known flaws in more files") {
			t.Errorf("the %s report has the section with nothing in it", format)
		}
	}
}

// A package can be in hundreds of files, and a change can touch hundreds of packages. The listing
// stays one size either way: rows past the cut are counted, and so are files past the first three.
func TestTheAddedFilesListingStaysOneSizeOnALargeChange(t *testing.T) {
	lockfiles := func(n int) []string {
		out := make([]string, n)
		for i := range out {
			out[i] = fmt.Sprintf("services/team-%03d/package-lock.json", i)
		}
		return out
	}
	render := func(packages, files int) (md, section, page string) {
		var base, head []sarif.Result
		fs := lockfiles(files)
		for p := range packages {
			rule, name := fmt.Sprintf("CVE-%04d", p), fmt.Sprintf("pkg%04d", p)
			base = append(base, inFiles(rule, "api", name, "P2", fs[:files/2]...)...)
			head = append(head, inFiles(rule, "api", name, "P2", fs...)...)
		}
		d := moreFilesData(base, head)
		page = renderAs(t, "html", d)
		_, section, _ = strings.Cut(page, ">Known flaws in more files</h3>")
		section, _, _ = strings.Cut(section, "<h3")
		_, md, _ = strings.Cut(renderAs(t, "markdown", d), "**Known flaws in more files**")
		md, _, _ = strings.Cut(md, "_Everything below")
		return md, section, page
	}
	smallMD, smallHTML, _ := render(10, 20)
	largeMD, largeHTML, page := render(300, 120)
	// The counts gain a digit or two. Nothing else may differ.
	if len(largeMD) > len(smallMD)+50 || len(largeHTML) > len(smallHTML)+50 {
		t.Errorf("the listing grew with the change: markdown %d to %d bytes, HTML %d to %d",
			len(smallMD), len(largeMD), len(smallHTML), len(largeHTML))
	}
	files := "services/team-060/package-lock.json, services/team-061/package-lock.json, services/team-062/package-lock.json +57"
	inHTML := strings.ReplaceAll(files, "+", "&#43;")
	if !strings.Contains(largeMD, "| "+files+" |") || !strings.Contains(largeHTML, "<td>"+inHTML+"</td>") {
		t.Errorf("a row does not name three files and count the rest:\n%s", largeMD)
	}
	if !strings.Contains(largeMD, "295 more rows") || !strings.Contains(largeHTML, "All 300 findings in more files") {
		t.Error("the rows past the cut are not counted")
	}
	if !strings.Contains(page, "added in "+inHTML+", already in services/team-000/package-lock.json") {
		t.Error("a finding's own row does not count the files past three")
	}
}
