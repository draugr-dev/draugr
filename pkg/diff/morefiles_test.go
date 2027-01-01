package diff

import (
	"bytes"
	"encoding/json"
	"reflect"
	"strings"
	"testing"

	"github.com/draugr-dev/draugr/pkg/sarif"
)

const (
	appLock   = "package-lock.json"
	docsLock  = "docs/package-lock.json"
	toolsLock = "tools/package-lock.json"
)

// holding is a report of one flaw in jquery, its first copy the counted one, in the files given. A
// file written "!file" holds a copy somebody set aside, which is counted apart.
func holding(component, band string, files ...string) sarif.Report {
	var out sarif.Report
	primary := map[bool]int{}
	for _, f := range files {
		file, aside := strings.CutPrefix(f, "!")
		r := sarif.Result{Tool: "trivy", RuleID: "CVE-2020-11022", Level: sarif.LevelError, Message: "jquery: 3.4.1",
			Component: component, Repository: "shop", Priority: band, Location: sarif.Location{URI: file},
			Package: &sarif.Package{Name: "jquery", Version: "3.4.1", FixedVersion: "3.5.0"}}
		if aside {
			r.Suppression = &sarif.Suppression{Kind: "external", Origin: sarif.OriginSaga, Justification: "x"}
		}
		if p, ok := primary[aside]; ok {
			r.Correlation = &sarif.Correlation{CountedUnder: "trivy"}
			counted := &out.Results[p]
			if counted.Correlation == nil {
				counted.Correlation = &sarif.Correlation{}
			}
			counted.Correlation.AlsoFoundBy = append(counted.Correlation.AlsoFoundBy,
				sarif.Observation{Tool: "trivy", RuleID: r.RuleID, Location: file})
		} else {
			primary[aside] = len(out.Results)
		}
		out.Results = append(out.Results, r)
	}
	return out
}

func together(reports ...sarif.Report) sarif.Report {
	var out sarif.Report
	for _, r := range reports {
		out.Results = append(out.Results, r.Results...)
	}
	return out
}

// A flaw the base counts is not new in another file, so the gate passes, and the file is named. Only
// a flaw in more files is listed: a renamed lockfile adds nothing.
func TestAKnownFlawInMoreFilesNamesTheAddedOnes(t *testing.T) {
	for name, tc := range map[string]struct {
		base, head sarif.Report
		added      []string
	}{
		"a file added":                 {holding("web", "P2", docsLock), holding("web", "P2", docsLock, appLock), []string{appLock}},
		"the added copy is counted":    {holding("web", "P2", docsLock), holding("web", "P2", appLock, docsLock), []string{appLock}},
		"two files added":              {holding("web", "P2", docsLock), holding("web", "P2", docsLock, toolsLock, appLock), []string{appLock, toolsLock}},
		"a band lowered as well":       {holding("web", "P1", docsLock), holding("web", "P2", docsLock, appLock), []string{appLock}},
		"the same files":               {holding("web", "P2", docsLock, appLock), holding("web", "P2", appLock, docsLock), nil},
		"a file renamed":               {holding("web", "P2", docsLock, appLock), holding("web", "P2", docsLock, toolsLock), nil},
		"one file fewer":               {holding("web", "P2", docsLock, appLock), holding("web", "P2", docsLock), nil},
		"added and set aside":          {holding("web", "P2", docsLock), holding("web", "P2", docsLock, "!"+appLock), nil},
		"set aside at the base":        {holding("web", "P2", docsLock, "!"+appLock), holding("web", "P2", docsLock, appLock), nil},
		"no flaw at the base":          {sarif.Report{}, holding("web", "P2", docsLock, appLock), nil},
		"another component's":          {holding("api", "P2", appLock), together(holding("api", "P2", appLock), holding("web", "P2", docsLock)), nil},
		"added in one of two that had": {together(holding("api", "P2", docsLock), holding("web", "P2", docsLock)), together(holding("api", "P2", docsLock), holding("web", "P2", docsLock, appLock)), []string{appLock}},
	} {
		t.Run(name, func(t *testing.T) {
			r := Compare(tc.base, tc.head)
			var added []string
			for _, m := range r.InMoreFiles {
				added = append(added, m.Added...)
				if !reflect.DeepEqual(m.Base, []string{docsLock}) {
					t.Errorf("base files = %v, want %s alone", m.Base, docsLock)
				}
			}
			if !reflect.DeepEqual(added, tc.added) {
				t.Errorf("added files = %v, want %v", added, tc.added)
			}
			if tc.added != nil && len(r.GateNew("", "P4")) != 0 {
				t.Error("the gate reads a flaw the base already counts as new")
			}
		})
	}
}

// One advisory can cover two packages, and the other package in the added file is another flaw.
func TestAnotherPackageInTheFileIsNotTheFlawInMoreFiles(t *testing.T) {
	other := holding("web", "P2", appLock)
	other.Results[0].Package = &sarif.Package{Name: "jquery-ui", Version: "1.0.0"}
	other.Results[0].Message = "jquery-ui: 1.0.0"
	got := Compare(together(holding("web", "P2", docsLock), other), together(holding("web", "P2", docsLock, appLock), other))
	if len(got.InMoreFiles) != 1 || got.InMoreFiles[0].Package.Name != "jquery" {
		t.Errorf("in more files = %+v, want jquery's flaw", got.InMoreFiles)
	}
}

func TestEveryFormatNamesTheAddedFile(t *testing.T) {
	r := Compare(holding("web", "P2", docsLock), holding("web", "P2", docsLock, appLock))
	render := func(format string, opts Options) string {
		t.Helper()
		var b bytes.Buffer
		if err := Render(&b, format, r, opts); err != nil {
			t.Fatal(err)
		}
		return b.String()
	}
	for name, tc := range map[string]struct {
		got  string
		want []string
	}{
		"console":  {render("console", Options{}), []string{"1 unchanged", "Nothing is new or fixed.", "IN MORE FILES  1 finding, by priority", moreFilesNote, "jquery 3.4.1", appLock, "already in " + docsLock}},
		"compact":  {render("console", Options{View: ViewCompact}), []string{"IN MORE FILES", appLock}},
		"verdict":  {render("console", Options{View: ViewVerdict}), []string{"--view findings"}},
		"markdown": {render("markdown", Options{}), []string{"### In more files · 1 finding, by priority", moreFilesNote, "| jquery 3.4.1 | " + appLock + " | " + docsLock + " |"}},
	} {
		for _, want := range tc.want {
			if !strings.Contains(tc.got, want) {
				t.Errorf("%s lacks %q:\n%s", name, want, tc.got)
			}
		}
	}
	var doc jsonDiff
	if err := json.Unmarshal([]byte(render("json", Options{})), &doc); err != nil {
		t.Fatal(err)
	}
	if len(doc.InMoreFiles) != 1 || !reflect.DeepEqual(doc.InMoreFiles[0].AddedFiles, []string{appLock}) ||
		!reflect.DeepEqual(doc.InMoreFiles[0].BaseFiles, []string{docsLock}) {
		t.Errorf("inMoreFiles = %+v, want %s added beside %s", doc.InMoreFiles, appLock, docsLock)
	}
	var b bytes.Buffer
	if !(ScanView{Result: r}).WriteListing(&b, "", 0) || !strings.HasPrefix(b.String(), "IN MORE FILES") ||
		!strings.Contains(b.String(), appLock) {
		t.Errorf("a scan judged on its change does not name the added file:\n%s", b.String())
	}
}

// Two components share the package: each row names its own, and --top says how many it left out.
func TestFlawsInMoreFilesNameTheirComponentAndObeyTop(t *testing.T) {
	base := together(holding("api", "P3", docsLock), holding("web", "P2", docsLock))
	head := together(holding("api", "P3", docsLock, appLock), holding("web", "P2", docsLock, appLock, toolsLock, "a.json", "b.json"))
	r := Compare(base, head)
	for _, format := range []string{"console", "markdown"} {
		var all, top bytes.Buffer
		if err := Render(&all, format, r, Options{}); err != nil {
			t.Fatal(err)
		}
		if err := Render(&top, format, r, Options{Top: 1}); err != nil {
			t.Fatal(err)
		}
		if out := all.String(); !strings.Contains(out, "Component") || !strings.Contains(out, "a.json, b.json, "+appLock+" +1") ||
			strings.Index(out, "web") > strings.Index(out, "api") {
			t.Errorf("%s does not name each component, most urgent first:\n%s", format, out)
		}
		if out := top.String(); !strings.Contains(out, "top 1 of 2 findings") || !strings.Contains(out, "1 not listed") {
			t.Errorf("%s under --top 1 does not say what it left out:\n%s", format, out)
		}
	}
}
