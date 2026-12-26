package report

import (
	"bytes"
	"slices"
	"strings"
	"testing"

	"github.com/draugr-dev/draugr/pkg/engine"
	"github.com/draugr-dev/draugr/pkg/norn"
	"github.com/draugr-dev/draugr/pkg/plugin"
	"github.com/draugr-dev/draugr/pkg/saga"
	"github.com/draugr-dev/draugr/pkg/skald"
)

// viewVerdict is the view under test, spelled as --view and output.view take it.
const viewVerdict = View("verdict")

// goldenVerdictData is the full fixture under --view verdict, writing reports to -o, publishing to
// a server and handing its reports to two more publishers, with files a control could not read.
func goldenVerdictData() Data {
	d := goldenFullData()
	d.View = viewVerdict
	d.ReportsDir = "out"
	d.Reports = []string{"json", "sarif"}
	d.Published = []PublishedRun{{Server: "https://draugr.example.com", Project: "draugr-demo", Run: "run-0042",
		URL: "https://draugr.example.com/runs/run-0042"}}
	d.Publishing = []string{"github", "file: evidence/"}
	d.Run.Inputs = []engine.InputCoverage{{Component: "payments", Control: "sca", Scanners: []string{"trivy"},
		Unread: []engine.UnreadInput{
			{Repository: "payments", Path: "services/billing/poetry.lock", Reason: "no lockfile parser for this format"},
			{Repository: "payments", Path: "services/ledger/Pipfile", Reason: "no lockfile beside it"},
		}}}
	return d
}

// namedByFindings is every string in d that names a finding: each result's rule, location, package
// and message, suppressed ones included, the files a caveat names, and what a descriptor's lapsed or
// unmatched decisions name.
func namedByFindings(d Data) []string {
	var out []string
	add := func(s string) {
		if s != "" && !slices.Contains(out, s) {
			out = append(out, s)
		}
	}
	for _, cr := range d.Run.Controls {
		for _, r := range cr.Report.Results {
			add(r.RuleID)
			add(r.Location.URI)
			add(r.Message)
			if r.Package != nil {
				add(r.Package.Name)
			}
		}
	}
	for _, in := range d.Run.Inputs {
		for _, u := range in.Unread {
			add(u.Path)
		}
	}
	for _, u := range d.Unexamined {
		for _, p := range u.Paths {
			add(p)
		}
	}
	for _, e := range d.Run.LapsedExclusions {
		for _, r := range e.Rules {
			add(r)
		}
	}
	for _, e := range d.Run.UnmatchedExclusions {
		for _, p := range e.Paths {
			add(p)
		}
	}
	for _, c := range d.Run.UnmatchedClaims {
		add(c.Vulnerability)
		add(c.PURL)
	}
	return out
}

// The verdict view is for a log anybody can read: a public repository's Actions log. So it names no
// finding, by rule, location, package or message, on any run the console goldens describe, and still
// says whether the run passed, under which gate, and where the findings went.
func TestTheVerdictViewNamesNoFinding(t *testing.T) {
	for name, d := range map[string]Data{
		"full":        goldenVerdictData(),
		"enriched":    goldenEnrichedData(),
		"zero-config": goldenZeroConfigNarrowData(),
		"errors":      goldenErrorsData(),
		"clean":       goldenCleanData(),
	} {
		t.Run(name, func(t *testing.T) {
			t.Setenv("COLUMNS", "")
			d.View = viewVerdict
			var b bytes.Buffer
			if err := (consoleReporter{}).Render(&b, d); err != nil {
				t.Fatal(err)
			}
			out := b.String()
			for _, named := range namedByFindings(d) {
				if strings.Contains(out, named) {
					t.Errorf("the verdict view prints %q, which names a finding:\n%s", named, out)
				}
			}
			for _, banned := range []string{"FIX FIRST", "WHAT TO DO", "draugr explain <rule>", "config.exclude"} {
				if strings.Contains(out, banned) {
					t.Errorf("the verdict view prints %q:\n%s", banned, out)
				}
			}
			if !strings.Contains(out, "Gate: fails on ") {
				t.Errorf("the verdict view does not state the gate:\n%s", out)
			}
		})
	}
}

// The view keeps what the verdict means: the verdict, the count in each band, the controls that
// failed, how many caveats there are, and the files and servers the findings went to.
func TestTheVerdictViewSaysWhereTheFindingsWent(t *testing.T) {
	t.Setenv("COLUMNS", "")
	d := goldenVerdictData()
	var b bytes.Buffer
	if err := (consoleReporter{}).Render(&b, d); err != nil {
		t.Fatal(err)
	}
	out := b.String()
	for _, want := range []string{
		"FAIL", "3 P1 3 P2 3 P3 1 P4",
		"secrets", "ERROR", "did not run",
		"unread-files", "out/results.sarif", "out/report.json",
		"https://draugr.example.com/runs/run-0042", "PUBLISHING", "file: evidence/",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("the verdict view leaves out %q:\n%s", want, out)
		}
	}
}

// A machine format is what a pipeline parses and what code scanning receives, so the verdict view
// changes neither: json and sarif are byte for byte what the findings view writes.
func TestTheVerdictViewLeavesTheMachineFormatsAlone(t *testing.T) {
	for _, format := range []string{"json", "sarif"} {
		r, err := For(format)
		if err != nil {
			t.Fatal(err)
		}
		findings, verdict := goldenFullData(), goldenFullData()
		verdict.View = viewVerdict
		var want, got bytes.Buffer
		if err := r.Render(&want, findings); err != nil {
			t.Fatal(err)
		}
		if err := r.Render(&got, verdict); err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(want.Bytes(), got.Bytes()) {
			t.Errorf("%s under the verdict view differs from the findings view", format)
		}
		// And a finding is still in it, so the equality is not two empty documents.
		if !strings.Contains(got.String(), "CVE-2019-20477") {
			t.Errorf("%s holds no finding", format)
		}
	}
}

// output.view and the config schema offer every view, so the verdict view is among them.
func TestTheVerdictViewIsOffered(t *testing.T) {
	if !slices.Contains(Views(), viewVerdict) {
		t.Errorf("Views() = %v, without %q", Views(), viewVerdict)
	}
	if viewVerdict.Summary() == "" {
		t.Errorf("%q has no summary", viewVerdict)
	}
}

// A caveat is counted by kind rather than listed, since a caveat row names the file it is about.
func TestTheVerdictViewCountsCaveats(t *testing.T) {
	t.Setenv("COLUMNS", "")
	d := goldenVerdictData()
	var b bytes.Buffer
	if err := (consoleReporter{}).Render(&b, d); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(b.String(), "unread-files  2") {
		t.Errorf("the two unread files are not counted under their kind:\n%s", b.String())
	}
}

// A missing tool is a fact about the machine, not about what was found, so the verdict view names it
// and the command that installs it, as the findings view does, and still quotes no exec error.
func TestTheVerdictViewNamesAMissingToolAndItsInstall(t *testing.T) {
	out := renderConsole(t, Data{
		View: viewVerdict,
		Run: engine.Result{
			Controls:     map[string]plugin.ControlResult{},
			ScanErrors:   map[string][]string{"sast": {semgrepMissing}},
			MissingTools: []engine.MissingTool{{Control: "sast", Tool: "semgrep", Provisionable: true, Message: semgrepMissing}},
		},
		Verdict: norn.Result{Verdict: norn.Fail},
	})
	for _, want := range []string{"  sast  ERROR  semgrep not installed\n", "  draugr tools install semgrep  installs what sast needs\n"} {
		if !strings.Contains(out, want) {
			t.Errorf("want %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "executable file not found") {
		t.Errorf("the exec error is printed:\n%s", out)
	}
}

// A broken policy rule is counted on the POLICY heading: its rows quote the setting they are about.
func TestTheVerdictViewCountsBrokenPolicyRules(t *testing.T) {
	d := goldenVerdictData()
	d.Policy = &skald.PolicyCheck{Checked: true, Version: 7, Verdicts: []skald.PolicyVerdict{brokenThreshold}}
	out := renderConsole(t, d)
	if !strings.Contains(out, "1 rule broken") {
		t.Errorf("the broken rule is not counted:\n%s", out)
	}
	if strings.Contains(out, "controls.licenses: P4") {
		t.Errorf("the policy rows are listed:\n%s", out)
	}
	// And a run with no controls at all still states its policy.
	empty := Data{View: viewVerdict, Policy: d.Policy, Verdict: norn.Result{Verdict: norn.Fail}}
	if out := renderConsole(t, empty); !strings.Contains(out, "1 rule broken") {
		t.Errorf("a run with no controls drops its policy:\n%s", out)
	}
}

// A caveat kind the gate fails on is marked, and the others keep their column.
func TestTheVerdictViewMarksTheCaveatsThatFail(t *testing.T) {
	d := goldenVerdictData()
	d.FailOnCaveats = []saga.CaveatKind{saga.CaveatUnreadFiles}
	d.FailOnCaveatsFrom = "config.gate.failOnCaveats"
	out := renderConsole(t, d)
	if !strings.Contains(out, "✗ unread-files  2") || !strings.Contains(out, "2 fail the run") {
		t.Errorf("the failing caveat kind is not marked:\n%s", out)
	}
	if !strings.Contains(out, "  sca       FAIL ") {
		t.Errorf("the control the caveat fails does not read FAIL:\n%s", out)
	}
}

// Files and publishers get the findings view's report under --view verdict; every other view is
// theirs as it is.
func TestAFiledReportIsTheWholeRecord(t *testing.T) {
	for view, want := range map[View]View{
		viewVerdict: ViewFindings, ViewCompact: ViewCompact, ViewActions: ViewActions, "": "",
	} {
		if got := (Data{View: view}).Filed().View; got != want {
			t.Errorf("Filed() of %q is %q, want %q", view, got, want)
		}
	}
}

// A control's scan error is the tool's own words, which can quote what it read, so the verdict view
// says that the control errored and not what the tool said.
func TestTheVerdictViewQuotesNoScanError(t *testing.T) {
	t.Setenv("COLUMNS", "")
	d := goldenVerdictData()
	d.Run.ScanErrors = map[string][]string{"sast": {"semgrep: app/secret_handler.py: parse error at line 3"}}
	var b bytes.Buffer
	if err := (consoleReporter{}).Render(&b, d); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(b.String(), "secret_handler") {
		t.Errorf("the verdict view quotes a scan error:\n%s", b.String())
	}
	if !strings.Contains(b.String(), "ERROR") {
		t.Errorf("the verdict view does not say sast errored:\n%s", b.String())
	}
}
