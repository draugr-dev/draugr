package report

import (
	"strings"
	"testing"

	"github.com/draugr-dev/draugr/pkg/engine"
	"github.com/draugr-dev/draugr/pkg/norn"
	"github.com/draugr-dev/draugr/pkg/plugin"
	"github.com/draugr-dev/draugr/pkg/sarif"
	"github.com/draugr-dev/draugr/pkg/skald"
)

// allHiddenData is a run over two controls whose findings are all below P1, listed at P1.
func allHiddenData(n int) Data {
	var sca []sarif.Result
	for _, id := range []string{"CVE-A", "CVE-B", "CVE-C"}[:n] {
		sca = append(sca, sarif.Result{RuleID: id, Level: sarif.LevelWarning, Priority: "P2", Tool: "trivy"})
	}
	return Data{
		Project: "shop",
		Run: engine.Result{Controls: map[string]plugin.ControlResult{
			"sca":     {Control: "sca", Report: sarif.Report{Results: sca}},
			"secrets": {Control: "secrets"},
		}},
		Verdict: norn.Result{Verdict: norn.Pass, Controls: []norn.ControlOutcome{
			{Control: "sca", Verdict: norn.Pass}, {Control: "secrets", Verdict: norn.Pass},
		}},
		MinPriority: "p1",
	}
}

// A band that hides every finding leaves an empty list, which a reader takes for a clean run unless
// the report says what it hid.
func TestARunWhoseFindingsAreAllHiddenIsNotCalledClean(t *testing.T) {
	const line = "Nothing at P1 or above. 1 lower-priority finding hidden."
	for _, r := range []Reporter{consoleReporter{}, markdownReporter{}, htmlReporter{}} {
		out := renderWith(t, r, allHiddenData(1))
		if !strings.Contains(out, line) {
			t.Errorf("%s does not say what the band hid:\n%s", r.Format(), out)
		}
		if strings.Contains(out, "No findings") {
			t.Errorf("%s says a run with a hidden finding has none:\n%s", r.Format(), out)
		}
	}
	for _, view := range []View{ViewFindings, ViewCompact, ViewActions} {
		d := allHiddenData(2)
		d.View = view
		out := strings.TrimSpace(renderWith(t, consoleReporter{}, d))
		last := out[strings.LastIndex(out, "\n")+1:]
		if !strings.Contains(last, "2 P2") || !strings.Contains(last, "nothing at P1 or above, 2 lower-priority findings hidden") {
			t.Errorf("view %s ends on %q", view, last)
		}
	}
}

// The verdict view lists no finding whatever the band, so its counts are what it says.
func TestTheVerdictViewCountsHiddenFindings(t *testing.T) {
	d := allHiddenData(1)
	d.View = ViewVerdict
	if out := renderWith(t, consoleReporter{}, d); !strings.Contains(out, "1 P2") || strings.Contains(out, "No findings") {
		t.Errorf("the verdict view does not count the hidden finding:\n%s", out)
	}
}

// A control that failed or a caveat still says so beside what the band hid, and nothing hidden
// leaves the run's own line as it was.
func TestEmptyLineKeepsWhatTheRunDidNotCheck(t *testing.T) {
	hid := summary{hidden: 2, minPriority: "P1"}
	errored := allHiddenData(2)
	errored.Run.ScanErrors = map[string][]string{"sca": {"trivy: exit status 1"}}
	if line, tick := emptyLine(hid, errored); tick || line != "Nothing at P1 or above. 2 lower-priority findings hidden. A control marked ERROR checked less than it was asked to." {
		t.Errorf("errored: %q, tick %v", line, tick)
	}
	if line, tick := emptyLine(summary{}, errored); tick || line != noFindingsWithErrors {
		t.Errorf("errored, nothing hidden: %q, tick %v", line, tick)
	}
	if line, tick := emptyLine(summary{minPriority: "P1"}, goldenCleanData()); !tick || line != "No findings. ✓" {
		t.Errorf("clean: %q, tick %v", line, tick)
	}
}

// Each control's testcase speaks for that control: one the band emptied says so, and one that found
// nothing still says it did.
func TestJUnitNamesWhatTheBandHidPerControl(t *testing.T) {
	out := renderWith(t, junitReporter{}, allHiddenData(1))
	for _, want := range []string{
		`<testcase name="nothing at P1 or above, 1 lower-priority finding hidden" classname="sca">`,
		`<testcase name="no findings" classname="secrets">`,
	} {
		if !strings.Contains(out, want) {
			t.Errorf("junit lacks %s:\n%s", want, out)
		}
	}
}

// A control with findings on both sides of the band lists the ones above it and counts the rest. Where
// its scan also failed, the count is in the error, because a passing testcase beside it would say the
// control ran in full.
func TestJUnitCountsWhatTheBandHidBesideWhatItLists(t *testing.T) {
	const note = "only P2 and above listed, 1 lower-priority finding hidden"
	d := allHiddenData(1)
	sca := d.Run.Controls["sca"]
	sca.Report.Results = append(sca.Report.Results, sarif.Result{RuleID: "LOW", Level: sarif.LevelNote, Priority: "P3", Message: "later"})
	d.Run.Controls["sca"] = sca
	d.MinPriority = "P2"
	out := renderWith(t, junitReporter{}, d)
	for _, want := range []string{
		`<testsuite name="sca" tests="2" failures="1" errors="0">`,
		`<testcase name="` + note + `" classname="sca">`,
	} {
		if !strings.Contains(out, want) {
			t.Errorf("junit lacks %s:\n%s", want, out)
		}
	}

	d.Run.ScanErrors = map[string][]string{"sca": {"trivy: exit status 1"}}
	out = renderWith(t, junitReporter{}, d)
	if !strings.Contains(out, note+"</error>") || strings.Contains(out, `name="`+note) {
		t.Errorf("the count belongs in the scan error, not in a passing testcase:\n%s", out)
	}
}

// On a run judged on its change, a new finding that met the gate and is below the band is named as
// hidden, where "nothing new" would contradict the exit code.
func TestJUnitNamesAHiddenFindingThatFailedTheChange(t *testing.T) {
	d := allHiddenData(1)
	found := d.Run.Controls["sca"].Report.Results
	d.Gate = GateSettings{FailOnNew: "P2", New: &skald.NewFindings{Introduced: found, Tripped: found}}
	if out := renderWith(t, junitReporter{}, d); !strings.Contains(out, "nothing new at P1 or above, 1 lower-priority finding hidden") {
		t.Errorf("junit does not name the hidden finding:\n%s", out)
	}
}

// An action clears only what is listed, so the actions view says when a band left findings out.
func TestTheActionsViewSaysWhatTheBandHid(t *testing.T) {
	d := minPriorityData("P1")
	d.View = ViewActions
	if out := renderWith(t, consoleReporter{}, d); !strings.Contains(out, "P1 and above; 3 lower-priority findings hidden") {
		t.Errorf("the actions view does not say what was hidden:\n%s", out)
	}
}

func TestHTMLAgreesInNumberOnWhatTheBandHid(t *testing.T) {
	for n, want := range map[int]string{1: "1 lower-priority finding is not listed", 2: "2 lower-priority findings are not listed"} {
		if out := renderWith(t, htmlReporter{}, allHiddenData(n)); !strings.Contains(out, want) {
			t.Errorf("html lacks %q", want)
		}
	}
}
