package diff

import (
	"bytes"
	"reflect"
	"strings"
	"testing"

	"github.com/draugr-dev/draugr/pkg/sarif"
)

func TestUnrunOfSeparatesTheHeadFromTheBase(t *testing.T) {
	base := sarif.Report{ScanErrors: map[string][]string{"sast": {"x"}, "iac": {"y"}}}
	head := sarif.Report{ScanErrors: map[string][]string{"sast": {"x"}, "secrets": {"z"}}}
	unrun, noBase := UnrunOf(base, head)
	if !reflect.DeepEqual(unrun, []string{"sast", "secrets"}) {
		t.Errorf("unrun = %v, want every control the head could not run", unrun)
	}
	// sast failed on both sides, which the head's failure already reports.
	if !reflect.DeepEqual(noBase, []string{"iac"}) {
		t.Errorf("noBaseFor = %v, want only what ran at the head and not at the base", noBase)
	}
}

// A head scan that could not run a control fails the diff with no gate asked for, and the listing
// does not call the change clean in the color of a pass.
func TestAnUnrunControlAtTheHeadFailsTheDiff(t *testing.T) {
	r := Result{Unrun: []string{"sast"}}
	if v, failed := verdict(r); v != "FAIL" || !failed {
		t.Errorf("verdict = %q, %v; want FAIL with no gate asked for", v, failed)
	}
	var out bytes.Buffer
	if err := Render(&out, "console", r, Options{}); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"FAIL", "sast not run at the head", "sast could not run in the head scan",
		"Nothing new was reported by the controls that ran."} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("console should say %q:\n%s", want, out.String())
		}
	}

	r.UnrunAccepted = true
	if _, failed := verdict(r); failed {
		t.Error("a head scan whose errors --allow-scan-errors accepted should not fail on them")
	}
	if notes := r.UnrunNotes(); len(notes) != 1 || !strings.Contains(notes[0], "accepted") {
		t.Errorf("notes = %q, want the acceptance said", notes)
	}
}

func TestAControlUnrunAtTheBaseIsNamedInEveryRendering(t *testing.T) {
	r := Result{NoBaseFor: []string{"iac", "sast"}}
	if _, failed := verdict(r); failed {
		t.Error("a control the base could not run should not fail the diff")
	}
	for _, format := range []string{"console", "markdown", "json"} {
		var out bytes.Buffer
		if err := Render(&out, format, r, Options{}); err != nil {
			t.Fatal(err)
		}
		want := "iac, sast could not run in the base scan, so their findings at the head have no base"
		if format == "json" {
			want = `"noBaseFor": [`
		}
		if !strings.Contains(out.String(), want) {
			t.Errorf("%s should say %q:\n%s", format, want, out.String())
		}
	}
}

// A base finding of a control the head scan could not run is not fixed, because nothing at the head
// looked for it. One of a control that ran, and one that names no control, stay fixed.
func TestABaseFindingOfAnUnrunControlIsNotFixed(t *testing.T) {
	sast := sarif.Result{RuleID: "shell-true", Control: "sast", Message: "a", Level: sarif.LevelWarning}
	sca := sarif.Result{RuleID: "CVE-1", Control: "sca", Message: "b", Level: sarif.LevelWarning}
	bare := sarif.Result{RuleID: "R9", Message: "c", Level: sarif.LevelWarning}
	base := sarif.Report{Results: []sarif.Result{sast, sca, bare}}
	head := sarif.Report{ScanErrors: map[string][]string{"sast": {"segfault"}}}

	r := Compare(base, head).WithUnrun(base, head)
	if len(r.NotCompared) != 1 || r.NotCompared[0].RuleID != "shell-true" {
		t.Errorf("not compared = %v, want the sast finding alone", r.NotCompared)
	}
	if len(r.Fixed) != 2 {
		t.Errorf("fixed = %v, want the sca finding and the one naming no control", r.Fixed)
	}
	notes := r.UnrunNotes()
	if len(notes) == 0 || !strings.Contains(notes[0], "1 finding from the base reads as not compared rather than fixed") {
		t.Errorf("notes = %q, want the set-aside finding counted", notes)
	}
	var out bytes.Buffer
	if err := Render(&out, "json", r, Options{}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), `"notCompared": [`) {
		t.Errorf("json should carry the findings not compared:\n%s", out.String())
	}
	if got := r.Counted().NotCompared; len(got) != 1 {
		t.Errorf("counted not compared = %v, want the one finding", got)
	}
}

// A head finding of a control the base scan could not run stays new and trips a gate on new
// findings: with nothing to compare it to, the change may have introduced it.
func TestAHeadFindingWithNoBaseStillTripsTheGate(t *testing.T) {
	finding := sarif.Result{RuleID: "shell-true", Control: "sast", Message: "a", Level: sarif.LevelError,
		Priority: "P1"}
	base := sarif.Report{ScanErrors: map[string][]string{"sast": {"segfault"}}}
	head := sarif.Report{Results: []sarif.Result{finding}}

	r := Compare(base, head).WithUnrun(base, head)
	if len(r.New) != 1 || !reflect.DeepEqual(r.NoBaseFor, []string{"sast"}) {
		t.Fatalf("new = %v, no base for %v; want the finding new and sast named", r.New, r.NoBaseFor)
	}
	if tripped := r.GateNew("", "P2"); len(tripped) != 1 {
		t.Errorf("a gate on new P2 tripped on %d findings, want the head's one", len(tripped))
	}
}

// A diff that does not fail names the controls that left files unread, in every view and format a
// person reads, the comment on a public repository included. One that fails does not repeat it.
func TestAPassingDiffNamesTheControlsThatLeftFilesUnread(t *testing.T) {
	const want = "Partial: sast and sca did not check every file in full, so a finding there would be missing here."
	r := Result{UnreadBy: []string{"sast", "sca"}, Gate: Gate{FailOnPriority: "P1"}}
	for _, format := range []string{"console", "markdown"} {
		for _, view := range Views() {
			v := map[string]View{"actions": ViewActions, "compact": ViewCompact, "findings": ViewFindings, "verdict": ViewVerdict}[view]
			for _, unrun := range [][]string{nil, {"iac"}} {
				r.Unrun = unrun
				var out bytes.Buffer
				if err := Render(&out, format, r, Options{View: v}); err != nil {
					t.Fatal(err)
				}
				if got := strings.Contains(out.String(), want); got != (unrun == nil) {
					t.Errorf("%s, --view %s, could not run %v: note printed is %v:\n%s", format, view, unrun, got, out.String())
				}
			}
		}
	}
	r.Unrun = nil
	var out bytes.Buffer
	if err := Render(&out, "json", r, Options{}); err != nil || !strings.Contains(out.String(), `"unreadBy": [`) {
		t.Errorf("json should list them (%v):\n%s", err, out.String())
	}
}
