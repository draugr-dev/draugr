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
