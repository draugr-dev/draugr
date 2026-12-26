package report_test

import (
	"bytes"
	"strings"
	"testing"

	"github.com/draugr-dev/draugr/pkg/report"
)

// A run judged on its change under --view verdict counts what the change did by band and names none
// of the findings it counted, new or old.
func TestTheVerdictViewOfAChangeNamesNoFinding(t *testing.T) {
	t.Setenv("COLUMNS", "")
	d := changeData(report.View("verdict"), true)
	reporter, err := report.For("console")
	if err != nil {
		t.Fatal(err)
	}
	var b bytes.Buffer
	if err := reporter.Render(&b, d); err != nil {
		t.Fatal(err)
	}
	out := b.String()
	for _, cr := range d.Run.Controls {
		for _, r := range cr.Report.Results {
			named := []string{r.RuleID, r.Location.URI, r.Message}
			if r.Package != nil {
				named = append(named, r.Package.Name)
			}
			for _, named := range named {
				if named != "" && strings.Contains(out, named) {
					t.Errorf("the verdict view prints %q, which names a finding:\n%s", named, out)
				}
			}
		}
	}
	for _, want := range []string{"FAIL", " new ", "3 new · fails on P2"} {
		if !strings.Contains(out, want) {
			t.Errorf("the verdict view leaves out %q:\n%s", want, out)
		}
	}
}
