package report

import (
	"reflect"
	"strings"
	"testing"

	"github.com/draugr-dev/draugr/pkg/engine"
	"github.com/draugr-dev/draugr/pkg/plugin"
	"github.com/draugr-dev/draugr/pkg/saga"
	"github.com/draugr-dev/draugr/pkg/skald"
)

// What a control leaves unchecked because its scanner is off is a not-checked caveat in the console
// and in report.json, with the control it concerns. One the control's settings require is that
// control's error, and is not listed a second time.
func TestAScannerThatIsOffIsACaveat(t *testing.T) {
	image := func(ref string) []plugin.Target { return []plugin.Target{plugin.ImageTarget{Ref: ref}} }
	d := Data{Project: "s", FailOnCaveats: []saga.CaveatKind{saga.CaveatNotChecked}, Run: engine.Result{Unserved: []engine.Unserved{
		{Component: "app", Control: "sca", Scanners: []string{"trivy-fs"}, Whole: true},
		{Component: "app", Control: "provenance", Scanners: []string{"cosign"}, Targets: image("r.test/app:1")},
		{Component: "app", Control: "provenance", Scanners: []string{"cosign"}, Targets: image("r.test/required:1"), Required: "a signer is required"},
	}}}
	notChecked, _ := caveatsOfKinds(d)
	want := []skald.NotChecked{
		{Component: "app", What: "sca", Controls: []string{"sca"}, Reason: "no scanner on · trivy-fs off"},
		{Component: "app", What: "r.test/app:1", Controls: []string{"provenance"}, Reason: "provenance skips it · cosign off"},
	}
	if !reflect.DeepEqual(notChecked, want) {
		t.Errorf("notChecked = %+v, want %+v", notChecked, want)
	}
	if got := len(FailedCaveats(d)); got != 2 {
		t.Errorf("%d caveats fail the gate, want 2", got)
	}
	console := renderWith(t, consoleReporter{}, d)
	for _, row := range []string{"sca           no scanner on · trivy-fs off", "r.test/app:1  provenance skips it · cosign off"} {
		if !strings.Contains(console, row) {
			t.Errorf("the console has no row %q:\n%s", row, console)
		}
	}
}
