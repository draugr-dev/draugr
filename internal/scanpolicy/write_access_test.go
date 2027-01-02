package scanpolicy

import (
	"testing"

	"github.com/draugr-dev/draugr/pkg/saga"
	"github.com/draugr-dev/draugr/pkg/sarif"
)

// A shell-injection finding whose step inserts only values people with write access set is held at
// P4 with the reason recorded, the same finding without the mark keeps its band, and one at P4
// already records no cap.
func TestAWriteAccessOnlyFindingIsHeldAtP4(t *testing.T) {
	p := DefaultPrioritizer(nil)
	finding := sarif.Result{RuleID: "yaml.github-actions.security.run-shell-injection.run-shell-injection",
		Level: sarif.LevelError, Location: sarif.Location{URI: ".github/workflows/release.yml", StartLine: 13}}
	marked := finding
	marked.Aside = sarif.AsideWriteAccess
	marked.WriteAccess = &sarif.WriteAccess{Values: []string{"inputs.version"}}

	open := p("sast", saga.ExposurePublic, saga.CriticalityCritical, finding)
	held := p("sast", saga.ExposurePublic, saga.CriticalityCritical, marked)
	if open.Band != "P1" || open.Cap != "" {
		t.Fatalf("unmarked: band %s, cap %q; want P1 and no cap", open.Band, open.Cap)
	}
	if held.Band != "P4" || held.Cap != WriteAccessCap {
		t.Errorf("write access only: band %s, cap %q; want P4 and %q", held.Band, held.Cap, WriteAccessCap)
	}

	low := marked
	low.Level = sarif.LevelNote
	if got := p("sast", saga.ExposureInternal, saga.CriticalitySupporting, low); got.Band != "P4" || got.Cap != "" {
		t.Errorf("a write-access finding already at P4: band %s, cap %q; want P4 and no cap", got.Band, got.Cap)
	}
}
