package diff

import (
	"testing"

	"github.com/draugr-dev/draugr/pkg/sarif"
)

// The base holds a flaw only under examples/, in two files an exclusion sets aside. A change that
// adds it to two of the application's lockfiles introduces it: the copies set aside are a group of
// their own and never stand in for the ones that count.
func TestACopySetAsideNeverStandsInForACountedOne(t *testing.T) {
	copyIn := func(file string, excluded bool, c *sarif.Correlation) sarif.Result {
		r := sarif.Result{Tool: "trivy", RuleID: "CVE-2026-0001", Level: sarif.LevelError, Component: "web",
			Repository: "shop", Priority: "P1", Location: sarif.Location{URI: file}, Correlation: c,
			Package: &sarif.Package{Name: "a", Version: "1.0.0", PURL: "pkg:npm/a@1.0.0"}}
		if excluded {
			r.Suppression = &sarif.Suppression{Kind: "external", Origin: sarif.OriginSaga, Justification: "not deployed"}
		}
		return r
	}
	counted := &sarif.Correlation{AlsoFoundBy: []sarif.Observation{{Tool: "trivy", RuleID: "CVE-2026-0001"}}}
	under := &sarif.Correlation{CountedUnder: "trivy"}
	examples := []sarif.Result{copyIn("examples/a/package-lock.json", true, counted), copyIn("examples/b/package-lock.json", true, under)}
	both := append([]sarif.Result{copyIn("package-lock.json", false, counted), copyIn("web/package-lock.json", false, under)}, examples...)

	added := Compare(sarif.Report{Results: examples}, sarif.Report{Results: both})
	if got := added.GateNew("", "P1"); len(got) != 1 || got[0].Location.URI != "package-lock.json" {
		t.Errorf("the gate reads %d new findings, want the root lockfile's; %d read as unaccepted", len(got), len(added.Unaccepted))
	}
	removed := Compare(sarif.Report{Results: both}, sarif.Report{Results: examples})
	if len(removed.Fixed) == 0 {
		t.Error("the application's copies are gone and nothing reads as fixed")
	}
}
