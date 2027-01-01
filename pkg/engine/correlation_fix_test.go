package engine

import (
	"testing"

	"github.com/draugr-dev/draugr/pkg/plugin"
	"github.com/draugr-dev/draugr/pkg/sarif"
)

// A flaw counted once has a fix when any scanner's copy of it names one: the copy counted is the
// stronger reading, and which scanner knows the fix has nothing to do with which reads it stronger.
func TestTheCopyCountedCarriesTheFixAnotherCopyNames(t *testing.T) {
	npm := func(version, fixed string) sarif.Package {
		return sarif.Package{Name: "minimist", Version: version, FixedVersion: fixed, PURL: "pkg:npm/minimist@" + version}
	}
	byCPE := npm("0.0.8", "0.2.4")
	byCPE.CPEMatch = true
	for name, tc := range map[string]struct {
		counted sarif.Package
		others  []sarif.Package
		fixed   string
		release string
	}{
		"another copy names it":                      {npm("0.0.8", ""), []sarif.Package{npm("0.0.8", "0.2.4")}, "0.2.4", "0.2.4"},
		"the one release that clears it":             {npm("0.0.8", ""), []sarif.Package{npm("0.0.8", "1.2.6, 0.2.4")}, "1.2.6, 0.2.4", "0.2.4"},
		"past a copy that names none":                {npm("0.0.8", ""), []sarif.Package{npm("0.0.8", ""), npm("0.0.8", "0.2.4")}, "0.2.4", "0.2.4"},
		"its own is kept":                            {npm("0.0.8", "0.2.1"), []sarif.Package{npm("0.0.8", "0.2.4")}, "0.2.1", ""},
		"no copy names one":                          {npm("0.0.8", ""), []sarif.Package{npm("0.0.8", "")}, "", ""},
		"an upstream product's release is not taken": {npm("0.0.8", ""), []sarif.Package{byCPE}, "", ""},
		"a fix for an older version is not taken":    {npm("1.2.0", ""), []sarif.Package{npm("0.0.8", "0.2.4")}, "", ""},
		"a fix past both versions is taken":          {npm("1.2.0", ""), []sarif.Package{npm("1.1.0", "1.2.6")}, "1.2.6", "1.2.6"},
	} {
		t.Run(name, func(t *testing.T) {
			counted := tc.counted
			results := []sarif.Result{{Tool: "npm-audit", RuleID: "GHSA-1", Package: &counted}}
			idxs := []int{0}
			for i := range tc.others {
				results = append(results, sarif.Result{Tool: "trivy", RuleID: "CVE-1", Package: &tc.others[i]})
				idxs = append(idxs, i+1)
			}
			correlate(results, idxs, 0)
			got := results[0].Package
			if got.FixedVersion != tc.fixed || got.FixedRelease != tc.release {
				t.Errorf("fixed version %q, release %q, want %q and %q", got.FixedVersion, got.FixedRelease, tc.fixed, tc.release)
			}
			if counted != tc.counted {
				t.Errorf("the package value the scanner handed over was changed: %+v", counted)
			}
		})
	}
}

// The same through the correlation a scan runs, with the copy that has no fix the one counted, and
// the action that follows from it.
func TestAFlawOneScannerKnowsTheFixOfIsAnUpgrade(t *testing.T) {
	counted := found("npm-audit", "GHSA-xvch-5gv4-984h", "pkg:npm/minimist@0.0.8", sarif.LevelError, 9.8)
	other := found("trivy", "GHSA-xvch-5gv4-984h", "pkg:npm/minimist@0.0.8", sarif.LevelError, 5.6)
	other.Package.FixedVersion = "0.2.4"
	ctrls := map[string]plugin.ControlResult{"sca": {Report: sarif.Report{Results: []sarif.Result{counted, other}}}}
	if groups, _ := applyCorrelation(ctrls); groups != 1 {
		t.Fatalf("groups = %d, want the two copies counted once", groups)
	}
	for _, r := range ctrls["sca"].Report.Results {
		if r.Correlated() {
			continue
		}
		if r.Tool != "npm-audit" {
			t.Fatalf("%s is counted, so this test no longer covers a counted copy with no fix", r.Tool)
		}
		if r.Remediation() != sarif.RemediationUpgrade {
			t.Errorf("remediation = %s, want the upgrade Trivy names", r.Remediation())
		}
	}
}
