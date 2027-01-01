package engine

import (
	"testing"
	"time"

	"github.com/draugr-dev/draugr/pkg/norn"
	"github.com/draugr-dev/draugr/pkg/plugin"
	"github.com/draugr-dev/draugr/pkg/saga"
	"github.com/draugr-dev/draugr/pkg/sarif"
)

// lockedIn is one vulnerable package as a scanner reports it from a lockfile, ranked P1.
func lockedIn(tool, file string) sarif.Result {
	r := devFinding(tool, "web", "one", file, "CVE-2026-0001", false)
	r.Priority = "P1"
	return r
}

// gatedWithout runs a descriptor's exclusions and correlation over sca findings, and returns the
// findings, how many copies correlation set aside, and the verdict of a gate on P3.
func gatedWithout(rules []saga.ExcludeRule, results ...sarif.Result) ([]sarif.Result, int, norn.Verdict) {
	controls := map[string]plugin.ControlResult{"sca": {Report: sarif.Report{Results: results}}}
	applyExclusions(controls, rules, time.Now())
	_, extra := applyCorrelation(controls)
	report := controls["sca"].Report
	return report.Results, extra, norn.Policy{FailOnPriority: "P3"}.Evaluate(map[string]sarif.Report{"sca": report}).Verdict
}

// An exclusion that names a folder sets a flaw aside there, and the same flaw in the application's
// own lockfile still fails the gate, whichever scanner reports either.
func TestAPathExclusionLeavesTheFlawElsewhereToTheGate(t *testing.T) {
	examples := saga.ExcludeRule{Paths: []string{"examples/"}, Reason: "not deployed"}
	named := saga.ExcludeRule{Paths: []string{"examples/"}, Rules: []string{"CVE-2026-0001"}, Reason: "not deployed"}
	for name, rule := range map[string]saga.ExcludeRule{"paths": examples, "paths and rules": named} {
		for _, scanners := range [][2]string{{"trivy", "trivy"}, {"trivy", "grype"}, {"grype", "trivy"}} {
			t.Run(name+" "+scanners[0]+" "+scanners[1], func(t *testing.T) {
				got, extra, verdict := gatedWithout([]saga.ExcludeRule{rule},
					lockedIn(scanners[0], "examples/package-lock.json"), lockedIn(scanners[1], "package-lock.json"))
				if verdict != norn.Fail {
					t.Errorf("verdict %v, want the gate to fail on the root lockfile", verdict)
				}
				if !got[0].Suppressed() || got[1].Suppressed() || extra != 0 {
					t.Errorf("examples set aside %v, root set aside %v, %d more set aside; want only the examples copy",
						got[0].Suppressed(), got[1].Suppressed(), extra)
				}
				if got[1].Correlation != nil {
					t.Errorf("the root copy names %+v, want no copy that was set aside", got[1].Correlation)
				}
			})
		}
	}
}

// The copies left over are still one finding, and so are the ones set aside.
func TestCopiesOutsideAPathExclusionAreCountedOnce(t *testing.T) {
	got, _, _ := gatedWithout([]saga.ExcludeRule{{Paths: []string{"examples/"}, Reason: "not deployed"}},
		lockedIn("trivy", "examples/a/package-lock.json"), lockedIn("grype", "examples/b/package-lock.json"),
		lockedIn("trivy", "package-lock.json"), lockedIn("grype", "package-lock.json"), lockedIn("trivy", "web/package-lock.json"))
	counted := map[bool]int{}
	for _, r := range got {
		if !r.Correlated() {
			counted[r.Suppressed()]++
		}
	}
	if counted[false] != 1 || counted[true] != 1 {
		t.Errorf("%d findings counted and %d set aside, want 1 and 1", counted[false], counted[true])
	}
}

// An entry with paths and a rule id covers every scanner's copy in the files it names, whatever id
// the scanner reports the advisory under.
func TestAPathExclusionCoversEveryScannerInItsFiles(t *testing.T) {
	grype := lockedIn("grype", "examples/other/package-lock.json")
	grype.RuleID = "CVE-2026-0001-nanoid"
	got, extra, verdict := gatedWithout(
		[]saga.ExcludeRule{{Paths: []string{"examples/"}, Rules: []string{"CVE-2026-0001"}, Reason: "not deployed"}},
		lockedIn("trivy", "examples/package-lock.json"), grype)
	if verdict != norn.Pass || extra != 1 {
		t.Errorf("verdict %v with %d more set aside, want a pass with 1", verdict, extra)
	}
	if s := got[1].Suppression; s == nil || s.Justification != "not deployed" {
		t.Errorf("Grype's copy in the named folder: suppression %+v, want the exclusion's", s)
	}
}

// An entry that names only rule ids is about the flaw, and a supplier's statement is about the
// package, so each covers every copy, beside an entry limited to files too.
func TestADecisionAboutTheFlawCoversEveryFile(t *testing.T) {
	examples := saga.ExcludeRule{Paths: []string{"examples/"}, Reason: "not deployed"}
	grype := lockedIn("grype", "package-lock.json")
	grype.RuleID = "CVE-2026-0001-nanoid"
	for name, rules := range map[string][]saga.ExcludeRule{
		"alone":          {{Rules: []string{"CVE-2026-0001"}, Reason: "not reachable"}},
		"after a folder": {examples, {Rules: []string{"CVE-2026-0001"}, Reason: "not reachable"}},
	} {
		if _, _, verdict := gatedWithout(rules, lockedIn("trivy", "examples/package-lock.json"),
			lockedIn("trivy", "package-lock.json"), grype); verdict != norn.Pass {
			t.Errorf("%s: verdict %v, want a pass", name, verdict)
		}
	}

	stated := lockedIn("trivy", "examples/package-lock.json")
	stated.Suppression = &sarif.Suppression{Kind: "external", Origin: sarif.OriginVEX, Justification: "not affected"}
	if _, _, verdict := gatedWithout(nil, stated, lockedIn("trivy", "package-lock.json")); verdict != norn.Pass {
		t.Errorf("a supplier's statement: verdict %v, want a pass", verdict)
	}
}

// A copy a setting set aside, a path exclusion's copy and a shipped one: neither decision reaches
// the shipped copy.
func TestAPathExclusionBesideASettingLeavesTheShippedCopy(t *testing.T) {
	dev := lockedIn("trivy", "tools/package-lock.json")
	dev.Suppression = &sarif.Suppression{Kind: "external", Origin: sarif.OriginSetting, Justification: sarif.JustificationDevDependency}
	got, extra, verdict := gatedWithout([]saga.ExcludeRule{{Paths: []string{"examples/"}, Reason: "not deployed"}},
		dev, lockedIn("trivy", "examples/package-lock.json"), lockedIn("trivy", "package-lock.json"))
	if verdict != norn.Fail || extra != 0 || got[2].Suppressed() {
		t.Errorf("verdict %v, %d more set aside, shipped copy %+v; want the shipped copy to fail the gate", verdict, extra, got[2].Suppression)
	}
	if got[0].Suppression.Origin != sarif.OriginSetting {
		t.Errorf("the development copy lost the setting's reason for %+v", got[0].Suppression)
	}
}

// An entry in a scanner's own ignore file that names paths covers every scanner's copy in the files
// that scanner set aside, and one that names only the advisory covers them all.
func TestAScannersIgnoreEntryCoversWhatTheScannerSetAside(t *testing.T) {
	ignored := func(file string) sarif.Result {
		r := lockedIn("trivy", file)
		r.Suppression = &sarif.Suppression{Kind: "external", Origin: sarif.OriginScanner, Source: ".trivyignore.yaml"}
		return r
	}
	got, _, verdict := gatedWithout(nil, ignored("examples/package-lock.json"), lockedIn("grype", "examples/package-lock.json"),
		lockedIn("trivy", "package-lock.json"), lockedIn("grype", "package-lock.json"))
	if verdict != norn.Fail || !got[1].Suppressed() || got[2].Suppressed() || got[3].Suppressed() {
		t.Errorf("an entry naming a folder: verdict %v, set aside %v %v %v, want a fail with only the folder's copies set aside",
			verdict, got[1].Suppressed(), got[2].Suppressed(), got[3].Suppressed())
	}
	if _, _, verdict := gatedWithout(nil, ignored("examples/package-lock.json"), ignored("package-lock.json"),
		lockedIn("grype", "package-lock.json")); verdict != norn.Pass {
		t.Errorf("an entry naming the advisory: verdict %v, want a pass", verdict)
	}
}
