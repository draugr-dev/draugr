package engine

import (
	"testing"

	"github.com/draugr-dev/draugr/pkg/plugin"
	"github.com/draugr-dev/draugr/pkg/sarif"
)

// The rule ids and statements as the scanners write them: Trivy's DS-0002 under iac, and Semgrep's
// two missing-user rules under sast, each saying it is DS-0002 (internal/scanners/semgrep_same.go).
const (
	semgrepMissingUserEntrypoint = "dockerfile.security.missing-user-entrypoint.missing-user-entrypoint"
	semgrepMissingUser           = "dockerfile.security.missing-user.missing-user"
	kicsMissingUser              = "fd54f200-402c-4333-a5a4-36ef6709af2f"
	kicsLastUserRoot             = "67fd0c4a-68cf-46d7-8c41-bc9fba7e40ae"
)

func rootUser() sarif.Taxon {
	return sarif.SameCheckAs("Trivy", "DS-0002", "Image user should not be 'root'")
}

// dockerfileFinding is one tool's finding in the api repository's Dockerfile, at priority, from line
// start to end.
func dockerfileFinding(tool, rule, priority string, start, end int) sarif.Result {
	return sarif.Result{
		Tool: tool, RuleID: rule, Level: sarif.LevelError, Priority: priority,
		Component: "api", Repository: "api",
		Location: sarif.Location{URI: "Dockerfile", StartLine: start, EndLine: end},
	}
}

// noUserControls is a six-line Dockerfile with no USER as the two controls report it: Trivy's DS-0002
// over the whole file under iac, at P1, and Semgrep's copies at the instructions under sast, at P3.
func noUserControls(iac []sarif.Result, sast ...sarif.Result) map[string]plugin.ControlResult {
	iacRules := map[string]sarif.Rule{
		kicsMissingUser:  {Taxa: []sarif.Taxon{rootUser()}},
		kicsLastUserRoot: {Taxa: []sarif.Taxon{rootUser()}},
	}
	sastRules := map[string]sarif.Rule{
		semgrepMissingUserEntrypoint: {Taxa: []sarif.Taxon{rootUser()}},
		semgrepMissingUser:           {Taxa: []sarif.Taxon{rootUser()}},
	}
	return map[string]plugin.ControlResult{
		"iac":  {Control: "iac", Report: sarif.Report{Tool: "iac", Results: iac, Rules: iacRules}},
		"sast": {Control: "sast", Report: sarif.Report{Tool: "sast", Results: sast, Rules: sastRules}},
	}
}

func trivyNoUser() sarif.Result { return dockerfileFinding("Trivy", "DS-0002", "P1", 1, 6) }

// countedIn is how many findings the controls count between them.
func countedIn(ctrls map[string]plugin.ControlResult) int {
	n := 0
	for _, cr := range ctrls {
		n += cr.Report.Counts().Total()
	}
	return n
}

// A Dockerfile with no USER is one finding, at the higher of the two priorities, though Trivy reports
// it under iac and Semgrep under sast.
func TestOneMissingUserIsOneFindingAcrossControls(t *testing.T) {
	t.Parallel()
	ctrls := noUserControls([]sarif.Result{trivyNoUser()},
		dockerfileFinding("semgrep oss", semgrepMissingUserEntrypoint, "P3", 6, 6))
	if groups, _ := applyCorrelation(ctrls); groups != 1 {
		t.Fatalf("groups = %d, want 1", groups)
	}
	if n := countedIn(ctrls); n != 1 {
		t.Fatalf("counted %d, want 1", n)
	}
	trivy, semgrep := ctrls["iac"].Report.Results[0], ctrls["sast"].Report.Results[0]
	if trivy.Correlated() || semgrep.Correlation == nil || semgrep.Correlation.CountedUnder != "Trivy" {
		t.Errorf("Trivy %+v, Semgrep %+v: want Semgrep's copy counted under Trivy's P1", trivy.Correlation, semgrep.Correlation)
	}
	if also := trivy.Correlation.AlsoFoundBy; len(also) != 1 || also[0].RuleID != semgrepMissingUserEntrypoint {
		t.Errorf("Trivy's copy names %+v, want Semgrep's rule", also)
	}
	if s := ctrls["sast"].Summary; s.Errors != 0 {
		t.Errorf("sast summary %+v, want the copy counted under iac left out", s)
	}
}

// An ENTRYPOINT and a CMD with no USER are both Semgrep's, and one missing line: all three copies are
// one finding. KICS's copy in iac joins them.
func TestEveryCopyOfOneMissingUserIsCountedOnce(t *testing.T) {
	t.Parallel()
	ctrls := noUserControls(
		[]sarif.Result{trivyNoUser(), dockerfileFinding("KICS", kicsMissingUser, "P2", 1, 0)},
		dockerfileFinding("semgrep oss", semgrepMissingUserEntrypoint, "P3", 5, 5),
		dockerfileFinding("semgrep oss", semgrepMissingUser, "P3", 6, 6),
	)
	if groups, _ := applyCorrelation(ctrls); groups != 1 {
		t.Fatalf("groups = %d, want 1", groups)
	}
	if n := countedIn(ctrls); n != 1 {
		t.Fatalf("counted %d, want 1", n)
	}
	if also := ctrls["iac"].Report.Results[0].Correlation.AlsoFoundBy; len(also) != 3 {
		t.Errorf("Trivy's copy names %d others, want KICS's and both of Semgrep's: %+v", len(also), also)
	}
}

// What stays apart: a Semgrep finding in another file or outside Trivy's region, and a file where
// KICS's two DS-0002 queries both report, which pairs within iac with neither.
func TestAMissingUserElsewhereStaysItsOwnFinding(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]struct {
		iac  []sarif.Result
		sast sarif.Result
		want int
	}{
		"another file": {[]sarif.Result{trivyNoUser()}, func() sarif.Result {
			r := dockerfileFinding("semgrep oss", semgrepMissingUser, "P3", 6, 6)
			r.Location.URI = "worker/Dockerfile"
			return r
		}(), 2},
		"outside the region": {[]sarif.Result{dockerfileFinding("Trivy", "DS-0002", "P1", 4, 4)},
			dockerfileFinding("semgrep oss", semgrepMissingUser, "P3", 6, 6), 2},
		"another component": {[]sarif.Result{trivyNoUser()}, func() sarif.Result {
			r := dockerfileFinding("semgrep oss", semgrepMissingUser, "P3", 6, 6)
			r.Component = "worker"
			return r
		}(), 2},
		"two KICS copies": {[]sarif.Result{trivyNoUser(),
			dockerfileFinding("KICS", kicsMissingUser, "P2", 1, 0), dockerfileFinding("KICS", kicsLastUserRoot, "P2", 3, 0)},
			dockerfileFinding("semgrep oss", semgrepMissingUser, "P3", 6, 6), 4},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			ctrls := noUserControls(c.iac, c.sast)
			if groups, _ := applyCorrelation(ctrls); groups != 0 {
				t.Errorf("groups = %d, want 0", groups)
			}
			if n := countedIn(ctrls); n != c.want {
				t.Errorf("counted %d, want %d", n, c.want)
			}
		})
	}
}

// An exclusion of one copy is a decision about the flaw, and reaches the copy in the other control.
func TestAnExclusionOfOneMissingUserReachesTheOtherControl(t *testing.T) {
	t.Parallel()
	excluded := trivyNoUser()
	excluded.Suppression = &sarif.Suppression{Kind: "external", Justification: "runs as a fixed uid set by the platform"}
	ctrls := noUserControls([]sarif.Result{excluded},
		dockerfileFinding("semgrep oss", semgrepMissingUserEntrypoint, "P3", 6, 6))
	if _, extra := applyCorrelation(ctrls); extra != 1 {
		t.Fatalf("newly excused = %d, want Semgrep's copy", extra)
	}
	if !ctrls["sast"].Report.Results[0].Suppressed() || countedIn(ctrls) != 0 {
		t.Errorf("Semgrep's copy = %+v, want suppressed and nothing counted", ctrls["sast"].Report.Results[0].Suppression)
	}
}
