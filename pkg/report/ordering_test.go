package report

import (
	"testing"

	"github.com/draugr-dev/draugr/pkg/exploit"
	"github.com/draugr-dev/draugr/pkg/sarif"
)

// TestActionableFindingsComeFirstWithinTheirBand is the answer to "should these fields change
// priority". They should not, and this is what they do instead.
//
// Priority feeds the gate, so demoting a finding because nobody here can fix it would weaken a
// build gate as a side effect of annotating a descriptor. The risk is unchanged too: a vulnerable
// control plane is exactly as dangerous whether or not the fix is yours. Ordering is the honest
// half, two findings that matter equally, and one of them has somewhere to start.
func TestActionableFindingsComeFirstWithinTheirBand(t *testing.T) {
	fs := []finding{
		{ruleID: "external", priority: "P1", remediation: sarif.RemediationExternal, score: 9.8},
		{ruleID: "none", priority: "P1", remediation: sarif.RemediationNone, score: 9.8, control: "sca",
			pkg: &sarif.Package{Name: "libdb5.3", Version: "5.3.28"}},
		{ruleID: "upstream", priority: "P1", remediation: sarif.RemediationUpstream, score: 9.8},
		{ruleID: "upgrade", priority: "P1", remediation: sarif.RemediationUpgrade, score: 9.8},
		{ruleID: "p2-upgrade", priority: "P2", remediation: sarif.RemediationUpgrade, score: 9.9},
	}
	sortFindings(fs)

	var order []string
	for _, f := range fs {
		order = append(order, f.ruleID)
	}
	want := []string{"upgrade", "upstream", "none", "external", "p2-upgrade"}
	for i := range want {
		if order[i] != want[i] {
			t.Fatalf("order = %v, want %v", order, want)
		}
	}
}

// TestPriorityStillDecidesOrderingFirst: actionability breaks ties, it does not outrank a band.
// A P1 nobody can fix is still more urgent than a P4 anybody can.
func TestPriorityStillDecidesOrderingFirst(t *testing.T) {
	fs := []finding{
		{ruleID: "easy-p4", priority: "P4", remediation: sarif.RemediationUpgrade, score: 1},
		{ruleID: "hard-p1", priority: "P1", remediation: sarif.RemediationExternal, score: 9.8},
	}
	sortFindings(fs)
	if fs[0].ruleID != "hard-p1" {
		t.Errorf("an actionable P4 outranked a P1: %s first", fs[0].ruleID)
	}
}

// TestScoreStillBreaksTiesAmongEquallyActionableFindings keeps the existing ordering underneath.
func TestScoreStillBreaksTiesAmongEquallyActionableFindings(t *testing.T) {
	fs := []finding{
		{ruleID: "lower", priority: "P1", remediation: sarif.RemediationUpgrade, score: 7.1},
		{ruleID: "higher", priority: "P1", remediation: sarif.RemediationUpgrade, score: 9.8},
	}
	sortFindings(fs)
	if fs[0].ruleID != "higher" {
		t.Errorf("score no longer breaks the tie: %s first", fs[0].ruleID)
	}
}

// dockerfileRoot and wsAdvisory are one band's two kinds of work: an edit to the reader's own
// Dockerfile, and an upgrade of a dependency with a published fix.
func dockerfileRoot(score float64) finding {
	return finding{ruleID: "DS-0002", priority: "P1", control: "iac", location: "Dockerfile",
		remediation: sarif.RemediationNone, severity: sarif.SeverityHigh, ranked: sarif.SeverityHigh, score: score}
}

func wsAdvisory(score float64) finding {
	return finding{ruleID: "CVE-ws", priority: "P1", control: "sca", location: "pnpm-lock.yaml",
		remediation: sarif.RemediationUpgrade, severity: sarif.SeverityHigh, ranked: sarif.SeverityHigh, score: score,
		pkg: &sarif.Package{Name: "ws", Version: "8.22.2", FixedVersion: "8.23.0"}}
}

// TestAnEditRanksWithAnUpgradeInItsBand: a Dockerfile, a line of code or a secret is fixed by an edit
// the reader makes, which is as much somewhere to start as an upgrade. Listed with the packages
// nobody has fixed, every advisory with a fixed version would come before it in its band, whatever
// its score.
func TestAnEditRanksWithAnUpgradeInItsBand(t *testing.T) {
	fs := []finding{wsAdvisory(7.5), dockerfileRoot(8.0)}
	sortFindings(fs)
	if fs[0].ruleID != "DS-0002" {
		t.Errorf("the Dockerfile finding scored 8.0 should lead the advisory scored 7.5: %s first", fs[0].ruleID)
	}
}

// TestExploitationStillLeadsAnEdit: once an edit and an upgrade are alike, the keys after them
// decide, and a flaw on KEV is the reason to start with its upgrade.
func TestExploitationStillLeadsAnEdit(t *testing.T) {
	kev := wsAdvisory(7.5)
	kev.escalation = &sarif.Escalation{From: sarif.SeverityHigh, To: sarif.SeverityHigh, Signal: exploit.SignalKEV}
	fs := []finding{dockerfileRoot(8.0), kev}
	sortFindings(fs)
	if fs[0].ruleID != "CVE-ws" {
		t.Errorf("the advisory on KEV should lead the Dockerfile finding: %s first", fs[0].ruleID)
	}
}

// TestADependencyWithNoPackageIsNotAnEdit: a dependency scanner that reported no package metadata
// has still reported a dependency, which no edit to the reader's code clears.
func TestADependencyWithNoPackageIsNotAnEdit(t *testing.T) {
	for _, control := range []string{"sca", "images", "licenses"} {
		if editFixed(finding{control: control}) {
			t.Errorf("a %s finding with no package was read as fixed by an edit", control)
		}
	}
	if editFixed(finding{control: "iac", builtUpstream: true}) {
		t.Error("a finding on something somebody else builds was read as the reader's to edit")
	}
	for _, control := range []string{"iac", "sast", "secrets"} {
		if !editFixed(finding{control: control}) {
			t.Errorf("a %s finding was not read as fixed by an edit", control)
		}
	}
}
