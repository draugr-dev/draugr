package report

import (
	"testing"

	"github.com/draugr-dev/draugr/pkg/sarif"
	"github.com/draugr-dev/draugr/pkg/vex"
)

// A statement nothing matched is named by what did not line up, and one that identifies no package
// says so, because the vulnerability alone reads as a statement about every package.
func TestAnUnmatchedStatementSaysWhatItIsAbout(t *testing.T) {
	for want, c := range map[string]vex.Claim{
		"CVE-1 · pkg:npm/a@1": {Vulnerability: "CVE-1", PURL: "pkg:npm/a@1"},
		"CVE-1":               {Vulnerability: "CVE-1"},
		"CVE-1 · https://acme.example/api · not a package URL":  {Vulnerability: "CVE-1", PURL: "https://acme.example/api"},
		"CVE-1 · names no package URL":                          {Vulnerability: "CVE-1", Unidentified: true},
		"CVE-1 · a fixed statement needs a version":             {Vulnerability: "CVE-1", Status: "fixed"},
		"CVE-1 · pkg:npm/a · a fixed statement needs a version": {Vulnerability: "CVE-1", PURL: "pkg:npm/a", Status: "fixed"},
	} {
		if got := claimSummary(c); got != want {
			t.Errorf("claimSummary(%+v) = %q, want %q", c, got, want)
		}
	}
}

// What a claim about every version excused is marked as such where a reader sees who accepted it and
// in the VEX document this project publishes.
func TestAClaimAboutEveryVersionIsMarkedWhereItIsRead(t *testing.T) {
	for every, want := range map[bool][2]string{
		true:  {"VEX (covers every version)", "Acme asserts not_affected for every version of the package; not this project's analysis"},
		false: {"VEX", "Acme asserts not_affected; not this project's analysis"},
	} {
		sup := &sarif.Suppression{Kind: "external", Origin: sarif.OriginVEX, Author: "Acme", VEXStatus: "not_affected", EveryVersion: every}
		if got := acceptedVia(sarif.Result{Suppression: sup}); got != want[0] {
			t.Errorf("accepted via %q, want %q", got, want[0])
		}
		if got := importedStatement(sup).StatusNotes; got != want[1] {
			t.Errorf("notes = %q, want %q", got, want[1])
		}
	}
}
