package report

import (
	"testing"

	"github.com/draugr-dev/draugr/pkg/vex"
)

// A statement nothing matched is named by what did not line up, and one that identifies no package
// says so, because the vulnerability alone reads as a statement about every package.
func TestAnUnmatchedStatementSaysWhatItIsAbout(t *testing.T) {
	for want, c := range map[string]vex.Claim{
		"CVE-1 · pkg:npm/a@1":                 {Vulnerability: "CVE-1", PURL: "pkg:npm/a@1"},
		"CVE-1":                               {Vulnerability: "CVE-1"},
		"CVE-1 · names a package with no @id": {Vulnerability: "CVE-1", Unidentified: true},
	} {
		if got := claimSummary(c); got != want {
			t.Errorf("claimSummary(%+v) = %q, want %q", c, got, want)
		}
	}
}
