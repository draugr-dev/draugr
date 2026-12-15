package scanners

import (
	"testing"

	"github.com/draugr-dev/draugr/pkg/sarif"
)

// Semgrep's two missing-user rules say they are Trivy's DS-0002, and no other rule is touched.
func TestSemgrepMissingUserRulesAreTrivysRootUserCheck(t *testing.T) {
	report := sarif.Report{Rules: map[string]sarif.Rule{
		"dockerfile.security.missing-user.missing-user":                       {},
		"dockerfile.security.missing-user-entrypoint.missing-user-entrypoint": {},
		"dockerfile.security.no-sudo-in-dockerfile.no-sudo-in-dockerfile":     {},
	}}
	markSemgrepSameChecks(&report)
	for id, want := range map[string]bool{
		"dockerfile.security.missing-user.missing-user":                       true,
		"dockerfile.security.missing-user-entrypoint.missing-user-entrypoint": true,
		"dockerfile.security.no-sudo-in-dockerfile.no-sudo-in-dockerfile":     false,
	} {
		taxa := report.Rules[id].Taxa
		if !want {
			if len(taxa) != 0 {
				t.Errorf("%s gained %+v", id, taxa)
			}
			continue
		}
		if len(taxa) != 1 {
			t.Fatalf("%s: taxa %+v, want one", id, taxa)
		}
		if tool, rule, ok := taxa[0].SameCheck(); !ok || tool != trivyTool || rule != "DS-0002" {
			t.Errorf("%s says it is %s %s (%v), want Trivy DS-0002", id, tool, rule, ok)
		}
	}
	if _, added := report.Rules["dockerfile.security.missing-user.missing-user"]; !added {
		t.Error("the rule was dropped")
	}
	empty := sarif.Report{}
	markSemgrepSameChecks(&empty) // a report with no rules is left as it is
	if empty.Rules != nil {
		t.Errorf("a report with no rules gained %+v", empty.Rules)
	}
}
