package scanners

import (
	"reflect"
	"slices"
	"testing"

	"github.com/draugr-dev/draugr/pkg/saga"
)

// The Snyk files these tests import are testdata/sarif-import/snyk-demo-*.sarif, written by
// `snyk test --sarif-file-output` in three directories of draugr-demo, with Snyk's advisory text
// taken out (see the NOTICE there).

// snykFinding is what an imported Snyk Open Source result has to carry for Draugr to rank it, group
// it into an upgrade and check it against KEV and EPSS.
type snykFinding struct {
	rule, severity, pkg, version, fixed, ecosystem, at string
	cves                                               []string
}

func snykFindings(t *testing.T, file string) []snykFinding {
	t.Helper()
	rep := importVeracode(t, veracodeFixture(file), saga.ImportFormatSARIF)
	var got []snykFinding
	for _, r := range rep.Results {
		if r.Tool != "Snyk Open Source" {
			t.Errorf("%s: tool = %q", r.RuleID, r.Tool)
		}
		f := snykFinding{rule: r.RuleID, severity: string(r.RankedSeverity()), at: r.Location.URI, cves: r.Aliases}
		if p := r.Package; p != nil {
			f.pkg, f.version, f.fixed, f.ecosystem = p.Name, p.Version, p.FixedVersion, p.Ecosystem
		}
		got = append(got, f)
	}
	return got
}

func sameSnykFindings(t *testing.T, got, want []snykFinding) {
	t.Helper()
	if len(got) != len(want) {
		t.Fatalf("%d findings, want %d: %+v", len(got), len(want), got)
	}
	for i := range want {
		g, w := got[i], want[i]
		if !slices.Equal(g.cves, w.cves) {
			t.Errorf("%s: CVEs = %q, want %q", g.rule, g.cves, w.cves)
		}
		g.cves, w.cves = nil, nil
		if !reflect.DeepEqual(g, w) {
			t.Errorf("finding %d\n got %+v\nwant %+v", i, g, w)
		}
	}
}

// Each npm finding names its package, the installed version and the release that fixes it, from the
// result's logical location and its fix, and the CVE its rule's description states.
func TestASnykOpenSourceFileNamesThePackageTheFixAndTheCVE(t *testing.T) {
	lodash := func(rule, severity, fixed, cve string) snykFinding {
		return snykFinding{rule, severity, "lodash", "4.17.20", fixed, "npm", "package-lock.json", []string{cve}}
	}
	sameSnykFindings(t, snykFindings(t, "snyk-demo-worker.sarif"), []snykFinding{
		lodash("SNYK-JS-LODASH-1018905", "medium", "4.17.21", "CVE-2020-28500"),
		lodash("SNYK-JS-LODASH-1040724", "high", "4.17.21", "CVE-2021-23337"),
		lodash("SNYK-JS-LODASH-15053838", "medium", "4.17.23", "CVE-2025-13465"),
		lodash("SNYK-JS-LODASH-15869619", "medium", "4.18.1", "CVE-2026-2950"),
		lodash("SNYK-JS-LODASH-15869625", "high", "4.18.1", "CVE-2026-4800"),
	})

	jquery := func(rule, cve string) snykFinding {
		return snykFinding{rule, "medium", "jquery", "1.8.3", "3.5.0", "npm", "package-lock.json", []string{cve}}
	}
	sameSnykFindings(t, snykFindings(t, "snyk-demo-web.sarif"), []snykFinding{
		jquery("SNYK-JS-JQUERY-174006", "CVE-2019-11358"),
		jquery("SNYK-JS-JQUERY-565129", "CVE-2020-11023"),
		jquery("SNYK-JS-JQUERY-567880", "CVE-2020-11022"),
		jquery("SNYK-JS-JQUERY-569619", "CVE-2020-7656"),
		jquery("npm:jquery:20120206", "CVE-2012-6708"),
		jquery("npm:jquery:20150627", "CVE-2015-9251"),
	})
}

// Snyk writes no fix into a Go result's SARIF, so the finding keeps its package and version and no
// fixed version, which the fix list reads as no upgrade published rather than one to make.
func TestASnykGoFindingStatesNoFix(t *testing.T) {
	sameSnykFindings(t, snykFindings(t, "snyk-demo-checkout.sarif"), []snykFinding{{
		"SNYK-GOLANG-GOLANGORGXTEXTLANGUAGE-3043869", "medium",
		"golang.org/x/text/language", "v0.3.0", "", "gomod", "go.mod", []string{"CVE-2022-32149"},
	}})
}
