package scanners

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/draugr-dev/draugr/pkg/plugin"
	"github.com/draugr-dev/draugr/pkg/saga"
	"github.com/draugr-dev/draugr/pkg/sarif"
)

// snykFixtureIn copies a recorded Snyk file into a checkout of draugr-demo made for the test, with
// the directory the scan ran in rewritten to it, and returns the file and the checkout.
func snykFixtureIn(t *testing.T, name string) (file, repo string) {
	t.Helper()
	data, err := os.ReadFile(veracodeFixture(name))
	if err != nil {
		t.Fatal(err)
	}
	repo = t.TempDir()
	for f, body := range map[string]string{
		// draugr-demo's checkout/go.mod, which the Go project's findings are named by the module of.
		"checkout/go.mod":          "module github.com/draugr-dev/draugr-demo/checkout\n\ngo 1.21\n\nrequire golang.org/x/text v0.3.0\n",
		"web/package-lock.json":    "",
		"worker/package-lock.json": "",
	} {
		p := filepath.Join(repo, filepath.FromSlash(f))
		if err := os.MkdirAll(filepath.Dir(p), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return writeFile(t, strings.ReplaceAll(string(data), `"/src/draugr-demo`, `"`+repo)), repo
}

// snykAt fixes the day an import's suppressions are judged on, for the rest of the test.
func snykAt(t *testing.T, day string) {
	t.Helper()
	at, err := time.Parse(time.DateOnly, day)
	if err != nil {
		t.Fatal(err)
	}
	was := importNow
	importNow = func() time.Time { return at.Add(12 * time.Hour) }
	t.Cleanup(func() { importNow = was })
}

// snykJSONFinding is the finding named rule among results, failing the test where there is not exactly
// one.
func snykJSONFinding(t *testing.T, results []sarif.Result, rule string) sarif.Result {
	t.Helper()
	var found []sarif.Result
	for _, r := range results {
		if r.RuleID == rule {
			found = append(found, r)
		}
	}
	if len(found) != 1 {
		t.Fatalf("%s: %d findings", rule, len(found))
	}
	return found[0]
}

// A real file snyk test --all-projects wrote of draugr-demo, a list of three projects, reads as
// Draugr's dependency scanners read one: each vulnerability of a package at its installed version, in
// the manifest Snyk tested, placed in the checkout, under its CVE with Snyk's and GitHub's ids beside
// it, scored by the CVSS score Snyk's SARIF writes as security-severity, with the CWE and the
// versions that fix it.
func TestSnykJSONReadsAsDraugrsDependencyScannersDo(t *testing.T) {
	file, repo := snykFixtureIn(t, "snyk-demo-all-projects.json")
	rep := importVeracode(t, file, saga.ImportFormatSnykJSON, plugin.RepositoryTarget{URL: repo})
	perManifest := map[string]int{}
	for _, r := range rep.Results {
		if r.Tool != snykTool || r.Package == nil || !r.HasScore || r.Suppression != nil {
			t.Errorf("%s: tool %q, package %+v, scored %v, suppression %+v", r.RuleID, r.Tool, r.Package, r.HasScore, r.Suppression)
		}
		perManifest[r.Location.URI]++
	}
	if want := map[string]int{"checkout/go.mod": 1, "web/package-lock.json": 6, "worker/package-lock.json": 5}; !mapsEqual(perManifest, want) {
		t.Errorf("findings per manifest = %v, want %v", perManifest, want)
	}

	r := snykJSONFinding(t, rep.Results, "CVE-2020-11023")
	if p := r.Package; p.Name != "jquery" || p.Version != "1.8.3" || p.FixedVersion != "3.5.0" ||
		p.PURL != "pkg:npm/jquery@1.8.3" || p.Ecosystem != "npm" || r.Score != 6.3 || r.Level != sarif.LevelWarning ||
		!slices.Equal(r.CWE, []string{"CWE-79"}) ||
		!slices.Equal(r.Aliases, []string{"SNYK-JS-JQUERY-565129", "GHSA-jpcq-cgw6-v4j6"}) || r.Detail != "" {
		t.Errorf("CVE-2020-11023 = %+v, score %v, CWE %v, aliases %v, detail %q", p, r.Score, r.CWE, r.Aliases, r.Detail)
	}
	if rule := rep.Rules["CVE-2020-11023"]; rule.HelpURI != "https://snyk.io/vuln/SNYK-JS-JQUERY-565129" {
		t.Errorf("rule = %+v", rule)
	}
	// An advisory of two vulnerable ranges names a fix for each, both above the installed version.
	if r := snykJSONFinding(t, rep.Results, "CVE-2015-9251"); r.Package.FixedVersion != "1.12.0, 3.0.0-beta1" {
		t.Errorf("CVE-2015-9251 fixed %q", r.Package.FixedVersion)
	}
	// Snyk's SARIF of the same Go module has no fix for this finding; its JSON names the version. The
	// finding is named by the module checkout/go.mod requires, as Trivy and govulncheck name it, and
	// keeps the package Snyk names in its detail.
	r = snykJSONFinding(t, rep.Results, "CVE-2022-32149")
	if p := r.Package; p.Name != "golang.org/x/text" || p.Version != "v0.3.0" || p.FixedVersion != "0.3.8" ||
		p.PURL != "" || p.Ecosystem != "gomod" || r.Detail != "Snyk names the package golang.org/x/text/language." {
		t.Errorf("CVE-2022-32149 = %+v, detail %q", p, r.Detail)
	}
	if len(rep.Inputs) != 0 {
		t.Errorf("inputs = %+v, want every manifest placed", rep.Inputs)
	}
}

// mapsEqual reports whether two counts hold the same entries.
func mapsEqual(a, b map[string]int) bool {
	if len(a) != len(b) {
		return false
	}
	for k, v := range a {
		if b[k] != v {
			return false
		}
	}
	return true
}

// A real file of one project, whose .snyk policy ignores one advisory with a reason and an expiry:
// the ignored advisory is the tool's suppression, kept and set aside under the default, with Snyk's
// reason and the last day the ignore holds, and counted, with what Snyk recorded in its detail, when
// the import says suppressions: count.
func TestSnykJSONReadsAPolicysIgnoreAsTheToolsSuppression(t *testing.T) {
	snykAt(t, "2026-12-21")
	file, repo := snykFixtureIn(t, "snyk-demo-worker-ignored.json")
	rep := importVeracode(t, file, saga.ImportFormatSnykJSON, plugin.RepositoryTarget{URL: repo})
	if len(rep.Results) != 5 {
		t.Fatalf("%d findings, want 5", len(rep.Results))
	}
	r := snykJSONFinding(t, rep.Results, "CVE-2020-28500")
	want := sarif.Suppression{Kind: "external", Origin: sarif.OriginScanner, Expires: "2027-06-29", Source: file,
		Justification: "ignored in Snyk's policy (Accepted to record an ignore for Draugr's import tests)"}
	if r.Suppression == nil || *r.Suppression != want || r.Location.URI != "worker/package-lock.json" {
		t.Errorf("ignored = %+v at %q", r.Suppression, r.Location.URI)
	}
	for _, other := range rep.Results {
		if other.RuleID != "CVE-2020-28500" && other.Suppression != nil {
			t.Errorf("%s suppressed", other.RuleID)
		}
	}

	rep, err := NewSARIFImport().Scan(context.Background(), plugin.FileTarget{Path: file, Format: saga.ImportFormatSnykJSON,
		Repositories: []plugin.RepositoryTarget{{URL: repo}}, CountSuppressed: true}, nil)
	if err != nil {
		t.Fatal(err)
	}
	r = snykJSONFinding(t, rep.Results, "CVE-2020-28500")
	if r.Suppression != nil || !strings.Contains(r.Detail, "Snyk Open Source suppressed it in the tool's own settings · "+
		"reason: ignored in Snyk's policy (Accepted to record an ignore for Draugr's import tests) · counted") {
		t.Errorf("counted = %+v, detail %q", r.Suppression, r.Detail)
	}
}

// Snyk's ignore ends at the instant it names, 2027-06-30T00:00:00Z, so it holds through 2027-06-29
// and no further. Imported on a later day, the finding counts, its detail says what lapsed, and the
// import's provenance says how many did, whatever the suppressions setting.
func TestALapsedSnykIgnoreCountsAgain(t *testing.T) {
	for _, c := range []struct {
		day     string
		lapsed  bool
		counted bool
	}{
		{"2027-06-29", false, false},
		{"2027-06-30", true, false},
		{"2027-06-30", true, true},
	} {
		snykAt(t, c.day)
		file, repo := snykFixtureIn(t, "snyk-demo-worker-ignored.json")
		rep, err := NewSARIFImport().Scan(context.Background(), plugin.FileTarget{Path: file, Format: saga.ImportFormatSnykJSON,
			Repositories: []plugin.RepositoryTarget{{URL: repo}}, CountSuppressed: c.counted}, nil)
		if err != nil {
			t.Fatal(err)
		}
		r := snykJSONFinding(t, rep.Results, "CVE-2020-28500")
		var lapsed string
		for _, f := range rep.Provenance[0].Fields {
			if f.Key == "lapsed" {
				lapsed = f.Value
			}
		}
		said := "Snyk Open Source suppressed it in the tool's own settings until 2027-06-29 · reason: ignored in Snyk's " +
			"policy (Accepted to record an ignore for Draugr's import tests) · counted, since that day has passed"
		switch {
		case !c.lapsed && (r.Suppression == nil || lapsed != ""):
			t.Errorf("%s: suppression %+v, lapsed %q", c.day, r.Suppression, lapsed)
		case c.lapsed && (r.Suppression != nil || r.Detail != said ||
			lapsed != "1 suppression the tool recorded is past its expiry, so its finding counts"):
			t.Errorf("%s, counted %v: suppression %+v, detail %q, lapsed %q", c.day, c.counted, r.Suppression, r.Detail, lapsed)
		}
	}
}

// Every import's tool suppression is held to its expiry in the one place an import settles them, not
// only Snyk's: one with no expiry, or one this cannot read, stays.
func TestEveryImportedToolSuppressionLapsesOnItsDay(t *testing.T) {
	results := []sarif.Result{
		{RuleID: "A", Tool: "Trivy", Suppression: &sarif.Suppression{Kind: "external", Expires: "2026-12-01", Justification: "r"}},
		{RuleID: "B", Tool: "Trivy", Suppression: &sarif.Suppression{Kind: "external", Expires: "2026-12-01"}},
		{RuleID: "C", Suppression: &sarif.Suppression{Kind: "inSource"}},
		{RuleID: "D", Suppression: &sarif.Suppression{Kind: "external", Expires: "soon"}},
		{RuleID: "E", Suppression: &sarif.Suppression{Kind: "external", Expires: "2026-12-21"}},
	}
	n := toolsSuppressions(results, plugin.FileTarget{Path: "f.json"}, time.Date(2026, 12, 21, 23, 0, 0, 0, time.UTC))
	if n != 2 || results[0].Suppression != nil || results[1].Suppression != nil ||
		results[0].Detail != "Trivy suppressed it in the tool's own settings until 2026-12-01 · reason: r · counted, since that day has passed" ||
		!strings.Contains(results[1].Detail, "· no reason given ·") {
		t.Errorf("lapsed %d: %+v", n, results[:2])
	}
	for _, r := range results[2:] {
		if r.Suppression == nil {
			t.Errorf("%s lost its suppression", r.RuleID)
		}
	}
	if got := lapsedNote(3); got != "3 suppressions the tool recorded are past their expiry, so their findings count" {
		t.Errorf("note = %q", got)
	}
}

// snykProjectJSON is a hand-written project of snyk test --json, testing manifest with the
// vulnerabilities vulns and the ignored ones ignored.
func snykProjectJSON(manager, manifest, vulns, ignored string) string {
	return `{"ok":false,"packageManager":"` + manager + `","displayTargetFile":"` + manifest + `",` +
		`"vulnerabilities":[` + vulns + `],"filtered":{"ignore":[` + ignored + `]}}`
}

// Shapes the recorded files lack, each hand-written: a package brought in by a direct dependency
// names it and the upgrade of it Snyk gives as the fix, and one also declared directly says both,
// across every path Snyk lists it on; a license issue is no vulnerability and is not read; one with no
// CVSS score is rated by Snyk's severity; a fix at or below the version installed closes a range the
// package is not in; one Snyk ignores on one path and not another stays open; an ignore with an
// expiry that does not parse keeps the date in its reason; a manifest of an unknown package manager
// keeps its name as the ecosystem; and a project with no path keeps its manifest relative.
func TestSnykJSONShapesTheRecordedFilesLack(t *testing.T) {
	via := func(path ...string) string {
		quoted := make([]string, len(path))
		for i, p := range path {
			quoted[i] = `"` + p + `"`
		}
		return `[` + strings.Join(quoted, ",") + `]`
	}
	vuln := func(id, severity, from, upgrade, extra string) string {
		return `{"id":"` + id + `","packageName":"minimist","version":"1.2.0","severity":"` + severity + `",` +
			`"from":` + from + `,"upgradePath":` + upgrade + `,"fixedIn":["0.2.4","1.2.6"],` +
			`"identifiers":{"CVE":["CVE-2021-44906"],"CWE":["CWE-1321","CWE-1321"]},"title":"t"` + extra + `}`
	}
	body := `[` + snykProjectJSON("yarn", "package.json",
		vuln("SNYK-JS-MINIMIST-1", "critical", via("app@1", "mkdirp@0.5.1", "minimist@1.2.0"), `[false,"mkdirp@0.5.6","minimist@1.2.6"]`, "")+","+
			vuln("SNYK-JS-MINIMIST-1", "critical", via("app@1", "minimist@1.2.0"), `[false,"minimist@1.2.6"]`, "")+","+
			vuln("SNYK-JS-MINIMIST-1", "critical", via("app@1", "rc@1.2.8", "minimist@1.2.0"), `[]`, "")+","+
			`{"id":"snyk:lic:npm:x:GPL-3.0","type":"license","packageName":"x","version":"1.0.0","severity":"high","from":["app@1","x@1.0.0"]}`,
		vuln("SNYK-JS-MINIMIST-1", "critical", via("app@1", "rc@1.2.8", "minimist@1.2.0"), `[]`,
			`,"filtered":{"ignored":[{"reason":"r","expires":"next year"}]}`)) + `,` +
		snykProjectJSON("cocoapods", "Podfile", `{"id":"SNYK-COCOAPODS-X-1","packageName":"X","version":"1.0","severity":"low",`+
			`"from":["app","X@1.0"],"identifiers":{},"cvssScore":3.1}`,
			`{"id":"SNYK-COCOAPODS-X-2","packageName":"X","version":"1.0","severity":"low","from":["app","X@1.0"],`+
				`"filtered":{"ignored":[{"reason":"r2","expires":"2027-01-01T12:00:00Z"}]}}`) + `]`
	snykAt(t, "2026-12-21")
	rep := importVeracode(t, writeFile(t, body), saga.ImportFormatSnykJSON)
	if len(rep.Results) != 3 {
		t.Fatalf("%d findings: %+v", len(rep.Results), rep.Results)
	}
	r := rep.Results[0]
	if r.RuleID != "CVE-2021-44906" || r.HasScore || r.Rating == nil || r.Rating.Severity != sarif.SeverityCritical ||
		r.Level != sarif.LevelError || r.Package.FixedVersion != "1.2.6" || r.Package.Ecosystem != "npm" ||
		r.Location.URI != "package.json" || r.Suppression != nil || !slices.Equal(r.CWE, []string{"CWE-1321"}) ||
		r.Detail != "Declared directly and brought in by mkdirp@0.5.1, rc@1.2.8. Snyk's upgrade: mkdirp@0.5.6." {
		t.Errorf("minimist = %+v, rating %+v, suppression %+v, detail %q", r.Package, r.Rating, r.Suppression, r.Detail)
	}
	if r := rep.Results[1]; r.RuleID != "SNYK-COCOAPODS-X-1" || r.Package.Ecosystem != "cocoapods" || r.Package.FixedVersion != "" ||
		r.Score != 3.1 || r.Level != sarif.LevelNote || len(r.Aliases) != 0 {
		t.Errorf("X-1 = %+v, score %v, aliases %v", r.Package, r.Score, r.Aliases)
	}
	if r := rep.Results[2]; r.Suppression == nil || r.Suppression.Expires != "2027-01-01" ||
		r.Suppression.Justification != "ignored in Snyk's policy (r2)" {
		t.Errorf("X-2 = %+v", r.Suppression)
	}
	if got := snykIgnore(snykVuln{Filtered: &snykFiltered{Ignored: []snykIgnored{{Reason: "r", Expires: "next year"}}}}); got.Expires != "" ||
		got.Justification != "ignored in Snyk's policy (r), expires next year" {
		t.Errorf("unread expiry = %+v", got)
	}
	if got := snykIgnore(snykVuln{}); got.Justification != "ignored in Snyk's policy" {
		t.Errorf("no ignore record = %+v", got)
	}
}

// A file that is not what snyk test writes, a project Snyk could not test, or a project or
// vulnerability lacking what places and names it, or rated outside Snyk's severities, is refused with
// an error naming what, rather than read as a scan that found less.
func TestASnykFileOfTheWrongShapeIsRefused(t *testing.T) {
	for name, c := range map[string]struct{ body, want string }{
		"null":       {`null`, "not Snyk Open Source's JSON"},
		"not JSON":   {`{`, "not Snyk Open Source's JSON"},
		"bad list":   {`[1]`, "not Snyk Open Source's JSON"},
		"a number":   {`1`, "not Snyk Open Source's JSON"},
		"no vulns":   {`{"ok":true,"displayTargetFile":"package.json"}`, "not Snyk Open Source's JSON"},
		"bad vulns":  {`{"vulnerabilities":{}}`, "not Snyk Open Source's JSON"},
		"no project": {`{"vulnerabilities":[]}`, "project in the file has no displayTargetFile"},
		"failed": {`[{"ok":false,"error":"Could not detect supported target files","path":"/w/app"}]`,
			"snyk test failed on /w/app: Could not detect supported target files. Fix it and run snyk test again"},
		"failed object": {`{"ok":false,"error":{"message":"timed out"}}`, "snyk test failed on a project: timed out"},
		"failed other":  {`{"ok":false,"error":7}`, "snyk test failed on a project: 7"},
		"no id": {snykProjectJSON("npm", "package.json", `{"packageName":"a","severity":"low"}`, ""),
			"a vulnerability in package.json has no id"},
		"no package": {snykProjectJSON("npm", "package.json", `{"id":"S-1","severity":"low"}`, ""),
			"vulnerability S-1 has no packageName"},
		"bad ignored": {snykProjectJSON("npm", "package.json", "", `{"id":"S-1","severity":"low"}`),
			"vulnerability S-1 has no packageName"},
		"bad severity": {snykProjectJSON("npm", "package.json", `{"id":"S-1","packageName":"a","severity":"severe"}`, ""),
			`severity "severe" of S-1 in a; Snyk rates a vulnerability critical, high, medium or low`},
	} {
		_, err := NewSARIFImport().Scan(context.Background(),
			plugin.FileTarget{Path: writeFile(t, c.body), Format: saga.ImportFormatSnykJSON}, nil)
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: err = %v, want %q", name, err, c.want)
		}
	}
	// A project Snyk tested and found nothing in is a clean scan, and an empty list is no project.
	for _, body := range []string{`{"ok":true,"displayTargetFile":"go.mod","vulnerabilities":[]}`, `[]`} {
		if rep := importVeracode(t, writeFile(t, body), saga.ImportFormatSnykJSON); len(rep.Results) != 0 {
			t.Errorf("%s: %d findings", body, len(rep.Results))
		}
	}
}
