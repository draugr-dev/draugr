package scanners

import (
	"path/filepath"
	"strings"
	"testing"

	"github.com/draugr-dev/draugr/internal/controllers"
	"github.com/draugr-dev/draugr/pkg/plugin"
	"github.com/draugr-dev/draugr/pkg/saga"
	"github.com/draugr-dev/draugr/pkg/sarif"
)

// snykGoVuln is a hand-written vulnerability of snyk test --json in a Go project, in the shape Snyk CLI
// 1.1310.0 wrote for draugr-demo's checkout/go.mod: the package Go imports as packageName, its module's
// version, and a path of the project and the package alone.
func snykGoVuln(id, cve, pkg, version string) string {
	return `{"id":"` + id + `","packageName":"` + pkg + `","moduleName":"` + pkg + `","name":"` + pkg + `",` +
		`"version":"` + version + `","from":["example.com/app@0.0.0","` + pkg + `@` + version + `"],"upgradePath":[],` +
		`"fixedIn":["9.9.9"],"severity":"medium","cvssScore":5.3,"identifiers":{"CVE":["` + cve + `"],"CWE":["CWE-20"]},` +
		`"alternativeIds":[],"title":"t"}`
}

// snykGoProject is a hand-written Go project of snyk test --json, run in dir, testing manifest.
func snykGoProject(dir, manifest string, vulns ...string) string {
	return `{"ok":false,"packageManager":"gomodules","path":"` + dir + `","displayTargetFile":"` + manifest + `",` +
		`"vulnerabilities":[` + strings.Join(vulns, ",") + `]}`
}

// snykNamed is each finding's package name and detail, by its advisory and the manifest it is in.
func snykNamed(rep sarif.Report) map[string][2]string {
	out := map[string][2]string{}
	for _, r := range rep.Results {
		out[r.RuleID+" "+r.Location.URI] = [2]string{r.Package.Name, r.Detail}
	}
	return out
}

// A Go finding is named by the module the manifest's go.mod requires that holds Snyk's package: the
// longest required path that is the package path or its prefix at a slash, so a nested module wins
// over the module around it, and a path that only shares the package's first letters is no match.
// Snyk's package stays in the detail. Where the go.mod cannot be read, requires no such module, or
// the finding is not Go's, Snyk's name is kept.
func TestASnykGoFindingIsNamedByTheModuleItsGoModRequires(t *testing.T) {
	gomod := func(requires ...string) string {
		return "module example.com/app\n\ngo 1.22\n\nrequire (\n\t" + strings.Join(requires, "\n\t") + "\n)\n"
	}
	repo := writeTree(t, map[string]string{
		"text/go.mod":   gomod("golang.org/x/text v0.3.0"),
		"nested/go.mod": gomod("cloud.google.com/go v0.110.0", "cloud.google.com/go/storage v1.30.0"),
		"prefix/go.mod": gomod("golang.org/x/te v1.0.0"),
		"same/go.mod":   gomod("golang.org/x/text v0.3.0"),
		"broken/go.mod": "module example.com/app\n\nrequire golang.org/x/text\n",
		"package.json":  `{}`,
	})
	body := `[` + strings.Join([]string{
		snykGoProject(repo, "text/go.mod",
			snykGoVuln("SNYK-GOLANG-1", "CVE-2022-32149", "golang.org/x/text/language", "0.3.0")),
		snykGoProject(repo, "nested/go.mod",
			snykGoVuln("SNYK-GOLANG-2", "CVE-2026-0002", "cloud.google.com/go/storage/internal", "1.30.0"),
			snykGoVuln("SNYK-GOLANG-3", "CVE-2026-0003", "cloud.google.com/go/civil", "0.110.0")),
		snykGoProject(repo, "prefix/go.mod",
			snykGoVuln("SNYK-GOLANG-4", "CVE-2022-32149", "golang.org/x/text/language", "0.3.0")),
		snykGoProject(repo, "same/go.mod",
			snykGoVuln("SNYK-GOLANG-5", "CVE-2022-32149", "golang.org/x/text", "0.3.0")),
		snykGoProject(repo, "absent/go.mod",
			snykGoVuln("SNYK-GOLANG-6", "CVE-2022-32149", "golang.org/x/text/language", "0.3.0")),
		snykGoProject(repo, "broken/go.mod",
			snykGoVuln("SNYK-GOLANG-7", "CVE-2022-32149", "golang.org/x/text/language", "0.3.0")),
		`{"ok":false,"packageManager":"npm","path":"` + repo + `","displayTargetFile":"package.json","vulnerabilities":[` +
			`{"id":"SNYK-JS-X-1","packageName":"golang.org/x/text/language","version":"1.0.0","severity":"low",` +
			`"from":["app@1","golang.org/x/text/language@1.0.0"],"identifiers":{"CVE":["CVE-2026-0008"]}}]}`,
	}, ",") + `]`
	rep := importVeracode(t, writeFile(t, body), saga.ImportFormatSnykJSON, plugin.RepositoryTarget{URL: repo})

	module := func(name, pkg string) [2]string {
		return [2]string{name, "Snyk names the package " + pkg + "."}
	}
	want := map[string][2]string{
		"CVE-2022-32149 text/go.mod":   module("golang.org/x/text", "golang.org/x/text/language"),
		"CVE-2026-0002 nested/go.mod":  module("cloud.google.com/go/storage", "cloud.google.com/go/storage/internal"),
		"CVE-2026-0003 nested/go.mod":  module("cloud.google.com/go", "cloud.google.com/go/civil"),
		"CVE-2022-32149 prefix/go.mod": {"golang.org/x/text/language", ""},
		"CVE-2022-32149 same/go.mod":   {"golang.org/x/text", ""},
		"CVE-2022-32149 absent/go.mod": {"golang.org/x/text/language", ""},
		"CVE-2022-32149 broken/go.mod": {"golang.org/x/text/language", ""},
		"CVE-2026-0008 package.json":   {"golang.org/x/text/language", ""},
	}
	got := snykNamed(rep)
	if len(got) != len(want) {
		t.Errorf("%d findings, want %d: %v", len(got), len(want), got)
	}
	for key, w := range want {
		if got[key] != w {
			t.Errorf("%s: named %q with detail %q, want %q and %q", key, got[key][0], got[key][1], w[0], w[1])
		}
	}
	for _, r := range rep.Results {
		if r.RuleID == "CVE-2026-0008" && (r.Package.PURL != "pkg:npm/golang.org/x/text/language@1.0.0" || r.Package.Ecosystem != "npm") {
			t.Errorf("npm finding = %+v", r.Package)
		}
	}
}

// Two packages of one module with one advisory, as Snyk lists a Go advisory that names several of a
// module's packages, are one finding of the module, naming both packages: counted once, as Trivy and
// govulncheck count it.
func TestTwoSnykPackagesOfOneModuleAreOneFinding(t *testing.T) {
	repo := writeTree(t, map[string]string{"go.mod": "module example.com/app\n\nrequire golang.org/x/text v0.3.0\n"})
	body := snykGoProject(repo, "go.mod",
		snykGoVuln("SNYK-GOLANG-1", "CVE-2020-14040", "golang.org/x/text/encoding/unicode", "0.3.0"),
		snykGoVuln("SNYK-GOLANG-2", "CVE-2020-14040", "golang.org/x/text/transform", "0.3.0"))
	rep := importVeracode(t, writeFile(t, body), saga.ImportFormatSnykJSON, plugin.RepositoryTarget{URL: repo})
	if len(rep.Results) != 1 {
		t.Fatalf("%d findings, want 1: %+v", len(rep.Results), rep.Results)
	}
	r := rep.Results[0]
	if r.Package.Name != "golang.org/x/text" || r.Package.Version != "v0.3.0" ||
		r.Detail != "Snyk names the packages golang.org/x/text/encoding/unicode, golang.org/x/text/transform." {
		t.Errorf("finding = %+v, detail %q", r.Package, r.Detail)
	}
}

// The module comes from the go.mod the finding's own manifest is, in whichever repository holds it:
// two repositories, each tested by Snyk in a project of its own, require different modules, and a
// package in one is named by its module there and kept as Snyk named it in the other. A relative
// manifest in a component of two repositories names no checkout, and keeps Snyk's name.
func TestASnykGoFindingTakesItsModuleFromItsOwnRepository(t *testing.T) {
	api := writeTree(t, map[string]string{"go.mod": "module example.com/api\n\nrequire golang.org/x/text v0.3.0\n"})
	web := writeTree(t, map[string]string{"svc/go.mod": "module example.com/web\n\nrequire golang.org/x/net v0.1.0\n"})
	vuln := snykGoVuln("SNYK-GOLANG-1", "CVE-2022-32149", "golang.org/x/text/language", "0.3.0")
	body := `[` + snykGoProject(api, "go.mod", vuln) + `,` + snykGoProject(web, "svc/go.mod", vuln) + `]`
	rep := importVeracode(t, writeFile(t, body), saga.ImportFormatSnykJSON,
		plugin.RepositoryTarget{URL: api}, plugin.RepositoryTarget{URL: web})
	names := map[string]string{}
	for _, r := range rep.Results {
		names[r.Location.URI] = r.Package.Name
	}
	if len(names) != 2 || names["go.mod"] != "golang.org/x/text" || names["svc/go.mod"] != "golang.org/x/text/language" {
		t.Errorf("named by manifest %v, want api's go.mod by its module and web's svc/go.mod by Snyk's package", names)
	}

	rel := snykGoProject("", "go.mod", vuln)
	rep = importVeracode(t, writeFile(t, rel), saga.ImportFormatSnykJSON,
		plugin.RepositoryTarget{URL: api}, plugin.RepositoryTarget{URL: web})
	if len(rep.Results) != 1 || rep.Results[0].Package.Name != "golang.org/x/text/language" {
		t.Errorf("relative manifest in two repositories = %+v", rep.Results)
	}
	// A manifest outside every checkout is read from no checkout here, absolute or relative, and a Go
	// manifest that is not a go.mod, as golangdep's Gopkg.lock, names no module.
	for _, body := range []string{
		snykGoProject(filepath.Join(t.TempDir(), "elsewhere"), "go.mod", vuln),
		snykGoProject("", "../go.mod", vuln),
		strings.Replace(snykGoProject("", "Gopkg.lock", vuln), "gomodules", "golangdep", 1),
	} {
		rep = importVeracode(t, writeFile(t, body), saga.ImportFormatSnykJSON, plugin.RepositoryTarget{URL: api})
		if len(rep.Results) != 1 || rep.Results[0].Package.Name != "golang.org/x/text/language" {
			t.Errorf("%s = %+v", body, rep.Results)
		}
	}
}

// A Snyk Go finding imported into sca, beside trivy-fs over the same go.mod and an imported
// govulncheck file of the same module, through the engine's own fold and correlation: in each of two
// components, CVE-2022-32149 in golang.org/x/text is one counted row, naming the other scanner's copy,
// and carrying govulncheck's reachable verdict, whose own copy is folded into it.
//
// trivy-fs replays trivy-fs-gomod.json, Trivy 0.76.1 over a go.mod requiring golang.org/x/text v0.3.5;
// the govulncheck file is govulncheck-reachable.json, which calls the advisory from main. The Snyk file
// is hand-written in the shape Snyk CLI 1.1310.0 wrote for draugr-demo's checkout/go.mod, its version
// set to the one Trivy's go.mod requires.
func TestAnImportedSnykGoFindingMergesWithTrivyFSAndGovulncheck(t *testing.T) {
	snyk := writeFile(t, snykGoProject("", "go.mod",
		snykGoVuln("SNYK-GOLANG-GOLANGORGXTEXTLANGUAGE-3043869", "CVE-2022-32149", "golang.org/x/text/language", "0.3.5")))
	gomod := map[string]string{"go.mod": "module example.com/reach\n\ngo 1.21\n\nrequire golang.org/x/text v0.3.5\n"}
	govulncheck := []saga.Import{{File: filepath.Join("testdata", "govulncheck-reachable.json"), Format: saga.ImportFormatGovulncheckJSON}}
	comps := map[string]importComponent{
		"api": {repos: []string{"api"}, file: snyk, format: saga.ImportFormatSnykJSON, more: govulncheck, files: gomod},
		"web": {repos: []string{"web"}, file: snyk, format: saga.ImportFormatSnykJSON, more: govulncheck, files: gomod},
	}
	res, _ := runBesideImport(t, controllers.NewSCA(), replayingTrivyFS(t), saga.ControllerSettings{"enabled": true}, comps)
	if len(res.ScanErrors) > 0 {
		t.Fatalf("errors: %v", res.ScanErrors)
	}
	for _, comp := range []string{"api", "web"} {
		var counted, copies []sarif.Result
		for _, r := range res.Controls["sca"].Report.Results {
			if r.Component != comp || r.VulnerabilityID() != "CVE-2022-32149" && r.RuleID != "GO-2022-1059" {
				continue
			}
			copies = append(copies, r)
			if !r.Correlated() {
				counted = append(counted, r)
			}
		}
		if len(counted) != 1 || len(copies) != 2 {
			t.Fatalf("%s: %d copies, %d counted, want trivy-fs's and Snyk's copy counted once: %+v", comp, len(copies), len(counted), copies)
		}
		reporters := map[string]bool{}
		for _, r := range copies {
			reporters[r.Reporter()] = true
			if r.Reachability == nil || r.Reachability.State != sarif.ReachabilityReachable || r.Reachability.Analyzer != govulncheckScanner {
				t.Errorf("%s %s: reachability %+v, want govulncheck's reachable verdict", comp, r.Reporter(), r.Reachability)
			}
		}
		if !reporters["trivy"] || !reporters["imported Snyk Open Source (snyk-json)"] {
			t.Errorf("%s: copies from %v", comp, reporters)
		}
		if c := counted[0].Correlation; c == nil || len(c.AlsoFoundBy) != 1 {
			t.Errorf("%s: counted row's correlation %+v", comp, c)
		}
	}
}
