package scanners

import (
	"cmp"
	"context"
	"encoding/json"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/draugr-dev/draugr/internal/controllers"
	"github.com/draugr-dev/draugr/pkg/plugin"
	"github.com/draugr-dev/draugr/pkg/saga"
	"github.com/draugr-dev/draugr/pkg/sarif"
)

// testdata/sarif-import/trivy-gomod-two-packages.sarif is three results cut from what Trivy 0.76.1's
// `trivy fs --format sarif` wrote about a Go project, the rules they name kept and its ROOTPATH base
// moved to /src/app: CVE-2026-128085 in go.opentelemetry.io/otel/sdk and again in
// go.opentelemetry.io/otel/trace, and CVE-2026-56864 in golang.org/x/mod. Trivy places every Go
// dependency result at go.mod:1 and names the package only in its message, so the two
// CVE-2026-128085 results differ in nothing but the package.

// importedPackages is each component's imported findings in sca, as rule and package@version → fix,
// for the findings the import counts.
func importedPackages(t *testing.T, comps map[string]importComponent) map[string][]string {
	t.Helper()
	res, _ := runBesideImport(t, controllers.NewSCA(), replayingTrivyFS(t), saga.ControllerSettings{"enabled": true}, comps)
	if len(res.ScanErrors) > 0 {
		t.Fatalf("errors: %v", res.ScanErrors)
	}
	out := map[string][]string{}
	for _, r := range res.Controls["sca"].Report.Results {
		if r.Scanner != plugin.ImportScanner || r.Suppressed() {
			continue
		}
		if r.Package == nil {
			t.Fatalf("%s: imported with no package", r.RuleID)
		}
		out[r.Component] = append(out[r.Component], r.RuleID+" "+r.Package.Name+"@"+r.Package.Version+" → "+r.Package.FixedVersion)
	}
	for comp := range out {
		slices.Sort(out[comp])
	}
	return out
}

// One advisory in two packages, both at go.mod:1 in an imported Trivy SARIF file, is two findings,
// each with its own package and fix, in each of two components.
func TestAnImportedAdvisoryInTwoPackagesAtOneLineStaysTwoFindings(t *testing.T) {
	got := importedPackages(t, twoComponents("trivy-gomod-two-packages.sarif"))
	want := []string{
		"CVE-2026-128085 go.opentelemetry.io/otel/sdk@v1.45.0 → 1.47.0",
		"CVE-2026-128085 go.opentelemetry.io/otel/trace@v1.45.0 → 1.47.0",
		"CVE-2026-56864 golang.org/x/mod@v0.38.0 → 0.40.0",
	}
	for _, comp := range []string{"api", "web"} {
		if !slices.Equal(got[comp], want) {
			t.Errorf("%s: imported\n  %s\nwant\n  %s", comp, strings.Join(got[comp], "\n  "), strings.Join(want, "\n  "))
		}
	}
}

// importFields is the import's provenance fields and detail, by key.
func importFields(t *testing.T, rep sarif.Report) (fields, detail map[string]string) {
	t.Helper()
	if len(rep.Provenance) != 1 {
		t.Fatalf("provenance = %+v, want the import's", rep.Provenance)
	}
	fields, detail = map[string]string{}, map[string]string{}
	for _, f := range rep.Provenance[0].Fields {
		fields[f.Key] = f.Value
	}
	for _, f := range rep.Provenance[0].Detail {
		detail[f.Key] = f.Value
	}
	return fields, detail
}

// A result the file lists twice, the same rule, place and package, is one finding, and the import
// says it counted the repeat once rather than folding it without a word. The file's other results,
// the advisory's second package among them, are each counted, and a file without a repeat says
// nothing about folding.
func TestAnImportCountsARepeatedResultOnceAndSaysSo(t *testing.T) {
	var doc map[string]any
	if err := json.Unmarshal(importTestdata(t, "trivy-gomod-two-packages.sarif"), &doc); err != nil {
		t.Fatal(err)
	}
	run := doc["runs"].([]any)[0].(map[string]any)
	results := run["results"].([]any)
	run["results"] = append(results, results[0])
	twice, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}

	rep, err := NewSARIFImport().Scan(context.Background(), plugin.FileTarget{Path: writeFile(t, string(twice)), Component: "api"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(rep.Results) != 3 {
		t.Errorf("%d findings, want the three distinct ones", len(rep.Results))
	}
	fields, detail := importFields(t, rep)
	if fields["folded"] != "1 finding repeating another of the file's exactly, counted once" || detail[sarif.ImportFolded] != "1" {
		t.Errorf("fields %v, detail %v, want the one repeat stated", fields, detail)
	}

	rep, err = NewSARIFImport().Scan(context.Background(), plugin.FileTarget{
		Path: filepath.Join("testdata", "sarif-import", "trivy-gomod-two-packages.sarif"), Component: "api"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	fields, detail = importFields(t, rep)
	if _, ok := fields["folded"]; ok || detail[sarif.ImportFolded] != "" || len(rep.Results) != 3 {
		t.Errorf("a file with no repeat: %d findings, fields %v, detail %v", len(rep.Results), fields, detail)
	}
}

// billingURI and ledgerURI are the two repositories of one component that the files below are about.
const (
	billingURI = "https://github.com/example/billing"
	ledgerURI  = "https://github.com/example/ledger"
)

// importRuns writes testdata/sarif-import/trivy-gomod-two-packages.sarif with its one run given once
// per entry of named, each copy naming that repository in versionControlProvenance, or none for "".
// With repeat, the first run lists its first result a second time.
func importRuns(t *testing.T, repeat bool, named ...string) string {
	t.Helper()
	var doc map[string]any
	var runs []any
	for i, uri := range named {
		if err := json.Unmarshal(importTestdata(t, "trivy-gomod-two-packages.sarif"), &doc); err != nil {
			t.Fatal(err)
		}
		run := doc["runs"].([]any)[0].(map[string]any)
		if uri != "" {
			run["versionControlProvenance"] = []any{map[string]any{"repositoryUri": uri}}
		}
		if repeat && i == 0 {
			results := run["results"].([]any)
			run["results"] = append(results, results[0])
		}
		runs = append(runs, run)
	}
	doc["runs"] = runs
	data, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	return writeFile(t, string(data))
}

// placedIn is how many of results are in each repository, by name: the repository a finding names,
// or for one that names none, the one the import placed it in.
func placedIn(results []sarif.Result) map[string]int {
	out := map[string]int{}
	for _, r := range results {
		out[repoName(cmp.Or(r.Repository, r.ImportedRepository))]++
	}
	return out
}

// importBillingAndLedger imports file into component api, which declares billing and ledger.
func importBillingAndLedger(t *testing.T, file string) sarif.Report {
	t.Helper()
	rep, err := NewSARIFImport().Scan(context.Background(), plugin.FileTarget{Path: file, Component: "api",
		Repositories: []plugin.RepositoryTarget{{URL: billingURI}, {URL: ledgerURI}}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	return rep
}

// distinctPrints is how many identities results have as the engine stamps an imported finding, in
// component api.
func distinctPrints(results []sarif.Result) int {
	prints := map[string]bool{}
	for _, r := range results {
		r.Scanner, r.Component = plugin.ImportScanner, cmp.Or(r.Component, "api")
		prints[r.Fingerprint()] = true
	}
	return len(prints)
}

// A file with a run about each of a component's two repositories, the same three results in each, is
// six findings, three in each repository, and none of them is said to repeat another. Two services that
// each pin one vulnerable package each have the flaw, and counting it once would take one of them out
// of the count.
func TestAnImportOfTwoRepositoriesKeepsEachRepositorysFindings(t *testing.T) {
	rep := importBillingAndLedger(t, importRuns(t, false, billingURI, ledgerURI))
	if got := placedIn(rep.Results); len(rep.Results) != 6 || got["billing"] != 3 || got["ledger"] != 3 {
		t.Errorf("%d findings, by repository %v, want three in each", len(rep.Results), got)
	}
	if n := distinctPrints(rep.Results); n != 6 {
		t.Errorf("%d distinct fingerprints, want six", n)
	}
	fields, detail := importFields(t, rep)
	if _, ok := fields["folded"]; ok || detail[sarif.ImportFolded] != "" {
		t.Errorf("fields %v, detail %v, want nothing folded", fields, detail)
	}
}

// A result one repository's run lists twice is still one finding, and the import says so, while the
// same result in the other repository's run is a finding of its own.
func TestAnImportOfTwoRepositoriesFoldsARepeatWithinOne(t *testing.T) {
	rep := importBillingAndLedger(t, importRuns(t, true, billingURI, ledgerURI))
	if got := placedIn(rep.Results); len(rep.Results) != 6 || got["billing"] != 3 || got["ledger"] != 3 {
		t.Errorf("%d findings, by repository %v, want three in each", len(rep.Results), got)
	}
	fields, detail := importFields(t, rep)
	if fields["folded"] != "1 finding repeating another of the file's exactly, counted once" || detail[sarif.ImportFolded] != "1" {
		t.Errorf("fields %v, detail %v, want the one repeat stated", fields, detail)
	}
}

// importedInSCA is the findings the import counts in sca.
func importedInSCA(t *testing.T, comps map[string]importComponent) sarif.Report {
	t.Helper()
	res, _ := runBesideImport(t, controllers.NewSCA(), replayingTrivyFS(t), saga.ControllerSettings{"enabled": true}, comps)
	if len(res.ScanErrors) > 0 {
		t.Fatalf("errors: %v", res.ScanErrors)
	}
	rep := res.Controls["sca"].Report
	var imported []sarif.Result
	for _, r := range rep.Results {
		if r.Scanner == plugin.ImportScanner && !r.Suppressed() {
			imported = append(imported, r)
		}
	}
	rep.Results = imported
	return rep
}

// readBack is rep written as Draugr's SARIF and read again, as draugr diff and scan --base read a base.
func readBack(t *testing.T, rep sarif.Report) sarif.Report {
	t.Helper()
	data, err := rep.MarshalSARIF()
	if err != nil {
		t.Fatal(err)
	}
	back, err := sarif.FromSARIF(data)
	if err != nil {
		t.Fatal(err)
	}
	return back
}

// Through the engine, the six findings of a file about two repositories are six in sca, three in each
// repository, with nothing said to be folded, and they are still six identities once the report is
// written and read back, so a comparison with a base tells each repository's copy from the other's.
func TestAnImportOfTwoRepositoriesStaysSixThroughTheEngine(t *testing.T) {
	rep := importedInSCA(t, map[string]importComponent{
		"api": {repos: []string{"billing", "ledger"}, file: importRuns(t, false, billingURI, ledgerURI)},
	})
	if got := placedIn(rep.Results); len(rep.Results) != 6 || got["billing"] != 3 || got["ledger"] != 3 {
		t.Errorf("%d findings, by repository %v, want three in each", len(rep.Results), got)
	}
	for _, p := range rep.Provenance {
		for _, f := range p.Fields {
			if p.Tool == plugin.ImportScanner && f.Key == "folded" {
				t.Errorf("import states %q, want nothing folded", f.Value)
			}
		}
	}
	back := readBack(t, rep)
	if n := distinctPrints(back.Results); n != 6 {
		t.Errorf("%d distinct fingerprints read back, want six", n)
	}
	if got := placedIn(back.Results); got["billing"] != 3 || got["ledger"] != 3 {
		t.Errorf("read back, by repository %v, want three in each", got)
	}
}

// pinnedImportPrint is the fingerprint Draugr gave CVE-2026-56864 in golang.org/x/mod, imported into
// sca in component api from a file about one repository, before a file about several kept the
// repository in its findings' identity.
const pinnedImportPrint = "80ac2183b686601d82bf3be5472b691c2b1fe0f133b52d1671f7e60b707be124"

// An imported finding from a file about one repository keeps the identity it had, so a base report an
// earlier release wrote still recognizes it, and a pull request that changes nothing reads as changing
// nothing. That holds for a component of one repository, for a run naming one of two and for a run
// naming none of them, in the report and in the SARIF read back from it.
func TestAnImportAboutOneRepositoryKeepsItsFingerprint(t *testing.T) {
	two := []string{"billing", "ledger"}
	for name, c := range map[string]importComponent{
		"one repository":           {repos: []string{"billing"}, file: filepath.Join("testdata", "sarif-import", "trivy-gomod-two-packages.sarif")},
		"a run naming one of two":  {repos: two, file: importRuns(t, false, billingURI)},
		"a run naming none of two": {repos: two, file: importRuns(t, false, "")},
	} {
		t.Run(name, func(t *testing.T) {
			rep := importedInSCA(t, map[string]importComponent{"api": c})
			for _, read := range []sarif.Report{rep, readBack(t, rep)} {
				found := 0
				for _, r := range read.Results {
					if r.RuleID != "CVE-2026-56864" {
						continue
					}
					found++
					if got := r.Fingerprint(); got != pinnedImportPrint {
						t.Errorf("fingerprint %s, want %s", got, pinnedImportPrint)
					}
				}
				if found != 1 {
					t.Errorf("%d findings of CVE-2026-56864, want one", found)
				}
			}
		})
	}
}
