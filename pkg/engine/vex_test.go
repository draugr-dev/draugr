package engine

import (
	"testing"

	"github.com/draugr-dev/draugr/pkg/sarif"
	"github.com/draugr-dev/draugr/pkg/vex"
)

// claimDoc builds a document asserting one status about one package.
func claimDoc(author, cve, purl, status string) vex.Document {
	return vex.Document{
		Author:    author,
		Timestamp: "2026-08-01T09:00:00Z",
		Statements: []vex.Statement{{
			Vulnerability:   vex.Vulnerability{Name: cve},
			Products:        []vex.Product{{ID: "pkg:oci/product", Subcomponents: []vex.Subcomponent{{ID: purl}}}},
			Status:          status,
			ImpactStatement: "not reachable in our build",
		}},
	}
}

func resolved(author, cve, purl, status, location string) vex.Resolved {
	return vex.Resolved{
		Document:   claimDoc(author, cve, purl, status),
		Provenance: vex.Provenance{Kind: "path", Location: location, Author: author, Statements: 1},
	}
}

// finding builds one result attributed to a component and a package.
func finding(component, cve, purl string) sarif.Result {
	return sarif.Result{
		RuleID:    cve,
		Level:     sarif.LevelError,
		Component: component,
		Package:   &sarif.Package{Name: "p", PURL: purl},
	}
}

// The whole point: the supplier's analysis is applied, and the record says it was theirs rather
// than a decision this project made and is answerable for.
func TestASuppliersClaimSuppressesAndSaysWhose(t *testing.T) {
	controls := controlsWith(finding("api", "CVE-1", "pkg:pypi/flask@0.12.2"))
	set := vex.Set{ByComponent: map[string][]vex.Resolved{
		"api": {resolved("Acme Ltd", "CVE-1", "pkg:pypi/flask@0.12.2", "not_affected", "vendor/acme.json")},
	}}

	n, docs, unmatched := applyVEX(controls, set, all)
	if n != 1 {
		t.Fatalf("imported = %d, want 1", n)
	}
	res := controls["sca"].Report.Results[0]
	if !res.Suppressed() {
		t.Fatal("the finding should be suppressed")
	}
	if !res.Imported() {
		t.Error("the suppression must be marked as coming from outside this project")
	}
	if res.Suppression.Author != "Acme Ltd" {
		t.Errorf("author = %q, want the document's", res.Suppression.Author)
	}
	if res.Suppression.Asserted == "" {
		t.Error("a claim's own date is what makes a stale one visible")
	}
	if len(unmatched) != 0 {
		t.Errorf("unmatched = %+v, want none", unmatched)
	}
	if len(docs) != 1 || docs[0].Provenance.Applied != 1 {
		t.Errorf("provenance = %+v, want one document credited with one finding", docs)
	}
}

// A retire.js advisory with no CVE or GitHub advisory id is named in a statement as the finding's
// rule id, with the library's package URL, and the statement reaches every vendored copy of it.
func TestAClaimNamesARetireJSAdvisoryByItsRuleID(t *testing.T) {
	site := finding("api", "retirejs:jquery:11974", "pkg:npm/jquery@1.11.2")
	site.Location.URI = "site/apache-maven-fluido-1.5.min.js"
	docs := site
	docs.Location.URI = "docs/apache-maven-fluido-1.5.min.js"
	other := finding("api", "CVE-2015-9251", "pkg:npm/jquery@1.11.2")
	controls := controlsWith(site, docs, other)
	set := vex.Set{ByComponent: map[string][]vex.Resolved{
		"api": {resolved("Acme Ltd", "retirejs:jquery:11974", "pkg:npm/jquery@1.11.2", "not_affected", "vendor/acme.json")},
	}}

	if n, _, unmatched := applyVEX(controls, set, all); n != 2 || len(unmatched) != 0 {
		t.Fatalf("imported = %d, unmatched = %+v; want both copies and no unmatched claim", n, unmatched)
	}
	for _, res := range controls["sca"].Report.Results {
		if want := res.RuleID == "retirejs:jquery:11974"; res.Suppressed() != want {
			t.Errorf("%s in %s: suppressed = %v, want %v", res.RuleID, res.Location.URI, res.Suppressed(), want)
		}
	}
}

// The standing rule for anything keyed per component, and the failure that would turn one
// vendor's assurance into a silent suppression somewhere nobody was looking.
func TestOneSuppliersClaimDoesNotReachAnotherComponent(t *testing.T) {
	controls := controlsWith(
		finding("api", "CVE-1", "pkg:pypi/flask@0.12.2"),
		finding("worker", "CVE-1", "pkg:pypi/flask@0.12.2"),
	)
	set := vex.Set{ByComponent: map[string][]vex.Resolved{
		"api": {resolved("Acme Ltd", "CVE-1", "pkg:pypi/flask@0.12.2", "not_affected", "vendor/acme.json")},
	}}

	n, _, _ := applyVEX(controls, set, all)
	if n != 1 {
		t.Fatalf("imported = %d, want 1, only the component that declared the source", n)
	}
	for _, res := range controls["sca"].Report.Results {
		switch res.Component {
		case "api":
			if !res.Suppressed() {
				t.Error("api declared the source and its finding should be excused")
			}
		case "worker":
			if res.Suppressed() {
				t.Error("worker declared nothing, another component's supplier must not excuse its findings")
			}
		}
	}
}

// A project-wide source is the internal-supply-chain case: one platform document, many consumers.
func TestAProjectWideClaimReachesEveryComponent(t *testing.T) {
	controls := controlsWith(
		finding("api", "CVE-1", "pkg:pypi/flask@0.12.2"),
		finding("worker", "CVE-1", "pkg:pypi/flask@0.12.2"),
	)
	set := vex.Set{Project: []vex.Resolved{
		resolved("Platform Team", "CVE-1", "pkg:pypi/flask@0.12.2", "not_affected", "platform.json"),
	}}

	n, _, _ := applyVEX(controls, set, all)
	if n != 2 {
		t.Fatalf("imported = %d, want 2, a project-wide document applies to every component", n)
	}
}

// A supplier telling you that you *are* affected must never be the reason a finding stops being
// counted. It is still recorded as matched, so the supplier is not told their statement was ignored.
func TestAnAffectedClaimChangesNothingAndIsNotReportedUnmatched(t *testing.T) {
	controls := controlsWith(finding("api", "CVE-1", "pkg:pypi/flask@0.12.2"))
	set := vex.Set{ByComponent: map[string][]vex.Resolved{
		"api": {resolved("Acme Ltd", "CVE-1", "pkg:pypi/flask@0.12.2", "affected", "vendor/acme.json")},
	}}

	n, _, unmatched := applyVEX(controls, set, all)
	if n != 0 {
		t.Errorf("imported = %d, want 0, affected concedes exposure", n)
	}
	if controls["sca"].Report.Results[0].Suppressed() {
		t.Error("an affected claim must not suppress")
	}
	if len(unmatched) != 0 {
		t.Errorf("unmatched = %+v, the claim matched a finding and was acted on", unmatched)
	}
}

// This project's own decision stands. A supplier's claim is additional evidence, not an override:
// where both have something to say, the local reason is the one whose author can be asked.
func TestALocalDecisionIsNotOverwrittenByASupplier(t *testing.T) {
	res := finding("api", "CVE-1", "pkg:pypi/flask@0.12.2")
	res.Suppression = &sarif.Suppression{
		Kind: "external", Justification: "we accepted this", Origin: sarif.OriginSaga,
		Source: "draugr.saga.yaml", Line: 12,
	}
	controls := controlsWith(res)
	set := vex.Set{ByComponent: map[string][]vex.Resolved{
		"api": {resolved("Acme Ltd", "CVE-1", "pkg:pypi/flask@0.12.2", "not_affected", "vendor/acme.json")},
	}}

	n, _, _ := applyVEX(controls, set, all)
	if n != 0 {
		t.Errorf("imported = %d, want 0, the local decision already covered it", n)
	}
	got := controls["sca"].Report.Results[0].Suppression
	if got.Justification != "we accepted this" || got.Source != "draugr.saga.yaml" || got.Origin != sarif.OriginSaga {
		t.Errorf("suppression = %+v, want this project's own reason intact", got)
	}
}

// A statement about a finding the project excluded itself names it correctly, so it is not unmatched,
// whether it came from the component's own source or from one for the whole project. The project's
// reason stands, and a statement about a package nothing reported is still listed beside it.
func TestAClaimOnAnExcludedFindingIsNotUnmatched(t *testing.T) {
	excluded := func(component string) sarif.Result {
		f := finding(component, "CVE-1", "pkg:pypi/flask@0.12.2")
		f.Suppression = &sarif.Suppression{Kind: "external", Justification: "accepted until the upgrade"}
		return f
	}
	match := resolved("Acme Ltd", "CVE-1", "pkg:pypi/flask@0.12.2", "not_affected", "vendor/acme.json")
	miss := resolved("Acme Ltd", "CVE-2", "pkg:pypi/other@1.0.0", "not_affected", "vendor/other.json")
	for name, set := range map[string]vex.Set{
		"a component's source":  {ByComponent: map[string][]vex.Resolved{"api": {match, miss}}},
		"the project's sources": {Project: []vex.Resolved{match, miss}},
	} {
		t.Run(name, func(t *testing.T) {
			controls := controlsWith(excluded("api"), excluded("web"))
			n, docs, unmatched := applyVEX(controls, set, all)
			if n != 0 {
				t.Errorf("imported = %d, want 0: the project excused both findings itself", n)
			}
			for _, d := range docs {
				if d.Provenance.Applied != 0 {
					t.Errorf("%s is credited with %d findings, want 0", d.Provenance.Location, d.Provenance.Applied)
				}
			}
			for _, res := range controls["sca"].Report.Results {
				if res.Imported() || res.Suppression.Justification != "accepted until the upgrade" {
					t.Errorf("suppression = %+v, want the project's own", res.Suppression)
				}
			}
			if len(unmatched) != 1 || unmatched[0].Vulnerability != "CVE-2" {
				t.Errorf("unmatched = %+v, want only the statement about a package nothing reported", unmatched)
			}
		})
	}
}

// A statement matching nothing is reported, because it looks exactly like one that worked.
func TestAClaimThatMatchesNothingIsReported(t *testing.T) {
	controls := controlsWith(finding("api", "CVE-1", "pkg:pypi/flask@0.12.2"))
	set := vex.Set{ByComponent: map[string][]vex.Resolved{
		"api": {resolved("Acme Ltd", "CVE-999", "pkg:pypi/other@1.0", "not_affected", "vendor/acme.json")},
	}}

	n, docs, unmatched := applyVEX(controls, set, all)
	if n != 0 {
		t.Fatalf("imported = %d, want 0", n)
	}
	if len(unmatched) != 1 || unmatched[0].Vulnerability != "CVE-999" {
		t.Fatalf("unmatched = %+v, want the statement nothing matched", unmatched)
	}
	// And the document is still reported, credited with nothing, a document that excused nothing is
	// otherwise indistinguishable from one that was never configured.
	if len(docs) != 1 || docs[0].Provenance.Applied != 0 {
		t.Errorf("provenance = %+v, want the document present and credited with 0", docs)
	}
}

func TestNoSourcesChangesNothing(t *testing.T) {
	controls := controlsWith(finding("api", "CVE-1", "pkg:pypi/flask@0.12.2"))
	n, docs, unmatched := applyVEX(controls, vex.Set{}, all)
	if n != 0 || docs != nil || unmatched != nil {
		t.Errorf("applyVEX with no sources = (%d, %+v, %+v), want it inert", n, docs, unmatched)
	}
	if controls["sca"].Report.Results[0].Suppressed() {
		t.Error("nothing was configured and nothing should be suppressed")
	}
}

// all is a run that covered everything, so every claim it did not match is reported.
func all(string) bool { return true }

// A claim is unmatched only where everything it could have matched ran. A component the run left
// out, or a run narrowed by control, says nothing about whether the claim still applies.
func TestAClaimIsUnmatchedOnlyWhereTheRunLooked(t *testing.T) {
	set := vex.Set{ByComponent: map[string][]vex.Resolved{
		"api": {resolved("Base Images", "CVE-1", "pkg:deb/debian/apt@2.6.1", "affected", "vendor/base.json")},
		"web": {resolved("Base Images", "CVE-2", "pkg:deb/debian/zlib@1.2", "affected", "vendor/web.json")},
	}}
	onlyWeb := func(c string) bool { return c == "web" }
	_, _, unmatched := applyVEX(controlsWith(), set, onlyWeb)
	if len(unmatched) != 1 || unmatched[0].Vulnerability != "CVE-2" {
		t.Errorf("unmatched = %+v, want web's claim only; api did not run", unmatched)
	}
	if _, _, unmatched := applyVEX(controlsWith(), set, func(string) bool { return false }); len(unmatched) != 0 {
		t.Errorf("a run narrowed by control reported %+v as unmatched", unmatched)
	}
}

// A project document applies to every component, so its claim is unmatched only when no component's
// findings matched it, and only when every component ran.
func TestAProjectClaimIsUnmatchedOnlyWhenNoComponentMatchedIt(t *testing.T) {
	set := vex.Set{
		Project: []vex.Resolved{
			resolved("Acme Ltd", "CVE-1", "pkg:pypi/flask@0.12.2", "not_affected", "vendor/project.json"),
			resolved("Acme Ltd", "CVE-9", "pkg:pypi/gone@1.0", "not_affected", "vendor/stale.json"),
		},
		ByComponent: map[string][]vex.Resolved{"web": {resolved("Web Ltd", "CVE-5", "pkg:npm/x@1", "affected", "vendor/web.json")}},
	}
	controls := controlsWith(finding("api", "CVE-1", "pkg:pypi/flask@0.12.2"), finding("web", "CVE-5", "pkg:npm/x@1"))

	n, _, unmatched := applyVEX(controls, set, all)
	if n != 1 {
		t.Fatalf("imported = %d, want api's finding", n)
	}
	if len(unmatched) != 1 || unmatched[0].Vulnerability != "CVE-9" {
		t.Errorf("unmatched = %+v, want only the claim no component matched; CVE-1 matched in api", unmatched)
	}

	controls = controlsWith(finding("api", "CVE-1", "pkg:pypi/flask@0.12.2"), finding("web", "CVE-5", "pkg:npm/x@1"))
	if _, _, unmatched := applyVEX(controls, set, func(c string) bool { return c != "" }); len(unmatched) != 0 {
		t.Errorf("with a component left out, a project claim was reported as unmatched: %+v", unmatched)
	}
}

// Two suppliers' documents, each excusing a different finding: each suppression names the document
// that excused it, the statement within it, and the digest of the bytes read, so a policy trusting
// one source and not the other can tell them apart. A statement the supplier gave no id carries none.
func TestEachSuppressionNamesTheDocumentAndStatementThatExcusedIt(t *testing.T) {
	acme := resolved("Acme Ltd", "CVE-1", "pkg:pypi/flask@0.12.2", "not_affected", "vendor/acme.json")
	acme.Document.Statements[0].ID = "https://acme.example/vex/2026-08/stmt-1"
	acme.Provenance.Digest = "sha256:aaaa"
	globex := resolved("Globex", "CVE-2", "pkg:pypi/jinja2@2.10", "not_affected", "vendor/globex.json")
	globex.Provenance.Digest = "sha256:bbbb"

	controls := controlsWith(
		finding("api", "CVE-1", "pkg:pypi/flask@0.12.2"),
		finding("api", "CVE-2", "pkg:pypi/jinja2@2.10"),
	)
	set := vex.Set{ByComponent: map[string][]vex.Resolved{"api": {acme, globex}}}
	if n, _, _ := applyVEX(controls, set, all); n != 2 {
		t.Fatalf("imported = %d, want 2", n)
	}
	want := map[string]sarif.Suppression{
		"CVE-1": {Source: "vendor/acme.json", StatementID: "https://acme.example/vex/2026-08/stmt-1", Digest: "sha256:aaaa"},
		"CVE-2": {Source: "vendor/globex.json", StatementID: "", Digest: "sha256:bbbb"},
	}
	for _, res := range controls["sca"].Report.Results {
		s, w := res.Suppression, want[res.RuleID]
		if s == nil {
			t.Fatalf("%s was not suppressed", res.RuleID)
		}
		if s.Source != w.Source || s.StatementID != w.StatementID || s.Digest != w.Digest {
			t.Errorf("%s: source %q, statement %q, digest %q; want %q, %q, %q",
				res.RuleID, s.Source, s.StatementID, s.Digest, w.Source, w.StatementID, w.Digest)
		}
	}
}

// A statement that identifies no package excuses nothing in any component. A project document's is
// reported once, however many components read it and however many such products it lists.
func TestAStatementThatIdentifiesNoPackageExcusesNothing(t *testing.T) {
	doc := resolved("Acme Ltd", "CVE-1", "", "not_affected", "vendor/project.json")
	doc.Document.Statements[0].Products = []vex.Product{{}, {ID: "pkg:oci/product", Subcomponents: []vex.Subcomponent{{}}}}
	controls := controlsWith(finding("api", "CVE-1", "pkg:pypi/flask@0.12.2"), finding("web", "CVE-1", "pkg:npm/x@1"))
	n, _, unmatched := applyVEX(controls, vex.Set{Project: []vex.Resolved{doc}}, all)
	if n != 0 {
		t.Errorf("excused %d findings, want none", n)
	}
	if len(unmatched) != 1 || !unmatched[0].Unidentified {
		t.Errorf("unmatched = %+v, want the statement once", unmatched)
	}
}

// A suppression says when the claim that made it covers every version, later ones included.
func TestASuppressionSaysWhenItsClaimCoversEveryVersion(t *testing.T) {
	for purl, every := range map[string]bool{"pkg:npm/a": true, "pkg:npm/a@1": false} {
		controls := controlsWith(finding("api", "CVE-1", "pkg:npm/a@1"))
		applyVEX(controls, vex.Set{Project: []vex.Resolved{resolved("Acme Ltd", "CVE-1", purl, "not_affected", "v.json")}}, all)
		if sup := controls["sca"].Report.Results[0].Suppression; sup == nil || sup.EveryVersion != every {
			t.Errorf("%s: suppression = %+v, want everyVersion %v", purl, sup, every)
		}
	}
}
