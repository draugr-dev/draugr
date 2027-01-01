package report

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"sort"
	"strings"
	"time"

	"github.com/draugr-dev/draugr/pkg/saga"
	"github.com/draugr-dev/draugr/pkg/sarif"
)

// vexReporter renders an OpenVEX document: for each vulnerability this run saw, whether it
// affects the product, and on whose authority.
//
// An SBOM says what you ship and a scanner says which CVEs touch it. Neither answers the question
// a customer is actually asking, which is whether any of it matters, so they ask by email, once
// per customer, and someone answers the same question repeatedly from memory. A VEX document is
// that answer, written once, in a form their tooling can apply without a human reading it.
//
// Draugr can produce one almost entirely from what a run already knows, because a suppression
// here is not a delete. `reason` and `expires` are required or recorded for governance reasons
// that have nothing to do with VEX, and they happen to be most of a VEX
// statement. What a suppression does *not* carry is the machine-readable claim. That is
// `vex.status`, and everything below is about not inventing it when it is absent.
//
// OpenVEX rather than CycloneDX VEX or CSAF: it is standalone, so it works whether or not SBOM
// generation is on; it is the smallest of the three; and Trivy and Grype both consume it, so a
// document is testable against a real reader rather than only against the schema.
type vexReporter struct{}

func (vexReporter) Format() string { return "vex" }

// openVEXContext is the spec version the documents claim. Pinned rather than tracking latest: a
// consumer resolves this IRI to decide how to read the document, so it changes when the mapping
// below has been checked against a new spec, not when one is published.
const openVEXContext = "https://openvex.dev/ns/v0.2.0"

// vexDocument is an OpenVEX document. Hand-modeled rather than taken from a library because the
// surface is this small, and because every field below has to be deterministic. The same run
// rendered twice is the same bytes, which is what lets a VEX document be committed, diffed and
// reviewed like the descriptor that produced it.
type vexDocument struct {
	Context    string         `json:"@context"`
	ID         string         `json:"@id"`
	Author     string         `json:"author"`
	Timestamp  string         `json:"timestamp"`
	Version    int            `json:"version"`
	Tooling    string         `json:"tooling,omitempty"`
	Statements []vexStatement `json:"statements"`
}

// vexStatement is one claim: this vulnerability, against this product, has this status.
type vexStatement struct {
	Vulnerability vexVulnerability `json:"vulnerability"`
	Products      []vexProduct     `json:"products"`
	Status        string           `json:"status"`
	// Justification is the machine-readable why, valid only with not_affected.
	Justification string `json:"justification,omitempty"`
	// ImpactStatement is the prose why, which VEX accepts in place of a justification for
	// not_affected. This is where an exclusion's `reason` lands when no vocabulary term was
	// declared.
	ImpactStatement string `json:"impact_statement,omitempty"`
	// ActionStatement is what is being done about an affected product. VEX requires one for
	// `affected`, and an accepted risk has exactly this to say.
	ActionStatement string `json:"action_statement,omitempty"`
	// StatusNotes carries what the governance record knows and VEX has no field for: who
	// accepted the risk and when their acceptance lapses.
	StatusNotes string `json:"status_notes,omitempty"`
}

type vexVulnerability struct {
	Name string `json:"name"`
}

type vexProduct struct {
	ID string `json:"@id"`
}

// vexStatusRank orders statuses by how much exposure they concede, least first. Used when one
// vulnerability is seen more than once in a run and the instances disagree: the strongest claim
// of exposure wins.
//
// The direction matters and is the whole safety argument for this format. Reporting `affected`
// for something that turns out to be `not_affected` costs a consumer some wasted triage.
// Reporting `not_affected` for something that is affected is telling a customer they are safe
// when they are not, and it is written down over your name.
var vexStatusRank = map[string]int{
	saga.VEXFixed:              0,
	saga.VEXNotAffected:        1,
	saga.VEXUnderInvestigation: 2,
	saga.VEXAffected:           3,
}

// Render writes the OpenVEX document for this run.
func (vexReporter) Render(w io.Writer, d Data) error {
	doc := buildVEX(d)
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	enc.SetEscapeHTML(false)
	return enc.Encode(doc)
}

// buildVEX turns a run into a VEX document.
func buildVEX(d Data) vexDocument {
	byVuln := map[string]vexStatement{}
	controls := make([]string, 0, len(d.Run.Controls))
	for name := range d.Run.Controls {
		controls = append(controls, name)
	}
	sort.Strings(controls)
	for _, name := range controls {
		for _, res := range d.Run.Controls[name].Report.Results {
			// The vulnerability rather than the rule id, which Grype writes with the package appended: a
			// consumer matches on the name, and a statement under each scanner's spelling could claim
			// not_affected beside another that does not.
			vuln := res.VulnerabilityID()
			if vuln == "" {
				continue
			}
			st := statementFor(res)
			// Keep the strongest claim of exposure when a CVE appears more than once, in two components,
			// or in two lockfiles of the same one. VEX statements are per product, and this document has
			// one product, so the instances have to resolve to a single answer rather than contradict each
			// other inside the same file.
			if prev, seen := byVuln[vuln]; seen && vexStatusRank[prev.Status] >= vexStatusRank[st.Status] {
				continue
			}
			byVuln[vuln] = st
		}
	}

	product := vexProduct{ID: vexProductID(d)}
	names := make([]string, 0, len(byVuln))
	for name := range byVuln {
		names = append(names, name)
	}
	sort.Strings(names)
	statements := make([]vexStatement, 0, len(names))
	for _, name := range names {
		st := byVuln[name]
		st.Vulnerability = vexVulnerability{Name: name}
		st.Products = []vexProduct{product}
		statements = append(statements, st)
	}

	doc := vexDocument{
		Context:    openVEXContext,
		Author:     vexAuthor(d),
		Timestamp:  d.Generated.UTC().Format(time.RFC3339),
		Version:    1,
		Statements: statements,
	}
	if d.Version != "" {
		doc.Tooling = "draugr/" + d.Version
	}
	doc.ID = vexID(doc)
	return doc
}

// statementFor maps one finding to its VEX status.
//
// The mapping is conservative by construction, because the only inputs that could make it less so
// are free text. An untriaged finding is `under_investigation`, true, and the one status that
// commits to nothing. A suppression that declared no VEX status becomes `affected`: a decision
// was made, so "under investigation" would be false, and `not_affected` would be a claim of
// safety inferred from prose. Reading the reason to guess which one was meant is exactly the
// inference this codebase keeps out of anything reproducible.
func statementFor(res sarif.Result) vexStatement {
	sup := res.Suppression
	if sup == nil {
		return vexStatement{Status: saga.VEXUnderInvestigation}
	}
	if sup.Origin == sarif.OriginVEX {
		return importedStatement(sup)
	}
	st := vexStatement{StatusNotes: vexStatusNotes(sup)}
	switch sup.VEXStatus {
	case saga.VEXNotAffected:
		st.Status = saga.VEXNotAffected
		// VEX wants one of the two, and prefers the vocabulary term. The reason is prose written
		// for a reviewer, which is precisely what impact_statement is for.
		if sup.VEXJustification != "" {
			st.Justification = sup.VEXJustification
		} else {
			st.ImpactStatement = sup.Justification
		}
	case saga.VEXFixed:
		st.Status = saga.VEXFixed
	default:
		st.Status = saga.VEXAffected
		st.ActionStatement = sup.Justification
	}
	return st
}

// importedStatement is what this document says about a vulnerability a supplier's VEX claim
// excused: under_investigation, with the claim named in status_notes.
//
// The claim is the supplier's analysis, and this document is published over the project's name. A
// consumer's tooling acts on `status` and never parses the notes, so repeating the supplier's
// not_affected here would make it indistinguishable from a decision the project made and is
// answerable for. under_investigation is what the project itself knows, and it errs toward
// exposure; the notes send a reader to the document that does make the claim. The run's own gate
// still honors the claim; only what this document asserts changes.
func importedStatement(sup *sarif.Suppression) vexStatement {
	who := sup.Author
	if who == "" {
		who = "A supplier"
	}
	claim := sup.VEXStatus
	if sup.VEXJustification != "" {
		claim += " (" + sup.VEXJustification + ")"
	}
	note := who + " asserts " + claim
	if sup.EveryVersion {
		note += " for every version of the package"
	}
	if sup.Source != "" {
		note += " in " + sup.Source
	}
	if when := assertedDate(sup.Asserted); when != "" {
		note += ", " + when
	}
	return vexStatement{
		Status:      saga.VEXUnderInvestigation,
		StatusNotes: note + "; not this project's analysis",
	}
}

// assertedDate is the day an imported claim was made, from the timestamp its document wrote, or
// the value as written where it is not a timestamp.
func assertedDate(asserted string) string {
	if t, err := time.Parse(time.RFC3339, asserted); err == nil {
		return t.UTC().Format(time.DateOnly)
	}
	return asserted
}

// vexStatusNotes carries when a suppression lapses. VEX has no field for it, and dropping it would
// publish a temporary acceptance as a standing one.
func vexStatusNotes(sup *sarif.Suppression) string {
	if sup.Expires != "" {
		return "expires " + sup.Expires
	}
	return ""
}

// vexAuthor is who these statements are attributed to.
//
// Falls back to the release name so a document can be produced without configuration, and the
// reference says plainly that a project name is not a party. Naming Draugr here instead would be
// worse than a weak answer: we did not decide any of this, and a document asserting that the tool
// vouches for a customer's product is false in a way nobody would catch.
func vexAuthor(d Data) string {
	if d.VEX != nil && d.VEX.Author != "" {
		return d.VEX.Author
	}
	return d.ProjectName()
}

// vexProductID is the identifier the statements are about.
//
// Defaults to a purl over the release, because the release *is* the product. VEX is asked for per
// shipped thing, not per repository. `pkg:generic/` is honest about being synthesized from the
// descriptor rather than taken from anywhere real, and config.vex.product replaces it with
// whatever a consumer's SBOM calls this.
//
// A configured purl carrying no version gets the release's appended. That is what keeps the
// identifier from going stale: a VEX statement is about a *version* of a product, a not_affected
// that held in 2.3 says nothing about 2.4, so a product string with the version written into it
// silently keeps claiming the old one after the release moves on. Writing `pkg:oci/acme/api` and
// letting the release supply the version cannot drift.
//
// A version that *is* written is left exactly as given. Pinning to a digest is a better practice
// than pinning to a tag, and a digest belongs in that position; overriding it would be Draugr
// deciding it knows the artifact better than the person who named it.
func vexProductID(d Data) string {
	if d.VEX != nil && d.VEX.Product != "" {
		return withReleaseVersion(d.VEX.Product, d.Release.Version)
	}
	// A descriptor naming no project has no product to identify, and `pkg:generic/@2.4.0` is not a
	// package URL. It parses, it is understood, and it matches nothing, which is worse than an
	// absent identifier because a consumer cannot tell it apart from one that should have matched.
	name := d.ProjectName()
	if name == "" {
		return ""
	}
	id := "pkg:generic/" + name
	if d.Release.Version != "" {
		id += "@" + d.Release.Version
	}
	return id
}

// withReleaseVersion appends the release's version to a package URL that does not carry one.
//
// Only package URLs. VEX identifies a product by IRI and a purl is merely the conventional
// choice, so a product named by a plain URL is left alone, appending "@2.4.0" to
// `https://acme.example/products/api` would produce something that is neither the IRI given nor a
// valid anything else.
func withReleaseVersion(product, version string) string {
	if version == "" || !strings.HasPrefix(product, "pkg:") {
		return product
	}
	// A purl is pkg:type/namespace/name@version?qualifiers#subpath. Version, when present,
	// precedes the qualifiers and the subpath, so those are trimmed before looking for it.
	head := product
	if i := strings.IndexAny(head, "?#"); i >= 0 {
		head = head[:i]
	}
	if strings.Contains(strings.TrimPrefix(head, "pkg:"), "@") {
		return product // already versioned, deliberately, including a digest
	}
	return head + "@" + version + product[len(head):]
}

// vexID is the document's identifier: a digest of who makes the statements and what they say.
//
// The timestamp is left out. OpenVEX defines it as the time the document was issued, so it moves on
// every scan, and an identifier that moved with it would make each scan of an unchanged commit a new
// document to a consumer that caches by `@id`. Any changed statement still changes the identifier.
func vexID(doc vexDocument) string {
	h := sha256.New()
	// A hash.Hash never returns an error, which is why the writes below are not checked.
	add := func(parts ...any) { _, _ = fmt.Fprintln(h, parts...) }
	add(doc.Author, doc.Version)
	for _, s := range doc.Statements {
		for _, p := range s.Products {
			add(s.Vulnerability.Name, p.ID, s.Status,
				s.Justification, s.ImpactStatement, s.ActionStatement, s.StatusNotes)
		}
	}
	return "https://openvex.dev/docs/draugr/" + hex.EncodeToString(h.Sum(nil))
}
