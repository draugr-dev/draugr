package vex

import (
	"slices"
	"sort"
	"strings"

	"github.com/draugr-dev/draugr/pkg/saga"
)

// Claim is one supplier statement, resolved to the form a run can act on.
//
// Flattened out of the document's product/subcomponent nesting because that nesting describes how
// the supplier thinks about their artifact, and a scan finds packages. One statement naming three
// subcomponents is three claims here, which is what makes matching a lookup rather than a search.
type Claim struct {
	// Vulnerability is the identifier the statement is about, e.g. "CVE-2024-1234".
	Vulnerability string
	// aliases are the vulnerability's other names, joined, so that a Claim stays comparable.
	aliases string
	// PURL is the package the claim applies to, the subcomponent when the statement named one,
	// otherwise the product itself. Empty when the statement named no product at all, in which case
	// the claim applies to every finding for that vulnerability in the component that declared the
	// source, and when Unidentified. See Index.
	PURL string
	// Unidentified marks a claim about a product or subcomponent named by neither an @id nor a package
	// URL. Which package it is about cannot be read, so it covers no finding and is reported as
	// unmatched.
	Unidentified bool
	// Status is the claim: not_affected, affected, fixed, under_investigation.
	Status string
	// Justification is VEX's vocabulary term, present only with not_affected.
	Justification string
	// Statement is the prose the supplier gave, impact_statement for not_affected, otherwise
	// action_statement or status_notes. What a reader needs when deciding whether to believe it.
	Statement string
	// Author is who asserted it, carried from the document so a claim never travels anonymously.
	Author string
	// Source is the document this came from, for the same reason.
	Source string
	// StatementID is the statement's id within that document, empty where the supplier gave none.
	StatementID string
	// Digest is the sha256 of the document as read, so the claim can be tied to the exact bytes
	// that made it.
	Digest string
	// Timestamp is when the claim was made, statement-level where the statement carried one and
	// the document's otherwise.
	Timestamp string
}

// statusRank orders statuses by how much exposure they concede, least first.
//
// The same ordering the producer uses, and for the same reason: when two statements disagree
// about one vulnerability, the one conceding *more* exposure wins. Believing the safer of two
// contradictory supplier claims is how a tool talks somebody into shipping something.
var statusRank = map[string]int{
	"fixed":               0,
	"not_affected":        1,
	"under_investigation": 2,
	"affected":            3,
}

// Claims flattens a document into the claims it makes.
func (d Document) Claims(source string) []Claim {
	var out []Claim
	for _, st := range d.Statements {
		when := st.Timestamp
		if when == "" {
			when = d.Timestamp
		}
		base := Claim{
			Vulnerability: st.Vulnerability.Name,
			aliases:       strings.Join(st.Vulnerability.Aliases, aliasSeparator),
			Status:        st.Status,
			Justification: st.Justification,
			Statement:     prose(st),
			Author:        d.Author,
			Source:        source,
			StatementID:   st.ID,
			Timestamp:     when,
		}
		if base.Vulnerability == "" {
			continue // a statement about nothing identifiable cannot be matched to a finding
		}
		for _, p := range st.Products {
			if len(p.Subcomponents) == 0 {
				c := base
				c.about(p.ID, p.Identifiers)
				out = append(out, c)
				continue
			}
			for _, sub := range p.Subcomponents {
				c := base
				c.about(sub.ID, sub.Identifiers)
				out = append(out, c)
			}
		}
		// A statement with no products at all still says something about the vulnerability. Kept with
		// an empty PURL, which Index treats as applying to any package, narrowed by the component that
		// declared the source, which is the whole reason that scoping exists. A `fixed` one is kept too,
		// to be reported: see NeedsVersion.
		if len(st.Products) == 0 {
			out = append(out, base)
		}
	}
	return out
}

// about makes c a claim about the package a product or subcomponent names: by its id, or by the
// package URL beside it where the id is absent or is not one. A subcomponent naming neither never
// falls back to its product: the statement says the claim is about something narrower.
func (c *Claim) about(id string, other Identifiers) {
	c.PURL = normalizePURL(id)
	if beside := normalizePURL(other.PURL); beside != "" && !isPURL(c.PURL) {
		c.PURL = beside
	}
	c.Unidentified = c.PURL == ""
}

// aliasSeparator joins a claim's aliases. No identifier holds it.
const aliasSeparator = "\x00"

// names are every name the claim's vulnerability goes by, each once.
func (c Claim) names() []string {
	names := []string{c.Vulnerability}
	for _, alias := range strings.Split(c.aliases, aliasSeparator) {
		if alias != "" && !slices.Contains(names, alias) {
			names = append(names, alias)
		}
	}
	return names
}

// EveryVersion reports a claim about a package with no version, which covers each of its versions.
func (c Claim) EveryVersion() bool {
	_, version := splitVersion(c.PURL)
	return isPURL(c.PURL) && version == "" && c.Status != saga.VEXFixed
}

// NeedsVersion reports a `fixed` claim about a package with no version, or about no package at all,
// which covers nothing. OpenVEX defines the status as "these product versions contain a fix", and
// without a version the claim does not say which do: read as all of them, it would excuse the release
// that has the flaw.
func (c Claim) NeedsVersion() bool {
	if c.Status != saga.VEXFixed || c.Unidentified {
		return false
	}
	_, version := splitVersion(c.PURL)
	return c.PURL == "" || isPURL(c.PURL) && version == ""
}

// covers reports whether the claim names the package at purl, which is normalized: that version of
// it, or any version where the claim gives none.
func (c Claim) covers(purl string) bool {
	if c.PURL == "" || purl == "" || c.NeedsVersion() {
		return false
	}
	name, version := splitVersion(c.PURL)
	gotName, gotVersion := splitVersion(purl)
	return name == gotName && (version == gotVersion || c.EveryVersion())
}

func isPURL(s string) bool { return strings.HasPrefix(s, "pkg:") }

// splitVersion cuts a normalized package URL into the package and its version, the version with the
// `@` that starts it and empty where there is none.
//
// An npm scope opens with an `@` too, right after a slash, where a version never starts. It is
// written both as it is and as %40, and the two are one package.
func splitVersion(purl string) (name, version string) {
	name = purl
	if i := strings.LastIndex(purl, "@"); i > 0 && purl[i-1] != '/' {
		name, version = purl[:i], purl[i:]
	}
	if isPURL(name) {
		name = strings.ReplaceAll(name, "/%40", "/@")
	}
	return name, version
}

// prose picks the human-readable half of a statement.
func prose(st Statement) string {
	switch {
	case st.ImpactStatement != "":
		return st.ImpactStatement
	case st.ActionStatement != "":
		return st.ActionStatement
	}
	return st.StatusNotes
}

// normalizePURL reduces a package URL to the part two tools will agree on.
//
// Qualifiers and subpaths are dropped: `pkg:deb/debian/openssl@3.0.11?arch=amd64` and the same
// purl without the arch are the same package to a supplier making a claim about it, and keeping
// them distinct means a correct statement silently matches nothing. Case is normalized for the
// scheme and type only, which the purl spec says are case-insensitive. The name and version are
// not, and lowercasing them would make `pkg:golang/github.com/Masterminds/semver` a different
// package from itself.
//
// Not a full purl parser: this compares identifiers rather than interpreting them, and a
// dependency that can only ever produce a subset of what it parses is a dependency that can be
// wrong in ways this file cannot see.
func normalizePURL(id string) string {
	s := strings.TrimSpace(id)
	if s == "" {
		return ""
	}
	if i := strings.IndexAny(s, "?#"); i >= 0 {
		s = s[:i]
	}
	// Only `pkg:` identifiers are package URLs. Anything else, an OCI reference, a vendor's own
	// product IRI. Is returned as written, because guessing at its shape is how a match happens for
	// the wrong reason.
	if !strings.HasPrefix(strings.ToLower(s), "pkg:") {
		return s
	}
	rest := s[len("pkg:"):]
	if i := strings.Index(rest, "/"); i > 0 {
		return "pkg:" + strings.ToLower(rest[:i]) + rest[i:]
	}
	return "pkg:" + rest
}

// Index is the claims from one or more documents, ready to be asked about a finding.
//
// Built per component. A supplier's claim about their artifact must not reach another component's
// findings. That is the failure that turns one vendor's assurance into a silent suppression
// somewhere nobody was looking.
type Index struct {
	// claims are the distinct claims, in the order given.
	claims []Claim
	// byName lists the claims about a vulnerability under each name it goes by.
	byName map[string][]Claim
	// count is how many claims went in, before conflicts were resolved.
	count int
}

// NewIndex builds a lookup from claims. Each claim is held once, because a statement may list
// several products no package can be read from and is one line to report.
func NewIndex(claims []Claim) *Index {
	ix := &Index{byName: map[string][]Claim{}, count: len(claims)}
	seen := map[Claim]bool{}
	for _, c := range claims {
		if seen[c] {
			continue
		}
		seen[c] = true
		ix.claims = append(ix.claims, c)
		for _, name := range c.names() {
			ix.byName[name] = append(ix.byName[name], c)
		}
	}
	return ix
}

// stronger is the claim of the two that concedes more exposure, and a where they concede the same.
func stronger(a, b Claim) Claim {
	if statusRank[b.Status] > statusRank[a.Status] {
		return b
	}
	return a
}

// Count is how many claims this index was built from.
func (ix *Index) Count() int { return ix.count }

// Lookup finds the claim covering a finding, if there is one.
//
// Several can: one for the exact version, one for every version, and one under each of the
// vulnerability's names. The one conceding the most exposure decides, whichever form it takes, and
// the first of those that concede the same. A claim naming the package beats one that named no
// package: the specific statement is the one the supplier thought about.
//
// Every claim that covers the finding comes back with it, for Unmatched. One that lost to another was
// still read and still matched, and reporting it as unmatched would tell a supplier their correct
// statement was ignored.
func (ix *Index) Lookup(vulnerability, purl string) (claim Claim, covering []Claim, ok bool) {
	if ix == nil || vulnerability == "" {
		return Claim{}, nil, false
	}
	purl = normalizePURL(purl)
	var named, blanket []Claim
	for _, c := range ix.byName[vulnerability] {
		switch {
		case c.covers(purl):
			named = append(named, c)
		case c.PURL == "" && !c.Unidentified && !c.NeedsVersion():
			blanket = append(blanket, c)
		}
	}
	covering = slices.Concat(named, blanket)
	if len(covering) == 0 {
		return Claim{}, nil, false
	}
	deciding := named
	if len(named) == 0 {
		deciding = blanket
	}
	claim = deciding[0]
	for _, c := range deciding[1:] {
		claim = stronger(claim, c)
	}
	return claim, covering, true
}

// Unmatched names the claims nothing in the run matched, sorted.
//
// A supplier document that matches nothing is doing nothing, and looks exactly like one that is
// working, the same argument the descriptor's own exclusions are held to. Usually it means the
// supplier and the scanner disagree about how a package is named, which is a real finding about
// the document rather than a quiet no-op.
func (ix *Index) Unmatched(used map[Claim]bool) []Claim {
	if ix == nil {
		return nil
	}
	var out []Claim
	for _, c := range ix.claims {
		if !used[c] {
			out = append(out, c)
		}
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Vulnerability != out[j].Vulnerability {
			return out[i].Vulnerability < out[j].Vulnerability
		}
		return out[i].PURL < out[j].PURL
	})
	return out
}
