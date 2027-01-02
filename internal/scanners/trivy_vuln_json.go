package scanners

import (
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"
	"unicode"

	"github.com/draugr-dev/draugr/pkg/plugin"
	"github.com/draugr-dev/draugr/pkg/sarif"
)

// Trivy's SARIF says which vulnerability and where; its JSON also says which package.
//
// The package is in the SARIF too, as prose: the message reads "Package: flask\nFixed Version:
// 0.12.3". That is a fact formatted for a human and unavailable to anything else, and parsing it
// back out would be reading a sentence a tool is free to reword. The JSON has the same facts as
// fields, plus a purl, plus the manifest the package was declared in. So it is read instead, and
// the SARIF Draugr publishes is built here rather than by Trivy.
//
// One thing is lost in the swap and put back here: the line. Trivy's SARIF writer resolves a
// package to its line in the manifest; its JSON does not, so a dependency finding pointed at
// `app/requirements.txt` and no further, and a reader had to search the file for the name. The
// same index the license scanner already uses answers it. The manifest is on disk, and finding a
// package's own name in it is what both scanners need.
//
// Everything else the SARIF carried, rule documentation, the advisory link, the CVSS score behind
// `security-severity`. Is in the JSON under another name.

// trivyVulnDoc is the slice of Trivy's JSON this reads.
type trivyVulnDoc struct {
	Metadata struct {
		// OS is the distribution of the image's base layer. Absent for a filesystem scan, and for an
		// image Trivy could not identify, in which case no OS is claimed.
		OS struct {
			Family string `json:"Family"`
			Name   string `json:"Name"`
			// EOSL is Trivy's End Of Service Life: the vendor no longer ships security updates
			// for this release, so "no fix available" on it is permanent rather than pending.
			EOSL bool `json:"EOSL"`
		} `json:"OS"`
		// DiffIDs are the image's layers, bottom first. A finding names one of these.
		DiffIDs     []string `json:"DiffIDs"`
		ImageConfig struct {
			// History is how the image was built, one entry per instruction. Entries that
			// produced no filesystem change are marked empty and consume no DiffID, which is
			// what makes lining the two lists up require care rather than an index.
			History []struct {
				CreatedBy  string `json:"created_by"`
				EmptyLayer bool   `json:"empty_layer"`
			} `json:"history"`
		} `json:"ImageConfig"`
	} `json:"Metadata"`
	Results []trivyVulnResult `json:"Results"`
}

// operatingSystem is the OS as a consumer names it: "debian 11.11".
//
// Empty when Trivy identified no distribution, which is the honest answer for a scratch or
// distroless image. Nothing downstream may invent one: GitLab's schema requires the field with a
// minimum length, and a plausible-looking value there is a claim it will render and act on.
func (d trivyVulnDoc) operatingSystem() string {
	os := d.Metadata.OS
	if os.Family == "" {
		return ""
	}
	if os.Name == "" {
		return os.Family
	}
	return os.Family + " " + os.Name
}

type trivyVulnResult struct {
	// Target is the manifest or layer the packages were found in, "requirements.txt", "go.mod", an
	// image's OS package database. More precise than the SARIF location, which points at the scanned
	// root.
	Target string `json:"Target"`
	Type   string `json:"Type"`
	// Class separates the image's own package database from the language ecosystems installed
	// on top of it. Only the first has an operating system to name; a vulnerable npm package in
	// a Debian image is not a Debian finding.
	Class           string      `json:"Class"`
	Vulnerabilities []trivyVuln `json:"Vulnerabilities"`
	// Packages is every package Trivy read from Target, present when it is run with
	// --list-all-pkgs. Each carries the lines of its own entry in the manifest, which the
	// vulnerabilities do not.
	Packages []trivyPackage `json:"Packages"`
	// ModifiedFindings is what Trivy set aside, present when it was asked to say so. Trivy calls
	// the field experimental, so it is read for what it holds and its absence is not an error: a
	// Trivy that stops sending it, or one too old to send it, leaves the report as it was.
	ModifiedFindings []trivyModified `json:"ExperimentalModifiedFindings"`
}

// trivyModified is one finding Trivy excluded, and who told it to.
type trivyModified struct {
	// Type is what kind of finding was set aside. Only vulnerabilities are read here, because that
	// is what this parser builds.
	Type string `json:"Type"`
	// Status is what Trivy did. `ignored` is an exclusion; anything else is a severity or a status
	// Trivy rewrote, which is not a decision anybody made and is not a suppression.
	Status string `json:"Status"`
	// Statement is the reason, where the exclusion carried one. `.trivyignore` has nowhere to put
	// one, so it is usually empty.
	Statement string `json:"Statement"`
	// Source is the file the rule was written in, which is what a reader needs in order to go and
	// read it.
	Source  string    `json:"Source"`
	Finding trivyVuln `json:"Finding"`
}

// trivyPackage is a package Trivy read, and where in the manifest it read it.
type trivyPackage struct {
	// Name and Version identify the package where no UID links a finding to it: a license finding
	// carries its package's name and nothing else.
	Name    string `json:"Name"`
	Version string `json:"Version"`
	// SrcName is the source package an operating system package is built from, such as linux for
	// Debian's linux-libc-dev. Empty for a language package.
	SrcName string `json:"SrcName"`
	// SrcEpoch, SrcVersion and SrcRelease are the source package's version in Debian's three parts,
	// 1:10.0p1-7+deb13u4 read as epoch 1, version 10.0p1 and revision 7+deb13u4. Empty for a language
	// package.
	SrcEpoch   int    `json:"SrcEpoch"`
	SrcVersion string `json:"SrcVersion"`
	SrcRelease string `json:"SrcRelease"`
	Identifier struct {
		UID string `json:"UID"`
		// PURL is the package and version as a package URL, which is how dependency health asks
		// about it.
		PURL string `json:"PURL"`
	} `json:"Identifier"`
	Locations []struct {
		StartLine int `json:"StartLine"`
	} `json:"Locations"`
	// Dev is Trivy's mark on a development dependency, present when it reads them
	// (--include-dev-deps) and omitted on a runtime one.
	Dev bool `json:"Dev"`
	// Relationship is where the package sits in its manifest's tree: root, workspace, direct or
	// indirect, and empty where the parser records none.
	Relationship string `json:"Relationship"`
	// Licenses are the package's licenses as Trivy found them, in the lockfile or in an installed
	// copy of the package, and empty where it found none.
	Licenses []string `json:"Licenses"`
	// Layer is the image layer the package was found in.
	Layer struct {
		DiffID string `json:"DiffID"`
	} `json:"Layer"`
}

// line is the first line of the package's own entry in its manifest, or 0 where Trivy's parser
// records none.
func (p trivyPackage) line() int {
	if len(p.Locations) == 0 {
		return 0
	}
	return p.Locations[0].StartLine
}

// packageLines maps each package's UID to the first line of its entry, for the packages whose
// parser records one.
func (r trivyVulnResult) packageLines() map[string]int {
	out := map[string]int{}
	for _, p := range r.Packages {
		if p.Identifier.UID != "" && p.line() > 0 {
			out[p.Identifier.UID] = p.line()
		}
	}
	return out
}

// inventory is every package Trivy listed from this result's file, at path, with the line of its
// entry where Trivy recorded one. A package without a package URL cannot be asked about and is left
// out.
func (r trivyVulnResult) inventory(path string) []sarif.InventoryPackage {
	var out []sarif.InventoryPackage
	for _, p := range r.Packages {
		if p.Identifier.PURL == "" {
			continue
		}
		pkg := sarif.InventoryPackage{PURL: p.Identifier.PURL, Path: path, Root: p.Relationship == "root"}
		if len(p.Locations) > 0 {
			pkg.Line = p.Locations[0].StartLine
		}
		out = append(out, pkg)
	}
	return out
}

// devPackages is the UIDs of the packages Trivy marked as development dependencies. A finding names
// its package by the same UID, which is how the mark reaches it: the vulnerability itself says
// nothing about how the package is used.
func (r trivyVulnResult) devPackages() map[string]bool {
	out := map[string]bool{}
	for _, p := range r.Packages {
		if p.Dev && p.Identifier.UID != "" {
			out[p.Identifier.UID] = true
		}
	}
	return out
}

// ownPackages is the UIDs of the packages Trivy places at the root of their file's tree or among its
// workspace members: the project itself, which a finding names by the same UID.
func (r trivyVulnResult) ownPackages() map[string]bool {
	out := map[string]bool{}
	for _, p := range r.Packages {
		if (p.Relationship == "root" || p.Relationship == "workspace") && p.Identifier.UID != "" {
			out[p.Identifier.UID] = true
		}
	}
	return out
}

// kernelSources maps the UID of each kernel headers package in this result to the kernel source
// package it is built from.
//
// Trivy's Debian and Ubuntu detectors look an advisory up by the package's source,
// `PkgName: pkg.SrcName`, and its Red Hat detector by the package's own name, `pkg.Name`
// (pkg/detector/ospkg on Trivy's main branch, read 2026-12-23). The rule keys on the package, not
// on how Trivy found the advisory: a headers package built from the kernel's source holds none of
// the kernel's code whatever the advisory was listed against, as Grype's own rules for these
// packages say. SrcName names that source on every distribution, so a headers package built from
// the kernel is marked and one built from a source of its own name is not.
func (r trivyVulnResult) kernelSources() map[string]string {
	if r.Class != trivyClassOSPkgs {
		return nil
	}
	out := map[string]string{}
	for _, p := range r.Packages {
		kind, _, _ := strings.Cut(strings.TrimPrefix(p.Identifier.PURL, "pkg:"), "/")
		if p.Identifier.UID != "" && isKernelHeaders(kind, p.Name, p.SrcName) {
			out[p.Identifier.UID] = p.SrcName
		}
	}
	return out
}

// trivyTypeDebian is Trivy's name for a result set read from a Debian image's package database.
const trivyTypeDebian = "debian"

// debianSource is the source package a Debian package is built from, and its version.
type debianSource struct{ name, version string }

// debianSources maps the UID of each package in a Debian image's package database to the source
// package it is built from and that package's version, which is how Debian's security tracker lists
// a flaw. Nil for any other result set.
func (r trivyVulnResult) debianSources() map[string]debianSource {
	if r.Class != trivyClassOSPkgs || r.Type != trivyTypeDebian {
		return nil
	}
	out := map[string]debianSource{}
	for _, p := range r.Packages {
		if p.Identifier.UID == "" || p.SrcName == "" || p.SrcVersion == "" {
			continue
		}
		version := p.SrcVersion
		if p.SrcEpoch > 0 {
			version = strconv.Itoa(p.SrcEpoch) + ":" + version
		}
		if p.SrcRelease != "" {
			version += "-" + p.SrcRelease
		}
		out[p.Identifier.UID] = debianSource{name: p.SrcName, version: version}
	}
	return out
}

// withDebianSource names the source package on a finding about a Debian package, where it differs
// from the package's own name or version.
func withDebianSource(pkg *sarif.Package, src debianSource, ok bool) {
	if !ok {
		return
	}
	if src.name != pkg.Name {
		pkg.Source = src.name
	}
	if src.version != pkg.Version {
		pkg.SourceVersion = src.version
	}
}

type trivyVuln struct {
	VulnerabilityID string `json:"VulnerabilityID"`
	// VendorIDs are the vulnerability's identifiers in the advisory databases Trivy matched it in,
	// other than VulnerabilityID, such as the GitHub advisory id beside a CVE. For an
	// operating-system package they are the distribution's errata instead.
	VendorIDs        []string `json:"VendorIDs"`
	PkgName          string   `json:"PkgName"`
	InstalledVersion string   `json:"InstalledVersion"`
	FixedVersion     string   `json:"FixedVersion"`
	Status           string   `json:"Status"`
	PkgIdentifier    struct {
		PURL string `json:"PURL"`
		// UID is the package this finding is about, matching a trivyPackage's.
		UID string `json:"UID"`
	} `json:"PkgIdentifier"`
	// Layer is where this package entered the image. Trivy reports it per finding, which is the
	// only reliable way to tell an inherited package from one this component installed.
	Layer struct {
		DiffID string `json:"DiffID"`
	} `json:"Layer"`
	Severity string `json:"Severity"`
	// SeveritySource is whose rating Severity is. For an operating system package it is the
	// distribution where the distribution rated the flaw, and the rating is then the one it gave this
	// package; otherwise it is a general source such as nvd.
	SeveritySource string `json:"SeveritySource"`
	Title          string `json:"Title"`
	Description    string `json:"Description"`
	PrimaryURL     string `json:"PrimaryURL"`
	CVSS           map[string]struct {
		V3Score float64 `json:"V3Score"`
		V40     float64 `json:"V40Score"`
	} `json:"CVSS"`
}

// layers pairs each DiffID with its position and the build step that produced it.
//
// History and DiffIDs are two lists that describe the same image and do not line up: an
// instruction that changes no files (ENV, WORKDIR, CMD) is recorded in history and produces no
// layer. Walking history and consuming a DiffID only for the entries that made one is what keeps
// an instruction from being attributed to the wrong layer, and a misattributed build step is worse
// than none, because it names a line to change that did not introduce the finding.
func (d trivyVulnDoc) layers() map[string]sarif.Layer {
	out := make(map[string]sarif.Layer, len(d.Metadata.DiffIDs))
	next := 0
	for _, h := range d.Metadata.ImageConfig.History {
		if h.EmptyLayer {
			continue
		}
		if next >= len(d.Metadata.DiffIDs) {
			break
		}
		out[d.Metadata.DiffIDs[next]] = sarif.Layer{
			DiffID:    d.Metadata.DiffIDs[next],
			Index:     next,
			Of:        len(d.Metadata.DiffIDs),
			CreatedBy: strings.TrimSpace(h.CreatedBy),
		}
		next++
	}
	// An image whose history is missing or shorter than its layer list still has layers, and the
	// position alone is worth reporting: it is what says whether a finding is near the bottom.
	for i, id := range d.Metadata.DiffIDs {
		if _, ok := out[id]; !ok {
			out[id] = sarif.Layer{DiffID: id, Index: i, Of: len(d.Metadata.DiffIDs)}
		}
	}
	return out
}

// trivyClassOSPkgs is Trivy's name for a result set drawn from the image's own package database.
const trivyClassOSPkgs = "os-pkgs"

// trivyClassLangPkgs is Trivy's name for a result set read from one language ecosystem's file.
const trivyClassLangPkgs = "lang-pkgs"

// trivyListOnly are the ecosystems Trivy lists packages for without looking them up in its
// advisory data, which it says in a warning and nowhere in its JSON. A file of one is not read for
// vulnerabilities, so it is left out of what the scan names as read and the tree walk reports it.
var trivyListOnly = []string{"conda-environment", "conda-pkg"}

// trivyTypePip is Trivy's name for a result set read from a requirements file.
const trivyTypePip = "pip"

// readsRanges reports whether a trivy-fs job asked Trivy to read a version range as its minimum
// (detectionPriority: comprehensive). Without it Trivy reads only a pinned version, and no finding
// can carry a range.
func readsRanges(cfg plugin.Config) bool {
	v, _ := cfg["detectionPriority"].(string)
	return v == "comprehensive"
}

// pipRange is the requirement of a requirements file's line where Trivy, reading ranges, took
// version from one: the line's specifiers without spaces, such as `>=10.4,<11`. It is "" for a line
// pinned with ==, and for a line whose range does not start at version, which is then not the line
// Trivy read the version from.
//
// The line is read as Trivy's pip parser reads it (pkg/dependency/parser/python/pip, Trivy 0.76.1):
// spaces and line continuations dropped, a comment, an environment marker and a hash option cut
// off, and extras removed. The first of the operators ~=, >= and ==, in that order, found among the
// comma-separated specifiers gives the version, and only a version taken after ~= or >= is a range's
// minimum. A trailing .* reads as .0, as Trivy reads it.
func pipRange(line, version string) string {
	line = strings.NewReplacer(" ", "", `\`, "").Replace(line)
	for _, cut := range []string{"#", ";", "--"} {
		line, _, _ = strings.Cut(line, cut)
	}
	if open, shut := strings.Index(line, "["), strings.Index(line, "]"); open >= 0 && shut > open {
		line = line[:open] + line[shut+1:]
	}
	at := strings.IndexFunc(line, func(r rune) bool { return !isPipNameRune(r) })
	if at <= 0 || version == "" {
		return ""
	}
	specs := line[at:]
	for _, op := range []string{"~=", ">=", "=="} {
		for _, spec := range strings.Split(specs, ",") {
			v, ok := strings.CutPrefix(spec, op)
			if !ok {
				continue
			}
			if op != "==" && (v == version || strings.HasSuffix(v, ".*") && strings.TrimSuffix(v, "*")+"0" == version) {
				return specs
			}
			return ""
		}
	}
	return ""
}

// isPipNameRune reports whether r can be part of a package name in a requirements file, as Trivy's
// pip parser reads one.
func isPipNameRune(r rune) bool {
	return unicode.IsLetter(r) || unicode.IsDigit(r) || r == '.' || r == '_' || r == '-'
}

// trivyInput is the dependency file a result set was read from, or false for a set that is not one.
//
// Trivy leaves out a file it read no packages from, so the files named here are the ones that
// contributed, and a file in the tree missing from them contributed nothing. The count is what
// --list-all-pkgs lists, which the license scan reports without being asked.
//
// Only over a checkout: an image has no tree to account against, and the files in it are the
// image's rather than a repository's.
func trivyInput(dir, class, target string, packages int) (sarif.Input, bool) {
	if dir == "" || class != trivyClassLangPkgs || target == "" {
		return sarif.Input{}, false
	}
	return sarif.Input{Path: repoRelPath(dir, target), Packages: packages}, true
}

// parseTrivyVulns turns Trivy's JSON into the report Draugr publishes.
func parseTrivyVulns(out []byte, dir string, cfg plugin.Config) (sarif.Report, error) {
	doc, err := decodeTrivyVulns(out)
	if err != nil {
		return sarif.Report{}, err
	}
	return trivyVulnReport(doc, dir, cfg), nil
}

// decodeTrivyVulns reads Trivy's JSON.
func decodeTrivyVulns(out []byte) (trivyVulnDoc, error) {
	var doc trivyVulnDoc
	if err := json.Unmarshal(out, &doc); err != nil {
		return trivyVulnDoc{}, fmt.Errorf("parse trivy JSON: %w", err)
	}
	return doc, nil
}

// trivyVulnReport is the report Draugr publishes from Trivy's decoded JSON.
func trivyVulnReport(doc trivyVulnDoc, dir string, cfg plugin.Config) sarif.Report {
	rep := sarif.Report{Tool: "trivy", Rules: map[string]sarif.Rule{}}
	layers := doc.layers()
	// The line of the package's own entry, from Trivy's parser where it records one. Otherwise the
	// manifest is on disk, this being a filesystem scan, and the entry is looked for there. Zero
	// where neither answers, which is honest: the finding still points at the file.
	lines := newLineIndex(dir)
	lineOf := func(res trivyVulnResult, known map[string]int, v trivyVuln) int {
		if n := known[v.PkgIdentifier.UID]; n > 0 {
			return n
		}
		return lines.find(res.Target, v.PkgName, v.InstalledVersion)
	}
	for _, res := range doc.Results {
		if in, ok := trivyInput(dir, res.Class, res.Target, len(res.Packages)); ok && !slices.Contains(trivyListOnly, res.Type) {
			if reason, ok := pomUnread(res.Type, res.Packages, !resolvesPoms(cfg)); ok {
				in.Unread = reason
			}
			rep.Inputs = append(rep.Inputs, in)
			rep.Inventory = append(rep.Inventory, res.inventory(in.Path)...)
		}
		known := res.packageLines()
		dev, own, kernel, sources := res.devPackages(), res.ownPackages(), res.kernelSources(), res.debianSources()
		ranges := dir != "" && res.Type == trivyTypePip && readsRanges(cfg)
		rangeOf := func(found sarif.Result) string {
			if !ranges {
				return ""
			}
			return pipRange(lines.at(res.Target, found.Location.StartLine), found.Package.Version)
		}
		marked := func(found *sarif.Result, v trivyVuln) {
			if upstream := kernel[v.PkgIdentifier.UID]; upstream != "" {
				markKernelHeaders(found, upstream)
			}
			src, ok := sources[v.PkgIdentifier.UID]
			withDebianSource(found.Package, src, ok)
		}
		for _, v := range res.Vulnerabilities {
			found := trivyVulnResultOf(doc, res, v, layers)
			found.Location.StartLine = lineOf(res, known, v)
			found.Package.Dev = dev[v.PkgIdentifier.UID]
			found.Package.Own = own[v.PkgIdentifier.UID]
			found.Package.Range = rangeOf(found)
			marked(&found, v)
			rep.Results = append(rep.Results, found)
			if _, seen := rep.Rules[v.VulnerabilityID]; !seen {
				rep.Rules[v.VulnerabilityID] = trivyVulnRule(v)
			}
		}
		// And what Trivy excluded, as findings marked with the decision rather than as absences.
		for _, m := range res.ModifiedFindings {
			found, ok := trivySuppressedResultOf(doc, res, m, layers)
			if !ok {
				continue
			}
			found.Location.StartLine = lineOf(res, known, m.Finding)
			found.Package.Dev = dev[m.Finding.PkgIdentifier.UID]
			found.Package.Own = own[m.Finding.PkgIdentifier.UID]
			found.Package.Range = rangeOf(found)
			marked(&found, m.Finding)
			rep.Results = append(rep.Results, found)
			if _, seen := rep.Rules[m.Finding.VulnerabilityID]; !seen {
				rep.Rules[m.Finding.VulnerabilityID] = trivyVulnRule(m.Finding)
			}
		}
	}
	return rep
}

// trivySuppressedResultOf builds a finding Trivy set aside, carrying who set it aside.
//
// Only an exclusion, and only of a vulnerability: Trivy reports a rewritten severity in the same
// place, and a severity somebody changed is not a decision to live with the finding. Anything this
// does not recognize is left out rather than guessed at, which keeps a shape Trivy adds later from
// arriving in the report as an acceptance nobody made.
func trivySuppressedResultOf(
	doc trivyVulnDoc, res trivyVulnResult, m trivyModified, layers map[string]sarif.Layer,
) (sarif.Result, bool) {
	if m.Status != "ignored" || (m.Type != "" && m.Type != "vulnerability") {
		return sarif.Result{}, false
	}
	if m.Finding.VulnerabilityID == "" {
		return sarif.Result{}, false
	}
	found := trivyVulnResultOf(doc, res, m.Finding, layers)
	found.Suppression = &sarif.Suppression{
		// External, because it is: the rule is outside the file the scanner read. The origin is
		// what says whose external, and Draugr's own are told apart by the record they carry.
		Kind:          "external",
		Origin:        sarif.OriginScanner,
		Justification: m.Statement,
		Source:        m.Source,
	}
	return found, true
}

// trivyVulnResultOf builds one finding.
//
// The operating system comes from the document, because Trivy is the only party that knows it.
// The image does not: it is the target's own identity, and is set alongside the location by the
// scanner that knows which image it asked for. One fact, one source.
func trivyVulnResultOf(
	doc trivyVulnDoc, res trivyVulnResult, v trivyVuln, layers map[string]sarif.Layer,
) sarif.Result {
	score, hasScore := trivyVulnScore(v)
	// Only the image's own package database has an operating system to name. A language package
	// installed on top of it belongs to its ecosystem, not to the distribution underneath.
	var operatingSystem string
	endOfLife := false
	if res.Class == trivyClassOSPkgs {
		operatingSystem = doc.operatingSystem()
		// Only claimed alongside the OS it describes. A language package sitting on the image is not
		// made end-of-life by the distribution underneath it, and its fix. If there is one. Comes from
		// its own ecosystem.
		endOfLife = operatingSystem != "" && doc.Metadata.OS.EOSL
	}
	var layer *sarif.Layer
	if l, ok := layers[v.Layer.DiffID]; ok {
		layer = &l
	}
	r := sarif.Result{
		OperatingSystem: operatingSystem,
		OSEndOfLife:     endOfLife,
		Layer:           layer,
		Tool:            "trivy",
		RuleID:          v.VulnerabilityID,
		Level:           trivyVulnLevel(v.Severity),
		Message:         trivyVulnMessage(v),
		Location:        sarif.Location{URI: res.Target},
		Score:           score,
		HasScore:        hasScore,
		Aliases:         trivyVulnAliases(res, v),
		DistroRating:    trivyDistroRating(res, v),
		Package: &sarif.Package{
			Name:         v.PkgName,
			Version:      v.InstalledVersion,
			FixedVersion: v.FixedVersion,
			PURL:         v.PkgIdentifier.PURL,
			Ecosystem:    res.Type,
		},
	}
	// Trivy's JSON keeps UNKNOWN apart from LOW: the advisory's databases have not rated it yet.
	if !hasScore && strings.EqualFold(v.Severity, "UNKNOWN") {
		markNotScored(&r, map[string]string{"severity": "UNKNOWN"}, r.Message)
	}
	return r
}

// trivyVulnAliases are the other identifiers Trivy reports for one vulnerability, from its
// VendorIDs, each once.
//
// For a language package they are the vulnerability's ids in the advisory database it was matched
// in, such as the GitHub advisory id beside a CVE. That is Trivy's statement that
// those ids name the flaw it matched, so correlation counts the finding once with another scanner's
// copy keyed on any of them, and a reachability verdict given under one of them reaches this one.
//
// Never a CVE. Trivy keys a finding on its CVE wherever the advisory has one, and reports an
// advisory with two CVEs as two findings, so a CVE here would be another flaw's name. And never an
// operating-system package's: a distribution's VendorIDs are its errata (Debian's DSA and DLA, Red
// Hat's RHSA), each a release that fixes several flaws at once, and naming one as this flaw's other
// identifier would join it with every other flaw the same release fixed.
func trivyVulnAliases(res trivyVulnResult, v trivyVuln) []string {
	if res.Class == trivyClassOSPkgs {
		return nil
	}
	var ids []string
	for _, id := range v.VendorIDs {
		if id == "" || id == v.VulnerabilityID || strings.HasPrefix(strings.ToUpper(id), "CVE-") || slices.Contains(ids, id) {
			continue
		}
		ids = append(ids, id)
	}
	return ids
}

// trivyVulnRule is the rule documentation a reader follows.
func trivyVulnRule(v trivyVuln) sarif.Rule {
	return sarif.Rule{
		Name:             v.VulnerabilityID,
		ShortDescription: v.Title,
		FullDescription:  v.Description,
		HelpURI:          v.PrimaryURL,
	}
}

// trivyVulnMessage is the one line a console shows, and the sentence a reader acts on.
//
// It says what to do rather than restating the identifier: the version to move to is the action,
// and its absence is the more alarming answer. "no fix available" is a decision to make, where a
// version number is a change to schedule.
//
// The action goes first, before the advisory's own words. A line has to fit a column and the
// advisory decides how long its half is, so anything after it is the part that gets cut, and what
// was being cut was the only actionable thing on the line.
func trivyVulnMessage(v trivyVuln) string {
	subject := v.PkgName
	if v.InstalledVersion != "" {
		subject += " " + v.InstalledVersion
	}
	if v.FixedVersion != "" {
		subject += " → " + v.FixedVersion
	} else {
		subject += ", no fix available"
	}
	if title := trimPackagePrefix(v.Title, v.PkgName); title != "" {
		return subject + ": " + title
	}
	return subject
}

// trimPackagePrefix drops a leading "<name>: " from the advisory's own title when the name is
// another spelling of the package the sentence already names.
//
// Advisory titles are written to stand alone, so most of them open with the package. Draugr opens
// with it too, because a title alone does not say which of your dependencies it is about. Together
// they read "Flask 0.12.2: python-flask: Denial of Service", where a third of the line is the same
// word twice and the part a reader acts on is pushed toward the edge.
//
// Repeatedly, because the feeds do it to each other: a title arrives as "requests: Requests:
// Security bypass", one prefix from the ecosystem's advisory and one from the distribution's copy
// of it.
func trimPackagePrefix(title, pkg string) string {
	for {
		head, rest, ok := strings.Cut(title, ": ")
		if !ok || rest == "" {
			return title
		}
		// The same label twice, whatever it is. A distribution's advisory repeats the upstream
		// project's own prefix ("gnutls: gnutls: …", "openssl: OpenSSL: …"), and dropping the
		// repeat loses nothing whether or not it is the package Draugr knows this finding by.
		if next, _, again := strings.Cut(rest, ": "); again && sameName(head, next) {
			title = rest
			continue
		}
		if !sameName(head, pkg) {
			return title
		}
		title = rest
	}
}

// sameName reports whether two spellings name one package.
//
// A distribution renames what it packages, so the advisory says "python-flask" where the lockfile
// says "Flask", and an ecosystem that allows both separators produces "ruamel.yaml" and
// "ruamel-yaml" for one library. Case, separator and the packaging prefix are the three
// differences that carry no information; anything else is a different package and the title stays
// whole.
func sameName(a, b string) bool {
	norm := func(s string) string {
		s = strings.ReplaceAll(strings.ReplaceAll(strings.ToLower(s), "_", "-"), ".", "-")
		for _, prefix := range []string{"python3-", "python-", "golang-", "rubygem-", "node-", "perl-", "php-", "py-"} {
			if rest := strings.TrimPrefix(s, prefix); rest != s {
				return rest
			}
		}
		return s
	}
	return a != "" && norm(a) == norm(b)
}

// trivyVulnLevel maps Trivy's severity onto SARIF's three.
//
// Severity itself is recovered from the score below, which is finer than this, the level exists
// because SARIF has one, not because it is the interesting number.
func trivyVulnLevel(severity string) sarif.Level {
	switch strings.ToUpper(severity) {
	case "CRITICAL", "HIGH":
		return sarif.LevelError
	case "MEDIUM":
		return sarif.LevelWarning
	case "LOW":
		return sarif.LevelNote
	default:
		// UNKNOWN with no score is marked not scored yet, which sets its level (markNotScored).
		return sarif.LevelNote
	}
}

// distroSources are the distributions Trivy reads a rating from, by its name for each one's data
// (trivy-db, pkg/vulnsrc/vulnerability/const.go): what a sentence calls it, and its page for a CVE.
// The page is empty where the distribution publishes none per CVE.
var distroSources = map[string]struct{ name, page string }{
	"debian":      {"Debian", "https://security-tracker.debian.org/tracker/%s"},
	"ubuntu":      {"Ubuntu", "https://ubuntu.com/security/%s"},
	"redhat":      {"Red Hat", "https://access.redhat.com/security/cve/%s"},
	"amazon":      {"Amazon Linux", "https://explore.alas.aws.amazon.com/%s.html"},
	"oracle-oval": {"Oracle Linux", "https://linux.oracle.com/cve/%s.html"},
	"suse-cvrf":   {"SUSE", "https://www.suse.com/security/cve/%s.html"},
	"suse-csaf":   {"SUSE", "https://www.suse.com/security/cve/%s.html"},
	"rocky":       {"Rocky Linux", ""},
	"alma":        {"AlmaLinux", ""},
	"photon":      {"Photon OS", ""},
	"azure":       {"Azure Linux", ""},
	"cbl-mariner": {"CBL-Mariner", ""},
}

// scoreSourceName is a publisher of a CVSS score as a sentence names it. One in neither table keeps
// Trivy's name for it.
func scoreSourceName(source string) string {
	if d, ok := distroSources[source]; ok {
		return d.name
	}
	if name, ok := map[string]string{"nvd": "NVD", "ghsa": "GitHub", "bitnami": "Bitnami", "julia": "Julia"}[source]; ok {
		return name
	}
	return source
}

// trivyDistroRating is the distribution's own rating of the flaw, where it is lower than the severity
// of the score the finding ranks by, and nil otherwise.
//
// Nil too where Trivy took its severity from a source that is no distribution, since the
// distribution then rated nothing, and where no score outranks the rating, since the rating is then
// what the finding ranks by.
func trivyDistroRating(res trivyVulnResult, v trivyVuln) *sarif.DistroRating {
	distro, known := distroSources[v.SeveritySource]
	score, scored := trivyVulnScore(v)
	if res.Class != trivyClassOSPkgs || !known || !scored {
		return nil
	}
	rated := sarif.Severity(strings.ToLower(v.Severity))
	if rated.Rank() == 0 || rated.Rank() >= sarif.SeverityFromScore(score).Rank() {
		return nil
	}
	out := &sarif.DistroRating{Distro: distro.name, Severity: rated, ScoreSource: scoreSourceName(trivyScoreSource(v, score)), Score: score}
	if distro.page != "" && strings.HasPrefix(v.VulnerabilityID, "CVE-") {
		out.URL = fmt.Sprintf(distro.page, v.VulnerabilityID)
	}
	return out
}

// trivyScoreSource is who published score. Where several gave the same one it is the NVD, whose
// scores the others mostly repeat, and otherwise the first by name, so two scans of one image say
// the same.
func trivyScoreSource(v trivyVuln, score float64) string {
	for _, source := range append([]string{"nvd"}, slices.Sorted(maps.Keys(v.CVSS))...) {
		if c := v.CVSS[source]; c.V3Score == score || c.V40 == score {
			return source
		}
	}
	return ""
}

// trivyVulnScore recovers the CVSS score Trivy's SARIF published as `security-severity`.
//
// Trivy reports a score per source, nvd, ghsa, redhat, and its own SARIF picks one. The highest is
// taken here for the same reason severity is never rounded down: a vendor scoring a flaw lower
// than NVD is a claim about their build, and Draugr is not in a position to accept it silently.
func trivyVulnScore(v trivyVuln) (float64, bool) {
	best, found := 0.0, false
	for _, c := range v.CVSS {
		for _, s := range []float64{c.V3Score, c.V40} {
			if s > best {
				best, found = s, true
			}
		}
	}
	return best, found
}

// parseTrivyImage adapts parseTrivyVulns to the tool adapter's signature.
//
// The target is unused: everything this reads is in Trivy's output, and the one fact that comes
// from the target. The image reference. Is applied by imageRefLocations alongside the location, so
// the two can never disagree.
//
// The JSON is decoded once and both read from it. An image's report grows with its packages, and
// each decode holds all of it.
func parseTrivyImage(out []byte, target plugin.Target, cfg plugin.Config) (sarif.Report, error) {
	doc, err := decodeTrivyVulns(out)
	if err != nil {
		return sarif.Report{}, err
	}
	rep := trivyVulnReport(doc, "", cfg)
	if in, ok := unsupportedOS(doc, target, cfg); ok {
		rep.Inputs = append(rep.Inputs, in)
	}
	if contents, ok := trivyImageContents(doc, cfg); ok {
		rep.Images = []sarif.ImageContents{contents}
	}
	return rep, nil
}

// trivyTypeGoBinary is the result type Trivy gives a Go binary it found in an image.
const trivyTypeGoBinary = "gobinary"

// trivyImageContents is the Go binaries Trivy found in an image, each with the module it was built
// from and the modules it was linked with. The image itself is named afterwards, by
// imageRefLocations, which knows which reference was pulled.
//
// False for a scan that did not ask for library packages, since Trivy then lists no binaries at
// all and an empty list would read as an image that holds none. Returned for every other scan, an
// image with no Go binary in it included, because that the image was read is itself the answer: a
// finding can be compared with an image only once it is known what the image holds.
func trivyImageContents(doc trivyVulnDoc, cfg plugin.Config) (sarif.ImageContents, bool) {
	if types := stringList(cfg, "pkgTypes"); len(types) > 0 && !slices.Contains(types, "library") {
		return sarif.ImageContents{}, false
	}
	contents := sarif.ImageContents{Scanner: "trivy"}
	for _, res := range doc.Results {
		if res.Type != trivyTypeGoBinary {
			continue
		}
		bin := sarif.Binary{Path: res.Target}
		for _, p := range res.Packages {
			if bin.Layer == "" {
				bin.Layer = p.Layer.DiffID // one file, so one layer for everything read from it
			}
			if p.Identifier.PURL == "" {
				continue
			}
			if p.Relationship == "root" {
				bin.Root = p.Identifier.PURL
				continue
			}
			bin.Packages = append(bin.Packages, p.Identifier.PURL)
		}
		contents.Binaries = append(contents.Binaries, bin)
	}
	return contents, true
}

// unsupportedOS reports an image whose operating system Trivy identified and has no advisory data
// for. Trivy then logs a warning, which --quiet hides, and returns no result set for the image's
// own packages, so a scan of the image reads as clean. A supported distribution always has that
// result set, even with no vulnerabilities in it, so its absence beside a named distribution is the
// skip, said where the report's caveats say what was not read.
//
// Only where the scan asked for the operating system's packages: a scan narrowed to libraries has
// no result set for them either, and that is the scan doing as it was told.
func unsupportedOS(doc trivyVulnDoc, target plugin.Target, cfg plugin.Config) (sarif.Input, bool) {
	if doc.Metadata.OS.Family == "" || !scansOSPackages(cfg) {
		return sarif.Input{}, false
	}
	for _, res := range doc.Results {
		if res.Class == trivyClassOSPkgs {
			return sarif.Input{}, false
		}
	}
	name := strings.TrimSpace(doc.Metadata.OS.Family + " " + doc.Metadata.OS.Name)
	where := ""
	if img, ok := target.(plugin.ImageTarget); ok {
		where = img.PinnedRef()
	}
	return sarif.Input{
		Scanner: "trivy",
		Path:    where,
		Kind:    sarif.InputOperatingSystem,
		Unread:  name + " not supported by trivy, OS packages not checked",
	}, true
}

// scansOSPackages reports whether the scan asked Trivy for the operating system's packages: the
// default, or pkgTypes naming "os".
func scansOSPackages(cfg plugin.Config) bool {
	types := stringList(cfg, "pkgTypes")
	return len(types) == 0 || slices.Contains(types, "os")
}
