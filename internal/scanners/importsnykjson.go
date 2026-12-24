package scanners

import (
	"bytes"
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"golang.org/x/mod/modfile"

	"github.com/draugr-dev/draugr/internal/versionorder"
	"github.com/draugr-dev/draugr/pkg/plugin"
	"github.com/draugr-dev/draugr/pkg/sarif"
)

// snykTool is the name a finding read from Snyk's JSON is reported under, the name Snyk's SARIF of
// the same scan gives its run, so the two files' findings read as one tool's.
const snykTool = "Snyk Open Source"

// errNotSnykJSON is the error of a file that is not the JSON `snyk test` writes.
var errNotSnykJSON = errors.New("not Snyk Open Source's JSON. Write it with snyk test --json-file-output=<file>")

// snykIncomplete is the error of a project or vulnerability missing what the format needs to place
// and name it: what names it, and the key it lacks.
func snykIncomplete(what, key string) error {
	return fmt.Errorf("%s has no %s, which snyk test writes for every one. Import the file snyk test wrote, "+
		"unedited", what, key)
}

// snykProject is one project's result in what `snyk test --json` writes: the whole file for one
// project, and one entry of a list for several, as with --all-projects. Snyk publishes no schema for
// the file; the fields are those its CLI writes (src/lib/snyk-test/legacy.ts in github.com/snyk/cli).
type snykProject struct {
	// OK is false, with Error set, for a project Snyk could not test (createErrorMappedResultsForJsonOutput
	// in src/lib/formatters/test/format-test-results.ts). A project it tested sets OK too, false where it
	// found vulnerabilities.
	OK    *bool           `json:"ok"`
	Error json.RawMessage `json:"error"`
	// Path is where the test ran, and DisplayTargetFile the manifest, relative to it.
	Path              string `json:"path"`
	DisplayTargetFile string `json:"displayTargetFile"`
	// PackageManager is the project's, one of SupportedPackageManagers (src/lib/package-managers.ts).
	PackageManager  string      `json:"packageManager"`
	Vulnerabilities *[]snykVuln `json:"vulnerabilities"`
	// Filtered holds what the project's policy set aside: Ignore the vulnerabilities a .snyk ignore,
	// or one made in Snyk, covers.
	Filtered *struct {
		Ignore []snykVuln `json:"ignore"`
	} `json:"filtered"`
}

// snykVuln is one vulnerability of a package on one path from the project to it. Snyk lists it once
// for each path.
type snykVuln struct {
	ID string `json:"id"`
	// Type is "license" for a license issue, which is no vulnerability, and empty or "vuln" otherwise.
	Type        string `json:"type"`
	PackageName string `json:"packageName"`
	Version     string `json:"version"`
	// From is the path from the project to the package, the project first and the package last.
	From        []string `json:"from"`
	UpgradePath []any    `json:"upgradePath"`
	// FixedIn are the versions that fix it, each the end of one of its vulnerable ranges.
	FixedIn  []string `json:"fixedIn"`
	Severity string   `json:"severity"`
	// CVSSScore is the advisory's score, the one Snyk's SARIF writes as security-severity.
	CVSSScore      *float64            `json:"cvssScore"`
	Identifiers    map[string][]string `json:"identifiers"`
	AlternativeIDs []string            `json:"alternativeIds"`
	Title          string              `json:"title"`
	// Filtered is, on a vulnerability the policy ignores, the ignores that cover it.
	Filtered *snykFiltered `json:"filtered"`
}

// snykFiltered is what a project's policy recorded on a vulnerability it set aside.
type snykFiltered struct {
	Ignored []snykIgnored `json:"ignored"`
}

// snykIgnored is one ignore: the reason given and the instant it ends.
type snykIgnored struct {
	Reason  string `json:"reason"`
	Expires string `json:"expires"`
}

// snykSeverities are the bands of Snyk's ratings, the four of its SEVERITY enum
// (src/lib/snyk-test/common.ts in github.com/snyk/cli).
var snykSeverities = map[string]sarif.Severity{
	"critical": sarif.SeverityCritical,
	"high":     sarif.SeverityHigh,
	"medium":   sarif.SeverityMedium,
	"low":      sarif.SeverityLow,
}

// snykEcosystems are the ecosystems of Snyk's package managers (SupportedPackageManagers in
// src/lib/package-managers.ts), each written as a name versionorder reads. A package manager not
// listed keeps its own name, which orders no versions.
var snykEcosystems = map[string]string{
	"npm": "npm", "yarn": "npm", "pnpm": "npm",
	"maven": "maven", "gradle": "maven", "sbt": "maven",
	"pip": "pip", "poetry": "pip", "uv": "pip",
	"gomodules": "gomod", "golangdep": "gomod",
	"rubygems": "rubygems", "nuget": "nuget", "paket": "nuget", "composer": "composer", "hex": "hex",
}

// snykEntry is one vulnerability of one package version in one manifest, read once however many
// paths the file lists it on.
type snykEntry struct {
	v        snykVuln
	ids      []string
	manifest string
	project  snykProject
	// name is the package the finding is named by: a Go package's module where the manifest's go.mod
	// names it (snykGoModules), else the package Snyk names. packages are the packages Snyk named that
	// differ from it, which the detail keeps.
	name     string
	packages []string
	// direct is whether a path declares the package itself, and via the direct dependencies that bring
	// it in on the other paths.
	direct bool
	via    []string
	// upgrades are the direct dependencies' upgrades Snyk names to fix it on a path through another.
	upgrades []string
	// ignored is the reason and expiry of the policy's ignore, where it set the vulnerability aside on
	// every path.
	ignored *sarif.Suppression
}

// readSnykImport reads the vulnerabilities in the JSON `snyk test --json-file-output=<file>` writes.
//
// A finding is a vulnerability of a package at the version installed, in the project's manifest,
// under its CVE where it has one, so the known-exploited and EPSS feeds reach it, else Snyk's own id.
// Snyk lists a vulnerability once per path to the package, and each one in a manifest is one finding,
// naming the direct dependencies that bring it in. It is scored by the CVSS score Snyk's SARIF writes
// as security-severity, and rated by Snyk's severity where it has none. One the project's policy
// ignores is the tool's suppression, with the reason and expiry given.
func readSnykImport(data []byte, ft plugin.FileTarget) (importRead, error) {
	data = bytes.TrimSpace(data)
	var projects []snykProject
	switch {
	case bytes.HasPrefix(data, []byte("[")):
		if err := json.Unmarshal(data, &projects); err != nil {
			return importRead{}, errNotSnykJSON
		}
	case bytes.HasPrefix(data, []byte("{")):
		var one snykProject
		if err := json.Unmarshal(data, &one); err != nil {
			return importRead{}, errNotSnykJSON
		}
		projects = []snykProject{one}
	default:
		return importRead{}, errNotSnykJSON
	}

	var order []string
	entries := map[string]*snykEntry{}
	gomods := newSnykGoModules(ft.Repositories)
	for _, p := range projects {
		if p.OK != nil && !*p.OK && len(p.Error) > 0 && !bytes.Equal(p.Error, []byte("null")) {
			return importRead{}, fmt.Errorf("snyk test failed on %s: %s. Fix it and run snyk test again",
				cmp.Or(p.Path, "a project"), snykErrorText(p.Error))
		}
		if p.Vulnerabilities == nil {
			return importRead{}, errNotSnykJSON
		}
		if strings.TrimSpace(p.DisplayTargetFile) == "" {
			return importRead{}, snykIncomplete("project "+cmp.Or(p.Path, "in the file"),
				"displayTargetFile, the manifest it tested")
		}
		manifest := p.DisplayTargetFile
		if filepath.IsAbs(p.Path) && !filepath.IsAbs(manifest) {
			manifest = filepath.Join(p.Path, manifest)
		}
		add := func(v snykVuln, ignored bool) error {
			if v.Type == "license" {
				return nil
			}
			switch {
			case strings.TrimSpace(v.ID) == "":
				return snykIncomplete("a vulnerability in "+p.DisplayTargetFile, "id")
			case strings.TrimSpace(v.PackageName) == "":
				return snykIncomplete("vulnerability "+v.ID, "packageName")
			}
			ids := snykIDs(v)
			name := v.PackageName
			if snykEcosystems[p.PackageManager] == "gomod" {
				name = gomods.moduleOf(manifest, v.PackageName)
			}
			key := strings.Join([]string{ids[0], name, v.Version, manifest}, "\x00")
			e, seen := entries[key]
			if !seen {
				e = &snykEntry{v: v, ids: ids, manifest: manifest, project: p, name: name}
				entries[key] = e
				order = append(order, key)
			}
			if v.PackageName != name && !slices.Contains(e.packages, v.PackageName) {
				e.packages = append(e.packages, v.PackageName)
			}
			for _, id := range ids {
				if !slices.Contains(e.ids, id) {
					e.ids = append(e.ids, id)
				}
			}
			// Snyk lists a project's open vulnerabilities before those its policy ignores, so one the
			// policy ignores on one path and not another is open by the time its ignore is read, and
			// stays open.
			if ignored && !seen {
				e.ignored = snykIgnore(v)
			}
			snykPath(e, v)
			return nil
		}
		for _, v := range *p.Vulnerabilities {
			if err := add(v, false); err != nil {
				return importRead{}, err
			}
		}
		if p.Filtered != nil {
			for _, v := range p.Filtered.Ignore {
				if err := add(v, true); err != nil {
					return importRead{}, err
				}
			}
		}
	}

	rep := sarif.Report{Tool: snykTool, Rules: map[string]sarif.Rule{}}
	var rated []string
	for _, key := range order {
		e := entries[key]
		found, how, err := snykResult(e)
		if err != nil {
			return importRead{}, err
		}
		rep.Results = append(rep.Results, found)
		rated = append(rated, how)
		if _, ok := rep.Rules[found.RuleID]; !ok {
			rep.Rules[found.RuleID] = sarif.Rule{Name: found.RuleID, ShortDescription: strings.TrimSpace(e.v.Title),
				HelpURI: "https://snyk.io/vuln/" + e.v.ID}
		}
	}
	outside := relativeToCheckouts(rep.Results, checkoutRoots(ft.Repositories))

	var run importRun
	run.Tool.Driver = importDriver{Name: snykTool}
	run.Results = make([]json.RawMessage, len(rep.Results))
	return importRead{rep: rep, outside: outside, meta: importLog{Runs: []importRun{run}}, rated: rated,
		scored: "CVSS score"}, nil
}

// snykErrorText is a failed project's error as Snyk wrote it: a message, or an object's message.
func snykErrorText(raw json.RawMessage) string {
	var s string
	if json.Unmarshal(raw, &s) == nil {
		return strings.TrimSpace(s)
	}
	var o struct {
		Message string `json:"message"`
	}
	if json.Unmarshal(raw, &o) == nil && o.Message != "" {
		return strings.TrimSpace(o.Message)
	}
	return string(raw)
}

// snykIDs are the vulnerability's identifiers, its CVEs first, so the first is the one it is named
// by, then Snyk's own id, its other identifiers and the ids Snyk retired for it.
func snykIDs(v snykVuln) []string {
	var ids []string
	add := func(id string) {
		if id = strings.TrimSpace(id); id != "" && !slices.Contains(ids, id) {
			ids = append(ids, id)
		}
	}
	for _, id := range v.Identifiers["CVE"] {
		add(id)
	}
	add(v.ID)
	for _, scheme := range slices.Sorted(func(yield func(string) bool) {
		for k := range v.Identifiers {
			if k != "CVE" && k != "CWE" && !yield(k) {
				return
			}
		}
	}) {
		for _, id := range v.Identifiers[scheme] {
			add(id)
		}
	}
	for _, id := range v.AlternativeIDs {
		add(id)
	}
	return ids
}

// snykIgnore is the suppression a policy's ignore of v records: the reason given and the day it
// lapses.
func snykIgnore(v snykVuln) *sarif.Suppression {
	s := &sarif.Suppression{Kind: "external", Origin: sarif.OriginScanner, Justification: "ignored in Snyk's policy"}
	if v.Filtered == nil || len(v.Filtered.Ignored) == 0 {
		return s
	}
	ig := v.Filtered.Ignored[0]
	if r := strings.TrimSpace(ig.Reason); r != "" {
		s.Justification += " (" + r + ")"
	}
	s.Expires = snykLastDay(ig.Expires)
	if s.Expires == "" && strings.TrimSpace(ig.Expires) != "" {
		// Kept in front of the reader rather than dropped: a date this cannot read cannot end the
		// suppression, and the reader can.
		s.Justification += ", expires " + strings.TrimSpace(ig.Expires)
	}
	return s
}

// snykLastDay is the last day an ignore that ends at expires holds, as sarif.ExpiresLayout writes a
// day, or "" for one that does not parse. Snyk writes the instant the ignore ends,
// 2027-06-30T00:00:00Z, and its policy stops ignoring from then, so an ignore ending at midnight holds
// through the day before, and one ending later in a day holds through that day.
func snykLastDay(expires string) string {
	t, err := time.Parse(time.RFC3339, strings.TrimSpace(expires))
	if err != nil {
		return ""
	}
	return t.UTC().Add(-time.Nanosecond).Format(sarif.ExpiresLayout)
}

// snykPath records what one path to the package says: whether the project declares it, else the
// direct dependency that brings it in and the upgrade of that dependency Snyk names as its fix.
func snykPath(e *snykEntry, v snykVuln) {
	if len(v.From) <= 2 {
		e.direct = true
		return
	}
	if d := v.From[1]; !slices.Contains(e.via, d) {
		e.via = append(e.via, d)
	}
	if len(v.UpgradePath) > 1 {
		if to, ok := v.UpgradePath[1].(string); ok && to != v.From[1] && !slices.Contains(e.upgrades, to) {
			e.upgrades = append(e.upgrades, to)
		}
	}
}

// snykResult is the finding of e, and the rating its severity was read from, "" for its score.
func snykResult(e *snykEntry) (sarif.Result, string, error) {
	v := e.v
	band, known := snykSeverities[v.Severity]
	if !known {
		return sarif.Result{}, "", fmt.Errorf("severity %q of %s in %s; Snyk rates a vulnerability critical, high, "+
			"medium or low. Import the file snyk test wrote, unedited", v.Severity, v.ID, v.PackageName)
	}
	reported := cmp.Or(snykEcosystems[e.project.PackageManager], e.project.PackageManager)
	pkg := &sarif.Package{Name: e.name, Version: v.Version, Ecosystem: reported,
		FixedVersion: snykFixedVersion(reported, v.Version, v.FixedIn)}
	if versionorder.PURLType(reported) == "npm" && v.Version != "" {
		pkg.PURL = "pkg:npm/" + gitlabPURLName("npm", v.PackageName) + "@" + v.Version
	}
	osvGoVersion(pkg)

	var detail []string
	switch {
	case len(e.packages) == 1:
		detail = append(detail, "Snyk names the package "+e.packages[0]+".")
	case len(e.packages) > 1:
		detail = append(detail, "Snyk names the packages "+strings.Join(e.packages, ", ")+".")
	}
	switch {
	case len(e.via) > 0 && e.direct:
		detail = append(detail, "Declared directly and brought in by "+strings.Join(e.via, ", ")+".")
	case len(e.via) > 0:
		detail = append(detail, "Brought in by "+strings.Join(e.via, ", ")+".")
	}
	if len(e.upgrades) > 0 {
		detail = append(detail, "Snyk's upgrade: "+strings.Join(e.upgrades, ", ")+".")
	}

	found := sarif.Result{
		Tool:     snykTool,
		RuleID:   e.ids[0],
		Aliases:  osvAliases(e.ids[0], e.ids),
		Location: sarif.Location{URI: e.manifest},
		Package:  pkg,
		CWE:      snykCWEs(v.Identifiers["CWE"]),
		Message: trivyVulnMessage(trivyVuln{PkgName: pkg.Name, InstalledVersion: pkg.Version,
			FixedVersion: pkg.FixedVersion, Title: v.Title}),
		Detail:      strings.Join(detail, " "),
		Suppression: e.ignored,
	}
	how := ""
	if v.CVSSScore != nil {
		found.Score, found.HasScore = *v.CVSSScore, true
		found.Level = osvLevel(sarif.SeverityFromScore(*v.CVSSScore))
	} else {
		found.Rating = newRating(band, map[string]string{"severity": v.Severity}, "Snyk "+v.Severity)
		found.Level = osvLevel(band)
		how = "Snyk's severity"
	}
	return found, how, nil
}

// snykGoModules names a Go package Snyk reports by the module that holds it, read from the go.mod
// of the project Snyk tested.
//
// Snyk's JSON names the Go package, golang.org/x/text/language, where Trivy and govulncheck name its
// module, golang.org/x/text, and a dependency finding meets another scanner's copy of the same
// advisory only by the package it names. Without the module, a component that runs either scanner
// beside the import counts the same advisory twice. The file does not name the module, and the
// go.mod in the checkout does: of the modules it requires, the one holding the package is the longest
// whose path is the package's or its prefix at a slash, as Go resolves an import to a module.
type snykGoModules struct {
	// roots are the component's local checkouts, which an absolute manifest is read from; root is the
	// one checkout a relative manifest is read from, empty where the component has none or several.
	roots []string
	root  string
	// required caches each go.mod's required module paths by the path read, nil where it could not be
	// read or parsed.
	required map[string][]string
}

// newSnykGoModules reads Go modules from the go.mod files in repos' local checkouts.
func newSnykGoModules(repos []plugin.RepositoryTarget) snykGoModules {
	return snykGoModules{roots: checkoutRoots(repos), root: importRoot(repos), required: map[string][]string{}}
}

// moduleOf is the module that the go.mod at manifest requires and that holds pkg, or pkg itself
// where the go.mod is not in a local checkout, cannot be read or parsed, or requires no such module.
func (m snykGoModules) moduleOf(manifest, pkg string) string {
	path := m.goMod(manifest)
	if path == "" {
		return pkg
	}
	required, read := m.required[path]
	if !read {
		required = goModRequires(path)
		m.required[path] = required
	}
	module := ""
	for _, r := range required {
		if (pkg == r || strings.HasPrefix(pkg, r+"/")) && len(r) > len(module) {
			module = r
		}
	}
	return cmp.Or(module, pkg)
}

// goMod is where on this machine the go.mod at manifest is: an absolute manifest inside one of the
// checkouts, or a relative one inside the component's one checkout. Empty for any other manifest,
// since a path outside the checkouts names a file on the machine that ran Snyk, and a file here at
// that path may be another project's.
func (m snykGoModules) goMod(manifest string) string {
	if filepath.Base(manifest) != "go.mod" {
		return ""
	}
	if filepath.IsAbs(manifest) {
		for _, root := range m.roots {
			if repoRelPath(root, manifest) != manifest {
				return manifest
			}
		}
		return ""
	}
	if m.root == "" || !filepath.IsLocal(filepath.FromSlash(manifest)) {
		return ""
	}
	return filepath.Join(m.root, filepath.FromSlash(manifest))
}

// goModRequires are the module paths the go.mod at path requires, nil where it cannot be read or
// parsed. Read laxly, since only the require lines are used and a statement a later Go adds should
// not cost the module its name; a replace directive is not read, as the module a package belongs to
// is the required path whatever replaces its source.
func goModRequires(path string) []string {
	raw, err := os.ReadFile(path) // #nosec G304 -- a go.mod inside a checkout of the component
	if err != nil {
		return nil
	}
	mf, err := modfile.ParseLax(path, raw, nil)
	if err != nil {
		return nil
	}
	out := make([]string, 0, len(mf.Require))
	for _, r := range mf.Require {
		out = append(out, r.Mod.Path)
	}
	return out
}

// snykCWEs are the CWE ids Snyk lists, each once, as CWE-<n>.
func snykCWEs(listed []string) []string {
	var out []string
	for _, c := range listed {
		for _, cwe := range checkmarxCWEs(json.RawMessage(strconv.Quote(c))) {
			if !slices.Contains(out, cwe) {
				out = append(out, cwe)
			}
		}
	}
	return out
}

// snykFixedVersion is the versions fixed lists above the version installed, joined as Trivy joins
// several: each closes one of the advisory's vulnerable ranges, and one at or below the version
// installed closes a range the package is not in. Where the versions cannot be ordered, every one is
// kept.
func snykFixedVersion(reported, installed string, fixed []string) string {
	ecosystem := versionorder.Ecosystem("", reported)
	at, ordered := versionorder.Parse(ecosystem, strings.TrimPrefix(installed, "v"))
	var out []string
	for _, f := range fixed {
		f = strings.TrimSpace(f)
		if f == "" || slices.Contains(out, f) {
			continue
		}
		if ordered {
			if v, ok := versionorder.Parse(ecosystem, strings.TrimPrefix(f, "v")); ok {
				if order, ok := v.Compare(at); ok && order <= 0 {
					continue
				}
			}
		}
		out = append(out, f)
	}
	return strings.Join(out, ", ")
}
