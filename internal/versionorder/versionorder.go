// Package versionorder orders the versions of one package by the rules of the ecosystem it comes
// from.
//
// Every ecosystem orders differently. Debian's `3.0.17-1~deb12u3` is newer than `3.0.17-1~deb12u2`
// and `1.0~rc1` is older than `1.0`; PEP 440 puts `1.0rc1` before `1.0` and `1.0.post1` after it;
// Maven's `2.13.4.2` follows `2.13.4`. A comparison that reads dotted numbers alone gets each of
// these wrong, and a wrong order recommends an upgrade that leaves findings behind or a downgrade
// of a working dependency.
//
// The rules are osv-scalibr's, which are the ones OSV's own matching uses. Where the ecosystem is
// not one it orders, or a version does not parse in it, Compare says so rather than guessing, and
// the caller keeps every version it was given.
package versionorder

import (
	"net/url"
	"regexp"
	"strings"

	"github.com/google/osv-scalibr/semantic"
)

// byPURLType maps a package URL's type to the ecosystem whose rules order it.
var byPURLType = map[string]string{
	"apk":      "Alpine",
	"cargo":    "crates.io",
	"composer": "Packagist",
	"conan":    "ConanCenter",
	"cran":     "CRAN",
	"deb":      "Debian",
	"gem":      "RubyGems",
	"golang":   "Go",
	"hackage":  "Hackage",
	"hex":      "Hex",
	"maven":    "Maven",
	"npm":      "npm",
	"nuget":    "NuGet",
	"pub":      "Pub",
	"pypi":     "PyPI",
	"rpm":      "Red Hat",
}

// byReported maps the ecosystem a scanner names, Trivy's result type, Grype's package type, a
// Dependabot alert's ecosystem or an OSV ecosystem such as Go, to the one whose rules order it, for a
// finding that carries no package URL.
var byReported = map[string]string{
	"alpine": "Alpine", "apk": "Alpine", "chainguard": "Alpine", "wolfi": "Alpine",
	"debian": "Debian", "ubuntu": "Debian", "deb": "Debian",
	"redhat": "Red Hat", "centos": "Red Hat", "rocky": "Red Hat", "alma": "Red Hat",
	"amazon": "Red Hat", "oracle": "Red Hat", "suse": "Red Hat", "rpm": "Red Hat",
	"npm": "npm", "yarn": "npm", "pnpm": "npm", "bun": "npm", "node-pkg": "npm",
	"pip": "PyPI", "pipenv": "PyPI", "poetry": "PyPI", "uv": "PyPI", "pylock": "PyPI", "python-pkg": "PyPI", "python": "PyPI",
	"gem": "RubyGems", "rubygems": "RubyGems", "gemspec": "RubyGems", "bundler": "RubyGems",
	"gomod": "Go", "gobinary": "Go", "go-module": "Go", "go": "Go",
	"cargo": "crates.io", "rust": "crates.io", "rust-crate": "crates.io", "rustbinary": "crates.io",
	"composer": "Packagist", "php-composer": "Packagist",
	"nuget": "NuGet", "dotnet-core": "NuGet", "packages-props": "NuGet", "dotnet": "NuGet",
	"jar": "Maven", "maven": "Maven", "pom": "Maven", "gradle": "Maven", "sbt": "Maven", "java-archive": "Maven",
	"pub": "Pub", "dart-pub": "Pub", "hex": "Hex", "erlang": "Hex", "conan": "ConanCenter",
}

// purlTypeOf maps an ecosystem back to its package URL type, the inverse of byPURLType.
var purlTypeOf = func() map[string]string {
	m := make(map[string]string, len(byPURLType))
	for t, e := range byPURLType {
		m[e] = t
	}
	return m
}()

// PURLType is the package URL type of the ecosystem a scanner reported, for a package that carries
// no package URL: "cargo" for Trivy's cargo and Grype's rust-crate, "deb" for Trivy's ubuntu and
// Grype's deb. Empty for an ecosystem this package does not know.
func PURLType(reported string) string {
	return purlTypeOf[byReported[strings.ToLower(strings.TrimSpace(reported))]]
}

// Ecosystem names the rules that order a package's versions, from its package URL or, without one,
// from the ecosystem a scanner reported. Empty when neither names rules this package knows.
func Ecosystem(purl, reported string) string {
	if t, ok := strings.CutPrefix(purl, "pkg:"); ok {
		if i := strings.IndexByte(t, '/'); i > 0 {
			if e, known := byPURLType[strings.ToLower(t[:i])]; known {
				return e
			}
		}
	}
	return byReported[strings.ToLower(strings.TrimSpace(reported))]
}

// Compare returns -1, 0 or +1 as a is older than, the same as or newer than b under ecosystem's
// rules. ok is false when the ecosystem is not one this orders, or either version does not parse in
// it, and then the order is unknown rather than equal.
func Compare(ecosystem, a, b string) (order int, ok bool) {
	va, ok := Parse(ecosystem, a)
	if !ok {
		return 0, false
	}
	vb, ok := Parse(ecosystem, b)
	if !ok {
		return 0, false
	}
	return va.Compare(vb)
}

// Version is one version parsed under one ecosystem's rules, for a caller comparing it many times.
// Comparing two Versions gives the answer Compare gives for the strings they were parsed from.
type Version struct {
	parsed semantic.Version
}

// Parse reads s as a version under ecosystem's rules. ok is false where Compare would have no order
// for s against any version: the ecosystem is not one this orders, or s does not parse in it.
func Parse(ecosystem, s string) (v Version, ok bool) {
	s = strings.TrimSpace(s)
	if ecosystem == "" || !looksLikeAVersion(s) {
		return Version{}, false
	}
	parsed, err := semantic.Parse(s, ecosystem)
	if err != nil {
		return Version{}, false
	}
	return Version{parsed: parsed}, true
}

// Compare returns -1, 0 or +1 as v is older than, the same as or newer than w. Both come from Parse
// under one ecosystem; ok is false for a Version Parse did not return, or where the ecosystem's rules
// give the two no order.
func (v Version) Compare(w Version) (order int, ok bool) {
	if v.parsed == nil || w.parsed == nil {
		return 0, false
	}
	order, err := v.parsed.Compare(w.parsed)
	if err != nil {
		return 0, false
	}
	return order, true
}

// looksLikeAVersion reports whether s starts as every ecosystem's versions do, with a digit, after
// an optional "v". The parsers are lenient, PyPI's legacy rules and Alpine's among them, and order
// any string; text that is not a version must have no order rather than an arbitrary one.
func looksLikeAVersion(s string) bool {
	s = strings.TrimPrefix(s, "v")
	return s != "" && s[0] >= '0' && s[0] <= '9'
}

// GoModuleVersion is a Go module version as go.mod writes it, with its leading "v": "v0.3.0" for
// "0.3.0". The module system requires the "v", and Trivy, Grype and govulncheck write it, where an OSV
// record leaves it off. Only a version that starts with a digit gains one, so a version already
// written with it, a pseudo-version and a +incompatible suffix keep the rest as written, and
// anything that is not a version is returned unchanged.
func GoModuleVersion(v string) string {
	if v == "" || v[0] < '0' || v[0] > '9' {
		return v
	}
	return "v" + v
}

// GoPURL is a Go package URL with its version written as GoModuleVersion writes it, and any other
// package URL, or a Go one naming no version, unchanged. Qualifiers and a subpath are kept.
func GoPURL(purl string) string {
	if len(purl) < len("pkg:golang/") || !strings.EqualFold(purl[:len("pkg:golang/")], "pkg:golang/") {
		return purl
	}
	base, tail := purl, ""
	if i := strings.IndexAny(purl, "?#"); i >= 0 {
		base, tail = purl[:i], purl[i:]
	}
	at := strings.LastIndex(base, "@")
	if at < 0 {
		return purl
	}
	return base[:at+1] + GoModuleVersion(base[at+1:]) + tail
}

// pep440 is a Python version as PEP 440's appendix B parses one, with every spelling it accepts.
var pep440 = regexp.MustCompile(`^v?(?:(\d+)!)?(\d+(?:\.\d+)*)` +
	`(?:[-_.]?(alpha|a|beta|b|preview|pre|c|rc)[-_.]?(\d*))?` +
	`(?:-(\d+)|[-_.]?(post|rev|r)[-_.]?(\d*))?` +
	`(?:[-_.]?(dev)[-_.]?(\d*))?` +
	`(?:\+([a-z0-9]+(?:[-_.][a-z0-9]+)*))?$`)

// pep440Pre is the one spelling of each pre-release name.
var pep440Pre = map[string]string{"alpha": "a", "a": "a", "beta": "b", "b": "b",
	"preview": "rc", "pre": "rc", "c": "rc", "rc": "rc"}

// PyPIVersion is a Python version in one spelling, so that two versions PEP 440 orders as equal are
// the same string: "2.10" for "2.10", "2.10.0" and "v2.10", and "1rc1" for "1.0-RC1". A version that
// does not parse is returned as written.
func PyPIVersion(v string) string {
	m := pep440.FindStringSubmatch(strings.ToLower(strings.TrimSpace(v)))
	if m == nil {
		return v
	}
	number := func(s string) string {
		if s = strings.TrimLeft(s, "0"); s == "" {
			return "0"
		}
		return s
	}
	release := strings.Split(m[2], ".")
	for i := range release {
		release[i] = number(release[i])
	}
	for len(release) > 1 && release[len(release)-1] == "0" {
		release = release[:len(release)-1]
	}
	out := strings.Join(release, ".")
	if epoch := number(m[1]); epoch != "0" {
		out = epoch + "!" + out
	}
	if m[3] != "" {
		out += pep440Pre[m[3]] + number(m[4])
	}
	if m[5] != "" || m[6] != "" {
		out += ".post" + number(m[5]+m[7])
	}
	if m[8] != "" {
		out += ".dev" + number(m[9])
	}
	if m[10] != "" {
		local := strings.FieldsFunc(m[10], func(r rune) bool { return strings.ContainsRune("-_.", r) })
		for i, part := range local {
			if strings.Trim(part, "0123456789") == "" {
				local[i] = number(part)
			}
		}
		out += "+" + strings.Join(local, ".")
	}
	return out
}

// PyPIPURL is a Python package URL with its version written as PyPIVersion writes it, and any other
// package URL, or one with no version, as written.
func PyPIPURL(purl string) string {
	base, query, hasQuery := strings.Cut(purl, "?")
	at := strings.LastIndex(base, "@")
	if !strings.HasPrefix(base, "pkg:pypi/") || at < 0 {
		return purl
	}
	version, err := url.PathUnescape(base[at+1:])
	if err != nil {
		return purl
	}
	base = base[:at+1] + url.PathEscape(PyPIVersion(version))
	if hasQuery {
		return base + "?" + query
	}
	return base
}

// MavenCoordinate is the groupId:artifactId a Maven package URL names, and false for any other
// package URL.
func MavenCoordinate(purl string) (string, bool) {
	rest, ok := strings.CutPrefix(purl, "pkg:maven/")
	if !ok {
		return "", false
	}
	if i := strings.IndexAny(rest, "@?#"); i >= 0 {
		rest = rest[:i]
	}
	group, artifact, ok := strings.Cut(rest, "/")
	if !ok || group == "" || artifact == "" {
		return "", false
	}
	g, err := url.PathUnescape(group)
	if err != nil {
		return "", false
	}
	a, err := url.PathUnescape(artifact)
	if err != nil {
		return "", false
	}
	return g + ":" + a, true
}
