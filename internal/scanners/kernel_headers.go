package scanners

import (
	"regexp"

	"github.com/draugr-dev/draugr/pkg/sarif"
)

// A kernel headers package, such as Debian's linux-libc-dev, is built from the kernel's source
// package, and a distribution lists the kernel's advisories against that source package. A scanner
// that matches an installed package through its source then matches the headers package to every
// kernel advisory. The package holds the headers programs are built against and none of the
// kernel's code, and a container runs on its host's kernel rather than one in the image, so such a
// match points at a package that holds none of the flawed code.
//
// Grype ignores these matches by default and Trivy reports them, so without a rule of Draugr's own
// the band of a kernel advisory in an image would depend on which scanner ran. Both now mark the
// match sarif.AsideKernelHeaders, naming the source package in Package.Upstream, and the ranking
// holds it at P4 (scanpolicy.KernelHeadersCap). A match on the headers package's own name is left
// as the scanner reported it.

// kernelHeadersPackage is one kind of kernel headers package: its package type as a package URL
// names it, and patterns for its name and for the source package it is built from, each matched
// whole.
type kernelHeadersPackage struct {
	kind, name, upstream string
}

// kernelHeadersPackages are the kernel headers packages, as the rules Grype applies with no
// configuration name them, which its JSON report writes under appliedIgnoreRules: RPM's
// kernel-headers, and the Debian family's linux-headers-*, linux-libc-dev and linux-kbuild-*.
var kernelHeadersPackages = []kernelHeadersPackage{
	{kind: "rpm", name: "kernel-headers", upstream: "kernel"},
	{kind: "deb", name: "linux(-.*)?-headers-.*", upstream: "linux.*"},
	{kind: "deb", name: "linux-libc-dev", upstream: "linux"},
	{kind: "deb", name: "linux-kbuild-.*", upstream: "linux.*"},
}

// grypeDefaultRules are the rules Grype applies with no configuration at all: a kernel headers
// package matched only through its upstream kernel. They are the tool's own matching policy, not a
// decision somebody made about every image with a kernel headers package in it, so a match only
// they ignored is reported as a counted finding marked as a kernel headers match.
var grypeDefaultRules = func() []grypeIgnoreRule {
	out := make([]grypeIgnoreRule, 0, len(kernelHeadersPackages))
	for _, p := range kernelHeadersPackages {
		out = append(out, grypeIgnoreRule{MatchType: grypeIndirectMatch,
			Package: grypeIgnorePackage{Name: p.name, Type: p.kind, UpstreamName: p.upstream}})
	}
	return out
}()

// grypeIndirectMatch is Grype's name for a match made through a package's upstream, its source
// package, rather than through its own name.
const grypeIndirectMatch = "exact-indirect-match"

// kernelHeadersPattern is a kernelHeadersPackage compiled, each pattern anchored at both ends.
type kernelHeadersPattern struct {
	kind           string
	name, upstream *regexp.Regexp
}

var kernelHeadersPatterns = func() []kernelHeadersPattern {
	whole := func(p string) *regexp.Regexp { return regexp.MustCompile("^(?:" + p + ")$") }
	out := make([]kernelHeadersPattern, 0, len(kernelHeadersPackages))
	for _, p := range kernelHeadersPackages {
		out = append(out, kernelHeadersPattern{kind: p.kind, name: whole(p.name), upstream: whole(p.upstream)})
	}
	return out
}()

// isKernelHeaders reports whether a package of type kind ("deb" or "rpm") named name, matched
// through the source package upstream, is a kernel headers package matched through its kernel. A
// package matched through its own name is not.
func isKernelHeaders(kind, name, upstream string) bool {
	if upstream == "" || upstream == name {
		return false
	}
	for _, p := range kernelHeadersPatterns {
		if p.kind == kind && p.name.MatchString(name) && p.upstream.MatchString(upstream) {
			return true
		}
	}
	return false
}

// markKernelHeaders marks r as a kernel advisory matched to a kernel headers package through
// upstream. r must carry its package.
func markKernelHeaders(r *sarif.Result, upstream string) {
	r.Aside = sarif.AsideKernelHeaders
	r.Package.Upstream = upstream
}
