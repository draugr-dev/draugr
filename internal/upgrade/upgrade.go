// Package upgrade chooses the release that clears a finding, or a set of them, by the package's own
// ecosystem's order. The scan records the choice on each finding and the reports group by it, so both
// read this one rule.
package upgrade

import (
	"slices"
	"strings"

	"github.com/draugr-dev/draugr/internal/versionorder"
	"github.com/draugr-dev/draugr/pkg/sarif"
)

// Target is the lowest release that clears the finding of every package given, by the package's own
// ecosystem's order, or "" when that order cannot be established.
//
// Advisories disagree about which release resolves them: the openssl in one image carries forty
// findings naming seven fixed versions, and one upgrade, to the highest, clears them all. Working
// that out takes the ecosystem's ordering, which a reader's package manager has and a comparison of
// dotted numbers does not, so where the ecosystem is not one Draugr can order the answer is "" and
// the reader gets the versions the advisories named instead.
//
// A finding may name one fix per release line, as Trivy's "2.3.2, 2.2.5" does for Flask. A release
// clears it when it is at or past the highest of them, or at or past one of them on that one's line.
//
// Whether a release clears a finding depends only on the version installed and the fixes it names,
// so each candidate is checked once against each distinct pair rather than once per finding. A large
// repository's upgrade carries thousands of findings over a handful of versions.
func Target(pkgs []*sarif.Package) string {
	var (
		ecosystem string
		mixed     bool
		pairs     []fixPair
		seen      = map[fixPair]bool{}
	)
	for _, pkg := range pkgs {
		// A fixed version that names no release, "" or "," or ">=", says nothing a candidate could
		// be checked against, so the finding takes no part in choosing one.
		if pkg == nil || len(Fixes(pkg.FixedVersion)) == 0 {
			continue
		}
		e := versionorder.Ecosystem(pkg.PURL, pkg.Ecosystem)
		if ecosystem != "" && e != ecosystem {
			mixed = true
		}
		ecosystem = e
		if p := (fixPair{installed: pkg.Version, fixed: pkg.FixedVersion}); !seen[p] {
			seen[p] = true
			pairs = append(pairs, p)
		}
	}
	var candidates []string
	fixes := make([][]string, len(pairs))
	for i, p := range pairs {
		fixes[i] = Fixes(p.fixed)
		for _, v := range fixes[i] {
			if !slices.Contains(candidates, v) {
				candidates = append(candidates, v)
			}
		}
	}
	if len(candidates) == 0 {
		return ""
	}
	if mixed || ecosystem == "" {
		// The advisories agree on one release, which needs no ordering to name.
		if len(candidates) == 1 {
			return candidates[0]
		}
		return ""
	}
	vs := NewVersions(ecosystem)
	sorted, ok := vs.Sort(candidates)
	if !ok {
		return ""
	}
	for _, c := range sorted {
		all := true
		for i, p := range pairs {
			cleared, known := vs.Clears(c, p.installed, fixes[i])
			if !known {
				return ""
			}
			if !cleared {
				all = false
				break
			}
		}
		if all {
			return Spelled(ecosystem, c, pkgs)
		}
	}
	return ""
}

// fixPair is the version a finding's package is installed at and the fixes its advisory names, as
// the scanner wrote them: all that decides whether a release clears the finding.
type fixPair struct {
	installed, fixed string
}

// Fixes is the releases a package's fixed version names, one per release line. A scanner that writes
// the fix as a bound, ">=1.9.0", means the release it names.
func Fixes(fixed string) []string {
	var out []string
	for _, v := range strings.Split(fixed, ",") {
		v = strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(v), ">="))
		if v != "" {
			out = append(out, v)
		}
	}
	return out
}

// NoneNewer reports whether every release pkg's fixed version names is at or below the installed
// version, by the order of the package's own ecosystem. A scanner can list fixes only on release
// lines older than the one installed, and none of them is a release to move to. False where any
// version cannot be read, where the ecosystem is not one Draugr orders, and where no fix is named.
func NoneNewer(pkg *sarif.Package) bool {
	if pkg == nil || pkg.Version == "" {
		return false
	}
	fixes := Fixes(pkg.FixedVersion)
	ecosystem := versionorder.Ecosystem(pkg.PURL, pkg.Ecosystem)
	if len(fixes) == 0 || ecosystem == "" {
		return false
	}
	vs := NewVersions(ecosystem)
	for _, fix := range fixes {
		if order, ok := vs.compare(fix, pkg.Version); !ok || order > 0 {
			return false
		}
	}
	return true
}

// Versions orders the versions of one ecosystem, parsing each string and comparing each pair once
// for the length of one call. Working out a target compares a handful of versions many times over,
// and some ecosystems' comparisons, Debian's among them, allocate on every call.
type Versions struct {
	ecosystem string
	parsed    map[string]parsedVersion
	orders    map[[2]string]versionOrder
}

// parsedVersion is one string as Versions reads it, and whether it parsed.
type parsedVersion struct {
	v  versionorder.Version
	ok bool
}

// versionOrder is the order of one pair of versions, and whether it is known.
type versionOrder struct {
	order int
	ok    bool
}

// NewVersions orders versions by ecosystem's rules, an ecosystem as versionorder names it.
func NewVersions(ecosystem string) *Versions {
	return &Versions{ecosystem: ecosystem, parsed: map[string]parsedVersion{}, orders: map[[2]string]versionOrder{}}
}

// compare is versionorder.Compare under the ecosystem vs orders.
func (vs *Versions) compare(a, b string) (order int, ok bool) {
	key := [2]string{a, b}
	if o, seen := vs.orders[key]; seen {
		return o.order, o.ok
	}
	order, ok = vs.compareParsed(a, b)
	vs.orders[key] = versionOrder{order: order, ok: ok}
	return order, ok
}

func (vs *Versions) compareParsed(a, b string) (order int, ok bool) {
	va, ok := vs.parse(a)
	if !ok {
		return 0, false
	}
	vb, ok := vs.parse(b)
	if !ok {
		return 0, false
	}
	return va.Compare(vb)
}

func (vs *Versions) parse(s string) (versionorder.Version, bool) {
	if p, seen := vs.parsed[s]; seen {
		return p.v, p.ok
	}
	v, ok := versionorder.Parse(vs.ecosystem, s)
	vs.parsed[s] = parsedVersion{v: v, ok: ok}
	return v, ok
}

// Sort orders versions oldest first, or reports that two of them have no known order.
func (vs *Versions) Sort(list []string) ([]string, bool) {
	out := slices.Clone(list)
	known := true
	slices.SortStableFunc(out, func(a, b string) int {
		order, ok := vs.compare(a, b)
		if !ok {
			known = false
		}
		return order
	})
	return out, known
}

// Clears reports whether moving to release c resolves a finding at installed that names fixes, and
// whether that could be decided.
func (vs *Versions) Clears(c, installed string, fixes []string) (cleared, known bool) {
	// Never a release at or below what is installed: that is a downgrade, whatever line it is on.
	if installed != "" {
		order, ok := vs.compare(c, installed)
		if !ok {
			return false, false
		}
		if order <= 0 {
			return false, true
		}
	}
	sorted, ok := vs.Sort(fixes)
	if !ok || len(sorted) == 0 {
		return false, false
	}
	if order, _ := vs.compare(c, sorted[len(sorted)-1]); order >= 0 {
		return true, true
	}
	for _, fix := range sorted[:len(sorted)-1] {
		if order, _ := vs.compare(c, fix); order >= 0 && Line(c) == Line(fix) {
			return true, true
		}
	}
	return false, true
}

// Line is a version's first two numbers, the line a backported fix is released on: "2.2"
// for "2.2.5", "3.0" for "3.0.22-1~deb12u1".
func Line(v string) string {
	if i := strings.IndexByte(v, ':'); i >= 0 {
		v = v[i+1:] // an epoch
	}
	v = strings.TrimPrefix(v, "v")
	var parts []string
	start := -1
	for i := 0; i <= len(v); i++ {
		digit := i < len(v) && v[i] >= '0' && v[i] <= '9'
		switch {
		case digit && start < 0:
			start = i
		case !digit && start >= 0:
			parts = append(parts, v[start:i])
			start = -1
			if len(parts) == 2 || i == len(v) || v[i] != '.' {
				return strings.Join(parts, ".")
			}
		}
	}
	return strings.Join(parts, ".")
}

// Spelled writes a Go module version the way the installed one is written. Scanners disagree
// about the "v", and "v0.3.0 → 0.39.0" reads as two different things.
func Spelled(ecosystem, target string, pkgs []*sarif.Package) string {
	if ecosystem != "Go" || strings.HasPrefix(target, "v") {
		return target
	}
	for _, pkg := range pkgs {
		if pkg != nil && strings.HasPrefix(pkg.Version, "v") {
			return "v" + target
		}
	}
	return target
}
