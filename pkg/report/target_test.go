package report

import (
	"testing"

	"github.com/draugr-dev/draugr/pkg/sarif"
)

// versioned is a finding in one package, installed at version and fixed in fixed.
func versioned(purl, ecosystem, version, fixed string) finding {
	return finding{pkg: &sarif.Package{Name: "p", Version: version, FixedVersion: fixed, PURL: purl, Ecosystem: ecosystem}}
}

func TestUpgradeTargetIsTheLowestReleaseThatClearsEveryFinding(t *testing.T) {
	const deb = "pkg:deb/debian/openssl@3.0.14-1~deb12u2?arch=amd64"
	for _, c := range []struct {
		name     string
		findings []finding
		want     string
	}{
		{
			// The demo image's openssl: each advisory names its own release, and the highest clears
			// them all. Debian's revision decides between the last two.
			name: "advisories naming different releases",
			findings: []finding{
				versioned(deb, "debian", "3.0.14-1~deb12u2", "3.0.15-1~deb12u1"),
				versioned(deb, "debian", "3.0.14-1~deb12u2", "3.0.22-1~deb12u1"),
				versioned(deb, "debian", "3.0.14-1~deb12u2", "3.0.17-1~deb12u3"),
				versioned(deb, "debian", "3.0.14-1~deb12u2", "3.0.17-1~deb12u2"),
			},
			want: "3.0.22-1~deb12u1",
		},
		{
			// Trivy names one fix per release line; the lower line is enough.
			name:     "one finding fixed on two lines",
			findings: []finding{versioned("pkg:pypi/flask@0.12.2", "pip", "0.12.2", "2.3.2, 2.2.5")},
			want:     "2.2.5",
		},
		{
			// 2.2.5 clears the first on its own line and not the second; 2.3.1 clears the second and
			// is short of the first's fix on the 2.3 line. Only 2.3.2 clears both.
			name: "a backport that does not clear the other finding",
			findings: []finding{
				versioned("pkg:pypi/flask@0.12.2", "pip", "0.12.2", "2.2.5, 2.3.2"),
				versioned("pkg:pypi/flask@0.12.2", "pip", "0.12.2", "2.3.1"),
			},
			want: "2.3.2",
		},
		{
			name: "the lower line clears both",
			findings: []finding{
				versioned("pkg:npm/jquery@1.8.3", "npm", "1.8.3", "1.12.2, 3.0.0"),
				versioned("pkg:npm/jquery@1.8.3", "npm", "1.8.3", "1.9.0"),
			},
			want: "1.12.2",
		},
		{
			// 2.2.5 is on another line and below what is installed: a downgrade.
			name:     "never below what is installed",
			findings: []finding{versioned("pkg:pypi/flask@2.3.0", "pip", "2.3.0", "2.2.5, 2.3.2")},
			want:     "2.3.2",
		},
		{
			// jquery 1.8.3 in the demo, as Trivy and retire.js name its fixes between them: a bound, a
			// pre-release, retire.js's ceiling for the 2.x line, and one per release line.
			name: "every way the demo's scanners name a fix",
			findings: []finding{
				versioned("pkg:npm/jquery@1.8.3", "npm", "1.8.3", ">=1.9.0"),
				versioned("pkg:npm/jquery@1.8.3", "npm", "1.8.3", "1.9.0b1"),
				versioned("pkg:npm/jquery@1.8.3", "npm", "1.8.3", "2.999.999"),
				versioned("pkg:npm/jquery@1.8.3", "npm", "1.8.3", "1.12.2, 3.0.0"),
				versioned("pkg:npm/jquery@1.8.3", "npm", "1.8.3", "3.4.0"),
				versioned("pkg:npm/jquery@1.8.3", "npm", "1.8.3", ">=3.4.0"),
			},
			want: "3.4.0",
		},
		{
			// Trivy writes Go fixes without the "v" govulncheck and the module use.
			name: "a Go module, spelled as installed",
			findings: []finding{
				versioned("pkg:golang/golang.org/x/text@v0.3.0", "gomod", "v0.3.0", "0.3.8"),
				versioned("pkg:golang/golang.org/x/text@v0.3.0", "gomod", "v0.3.0", "0.39.0"),
			},
			want: "v0.39.0",
		},
		{
			name:     "no package URL, the scanner's ecosystem",
			findings: []finding{versioned("", "gomod", "v0.3.6", "v0.3.7"), versioned("", "gomod", "v0.3.6", "v0.3.8")},
			want:     "v0.3.8",
		},
		{
			name:     "an ecosystem Draugr cannot order, advisories agreeing",
			findings: []finding{versioned("", "conda-pkg", "1.0", "1.2"), versioned("", "conda-pkg", "1.0", "1.2")},
			want:     "1.2",
		},
		{
			name:     "an ecosystem Draugr cannot order, advisories disagreeing",
			findings: []finding{versioned("", "conda-pkg", "1.0", "1.2"), versioned("", "conda-pkg", "1.0", "1.3")},
			want:     "",
		},
		{
			name:     "an ecosystem Draugr cannot order, one finding on two lines",
			findings: []finding{versioned("", "conda-pkg", "1.0", "1.2, 2.1")},
			want:     "",
		},
		{
			name: "two ecosystems in one group",
			findings: []finding{
				versioned("pkg:npm/request@2.0.0", "npm", "2.0.0", "2.88.0"),
				versioned("pkg:pypi/request@2.0.0", "pip", "2.0.0", "2.31.0"),
			},
			want: "",
		},
		{
			name:     "an installed version that does not parse",
			findings: []finding{versioned("pkg:npm/x@latest", "npm", "latest", "1.2.0"), versioned("pkg:npm/x@latest", "npm", "latest", "1.3.0")},
			want:     "",
		},
		{
			name:     "a fixed version that does not parse",
			findings: []finding{versioned("pkg:npm/x@1.0.0", "npm", "1.0.0", "1.2.0"), versioned("pkg:npm/x@1.0.0", "npm", "1.0.0", "next")},
			want:     "",
		},
		{
			name:     "no fix named",
			findings: []finding{versioned("pkg:npm/x@1.0.0", "npm", "1.0.0", ""), {}},
			want:     "",
		},
	} {
		t.Run(c.name, func(t *testing.T) {
			if got := upgradeTarget(c.findings); got != c.want {
				t.Errorf("upgradeTarget = %q, want %q", got, c.want)
			}
		})
	}
}

// Only an upgrade is ordered. An image's findings are in many packages, and the highest of their
// releases is no package's fix, so any other action names a release only when all agree.
func TestOnlyAnUpgradeIsOrdered(t *testing.T) {
	fs := []finding{
		versioned("pkg:deb/debian/openssl@3.0.14", "debian", "3.0.14", "3.0.15"),
		versioned("pkg:deb/debian/zlib@1.2.13", "debian", "1.2.13", "1.3.1"),
	}
	if got := (action{key: "upstream\x00image", findings: fs}).target(); got != "" {
		t.Errorf("an image action named %q", got)
	}
	if got := (action{key: "upgrade\x00debian\x00openssl", findings: fs[:1]}).target(); got != "3.0.15" {
		t.Errorf("an upgrade named %q", got)
	}
}

// A row names one release to move to. Where the scanner lists one per release line, the first it
// lists is not necessarily the lowest, and a count beside it reads as part of the version.
func TestFixedReleaseIsTheLowestThatClearsTheFinding(t *testing.T) {
	for _, tc := range []struct {
		name string
		f    finding
		want string
	}{
		{"the lowest of two lines, listed second", versioned("pkg:pypi/flask@2.0.1", "", "2.0.1", "2.3.2, 2.2.5"), "2.2.5"},
		{"the line the installed version is on", versioned("pkg:golang/x@1.25.2", "", "1.25.2", "1.24.13, 1.25.7, 1.26.0-rc.3"), "1.25.7"},
		{"one release", versioned("pkg:pypi/jinja2@2.10", "", "2.10", "2.10.1"), "2.10.1"},
		{"a bound", versioned("pkg:npm/jquery@1.8.3", "", "1.8.3", ">=3.5.0"), "3.5.0"},
		{"no order known: the first listed", versioned("", "", "1.0", "2.0, 1.5"), "2.0"},
	} {
		if got := fixedRelease(tc.f); got != tc.want {
			t.Errorf("%s: fixedRelease = %q, want %q", tc.name, got, tc.want)
		}
	}
	name, fixed := packageFix(versioned("pkg:pypi/flask@2.0.1", "", "2.0.1", "2.3.2, 2.2.5"), true)
	if name != "p 2.0.1" || fixed != "2.2.5" {
		t.Errorf("packageFix = %q, %q; want the lowest release and no count", name, fixed)
	}
	if got := fixPhrase(versioned("pkg:pypi/flask@2.0.1", "", "2.0.1", "2.3.2, 2.2.5")); got != "upgrade to 2.2.5" {
		t.Errorf("fixPhrase = %q", got)
	}
}

// A scanner can list fixes only on release lines older than the one installed. In an ecosystem
// Draugr orders, naming the first of them would send the reader to an older release under the word
// upgrade, so the row names none and says none is listed above the installed version. Where the order is not known,
// the first listed is still named, since Draugr cannot tell older from newer there.
func TestNoReleaseIsNamedWhereEveryFixIsOlder(t *testing.T) {
	older := versioned("pkg:npm/qs@6.7.0", "", "6.7.0", "6.5.3, 6.4.1")
	if got := fixedRelease(older); got != "" {
		t.Errorf("fixedRelease = %q, want none", got)
	}
	if name, fixed := packageFix(older, true); name != "p 6.7.0" || fixed != "" {
		t.Errorf("packageFix = %q, %q; want the package and no release", name, fixed)
	}
	if got := fixPhrase(older); got != "none listed above 6.7.0" {
		t.Errorf("fixPhrase = %q, want none listed above 6.7.0", got)
	}
	if got := fixedRelease(versioned("pkg:npm/qs@6.7.0", "", "6.7.0", "6.7.0")); got != "" {
		t.Errorf("a fix at the installed version: fixedRelease = %q, want none", got)
	}
	if got := fixedRelease(versioned("", "", "1.0", "0.5, 0.4")); got != "0.5" {
		t.Errorf("no order known: fixedRelease = %q, want the first listed", got)
	}
	if got := fixedRelease(versioned("pkg:npm/qs@not-a-version", "", "not-a-version", "6.5.3, 6.4.1")); got != "6.5.3" {
		t.Errorf("an installed version that cannot be read: fixedRelease = %q, want the first listed", got)
	}
}
