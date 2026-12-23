package scanners

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/draugr-dev/draugr/internal/scanpolicy"
	"github.com/draugr-dev/draugr/pkg/plugin"
	"github.com/draugr-dev/draugr/pkg/saga"
	"github.com/draugr-dev/draugr/pkg/sarif"
)

// kernelHeadersRead returns one recorded output. testdata/kernel-headers holds the JSON reports
// Trivy 0.76.1 and Grype 0.121.0 wrote for one image,
// golang@sha256:187ee4553ae5…be5f2 on Debian 13, trimmed to four advisories: CVE-2013-7445,
// CVE-2019-19449 and CVE-2019-15213 on linux-libc-dev 6.12.122-1, which both tools matched through
// its source package linux, and CVE-2025-69720 on libncursesw6. Trivy reports all four. Grype
// reports the libncursesw6 match and lists the three kernel matches as ignored by its built-in rule
// for linux-libc-dev.
func kernelHeadersRead(t *testing.T, name string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", "kernel-headers", name)) // #nosec G304 -- under testdata
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// kernelHeadersOutcome is what one scanner's finding came to once ranked.
type kernelHeadersOutcome struct {
	Band, Cap, Aside, Upstream string
	Suppressed                 bool
}

// rankedByAdvisory ranks every finding of rep as the images control does on a public, critical
// component, keyed by advisory and package.
func rankedByAdvisory(rep sarif.Report) map[string]kernelHeadersOutcome {
	prioritize := scanpolicy.DefaultPrioritizer(nil)
	out := map[string]kernelHeadersOutcome{}
	for _, res := range rep.Results {
		p := prioritize("images", saga.ExposurePublic, saga.CriticalityCritical, res)
		o := kernelHeadersOutcome{Band: p.Band, Cap: p.Cap, Aside: res.Aside, Suppressed: res.Suppressed()}
		name := ""
		if res.Package != nil {
			name = res.Package.Name
			o.Upstream = res.Package.Upstream
		}
		out[cveOf(res)+" "+name] = o
	}
	return out
}

// cveOf is the advisory a finding names: Trivy's rule id is the CVE, Grype's the CVE and package.
func cveOf(res sarif.Result) string {
	if res.Package != nil {
		if id, ok := strings.CutSuffix(res.RuleID, "-"+res.Package.Name); ok {
			return id
		}
	}
	return res.RuleID
}

// A kernel advisory matched to linux-libc-dev through its source package linux ranks P4, marked as
// a kernel headers finding naming the upstream, whichever of Trivy and Grype found it: Trivy reports
// it and Grype ignores it by default, and both now list it counted at the same band. The libncursesw6
// finding beside it, matched through its own source package, keeps the band its severity gives.
func TestAKernelAdvisoryOnKernelHeadersRanksTheSameFromEitherScanner(t *testing.T) {
	ref := "mirror.gcr.io/library/golang@sha256:187ee4553ae5186379f8d809ee20c9d2936de4d3054a5deedc189ec6128be5f2"
	trivy, err := parseTrivyImage(kernelHeadersRead(t, "golang-linux-libc-dev.trivy.json"), plugin.ImageTarget{Ref: ref}, nil)
	if err != nil {
		t.Fatal(err)
	}
	report := kernelHeadersRead(t, "golang-linux-libc-dev.grype.json")
	var doc grypeDoc
	if err := json.Unmarshal(report, &doc); err != nil {
		t.Fatal(err)
	}
	// The recording is the JSON report alone. Its SARIF half, the matches Grype reported, is written
	// as Grype writes it from the same records, and the ignored matches are in the JSON only.
	sarifOut, err := grypeSARIFOf(doc, "0.121.0")
	if err != nil {
		t.Fatal(err)
	}
	grype, err := parseGrypeSARIF(grypeOutput(string(sarifOut), string(report)), "")
	if err != nil {
		t.Fatal(err)
	}

	kernel := kernelHeadersOutcome{Band: "P4", Cap: scanpolicy.KernelHeadersCap, Aside: sarif.AsideKernelHeaders, Upstream: "linux"}
	want := map[string]kernelHeadersOutcome{
		"CVE-2013-7445 linux-libc-dev":  kernel,
		"CVE-2019-19449 linux-libc-dev": kernel,
		"CVE-2019-15213 linux-libc-dev": kernel,
		"CVE-2025-69720 libncursesw6":   {Band: "P1"},
	}
	for name, rep := range map[string]sarif.Report{"trivy": trivy, "grype": grype} {
		got := rankedByAdvisory(rep)
		if len(got) != len(want) {
			t.Errorf("%s: %d findings %+v, want %d", name, len(got), got, len(want))
		}
		for key, w := range want {
			if g, ok := got[key]; !ok || g != w {
				t.Errorf("%s: %s is %+v, want %+v", name, key, g, w)
			}
		}
	}
}

// Trivy's Debian and Ubuntu detectors look an advisory up by the package's source, so a kernel
// headers package there was matched through its kernel. Its Red Hat detector looks one up by the
// package's own name, so an RPM kernel-headers finding stands as Trivy reported it, and so does a
// package built from a source of its own name, or one that is not a kernel headers package.
func TestTrivyKernelSources(t *testing.T) {
	pkg := func(uid, purl, name, src string) trivyPackage {
		p := trivyPackage{Name: name, SrcName: src}
		p.Identifier.UID, p.Identifier.PURL = uid, purl
		return p
	}
	packages := []trivyPackage{
		pkg("libc", "pkg:deb/ubuntu/linux-libc-dev@6.8.0-90.91?arch=amd64", "linux-libc-dev", "linux"),
		pkg("headers", "pkg:deb/ubuntu/linux-headers-6.8.0-90@6.8.0-90.91?arch=all", "linux-headers-6.8.0-90", "linux"),
		pkg("ncurses", "pkg:deb/ubuntu/libncursesw6@6.4", "libncursesw6", "ncurses"),
		pkg("own", "pkg:deb/ubuntu/linux@6.8.0", "linux", "linux"),
		pkg("", "pkg:deb/ubuntu/linux-kbuild-6.8@6.8.0", "linux-kbuild-6.8", "linux"),
	}
	rpm := []trivyPackage{pkg("rpm", "pkg:rpm/redhat/kernel-headers@5.14.0", "kernel-headers", "kernel")}
	for name, c := range map[string]struct {
		res  trivyVulnResult
		want map[string]string
	}{
		"ubuntu": {trivyVulnResult{Class: trivyClassOSPkgs, Type: "ubuntu", Packages: packages},
			map[string]string{"libc": "linux", "headers": "linux"}},
		"redhat":    {trivyVulnResult{Class: trivyClassOSPkgs, Type: "redhat", Packages: rpm}, nil},
		"lang-pkgs": {trivyVulnResult{Class: trivyClassLangPkgs, Type: "debian", Packages: packages}, nil},
	} {
		got := c.res.kernelSources()
		if len(got) != len(c.want) {
			t.Errorf("%s: %v, want %v", name, got, c.want)
		}
		for uid, src := range c.want {
			if got[uid] != src {
				t.Errorf("%s: %s through %q, want %q", name, uid, got[uid], src)
			}
		}
	}
}
