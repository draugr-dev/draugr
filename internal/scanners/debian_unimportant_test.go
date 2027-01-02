package scanners

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/draugr-dev/draugr/internal/scanpolicy"
	"github.com/draugr-dev/draugr/pkg/exploit"
	"github.com/draugr-dev/draugr/pkg/plugin"
	"github.com/draugr-dev/draugr/pkg/saga"
	"github.com/draugr-dev/draugr/pkg/sarif"
)

// debianTracker is a copy of Debian's security tracker as a run reads it, for the images in
// testdata/debian-unimportant: CVE-2026-123158 rated unimportant for openssh in trixie and bookworm
// at the versions each release ships, as the tracker rated it on 2026-12-24, and CVE-2026-200002
// and CVE-2026-200004 for openssh in trixie. CVE-2026-200003 is rated unimportant for tiff in
// bookworm at a version the bookworm image does not hold. CVE-2026-200001 and CVE-2025-69720 are
// rated nothing here, as the tracker leaves a flaw open at another urgency.
func debianTracker() *exploit.DebianTracker {
	return exploit.NewDebianTracker(time.Date(2026, 12, 24, 0, 0, 0, 0, time.UTC),
		map[string]string{"12": "bookworm", "13": "trixie"},
		map[string]map[string]map[string][]string{
			"trixie": {"openssh": {
				"CVE-2026-123158": {"1:10.0p1-7+deb13u4", "1:10.0p1-7+deb13u2"},
				"CVE-2026-200002": {"1:10.0p1-7+deb13u4"},
				"CVE-2026-200004": {"1:10.0p1-7+deb13u4"},
			}},
			"bookworm": {
				"openssh": {"CVE-2026-123158": {"1:9.2p1-2+deb12u10", "1:9.2p1-2+deb12u9"}},
				"tiff":    {"CVE-2026-200003": {"4.5.0-6+deb12u2"}},
			},
		})
}

// debianOutcome is what one finding came to once ranked: its band, the cap that held it and the
// release the rating was for, whether KEV lists it, and whether KEV raised its severity.
type debianOutcome struct {
	Band, Cap, Release string
	Listed, Raised     bool
}

// rankedWithTracker ranks every finding of the recording name as the images control does on a
// public, critical component, with src as the run's data, keyed by advisory and package.
func rankedWithTracker(t *testing.T, name string, src *exploit.Source) map[string]debianOutcome {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", "debian-unimportant", name)) // #nosec G304 -- under testdata
	if err != nil {
		t.Fatal(err)
	}
	rep, err := parseTrivyImage(b, plugin.ImageTarget{Ref: "example.test/" + name}, nil)
	if err != nil {
		t.Fatal(err)
	}
	prioritize := scanpolicy.DefaultPrioritizer(src)
	out := map[string]debianOutcome{}
	for _, res := range rep.Results {
		p := prioritize("images", saga.ExposurePublic, saga.CriticalityCritical, res)
		o := debianOutcome{Band: p.Band, Cap: p.Cap, Listed: p.Exploited != nil, Raised: p.Escalation != nil}
		if p.DistroStatement != nil {
			o.Release = p.DistroStatement.Release
		}
		out[res.RuleID+" "+res.Package.Name] = o
	}
	return out
}

// A Debian package's finding whose CVE the tracker rates unimportant for the image's release, at the
// installed version of its source package, ranks P4 with the rating recorded: on KEV and critical
// already, on KEV and raised by it, and on neither. A finding the tracker leaves at another urgency,
// one at a version the tracker does not list, and the same CVE on Ubuntu's package keep the band
// their severity and KEV give. Two images, one per release, so the release is read from each finding
// rather than from the run.
func TestADebianFindingTheTrackerRatesUnimportantRanksP4(t *testing.T) {
	kev := map[string]bool{"CVE-2026-123158": true, "CVE-2026-200002": true, "CVE-2026-200001": true}
	src := exploit.NewFrom(exploit.Options{KEV: kev, Debian: debianTracker()})
	held := func(release string, listed, raised bool) debianOutcome {
		return debianOutcome{Band: "P4", Cap: scanpolicy.DebianUnimportantCap, Release: release, Listed: listed, Raised: raised}
	}
	for _, c := range []struct {
		recording string
		want      map[string]debianOutcome
	}{
		{"trixie.trivy.json", map[string]debianOutcome{
			"CVE-2026-123158 openssh-client": held("trixie", true, false),
			"CVE-2026-200002 openssh-client": held("trixie", true, true),
			"CVE-2026-200004 openssh-client": held("trixie", false, false),
			"CVE-2026-200001 openssh-client": {Band: "P1", Listed: true, Raised: true},
			"CVE-2025-69720 libncursesw6":    {Band: "P1"},
		}},
		{"bookworm.trivy.json", map[string]debianOutcome{
			"CVE-2026-123158 openssh-server": held("bookworm", true, false),
			"CVE-2026-200003 libtiff6":       {Band: "P1"},
		}},
		{"ubuntu.trivy.json", map[string]debianOutcome{
			"CVE-2026-123158 openssh-client": {Band: "P1", Listed: true},
		}},
	} {
		got := rankedWithTracker(t, c.recording, src)
		if len(got) != len(c.want) {
			t.Errorf("%s: %d findings %+v, want %d", c.recording, len(got), got, len(c.want))
		}
		for key, w := range c.want {
			if g, ok := got[key]; !ok || g != w {
				t.Errorf("%s: %s is %+v, want %+v", c.recording, key, g, w)
			}
		}
	}
}

// Grype's match of the same flaw in the same package is held at P4 too, keyed on the source package
// it names as the package's upstream, so the band does not depend on which scanner ran. Grype rates
// the flaw Negligible and its related NVD record 9.8, which Draugr ranks by.
func TestGrypesMatchOfAnUnimportantFlawRanksP4Too(t *testing.T) {
	b, err := os.ReadFile(filepath.Join("testdata", "debian-unimportant", "trixie.grype.json"))
	if err != nil {
		t.Fatal(err)
	}
	var doc grypeDoc
	if err := json.Unmarshal(b, &doc); err != nil {
		t.Fatal(err)
	}
	sarifOut, err := grypeSARIFOf(doc, "0.121.0")
	if err != nil {
		t.Fatal(err)
	}
	rep, err := parseGrypeSARIF(grypeOutput(string(sarifOut), string(b)), "")
	if err != nil {
		t.Fatal(err)
	}
	src := exploit.NewFrom(exploit.Options{KEV: map[string]bool{"CVE-2026-123158": true}, Debian: debianTracker()})
	prioritize := scanpolicy.DefaultPrioritizer(src)
	got := map[string]string{}
	for _, res := range rep.Results {
		p := prioritize("images", saga.ExposurePublic, saga.CriticalityCritical, res)
		got[res.Package.Name] = p.Band + " " + p.Cap
		if res.Package.Name == "openssh-client" && (res.Package.Source != "openssh" || res.Package.SourceVersion != "") {
			t.Errorf("openssh-client: source %q %q, want openssh and no version of its own", res.Package.Source, res.Package.SourceVersion)
		}
	}
	want := map[string]string{"openssh-client": "P4 " + scanpolicy.DebianUnimportantCap, "libncursesw6": "P1 "}
	if len(got) != len(want) {
		t.Errorf("%d findings %v, want %v", len(got), got, want)
	}
	for name, w := range want {
		if got[name] != w {
			t.Errorf("%s: %q, want %q", name, got[name], w)
		}
	}
}

// Without the tracker, every Debian finding keeps the band its severity, and KEV, give it.
func TestWithoutTheTrackerNoDebianFindingIsLowered(t *testing.T) {
	src := exploit.NewFrom(exploit.Options{KEV: map[string]bool{"CVE-2026-123158": true}})
	for _, recording := range []string{"trixie.trivy.json", "bookworm.trivy.json"} {
		for key, got := range rankedWithTracker(t, recording, src) {
			if (got.Band != "P1" && got.Band != "P2") || got.Cap != "" || got.Release != "" {
				t.Errorf("%s: %s is %+v, want P1 with no cap or rating", recording, key, got)
			}
		}
	}
}

// Trivy's source package and its version reach the finding where they differ from the package's
// own, so the tracker can be asked about the source.
func TestTrivyNamesADebianPackagesSource(t *testing.T) {
	b, err := os.ReadFile(filepath.Join("testdata", "debian-unimportant", "trixie.trivy.json"))
	if err != nil {
		t.Fatal(err)
	}
	rep, err := parseTrivyImage(b, plugin.ImageTarget{Ref: "example.test/app"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, res := range rep.Results {
		var want sarif.Package
		switch res.Package.Name {
		case "openssh-client":
			want = sarif.Package{Source: "openssh"}
		case "libncursesw6":
			want = sarif.Package{Source: "ncurses"}
		}
		if res.Package.Source != want.Source || res.Package.SourceVersion != "" {
			t.Errorf("%s %s: source %q %q, want %q and no version of its own",
				res.RuleID, res.Package.Name, res.Package.Source, res.Package.SourceVersion, want.Source)
		}
	}
}
