package scanpolicy

import (
	"testing"
	"time"

	"github.com/draugr-dev/draugr/pkg/exploit"
	"github.com/draugr-dev/draugr/pkg/prioritization"
	"github.com/draugr-dev/draugr/pkg/saga"
	"github.com/draugr-dev/draugr/pkg/sarif"
)

// trixieOpenSSH is Debian's tracker rating CVE-2026-123158 unimportant in trixie's openssh at one
// version, with KEV listing the CVE.
func trixieOpenSSH() *exploit.Source {
	tracker := exploit.NewDebianTracker(time.Date(2026, 12, 24, 0, 0, 0, 0, time.UTC), map[string]string{"13": "trixie"},
		map[string]map[string]map[string][]string{"trixie": {"openssh": {"CVE-2026-123158": {"1:10.0p1-7+deb13u4"}}}})
	return exploit.NewFrom(exploit.Options{KEV: map[string]bool{"CVE-2026-123158": true}, Debian: tracker})
}

func opensshFinding(version string) sarif.Result {
	return sarif.Result{RuleID: "CVE-2026-123158", Level: sarif.LevelError, Score: 7.5, HasScore: true,
		Package: &sarif.Package{Name: "openssh-client", Version: version, Source: "openssh",
			PURL: "pkg:deb/debian/openssh-client@" + version + "?distro=debian-13.8"}}
}

// A flaw Debian rates unimportant at the version installed is held at P4 with the reason and the
// rating recorded, KEV raise and all; at a version the rating does not cover it keeps its band.
func TestAFlawDebianRatesUnimportantIsHeldAtP4(t *testing.T) {
	p := DefaultPrioritizer(trixieOpenSSH())
	held := p("images", saga.ExposurePublic, saga.CriticalityCritical, opensshFinding("1:10.0p1-7+deb13u4"))
	if held.Band != "P4" || held.Cap != DebianUnimportantCap || held.DistroStatement == nil || held.Escalation == nil {
		t.Errorf("band %s, cap %q, rating %+v, escalation %+v; want P4 held with the rating and the KEV raise recorded",
			held.Band, held.Cap, held.DistroStatement, held.Escalation)
	}
	other := p("images", saga.ExposurePublic, saga.CriticalityCritical, opensshFinding("1:10.0p1-7+deb13u5"))
	if other.Band != "P1" || other.Cap != "" || other.DistroStatement != nil {
		t.Errorf("another version: band %s, cap %q, rating %+v; want P1, nothing held", other.Band, other.Cap, other.DistroStatement)
	}
}

// A finding already at P4 records the rating and no cap, since the cap lowered nothing.
func TestARatedFindingAlreadyAtP4RecordsNoCap(t *testing.T) {
	res := opensshFinding("1:10.0p1-7+deb13u4")
	res.Score, res.Level = 2.0, sarif.LevelNote
	src := exploit.NewFrom(exploit.Options{Debian: exploit.NewDebianTracker(time.Time{}, map[string]string{"13": "trixie"},
		map[string]map[string]map[string][]string{"trixie": {"openssh": {"CVE-2026-123158": {"1:10.0p1-7+deb13u4"}}}})})
	got := DefaultPrioritizer(src)("images", saga.ExposureInternal, saga.CriticalitySupporting, res)
	if got.Band != string(prioritization.P4) || got.Cap != "" || got.DistroStatement == nil {
		t.Errorf("band %s, cap %q, rating %+v; want P4, no cap, the rating", got.Band, got.Cap, got.DistroStatement)
	}
}
