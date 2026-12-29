package engine

import (
	"testing"

	"github.com/draugr-dev/draugr/pkg/sarif"
)

func TestTheCopyCountedCarriesTheDistributionsRating(t *testing.T) {
	rating := &sarif.DistroRating{Distro: "Debian", Severity: sarif.SeverityLow, ScoreSource: "NVD", Score: 9.8}
	pkg := &sarif.Package{Name: "libc6", Version: "2.41", PURL: "pkg:deb/debian/libc6@2.41"}
	results := []sarif.Result{
		{Tool: "grype", RuleID: "CVE-1", Image: "debian:13", Package: pkg, Score: 9.9, HasScore: true},
		{Tool: "trivy", RuleID: "CVE-1", Image: "debian:13", Package: pkg, Score: 9.8, HasScore: true, DistroRating: rating},
	}
	correlate(results, []int{0, 1}, 0)
	if results[0].DistroRating != rating {
		t.Errorf("Grype's copy is counted and has rating %+v, want Trivy's", results[0].DistroRating)
	}
	own := &sarif.DistroRating{Distro: "Ubuntu", Severity: sarif.SeverityLow}
	results[0].DistroRating = own
	correlate(results, []int{0, 1}, 0)
	if results[0].DistroRating != own {
		t.Errorf("a copy with a rating of its own took another: %+v", results[0].DistroRating)
	}
}
