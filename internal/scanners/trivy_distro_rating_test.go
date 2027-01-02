package scanners

import (
	"fmt"
	"testing"

	"github.com/draugr-dev/draugr/pkg/plugin"
	"github.com/draugr-dev/draugr/pkg/sarif"
)

// distroRatedImage is an image scan with one flaw in one package, in the fields Trivy 0.76.1 writes
// for Debian 13's openssh-client, the class, severity and its source being the parts under test.
func distroRatedImage(class, severity, source, cvss string) []byte {
	return fmt.Appendf(nil, `{"Metadata":{"OS":{"Family":"debian","Name":"13.4"}},"Results":[{
  "Target":"debian:13 (debian 13.4)","Class":%q,"Type":"debian","Vulnerabilities":[{
    "VulnerabilityID":"CVE-2026-123158","PkgName":"openssh-client","InstalledVersion":"1:10.0p1-7+deb13u4",
    "Status":"affected","SeveritySource":%q,"Severity":%q,
    "VendorSeverity":{"debian":1,"photon":3,"redhat":4},"CVSS":%s}]}]}`, class, source, severity, cvss)
}

func TestALowerDistributionRatingIsShownAndNeverRanks(t *testing.T) {
	const scores = `{"redhat":{"V3Score":9.8},"nvd":{"V3Score":7.1}}`
	rating := &sarif.DistroRating{
		Distro: "Debian", Severity: sarif.SeverityLow, ScoreSource: "Red Hat", Score: 9.8,
		URL: "https://security-tracker.debian.org/tracker/CVE-2026-123158",
	}
	for _, c := range []struct {
		name                          string
		class, severity, source, cvss string
		want                          *sarif.DistroRating
	}{
		{"rated lower than the score", "os-pkgs", "LOW", "debian", scores, rating},
		{"a score several published", "os-pkgs", "LOW", "debian", `{"julia":{"V3Score":9.8},"nvd":{"V3Score":9.8}}`, &sarif.DistroRating{
			Distro: rating.Distro, Severity: rating.Severity, ScoreSource: "NVD", Score: 9.8, URL: rating.URL,
		}},
		{"rated as the score is", "os-pkgs", "CRITICAL", "debian", scores, nil},
		{"rated by no distribution", "os-pkgs", "LOW", "nvd", scores, nil},
		{"not rated yet", "os-pkgs", "UNKNOWN", "debian", scores, nil},
		{"no score to outrank it", "os-pkgs", "LOW", "debian", `{}`, nil},
		{"a language package", "lang-pkgs", "LOW", "debian", scores, nil},
	} {
		t.Run(c.name, func(t *testing.T) {
			rep, err := parseTrivyImage(distroRatedImage(c.class, c.severity, c.source, c.cvss), plugin.ImageTarget{Ref: "debian:13"}, nil)
			if err != nil || len(rep.Results) != 1 {
				t.Fatalf("%v, %d results", err, len(rep.Results))
			}
			got := rep.Results[0]
			if (got.DistroRating == nil) != (c.want == nil) || (c.want != nil && *got.DistroRating != *c.want) {
				t.Errorf("DistroRating = %+v, want %+v", got.DistroRating, c.want)
			}
			// The severity it ranks at is what it is with no rating at all.
			without := got
			without.DistroRating = nil
			if a, b := got.RankedSeverity(), without.RankedSeverity(); a != b {
				t.Errorf("ranked at %s with the rating and %s without", a, b)
			}
			if c.want != nil && got.RankedSeverity() != sarif.SeverityCritical {
				t.Errorf("ranked at %s, want critical, from the score", got.RankedSeverity())
			}
			file, err := rep.MarshalSARIF()
			if err != nil {
				t.Fatal(err)
			}
			back, err := sarif.FromSARIF(file)
			if err != nil {
				t.Fatal(err)
			}
			if r := back.Results[0].DistroRating; (r == nil) != (c.want == nil) || (c.want != nil && *r != *c.want) {
				t.Errorf("read back from the file: %+v, want %+v", r, c.want)
			}
		})
	}
}
