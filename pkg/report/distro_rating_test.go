package report

import (
	"testing"

	"github.com/draugr-dev/draugr/pkg/sarif"
)

func TestADistributionsLowerRatingIsSaidBesideTheScore(t *testing.T) {
	rated := finding{score: 7.5, hasScore: true, distroRating: &sarif.DistroRating{
		Distro: "Debian", Severity: sarif.SeverityLow, ScoreSource: "Red Hat", Score: 9.8, URL: "https://example.com/CVE-1",
	}}
	unrated := finding{score: 9.8, hasScore: true}
	if got, want := distroRatingNote(rated), "Debian marks this flaw unimportant or low; Red Hat scores it 9.8"; got != want {
		t.Errorf("note = %q, want %q", got, want)
	}
	if got := distroRatingNote(unrated); got != "" {
		t.Errorf("note without a rating = %q", got)
	}
	if html := toHTMLFinding(rated); html.Distro != distroRatingNote(rated) || html.DistroURL != rated.distroRating.URL {
		t.Errorf("html = %q, %q", html.Distro, html.DistroURL)
	}
	if html := toHTMLFinding(unrated); html.Distro != "" || html.DistroURL != "" {
		t.Errorf("html without a rating = %q, %q", html.Distro, html.DistroURL)
	}
	for want, findings := range map[string][]finding{
		"": {unrated, unrated},
		"Debian marks this flaw unimportant or low; Red Hat scores it 9.8": {rated},
		"Debian rates both flaws lower than their CVSS scores":             {rated, rated},
		"Debian rates all 3 flaws lower than their CVSS scores":            {rated, rated, rated},
		"Debian rates 1 of 2 flaws lower than their CVSS scores":           {unrated, rated},
	} {
		if got := distroRatingSummary(findings); got != want {
			t.Errorf("summary = %q, want %q", got, want)
		}
	}
}

func TestOnlyAnActionWithNoFixCarriesTheDistributionsRating(t *testing.T) {
	at := func(fixed string) sarif.Result {
		return sarif.Result{
			RuleID: "CVE-1", Tool: "trivy", Control: "images", Priority: "P1", Message: "m", Image: "debian:13",
			OperatingSystem: "debian 13.4", Score: 9.8, HasScore: true,
			Package:      &sarif.Package{Name: "openssh-client", Version: "1", FixedVersion: fixed},
			DistroRating: &sarif.DistroRating{Distro: "Debian", Severity: sarif.SeverityLow, ScoreSource: "Red Hat", Score: 9.8},
		}
	}
	for fixed, want := range map[string]string{"": "Debian marks this flaw unimportant or low; Red Hat scores it 9.8", "2": ""} {
		actions, _ := groupActions([]finding{findingOf("images", sarif.Report{}, at(fixed))}, nil)
		if len(actions) != 1 || actions[0].summary != want {
			t.Errorf("fixed in %q: %+v, want one action with summary %q", fixed, actions, want)
		}
	}
}

// Trivy's "low" stands for two of Debian's words. Its "medium", and every other distribution's rating,
// is the word on the distribution's own page.
func TestOnlyDebiansLowIsGivenAsTwoWords(t *testing.T) {
	for want, r := range map[string]sarif.DistroRating{
		"Debian marks this flaw unimportant or low": {Distro: "Debian", Severity: sarif.SeverityLow},
		"Debian rates this flaw medium":             {Distro: "Debian", Severity: sarif.SeverityMedium},
		"Ubuntu rates this flaw low":                {Distro: "Ubuntu", Severity: sarif.SeverityLow},
	} {
		if got := distroRatingNote(finding{distroRating: &r}); got != want {
			t.Errorf("note = %q, want %q", got, want)
		}
	}
}

// Debian's tracker gives the word and the release, so they replace the two words Trivy's "low" can
// stand for, with the tracker's page. Ubuntu's rating is its own, and the tracker says nothing of it.
func TestDebiansOwnWordReplacesTheScannersTranslation(t *testing.T) {
	stated := &sarif.DistroStatement{Distro: "debian", Release: "trixie", Urgency: "unimportant", URL: "https://tracker.example/CVE-1"}
	rated := &sarif.DistroRating{Distro: "Debian", Severity: sarif.SeverityLow, ScoreSource: "NVD", Score: 9.8, URL: "https://scanner.example/CVE-1"}
	for _, c := range []struct {
		name, note, url string
		f               finding
	}{
		{"both", "Debian rates it unimportant for trixie; NVD scores it 9.8", stated.URL, finding{distroRating: rated, distroStatement: stated}},
		{"the tracker alone", "Debian rates it unimportant for trixie", stated.URL, finding{distroStatement: stated}},
		{"the scanner alone", "Debian marks this flaw unimportant or low; NVD scores it 9.8", rated.URL, finding{distroRating: rated}},
		{"Ubuntu", "Ubuntu rates this flaw low", "", finding{distroRating: &sarif.DistroRating{Distro: "Ubuntu", Severity: sarif.SeverityLow}}},
	} {
		if got := distroRatingNote(c.f); got != c.note {
			t.Errorf("%s: note %q, want %q", c.name, got, c.note)
		}
		if got := toHTMLFinding(c.f); got.Distro != c.note || got.DistroURL != c.url {
			t.Errorf("%s: the HTML report says %q and links %q, want %q and %q", c.name, got.Distro, got.DistroURL, c.note, c.url)
		}
	}
}
