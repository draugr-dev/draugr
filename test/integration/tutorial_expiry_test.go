//go:build integration

package integration

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/draugr-dev/draugr/pkg/saga"
	"github.com/draugr-dev/draugr/pkg/sarif"
)

// tutorialExpiryEnv turns on TestTutorialExpiry, whose answer depends on the day it runs.
const tutorialExpiryEnv = "DRAUGR_TUTORIAL_EXPIRY"

// tutorialPage is the page whose output is quoted from a scan of draugr-demo at one commit.
const tutorialPage = "../../docs/getting-started/tutorial.md"

// tutorialNoticeDays is how long before an exclusion's date the check starts failing: time to renew
// it in draugr-demo and run the page again on the new commit.
const tutorialNoticeDays = 30

var tutorialCheckout = regexp.MustCompile(`(?m)^(?:\$ )?git checkout ([0-9a-f]{40})$`)

// tutorialCommit returns the one demo commit the page tells its reader to check out.
func tutorialCommit(page string) (string, error) {
	found := tutorialCheckout.FindAllStringSubmatch(page, -1)
	if len(found) != 1 {
		return "", fmt.Errorf("the page has %d `git checkout <commit>` lines, want 1", len(found))
	}
	return found[0][1], nil
}

// expiringWithin returns a line for each exclusion whose date is at most days away or already past,
// naming its rules, its date and the file it is in.
func expiringWithin(rules []saga.ExcludeRule, now time.Time, days int) []string {
	var out []string
	for _, r := range rules {
		// An exclusion still applies on its own date, so one dated exactly days away lapses in the
		// scan of the day after that.
		if !sarif.LapsedOn(r.Expires, now.UTC().AddDate(0, 0, days+1)) {
			continue
		}
		what := strings.Join(slices.Concat(r.Rules, r.Paths), ", ")
		out = append(out, fmt.Sprintf("%s expires on %s (%s)", what, r.Expires, filepath.Base(r.Source)))
	}
	return out
}

// TestTutorialExpiry fails while an exclusion at the demo commit the tutorial pins is within
// tutorialNoticeDays of its date.
//
// The page quotes a scan of that commit. An exclusion stops applying the day after its date, and
// from then on a reader sees findings the page does not show, while the page, the commit and the
// release it installs are all unchanged, so a check of any of those still passes.
func TestTutorialExpiry(t *testing.T) {
	if os.Getenv(tutorialExpiryEnv) == "" {
		t.Skipf("set %s=1 to fetch draugr-demo at the tutorial's commit and read its exclusions' dates", tutorialExpiryEnv)
	}
	page, err := os.ReadFile(tutorialPage)
	if err != nil {
		t.Fatal(err)
	}
	commit, err := tutorialCommit(string(page))
	if err != nil {
		t.Fatalf("%s: %v", tutorialPage, err)
	}

	demo := t.TempDir()
	gitIn(t, demo, "init", "--quiet")
	gitIn(t, demo, "fetch", "--quiet", "--depth", "1", "https://github.com/draugr-dev/draugr-demo", commit)
	gitIn(t, demo, "checkout", "--quiet", "FETCH_HEAD")

	model, err := saga.LoadFile(filepath.Join(demo, "draugr.saga.yaml"))
	if err != nil {
		t.Fatalf("draugr-demo at %s: %v", commit, err)
	}
	for _, r := range model.Config.Exclude {
		t.Logf("%s: expires %q", strings.Join(slices.Concat(r.Rules, r.Paths), ", "), r.Expires)
	}
	if soon := expiringWithin(model.Config.Exclude, time.Now(), tutorialNoticeDays); len(soon) > 0 {
		t.Errorf("docs/getting-started/tutorial.md checks out draugr-demo %s, where these exclusions expire "+
			"within %d days:\n  %s\nThe day after, its readers see findings the page does not show. Renew them in "+
			"draugr-demo, then run the page again on the new commit and pin it in tutorial.md and tutorial.tape.",
			commit[:8], tutorialNoticeDays, strings.Join(soon, "\n  "))
	}
}

// TestTutorialExpiryReadsThePage holds the check to the page as it is written today, on every pull
// request: a page whose checkout line changed shape would otherwise fail only on the nightly run.
func TestTutorialExpiryReadsThePage(t *testing.T) {
	page, err := os.ReadFile(tutorialPage)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tutorialCommit(string(page)); err != nil {
		t.Errorf("%s: %v", tutorialPage, err)
	}

	line := "git checkout " + strings.Repeat("a", 40) + "\n"
	for name, text := range map[string]string{"none": "git checkout main\n", "two": line + line} {
		if got, err := tutorialCommit(text); err == nil {
			t.Errorf("%s: read %q from a page that does not name one commit", name, got)
		}
	}
}

func TestExpiringWithin(t *testing.T) {
	now := time.Date(2027, 1, 30, 6, 23, 0, 0, time.UTC)
	for _, tc := range []struct {
		name, expires string
		want          bool
	}{
		{"no date", "", false},
		{"31 days away", "2027-03-02", false},
		{"30 days away", "2027-03-01", true},
		{"today", "2027-01-30", true},
		{"past", "2027-01-01", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rule := saga.ExcludeRule{Rules: []string{"KSV-0110"}, Paths: []string{"deploy/pod.yaml"},
				Expires: tc.expires, Source: ".draugr/exclusions/ksv.saga-fragment.yaml"}
			got := expiringWithin([]saga.ExcludeRule{rule}, now, 30)
			if (len(got) == 1) != tc.want {
				t.Fatalf("got %q, want reported=%v", got, tc.want)
			}
			if want := "KSV-0110, deploy/pod.yaml expires on " + tc.expires + " (ksv.saga-fragment.yaml)"; tc.want && got[0] != want {
				t.Errorf("got %q, want %q", got[0], want)
			}
		})
	}
}
