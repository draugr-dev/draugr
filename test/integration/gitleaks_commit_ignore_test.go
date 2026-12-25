//go:build integration

package integration

import (
	"context"
	"os/exec"
	"strings"
	"testing"

	"github.com/draugr-dev/draugr/internal/scanners"
	"github.com/draugr-dev/draugr/pkg/plugin"
	"github.com/draugr-dev/draugr/pkg/sarif"
)

// A .gitleaksignore entry a history scan writes names the commit that added the line. Gitleaks
// matches it only in a scan of history, and Draugr's tree pass sets the tree finding aside where
// the checkout holds the history and git blame shows the line last changed in that commit: with
// `history: true`, and with a revision named, both of which clone the whole history, and in the
// default shallow clone of a repository on this machine, which is deepened from it first. A source
// that is itself shallow has no history to give, so the finding stays reported and the run says why.
func TestAnEntryNamingACommitSetsTheTreeFindingAsideWhereTheHistoryIsThere(t *testing.T) {
	requireTool(t, "gitleaks", "the entry is matched against Gitleaks's own findings")
	requireTool(t, "git", "the scan clones the repository and blames the line")
	t.Setenv("HOME", t.TempDir())

	dir := newRepo(t, map[string]string{"id_rsa": fakePrivateKey, "README.md": "fixture\n"})
	head := func() string {
		t.Helper()
		// #nosec G204 -- a fixed binary and literal arguments; dir is this test's own temporary directory.
		out, err := exec.Command("git", "-C", dir, "rev-parse", "HEAD").Output()
		if err != nil {
			t.Fatal(err)
		}
		return strings.TrimSpace(string(out))
	}
	// The fingerprint `gitleaks git` prints for the commit that added the key.
	entry := head() + ":id_rsa:private-key:1"
	commitFile(t, dir, ".gitleaksignore", entry+"\n")
	revision := head()

	scan := func(t *testing.T, target plugin.RepositoryTarget, cfg plugin.Config) sarif.Report {
		t.Helper()
		report, err := scanners.NewGitleaks().Scan(context.Background(), target, cfg)
		if err != nil {
			t.Fatal(err)
		}
		return report
	}
	note := func(report sarif.Report) string {
		for _, in := range report.Inputs {
			if in.Path == ".gitleaksignore" {
				return in.Unread
			}
		}
		return ""
	}

	t.Run("a shallow source", func(t *testing.T) {
		// The source holds the tip alone, so the clone of it has no history to fetch.
		shallow := t.TempDir()
		gitIn(t, shallow, "clone", "--quiet", "--no-local", "--depth", "1", dir, ".")
		report := scan(t, plugin.RepositoryTarget{URL: shallow}, plugin.Config{})
		if got := strings.Join(ruleAndPath(report), "\n"); got != "private-key id_rsa" {
			t.Errorf("reported\n%s\nwant private-key id_rsa", got)
		}
		if n := note(report); !strings.Contains(n, "no history") {
			t.Errorf("the run says %q about .gitleaksignore, want that the clone has no history to match the entry in", n)
		}
	})

	for name, c := range map[string]struct {
		target plugin.RepositoryTarget
		cfg    plugin.Config
	}{
		"shallow clone":    {plugin.RepositoryTarget{URL: dir}, plugin.Config{}},
		"history: true":    {plugin.RepositoryTarget{URL: dir}, plugin.Config{"history": true}},
		"a revision named": {plugin.RepositoryTarget{URL: dir, Revision: revision}, plugin.Config{}},
	} {
		t.Run(name, func(t *testing.T) {
			report := scan(t, c.target, c.cfg)
			if got := ruleAndPath(report); len(got) != 0 {
				t.Errorf("reported %v, want the reviewed key set aside", got)
			}
			var tree *sarif.Suppression
			for _, r := range report.Results {
				if !r.Historical {
					tree = r.Suppression
				}
			}
			if tree == nil || tree.Origin != sarif.OriginScanner || !strings.Contains(tree.Justification, entry) {
				t.Errorf("the tree finding's suppression %+v, want the scanner's own, quoting %s", tree, entry)
			}
			if n := note(report); n != "" {
				t.Errorf("the run says %q about an entry that applied", n)
			}
		})
	}
}
