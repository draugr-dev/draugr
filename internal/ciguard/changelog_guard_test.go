package ciguard

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// The changelog guard compares every released section with its own tag, whatever the file's size. A
// section passed over leaves the guard succeeding about notes nobody compared, and a file longer than
// a pipe holds is where a reader that stops early makes the writer fail.
func TestTheChangelogGuardReadsEverySectionOfALongChangelog(t *testing.T) {
	git, write, guard := changelogRepo(t)

	oldest := "## [0.1.0] - 2026-01-01\n\n### Fixed\n\n" + strings.Repeat("- An entry of the first release.\n", 40_000)
	newest := "## [0.2.0] - 2026-02-01\n\n### Fixed\n\n- An entry of the second release.\n\n"
	first := "## [0.0.1] - 2025-12-01\n\nTagged before this file existed.\n"
	oldest += "\n" + first
	git("init", "-q")
	git("commit", "-q", "--allow-empty", "-m", "zero")
	git("tag", "v0.0.1")
	write("# Changelog\n\n" + oldest)
	git("add", "CHANGELOG.md")
	git("commit", "-q", "-m", "one")
	git("tag", "v0.1.0")
	write("# Changelog\n\n" + newest + oldest)
	git("commit", "-q", "-a", "-m", "two")
	git("tag", "v0.2.0")

	if out, err := guard(); err != nil || !strings.Contains(out, "2 released section(s) unchanged") {
		t.Fatalf("an unchanged changelog: %v\n%s\nwant both sections compared", err, out)
	}

	later := strings.NewReplacer("second release.\n", "second release.\n- An entry added later.\n", "[0.1.0] - 2026-01-01\n", "[0.1.0] - 2026-01-01\n\nAdded later.\n")
	write("# Changelog\n\n" + later.Replace(newest+oldest))
	if out, err := guard(); err == nil || !strings.Contains(out, "the notes for 0.2.0 differ") || !strings.Contains(out, "the notes for 0.1.0 differ") {
		t.Errorf("an entry added to two released sections: %v\n%s\nwant the guard to fail and name both", err, out)
	}

	write("# Changelog\n\n" + newest + oldest)
	git("tag", "-f", "v0.2.0", "v0.1.0")
	if out, err := guard(); err == nil || !strings.Contains(out, "no section for 0.2.0") {
		t.Errorf("a tag without its section: %v\n%s\nwant the guard to fail and say it compared nothing", err, out)
	}
}

// A section listed as known to differ passes with the text it is listed with, and with no other: the
// list records one difference and is not leave to edit that version's notes.
func TestTheChangelogGuardHoldsAKnownDifferenceToItsText(t *testing.T) {
	git, write, guard := changelogRepo(t)
	changelog, err := os.ReadFile("../../CHANGELOG.md")
	if err != nil {
		t.Fatal(err)
	}
	_, section, found := strings.Cut(string(changelog), "\n## [0.69.0]")
	if !found {
		t.Fatal("CHANGELOG.md has no 0.69.0 section")
	}
	section, _, _ = strings.Cut(section, "\n## [")
	section = "## [0.69.0]" + section + "\n"
	const end = "## [0.0.1] - 2025-12-01\n"

	git("init", "-q")
	write("## [0.69.0] - 2026-01-01\n\n- What was released.\n\n" + end)
	git("add", "CHANGELOG.md")
	git("commit", "-q", "-m", "one")
	git("tag", "v0.69.0")

	write(section + end)
	if out, err := guard(); err != nil || !strings.Contains(out, "the notes for 0.69.0 differ from v0.69.0 as listed") {
		t.Errorf("the listed text: %v\n%s\nwant the guard to pass and name the difference", err, out)
	}
	write(section + "- An entry added later.\n" + end)
	if out, err := guard(); err == nil || !strings.Contains(out, "the notes for 0.69.0 differ") {
		t.Errorf("an entry added to a listed section: %v\n%s\nwant the guard to fail", err, out)
	}
}

// changelogRepo is an empty directory for a git repository, with functions to run git in it, to write
// its CHANGELOG.md and to run the guard there.
func changelogRepo(t *testing.T) (git func(...string), write func(string), guard func() (string, error)) {
	t.Helper()
	script, err := filepath.Abs("../../scripts/changelog-guard.sh")
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	git = func(args ...string) {
		t.Helper()
		cmd := exec.Command("git", args...) // #nosec G204 -- literal arguments from this test
		cmd.Dir = dir
		cmd.Env = append(os.Environ(), "GIT_CONFIG_GLOBAL=/dev/null", "GIT_CONFIG_SYSTEM=/dev/null",
			"GIT_AUTHOR_NAME=t", "GIT_AUTHOR_EMAIL=t@example.com", "GIT_COMMITTER_NAME=t", "GIT_COMMITTER_EMAIL=t@example.com")
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
	}
	write = func(changelog string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(dir, "CHANGELOG.md"), []byte(changelog), 0o600); err != nil { // #nosec G703 -- a fixed name in the test's own temporary directory
			t.Fatal(err)
		}
	}
	guard = func() (string, error) {
		cmd := exec.Command("bash", script) // #nosec G204 -- this repository's own script
		cmd.Dir = dir
		out, err := cmd.CombinedOutput()
		return string(out), err
	}
	return git, write, guard
}
