package git

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/draugr-dev/draugr/pkg/saga"
)

const descriptorFile = "draugr.saga.yaml"

// historyAt is the recorded history of the exclusion starting at line of the repository's descriptor.
func historyAt(t *testing.T, dir, rel string, line int) saga.LineHistory {
	t.Helper()
	rules := []saga.ExcludeRule{{File: filepath.Join(dir, rel), Line: line}}
	RecordExclusionHistory(context.Background(), rules)
	if rules[0].History == nil {
		t.Fatal("no history recorded")
	}
	return *rules[0].History
}

func excluding(entries ...string) string {
	return "config:\n  exclude:\n" + strings.Join(entries, "")
}

const (
	entryA       = "    - rules: [a]\n      reason: first\n"
	entryAExpiry = entryA + "      expires: 2027-02-01\n"
	entryB       = "    - rules: [b]\n      reason: second\n"
)

// Any edit to an entry names the commit that made it, whichever line it is on. A deleted line is
// the one no reading of the lines that remain can see.
func TestExclusionHistoryNamesTheLastCommitToChangeTheEntry(t *testing.T) {
	for name, after := range map[string]string{
		"expiry extended": entryA + "      expires: 2029-12-31\n",
		"expiry deleted":  entryA,
		"reason reworded": "    - rules: [a]\n      reason: reworded\n      expires: 2027-02-01\n",
		"rule added":      "    - rules: [a, c]\n      reason: first\n      expires: 2027-02-01\n",
		"path added":      entryAExpiry + "      paths: [x/]\n",
	} {
		t.Run(name, func(t *testing.T) {
			r := newHistoryRepo(t)
			first := r.commit(descriptorFile, excluding(entryAExpiry, entryB), "Ada Lovelace", "2026-10-01T12:00:00Z")
			second := r.commit(descriptorFile, excluding(after, entryB), "Grace Hopper", "2026-11-01T12:00:00+02:00")

			want := saga.LineHistory{Path: descriptorFile, Commit: second, Author: "Grace Hopper", Date: "2026-11-01T12:00:00+02:00"}
			if h := historyAt(t, r.dir, descriptorFile, 3); h != want {
				t.Errorf("edited entry = %+v, want %+v", h, want)
			}
			if h := historyAt(t, r.dir, descriptorFile, 3+strings.Count(after, "\n")); h.Commit != first {
				t.Errorf("the entry after it = %+v, want %s", h, first)
			}
		})
	}
}

// A commit that changes where or how an entry is written, and not what it says, is not the one
// that accepted anything.
func TestExclusionHistoryPassesOverACommitThatSaysNothingNew(t *testing.T) {
	r := newHistoryRepo(t)
	first := r.commit(descriptorFile, excluding(entryAExpiry), "Ada Lovelace", "2026-10-01T12:00:00Z")
	r.commit(descriptorFile, excluding(entryB, entryAExpiry), "Grace Hopper", "2026-11-01T12:00:00Z")
	r.commit(descriptorFile, excluding(entryB, "    # reviewed\n    - reason: \"first\"\n      expires: 2027-02-01\n      rules:\n        - a\n"),
		"Linus Example", "2026-12-01T12:00:00Z")
	if h := historyAt(t, r.dir, descriptorFile, 6); h.Commit != first {
		t.Errorf("got %+v, want %s", h, first)
	}
}

func TestExclusionHistoryNamesTheCommitThatPutAnEntryBack(t *testing.T) {
	r := newHistoryRepo(t)
	r.commit(descriptorFile, excluding(entryA, entryB), "Ada Lovelace", "2026-10-01T12:00:00Z")
	r.commit(descriptorFile, excluding(entryB), "Ada Lovelace", "2026-10-02T12:00:00Z")
	back := r.commit(descriptorFile, excluding(entryA, entryB), "Grace Hopper", "2026-11-01T12:00:00Z")
	if h := historyAt(t, r.dir, descriptorFile, 3); h.Commit != back {
		t.Errorf("got %+v, want %s", h, back)
	}
}

// The commit on the branch is named, not the merge that brought it in.
func TestExclusionHistoryFollowsAMergeToTheBranch(t *testing.T) {
	r := newHistoryRepo(t)
	r.commit(descriptorFile, excluding(entryAExpiry, entryB), "Ada Lovelace", "2026-10-01T12:00:00Z")
	r.git("", "", "checkout", "-q", "-b", "topic")
	onBranch := r.commit(descriptorFile, excluding(entryA, entryB), "Grace Hopper", "2026-11-01T12:00:00Z")
	r.git("", "", "checkout", "-q", "main")
	r.commit(descriptorFile, excluding(entryAExpiry, entryB)+"release:\n  version: \"2\"\n", "Ada Lovelace", "2026-11-02T12:00:00Z")
	r.git("Linus Example", "2026-11-03T12:00:00Z", "merge", "-q", "--no-ff", "-m", "merge", "topic")
	if h := historyAt(t, r.dir, descriptorFile, 3); h.Commit != onBranch {
		t.Errorf("got %+v, want %s", h, onBranch)
	}
}

func TestExclusionHistoryFollowsARename(t *testing.T) {
	r := newHistoryRepo(t)
	first := r.commit("old name.yaml", excluding(entryAExpiry, entryB), "Ada Lovelace", "2026-10-01T12:00:00Z")
	r.git("", "", "mv", "old name.yaml", descriptorFile)
	r.git("Grace Hopper", "2026-11-01T12:00:00Z", "commit", "-q", "-m", "rename")
	if h := historyAt(t, r.dir, descriptorFile, 3); h.Commit != first || h.Path != descriptorFile {
		t.Errorf("got %+v, want %s", h, first)
	}

	r.git("", "", "mv", descriptorFile, "third.yaml")
	edited := r.commit("third.yaml", excluding(entryA, entryB), "Linus Example", "2026-12-01T12:00:00Z")
	if h := historyAt(t, r.dir, "third.yaml", 3); h.Commit != edited {
		t.Errorf("an edit made with the rename = %+v, want %s", h, edited)
	}
}

// More commits than one git command reads.
func TestExclusionHistoryReadsALongHistory(t *testing.T) {
	r := newHistoryRepo(t)
	first := r.commit(descriptorFile, excluding(entryA), "Ada Lovelace", "2026-10-01T12:00:00Z")
	for i := range versionBatch + 3 {
		r.commit(descriptorFile, excluding(entryA)+fmt.Sprintf("release:\n  version: \"%d\"\n", i), "Grace Hopper", "2026-11-01T12:00:00Z")
	}
	if h := historyAt(t, r.dir, descriptorFile, 3); h.Commit != first {
		t.Errorf("got %+v, want %s", h, first)
	}
}

func TestExclusionHistorySaysWhyThereIsNone(t *testing.T) {
	r := newHistoryRepo(t)
	r.write(descriptorFile, excluding(entryAExpiry))
	check := func(what, dir, rel string, line int, want string) {
		t.Helper()
		if h := historyAt(t, dir, rel, line); h.Unavailable != want || h.Commit != "" {
			t.Errorf("%s = %+v, want %q", what, h, want)
		}
	}
	check("no commit yet", r.dir, descriptorFile, 3, HistoryFileUncommitted)
	r.commit(descriptorFile, excluding(entryAExpiry), "Ada Lovelace", "2026-10-01T12:00:00Z")
	r.write("other.yaml", excluding(entryA))
	check("untracked file", r.dir, "other.yaml", 3, HistoryFileUncommitted)
	check("no entry there", r.dir, descriptorFile, 4, "no exclusion starts at the line")
	check("no such file", r.dir, "gone.yaml", 3, "the file could not be read")

	r.write(descriptorFile, excluding(entryA))
	check("an expiry deleted and not committed", r.dir, descriptorFile, 3, HistoryLineUncommitted)

	r.git("", "", "rm", "-q", "--cached", descriptorFile)
	r.git("Ada Lovelace", "2026-10-02T12:00:00Z", "commit", "-q", "-m", "remove")
	check("a file the last commit removed", r.dir, descriptorFile, 3, HistoryFileUncommitted)

	outside := t.TempDir()
	if err := os.WriteFile(filepath.Join(outside, descriptorFile), []byte(excluding(entryA)), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("GIT_CEILING_DIRECTORIES", filepath.Dir(outside))
	check("outside a repository", outside, descriptorFile, 3, HistoryNoRepository)
	t.Setenv("PATH", t.TempDir())
	check("without git", r.dir, descriptorFile, 3, HistoryNoGit)
}

func cloneHistory(t *testing.T, src string, args ...string) string {
	t.Helper()
	clone := filepath.Join(t.TempDir(), "clone")
	argv := append(append([]string{"clone", "-q"}, args...), "file://"+src, clone)
	// #nosec G204 -- fixed argv against directories this test made
	if out, err := exec.Command("git", argv...).CombinedOutput(); err != nil {
		t.Fatalf("clone: %v\n%s", err, out)
	}
	return clone
}

// The boundary of a shallow clone holds every older change, so its author is not named, while a
// change made inside the clone is.
func TestExclusionHistoryRefusesAShallowBoundary(t *testing.T) {
	src := newHistoryRepo(t)
	src.commit(descriptorFile, excluding(entryAExpiry, entryB), "Ada Lovelace", "2026-10-01T12:00:00Z")
	src.commit("README.md", "readme\n", "Ada Lovelace", "2026-10-02T12:00:00Z")
	edited := src.commit(descriptorFile, excluding(entryA, entryB), "Grace Hopper", "2026-11-01T12:00:00Z")
	clone := cloneHistory(t, src.dir, "--depth", "2")
	if h := historyAt(t, clone, descriptorFile, 3); h.Commit != edited {
		t.Errorf("edited inside the clone = %+v, want %s", h, edited)
	}
	if h := historyAt(t, clone, descriptorFile, 5); h.Unavailable != HistoryShallow {
		t.Errorf("older than the clone = %+v, want %q", h, HistoryShallow)
	}
}

// A partial clone lacks earlier versions, and reading the history fetches none of them.
func TestExclusionHistorySaysWhenAPartialCloneLacksAVersion(t *testing.T) {
	src := newHistoryRepo(t)
	src.git("", "", "config", "uploadpack.allowFilter", "true")
	src.commit(descriptorFile, excluding(entryAExpiry), "Ada Lovelace", "2026-10-01T12:00:00Z")
	src.commit(descriptorFile, excluding(entryA), "Grace Hopper", "2026-11-01T12:00:00Z")
	clone := cloneHistory(t, src.dir, "--filter=blob:none")
	h := historyAt(t, clone, descriptorFile, 3)
	if h.Commit != "" || !strings.Contains(h.Unavailable, "does not hold an earlier version") {
		t.Errorf("got %+v, want a reason and no commit", h)
	}
}

func TestExclusionHistoryReadsTheFileASymlinkNames(t *testing.T) {
	r := newHistoryRepo(t)
	first := r.commit("policy/real.yaml", excluding(entryA), "Ada Lovelace", "2026-10-01T12:00:00Z")
	if err := os.Symlink(filepath.Join("policy", "real.yaml"), filepath.Join(r.dir, descriptorFile)); err != nil {
		t.Skip(err)
	}
	if h := historyAt(t, r.dir, descriptorFile, 3); h.Commit != first || h.Path != "policy/real.yaml" {
		t.Errorf("got %+v, want %s in policy/real.yaml", h, first)
	}
}

// An expiry kept in an anchor is part of what the entry says.
func TestExclusionEntriesFollowAliases(t *testing.T) {
	with := func(date string) string {
		return exclusionEntries([]byte("x-until: &until " + date + "\n" + excluding(entryA+"      expires: *until\n")))[4]
	}
	if with("2027-02-01") == "" || with("2027-02-01") == with("2029-12-31") {
		t.Error("an entry reads the same whatever its anchor says")
	}
}

// An earlier version is whatever somebody committed, so none can hang or crash a scan.
func TestExclusionEntriesSurviveAHostileVersion(t *testing.T) {
	var bomb strings.Builder
	bomb.WriteString("a0: &a0 [x, x, x, x, x, x, x, x, x, x]\n")
	for i := 1; i < 12; i++ {
		fmt.Fprintf(&bomb, "a%d: &a%d [%s]\n", i, i, strings.TrimSuffix(strings.Repeat(fmt.Sprintf("*a%d, ", i-1), 10), ", "))
	}
	for name, content := range map[string]string{
		"holds itself":     "config:\n  exclude:\n    - &a\n      rules: [x, *a]\n",
		"nested aliases":   bomb.String() + "config:\n  exclude:\n    - rules: *a11\n",
		"not YAML":         "exclude: [",
		"empty":            "# exclude\n",
		"excludes nothing": "config:\n  exclude: none\n",
		"no mapping":       "- exclude\n",
	} {
		if got := exclusionEntries([]byte(content)); len(got) != 0 {
			t.Errorf("%s: got %d entries", name, len(got))
		}
	}
}
