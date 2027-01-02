package scanners

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/draugr-dev/draugr/internal/git"
	"github.com/draugr-dev/draugr/pkg/plugin"
	"github.com/draugr-dev/draugr/pkg/saga"
	"github.com/draugr-dev/draugr/pkg/sarif"
)

// fullCommit is a commit id of the full length, for tests that answer blame themselves.
const fullCommit = "0123456789abcdef0123456789abcdef01234567"

// withLineHistories answers every blame with h for the rest of the test.
func withLineHistories(t *testing.T, h saga.LineHistory) {
	t.Helper()
	was := gitleaksLineHistories
	gitleaksLineHistories = func(_ context.Context, _ string, lines []int) map[int]saga.LineHistory {
		out := map[int]saga.LineHistory{}
		for _, l := range lines {
			out[l] = h
		}
		return out
	}
	t.Cleanup(func() { gitleaksLineHistories = was })
}

// keyedCheckout is a directory holding a .git and a .gitleaksignore of the given lines.
func keyedCheckout(t *testing.T, ignore string) string {
	t.Helper()
	dir := t.TempDir()
	if err := os.Mkdir(filepath.Join(dir, ".git"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, ".gitleaksignore"), []byte(ignore), 0o600); err != nil {
		t.Fatal(err)
	}
	return dir
}

// The file is read as Gitleaks reads it: comments, blank lines and entries for the tree are
// skipped, a path's backslashes become slashes, an entry written twice is one, and an entry whose
// commit or line Gitleaks could never match as written is left out.
func TestEntriesNamingACommitAreReadAsGitleaksReadsThem(t *testing.T) {
	dir := keyedCheckout(t, strings.Join([]string{
		"# reviewed 2026-01-01",
		"",
		"app.env:generic-api-key:2",
		"  " + fullCommit + `:config\app.env:generic-api-key:2  `,
		fullCommit + ":config/app.env:generic-api-key:2",
		"abc1234:app.env:generic-api-key:3",
		strings.ToUpper(fullCommit) + ":app.env:generic-api-key:4",
		fullCommit + ":app.env:generic-api-key:05",
		fullCommit + ":app.env:generic-api-key:x",
		"C:/repo/app.env:generic-api-key:6",
	}, "\n"))
	got, err := gitleaksCommitEntries(dir)
	if err != nil {
		t.Fatal(err)
	}
	want := map[gitleaksLineKey][]gitleaksCommitEntry{
		{"config/app.env", "generic-api-key", 2}: {
			{fullCommit + `:config\app.env:generic-api-key:2`, fullCommit},
			{fullCommit + ":config/app.env:generic-api-key:2", fullCommit},
		},
		{"app.env", "generic-api-key", 3}: {{"abc1234:app.env:generic-api-key:3", "abc1234"}},
	}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Errorf("entries %v, want %v", got, want)
	}
}

// What the run says names how many entries set nothing aside, each reason in its own words, and the
// form an entry takes to match a scan of the tree.
func TestTheRunSaysWhyEntriesNamingACommitSetNothingAside(t *testing.T) {
	for _, c := range []struct {
		missed map[string]gitleaksMissed
		want   string
	}{
		{map[string]gitleaksMissed{"a": gitleaksNoHistory},
			"1 entry names a commit and sets nothing aside: the checkout holds no history to match it in · " +
				"add it again without its commit, <file>:<rule>:<line>, to match a tree scan"},
		{map[string]gitleaksMissed{"a": gitleaksChanged, "b": gitleaksChanged},
			"2 entries name a commit and set nothing aside: their lines have changed since that commit · " +
				"add each of these again without its commit, <file>:<rule>:<line>, to match a tree scan"},
		{map[string]gitleaksMissed{"a": gitleaksAbbreviated, "b": gitleaksHistoryUnread, "c": gitleaksHistoryUnread},
			"3 entries name a commit and set nothing aside: 2 whose line's history git could not read and " +
				"1 with an abbreviated commit · add each of these again without its commit, <file>:<rule>:<line>, " +
				"to match a tree scan"},
	} {
		if got := gitleaksMissedReason(c.missed); got != c.want {
			t.Errorf("%v:\n got %s\nwant %s", c.missed, got, c.want)
		}
	}
}

// A blame that fails leaves the finding reported, and the run says git could not read the line's
// history. A shallow clone's boundary, and a line or file not committed, are told apart from it.
func TestABlameThatFailsLeavesTheFindingReported(t *testing.T) {
	withLineHistories(t, saga.LineHistory{Unavailable: "git blame failed: bad object"})
	dir := keyedCheckout(t, fullCommit+":app.env:generic-api-key:2\n")
	rep, _ := scanKeyed(t, dir, leak{"generic-api-key", "app.env", 2, "aaaaaaaaaaaaaaaaaaaaaaaa"})
	if sup := suppressionsByLine(t, rep)[2]; sup != nil {
		t.Errorf("set aside on a blame that failed: %+v", sup)
	}
	if note := ignoreNote(rep); !strings.Contains(note, "git could not read the line's history") {
		t.Errorf("the run says %q, want that git could not read the history", note)
	}
	for reason, want := range map[string]gitleaksMissed{
		git.HistoryShallow:                  gitleaksNoHistory,
		git.HistoryNoRepository:             gitleaksNoHistory,
		git.HistoryNoGit:                    gitleaksNoHistory,
		git.HistoryLineUncommitted:          gitleaksChanged,
		git.HistoryFileUncommitted:          gitleaksChanged,
		"git blame did not report the line": gitleaksHistoryUnread,
	} {
		if got := gitleaksUnavailable(reason); got != want {
			t.Errorf("%q: %d, want %d", reason, got, want)
		}
	}
}

// Of several entries at one line, the one whose commit last changed it sets the finding aside, and
// the others are not counted: the finding they were written for did not come back. A result
// already set aside, by an allow comment or an entry for the tree, is left as it was.
func TestOneMatchingEntryOfSeveralSetsTheFindingAside(t *testing.T) {
	withLineHistories(t, saga.LineHistory{Commit: fullCommit})
	other := strings.Repeat("f", 40)
	dir := keyedCheckout(t, other+":app.env:generic-api-key:2\n"+fullCommit+":app.env:generic-api-key:2\n"+
		fullCommit+":app.env:generic-api-key:3\n")
	report := `{"runs":[{"results":[` +
		`{"ruleId":"generic-api-key","message":{"text":"<a> & b"},"locations":[{"physicalLocation":{"artifactLocation":{"uri":"./app.env"},"region":{"startLine":2}}}]},` +
		`{"ruleId":"generic-api-key","suppressions":[{"kind":"inSource"}],"locations":[{"physicalLocation":{"artifactLocation":{"uri":"app.env"},"region":{"startLine":3}}}]}` +
		`]}]}`
	out, notes, err := gitleaksSetAsideByCommit(context.Background(), dir, []byte(report))
	if err != nil {
		t.Fatal(err)
	}
	if len(notes) != 0 {
		t.Errorf("notes %v, want none: every finding the entries bear on was set aside", notes)
	}
	rep, err := sarif.FromSARIF(out)
	if err != nil {
		t.Fatal(err)
	}
	if len(rep.Results) != 2 || rep.Results[0].Message != "<a> & b" {
		t.Fatalf("results %+v", rep.Results)
	}
	if sup := rep.Results[0].Suppression; sup == nil || !strings.Contains(sup.Justification, fullCommit+":app.env:generic-api-key:2") {
		t.Errorf("line 2: %+v, want set aside by the entry naming the commit blame names", sup)
	}
	if sup := rep.Results[1].Suppression; sup == nil || sup.Kind != "inSource" || sup.Justification != "" {
		t.Errorf("line 3: %+v, want the allow comment's suppression as it was", sup)
	}
}

// A report the entries bear on nothing in is returned as it was, with nothing said: no file, a file
// with entries for the tree only, and entries at lines no reported result is on. A report that does
// not decode, where entries naming a commit could apply, is the error.
func TestEntriesNamingACommitLeaveOtherReportsAsTheyWere(t *testing.T) {
	report := []byte(gitleaksReport(leak{"generic-api-key", "app.env", 2, "s"}))
	for name, dir := range map[string]string{
		"no file":        t.TempDir(),
		"tree entries":   keyedCheckout(t, "app.env:generic-api-key:2\n"),
		"no such result": keyedCheckout(t, fullCommit+":app.env:generic-api-key:9\n"+fullCommit+":other.env:generic-api-key:2\n"),
	} {
		out, notes, err := gitleaksSetAsideByCommit(context.Background(), dir, report)
		if err != nil || string(out) != string(report) || len(notes) != 0 {
			t.Errorf("%s: out %s notes %v err %v, want the report untouched", name, out, notes, err)
		}
	}
	dir := keyedCheckout(t, fullCommit+":app.env:generic-api-key:2\n")
	if _, _, err := gitleaksSetAsideByCommit(context.Background(), dir, []byte("not json")); err == nil {
		t.Error("a report that does not decode gave no error")
	}
}

// historyRepo is a git repository a test commits to, one commit at a time, with a fixed author and
// a date that moves an hour per commit, so every commit is reproducible.
type historyRepo struct {
	t   *testing.T
	dir string
	n   int
}

func newHistoryRepo(t *testing.T) *historyRepo {
	t.Helper()
	r := &historyRepo{t: t, dir: t.TempDir()}
	r.git("init", "--quiet", "--template=", "-b", "main")
	return r
}

// git runs git in dir with the user's and the system's configuration left out, and returns what it
// printed, trimmed.
func (r *historyRepo) git(args ...string) string {
	r.t.Helper()
	return gitIn(r.t, r.dir, args...)
}

func gitIn(t *testing.T, dir string, args ...string) string {
	t.Helper()
	return gitAt(t, dir, "2026-01-01T00:00:00Z", args...)
}

// gitAt is gitIn with the author and committer dates both set to date.
func gitAt(t *testing.T, dir, date string, args ...string) string {
	t.Helper()
	cmd := exec.Command("git", args...) // #nosec G204 -- a test's own git commands
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), "GIT_CONFIG_GLOBAL=/dev/null", "GIT_CONFIG_NOSYSTEM=1",
		"GIT_AUTHOR_NAME=Test", "GIT_AUTHOR_EMAIL=test@example.com", "GIT_AUTHOR_DATE="+date,
		"GIT_COMMITTER_NAME=Test", "GIT_COMMITTER_EMAIL=test@example.com", "GIT_COMMITTER_DATE="+date)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %v: %v\n%s", args, err, out)
	}
	return strings.TrimSpace(string(out))
}

// commit writes files and commits them, returning the commit's full id.
func (r *historyRepo) commit(files map[string]string) string {
	r.t.Helper()
	for name, content := range files {
		path := filepath.Join(r.dir, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			r.t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			r.t.Fatal(err)
		}
	}
	r.n++
	r.git("add", "--all")
	gitAt(r.t, r.dir, fmt.Sprintf("2026-01-01T%02d:00:00Z", r.n%24),
		"-c", "commit.gpgsign=false", "-c", "core.hooksPath=/dev/null", "commit", "--quiet",
		"--no-verify", "--message", "step "+strconv.Itoa(r.n))
	return r.git("rev-parse", "HEAD")
}

// keyedSecret is a line holding a value shaped like an API key and low in entropy, one character
// repeated, so no scanner of this repository reads it as a credential.
const keyedSecret = "api_key = aaaaaaaaaaaaaaaaaaaaaaaa" // #nosec G101 -- one character repeated, no credential

// scanKeyed scans the checkout at dir with Gitleaks faked: the tree pass reports leaks at the paths
// given, relative, as Gitleaks run from inside the checkout does. A commit-keyed .gitleaksignore
// entry sets nothing aside in that run, which is what Gitleaks does with one in a scan of the tree.
func scanKeyed(t *testing.T, dir string, leaks ...leak) (sarif.Report, []string) {
	t.Helper()
	abs := make([]leak, len(leaks))
	for i, l := range leaks {
		abs[i] = l
		abs[i].uri = filepath.Join(dir, l.uri)
	}
	passes := &gitleaksPasses{reports: map[string]string{
		"dir":              gitleaksReport(leaks...),
		"dir+noignore":     gitleaksReport(abs...),
		"dir+noignore+all": gitleaksReport(abs...),
	}}
	s := NewGitleaks().(repoScanner)
	s.checkout = func(context.Context, string, string, git.Scope) (git.Tree, func(), error) {
		return git.Tree{Dir: dir}, func() {}, nil
	}
	s.cacheVersion = nil
	s.runLogged = gitleaksTree(withoutLog(passes.run), gitleaksVersion("8.30.1"))
	rep, err := s.Scan(context.Background(), plugin.RepositoryTarget{URL: "./api"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	return rep, passes.calls
}

// ignoreNote is the reason the run gives for the .gitleaksignore file, empty where it gives none.
func ignoreNote(rep sarif.Report) string {
	for _, in := range rep.Inputs {
		if in.Path == ".gitleaksignore" {
			return in.Unread
		}
	}
	return ""
}

// suppressionsByLine is each result's suppression by its line, for a report of one file.
func suppressionsByLine(t *testing.T, rep sarif.Report) map[int]*sarif.Suppression {
	t.Helper()
	out := map[int]*sarif.Suppression{}
	for _, r := range rep.Results {
		if _, seen := out[r.Location.StartLine]; seen {
			t.Fatalf("two results at line %d", r.Location.StartLine)
		}
		out[r.Location.StartLine] = r.Suppression
	}
	return out
}

// An entry a history scan wrote, naming the commit that added the line, sets aside the tree finding
// at its file, rule and line while git blame shows that commit last changed the line. The finding
// stays in the report, set aside as the scanner's own exclusion, which the run's summary counts,
// with the entry quoted and the commit named. Two repositories, each scanned on its own: an entry
// naming a commit of the first matches nothing in the second.
func TestACommitKeyedEntrySetsAsideTheLineItsCommitLastChanged(t *testing.T) {
	api := newHistoryRepo(t)
	added := api.commit(map[string]string{"config/app.env": "name = demo\n" + keyedSecret + "\n"})
	entry := added + ":config/app.env:generic-api-key:2"
	api.commit(map[string]string{".gitleaksignore": "# reviewed\n" + entry + "\n", "README.md": "demo\n"})

	// The same file in another commit: a commit with the same content, author, date and message
	// would be the same commit, with the same id.
	web := newHistoryRepo(t)
	web.commit(map[string]string{"config/app.env": "name = demo\n" + keyedSecret + "\n", "README.md": "web\n"})
	web.commit(map[string]string{".gitleaksignore": entry + "\n"})

	finding := leak{"generic-api-key", "config/app.env", 2, "aaaaaaaaaaaaaaaaaaaaaaaa"}
	rep, calls := scanKeyed(t, api.dir, finding)
	if got := strings.Join(calls, ","); got != "dir,dir+noignore,dir+noignore+all" {
		t.Errorf("passes %s, want no further Gitleaks run", got)
	}
	sup := suppressionsByLine(t, rep)[2]
	if sup == nil || sup.Kind != "external" || sup.Origin != sarif.OriginScanner {
		t.Fatalf("api: suppression %+v, want the scanner's own exclusion", sup)
	}
	if !strings.Contains(sup.Justification, entry) || !strings.Contains(sup.Justification, "last changed in "+added) {
		t.Errorf("api: justification %q, want the entry quoted and the commit it matched", sup.Justification)
	}
	if !(sarif.Result{Suppression: sup}).SetAsideByScanner() {
		t.Error("api: not counted among the scanner exclusions")
	}
	if note := ignoreNote(rep); note != "" {
		t.Errorf("api: the run says %q about an entry that applied", note)
	}

	rep, _ = scanKeyed(t, web.dir, finding)
	if sup := suppressionsByLine(t, rep)[2]; sup != nil {
		t.Errorf("web: an entry naming another repository's commit set the finding aside: %+v", sup)
	}
	if note := ignoreNote(rep); !strings.HasPrefix(note, "1 entry names a commit") {
		t.Errorf("web: the run says %q, want why the entry set nothing aside", note)
	}
}

// A line pushed down by an insert above it is not the line the entry names, and a secret inserted
// at the entry's line was never reviewed: both stay reported.
func TestALineMovedByAnInsertAboveStaysReported(t *testing.T) {
	r := newHistoryRepo(t)
	added := r.commit(map[string]string{"app.env": "name = demo\n" + keyedSecret + "\n"})
	r.commit(map[string]string{
		"app.env":         "name = demo\napi_key = bbbbbbbbbbbbbbbbbbbbbbbb\n" + keyedSecret + "\n",
		".gitleaksignore": added + ":app.env:generic-api-key:2\n",
	})
	rep, _ := scanKeyed(t, r.dir,
		leak{"generic-api-key", "app.env", 2, "bbbbbbbbbbbbbbbbbbbbbbbb"},
		leak{"generic-api-key", "app.env", 3, "aaaaaaaaaaaaaaaaaaaaaaaa"})
	for line, sup := range suppressionsByLine(t, rep) {
		if sup != nil {
			t.Errorf("line %d set aside: %+v", line, sup)
		}
	}
	if note := ignoreNote(rep); !strings.Contains(note, "changed since") {
		t.Errorf("the run says %q, want that the line changed since the entry's commit", note)
	}
}

// A line edited after the entry's commit holds something nobody reviewed under that entry: it stays
// reported, and the run says why the entry set nothing aside and how to write one that would.
func TestALineEditedAfterTheEntrysCommitStaysReported(t *testing.T) {
	r := newHistoryRepo(t)
	added := r.commit(map[string]string{"app.env": "name = demo\n" + keyedSecret + "\n"})
	r.commit(map[string]string{
		"app.env":         "name = demo\napi_key = cccccccccccccccccccccccc\n",
		".gitleaksignore": added + ":app.env:generic-api-key:2\n",
	})
	rep, _ := scanKeyed(t, r.dir, leak{"generic-api-key", "app.env", 2, "cccccccccccccccccccccccc"})
	if sup := suppressionsByLine(t, rep)[2]; sup != nil {
		t.Errorf("an edited line set aside: %+v", sup)
	}
	note := ignoreNote(rep)
	if !strings.HasPrefix(note, "1 entry names a commit") || !strings.Contains(note, "changed since") ||
		!strings.Contains(note, "<file>:<rule>:<line>") {
		t.Errorf("the run says %q, want the count, the cause and the form that matches the tree", note)
	}
}

// A shallow clone of a repository on this machine, the clone a scan of a local path makes by
// default, is deepened from its source before blame, so an entry naming the commit that added the
// line sets the finding aside there as it does where the scan cloned the whole history.
func TestAShallowCloneOfALocalSourceIsDeepenedToMatchAnEntry(t *testing.T) {
	src := newHistoryRepo(t)
	added := src.commit(map[string]string{"app.env": "name = demo\n" + keyedSecret + "\n"})
	entry := added + ":app.env:generic-api-key:2"
	src.commit(map[string]string{".gitleaksignore": entry + "\n", "README.md": "demo\n"})

	clones := t.TempDir()
	gitIn(t, clones, "clone", "--quiet", "--no-local", "--depth", "1", src.dir, "clone")
	rep, _ := scanKeyed(t, filepath.Join(clones, "clone"), leak{"generic-api-key", "app.env", 2, "aaaaaaaaaaaaaaaaaaaaaaaa"})
	sup := suppressionsByLine(t, rep)[2]
	if want := ".gitleaksignore entry " + entry + ": the line last changed in " + added; sup == nil || sup.Justification != want {
		t.Errorf("suppression %+v, want the justification %q", sup, want)
	}
	if note := ignoreNote(rep); note != "" {
		t.Errorf("the run says %q about an entry that applied", note)
	}
}

// A fetch that fails changes nothing else: the finding stays reported for want of history, as it
// would without the fetch, and the run's log names the error.
func TestADeepenThatFailsLeavesTheFindingReportedAndSaysWhy(t *testing.T) {
	was := gitleaksDeepen
	gitleaksDeepen = func(context.Context, string) (bool, error) {
		return false, errors.New("git fetch from /src: exit status 128: fatal: the source went away")
	}
	t.Cleanup(func() { gitleaksDeepen = was })
	var logged bytes.Buffer
	previous := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&logged, nil)))
	t.Cleanup(func() { slog.SetDefault(previous) })

	src := newHistoryRepo(t)
	added := src.commit(map[string]string{"app.env": "name = demo\n" + keyedSecret + "\n"})
	src.commit(map[string]string{".gitleaksignore": added + ":app.env:generic-api-key:2\n", "README.md": "demo\n"})
	clones := t.TempDir()
	gitIn(t, clones, "clone", "--quiet", "--no-local", "--depth", "1", src.dir, "clone")

	rep, _ := scanKeyed(t, filepath.Join(clones, "clone"), leak{"generic-api-key", "app.env", 2, "aaaaaaaaaaaaaaaaaaaaaaaa"})
	if sup := suppressionsByLine(t, rep)[2]; sup != nil {
		t.Errorf("set aside without the history to check it: %+v", sup)
	}
	if note := ignoreNote(rep); !strings.Contains(note, "no history") {
		t.Errorf("the run says %q, want that the checkout has no history to match the entry in", note)
	}
	if !strings.Contains(logged.String(), "level=WARN") || !strings.Contains(logged.String(), "the source went away") {
		t.Errorf("logged %q, want a warning naming the fetch's error", logged.String())
	}
}

// A clone of a source that is itself shallow gains no history from it, and a copy of the working
// tree holds none at all: the finding stays reported, and the run says the entry could not be
// matched for want of history.
func TestWithoutHistoryACommitKeyedFindingStaysReported(t *testing.T) {
	src := newHistoryRepo(t)
	added := src.commit(map[string]string{"app.env": "name = demo\n" + keyedSecret + "\n"})
	src.commit(map[string]string{".gitleaksignore": added + ":app.env:generic-api-key:2\n", "README.md": "demo\n"})

	clones := t.TempDir()
	gitIn(t, clones, "clone", "--quiet", "--no-local", "--depth", "1", src.dir, "shallow-source")
	gitIn(t, clones, "clone", "--quiet", "--no-local", "--depth", "1", filepath.Join(clones, "shallow-source"), "clone")

	copied := t.TempDir()
	for _, name := range []string{"app.env", ".gitleaksignore"} {
		if err := copyFileInto(copied, src.dir, name); err != nil {
			t.Fatal(err)
		}
	}

	for name, dir := range map[string]string{"clone of a shallow source": filepath.Join(clones, "clone"), "working-tree copy": copied} {
		rep, _ := scanKeyed(t, dir, leak{"generic-api-key", "app.env", 2, "aaaaaaaaaaaaaaaaaaaaaaaa"})
		if sup := suppressionsByLine(t, rep)[2]; sup != nil {
			t.Errorf("%s: set aside without the history to check it: %+v", name, sup)
		}
		if note := ignoreNote(rep); !strings.HasPrefix(note, "1 entry names a commit") || !strings.Contains(note, "no history") {
			t.Errorf("%s: the run says %q, want that the checkout has no history to match the entry in", name, note)
		}
	}
}

// Gitleaks matches an entry's commit only as the full id, so an abbreviated one sets nothing aside
// in its own history scan either, and here it stays reported with the reason.
func TestAnAbbreviatedCommitSetsNothingAside(t *testing.T) {
	r := newHistoryRepo(t)
	added := r.commit(map[string]string{"app.env": "name = demo\n" + keyedSecret + "\n"})
	r.commit(map[string]string{".gitleaksignore": added[:12] + ":app.env:generic-api-key:2\n"})
	rep, _ := scanKeyed(t, r.dir, leak{"generic-api-key", "app.env", 2, "aaaaaaaaaaaaaaaaaaaaaaaa"})
	if sup := suppressionsByLine(t, rep)[2]; sup != nil {
		t.Errorf("an abbreviated commit set the finding aside: %+v", sup)
	}
	if note := ignoreNote(rep); !strings.Contains(note, "abbreviated") {
		t.Errorf("the run says %q, want that the commit is abbreviated", note)
	}
}

// An entry naming a commit the branch's history does not hold, as a history scan of a branch later
// merged by squash writes, stays reported, and the run says that is why, not that the line changed.
func TestAnEntryNamingACommitOutsideTheBranchSaysSo(t *testing.T) {
	r := newHistoryRepo(t)
	r.commit(map[string]string{
		"app.env":         "name = demo\n" + keyedSecret + "\n",
		".gitleaksignore": strings.Repeat("1", 40) + ":app.env:generic-api-key:2\n",
	})
	rep, _ := scanKeyed(t, r.dir, leak{"generic-api-key", "app.env", 2, "aaaaaaaaaaaaaaaaaaaaaaaa"})
	if sup := suppressionsByLine(t, rep)[2]; sup != nil {
		t.Errorf("a finding set aside by a commit outside the branch: %+v", sup)
	}
	if note := ignoreNote(rep); !strings.Contains(note, "not in the history of the branch scanned") || strings.Contains(note, "changed since") {
		t.Errorf("the run says %q, want that the commit is not in the branch's history", note)
	}
}

// Where git cannot say whether the commit is in the history, the entry is counted as one whose
// history git could not read, never as a line that changed.
func TestACommitGitCannotPlaceIsHistoryUnread(t *testing.T) {
	was := gitleaksInHistory
	t.Cleanup(func() { gitleaksInHistory = was })
	gitleaksInHistory = func(context.Context, string, string) (bool, error) { return false, errors.New("git merge-base: boom") }
	r := newHistoryRepo(t)
	r.commit(map[string]string{
		"app.env":         "name = demo\n" + keyedSecret + "\n",
		".gitleaksignore": strings.Repeat("1", 40) + ":app.env:generic-api-key:2\n",
	})
	rep, _ := scanKeyed(t, r.dir, leak{"generic-api-key", "app.env", 2, "aaaaaaaaaaaaaaaaaaaaaaaa"})
	if note := ignoreNote(rep); !strings.Contains(note, "git could not read") {
		t.Errorf("the run says %q, want that git could not read the history", note)
	}
}
