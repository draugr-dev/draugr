package git

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

func initRepo(t *testing.T) (dir, headSHA string) {
	t.Helper()
	dir = t.TempDir()
	runGit(t, dir, "init", "-q", "-b", "main")
	runGit(t, dir, "config", "user.email", "t@example.com")
	runGit(t, dir, "config", "user.name", "Tester")
	if err := os.WriteFile(filepath.Join(dir, "file.txt"), []byte("hi"), 0o600); err != nil {
		t.Fatal(err)
	}
	runGit(t, dir, "add", ".")
	runGit(t, dir, "commit", "-q", "-m", "init")
	out := runGit(t, dir, "rev-parse", "HEAD")
	return dir, string(out[:len(out)-1]) // strip newline
}

func runGit(t *testing.T, dir string, args ...string) []byte {
	t.Helper()
	cmd := exec.Command("git", append([]string{"-C", dir}, args...)...) // #nosec G204 -- test helper
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %v: %v\n%s", args, err, out)
	}
	return out
}

func TestCheckoutDefaultBranch(t *testing.T) {
	src, _ := initRepo(t)
	co, cleanup, err := Checkout(context.Background(), src, "", Scope{})
	if err != nil {
		t.Fatalf("checkout: %v", err)
	}
	dir := co.Dir
	defer cleanup()
	if _, err := os.Stat(filepath.Join(dir, "file.txt")); err != nil {
		t.Fatalf("expected checked-out file: %v", err)
	}
	// cleanup removes the dir
	cleanup()
	if _, err := os.Stat(dir); !os.IsNotExist(err) {
		t.Errorf("cleanup should remove dir")
	}
}

func TestCheckoutRevision(t *testing.T) {
	src, sha := initRepo(t)
	co, cleanup, err := Checkout(context.Background(), src, sha, Scope{})
	if err != nil {
		t.Fatalf("checkout revision: %v", err)
	}
	dir := co.Dir
	defer cleanup()
	if _, err := os.Stat(filepath.Join(dir, "file.txt")); err != nil {
		t.Fatalf("expected file at revision: %v", err)
	}
}

func TestCheckoutBadURL(t *testing.T) {
	_, _, err := Checkout(context.Background(), filepath.Join(t.TempDir(), "does-not-exist"), "", Scope{})
	if err == nil {
		t.Fatal("expected clone error for missing repo")
	}
}

func TestCheckoutBadRevision(t *testing.T) {
	src, _ := initRepo(t)
	_, _, err := Checkout(context.Background(), src, "no-such-rev", Scope{})
	if err == nil {
		t.Fatal("expected checkout error for bad revision")
	}
}

func TestCheckoutReportsTheRevisionItMaterialized(t *testing.T) {
	// A descriptor usually names no revision, so "the default branch" is what gets scanned. A
	// moving answer. Without resolving it, a report cannot say which commit it describes, which is
	// the entire justification for scanning a committed revision rather than a working tree.
	src, sha := initRepo(t)

	co, cleanup, err := Checkout(context.Background(), src, "", Scope{})
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()
	if co.Revision != sha {
		t.Errorf("Revision = %q, want the repository's HEAD %q", co.Revision, sha)
	}
	if co.Dirty != 0 {
		t.Errorf("a clean checkout reported %d uncommitted files", co.Dirty)
	}
}

func TestCheckoutReportsUncommittedWorkItLeftBehind(t *testing.T) {
	// Recorded rather than warned about: a checkout with edits in it is the normal state of
	// somewhere someone is working, and what they need is the report saying which commit it read
	// and how much of the tree it did not.
	src, _ := initRepo(t)
	if err := os.WriteFile(filepath.Join(src, "edited.txt"), []byte("wip"), 0o600); err != nil {
		t.Fatal(err)
	}

	co, cleanup, err := Checkout(context.Background(), src, "", Scope{})
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()
	if co.Dirty != 1 {
		t.Errorf("Dirty = %d, want 1", co.Dirty)
	}
	// And it is genuinely absent from what was scanned, which is the fact the count is about.
	if _, err := os.Stat(filepath.Join(co.Dir, "edited.txt")); err == nil {
		t.Error("uncommitted work reached the checkout")
	}
}

func TestCheckoutOfARemoteReportsNoUncommittedWork(t *testing.T) {
	// There is no working copy to compare against, and inventing a 0 from a failed git call is the
	// same answer for a different reason. Worth pinning so it stays deliberate.
	src, _ := initRepo(t)
	co, cleanup, err := Checkout(context.Background(), src, "", Scope{})
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()
	if n, _ := UncommittedFiles(context.Background(), "https://example.test/x.git"); n != 0 {
		t.Error("a remote cannot have uncommitted files")
	}
	if co.Revision == "" {
		t.Error("a local clone should still resolve its revision")
	}
}

func TestCheckoutWorkingTreeIncludesUncommittedWork(t *testing.T) {
	// The whole point: the loop of fixing a finding is edit, scan, see whether it went away, and
	// a scan that only reads commits needs one per iteration.
	src, sha := initRepo(t)
	if err := os.WriteFile(filepath.Join(src, "wip.txt"), []byte("not committed"), 0o600); err != nil {
		t.Fatal(err)
	}

	co, cleanup, err := CheckoutWorkingTree(context.Background(), src, Scope{})
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()
	if _, err := os.Stat(filepath.Join(co.Dir, "wip.txt")); err != nil {
		t.Errorf("uncommitted work is missing from the copy: %v", err)
	}
	if _, err := os.Stat(filepath.Join(co.Dir, "file.txt")); err != nil {
		t.Errorf("committed work is missing from the copy: %v", err)
	}
	if !co.WorkingTree {
		t.Error("the tree does not know what it is, so the report cannot say")
	}
	if co.Revision != sha {
		t.Errorf("Revision = %q, want the commit the tree sits on (%q) kept plain", co.Revision, sha)
	}
	if co.Dirty != 1 {
		t.Errorf("Dirty = %d, want 1", co.Dirty)
	}
}

func TestCheckoutWorkingTreeLeavesIgnoredFilesBehind(t *testing.T) {
	// The file list is git's own answer to "what is in this working tree", so a build directory or
	// a local .env is left out for the same reason a commit would leave it out, not by a rule
	// Draugr invented and would have to keep in step with .gitignore.
	src, _ := initRepo(t)
	if err := os.WriteFile(filepath.Join(src, ".gitignore"), []byte("secret.env\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(src, "secret.env"), []byte("TOKEN=x"), 0o600); err != nil {
		t.Fatal(err)
	}

	co, cleanup, err := CheckoutWorkingTree(context.Background(), src, Scope{})
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()
	if _, err := os.Stat(filepath.Join(co.Dir, "secret.env")); err == nil {
		t.Error("an ignored file was copied into the scan")
	}
	if _, err := os.Stat(filepath.Join(co.Dir, ".gitignore")); err != nil {
		t.Error("the .gitignore itself is tracked and should be there")
	}
}

func TestCheckoutWorkingTreeNeverTouchesTheSource(t *testing.T) {
	// The test that matters. Scoping is applied by deleting what is not wanted; against a real
	// checkout that is not scoping, it is data loss.
	src, _ := initRepo(t)
	for _, d := range []string{"keep", "drop"} {
		if err := os.MkdirAll(filepath.Join(src, d), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(src, d, "f.txt"), []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	runGit(t, src, "add", ".")
	runGit(t, src, "commit", "-q", "-m", "dirs")

	co, cleanup, err := CheckoutWorkingTree(context.Background(), src, Scope{Paths: []string{"keep"}})
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()

	// Scoped in the copy...
	if _, err := os.Stat(filepath.Join(co.Dir, "drop", "f.txt")); err == nil {
		t.Error("the copy was not scoped")
	}
	// ...and untouched in the original.
	if _, err := os.Stat(filepath.Join(src, "drop", "f.txt")); err != nil {
		t.Fatalf("scoping deleted a file from the real checkout: %v", err)
	}
	if _, err := os.Stat(filepath.Join(src, "keep", "f.txt")); err != nil {
		t.Fatalf("the real checkout lost a file: %v", err)
	}
}

func TestCheckoutWorkingTreeRefusesARemote(t *testing.T) {
	// There is no working tree to read. Falling back to the committed revision would answer a
	// different question while looking like it answered this one.
	if _, _, err := CheckoutWorkingTree(context.Background(), "https://example.test/x.git", Scope{}); err == nil {
		t.Fatal("expected a refusal")
	}
}

func TestCopyIntoRefusesAPathThatEscapes(t *testing.T) {
	// git does not emit paths that leave a repository, but this reads a list from a subprocess and
	// then writes files from it, the one place where being wrong writes outside the temporary
	// directory.
	root := t.TempDir()
	if err := copyInto(root, root, "../escaped.txt"); err == nil {
		t.Error("a path escaping the copy was accepted")
	}
	if _, err := os.Stat(filepath.Join(filepath.Dir(root), "escaped.txt")); err == nil {
		t.Error("a file was written outside the copy")
	}
	// A normal relative path still works, including one in a subdirectory that does not exist yet.
	src := t.TempDir()
	if err := os.MkdirAll(filepath.Join(src, "a", "b"), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(src, "a", "b", "f.txt"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := copyInto(root, src, filepath.Join("a", "b", "f.txt")); err != nil {
		t.Fatalf("a normal path was refused: %v", err)
	}
	if _, err := os.Stat(filepath.Join(root, "a", "b", "f.txt")); err != nil {
		t.Errorf("the file was not copied: %v", err)
	}
}

func TestCheckoutWorkingTreeSkipsWhatItCannotCopy(t *testing.T) {
	// A tree somebody is actively editing changes underneath the scan. A symlink, a file that
	// vanished between the listing and the read. One of those is not a reason to refuse to scan
	// the rest of it.
	src, _ := initRepo(t)
	if err := os.Symlink("file.txt", filepath.Join(src, "link.txt")); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}

	co, cleanup, err := CheckoutWorkingTree(context.Background(), src, Scope{})
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()
	// The link is not copied, copied as a link it could point outside the copy, which would put a
	// scanner back in the real checkout.
	if _, err := os.Lstat(filepath.Join(co.Dir, "link.txt")); err == nil {
		t.Error("a symlink was copied into the scan")
	}
	if _, err := os.Stat(filepath.Join(co.Dir, "file.txt")); err != nil {
		t.Errorf("the rest of the tree should still be there: %v", err)
	}
}

func TestCheckoutWorkingTreeOnSomethingThatIsNotARepository(t *testing.T) {
	// A path that exists but has no git in it. The error says so rather than leaving a bare exit
	// status.
	dir := t.TempDir()
	if _, _, err := CheckoutWorkingTree(context.Background(), dir, Scope{}); !errors.Is(err, errNotRepository) {
		t.Errorf("err = %v, want %v", err, errNotRepository)
	}
}

func TestCheckoutWorkingTreeAppliesIgnore(t *testing.T) {
	src, _ := initRepo(t)
	for _, n := range []string{"keep.txt", "drop.txt"} {
		if err := os.WriteFile(filepath.Join(src, n), []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	co, cleanup, err := CheckoutWorkingTree(context.Background(), src, Scope{Ignore: []string{"drop.txt"}})
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()
	if _, err := os.Stat(filepath.Join(co.Dir, "drop.txt")); err == nil {
		t.Error("ignore was not applied to the copy")
	}
	if _, err := os.Stat(filepath.Join(co.Dir, "keep.txt")); err != nil {
		t.Errorf("ignore removed too much: %v", err)
	}
	if _, err := os.Stat(filepath.Join(src, "drop.txt")); err != nil {
		t.Error("ignore deleted from the real checkout")
	}
}

// A secret committed and then removed is the case secret detection primarily exists for: it is
// still fetchable by anyone who can clone, so it is still compromised. Finding it needs the
// history to be present, which a shallow clone does not have.
func TestCheckoutWithHistoryKeepsRemovedCommits(t *testing.T) {
	src := t.TempDir()
	runGit(t, src, "init", "-q", "-b", "main")
	runGit(t, src, "config", "user.email", "t@example.com")
	runGit(t, src, "config", "user.name", "Test")
	if err := os.WriteFile(filepath.Join(src, "leak.txt"), []byte("secret"), 0o600); err != nil {
		t.Fatal(err)
	}
	runGit(t, src, "add", "-A")
	runGit(t, src, "commit", "-q", "-m", "add")
	if err := os.Remove(filepath.Join(src, "leak.txt")); err != nil {
		t.Fatal(err)
	}
	runGit(t, src, "add", "-A")
	runGit(t, src, "commit", "-q", "-m", "remove")

	ctx := context.Background()

	// The default clone is not asserted to be shallow here: git ignores --depth for a clone from a
	// local path, so a fixture cannot distinguish the two. What matters and is testable is the
	// guarantee in the other direction, asking for history gets history.
	deep, cleanDeep, err := Checkout(ctx, src, "", Scope{History: true})
	if err != nil {
		t.Fatal(err)
	}
	defer cleanDeep()
	if n := commitCount(t, deep.Dir); n != 2 {
		t.Errorf("a history checkout should hold both commits, got %d", n)
	}
	// And the removed file is reachable from history, which is the whole point.
	out := runGit(t, deep.Dir, "log", "--all", "--name-only", "--format=")
	if !strings.Contains(string(out), "leak.txt") {
		t.Errorf("the removed file should be reachable in history, got:\n%s", out)
	}
}

func commitCount(t *testing.T, dir string) int {
	t.Helper()
	n, err := strconv.Atoi(strings.TrimSpace(string(runGit(t, dir, "rev-list", "--count", "HEAD"))))
	if err != nil {
		t.Fatal(err)
	}
	return n
}

// Sparse checkout is off when history is wanted, so the tree has to be cut down the slow way
// afterwards. Without this the scope silently stops applying the moment somebody asks for
// history, and the scan quietly widens to the whole repository.
func TestCheckoutWithHistoryStillHonorsPaths(t *testing.T) {
	src, _ := initRepo(t)
	for _, d := range []string{"keep", "drop"} {
		if err := os.MkdirAll(filepath.Join(src, d), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(src, d, "f.txt"), []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	runGit(t, src, "add", ".")
	runGit(t, src, "commit", "-q", "-m", "dirs")

	co, cleanup, err := Checkout(context.Background(), src, "",
		Scope{Paths: []string{"keep"}, History: true})
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()

	if _, err := os.Stat(filepath.Join(co.Dir, "keep", "f.txt")); err != nil {
		t.Errorf("the scoped directory is missing: %v", err)
	}
	if _, err := os.Stat(filepath.Join(co.Dir, "drop", "f.txt")); err == nil {
		t.Error("a history checkout ignored the path scope")
	}
	// History is present regardless, because git history cannot be sparse. What a history scan
	// reports is narrowed afterwards, by Scope.Contains, rather than by the checkout.
	if n := commitCount(t, co.Dir); n < 2 {
		t.Errorf("history should still be there, got %d commits", n)
	}
}

func TestIsCommitSHA(t *testing.T) {
	for value, want := range map[string]bool{
		"1111111111111111111111111111111111111111": true,
		"":       false,
		"main":   false,
		"v1.2.3": false,
		// An abbreviation is unambiguous today and ambiguous as a repository grows.
		"1111111": false,
		// Uppercase is not what git writes, so treating it as one invites two keys for one commit.
		"1111111111111111111111111111111111111AAA": false,
	} {
		if got := IsCommitSHA(value); got != want {
			t.Errorf("IsCommitSHA(%q) = %v, want %v", value, got, want)
		}
	}
}

// A revision is resolved against the repository rather than trusted as written, so a cache entry
// names the commit it describes.
func TestResolveRevisionAgainstALocalRepository(t *testing.T) {
	dir, head := initRepo(t)

	// The branch, HEAD, an unwritten revision and the commit itself all name the same commit,
	// which is the property a cache key depends on.
	for _, ref := range []string{"", "main", "HEAD", head} {
		got, err := ResolveRevision(t.Context(), dir, ref)
		if err != nil || got != head {
			t.Errorf("resolve %q = %q, %v, want %s", ref, got, err, head)
		}
	}

	// And it follows the branch rather than repeating itself, which is the whole reason a name
	// cannot be a key.
	if err := os.WriteFile(filepath.Join(dir, "file.txt"), []byte("moved"), 0o600); err != nil {
		t.Fatal(err)
	}
	runGit(t, dir, "commit", "-qam", "a second commit")
	moved, err := ResolveRevision(t.Context(), dir, "main")
	if err != nil {
		t.Fatal(err)
	}
	if moved == head {
		t.Error("the branch moved and resolved to the same commit, so nothing is being resolved")
	}

	// A name the repository does not have is an error, never a guess.
	if _, err := ResolveRevision(t.Context(), dir, "no-such-branch"); err == nil {
		t.Error("a revision that does not exist should be an error, not an answer")
	}
}

// The subtree identity moves when and only when something under it moves.
//
// This is the whole basis for keying a scoped job on its own part of a repository, so it is worth
// asserting against a real repository rather than trusting the flag.
func TestResolveTreeFollowsOneSubtree(t *testing.T) {
	dir := t.TempDir()
	run := func(args ...string) {
		t.Helper()
		cmd := exec.Command("git", append([]string{"-C", dir}, args...)...) // #nosec G204 -- a temp dir and literal git args, in a test
		cmd.Env = append(os.Environ(), "GIT_AUTHOR_NAME=t", "GIT_AUTHOR_EMAIL=t@t",
			"GIT_COMMITTER_NAME=t", "GIT_COMMITTER_EMAIL=t@t")
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v: %s", args, err, out)
		}
	}
	write := func(path, body string) {
		t.Helper()
		full := filepath.Join(dir, path)
		if err := os.MkdirAll(filepath.Dir(full), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	head := func() string {
		t.Helper()
		out, err := exec.Command("git", "-C", dir, "rev-parse", "HEAD").Output() // #nosec G204 -- a temp dir, in a test
		if err != nil {
			t.Fatal(err)
		}
		return strings.TrimSpace(string(out))
	}

	run("init", "-q")
	write("web/a.js", "one")
	write("api/b.go", "one")
	run("add", "-A")
	run("commit", "-q", "-m", "first")

	ctx := context.Background()
	webBefore, err := ResolveTree(ctx, dir, head(), []string{"web"})
	if err != nil {
		t.Fatal(err)
	}
	apiBefore, err := ResolveTree(ctx, dir, head(), []string{"api"})
	if err != nil {
		t.Fatal(err)
	}
	if webBefore == "" || apiBefore == "" {
		t.Fatalf("no identity read: web %q api %q", webBefore, apiBefore)
	}
	if webBefore == apiBefore {
		t.Error("two different subtrees share an identity")
	}

	// A commit touching one component.
	write("web/a.js", "two")
	run("add", "-A")
	run("commit", "-q", "-m", "second")

	webAfter, _ := ResolveTree(ctx, dir, head(), []string{"web"})
	apiAfter, _ := ResolveTree(ctx, dir, head(), []string{"api"})
	if webAfter == webBefore {
		t.Error("the touched component's identity did not move, so a stale result would be served")
	}
	if apiAfter != apiBefore {
		t.Error("an untouched component's identity moved, so a commit anywhere would invalidate everything")
	}
}

// Where no identity can be read the caller is told so, and falls back to the commit it had.
func TestResolveTreeDeclinesWhatItCannotAnswer(t *testing.T) {
	ctx := context.Background()
	for _, tc := range []struct {
		name, url, commit string
		paths             []string
	}{
		{"a remote repository", "https://github.com/acme/repo.git", "abc123", []string{"web"}},
		{"no commit", t.TempDir(), "", []string{"web"}},
		{"no paths, which is the whole tree", t.TempDir(), "abc123", nil},
		{"a path that is the root", t.TempDir(), "abc123", []string{"."}},
		{"a path absent at this commit", t.TempDir(), "abc123", []string{"nope"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := ResolveTree(ctx, tc.url, tc.commit, tc.paths)
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if got != "" {
				t.Errorf("ResolveTree = %q, want nothing so the caller keeps the commit", got)
			}
		})
	}
}

// Two spellings of one scope are one key, or half a monorepo's cache disappears whenever somebody
// reorders a list in a descriptor.
func TestResolveTreeDoesNotDependOnTheOrderPathsWereWritten(t *testing.T) {
	dir := t.TempDir()
	run := func(args ...string) {
		t.Helper()
		cmd := exec.Command("git", append([]string{"-C", dir}, args...)...) // #nosec G204 -- a temp dir and literal git args, in a test
		cmd.Env = append(os.Environ(), "GIT_AUTHOR_NAME=t", "GIT_AUTHOR_EMAIL=t@t",
			"GIT_COMMITTER_NAME=t", "GIT_COMMITTER_EMAIL=t@t")
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v: %s", args, err, out)
		}
	}
	for _, p := range []string{"web", "api"} {
		if err := os.MkdirAll(filepath.Join(dir, p), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, p, "f"), []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	run("init", "-q")
	run("add", "-A")
	run("commit", "-q", "-m", "first")
	out, err := exec.Command("git", "-C", dir, "rev-parse", "HEAD").Output() // #nosec G204 -- a temp dir, in a test
	if err != nil {
		t.Fatal(err)
	}
	commit := strings.TrimSpace(string(out))

	ctx := context.Background()
	one, _ := ResolveTree(ctx, dir, commit, []string{"web", "api"})
	two, _ := ResolveTree(ctx, dir, commit, []string{"api", "web"})
	if one == "" || one != two {
		t.Errorf("order changed the identity: %q then %q", one, two)
	}
}

// The working tree holds uncommitted files, so it is asked rather than the commit: a path somebody
// has just created is in scope, and one they mistyped is refused.
func TestCheckoutWorkingTreeScopesLikeACommit(t *testing.T) {
	src, _ := initRepo(t)
	for _, f := range []string{"web/new.js", "api/b.go", "package-lock.json", ".semgrepignore"} {
		full := filepath.Join(src, filepath.FromSlash(f))
		if err := os.MkdirAll(filepath.Dir(full), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	co, cleanup, err := CheckoutWorkingTree(context.Background(), src, Scope{Paths: []string{"web"}})
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()
	for f, want := range map[string]bool{"web/new.js": true, ".semgrepignore": true, "api/b.go": false, "package-lock.json": false} {
		if _, err := os.Stat(filepath.Join(co.Dir, filepath.FromSlash(f))); (err == nil) != want {
			t.Errorf("%s present = %v, want %v", f, err == nil, want)
		}
	}

	_, _, err = CheckoutWorkingTree(context.Background(), src, Scope{Paths: []string{"wbe"}})
	if err == nil || !strings.Contains(err.Error(), `"wbe"`) || !strings.Contains(err.Error(), "working tree") {
		t.Errorf("a mistyped path must be refused by name, got %v", err)
	}
}

// A scoped checkout holds the scanners' configuration and the root files its paths name, so each
// is part of what its cached result depends on.
func TestResolveTreeFollowsTheRootFilesAScopedCheckoutHolds(t *testing.T) {
	dir := t.TempDir()
	commit := func(files map[string]string) string {
		t.Helper()
		for f, body := range files {
			full := filepath.Join(dir, filepath.FromSlash(f))
			if err := os.MkdirAll(filepath.Dir(full), 0o750); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(full, []byte(body), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		runGit(t, dir, "add", "-A")
		runGit(t, dir, "-c", "user.email=t@t", "-c", "user.name=t", "commit", "-q", "-m", "c")
		out, err := exec.Command("git", "-C", dir, "rev-parse", "HEAD").Output() // #nosec G204 -- a temp dir, in a test
		if err != nil {
			t.Fatal(err)
		}
		return strings.TrimSpace(string(out))
	}
	runGit(t, dir, "init", "-q", "-b", "main")
	ctx := context.Background()
	key := func(c string, paths ...string) string {
		t.Helper()
		k, err := ResolveTree(ctx, dir, c, paths)
		if err != nil || k == "" {
			t.Fatalf("no identity for %v at %s: %q %v", paths, c, k, err)
		}
		return k
	}

	first := commit(map[string]string{"web/a.js": "1", "api/b.go": "1", "package-lock.json": "1"})
	web1, api1 := key(first, "web", "package-lock.json"), key(first, "api")

	second := commit(map[string]string{"package-lock.json": "2"})
	if key(second, "web", "package-lock.json") == web1 {
		t.Error("an edit to a root file the component names left its key standing")
	}
	if key(second, "api") != api1 {
		t.Error("an edit to a root file the component does not hold moved its key")
	}

	third := commit(map[string]string{".trivyignore": "CVE-2024-0001"})
	if key(third, "api") == api1 {
		t.Error("adding scanner configuration left the key standing")
	}
	fourth := commit(map[string]string{".trivyignore": "CVE-2024-0002"})
	if key(fourth, "api") == key(third, "api") {
		t.Error("editing scanner configuration left the key standing")
	}
}

// addCommit commits a change to file.txt on whatever HEAD is, and returns the commit.
func addCommit(t *testing.T, dir, content string) string {
	t.Helper()
	if err := os.WriteFile(filepath.Join(dir, "file.txt"), []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	runGit(t, dir, "add", ".")
	runGit(t, dir, "commit", "-q", "-m", content)
	return strings.TrimSpace(string(runGit(t, dir, "rev-parse", "HEAD")))
}

// A checkout of a source on this machine shares no object file with it and holds only the commit
// being scanned, so a process writing to the source cannot stop the clone.
func TestCheckoutOfALocalSourceReadsItOverTheTransport(t *testing.T) {
	src, _ := initRepo(t)
	head := addCommit(t, src, "second")

	tree, cleanup, err := Checkout(context.Background(), src, "", Scope{})
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()
	if tree.Revision != head {
		t.Errorf("revision = %s, want %s", tree.Revision, head)
	}
	if got := strings.TrimSpace(string(runGit(t, tree.Dir, "rev-list", "--count", "HEAD"))); got != "1" {
		t.Errorf("commits = %s, want the one being scanned", got)
	}
	theirs, err := filepath.Glob(filepath.Join(src, ".git", "objects", "??", "*"))
	if err != nil || len(theirs) == 0 {
		t.Fatalf("source objects = %v: %v", theirs, err)
	}
	for _, source := range theirs {
		rel, err := filepath.Rel(src, source)
		if err != nil {
			t.Fatal(err)
		}
		a, errA := os.Stat(source)
		b, errB := os.Stat(filepath.Join(tree.Dir, rel))
		if errA == nil && errB == nil && os.SameFile(a, b) {
			t.Errorf("%s is linked into the clone", rel)
		}
	}
}

// A revision the transport does not offer is still found in a source on this machine, as it is in a
// pull request's checkout, and a revision that is nowhere is still refused.
func TestCheckoutFindsARevisionNoBranchReaches(t *testing.T) {
	cases := []struct {
		name string
		ref  string
	}{
		{"a pull request's ref", "refs/pull/1/merge"},
		{"no ref", ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			src, first := initRepo(t)
			runGit(t, src, "checkout", "-q", "--detach")
			commit := addCommit(t, src, "off every branch")
			if c.ref != "" {
				runGit(t, src, "update-ref", c.ref, commit)
			}
			runGit(t, src, "checkout", "-q", "main")
			if head := strings.TrimSpace(string(runGit(t, src, "rev-parse", "HEAD"))); head != first {
				t.Fatalf("source HEAD = %s, want %s", head, first)
			}

			tree, cleanup, err := Checkout(context.Background(), src, commit, Scope{})
			if err != nil {
				t.Fatal(err)
			}
			defer cleanup()
			if tree.Revision != commit {
				t.Errorf("revision = %s, want %s", tree.Revision, commit)
			}
		})
	}
}

// A revision nothing holds gets git's refusal from the last attempt, whichever kind of source it is.
func TestCheckoutRevisionNamesTheRevisionItCouldNotFind(t *testing.T) {
	src, _ := initRepo(t)
	for _, url := range []string{src, "file://" + src} {
		_, _, err := Checkout(context.Background(), url, "no-such-rev", Scope{})
		if err == nil || !strings.Contains(err.Error(), `git checkout "no-such-rev"`) {
			t.Errorf("%s: err = %v, want the checkout's refusal", url, err)
		}
	}
}

// The local clone behind a revision the transport did not offer reports its own failure.
func TestCheckoutRevisionReportsTheLocalCloneFailing(t *testing.T) {
	src, _ := initRepo(t)
	dir := t.TempDir()
	orig := gitRun
	t.Cleanup(func() { gitRun = orig })
	gitRun = func(ctx context.Context, args ...string) error {
		if args[0] == "clone" {
			return errors.New("clone refused")
		}
		return orig(ctx, args...)
	}
	// dir holds no repository, so the checkout fails and the clone is tried. git would walk up from
	// a directory inside a repository, and t.TempDir is not inside one.
	err := checkoutRevision(context.Background(), dir, src, "no-such-rev")
	if err == nil || !strings.Contains(err.Error(), "git clone: clone refused") {
		t.Errorf("err = %v, want the clone's failure", err)
	}
}

func TestEmptyDirOnAMissingDirectory(t *testing.T) {
	if err := emptyDir(filepath.Join(t.TempDir(), "missing")); err == nil {
		t.Error("want an error for a directory that is not there")
	}
}
