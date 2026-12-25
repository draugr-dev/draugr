package git

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

// deepenSource is a repository of three commits. Line 2 of app.env was written by the first, and
// the tip changed only README.md, so a clone of depth one blames line 2 on its boundary.
func deepenSource(t *testing.T) (src *historyRepo, first string) {
	t.Helper()
	src = newHistoryRepo(t)
	first = src.commit("app.env", "name = demo\nkey = aaaaaaaa\n", "Ada Lovelace", "2026-09-14T10:00:00Z")
	src.commit("README.md", "readme\n", "Grace Hopper", "2026-09-15T10:00:00Z")
	src.commit("README.md", "readme, again\n", "Grace Hopper", "2026-09-16T10:00:00Z")
	return src, first
}

// cloneOf clones source as Checkout does by default, over the transport and one commit deep, with
// the developer's git configuration shut out. extra goes before the source.
func cloneOf(t *testing.T, source string, extra ...string) string {
	t.Helper()
	clone := filepath.Join(t.TempDir(), "clone")
	args := append([]string{"clone", "-q", "--no-local", "--depth", "1"}, extra...)
	cmd := exec.Command("git", append(args, source, clone)...) // #nosec G204 -- test helper
	cmd.Env = append(os.Environ(), "GIT_CONFIG_GLOBAL="+os.DevNull, "GIT_CONFIG_NOSYSTEM=1")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("clone: %v\n%s", err, out)
	}
	return clone
}

// lineTwo is what git's history says about line 2 of app.env in dir.
func lineTwo(t *testing.T, dir string) (commit, unavailable string) {
	t.Helper()
	h := LineHistories(context.Background(), filepath.Join(dir, "app.env"), []int{2})[2]
	return h.Commit, h.Unavailable
}

// A shallow clone of a repository on this machine is deepened from it, after which blame names the
// commit that wrote a line older than the tip, where before it named only the boundary. A clone
// already deepened has nothing left to fetch.
func TestDeepenFetchesTheHistoryALocalSourceHolds(t *testing.T) {
	src, first := deepenSource(t)
	for name, source := range map[string]string{"path": src.dir, "file URL": "file://" + src.dir} {
		t.Run(name, func(t *testing.T) {
			clone := cloneOf(t, source)
			if _, why := lineTwo(t, clone); why != HistoryShallow {
				t.Fatalf("before deepening: %q, want %q", why, HistoryShallow)
			}
			deepened, err := DeepenFromLocalSource(context.Background(), clone)
			if err != nil || !deepened {
				t.Fatalf("deepened %t, err %v; want the history fetched", deepened, err)
			}
			if commit, why := lineTwo(t, clone); commit != first {
				t.Errorf("after deepening: commit %q (%s), want %s", commit, why, first)
			}
			if deepened, err := DeepenFromLocalSource(context.Background(), clone); deepened || err != nil {
				t.Errorf("a second time: deepened %t, err %v; want nothing to do", deepened, err)
			}
		})
	}
}

// A source that is itself shallow has only its own commits to give, so the clone stays cut at the
// source's boundary and blame still cannot see past it.
func TestDeepenFromAShallowSourceGainsNoHistory(t *testing.T) {
	src, _ := deepenSource(t)
	shallowSource := cloneOf(t, src.dir)
	clone := cloneOf(t, shallowSource)
	deepened, err := DeepenFromLocalSource(context.Background(), clone)
	if err != nil || !deepened {
		t.Fatalf("deepened %t, err %v; want the fetch to run and succeed", deepened, err)
	}
	if _, why := lineTwo(t, clone); why != HistoryShallow {
		t.Errorf("history %q, want %q", why, HistoryShallow)
	}
}

// What Checkout writes for a source named by a relative path, as `draugr scan .` names one, is a
// clone Deepen recognizes as a copy of a repository on this machine.
func TestDeepenRecognizesTheCloneCheckoutMakesOfARelativePath(t *testing.T) {
	src, first := deepenSource(t)
	t.Chdir(src.dir)
	tree, cleanup, err := Checkout(context.Background(), ".", "", Scope{})
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()
	if deepened, err := DeepenFromLocalSource(context.Background(), tree.Dir); err != nil || !deepened {
		t.Fatalf("deepened %t, err %v; want the history fetched", deepened, err)
	}
	if commit, why := lineTwo(t, tree.Dir); commit != first {
		t.Errorf("commit %q (%s), want %s", commit, why, first)
	}
}

// writeScript writes an executable shell script at path that creates marker when it runs.
func writeScript(t *testing.T, path, marker string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	body := "#!/bin/sh\n: > '" + marker + "'\n"
	if err := os.WriteFile(path, []byte(body), 0o700); err != nil { // #nosec G306 -- a hook has to be executable
		t.Fatal(err)
	}
}

// markersIn lists what dir holds.
func markersIn(t *testing.T, dir string) []string {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, e := range entries {
		names = append(names, e.Name())
	}
	return names
}

// The repository being scanned controls its own configuration and hooks, and a git command run
// inside it runs them. Deepening runs every command in the clone and reaches the source only
// through upload-pack, so nothing the source configures runs: not core.fsmonitor, not a hook in
// .git/hooks or in core.hooksPath, not uploadpack.packObjectsHook. The guards are shown to fire for
// a git command run in the source first, so a marker that stays absent means something.
func TestDeepenRunsNothingTheSourceConfigures(t *testing.T) {
	src, first := deepenSource(t)
	markers := t.TempDir()
	scripts := t.TempDir()
	hooksPath := filepath.Join(scripts, "hooks")
	hooks := []string{"reference-transaction", "post-checkout", "pre-auto-gc", "post-index-change", "post-merge", "pre-push"}
	for _, hook := range hooks {
		writeScript(t, filepath.Join(src.dir, ".git", "hooks", hook), filepath.Join(markers, "git-hooks-"+hook))
		writeScript(t, filepath.Join(hooksPath, hook), filepath.Join(markers, "hooks-path-"+hook))
	}
	writeScript(t, filepath.Join(scripts, "fsmonitor"), filepath.Join(markers, "fsmonitor"))
	writeScript(t, filepath.Join(scripts, "pack-objects"), filepath.Join(markers, "pack-objects-hook"))
	src.git("", "", "config", "core.fsmonitor", filepath.Join(scripts, "fsmonitor"))
	src.git("", "", "config", "core.hooksPath", hooksPath)
	src.git("", "", "config", "uploadpack.packObjectsHook", filepath.Join(scripts, "pack-objects"))

	t.Run("a command run in the source runs them", func(t *testing.T) {
		src.git("", "", "status")
		src.git("", "", "tag", "proof")
		got := strings.Join(markersIn(t, markers), " ")
		for _, want := range []string{"fsmonitor", "hooks-path-reference-transaction"} {
			if !strings.Contains(got, want) {
				t.Errorf("markers %q, want %s: the guard would not catch git running in the source", got, want)
			}
		}
	})
	if err := os.RemoveAll(markers); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(markers, 0o700); err != nil {
		t.Fatal(err)
	}

	clone := cloneOf(t, src.dir)
	if deepened, err := DeepenFromLocalSource(context.Background(), clone); err != nil || !deepened {
		t.Fatalf("deepened %t, err %v; want the history fetched", deepened, err)
	}
	if commit, why := lineTwo(t, clone); commit != first {
		t.Errorf("commit %q (%s), want %s", commit, why, first)
	}
	if got := markersIn(t, markers); len(got) != 0 {
		t.Errorf("cloning, deepening and blaming ran what the source configures: %v", got)
	}
}

// A clone whose origin is not a directory on this machine is left as it is, without an attempt to
// fetch: a remote would send its whole history over the network. A URL that cannot resolve would
// fail a fetch, so no error is the proof none was tried.
func TestDeepenLeavesACloneOfARemoteShallow(t *testing.T) {
	src, _ := deepenSource(t)
	notADirectory := filepath.Join(t.TempDir(), "bundle")
	if err := os.WriteFile(notADirectory, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	for name, origin := range map[string]string{
		"https":          "https://draugr.invalid/never.git",
		"ssh":            "git@draugr.invalid:never/never.git",
		"relative path":  "../never",
		"a file":         notADirectory,
		"a missing path": filepath.Join(t.TempDir(), "gone"),
	} {
		t.Run(name, func(t *testing.T) {
			clone := cloneOf(t, src.dir)
			runGit(t, clone, "remote", "set-url", "origin", origin)
			if deepened, err := DeepenFromLocalSource(context.Background(), clone); deepened || err != nil {
				t.Errorf("deepened %t, err %v; want nothing tried", deepened, err)
			}
			if _, why := lineTwo(t, clone); why != HistoryShallow {
				t.Errorf("history %q, want the clone still shallow", why)
			}
		})
	}
	t.Run("no origin", func(t *testing.T) {
		clone := cloneOf(t, src.dir)
		runGit(t, clone, "remote", "remove", "origin")
		if deepened, err := DeepenFromLocalSource(context.Background(), clone); deepened || err != nil {
			t.Errorf("deepened %t, err %v; want nothing tried", deepened, err)
		}
	})
}

// A partial clone has history whose blobs it never fetched, and a sparse one is cut to part of the
// tree; both are left as they are. So is a repository with full history, and a directory that is
// no repository at all.
func TestDeepenLeavesAPartialOrSparseCloneAlone(t *testing.T) {
	src, first := deepenSource(t)
	src.git("", "", "config", "uploadpack.allowFilter", "true")
	for name, extra := range map[string][]string{
		"partial": {"--filter=blob:none"},
		"sparse":  {"--sparse"},
	} {
		t.Run(name, func(t *testing.T) {
			clone := cloneOf(t, src.dir, extra...)
			if deepened, err := DeepenFromLocalSource(context.Background(), clone); deepened || err != nil {
				t.Errorf("deepened %t, err %v; want the clone left as it is", deepened, err)
			}
			if out := strings.TrimSpace(string(runGit(t, clone, "rev-parse", "--is-shallow-repository"))); out != "true" {
				t.Errorf("shallow %q, want the clone still shallow", out)
			}
		})
	}
	t.Run("full history", func(t *testing.T) {
		if deepened, err := DeepenFromLocalSource(context.Background(), src.dir); deepened || err != nil {
			t.Errorf("deepened %t, err %v; want nothing to do", deepened, err)
		}
		if commit, _ := lineTwo(t, src.dir); commit != first {
			t.Errorf("commit %q, want %s", commit, first)
		}
	})
	t.Run("no repository", func(t *testing.T) {
		if deepened, err := DeepenFromLocalSource(context.Background(), t.TempDir()); deepened || err != nil {
			t.Errorf("deepened %t, err %v; want nothing to do", deepened, err)
		}
		empty := t.TempDir()
		if err := os.Mkdir(filepath.Join(empty, ".git"), 0o700); err != nil {
			t.Fatal(err)
		}
		if deepened, err := DeepenFromLocalSource(context.Background(), empty); deepened || err != nil {
			t.Errorf("an empty .git: deepened %t, err %v; want nothing to do", deepened, err)
		}
	})
}

// A fetch that fails, here from an origin holding an object store and no repository, is the error,
// and the clone stays as it was. So is a git that could not be asked, here for want of time.
func TestDeepenReportsAFetchThatFails(t *testing.T) {
	src, _ := deepenSource(t)
	clone := cloneOf(t, src.dir)
	broken := t.TempDir()
	if err := os.MkdirAll(filepath.Join(broken, ".git", "objects"), 0o700); err != nil {
		t.Fatal(err)
	}
	runGit(t, clone, "remote", "set-url", "origin", broken)
	deepened, err := DeepenFromLocalSource(context.Background(), clone)
	if deepened || err == nil || !strings.Contains(err.Error(), "git fetch") {
		t.Errorf("deepened %t, err %v; want the fetch's failure", deepened, err)
	}
	if _, why := lineTwo(t, clone); why != HistoryShallow {
		t.Errorf("history %q, want the clone still shallow", why)
	}

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if deepened, err := DeepenFromLocalSource(ctx, cloneOf(t, src.dir)); deepened || err == nil {
		t.Errorf("deepened %t, err %v; want an error from a git that could not run", deepened, err)
	}
}

// A setting turned off in any of git's spellings of false is off, and a key written with no value
// is on. A fetch that runs out of time says so.
func TestDeepenReadsTheCloneAsGitDoes(t *testing.T) {
	for settings, want := range map[string]bool{
		"core.sparsecheckout\nfalse\x00remote.origin.promisor\nOff\x00": false,
		"core.sparsecheckout\nfalse\x00core.sparsecheckout\x00":         true,
		"remote.origin.partialclonefilter\nblob:none\x00":               true,
		"remote.origin.url\n/src\x00":                                   false,
	} {
		if got := partialOrSparse(configList([]byte(settings))); got != want {
			t.Errorf("%q: %t, want %t", settings, got, want)
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 0)
	defer cancel()
	<-ctx.Done()
	if err := deepenFailure(ctx, "git fetch", context.DeadlineExceeded); !strings.Contains(err.Error(), "did not answer within 2m0s") {
		t.Errorf("error %q, want that the fetch ran out of time", err)
	}
}

// A run shares one read-only checkout between its jobs, and two of them, such as the jobs of two
// components naming one repository, may ask to deepen it at once. One fetch runs, the other finds
// the history already there, and the checkout is read-only again afterwards.
func TestDeepenASharedReadOnlyCheckout(t *testing.T) {
	src, first := deepenSource(t)
	pool := NewPool()
	defer pool.Close()
	tree, release, err := pool.Checkout(context.Background(), "k", func(ctx context.Context) (Tree, func(), error) {
		return Checkout(ctx, src.dir, "", Scope{})
	})
	if err != nil {
		t.Fatal(err)
	}
	defer release()

	var wg sync.WaitGroup
	results := make([]bool, 2)
	errs := make([]error, 2)
	for i := range results {
		wg.Go(func() { results[i], errs[i] = DeepenFromLocalSource(context.Background(), tree.Dir) })
	}
	wg.Wait()
	if errs[0] != nil || errs[1] != nil || results[0] == results[1] {
		t.Fatalf("deepened %v, errors %v; want one fetch and no error", results, errs)
	}
	if commit, why := lineTwo(t, tree.Dir); commit != first {
		t.Errorf("commit %q (%s), want %s", commit, why, first)
	}
	info, err := os.Stat(filepath.Join(tree.Dir, ".git"))
	if err != nil {
		t.Fatal(err)
	}
	if perm := info.Mode().Perm(); perm != 0o555 {
		t.Errorf(".git is %o after deepening, want it read-only again, 555", perm)
	}
}

// A repository outside the temporary directory is not one Draugr made, so it is never fetched into,
// however shallow and local its origin.
func TestDeepenLeavesARepositoryOutsideTheTemporaryDirectoryAlone(t *testing.T) {
	src, _ := deepenSource(t)
	clone := cloneOf(t, src.dir)
	t.Setenv("TMPDIR", t.TempDir())
	if deepened, err := DeepenFromLocalSource(context.Background(), clone); deepened || err != nil {
		t.Errorf("deepened %t, err %v; want nothing done outside the temporary directory", deepened, err)
	}
	if _, why := lineTwo(t, clone); why != HistoryShallow {
		t.Errorf("history %q, want the repository still shallow", why)
	}
}

// A source whose object store is over the cap is not copied, and the error says how large it is.
func TestDeepenRefusesASourceOverTheCap(t *testing.T) {
	src, _ := deepenSource(t)
	clone := cloneOf(t, src.dir)
	defer func(was int64) { deepenMaxBytes = was }(deepenMaxBytes)
	deepenMaxBytes = 1
	deepened, err := DeepenFromLocalSource(context.Background(), clone)
	if deepened || err == nil || !strings.Contains(err.Error(), "over the 0 MiB a deepen copies") {
		t.Errorf("deepened %t, err %v; want the cap named", deepened, err)
	}
	if _, why := lineTwo(t, clone); why != HistoryShallow {
		t.Errorf("history %q, want the clone still shallow", why)
	}
}

// A variable inherited from a git hook that names another object store does not send the fetch's
// objects there.
func TestDeepenIgnoresAnInheritedObjectDirectory(t *testing.T) {
	src, first := deepenSource(t)
	clone := cloneOf(t, src.dir)
	elsewhere := t.TempDir()
	t.Setenv("GIT_OBJECT_DIRECTORY", elsewhere)
	t.Setenv("GIT_DIR", filepath.Join(elsewhere, "nothing"))
	if deepened, err := DeepenFromLocalSource(context.Background(), clone); !deepened || err != nil {
		t.Fatalf("deepened %t, err %v; want the history fetched into the clone", deepened, err)
	}
	if commit, why := lineTwo(t, clone); commit != first || why != "" {
		t.Errorf("commit %q (%s), want %s", commit, why, first)
	}
	if entries, err := os.ReadDir(elsewhere); err != nil || len(entries) > 0 {
		t.Errorf("the inherited object directory holds %d entries (%v), want none", len(entries), err)
	}
}

// What git printed reaches the log as one line with no control character, whatever the source's
// upload-pack wrote.
func TestDeepenFailureIsOneCleanLine(t *testing.T) {
	err := deepenFailure(context.Background(), "git fetch from /src", errors.New("exit status 128: remote: \x1b[31mred\x1b[0m\nfatal: second line"))
	if got, want := err.Error(), "git fetch from /src: exit status 128: remote: [31mred[0m"; got != want {
		t.Errorf("got %q, want %q", got, want)
	}
}

// A commit is in a checkout's history when HEAD descends from it. One on a branch HEAD never
// merged, and one the checkout does not hold at all, as a branch merged by squash leaves, are not.
func TestInHistoryTellsAMergedCommitFromOneElsewhere(t *testing.T) {
	r := newHistoryRepo(t)
	first := r.commit("a.txt", "one\n", "Ada Lovelace", "2026-09-14T10:00:00Z")
	r.git("", "", "checkout", "-q", "-b", "side")
	side := r.commit("b.txt", "side\n", "Ada Lovelace", "2026-09-15T10:00:00Z")
	r.git("", "", "checkout", "-q", "main")
	tip := r.commit("a.txt", "two\n", "Ada Lovelace", "2026-09-16T10:00:00Z")
	for _, c := range []struct {
		commit string
		want   bool
	}{
		{first, true},
		{tip, true},
		{side, false},
		{strings.Repeat("1", 40), false},
	} {
		got, err := InHistory(context.Background(), r.dir, c.commit)
		if err != nil || got != c.want {
			t.Errorf("InHistory(%s) = %t, %v; want %t", c.commit, got, err, c.want)
		}
	}
	if _, err := InHistory(context.Background(), t.TempDir(), first); err == nil {
		t.Error("InHistory outside a repository gave no error")
	}
}
