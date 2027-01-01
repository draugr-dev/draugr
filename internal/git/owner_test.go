package git

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/draugr-dev/draugr/internal/standin"
)

// gitThatRefusesTheClone puts a git on PATH that answers inside the checkout at src and refuses to
// serve it to a clone, as Git 2.47 does for another user's repository when safe.directory names the
// folder alone.
func gitThatRefusesTheClone(t *testing.T, src, sha string) {
	t.Helper()
	dir := t.TempDir()
	script := "#!/bin/sh\ncase \"$*\" in\n" +
		"*ls-remote*) echo \"fatal: detected dubious ownership in repository at '" + src + "/.git'\" >&2; exit 128 ;;\n" +
		"*rev-parse\\ HEAD*) echo " + sha + " ;;\n" +
		"*) exit 1 ;;\nesac\n"
	standin.Write(t, filepath.Join(dir, "git"), []byte(script), 0o700)
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
}

// asAnotherUser has git treat every repository as another user's, which a test cannot arrange without
// root. The system configuration is left out, because a CI image's can trust every directory.
func asAnotherUser(t *testing.T) {
	t.Helper()
	t.Setenv("GIT_TEST_ASSUME_DIFFERENT_OWNER", "1")
	t.Setenv("GIT_CONFIG_NOSYSTEM", "1")
}

// A checkout whose folder git trusts and whose .git folder it does not answers from inside and
// cannot be cloned, so it does not resolve for a caller asking whether a scan can read it.
func TestARepositoryGitWouldNotCloneDoesNotResolve(t *testing.T) {
	src, sha := t.TempDir(), strings.Repeat("a", 40)
	gitThatRefusesTheClone(t, src, sha)
	if got, err := ResolveRevision(t.Context(), src, ""); err != nil || got != sha {
		t.Fatalf("inside the checkout: %q, %v; want the commit", got, err)
	}
	for _, revision := range []string{"", sha} {
		if got, err := ResolveForClone(t.Context(), src, revision); err == nil {
			t.Errorf("at %q: resolved %q, and its clone is refused", revision, got)
		}
	}
}

// Whether a clone of another user's repository is refused depends on the release of git, so what
// this machine's own git does with each setting a user could have is the answer to agree with.
func TestResolvingAgreesWithTheClone(t *testing.T) {
	src, sha := initRepo(t)
	sub := filepath.Join(src, "svc")
	if err := os.Mkdir(sub, 0o750); err != nil {
		t.Fatal(err)
	}
	asAnotherUser(t)
	for name, tc := range map[string]struct {
		safe    []string
		url     string
		trusted bool // whether every release of git reads it
	}{
		"nothing trusted":               {nil, src, false},
		"the folder alone":              {[]string{src}, src, false},
		"the folder alone, from inside": {[]string{src}, sub, false},
		"the folder and its .git":       {[]string{src, src + "/.git"}, src, true},
		"everything":                    {[]string{"*"}, sub, true},
	} {
		t.Run(name, func(t *testing.T) {
			config := filepath.Join(t.TempDir(), "gitconfig")
			text := "[safe]\n"
			for _, s := range tc.safe {
				text += "\tdirectory = " + s + "\n"
			}
			if err := os.WriteFile(config, []byte(text), 0o600); err != nil {
				t.Fatal(err)
			}
			t.Setenv("GIT_CONFIG_GLOBAL", config)
			_, cleanup, cloneErr := Checkout(t.Context(), src, "", Scope{})
			if cloneErr == nil {
				cleanup()
			} else if said, refused := OwnershipRefusal(cloneErr.Error()); tc.trusted || !refused || !strings.Contains(said, src) {
				t.Fatalf("the clone answered %v, read as %q; want a refusal naming the path, and only where git is not told to trust it", cloneErr, said)
			}
			for _, revision := range []string{"", sha} {
				got, err := ResolveForClone(t.Context(), tc.url, revision)
				if cloneErr != nil && err == nil {
					t.Errorf("at %q: resolved %q, and the clone is refused: %v", revision, got, cloneErr)
				}
				if tc.trusted && (err != nil || got != sha) {
					t.Errorf("at %q: resolved %q, %v; want %s", revision, got, err, sha)
				}
			}
		})
	}
}

// Another failure keeps its own words.
func TestOnlyAnOwnershipRefusalReadsAsOne(t *testing.T) {
	if said, refused := OwnershipRefusal("fatal: repository 'x' does not exist"); refused {
		t.Errorf("read as an ownership refusal: %q", said)
	}
	got, ok := OwnershipRefusal("git clone: exit status 128: fatal: detected dubious ownership in repository at '/work/./.git' To add an exception")
	if want := "another user owns it; if trusted, add to Git's safe.directory: /work/.git"; !ok || got != want {
		t.Errorf("= %q, %v, want %q", got, ok, want)
	}
}

// Git answers no command inside a checkout another user owns, and the count of its uncommitted files
// is then unknown rather than 0. Trusted, it is counted.
func TestAnotherUsersCheckoutIsNotCountedAsClean(t *testing.T) {
	src, _ := initRepo(t)
	if err := os.WriteFile(filepath.Join(src, "new.txt"), []byte("new"), 0o600); err != nil {
		t.Fatal(err)
	}
	asAnotherUser(t)
	config := filepath.Join(t.TempDir(), "gitconfig")
	t.Setenv("GIT_CONFIG_GLOBAL", config)
	if n, unread := UncommittedFiles(t.Context(), src); n != 0 || !strings.Contains(unread, "another user owns") || !strings.Contains(unread, "safe.directory") {
		t.Errorf("= %d, %q; want the owner and the setting", n, unread)
	}
	if err := os.WriteFile(config, []byte("[safe]\n\tdirectory = *\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if n, unread := UncommittedFiles(t.Context(), src); n != 1 || unread != "" {
		t.Errorf("trusted: = %d, %q; want 1 file", n, unread)
	}
}

// A repository with no working tree has no uncommitted files, and any other failure keeps git's words.
func TestWhyUncommittedFilesWereNotCounted(t *testing.T) {
	src, _ := initRepo(t)
	bare := filepath.Join(t.TempDir(), "bare.git")
	runGit(t, src, "clone", "-q", "--bare", src, bare)
	if n, unread := UncommittedFiles(t.Context(), bare); n != 0 || unread != "" {
		t.Errorf("bare: = %d, %q; want nothing to count", n, unread)
	}
	if err := os.WriteFile(filepath.Join(src, ".git", "index"), []byte("not an index"), 0o600); err != nil {
		t.Fatal(err)
	}
	if n, unread := UncommittedFiles(t.Context(), src); n != 0 || !strings.HasPrefix(unread, "git status failed: ") || strings.Contains(unread, "\n") {
		t.Errorf("damaged index: = %d, %q; want git's reason on one line", n, unread)
	}
	t.Setenv("PATH", t.TempDir())
	if n, unread := UncommittedFiles(t.Context(), src); n != 0 || unread != "" {
		t.Errorf("no git: = %d, %q; the clone says so", n, unread)
	}
}

// gitThatClonesAndAnswersNothingInside puts a git on PATH that serves src to a clone and refuses
// every command run inside it, as Git 2.56 does for another user's repository.
func gitThatClonesAndAnswersNothingInside(t *testing.T, src, sha string) {
	t.Helper()
	dir := t.TempDir()
	script := "#!/bin/sh\ncase \"$*\" in\n" +
		"*ls-remote*no-such-branch*) ;;\n" +
		"*ls-remote*) printf '" + sha + "\\tHEAD\\n' ;;\n" +
		"*) echo \"fatal: detected dubious ownership in repository at '" + src + "'\" >&2; exit 128 ;;\nesac\n"
	standin.Write(t, filepath.Join(dir, "git"), []byte(script), 0o700)
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
}

// A scan clones, so a repository git serves to a clone resolves, whatever git says inside it.
func TestARepositoryGitClonesResolvesThoughItAnswersNothingInside(t *testing.T) {
	src, sha := t.TempDir(), strings.Repeat("a", 40)
	gitThatClonesAndAnswersNothingInside(t, src, sha)
	for _, revision := range []string{"", "main", sha} {
		if got, err := ResolveForClone(t.Context(), src, revision); err != nil || got != sha {
			t.Errorf("at %q: %q, %v; want the commit", revision, got, err)
		}
	}
	if got, err := ResolveForClone(t.Context(), src, "no-such-branch"); err == nil {
		t.Errorf("a branch it does not have resolved to %q", got)
	}
}

// Paths in another user's checkout are found where this machine's git would clone it, and only there.
func TestPathsInAnotherUsersCheckoutAgreeWithTheClone(t *testing.T) {
	src, sha := initRepo(t)
	asAnotherUser(t)
	// The switch makes Draugr's own temporary repositories another user's too, so those are trusted.
	own, config := t.TempDir(), filepath.Join(t.TempDir(), "gitconfig")
	if err := os.WriteFile(config, []byte("[safe]\n\tdirectory = "+own+"/*\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("TMPDIR", own)
	t.Setenv("GIT_CONFIG_GLOBAL", config)
	_, cleanup, cloneErr := Checkout(t.Context(), src, "", Scope{})
	if cloneErr == nil {
		cleanup()
	}
	for _, paths := range [][]string{nil, {"file.txt"}} {
		if got, err := PathsAt(t.Context(), src, sha, paths); (err == nil) != (cloneErr == nil) || err == nil && got != sha {
			t.Errorf("%v: = %q, %v, and the clone said %v", paths, got, err, cloneErr)
		}
	}
	if _, err := PathsAt(t.Context(), src, sha, []string{"missing"}); err == nil {
		t.Error("a path the repository does not hold was found")
	}
}

// A folder in another user's checkout is found in it, by the root git names when it refuses, so that a
// scan clones the checkout rather than a folder that is no repository.
func TestAFolderInAnotherUsersCheckoutIsFoundInIt(t *testing.T) {
	repo, sha := initRepo(t)
	nested := filepath.Join(repo, "services", "payments")
	if err := os.MkdirAll(nested, 0o750); err != nil {
		t.Fatal(err)
	}
	bare := filepath.Join(t.TempDir(), "bare.git")
	runGit(t, repo, "clone", "-q", "--bare", repo, bare)
	link := filepath.Join(t.TempDir(), "link")
	if err := os.Symlink(nested, link); err != nil {
		t.Fatal(err)
	}
	want, err := filepath.EvalSymlinks(repo)
	if err != nil {
		t.Fatal(err)
	}
	asAnotherUser(t)
	t.Setenv("GIT_CONFIG_GLOBAL", filepath.Join(t.TempDir(), "gitconfig"))
	for _, c := range []struct{ path, rel string }{{nested, "services/payments"}, {link, "services/payments"}, {repo, ""}} {
		root, rel, ok := Subdirectory(t.Context(), c.path)
		if !ok || root != want || rel != c.rel {
			t.Errorf("Subdirectory(%s) = %q, %q, %v; want %q, %q, true", c.path, root, rel, ok, want, c.rel)
		}
	}
	for _, path := range []string{bare, filepath.Join(repo, ".git"), filepath.Join(repo, ".git", "refs"), t.TempDir()} {
		if root, _, ok := Subdirectory(t.Context(), path); ok {
			t.Errorf("Subdirectory(%s) = %q for something that is no work tree", path, root)
		}
	}
	// The folder resolves exactly where the root does, whichever this machine's git decides.
	fromRoot, rootErr := ResolveForClone(t.Context(), repo, "")
	fromFolder, folderErr := ResolveForClone(t.Context(), nested, "")
	if fromFolder != fromRoot || (folderErr == nil) != (rootErr == nil) || rootErr == nil && fromRoot != sha {
		t.Errorf("the folder resolved to %q, %v, and the root to %q, %v", fromFolder, folderErr, fromRoot, rootErr)
	}
}

// Only a refusal that names a checkout holding the folder says where the folder is.
func TestARefusalNamingAnotherFolderPlacesNothing(t *testing.T) {
	repo, _ := initRepo(t)
	elsewhere := t.TempDir()
	refusal := func(path string) error {
		return &exec.ExitError{Stderr: []byte("fatal: detected dubious ownership in repository at '" + path + "'")}
	}
	for name, c := range map[string]struct {
		dir string
		err error
	}{
		"git did not start":         {repo, exec.ErrNotFound},
		"another failure":           {repo, &exec.ExitError{Stderr: []byte("fatal: not a git repository")}},
		"no checkout at the path":   {elsewhere, refusal(elsewhere)},
		"a checkout not holding it": {elsewhere, refusal(repo)},
		"a folder that is gone":     {filepath.Join(repo, "gone"), refusal(repo)},
	} {
		if root, rel, ok := refusedRoot(c.dir, c.err); ok {
			t.Errorf("%s: = %q, %q; want no answer", name, root, rel)
		}
	}
}
