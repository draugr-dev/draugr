package git

import (
	"os"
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
	// Git reads this to treat every repository as another user's, which a test cannot arrange
	// without root.
	t.Setenv("GIT_TEST_ASSUME_DIFFERENT_OWNER", "1")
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
