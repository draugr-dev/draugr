package git

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// repositoryLayout writes the files that make git read folder as a repository.
func repositoryLayout(t *testing.T, folder, head string) {
	t.Helper()
	for name, content := range map[string]string{
		"HEAD": head + "\n", "refs/heads/.keep": "", "objects/info/alternates": "../../.git/objects\n",
		"config": "[core]\n\trepositoryformatversion = 0\n\tbare = false\n\tworktree = .\n",
	} {
		at := filepath.Join(folder, name)
		if err := os.MkdirAll(filepath.Dir(at), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(at, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

func gitIn(t *testing.T, dir string, args ...string) string {
	t.Helper()
	cmd := exec.Command("git", append([]string{"-c", "user.name=t", "-c", "user.email=t@t.invalid", "-c", "commit.gpgsign=false"}, args...)...) // #nosec G204 -- the test's own arguments
	cmd.Dir = dir
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %v: %v\n%s", args, err, out)
	}
	return strings.TrimSpace(string(out))
}

// A folder whose files make git read it as a repository answers for the checkout it is committed in, so
// each place that asks git about a local folder refuses it.
func TestACommittedRepositoryLayoutIsRefused(t *testing.T) {
	dir := t.TempDir()
	t.Chdir(dir)
	gitIn(t, dir, "init", "-q", "-b", "main")
	for name, content := range map[string]string{"svc/x.py": "old\n", ".cache/entry": "result\n"} {
		if err := os.MkdirAll(filepath.Dir(name), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(name, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	gitIn(t, dir, "add", "-A")
	gitIn(t, dir, "commit", "-qm", "base")
	base := gitIn(t, dir, "rev-parse", "HEAD")
	repositoryLayout(t, "svc", base)
	repositoryLayout(t, ".cache", base)
	if err := os.MkdirAll("svc/deep", 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile("svc/deep/y.py", nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(t.TempDir(), "svc/out"); err != nil {
		t.Fatal(err)
	}
	gitIn(t, dir, "add", "-A")
	gitIn(t, dir, "commit", "-qm", "head")

	ctx := t.Context()
	for _, folder := range []string{"svc", "svc/deep"} {
		if _, _, err := Checkout(ctx, folder, "", Scope{}); err == nil {
			t.Errorf("%s was cloned", folder)
		}
		if _, _, err := CheckoutWorkingTree(ctx, folder, Scope{}); err == nil {
			t.Errorf("the working tree at %s was copied", folder)
		}
		if got, err := ResolveRevision(ctx, folder, ""); err == nil {
			t.Errorf("%s resolved to %s", folder, got)
		}
		if got, _ := ResolveTree(ctx, folder, base, []string{"svc"}); got != "" {
			t.Errorf("%s has the tree identity %s", folder, got)
		}
		if root, _, ok := Subdirectory(ctx, folder); ok {
			t.Errorf("%s is in a work tree at %s", folder, root)
		}
		if _, err := WorkingTreeFiles(ctx, folder); err == nil {
			t.Errorf("the files of %s were listed", folder)
		}
		if _, err := ModuleRoots(ctx, folder, "", false, "go.mod", []string{"."}); folder == "svc" && err != nil {
			t.Errorf("a scope of the whole folder asks git nothing: %v", err)
		}
		if _, err := ModuleRoots(ctx, folder, "", false, "go.mod", []string{"deep"}); err == nil {
			t.Errorf("the modules of %s were listed", folder)
		}
		if got := RemoteURL(ctx, folder); got != "" {
			t.Errorf("%s has the remote %s", folder, got)
		}
	}
	if err := MakeOutputDir(ctx, "svc/out"); err == nil {
		t.Error("the output folder was made through a committed link")
	}
	if err := RefuseCommitted(ctx, ".cache"); err == nil {
		t.Error("a committed cache was trusted")
	}
	// The checkout itself is unaffected.
	tree, cleanup, err := Checkout(ctx, ".", "", Scope{})
	if err != nil {
		t.Fatal(err)
	}
	cleanup()
	if tree.Revision != gitIn(t, dir, "rev-parse", "HEAD") {
		t.Errorf("the checkout read %s", tree.Revision)
	}
}

// Git reads objects and refs from the folder a commondir file names, so HEAD and that file are enough.
func TestALayoutThatBorrowsItsObjectsIsRefused(t *testing.T) {
	dir := t.TempDir()
	gitIn(t, dir, "init", "-q")
	svc := filepath.Join(dir, "svc")
	if err := os.Mkdir(svc, 0o750); err != nil {
		t.Fatal(err)
	}
	for name, content := range map[string]string{"HEAD": "ref: refs/heads/x\n", "commondir": "../.git\n"} {
		if err := os.WriteFile(filepath.Join(svc, name), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	gitIn(t, dir, "add", "-A")
	if err := RefuseCommittedRepository(t.Context(), svc); err == nil || !strings.Contains(err.Error(), "HEAD") {
		t.Errorf("%v, want a refusal naming the HEAD file", err)
	}
}

// What an operator has on disk is theirs: a bare repository, in no checkout or untracked inside one.
func TestABareRepositoryOfTheOperatorsIsRead(t *testing.T) {
	outer := t.TempDir()
	src := filepath.Join(outer, "src")
	if err := os.Mkdir(src, 0o750); err != nil {
		t.Fatal(err)
	}
	gitIn(t, src, "init", "-q", "-b", "main")
	gitIn(t, src, "commit", "--allow-empty", "-qm", "c")
	gitIn(t, outer, "clone", "-q", "--bare", src, "bare.git")
	bare := filepath.Join(outer, "bare.git")
	want := gitIn(t, src, "rev-parse", "HEAD")
	for _, inside := range []bool{false, true} {
		if inside {
			gitIn(t, outer, "init", "-q")
		}
		if got, err := ResolveRevision(t.Context(), bare, ""); err != nil || got != want {
			t.Errorf("inside another checkout %v: %s, %v", inside, got, err)
		}
		_, cleanup, err := Checkout(t.Context(), bare, "", Scope{})
		if err != nil {
			t.Errorf("inside another checkout %v: %v", inside, err)
			continue
		}
		cleanup()
	}
	if err := RefuseCommittedRepository(t.Context(), filepath.Join(outer, "missing")); err != nil {
		t.Errorf("a folder that is not there: %v", err)
	}
}
