package git

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestARepositorysOwnCommandsAreNotRun(t *testing.T) {
	dir := t.TempDir()
	ran := filepath.Join(t.TempDir(), "ran")
	for _, args := range [][]string{{"init", "-q"}, {"config", "core.fsmonitor", "touch " + ran + "; false"}} {
		if out, err := exec.Command("git", append([]string{"-C", dir}, args...)...).CombinedOutput(); err != nil { // #nosec G204 -- the test's own arguments
			t.Fatalf("%v: %s", err, out)
		}
	}
	for _, name := range []string{"GIT_CONFIG_KEY_1", "GIT_CONFIG_VALUE_1", "GIT_CONFIG_KEY_2", "GIT_CONFIG_VALUE_2"} {
		t.Setenv(name, "")
	}
	t.Setenv("GIT_CONFIG_COUNT", "1")
	t.Setenv("GIT_CONFIG_KEY_0", "user.name")
	t.Setenv("GIT_CONFIG_VALUE_0", "operator")
	IgnoreRepositoryCommands()
	UncommittedFiles(t.Context(), dir)
	if _, err := os.Stat(ran); err == nil {
		t.Error("a command in the repository's .git/config ran")
	}
	if out, err := exec.Command("git", "config", "user.name").Output(); err != nil || string(out) != "operator\n" {
		t.Errorf("user.name = %q, %v; want what the operator set in the environment kept", out, err)
	}
}

// A repository can commit a link where its reports go, and an operator can make one.
func TestMakeOutputDirRefusesALinkTheRepositoryCommits(t *testing.T) {
	dir, outside := t.TempDir(), t.TempDir()
	t.Chdir(dir)
	for link, to := range map[string]string{"theirs": outside, "mine": outside} {
		if err := os.Symlink(to, link); err != nil {
			t.Fatal(err)
		}
	}
	for _, args := range [][]string{{"init", "-q"}, {"add", "theirs"}} {
		if out, err := exec.Command("git", args...).CombinedOutput(); err != nil { // #nosec G204 -- the test's own arguments
			t.Fatalf("%v: %s", err, out)
		}
	}
	for _, refused := range []string{"theirs", "theirs/reports", filepath.Join(dir, "theirs", "reports")} {
		if err := MakeOutputDir(t.Context(), refused); err == nil {
			t.Errorf("%s was made through a link the repository commits", refused)
		}
	}
	if left, _ := os.ReadDir(outside); len(left) != 0 {
		t.Errorf("%d folders were made where the link leads", len(left))
	}
	for _, made := range []string{"mine/reports", "plain/reports", ".", filepath.Join(outside, "elsewhere")} {
		if err := MakeOutputDir(t.Context(), made); err != nil {
			t.Errorf("%s: %v", made, err)
		} else if info, err := os.Stat(made); err != nil || !info.IsDir() {
			t.Errorf("%s was not made: %v", made, err)
		}
	}
}

// A folder a pipeline restored is trusted, and one the repository commits files to is not, whichever
// way it is named.
func TestRefuseCommitted(t *testing.T) {
	dir, outside := t.TempDir(), t.TempDir()
	t.Chdir(dir)
	for _, f := range []string{"committed/entry", "mixed/entry", "mixed/restored", "restored/entry", "kept/.gitkeep", "kept/restored"} {
		if err := os.MkdirAll(filepath.Dir(f), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(f, nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Symlink("committed", "link"); err != nil {
		t.Fatal(err)
	}
	for _, args := range [][]string{{"init", "-q"}, {"add", "committed", "mixed/entry", "link", "kept/.gitkeep"}} {
		if out, err := exec.Command("git", args...).CombinedOutput(); err != nil { // #nosec G204 -- the test's own arguments
			t.Fatalf("%v: %s", err, out)
		}
	}
	for _, refused := range []string{"committed", "mixed", "link", filepath.Join(dir, "committed")} {
		if err := RefuseCommitted(t.Context(), refused); err == nil || !strings.Contains(err.Error(), "entry") {
			t.Errorf("%s: %v, want a refusal naming a committed file", refused, err)
		}
	}
	for _, trusted := range []string{"restored", "kept", "not-made-yet", outside} {
		if err := RefuseCommitted(t.Context(), trusted); err != nil {
			t.Errorf("%s: %v", trusted, err)
		}
	}
	// A repository git cannot read is not taken as one that commits nothing.
	if err := os.WriteFile(filepath.Join(".git", "index"), []byte("not an index"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := RefuseCommitted(t.Context(), "restored"); err == nil {
		t.Error("a folder of a repository git could not read was trusted")
	}
	if err := os.WriteFile(filepath.Join(".git", "HEAD"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := RefuseCommitted(t.Context(), "restored"); err == nil {
		t.Error("a folder of a repository git does not recognize was trusted")
	}
}

// A disk that ignores case opens one name through a link committed under another, which git's own
// lookup does not find. Stood in for here by a link whose committed name differs in case.
func TestACommittedLinkIsFoundWhateverItsCase(t *testing.T) {
	dir, outside := t.TempDir(), t.TempDir()
	t.Chdir(dir)
	if err := os.Mkdir("svc", 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, "Reports"); err != nil {
		t.Fatal(err)
	}
	for _, args := range [][]string{{"init", "-q"}, {"add", "Reports"}} {
		if out, err := exec.Command("git", args...).CombinedOutput(); err != nil { // #nosec G204 -- the test's own arguments
			t.Fatalf("%v: %s", err, out)
		}
	}
	if _, err := os.Lstat("reports"); err != nil {
		if err := os.Symlink(outside, "reports"); err != nil {
			t.Fatal(err)
		}
	}
	if err := MakeOutputDir(t.Context(), "reports"); err == nil {
		t.Error("reports was made through a link committed as Reports")
	}
	// From a folder beside it, by a whole path and by one that climbs.
	t.Chdir("svc")
	for _, refused := range []string{filepath.Join(dir, "Reports", "x"), filepath.Join("..", "Reports")} {
		if err := MakeOutputDir(t.Context(), refused); err == nil {
			t.Errorf("%s was made through a committed link", refused)
		}
	}
	// A repository git cannot read does not clear the link.
	if err := os.WriteFile(filepath.Join(dir, ".git", "index"), []byte("not an index"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := MakeOutputDir(t.Context(), filepath.Join(dir, "Reports")); err == nil {
		t.Error("a link git could not answer for was followed")
	}
}
