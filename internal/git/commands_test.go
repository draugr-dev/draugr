package git

import (
	"os"
	"os/exec"
	"path/filepath"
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
