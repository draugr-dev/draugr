package ciguard

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/draugr-dev/draugr/internal/standin"
)

// committed adds a file or, for a target, a link to the repository's head, and commits it.
func (r *diffRepo) committed(path, content, target string) {
	r.t.Helper()
	at := filepath.Join(r.dir, path)
	if err := os.MkdirAll(filepath.Dir(at), 0o750); err != nil {
		r.t.Fatal(err)
	}
	var err error
	if target != "" {
		err = os.Symlink(target, at)
	} else {
		err = os.WriteFile(at, []byte(content), 0o600)
	}
	if err != nil {
		r.t.Fatal(err)
	}
	r.git("add", "-A")
	r.git("commit", "-qm", "c")
}

// The comparison reads what this run's scans wrote. A checkout can hold a folder with the name the
// reports go to, and a file in it says nothing about the head.
func TestTheActionComparesOnlyTheReportsItsScansWrote(t *testing.T) {
	t.Parallel()
	const refused = "draugr.saga.yaml=acceptedBy"
	for name, tc := range map[string]struct {
		head         []string
		path, target string
		earlier      bool
		want         string
	}{
		"a report in the checkout, and a head the scan refuses": {head: []string{refused}, path: "out/results.sarif", want: "The head scan wrote no report"},
		"a report an earlier step left":                         {head: []string{refused}, earlier: true, want: "The head scan wrote no report"},
		"a link in place of the folder":                         {head: []string{"draugr.saga.yaml"}, path: "out", target: "../tmp/draugr-base", want: "out is a link this repository commits"},
		"a link above the folder":                               {head: []string{"draugr.saga.yaml"}, path: "out", target: "../tmp", want: "out is a link this repository commits"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			r := newDiffRepo(t)
			base := r.commit([]string{"draugr.saga.yaml"})
			r.commit(tc.head)
			if tc.path != "" {
				r.committed(tc.path, `{"runs":[]}`, tc.target)
			}
			if tc.earlier {
				left := filepath.Join(r.tmp, "draugr-head")
				if err := os.MkdirAll(left, 0o750); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(filepath.Join(left, "results.sarif"), []byte(`{"runs":[]}`), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			output := "out"
			if name == "a link above the folder" {
				output = "out/reports"
			}
			out, diffs, ok := r.run(base, "INPUT_OUTPUT="+output)
			if ok || !strings.Contains(out, "::error::"+tc.want) && !strings.Contains(out, tc.want) {
				t.Errorf("succeeded = %v, want a failure saying %q:\n%s", ok, tc.want, out)
			}
			if diffs != "" {
				t.Errorf("compared reports it did not write:\n%s", diffs)
			}
		})
	}
}

// The reports a later step uploads are in the folder the output input names, where a file the
// checkout holds as a link is replaced rather than written through.
func TestTheActionCopiesTheHeadsReportsToTheOutputFolder(t *testing.T) {
	t.Parallel()
	r := newDiffRepo(t)
	base := r.commit([]string{"draugr.saga.yaml"})
	r.commit([]string{"draugr.saga.yaml"})
	elsewhere := filepath.Join(r.root, "elsewhere")
	if err := os.WriteFile(elsewhere, []byte("kept"), 0o600); err != nil {
		t.Fatal(err)
	}
	r.committed("out/results.sarif", "", elsewhere)
	out, _, ok := r.run(base, "INPUT_OUTPUT=out")
	if !ok {
		t.Fatalf("the step failed:\n%s", out)
	}
	for _, name := range []string{"results.sarif", "results-new.sarif"} {
		if info, err := os.Lstat(filepath.Join(r.dir, "out", name)); err != nil || !info.Mode().IsRegular() {
			t.Errorf("%s is not a file in the output folder: %v", name, err)
		}
	}
	if b, _ := os.ReadFile(elsewhere); string(b) != "kept" { // #nosec G304 -- under t.TempDir()
		t.Errorf("a report was written through a link, over %q", b)
	}
	outputs, _ := os.ReadFile(filepath.Join(r.root, "github-output")) // #nosec G304 -- under t.TempDir()
	if !strings.Contains(string(outputs), "sarif=out/results-new.sarif\n") {
		t.Errorf("the sarif output does not name the copy: %s", outputs)
	}
}

// The GitLab job compares reports outside the checkout too, whatever folders the merge request commits.
func TestTheGitLabJobComparesOnlyTheReportsItsScansWrote(t *testing.T) {
	t.Parallel()
	r := newDiffRepo(t)
	base := r.commit([]string{"draugr.saga.yaml"})
	r.commit([]string{"draugr.saga.yaml"})
	r.committed("draugr-base-out", "", "draugr-out")
	r.committed("draugr-out", "", "elsewhere")
	r.git("remote", "add", "origin", r.dir)
	// The script puts $HOME's own folders first on PATH.
	home := filepath.Join(r.root, "home")
	if err := os.MkdirAll(filepath.Join(home, ".local", "bin"), 0o750); err != nil {
		t.Fatal(err)
	}
	// #nosec G306 -- the stub has to be executable to stand in for the binary
	standin.Write(t, filepath.Join(home, ".local", "bin", "draugr"), []byte(stubDraugr), 0o700)
	script := scriptText(t, map[string]any{"script": readGitLabTemplate(t)["draugr"].(map[string]any)["script"]})
	cmd := exec.Command("bash", "-c", script) // #nosec G204 -- the template's own checked-in script
	cmd.Dir = r.dir
	cmd.Env = append(os.Environ(), "HOME="+home, "STUB_LOG="+r.log, "STUB_SCANS="+r.scans, "TMPDIR="+r.tmp,
		"CI_PROJECT_DIR="+r.dir, "CI_MERGE_REQUEST_IID=1", "CI_MERGE_REQUEST_DIFF_BASE_SHA="+base,
		"DRAUGR_BASE_WORKTREE="+filepath.Join(r.root, "base"), "DRAUGR_SAGA=draugr.saga.yaml")
	if b, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("the script failed: %v\n%s", err, b)
	}
	diffs, _ := os.ReadFile(r.log) // #nosec G304 -- written by the stub under t.TempDir()
	fields := strings.Fields(string(diffs))
	if len(fields) < 3 || !strings.HasPrefix(fields[1], r.tmp) || !strings.HasPrefix(fields[2], r.tmp) || fields[1] == fields[2] {
		t.Errorf("the diff does not read two reports outside the checkout: %s", diffs)
	}
	if info, err := os.Lstat(filepath.Join(r.dir, "draugr-out")); err != nil || !info.IsDir() {
		t.Errorf("draugr-out is not a folder of this run's reports: %v", err)
	}
}
