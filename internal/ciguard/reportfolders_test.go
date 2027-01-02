package ciguard

import (
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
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

// However the two inputs are written, each folder on the way to the reports is asked about, and a link
// an earlier step of the job made is followed.
func TestTheActionAsksAboutEveryFolderOnTheWayToTheReports(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		link, work, output string
		untracked, ok      bool
	}{
		"a relative working directory":                {link: "svc/out", work: "svc", output: "out"},
		"an absolute working directory":               {link: "svc/out", work: "$REPO/svc", output: "out"},
		"an absolute output beside the working one":   {link: "reports", work: "svc", output: "$REPO/reports"},
		"a working directory that is a link":          {link: "other", work: "other", output: "out"},
		"a link an earlier step made":                 {link: "svc/out", work: "svc", output: "out", untracked: true, ok: true},
		"no link, from an absolute working directory": {work: "$REPO/svc", output: "out", ok: true},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			r := newDiffRepo(t)
			tree := func() {
				r.commit(nil)
				r.committed("svc/draugr.saga.yaml", "project: x\n", "")
			}
			tree()
			base := r.git("rev-parse", "HEAD")
			elsewhere := filepath.Join(r.root, "elsewhere")
			if err := os.MkdirAll(elsewhere, 0o750); err != nil {
				t.Fatal(err)
			}
			if tc.untracked {
				if err := os.Symlink(elsewhere, filepath.Join(r.dir, tc.link)); err != nil {
					t.Fatal(err)
				}
			} else if tc.link != "" {
				target := elsewhere
				if tc.link == "other" {
					target = "svc"
				}
				r.committed(tc.link, "", target)
			}
			expand := func(s string) string { return strings.ReplaceAll(s, "$REPO", r.dir) }
			r.in = strings.TrimPrefix(expand(tc.work), r.dir+"/")
			out, _, ok := r.run(base, "INPUT_WORKING_DIRECTORY="+expand(tc.work), "INPUT_OUTPUT="+expand(tc.output))
			if ok != tc.ok || !tc.ok && !strings.Contains(out, "is a link this repository commits") {
				t.Errorf("succeeded = %v, want %v:\n%s", ok, tc.ok, out)
			}
		})
	}
}

// Git reads a folder holding HEAD, objects and refs as a repository, and runs the commands its config
// names. The step asks git nothing from one the checkout holds.
func TestTheActionRunsNoGitFromACommittedRepositoryLayout(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		work, output string
		files        map[string]string
		want         string
	}{
		"the working directory": {work: "svc", output: "out", want: "read it as a repository of its own",
			files: map[string]string{"HEAD": "ref: refs/heads/main\n", "objects/info/alternates": "../../.git/objects\n", "refs/heads/.keep": ""}},
		"one that borrows its objects": {work: "svc", output: "out", want: "read it as a repository of its own",
			files: map[string]string{"HEAD": "ref: refs/heads/main\n", "commondir": "../.git\n"}},
		"a folder on the way to the reports": {work: ".", output: "svc/out", want: "is a link this repository commits",
			files: map[string]string{"HEAD": "ref: refs/heads/main\n", "objects/info/alternates": "../../.git/objects\n", "refs/heads/.keep": ""}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			r := newDiffRepo(t)
			r.commit([]string{"draugr.saga.yaml"})
			r.committed("svc/draugr.saga.yaml", "project: x\n", "")
			base := r.git("rev-parse", "HEAD")
			ran := filepath.Join(r.root, "ran")
			hook := "#!/bin/sh\ntouch '" + ran + "'\n"
			r.committed("svc/hooks/post-checkout", hook, "")
			if err := os.Chmod(filepath.Join(r.dir, "svc/hooks/post-checkout"), 0o700); err != nil { // #nosec G302 -- a hook has to be executable
				t.Fatal(err)
			}
			r.committed("svc/out", "", r.tmp)
			r.committed("svc/config", "[core]\n\trepositoryformatversion = 0\n\tbare = false\n\tworktree = .\n\thooksPath = hooks\n\tfsmonitor = \"touch '"+ran+"'; false\"\n", "")
			for file, content := range tc.files {
				r.committed("svc/"+file, content, "")
			}
			r.in = tc.work
			out, _, ok := r.run(base, "INPUT_WORKING_DIRECTORY="+tc.work, "INPUT_OUTPUT="+tc.output)
			if ok || !strings.Contains(out, tc.want) {
				t.Errorf("succeeded = %v, want a refusal saying %q:\n%s", ok, tc.want, out)
			}
			if _, err := os.Lstat(ran); err == nil {
				t.Error("a command the checkout commits was run")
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
	if out, ok := r.runGitLab(base); !ok {
		t.Fatalf("the script failed:\n%s", out)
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

// A head scan that could not run a control stops the job, and what it did write is still there for the
// job's artifacts.
func TestTheGitLabJobKeepsTheReportsOfAScanThatStopsIt(t *testing.T) {
	t.Parallel()
	r := newDiffRepo(t)
	base := r.commit([]string{"draugr.saga.yaml"})
	r.commit([]string{"draugr.saga.yaml"})
	out, ok := r.runGitLab(base, "STUB_SCAN_EXIT=3")
	if ok {
		t.Errorf("the job passed a scan that failed:\n%s", out)
	}
	if _, err := os.Stat(filepath.Join(r.dir, "draugr-out", "results.sarif")); err != nil {
		t.Errorf("the head's report is not among the artifacts: %v", err)
	}
}

// Each scan is told the commit it reads, which a descriptor may refer to.
func TestEachScanIsGivenItsOwnCommit(t *testing.T) {
	t.Parallel()
	for name, run := range map[string]func(r *diffRepo, base string, env ...string) bool{
		"the action": func(r *diffRepo, base string, env ...string) bool {
			_, _, ok := r.run(base, env...)
			return ok
		},
		"GitLab": func(r *diffRepo, base string, env ...string) bool {
			_, ok := r.runGitLab(base, env...)
			return ok
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			r := newDiffRepo(t)
			base := r.commit([]string{"draugr.saga.yaml"})
			head := r.commit([]string{"draugr.saga.yaml", "added"})
			log := filepath.Join(r.root, "env.log")
			if !run(r, base, "STUB_SCAN_ENV="+log, "GITHUB_SHA="+head, "GITHUB_REF_NAME=1/merge",
				"CI_COMMIT_SHA="+head, "CI_COMMIT_REF_NAME=topic") {
				t.Fatal("the step failed")
			}
			b, _ := os.ReadFile(log) // #nosec G304 -- written by the stub under t.TempDir()
			want := head + " " + head + " 1/merge " + head + " topic\n" + base + " " + base + " " + base + " " + head + " topic\n"
			if name == "GitLab" {
				want = head + " " + head + " 1/merge " + head + " topic\n" + base + " " + head + " 1/merge " + base + " " + base + "\n"
			}
			if string(b) != want {
				t.Errorf("the scans were given\n%swant\n%s", b, want)
			}
		})
	}
}

// Azure's base scan is told the commit checked out for it, before the head is checked out again.
func TestTheAzureTemplateGivesTheBaseScanItsOwnCommit(t *testing.T) {
	t.Parallel()
	script := azureScript(t, "Gate on new findings", map[string]string{"Pipeline.Workspace": "ws"})
	base := regexp.MustCompile(`base_commit=\$\(git rev-parse HEAD\)\s+BUILD_SOURCEVERSION="\$base_commit" ` +
		`BUILD_SOURCEBRANCHNAME="\$base_commit"[\s\\]+draugr scan [^\n]*draugr-base"`)
	if !base.MatchString(script) {
		t.Error("the base scan is not given the base's own commit and branch")
	}
}

// runGitLab runs the GitLab template's job at the repository's HEAD, for a merge request onto base.
func (r *diffRepo) runGitLab(base string, env ...string) (out string, ok bool) {
	t := r.t
	t.Helper()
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
	cmd.Env = append(cmd.Env, env...)
	b, err := cmd.CombinedOutput()
	return string(b), err == nil
}
