package ciguard

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/draugr-dev/draugr/internal/standin"
)

// stubFinding is the rule the stubs list outside the verdict view, as a console lists a finding.
// A log that holds it has published a finding.
const stubFinding = "draugr-fixture-eval"

// stubCurl stands in for curl in the setup step. It records its arguments in STUB_CURL_ARGS and
// prints STUB_REPO_JSON, as GET /repos/{owner}/{repo} answers, or fails as a refused connection does
// when that is empty.
const stubCurl = `#!/usr/bin/env bash
echo "$*" >> "$STUB_CURL_ARGS"
[ -n "$STUB_REPO_JSON" ] || exit 7
printf '%s\n' "$STUB_REPO_JSON"
`

// setupRun is what one run of the setup step left behind.
type setupRun struct {
	out, curl string
	outputs   map[string]string
	exit      int
}

// runActionSetup runs the Action's setup step with env added to its environment, and curl standing
// in for the API.
func runActionSetup(t *testing.T, env ...string) setupRun {
	t.Helper()
	root := t.TempDir()
	bin := filepath.Join(root, "bin")
	if err := os.MkdirAll(bin, 0o750); err != nil {
		t.Fatal(err)
	}
	// #nosec G306 -- the stub has to be executable to stand in for curl
	standin.Write(t, filepath.Join(bin, "curl"), []byte(stubCurl), 0o700)
	outputs, curlArgs := filepath.Join(root, "github-output"), filepath.Join(root, "curl-args")
	// #nosec G204 -- the Action's own checked-in script, run as GitHub runs it
	cmd := exec.Command("bash", "-c", actionStep(t, "setup"))
	cmd.Dir = root
	cmd.Env = append(os.Environ(),
		"PATH="+bin+string(os.PathListSeparator)+os.Getenv("PATH"),
		"GITHUB_OUTPUT="+outputs, "STUB_CURL_ARGS="+curlArgs, "STUB_REPO_JSON=",
		"INPUT_VERSION=0.205.1", "INPUT_OUTPUT=draugr-out", "INPUT_WORKING_DIRECTORY=.", "INPUT_MODE=scan",
		"INPUT_LOG=auto", "EVENT_PRIVATE=", "GITHUB_TOKEN=t", "GITHUB_REPOSITORY=acme/shop",
		"GITHUB_API_URL=https://api.github.example", "RUNNER_OS=Linux", "RUNNER_ARCH=X64")
	cmd.Env = append(cmd.Env, env...)
	b, err := cmd.CombinedOutput()
	run := setupRun{out: string(b), outputs: map[string]string{}}
	var exit *exec.ExitError
	switch {
	case errors.As(err, &exit):
		run.exit = exit.ExitCode()
	case err != nil:
		t.Fatal(err)
	}
	o, _ := os.ReadFile(outputs) // #nosec G304 -- written by the step under t.TempDir()
	for line := range strings.SplitSeq(string(o), "\n") {
		if k, v, ok := strings.Cut(line, "="); ok {
			run.outputs[k] = v
		}
	}
	c, _ := os.ReadFile(curlArgs) // #nosec G304 -- written by the stub under t.TempDir()
	run.curl = string(c)
	return run
}

// A public repository's run log is readable by anyone signed in to GitHub, so by default the log
// there shows the verdict, and a private repository's shows the findings as it always has. The
// event's own copy of the repository says which, with no call to the API.
func TestTheActionKeepsFindingsOutOfAPublicRepositorysLog(t *testing.T) {
	for _, c := range []struct {
		name, private, want string
		notice              bool
	}{
		{"public", "false", "verdict", true},
		{"private", "true", "findings", false},
	} {
		t.Run(c.name, func(t *testing.T) {
			run := runActionSetup(t, "EVENT_PRIVATE="+c.private)
			if run.exit != 0 {
				t.Fatalf("setup exit %d:\n%s", run.exit, run.out)
			}
			if got := run.outputs["log"]; got != c.want {
				t.Errorf("log = %q, want %q\n%s", got, c.want, run.out)
			}
			if run.curl != "" {
				t.Errorf("the event said whether the repository is private, and the step still asked the API: %s", run.curl)
			}
			if got := strings.Contains(run.out, "Set log: findings"); got != c.notice {
				t.Errorf("notice printed = %t, want %t:\n%s", got, c.notice, run.out)
			}
		})
	}
}

// An event with no repository in its payload, a schedule among them, leaves the step to ask the API,
// with the job's token; and where that cannot answer either, the log is treated as public, because a
// private repository then shows less than it could and nothing is published by mistake.
func TestTheActionAsksTheAPIWhenTheEventDoesNotSayAndAssumesPublicWhenNothingDoes(t *testing.T) {
	for _, c := range []struct {
		name, json, want string
	}{
		{"private", `{"id": 1, "name": "shop", "private": true, "visibility": "private"}`, "findings"},
		{"public", `{"id":1,"name":"shop","private":false,"visibility":"public"}`, "verdict"},
		{"unanswered", "", "verdict"},
		{"no field", `{"message": "Not Found"}`, "verdict"},
	} {
		t.Run(c.name, func(t *testing.T) {
			run := runActionSetup(t, "STUB_REPO_JSON="+c.json)
			if run.exit != 0 {
				t.Fatalf("setup exit %d:\n%s", run.exit, run.out)
			}
			if got := run.outputs["log"]; got != c.want {
				t.Errorf("log = %q, want %q\n%s", got, c.want, run.out)
			}
			if !strings.Contains(run.curl, "https://api.github.example/repos/acme/shop") ||
				!strings.Contains(run.curl, "Authorization: Bearer t") {
				t.Errorf("the step did not ask the repository's own API with the job's token: %q", run.curl)
			}
			if c.json == "" || c.name == "no field" {
				if !strings.Contains(run.out, "could not tell whether this repository is public") {
					t.Errorf("an unanswered question did not say so:\n%s", run.out)
				}
			}
		})
	}
}

// The input decides over the repository's visibility, either way, and a value it does not take is
// refused rather than read as one it does.
func TestTheActionsLogInputDecidesOverVisibility(t *testing.T) {
	if got := runActionSetup(t, "INPUT_LOG=findings", "EVENT_PRIVATE=false").outputs["log"]; got != "findings" {
		t.Errorf("log: findings on a public repository resolved to %q", got)
	}
	if got := runActionSetup(t, "INPUT_LOG=verdict", "EVENT_PRIVATE=true").outputs["log"]; got != "verdict" {
		t.Errorf("log: verdict on a private repository resolved to %q", got)
	}
	run := runActionSetup(t, "INPUT_LOG=quiet")
	if run.exit == 0 || !strings.Contains(run.out, "it takes auto, verdict or findings") {
		t.Errorf("log: quiet was not refused (exit %d):\n%s", run.exit, run.out)
	}
}

// With the verdict, the scan prints its verdict view, and a release with no such view keeps its
// console out of the log, since every other view lists findings. The findings are printed only when
// the log is to hold them.
func TestTheActionsScanPrintsNoFindingWithTheVerdict(t *testing.T) {
	run := runActionScan(t, "LOG_VIEW=verdict", "STUB_VERDICT=1")
	if !strings.Contains(run.args, "--view verdict") {
		t.Errorf("the scan was not asked for the verdict view: %s", run.args)
	}
	if strings.Contains(run.out, stubFinding) {
		t.Errorf("the log holds a finding:\n%s", run.out)
	}

	old := runActionScan(t, "LOG_VIEW=verdict")
	if strings.Contains(old.args, "--view") {
		t.Errorf("a release with no verdict view was asked for one: %s", old.args)
	}
	if strings.Contains(old.out, stubFinding) || strings.Contains(old.out, "at or above P1") {
		t.Errorf("an older release's console reached the log:\n%s", old.out)
	}
	if !strings.Contains(old.out, "has no verdict view") {
		t.Errorf("the step did not say why the console is missing:\n%s", old.out)
	}

	full := runActionScan(t, "LOG_VIEW=findings", "STUB_VERDICT=1")
	if strings.Contains(full.args, "--view") || !strings.Contains(full.out, stubFinding) {
		t.Errorf("log: findings did not print the findings (args %q):\n%s", full.args, full.out)
	}
}

// In diff mode the verdict reaches both scans, the console diff and the comment. A release whose diff
// has no verdict view posts no comment and keeps every console out of the log, and the gate is still
// the step's outcome.
func TestTheActionsDiffPrintsAndPostsNoFindingWithTheVerdict(t *testing.T) {
	baseFiles := []string{"draugr.saga.yaml=project: shop"}
	head := append([]string{"app.js=eval(input)"}, baseFiles...)

	r := newDiffRepo(t)
	base := r.commit(baseFiles)
	r.commit(head)
	scanArgs := filepath.Join(r.root, "scan-args")
	out, diffs, ok := r.run(base, "LOG_VIEW=verdict", "STUB_VERDICT=1", "STUB_SCAN_ARGS="+scanArgs)
	if !ok {
		t.Fatalf("the diff step failed:\n%s", out)
	}
	a, _ := os.ReadFile(scanArgs) // #nosec G304 -- written by the stub under t.TempDir()
	if n := strings.Count(string(a), "--view verdict"); n != 2 {
		t.Errorf("%d of the 2 scans were asked for the verdict view:\n%s", n, a)
	}
	for d := range strings.SplitSeq(strings.TrimSpace(diffs), "\n") {
		if !strings.Contains(d, "--format sarif") && !strings.Contains(d, "--view verdict") {
			t.Errorf("a diff printed or posted without the verdict view: %s", d)
		}
	}
	if !strings.Contains(diffs, "--publish") {
		t.Errorf("the comment was not posted: %s", diffs)
	}
	if strings.Contains(out, stubFinding) {
		t.Errorf("the log holds a finding:\n%s", out)
	}

	old := newDiffRepo(t)
	base = old.commit(baseFiles)
	old.commit(head)
	out, diffs, ok = old.run(base, "LOG_VIEW=verdict", "STUB_GATE_TRIPS=1")
	if ok {
		t.Errorf("the gate tripped and the step passed:\n%s", out)
	}
	if strings.Contains(diffs, "--publish") || strings.Contains(diffs, "--view") {
		t.Errorf("a release with no verdict view was asked to post or for the view: %s", diffs)
	}
	if strings.Contains(out, stubFinding) {
		t.Errorf("an older release's console reached the log:\n%s", out)
	}
	if !strings.Contains(out, "posts no pull-request comment") {
		t.Errorf("the step did not say why there is no comment:\n%s", out)
	}
}

// A fork's pull request writes the diff to the job summary, which is as readable as the log, so with
// the verdict the summary is the verdict view, or, from a release without one, not written.
func TestTheActionsForkSummaryFollowsTheVerdict(t *testing.T) {
	baseFiles := []string{"draugr.saga.yaml=project: shop"}
	head := append([]string{"app.js=eval(input)"}, baseFiles...)
	for _, c := range []struct {
		name    string
		env     []string
		summary bool
	}{
		{"with the view", []string{"STUB_VERDICT=1"}, true},
		{"without it", nil, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			r := newDiffRepo(t)
			base := r.commit(baseFiles)
			r.commit(head)
			summary := filepath.Join(r.root, "summary.md")
			env := append([]string{"LOG_VIEW=verdict", "FORK_PR=true", "GITHUB_STEP_SUMMARY=" + summary}, c.env...)
			out, diffs, _ := r.run(base, env...)
			var markdown string
			for d := range strings.SplitSeq(diffs, "\n") {
				if strings.Contains(d, "--format markdown") {
					markdown = d
				}
			}
			if (markdown != "") != c.summary {
				t.Fatalf("summary written = %t, want %t: %s\n%s", markdown != "", c.summary, diffs, out)
			}
			if c.summary && !strings.Contains(markdown, "--view verdict") {
				t.Errorf("the job summary was written without the verdict view: %s", markdown)
			}
		})
	}
}
