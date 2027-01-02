//go:build integration

package integration

import (
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

// The GitHub Action run with no inputs on a repository with no descriptor finds and ranks what
// `draugr scan .` finds and ranks there, with the same binary on the same tree: the same controls,
// the same findings at the same priorities, in the same order. The Action adds flags of its own,
// such as the code-scanning report, and those may change which files are written, never what a
// scan reports. The scan step runs exactly as action.yml has it, and both runs list every finding
// in report.json, which lists them only with --min-priority.
func TestTheActionScansARepositoryWithNoDescriptorAsTheCLIDoes(t *testing.T) {
	requireTool(t, "git", "the scan checks the repository out before scanning it")
	for _, tool := range []string{"trivy", "gitleaks", "semgrep"} {
		requireTool(t, tool, "a zero-config scan runs it for sca, secrets and sast")
	}

	repo := t.TempDir()
	gitIn(t, repo, "init", "--quiet")
	gitIn(t, repo, "config", "user.email", "test@draugr.dev")
	gitIn(t, repo, "config", "user.name", "test")
	// A Python dependency with published advisories, so the comparison has findings to order.
	writeFile(t, repo, "app.py", "import flask\n")
	commitFile(t, repo, "requirements.txt", "flask==0.12.2\n")

	bin := t.TempDir()
	draugr, err := filepath.Abs(draugrBin(t))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(draugr, filepath.Join(bin, "draugr")); err != nil {
		t.Fatal(err)
	}
	work := t.TempDir()
	actionOut, cliOut := filepath.Join(work, "action"), filepath.Join(work, "cli")

	// #nosec G204 -- the Action's own checked-in script, run as GitHub runs it.
	action := exec.Command("bash", "-c", actionScanStep(t))
	action.Dir = repo
	action.Env = append(os.Environ(),
		"PATH="+bin+string(os.PathListSeparator)+os.Getenv("PATH"),
		"RUNNER_TEMP="+work, "GITHUB_OUTPUT="+filepath.Join(work, "github-output"), "GITHUB_TOKEN=",
		"INPUT_SAGA=", "INPUT_OUTPUT="+actionOut, "OUTPUT_PATH="+actionOut, "LOG_VIEW=findings",
		"INPUT_FAIL_ON=", "INPUT_FAIL_ON_PRIORITY=", "INPUT_MIN_PRIORITY=P4",
		"INPUT_CODE_SCANNING_MIN_PRIORITY=", "INPUT_CACHE_DIR=", "CACHE_READ_ONLY=", "INPUT_ARGS=")
	actionLog, actionErr := action.CombinedOutput()
	t.Logf("action scan step: %v\n%s", actionErr, actionLog)
	if !strings.Contains(string(actionLog), "No *.saga.yaml here, scanning ") {
		t.Errorf("the Action's log does not say the scan is zero-config:\n%s", actionLog)
	}

	// #nosec G204 -- the binary under test; the arguments are literals and a t.TempDir() path.
	cli := exec.Command(draugr, "scan", ".", "--output", cliOut, "--min-priority", "P4")
	cli.Dir = repo
	cliLog, cliErr := cli.CombinedOutput()
	t.Logf("draugr scan .: %v\n%s", cliErr, cliLog)

	if a, c := exitCode(t, actionErr), exitCode(t, cliErr); a != c {
		t.Errorf("the Action exited %d and draugr scan %d", a, c)
	}
	got, want := zeroConfigReport(t, actionOut), zeroConfigReport(t, cliOut)
	if len(want.Findings) == 0 {
		t.Fatal("draugr scan found nothing in the fixture, so the comparison would hold for any order")
	}
	if g, w := marshal(t, got), marshal(t, want); g != w {
		t.Errorf("the Action's report.json differs from draugr scan's on the same tree.\nAction:\n%s\ndraugr scan:\n%s", g, w)
	}
}

// rankedReport is the part of report.json that says what a scan found and how it ranked it.
type rankedReport struct {
	Controls []struct {
		Name            string `json:"name"`
		Verdict         string `json:"verdict"`
		HighestPriority string `json:"highestPriority"`
		Total           int    `json:"total"`
	} `json:"controls"`
	Findings []struct {
		Control  string `json:"control"`
		Tool     string `json:"tool"`
		RuleID   string `json:"ruleId"`
		Priority string `json:"priority"`
		Location string `json:"location"`
	} `json:"findings"`
}

func zeroConfigReport(t *testing.T, dir string) rankedReport {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(dir, "report.json")) // #nosec G304 -- under t.TempDir()
	if err != nil {
		t.Fatal(err)
	}
	var r rankedReport
	if err := json.Unmarshal(raw, &r); err != nil {
		t.Fatal(err)
	}
	return r
}

func marshal(t *testing.T, v any) string {
	t.Helper()
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// exitCode is a finished command's exit status, 0 for a nil error.
func exitCode(t *testing.T, err error) int {
	t.Helper()
	var exit *exec.ExitError
	switch {
	case err == nil:
		return 0
	case errors.As(err, &exit):
		return exit.ExitCode()
	}
	t.Fatal(err)
	return -1
}

// actionScanStep is the run block of action.yml's scan step, exactly as GitHub runs it.
func actionScanStep(t *testing.T) string {
	t.Helper()
	raw, err := os.ReadFile("../../action.yml")
	if err != nil {
		t.Fatal(err)
	}
	var action struct {
		Runs struct {
			Steps []struct {
				ID  string `yaml:"id"`
				Run string `yaml:"run"`
			} `yaml:"steps"`
		} `yaml:"runs"`
	}
	if err := yaml.Unmarshal(raw, &action); err != nil {
		t.Fatal(err)
	}
	for _, s := range action.Runs.Steps {
		if s.ID == "scan" {
			return s.Run
		}
	}
	t.Fatal("action.yml has no step with id scan")
	return ""
}
