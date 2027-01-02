//go:build integration

package integration

import (
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"gopkg.in/yaml.v3"
)

// The GitLab template asks every scan for the SBOM report, whether or not the descriptor turns on
// config.sbom and whether or not the repository has a package in it. Neither may decide the job: the
// gate does. The script runs exactly as gitlab-ci/draugr.yml has it, with the binary under test and
// the real scanners.
func TestTheGitLabTemplateIsDecidedByItsGateWithoutAnSBOM(t *testing.T) {
	requireTool(t, "git", "the template diffs two commits")
	requireTool(t, "gitleaks", "the fixture turns on the secrets control")
	requireTool(t, "syft", "one of the descriptors asks for an SBOM")

	const withoutSBOM = `project: app
config:
  controllers:
    secrets:
      enabled: true
components:
  - name: app
    repositories:
      - url: .
`
	descriptors := map[string]struct{ saga, reason string }{
		"no config.sbom": {withoutSBOM, "enable `config.sbom`"},
		"no packages": {strings.Replace(withoutSBOM, "config:\n",
			"config:\n  sbom:\n    enabled: true\n    format: cyclonedx-json\n    scope: both\n", 1), "contains no packages"},
	}
	// Assembled, so that no scanner reads this file as holding a key.
	secret := "aws_key = \"AKIA" + "Z7QW3RTY5PLMN2KD\"\n"

	for name, d := range descriptors {
		for _, tc := range []struct {
			name         string
			change       string
			mergeRequest bool
			fails        bool
		}{
			{"a clean merge request", "print('hello')\n", true, false},
			{"a merge request adding a secret", secret, true, true},
			{"a clean default branch", "print('hello')\n", false, false},
			{"a default branch holding a secret", secret, false, true},
		} {
			t.Run(name+"/"+tc.name, func(t *testing.T) {
				j := newGitLabJob(t, d.saga, tc.change, tc.mergeRequest)
				out, code := j.run()
				if (code != 0) != tc.fails {
					t.Errorf("the job exited %d, want failure = %v\n%s", code, tc.fails, out)
				}
				if !strings.Contains(out, "report not written") || !strings.Contains(out, d.reason) {
					t.Errorf("the log does not say that no SBOM was written and why:\n%s", out)
				}
				if _, err := os.Stat(filepath.Join(j.repo, "draugr-out", "gl-secret-detection-report.json")); err != nil {
					t.Errorf("GitLab's other reports were not written: %v", err)
				}
				if got := j.comments(); tc.mergeRequest != (got == 1) {
					t.Errorf("%d comments posted, merge request = %v\n%s", got, tc.mergeRequest, out)
				}
			})
		}
	}
}

// gitlabJob is a checkout and the environment GitLab gives the template's job in it.
type gitlabJob struct {
	t      *testing.T
	repo   string
	env    []string
	mu     sync.Mutex
	posted int
}

// newGitLabJob commits the descriptor on main and the change on a branch, and answers the notes API.
func newGitLabJob(t *testing.T, saga, change string, mergeRequest bool) *gitlabJob {
	t.Helper()
	j := &gitlabJob{t: t, repo: t.TempDir()}
	gitIn(t, j.repo, "init", "--quiet", "--initial-branch", "main")
	gitIn(t, j.repo, "config", "user.email", "test@draugr.dev")
	gitIn(t, j.repo, "config", "user.name", "test")
	gitIn(t, j.repo, "remote", "add", "origin", j.repo)
	commitFile(t, j.repo, "draugr.saga.yaml", saga)
	base, err := exec.Command("git", "-C", j.repo, "rev-parse", "HEAD").Output() // #nosec G204 -- a t.TempDir() path
	if err != nil {
		t.Fatal(err)
	}
	gitIn(t, j.repo, "checkout", "--quiet", "-b", "change")
	commitFile(t, j.repo, "app.py", change)

	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.Method != http.MethodPost {
			_, _ = io.WriteString(w, "[]")
			return
		}
		j.mu.Lock()
		j.posted++
		j.mu.Unlock()
		w.WriteHeader(http.StatusCreated)
		_, _ = io.WriteString(w, `{"id":1}`)
	}))
	t.Cleanup(api.Close)

	// The script puts $HOME/.local/bin first on PATH, where install.sh writes Draugr.
	home := t.TempDir()
	draugr, err := filepath.Abs(draugrBin(t))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(home, ".local", "bin"), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(draugr, filepath.Join(home, ".local", "bin", "draugr")); err != nil {
		t.Fatal(err)
	}
	iid := ""
	if mergeRequest {
		iid = "7"
	}
	j.env = append(os.Environ(), "HOME="+home, "GITLAB_CI=true", "CI_PROJECT_DIR="+j.repo,
		"CI_PROJECT_ID=1", "CI_MERGE_REQUEST_IID="+iid, "CI_API_V4_URL="+api.URL,
		"CI_MERGE_REQUEST_DIFF_BASE_SHA="+strings.TrimSpace(string(base)),
		"GITLAB_TOKEN=stand-in", "GITHUB_ACTIONS=", "TF_BUILD=",
		"DRAUGR_BASE_WORKTREE="+filepath.Join(t.TempDir(), "base"))
	return j
}

// run is the job's log and exit code.
func (j *gitlabJob) run() (string, int) {
	j.t.Helper()
	raw, err := os.ReadFile("../../gitlab-ci/draugr.yml")
	if err != nil {
		j.t.Fatal(err)
	}
	var template struct {
		Variables map[string]string `yaml:"variables"`
		Draugr    struct {
			Script []string `yaml:"script"`
		} `yaml:"draugr"`
	}
	if err := yaml.Unmarshal(raw, &template); err != nil {
		j.t.Fatal(err)
	}
	// #nosec G204 -- the template's own checked-in script, run as a GitLab runner runs it.
	c := exec.Command("bash", "-c", strings.Join(template.Draugr.Script, "\n"))
	c.Dir, c.Env = j.repo, j.env
	for k, v := range template.Variables {
		c.Env = append(c.Env, k+"="+v)
	}
	out, err := c.CombinedOutput()
	return string(out), exitCode(j.t, err)
}

func (j *gitlabJob) comments() int {
	j.mu.Lock()
	defer j.mu.Unlock()
	return j.posted
}
