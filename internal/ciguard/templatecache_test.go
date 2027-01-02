package ciguard

import (
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"

	"github.com/draugr-dev/draugr/internal/standin"
)

// scansUnder runs script with a draugr that records its arguments, and returns the scans it ran. HOME
// is a directory of the test's own, because the GitLab script puts $HOME/.local/bin first on PATH and
// would otherwise find a real draugr there.
func scansUnder(t *testing.T, script string, env ...string) []string {
	t.Helper()
	root := t.TempDir()
	bin, log := filepath.Join(root, "bin"), filepath.Join(root, "scans.log")
	if err := os.MkdirAll(bin, 0o750); err != nil {
		t.Fatal(err)
	}
	// #nosec G306 -- the stubs have to be executable to stand in for the binaries
	standin.Write(t, filepath.Join(bin, "draugr"), []byte("#!/usr/bin/env bash\necho \"$*\" >> \"$STUB_LOG\"\n"+
		"while [ $# -gt 0 ]; do [ \"$1\" = -o ] && mkdir -p \"$2\"; shift; done\n"), 0o700)
	// #nosec G306 -- the stub has to be executable to stand in for the binary
	standin.Write(t, filepath.Join(bin, "git"), []byte("#!/usr/bin/env bash\n"+
		"case \"$*\" in\n  *'worktree add'*) mkdir -p \"$DRAUGR_BASE_WORKTREE\" && touch \"$DRAUGR_BASE_WORKTREE/draugr.saga.yaml\" ;;\n"+
		"  'rev-list '*) echo head base source ;;\nesac\n"), 0o700)
	// #nosec G306 -- a descriptor the stubs never read
	if err := os.WriteFile(filepath.Join(root, "draugr.saga.yaml"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("bash", "-c", script) // #nosec G204 -- the template's own checked-in script
	cmd.Dir = root
	cmd.Env = append(append(os.Environ(), "PATH="+bin+string(os.PathListSeparator)+os.Getenv("PATH"),
		"STUB_LOG="+log, "HOME="+root, "DRAUGR_BASE_WORKTREE="+filepath.Join(root, "base")), env...)
	if b, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("the script failed: %v\n%s", err, b)
	}
	b, err := os.ReadFile(log) // #nosec G304 -- written by the stub under t.TempDir()
	if err != nil {
		t.Fatal(err)
	}
	var scans []string
	for _, line := range strings.Split(string(b), "\n") {
		if strings.HasPrefix(line, "scan ") {
			scans = append(scans, line)
		}
	}
	return scans
}

// A scan given no cache directory caches nothing and says nothing of it, so a template that drops the
// setting leaves a pipeline that restores and saves an empty folder. Every scan a template runs takes
// the same directory, the merge base's included, which runs in another one.
func TestTheTemplatesPassTheCacheToEveryScan(t *testing.T) {
	t.Parallel()
	// The job's script alone: its before_script installs Draugr, which a test must not do.
	gitlab := scriptText(t, map[string]any{"script": readGitLabTemplate(t)["draugr"].(map[string]any)["script"]})
	if strings.Contains(gitlab, "install.sh") {
		t.Fatal("the script installs Draugr, so running it here would change this machine")
	}
	azure := func(step string) string {
		return azureScript(t, step, map[string]string{"Build.ArtifactStagingDirectory": "out", "Pipeline.Workspace": "ws"})
	}
	gitlabEnv := []string{"CI_PROJECT_DIR=/project", "DRAUGR_SAGA=draugr.saga.yaml", "DRAUGR_TOOLS=false",
		"DRAUGR_GATE_DEFAULT_BRANCH=true"}
	mergeRequest := append([]string{"CI_MERGE_REQUEST_IID=1", "CI_MERGE_REQUEST_DIFF_BASE_SHA=abc"}, gitlabEnv...)
	pullRequest := []string{"SYSTEM_PULLREQUEST_TARGETBRANCH=refs/heads/main", "BUILD_SOURCEVERSION=head",
		"SYSTEM_PULLREQUEST_SOURCECOMMITID=source"}
	for name, tc := range map[string]struct {
		script        string
		env           []string
		dir, readOnly string
		wantDir       string
		scans         int
	}{
		"GitLab, a branch":        {gitlab, gitlabEnv, "DRAUGR_CACHE_DIR=.draugr/cache", "DRAUGR_CACHE_READ_ONLY=true", "/project/.draugr/cache", 1},
		"GitLab, a merge request": {gitlab, mergeRequest, "DRAUGR_CACHE_DIR=.draugr/cache", "DRAUGR_CACHE_READ_ONLY=true", "/project/.draugr/cache", 2},
		"GitLab, an absolute one": {gitlab, mergeRequest, "DRAUGR_CACHE_DIR=/cache", "DRAUGR_CACHE_READ_ONLY=true", "/cache", 2},
		// Azure renders a boolean parameter as True.
		"Azure, the scan": {azure("Scan"), nil, "CACHE_DIR=/cache", "CACHE_READ_ONLY=True", "/cache", 1},
		"Azure, the gate": {azure("Gate on new findings"), pullRequest, "CACHE_DIR=/cache", "CACHE_READ_ONLY=True", "/cache", 2},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			check := func(scans []string, cached, readOnly bool) {
				t.Helper()
				if len(scans) != tc.scans {
					t.Fatalf("ran %d scans, want %d: %q", len(scans), tc.scans, scans)
				}
				for _, scan := range scans {
					if got := strings.Contains(scan+" ", "--cache-dir "+tc.wantDir+" "); got != cached {
						t.Errorf("caches in %s = %v, want %v: %s", tc.wantDir, got, cached, scan)
					}
					if !cached && strings.Contains(scan, "--cache-dir") {
						t.Errorf("caches with no directory set: %s", scan)
					}
					if got := strings.Contains(scan, "--cache-read-only"); got != readOnly {
						t.Errorf("read-only = %v, want %v: %s", got, readOnly, scan)
					}
				}
			}
			check(scansUnder(t, tc.script, tc.env...), false, false)
			check(scansUnder(t, tc.script, append(tc.env[:len(tc.env):len(tc.env)], tc.dir)...), true, false)
			check(scansUnder(t, tc.script, append(tc.env[:len(tc.env):len(tc.env)], tc.dir, tc.readOnly)...), true, true)
		})
	}
}

// The guide's snippets are copied as they stand, so each is YAML with no key given twice, which a
// parser refuses or silently halves, and names settings its template has.
func TestTheCachingSnippetsNameWhatTheTemplatesTake(t *testing.T) {
	t.Parallel()
	guide, err := os.ReadFile("../../docs/guides/caching-and-performance.md")
	if err != nil {
		t.Fatal(err)
	}
	_, section, ok := strings.Cut(string(guide), "### On GitLab and Azure")
	if !ok {
		t.Fatal("the guide has no section on GitLab and Azure")
	}
	section, _, _ = strings.Cut(section, "\n### ")
	snippets := regexp.MustCompile("(?s)```yaml\n(.*?)```").FindAllStringSubmatch(section, -1)
	if len(snippets) != 2 {
		t.Fatalf("found %d snippets, want GitLab's and Azure's", len(snippets))
	}
	docs := make([]map[string]any, len(snippets))
	for i, s := range snippets {
		if err := yaml.Unmarshal([]byte(s[1]), &docs[i]); err != nil {
			t.Fatalf("snippet %d: %v", i, err)
		}
	}
	settings := readGitLabTemplate(t)["variables"].(map[string]any)
	given := docs[0]["draugr"].(map[string]any)["variables"].(map[string]any)
	for name := range given {
		if _, ok := settings[name]; !ok && strings.HasPrefix(name, "DRAUGR_") {
			t.Errorf("the GitLab snippet sets %s, which the template does not have", name)
		}
	}
	if given["DRAUGR_CACHE_DIR"] == nil || given["TRIVY_CACHE_DIR"] == nil {
		t.Errorf("the GitLab snippet sets %v, want both cache directories", given)
	}
	template, err := os.ReadFile("../../azure-pipelines/draugr.yml")
	if err != nil {
		t.Fatal(err)
	}
	steps := docs[1]["steps"].([]any)
	params := steps[len(steps)-1].(map[string]any)["parameters"].(map[string]any)
	if params["cacheDir"] == nil {
		t.Errorf("the Azure snippet passes %v, want cacheDir", params)
	}
	for name := range params {
		if !strings.Contains(string(template), "- name: "+name+"\n") {
			t.Errorf("the Azure snippet passes %s, which the template does not take", name)
		}
	}
}
