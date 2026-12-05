//go:build integration

package integration

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

// TestSemgrepReadsTestDirectoriesItWouldSkipByDefault scans a repository with no .semgrepignore
// with the real Semgrep. Semgrep's built-in list would leave test/, tests/ and Go test files out and
// say so only as a pattern match; Draugr passes the list less those, through a flag Semgrep marks
// internal. So this fails if a Semgrep that refuses the flag is pinned, if those files go unread,
// or if the rest of the list stops holding.
func TestSemgrepReadsTestDirectoriesItWouldSkipByDefault(t *testing.T) {
	requireTool(t, "semgrep", "the point of this test is what the real Semgrep reads")
	requireTool(t, "git", "Semgrep lists a repository's files through git")

	work := t.TempDir()
	flagged := "from flask import Flask\napp = Flask(__name__)\napp.run(host=\"0.0.0.0\", debug=True)\n"
	files := []string{"src/a.py", "test/a.py", "tests/a.py", "node_modules/a.py", "vendor/a.py", "testsuite/a.py"}
	for _, f := range files {
		path := filepath.Join(work, f)
		if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(flagged), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	goTest := "package app\n\nimport \"os/exec\"\n\nfunc run(cmd string) { _ = exec.Command(\"sh\", \"-c\", cmd).Run() }\n"
	if err := os.MkdirAll(filepath.Join(work, "app"), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(work, "app", "handler_test.go"), []byte(goTest), 0o600); err != nil {
		t.Fatal(err)
	}
	files = append(files, "app/handler_test.go")
	rules := "rules:\n  - id: app-run\n    languages: [python]\n    severity: ERROR\n    message: app.run\n    pattern: app.run(...)\n" +
		"  - id: exec-command\n    languages: [go]\n    severity: ERROR\n    message: exec\n    pattern: exec.Command(...)\n"
	saga := "project: semgrep-defaults\nconfig:\n  controls:\n    sast:\n      enabled: true\n" +
		"      semgrep:\n        config: rules.semgrep.yml\ncomponents:\n  - name: app\n    repositories:\n      - url: .\n"
	for name, body := range map[string]string{"rules.semgrep.yml": rules, "draugr.saga.yaml": saga} {
		if err := os.WriteFile(filepath.Join(work, name), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	git := func(args ...string) {
		t.Helper()
		cmd := exec.Command("git", append([]string{"-c", "user.name=t", "-c", "user.email=t@example.com"}, args...)...) // #nosec G204 -- fixed arguments
		cmd.Dir = work
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
	}
	git("init", "-q")
	git(append([]string{"add", "rules.semgrep.yml", "draugr.saga.yaml"}, files...)...)
	git("commit", "-q", "-m", "fixture")

	out := filepath.Join(work, ".draugr", "out")
	// #nosec G204 -- the binary under test, from $DRAUGR_BIN or LookPath; the arguments are literals
	// and the work directory is t.TempDir().
	cmd := exec.Command(draugrBin(t), "scan", "draugr.saga.yaml", "--output", out, "--report", "sarif",
		"--no-publish", "--log-level", "warn")
	cmd.Dir = work
	cmd.Env = append(os.Environ(), "NO_COLOR=1")
	console, err := cmd.CombinedOutput()
	t.Logf("draugr scan exit=%v\n%s", err, console)

	data, err := os.ReadFile(filepath.Join(out, "results.sarif")) // #nosec G304 -- under t.TempDir()
	if err != nil {
		t.Fatal(err)
	}
	var log struct {
		Runs []struct {
			Results []struct {
				Locations []struct {
					PhysicalLocation struct {
						ArtifactLocation struct {
							URI string `json:"uri"`
						} `json:"artifactLocation"`
					} `json:"physicalLocation"`
				} `json:"locations"`
				Properties struct {
					NonShipping string `json:"nonShipping"`
				} `json:"properties"`
			} `json:"results"`
		} `json:"runs"`
	}
	if err := json.Unmarshal(data, &log); err != nil {
		t.Fatal(err)
	}
	found := map[string]string{}
	for _, run := range log.Runs {
		for _, r := range run.Results {
			for _, l := range r.Locations {
				found[l.PhysicalLocation.ArtifactLocation.URI] = r.Properties.NonShipping
			}
		}
	}
	for _, f := range []string{"test/a.py", "tests/a.py", "app/handler_test.go"} {
		if kind, ok := found[f]; !ok || kind != "test" {
			t.Errorf("%s: read=%v nonShipping=%q, want it read and labeled test; found %v", f, ok, kind, found)
		}
	}
	if kind, ok := found["src/a.py"]; !ok || kind != "" {
		t.Errorf("src/a.py: read=%v nonShipping=%q, want it read and unlabeled", ok, kind)
	}
	for _, f := range []string{"node_modules/a.py", "vendor/a.py", "testsuite/a.py"} {
		if _, ok := found[f]; ok {
			t.Errorf("%s was read; the rest of Semgrep's built-in list should still leave it out", f)
		}
	}
	if len(found) == 0 {
		t.Fatal("the scan reported no findings at all")
	}
}
