//go:build integration

package integration

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/draugr-dev/draugr/pkg/sarif"
)

// Each repository control names a file by the path it has in the repository, whatever characters its
// folder's name holds, so one `paths` entry covers the folder under all of them. `p q` and `p%20q`
// are two folders, and `50%` is no valid URL.
func TestAFolderNameReadsTheSameUnderEachControl(t *testing.T) {
	requireTool(t, "trivy", "it serves iac and sca")
	requireTool(t, "gitleaks", "it serves secrets")
	requireTool(t, "semgrep", "it serves sast")
	requireTool(t, "git", "the scan checks the repository out before scanning it")

	folders := []string{"a b", "café", "p q", "p%20q", "50%"}
	files := map[string]string{}
	for _, f := range folders {
		files[f+"/requirements.txt"] = "flask==0.12.2\n"
		files[f+"/Dockerfile"] = "FROM python:3.8\nCOPY . /app\n"
		files[f+"/app.py"] = "import subprocess\nimport sys\n\nsubprocess.call(sys.argv[1], shell=True)\n"
		files[f+"/key.txt"] = fakePrivateKey
	}
	repo := newRepo(t, files)
	dir := t.TempDir()
	writeFile(t, dir, "draugr.saga.yaml", fmt.Sprintf(`project: folder-names
release: { version: "1.0" }
config:
  controls:
    iac: { enabled: true }
    sca: { enabled: true }
    sast: { enabled: true }
    secrets: { enabled: true }
  exclude:
    - paths: ["a b/", "50%%/"]
      reason: an example, never deployed
components:
  - name: web
    repositories:
      - url: %s
`, repo))

	out := scanTo(t, dir, "draugr.saga.yaml")
	data, err := os.ReadFile(filepath.Join(out, "results.sarif")) // #nosec G304 -- written by the scan into t.TempDir()
	if err != nil {
		t.Fatal(err)
	}
	report, err := sarif.FromSARIF(data)
	if err != nil {
		t.Fatal(err)
	}
	type place struct{ control, path string }
	found := map[place]bool{}
	for _, r := range report.Results {
		at := place{r.Control, r.Location.URI}
		found[at] = true
		folder := filepath.Dir(r.Location.URI)
		if want := folder == "a b" || folder == "50%"; r.Suppressed() != want {
			t.Errorf("%s at %q: suppressed = %v, want %v", r.Control, r.Location.URI, r.Suppressed(), want)
		}
	}
	for control, file := range map[string]string{"iac": "Dockerfile", "sca": "requirements.txt", "sast": "app.py", "secrets": "key.txt"} {
		for _, f := range folders {
			if at := (place{control, f + "/" + file}); !found[at] {
				t.Errorf("%s found nothing at %q", control, at.path)
			}
		}
	}
}
