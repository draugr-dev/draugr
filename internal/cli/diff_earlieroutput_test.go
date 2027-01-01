package cli

import (
	"bytes"
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/draugr-dev/draugr/internal/git"
	"github.com/draugr-dev/draugr/pkg/engine"
	"github.com/draugr-dev/draugr/pkg/plugin"
	"github.com/draugr-dev/draugr/pkg/saga"
	"github.com/draugr-dev/draugr/pkg/sarif"
)

// uncommittedRecorder is a repository scanner that records what the repository scanners record: the
// repository it read and how many files it left uncommitted.
type uncommittedRecorder struct{ *targetRecorder }

func (uncommittedRecorder) Info() plugin.ScannerInfo { return plugin.ScannerInfo{Name: "recorder"} }

func (uncommittedRecorder) Scan(ctx context.Context, target plugin.Target, _ plugin.Config) (sarif.Report, error) {
	url := target.(plugin.RepositoryTarget).URL
	fields := []sarif.Field{{Key: "repository", Value: url}}
	if n, _ := git.UncommittedFiles(ctx, url); n > 0 {
		fields = append(fields, sarif.Field{Key: "uncommitted", Value: strconv.Itoa(n)})
	}
	return sarif.Report{Tool: "recorder", Provenance: []sarif.Provenance{{Tool: "recorder", Fields: fields}}}, nil
}

// The local flow the descriptor reference shows: scan to base/, commit the change, scan to head/,
// diff. base/ is the first scan's output, untracked and left beside the commit, so the head scan
// left nothing out and the diff says so even where uncommitted files would fail it. A change the
// reader then makes and does not commit is still named.
func TestADiffOfTheDocumentedLocalFlowLeavesNothingOut(t *testing.T) {
	root := gitRepo(t, "app")
	gitIn := func(args ...string) {
		t.Helper()
		args = append([]string{"-C", root, "-c", "user.email=t@example.com", "-c", "user.name=T"}, args...)
		if out, err := exec.Command("git", args...).CombinedOutput(); err != nil { // #nosec G204 -- test fixture
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
	}
	gitIn("add", "app")
	gitIn("commit", "-q", "-m", "app")

	reg := engine.NewRegistry()
	reg.RegisterController(&targetRecorder{})
	reg.RegisterScanner(uncommittedRecorder{})
	path := writeSaga(t, `
project: shop
config:
  controls:
    secrets: {}
components:
  - name: app
    repositories: [{url: "`+root+`"}]
`)
	scan := func(out string) {
		t.Helper()
		opts := scanOptions{outputDir: filepath.Join(root, out), noPublish: true, noGate: true}
		if err := runScan(context.Background(), path, opts, reg, &bytes.Buffer{}); err != nil {
			t.Fatal(err)
		}
	}
	diff := func(head string) (string, error) {
		gate := &saga.GateConfig{FailOnNew: "P1", FailOnCaveats: []saga.CaveatKind{saga.CaveatUncommittedFiles}}
		var out bytes.Buffer
		err := runDiff(context.Background(), filepath.Join(root, "base", "results.sarif"),
			filepath.Join(root, head, "results.sarif"), diffOptions{format: "console", gate: gate, descriptorRead: true}, &out)
		return out.String(), err
	}
	edit := func(content string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(root, "app", "f.txt"), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	scan("base")
	edit("the endpoint")
	gitIn("commit", "-q", "-am", "add the endpoint")
	scan("head")
	if out, err := diff("head"); err != nil || strings.Contains(out, "uncommitted") {
		t.Errorf("a committed change left nothing out, and the diff says otherwise (err %v):\n%s", err, out)
	}

	edit("another change")
	scan("later")
	if out, err := diff("later"); err == nil || !strings.Contains(out, "1 uncommitted file not compared") {
		t.Errorf("an uncommitted edit beside two earlier runs' reports should be the one file named (err %v):\n%s", err, out)
	}
}
