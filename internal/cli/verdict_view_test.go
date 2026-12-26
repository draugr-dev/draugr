package cli

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/draugr-dev/draugr/pkg/config"
	"github.com/draugr-dev/draugr/pkg/diff"
	"github.com/draugr-dev/draugr/pkg/engine"
	"github.com/draugr-dev/draugr/pkg/plugin"
	"github.com/draugr-dev/draugr/pkg/sarif"
)

// The finding the verdict view's tests plant: a rule, a file, a package and a message, each spelled
// so that nothing else a run prints could contain it.
const (
	plantedRule    = "draugr-test-leaked-token"
	plantedPath    = "config/planted_settings.py"
	plantedPackage = "planted-left-pad"
	plantedMessage = "a planted token in the settings file"
)

// plantedScanner reports the planted finding against every target it is given.
type plantedScanner struct{}

func (plantedScanner) Info() plugin.ScannerInfo { return plugin.ScannerInfo{Name: "fake"} }
func (plantedScanner) Scan(context.Context, plugin.Target, plugin.Config) (sarif.Report, error) {
	return sarif.Report{Tool: "fake", Results: []sarif.Result{{
		RuleID: plantedRule, Level: sarif.LevelError, Message: plantedMessage,
		Location: sarif.Location{URI: plantedPath, StartLine: 7},
		Package:  &sarif.Package{Name: plantedPackage, Version: "1.0.0", FixedVersion: "1.0.1"},
	}}}, nil
}

func plantedRegistry() *engine.Registry {
	reg := engine.NewRegistry()
	reg.RegisterController(fakeController{})
	reg.RegisterScanner(plantedScanner{})
	return reg
}

// TestTheVerdictViewKeepsTheFindingOutOfTheLog runs a whole scan under --view verdict, as the
// Action runs one on a public repository, where anybody signed in can read the log. Stdout, stderr
// and the message the run exits with name neither the finding's rule nor its file, and the SARIF
// written to -o, which code scanning receives, holds both.
func TestTheVerdictViewKeepsTheFindingOutOfTheLog(t *testing.T) {
	out := t.TempDir()
	stderr := captureStderr(t)
	var stdout bytes.Buffer
	opts := scanOptions{format: "console", view: "verdict", outputDir: out, noPublish: true,
		reports: []string{"json", "sarif", "console"}, setFlags: map[string]bool{"view": true}}
	runErr := runScan(context.Background(), writeSaga(t, sagaWithImage), opts, plantedRegistry(), &stdout)
	if runErr == nil {
		t.Fatal("the planted finding should fail the default gate")
	}
	log := stdout.String() + "\n" + stderr() + "\n" + runErr.Error()
	for _, named := range []string{plantedRule, plantedPath, plantedPackage, plantedMessage} {
		if strings.Contains(log, named) {
			t.Errorf("the log names the finding by %q:\n%s", named, log)
		}
	}
	for _, want := range []string{"FAIL", "Gate: fails on P1", filepath.Join(out, "results.sarif")} {
		if !strings.Contains(stdout.String(), want) {
			t.Errorf("the verdict view leaves out %q:\n%s", want, stdout.String())
		}
	}

	// The files are the findings view's, whatever was printed.
	for _, name := range []string{"results.sarif", "report.json", "report.txt"} {
		body, err := os.ReadFile(filepath.Join(out, name)) // #nosec G304 -- a file this test's run wrote
		if err != nil {
			t.Fatal(err)
		}
		for _, want := range []string{plantedRule, plantedPath} {
			if !strings.Contains(string(body), want) {
				t.Errorf("%s does not hold %q, so it is not the whole run", name, want)
			}
		}
	}
}

// --view verdict is accepted where a view is: the flag, both commands and output.view.
func TestTheVerdictViewIsAcceptedWhereAViewIs(t *testing.T) {
	opts := scanOptions{view: "verdict", setFlags: map[string]bool{"view": true}}
	if err := resolveView(&opts); err != nil {
		t.Errorf("scan --view verdict: %v", err)
	}
	if v, err := resolveDiffView("verdict"); err != nil || v != diff.View("verdict") {
		t.Errorf("diff --view verdict: %q, %v", v, err)
	}
	if problems := valueProblems(config.File{Output: config.OutputSettings{View: "verdict"}}); len(problems) > 0 {
		t.Errorf("output.view: verdict is refused: %v", problems)
	}
	for _, help := range []string{newScanCommand().Flag("view").Usage, newDiffCommand().Flag("view").Usage} {
		if !strings.Contains(help, "verdict") {
			t.Errorf("--view help does not name the verdict view: %q", help)
		}
	}
}

// draugr diff --view verdict prints and posts the gate and the counts, and no finding row.
func TestTheVerdictViewOfADiffNamesNoFinding(t *testing.T) {
	base := writeFile(t, "base.sarif", sarifDoc("CVE-1", "warning", "img", "P3"))
	head := writeFile(t, "head.sarif", sarifDoc(plantedRule, "error", plantedPath, "P1"))
	for _, format := range []string{"console", "markdown"} {
		var out bytes.Buffer
		err := runDiff(context.Background(), base, head, diffOptions{format: format, view: "verdict", failOnNew: "P1"}, &out)
		if err == nil {
			t.Fatalf("%s: the new P1 should fail the gate", format)
		}
		log := out.String() + "\n" + err.Error()
		for _, named := range []string{plantedRule, plantedPath, "CVE-1"} {
			if strings.Contains(log, named) {
				t.Errorf("%s: the diff names a finding by %q:\n%s", format, named, log)
			}
		}
		if !strings.Contains(out.String(), "fails on any P1 this change introduces") {
			t.Errorf("%s: the diff does not state its gate:\n%s", format, out.String())
		}
	}
}
