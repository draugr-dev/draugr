package publish

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/draugr-dev/draugr/pkg/engine"
	"github.com/draugr-dev/draugr/pkg/norn"
	"github.com/draugr-dev/draugr/pkg/plugin"
	"github.com/draugr-dev/draugr/pkg/report"
	"github.com/draugr-dev/draugr/pkg/saga"
	"github.com/draugr-dev/draugr/pkg/sarif"
)

// --view verdict keeps findings out of the console, and a publisher delivers the record: a console
// report a file publisher writes under that view is the findings view's, every finding in it.
func TestAPublisherDeliversTheFindingsUnderTheVerdictView(t *testing.T) {
	run := engine.Result{Controls: map[string]plugin.ControlResult{
		"sast": {Control: "sast", Report: sarif.Report{Tool: "semgrep", Results: []sarif.Result{{
			RuleID: "go.sqli", Level: sarif.LevelError, Priority: "P1", Tool: "semgrep", Control: "sast",
			Message: "SQL built from input", Location: sarif.Location{URI: "cmd/api/main.go", StartLine: 42},
		}}}},
	}}
	written := map[report.View][]byte{}
	for _, view := range []report.View{report.ViewFindings, report.ViewVerdict} {
		dir := t.TempDir()
		data := report.Data{Release: saga.Release{Version: "1.0"}, Run: run, Verdict: norn.Result{Verdict: norn.Fail}, View: view}
		if err := Run(context.Background(), []saga.PublisherConfig{
			{Kind: "file", Dir: dir, Reports: []saga.ReportConfig{{Format: "console"}}},
		}, data); err != nil {
			t.Fatal(err)
		}
		body, err := os.ReadFile(filepath.Join(dir, report.Filename("console"))) // #nosec G304 -- a fixed name under t.TempDir()
		if err != nil {
			t.Fatal(err)
		}
		written[view] = body
	}
	if !bytes.Contains(written[report.ViewVerdict], []byte("go.sqli")) {
		t.Errorf("the delivered report names no finding:\n%s", written[report.ViewVerdict])
	}
	if !bytes.Equal(written[report.ViewFindings], written[report.ViewVerdict]) {
		t.Errorf("the report delivered under --view verdict differs from the findings view's:\n%s", written[report.ViewVerdict])
	}
}
