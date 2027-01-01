package cli

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/draugr-dev/draugr/internal/mcp"
	"github.com/draugr-dev/draugr/pkg/engine"
	"github.com/draugr-dev/draugr/pkg/plugin"
	"github.com/draugr-dev/draugr/pkg/report"
	"github.com/draugr-dev/draugr/pkg/saga"
	"github.com/draugr-dev/draugr/pkg/sarif"
	"github.com/draugr-dev/draugr/pkg/skald"
)

// scanned writes the results.sarif of a run that declared d and found leaks in the files named, each
// at P1, with whatever change edits about the run.
func scanned(t *testing.T, d engine.Declarations, files []string, change func(*engine.Result)) string {
	t.Helper()
	var found []sarif.Result
	for _, f := range files {
		found = append(found, sarif.Result{Tool: "gitleaks", RuleID: "aws-access-token", Level: sarif.LevelError, Message: "a key",
			Component: "web", Control: "secrets", Repository: ".", Priority: "P1", Location: sarif.Location{URI: f, StartLine: 1}})
	}
	run := engine.Result{Declared: d, Controls: map[string]plugin.ControlResult{
		"secrets": {Control: "secrets", Report: sarif.Report{Tool: "gitleaks", Results: found}}}}
	if change != nil {
		change(&run)
	}
	var buf bytes.Buffer
	if err := skald.WriteSARIFWith(&buf, run, report.Data{Run: run}.SARIFOptions()); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "results.sarif")
	if err := os.WriteFile(path, buf.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// An assistant asked whether a change passes has to give the answer the pipeline gives. Each change
// here is judged by `draugr diff` and by the MCP tool diff_reports, which must agree on the verdict
// and on the reason, above all where the change fails with no new finding to show.
func TestTheMCPDiffGivesDraugrDiffsVerdict(t *testing.T) {
	declared := func(edit func(*engine.Declarations)) engine.Declarations {
		d := engine.Declarations{Components: []engine.ComponentDeclaration{{Name: "web", Controls: []string{"sca", "secrets"},
			Repositories: []string{"."}, Scopes: []engine.RepositoryScope{{URL: "."}}}}}
		if edit != nil {
			edit(&d)
		}
		return d
	}
	same := declared(nil)
	base := scanned(t, same, []string{"old.env"}, nil)
	for name, tc := range map[string]struct {
		head     string
		gate     string
		fails    bool
		new      int
		fixed    int
		excused  int
		compared int
		why      string
	}{
		"nothing changed": {head: scanned(t, same, []string{"old.env"}, nil), gate: "P1"},
		"a leak fixed":    {head: scanned(t, same, nil, nil), gate: "P1", fixed: 1},
		"a leak added":    {head: scanned(t, same, []string{"old.env", "new.env"}, nil), gate: "P1", fails: true, new: 1},
		"no gate":         {head: scanned(t, same, []string{"old.env", "new.env"}, nil), new: 1},
		"a control turned off": {head: scanned(t, declared(func(d *engine.Declarations) {
			d.Components[0].Controls = []string{"sca"}
		}), nil, nil), gate: "P1", fails: true, compared: 1, why: "The base ran secrets on web and this change does not"},
		"an ignore file added": {head: scanned(t, declared(func(d *engine.Declarations) {
			d.Files = []engine.DeclaredFile{{Kind: engine.FileScanner, Repository: ".", Path: ".gitleaksignore", Digests: []string{"1111111111111111"}}}
		}), []string{"old.env"}, nil), gate: "P1", fails: true, why: ".gitleaksignore"},
		"a leak added and excluded": {head: scanned(t, declared(func(d *engine.Declarations) {
			d.Exclusions = []saga.ExcludeRule{{Paths: []string{"new.env"}, Reason: "sample"}}
		}), []string{"old.env", "new.env"}, func(run *engine.Result) {
			run.Controls["secrets"].Report.Results[1].Suppression = &sarif.Suppression{Kind: "external", Justification: "sample", Origin: sarif.OriginSaga}
		}), gate: "P1", fails: true, excused: 1, why: "excused by an exclusion this change adds"},
		"a leak added and its file ignored": {head: scanned(t, declared(func(d *engine.Declarations) {
			d.Components[0].Scopes[0].Ignore = []string{"new.env"}
		}), []string{"old.env"}, nil), gate: "P1", fails: true, why: "new.env"},
		"a scanner that could not run": {head: scanned(t, same, nil, func(run *engine.Result) {
			run.ScanErrors = map[string][]string{"secrets": {"gitleaks not found"}}
		}), gate: "P1", fails: true, compared: 1, why: "secrets could not run in the head scan"},
		"a scanner that could not run, with no gate": {head: scanned(t, same, nil, func(run *engine.Result) {
			run.ScanErrors = map[string][]string{"secrets": {"gitleaks not found"}}
		}), fails: true, compared: 1},
	} {
		t.Run(name, func(t *testing.T) {
			var console bytes.Buffer
			cli := runDiff(t.Context(), base, tc.head, diffOptions{format: "console", failOnNew: tc.gate}, &console)
			if (cli != nil) != tc.fails {
				t.Fatalf("draugr diff: %v, want failing %v\n%s", cli, tc.fails, console.String())
			}
			_, out, err := mcp.DiffReportsTool(t.Context(), nil, mcp.DiffInput{BasePath: base, HeadPath: tc.head, FailOnNew: tc.gate})
			if err != nil {
				t.Fatal(err)
			}
			if stated := tc.gate != "" || tc.fails; (out.WouldFail != nil) != stated || stated && *out.WouldFail != tc.fails {
				t.Errorf("wouldFail = %v, want %v stated %v", out.WouldFail, tc.fails, stated)
			}
			if cli != nil && out.Reason != cli.Error() || cli == nil && out.Reason != "" {
				t.Errorf("reason = %q, want draugr diff's: %v", out.Reason, cli)
			}
			if out.NewCount != tc.new || out.FixedCount != tc.fixed || out.ExcusedCount != tc.excused ||
				len(out.Excused) != tc.excused || out.NotComparedCount != tc.compared {
				t.Errorf("new %d, fixed %d, excused %d, not compared %d; want %d, %d, %d, %d",
					out.NewCount, out.FixedCount, out.ExcusedCount, out.NotComparedCount, tc.new, tc.fixed, tc.excused, tc.compared)
			}
			why := strings.Join(out.Notes, "\n")
			if !strings.Contains(why, tc.why) {
				t.Errorf("why = %q, want %q in it", why, tc.why)
			}
			// Trusting the change over the base is a person's decision, which the pipeline puts to them.
			if strings.Contains(why, "--trust-descriptor-change") {
				t.Errorf("an assistant was told how to get the change past its base: %q", why)
			}
		})
	}
}

// With no gate given, the one the base scan recorded applies, as it does to `draugr diff`.
func TestTheMCPDiffAppliesTheBasesGate(t *testing.T) {
	base := baseWithGate(t, "P1")
	head := writeFile(t, "head.sarif", sarifDoc("CVE-2", "error", "img", "P1"))
	_, out, err := mcp.DiffReportsTool(t.Context(), nil, mcp.DiffInput{BasePath: base, HeadPath: head})
	if err != nil {
		t.Fatal(err)
	}
	if out.WouldFail == nil || !*out.WouldFail || out.GateApplied != "P1" ||
		!strings.Contains(strings.Join(out.Notes, "\n"), "the base's gate applies") {
		t.Errorf("wouldFail = %v, gate %q, why %q", out.WouldFail, out.GateApplied, out.Notes)
	}
}

// A pair draugr diff refuses to compare is refused here too, rather than answered from findings one
// side never looked for.
func TestTheMCPDiffRefusesWhatDraugrDiffRefuses(t *testing.T) {
	base, head := bandedSARIF(t, "base.sarif", "P2"), bandedSARIF(t, "head.sarif", "")
	want := runDiff(t.Context(), base, head, diffOptions{format: "console"}, &bytes.Buffer{})
	_, _, err := mcp.DiffReportsTool(t.Context(), nil, mcp.DiffInput{BasePath: base, HeadPath: head})
	if want == nil || err == nil || err.Error() != want.Error() {
		t.Errorf("err = %v, want draugr diff's: %v", err, want)
	}
}
