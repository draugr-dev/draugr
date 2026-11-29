package report

import (
	"bytes"
	"fmt"
	"regexp"
	"strings"
	"testing"

	"github.com/draugr-dev/draugr/pkg/engine"
	"github.com/draugr-dev/draugr/pkg/norn"
	"github.com/draugr-dev/draugr/pkg/plugin"
	"github.com/draugr-dev/draugr/pkg/saga"
	"github.com/draugr-dev/draugr/pkg/sarif"
	"github.com/draugr-dev/draugr/pkg/tui"
)

// demoNarrowRun is demoActionsRun with the rest of what a scan of draugr-demo prints under --view
// actions: an image somebody else builds with hundreds of findings, its licenses and another image's
// to decide on, a list of infrastructure changes longer than the list shows, a license control that
// left files unread under a gate that fails on them, an imported SARIF file that names no commit,
// a reachability analyzer, and the scanners' accounts of what they measured.
func demoNarrowRun() Data {
	d := demoActionsRun()
	const python = "python:3.8-slim"
	const worker = "ghcr.io/draugr-dev/draugr-demo-worker-base:2026.11"
	var images, licenses []sarif.Result
	for i := range 638 {
		images = append(images, sarif.Result{RuleID: fmt.Sprintf("CVE-2025-%05d", 15467+i), Tool: "trivy",
			Priority: "P1", Level: sarif.LevelError, Component: "api", Image: python, BuiltUpstream: true,
			Location: sarif.Location{URI: python}, Message: "a flaw in a package of the image",
			Package: &sarif.Package{Name: fmt.Sprintf("lib%d", i), Version: "1.0", FixedVersion: "1.1", Ecosystem: "debian"}})
	}
	for i := range 529 {
		licenses = append(licenses, sarif.Result{RuleID: fmt.Sprintf("license/GPL-1.0-only/libaudit-common-%d", i),
			Tool: "trivy-license", Priority: "P2", Level: sarif.LevelWarning, Component: "api", Image: python,
			BuiltUpstream: true, Location: sarif.Location{URI: python}, Message: "GPL-1.0-only"})
	}
	for _, pkg := range []string{"ca-certificates-bundle", "wolfi-baselayout"} {
		licenses = append(licenses, sarif.Result{RuleID: "license/MPL-2.0/" + pkg, Tool: "trivy-license",
			Priority: "P3", Level: sarif.LevelNote, Component: "api", Image: worker, BuiltUpstream: true,
			Location: sarif.Location{URI: worker}, Message: "MPL-2.0"})
	}
	// Twenty-one rules across the two manifests, as the demo's infrastructure list has.
	var iac []sarif.Result
	for i := range 21 {
		rule := fmt.Sprintf("KSV-%04d", 118+i)
		msg := "Default security context configured for the container"
		for _, uri := range []string{"deploy/pod.yaml", "deploy/worker-pod.yaml"}[:1+min(1, (20-i)/2)] {
			iac = append(iac, sarif.Result{Tool: "trivy", RuleID: rule, Level: sarif.LevelError, Priority: "P1",
				Component: "api", Repository: demoRepository, Location: sarif.Location{URI: uri, StartLine: 6 + i},
				Message: msg})
		}
	}
	d.Run.Controls["images"] = plugin.ControlResult{Control: "images", Report: sarif.Report{Tool: "trivy", Results: images}}
	d.Run.Controls["licenses"] = plugin.ControlResult{Control: "licenses", Report: sarif.Report{Tool: "trivy-license", Results: licenses}}
	d.Run.Controls["iac"] = plugin.ControlResult{Control: "iac", Report: sarif.Report{Tool: "trivy", Results: iac}}
	d.Run.Controls["secrets"] = plugin.ControlResult{Control: "secrets", Report: sarif.Report{Tool: "gitleaks", Results: []sarif.Result{{
		Tool: "gitleaks", RuleID: "private-key", Level: sarif.LevelError, Priority: "P1", Component: "api",
		Repository: demoRepository, Location: sarif.Location{URI: "app/config.example.pem", StartLine: 1},
		Message: "private-key has detected secret for file app/config.example.pem."}}}}
	d.Run.Controls["provenance"] = plugin.ControlResult{Control: "provenance", Report: sarif.Report{Provenance: []sarif.Provenance{{
		Tool: "cosign", Fields: []sarif.Field{{Key: "coverage", Value: "1 of 2 images checked, 1 unsigned"},
			{Key: "scope", Value: "1 signer"}, {Key: "pinning", Value: "none, all by tag"}}}}}}
	sast := d.Run.Controls["sast"]
	sast.Report.Provenance = []sarif.Provenance{{Tool: plugin.ImportScanner, Fields: []sarif.Field{
		{Key: "tool", Value: "Bandit 1.9.4"}, {Key: "file", Value: "reports/bandit.sarif"},
		{Key: "written", Value: "2026-10-11 04:57 UTC"}, {Key: "severity", Value: "issue_severity and issue_confidence"},
		{Key: "commit", Value: "not stated"}, {Key: "component", Value: "api"},
		{Key: "sha256", Value: "989dfee1ddac26aab9d76c86197c84eb29af9d5a375cd4fa923873fcf61bc6a2"}}}}
	d.Run.Controls["sast"] = sast
	sca := d.Run.Controls["sca"]
	sca.Report.Provenance = []sarif.Provenance{{Tool: "govulncheck", Version: "v1.10.0;db@2026-11-24 15:56:00",
		Fields: []sarif.Field{{Key: "database", Value: "local copy, fetched 2026-11-28"}}}}
	d.Run.Controls["sca"] = sca
	d.Run.Reachability = engine.ReachabilitySummary{
		Analyzers: []engine.AnalyzerReachability{{Analyzer: "govulncheck", Reachable: 2, Unreachable: 3}},
		Reachable: 2, Unreachable: 3,
	}
	d.Run.Inputs = []engine.InputCoverage{
		{Component: "api", Control: "licenses", Scanners: []string{"trivy-license"},
			Unread: []engine.UnreadInput{{Repository: demoRepository, Path: "app/requirements.txt", Reason: "records no licenses for 4 packages"}}},
		{Component: "storefront", Control: "licenses", Scanners: []string{"trivy-license"},
			Unread: []engine.UnreadInput{{Repository: demoRepository, Path: "web/package-lock.json", Reason: "records no license for 1 package"}}},
	}
	d.FailOnCaveats = []saga.CaveatKind{saga.CaveatUnreadFiles}
	d.FailOnCaveatsFrom = "config.gate.failOnCaveats"
	d.Verdict = norn.Result{Verdict: norn.Fail, Controls: []norn.ControlOutcome{
		{Control: "iac", Verdict: norn.Fail}, {Control: "images", Verdict: norn.Fail},
		{Control: "licenses", Verdict: norn.Fail}, {Control: "provenance", Verdict: norn.Pass},
		{Control: "sast", Verdict: norn.Fail}, {Control: "sca", Verdict: norn.Fail},
		{Control: "secrets", Verdict: norn.Fail},
	}}
	d.Components = []ComponentVerdict{
		{Name: "api", Verdict: norn.Fail, Priorities: [4]int{292, 705, 244, 0}, Findings: 1241},
		{Name: "storefront", Verdict: norn.Fail, Priorities: [4]int{8, 1, 0, 0}, Findings: 9},
	}
	d.Components[0].FailedCaveats = FailedCaveats(d)
	return d
}

// renderNarrow renders run as a colored terminal cols wide shows it, with the escapes taken out: the
// width a reader sees, chips' padding included. A cols of zero is a file or a pipe.
func renderNarrow(t *testing.T, d Data, cols int) string {
	t.Helper()
	t.Setenv("COLUMNS", "")
	if cols > 0 {
		t.Setenv("COLUMNS", fmt.Sprint(cols))
	}
	paint := tui.Colored()
	var b bytes.Buffer
	if err := (consoleReporter{paint: &paint}).Render(&b, d); err != nil {
		t.Fatal(err)
	}
	return escapes.ReplaceAllString(b.String(), "")
}

// escapes matches the color and hyperlink sequences a colored painter writes.
var escapes = regexp.MustCompile("\x1b\\[[0-9;]*m|\x1b\\]8;;[^\a]*\a")

// overflowing lists the lines of out wider than cols, each with its width, leaving out a line whose
// excess is one token longer than the line, such as an image digest, alone or after the key it is
// the value of: no wrap shortens it, and a break inside it would leave half of something a reader
// copies.
func overflowing(out string, cols int) []string {
	var over []string
	for _, line := range strings.Split(out, "\n") {
		n := tui.Width(line)
		if n <= cols {
			continue
		}
		fields := strings.Fields(line)
		indent := n - tui.Width(strings.TrimLeft(line, " "))
		last := fields[len(fields)-1]
		if (len(fields) == 1 || len(fields) == 2 && strings.HasSuffix(fields[0], ":")) && tui.Width(last) > cols-indent {
			continue
		}
		over = append(over, fmt.Sprintf("%d: %s", n, line))
	}
	return over
}

// tryEntries are the TRY section's entries as a file shows them, a command and what it does on one
// line, and the entries with nothing beside them left out.
func tryEntries(t *testing.T, out string) [][2]string {
	t.Helper()
	section := out[strings.Index(out, "\nTRY\n")+len("\nTRY\n"):]
	section = section[:strings.Index(section, "\n\n")]
	var rows [][2]string
	for _, line := range strings.Split(section, "\n") {
		what, does, ok := strings.Cut(strings.TrimSpace(line), "  ")
		if ok {
			rows = append(rows, [2]string{what, strings.TrimSpace(does)})
		}
	}
	if len(rows) < 4 {
		t.Fatalf("TRY has %d entries with a description, want the demo's:\n%s", len(rows), section)
	}
	return rows
}

// words is s with every run of white space one space and the separators between facts left out,
// which is how a sentence reads whatever its wrapping: a break between two facts drops the " · ".
func words(s string) string {
	var out []string
	for _, f := range strings.Fields(s) {
		if f != "·" {
			out = append(out, f)
		}
	}
	return strings.Join(out, " ")
}

// At the widths a narrow terminal and a phone-sized recording have, every line of the demo's
// actions view fits, and the fitting loses nothing: TRY says what each entry does, no note is cut,
// and no line ends on a setting's key or a count whose value or noun went to the next one.
func TestTheDemoActionsViewReadsOnANarrowTerminal(t *testing.T) {
	file := renderNarrow(t, demoNarrowRun(), 0)
	// Sentences the run says that must reach a narrow terminal whole.
	whole := []string{
		"Update an image you do not build 1 action clears 638 findings",
		"Change the infrastructure 21 actions clear 40 findings",
		"2 fail the run config.gate.failOnCaveats: unread-files",
		"names no commit, so nothing ties its findings to this code",
		"records no licenses for 4 packages",
		"config.exploitability.advisories: [pypi] looks up their CVEs.",
		"govulncheck 2 reachable, 3 unreachable",
		"iac, images, licenses, sast, sca and secrets fail",
		"Run the command as an argument list, without a shell",
		"Review the licenses in " + displayImage("ghcr.io/draugr-dev/draugr-demo-worker-base:2026.11"),
	}
	for _, s := range whole {
		if !strings.Contains(words(file), s) {
			t.Fatalf("the fixture no longer says %q with no terminal:\n%s", s, file)
		}
	}
	for _, cols := range []int{50, 60} {
		t.Run(fmt.Sprint(cols), func(t *testing.T) {
			out := renderNarrow(t, demoNarrowRun(), cols)
			t.Logf("\n%s", out)
			if over := overflowing(out, cols); len(over) > 0 {
				t.Errorf("wider than %d:\n%s", cols, strings.Join(over, "\n"))
			}
			for _, s := range whole {
				if !strings.Contains(words(out), s) {
					t.Errorf("%q is not whole at %d columns", s, cols)
				}
			}
			for _, row := range tryEntries(t, file) {
				if want := row[0] + " " + row[1]; !strings.Contains(words(out[strings.Index(out, "\nTRY\n"):]), want) {
					t.Errorf("TRY at %d columns does not say what %q does: want %q", cols, row[0], row[1])
				}
			}
			// Below the actions, nothing is cut. The actions keep the scanner's own description to one
			// line, at every width.
			if rest := out[strings.Index(out, "\nCONTROLS\n"):]; strings.Contains(rest, "…") {
				t.Errorf("a line below the actions is cut at %d columns:\n%s", cols, rest)
			}
			for _, line := range strings.Split(out, "\n") {
				fields := strings.Fields(line)
				if len(fields) == 0 {
					continue
				}
				// A number after a flag is the flag's value, as in --top 0, and counts nothing.
				last, flag := fields[len(fields)-1], len(fields) > 1 && strings.HasPrefix(fields[len(fields)-2], "-")
				if strings.HasSuffix(last, ":") || strings.Trim(last, "0123456789") == "" && !flag {
					t.Errorf("a line ends on %q at %d columns, apart from what follows it: %q", last, cols, line)
				}
				if strings.TrimSpace(line) == "upstream" {
					t.Errorf("upstream is on a line of its own at %d columns", cols)
				}
			}
		})
	}
	// At 80 every line fits too, as it did before the narrow widths were.
	wide := renderNarrow(t, demoNarrowRun(), 80)
	t.Logf("80:\n%s", wide)
	if over := overflowing(wide, 80); len(over) > 0 {
		t.Errorf("wider than 80:\n%s", strings.Join(over, "\n"))
	}
}
