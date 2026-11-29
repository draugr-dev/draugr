package report

import (
	"bytes"
	"strings"
	"testing"

	"github.com/draugr-dev/draugr/pkg/engine"
	"github.com/draugr-dev/draugr/pkg/norn"
	"github.com/draugr-dev/draugr/pkg/plugin"
	"github.com/draugr-dev/draugr/pkg/saga"
	"github.com/draugr-dev/draugr/pkg/sarif"
)

// marksData holds the findings whose mark has to agree with the severity printed beside it, across
// two controls, two repositories and two components, so a mark collapsed across any of them cannot
// pass.
func marksData() Data {
	const repoA, repoB = "https://github.com/acme/a.git", "https://github.com/acme/b.git"
	floorReason := "a leaked credential is high priority wherever it is found"
	secrets := []sarif.Result{
		// Rated medium, held at high by the control's severity floor, on a component already at C1.
		{RuleID: "floored-key", Level: sarif.LevelWarning, Priority: "P1", SeverityFloor: sarif.SeverityHigh,
			Tool: "gitleaks", Repository: repoA, Component: "api",
			Location: sarif.Location{URI: "config.env", StartLine: 1}, Message: "held at the minimum"},
		// Rated high by its scanner, so the floor moved nothing.
		{RuleID: "rated-key", Level: sarif.LevelError, Priority: "P1",
			Tool: "gitleaks", Repository: repoB, Component: "worker",
			Location: sarif.Location{URI: "deploy.env", StartLine: 2}, Message: "rated high"},
		// Held at high and ranked at the context floor: the tier is what decided the band.
		{RuleID: "tiered-key", Level: sarif.LevelWarning, Priority: "P1", SeverityFloor: sarif.SeverityHigh,
			PriorityFloor: floorReason,
			Tool:          "gitleaks", Repository: repoB, Component: "worker",
			Location: sarif.Location{URI: "ci.env", StartLine: 3}, Message: "ranked at the context floor"},
	}
	sca := []sarif.Result{
		// Deprecation raised low to medium, then the verdict lowered it back to low.
		{RuleID: "CVE-2099-0003", Level: sarif.LevelNote, Score: 2.0, HasScore: true, Priority: "P4",
			Tool: "trivy", Repository: repoB, Component: "worker",
			Location: sarif.Location{URI: "go.mod", StartLine: 4}, Message: "raised, then lowered",
			Escalation: &sarif.Escalation{From: sarif.SeverityLow, To: sarif.SeverityMedium,
				Signal: "deprecated", Detail: "deprecated", AsOf: "2026-11-05"},
			Reachability: &sarif.Reachability{State: sarif.ReachabilityUnreachable, Analyzer: "govulncheck",
				Method: sarif.MethodCallGraph, RankedAs: sarif.SeverityLow}},
		// KEV raised it and overruled the verdict, which then lowered nothing.
		{RuleID: "CVE-2021-44228", Level: sarif.LevelError, Score: 7.5, HasScore: true, Priority: "P1",
			Tool: "trivy", Repository: repoA, Component: "api",
			Location: sarif.Location{URI: "go.mod", StartLine: 5}, Message: "raised over the verdict",
			Escalation: &sarif.Escalation{From: sarif.SeverityHigh, To: sarif.SeverityCritical,
				Signal: "kev", Detail: "on KEV", AsOf: "2026-11-05"},
			Reachability: &sarif.Reachability{State: sarif.ReachabilityUnreachable, Analyzer: "govulncheck",
				Method: sarif.MethodCallGraph}},
		// A module the analyzed build does not compile: evidence beside the finding, which moves nothing.
		{RuleID: "CVE-2099-0004", Level: sarif.LevelError, Score: 7.5, HasScore: true, Priority: "P1",
			Tool: "trivy", Repository: repoA, Component: "api",
			Location: sarif.Location{URI: "go.mod", StartLine: 6}, Message: "not compiled",
			Reachability: &sarif.Reachability{State: sarif.ReachabilityNotBuilt, Analyzer: "govulncheck",
				Method: sarif.MethodNotBuilt, AsOf: "2026-11-16",
				Build: &sarif.AnalyzedBuild{Platforms: []string{"linux/amd64"}}}},
		// No binary built from the go.mod installs the version, so it ranks one step lower.
		{RuleID: "CVE-2099-0005", Level: sarif.LevelError, Score: 7.5, HasScore: true, Priority: "P2",
			Tool: "trivy", Repository: repoA, Component: "api",
			Location: sarif.Location{URI: "go.mod", StartLine: 7}, Message: "not in the image",
			Shipped: &sarif.Shipped{State: sarif.ShippedAbsent, RankedAs: sarif.SeverityMedium,
				Binaries: []sarif.ShippedBinary{{Image: "app:1@sha256:0123456789abcdef", Path: "usr/local/bin/app", Version: "v0.9.0"}}}},
		// A binary built from the go.mod installs it, so it stays where it is and carries no mark.
		{RuleID: "CVE-2099-0006", Level: sarif.LevelError, Score: 7.5, HasScore: true, Priority: "P1",
			Tool: "trivy", Repository: repoB, Component: "worker",
			Location: sarif.Location{URI: "go.mod", StartLine: 8}, Message: "in the image",
			Shipped: &sarif.Shipped{State: sarif.ShippedInstalled,
				Binaries: []sarif.ShippedBinary{{Image: "worker:1", Path: "usr/local/bin/worker", Version: "v0.3.0"}}}},
	}
	return Data{
		Project:     "acme",
		Release:     saga.Release{Version: "1.0.0"},
		MinPriority: "P4",
		View:        ViewFindings,
		Run: engine.Result{Controls: map[string]plugin.ControlResult{
			"sca":     {Control: "sca", Report: sarif.Report{Tool: "trivy", Results: sca}},
			"secrets": {Control: "secrets", Report: sarif.Report{Tool: "gitleaks", Results: secrets}},
		}},
		Verdict: norn.Result{Verdict: norn.Fail, Controls: []norn.ControlOutcome{
			{Control: "sca", Verdict: norn.Fail},
			{Control: "secrets", Verdict: norn.Fail},
		}},
	}
}

// markCase is one finding, the severity printed beside its band, and the mark it carries, or ""
// where it carries none. absent is a mark that must not appear on it.
type markCase struct {
	rule, severity, mark, absent string
}

var markCases = []markCase{
	{rule: "floored-key", severity: "high", mark: "↑ minimum"},
	{rule: "rated-key", severity: "high", absent: "minimum"},
	{rule: "tiered-key", severity: "high", mark: "↑ floor", absent: "minimum"},
	{rule: "CVE-2099-0003", severity: "low", mark: "↓ unreachable", absent: "deprecated"},
	{rule: "CVE-2021-44228", severity: "critical", mark: "↑ KEV", absent: "unreachable"},
	{rule: "CVE-2099-0004", severity: "high", absent: "unreachable"},
	{rule: "CVE-2099-0005", severity: "medium", mark: "↓ not shipped"},
	{rule: "CVE-2099-0006", severity: "high", absent: "shipped"},
}

// The console names the mark at the head of the line under the row.
func TestTheConsoleMarksTheMoveThatDecidedTheSeverity(t *testing.T) {
	var out bytes.Buffer
	if err := (consoleReporter{}).Render(&out, marksData()); err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(out.String(), "\n")
	for _, c := range markCases {
		at := -1
		for i, line := range lines {
			if strings.Contains(line, c.rule) {
				at = i
				break
			}
		}
		if at < 0 || at+2 >= len(lines) {
			t.Fatalf("%s: no console row with lines under it:\n%s", c.rule, out.String())
		}
		// The message takes the line under the row, and the facts line, which the mark leads, follows
		// it and any instruction.
		row, under := lines[at], ""
		for _, line := range lines[at+2:] {
			if line == "" {
				break
			}
			if f := strings.Fields(line); len(f) > 0 && (f[0] == "↑" || f[0] == "↓" || f[0] == "↩" || f[0] == "scanner") {
				under = line
				break
			}
		}
		if fields := strings.Fields(row); len(fields) < 2 || fields[1] != c.severity {
			t.Errorf("%s: console row %q, want severity %q beside the band", c.rule, row, c.severity)
		}
		mark := strings.Fields(under)
		got := ""
		if len(mark) >= 2 && (mark[0] == "↑" || mark[0] == "↓" || mark[0] == "↩") {
			got = mark[0] + " " + mark[1]
		}
		// The first word of the label, which is all the row's first two fields hold of one of two.
		want := c.mark
		if f := strings.Fields(want); len(f) > 2 {
			want = f[0] + " " + f[1]
		}
		if got != want {
			t.Errorf("%s: console mark %q, want %q, in\n%s\n%s", c.rule, got, c.mark, row, under)
		}
		if c.absent != "" && strings.Contains(under, c.absent) {
			t.Errorf("%s: the line under the row says %q:\n%s", c.rule, c.absent, under)
		}
	}
}

// The HTML report draws the mark on the row's second line, with the glyph apart from the label.
func TestTheHTMLReportMarksTheMoveThatDecidedTheSeverity(t *testing.T) {
	page := renderHTML(t, marksData())
	for _, c := range markCases {
		start := strings.Index(page, `data-q="`+strings.ToLower(c.rule)+` `)
		if start < 0 {
			t.Fatalf("%s: no row", c.rule)
		}
		row := page[start:]
		if end := strings.Index(row, `<div class="f" `); end >= 0 {
			row = row[:end]
		}
		if !strings.Contains(row, `class="sev sev-`+c.severity+`"`) && !strings.Contains(row, `sev-`+c.severity) {
			t.Errorf("%s: the row does not print severity %q", c.rule, c.severity)
		}
		if c.mark == "" {
			if strings.Contains(row, `class="moved`) {
				t.Errorf("%s: the row carries a mark, want none", c.rule)
			}
		} else {
			glyph, label, _ := strings.Cut(c.mark, " ")
			want := `<span class="g">` + glyph + `</span>` + label + `</span>`
			if !strings.Contains(row, want) {
				t.Errorf("%s: the row lacks the mark %q", c.rule, want)
			}
		}
		if c.absent != "" && strings.Contains(row, `</span>`+c.absent+`</span>`) {
			t.Errorf("%s: the row's mark is %q", c.rule, c.absent)
		}
	}
}

// The Movement menu files each finding under the mark its row shows: a raise the verdict lowered
// under the lowering only, a severity the control's floor raised under the minimum, and a finding
// both floors moved under both, with the context floor first because that is the row's mark.
func TestTheMovementMenuFilesAFindingUnderTheMarkItsRowShows(t *testing.T) {
	page := renderHTML(t, marksData())
	rows := map[string]string{}
	for _, m := range findingRow.FindAllStringSubmatch(page, -1) {
		rows[m[3]] = m[1]
	}
	for rule, want := range map[string]string{
		"floored-key":    "minimum",
		"rated-key":      "untouched",
		"tiered-key":     "floor minimum",
		"cve-2099-0003":  "unreachable",
		"cve-2021-44228": "escalation",
		"cve-2099-0004":  "untouched",
		"cve-2099-0005":  "not-shipped",
		"cve-2099-0006":  "untouched",
	} {
		if got, ok := rows[rule]; !ok {
			t.Errorf("%s: no row", rule)
		} else if got != want {
			t.Errorf("%s: movement %q, want %q", rule, got, want)
		}
	}
	menu := movementMenuOf(t, page)
	for _, want := range []string{
		`value="escalation" data-label="raised by a signal">raised by a signal</span>
        <span class="c">1</span>`,
		`value="floor" data-label="floored by a control">floored by a control</span>
        <span class="c">1</span>`,
		`value="unreachable" data-label="lowered as unreachable">lowered as unreachable</span>
        <span class="c">1</span>`,
		`value="not-shipped" data-label="lowered as not shipped">lowered as not shipped</span>
        <span class="c">1</span>`,
		`value="minimum" data-label="raised to a minimum severity">raised to a minimum severity</span>
        <span class="c">2</span>`,
		`value="untouched" data-label="ranked from severity alone">ranked from severity alone</span>
        <span class="c">3</span>`,
	} {
		if !strings.Contains(menu, want) {
			t.Errorf("the Movement menu is missing\n%s\nin\n%s", want, menu)
		}
	}
	// Every row's mark is the first value it is filed under.
	for _, f := range summarize(marksData()).findings {
		m, set := movedBy(f), movements(f)
		if m == nil && set[0] != moveUntouched || m != nil && m.key != set[0] {
			t.Errorf("%s: mark %+v, movement %q", f.ruleID, m, set)
		}
	}
}

// The same choice, read from the finding the renderers share, for the cases a fixture of whole
// results does not reach.
func TestTheMarkIsTheMoveThatDecidedTheSeverity(t *testing.T) {
	deprecated := &sarif.Escalation{Signal: "deprecated", From: "low", To: "medium"}
	lowered := &sarif.Reachability{State: sarif.ReachabilityUnreachable, RankedAs: "low"}
	for _, c := range []struct {
		name, mark string
		f          finding
	}{
		{"held at the minimum", "minimum", finding{severityFloor: sarif.SeverityHigh}},
		{"held at the minimum, then raised", "deprecated",
			finding{severityFloor: sarif.SeverityHigh, escalation: deprecated}},
		{"held at the minimum, then lowered", "unreachable",
			finding{severityFloor: sarif.SeverityHigh, reachability: lowered}},
		{"raised, lowered and ranked at the context floor", "floor",
			finding{escalation: deprecated, reachability: lowered, priorityFloor: "floor"}},
		{"held at the minimum, from a commit", "minimum",
			finding{severityFloor: sarif.SeverityHigh, historical: true}},
	} {
		m := movedBy(c.f)
		if m == nil {
			t.Errorf("%s: no mark, want %q", c.name, c.mark)
			continue
		}
		if m.label != c.mark {
			t.Errorf("%s: mark %q, want %q", c.name, m.label, c.mark)
		}
	}
}
