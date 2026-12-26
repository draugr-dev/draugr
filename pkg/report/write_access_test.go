package report

import (
	"bytes"
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"github.com/draugr-dev/draugr/internal/scanpolicy"
	"github.com/draugr-dev/draugr/pkg/engine"
	"github.com/draugr-dev/draugr/pkg/plugin"
	"github.com/draugr-dev/draugr/pkg/sarif"
)

const shellInjectionRule = "yaml.github-actions.security.run-shell-injection.run-shell-injection"

// writeAccessRun is one sast scan with two Semgrep shell-injection findings: one whose step inserts
// only the event's name and a dispatch input, held at P4, and one that keeps P1 because its step
// inserts the pull request's branch name.
func writeAccessRun() Data {
	at := func(line int) sarif.Result {
		return sarif.Result{Tool: "semgrep", Scanner: "semgrep", RuleID: shellInjectionRule, Level: sarif.LevelError,
			Message: "Using variable interpolation `${{...}}` with `github` context data in a `run:` step could allow an attacker to inject their own code into the runner.",
			Control: "sast", Location: sarif.Location{URI: ".github/workflows/release.yml", StartLine: line}}
	}
	held := at(13)
	held.Priority, held.Aside, held.PriorityCap = "P4", sarif.AsideWriteAccess, scanpolicy.WriteAccessCap
	held.WriteAccess = &sarif.WriteAccess{Values: []string{"github.event_name", "inputs.version"}}
	kept := at(30)
	kept.Priority = "P1"
	kept.WriteAccess = &sarif.WriteAccess{NotLowered: "the step inserts github.head_ref"}
	return Data{Run: engine.Result{Controls: map[string]plugin.ControlResult{
		"sast": {Report: sarif.Report{Tool: "semgrep", Results: []sarif.Result{held, kept}}},
	}}}
}

// A shell injection only people with write access can reach says why it sits at P4: the console
// marks the row `↓ write access only`, labels it beside the location, names the values under it,
// and counts it in Signals; the HTML report offers it under Movement and names the values;
// report.json keeps the mark, the cap and the values, and the reason the other finding kept P1,
// which the console does not print.
func TestAWriteAccessOnlyFindingSaysWhyItIsAtP4(t *testing.T) {
	d := writeAccessRun()
	d.MinPriority = "P4"
	var buf bytes.Buffer
	if err := (consoleReporter{}).Render(&buf, d); err != nil {
		t.Fatal(err)
	}
	out := buf.String()
	for _, want := range []string{
		"↓ write access only",
		"values set only with write access",
		"only people with write access set github.event_name, inputs.version",
		"1 finding at P4",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("the console does not say %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "github.head_ref") || strings.Contains(out, "the step inserts") {
		t.Errorf("the console names why a kept row kept its band, which only report.json records:\n%s", out)
	}

	buf.Reset()
	if err := (htmlReporter{}).Render(&buf, d); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"held at P4, write access only",
		"only people with write access set github.event_name, inputs.version"} {
		if !strings.Contains(buf.String(), want) {
			t.Errorf("the HTML report does not say %q", want)
		}
	}

	buf.Reset()
	if err := (jsonReporter{}).Render(&buf, d); err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Findings []struct {
			Location    string             `json:"location"`
			Aside       string             `json:"aside"`
			PriorityCap string             `json:"priorityCap"`
			WriteAccess *sarif.WriteAccess `json:"writeAccess"`
		} `json:"findings"`
	}
	if err := json.Unmarshal(buf.Bytes(), &doc); err != nil {
		t.Fatal(err)
	}
	var held, kept bool
	for _, f := range doc.Findings {
		switch f.Location {
		case ".github/workflows/release.yml:13":
			held = f.Aside == sarif.AsideWriteAccess && f.PriorityCap == scanpolicy.WriteAccessCap && f.WriteAccess != nil &&
				slices.Equal(f.WriteAccess.Values, []string{"github.event_name", "inputs.version"})
		case ".github/workflows/release.yml:30":
			kept = f.Aside == "" && f.WriteAccess != nil && f.WriteAccess.NotLowered == "the step inserts github.head_ref"
		}
	}
	if !held || !kept {
		t.Errorf("report.json findings = %+v", doc.Findings)
	}
	if s := summarize(d); s.writeAccess != 1 {
		t.Errorf("counted %d write-access findings, want 1", s.writeAccess)
	}
}

// A finding held as write access only carries that mark and no other that would name a raise the
// band does not show, and it is filed under its own Movement value.
func TestAWriteAccessOnlyMarkStandsAlone(t *testing.T) {
	f := finding{priorityCap: scanpolicy.WriteAccessCap, aside: sarif.AsideWriteAccess, severityFloor: sarif.SeverityHigh}
	m := marks(f)
	if len(m) != 1 || m[0].text() != "↓ write access only" {
		t.Errorf("marks = %+v, want ↓ write access only alone", m)
	}
	if got := movements(f); !slices.Equal(got, []string{moveWriteAccess}) {
		t.Errorf("movements = %q", got)
	}
	if note := writeAccessNote(finding{aside: sarif.AsideWriteAccess}); note != "" {
		t.Errorf("a mark with no values recorded names %q", note)
	}
}
