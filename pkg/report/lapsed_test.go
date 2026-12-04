package report

import (
	"bytes"
	"strings"
	"testing"

	"github.com/draugr-dev/draugr/pkg/engine"
	"github.com/draugr-dev/draugr/pkg/plugin"
	"github.com/draugr-dev/draugr/pkg/saga"
	"github.com/draugr-dev/draugr/pkg/sarif"
	"github.com/draugr-dev/draugr/pkg/tui"
)

// lapsedOnly is a run whose one exclusion has passed its date, so nothing is suppressed and the
// finding it used to cover is back among the open ones. Every exclusion lapsing, or --controls
// leaving out the ones still matching, both come to this.
func lapsedOnly() Data {
	results := []sarif.Result{{Tool: "trivy", RuleID: "KSV-0110", Level: sarif.LevelWarning, Component: "deploy"}}
	return Data{Run: engine.Result{
		Controls: map[string]plugin.ControlResult{"iac": {Report: sarif.Report{Results: results}}},
		LapsedExclusions: []saga.ExcludeRule{{
			Rules: []string{"KSV-0110"}, Expires: "2026-11-30", Reason: "the deploy step applies this manifest",
			Source: ".draugr/exclusions/ksv-0110.saga-fragment.yaml", Line: 9,
		}},
	}}
}

// TestALapsedExclusionIsNamedWhenNothingElseIsSuppressed: the lapse is the reason a finding came
// back, so it is reported whether or not any other exclusion is still suppressing. Reporting it only
// beside a suppression count leaves the run where it matters most with nothing to say why.
func TestALapsedExclusionIsNamedWhenNothingElseIsSuppressed(t *testing.T) {
	d := lapsedOnly()

	var console bytes.Buffer
	writeAccepted(&console, tui.Plain(), d, false)
	out := console.String()
	for _, want := range []string{"ACCEPTED", "config.exclude", "1 expired and no longer suppressing",
		"expired 2026-11-30 · .draugr/exclusions/ksv-0110.saga-fragment.yaml:9"} {
		if !strings.Contains(out, want) {
			t.Errorf("console accepted block does not say %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "suppressed") && !strings.Contains(out, "no longer suppressing") {
		t.Errorf("console claims a suppression the run did not make:\n%s", out)
	}

	var md bytes.Buffer
	writeEvidenceNotes(&md, d)
	want := "| `config.exclude` | 1 expired and no longer suppressing: expired 2026-11-30 at " +
		"`.draugr/exclusions/ksv-0110.saga-fragment.yaml:9` |"
	if !strings.Contains(md.String(), want) {
		t.Errorf("markdown accepted table has no lapsed row %q:\n%s", want, md.String())
	}
}

// TestALapsedExclusionSitsBesideTheSuppressionCount: with another exclusion still working, the
// Markdown row carries both, as the console row does.
func TestALapsedExclusionSitsBesideTheSuppressionCount(t *testing.T) {
	d := lapsedOnly()
	d.Run.Suppressed = 1
	var md bytes.Buffer
	writeEvidenceNotes(&md, d)
	if !strings.Contains(md.String(), "1 finding suppressed") ||
		!strings.Contains(md.String(), " · 1 expired and no longer suppressing: expired 2026-11-30") {
		t.Errorf("markdown row does not carry the count and the lapse together:\n%s", md.String())
	}
}

// TestNoExclusionRowWithoutASuppressionOrALapse: a run with neither prints no config.exclude row.
func TestNoExclusionRowWithoutASuppressionOrALapse(t *testing.T) {
	d := lapsedOnly()
	d.Run.LapsedExclusions = nil
	if got := excludeSaid(d); got != "" {
		t.Errorf("excludeSaid = %q, want nothing", got)
	}
	var console bytes.Buffer
	writeAccepted(&console, tui.Plain(), d, false)
	if strings.Contains(console.String(), "config.exclude") {
		t.Errorf("console prints an exclusion row for a run with none:\n%s", console.String())
	}
}
