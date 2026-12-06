package report

import (
	"bytes"
	"slices"
	"strings"
	"testing"

	"github.com/draugr-dev/draugr/pkg/engine"
	"github.com/draugr-dev/draugr/pkg/norn"
	"github.com/draugr-dev/draugr/pkg/plugin"
	"github.com/draugr-dev/draugr/pkg/sarif"
)

// testFailedData is a run the gate failed only on findings in test files, over two components in two
// repositories: a P1 under tests/ in each, a P3 in each one's shipped code, and a P3 in a test file.
// failing is false for the same findings on a run the gate passed, which lists them as it always has.
func testFailedData(control string, failing bool) Data {
	at := func(component, repo, uri, prio, mark string) sarif.Result {
		return sarif.Result{Tool: "semgrep", RuleID: "rule-" + prio, Level: sarif.LevelWarning, Message: "m",
			Control: control, Component: component, Repository: repo, Priority: prio,
			Location: sarif.Location{URI: uri, StartLine: 1}, NonShipping: mark}
	}
	d := Data{
		Gate: GateSettings{FailOnPriority: "P1"},
		Run: engine.Result{Controls: map[string]plugin.ControlResult{control: {Report: sarif.Report{Results: []sarif.Result{
			at("api", "https://example.test/api.git", "pyproject.toml", "P3", ""),
			at("api", "https://example.test/api.git", "tests/test_basic.py", "P1", "test"),
			at("api", "https://example.test/api.git", "tests/conftest.py", "P3", "test"),
			at("web", "https://example.test/web.git", "app/views.py", "P3", ""),
			at("web", "https://example.test/web.git", "tests/test_views.py", "P1", "test"),
		}}}}},
	}
	if failing {
		d.Verdict = norn.Result{Verdict: norn.Fail, Controls: []norn.ControlOutcome{{Control: control, Verdict: norn.Fail}}}
	} else {
		d.Gate = GateSettings{FailOnPriority: "P2"}
		d.Verdict = norn.Result{Verdict: norn.Pass, Controls: []norn.ControlOutcome{{Control: control, Verdict: norn.Pass}}}
	}
	return d
}

// rowOrder is the locations of the console's FIX FIRST rows, top to bottom.
func rowOrder(out string, locations ...string) []string {
	type at struct {
		where string
		i     int
	}
	var found []at
	for _, l := range locations {
		if i := strings.Index(out, l+":1"); i >= 0 {
			found = append(found, at{l, i})
		}
	}
	for i := range found {
		for j := i + 1; j < len(found); j++ {
			if found[j].i < found[i].i {
				found[i], found[j] = found[j], found[i]
			}
		}
	}
	var got []string
	for _, f := range found {
		got = append(got, f.where)
	}
	return got
}

// A run the gate failed only on findings in test files lists those first, under a heading that says
// so, ends on one of them, and says in the closer that they are why it failed and how to set them
// aside. The P3s keep the order the run would give them.
func TestARunFailedOnlyByTestFindingsSaysSo(t *testing.T) {
	var buf bytes.Buffer
	if err := (consoleReporter{}).Render(&buf, testFailedData("sast", true)); err != nil {
		t.Fatal(err)
	}
	out := buf.String()
	t.Logf("rendered:\n%s", out)

	got := rowOrder(out, "pyproject.toml", "tests/test_basic.py", "tests/conftest.py", "app/views.py", "tests/test_views.py")
	want := []string{"tests/test_basic.py", "tests/test_views.py", "pyproject.toml", "app/views.py", "tests/conftest.py"}
	if strings.Join(got, " ") != strings.Join(want, " ") {
		t.Errorf("rows in order %v, want %v: what fails the gate first, then shipped code first", got, want)
	}
	for _, line := range []string{
		"5 findings, gate failures first, then shipped code, by priority",
		"both findings that fail the gate are in test files",
		"exclude each with a reason in config.exclude, or suppress every finding in docs, examples or tests with:\n    config.controls.sast.nonShippingPaths: suppress\n",
	} {
		if !strings.Contains(out, line) {
			t.Errorf("console lacks %q", line)
		}
	}
	closer := out[strings.LastIndex(out, "DRAUGR"):]
	if !strings.Contains(closer, "tests/test_basic.py") {
		t.Errorf("the closer's FIX FIRST is not a finding that fails the gate:\n%s", closer)
	}
}

// A passing run lists its findings as it always has, shipped code first, and says nothing about the
// gate. So does a failing run whose first row already fails it.
func TestTheGateLeavesTheOrderAloneWhereNothingMoves(t *testing.T) {
	var buf bytes.Buffer
	if err := (consoleReporter{}).Render(&buf, testFailedData("sast", false)); err != nil {
		t.Fatal(err)
	}
	out := buf.String()
	got := rowOrder(out, "pyproject.toml", "tests/test_basic.py", "tests/conftest.py", "app/views.py", "tests/test_views.py")
	want := []string{"pyproject.toml", "app/views.py", "tests/test_basic.py", "tests/test_views.py", "tests/conftest.py"}
	if strings.Join(got, " ") != strings.Join(want, " ") {
		t.Errorf("rows in order %v, want %v: a passing run keeps shipped code first", got, want)
	}
	for _, not := range []string{"fails the gate", "nonShippingPaths"} {
		if strings.Contains(out, not) {
			t.Errorf("a passing run's console says %q:\n%s", not, out)
		}
	}
	closer := out[strings.LastIndex(out, "DRAUGR"):]
	if !strings.Contains(closer, "pyproject.toml") {
		t.Errorf("a passing run's closer should start on the shipped P3:\n%s", closer)
	}

	fs := []finding{{location: "a", failsGate: true}, {location: "b"}}
	if got, moved := gateFailingFirst(fs); moved || &got[0] != &fs[0] {
		t.Errorf("gateFailingFirst moved a list already led by what fails the gate")
	}
}

// The closer's account names the setting only for a control that takes it and counts only the findings
// it clears, names the ones under a control that takes none apart with why they stay counted, says test
// files only where every failing finding is in one, and says nothing where any failing finding ships.
func TestNonShippingFailureWords(t *testing.T) {
	const either = "exclude each with a reason in config.exclude, or suppress every finding in docs, examples or tests with:"
	for _, tc := range []struct {
		name string
		s    summary
		want gateFailureAccount
	}{
		{"none fail", summary{}, gateFailureAccount{}},
		{"one ships", summary{gateFailing: 2, gateFailingNonShipping: 1, gateFailingTests: 1, gateFailingControls: map[string]int{"sast": 1}}, gateFailureAccount{}},
		{"one, in a test", summary{gateFailing: 1, gateFailingNonShipping: 1, gateFailingTests: 1, gateFailingControls: map[string]int{"iac": 1}},
			gateFailureAccount{
				says:     "the finding that fails the gate is in a test file",
				hint:     "exclude it with a reason in config.exclude, or suppress every finding in docs, examples or tests with:",
				settings: []string{"config.controls.iac.nonShippingPaths: suppress"},
			}},
		{"docs and tests, two controls", summary{gateFailing: 3, gateFailingNonShipping: 3, gateFailingTests: 1, gateFailingControls: map[string]int{"sast": 2, "sca": 1}},
			gateFailureAccount{
				says:     "all 3 findings that fail the gate are in docs, examples or tests",
				hint:     either,
				settings: []string{"config.controls.sast.nonShippingPaths: suppress", "config.controls.sca.nonShippingPaths: suppress"},
			}},
		{"secrets alone", summary{gateFailing: 2, gateFailingNonShipping: 2, gateFailingTests: 2, gateFailingControls: map[string]int{"secrets": 2}},
			gateFailureAccount{
				says:    "both findings that fail the gate are in test files",
				hint:    "exclude each with a reason in config.exclude",
				counted: "they stay counted under secrets: a credential is live wherever it is committed, if it is real",
			}},
		{"secrets beside sast and sca", summary{gateFailing: 17, gateFailingNonShipping: 17, gateFailingTests: 9, gateFailingControls: map[string]int{"sast": 5, "sca": 6, "secrets": 6}},
			gateFailureAccount{
				says:     "all 17 findings that fail the gate are in docs, examples or tests",
				hint:     "exclude each with a reason in config.exclude, or suppress the 11 under sast and sca with:",
				settings: []string{"config.controls.sast.nonShippingPaths: suppress", "config.controls.sca.nonShippingPaths: suppress"},
				counted:  "the 6 under secrets stay counted, since a credential is live wherever it is committed, if it is real: exclude each with a reason",
			}},
		{"one under a control without the setting", summary{gateFailing: 2, gateFailingNonShipping: 2, gateFailingControls: map[string]int{"sast": 1, "licenses": 1}},
			gateFailureAccount{
				says:     "both findings that fail the gate are in docs, examples or tests",
				hint:     "exclude each with a reason in config.exclude, or suppress the one under sast with:",
				settings: []string{"config.controls.sast.nonShippingPaths: suppress"},
				counted:  "the one under licenses stays counted, since licenses takes no nonShippingPaths setting: exclude it with a reason",
			}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := nonShippingFailure(tc.s)
			if got.says != tc.want.says || got.hint != tc.want.hint || got.counted != tc.want.counted || !slices.Equal(got.settings, tc.want.settings) {
				t.Errorf("got\n  %q\n  %q\n  %q\n  %q\nwant\n  %q\n  %q\n  %q\n  %q",
					got.says, got.hint, got.settings, got.counted, tc.want.says, tc.want.hint, tc.want.settings, tc.want.counted)
			}
		})
	}
}

// A run failing on test findings under sast and on credentials in docs under secrets offers the sast
// setting for the sast ones alone and names the secrets ones apart, in the closer a reader sees.
func TestTheCloserNamesSecretsTheSettingDoesNotClear(t *testing.T) {
	d := testFailedData("sast", true)
	d.Run.Controls["secrets"] = plugin.ControlResult{Report: sarif.Report{Results: []sarif.Result{{
		Tool: "gitleaks", RuleID: "aws-access-token", Level: sarif.LevelError, Message: "AWS access token",
		Control: "secrets", Component: "api", Repository: "https://example.test/api.git", Priority: "P1",
		Location: sarif.Location{URI: "docs/deploy.rst", StartLine: 1}, NonShipping: "docs",
	}}}}
	d.Verdict.Controls = append(d.Verdict.Controls, norn.ControlOutcome{Control: "secrets", Verdict: norn.Fail})
	var buf bytes.Buffer
	if err := (consoleReporter{}).Render(&buf, d); err != nil {
		t.Fatal(err)
	}
	out := buf.String()
	t.Logf("rendered:\n%s", out)
	for _, line := range []string{
		"all 3 findings that fail the gate are in docs, examples or tests\n",
		"exclude each with a reason in config.exclude, or suppress the 2 under sast with:\n    config.controls.sast.nonShippingPaths: suppress\n",
		"the one under secrets stays counted, since a credential is live wherever it is committed, if it is real: exclude it with a reason\n",
	} {
		if !strings.Contains(out, line) {
			t.Errorf("console lacks %q", line)
		}
	}
}
