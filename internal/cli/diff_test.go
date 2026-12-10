package cli

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/draugr-dev/draugr/pkg/engine"
	"github.com/draugr-dev/draugr/pkg/publish"
	"github.com/draugr-dev/draugr/pkg/saga"
	"github.com/draugr-dev/draugr/pkg/sarif"
	"github.com/draugr-dev/draugr/pkg/skald"
)

// A minimal Draugr SARIF report with one result.
func sarifDoc(ruleID, level, uri, priority string) string {
	return `{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"Draugr","rules":[]}},"results":[
{"ruleId":"` + ruleID + `","level":"` + level + `","message":{"text":"` + ruleID + ` msg"},
"locations":[{"physicalLocation":{"artifactLocation":{"uri":"` + uri + `"}}}],
"properties":{"tool":"trivy","priority":"` + priority + `"}}]}]}`
}

func writeFile(t *testing.T, name, content string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestRunDiffReportsDelta(t *testing.T) {
	base := writeFile(t, "base.sarif", sarifDoc("CVE-1", "warning", "img", "P3"))
	head := writeFile(t, "head.sarif", sarifDoc("CVE-2", "error", "img", "P1"))
	var out bytes.Buffer
	if err := runDiff(context.Background(), base, head, diffOptions{format: "console"}, &out); err != nil {
		t.Fatalf("runDiff: %v", err)
	}
	s := out.String()
	if !strings.Contains(s, "1 new") || !strings.Contains(s, "CVE-2") || !strings.Contains(s, "CVE-1") {
		t.Errorf("diff output missing expected content:\n%s", s)
	}
}

func TestRunDiffGateTrips(t *testing.T) {
	base := writeFile(t, "base.sarif", sarifDoc("CVE-1", "warning", "img", "P3"))
	head := writeFile(t, "head.sarif", sarifDoc("CVE-2", "error", "img", "P1"))
	var out bytes.Buffer
	err := runDiff(context.Background(), base, head, diffOptions{format: "console", failOnNewPriority: "P2"}, &out)
	if err == nil {
		t.Error("expected the differential gate to trip on a new P1")
	}
}

func TestRunDiffGatePasses(t *testing.T) {
	// Head only fixes a finding, no new ones, so no gate can trip.
	base := writeFile(t, "base.sarif", sarifDoc("CVE-1", "error", "img", "P1"))
	head := writeFile(t, "head.sarif", `{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"Draugr"}},"results":[]}]}`)
	var out bytes.Buffer
	if err := runDiff(context.Background(), base, head, diffOptions{failOnNew: "error"}, &out); err != nil {
		t.Errorf("gate should pass when there are no new findings: %v", err)
	}
	if !strings.Contains(out.String(), "1 fixed") {
		t.Errorf("expected a fixed finding, got:\n%s", out.String())
	}
}

// A finding already there that the head ranks P1 is reported reranked, in every format, and the gate
// on new findings passes it: nothing was introduced, as with a moved finding.
func TestARaisedFindingIsReportedAndPassesTheGate(t *testing.T) {
	base := writeFile(t, "base.sarif", sarifDoc("CVE-1", "warning", "img", "P4"))
	head := writeFile(t, "head.sarif", sarifDoc("CVE-1", "warning", "img", "P1"))
	for format, want := range map[string]string{
		"console":  "RERANKED  1 · 1 raised",
		"markdown": "### Reranked · 1 · 1 raised",
		"json":     `"fromPriority": "P4"`,
	} {
		var out bytes.Buffer
		if err := runDiff(context.Background(), base, head, diffOptions{format: format, failOnNew: "P1"}, &out); err != nil {
			t.Errorf("%s: a reranked finding tripped the gate on new findings: %v", format, err)
		}
		if !strings.Contains(out.String(), want) || strings.Contains(out.String(), "Nothing changed") {
			t.Errorf("%s: want %q and no claim that nothing changed:\n%s", format, want, out.String())
		}
	}
}

func TestRunDiffMissingFile(t *testing.T) {
	head := writeFile(t, "head.sarif", sarifDoc("CVE-2", "error", "img", "P1"))
	err := runDiff(context.Background(), filepath.Join(t.TempDir(), "nope.sarif"), head, diffOptions{}, &bytes.Buffer{})
	if err == nil {
		t.Error("expected an error for a missing base report")
	}
}

// report.json is JSON but not SARIF. Read as SARIF it holds no findings, and two of them diff to
// "nothing changed" whatever the scans found, so the diff has to refuse them and name results.sarif.
func TestRunDiffRefusesAReportSummary(t *testing.T) {
	summary := `{"draugr": {"version": "dev"}, "project": "shop", "verdict": "fail"}`
	base := writeFile(t, "report.json", summary)
	head := writeFile(t, "report.json", summary)
	var out bytes.Buffer
	err := runDiff(context.Background(), base, head, diffOptions{format: "console"}, &out)
	if err == nil {
		t.Fatalf("diffing two report.json files succeeded:\n%s", out.String())
	}
	if !errors.Is(err, sarif.ErrNotSARIF) || !strings.Contains(err.Error(), "results.sarif") ||
		!strings.Contains(err.Error(), base) {
		t.Errorf("the error should name the file and point at results.sarif, got %v", err)
	}
	if out.Len() != 0 {
		t.Errorf("a refused diff still printed:\n%s", out.String())
	}
}

func TestRunDiffPublishNoopOutsideCI(t *testing.T) {
	// --publish outside a PR context no-ops (the publisher skips), so the command still succeeds.
	t.Setenv("GITHUB_ACTIONS", "")
	t.Setenv("GITHUB_REF", "")
	base := writeFile(t, "base.sarif", sarifDoc("CVE-1", "warning", "img", "P3"))
	head := writeFile(t, "head.sarif", sarifDoc("CVE-2", "error", "img", "P1"))
	if err := runDiff(context.Background(), base, head, diffOptions{format: "console", publish: true}, &bytes.Buffer{}); err != nil {
		t.Fatalf("--publish should no-op outside CI, got %v", err)
	}
}

func TestRunDiffBadFormat(t *testing.T) {
	base := writeFile(t, "base.sarif", sarifDoc("CVE-1", "warning", "img", "P3"))
	head := writeFile(t, "head.sarif", sarifDoc("CVE-2", "error", "img", "P1"))
	if err := runDiff(context.Background(), base, head, diffOptions{format: "bogus"}, &bytes.Buffer{}); err == nil {
		t.Error("expected an error for an unknown format")
	}
}

func TestDiffPublisherFollowsTheCIItIsRunningOn(t *testing.T) {
	// Every comment publisher no-ops when it cannot see its own CI system, so naming the wrong one
	// costs nothing visible: the run stays green and no comment appears. --publish either posts or
	// says why it did not, which means the choice has to follow the agent rather than a default.
	cases := []struct{ name, tfBuild, gitlabCI, want string }{
		{"azure", "True", "", "azure-pr-comment"},
		{"gitlab", "", "true", "gitlab-mr-comment"},
		{"github and anywhere else", "", "", "github-pr-comment"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("TF_BUILD", tc.tfBuild)
			t.Setenv("GITLAB_CI", tc.gitlabCI)
			if got := diffPublisherKind(); got != tc.want {
				t.Errorf("diffPublisherKind() = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestDiffUsesItsOwnStickyComment(t *testing.T) {
	// A pipeline can reasonably run both: the Saga's PR-comment publisher for the state of the
	// branch, and `diff --publish` for what this pull request changed. They are two questions and
	// want two comments. Sharing the default marker made whichever ran second silently overwrite
	// the first, leaving no trace that the other had ever posted.
	if publish.DiffMarker == "" {
		t.Fatal("the diff publisher has no marker, so every run would post a new comment")
	}
	if publish.DiffMarker == publish.ReportMarker {
		t.Errorf("diff and report share the marker %q, so one overwrites the other",
			publish.DiffMarker)
	}
}

// A band outside P1-P4 ranks 0 and narrows nothing, so the full list would read as the narrowed
// one. Refused before either report is read, in the words `scan --min-priority` uses.
func TestDiffRefusesAMinPriorityOutsideTheBands(t *testing.T) {
	for _, band := range []string{"P9", "P0", "high", "urgent"} {
		err := runDiff(context.Background(), "missing-base.sarif", "missing-head.sarif",
			diffOptions{format: "console", minPriority: band}, &bytes.Buffer{})
		want := `--min-priority: "` + band + `" is not a priority band (P1, P2, P3, P4)`
		if err == nil || err.Error() != want {
			t.Errorf("--min-priority %s: err = %v, want %q", band, err, want)
		}
	}
}

// A lowercase band is the band, and narrows the list as the uppercase one does.
func TestDiffMinPriorityNarrowsInEitherCase(t *testing.T) {
	head := writeFile(t, "head.sarif", sarifDoc("CVE-2", "warning", "img", "P3"))
	for _, band := range []string{"P2", "p2"} {
		var out bytes.Buffer
		if err := runDiff(context.Background(), "", head,
			diffOptions{format: "console", minPriority: band}, &out); err != nil {
			t.Fatalf("--min-priority %s: %v", band, err)
		}
		if strings.Contains(out.String(), "CVE-2") {
			t.Errorf("--min-priority %s kept a new P3:\n%s", band, out.String())
		}
	}
}

func TestDiffRejectsAThresholdItCannotRank(t *testing.T) {
	// An unrecognized threshold ranks 0, and every new finding is at least that. So accepting one
	// would quietly turn the gate into "fail on anything new" while reading like a narrowing. It has
	// to be refused rather than defaulted.
	cmd := newRootCommand()
	var out bytes.Buffer
	cmd.SetOut(&out)
	cmd.SetErr(&out)
	cmd.SetArgs([]string{"diff", "a.sarif", "b.sarif", "--fail-on-new", "urgent"})
	err := cmd.Execute()
	if err == nil {
		t.Fatal("--fail-on-new urgent was accepted, and silently means something else")
	}
	if !strings.Contains(err.Error(), "critical") {
		t.Errorf("the error should name the bands: %v", err)
	}
}

// TestDiffTakesTheBandTheReportPrints: the diff lists findings by severity band, so the gate
// beside it takes the same word. Typing what you can see used to be the one thing that failed.
func TestDiffTakesTheBandTheReportPrints(t *testing.T) {
	cmd := newRootCommand()
	var out bytes.Buffer
	cmd.SetOut(&out)
	cmd.SetErr(&out)
	cmd.SetArgs([]string{"diff", "a.sarif", "b.sarif", "--fail-on-new", "high"})
	err := cmd.Execute()
	// It gets past the flag and fails on the missing report, which is the next thing to go wrong.
	if err != nil && strings.Contains(err.Error(), "--fail-on-new") {
		t.Errorf("a severity band should be accepted: %v", err)
	}
}

// scopedSARIF writes a SARIF report carrying the given scope, and returns its path.
func scopedSARIF(t *testing.T, name string, scope engine.Scope) string {
	t.Helper()
	rep := sarif.Report{Tool: "draugr", Results: []sarif.Result{
		{RuleID: "CVE-1", Level: sarif.LevelError, Message: "x"},
	}}
	if prov, ok := skald.ScopeProvenance(scope); ok {
		rep.Provenance = append(rep.Provenance, prov)
	}
	data, err := rep.MarshalSARIF()
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestDiffRefusesReportsOfDifferentScope(t *testing.T) {
	// Every finding in the base and absent from the head is reported as fixed. That is correct
	// when both looked at the same things, and confidently wrong when one was scoped: the diff
	// announces the unscanned components' findings as resolved, and a gate on new findings
	// passes it.
	full := scopedSARIF(t, "base.sarif", engine.Scope{})
	scoped := scopedSARIF(t, "head.sarif", engine.Scope{Components: []string{"app"}})

	err := runDiff(t.Context(), full, scoped, diffOptions{format: "console"}, &bytes.Buffer{})
	if err == nil {
		t.Fatal("comparing a scoped head against a full base must be refused")
	}
	for _, want := range []string{"do not describe the same scan", "components=app", "reported as fixed"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("the error should contain %q: %v", want, err)
		}
	}
}

func TestDiffComparesReportsOfTheSameScope(t *testing.T) {
	// Two scoped runs of the same scope are comparable. That is the iteration loop the flag exists
	// for, and refusing it would make the flag useless.
	sc := engine.Scope{Components: []string{"app"}, Controls: []string{"sca"}}
	base := scopedSARIF(t, "base.sarif", sc)
	head := scopedSARIF(t, "head.sarif", sc)
	if err := runDiff(t.Context(), base, head, diffOptions{format: "console"}, &bytes.Buffer{}); err != nil {
		t.Errorf("identical scopes are comparable: %v", err)
	}
}

func TestDiffComparesTwoUnscopedReports(t *testing.T) {
	// The ordinary case, which must not have changed.
	base := scopedSARIF(t, "base.sarif", engine.Scope{})
	head := scopedSARIF(t, "head.sarif", engine.Scope{})
	if err := runDiff(t.Context(), base, head, diffOptions{format: "console"}, &bytes.Buffer{}); err != nil {
		t.Errorf("two unscoped reports are comparable: %v", err)
	}
}

// A publisher that cannot deliver must not replace the verdict it was delivering.
//
// The gate is what the run is for. Returning the publish failure instead sends a reader to fix a
// credential while the P1 the change introduced goes unmentioned, and on a merge request that is
// the difference between "your CI is misconfigured" and "this should not merge". `scan` already
// reconciles the two this way.
func TestDiffPublishFailureDoesNotHideTheGate(t *testing.T) {
	// In GitLab CI with a merge request in context and no token, the publisher errors rather than
	// no-opping: --publish was asked for and cannot be honored.
	t.Setenv("GITLAB_CI", "true")
	t.Setenv("TF_BUILD", "")
	t.Setenv("CI_PROJECT_ID", "1234")
	t.Setenv("CI_MERGE_REQUEST_IID", "7")
	t.Setenv("GITLAB_TOKEN", "")

	base := writeFile(t, "base.sarif", `{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"Draugr"}},"results":[]}]}`)
	head := writeFile(t, "head.sarif", sarifDoc("CVE-2", "error", "img", "P1"))

	err := runDiff(context.Background(), base, head,
		diffOptions{format: "console", publish: true, failOnNewPriority: "P1"}, &bytes.Buffer{})
	if err == nil {
		t.Fatal("a new P1 with a broken publisher reported success")
	}
	if !strings.Contains(err.Error(), "differential gate") {
		t.Errorf("the verdict is the outcome and has to be in the error: %v", err)
	}
	if !strings.Contains(err.Error(), "publishing also failed") {
		t.Errorf("the delivery problem still has to be reported: %v", err)
	}
}

func TestDiffPublishFailureStillFailsAPassingGate(t *testing.T) {
	// Nothing new, so the gate passes. But --publish did nothing, and a flag that silently does
	// nothing is the thing this codebase refuses to ship.
	t.Setenv("GITLAB_CI", "true")
	t.Setenv("TF_BUILD", "")
	t.Setenv("CI_PROJECT_ID", "1234")
	t.Setenv("CI_MERGE_REQUEST_IID", "7")
	t.Setenv("GITLAB_TOKEN", "")

	clean := `{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"Draugr"}},"results":[]}]}`
	base := writeFile(t, "base.sarif", clean)
	head := writeFile(t, "head.sarif", clean)

	err := runDiff(context.Background(), base, head,
		diffOptions{format: "console", publish: true}, &bytes.Buffer{})
	if err == nil {
		t.Fatal("--publish could not post and the run reported success")
	}
	if strings.Contains(err.Error(), "differential gate") {
		t.Errorf("no finding tripped the gate, so it should not be named: %v", err)
	}
	// A red check for a forge outage and a red check for a finding this change introduced look
	// identical in a checks list. The message is the only thing that separates them, so it says
	// the gate passed before it says what went wrong.
	if !strings.Contains(err.Error(), "the gate passed") {
		t.Errorf("the error has to say the gate passed, or it reads as a failing scan: %v", err)
	}
	if !strings.Contains(err.Error(), "publishing failed") {
		t.Errorf("the delivery problem is what went wrong and has to be named: %v", err)
	}
}

// TestDiffTakesEitherVocabulary: the differential gate asks the same question as the one `scan`
// applies, about a smaller set, so it is written the same way.
func TestDiffTakesEitherVocabulary(t *testing.T) {
	sev, band, err := resolveDiffGate("high", "", nil)
	if err != nil || sev != "high" || band != "" {
		t.Errorf("severity: got %q %q %v", sev, band, err)
	}
	sev, band, err = resolveDiffGate("P1", "", nil)
	if err != nil || sev != "" || band != "P1" {
		t.Errorf("band: got %q %q %v", sev, band, err)
	}
	// The older spelling still resolves, so a pipeline that predates the merge keeps working.
	if _, band, err = resolveDiffGate("", "P2", nil); err != nil || band != "P2" {
		t.Errorf("deprecated spelling: got %q %v", band, err)
	}
	// Nothing named decides nothing: unlike `scan`, an absent differential gate is a diff that is
	// reported and gates nothing, which is what the two scans either side of it are for.
	if sev, band, err = resolveDiffGate("", "", nil); err != nil || sev != "" || band != "" {
		t.Errorf("absent: got %q %q %v", sev, band, err)
	}
	if sev, band, err = resolveDiffGate("", "", &saga.GateConfig{FailOn: "P1"}); err != nil || sev != "" || band != "" {
		t.Errorf("failOn is the gate on the whole scan, not on new findings: got %q %q %v", sev, band, err)
	}
	if _, _, err = resolveDiffGate("high", "P1", nil); err == nil {
		t.Error("both spellings together were accepted")
	}
	if _, _, err = resolveDiffGate("urgent", "", nil); err == nil {
		t.Error("a word in neither vocabulary was accepted")
	}
}

// The descriptor's gate.failOnNew applies where no flag names a threshold, in either vocabulary,
// and a flag replaces it for one run, as --fail-on replaces failOn.
func TestTheDescriptorsGateOnNewFindingsYieldsToTheFlag(t *testing.T) {
	gate := &saga.GateConfig{FailOnNew: "p2"}
	if sev, band, err := resolveDiffGate("", "", gate); err != nil || sev != "" || band != "P2" {
		t.Errorf("descriptor band: got %q %q %v", sev, band, err)
	}
	if sev, band, err := resolveDiffGate("", "", &saga.GateConfig{FailOnNew: "high"}); err != nil || sev != "high" || band != "" {
		t.Errorf("descriptor severity: got %q %q %v", sev, band, err)
	}
	if sev, band, err := resolveDiffGate("critical", "", gate); err != nil || sev != "critical" || band != "" {
		t.Errorf("--fail-on-new over the descriptor: got %q %q %v", sev, band, err)
	}
	if sev, band, err := resolveDiffGate("", "P4", gate); err != nil || sev != "" || band != "P4" {
		t.Errorf("--fail-on-new-priority over the descriptor: got %q %q %v", sev, band, err)
	}
}

// The head alone is a diff with no base: every finding in it is new, and the gate applies to them
// as it would to any change. A base path that names nothing is still an error.
func TestDiffWithTheHeadAloneGatesEveryFinding(t *testing.T) {
	// The command reads the configuration, so none of this machine's is in play.
	t.Setenv("HOME", t.TempDir())
	t.Setenv("DRAUGR_CONFIG", "")
	t.Chdir(t.TempDir())
	head := writeFile(t, "head.sarif", sarifDoc("CVE-2", "error", "img", "P1"))
	var out bytes.Buffer
	opts := diffOptions{format: "markdown", failOnNew: "P1"}
	err := runDiff(context.Background(), "", head, opts, &out)
	if err == nil || !strings.Contains(err.Error(), "1 new finding") {
		t.Errorf("err = %v, want the gate tripped on the head's P1", err)
	}
	if !strings.Contains(out.String(), "Base: none") {
		t.Errorf("the comment does not say why everything is new:\n%s", out.String())
	}

	out.Reset()
	cmd := newDiffCommand()
	cmd.SetArgs([]string{head})
	cmd.SetOut(&out)
	if err := cmd.Execute(); err != nil || !strings.Contains(out.String(), "1 new") {
		t.Errorf("err = %v, out:\n%s", err, out.String())
	}
	cmd = newDiffCommand()
	cmd.SetArgs([]string{filepath.Join(t.TempDir(), "gone.sarif"), head})
	cmd.SetOut(&out)
	cmd.SetErr(&out)
	if err := cmd.Execute(); err == nil || !strings.Contains(err.Error(), "base report") {
		t.Errorf("a base path that names nothing: err = %v", err)
	}
	cmd = newDiffCommand()
	cmd.SetArgs([]string{})
	cmd.SetOut(&out)
	cmd.SetErr(&out)
	if err := cmd.Execute(); err == nil {
		t.Error("no reports at all was accepted")
	}
}

// sarifWithScanErrors writes a report whose scan could not run the controls named, as results.sarif
// records them, and returns its path.
func sarifWithScanErrors(t *testing.T, name string, controls ...string) string {
	t.Helper()
	var ns []sarif.Notification
	for _, c := range controls {
		ns = append(ns, sarif.Notification{Kind: sarif.ScanErrorKind, Level: sarif.LevelError,
			Message: c + ": run semgrep: signal: segmentation fault (core dumped)", Controls: []string{c}})
	}
	data, err := sarif.Report{Tool: "draugr", Results: []sarif.Result{
		{RuleID: "CVE-1", Level: sarif.LevelWarning, Message: "x"},
	}}.MarshalSARIFWith(sarif.MarshalOptions{Notifications: ns})
	if err != nil {
		t.Fatal(err)
	}
	return writeFile(t, name, string(data))
}

// A head scan that could not run a control fails the diff, gate or no gate, as it fails the scan:
// the findings it compares say nothing about what that control would have found in the change.
func TestADiffOfAnIncompleteHeadFails(t *testing.T) {
	base := sarifWithScanErrors(t, "base.sarif", "sast")
	head := sarifWithScanErrors(t, "head.sarif", "sast")
	for _, opts := range []diffOptions{{format: "console"}, {format: "console", failOnNew: "P1"}} {
		var out bytes.Buffer
		err := runDiff(t.Context(), base, head, opts, &out)
		if err == nil || !strings.Contains(err.Error(), "head scan incomplete: sast could not run") ||
			!strings.Contains(err.Error(), "--allow-scan-errors") {
			t.Errorf("fail-on-new %q: err = %v, want the head scan named incomplete", opts.failOnNew, err)
		}
	}

	var out bytes.Buffer
	if err := runDiff(t.Context(), base, head, diffOptions{format: "console", allowScanErrors: true}, &out); err != nil {
		t.Errorf("--allow-scan-errors should accept a failed scanner: %v", err)
	}
	if !strings.Contains(out.String(), "--allow-scan-errors accepted") {
		t.Errorf("the acceptance should be said:\n%s", out.String())
	}
}

// --allow-scan-errors accepts a scanner that failed, never a run that planned nothing, as on scan.
func TestAllowScanErrorsDoesNotAcceptAnUnplannedHead(t *testing.T) {
	head := sarifWithScanErrors(t, "head.sarif", "(planning)")
	err := runDiff(t.Context(), "", head, diffOptions{format: "console", allowScanErrors: true}, &bytes.Buffer{})
	if err == nil || !strings.Contains(err.Error(), "does not apply") {
		t.Errorf("err = %v, want the flag refused for a planning failure", err)
	}
}

// Where the gate trips as well, it leads, and the incomplete scan is said after it.
func TestAnIncompleteHeadIsSaidBesideATrippedGate(t *testing.T) {
	base := writeFile(t, "base.sarif", sarifDoc("CVE-9", "warning", "img", "P3"))
	head := sarifWithScanErrors(t, "head.sarif", "sast")
	err := runDiff(t.Context(), base, head, diffOptions{format: "console", failOnNew: "low"}, &bytes.Buffer{})
	if err == nil || !strings.Contains(err.Error(), "the head scan is also incomplete: sast could not run") {
		t.Errorf("err = %v, want the gate and the incomplete head both", err)
	}
}

// A base scan that could not run a control still diffs, and says which control has no base.
func TestAnIncompleteBaseStillDiffs(t *testing.T) {
	base := sarifWithScanErrors(t, "base.sarif", "sast")
	head := sarifWithScanErrors(t, "head.sarif")
	var out bytes.Buffer
	if err := runDiff(t.Context(), base, head, diffOptions{format: "console"}, &out); err != nil {
		t.Fatalf("an incomplete base should not fail the diff: %v", err)
	}
	if !strings.Contains(out.String(), "sast could not run in the base scan") {
		t.Errorf("the control with no base should be named:\n%s", out.String())
	}
}
