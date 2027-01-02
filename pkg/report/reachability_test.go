package report

import (
	"bytes"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/draugr-dev/draugr/pkg/engine"
	"github.com/draugr-dev/draugr/pkg/plugin"
	"github.com/draugr-dev/draugr/pkg/sarif"
)

func blockFor(as ...engine.AnalyzerReachability) ([]string, []string) {
	var total engine.ReachabilitySummary
	total.Analyzers = as
	for _, a := range as {
		total.Reachable += a.Reachable
		total.Unreachable += a.Unreachable
		total.Unknown += a.Unknown
	}
	return reachabilityBlock(Data{Run: engine.Result{Reachability: total}})
}

func TestReachabilityBlockKeepsAnalyzersApart(t *testing.T) {
	// Two analyzers cover different ecosystems and reach their answers by different methods.
	// Summed into one figure they would read as a single verdict of uniform strength.
	rows, _ := blockFor(
		engine.AnalyzerReachability{Analyzer: "dep-scan", Reachable: 1, Unreachable: 12, Unknown: 3},
		engine.AnalyzerReachability{Analyzer: "govulncheck", Reachable: 2, Unreachable: 6},
	)
	if len(rows) != 2 {
		t.Fatalf("got %d rows, want one per analyzer: %v", len(rows), rows)
	}
	if !strings.HasPrefix(rows[0], "dep-scan") || !strings.HasPrefix(rows[1], "govulncheck") {
		t.Errorf("rows not one per analyzer in name order: %v", rows)
	}
	// "unknown" is what the descriptor, the schema and report.json call it, so it is what the
	// terminal calls it too.
	if !strings.Contains(rows[0], "3 unknown") {
		t.Errorf("row = %q, want the unknown count", rows[0])
	}
	if strings.Contains(rows[1], "unknown") {
		t.Errorf("row = %q, should omit the count when there are none", rows[1])
	}
}

func TestReachabilityBlockNamesTheUnknownOnlyWhenThereIsAny(t *testing.T) {
	// A verdict that moved a band is accounted for on the finding it moved, so the block carries
	// no standing sentence about what a verdict does. What it does carry is the one thing the
	// counts cannot say: that some findings were never looked at.
	if _, notes := blockFor(engine.AnalyzerReachability{Analyzer: "govulncheck", Unreachable: 4}); len(notes) != 0 {
		t.Fatalf("notes = %v, want nothing where everything was decided", notes)
	}
	_, notes := blockFor(engine.AnalyzerReachability{Analyzer: "govulncheck", Unreachable: 4, Unknown: 3})
	if len(notes) != 1 || !strings.Contains(notes[0], "no analyzer reached a verdict") {
		t.Fatalf("notes = %v, want the caveat about what was not analyzed", notes)
	}
	// Not "the analyzer". The block prints a row per analyzer because more than one can run, and
	// unknown is the state where none of them reached a verdict, so a sentence naming one answers
	// a narrower question than the reader asked and reads as a complete answer to theirs.
	_, notes = blockFor(
		engine.AnalyzerReachability{Analyzer: "govulncheck", Unreachable: 4, Unknown: 3},
		engine.AnalyzerReachability{Analyzer: "dep-scan", Reachable: 1, Unknown: 2},
	)
	if len(notes) != 1 || strings.Contains(notes[0], "the analyzer") {
		t.Fatalf("notes = %v, want one caveat that names no single analyzer", notes)
	}
}

func TestReachabilityBlockNamesWhatOnlyOneAnalyzerFound(t *testing.T) {
	rows, _ := blockFor(engine.AnalyzerReachability{Analyzer: "govulncheck", Reachable: 2, Contributed: 1})
	if !strings.Contains(rows[0], "1 finding only it reported") {
		t.Errorf("row = %q", rows[0])
	}
}

func TestReachabilityBlockSilentWhenNothingRan(t *testing.T) {
	rows, notes := reachabilityBlock(Data{Run: engine.Result{}})
	if rows != nil || notes != nil {
		t.Errorf("rows=%v notes=%v, want nothing when no analyzer ran", rows, notes)
	}
}

// An analyzer that decided nothing has one thing to say, and it is not a pair of zeros. Printing
// both put a sentence about finding no module beside a count of what was decided.
func TestAnAnalyzerThatDecidedNothingSaysWhyInstead(t *testing.T) {
	d := Data{Run: engine.Result{
		Reachability: engine.ReachabilitySummary{
			Analyzers: []engine.AnalyzerReachability{{Analyzer: "govulncheck"}},
		},
		Controls: map[string]plugin.ControlResult{"sca": {Report: sarif.Report{
			Provenance: []sarif.Provenance{{Tool: "govulncheck", Fields: []sarif.Field{
				{Key: "coverage", Value: "no go.mod found, so nothing here carries a verdict"},
			}}},
		}}},
	}}
	rows, _ := reachabilityBlock(d)
	if len(rows) != 1 || !strings.Contains(rows[0], "no go.mod found") {
		t.Fatalf("rows = %q, want the reason in place of the counts", rows)
	}
	if strings.Contains(rows[0], "0 reachable") {
		t.Errorf("row = %q, a pair of zeros says nothing", rows[0])
	}

	// And where it decided something, the counts stand alone: a reader does not need to hear that
	// some other tree had no module.
	d.Run.Reachability.Analyzers = []engine.AnalyzerReachability{
		{Analyzer: "govulncheck", Reachable: 2, Unreachable: 2},
	}
	rows, _ = reachabilityBlock(d)
	if len(rows) != 1 || rows[0] != "govulncheck  2 reachable, 2 unreachable" {
		t.Errorf("row = %q, want the counts and nothing else", rows)
	}
}

func TestUnreachableCreditNamesWhoLoweredIt(t *testing.T) {
	// The row is marked, so the line under it carries what the mark cannot: which analyzer decided
	// nothing calls this, and the day it decided.
	got := unreachableCredit(&sarif.Reachability{
		State: sarif.ReachabilityUnreachable, Analyzer: "govulncheck",
		RankedAs: sarif.SeverityMedium, AsOf: "2026-08-21",
	})
	if got != "govulncheck, 2026-08-21" {
		t.Errorf("credit = %q", got)
	}
	// An analyzer that reported no date still gets named rather than going unattributed.
	got = unreachableCredit(&sarif.Reachability{
		State: sarif.ReachabilityUnreachable, Analyzer: "govulncheck", RankedAs: sarif.SeverityLow,
	})
	if got != "govulncheck" {
		t.Errorf("credit = %q", got)
	}
	// The build the call graph covered is named beside the analyzer: a verdict of no path holds for
	// the platforms analyzed, and a binary for another may still make the call.
	for _, tc := range []struct {
		platforms []string
		want      string
	}{
		{[]string{"linux/amd64"}, "govulncheck on linux/amd64, 2026-11-22"},
		{[]string{"linux/amd64", "windows/amd64"}, "govulncheck on linux/amd64 and windows/amd64, 2026-11-22"},
		{nil, "govulncheck, 2026-11-22"},
	} {
		got := unreachableCredit(&sarif.Reachability{
			State: sarif.ReachabilityUnreachable, Analyzer: "govulncheck", RankedAs: sarif.SeverityMedium,
			AsOf: "2026-11-22", Build: &sarif.AnalyzedBuild{Platforms: tc.platforms},
		})
		if got != tc.want {
			t.Errorf("credit over %v = %q, want %q", tc.platforms, got, tc.want)
		}
	}
	// Nothing to credit, rather than an empty pair of brackets.
	if got := unreachableCredit(&sarif.Reachability{
		State: sarif.ReachabilityUnreachable, RankedAs: sarif.SeverityLow,
	}); got != "" {
		t.Errorf("credit = %q, want nothing where no analyzer is named", got)
	}
	// Already at the lowest band: nothing moved, so there is nothing to account for.
	if got := unreachableCredit(&sarif.Reachability{
		State: sarif.ReachabilityUnreachable, Analyzer: "govulncheck",
	}); got != "" {
		t.Errorf("credit = %q, want empty when the band did not move", got)
	}
	if got := unreachableCredit(nil); got != "" {
		t.Errorf("nil credit = %q", got)
	}
}

// A module the build does not compile is shown with the build that was read, not with a claim that the
// code is safe: a module built only for another platform or under another tag is still shipped by
// somebody. None of the lines an unreachable verdict writes appear for it.
func TestNotBuiltEvidenceNamesTheBuildAModuleIsNotIn(t *testing.T) {
	notBuilt := func(b *sarif.AnalyzedBuild) *sarif.Reachability {
		return &sarif.Reachability{State: sarif.ReachabilityNotBuilt, Analyzer: "govulncheck",
			Method: sarif.MethodNotBuilt, AsOf: "2026-11-16", Build: b}
	}
	for _, c := range []struct {
		build *sarif.AnalyzedBuild
		want  string
	}{
		{&sarif.AnalyzedBuild{Platforms: []string{"linux/amd64"}},
			"not in the linux/amd64 build analyzed, no extra build tags (govulncheck, 2026-11-16)"},
		{&sarif.AnalyzedBuild{Platforms: []string{"linux/amd64", "windows/amd64"}, Tags: []string{"dev"}},
			"in none of the linux/amd64 and windows/amd64 builds analyzed, build tag dev (govulncheck, 2026-11-16)"},
		{&sarif.AnalyzedBuild{Platforms: []string{"darwin/arm64"}, Tags: []string{"dev", "noassets"}},
			"not in the darwin/arm64 build analyzed, build tags dev and noassets (govulncheck, 2026-11-16)"},
		{nil, "not in the build analyzed (govulncheck, 2026-11-16)"},
	} {
		if got := notBuiltEvidence(notBuilt(c.build)); got != c.want {
			t.Errorf("evidence = %q, want %q", got, c.want)
		}
	}
	r := notBuilt(&sarif.AnalyzedBuild{Platforms: []string{"linux/amd64"}})
	if got := notBuiltWord(r); got != "not built" {
		t.Errorf("word = %q, want not built", got)
	}
	if got := unreachableCredit(r) + unreachableStanding(r) + reachabilityPath(r); got != "" {
		t.Errorf("unreachable lines = %q, want none", got)
	}
	if loweredAsUnreachable(finding{reachability: r}) || movedBy(finding{reachability: r}) != nil {
		t.Error("a not-built finding carries a mark, want none")
	}
	// Another state carries neither line.
	call := &sarif.Reachability{State: sarif.ReachabilityUnreachable, Analyzer: "govulncheck",
		Method: sarif.MethodCallGraph, RankedAs: sarif.SeverityLow}
	if got := notBuiltWord(call) + notBuiltEvidence(call) + notBuiltWord(nil); got != "" {
		t.Errorf("call graph = %q, want no not-built line", got)
	}
}

// The console's block keeps a not-built finding at its band and severity, says "not built" where a
// mark would stand, with no arrow, and names the build on the line under it.
func TestTheConsoleShowsNotBuiltBesideAnUnmovedFinding(t *testing.T) {
	var out bytes.Buffer
	if err := (consoleReporter{}).Render(&out, marksData()); err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(out.String(), "\n")
	at := slices.IndexFunc(lines, func(l string) bool { return strings.Contains(l, "CVE-2099-0004") })
	if at < 0 || at+3 >= len(lines) {
		t.Fatalf("no block for the not-built finding:\n%s", out.String())
	}
	if f := strings.Fields(lines[at]); len(f) < 2 || f[0] != "P1" || f[1] != "high" {
		t.Errorf("row = %q, want P1 high, unmoved", lines[at])
	}
	block := strings.Join(lines[at:at+4], "\n")
	facts, where := strings.TrimSpace(lines[at+2]), strings.TrimSpace(lines[at+3])
	if !strings.HasPrefix(facts, "not built · ") {
		t.Errorf("facts line = %q, want it to open with not built", facts)
	}
	if want := "not in the linux/amd64 build analyzed, no extra build tags (govulncheck, 2026-11-16)"; !strings.Contains(where, want) {
		t.Errorf("line under = %q, want %q", where, want)
	}
	if strings.Contains(block, "↓") || strings.Contains(block, "unreachable") {
		t.Errorf("block presents the finding as lowered:\n%s", block)
	}
}

func TestUnreachableStandingSaysTheVerdictEarnedNothing(t *testing.T) {
	// A row with no mark and no line reads as a finding nothing was said about. The verdict is a
	// lead the reader can follow by hand, and it is only theirs to follow if they are told it
	// exists.
	got := unreachableStanding(&sarif.Reachability{
		State: sarif.ReachabilityUnreachable, Analyzer: "dep-scan",
		Method: sarif.MethodFrameworkHeuristic, AsOf: "2026-08-21",
	})
	want := "unreachable · framework-heuristic · band unchanged (dep-scan, 2026-08-21)"
	if got != want {
		t.Errorf("standing = %q, want %q", got, want)
	}
	// An analyzer that will not say how it decided has not earned a band, and the line says which
	// of the two reasons applies rather than leaving the reader to guess.
	got = unreachableStanding(&sarif.Reachability{
		State: sarif.ReachabilityUnreachable, Analyzer: "dep-scan",
	})
	if got != "unreachable · method not stated · band unchanged (dep-scan)" {
		t.Errorf("standing = %q", got)
	}
	// Neither the analyzer nor the method: "not stated" would dangle with no subject, so the line
	// names both absences rather than one.
	got = unreachableStanding(&sarif.Reachability{State: sarif.ReachabilityUnreachable})
	if got != "unreachable · no analyzer or method named · band unchanged" {
		t.Errorf("standing = %q", got)
	}
	// The band moved, so the mark and the credit carry it and this line would say it twice.
	if got := unreachableStanding(&sarif.Reachability{
		State: sarif.ReachabilityUnreachable, Analyzer: "govulncheck",
		Method: sarif.MethodCallGraph, RankedAs: sarif.SeverityMedium,
	}); got != "" {
		t.Errorf("standing = %q, want nothing where the band moved", got)
	}
	// Already at the lowest band. Nothing moved because there was nowhere to move it, and the
	// analyzer was believed, so there is nothing for the reader to follow up.
	if got := unreachableStanding(&sarif.Reachability{
		State: sarif.ReachabilityUnreachable, Analyzer: "govulncheck", Method: sarif.MethodCallGraph,
	}); got != "" {
		t.Errorf("standing = %q, want nothing where the method was believed", got)
	}
	for _, r := range []*sarif.Reachability{
		nil,
		{State: sarif.ReachabilityReachable, Analyzer: "dep-scan", Method: sarif.MethodImportCheck},
		{State: sarif.ReachabilityUnknown, Analyzer: "dep-scan", Method: sarif.MethodImportCheck},
	} {
		if got := unreachableStanding(r); got != "" {
			t.Errorf("standing = %q for %+v", got, r)
		}
	}
}

func TestTheDocumentedStandingLineIsTheOneWeWrite(t *testing.T) {
	// No analyzer in the tree reports a weak method yet, so the line in the documentation is a
	// shape nobody can produce by running the tool. Pinning it to the function is what makes it
	// a quote rather than an invention, and what fails the day the format moves.
	const doc = "../../docs/concepts/prioritization.md"
	body, err := os.ReadFile(doc)
	if err != nil {
		t.Fatal(err)
	}
	line := unreachableStanding(&sarif.Reachability{
		State: sarif.ReachabilityUnreachable, Analyzer: "dep-scan",
		Method: sarif.MethodFrameworkHeuristic, AsOf: "2026-08-21",
	})
	if !strings.Contains(string(body), line) {
		t.Errorf("%s does not quote %q; the documented line and the written one have parted", doc, line)
	}
}

func TestReachabilityPathCarriesTheShortestRoute(t *testing.T) {
	got := reachabilityPath(&sarif.Reachability{
		State: sarif.ReachabilityReachable, Analyzer: "govulncheck", AsOf: "2026-08-21",
		Paths: []sarif.CallPath{
			{Frames: []sarif.CallFrame{{Function: "a"}, {Function: "b"}, {Function: "c"}}},
			{Frames: []sarif.CallFrame{{Function: "main"}, {Function: "ParseAcceptLanguage"}}},
		},
	})
	if !strings.Contains(got, "main → ParseAcceptLanguage") {
		t.Errorf("note %q does not carry the shortest call path", got)
	}
	// A reachable verdict whose analyzer reported no path still says it is reachable, which is
	// the part that changes what a reader does.
	got = reachabilityPath(&sarif.Reachability{State: sarif.ReachabilityReachable, Analyzer: "dep-scan"})
	if !strings.Contains(got, "reachable") || strings.Contains(got, ":") {
		t.Errorf("note = %q, want a bare reachable marker", got)
	}
	// Nothing to say about the other two verdicts: one is marked on the row, the other is silence.
	if got := reachabilityPath(&sarif.Reachability{
		State: sarif.ReachabilityUnreachable, RankedAs: sarif.SeverityLow,
	}); got != "" {
		t.Errorf("unreachable path = %q", got)
	}
	if got := reachabilityPath(&sarif.Reachability{State: sarif.ReachabilityUnknown}); got != "" {
		t.Errorf("unknown path = %q", got)
	}
	if got := reachabilityPath(nil); got != "" {
		t.Errorf("nil path = %q", got)
	}
}

func TestAnUndecidedFindingSaysWhyWhereTheAnalyzerDid(t *testing.T) {
	r := &sarif.Reachability{State: sarif.ReachabilityUnknown, Analyzer: "govulncheck", AsOf: "2026-12-29", Reason: "module used, the advisory names no function"}
	if got, want := undecidedReason(r), "module used, the advisory names no function (govulncheck, 2026-12-29)"; got != want {
		t.Errorf("undecidedReason = %q, want %q", got, want)
	}
	if got := reachabilityPath(r); got != "" {
		t.Errorf("reachabilityPath = %q, want nothing", got)
	}
	for _, silent := range []*sarif.Reachability{nil, {State: sarif.ReachabilityUnknown}, {State: sarif.ReachabilityReachable, Reason: "x"}} {
		if got := undecidedReason(silent); got != "" {
			t.Errorf("undecidedReason(%+v) = %q, want nothing", silent, got)
		}
	}
}

// A finding on an image names no program, so the verdict read from its programs does.
func TestAVerdictReadFromProgramsNamesThem(t *testing.T) {
	r := &sarif.Reachability{State: sarif.ReachabilityUnreachable, Analyzer: "govulncheck", AsOf: "2026-12-29",
		Method: sarif.MethodProgramSymbols, RankedAs: sarif.SeverityMedium, Programs: []string{"usr/local/bin/gosu"}}
	if got, want := unreachableCredit(r), "no vulnerable function in usr/local/bin/gosu (govulncheck, 2026-12-29)"; got != want {
		t.Errorf("credit = %q, want %q", got, want)
	}
	r.Programs = []string{"bin/a", "bin/b", "bin/c"}
	if got, want := unreachableCredit(r), "no vulnerable function in bin/a and 2 other programs (govulncheck, 2026-12-29)"; got != want {
		t.Errorf("credit = %q, want %q", got, want)
	}
}

// An analyzer that failed somewhere says where and why beside whatever else it has to say, so a
// reader of this block alone knows what to fix.
func TestAnAnalyzerThatFailedSaysWhereAndWhy(t *testing.T) {
	fail := func(component, target string) engine.FailedScan {
		return engine.FailedScan{Scanner: "govulncheck", Control: "sca", Component: component, Target: target,
			Detail: "run govulncheck: govulncheck needs Go, and no go is on PATH"}
	}
	d := Data{Run: engine.Result{
		Reachability: engine.ReachabilitySummary{Analyzers: []engine.AnalyzerReachability{{Analyzer: "govulncheck"}}},
		FailedScans:  []engine.FailedScan{fail("api", "go"), fail("api", "go2"), {Scanner: "trivy-fs", Detail: "other"}},
	}}
	const reason = "govulncheck needs Go, and no go is on PATH"
	rows, _ := reachabilityBlock(d)
	if want := "govulncheck  failed: " + reason; len(rows) != 1 || rows[0] != want {
		t.Errorf("rows = %q, want %q", rows, want)
	}
	d.Components = []ComponentVerdict{{}, {}}
	d.Run.FailedScans = append(d.Run.FailedScans, fail("web", "go3"))
	d.Run.Reachability.Analyzers[0].Reachable = 2
	rows, _ = reachabilityBlock(d)
	if want := "govulncheck  2 reachable, 0 unreachable · failed in api and web: " + reason; len(rows) != 1 || rows[0] != want {
		t.Errorf("rows = %q, want %q", rows, want)
	}
}
