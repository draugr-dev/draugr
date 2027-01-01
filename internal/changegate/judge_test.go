package changegate

import (
	"strings"
	"testing"

	"github.com/draugr-dev/draugr/pkg/engine"
	"github.com/draugr-dev/draugr/pkg/saga"
	"github.com/draugr-dev/draugr/pkg/sarif"
	"github.com/draugr-dev/draugr/pkg/skald"
)

// scanOf is a report of a scan that ran controls on web and found a P1 in each file named.
func scanOf(controls []string, files ...string) sarif.Report {
	r := sarif.Report{Provenance: skald.DeclaredProvenance(engine.Declarations{Components: []engine.ComponentDeclaration{
		{Name: "web", Controls: controls, Repositories: []string{"."}, Scopes: []engine.RepositoryScope{{URL: "."}}}}})}
	for _, f := range files {
		r.Results = append(r.Results, sarif.Result{Tool: "gitleaks", RuleID: "key", Level: sarif.LevelError, Component: "web",
			Control: "secrets", Repository: ".", Priority: "P1", Location: sarif.Location{URI: f}})
	}
	return r
}

// unread is r from a scan that could not run controls.
func unread(r sarif.Report, controls ...string) sarif.Report {
	r.ScanErrors = map[string][]string{}
	for _, c := range controls {
		r.ScanErrors[c] = []string{"not found"}
	}
	return r
}

// leftOut is r from a scan of a checkout that held an uncommitted file.
func leftOut(r sarif.Report) sarif.Report {
	r.Provenance = append(r.Provenance, sarif.Provenance{Tool: "gitleaks", Fields: []sarif.Field{
		{Key: "repository", Value: "."}, {Key: "revision", Value: strings.Repeat("a", 40)}, {Key: "uncommitted", Value: "1"}}})
	return r
}

// Everything that can fail a change, alone and together, with the reason a pipeline log shows.
func TestFailureNamesEveryReason(t *testing.T) {
	both, p1 := []string{"sca", "secrets"}, Options{FailOnPriority: "P1", Typed: true}
	uncommitted := p1
	uncommitted.Gate = &saga.GateConfig{FailOnCaveats: []saga.CaveatKind{saga.CaveatUncommittedFiles}}
	accepting := p1
	accepting.AllowScanErrors = true
	base := scanOf(both, "old.env")
	for name, tc := range map[string]struct {
		head sarif.Report
		opts Options
		want []string // parts of the reason; none for a pass
	}{
		"nothing new":                 {scanOf(both, "old.env"), p1, nil},
		"new, with no gate":           {scanOf(both, "old.env", "new.env"), Options{}, nil},
		"new":                         {scanOf(both, "old.env", "new.env"), p1, []string{"differential gate: 1 new finding at or above the threshold"}},
		"new below the minimum":       {scanOf(both, "old.env", "new.env"), Options{FailOn: sarif.SeverityCritical, Typed: true}, nil},
		"a control stopped":           {scanOf([]string{"secrets"}, "old.env"), p1, []string{"differential gate: this change stops sca on web"}},
		"new, and a control stopped":  {scanOf([]string{"secrets"}, "old.env", "new.env"), p1, []string{"1 new finding", "and this change stops sca on web"}},
		"uncommitted files":           {leftOut(scanOf(both, "old.env")), uncommitted, []string{"differential gate: the head scan left out 1 uncommitted file"}},
		"uncommitted files, accepted": {leftOut(scanOf(both, "old.env")), p1, nil},
		"new, and uncommitted files":  {leftOut(scanOf(both, "old.env", "new.env")), uncommitted, []string{"1 new finding", "and the head scan left out"}},
		"a control not run":           {unread(scanOf(both, "old.env"), "sca"), Options{}, []string{"head scan incomplete: sca could not run", "use --allow-scan-errors"}},
		"a control not run, accepted": {unread(scanOf(both, "old.env"), "sca"), accepting, nil},
		"nothing planned":             {unread(scanOf(both, "old.env"), "(planning)"), accepting, []string{"--allow-scan-errors does not apply"}},
		"new, and a control not run":  {unread(scanOf(both, "old.env", "new.env"), "sca"), p1, []string{"1 new finding", "the head scan is also incomplete: sca could not run"}},
	} {
		t.Run(name, func(t *testing.T) {
			r, err := Judge(t.Context(), "base", base, "head", tc.head, tc.opts)
			if err != nil {
				t.Fatal(err)
			}
			got := Failure(r)
			if (got != nil) != (len(tc.want) > 0) {
				t.Fatalf("failure = %v, want %q", got, tc.want)
			}
			for _, part := range tc.want {
				if !strings.Contains(got.Error(), part) {
					t.Errorf("failure = %q, want %q in it", got, part)
				}
			}
		})
	}
}

// With nothing to compare with, every finding is new.
func TestJudgeWithoutABaseCountsEveryFinding(t *testing.T) {
	r := JudgeWithoutBase(scanOf([]string{"secrets"}, "a.env", "b.env"), Options{FailOnPriority: "P1", Typed: true})
	if err := Failure(r); err == nil || !strings.Contains(err.Error(), "2 new findings") {
		t.Errorf("failure = %v, want both findings new", err)
	}
}

// Trusting a change names its descriptor, so the base decides again for any other digest.
func TestTrustLetsOnlyTheNamedDescriptorDecide(t *testing.T) {
	base, head := scanOf([]string{"sca", "secrets"}), scanOf([]string{"secrets"})
	opts := Options{FailOnPriority: "P1", Typed: true}
	held, err := Judge(t.Context(), "base", base, "head", head, opts)
	if err != nil || Failure(held) == nil {
		t.Fatalf("a stopped control passed: %v", err)
	}
	for trust, passes := range map[string]bool{held.Held.Digest: true, strings.Repeat("0", 16): false} {
		opts.Trust = trust
		r, err := Judge(t.Context(), "base", base, "head", head, opts)
		if err != nil || (Failure(r) == nil) != passes {
			t.Errorf("trusting %s: failure %v, %v; want passing %v", trust, Failure(r), err, passes)
		}
	}
}

// Two reports that did not cover the same ground are refused, since what one never looked for would
// read as fixed or new.
func TestReportsOfDifferentGroundAreRefused(t *testing.T) {
	scoped := func(component string) sarif.Report {
		p, _ := skald.ScopeProvenance(engine.Scope{Components: []string{component}})
		return sarif.Report{Provenance: []sarif.Provenance{p}}
	}
	narrowed := func(band string) sarif.Report {
		p, _ := skald.MinPriorityProvenance(band)
		return sarif.Report{Provenance: []sarif.Provenance{p}}
	}
	for name, tc := range map[string]struct {
		base, head sarif.Report
		min        string
		want       string // none for a pair that compares
	}{
		"one scope":                     {base: scoped("api"), head: scoped("api")},
		"a scoped head":                 {base: sarif.Report{}, head: scoped("api"), want: "base covered everything the descriptor declares\n  head was scoped to"},
		"a narrowed base":               {base: narrowed("P2"), head: sarif.Report{}, want: "pass --min-priority P2"},
		"a narrowed base, judged there": {base: narrowed("P2"), head: sarif.Report{}, min: "P2"},
		"a base narrower than the head": {base: narrowed("P1"), head: narrowed("P2"), want: "head was narrowed to P2"},
		"a head narrower than the base": {base: narrowed("P3"), head: narrowed("P1"), want: "base was narrowed to P3"},
		"a narrowed head":               {base: sarif.Report{}, head: narrowed("P2"), want: "base holds every band"},
		"narrowed to the lowest band":   {base: narrowed("P4"), head: narrowed("P4")},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := Judge(t.Context(), "base", tc.base, "head", tc.head, Options{MinPriority: tc.min})
			if (err != nil) != (tc.want != "") || err != nil && !strings.Contains(err.Error(), tc.want) {
				t.Errorf("err = %v, want %q", err, tc.want)
			}
		})
	}
}
