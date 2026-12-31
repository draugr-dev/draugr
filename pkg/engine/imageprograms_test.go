package engine

import (
	"context"
	"reflect"
	"testing"

	"github.com/draugr-dev/draugr/pkg/cache"
	"github.com/draugr-dev/draugr/pkg/plugin"
	"github.com/draugr-dev/draugr/pkg/saga"
	"github.com/draugr-dev/draugr/pkg/sarif"
)

// fakePrograms gives every finding one verdict, and counts how often it is asked.
type fakePrograms struct {
	verdict *sarif.Reachability
	unread  string
	version string
	asked   []string
	given   []sarif.Binary
}

func (*fakePrograms) Analyzer() string                 { return "govulncheck" }
func (f *fakePrograms) Version(context.Context) string { return f.version }
func (f *fakePrograms) Verdicts(_ context.Context, image sarif.ImageContents, findings []sarif.Result) ([]*sarif.Reachability, string) {
	f.asked = append(f.asked, image.Image)
	f.given = image.Binaries
	out := make([]*sarif.Reachability, len(findings))
	for i := range out {
		out[i] = f.verdict
	}
	return out, f.unread
}

// twoComponentsOneImage is the images control's result for one image two components declare, with a
// Go finding and one of another kind in each.
func twoComponentsOneImage() map[string]plugin.ControlResult {
	goPkg := &sarif.Package{Name: "stdlib", PURL: "pkg:golang/stdlib@v1.24.6"}
	rep := sarif.Report{}
	for _, c := range []string{"api", "web"} {
		rep.Images = append(rep.Images, sarif.ImageContents{Image: "app:1", Component: c,
			Binaries: []sarif.Binary{{Path: "bin/a", Layer: "sha256:one"}}})
		rep.Results = append(rep.Results,
			sarif.Result{RuleID: "CVE-1", Component: c, Image: "app:1", Level: sarif.LevelError, Package: goPkg},
			sarif.Result{RuleID: "CVE-2", Component: c, Image: "app:1", Package: &sarif.Package{PURL: "pkg:deb/openssl@3"}})
	}
	return map[string]plugin.ControlResult{"images": {Report: rep}}
}

func withAnalyzer(names ...string) saga.Model {
	return saga.Model{Config: saga.Config{Reachability: &saga.ReachabilityConfig{Analyzers: names}}}
}

// rankByReachability ranks as the real prioritizer does where reachability is all that moves it.
func rankByReachability(_ string, _ saga.Exposure, _ saga.Criticality, r sarif.Result) Priority {
	at := r.Reachability.RankAt(sarif.SeverityHigh)
	p := Priority{Band: "P-" + string(at)}
	if at != sarif.SeverityHigh {
		p.RankedAs = at
	}
	return p
}

func TestImageProgramsMoveTheGoFindingsOfEveryComponent(t *testing.T) {
	programs := &fakePrograms{version: "govulncheck@v1.6.0", verdict: &sarif.Reachability{State: sarif.ReachabilityUnreachable,
		Analyzer: "govulncheck", Method: sarif.MethodProgramSymbols, Programs: []string{"bin/a"}}}
	e := New(NewRegistry(), WithImagePrograms(programs), WithPrioritization(rankByReachability))
	controls := twoComponentsOneImage()
	ran, unread := e.applyImagePrograms(t.Context(), controls, withAnalyzer("govulncheck"))
	if !ran || len(unread) != 0 || len(programs.asked) != 1 {
		t.Fatalf("ran %v, unread %v, asked %v; want the image read once", ran, unread, programs.asked)
	}
	rs := controls["images"].Report.Results
	for _, i := range []int{0, 2} {
		if r := rs[i]; r.Reachability == nil || r.Reachability.RankedAs != sarif.SeverityMedium || r.Priority != "P-medium" {
			t.Errorf("%s's finding = %+v at %s, want it lowered to medium", r.Component, r.Reachability, r.Priority)
		}
	}
	if rs[0].Reachability == rs[2].Reachability {
		t.Error("two findings share one verdict, so ranking one would rewrite the other")
	}
	if rs[1].Reachability != nil {
		t.Error("a finding about no Go package carries a verdict")
	}
	if p := controls["images"].Report.Provenance; len(p) != 1 || p[0].Tool != "govulncheck" || p[0].Version != "govulncheck@v1.6.0" {
		t.Errorf("provenance = %+v, want the analyzer's version once", p)
	}
	s := recountReachability(controls, ReachabilitySummary{}.with("govulncheck"))
	if s.Unreachable != 2 || len(s.Analyzers) != 1 || s.Analyzers[0].Analyzer != "govulncheck" {
		t.Errorf("summary = %+v, want 2 unreachable by govulncheck", s)
	}
}

func TestImageProgramsRunOnlyWhereTheDescriptorNamesTheAnalyzer(t *testing.T) {
	programs := &fakePrograms{}
	e := New(NewRegistry(), WithImagePrograms(programs))
	for name, m := range map[string]saga.Model{"no reachability": {}, "another analyzer": withAnalyzer("other")} {
		if ran, _ := e.applyImagePrograms(t.Context(), twoComponentsOneImage(), m); ran || len(programs.asked) != 0 {
			t.Errorf("%s: ran", name)
		}
	}
	none := map[string]plugin.ControlResult{"images": {Report: sarif.Report{Images: []sarif.ImageContents{{Image: "app:1"}}}}}
	if ran, _ := e.applyImagePrograms(t.Context(), none, withAnalyzer("govulncheck")); ran {
		t.Error("ran over an image that holds no program")
	}
}

func TestAnImageWhoseProgramsWereNotReadIsNamedForEachComponent(t *testing.T) {
	e := New(NewRegistry(), WithImagePrograms(&fakePrograms{version: "govulncheck@v1.6.0", unread: "the registry answered 401"}))
	controls := twoComponentsOneImage()
	_, unread := e.applyImagePrograms(t.Context(), controls, withAnalyzer("govulncheck"))
	if p := controls["images"].Report.Provenance; len(p) != 0 {
		t.Errorf("provenance = %+v for an image the analyzer never read", p)
	}
	if len(unread) != 2 || unread[0].Component != "api" || unread[1].Component != "web" || unread[0].Path != "app:1" ||
		unread[0].Unread != "Go programs not checked: the registry answered 401" {
		t.Errorf("unread = %+v", unread)
	}
}

// A second scan of one image downloads nothing, unless something the verdict depends on changed or
// the first reading was incomplete.
func TestAReadingOfAnImagesProgramsIsKept(t *testing.T) {
	verdict := &sarif.Reachability{State: sarif.ReachabilityUnreachable, Programs: []string{"bin/a"}}
	run := func(c cache.Cache, p *fakePrograms) *sarif.Reachability {
		controls := twoComponentsOneImage()
		New(NewRegistry(), WithCache(c), WithImagePrograms(p)).applyImagePrograms(t.Context(), controls, withAnalyzer("govulncheck"))
		return controls["images"].Report.Results[0].Reachability
	}
	for name, c := range map[string]struct {
		first, second fakePrograms
		reused        bool
	}{
		"same data":            {fakePrograms{version: "1", verdict: verdict}, fakePrograms{version: "1"}, true},
		"a newer database":     {fakePrograms{version: "1", verdict: verdict}, fakePrograms{version: "2"}, false},
		"no version to key on": {fakePrograms{verdict: verdict}, fakePrograms{}, false},
		"read in part":         {fakePrograms{version: "1", verdict: verdict, unread: "timed out"}, fakePrograms{version: "1"}, false},
	} {
		t.Run(name, func(t *testing.T) {
			kept := cache.NewMemory()
			run(kept, &c.first)
			got := run(kept, &c.second)
			if reused := len(c.second.asked) == 0; reused != c.reused {
				t.Errorf("reused = %v, want %v", reused, c.reused)
			}
			if c.reused && (got == nil || got.State != sarif.ReachabilityUnreachable) {
				t.Errorf("the kept verdict = %+v", got)
			}
		})
	}
	w := &imageWork{contents: sarif.ImageContents{Binaries: []sarif.Binary{{Path: "bin/a"}}}}
	if key := programsKey("b", "1", w); key != "" {
		t.Error("a program with no layer digest has a key, so another image's reading could answer for it")
	}
}

// Each scanner names programs the other leaves out, and a finding read against only some of the
// programs holding its package would be lowered by the ones that were read.
func TestAFindingIsReadAgainstTheProgramsOfEveryScanner(t *testing.T) {
	const stdlib = "pkg:golang/stdlib@v1.24.6"
	goPkg := &sarif.Package{Name: "stdlib", PURL: stdlib}
	finding := func(scanner string) sarif.Result {
		return sarif.Result{RuleID: "CVE-1", Image: "app:1", Scanner: scanner, Level: sarif.LevelError, Package: goPkg}
	}
	controls := map[string]plugin.ControlResult{"images": {Report: sarif.Report{
		Images: []sarif.ImageContents{
			{Image: "app:1", Scanner: "trivy", Binaries: []sarif.Binary{{Path: "bin/a", Layer: "sha256:one", Packages: []string{stdlib}}}},
			{Image: "app:1", Scanner: "grype", Matched: true, Binaries: []sarif.Binary{
				{Path: "bin/a", Layer: "sha256:one", Root: "pkg:golang/example.com/a", Packages: []string{stdlib, "pkg:golang/x@v1"}},
				{Path: "bin/packaged", Layer: "sha256:one", Packages: []string{stdlib}}}},
		},
		Results: []sarif.Result{finding("trivy"), finding("grype"), finding("other")},
	}}}
	programs := &fakePrograms{verdict: &sarif.Reachability{State: sarif.ReachabilityUnreachable, Analyzer: "govulncheck"}}
	New(NewRegistry(), WithImagePrograms(programs), WithPrioritization(rankByReachability)).
		applyImagePrograms(t.Context(), controls, withAnalyzer("govulncheck"))
	want := []sarif.Binary{
		{Path: "bin/a", Layer: "sha256:one", Root: "pkg:golang/example.com/a", Packages: []string{stdlib, "pkg:golang/x@v1"}},
		{Path: "bin/packaged", Layer: "sha256:one", Packages: []string{stdlib}},
	}
	if len(programs.asked) != 1 || !reflect.DeepEqual(programs.given, want) {
		t.Errorf("asked %v of %+v, want one reading of %+v", programs.asked, programs.given, want)
	}
	rs := controls["images"].Report.Results
	if rs[0].Reachability == nil || rs[1].Reachability == nil {
		t.Error("a scanner that names its programs got no verdict")
	}
	if rs[2].Reachability != nil {
		t.Error("a finding was lowered though its scanner names no program")
	}
}
