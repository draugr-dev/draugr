package engine

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/draugr-dev/draugr/internal/netpolicy"
	"github.com/draugr-dev/draugr/pkg/cache"
	"github.com/draugr-dev/draugr/pkg/plugin"
	"github.com/draugr-dev/draugr/pkg/saga"
	"github.com/draugr-dev/draugr/pkg/sarif"
)

// --- fakes ---

type fakeScanner struct {
	name    string
	version string
	fail    bool
	mu      sync.Mutex
	call    int
}

func (f *fakeScanner) Info() plugin.ScannerInfo {
	return plugin.ScannerInfo{Name: f.name, Version: f.version}
}

func (f *fakeScanner) Scan(_ context.Context, target plugin.Target, _ plugin.Config) (sarif.Report, error) {
	f.mu.Lock()
	f.call++
	f.mu.Unlock()
	if f.fail {
		return sarif.Report{}, errors.New("boom")
	}
	// Vary the finding by target so distinct targets don't dedup away.
	return sarif.Report{Tool: f.name, Results: []sarif.Result{
		{RuleID: "R", Level: sarif.LevelWarning, Location: sarif.Location{URI: target.Identity()}},
	}}, nil
}

func (f *fakeScanner) calls() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.call
}

type fakeController struct {
	name     string
	scope    plugin.Scope
	scanner  string
	planFail bool
	// digest, when set, pins the planned image target. Which is what makes its cache entry
	// content-addressed. Empty plans a tag alone, as most descriptors do.
	digest string
}

func (c fakeController) Info() plugin.ControllerInfo {
	return plugin.ControllerInfo{Name: c.name, Scope: c.scope}
}

func (c fakeController) Plan(_ saga.Model, comp *saga.Component) ([]plugin.ScanJob, error) {
	if c.planFail {
		return nil, errors.New("plan failed")
	}
	var target plugin.Target = plugin.RepositoryTarget{URL: "proj"}
	if c.scope == plugin.ScopeComponent {
		if comp == nil {
			return nil, nil
		}
		target = plugin.ImageTarget{Ref: comp.Name, Digest: c.digest}
	}
	return []plugin.ScanJob{{Scanner: c.scanner, Target: target}}, nil
}

func (c fakeController) Aggregate(reports []sarif.Report) (plugin.ControlResult, error) {
	merged := sarif.Merge(reports...)
	return plugin.ControlResult{
		Control: c.name,
		Report:  merged,
		Summary: plugin.Summary{Warnings: merged.Counts().Warning},
	}, nil
}

func model() saga.Model {
	return saga.Model{
		Release: saga.Release{Version: "1"},
		Config: saga.Config{Controls: map[string]saga.ControllerSettings{
			"images": {"enabled": true},
			"infra":  {"enabled": true},
		}},
		Components: []saga.Component{{Name: "a"}, {Name: "b"}},
	}
}

// --- tests ---

func TestWithPrioritizationStampsFindings(t *testing.T) {
	reg := NewRegistry()
	reg.RegisterController(fakeController{name: "images", scope: plugin.ScopeComponent, scanner: "s"})
	reg.RegisterScanner(&fakeScanner{name: "s"})
	m := saga.Model{
		Release:    saga.Release{Version: "1"},
		Config:     saga.Config{Controls: map[string]saga.ControllerSettings{"images": {"enabled": true}}},
		Components: []saga.Component{{Name: "a", Exposure: saga.ExposurePublic, Criticality: saga.CriticalityCritical}},
	}
	// The prioritizer receives the component's classification and the control name.
	prio := func(control string, e saga.Exposure, c saga.Criticality, _ sarif.Result) Priority {
		if control == "images" && e == saga.ExposurePublic && c == saga.CriticalityCritical {
			return Priority{Band: "P1", Escalation: &sarif.Escalation{
				From: sarif.SeverityHigh, Signal: "kev", Detail: "on KEV", AsOf: "2026-08-01",
			}, Exploited: &sarif.Match{Signal: "kev", Detail: "on KEV", AsOf: "2026-08-01"}}
		}
		return Priority{Band: "P4"}
	}
	res, err := New(reg, WithPrioritization(prio)).Run(context.Background(), m)
	if err != nil {
		t.Fatal(err)
	}
	report := res.Controls["images"].Report
	if len(report.Results) != 1 || report.Results[0].Priority != "P1" {
		t.Fatalf("expected finding stamped P1, got %+v", report.Results)
	}
	// The reason travels with the band. A band on its own states a conclusion and withholds
	// the premise it was computed from.
	esc := report.Results[0].Escalation
	if esc == nil || esc.Signal != "kev" || esc.From != sarif.SeverityHigh || esc.AsOf != "2026-08-01" {
		t.Errorf("escalation did not reach the result: %+v", esc)
	}
	// The listing travels apart from the escalation, because the fix list ranks by it.
	if ex := report.Results[0].Exploited; ex == nil || ex.Signal != "kev" || ex.AsOf != "2026-08-01" {
		t.Errorf("the KEV listing did not reach the result: %+v", ex)
	}
}

// The floors a run ranks with reach its result whether or not they raised anything, because a
// report can only say a floor raised nothing if the run says one was there.
func TestWithContextFloorsReachesTheResult(t *testing.T) {
	reg := NewRegistry()
	reg.RegisterController(fakeController{name: "images", scope: plugin.ScopeComponent, scanner: "s"})
	reg.RegisterScanner(&fakeScanner{name: "s"})
	res, err := New(reg, WithContextFloors([]string{"secrets"})).Run(context.Background(), model())
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(res.ContextFloors, []string{"secrets"}) {
		t.Errorf("ContextFloors = %v, want [secrets]", res.ContextFloors)
	}
	none, err := New(reg).Run(context.Background(), model())
	if err != nil {
		t.Fatal(err)
	}
	if none.ContextFloors != nil {
		t.Errorf("ContextFloors = %v with none declared, want nil", none.ContextFloors)
	}
}

func TestNoPrioritizationLeavesPriorityEmpty(t *testing.T) {
	reg := NewRegistry()
	reg.RegisterController(fakeController{name: "images", scope: plugin.ScopeComponent, scanner: "s"})
	reg.RegisterScanner(&fakeScanner{name: "s"})
	res, err := New(reg).Run(context.Background(), model())
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range res.Controls["images"].Report.Results {
		if r.Priority != "" {
			t.Errorf("priority should be empty without WithPrioritization, got %q", r.Priority)
		}
	}
}

func TestPlanComponentScope(t *testing.T) {
	reg := NewRegistry()
	reg.RegisterController(fakeController{name: "images", scope: plugin.ScopeComponent, scanner: "s"})
	reg.RegisterScanner(&fakeScanner{name: "s"})

	jobs, err := New(reg).Plan(model())
	if err != nil {
		t.Fatal(err)
	}
	if len(jobs) != 2 {
		t.Fatalf("want 2 jobs (one per component), got %d", len(jobs))
	}
	for _, j := range jobs {
		if j.Control != "images" {
			t.Errorf("job control = %q", j.Control)
		}
	}
}

func TestPlanProjectScope(t *testing.T) {
	reg := NewRegistry()
	reg.RegisterController(fakeController{name: "infra", scope: plugin.ScopeProject, scanner: "s"})
	jobs, err := New(reg).Plan(model())
	if err != nil {
		t.Fatal(err)
	}
	if len(jobs) != 1 {
		t.Fatalf("project-scope should plan 1 job, got %d", len(jobs))
	}
}

func TestPlanSkipsDisabled(t *testing.T) {
	reg := NewRegistry()
	reg.RegisterController(fakeController{name: "dast", scope: plugin.ScopeComponent, scanner: "s"})
	jobs, err := New(reg).Plan(model()) // "dast" not enabled in config
	if err != nil {
		t.Fatal(err)
	}
	if len(jobs) != 0 {
		t.Fatalf("disabled controller should plan 0 jobs, got %d", len(jobs))
	}
}

func TestPlanControllerError(t *testing.T) {
	reg := NewRegistry()
	reg.RegisterController(fakeController{name: "images", scope: plugin.ScopeComponent, scanner: "s", planFail: true})
	_, err := New(reg).Plan(model())
	if err == nil {
		t.Fatal("expected plan error")
	}
}

func TestRunAggregates(t *testing.T) {
	reg := NewRegistry()
	reg.RegisterController(fakeController{name: "images", scope: plugin.ScopeComponent, scanner: "s"})
	sc := &fakeScanner{name: "s"}
	reg.RegisterScanner(sc)

	res, err := New(reg).Run(context.Background(), model())
	if err != nil {
		t.Fatalf("run error: %v", err)
	}
	cr, ok := res.Controls["images"]
	if !ok {
		t.Fatal("no images control result")
	}
	if cr.Summary.Warnings != 2 {
		t.Fatalf("want 2 warnings aggregated, got %d", cr.Summary.Warnings)
	}
	if sc.calls() != 2 {
		t.Errorf("scanner should be called twice, got %d", sc.calls())
	}
}

func TestRunScannerNotFound(t *testing.T) {
	reg := NewRegistry()
	reg.RegisterController(fakeController{name: "images", scope: plugin.ScopeComponent, scanner: "missing"})
	res, err := New(reg).Run(context.Background(), model())
	if err == nil {
		t.Fatal("expected error for missing scanner")
	}
	if len(res.Controls) != 0 {
		t.Errorf("no results expected, got %d", len(res.Controls))
	}
}

func TestRunScanError(t *testing.T) {
	reg := NewRegistry()
	reg.RegisterController(fakeController{name: "images", scope: plugin.ScopeComponent, scanner: "s"})
	reg.RegisterScanner(&fakeScanner{name: "s", fail: true})
	_, err := New(reg).Run(context.Background(), model())
	if err == nil {
		t.Fatal("expected scan error")
	}
}

func TestRunContextCanceled(t *testing.T) {
	reg := NewRegistry()
	reg.RegisterController(fakeController{name: "images", scope: plugin.ScopeComponent, scanner: "s"})
	reg.RegisterScanner(&fakeScanner{name: "s"})
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	res, err := New(reg).Run(ctx, model())
	if err == nil {
		t.Fatal("expected context error")
	}
	if len(res.Controls) != 0 {
		t.Errorf("canceled run should produce no results, got %d", len(res.Controls))
	}
}

func TestRunWithCache(t *testing.T) {
	reg := NewRegistry()
	reg.RegisterController(fakeController{name: "images", scope: plugin.ScopeComponent, scanner: "s"})
	sc := &fakeScanner{name: "s"}
	reg.RegisterScanner(sc)

	e := New(reg, WithCache(cache.NewMemory()))

	// First run: 2 jobs, both scanned and cached.
	res1, err := e.Run(context.Background(), model())
	if err != nil {
		t.Fatal(err)
	}
	if res1.Stats.Scans != 2 || res1.Stats.CacheHits != 0 {
		t.Fatalf("first run stats = %+v, want 2 scans / 0 hits", res1.Stats)
	}
	if sc.calls() != 2 {
		t.Fatalf("scanner calls after run 1 = %d, want 2", sc.calls())
	}

	// Second run: same inputs → all cache hits, no new scans.
	res2, err := e.Run(context.Background(), model())
	if err != nil {
		t.Fatal(err)
	}
	if res2.Stats.CacheHits != 2 || res2.Stats.Scans != 0 {
		t.Fatalf("second run stats = %+v, want 0 scans / 2 hits", res2.Stats)
	}
	if sc.calls() != 2 {
		t.Errorf("scanner should not be called again, total calls = %d", sc.calls())
	}
	// Cached results still aggregate correctly.
	if res2.Controls["images"].Summary.Warnings != 2 {
		t.Errorf("cached aggregation wrong: %+v", res2.Controls["images"].Summary)
	}
}

// unwritable is a cache every write to fails.
type unwritable struct{ cache.Noop }

func (unwritable) Put(string, sarif.Report) error { return errors.New("read-only file system") }

func TestACacheWriteThatFailsIsReported(t *testing.T) {
	reg := NewRegistry()
	reg.RegisterController(fakeController{name: "images", scope: plugin.ScopeComponent, scanner: "s"})
	reg.RegisterScanner(&fakeScanner{name: "s"})

	var logs bytes.Buffer
	prev := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelWarn})))
	defer slog.SetDefault(prev)

	res, err := New(reg, WithCache(unwritable{})).Run(context.Background(), model())
	if err != nil {
		t.Fatal(err)
	}
	if res.Stats.Scans != 2 {
		t.Errorf("stats = %+v, want both jobs scanned despite the cache", res.Stats)
	}
	if got := strings.Count(logs.String(), "cache write failed"); got != 2 {
		t.Errorf("%d warnings for 2 failed writes:\n%s", got, logs.String())
	}
	if !strings.Contains(logs.String(), "read-only file system") {
		t.Errorf("the warning does not carry the cause:\n%s", logs.String())
	}
}

func TestWithConcurrencySerialStillCompletes(t *testing.T) {
	reg := NewRegistry()
	reg.RegisterController(fakeController{name: "images", scope: plugin.ScopeComponent, scanner: "s"})
	sc := &fakeScanner{name: "s"}
	reg.RegisterScanner(sc)

	// concurrency 0 is ignored (default used); 1 forces serial.
	e := New(reg, WithConcurrency(0), WithConcurrency(1))
	if _, err := e.Run(context.Background(), model()); err != nil {
		t.Fatal(err)
	}
	if sc.calls() != 2 {
		t.Errorf("all jobs should run even serially, got %d calls", sc.calls())
	}
}

// The run records the largest tool process the operating system reports once its jobs are done,
// and records nothing where it reports none.
func TestRunRecordsThePeakToolMemory(t *testing.T) {
	orig := peakToolMemory
	t.Cleanup(func() { peakToolMemory = orig })
	for _, tc := range []struct {
		name string
		peak uint64
		ok   bool
		want uint64
	}{
		{"reported", 6 << 30, true, 6 << 30},
		{"not reported", 0, false, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			peakToolMemory = func() (uint64, bool) { return tc.peak, tc.ok }
			reg := NewRegistry()
			reg.RegisterController(fakeController{name: "images", scope: plugin.ScopeComponent, scanner: "s"})
			reg.RegisterScanner(&fakeScanner{name: "s"})
			res, err := New(reg).Run(context.Background(), model())
			if err != nil {
				t.Fatal(err)
			}
			if res.Stats.PeakToolMemory != tc.want {
				t.Errorf("PeakToolMemory = %d, want %d", res.Stats.PeakToolMemory, tc.want)
			}
		})
	}
}

// A scan that couldn't run has to be attributable, or the report can't name it and the gate
// can't distinguish "clean" from "unchecked".
func TestRunAttributesScanErrorsToTheirControl(t *testing.T) {
	reg := NewRegistry()
	reg.RegisterController(fakeController{name: "sca", scope: plugin.ScopeComponent, scanner: "broken"})
	reg.RegisterScanner(&fakeScanner{name: "broken", fail: true})

	res, err := New(reg).Run(context.Background(), saga.Model{
		Release: saga.Release{Version: "1"},
		Components: []saga.Component{
			{Name: "c", Controls: map[string]saga.ControllerSettings{"sca": {}}},
		},
	})
	if err == nil {
		t.Fatal("want an error from a failed scan")
	}
	msgs, ok := res.ScanErrors["sca"]
	if !ok {
		t.Fatalf("ScanErrors = %v, want an entry for sca", res.ScanErrors)
	}
	if len(msgs) != 1 || !strings.Contains(msgs[0], "boom") {
		t.Errorf("ScanErrors[sca] = %v, want the underlying error", msgs)
	}
	// The control produced no result at all, which is exactly why it has to be reported.
	if _, present := res.Controls["sca"]; present {
		t.Error("a control whose only scan failed should have no result")
	}
}

// A run where everything worked must not claim otherwise.
func TestRunReportsNoScanErrorsOnSuccess(t *testing.T) {
	reg := NewRegistry()
	reg.RegisterController(fakeController{name: "sca", scope: plugin.ScopeComponent, scanner: "ok"})
	reg.RegisterScanner(&fakeScanner{name: "ok"})
	res, err := New(reg).Run(context.Background(), saga.Model{
		Release: saga.Release{Version: "1"},
		Components: []saga.Component{
			{Name: "c", Controls: map[string]saga.ControllerSettings{"sca": {}}},
		},
	})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if len(res.ScanErrors) != 0 {
		t.Errorf("ScanErrors = %v, want none", res.ScanErrors)
	}
}

// The hole this closes: a descriptor that enables no control produced no findings, no failures,
// and a PASS, identical output to a spotless application. The wrong reading is far more likely,
// since a descriptor reaches that state by being unfinished or by being generated from discovery.
func TestRunReportsThatNothingWasChecked(t *testing.T) {
	t.Parallel()

	model := saga.Model{
		Release:    saga.Release{Version: "1.0"},
		Components: []saga.Component{{Name: "web", Repositories: []saga.Repository{{URL: "https://example.test/x.git"}}}},
	}
	res, err := New(NewRegistry()).Run(context.Background(), model)
	if err != nil {
		t.Fatal(err)
	}
	msgs := res.ScanErrors["(planning)"]
	if len(msgs) == 0 {
		t.Fatal("a run that checked nothing must report it, not pass silently")
	}
	// The message has to say what to do; "nothing ran" alone leaves the reader guessing whether
	// it is their descriptor or a broken install.
	joined := strings.Join(msgs, " ")
	for _, want := range []string{"no controls ran", "config.controls"} {
		if !strings.Contains(joined, want) {
			t.Errorf("message should mention %q, got %q", want, joined)
		}
	}
}

// A descriptor that asks only for an SBOM enables no control and plans no job, but it does produce
// the evidence it was asked for. So it has done what it said, and must not be reported as having
// checked nothing.
func TestRunDoesNotComplainAboutAnSBOMOnlyDescriptor(t *testing.T) {
	t.Parallel()

	model := saga.Model{
		Release:    saga.Release{Version: "1.0"},
		Config:     saga.Config{SBOM: &saga.SBOMConfig{Enabled: true}},
		Components: []saga.Component{{Name: "web", Repositories: []saga.Repository{{URL: "https://example.test/x.git"}}}},
	}
	res, err := New(NewRegistry(), WithSBOM(&fakeSBOM{})).Run(context.Background(), model)
	if err != nil {
		t.Fatal(err)
	}
	if msgs := res.ScanErrors["(planning)"]; len(msgs) > 0 {
		t.Errorf("an SBOM-only descriptor did what it asked; got %v", msgs)
	}
}

// Every report should say what produced it, without each scanner having to remember. A scanner
// written later by someone who never read this file still gets provenance.
func TestEngineStampsProvenanceOnEveryReport(t *testing.T) {
	t.Parallel()

	reg := NewRegistry()
	reg.RegisterController(fakeController{name: "images", scope: plugin.ScopeComponent, scanner: "s"})
	reg.RegisterScanner(&fakeScanner{name: "s", version: "1.2.3"})

	res, err := New(reg).Run(context.Background(), model())
	if err != nil {
		t.Fatal(err)
	}
	got := res.Controls["images"].Report.Provenance
	if len(got) != 1 {
		t.Fatalf("want one account of the scan, got %+v", got)
	}
	if got[0].Tool != "s" || got[0].Version != "1.2.3" {
		t.Errorf("provenance = %+v, want the scanner and its version", got[0])
	}
}

// The scanner with the best version information is the one whose version is not static: Trivy
// reports its vulnerability-DB version through CacheVersion. Caching resolves that anyway, so
// provenance reuses it rather than probing again or reporting nothing.
func TestProvenanceUsesTheResolvedVersionWhenCaching(t *testing.T) {
	t.Parallel()

	reg := NewRegistry()
	reg.RegisterController(fakeController{name: "images", scope: plugin.ScopeComponent, scanner: "s"})
	reg.RegisterScanner(&versionedScanner{name: "s", version: "db@1"})

	res, err := New(reg, WithCache(cache.NewMemory())).Run(context.Background(), model())
	if err != nil {
		t.Fatal(err)
	}
	got := res.Controls["images"].Report.Provenance
	if len(got) != 1 || got[0].Version != "db@1" {
		t.Errorf("provenance = %+v, want the version the cache resolved", got)
	}
}

// A scanner reporting no version has nothing to say, and an entry saying nothing is noise in
// every report that renders it.
func TestNoProvenanceForAScannerWithNoVersion(t *testing.T) {
	t.Parallel()

	var r sarif.Report
	recordProvenance(&r, "quiet", "")
	if len(r.Provenance) != 0 {
		t.Errorf("want no entry, got %+v", r.Provenance)
	}
}

// A scanner that described its own run keeps what it said and gains the version it did not know.
func TestRecordProvenanceAugmentsWhatTheScannerSaid(t *testing.T) {
	t.Parallel()

	r := sarif.Report{Provenance: []sarif.Provenance{{
		Tool:   "kube-bench",
		Fields: []sarif.Field{{Key: "benchmark", Value: "gke-1.9.0"}},
	}}}
	recordProvenance(&r, "kube-bench", "0.15.6")

	if len(r.Provenance) != 1 {
		t.Fatalf("the scanner's own entry should be augmented, not duplicated: %+v", r.Provenance)
	}
	if r.Provenance[0].Version != "0.15.6" {
		t.Errorf("version = %q, want it filled in", r.Provenance[0].Version)
	}
	if len(r.Provenance[0].Fields) != 1 {
		t.Errorf("the scanner's fields must survive: %+v", r.Provenance[0].Fields)
	}
}

// A finding has to say which component it belongs to. A location alone is ambiguous the moment a
// descriptor has two, and it is what makes the priority checkable. The band is computed from that
// component's declared classification.
func TestFindingsCarryTheirComponent(t *testing.T) {
	t.Parallel()

	reg := NewRegistry()
	reg.RegisterController(fakeController{name: "images", scope: plugin.ScopeComponent, scanner: "s"})
	reg.RegisterScanner(&fakeScanner{name: "s"})

	res, err := New(reg).Run(context.Background(), model())
	if err != nil {
		t.Fatal(err)
	}
	results := res.Controls["images"].Report.Results
	if len(results) == 0 {
		t.Fatal("expected findings")
	}
	for _, r := range results {
		if r.Component == "" {
			t.Errorf("finding %q has no component", r.RuleID)
		}
	}
}

// warmingScanner is a fakeScanner that also counts how often it was prewarmed.
type warmingScanner struct {
	fakeScanner
	warms int
}

func (w *warmingScanner) Prewarm(context.Context) error {
	w.warms++
	return nil
}

func TestWithoutPrewarmSkipsWarmingButStillScans(t *testing.T) {
	newReg := func(sc plugin.Scanner) *Registry {
		reg := NewRegistry()
		reg.RegisterController(fakeController{name: "images", scope: plugin.ScopeComponent, scanner: "s"})
		reg.RegisterScanner(sc)
		return reg
	}

	offline := &warmingScanner{fakeScanner: fakeScanner{name: "s"}}
	res, err := New(newReg(offline), WithoutPrewarm()).Run(context.Background(), model())
	if err != nil {
		t.Fatal(err)
	}
	if offline.warms != 0 {
		t.Errorf("prewarmed %d times while offline", offline.warms)
	}
	// The scan itself must still happen against whatever is on disk. Skipping the warm-up is not
	// skipping the run, an earlier version of this cleared the wrong slice and did both.
	if offline.calls() == 0 {
		t.Error("no scans ran; the run was skipped rather than the warm-up")
	}
	if len(res.Controls) == 0 {
		t.Error("no control results")
	}

	online := &warmingScanner{fakeScanner: fakeScanner{name: "s"}}
	if _, err := New(newReg(online)).Run(context.Background(), model()); err != nil {
		t.Fatal(err)
	}
	if online.warms != 1 {
		t.Errorf("prewarmed %d times without the option, want 1", online.warms)
	}
}

// Offline, the engine skips the warm-up itself, so a caller that forgets WithoutPrewarm, such as
// the MCP server's scan, still fetches nothing.
func TestOfflineSkipsWarmingWithoutTheOption(t *testing.T) {
	netpolicy.SetOffline(true)
	t.Cleanup(func() { netpolicy.SetOffline(false) })
	reg := NewRegistry()
	reg.RegisterController(fakeController{name: "images", scope: plugin.ScopeComponent, scanner: "s"})
	sc := &warmingScanner{fakeScanner: fakeScanner{name: "s"}}
	reg.RegisterScanner(sc)
	if _, err := New(reg).Run(context.Background(), model()); err != nil {
		t.Fatal(err)
	}
	if sc.warms != 0 || sc.calls() == 0 {
		t.Errorf("offline: prewarmed %d times and scanned %d times, want no warm-up and a scan", sc.warms, sc.calls())
	}
}

func TestWithCacheableTargetVetoesAJob(t *testing.T) {
	reg := NewRegistry()
	reg.RegisterController(fakeController{name: "images", scope: plugin.ScopeComponent, scanner: "s"})
	sc := &fakeScanner{name: "s"}
	reg.RegisterScanner(sc)

	// Reject everything: the scan still runs, and nothing is stored, a vetoed target behaves exactly
	// as though caching were off.
	c := cache.NewMemory()
	if _, err := New(reg, WithCache(c), WithCacheableTarget(func(plugin.Target) bool { return false })).
		Run(context.Background(), model()); err != nil {
		t.Fatal(err)
	}
	before := sc.calls()
	if before == 0 {
		t.Fatal("no scans ran")
	}
	// A second run must scan again, because the first stored nothing.
	if _, err := New(reg, WithCache(c), WithCacheableTarget(func(plugin.Target) bool { return false })).
		Run(context.Background(), model()); err != nil {
		t.Fatal(err)
	}
	if sc.calls() == before {
		t.Error("the second run was served from a cache the veto should have kept empty")
	}

	// Accepting everything caches as usual, so the veto is what made the difference above.
	sc2 := &fakeScanner{name: "s"}
	reg2 := NewRegistry()
	reg2.RegisterController(fakeController{name: "images", scope: plugin.ScopeComponent, scanner: "s"})
	reg2.RegisterScanner(sc2)
	shared := cache.NewMemory()
	for range 2 {
		if _, err := New(reg2, WithCache(shared)).Run(context.Background(), model()); err != nil {
			t.Fatal(err)
		}
	}
	if n := sc2.calls(); n != 2 {
		t.Errorf("with caching on, expected 2 scans across two runs (one per target), got %d", n)
	}
}

func TestWithWorkingTreeRefusesToCacheWhatItScans(t *testing.T) {
	// Two runs at the same revision read different bytes, so a cache keyed on the revision would
	// answer the second with the first's findings.
	e := New(NewRegistry(), WithWorkingTree())
	if e.cacheable == nil {
		t.Fatal("no cache veto was registered")
	}
	if e.cacheable(plugin.RepositoryTarget{URL: ".", Revision: "abc", WorkingTree: true}) {
		t.Error("a working-tree scan was cacheable")
	}
	// Everything else is still cacheable, including a committed scan of the same repository.
	if !e.cacheable(plugin.RepositoryTarget{URL: ".", Revision: "abc"}) {
		t.Error("the veto swallowed the committed scan too")
	}
	if !e.cacheable(plugin.ImageTarget{Ref: "acme/api@sha256:abc"}) {
		t.Error("the veto swallowed an image")
	}
}

func TestWithWorkingTreeComposesWithAnExistingVeto(t *testing.T) {
	// --cache-require-digest already registers one. The second must not silently replace it.
	e := New(NewRegistry(),
		WithCacheableTarget(func(plugin.Target) bool { return false }),
		WithWorkingTree())
	if e.cacheable(plugin.ImageTarget{Ref: "acme/api:latest"}) {
		t.Error("the earlier veto was discarded")
	}
}

// A scanner may declare several effects, and reporting one at a time turns accepting them into a
// sequence of scans, each ending in a refusal naming an effect the previous run never mentioned.
// The decision is whether to let the scanner do all of it, so it has to be asked once.
func TestConsentNamesEveryUnacceptedEffect(t *testing.T) {
	t.Parallel()
	info := plugin.ScannerInfo{
		Name: "kube-bench-job",
		Effects: []plugin.Effect{
			{Kind: plugin.EffectMutate, Detail: "creates a short-lived Job"},
			{Kind: plugin.EffectPrivilege, Detail: "runs privileged with host mounts"},
		},
	}

	err := consentFor(info, nil)
	if err == nil {
		t.Fatal("want a refusal")
	}
	for _, want := range []string{"mutate", "privilege", "creates a short-lived Job",
		"runs privileged with host mounts", "--allow-effects mutate,privilege"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("the refusal should mention %q:\n%v", want, err)
		}
	}

	// Accepting one leaves the other, named on its own rather than as a list of one.
	err = consentFor(info, map[plugin.EffectKind]bool{plugin.EffectMutate: true})
	if err == nil {
		t.Fatal("want a refusal for the remaining effect")
	}
	if strings.Contains(err.Error(), "mutate") {
		t.Errorf("an accepted effect should not be listed again:\n%v", err)
	}
	if !strings.Contains(err.Error(), "an effect that has not been accepted") {
		t.Errorf("a single effect should read as one:\n%v", err)
	}

	if err := consentFor(info, map[plugin.EffectKind]bool{
		plugin.EffectMutate: true, plugin.EffectPrivilege: true,
	}); err != nil {
		t.Errorf("everything accepted should pass: %v", err)
	}
}

// A run that says nothing while it works is indistinguishable from one that has hung, and the jobs
// worth waiting on are exactly the slow ones. The snapshots have to describe the run truthfully at
// every point: never more complete than planned, and never claiming more in flight than the pool
// can hold.
func TestProgressDescribesTheRunAsItGoes(t *testing.T) {
	t.Parallel()
	var mu sync.Mutex
	var events []ProgressEvent
	reg := NewRegistry()
	// Two controls over two components: four jobs, more than the pool, so the snapshots have to
	// describe a queue rather than everything at once.
	reg.RegisterController(fakeController{name: "images", scope: plugin.ScopeComponent, scanner: "s"})
	reg.RegisterController(fakeController{name: "infra", scope: plugin.ScopeComponent, scanner: "s"})
	reg.RegisterScanner(&fakeScanner{name: "s"})

	eng := New(reg, WithConcurrency(2), WithProgress(func(ev ProgressEvent) {
		mu.Lock()
		defer mu.Unlock()
		events = append(events, ev)
	}))

	if _, err := eng.Run(context.Background(), model()); err != nil {
		t.Fatalf("run: %v", err)
	}

	mu.Lock()
	defer mu.Unlock()
	if len(events) == 0 {
		t.Fatal("a run reported nothing about itself")
	}
	total := events[0].Total
	if total == 0 {
		t.Fatal("the first snapshot should already know how many jobs were planned")
	}
	for i, ev := range events {
		if ev.Total != total {
			t.Errorf("event %d: total changed from %d to %d mid-run", i, total, ev.Total)
		}
		if ev.Complete > ev.Total {
			t.Errorf("event %d: %d complete of %d planned", i, ev.Complete, ev.Total)
		}
		if len(ev.Running) > 2 {
			t.Errorf("event %d: %d jobs in flight on a pool of 2", i, len(ev.Running))
		}
		if ev.Complete+len(ev.Running) > ev.Total {
			t.Errorf("event %d: %d done plus %d running exceeds %d planned",
				i, ev.Complete, len(ev.Running), ev.Total)
		}
	}
	// The run is over, so the last word has to be that everything finished and nothing is left.
	last := events[len(events)-1]
	if last.Complete != last.Total || len(last.Running) != 0 {
		t.Errorf("the final snapshot should be %d/%d with nothing running, got %d/%d running %v",
			total, total, last.Complete, last.Total, last.Running)
	}
}

// Credentials must never reach a log, and a target is where they arrive from.
//
// A CI runner writes a token straight into the checkout's git remote, GitLab uses
// `https://gitlab-ci-token:<token>@host/...`. So a repository target carries one whether or not
// the descriptor mentioned it. Formatting the target for a debug line printed it.
func TestPlanningNeverLogsCredentials(t *testing.T) {
	const secret = "glpat-NOTAREALTOKEN0123456789" // #nosec G101 -- a fabricated value, which is the point

	var logs bytes.Buffer
	prev := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug})))
	defer slog.SetDefault(prev)

	targets := []plugin.Target{
		plugin.RepositoryTarget{URL: "https://oauth2:" + secret + "@gitlab.com/acme/api.git", Revision: "main"},
		plugin.RepositoryTarget{URL: ".", Remote: "https://gitlab-ci-token:" + secret + "@gitlab.com/acme/api.git"},
		plugin.HostTarget{URL: "https://admin:" + secret + "@api.internal/health"},
	}
	for _, target := range targets {
		slog.Debug("planned job", "target", target.Identity(), "target_kind", target.Kind())
		if id := target.Identity(); strings.Contains(id, secret) {
			t.Errorf("Identity() carries the credential: %q", id)
		}
	}
	if strings.Contains(logs.String(), secret) {
		t.Errorf("a credential reached the log:\n%s", logs.String())
	}
}

// TestUnpinnedCacheHitsAreRecorded covers the difference between a cache that is right and a cache
// that only looks right. A tag-only image has a stable key and unstable bytes, so a hit on one is
// an assumption. And the run has to say which results rest on it.
func TestUnpinnedCacheHitsAreRecorded(t *testing.T) {
	run := func(t *testing.T, digest string) Result {
		t.Helper()
		reg := NewRegistry()
		reg.RegisterController(fakeController{
			name: "images", scope: plugin.ScopeComponent, scanner: "s", digest: digest,
		})
		reg.RegisterScanner(&fakeScanner{name: "s"})
		c := cache.NewMemory()

		first, err := New(reg, WithCache(c)).Run(context.Background(), model())
		if err != nil {
			t.Fatal(err)
		}
		// Nothing was reused, so nothing rests on the assumption yet, a fresh scan of a tag scanned
		// whatever that tag points at now, which is the right answer either way.
		if len(first.Stats.UnpinnedCacheHits) != 0 {
			t.Errorf("a run that stored the entries reported %v as reused", first.Stats.UnpinnedCacheHits)
		}
		second, err := New(reg, WithCache(c)).Run(context.Background(), model())
		if err != nil {
			t.Fatal(err)
		}
		if second.Stats.CacheHits == 0 {
			t.Fatal("the second run scanned again; there is no cache hit to report on")
		}
		return second
	}

	t.Run("a tag alone is named", func(t *testing.T) {
		got := run(t, "")
		want := []string{"a", "b"}
		if !slices.Equal(got.Stats.UnpinnedCacheHits, want) {
			t.Errorf("UnpinnedCacheHits = %v, want %v, both components' images were reused from "+
				"an entry keyed on a tag, and a report that does not say so claims more than it knows",
				got.Stats.UnpinnedCacheHits, want)
		}
	})

	t.Run("a digest is not", func(t *testing.T) {
		got := run(t, "sha256:abc")
		if len(got.Stats.UnpinnedCacheHits) != 0 {
			t.Errorf("a digest-pinned image is content-addressed and needs no caveat, got %v",
				got.Stats.UnpinnedCacheHits)
		}
	})
}

// A cache entry has to name the commit it describes. A revision like `main`, or none at all, is a
// name for whatever the branch points at now, so an entry stored under it outlives the commit it
// was computed from and the next run at any commit is served the previous one's findings.
//
// The direction that shows up is a stale failure, which is noisy and harmless. The direction that
// does not is a clean answer about a commit that introduced something, on a tool whose whole job is
// to notice.
func TestACacheKeyNamesTheCommitItDescribes(t *testing.T) {
	head := "1111111111111111111111111111111111111111"
	e := New(NewRegistry(), WithRevisionResolver(
		func(context.Context, string, string) (string, error) { return head, nil }))

	commit, ok := e.commitOf(t.Context(), plugin.RepositoryTarget{URL: ".", Revision: "main"})
	if !ok || commit != head {
		t.Errorf("commitOf(main) = %q %v, want the resolved commit", commit, ok)
	}

	// Already a commit, so nothing to ask and nobody to ask.
	pinned := plugin.RepositoryTarget{URL: "https://git/x", Revision: head}
	noResolver := New(NewRegistry())
	if commit, ok := noResolver.commitOf(t.Context(), pinned); !ok || commit != head {
		t.Errorf("a pinned revision needs no resolver, got %q %v", commit, ok)
	}
}

// Not knowing is not the same as knowing nothing changed. A repository whose revision cannot be
// resolved is scanned and its result thrown away, rather than stored under a name that will mean
// something else tomorrow.
func TestARevisionNobodyCanResolveIsNotCached(t *testing.T) {
	unpinned := plugin.RepositoryTarget{URL: "https://git/x", Revision: "main"}

	if _, ok := New(NewRegistry()).commitOf(t.Context(), unpinned); ok {
		t.Error("with no resolver there is no commit to key on, so this must not cache")
	}

	failing := New(NewRegistry(), WithRevisionResolver(
		func(context.Context, string, string) (string, error) { return "", errors.New("no route to host") }))
	if _, ok := failing.commitOf(t.Context(), unpinned); ok {
		t.Error("a resolver that could not answer must not produce a cacheable key")
	}
}

// One question per repository per run. A descriptor naming one repository from several components
// would otherwise ask the remote once per control, and a failure would be retried just as often.
func TestARevisionIsResolvedOncePerRun(t *testing.T) {
	var calls int
	e := New(NewRegistry(), WithRevisionResolver(func(context.Context, string, string) (string, error) {
		calls++
		return "2222222222222222222222222222222222222222", nil
	}))
	target := plugin.RepositoryTarget{URL: "https://git/x", Revision: "main"}
	for range 3 {
		if _, ok := e.commitOf(t.Context(), target); !ok {
			t.Fatal("resolution should have succeeded")
		}
	}
	if calls != 1 {
		t.Errorf("resolved %d times, want 1", calls)
	}

	// Including the failure, so one unreachable remote is asked about once rather than once per
	// control.
	var failures int
	f := New(NewRegistry(), WithRevisionResolver(func(context.Context, string, string) (string, error) {
		failures++
		return "", errors.New("no route to host")
	}))
	for range 3 {
		_, _ = f.commitOf(t.Context(), plugin.RepositoryTarget{URL: "https://git/y", Revision: "main"})
	}
	if failures != 1 {
		t.Errorf("asked %d times about an unreachable remote, want 1", failures)
	}
}

// Anything that is not a repository already says exactly what was read: an image by its digest or
// tag, a host by its URL. Asking them for a commit would turn caching off for everything.
func TestATargetWithNoRevisionStillCaches(t *testing.T) {
	e := New(NewRegistry())
	for _, target := range []plugin.Target{
		plugin.ImageTarget{Ref: "repo/x:1"},
		plugin.HostTarget{URL: "https://example.com"},
	} {
		if commit, ok := e.commitOf(t.Context(), target); !ok || commit != "" {
			t.Errorf("%T: got %q %v, want a cacheable target with no commit", target, commit, ok)
		}
	}
}
