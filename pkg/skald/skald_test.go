package skald

import (
	"bytes"
	"encoding/json"
	"errors"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/draugr-dev/draugr/pkg/cache"
	"github.com/draugr-dev/draugr/pkg/engine"
	"github.com/draugr-dev/draugr/pkg/norn"
	"github.com/draugr-dev/draugr/pkg/plugin"
	"github.com/draugr-dev/draugr/pkg/saga"
	"github.com/draugr-dev/draugr/pkg/sarif"
)

type errWriter struct{}

func (errWriter) Write([]byte) (int, error) { return 0, errors.New("write failed") }

func sampleRun() engine.Result {
	return engine.Result{
		Controls: map[string]plugin.ControlResult{
			"images": {Control: "images", Report: sarif.Report{Tool: "trivy", Results: []sarif.Result{
				{RuleID: "CVE-1", Level: sarif.LevelError, Location: sarif.Location{URI: "img"}},
			}}},
		},
		Stats: engine.Stats{Jobs: 1, Scans: 1},
	}
}

func prioritizedRun() engine.Result {
	return engine.Result{
		Controls: map[string]plugin.ControlResult{
			"images": {Control: "images", Report: sarif.Report{Tool: "trivy", Results: []sarif.Result{
				{RuleID: "CVE-1", Level: sarif.LevelError, Score: 9.1, HasScore: true, Priority: "P1", Location: sarif.Location{URI: "img", StartLine: 3}},
				{RuleID: "CVE-2", Level: sarif.LevelWarning, Priority: "P3"},
			}}},
			"secrets": {Control: "secrets", Report: sarif.Report{Tool: "gitleaks", Results: []sarif.Result{
				{RuleID: "aws-key", Level: sarif.LevelError, Priority: "P2"},
			}}},
		},
		Stats: engine.Stats{Jobs: 2, Scans: 2},
	}
}

func TestRenderJSONPriorityCounts(t *testing.T) {
	var buf bytes.Buffer
	if err := RenderJSON(&buf, saga.Release{Version: "1"}, prioritizedRun(), sampleVerdict(), ""); err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Priorities map[string]int   `json:"priorities"`
		Findings   []map[string]any `json:"findings"`
	}
	if err := json.Unmarshal(buf.Bytes(), &doc); err != nil {
		t.Fatal(err)
	}
	if doc.Priorities["p1"] != 1 || doc.Priorities["p2"] != 1 || doc.Priorities["p3"] != 1 {
		t.Errorf("priority counts = %v", doc.Priorities)
	}
	if len(doc.Findings) != 0 {
		t.Errorf("no findings list expected without --min-priority, got %d", len(doc.Findings))
	}
}

func TestRenderJSONMinPriorityFilterAndOrder(t *testing.T) {
	var buf bytes.Buffer
	if err := RenderJSON(&buf, saga.Release{Version: "1"}, prioritizedRun(), sampleVerdict(), "P2"); err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Findings []struct {
			Priority, Control, RuleID, Location string
		} `json:"findings"`
	}
	if err := json.Unmarshal(buf.Bytes(), &doc); err != nil {
		t.Fatal(err)
	}
	// P1 and P2 survive the P2 floor; P3 is filtered out.
	if len(doc.Findings) != 2 {
		t.Fatalf("want 2 findings (P1,P2), got %d: %+v", len(doc.Findings), doc.Findings)
	}
	if doc.Findings[0].Priority != "P1" || doc.Findings[1].Priority != "P2" {
		t.Errorf("findings not ordered most-urgent first: %+v", doc.Findings)
	}
	if doc.Findings[0].Control != "images" || doc.Findings[0].Location != "img:3" {
		t.Errorf("finding attribution wrong: %+v", doc.Findings[0])
	}
}

func TestRenderJSONNoPriorityWhenUnprioritized(t *testing.T) {
	var buf bytes.Buffer
	if err := RenderJSON(&buf, saga.Release{Version: "1"}, sampleRun(), sampleVerdict(), "P1"); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(buf.String(), "\"priorities\"") {
		t.Error("unprioritized run should omit priorities")
	}
}

func TestSortFindingsTieBreakers(t *testing.T) {
	// RuleIDs encode the expected final order (0..4) so the assertion is unambiguous.
	fs := []findingReport{
		{RuleID: "4", Priority: "P2", Level: "warning", Score: 5}, // P2, score 5, lowest level → last
		{RuleID: "0", Priority: "P1", Level: "note", Score: 1},    // highest priority → first
		{RuleID: "1", Priority: "P2", Level: "error", Score: 9},   // P2, highest score
		{RuleID: "3", Priority: "P2", Level: "error", Score: 5},   // score tie with "2", ruleID "3" > "2"
		{RuleID: "2", Priority: "P2", Level: "error", Score: 5},   // score tie, ruleID "2" first
	}
	sortFindings(fs)
	for i, f := range fs {
		if f.RuleID != string(rune('0'+i)) {
			got := make([]string, len(fs))
			for j, x := range fs {
				got[j] = x.RuleID
			}
			t.Fatalf("sort order = %v, want 0..4", got)
		}
	}
}

func TestSummarizePrioritiesCountsP4(t *testing.T) {
	run := engine.Result{Controls: map[string]plugin.ControlResult{
		"images": {Control: "images", Report: sarif.Report{Results: []sarif.Result{
			{RuleID: "x", Level: sarif.LevelNote, Priority: "P4"},
		}}},
	}}
	counts, _, _ := summarizePriorities(run, "")
	if counts == nil || counts.P4 != 1 {
		t.Fatalf("P4 count = %+v", counts)
	}
}

func TestWriteSARIFWriteError(t *testing.T) {
	if err := WriteSARIF(errWriter{}, prioritizedRun()); err == nil {
		t.Error("expected a write error to propagate")
	}
}

func TestRenderJSONWriteError(t *testing.T) {
	err := RenderJSON(errWriter{}, saga.Release{Version: "1"}, prioritizedRun(), sampleVerdict(), "")
	if err == nil {
		t.Error("expected a write error to propagate")
	}
}

func sampleVerdict() norn.Result {
	return norn.Result{
		Verdict: norn.Fail,
		Controls: []norn.ControlOutcome{
			{Control: "images", Verdict: norn.Fail, Highest: sarif.SeverityHigh, Threshold: sarif.SeverityHigh,
				Counts: sarif.Counts{Error: 1}},
		},
	}
}

func TestRenderJSON(t *testing.T) {
	var buf bytes.Buffer
	err := RenderJSON(&buf, saga.Release{Version: "1.0"}, sampleRun(), sampleVerdict(), "")
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := json.Unmarshal(buf.Bytes(), &doc); err != nil {
		t.Fatalf("not JSON: %v", err)
	}
	if doc["verdict"] != "fail" {
		t.Errorf("verdict = %v", doc["verdict"])
	}
	if !strings.Contains(buf.String(), "\"images\"") {
		t.Errorf("missing control name:\n%s", buf.String())
	}
}

func TestRenderJSONStats(t *testing.T) {
	run := sampleRun()
	run.Stats = engine.Stats{Jobs: 12, Scans: 9, CacheHits: 2, Deduped: 1, Concurrency: 4}
	var buf bytes.Buffer
	if err := RenderJSON(&buf, saga.Release{Version: "1.0"}, run, sampleVerdict(), ""); err != nil {
		t.Fatal(err)
	}
	// map[string]any rather than map[string]int: `stats` holds the cache object as well as counts.
	var doc struct {
		Stats map[string]any `json:"stats"`
	}
	if err := json.Unmarshal(buf.Bytes(), &doc); err != nil {
		t.Fatalf("not JSON: %v", err)
	}
	for k, want := range map[string]float64{"jobs": 12, "scans": 9, "cacheHits": 2, "deduped": 1, "concurrency": 4} {
		if got, _ := doc.Stats[k].(float64); got != want {
			t.Errorf("stats.%s = %v, want %v", k, doc.Stats[k], want)
		}
	}
}

// A run told not to cache and a run whose every entry had expired both report zero hits. The
// report has to tell them apart, and `enabled` is the only field that can.
func TestRenderJSONSaysWhetherACacheWasInUse(t *testing.T) {
	run := sampleRun()
	run.Stats = engine.Stats{Jobs: 3, Scans: 3}
	var buf bytes.Buffer
	if err := RenderJSON(&buf, saga.Release{Version: "1.0"}, run, sampleVerdict(), ""); err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Stats struct {
			Cache cacheInfo `json:"cache"`
		} `json:"stats"`
	}
	if err := json.Unmarshal(buf.Bytes(), &doc); err != nil {
		t.Fatal(err)
	}
	if doc.Stats.Cache.Enabled {
		t.Error("no cache was configured and the report says one was")
	}
	// Present rather than omitted: a missing key is not an answer, so the raw document is checked
	// for the field as well as the decoded struct, which cannot tell absent from false.
	var raw struct {
		Stats struct {
			Cache map[string]any `json:"cache"`
		} `json:"stats"`
	}
	if err := json.Unmarshal(buf.Bytes(), &raw); err != nil {
		t.Fatal(err)
	}
	if _, ok := raw.Stats.Cache["enabled"]; !ok {
		t.Error("enabled is omitted, so a reader cannot tell 'no cache' from 'field not written'")
	}
}

func TestRenderJSONDescribesTheCacheItUsed(t *testing.T) {
	stored := time.Date(2026, 8, 31, 4, 11, 2, 0, time.UTC)
	run := sampleRun()
	run.Stats = engine.Stats{
		Jobs: 4, Scans: 1, CacheHits: 3,
		OldestCacheHit:    stored,
		UnpinnedCacheHits: []string{"ghcr.io/acme/api:1.4.2"},
		Cache:             &cache.Description{Dir: "/home/runner/.cache/draugr", TTL: 24 * time.Hour},
	}
	var buf bytes.Buffer
	if err := RenderJSON(&buf, saga.Release{Version: "1.0"}, run, sampleVerdict(), ""); err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Stats struct {
			Cache cacheInfo `json:"cache"`
		} `json:"stats"`
	}
	if err := json.Unmarshal(buf.Bytes(), &doc); err != nil {
		t.Fatal(err)
	}
	c := doc.Stats.Cache
	if !c.Enabled || c.Dir != "/home/runner/.cache/draugr" || c.TTL != "24h0m0s" || c.Hits != 3 {
		t.Errorf("cache described wrong: %+v", c)
	}
	if c.OldestHit == nil || !c.OldestHit.Equal(stored) {
		t.Errorf("oldestHit = %v, want %v", c.OldestHit, stored)
	}
	if len(c.Unpinned) != 1 {
		t.Errorf("the unpinned hit moved under cache and is not there: %+v", c.Unpinned)
	}
}

// No expiry is a real setting, and reporting it as "0s" would read as an entry that expires
// immediately, which is the opposite of what it means.
func TestRenderJSONOmitsTheTTLWhenThereIsNone(t *testing.T) {
	run := sampleRun()
	run.Stats = engine.Stats{Cache: &cache.Description{Dir: "/tmp/c"}}
	var buf bytes.Buffer
	if err := RenderJSON(&buf, saga.Release{Version: "1.0"}, run, sampleVerdict(), ""); err != nil {
		t.Fatal(err)
	}
	var raw struct {
		Stats struct {
			Cache map[string]any `json:"cache"`
		} `json:"stats"`
	}
	if err := json.Unmarshal(buf.Bytes(), &raw); err != nil {
		t.Fatal(err)
	}
	if _, ok := raw.Stats.Cache["ttl"]; ok {
		t.Error("ttl reported for a cache that never expires")
	}
}

// The run's timings are what answer "why was that slow", and CI keeps this document rather than
// the console the numbers were also printed to. A report that carries the job count and not the
// time it took describes the shape of the run and not its cost.
func TestRenderJSONReportsWhereTheTimeWent(t *testing.T) {
	run := sampleRun()
	run.Stats = engine.Stats{
		Jobs:        3,
		Scans:       3,
		Concurrency: 2,
		Duration:    90 * time.Second,
		ByControl: map[string]time.Duration{
			"sca":  61*time.Second + 200*time.Millisecond,
			"sast": 4 * time.Second,
		},
		ToolWaits:  map[string]time.Duration{"trivy": 51 * time.Second},
		OrderWaits: map[string]time.Duration{"trivy-license": 7 * time.Second},
	}
	var buf bytes.Buffer
	if err := RenderJSON(&buf, saga.Release{Version: "1.0"}, run, sampleVerdict(), ""); err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Stats struct {
			DurationMs   int64            `json:"durationMs"`
			ByControlMs  map[string]int64 `json:"byControlMs"`
			ToolWaitsMs  map[string]int64 `json:"toolWaitsMs"`
			OrderWaitsMs map[string]int64 `json:"orderWaitsMs"`
		} `json:"stats"`
	}
	if err := json.Unmarshal(buf.Bytes(), &doc); err != nil {
		t.Fatalf("not JSON: %v", err)
	}
	if doc.Stats.DurationMs != 90_000 {
		t.Errorf("durationMs = %d, want 90000", doc.Stats.DurationMs)
	}
	if got := doc.Stats.ByControlMs["sca"]; got != 61_200 {
		t.Errorf("byControlMs[sca] = %d, want 61200", got)
	}
	if got := doc.Stats.ByControlMs["sast"]; got != 4_000 {
		t.Errorf("byControlMs[sast] = %d, want 4000", got)
	}
	// The wait is the figure the sum alone cannot explain: it is time inside those jobs that was
	// queueing rather than scanning, so a reader comparing them can tell a slow tool from a
	// contended one.
	if got := doc.Stats.ToolWaitsMs["trivy"]; got != 51_000 {
		t.Errorf("toolWaitsMs[trivy] = %d, want 51000", got)
	}
	// An ordering wait is reported beside the cache waits and never among them, which the console
	// words as contention for the named tool's own cache.
	if got := doc.Stats.OrderWaitsMs["trivy-license"]; got != 7_000 {
		t.Errorf("orderWaitsMs[trivy-license] = %d, want 7000", got)
	}
	if _, ok := doc.Stats.ToolWaitsMs["trivy-license"]; ok {
		t.Errorf("toolWaitsMs holds the ordering wait: %v", doc.Stats.ToolWaitsMs)
	}
}

// The largest tool process is what says a run came close to the machine's memory, and the
// document is what CI keeps of the run.
func TestRenderJSONReportsThePeakToolMemory(t *testing.T) {
	run := sampleRun()
	run.Stats = engine.Stats{Jobs: 2, Scans: 2, Concurrency: 2, PeakToolMemory: 6 << 30}
	var buf bytes.Buffer
	if err := RenderJSON(&buf, saga.Release{Version: "1.0"}, run, sampleVerdict(), ""); err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Stats struct {
			PeakToolMemoryBytes uint64 `json:"peakToolMemoryBytes"`
		} `json:"stats"`
	}
	if err := json.Unmarshal(buf.Bytes(), &doc); err != nil {
		t.Fatalf("not JSON: %v", err)
	}
	if doc.Stats.PeakToolMemoryBytes != 6<<30 {
		t.Errorf("peakToolMemoryBytes = %d, want %d", doc.Stats.PeakToolMemoryBytes, uint64(6<<30))
	}
}

// Draugr's own peak is written beside the tools', and each job that ran a tool with its own, so a
// run whose memory went to Draugr reads differently from one whose memory went to a tool.
func TestRenderJSONReportsDraugrsOwnAndEachJobsMemory(t *testing.T) {
	run := sampleRun()
	run.Stats = engine.Stats{Jobs: 2, Scans: 2, Concurrency: 2, PeakToolMemory: 6 << 30, PeakOwnMemory: 27 << 30,
		JobMemory: []engine.JobMemory{
			{Scanner: "gitleaks", Control: "secrets", Component: "api", Kind: "repository", Target: "https://example.com/api.git", PeakBytes: 6 << 30},
			{Scanner: "trivy", Control: "images", Kind: "image", Target: "app:1", PeakBytes: 1 << 30},
		}}
	var buf bytes.Buffer
	if err := RenderJSON(&buf, saga.Release{Version: "1.0"}, run, sampleVerdict(), ""); err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Stats struct {
			PeakDraugrMemoryBytes uint64      `json:"peakDraugrMemoryBytes"`
			JobMemory             []jobMemory `json:"jobMemory"`
		} `json:"stats"`
	}
	if err := json.Unmarshal(buf.Bytes(), &doc); err != nil {
		t.Fatalf("not JSON: %v", err)
	}
	if doc.Stats.PeakDraugrMemoryBytes != 27<<30 {
		t.Errorf("peakDraugrMemoryBytes = %d", doc.Stats.PeakDraugrMemoryBytes)
	}
	want := []jobMemory{
		{Scanner: "gitleaks", Control: "secrets", Component: "api", Kind: "repository", Target: "https://example.com/api.git", PeakBytes: 6 << 30},
		{Scanner: "trivy", Control: "images", Kind: "image", Target: "app:1", PeakBytes: 1 << 30},
	}
	if !slices.Equal(doc.Stats.JobMemory, want) {
		t.Errorf("jobMemory = %+v\nwant %+v", doc.Stats.JobMemory, want)
	}
}

// A control faster than a millisecond is measured, not missing. Truncating it to 0 puts a
// "took no time" in a map whose every other entry is a real figure, and the entry that reads as
// a bug is the one nobody trusts the rest of the map after seeing.
func TestASubMillisecondControlIsRoundedRatherThanZeroed(t *testing.T) {
	run := sampleRun()
	run.Stats = engine.Stats{
		Jobs:      1,
		Scans:     1,
		Duration:  600 * time.Microsecond,
		ByControl: map[string]time.Duration{"secrets": 600 * time.Microsecond},
	}
	var buf bytes.Buffer
	if err := RenderJSON(&buf, saga.Release{Version: "1.0"}, run, sampleVerdict(), ""); err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Stats struct {
			DurationMs  int64            `json:"durationMs"`
			ByControlMs map[string]int64 `json:"byControlMs"`
		} `json:"stats"`
	}
	if err := json.Unmarshal(buf.Bytes(), &doc); err != nil {
		t.Fatalf("not JSON: %v", err)
	}
	if doc.Stats.DurationMs != 1 {
		t.Errorf("durationMs = %d, want 1", doc.Stats.DurationMs)
	}
	if got := doc.Stats.ByControlMs["secrets"]; got != 1 {
		t.Errorf("byControlMs[secrets] = %d, want 1", got)
	}
}

// Unmeasured is not the same as instant. `cacheHits: 0` is a measurement and belongs in the
// document; a `durationMs: 0` beside it would be a claim no run can honestly make, and a
// consumer charting it has no way to tell the two zeroes apart.
func TestUnrecordedTimingsAreAbsentRatherThanZero(t *testing.T) {
	run := sampleRun()
	run.Stats = engine.Stats{Jobs: 2, Scans: 2, Concurrency: 2}
	var buf bytes.Buffer
	if err := RenderJSON(&buf, saga.Release{Version: "1.0"}, run, sampleVerdict(), ""); err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{"durationMs", "byControlMs", "toolWaitsMs", "peakToolMemoryBytes", "peakDraugrMemoryBytes", "jobMemory"} {
		if strings.Contains(buf.String(), key) {
			t.Errorf("%s present with nothing recorded:\n%s", key, buf.String())
		}
	}
	// The counts that *are* measurements stay, so this is an omission of the unknown rather than
	// of everything falsy.
	if !strings.Contains(buf.String(), `"cacheHits": 0`) {
		t.Errorf("cacheHits dropped along with the timings:\n%s", buf.String())
	}
}

func TestWriteSARIF(t *testing.T) {
	var buf bytes.Buffer
	if err := WriteSARIF(&buf, sampleRun()); err != nil {
		t.Fatal(err)
	}
	got, err := sarif.FromSARIF(buf.Bytes())
	if err != nil {
		t.Fatalf("output not valid SARIF: %v", err)
	}
	if len(got.Results) != 1 {
		t.Fatalf("want 1 merged result, got %d", len(got.Results))
	}
}

func TestMergedSARIFOrders(t *testing.T) {
	run := engine.Result{Controls: map[string]plugin.ControlResult{
		"b": {Report: sarif.Report{Results: []sarif.Result{{RuleID: "B", Location: sarif.Location{URI: "b"}}}}},
		"a": {Report: sarif.Report{Results: []sarif.Result{{RuleID: "A", Location: sarif.Location{URI: "a"}}}}},
	}}
	merged := MergedSARIF(run)
	if len(merged.Results) != 2 {
		t.Fatalf("want 2 results, got %d", len(merged.Results))
	}
}

func TestScopeProvenanceAndBack(t *testing.T) {
	// The two halves have to agree, because one writes what the other reads: a scope written in
	// a shape the reader does not recognize is a scoped report that looks unscoped, which is the
	// failure the stamp exists to prevent.
	for _, tc := range []struct {
		name  string
		scope engine.Scope
		want  string
	}{
		{"components only", engine.Scope{Components: []string{"app", "api"}}, "components=app,api"},
		{"controls only", engine.Scope{Controls: []string{"sca"}}, "controls=sca"},
		{"both", engine.Scope{Components: []string{"app"}, Controls: []string{"sca", "secrets"}},
			"components=app controls=sca,secrets"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			prov, ok := ScopeProvenance(tc.scope)
			if !ok {
				t.Fatal("a non-empty scope has something to say")
			}
			got, scoped := ScopeOfReport(sarif.Report{Provenance: []sarif.Provenance{prov}})
			if !scoped || got != tc.want {
				t.Errorf("got %q (scoped=%v), want %q", got, scoped, tc.want)
			}
		})
	}
}

func TestScopeProvenanceSaysNothingForAnUnscopedRun(t *testing.T) {
	// Nearly every run. Stamping an empty scope would make the marker meaningless. Every report
	// would carry one, and a consumer could no longer tell by its presence.
	if _, ok := ScopeProvenance(engine.Scope{}); ok {
		t.Error("an unscoped run stamps nothing")
	}
	if got, scoped := ScopeOfReport(sarif.Report{}); scoped || got != "" {
		t.Errorf("a report with no stamp is unscoped, got %q (scoped=%v)", got, scoped)
	}
}

func TestScopeOfReportIgnoresOtherToolsProvenance(t *testing.T) {
	// Scanners write provenance too, a benchmark, a coverage figure. Reading one of those as a scope
	// would make an ordinary report look partial.
	rep := sarif.Report{Provenance: []sarif.Provenance{
		{Tool: "kube-bench", Fields: []sarif.Field{{Key: "benchmark", Value: "cis-1.9"}}},
	}}
	if got, scoped := ScopeOfReport(rep); scoped {
		t.Errorf("another tool's provenance is not a scope: %q", got)
	}
}

func TestMergedSARIFStampsAScopedRun(t *testing.T) {
	run := engine.Result{
		Controls: map[string]plugin.ControlResult{
			"sca": {Report: sarif.Report{Results: []sarif.Result{{RuleID: "R"}}}},
		},
		Scope: engine.Scope{Components: []string{"app"}},
	}
	if got, scoped := ScopeOfReport(MergedSARIF(run)); !scoped || got != "components=app" {
		t.Errorf("the merged report should carry the scope, got %q (scoped=%v)", got, scoped)
	}

	run.Scope = engine.Scope{}
	if _, scoped := ScopeOfReport(MergedSARIF(run)); scoped {
		t.Error("an unscoped run's SARIF must be exactly what it always was")
	}
}

func TestJSONReportCarriesTheScope(t *testing.T) {
	var b bytes.Buffer
	run := engine.Result{Scope: engine.Scope{
		Components: []string{"app"}, SkippedComponents: []string{"frontend"},
	}}
	if err := RenderJSON(&b, saga.Release{Version: "1"}, run, norn.Result{Verdict: norn.Pass}, ""); err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Scope *struct {
			Components        []string `json:"components"`
			SkippedComponents []string `json:"skippedComponents"`
		} `json:"scope"`
	}
	if err := json.Unmarshal(b.Bytes(), &doc); err != nil {
		t.Fatal(err)
	}
	if doc.Scope == nil {
		t.Fatalf("a scoped run's report must say so:\n%s", b.String())
	}
	if len(doc.Scope.Components) != 1 || doc.Scope.Components[0] != "app" {
		t.Errorf("components: %+v", doc.Scope)
	}
	if len(doc.Scope.SkippedComponents) != 1 || doc.Scope.SkippedComponents[0] != "frontend" {
		t.Errorf("skipped: %+v", doc.Scope)
	}

	// And an unscoped run has no such field, so the presence of one is what carries the meaning.
	b.Reset()
	if err := RenderJSON(&b, saga.Release{Version: "1"}, engine.Result{}, norn.Result{Verdict: norn.Pass}, ""); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(b.String(), `"scope"`) {
		t.Errorf("an unscoped report should carry no scope field:\n%s", b.String())
	}
}

// A control that could not run has to be in the document.
//
// It is the case that produced no findings and therefore no verdict outcome, so listing outcomes
// dropped it: a consumer counting controls saw a shorter list rather than a failure, and every
// remaining field described what was found rather than what was attempted. Reading this document
// is exactly the situation where nobody is watching the terminal that says otherwise.
func TestJSONNamesAControlThatCouldNotRun(t *testing.T) {
	run := engine.Result{
		Controls: map[string]plugin.ControlResult{
			"sca": {Report: sarif.Report{Results: []sarif.Result{
				{RuleID: "R", Level: sarif.LevelError, Message: "m"},
			}}},
		},
		ScanErrors: map[string][]string{
			"dast": {`nuclei: executable file not found in $PATH`},
			"sca":  {"trivy-fs: exit status 2"},
		},
	}
	verdict := norn.Result{Verdict: norn.Fail, Controls: []norn.ControlOutcome{
		{Control: "sca", Verdict: norn.Fail, Counts: sarif.Counts{Error: 1}},
	}}

	var buf bytes.Buffer
	if err := RenderJSON(&buf, saga.Release{Version: "1"}, run, verdict, ""); err != nil {
		t.Fatalf("RenderJSON: %v", err)
	}
	var doc struct {
		Controls []struct {
			Name       string   `json:"name"`
			Verdict    string   `json:"verdict"`
			ScanErrors []string `json:"scanErrors"`
		} `json:"controls"`
	}
	if err := json.Unmarshal(buf.Bytes(), &doc); err != nil {
		t.Fatalf("unmarshal: %v\n%s", err, buf.String())
	}

	byName := map[string]int{}
	for i, c := range doc.Controls {
		byName[c.Name] = i
	}
	// dast produced nothing at all, which is exactly why it used to be absent.
	i, ok := byName["dast"]
	if !ok {
		t.Fatalf("the control that produced nothing is missing:\n%s", buf.String())
	}
	if doc.Controls[i].Verdict != "fail" {
		t.Errorf("a control that never ran is not a pass: %+v", doc.Controls[i])
	}
	if len(doc.Controls[i].ScanErrors) != 1 ||
		!strings.Contains(doc.Controls[i].ScanErrors[0], "not found") {
		t.Errorf("the reason it did not run is missing: %+v", doc.Controls[i])
	}
	// And one that ran, found things, and still hit an error carries the error too: its counts
	// describe what the scanners that did run found, which is not the same as what is there.
	j := byName["sca"]
	if len(doc.Controls[j].ScanErrors) == 0 {
		t.Errorf("a control with findings and an error is still partial: %+v", doc.Controls[j])
	}
}

// A clean run carries none of it, or every consumer learns to ignore the fields that matter.
func TestJSONOmitsTheCaveatsWhenThereAreNone(t *testing.T) {
	var buf bytes.Buffer
	run := engine.Result{Controls: map[string]plugin.ControlResult{
		"sca": {Report: sarif.Report{}},
	}}
	verdict := norn.Result{Verdict: norn.Pass, Controls: []norn.ControlOutcome{
		{Control: "sca", Verdict: norn.Pass},
	}}
	if err := RenderJSON(&buf, saga.Release{Version: "1"}, run, verdict, ""); err != nil {
		t.Fatalf("RenderJSON: %v", err)
	}
	for _, absent := range []string{"scanErrors", "notMeasured", "dependencyFiles", "notChecked", "unboundImports"} {
		if strings.Contains(buf.String(), absent) {
			t.Errorf("a complete run must not carry %q:\n%s", absent, buf.String())
		}
	}
}

// The skip travels too, naming what could not be answered and for which component.
func TestJSONCarriesWhatWasNotMeasured(t *testing.T) {
	run := engine.Result{
		Controls: map[string]plugin.ControlResult{"kubernetes": {Report: sarif.Report{}}},
		Skipped: []engine.SkippedJob{{
			Control: "kubernetes", Scanner: "kube-bench-job", Component: "team-a",
			Reason: "audits the whole cluster and cannot be narrowed to namespace team-a",
		}},
	}
	verdict := norn.Result{Verdict: norn.Pass, Controls: []norn.ControlOutcome{
		{Control: "kubernetes", Verdict: norn.Pass},
	}}
	var buf bytes.Buffer
	if err := RenderJSON(&buf, saga.Release{Version: "1"}, run, verdict, ""); err != nil {
		t.Fatalf("RenderJSON: %v", err)
	}
	var doc struct {
		Controls []struct {
			ScanErrors []string `json:"scanErrors"`
		} `json:"controls"`
		NotMeasured []struct {
			Control, Scanner, Component, Reason string
		} `json:"notMeasured"`
	}
	if err := json.Unmarshal(buf.Bytes(), &doc); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if len(doc.NotMeasured) != 1 {
		t.Fatalf("expected one entry, got %+v", doc.NotMeasured)
	}
	if doc.NotMeasured[0].Component != "team-a" || doc.NotMeasured[0].Scanner != "kube-bench-job" {
		t.Errorf("wrong entry: %+v", doc.NotMeasured[0])
	}
	// A skip is not a failure: nothing went wrong, and the scanner was never going to be able to
	// answer. Recording it as a scan error would make every namespace-scoped cluster look broken.
	for _, c := range doc.Controls {
		if len(c.ScanErrors) > 0 {
			t.Errorf("a skip is not an error: %+v", c)
		}
	}
}

// A narrowed report says so, and a reader can get the band back out.
//
// The round trip is the point. A file that is a subset and does not declare it is
// indistinguishable from a complete one, and `draugr diff`, reading it as the base, would report
// every finding below the band as fixed.
func TestMinPriorityProvenanceRoundTrips(t *testing.T) {
	prov, ok := MinPriorityProvenance("P2")
	if !ok {
		t.Fatal("a declared band produced no provenance")
	}
	rep := sarif.Report{Provenance: []sarif.Provenance{prov}}
	band, narrowed := MinPriorityOfReport(rep)
	if !narrowed || band != "P2" {
		t.Errorf("read back %q/%v, want P2/true", band, narrowed)
	}

	// A complete report declares nothing, so it stays byte-identical to what it has always been.
	if _, ok := MinPriorityProvenance(""); ok {
		t.Error("an unnarrowed report must not stamp a band")
	}
	if band, narrowed := MinPriorityOfReport(sarif.Report{}); narrowed || band != "" {
		t.Errorf("a report with no provenance read as narrowed to %q", band)
	}
}

func TestEveryMergedFindingSaysWhichControlFoundIt(t *testing.T) {
	// The merged document is all a downstream consumer gets, and a run holds its reports keyed by
	// control rather than stamped with it. Two controls reporting one rule id are two separate
	// things to do; without the control on the finding, anything grouping by rule id makes them
	// one and reports half the work.
	run := engine.Result{Controls: map[string]plugin.ControlResult{
		"sca": {Report: sarif.Report{Results: []sarif.Result{
			{RuleID: "SHARED-1", Tool: "trivy", Message: "from the dependency scan"},
		}}},
		"sast": {Report: sarif.Report{Results: []sarif.Result{
			{RuleID: "SHARED-1", Tool: "semgrep", Message: "from the code scan"},
		}}},
	}}

	got := map[string]string{}
	for _, res := range MergedSARIF(run).Results {
		got[res.Message] = res.Control
	}
	want := map[string]string{
		"from the dependency scan": "sca",
		"from the code scan":       "sast",
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("controls = %v, want %v", got, want)
	}
}

func TestAControlSurvivesTheFile(t *testing.T) {
	// A report is written and read back, by `draugr diff`, by a platform, by anything consuming the
	// artifact. A field that only exists in memory is one every one of those does without.
	run := engine.Result{Controls: map[string]plugin.ControlResult{
		"secrets": {Report: sarif.Report{Results: []sarif.Result{
			{RuleID: "gitleaks.aws-key", Tool: "gitleaks", Message: "a key"},
		}}},
	}}

	encoded, err := MergedSARIF(run).MarshalSARIF()
	if err != nil {
		t.Fatal(err)
	}
	back, err := sarif.FromSARIF(encoded)
	if err != nil {
		t.Fatal(err)
	}
	if len(back.Results) != 1 || back.Results[0].Control != "secrets" {
		t.Errorf("read back %+v, want the control preserved", back.Results)
	}
}

func TestMergedSARIFCarriesWhatTheRunConsulted(t *testing.T) {
	// The evidence a pipeline uploads is the SARIF, not report.json, so anything explaining a
	// band to somebody downstream has to find it here.
	run := engine.Result{
		Controls: map[string]plugin.ControlResult{
			"sca": {Report: sarif.Report{Results: []sarif.Result{{RuleID: "CVE-2021-44228"}}}},
		},
		Consulted: []sarif.Consulted{
			{Signal: "kev", AsOf: "2026-08-01", Entries: 1100},
			{Signal: "epss", AsOf: "2026-08-02", Entries: 280000, Threshold: 0.5},
		},
	}
	got := MergedSARIF(run).Consulted
	if len(got) != 2 || got[0].Signal != "kev" || got[1].Threshold != 0.5 {
		t.Errorf("merged consulted = %+v, want both feeds with the EPSS threshold", got)
	}

	// And a run that enriched nothing says nothing, rather than an empty block that reads like
	// a feed with no entries.
	run.Consulted = nil
	if got := MergedSARIF(run).Consulted; len(got) != 0 {
		t.Errorf("a run with no exploitability data reported %+v", got)
	}
}

// A verdict with no rule beside it is an outcome nobody can check. These cover the three things a
// consumer has to be able to tell apart: a gate that was stated, a gate that was left to the
// default, and a document written by a caller that never had one.

func TestTheDocumentStatesTheGateItWasJudgedAgainst(t *testing.T) {
	var buf bytes.Buffer
	// A severity gate, refined per control. One question, so no band beside it.
	gate := &Gate{Policy: norn.Policy{
		FailOn:     sarif.SeverityMedium,
		PerControl: map[string]sarif.Severity{"licenses": sarif.SeverityCritical, "sast": ""},
	}}
	err := RenderJSONFor(&buf, "gate-demo", saga.Release{Version: "1"}, prioritizedRun(),
		sampleVerdict(), "", nil, sarif.MarshalOptions{}, Provenance{Gate: gate})
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Gate *gateReport `json:"gate"`
	}
	if err := json.Unmarshal(buf.Bytes(), &doc); err != nil {
		t.Fatal(err)
	}
	if doc.Gate == nil {
		t.Fatal("no gate block")
	}
	if doc.Gate.Threshold != "medium" {
		t.Errorf("gate = %+v", doc.Gate)
	}
	if doc.Gate.Disabled {
		t.Error("gate reported as disabled when it decided the exit code")
	}
	// An override set to nothing is not an override. Emitting it would name a control as exempt
	// and then not say from what.
	if want := map[string]string{"licenses": "critical"}; !reflect.DeepEqual(doc.Gate.PerControl, want) {
		t.Errorf("perControl = %v, want %v", doc.Gate.PerControl, want)
	}
}

func TestTheDefaultGateIsWrittenOutRatherThanLeftBlank(t *testing.T) {
	// Nothing named is the default, which is the band. Written out rather than left blank,
	// because nothing downstream can look up what our default happens to be, and written as the
	// band it is rather than as a severity threshold nobody chose.
	got := describeGate(&Gate{Disabled: true})
	if got.FailOnPriority != norn.DefaultPriority {
		t.Errorf("failOnPriority = %q, want the default written out", got.FailOnPriority)
	}
	if got.Threshold != "" {
		t.Errorf("threshold = %q: this run does not gate on severity", got.Threshold)
	}
	if !got.Disabled {
		t.Error("--no-gate not recorded, so a fail that stopped nothing reads as one that did")
	}
	if got.PerControl != nil {
		t.Errorf("perControl = %v, want nothing rather than an empty object", got.PerControl)
	}
}

// A run the gate on new findings judged keeps the whole run's outcome against its own gate, which
// the top-level verdict no longer states; any other run writes no such key, since its verdict is
// that outcome.
func TestTheWholeRunsOutcomeIsKeptBesideAJudgedVerdict(t *testing.T) {
	judged, err := json.Marshal(describeGate(&Gate{FailOnNew: "P2", New: &NewFindings{}, WholeRun: norn.Fail}))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(judged, []byte(`"wholeRun":"fail"`)) {
		t.Errorf("gate = %s, want wholeRun: fail", judged)
	}
	plain, err := json.Marshal(describeGate(&Gate{}))
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(plain, []byte("wholeRun")) {
		t.Errorf("gate = %s, want no wholeRun on a run judged on all its findings", plain)
	}
}

func TestAGateNobodyStatedIsAbsentRatherThanDefaulted(t *testing.T) {
	if got := describeGate(nil); got != nil {
		t.Errorf("describeGate(nil) = %+v, want nil", got)
	}
	var buf bytes.Buffer
	if err := RenderJSON(&buf, saga.Release{Version: "1"}, sampleRun(), sampleVerdict(), ""); err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(buf.Bytes(), []byte(`"gate"`)) {
		t.Error("a caller that never had the policy emitted one, which reads as the default gate")
	}
}

// The priority counts are what the gate judged. Every other counter here already worked that way,
// `Counts()` and the gate's own `highestPriority` both skip a suppressed finding and a second
// scanner's copy of one already counted, and this one counted everything, so the console and
// report.json gave different numbers for one run.

func TestPrioritiesCountWhatTheGateJudges(t *testing.T) {
	run := engine.Result{Controls: map[string]plugin.ControlResult{
		"sca": {Control: "sca", Report: sarif.Report{Results: []sarif.Result{
			{RuleID: "CVE-1", Level: sarif.LevelError, Priority: "P1"},
			// Excused. Still in the report with its reason, and not work.
			{RuleID: "CVE-2", Level: sarif.LevelError, Priority: "P1", Suppression: &sarif.Suppression{
				Kind: "external", Justification: "a documentation example",
			}},
			// The other matcher's copy of CVE-1. Not work either, and not a suppression: it is
			// already in the number above under the first tool's rule id.
			{RuleID: "CVE-1-grype", Level: sarif.LevelError, Priority: "P1",
				Correlation: &sarif.Correlation{CountedUnder: "CVE-1"}},
		}}},
	}}
	counts, excused, _ := summarizePriorities(run, "")
	if counts == nil || counts.P1 != 1 {
		t.Fatalf("counts = %+v, want one P1: the work is one flaw", counts)
	}
	if excused == nil || excused.Total != 1 || excused.P1 != 1 {
		t.Fatalf("suppressed = %+v, want the excused one counted apart", excused)
	}
}

func TestNothingExcusedMeansNoSuppressedBlock(t *testing.T) {
	// Absent rather than a block of zeroes, so a document carrying one is a run where somebody
	// made a decision rather than one reporting that they did not.
	_, excused, _ := summarizePriorities(prioritizedRun(), "")
	if excused != nil {
		t.Errorf("suppressed = %+v, want nothing", excused)
	}
	var buf bytes.Buffer
	if err := RenderJSON(&buf, saga.Release{Version: "1"}, prioritizedRun(), sampleVerdict(), ""); err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(buf.Bytes(), []byte(`"suppressed"`)) {
		t.Error("a run with nothing excused emitted a suppressed block")
	}
}

func TestAnExcusedFindingStaysInTheListAndSaysWhy(t *testing.T) {
	// Suppress, don't delete, where a machine reads it. It was already in this list and said
	// nothing about itself, which is the half that made it read as work.
	run := engine.Result{Controls: map[string]plugin.ControlResult{
		"secrets": {Control: "secrets", Report: sarif.Report{Results: []sarif.Result{
			{RuleID: "github-pat", Level: sarif.LevelError, Priority: "P1", Suppression: &sarif.Suppression{
				Kind: "external", Justification: "a documentation example", Origin: sarif.OriginSaga,
				Source: "draugr.saga.yaml", Line: 14,
			}},
		}}},
	}}
	var buf bytes.Buffer
	if err := RenderJSON(&buf, saga.Release{Version: "1"}, run, sampleVerdict(), "P4"); err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Findings []struct {
			RuleID     string         `json:"ruleId"`
			Suppressed map[string]any `json:"suppressed"`
		} `json:"findings"`
	}
	if err := json.Unmarshal(buf.Bytes(), &doc); err != nil {
		t.Fatal(err)
	}
	if len(doc.Findings) != 1 {
		t.Fatalf("got %d findings, want the excused one kept", len(doc.Findings))
	}
	got := doc.Findings[0].Suppressed
	if got == nil {
		t.Fatal("the excused finding is in the list and does not say it was excused")
	}
	// The reason, and the file and line that match the rule's entry in descriptor.exclusions, whose
	// git history records who wrote it.
	if got["justification"] != "a documentation example" || got["source"] != "draugr.saga.yaml" || got["line"] != float64(14) {
		t.Errorf("suppressed = %+v, want the reason and where the rule is written", got)
	}
}

// TestTheDocumentNamesOneGate holds report.json to the rule the descriptor and the flags are held
// to. The console says one thing; a document saying two is the contradiction arriving one layer
// down, where a machine reads it and a person does not.
func TestTheDocumentNamesOneGate(t *testing.T) {
	for _, tc := range []struct {
		name          string
		policy        norn.Policy
		wantThreshold string
		wantBand      string
	}{
		{"nothing named", norn.Policy{}, "", norn.DefaultPriority},
		{"a band", norn.Policy{FailOnPriority: "P2"}, "", "P2"},
		{"a severity", norn.Policy{FailOn: sarif.SeverityCritical}, "critical", ""},
		{
			"a per-control threshold alone still chooses severity",
			norn.Policy{PerControl: map[string]sarif.Severity{"sca": sarif.SeverityLow}},
			"", "",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := describeGate(&Gate{Policy: tc.policy})
			if got.Threshold != tc.wantThreshold {
				t.Errorf("threshold = %q, want %q", got.Threshold, tc.wantThreshold)
			}
			if got.FailOnPriority != tc.wantBand {
				t.Errorf("failOnPriority = %q, want %q", got.FailOnPriority, tc.wantBand)
			}
			if got.Threshold != "" && got.FailOnPriority != "" {
				t.Errorf("both stated: %+v", got)
			}
		})
	}
}

// What the dependency scans read travels per component, with the files none of them read.
func TestJSONCarriesTheDependencyFilesNoScanRead(t *testing.T) {
	run := engine.Result{
		Controls: map[string]plugin.ControlResult{"sca": {Report: sarif.Report{}}},
		Inputs: []engine.InputCoverage{
			{
				Component: "api", Control: "sca", Scanners: []string{"trivy-fs"}, Read: 2,
				Unread: []engine.UnreadInput{{Repository: "https://example.com/api", Path: "pyproject.toml", Reason: "no lockfile"}},
			},
			{Component: "web", Control: "sca", Scanners: []string{"trivy-fs"}, Read: 1},
		},
	}
	verdict := norn.Result{Verdict: norn.Pass, Controls: []norn.ControlOutcome{{Control: "sca", Verdict: norn.Pass}}}
	var buf bytes.Buffer
	if err := RenderJSON(&buf, saga.Release{Version: "1"}, run, verdict, ""); err != nil {
		t.Fatalf("RenderJSON: %v", err)
	}
	var doc struct {
		DependencyFiles []struct {
			Component, Control string
			Scanners           []string
			Read               int
			Unread             []struct{ Repository, Path, Reason string }
		} `json:"dependencyFiles"`
	}
	if err := json.Unmarshal(buf.Bytes(), &doc); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if len(doc.DependencyFiles) != 2 {
		t.Fatalf("dependencyFiles = %+v", doc.DependencyFiles)
	}
	api, web := doc.DependencyFiles[0], doc.DependencyFiles[1]
	if api.Component != "api" || api.Read != 2 || len(api.Unread) != 1 || api.Unread[0].Reason != "no lockfile" {
		t.Errorf("api = %+v", api)
	}
	if web.Component != "web" || web.Read != 1 || len(web.Unread) != 0 {
		t.Errorf("web = %+v", web)
	}
}

// A file read in part is counted once: listed under unread and marked partly, and left out of read,
// so read and unread together count the files. The engine counts it as read for the caveats.
func TestJSONCountsAFileReadInPartOnce(t *testing.T) {
	run := engine.Result{
		Controls: map[string]plugin.ControlResult{"licenses": {Report: sarif.Report{}}},
		Inputs: []engine.InputCoverage{{
			Component: "native", Control: "licenses", Scanners: []string{"trivy-license"}, Read: 3,
			Unread: []engine.UnreadInput{
				{Repository: "native", Path: "Cargo.lock", Reason: "records no license for 1 package", Partly: true},
				{Repository: "native", Path: "Gemfile.lock", Reason: "records no license for 1 package", Partly: true},
				{Repository: "native", Path: "pyproject.toml", Reason: "no lockfile"},
			},
		}},
	}
	verdict := norn.Result{Verdict: norn.Pass, Controls: []norn.ControlOutcome{{Control: "licenses", Verdict: norn.Pass}}}
	var buf bytes.Buffer
	if err := RenderJSON(&buf, saga.Release{Version: "1"}, run, verdict, ""); err != nil {
		t.Fatalf("RenderJSON: %v", err)
	}
	var doc struct {
		DependencyFiles []struct {
			Read   int
			Unread []struct {
				Path   string
				Partly bool
			}
		} `json:"dependencyFiles"`
	}
	if err := json.Unmarshal(buf.Bytes(), &doc); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if len(doc.DependencyFiles) != 1 {
		t.Fatalf("dependencyFiles = %+v", doc.DependencyFiles)
	}
	got := doc.DependencyFiles[0]
	if got.Read != 1 || len(got.Unread) != 3 || !got.Unread[0].Partly || !got.Unread[1].Partly || got.Unread[2].Partly {
		t.Errorf("dependencyFiles = %+v, want read 1 and the two files read in part marked partly", got)
	}
	if !strings.Contains(buf.String(), `"partly": true`) || strings.Count(buf.String(), `"partly"`) != 2 {
		t.Errorf("partly should be written for a file read in part only:\n%s", buf.String())
	}
}

// Each target's outcome reaches the document with the names a reader filters on, and a run that
// planned none leaves the key out rather than printing an empty list.
func TestRenderJSONCarriesTargets(t *testing.T) {
	run := sampleRun()
	run.Targets = []engine.TargetOutcome{
		{Kind: "repository", Target: "https://github.com/acme/api@main", Status: engine.TargetReached, Components: []string{"api", "web"}},
		{Kind: "repository", Target: "https://github.com/acme/api-archive@main", Status: engine.TargetFailed,
			Detail: "trivy-fs: git clone: Repository not found", Components: []string{"api"}},
	}
	var buf bytes.Buffer
	if err := RenderJSON(&buf, saga.Release{Version: "1"}, run, sampleVerdict(), ""); err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Targets []map[string]any `json:"targets"`
	}
	if err := json.Unmarshal(buf.Bytes(), &doc); err != nil {
		t.Fatal(err)
	}
	want := []map[string]any{
		{"kind": "repository", "target": "https://github.com/acme/api@main", "status": "reached", "components": []any{"api", "web"}},
		{"kind": "repository", "target": "https://github.com/acme/api-archive@main", "status": "failed",
			"detail": "trivy-fs: git clone: Repository not found", "components": []any{"api"}},
	}
	if !reflect.DeepEqual(doc.Targets, want) {
		t.Errorf("targets = %v, want %v", doc.Targets, want)
	}

	buf.Reset()
	if err := RenderJSON(&buf, saga.Release{Version: "1"}, sampleRun(), sampleVerdict(), ""); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(buf.String(), `"targets"`) {
		t.Errorf("a run with no targets printed the key:\n%s", buf.String())
	}
}

// A check the scan could not evaluate is named with its service and the reason, so a pipeline can
// tell an unread check from a clean one.
func TestRenderJSONCarriesUnreadChecks(t *testing.T) {
	run := sampleRun()
	run.UnreadChecks = []engine.UnreadChecks{
		{Component: "api", Control: "cloud", Group: "compute",
			Checks: []string{"compute_instance_public_ip"}, Reason: "denied compute.instances.list"},
		// Every check of the service read in part: an empty list of unread ones, not null.
		{Component: "web", Control: "cloud", Group: "efs",
			PartlyRead: []string{"efs_encryption_at_rest_enabled"}, Reason: "denied elasticfilesystem:DescribeAccessPoints"},
	}
	var buf bytes.Buffer
	if err := RenderJSON(&buf, saga.Release{Version: "1"}, run, sampleVerdict(), ""); err != nil {
		t.Fatal(err)
	}
	var doc struct {
		UnreadChecks []map[string]any `json:"unreadChecks"`
	}
	if err := json.Unmarshal(buf.Bytes(), &doc); err != nil {
		t.Fatal(err)
	}
	want := []map[string]any{
		{"component": "api", "control": "cloud", "service": "compute",
			"checks": []any{"compute_instance_public_ip"}, "reason": "denied compute.instances.list"},
		{"component": "web", "control": "cloud", "service": "efs", "checks": []any{},
			"partlyRead": []any{"efs_encryption_at_rest_enabled"}, "reason": "denied elasticfilesystem:DescribeAccessPoints"},
	}
	if !reflect.DeepEqual(doc.UnreadChecks, want) {
		t.Errorf("unreadChecks = %v, want %v", doc.UnreadChecks, want)
	}
}

// Each data refresh reaches the document, so the copy CI keeps can say what a slow run was waiting
// on; a run that refreshed nothing writes no key.
func TestDataRefreshReachesTheDocument(t *testing.T) {
	render := func(rs []engine.DataRefresh) map[string]any {
		t.Helper()
		run := engine.Result{Stats: engine.Stats{Duration: 16 * time.Second, DataRefresh: rs}}
		var buf bytes.Buffer
		if err := RenderJSON(&buf, saga.Release{Version: "1.0"}, run, sampleVerdict(), ""); err != nil {
			t.Fatal(err)
		}
		var doc struct {
			Stats map[string]any `json:"stats"`
		}
		if err := json.Unmarshal(buf.Bytes(), &doc); err != nil {
			t.Fatal(err)
		}
		return doc.Stats
	}
	stats := render([]engine.DataRefresh{
		{Scanner: "trivy", Data: []string{"vulnerability database"}, Took: 4340 * time.Millisecond},
		{Scanner: "grype", Took: 2 * time.Second, Failed: true},
	})
	got, _ := json.Marshal(stats["dataRefresh"])
	want := `[{"data":["vulnerability database"],"ms":4340,"scanner":"trivy"},{"failed":true,"ms":2000,"scanner":"grype"}]`
	if string(got) != want {
		t.Errorf("dataRefresh = %s\nwant %s", got, want)
	}
	if _, present := render(nil)["dataRefresh"]; present {
		t.Error("a run that refreshed nothing wrote a dataRefresh key")
	}
}

// Each data source reaches the document with the dates its tool reported, in UTC, and none it did
// not; a run whose scanners report nothing writes no key.
func TestScannerDataReachesTheDocument(t *testing.T) {
	render := func(ds []engine.ScannerData) map[string]any {
		t.Helper()
		run := engine.Result{Stats: engine.Stats{Data: ds}}
		var buf bytes.Buffer
		if err := RenderJSON(&buf, saga.Release{Version: "1.0"}, run, sampleVerdict(), ""); err != nil {
			t.Fatal(err)
		}
		var doc map[string]any
		if err := json.Unmarshal(buf.Bytes(), &doc); err != nil {
			t.Fatal(err)
		}
		return doc
	}
	cdt := time.FixedZone("CDT", -5*3600)
	doc := render([]engine.ScannerData{
		{Tool: "trivy", DataState: plugin.DataState{Name: "vulnerability database", Version: "schema 2",
			Published: time.Date(2026, 10, 10, 13, 59, 50, 0, cdt), Downloaded: time.Date(2026, 10, 11, 0, 2, 0, 0, time.UTC)}},
		{Tool: "grype", DataState: plugin.DataState{Name: "vulnerability database", TooOld: "the database is too old"}},
	})
	got, _ := json.Marshal(doc["scannerData"])
	want := `[{"data":"vulnerability database","downloaded":"2026-10-11T00:02:00Z","published":"2026-10-10T18:59:50Z","tool":"trivy","version":"schema 2"},` +
		`{"data":"vulnerability database","tooOld":"the database is too old","tool":"grype"}]`
	if string(got) != want {
		t.Errorf("scannerData = %s\nwant %s", got, want)
	}
	if _, present := render(nil)["scannerData"]; present {
		t.Error("a run whose scanners report nothing wrote a scannerData key")
	}
}

// A lookup made during the run that did not answer is in report.json with why and how many packages it
// was asked about, beside the datasets that answered, so a script reading it can tell the run from one
// that never asked.
func TestReportJSONRecordsALookupThatFailed(t *testing.T) {
	run := prioritizedRun()
	run.Consulted = []sarif.Consulted{
		{Signal: "kev", AsOf: "2026-10-30", Entries: 1},
		{Signal: "dependency-health", Entries: 1, Failed: "deps.dev: 503", Asked: 3},
	}
	var buf bytes.Buffer
	if err := RenderJSON(&buf, saga.Release{Version: "1"}, run, sampleVerdict(), ""); err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Consulted []sarif.Consulted `json:"consulted"`
	}
	if err := json.Unmarshal(buf.Bytes(), &doc); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(doc.Consulted, run.Consulted) {
		t.Errorf("consulted = %+v, want %+v", doc.Consulted, run.Consulted)
	}
	if !strings.Contains(buf.String(), `"failed": "deps.dev: 503"`) || !strings.Contains(buf.String(), `"asked": 3`) {
		t.Errorf("report.json does not spell the failure as results.sarif does:\n%s", buf.String())
	}

	buf.Reset()
	if err := RenderJSON(&buf, saga.Release{Version: "1"}, prioritizedRun(), sampleVerdict(), ""); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(buf.String(), `"consulted"`) {
		t.Error("a run that consulted nothing writes a consulted key")
	}
}

// Where components share a file, priorities keeps each component's copy in its band and says how
// many distinct findings they are. A suppressed copy is in neither.
func TestSummarizePrioritiesCountsDistinctFindingsWhereFilesAreShared(t *testing.T) {
	var results []sarif.Result
	for _, c := range []struct{ component, priority string }{{"api", "P1"}, {"worker", "P3"}} {
		for _, line := range []int{3, 9} {
			results = append(results, sarif.Result{Tool: "gosec", RuleID: "G115", Level: sarif.LevelWarning,
				Component: c.component, Priority: c.priority, Location: sarif.Location{URI: "shared/conv.go", StartLine: line}})
		}
	}
	results = append(results, sarif.Result{Tool: "gosec", RuleID: "G115", Level: sarif.LevelWarning, Component: "cron",
		Priority: "P2", Location: sarif.Location{URI: "shared/conv.go", StartLine: 20},
		Suppression: &sarif.Suppression{Justification: "test"}})
	run := engine.Result{Controls: map[string]plugin.ControlResult{"sast": {Report: sarif.Report{Results: results}}}}
	counts, _, _ := summarizePriorities(run, "")
	if counts == nil || counts.P1 != 2 || counts.P3 != 2 || counts.Distinct != 2 {
		t.Fatalf("priorities = %+v, want 2 P1, 2 P3 and 2 distinct", counts)
	}

	single := engine.Result{Controls: map[string]plugin.ControlResult{"sast": {Report: sarif.Report{Results: results[:1]}}}}
	if counts, _, _ := summarizePriorities(single, ""); counts == nil || counts.Distinct != 0 {
		t.Errorf("priorities = %+v, want distinct left out where nothing is counted twice", counts)
	}
}

// One advisory two components reach by two call paths, which govulncheck's message ends with, is one
// distinct finding.
func TestSummarizePrioritiesCountsOneAdvisoryWithTwoCallPathsOnce(t *testing.T) {
	var results []sarif.Result
	for component, path := range map[string]string{"scheduler": "main.main → http.Get", "admission": "webhook.serve → http.Do"} {
		results = append(results, sarif.Result{Tool: "govulncheck", RuleID: "CVE-2025-22870", Level: sarif.LevelWarning, Priority: "P2",
			Message:   "golang.org/x/net: proxy bypass (GO-2025-3503), reachable: " + path,
			Component: component, Location: sarif.Location{URI: "go.mod", StartLine: 12},
			Package: &sarif.Package{Name: "golang.org/x/net", Version: "v0.30.0", PURL: "pkg:golang/golang.org/x/net@v0.30.0"}})
	}
	run := engine.Result{Controls: map[string]plugin.ControlResult{"sca": {Report: sarif.Report{Results: results}}}}
	if counts, _, _ := summarizePriorities(run, ""); counts == nil || counts.P2 != 2 || counts.Distinct != 1 {
		t.Errorf("priorities = %+v, want 2 P2 and 1 distinct", counts)
	}
}
