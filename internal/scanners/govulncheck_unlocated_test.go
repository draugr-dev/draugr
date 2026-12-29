package scanners

import (
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/draugr-dev/draugr/pkg/plugin"
	"github.com/draugr-dev/draugr/pkg/sarif"
)

// unlocatedRun is a run in which one function of m is called, under an advisory with the
// ecosystem_specific given.
func unlocatedRun(specific string) []byte {
	return []byte(fmt.Sprintf(`{"config":{"scan_level":"symbol","scan_mode":"source"}}
{"SBOM":{"roots":["app"],"modules":[{"path":"app"},{"path":"m"}]}}
{"osv":{"id":"GO-1","aliases":["CVE-1"],"summary":"a flaw","affected":[{"package":{"name":"m"},"ecosystem_specific":%s}]}}
{"finding":{"osv":"GO-1","trace":[{"module":"m","version":"v1.0.0"}]}}
{"finding":{"osv":"GO-1","trace":[
 {"module":"m","version":"v1.0.0","package":"m/api","function":"init"},
 {"module":"app","package":"app","function":"main","position":{"filename":"cmd/main.go","line":3}}]}}
`, specific))
}

func TestACallIntoAModuleIsReachableOnlyWhereTheAdvisorySaysWhereTheFlawIs(t *testing.T) {
	for name, c := range map[string]struct {
		specific string
		want     sarif.ReachabilityState
	}{
		"a function":                    {`{"imports":[{"path":"m/api","symbols":["init"]}]}`, sarif.ReachabilityReachable},
		"a package and no function":     {`{"imports":[{"path":"m/api"}]}`, sarif.ReachabilityReachable},
		"neither":                       {`{}`, sarif.ReachabilityUnknown},
		"neither, with the key present": {`{"imports":[]}`, sarif.ReachabilityUnknown},
	} {
		t.Run(name, func(t *testing.T) {
			report, err := parseGovulncheck(unlocatedRun(c.specific), "", plugin.Config{})
			if err != nil || len(report.Results) != 1 {
				t.Fatalf("results = %+v, %v; want one", report.Results, err)
			}
			res := report.Results[0]
			r := res.Reachability
			if r.State != c.want {
				t.Fatalf("state = %q, want %q", r.State, c.want)
			}
			if c.want == sarif.ReachabilityReachable {
				if len(r.Paths) != 1 || r.Reason != "" || r.UsedFrom != nil {
					t.Errorf("reachability = %+v, want its path and no reason", r)
				}
				return
			}
			if len(r.Paths) != 0 || r.Reason != usedNoFunctionNamed || !slices.Equal(r.UsedFrom, []string{"cmd/main.go"}) {
				t.Errorf("reachability = %+v, want no path, the reason and the file that uses the module", r)
			}
			if !strings.Contains(res.Message, usedNoFunctionNamed) || strings.Contains(res.Message, "reachable:") {
				t.Errorf("message = %q, want the reason and no path", res.Message)
			}
			if got := r.RankAt(sarif.SeverityHigh); got != sarif.SeverityHigh {
				t.Errorf("ranked at %q, want the severity it had", got)
			}
		})
	}
}

func TestAnAdvisoryIsAskedAboutTheModuleItIsFor(t *testing.T) {
	msgs, err := decodeGovulncheckStream(unlocatedRun(`{}`))
	if err != nil {
		t.Fatal(err)
	}
	advisory := msgs[2].OSV
	if !namesWhere(nil, "m") || !namesWhere(advisory, "another") {
		t.Error("a module the run printed no advisory for was called unlocated")
	}
	if namesWhere(advisory, "m") {
		t.Error("an advisory naming nothing was taken to say where the flaw is")
	}
}

// Another platform's code can use a module the machine's own build never calls. That use must keep
// the finding from being lowered, though the advisory leaves nothing to call reachable.
func TestAModuleAnotherPlatformUsesIsNotLowered(t *testing.T) {
	result := func(r sarif.Reachability) sarif.Result {
		return sarif.Result{RuleID: "CVE-1", Package: &sarif.Package{Name: "m"}, Location: sarif.Location{URI: "go.mod"}, Reachability: &r}
	}
	unreachable := result(sarif.Reachability{State: sarif.ReachabilityUnreachable, Method: sarif.MethodCallGraph})
	reachable := result(sarif.Reachability{State: sarif.ReachabilityReachable})
	used := func(platforms ...string) sarif.Result {
		return result(sarif.Reachability{State: sarif.ReachabilityUnknown, UsedFrom: []string{"main.go"}, Platforms: platforms})
	}
	state := func(rs []sarif.Result) *sarif.Reachability {
		t.Helper()
		if len(rs) != 1 {
			t.Fatalf("%d results, want one", len(rs))
		}
		return rs[0].Reachability
	}
	if got := state(withPlatformVerdicts([]sarif.Result{unreachable}, []sarif.Result{used("windows/amd64")})); got.State != sarif.ReachabilityUnknown {
		t.Errorf("state = %q, want the other platform's use to replace unreachable", got.State)
	}
	if got := state(withPlatformVerdicts([]sarif.Result{reachable}, []sarif.Result{used("windows/amd64")})); got.State != sarif.ReachabilityReachable {
		t.Errorf("state = %q, want the host's call path kept", got.State)
	}
	if got := state(withPlatformVerdicts([]sarif.Result{used()}, []sarif.Result{unreachable})); got.State != sarif.ReachabilityUnknown {
		t.Errorf("state = %q, want the host's use kept", got.State)
	}
	both := state(withPlatformVerdicts([]sarif.Result{unreachable}, []sarif.Result{used("windows/amd64"), used("darwin/arm64")}))
	if !slices.Equal(both.Platforms, []string{"windows/amd64", "darwin/arm64"}) {
		t.Errorf("platforms = %v, want both", both.Platforms)
	}
}

// govulncheck lists the paths it found in a different order on each run.
func TestCallPathsKeepOneOrderBetweenRuns(t *testing.T) {
	path := func(files ...string) govulncheckFinding {
		f := govulncheckFinding{Trace: []govulncheckFrame{{Module: "m", Function: "Parse"}}}
		for _, file := range files {
			frame := govulncheckFrame{Module: "app", Function: "main"}
			frame.Position = &struct {
				Filename string `json:"filename"`
				Line     int    `json:"line"`
			}{Filename: file, Line: 1}
			f.Trace = append(f.Trace, frame)
		}
		return f
	}
	one := []govulncheckFinding{path("b.go"), path("x.go", "a.go"), path("a.go")}
	other := []govulncheckFinding{one[1], one[2], one[0]}
	var first []string
	for _, p := range govulncheckPaths(one) {
		first = append(first, p.EntryFile())
	}
	if !slices.Equal(first, []string{"a.go", "b.go", "a.go"}) {
		t.Errorf("paths start in %v, want the shortest first and then by file", first)
	}
	if a, b := fmt.Sprint(govulncheckPaths(one)), fmt.Sprint(govulncheckPaths(other)); a != b {
		t.Errorf("the order follows the scanner's:\n%s\n%s", a, b)
	}

	msgs, err := decodeGovulncheckStream(unlocatedRun(`{}`))
	if err != nil {
		t.Fatal(err)
	}
	for _, findings := range [][]govulncheckFinding{one, other} {
		rs := govulncheckResults(govulncheckKey{"GO-1", "m"}, findings, msgs[2].OSV, nil, "symbol", "")
		if got := rs[0].Reachability.UsedFrom; !slices.Equal(got, []string{"a.go", "b.go"}) {
			t.Errorf("usedFrom = %v, want each file once, sorted", got)
		}
	}
}
