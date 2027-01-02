package engine

import (
	"testing"

	"github.com/draugr-dev/draugr/pkg/plugin"
	"github.com/draugr-dev/draugr/pkg/sarif"
)

// goAdvisory is one advisory in golang.org/x/net 0.30.0, as tool reports it in component.
func goAdvisory(tool, component, file, message string) sarif.Result {
	r := sarif.Result{
		Tool: tool, RuleID: "CVE-2025-22870-golang.org/x/net", Level: sarif.LevelWarning, Message: message,
		Component: component, Repository: "r1", Priority: "P2", Location: sarif.Location{URI: file, StartLine: 12},
		Package: &sarif.Package{Name: "golang.org/x/net", Version: "v0.30.0", Ecosystem: "gomod",
			PURL: "pkg:golang/golang.org/x/net@v0.30.0"},
	}
	if tool == "govulncheck" {
		r.RuleID = "CVE-2025-22870"
		r.Package.Version, r.Package.PURL = "0.30.0", "pkg:golang/golang.org/x/net@0.30.0"
	}
	return r
}

// npmAdvisory is one advisory in one package and version, held by lockfile.
func npmAdvisory(component, lockfile string) sarif.Result {
	return sarif.Result{
		Tool: "trivy", RuleID: "CVE-2024-21538", Level: sarif.LevelError, Message: "cross-spawn: ReDoS",
		Component: component, Repository: "r1", Priority: "P1", Location: sarif.Location{URI: lockfile, StartLine: 40},
		Package: &sarif.Package{Name: "cross-spawn", Version: "7.0.3", Ecosystem: "npm", PURL: "pkg:npm/cross-spawn@7.0.3"},
	}
}

func codeFinding(component, repository, file string) sarif.Result {
	return sarif.Result{Tool: "gosec", RuleID: "G115", Level: sarif.LevelWarning, Message: "integer overflow",
		Component: component, Repository: repository, Priority: "P3", Location: sarif.Location{URI: file, StartLine: 3}}
}

// with returns r changed by f.
func with(r sarif.Result, f func(*sarif.Result)) sarif.Result {
	f(&r)
	return r
}

func TestDistinctFindings(t *testing.T) {
	const net = "golang.org/x/net: proxy bypass (GO-2025-3503)"
	for name, tc := range map[string]struct {
		results []sarif.Result
		want    int
	}{
		"a file two components hold": {[]sarif.Result{
			codeFinding("api", "r1", "shared/conv.go"), codeFinding("worker", "r1", "shared/conv.go")}, 1},
		"one advisory reached by two call paths": {[]sarif.Result{
			goAdvisory("govulncheck", "scheduler", "go.mod", net+", reachable: main.main → http.Get"),
			goAdvisory("govulncheck", "admission", "go.mod", net+", reachable: webhook.serve → http.Do")}, 1},
		"one advisory from two scanners": {[]sarif.Result{
			goAdvisory("trivy", "api", "go.mod", "x/net: proxy bypass"),
			goAdvisory("trivy", "worker", "go.mod", "x/net: proxy bypass"),
			goAdvisory("govulncheck", "cli", "go.mod", net+", reachable: main.main → http.Get")}, 1},
		"one package and version in two lockfiles": {[]sarif.Result{
			npmAdvisory("admin", "admin/package-lock.json"), npmAdvisory("web", "web/package-lock.json")}, 1},
		"two versions of one package": {[]sarif.Result{
			npmAdvisory("admin", "admin/package-lock.json"),
			with(npmAdvisory("web", "web/package-lock.json"), func(r *sarif.Result) {
				r.Package = &sarif.Package{Name: "cross-spawn", Version: "6.0.5", Ecosystem: "npm", PURL: "pkg:npm/cross-spawn@6.0.5"}
			})}, 2},
		"two repositories": {[]sarif.Result{
			codeFinding("api", "r1", "conv.go"), codeFinding("worker", "r2", "conv.go"),
			npmAdvisory("api", "package-lock.json"),
			with(npmAdvisory("worker", "package-lock.json"), func(r *sarif.Result) { r.Repository = "r2" })}, 4},
		"two images": {[]sarif.Result{
			with(npmAdvisory("api", "app/package.json"), func(r *sarif.Result) { r.Repository, r.Image = "", "api:1" }),
			with(npmAdvisory("worker", "app/package.json"), func(r *sarif.Result) { r.Repository, r.Image = "", "worker:1" })}, 2},
		"findings that do not count": {[]sarif.Result{
			npmAdvisory("admin", "admin/package-lock.json"), npmAdvisory("web", "web/package-lock.json"),
			with(codeFinding("api", "r1", "a.go"), func(r *sarif.Result) { r.Suppression = &sarif.Suppression{Justification: "test"} }),
			with(codeFinding("api", "r1", "b.go"), func(r *sarif.Result) { r.Correlation = &sarif.Correlation{CountedUnder: "x"} }),
			with(codeFinding("api", "r1", "c.go"), func(r *sarif.Result) { r.Priority = "" })}, 1},
		"one component": {[]sarif.Result{
			codeFinding("api", "r1", "a.go"), codeFinding("api", "r1", "b.go")}, 2},
		"nothing": {nil, 0},
	} {
		t.Run(name, func(t *testing.T) {
			controls := map[string]plugin.ControlResult{"c": {Report: sarif.Report{Results: tc.results}}}
			if got := DistinctFindings(controls); got != tc.want {
				t.Errorf("distinct = %d, want %d", got, tc.want)
			}
		})
	}
}

// Counting reads the findings the report renders next, so it leaves their component, their
// correlation and the control's summary as they were.
func TestDistinctFindingsLeavesTheRunAsItWas(t *testing.T) {
	copied := &sarif.Correlation{AlsoFoundBy: []sarif.Observation{{Tool: "grype"}}}
	results := []sarif.Result{npmAdvisory("admin", "admin/package-lock.json"), npmAdvisory("web", "web/package-lock.json")}
	results[0].Correlation = copied
	controls := map[string]plugin.ControlResult{"sca": {Summary: plugin.Summary{Errors: 7}, Report: sarif.Report{Results: results}}}
	if got := DistinctFindings(controls); got != 1 {
		t.Fatalf("distinct = %d, want 1", got)
	}
	if results[0].Component != "admin" || results[0].Correlation != copied || results[1].Correlation != nil ||
		controls["sca"].Summary.Errors != 7 {
		t.Errorf("the run changed: %+v %+v", results, controls["sca"].Summary)
	}
}
