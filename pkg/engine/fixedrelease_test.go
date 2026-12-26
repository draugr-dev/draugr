package engine

import (
	"context"
	"testing"

	"github.com/draugr-dev/draugr/pkg/plugin"
	"github.com/draugr-dev/draugr/pkg/saga"
	"github.com/draugr-dev/draugr/pkg/sarif"
)

// Two components install one package at different versions, so each finding's release is the lowest
// that clears its own version, and a package value two findings share is not changed under either.
func TestEachFindingNamesTheReleaseThatClearsIt(t *testing.T) {
	const lines = "6.10.3, 6.9.7, 6.8.3, 6.7.3, 6.6.1"
	shared := &sarif.Package{Name: "qs", Version: "6.7.0", FixedVersion: lines, PURL: "pkg:npm/qs@6.7.0"}
	controls := map[string]plugin.ControlResult{
		"sca": {Report: sarif.Report{Results: []sarif.Result{
			{RuleID: "CVE-2022-24999", Component: "web", Package: shared},
			{RuleID: "CVE-2022-24999", Component: "worker", Package: shared},
			{RuleID: "CVE-2022-24999", Component: "api", Package: &sarif.Package{Name: "qs", Version: "6.9.1", FixedVersion: lines, PURL: "pkg:npm/qs@6.9.1"}},
			{RuleID: "CVE-1", Package: &sarif.Package{Name: "qs", Version: "6.7.0", PURL: "pkg:npm/qs@6.7.0"}},
		}}},
		"images": {Report: sarif.Report{Results: []sarif.Result{
			{RuleID: "no-package"},
			{RuleID: "unordered", Package: &sarif.Package{Name: "x", Version: "1.0", FixedVersion: "2.0, 1.5", FixedRelease: "2.0"}},
		}}},
	}
	nameFixedReleases(controls)
	for control, want := range map[string][]string{"sca": {"6.7.3", "6.7.3", "6.9.7", ""}, "images": {"", ""}} {
		for i, res := range controls[control].Report.Results {
			got := ""
			if res.Package != nil {
				got = res.Package.FixedRelease
			}
			if got != want[i] {
				t.Errorf("%s finding %d (%s): fixed release %q, want %q", control, i, res.RuleID, got, want[i])
			}
		}
	}
	if shared.FixedRelease != "" || shared.FixedVersion != lines {
		t.Errorf("the scanner's own package value changed: %+v", shared)
	}
}

// severalFixesScanner reports one flaw whose fix the scanner lists once per release line.
type severalFixesScanner struct{}

func (severalFixesScanner) Info() plugin.ScannerInfo { return plugin.ScannerInfo{Name: "s"} }
func (severalFixesScanner) Scan(context.Context, plugin.Target, plugin.Config) (sarif.Report, error) {
	return sarif.Report{Tool: "s", Results: []sarif.Result{{
		RuleID: "CVE-2023-30861", Level: sarif.LevelError, Location: sarif.Location{URI: "requirements.txt"},
		Package: &sarif.Package{Name: "flask", Version: "2.0.1", FixedVersion: "2.3.2, 2.2.5", PURL: "pkg:pypi/flask@2.0.1"},
	}}}, nil
}

// A field nothing sets is absent from every report with every other test passing, so this drives a
// scan of two components rather than the step on its own.
func TestAScanNamesTheFixedRelease(t *testing.T) {
	reg := NewRegistry()
	reg.RegisterController(fakeController{name: "images", scope: plugin.ScopeComponent, scanner: "s"})
	reg.RegisterScanner(severalFixesScanner{})
	res, err := New(reg).Run(context.Background(), saga.Model{
		Release:    saga.Release{Version: "1"},
		Config:     saga.Config{Controls: map[string]saga.ControllerSettings{"images": {"enabled": true}}},
		Components: []saga.Component{{Name: "a"}, {Name: "b"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	results := res.Controls["images"].Report.Results
	if len(results) != 2 {
		t.Fatalf("%d findings, want one for each component", len(results))
	}
	for _, r := range results {
		if r.Package.FixedRelease != "2.2.5" || r.Package.FixedVersion != "2.3.2, 2.2.5" {
			t.Errorf("%s: fixed release %q of %q, want 2.2.5 with the scanner's list kept", r.Component, r.Package.FixedRelease, r.Package.FixedVersion)
		}
	}
}
