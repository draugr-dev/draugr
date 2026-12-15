package engine

import (
	"context"
	"errors"
	"slices"
	"testing"

	"github.com/draugr-dev/draugr/internal/netpolicy"
	"github.com/draugr-dev/draugr/pkg/dephealth"
	"github.com/draugr-dev/draugr/pkg/plugin"
	"github.com/draugr-dev/draugr/pkg/saga"
	"github.com/draugr-dev/draugr/pkg/sarif"
)

// packageScanner reports one finding in a package named after the component it scanned, so two
// components ask about two packages.
type packageScanner struct{ name string }

func (s packageScanner) Info() plugin.ScannerInfo { return plugin.ScannerInfo{Name: s.name} }

func (s packageScanner) Scan(_ context.Context, target plugin.Target, _ plugin.Config) (sarif.Report, error) {
	return sarif.Report{Tool: s.name, Results: []sarif.Result{{
		RuleID: "CVE-1", Level: sarif.LevelWarning, Location: sarif.Location{URI: target.Identity()},
		Package: &sarif.Package{Name: target.Identity(), Version: "1.0.0", PURL: "pkg:npm/" + target.Identity() + "@1.0.0"},
	}}}, nil
}

// healthRun scans two components with a resolver that answers as given, beside a KEV feed the
// caller recorded, and returns what the run says it consulted and what it asked about.
func healthRun(t *testing.T, known map[string]dephealth.Package, resolveErr error) ([]sarif.Consulted, []string) {
	t.Helper()
	res, asked := healthResult(t, known, resolveErr)
	return res.Consulted, asked
}

// healthResult is healthRun's run whole, for a test that reads more of it than what was consulted.
// asked is nil when the resolver was never called.
func healthResult(t *testing.T, known map[string]dephealth.Package, resolveErr error) (Result, []string) {
	t.Helper()
	reg := NewRegistry()
	reg.RegisterController(fakeController{name: "sca", scope: plugin.ScopeComponent, scanner: "pkgs"})
	reg.RegisterScanner(packageScanner{name: "pkgs"})
	m := saga.Model{
		Release:    saga.Release{Version: "1"},
		Config:     saga.Config{Controls: map[string]saga.ControllerSettings{"sca": {"enabled": true}}},
		Components: []saga.Component{{Name: "api"}, {Name: "web"}},
	}
	src := dephealth.New(nil, "")
	var asked []string
	resolve := func(_ context.Context, purls []string) error {
		asked = purls
		if known != nil {
			src.Load(known, "2026-10-31") // a lookup that fails part-way loads what it was answered
		}
		return resolveErr
	}
	feeds := []sarif.Consulted{{Signal: "kev", AsOf: "2026-10-30", Entries: 1}}
	res, err := New(reg, WithConsulted(feeds), WithDependencyHealth(resolve, src)).Run(context.Background(), m)
	if err != nil {
		t.Fatal(err)
	}
	if len(feeds) != 1 {
		t.Errorf("the caller's consulted list was written to: %+v", feeds)
	}
	return res, asked
}

// A lookup that answered is recorded beside the feeds, with the day and how many packages it knew,
// whether or not it raised anything: neither package here is deprecated or malicious.
func TestADependencyHealthLookupIsRecordedAsConsulted(t *testing.T) {
	known := map[string]dephealth.Package{"pkg:npm/api@1.0.0": {}, "pkg:npm/web@1.0.0": {}}
	consulted, asked := healthRun(t, known, nil)
	if !slices.Equal(asked, []string{"pkg:npm/api@1.0.0", "pkg:npm/web@1.0.0"}) {
		t.Errorf("asked about %v, want both components' packages", asked)
	}
	want := []sarif.Consulted{
		{Signal: "kev", AsOf: "2026-10-30", Entries: 1},
		{Signal: dephealth.DatasetName, AsOf: "2026-10-31", Entries: 2},
	}
	if !slices.Equal(consulted, want) {
		t.Errorf("consulted = %+v, want %+v", consulted, want)
	}
}

// A lookup that answered and knew none of the packages consulted nothing, and the run does not
// claim it did.
func TestADependencyHealthLookupThatKnewNothingIsNotRecorded(t *testing.T) {
	consulted, _ := healthRun(t, map[string]dephealth.Package{}, nil)
	if len(consulted) != 1 || consulted[0].Signal != "kev" {
		t.Errorf("consulted = %+v, want only the feeds the caller recorded", consulted)
	}
}

// A lookup that failed is recorded with why, beside the feeds, so a report can tell "checked and
// nothing was raised" from "could not check"; one that failed part-way also counts what it answered.
func TestAFailedDependencyHealthLookupIsRecordedWithWhy(t *testing.T) {
	for name, tc := range map[string]struct {
		known map[string]dephealth.Package
		want  sarif.Consulted
	}{
		"failed": {want: sarif.Consulted{Signal: dephealth.DatasetName, Failed: "deps.dev: 503", Asked: 2}},
		"failed part-way": {
			known: map[string]dephealth.Package{"pkg:npm/api@1.0.0": {}},
			want:  sarif.Consulted{Signal: dephealth.DatasetName, AsOf: "2026-10-31", Entries: 1, Failed: "deps.dev: 503", Asked: 2},
		},
	} {
		consulted, _ := healthRun(t, tc.known, errors.New("deps.dev: 503"))
		want := []sarif.Consulted{{Signal: "kev", AsOf: "2026-10-30", Entries: 1}, tc.want}
		if !slices.Equal(consulted, want) {
			t.Errorf("%s: consulted = %+v, want %+v", name, consulted, want)
		}
	}
}

// The lookup sends every package the run found to deps.dev, so a run that asked lists that among its
// effects as a disclosure, as it lists a scanner's, whether the lookup answered in full, in part or
// not at all: a request that failed may still have reached the service.
func TestADependencyHealthLookupIsListedAsADisclosure(t *testing.T) {
	want := plugin.Effect{Kind: plugin.EffectDisclosure, Detail: dephealth.Disclosure}
	for name, tc := range map[string]struct {
		known map[string]dephealth.Package
		err   error
	}{
		"answered":     {known: map[string]dephealth.Package{"pkg:npm/api@1.0.0": {}}},
		"knew nothing": {known: map[string]dephealth.Package{}},
		"failed":       {err: errors.New("deps.dev: 503")},
	} {
		res, _ := healthResult(t, tc.known, tc.err)
		if !slices.Equal(res.Effects, []plugin.Effect{want}) {
			t.Errorf("%s: effects = %+v, want only %+v", name, res.Effects, want)
		}
	}
}

// Under --offline the lookup sends nothing: the resolver is never called, the run lists no
// disclosure, and the dataset is recorded as not asked and why, with how many packages it would have
// been asked about, so the report says the signals were not read rather than leaving them out.
func TestAnOfflineRunDoesNotAskDependencyHealth(t *testing.T) {
	netpolicy.SetOffline(true)
	t.Cleanup(func() { netpolicy.SetOffline(false) })
	res, asked := healthResult(t, map[string]dephealth.Package{"pkg:npm/api@1.0.0": {}}, nil)
	if asked != nil {
		t.Errorf("the resolver was asked about %v under --offline", asked)
	}
	if len(res.Effects) != 0 {
		t.Errorf("effects = %+v, want none: nothing was sent", res.Effects)
	}
	want := []sarif.Consulted{
		{Signal: "kev", AsOf: "2026-10-30", Entries: 1},
		{Signal: dephealth.DatasetName, Asked: 2, Offline: true, Failed: "not asked, because " + netpolicy.Because()},
	}
	if !slices.Equal(res.Consulted, want) {
		t.Errorf("consulted = %+v, want %+v", res.Consulted, want)
	}
}
