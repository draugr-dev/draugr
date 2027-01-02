package engine

import (
	"context"
	"errors"
	"testing"

	"github.com/draugr-dev/draugr/pkg/plugin"
	"github.com/draugr-dev/draugr/pkg/saga"
	"github.com/draugr-dev/draugr/pkg/sarif"
)

// coverageScanner finds something in the api component's target and nothing to analyze in web's,
// and names the database it read either way, as gosec and govulncheck do.
type coverageScanner struct{}

func (coverageScanner) Info() plugin.ScannerInfo { return plugin.ScannerInfo{Name: "cov"} }
func (coverageScanner) Scan(_ context.Context, t plugin.Target, _ plugin.Config) (sarif.Report, error) {
	rep := sarif.Report{Tool: "cov", Provenance: []sarif.Provenance{
		{Tool: "cov", Fields: []sarif.Field{{Key: "database", Value: "2026-10-04"}}},
	}}
	if t.(plugin.ImageTarget).Ref == "web" {
		rep.Provenance = append(rep.Provenance, sarif.Provenance{Tool: "cov",
			Fields: []sarif.Field{{Key: "coverage", Value: "no go.mod found, so nothing here was analyzed"}}})
		return rep, nil
	}
	rep.Results = []sarif.Result{{RuleID: "G101", Level: sarif.LevelError, Location: sarif.Location{URI: "main.go"}}}
	return rep, nil
}

// A coverage note is true of the target one job read. Two components, one with nothing to analyze:
// the note carries that component, and what is true of the tool wherever it ran is still one entry.
func TestACoverageNoteCarriesItsComponent(t *testing.T) {
	reg := NewRegistry()
	reg.RegisterController(fakeController{name: "sast", scope: plugin.ScopeComponent, scanner: "cov"})
	reg.RegisterScanner(coverageScanner{})
	model := saga.Model{
		Config:     saga.Config{Controls: map[string]saga.ControllerSettings{"sast": {"enabled": true}}},
		Components: []saga.Component{{Name: "api"}, {Name: "web"}},
	}
	res, err := New(reg).Run(context.Background(), model)
	if err != nil {
		t.Fatal(err)
	}
	var coverage, database []sarif.Provenance
	for _, p := range res.Controls["sast"].Report.Provenance {
		switch p.Fields[0].Key {
		case "coverage":
			coverage = append(coverage, p)
		case "database":
			database = append(database, p)
		}
	}
	if len(coverage) != 1 || coverage[0].Component != "web" {
		t.Errorf("coverage = %+v, want one note, about web", coverage)
	}
	if len(database) != 1 || database[0].Component != "" {
		t.Errorf("database = %+v, want one entry for the tool, with no component", database)
	}
}

// coveredTreeScanner is an analyzer: nothing to analyze in the tree named none, an error on the one named
// broken, and a clean analysis of any other.
type coveredTreeScanner struct{}

func (coveredTreeScanner) Info() plugin.ScannerInfo {
	return plugin.ScannerInfo{Name: "cov", Reachability: true}
}
func (coveredTreeScanner) Scan(_ context.Context, t plugin.Target, _ plugin.Config) (sarif.Report, error) {
	rep := sarif.Report{Tool: "cov"}
	switch t.(plugin.ImageTarget).Ref {
	case "none":
		rep.Provenance = []sarif.Provenance{{Tool: "cov", Fields: []sarif.Field{{Key: "coverage", Value: "no go.mod found"}}}}
	case "broken":
		return sarif.Report{}, errors.New("no go is on PATH")
	}
	return rep, nil
}

// "no go.mod found" is said of a component only where none of its trees has one: a tree the analyzer
// read, or failed on, had something in it.
func TestACoverageNoteStandsOnlyWhereNoTreeHadAnything(t *testing.T) {
	for name, tc := range map[string]struct {
		trees []string
		noted bool
	}{
		"only trees with nothing":   {[]string{"none"}, true},
		"one analyzed beside it":    {[]string{"none", "module"}, false},
		"one that failed beside it": {[]string{"none", "broken"}, false},
	} {
		t.Run(name, func(t *testing.T) {
			reg := NewRegistry()
			reg.RegisterScanner(coveredTreeScanner{})
			e := New(reg)
			var planned []PlannedJob
			var reports []*sarif.Report
			for _, component := range []string{"api", "other"} {
				trees := tc.trees
				if component == "other" {
					trees = []string{"none"}
				}
				for _, tree := range trees {
					target := plugin.ImageTarget{Ref: tree}
					pj := PlannedJob{Control: "sca", Component: component, Job: plugin.ScanJob{Scanner: "cov", Target: target}}
					planned = append(planned, pj)
					rep, err := coveredTreeScanner{}.Scan(context.Background(), target, nil)
					if err != nil {
						reports = append(reports, nil)
						continue
					}
					rep = e.stampJobFields(rep, pj)
					reports = append(reports, &rep)
				}
			}
			e.settleCoverageNotes(planned, reports)
			noted := map[string]bool{}
			for _, r := range reports {
				if r == nil {
					continue
				}
				for _, p := range r.Provenance {
					if statesCoverage(p) {
						noted[p.Component] = true
					}
				}
			}
			if noted["api"] != tc.noted {
				t.Errorf("api noted = %v, want %v", noted["api"], tc.noted)
			}
			if !noted["other"] {
				t.Error("a component with no module lost its note to another component's")
			}
		})
	}
}
