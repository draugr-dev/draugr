package engine

import (
	"github.com/draugr-dev/draugr/pkg/plugin"
	"github.com/draugr-dev/draugr/pkg/sarif"
)

// DistinctFindings is how many findings a run's priority bands would count if every component were
// one: the ranked findings that count, with a flaw several components report counted once.
//
// Each component reports the findings in its files at its own band, so the bands count a flaw in a
// shared file once per component. This is asked of the same correlation that decides what counts
// within a component rather than of a key of its own. Two components can hold one flaw's copies in
// two lockfiles, from two scanners, or with two call paths, and correlation already knows each of
// those is one flaw.
//
// Read after applyCorrelation, whose marks say which findings count, and never written back: the
// findings keep their components and their bands.
func DistinctFindings(controls map[string]plugin.ControlResult) int {
	total := 0
	components := map[string]bool{}
	merged := make(map[string]plugin.ControlResult, len(controls))
	for name, cr := range controls {
		var kept []sarif.Result
		seen := map[string]bool{}
		for _, res := range cr.Report.Results {
			if res.Priority == "" || res.Correlated() || res.Suppressed() {
				continue
			}
			total++
			components[res.Component] = true
			res.Component, res.Correlation = "", nil
			// One scanner's finding in a file two components hold, which merging one component's
			// reports would have kept once (sarif.Merge).
			key := res.Fingerprint() + res.Image
			if seen[key] {
				continue
			}
			seen[key] = true
			kept = append(kept, res)
		}
		merged[name] = plugin.ControlResult{Report: sarif.Report{Results: kept, Rules: cr.Report.Rules}}
	}
	// Correlation has already counted each flaw once within a component.
	if len(components) < 2 {
		return total
	}
	applyCorrelation(merged)
	n := 0
	for _, cr := range merged {
		for _, res := range cr.Report.Results {
			if !res.Correlated() {
				n++
			}
		}
	}
	return n
}
