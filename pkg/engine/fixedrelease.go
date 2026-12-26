package engine

import (
	"github.com/draugr-dev/draugr/internal/upgrade"
	"github.com/draugr-dev/draugr/pkg/plugin"
	"github.com/draugr-dev/draugr/pkg/sarif"
)

// nameFixedReleases sets, on each finding whose package has a fix, the one release that clears it.
//
// A scanner may name one fix per release line, and choosing between them takes the order of the
// package's own ecosystem. The run records the choice so that a tool reading the report gives the
// release the console prints without ordering versions itself.
//
// Whatever an imported file wrote there is replaced, so the field always holds this run's choice.
func nameFixedReleases(controls map[string]plugin.ControlResult) {
	// A repository's findings are in a few packages and versions, so each is worked out once.
	type asked struct{ purl, ecosystem, version, fixed string }
	chosen := map[asked]string{}
	for _, cr := range controls {
		for i := range cr.Report.Results {
			pkg := cr.Report.Results[i].Package
			if pkg == nil {
				continue
			}
			key := asked{pkg.PURL, pkg.Ecosystem, pkg.Version, pkg.FixedVersion}
			release, seen := chosen[key]
			if !seen {
				release = upgrade.Target([]*sarif.Package{pkg})
				chosen[key] = release
			}
			if release == pkg.FixedRelease {
				continue
			}
			// A copy, because a scanner may hand several findings the same package value.
			named := *pkg
			named.FixedRelease = release
			cr.Report.Results[i].Package = &named
		}
	}
}
