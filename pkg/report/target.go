package report

import (
	"github.com/draugr-dev/draugr/internal/upgrade"
	"github.com/draugr-dev/draugr/pkg/sarif"
)

// upgradeTarget is the lowest release that clears every finding in an upgrade, or "" when no one
// release can be named (upgrade.Target).
func upgradeTarget(findings []finding) string {
	return upgrade.Target(packagesOf(findings))
}

// packagesOf is the package each finding is about, nil for a finding about none.
func packagesOf(findings []finding) []*sarif.Package {
	pkgs := make([]*sarif.Package, len(findings))
	for i, f := range findings {
		pkgs[i] = f.pkg
	}
	return pkgs
}

// fixesOf is the releases one finding names as fixing it.
func fixesOf(f finding) []string {
	return upgrade.Fixes(f.pkg.FixedVersion)
}
