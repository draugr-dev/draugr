package mcp

import (
	"testing"

	"github.com/draugr-dev/draugr/pkg/sarif"
)

// An assistant asked why a Go finding is P3 reads which binaries were compared and what each has.
func TestAFindingCarriesWhatItsImagesInstall(t *testing.T) {
	res := sarif.Result{RuleID: "GO-2024-2687", Tool: "trivy-fs", Level: sarif.LevelError, Component: "api",
		Package: &sarif.Package{Name: "golang.org/x/net", Version: "v0.21.0"},
		Shipped: &sarif.Shipped{State: sarif.ShippedAbsent, RankedAs: sarif.SeverityMedium,
			Binaries: []sarif.ShippedBinary{{Image: "app:1", Path: "usr/local/bin/app", Version: "v0.33.0"}}}}
	got := findingFrom(sarif.Report{}, res).Shipped
	if got == nil || got.State != "not-installed" || got.RankedAs != "medium" {
		t.Fatalf("shipped = %+v", got)
	}
	if len(got.Binaries) != 1 || got.Binaries[0] != (ShippedBinary{Image: "app:1", Path: "usr/local/bin/app", Version: "v0.33.0"}) {
		t.Errorf("binaries = %+v", got.Binaries)
	}
	res.Shipped = nil
	if findingFrom(sarif.Report{}, res).Shipped != nil {
		t.Error("a finding no binary was paired with carries a shipped verdict")
	}
}
