package sarif

import "testing"

func TestShippedRanksDownOnlyWhereNothingInstallsIt(t *testing.T) {
	var none *Shipped
	if got := none.RankAt(SeverityHigh); got != SeverityHigh {
		t.Errorf("nil: %q", got)
	}
	for state, want := range map[ShippedState]Severity{
		ShippedAbsent:    SeverityMedium,
		ShippedInstalled: SeverityHigh,
		ShippedUnknown:   SeverityHigh,
	} {
		if got := (&Shipped{State: state, Complete: true}).RankAt(SeverityHigh); got != want {
			t.Errorf("%s: %q, want %q", state, got, want)
		}
		// A component that did not declare its images everything it ships is lowered by nothing.
		if got := (&Shipped{State: state}).RankAt(SeverityHigh); got != SeverityHigh {
			t.Errorf("%s, not complete: %q, want high", state, got)
		}
	}
}

func TestRankedSeverityReadsTheShippedVerdict(t *testing.T) {
	r := Result{Level: LevelError, Shipped: &Shipped{State: ShippedAbsent, RankedAs: SeverityMedium}}
	if got := r.RankedSeverity(); got != SeverityMedium {
		t.Errorf("ranked = %q, want medium", got)
	}
	r.Shipped.State = ShippedInstalled
	if got := r.RankedSeverity(); got == SeverityMedium {
		t.Error("an installed verdict lowered the ranked severity")
	}
}

func TestMergeKeepsEachImageOnce(t *testing.T) {
	a := Report{Images: []ImageContents{{Image: "app:1", Component: "api", Scanner: "trivy"}}}
	b := Report{Images: []ImageContents{
		{Image: "app:1", Component: "api", Scanner: "trivy"},
		{Image: "app:1", Component: "worker", Scanner: "trivy"},
	}}
	if got := Merge(a, b, a); len(got.Images) != 2 {
		t.Errorf("images = %+v, want one per component", got.Images)
	}
}
