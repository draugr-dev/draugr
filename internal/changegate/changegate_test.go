package changegate

import (
	"testing"

	"github.com/draugr-dev/draugr/pkg/diff"
	"github.com/draugr-dev/draugr/pkg/saga"
	"github.com/draugr-dev/draugr/pkg/sarif"
	"github.com/draugr-dev/draugr/pkg/skald"
)

func TestBandsBelow(t *testing.T) {
	for band, want := range map[string]string{"P1": "P2, P3 or P4", "P2": "P3 or P4", "P3": "P4"} {
		if got := bandsBelow(band); got != want {
			t.Errorf("bandsBelow(%s) = %q, want %q", band, got, want)
		}
	}
}

// WithBaseGate across every vocabulary and a base that recorded nothing usable.
func TestWithBaseGate(t *testing.T) {
	recorded := func(v string) sarif.Report {
		p, _ := skald.GateProvenance(v)
		return sarif.Report{Provenance: []sarif.Provenance{p}}
	}
	gate := func(v string) *saga.GateConfig { return &saga.GateConfig{FailOnNew: v} }
	for _, tc := range []struct {
		name   string
		failOn sarif.Severity
		band   string
		head   *saga.GateConfig
		base   sarif.Report
		want   diff.Gate
	}{
		{name: "no record", band: "P2", head: gate("P2"), base: sarif.Report{}, want: diff.Gate{FailOnPriority: "P2"}},
		{name: "unreadable record", band: "P2", head: gate("P2"), base: recorded("urgent"), want: diff.Gate{FailOnPriority: "P2"}},
		{name: "severity loosened", failOn: sarif.SeverityCritical, head: gate("critical"), base: recorded("high"),
			want: diff.Gate{FailOn: sarif.SeverityHigh, Base: "high", Head: "critical"}},
		{name: "severity stricter at head", failOn: sarif.SeverityMedium, head: gate("medium"), base: recorded("high"),
			want: diff.Gate{FailOn: sarif.SeverityMedium}},
		{name: "severity deleted", base: recorded("high"), want: diff.Gate{FailOn: sarif.SeverityHigh, Base: "high"}},
		{name: "band beside severity", failOn: sarif.SeverityCritical, head: gate("critical"), base: recorded("P1"),
			want: diff.Gate{FailOn: sarif.SeverityCritical, FailOnPriority: "P1", Base: "P1", Head: "critical"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := WithBaseGate(tc.failOn, tc.band, false, tc.head, tc.base); got != tc.want {
				t.Errorf("got %+v, want %+v", got, tc.want)
			}
		})
	}
	if got := WithBaseGate("", "P1", true, gate("P1"), recorded("P4")); got != (diff.Gate{FailOnPriority: "P1"}) {
		t.Errorf("a typed --fail-on-new was held to the base's gate: %+v", got)
	}
}
