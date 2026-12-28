package report

import (
	"testing"

	"github.com/draugr-dev/draugr/pkg/sarif"
)

// sharedFile is two flaws in one file that components api and worker both hold, each component
// reporting both at its own band: four findings, two things to fix.
func sharedFile() []sarif.Result {
	var rs []sarif.Result
	for _, c := range []struct{ component, priority string }{{"api", "P1"}, {"worker", "P3"}} {
		for _, line := range []int{3, 9} {
			r := sastResult("G115", "internal/shared/conv.go", line)
			r.Component, r.Priority = c.component, c.priority
			rs = append(rs, r)
		}
	}
	return rs
}

// Where components share a file, the closer keeps each component's findings in the bands and says
// how many distinct findings they are.
func TestTheCloserSaysHowManyDistinctFindingsSharedFilesHold(t *testing.T) {
	got := closer(t, renderConsole(t, sastData(sharedFile()...)))
	if got[0] != "DRAUGR  PASS  2 P1 0 P2 2 P3 0 P4 · 2 distinct findings" {
		t.Errorf("closer = %q, want the bands and the distinct count", got[0])
	}
}

// Where no finding is counted twice, the closer adds nothing.
func TestTheCloserSaysNothingOfDistinctWhereNothingIsShared(t *testing.T) {
	got := closer(t, renderConsole(t, sastData(sastResult("G115", "a.go", 3), sastResult("G115", "b.go", 3))))
	if got[0] != "DRAUGR  PASS  0 P1 2 P2 0 P3 0 P4" {
		t.Errorf("closer = %q", got[0])
	}
}
