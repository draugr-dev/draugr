package scanpolicy

import (
	"testing"

	"github.com/draugr-dev/draugr/pkg/exploit"
	"github.com/draugr-dev/draugr/pkg/sarif"
)

// notInstalled is a high finding no binary built from its go.mod installs, in a component that
// declares its images everything it ships.
func notInstalled() sarif.Result {
	return sarif.Result{
		RuleID: "CVE-2020-14040", Level: sarif.LevelError, Score: 7.5, HasScore: true,
		Shipped: &sarif.Shipped{State: sarif.ShippedAbsent, Complete: true},
	}
}

// A component that did not declare `ships: images` may ship a program in no image, so the verdict
// is recorded and lowers nothing.
func TestANotInstalledVerdictWithoutTheDeclarationKeepsTheRank(t *testing.T) {
	res := notInstalled()
	lowered := DefaultPrioritizer(nil)("sca", "public", "important", res)
	res.Shipped.Complete = false
	p := DefaultPrioritizer(nil)("sca", "public", "important", res)
	if p.ShippedAs != "" || p.Band == lowered.Band {
		t.Errorf("shippedAs %q band %q; nothing declared the images complete", p.ShippedAs, p.Band)
	}
}

func TestAFindingNoBinaryInstallsRanksOneStepDown(t *testing.T) {
	res := notInstalled()
	p := DefaultPrioritizer(nil)("sca", "public", "important", res)
	if p.ShippedAs != sarif.SeverityMedium {
		t.Errorf("shippedAs = %q, want medium", p.ShippedAs)
	}
	if p.RankedAs != "" {
		t.Errorf("rankedAs = %q; reachability said nothing", p.RankedAs)
	}
	res.Shipped.State = sarif.ShippedInstalled
	if installed := DefaultPrioritizer(nil)("sca", "public", "important", res); installed.ShippedAs != "" || installed.Band == p.Band {
		t.Errorf("installed: shippedAs %q band %q; a finding a binary installs keeps its rank", installed.ShippedAs, installed.Band)
	}
	res.Shipped.State = sarif.ShippedUnknown
	if unknown := DefaultPrioritizer(nil)("sca", "public", "important", res); unknown.ShippedAs != "" {
		t.Errorf("unknown: shippedAs %q; an unread image leaves the rank alone", unknown.ShippedAs)
	}
}

func TestUnreachableAndNotShippedLowerOneStepTogether(t *testing.T) {
	// Both say the vulnerable code does not run, so the two together are one step, credited to
	// reachability, which is applied first.
	res := notInstalled()
	res.Reachability = &sarif.Reachability{State: sarif.ReachabilityUnreachable, Method: sarif.MethodCallGraph}
	p := DefaultPrioritizer(nil)("sca", "public", "important", res)
	if p.RankedAs != sarif.SeverityMedium || p.ShippedAs != "" {
		t.Errorf("rankedAs %q shippedAs %q, want medium from reachability alone", p.RankedAs, p.ShippedAs)
	}
}

func TestExploitationOutranksNotShipped(t *testing.T) {
	kev := exploit.New(map[string]bool{"CVE-2020-14040": true}, nil, 0)
	p := DefaultPrioritizer(kev)("sca", "public", "important", notInstalled())
	if p.ShippedAs != "" {
		t.Errorf("shippedAs = %q, a finding on KEV must not be lowered", p.ShippedAs)
	}
}
