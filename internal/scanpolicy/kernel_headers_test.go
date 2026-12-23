package scanpolicy

import (
	"testing"

	"github.com/draugr-dev/draugr/pkg/exploit"
	"github.com/draugr-dev/draugr/pkg/saga"
	"github.com/draugr-dev/draugr/pkg/sarif"
)

// A kernel advisory matched to a kernel headers package is held at P4 with the reason recorded,
// whatever its severity, the same advisory on any other package keeps its band, and one already at
// P4 records no cap.
func TestAKernelHeadersMatchIsHeldAtP4(t *testing.T) {
	p := DefaultPrioritizer(nil)
	advisory := sarif.Result{RuleID: "CVE-2013-7445", Level: sarif.LevelError, Score: 9.8, HasScore: true,
		Package: &sarif.Package{Name: "linux-libc-dev", Version: "6.12.122-1"}}
	headers := advisory
	headers.Aside = sarif.AsideKernelHeaders

	open := p("images", saga.ExposurePublic, saga.CriticalityCritical, advisory)
	held := p("images", saga.ExposurePublic, saga.CriticalityCritical, headers)
	if open.Band != "P1" || open.Cap != "" {
		t.Fatalf("unmarked: band %s, cap %q; want P1 and no cap", open.Band, open.Cap)
	}
	if held.Band != "P4" || held.Cap != KernelHeadersCap {
		t.Errorf("kernel headers: band %s, cap %q; want P4 and %q", held.Band, held.Cap, KernelHeadersCap)
	}

	low := headers
	low.Score = 2.0
	if got := p("images", saga.ExposureInternal, saga.CriticalitySupporting, low); got.Band != "P4" || got.Cap != "" {
		t.Errorf("a kernel headers match already at P4: band %s, cap %q; want P4 and no cap", got.Band, got.Cap)
	}
}

// Exploitation moves the severity a kernel headers match is ranked from, and not its band: the
// exploited code is the kernel's, which the package does not hold.
func TestAnExploitedKernelHeadersMatchIsStillHeldAtP4(t *testing.T) {
	src := exploit.New(map[string]bool{"CVE-2013-7445": true}, nil, 0)
	p := DefaultPrioritizer(src)
	headers := sarif.Result{RuleID: "CVE-2013-7445", Level: sarif.LevelNote, Score: 3.0, HasScore: true,
		Aside: sarif.AsideKernelHeaders, Package: &sarif.Package{Name: "linux-libc-dev"}}
	got := p("images", saga.ExposurePublic, saga.CriticalityCritical, headers)
	if got.Escalation == nil || got.Band != "P4" || got.Cap != KernelHeadersCap {
		t.Errorf("band %s, cap %q, escalation %+v; want P4 held, the KEV raise recorded", got.Band, got.Cap, got.Escalation)
	}
}
