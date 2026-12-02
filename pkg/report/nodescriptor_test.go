package report

import (
	"strings"
	"testing"

	"github.com/draugr-dev/draugr/internal/ignorehint"
	"github.com/draugr-dev/draugr/pkg/engine"
)

// A run with no descriptor names no key of a file the reader does not have: the caveat note names
// no config key, an unread file's reason names no ignore list, and TRY offers the command that
// writes the descriptor in place of a config.exclude entry. The same run with a descriptor reads as
// it always did.
func TestARunWithNoDescriptorNamesNoKeyOfOne(t *testing.T) {
	sizeReason := "over 1 MB, not scanned · split it if it is source" + ignorehint.Or
	archiveReason := "archive extension, not read" + ignorehint.Accept
	data := func(noDescriptor bool) Data {
		d := goldenZeroConfigData()
		d.NoDescriptor = noDescriptor
		d.Run.Inputs = []engine.InputCoverage{
			{Component: "demo", Control: "sast", Scanners: []string{"semgrep"},
				Unread: []engine.UnreadInput{{Path: "web/big.js", Reason: sizeReason}}},
			{Component: "demo", Control: "secrets", Scanners: []string{"gitleaks"},
				Unread: []engine.UnreadInput{{Path: "dist/bundle.zip", Reason: archiveReason}}},
		}
		return d
	}

	first := renderWith(t, consoleReporter{}, data(true))
	for _, gone := range []string{"config.gate.failOnCaveats", excludeRowWhat, "add to ignore"} {
		if strings.Contains(first, gone) {
			t.Errorf("a first run still says %q:\n%s", gone, first)
		}
	}
	for _, want := range []string{"CAVEATS  do not fail the run\n", initRowWhat, initRowSays,
		"split it if it is source", "archive extension, not read"} {
		if !strings.Contains(first, want) {
			t.Errorf("a first run does not say %q:\n%s", want, first)
		}
	}
	for name, r := range map[string]Reporter{"markdown": markdownReporter{}, "html": htmlReporter{}} {
		if out := renderWith(t, r, data(true)); strings.Contains(out, "add to ignore") {
			t.Errorf("the %s report of a first run names the ignore list", name)
		}
	}

	declared := renderWith(t, consoleReporter{}, data(false))
	for _, want := range []string{"config.gate.failOnCaveats", excludeRowWhat, sizeReason, archiveReason} {
		if !strings.Contains(declared, want) {
			t.Errorf("a run with a descriptor no longer says %q:\n%s", want, declared)
		}
	}
	if strings.Contains(declared, initRowSays) {
		t.Errorf("a run with a descriptor is offered draugr init:\n%s", declared)
	}
}

// A first run that found nothing has no findings for another view to show, so TRY offers neither
// view, while it still prints its other rows. A run with a descriptor still offers them.
func TestAFirstRunWithNoFindingsOffersNoOtherView(t *testing.T) {
	d := goldenZeroConfigData()
	d.Run = engine.Result{}
	d.Suggestions = []Suggestion{{What: "--kev auto", Why: "reads CISA's catalog"}}
	for noDescriptor, wantViews := range map[bool]bool{true: false, false: true} {
		d.NoDescriptor = noDescriptor
		out := renderWith(t, consoleReporter{}, d)
		if got := strings.Contains(out, "--view"); got != wantViews {
			t.Errorf("no descriptor %v: offers another view %v, want %v:\n%s", noDescriptor, got, wantViews, out)
		}
		if !strings.Contains(out, "--kev auto") {
			t.Errorf("no descriptor %v: TRY lost its other rows:\n%s", noDescriptor, out)
		}
	}
}
