package controllers

import (
	"strings"
	"testing"

	"github.com/draugr-dev/draugr/pkg/plugin"
	"github.com/draugr-dev/draugr/pkg/saga"
)

// A block of options for a scanner that runs only when enabled is named while nothing in the
// descriptor enables it, at every level it is written, and passes once any block decides.
func TestOptionsForAScannerNothingEnablesAreNamed(t *testing.T) {
	sca := []plugin.ControllerInfo{{Name: "sca", DefaultScanners: []string{"trivy-fs"}}}
	isScanner := func(name string) bool { return name == "mend-sca" || name == "trivy-fs" }
	mend := func(blk map[string]any) saga.ControllerSettings { return saga.ControllerSettings{"mendSca": blk} }
	token := func() map[string]any { return map[string]any{"productToken": "x"} }
	comp := func(name string, s saga.ControllerSettings) saga.Component {
		return saga.Component{Name: name, Controls: map[string]saga.ControllerSettings{"sca": s}}
	}
	for _, tc := range []struct {
		name string
		m    saga.Model
		want []string
	}{
		{"options at the project, enabled nowhere",
			saga.Model{Config: saga.Config{Controls: map[string]saga.ControllerSettings{"sca": mend(token())}}},
			[]string{"config.controls.sca.mendSca sets options for mend-sca"}},
		{"options in two components, enabled in neither",
			saga.Model{Components: []saga.Component{comp("api", mend(token())), comp("web", mend(token()))}},
			[]string{`components["api"].controls.sca.mendSca sets options`, `components["web"].controls.sca.mendSca sets options`}},
		{"options at the project, enabled by one component",
			saga.Model{
				Config:     saga.Config{Controls: map[string]saga.ControllerSettings{"sca": mend(token())}},
				Components: []saga.Component{comp("api", mend(map[string]any{"enabled": true})), {Name: "web"}},
			}, nil},
		{"options switched off on purpose",
			saga.Model{Config: saga.Config{Controls: map[string]saga.ControllerSettings{"sca": mend(map[string]any{"enabled": false, "productToken": "x"})}}},
			nil},
		{"options for a scanner that runs by default",
			saga.Model{Config: saga.Config{Controls: map[string]saga.ControllerSettings{"sca": {"trivyFs": map[string]any{"skipDirs": []any{"x"}}}}}},
			nil},
		{"a block that is no scanner",
			saga.Model{Config: saga.Config{Controls: map[string]saga.ControllerSettings{"sca": {"devDependencies": map[string]any{"report": true}}}}},
			nil},
		{"options in a descriptor whose files decide",
			saga.Model{Config: saga.Config{Detect: true, Controls: map[string]saga.ControllerSettings{"sca": mend(token())}}},
			nil},
		{"an empty block",
			saga.Model{Config: saga.Config{Controls: map[string]saga.ControllerSettings{"sca": mend(map[string]any{})}}},
			nil},
	} {
		got := UnenabledScannerWarnings(tc.m, sca, isScanner)
		if len(got) != len(tc.want) {
			t.Errorf("%s: got %d warnings, want %d: %q", tc.name, len(got), len(tc.want), got)
			continue
		}
		for i, w := range tc.want {
			if !strings.HasPrefix(got[i], w) || !strings.Contains(got[i], "Add `enabled: true` to the block") {
				t.Errorf("%s: warning %d is %q, want it to start %q and say what to add", tc.name, i, got[i], w)
			}
		}
	}
}
