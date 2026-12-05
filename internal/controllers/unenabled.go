package controllers

import (
	"fmt"
	"sort"

	"github.com/draugr-dev/draugr/pkg/plugin"
	"github.com/draugr-dev/draugr/pkg/saga"
)

// UnenabledScannerWarnings names each block of options for a scanner that runs only when enabled,
// where nothing in the descriptor enables it.
//
// Such a block is valid and does nothing. It reads as choosing the scanner, and the run neither
// starts it nor says it did not, so the descriptor claims a decision it is not making. A warning
// rather than a refusal: a block of options at the project level is the ordinary way to configure
// a scanner that one component turns on, and only the whole descriptor shows whether any does.
//
// A scanner whose block sets `enabled` anywhere, true or false, is somebody's decision and passes.
// So does every block in a descriptor that sets config.detect, where the repositories' files turn
// scanners on, and which ones depends on the tree a scan reads rather than on the descriptor.
// isScanner says whether a key's scanner is registered, so a block that is a control's own setting
// rather than a scanner is left to that control.
func UnenabledScannerWarnings(model saga.Model, controls []plugin.ControllerInfo, isScanner func(string) bool) []string {
	if model.Config.Detect {
		return nil
	}
	var out []string
	for _, info := range controls {
		defaults := map[string]bool{}
		for _, d := range info.DefaultScanners {
			defaults[configKeyFor(d)] = true
		}
		// Where each scanner's block is written, the project first and then each component, and
		// whether any of them says `enabled`.
		type level struct{ where string }
		written := map[string][]level{}
		decided := map[string]bool{}
		note := func(where string, blocks map[string]map[string]any) {
			for key, blk := range blocks {
				name, ok := scannerNameFor(key)
				if !ok || defaults[key] || reachabilityAnalyzer(name) || !isScanner(name) {
					continue
				}
				if _, set := blk[enabledKey]; set {
					decided[key] = true
					continue
				}
				if len(blk) > 0 {
					written[key] = append(written[key], level{where + "." + key})
				}
			}
		}
		note("config.controls."+info.Name, controlBlocks(model.Config.Controls, info.Name))
		for i := range model.Components {
			comp := &model.Components[i]
			note(fmt.Sprintf("components[%q].controls.%s", comp.Name, info.Name), controlBlocks(comp.Controls, info.Name))
		}
		keys := make([]string, 0, len(written))
		for key := range written {
			if !decided[key] {
				keys = append(keys, key)
			}
		}
		sort.Strings(keys)
		for _, key := range keys {
			name, _ := scannerNameFor(key)
			for _, at := range written[key] {
				out = append(out, fmt.Sprintf(
					"%s sets options for %s, which runs only when a block enables it, and no block in this descriptor does. Add `enabled: true` to the block, or remove it.",
					at.where, name))
			}
		}
	}
	return out
}
