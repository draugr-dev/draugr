package controllers

import (
	"fmt"
	"maps"
	"strings"

	"github.com/draugr-dev/draugr/internal/english"
	"github.com/draugr-dev/draugr/pkg/plugin"
	"github.com/draugr-dev/draugr/pkg/saga"
)

// WithDefaultsOn returns the model and component as they would be with every scanner the control runs
// by default left on, and the names of the ones the descriptor turned off for this component.
//
// What a control would have checked is what it plans from these and does not plan from the originals.
// Asking the control twice keeps one account of what each one checks: a list of targets kept beside
// the planner would miss a control, such as provenance, that picks a scanner per target.
//
// The originals are returned untouched, with no names, where nothing is off.
func WithDefaultsOn(model saga.Model, comp *saga.Component, info plugin.ControllerInfo) (saga.Model, *saga.Component, []string) {
	if comp == nil {
		return model, comp, nil
	}
	project := controlBlocks(model.Config.Controls, info.Name)
	own := controlBlocks(comp.Controls, info.Name)
	var off, keys []string
	for _, d := range info.DefaultScanners {
		key := configKeyFor(d)
		if on, set := enabledFlag(saga.MergeSettings(project[key], own[key])); set && !on {
			off = append(off, d)
			keys = append(keys, key)
		}
	}
	if len(off) == 0 {
		return model, comp, nil
	}
	model.Config.Controls = withoutFlags(model.Config.Controls, info.Name, keys)
	c := *comp
	c.Controls = withoutFlags(comp.Controls, info.Name, keys)
	return model, &c, off
}

// withoutFlags copies controls with `enabled` taken out of each named scanner block of one control.
func withoutFlags(controls map[string]saga.ControllerSettings, control string, keys []string) map[string]saga.ControllerSettings {
	settings, ok := controls[control]
	if !ok {
		return controls
	}
	out := maps.Clone(controls)
	settings = maps.Clone(settings)
	for _, key := range keys {
		blk, ok := asMap(settings[key])
		if !ok {
			continue
		}
		blk = maps.Clone(blk)
		delete(blk, enabledKey)
		settings[key] = blk
	}
	out[control] = settings
	return out
}

// ScannersOffWarning is what `draugr validate` says of a control that is on for a component while
// scanners it needs there are off. what names the targets that go unchecked, and is empty where the
// control has no scanner on and checks nothing at all. required is why the control fails over them,
// empty where it does not.
func ScannersOffWarning(control, component string, scanners, what []string, required string) string {
	keys := make([]string, len(scanners))
	for i, s := range scanners {
		keys[i] = control + "." + configKeyFor(s)
	}
	off := english.And(keys) + " " + english.Choose(len(scanners), "is", "are") + " off"
	if required != "" {
		return fmt.Sprintf("%s fails for %s in %s: %s and %s.", control, listed(what), component, off, required)
	}
	if len(what) == 0 {
		return fmt.Sprintf("%s is on for %s and checks nothing, because %s. "+
			"Turn a scanner on, or set `%s: {enabled: false}`.", control, component, off, control)
	}
	return fmt.Sprintf("%s does not check %s in %s, because %s.", control, listed(what), component, off)
}

// listedMax is how many targets a warning names before it counts the rest, since a component can
// declare hundreds of images and a warning is one line.
const listedMax = 3

// listed names the first few and counts the rest.
func listed(names []string) string {
	if len(names) <= listedMax {
		return english.And(names)
	}
	return fmt.Sprintf("%s and %d more", strings.Join(names[:listedMax], ", "), len(names)-listedMax)
}
