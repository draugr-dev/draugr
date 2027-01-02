// Package surfaces maps what a descriptor declares to the controls that look at it.
//
// It exists so the question "what did this scan not look at?" has one answer regardless of who
// asks. The console prints it as a note after a scan; the MCP server returns it beside the
// verdict. Those two answers diverging would be worse than either being absent, because a reader
// comparing them has no way to tell which is stale.
package surfaces

import (
	"fmt"
	"sort"

	"github.com/draugr-dev/draugr/internal/english"
	"github.com/draugr-dev/draugr/pkg/saga"
)

// Controls names, for each surface a component can declare, the controls that examine it.
//
// Discovery's promise is that the descriptor writes itself, and a descriptor enabling no control
// has not written itself. It has written a shape, whose first scan reports PASS having checked
// nothing. This map is what turns a declared surface into the controls that would look at it.
//
// `dast` is deliberately absent from the host list, and is in NeverSuggested instead. The passive
// host controls read a response; dast sends real traffic at a live service, and turning that on
// because something noticed the service exists is not a decision Draugr gets to make on someone's
// behalf.
var Controls = map[string][]string{
	"repositories": {"sca", "secrets", "sast", "iac"},
	"images":       {"images"},
	"hosts":        {"headers", "tls"},
	"kubernetes":   {"kubernetes"},
	"cloud":        {"cloud"},
}

// NeverSuggested names controls that examine a surface and are never turned on for anybody.
//
// Listed in a gap when they are off, so a gap names every control that would look at the surface.
// They do not cover it. dast probes a service for vulnerabilities and leaves the response headers
// and the TLS configuration to headers and tls, down to skipping its own header templates, so a
// host with dast on and both of those off has headers and TLS nobody checked.
var NeverSuggested = map[string][]string{
	"hosts": {"dast"},
}

// examine is every control that looks at a surface, in a stable order.
func examine(surface string) []string {
	all := append(append([]string{}, Controls[surface]...), NeverSuggested[surface]...)
	sort.Strings(all)
	return all
}

// ComponentHas reports whether a component declares the given surface.
func ComponentHas(c *saga.Component, surface string) bool {
	switch surface {
	case "repositories":
		return len(c.Repositories) > 0
	case "images":
		return len(c.Images) > 0
	case "hosts":
		return len(c.Hosts) > 0
	case "kubernetes":
		return len(c.Kubernetes) > 0
	case "cloud":
		return len(c.Cloud) > 0
	}
	return false
}

// Gap is one component surface that no enabled control looks at, and the controls that would.
type Gap struct {
	// Component and Surface name what was declared and went unexamined.
	Component, Surface string
	// Controls are the ones that would have looked at it and are off: every control Controls maps the
	// surface to, and any NeverSuggested one that is off too.
	Controls []string
}

// Gaps names each component surface that no enabled control looks at.
//
// A descriptor that declares a `hosts:` entry with the host controls off scans everything about
// that component except the thing it exposes to the internet, and says nothing. The run is a
// clean pass over a surface nobody looked at, the same shape as a scan that enables no control
// at all, which fails loudly, but with a smaller blast radius and no signal whatsoever.
//
// Advisory rather than fatal: the choice may be deliberate, and refusing to scan because a
// control is off would be worse than the gap.
func Gaps(model *saga.Model) []Gap {
	var out []Gap
	for i := range model.Components {
		c := &model.Components[i]
		for _, surface := range sortedKeys(Controls) {
			if !ComponentHas(c, surface) {
				continue
			}
			// Partial cover among the controls Controls maps the surface to is still cover: one of them
			// enabled means someone is looking at what they look at. A NeverSuggested control looks at
			// something else, so it is named when off and covers nothing when on.
			if covered(c, surface, model.Config) {
				continue
			}
			var off []string
			for _, name := range examine(surface) {
				if !c.ControllerEnabled(name, model.Config) {
					off = append(off, name)
				}
			}
			out = append(out, Gap{Component: c.Name, Surface: surface, Controls: off})
		}
	}
	return out
}

// Off is a control that is off for a surface components declare, where another control examines
// that surface, so it is no gap. A suggestion rather than a caveat: the surface is being looked at,
// and the control is one more way of looking.
type Off struct {
	Control, Surface string
	// Components are the components that declare the surface and have the control off, in the
	// descriptor's order.
	Components []string
}

// OffControls names each control that is off for a surface a component declares, beside another
// control that examines it, grouped by control and surface. A surface no suggested control examines
// is a gap, which Gaps reports with every control off, and is left out here so a reader is told once.
func OffControls(model *saga.Model) []Off {
	var out []Off
	at := map[string]int{}
	for i := range model.Components {
		c := &model.Components[i]
		for _, surface := range sortedKeys(Controls) {
			if !ComponentHas(c, surface) || !covered(c, surface, model.Config) {
				continue
			}
			for _, name := range examine(surface) {
				if c.ControllerEnabled(name, model.Config) {
					continue
				}
				key := name + "\x00" + surface
				if j, ok := at[key]; ok {
					out[j].Components = append(out[j].Components, c.Name)
					continue
				}
				at[key] = len(out)
				out = append(out, Off{Control: name, Surface: surface, Components: []string{c.Name}})
			}
		}
	}
	return out
}

// covered reports whether one of the controls Controls maps the surface to is on for the component.
func covered(c *saga.Component, surface string, cfg saga.Config) bool {
	for _, name := range Controls[surface] {
		if c.ControllerEnabled(name, cfg) {
			return true
		}
	}
	return false
}

// Uncovered is Gaps as sentences, for a caller with one line to say it in.
//
// Each name carries the noun that says which vocabulary it came from. A surface is a word the
// reader wrote in their own descriptor and a control is a word from Draugr's, and for `images`,
// `hosts` and `repositories` they are spelled the same. Without the nouns the sentence reads
// "api declares images, and images is not enabled", which parses as a tautology until somebody
// already knows one of them is a control, and the reader this is written for does not.
//
// The console says it with column headings instead. A caller with one line has nowhere to put
// those, so the line carries them.
func Uncovered(model *saga.Model) []string {
	gaps := Gaps(model)
	out := make([]string, 0, len(gaps))
	for _, g := range gaps {
		out = append(out, fmt.Sprintf("%s declares the %s surface, and the %s %s not enabled",
			g.Component, g.Surface, english.And(g.Controls),
			english.Choose(len(g.Controls), "control is", "controls are")))
	}
	return out
}

// sortedKeys returns a map's keys in order, so the list is stable between runs.
func sortedKeys[V any](m map[string][]V) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// EnableControls turns on the controls that check the surfaces a survey found, given the components
// it found. A component the descriptor holds and the survey did not find brings none: a control left
// out for it may have been left out on purpose.
//
// Only controls the descriptor says nothing about are touched. A control someone set, including
// one they set to `enabled: false`, is left exactly as it is, because `--merge` runs against a
// descriptor people edit, and a survey that re-enabled something you had switched off would be a
// worse failure than the one this fixes.
//
// Returns the controls it added, so the command can say what it did rather than changing the
// descriptor silently.
func EnableControls(model *saga.Model, found []saga.Component) []string {
	wanted := map[string]bool{}
	for i := range found {
		c := &found[i]
		for surface, controls := range Controls {
			if !ComponentHas(c, surface) {
				continue
			}
			for _, name := range controls {
				wanted[name] = true
			}
		}
	}

	var added []string
	for name := range wanted {
		if _, configured := model.Config.Controls[name]; configured {
			continue
		}
		if model.Config.Controls == nil {
			model.Config.Controls = map[string]saga.ControllerSettings{}
		}
		model.Config.Controls[name] = saga.ControllerSettings{"enabled": true}
		added = append(added, name)
	}
	sort.Strings(added)
	return added
}
