package engine

import (
	"cmp"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"strings"

	"github.com/draugr-dev/draugr/internal/controllers"
	"github.com/draugr-dev/draugr/internal/english"
	"github.com/draugr-dev/draugr/pkg/plugin"
	"github.com/draugr-dev/draugr/pkg/saga"
)

// Unserved is what an enabled control does not check in one component because the descriptor turned
// off the scanner that would.
//
// No job is planned for it, so no scanner fails and no error is recorded. Without this the run would
// read as if the control had looked and found nothing.
type Unserved struct {
	Component string
	Control   string
	// Scanners are the ones that are off and would have checked Targets, in the control's order.
	Scanners []string
	// Targets are what goes unchecked, each once.
	Targets []plugin.Target
	// Whole is true where the control has no scanner on for the component, so it checks nothing there.
	// False where it checks the component's other targets, or would if it declared any the scanner that
	// is on can check, or where the targets go unchecked for more than one reason.
	Whole bool
	// Required is why the control's own settings do not allow Targets to go unchecked, which fails
	// the control. Empty where they allow it, which is a not-checked caveat.
	Required string
}

// Reason says why, in the words a report prints after the control or the target.
func (u Unserved) Reason() string {
	off := strings.Join(u.Scanners, ", ") + " off"
	if u.Whole {
		return "no scanner on · " + off
	}
	return u.Control + " skips it · " + off
}

// What names each thing that goes unchecked: the control where it checks nothing in the component,
// and otherwise each target.
func (u Unserved) What() []string {
	if u.Whole {
		return []string{u.Control}
	}
	return u.Names()
}

// Names is each target that goes unchecked, as a report names it.
func (u Unserved) Names() []string {
	out := make([]string, len(u.Targets))
	for i, t := range u.Targets {
		_, out[i] = outcomeIdentity(t)
	}
	return out
}

// UnservedLines says each thing that goes unchecked in a line of its own, for a caller with no
// columns to put it in.
func UnservedLines(unserved []Unserved) []string {
	var out []string
	for _, u := range unserved {
		for _, what := range u.What() {
			out = append(out, fmt.Sprintf("%s: %s: %s", u.Component, what, u.Reason()))
		}
	}
	return out
}

// WithScannersOff names scanners the caller turned off itself and reports on its own, so Unserved
// leaves them out rather than reporting them a second time.
func WithScannersOff(names []string) Option {
	return func(e *Engine) { e.reportedOff = names }
}

// Unserved returns what the enabled controls in scope do not check because a scanner is off, by
// control and component.
//
// An import for a control counts as a scanner that is on: a component whose findings come from a
// file another pipeline wrote turns its scanner off on purpose. A reachability analyzer does not,
// because it ranks what a scanner found and finds nothing itself.
func (e *Engine) Unserved(model saga.Model) []Unserved {
	var out []Unserved
	for _, name := range sortedControllerNames(e.reg.controllers) {
		ctrl := e.reg.controllers[name]
		if ctrl.Info().Scope != plugin.ScopeComponent || !e.scope.includesControl(name) {
			continue
		}
		for i := range model.Components {
			comp := &model.Components[i]
			if !e.scope.IncludesComponent(comp.Name) || !comp.ControllerEnabled(name, model.Config) {
				continue
			}
			out = append(out, e.unservedIn(ctrl, model, comp)...)
		}
	}
	return out
}

// unservedIn is Unserved for one control in one component: the targets the control would plan a job
// for with its default scanners on, less the ones it does plan a job for.
func (e *Engine) unservedIn(ctrl plugin.Controller, model saga.Model, comp *saga.Component) []Unserved {
	info := ctrl.Info()
	onModel, onComp, off := controllers.WithDefaultsOn(model, comp, info)
	if len(off) == 0 {
		return nil
	}
	// A control that cannot plan is refused by Plan, which says why.
	planned, err := ctrl.Plan(model, comp)
	wanted, onErr := ctrl.Plan(onModel, onComp)
	if err := errors.Join(err, onErr); err != nil {
		slog.Debug("not asking what a control leaves unchecked", "control", info.Name, "component", comp.Name, "error", err)
		return nil
	}
	served := map[string]bool{}
	for _, j := range planned {
		if sc, ok := e.reg.Scanner(j.Scanner); ok && sc.Info().Reachability {
			continue
		}
		served[j.Target.Identity()] = true
	}
	whole := len(served) == 0 && len(off) == len(info.DefaultScanners)
	if whole && slices.ContainsFunc(comp.Imports, func(imp saga.Import) bool { return imp.Control == info.Name }) {
		return nil
	}
	requirer, _ := ctrl.(plugin.CheckRequirer)
	var out []Unserved
	// Targets go together where one line covers them: the same scanner off, for the same reason.
	at := map[string]int{}
	seen := map[string]bool{}
	for _, j := range wanted {
		id := j.Target.Identity()
		if served[id] || seen[id] || !slices.Contains(off, j.Scanner) || slices.Contains(e.reportedOff, j.Scanner) {
			continue
		}
		seen[id] = true
		required := ""
		if requirer != nil {
			required = requirer.RequiresCheck(model, comp, j.Target)
		}
		key := j.Scanner + "\x00" + required
		if whole {
			key = required
		}
		k, ok := at[key]
		if !ok {
			k = len(out)
			at[key] = k
			out = append(out, Unserved{Component: comp.Name, Control: info.Name, Whole: whole, Required: required})
		}
		out[k].Targets = append(out[k].Targets, j.Target)
		if !slices.Contains(out[k].Scanners, j.Scanner) {
			out[k].Scanners = append(out[k].Scanners, j.Scanner)
		}
	}
	// Two reasons in one component: neither alone is why the control checks nothing, so each names
	// its own targets.
	if len(out) > 1 {
		for i := range out {
			out[i].Whole = false
		}
	}
	return out
}

// unservedErrors are the errors for the targets a control's settings do not allow to go unchecked,
// one per target, by control.
func unservedErrors(unserved []Unserved) map[string][]string {
	out := map[string][]string{}
	for _, u := range unserved {
		if u.Required == "" {
			continue
		}
		for _, name := range u.Names() {
			out[u.Control] = append(out[u.Control], fmt.Sprintf("%s not checked: %s %s off and %s",
				name, english.And(u.Scanners), english.Choose(len(u.Scanners), "is", "are"), u.Required))
		}
	}
	return out
}

// unservedCount is how many targets a control left unchecked because a scanner was off.
func unservedCount(unserved []Unserved, control string) int {
	n := 0
	for _, u := range unserved {
		if u.Control == control {
			n += len(u.Targets)
		}
	}
	return n
}

// nothingRan is the error of a run that planned no job. Where a control is on with its scanners off
// it names them, because the surface it would check is declared and the scanner is what is missing.
func nothingRan(unserved []Unserved) string {
	scanners := map[string][]string{}
	for _, u := range unserved {
		for _, s := range u.Scanners {
			if !slices.Contains(scanners[u.Control], s) {
				scanners[u.Control] = append(scanners[u.Control], s)
			}
		}
	}
	if len(scanners) == 0 {
		return "no controls ran: no enabled control matches a surface these components declare. " +
			"Enable one under config.controls, or run `draugr scan <dir>` for the defaults"
	}
	off := make([]string, 0, len(scanners))
	for control, names := range scanners {
		off = append(off, fmt.Sprintf("%s (%s)", control, strings.Join(names, ", ")))
	}
	slices.SortFunc(off, cmp.Compare[string])
	return fmt.Sprintf("no controls ran: every scanner they would use is off: %s. Turn one on under config.controls",
		english.And(off))
}
