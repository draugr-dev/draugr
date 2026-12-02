package cli

import (
	"slices"

	"github.com/draugr-dev/draugr/internal/detect"
	"github.com/draugr-dev/draugr/internal/detect/chosen"
	"github.com/draugr-dev/draugr/internal/needs"
	"github.com/draugr-dev/draugr/pkg/engine"
	"github.com/draugr-dev/draugr/pkg/report"
)

// found is the report's FOUND section: what each repository held and what the run did with each
// kind of file, from the rows `draugr init` prints for the same tree, then each repository detect
// could not read. Called after turnOffUnrunnable, so a scanner it turned off reads as off, and so
// does anything the descriptor turned off itself.
func (d *detection) found(reg *engine.Registry) []report.Found {
	off := d.off(reg)
	var out []report.Found
	for i := range d.result.Read {
		for _, r := range chosen.RepositoryRows(d.result, i) {
			out = append(out, report.Found{Kind: r.Kind, Files: r.Where(), Paths: r.Paths, Did: scanSays(r, off, d.synthesized)})
		}
	}
	for _, u := range d.result.Unread {
		out = append(out, report.Found{Kind: "repository", Files: u.URL, Paths: []string{u.URL},
			Did: "not read · " + detect.UnreadReason})
	}
	return out
}

// off are the names a FOUND row may give that the run will not run: each scanner turnOffUnrunnable
// turned off, and each control or scanner the model leaves off, which for a descriptor is one it
// turned off itself, `sast: {enabled: false}` turning sast off whatever detect found.
func (d *detection) off(reg *engine.Registry) []string {
	off := slices.Clone(d.turnedOff)
	running := map[string]bool{}
	for _, u := range needs.Uses(reg, d.model) {
		running[u.Info.Name] = true
		for _, c := range u.Controls {
			running[c] = true
		}
	}
	for i := range d.result.Read {
		for _, r := range chosen.Rows(d.result.Read[i].Tree) {
			for _, name := range r.On {
				if registered(reg, name) && !running[name] && !slices.Contains(off, name) {
					off = append(off, name)
				}
			}
		}
	}
	return off
}

// registered reports whether name is a control or a scanner the registry knows, which a FOUND row
// may name. A row also names what is neither, such as the file patterns trivy-fs is given.
func registered(reg *engine.Registry, name string) bool {
	if _, ok := reg.Controller(name); ok {
		return true
	}
	_, ok := reg.Scanner(name)
	return ok
}

// turnOffUnrunnable turns off each scanner detect chose that this machine cannot run, and returns
// the files each one would have examined. chosen.TurnOffUnrunnable decides which, and why a scanner
// nobody named is a gap in coverage rather than a control that fails; the MCP server's scan calls
// it too, so the two cannot disagree about the same tree.
//
// Called once the install offer has had its answer, so what `draugr tools install` can fetch is
// offered before anything is turned off. A control outside the scope is left alone, since the run
// would not have reached its scanners.
func (d *detection) turnOffUnrunnable(reg *engine.Registry, scope engine.Scope, lookPath func(string) (string, error)) []report.Unexamined {
	off, out := chosen.TurnOffUnrunnable(reg, d.result, d.model,
		func(c string) bool { return inScope(scope, c) }, lookPath)
	d.turnedOff = append(d.turnedOff, off...)
	return out
}
