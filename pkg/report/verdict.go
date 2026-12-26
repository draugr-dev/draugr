package report

import (
	"fmt"
	"io"
	"slices"
	"strings"

	"github.com/draugr-dev/draugr/internal/english"
	"github.com/draugr-dev/draugr/pkg/norn"
	"github.com/draugr-dev/draugr/pkg/saga"
	"github.com/draugr-dev/draugr/pkg/tui"
)

// renderVerdict is the console under --view verdict: whether the run passed and under which gate,
// how many findings are in each band, which controls failed or did not finish, how many caveats
// qualify the answer, and where the findings went. It names no finding.
//
// For a log that people other than the ones who can fix the findings can read: a public
// repository's CI log is readable by anybody signed in, and a list of what the scan found, before
// anybody has fixed it, is a list of what to attack. The findings are in the files the run writes
// and the places it publishes to, which this view names, and those are the findings view's.
//
// Built from what a section prints rather than by turning sections off in the findings view, so a
// section added there later does not reach this view until somebody decides it names no finding.
// What is left out, and why:
//
//   - FIX FIRST, WHAT TO DO and the closer's FIX FIRST line name a rule, a location and a package.
//   - TRY's `draugr explain <rule>` and config.exclude rows teach a reader to name a rule.
//   - FOUND names the files that turned controls on, and COMPONENTS is the counts above by component.
//   - MEASURED AGAINST and the evidence quote what a scanner recorded, which can name an excluded
//     path or an imported file.
//   - ACCEPTED and UNMATCHED quote exclusions and supplier statements, which name rules and packages.
//   - A control's scan error is the tool's own words, which can quote what it read, so the row says
//     the control did not finish and not why.
//   - ERRORS and CAVEATS are counted rather than listed: a row names the target or the file it is
//     about.
//   - SIGNALS keeps only what says the bands are less than they could be, as the compact view does.
func renderVerdict(w io.Writer, col tui.Painter, d Data) {
	s := summarize(d)
	writeVerdictLine(w, col, s, d)
	if d.judgedOnChange() {
		d.Change.WriteStrips(w, "whole run", [4]int{s.p1, s.p2, s.p3, s.p4})
		_, _ = fmt.Fprintf(w, " %s\n", changeNote(d.Gate))
		for _, note := range d.Gate.HeldNotes {
			_, _ = fmt.Fprintf(w, "%s\n", col.Paint(cDim, note+"."))
		}
	} else {
		writeVerdictCounts(w, col, s, d)
	}
	if d.Unclassified {
		writeWrapped(w, col, cAccent, " ", unclassifiedRead)
	}
	writeCoverageNotes(w, col, d)
	_, _ = fmt.Fprintln(w)

	writeVerdictControls(w, col, s, d)
	writeVerdictShortfalls(w, col, d)
	writeSignals(w, col, d, s, true)
	// The gate the verdict came from, always: this view is read for the verdict, and the verdict is
	// only as strong as the rule it was measured against. A run judged on its change states its gate
	// on the line under the strips.
	if !d.judgedOnChange() || d.Gate.Disabled {
		writeGate(w, col, d, true, "")
	}
	writeEffects(w, col, s, d)
	writeReports(w, col, d)
	writePublished(w, col, d)
	writePublishing(w, col, d)
	writeVerdictTry(w, col, d, len(s.findings) > 0)
}

// writeVerdictCounts is the count in each band, or how many findings there are where none was
// ranked, with the run's own line where it found nothing.
func writeVerdictCounts(w io.Writer, col tui.Painter, s summary, d Data) {
	switch {
	case len(s.findings) == 0 && len(d.Run.ScanErrors) > 0:
		_, _ = fmt.Fprintf(w, " %s\n", col.Paint(cDim, noFindingsWithErrors))
	case len(s.findings) == 0:
		line, tick := cleanRunLine(d)
		style := cDim
		if tick {
			style = cPass
		}
		_, _ = fmt.Fprintf(w, " %s\n", col.Paint(style, line))
	case s.prioritized:
		chips := bandChips(col, s)
		if note := nonShippingNote(s.nonShipping, s.nonShippingTests); note != "" {
			chips += "  " + col.Paint(cDim, note)
		}
		_, _ = fmt.Fprintln(w, chips)
	default:
		_, _ = fmt.Fprintf(w, " %s\n", english.Count(len(s.findings), "finding"))
	}
}

// writeVerdictControls is the CONTROLS block with a row per control and its counts, and without the
// messages a control that errored is listed with in the findings view.
//
// On a run judged on its change, only the controls that errored: each control's pass or FAIL there
// is against the whole run's gate, which decides nothing, and the change's console draws no control
// table either.
func writeVerdictControls(w io.Writer, col tui.Painter, s summary, d Data) {
	controls := d.Verdict.Controls
	if d.judgedOnChange() {
		controls = slices.DeleteFunc(slices.Clone(controls), func(c norn.ControlOutcome) bool {
			return !d.Run.Incomplete(c.Control)
		})
	}
	if len(controls) == 0 && len(s.errored) == 0 {
		writePolicyBlock(w, col, d.Policy, false)
		if d.Policy != nil {
			_, _ = fmt.Fprintln(w)
		}
		return
	}
	_, _ = fmt.Fprintln(w, heading(col, "Controls"))
	width := 0
	for _, c := range controls {
		width = max(width, len(c.Control))
	}
	for _, name := range s.errored {
		width = max(width, len(name))
	}
	missing := installableMissing(d.Run.MissingTools)
	failingCaveat := caveatControls(d)
	row := func(name, verdict string, style tui.Style, said string) {
		_, _ = fmt.Fprintf(w, "  %-*s  %s  %s\n", width, name, col.Paint(style, fmt.Sprintf("%-5s", verdict)), said)
	}
	for _, c := range controls {
		v, vc := "pass", cDim
		if c.Verdict == norn.Fail || failingCaveat[c.Control] {
			v, vc = "FAIL", cFail
		}
		said := controlCounts(col, s, c.Control)
		if note := unreadNote(d.Run.Inputs, c.Control); note != "" {
			said += col.Paint(cDim, " · "+note)
		}
		if d.Run.Incomplete(c.Control) {
			v, vc = "ERROR", cFail
			said += col.Paint(cDim, " · "+erroredSaid(missing, c.Control, d.Run.ScanErrors[c.Control], "did not finish"))
		}
		row(c.Control, v, vc, said)
	}
	for _, name := range s.errored {
		row(name, "ERROR", cFail, col.Paint(cDim, erroredSaid(missing, name, d.Run.ScanErrors[name], "did not run")))
	}
	if cmd, controls := missing.install(); cmd != "" {
		_, _ = fmt.Fprintf(w, "  %s  %s\n", col.Paint(cAccent, cmd), col.Paint(cDim,
			"installs what "+english.And(controls)+" "+english.Choose(len(controls), "needs", "need")))
	}
	writePolicyBlock(w, col, d.Policy, false)
	_, _ = fmt.Fprintln(w)
}

// erroredSaid is what a control that errored says beside its row: the tools it is missing, where
// that is the whole of it, and otherwise what, never the scanner's own message.
func erroredSaid(missing missingSet, control string, msgs []string, otherwise string) string {
	if tools := missing.only(control, msgs); len(tools) > 0 {
		return english.And(tools) + " not installed"
	}
	return otherwise
}

// writeVerdictShortfalls counts what the run did not read: the targets no scanner reached, and the
// caveats by kind, with the components each kind is in.
func writeVerdictShortfalls(w io.Writer, col tui.Painter, d Data) {
	if missed := notReached(d); len(missed) > 0 {
		_, _ = fmt.Fprintf(w, "%s  %s\n\n", heading(col, "Errors"), col.Paint(cFail,
			fmt.Sprintf("%d of %s not reached", len(missed), english.Count(len(d.Run.Targets), "target"))))
	}
	all := caveats(d)
	if len(all) == 0 {
		return
	}
	failing, _ := splitCaveats(d)
	note, style := caveatsNote(d, len(failing))
	writeHeadline(w, col, heading(col, "Caveats"), style, note, 2)
	var kinds []saga.CaveatKind
	counts := map[saga.CaveatKind]int{}
	where := map[saga.CaveatKind][]string{}
	for _, c := range all {
		if _, seen := counts[c.key]; !seen {
			kinds = append(kinds, c.key)
		}
		counts[c.key]++
		if c.component != "" && !c.repository && !slices.Contains(where[c.key], c.component) {
			where[c.key] = append(where[c.key], c.component)
		}
	}
	slices.SortStableFunc(kinds, func(a, b saga.CaveatKind) int { return kindRank(a) - kindRank(b) })
	t := tui.NewTable(col).Indent("  ")
	for _, k := range kinds {
		// Marked as the findings view marks a kind the gate fails on, and only where one does, so the
		// kinds stay aligned under one another when something is marked.
		kind, style := string(k), cAccent
		if len(failing) > 0 {
			kind = "  " + kind
			if slices.Contains(d.FailOnCaveats, k) {
				kind, style = "✗ "+string(k), cFail
			}
		}
		in := ""
		if names := where[k]; len(names) > 0 {
			in = "in " + strings.Join(names, ", ")
		}
		t.Row(tui.Styled(style, kind), tui.PlainCell(fmt.Sprint(counts[k])), tui.Styled(cDim, in))
	}
	t.Render(w)
	_, _ = fmt.Fprintln(w)
}

// writePublishing names where the run's other publishers deliver its reports once this is printed.
func writePublishing(w io.Writer, col tui.Painter, d Data) {
	if len(d.Publishing) == 0 {
		return
	}
	_, _ = fmt.Fprintf(w, "%s  %s\n", heading(col, "Publishing"),
		col.Paint(cDim, "delivered after this summary; one that cannot deliver says so below"))
	for _, where := range d.Publishing {
		_, _ = fmt.Fprintf(w, "  %s\n", where)
	}
	_, _ = fmt.Fprintln(w)
}

// writeVerdictTry is the verdict view's TRY block: on a run with findings, the view that names each
// of them and, where this run wrote them nowhere, the run that writes them to files; then what the
// caller suggests for this run.
func writeVerdictTry(w io.Writer, col tui.Painter, d Data, found bool) {
	t := tui.NewTable(col).Indent("  ").Fit(tui.Columns(w)).MoveLast()
	rows := 0
	row := func(what, does string) {
		t.Row(tui.Styled(cDim, what), tui.Styled(cDim, does))
		rows++
	}
	if found {
		row("--view findings", "each finding, with its rule and where it is")
		if d.ReportsDir == "" && len(d.Published) == 0 && len(d.Publishing) == 0 {
			row("-o "+defaultReportsDir, "write every finding to report.json and results.sarif")
		}
	}
	for _, sug := range d.Suggestions {
		row(sug.What, sug.Why)
	}
	if rows == 0 {
		return
	}
	_, _ = fmt.Fprintln(w, heading(col, "Try"))
	t.Render(w)
}
