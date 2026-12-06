package report

import (
	"fmt"
	"io"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/draugr-dev/draugr/internal/english"
	"github.com/draugr-dev/draugr/pkg/norn"
	"github.com/draugr-dev/draugr/pkg/saga"
	"github.com/draugr-dev/draugr/pkg/sarif"
	"github.com/draugr-dev/draugr/pkg/tui"
)

// endWriter passes writes through and remembers how the output so far ends, so the closer is set
// off from whatever came before it by exactly one blank line. It answers tui.Columns for the
// writer it wraps, so nothing drawn through it loses the terminal's width.
type endWriter struct {
	w    io.Writer
	last string // the last two bytes written, or fewer
}

func (e *endWriter) Write(p []byte) (int, error) {
	n, err := e.w.Write(p)
	e.last += string(p[max(0, n-2):n])
	if len(e.last) > 2 {
		e.last = e.last[len(e.last)-2:]
	}
	return n, err
}

// Columns is the width of the writer underneath.
func (e *endWriter) Columns() int { return tui.Columns(e.w) }

// writeCloser ends a run on its answer, the last thing in the window when the scroll stops.
//
// The verdict line at the top has scrolled away by the time a long run finishes, and what is left
// on screen is the TRY rows. So the run ends where the reader's eye already is: the verdict and
// the counts, what failed the run, and the one finding to start on.
//
// first is the first FIX FIRST row, or nil where the run listed none.
func writeCloser(e *endWriter, col tui.Painter, s summary, d Data, first *finding, blobs blobLinker) {
	switch {
	case e.last == "":
	case !strings.HasSuffix(e.last, "\n"):
		_, _ = fmt.Fprint(e, "\n\n")
	case e.last != "\n\n":
		_, _ = fmt.Fprintln(e)
	}

	verdict, vcol := "PASS", cPass
	if s.verdict == norn.Fail {
		verdict, vcol = "FAIL", cFail
	}
	line := col.Paint(cDim, "DRAUGR") + "  " + col.Chip(vcol, verdict) + "  "
	switch {
	case len(s.findings) == 0:
		line += "no findings"
	case s.prioritized:
		line += strings.TrimSpace(bandChips(col, s))
	default:
		line += english.Count(len(s.findings), "finding")
	}
	// A scoped or partial run says so here too: a PASS read on its own as the last line would
	// otherwise cover more than the run did.
	for _, n := range coverageNotes(d) {
		line += col.Paint(cAccent, " · "+strings.ToLower(n[:1])+strings.TrimSuffix(n[1:], "."))
	}
	_, _ = fmt.Fprintln(e, line)

	if why := closerWhy(s, d, tui.Columns(e)); why != "" {
		// Where even the shortest form is wider than the terminal, its parts flow onto lines of their
		// own, so the edge never cuts through a control's name or a count.
		lines := []string{why}
		if cols := tui.Columns(e); cols > 0 {
			lines = flowText(why, max(cols-2, minWrapWidth))
		}
		for _, line := range lines {
			_, _ = fmt.Fprintf(e, "  %s\n", col.Paint(cDim, line))
		}
	}
	if says, hint, settings := nonShippingFailure(s); says != "" {
		writeWrapped(e, col, cAccent, "  ", says)
		writeWrapped(e, col, cDim, "  ", hint)
		// A line each, never wrapped, so each reads as the descriptor writes it and copies whole.
		for _, setting := range settings {
			_, _ = fmt.Fprintf(e, "    %s\n", setting)
		}
	}
	if first != nil {
		writeCloserFix(e, col, *first, blobs)
	}
}

// closerWhy names what fails the run: the controls that found something past the gate, the ones a
// scan error left incomplete, and the caveats the gate fails on, each by its kind and the components
// it is in. Empty for a run nothing fails. Where that would take the line past width, the caveats are
// named by kind alone, and where that would too, counted, since the report names them in full; a
// width of zero is no bound.
func closerWhy(s summary, d Data, width int) string {
	var failed, errored []string
	for _, c := range d.Verdict.Controls {
		switch {
		case d.Run.Incomplete(c.Control):
			errored = append(errored, c.Control)
		case c.Verdict == norn.Fail:
			failed = append(failed, c.Control)
		}
	}
	// The controls that produced no report at all, which have no verdict entry above.
	errored = append(errored, s.errored...)
	var parts []string
	if len(failed) > 0 {
		parts = append(parts, english.And(failed)+" "+english.Choose(len(failed), "fails", "fail"))
	}
	if len(errored) > 0 {
		parts = append(parts, english.And(errored)+" errored")
	}
	failing, _ := splitCaveats(d)
	if len(failing) == 0 {
		return strings.Join(parts, " · ")
	}
	kinds, where := caveatKinds(failing)
	named, many := caveatsNamed(kinds, where)
	kindsOnly := make([]string, len(kinds))
	for i, k := range kinds {
		kindsOnly[i] = string(k)
	}
	line := ""
	for _, form := range []struct {
		text string
		many bool
	}{
		{named, many},
		{strings.Join(kindsOnly, ", "), len(kinds) > 1},
		{english.Count(len(failing), "caveat"), len(failing) > 1},
	} {
		line = strings.Join(append(slices.Clone(parts), form.text+" "+map[bool]string{true: "fail", false: "fails"}[form.many]+" the run"), " · ")
		if width <= 0 || utf8.RuneCountInString("  "+line) <= width {
			break
		}
	}
	return line
}

// caveatKinds are the kinds of the failing caveats in the order the run met them, each with the
// components it is in. A caveat about a repository rather than a component adds no name.
func caveatKinds(failing []caveat) ([]saga.CaveatKind, map[saga.CaveatKind][]string) {
	var kinds []saga.CaveatKind
	where := map[saga.CaveatKind][]string{}
	for _, c := range failing {
		names, seen := where[c.key]
		if !seen {
			kinds = append(kinds, c.key)
		}
		if c.component != "" && !c.repository && !slices.Contains(names, c.component) {
			names = append(names, c.component)
		}
		where[c.key] = names
	}
	return kinds, where
}

// caveatsNamed names each kind with its components, "unread-files in api and storefront, not-checked
// in worker", and says whether that reads as more than one, so the verb agrees with what is printed
// rather than with a count the reader cannot see.
func caveatsNamed(kinds []saga.CaveatKind, where map[saga.CaveatKind][]string) (string, bool) {
	out := make([]string, 0, len(kinds))
	many := len(kinds) > 1
	for _, k := range kinds {
		clause := string(k)
		if names := where[k]; len(names) > 0 {
			clause += " in " + english.And(names)
			many = many || len(names) > 1
		}
		out = append(out, clause)
	}
	return strings.Join(out, ", "), many
}

// writeCloserFix is the closer's third line: the first FIX FIRST row, its rule, its fix in the row's
// own words, and where it is.
//
// Within messageWidth or the terminal, and nothing on it is cut: the rule id and the location are
// what a reader copies into config.exclude, which matches them only whole. Where the line does not
// fit, the location goes on a line of its own under the rule, and where the rule and the fix still
// do not fit, the fix goes there too, before the location.
func writeCloserFix(w io.Writer, col tui.Painter, f finding, blobs blobLinker) {
	fixPlain, fixPainted := closerFix(col, f)
	where := labeledWhere(f, whereShown(displayLocation(f)))
	linked := col.Paint(cDim, col.Link(blobs.forFinding(f), where))
	dot := " " + col.Paint(cDim, "·") + " "

	room := messageWidth
	if c := tui.Columns(w); c > 0 {
		room = min(room, c)
	}
	const label = "  FIX FIRST  "
	fits := func(s string) bool { return utf8.RuneCountInString(label+s) <= room }
	rule := "  " + heading(col, "Fix first") + "  " + col.Paint(tui.StyleStrong, f.ruleID)
	under := strings.Repeat(" ", len(label))
	switch {
	case fits(f.ruleID + " · " + fixPlain + " · " + where):
		_, _ = fmt.Fprintln(w, rule+dot+fixPainted+dot+linked)
	case fits(f.ruleID + " · " + fixPlain):
		_, _ = fmt.Fprintln(w, rule+dot+fixPainted)
		_, _ = fmt.Fprintln(w, under+linked)
	default:
		_, _ = fmt.Fprintln(w, rule)
		_, _ = fmt.Fprintln(w, under+fixPainted+dot+linked)
	}
}

// closerFix is a finding's fix as its FIX FIRST row says it, plain for measuring and painted for
// printing: the image to move to, the package and the release to move to, or the package and the
// phrase that says what to do.
func closerFix(col tui.Painter, f finding) (plain, painted string) {
	name, fixed := packageFix(f, true)
	join := func(a, b string) string { return strings.TrimSpace(a + " " + b) }
	if u := imageUpdate(f); u != "" {
		return join(name, "fix "+u), join(name, col.Paint(cDim, "fix")+" "+col.Paint(tui.StyleFixed, u))
	}
	if fixed != "" {
		return name + " → " + fixed, name + " " + col.Paint(tui.StyleFixed, "→ "+fixed)
	}
	phrase := fixPhrase(f)
	return join(name, "fix "+phrase), join(name, col.Paint(cDim, "fix")+" "+col.Paint(tui.StyleFixed, phrase))
}

// nonShippingSetting lists the controls that take nonShippingPaths, which the hint can name. secrets
// does not: a credential committed in a test fixture is as live as one beside the code if it is real.
var nonShippingSetting = []string{"iac", "sast", "sca"}

// nonShippingFailure is the closer's account of a run that failed only on findings under docs,
// examples or tests: a line saying so, with the count and the label the rows wear, and a hint naming
// the ways out, and the settings that take one of them, each as the descriptor writes it. All empty
// where any finding that fails the gate is in shipped code, or none does.
//
// The rows label each such finding and the counts say how many there are, and neither says that they
// are why the run failed. That is the first thing a reader of a newly failing run needs, and the one
// thing they cannot work out from a listing that puts shipped code first.
func nonShippingFailure(s summary) (says, hint string, settings []string) {
	n := s.gateFailing
	if n == 0 || s.gateFailingNonShipping < n {
		return "", "", nil
	}
	where := sarif.JustificationNonShipping
	if s.gateFailingTests == n {
		where = english.Choose(n, "in a test file", "in test files")
	}
	says = "the finding that fails the gate is " + where
	switch {
	case n == 2:
		says = "both findings that fail the gate are " + where
	case n > 2:
		says = fmt.Sprintf("all %d findings that fail the gate are %s", n, where)
	}
	hint = english.Choose(n, "exclude it", "exclude each") + " with a reason in config.exclude"
	for _, c := range s.gateFailingControls {
		if slices.Contains(nonShippingSetting, c) {
			settings = append(settings, "config.controls."+c+".nonShippingPaths: suppress")
		}
	}
	if len(settings) > 0 {
		hint += ", or suppress every finding " + sarif.JustificationNonShipping + " with:"
	}
	return says, hint, settings
}
