package report

import (
	"fmt"
	"io"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/draugr-dev/draugr/internal/english"
	"github.com/draugr-dev/draugr/internal/scaffold"
	"github.com/draugr-dev/draugr/internal/scanpolicy"
	"github.com/draugr-dev/draugr/pkg/ci"
	"github.com/draugr-dev/draugr/pkg/dephealth"
	"github.com/draugr-dev/draugr/pkg/engine"
	"github.com/draugr-dev/draugr/pkg/exploit"
	"github.com/draugr-dev/draugr/pkg/norn"
	"github.com/draugr-dev/draugr/pkg/saga"
	"github.com/draugr-dev/draugr/pkg/sarif"
	"github.com/draugr-dev/draugr/pkg/sbom"
	"github.com/draugr-dev/draugr/pkg/skald"
	"github.com/draugr-dev/draugr/pkg/tui"
	"github.com/draugr-dev/draugr/pkg/vex"
)

// consoleReporter renders a human-readable terminal summary: verdict, priority counts,
// per-control severity, and a ranked "fix first" list. It colorizes when writing to a TTY
// (unless NO_COLOR is set). The gate and machine formats (json/sarif) still speak SARIF levels;
// this human view speaks severity bands and priority.
type consoleReporter struct {
	// paint, when set, is the painter the report draws with in place of the one its writer calls
	// for, so a test can pin what each palette looks like without a terminal to write to.
	paint *tui.Painter
}

func (consoleReporter) Format() string { return "console" }

const consoleTopN = 10

// consoleFixFirstLimit resolves how many findings the "Fix first" table shows from Data.TopN:
// 0 → the default (consoleTopN), a negative value → all (returned as -1), a positive value → n.
func consoleFixFirstLimit(topN int) int {
	switch {
	case topN == 0:
		return consoleTopN
	case topN < 0:
		return -1
	default:
		return topN
	}
}

// consoleActionsPerList is how many actions each of the fix list's lists shows, from Data.TopN:
// 0 → the default (ActionsPerList), a negative value → all (-1), a positive value → n.
//
// Per list rather than in all, because a cut across the lists would spend its rows on whichever
// kind of work comes first and leave the others with none.
func consoleActionsPerList(topN int) int {
	if topN == 0 {
		return ActionsPerList
	}
	return consoleFixFirstLimit(topN)
}

// ActionsPerList is how many actions each of the fix list's lists shows by default, in the console
// and in the MCP server's fix_list.
const ActionsPerList = 3

// The report's vocabulary maps onto the shared palette, so a "critical" here looks like a
// "critical" everywhere else Draugr writes.
const (
	cFail     = tui.StyleFail
	cPass     = tui.StylePass
	cCritical = tui.StyleCritical
	cHigh     = tui.StyleHigh
	cMedium   = tui.StyleMedium
	cLow      = tui.StyleLow
	cDim      = tui.StyleMuted
	cAccent   = tui.StyleAccent
	cInfo     = tui.StyleInfo
)

func (r consoleReporter) Render(w io.Writer, d Data) error {
	if d.View == ViewVerdict {
		col := tui.For(w)
		if r.paint != nil {
			col = *r.paint
		}
		renderVerdict(w, col, d)
		return nil
	}
	if d.judgedOnChange() {
		return renderChange(w, d)
	}
	s := summarize(d)
	col := tui.For(w)
	if r.paint != nil {
		col = *r.paint
	}
	// Everything below goes through e, which remembers how the output ends for the closer.
	e := &endWriter{w: w}
	w = e
	writeVerdictLine(w, col, s, d)
	// The first FIX FIRST row, which the closer names again as the place to start.
	var first *finding

	// listed is how many rows a list printed when it left the rest out, and zero when it printed
	// everything.
	listed := 0
	if s.prioritized {
		// How many of the counts are findings under docs, examples or tests, beside the counts they
		// are part of. The listing labels the ones it shows and cannot say how many it left out.
		chips := bandChips(col, s)
		if note := nonShippingNote(s.nonShipping, s.nonShippingTests); note != "" {
			chips += "  " + col.Paint(cDim, note)
		}
		_, _ = fmt.Fprintln(w, chips)
		// Beside the counts, because it is a caveat on every one of them and a caveat printed away
		// from the thing it qualifies is one the reader meets too late. Not dimmed, for the same
		// reason: somebody reading these bands as a statement about their application has the
		// wrong idea of the run, which is a different kind of gap from an incomplete one.
		if d.Unclassified {
			// Wrapped at the counts' indent: the first run is where a terminal is least likely to
			// have been widened, and a line the terminal breaks mid-word reads as broken output.
			writeWrapped(w, col, cAccent, " ", unclassifiedRead)
			writeWrapped(w, col, cDim, " ", unclassifiedClassify)
		}
		writeCoverageNotes(w, col, d)
		_, _ = fmt.Fprintln(w)
	} else if notes := coverageNotes(d); len(notes) > 0 {
		writeCoverageNotes(w, col, d)
		_, _ = fmt.Fprintln(w)
	}

	// The work, above everything that describes the run. Asked for, because leading with it is the
	// right answer for somebody who already knows what Draugr found and the wrong one for somebody
	// meeting a verdict for the first time: a list of fixes to apply, before the controls that
	// produced them, reads as instructions from a tool the reader has not yet decided to trust.
	if d.View == ViewActions && len(s.findings) > 0 {
		listed = writeActions(w, col, s, d, consoleActionsPerList(d.TopN))
	}

	// Controls that errored are listed alongside the ones that ran. A control that produced no report
	// has no verdict entry to hang a row on, so listing only the ones that succeeded makes the output
	// shorter exactly when something has gone wrong. Which reads as a clean run to anyone who does not
	// already know how many controls to expect.
	// In the dense view, only the ones with something to say. What each control found is already
	// in the band counts above, and this is the block that repeats them broken down; a control
	// that could not run is the other half, and it stays, because an empty report from it is not
	// evidence of anything.
	errored := d.Run.ScanErrors
	if len(d.Verdict.Controls) > 0 && !dense(d) || len(errored) > 0 {
		_, _ = fmt.Fprintln(w, heading(col, "Controls"))
		width := 0
		for _, c := range d.Verdict.Controls {
			if len(c.Control) > width {
				width = len(c.Control)
			}
		}
		for name := range errored {
			if len(name) > width {
				width = len(name)
			}
		}
		// why prints a control's failures directly beneath that control's own row.
		//
		// Position is the only thing that says which control a message belongs to: it is indented
		// under a row and names a scanner rather than a control, so gathered after the table it
		// sits against whichever control happens to be listed last and reads as that one's
		// problem. Nothing in the sentence contradicts the misreading, which is what makes it
		// worth the extra pass rather than a footnote.
		missing := installableMissing(d.Run.MissingTools)
		why := func(control string, rowSaid bool) {
			// A failure to reach a target is said once, by target, in the errors block. Under each
			// control that tried, one missing repository is a line per control. Set aside before the
			// count of jobs is added, which would make a message two components share match nothing.
			//
			// A tool `draugr tools install` fetches is named instead of quoted: the exec error is
			// plumbing, and the command that fixes it is said once, under the last row.
			var own []string
			for _, msg := range errored[control] {
				if tool, ok := missing.tool(control, msg); ok {
					if !rowSaid {
						own = append(own, tool+" not installed")
					}
					continue
				}
				if !targetError(d, control, msg) {
					own = append(own, msg)
				}
			}
			for _, msg := range dedupeMessages(own) {
				// Wrapped rather than clamped to one line. A clamp suits a tool's own stderr, which can be a
				// whole usage screen. But these are Draugr's sentences too, and the half a reader acts on is
				// the end of them.
				for i, line := range wrapMessage(msg, messageWidth) {
					prefix := strings.Repeat(" ", width+2)
					if i > 0 {
						prefix += "  "
					}
					_, _ = fmt.Fprintf(w, "  %s%s\n", prefix, col.Paint(cDim, line))
				}
			}
		}
		// A caveat that fails the run fails the control it names too, the way it fails its component.
		failingCaveat := caveatControls(d)
		for _, c := range d.Verdict.Controls {
			bad := d.Run.Incomplete(c.Control)
			if dense(d) && !bad {
				continue
			}
			v, vc := "pass", cDim
			if c.Verdict == norn.Fail || failingCaveat[c.Control] {
				v, vc = "FAIL", cFail
			}
			if bad {
				// It produced findings *and* something failed: what it did report is partial.
				v, vc = "ERROR", cFail
			}
			// The files the control did not read in full, counted on its own row: a pass over files
			// it could not read is a pass over less than the tree, and the caveats below name them.
			counts := controlCounts(col, s, c.Control)
			lead := fmt.Sprintf("  %s  %s  ", fmt.Sprintf("%-*s", width, c.Control), col.Paint(vc, fmt.Sprintf("%-5s", v)))
			if note := unreadNote(d.Run.Inputs, c.Control); note != "" {
				// On a terminal too narrow for the note beside the counts, under them, so neither is cut.
				if cols := tui.Columns(w); cols > 0 && tui.Width(lead+counts+" · "+note) > cols {
					counts += "\n" + strings.Repeat(" ", tui.Width(lead)) + col.Paint(cDim, note)
				} else {
					counts += col.Paint(cDim, " · "+note)
				}
			}
			_, _ = fmt.Fprintf(w, "%s%s\n", lead, counts)
			why(c.Control, false)
		}
		// Controls that produced nothing at all have no verdict entry, so they're listed here.
		// Between them these two loops cover every key in errored, so no failure loses its
		// explanation by having no row to sit under.
		for _, name := range s.errored {
			// "trivy not installed" in place of "did not run" when that is the whole of it: the
			// reason is shorter than the symptom and says what to do.
			text, rowSaid := "did not run", false
			if tools := missing.only(name, errored[name]); len(tools) > 0 {
				text, rowSaid = english.And(tools)+" not installed", true
			}
			_, _ = fmt.Fprintf(w, "  %s  %s  %s\n",
				fmt.Sprintf("%-*s", width, name),
				col.Paint(cFail, fmt.Sprintf("%-5s", "ERROR")),
				col.Paint(cDim, text))
			why(name, rowSaid)
		}
		// One command for every tool the rows above are missing, at the column the control names
		// start in, in the accent a reader's eye goes to for the thing to do.
		if cmd, controls := missing.install(); cmd != "" {
			_, _ = fmt.Fprintf(w, "  %s  %s\n", col.Paint(cAccent, cmd), col.Paint(cDim,
				"installs what "+english.And(controls)+" "+english.Choose(len(controls), "needs", "need")))
		}
		// Both stay in the default view. They are coverage rather than provenance: what a control was
		// measured against carries what it did *not* cover, a spec-driven scan that skipped the methods
		// it was not allowed to send, a benchmark that could decide 20 of 34 checks, and a partial scan
		// reading as a complete one is the failure this whole block exists to prevent. The tool builds,
		// job counts and scanned revision are the provenance, and those travel with the evidence.
		// In every view: a policy verdict is a reason the run fails, not context about it.
		writePolicy(w, col, d.Policy)
		if !dense(d) {
			writeMeasuredAgainst(w, col, d, width)
		}
		_, _ = fmt.Fprintln(w)
	}
	// What the run read from the tree to turn its controls on, beside the controls it explains.
	// Context, so the dense view leaves it out, as it leaves out the components and the signals.
	if !dense(d) {
		writeFound(w, col, d)
	}
	// In every view. An error is why the run is incomplete, and a caveat is what it did not cover;
	// a dense view drops context, never either of those.
	writeErrors(w, col, d)
	writeCaveats(w, col, d)

	if !dense(d) {
		writeComponents(w, col, d)
	}

	// Everything that argued with a band, in one place and counted.
	//
	// Three things move a ranking and each accounted for itself somewhere else: a feed said what it
	// was and how much it raised at the foot of the evidence, an analyzer said what it decided
	// halfway up, and a control's floor said nothing anywhere. A reader asking what moved their
	// ranking was reading three answers in three registers and could not compare them.
	//
	// The dense view keeps only a dataset the run did not read: it says the bands are less than they
	// could be, which a dense view never drops.
	writeSignals(w, col, d, s, dense(d))

	// Evidence, not a control, so a line rather than a row in the table above, where every entry means
	// "checked, and here is the verdict". Printed before the early returns below, because a clean
	// scan still produced the inventory and should say so. Silent suppression is the thing to
	// avoid: an excluded finding that leaves no trace reads exactly like one that was never found.
	// The count says otherwise, and each reason travels in the SARIF next to the result it
	// justifies.
	writeAccepted(w, col, d, d.Evidence)
	// After what was set aside and before the findings: the descriptor is what decided both, and a
	// reader checking an exclusion against the file that made it wants the list of files in front
	// of them rather than at the foot of the report.
	writeDescriptorSources(w, col, d, d.Evidence)

	if !d.Evidence {
		writeGate(w, col, d, false, "")
	}

	if len(s.findings) == 0 {
		// A clean run still did whatever it did and still produced whatever it produced, and
		// both are worth saying: an SBOM nobody is told about is one nobody uses, and a scan
		// that created something in a cluster owes a record of it whatever the verdict.
		// "No findings ✓" after a control that didn't run would be the same false reassurance
		// the ERROR row exists to prevent.
		line, tick := emptyLine(s, d)
		style := cDim
		if tick {
			style = cPass
		}
		_, _ = fmt.Fprintln(w, col.Paint(style, line))
		_, _ = fmt.Fprintln(w)
		// A clean run still did whatever it did and still produced whatever it produced, and all of
		// it is worth saying: an SBOM nobody is told about is one nobody uses, a scan that created
		// something in a cluster owes a record of it whatever the verdict, and somebody asking what
		// stands behind a pass is asking what somebody asking about a fail is asking.
		writeTail(w, col, s, d, 0, true)
		writeCloser(e, col, s, d, nil, blobLinks(d))
		return nil
	}

	if d.View != ViewActions {
		limit := consoleFixFirstLimit(d.TopN)
		// Folded in the blocks a shortlist draws, and not under --top 0, which asks for every
		// finding, nor in the compact view, whose point is showing how much there is.
		rows, moved := gateFailingFirst(s.findings)
		s.gateFirst = moved
		if limit >= 0 && d.View != ViewCompact {
			rows = foldFindings(rows)
		}
		shown := rows
		if limit >= 0 && len(shown) > limit {
			shown = shown[:limit]
		}
		represented := 0
		for _, f := range shown {
			represented += 1 + f.repeats
		}
		s.folded = len(rows) < len(s.findings)
		if len(shown) > 0 {
			first = &shown[0]
		}
		_, _ = fmt.Fprintln(w, fixFirstHeading(col, s, represented, len(s.findings)))
		renderFixFirst(w, col, shown, d.View == ViewCompact, blobLinks(d))

		// Two different readers, two different answers. Somebody looking at a truncated list wants
		// the rest of *this* list, and answering that with a machine format sends them to a
		// document they did not ask for. Human-readable is the default here, so the follow-up
		// should be too.
		//
		// The rows left out and the findings they stand for, where the two differ; where every row
		// is one finding, the one count says both.
		leftRows, leftFindings := len(rows)-len(shown), len(s.findings)-represented
		switch {
		case leftRows > 0 && leftRows < leftFindings:
			_, _ = fmt.Fprintf(w, "\n… and %s, %s, not listed.\n",
				english.Count(leftRows, "more row"), english.Count(leftFindings, "finding"))
		case leftFindings > 0:
			_, _ = fmt.Fprintf(w, "\n… and %s, not listed.\n", english.Count(leftFindings, "more finding"))
		}
		// A folded list left findings off the screen even where every row fits, and --top 0 is how
		// to see each of them.
		if represented < len(s.findings) || s.folded {
			listed = len(shown)
		}
		_, _ = fmt.Fprint(w, "\n")
	}
	writeTail(w, col, s, d, listed, true)
	writeCloser(e, col, s, d, first, blobLinks(d))
	return nil
}

// noFindingsWithErrors is what a run with no findings and a control in error closes on, in every
// human format. It holds whether a control's scanners all failed or one failed beside another that
// reported: the CONTROLS row already names the scanner that failed and why, and report.json lists
// the ones that reported under controls[].reported.
const noFindingsWithErrors = "No findings. A control marked ERROR checked less than it was asked to."

// noFindingsWithCaveats is what a run with no findings, no control in error and a caveat closes on,
// in every human format. A caveat is a part of the run that was not checked, such as a file no
// scanner could read, and a tick after it would read as a clean result for that part too.
const noFindingsWithCaveats = "No findings. The run did not check what its caveats name."

// writeVerdictLine is the report's first line: the verdict, what was scanned, what qualifies the
// verdict, and what the run cost. note is printed after the qualifiers, empty for none.
func writeVerdictLine(w io.Writer, col tui.Painter, s summary, d Data) {
	verdict, vcol := "PASS", cPass
	if s.verdict == norn.Fail {
		verdict, vcol = "FAIL", cFail
	}
	// The verdict is filled rather than colored, the shape it wears in the dashboard and in the
	// HTML report. A word in red is one of several red words on the screen; a filled one is the
	// answer, and a reader who takes a single line from this report takes this one.
	_, _ = fmt.Fprintf(w, "%s  %s", col.Paint(cDim, "DRAUGR"), col.Chip(vcol, verdict))
	if rel := d.ProjectName(); rel != "" {
		if d.Release.Version != "" {
			rel += " " + d.Release.Version
		}
		_, _ = fmt.Fprintf(w, "  %s", col.Paint(tui.StyleStrong, rel))
	}
	// What the run cost, where somebody asking is looking. It was reported only under --evidence,
	// which is the flag for "can I trust this" rather than for "how long did that take", so the
	// one question every reader has was the one answered furthest from the top.
	if t := d.Run.Stats.Duration; t > 0 {
		_, _ = fmt.Fprintf(w, "  %s", col.Paint(cDim, t.Round(time.Millisecond).String()))
	}
	_, _ = fmt.Fprint(w, "\n\n")
}

// dense reports whether this view drops what describes the run rather than what it found.
//
// The compact view is for somebody who already knows what they are looking at and wants to see how
// much there is. What goes is context: which components the findings belong to, how much of the
// code an analyzer could reach, what each control was measured against, and what the run produced.
// What stays is the answer and anything saying the answer is less than it appears, because a
// listing that hides what was set aside is a shorter listing of a different run.
func dense(d Data) bool { return d.View == ViewCompact }

// heading labels a section of the report.
//
// Set in muted capitals rather than in sentence case with a colon, which is how a section is
// labeled in the dashboard and in the HTML report. It reads as a label instead of as the start of
// a sentence, and it separates the report's own structure from everything it quotes: a control is
// named in lower case because that is how it is written in the descriptor, and a heading that
// looked the same made the two hard to tell apart in a column of text.
func heading(col tui.Painter, name string) string {
	return col.Paint(cDim, strings.ToUpper(name))
}

// bandChips renders this run's four counts, from the one place that draws them.
func bandChips(col tui.Painter, s summary) string {
	return " " + col.BandChips([4]int{s.p1, s.p2, s.p3, s.p4})
}

// writeEffects records what the run did to its targets beyond reading them.
//
// Not evidence and not hidden: this is what Draugr did to somebody's systems, and a scan that
// created a Job in a cluster or sent traffic to a live endpoint should say so where the verdict is
// read. Near the end because it is a receipt rather than an instruction, the reader acts on the
// findings above and wants this on the way past.
func writeEffects(w io.Writer, col tui.Painter, s summary, d Data) {
	wrote := false
	cols := tui.Columns(w)
	for _, e := range s.effects {
		wrote = true
		if cols <= 0 {
			_, _ = fmt.Fprintf(w, "%s\n", col.Paint(cDim, fmt.Sprintf("%s: %s", e.Kind, e.Detail)))
			continue
		}
		label := string(e.Kind) + ": "
		// On a terminal, wrapped between words and hung under the detail, so the kind still starts
		// each receipt and a wrapped line does not read as the next one.
		for i, line := range tui.Wrap(e.Detail, max(cols-len(label), minWrapWidth)) {
			if i == 0 {
				line = label + line
			} else {
				line = strings.Repeat(" ", len(label)) + line
			}
			_, _ = fmt.Fprintf(w, "%s\n", col.Paint(cDim, line))
		}
	}
	// What the descriptor asked for and this run could not deliver. With the receipts because it
	// is one: a record of what did not happen, where somebody would otherwise assume it did.
	// Below the findings, not above them. It qualifies what was just read rather than introducing
	// it, and a caveat placed before the fix list competes with the thing it is a caveat about.
	// Not dim, unlike its neighbors here: a reader deciding whether to trust these findings
	// should not have to notice it.
	if line := unpinnedCacheLine(d.Run.Stats.UnpinnedCacheHits); line != "" {
		writeWrapped(w, col, cMedium, "", line)
		wrote = true
	}
	if wrote {
		_, _ = fmt.Fprintln(w)
	}
}

// gateFailingFirst is the findings view's order on a run the gate failed: every finding that fails the
// gate ahead of every one that does not, each part in the order sortFindings gave it. moved says the
// order changed, which it does only where a finding that does not fail the gate was listed first.
//
// Only here, and not in sortFindings or the fix list's ranking, which put shipped code first whatever
// the bands, so that a test fixture's P1 does not bury the shipped code's findings (see rankOrder).
// That is the right order for a reader choosing what to work on, and the wrong one for a reader whose
// run just failed and who needs to know why. A run that failed only on findings in tests would
// otherwise open its list, and end its closer, on a shipped P3 whose fix leaves the run red.
func gateFailingFirst(fs []finding) ([]finding, bool) {
	failing := make([]finding, 0, len(fs))
	var rest []finding
	moved := false
	for _, f := range fs {
		if f.failsGate {
			moved = moved || len(rest) > 0
			failing = append(failing, f)
			continue
		}
		rest = append(rest, f)
	}
	if !moved {
		return fs, false
	}
	return append(failing, rest...), true
}

// fixFirstHeading names what the table below it actually contains.
//
// "Fix first" describes a shortlist, and the default is one, ten of however many, worst first. With
// --top 0 the same words sit above every finding in the run, where they stop being a recommendation
// and become a label, and the reader loses the thing the default was telling them: that these few
// are where to start.
//
// Both headings say the order is meaningful, because that is true either way and is not obvious
// from a table that otherwise looks like any other scanner's dump.
func fixFirstHeading(col tui.Painter, s summary, shown, total int) string {
	filter := ""
	if band := narrowedTo(s); band != "" {
		// Say what was filtered, or a short list reads as a contradiction of the counts above.
		filter = ", " + band
	}
	// The order is no longer priority alone where findings under docs, examples or tests are listed
	// after the rest, and a heading claiming it is would be contradicted by the first P1 below a P3.
	order := "by priority"
	switch later := s.nonShipping + s.aside; {
	case later == 0 || later >= len(s.findings)+s.hidden:
	case s.aside > 0:
		// Generated code ships, so "shipped code first" would describe these wrongly. The heading
		// names what is listed last, in the words of the labels the rows wear.
		order = english.And(lastKinds(s.findings)) + " last, by priority"
	default:
		order = "shipped code first, by priority"
	}
	if s.gateFirst {
		order = "gate failures first, then " + strings.Replace(order, "shipped code first", "shipped code", 1)
	}
	// The heading counts findings, the ones the rows stand for and of how many where the list is cut,
	// and never the rows, which the reader can see and which may each stand for several findings.
	switch {
	case shown < total:
		return heading(col, "Fix first") + "  " +
			col.Paint(cDim, fmt.Sprintf("%d of %d findings, %s%s", shown, total, order, filter))
	case total == 1:
		return heading(col, "The finding") + "  " + col.Paint(cDim, order+filter)
	default:
		return heading(col, "Fix first") + "  " +
			col.Paint(cDim, fmt.Sprintf("%d findings, %s%s", total, order, filter))
	}
}

// fixFirstColumns is the frame for a set of findings: the columns that tell these findings apart,
// and none that do not.
//
// Severity stays next to priority because they answer different questions and a reader deciding
// whether to trust a band needs the rating it was computed from. The scanner stays because a
// finding is somebody else's tool's claim, and a reader new to Draugr is deciding whether to
// believe it; naming the tool is most of that. What went is the score, which is a number the
// severity already summarizes, and the control, which the block above lists in full and which the
// scanner nearly always implies.
//
// Component sits before Location because a path answers "where inside" and, once a descriptor has
// more than one component, the reader needs "which one" first; two components can carry the same
// path. Both it and Repository appear only where they tell rows apart, so the common project keeps
// the narrow frame.
func fixFirstColumns(fs []finding, compact bool) []string {
	cols := []string{"Priority", "Rule"}
	// A component may hold several repositories, and paths are repository-relative, so the same
	// file in two of them produces rows identical in every column. The reader sees a duplicate and
	// has no way to learn otherwise.
	if manyRepositories(fs) {
		cols = append(cols, "Repository")
	}
	cols = append(cols, "Location", "Fix")
	// The explanation, for a listing that has no line underneath to put it on. Absent where no
	// finding carries one, which is every run of a scanner that reports rule ids and nothing else.
	//
	// Last, so Fit spends what is left on it and renders nothing where nothing is left. It is the
	// one column here that is readable shortened and still worth having gone.
	if compact && slices.ContainsFunc(fs, func(f finding) bool { return f.message != "" }) {
		cols = append(cols, "Summary")
	}
	return cols
}

// manyComponents reports whether the findings span more than one component.
//
// One component repeats the same value on every row and answers a question nobody has. The release
// header already says what was scanned. The column earns its width only when it distinguishes
// findings from each other, which is the case that prompted it: several components with paths that
// look alike.
func manyComponents(fs []finding) bool {
	seen := ""
	for _, f := range fs {
		if f.component == "" {
			continue
		}
		if seen == "" {
			seen = f.component
			continue
		}
		if f.component != seen {
			return true
		}
	}
	return false
}

// manyRepositories reports whether the findings span more than one repository.
//
// Same test as manyComponents and for the same reason: a column earns its width only when it
// distinguishes findings from each other. Almost every descriptor has one repository per
// component, and a column repeating it costs width to say nothing.
func manyRepositories(fs []finding) bool {
	seen := ""
	for _, f := range fs {
		if f.repository == "" {
			continue
		}
		if seen == "" {
			seen = f.repository
			continue
		}
		if f.repository != seen {
			return true
		}
	}
	return false
}

// shortRepository is a repository named as a reader would say it: the last two path segments,
// without the scheme or the .git suffix. A column of full clone URLs is a column of one prefix
// repeated, and the part that differs is at the end.
func shortRepository(url string) string {
	s := strings.TrimSuffix(url, ".git")
	if i := strings.Index(s, "://"); i >= 0 {
		s = s[i+3:]
	}
	parts := strings.Split(strings.Trim(s, "/"), "/")
	if len(parts) > 2 {
		parts = parts[len(parts)-2:]
	}
	return strings.Join(parts, "/")
}

// renderFixFirst prints the ranked findings: a block each by default, one row each under
// --view compact.
func renderFixFirst(w io.Writer, col tui.Painter, fs []finding, compact bool, blobs blobLinker) {
	if !compact {
		renderFixFirstBlocks(w, col, fs, blobs)
		return
	}
	cols := fixFirstColumns(fs, compact)
	has := func(name string) bool { return slices.Contains(cols, name) }
	t := tui.NewTable(col, cols...).Indent("  ").StyledNotes()
	// The one listing whose last column is prose, and the one that has to fit: its whole argument
	// is that a reader can see how much there is, which a row wrapping onto two lines takes away.
	// Zero where the destination has no width to respect, and then the summary is bounded by
	// messageWidth like every other sentence Draugr prints.
	t.Fit(tui.Columns(w))

	// Four columns, where there were seven. Severity, Scanner and Component went because this view
	// is documented as the one for a reader who already knows what they are looking at: severity
	// beside the band teaches somebody to trust the band, a scanner is the same value on nearly
	// every row, and the components are broken out above. Seven columns could not fit a terminal
	// at all, and the ones that went are the ones whose absence a reader here does not feel.
	for _, f := range fs {
		cells := []tui.Cell{
			// The band keeps its mark, so a listing of several hundred still says which rows were
			// argued with, even though the name of the argument only appears in the default view.
			band(f, true),
			// A rule id names a finding; it doesn't explain it. The link is where a reader finds
			// out what it means, and it costs no width. Whole, however long, because config.exclude
			// matches an id exactly and the reader copies it from here.
			{Text: f.ruleID, URL: f.helpURI},
		}
		if has("Repository") {
			cells = append(cells, tui.PlainCell(dash(shortRepository(f.repository))))
		}
		cells = append(cells,
			// The same shortening the actions view has always used: one image carrying a
			// 71-character digest would otherwise set a width every other row pays for.
			tui.Cell{Text: labeledWhere(f, whereShown(displayLocation(f))), URL: blobs.forFinding(f)},
			tui.Styled(tui.StyleFixed, compactFix(f)))
		if has("Summary") {
			// The explanation on the row rather than under it. That is what this view buys: one
			// line per finding, so a reader can see how much there is without scrolling.
			cells = append(cells, tui.PlainCell(elide(findingTitle(f), messageWidth)))
		}
		t.Row(cells...)
	}
	t.Render(w)
}

// packageFix is the package a finding is about and the release that clears it: the name, with the
// installed version where asked for, and the lowest release that clears it
// (fixedRelease). Both empty for a finding that is
// not about a package; fixed is empty where no release clears it.
//
// A license finding's package is named by its rule id instead, with no version and no release: a
// license is replaced or accepted, never upgraded away.
func packageFix(f finding, installed bool) (name, fixed string) {
	if f.pkg == nil || f.pkg.Name == "" {
		return licensePackage(f), ""
	}
	name = f.pkg.Name
	if installed && f.pkg.Version != "" {
		name += " " + f.pkg.Version
	}
	if f.pkg.FixedVersion != "" {
		fixed = fixedRelease(f)
	}
	return name, fixed
}

// devLabel and devLabelFull mark a package the manifest declares as a development dependency,
// wherever a finding names its package: the short form in the compact Fix cell, the full one on a
// block's facts line.
const (
	devLabel     = "dev"
	devLabelFull = "dev dependency"
)

// providedLabel and providedLabelFull mark a package the runtime provides, in the same two places.
const (
	providedLabel     = "provided"
	providedLabelFull = "provided dependency"
)

// cpeLabel and cpeLabelFull mark a package a scanner matched to the advisory only through a CPE, in
// the same two places.
const (
	cpeLabel     = "cpe"
	cpeLabelFull = "CPE match"
)

// ownLabel and ownLabelFull mark a package that is the project itself rather than a dependency, in
// the same two places.
const (
	ownLabel     = "own"
	ownLabelFull = "own package"
)

// isDev reports whether the finding's package is a development dependency.
func isDev(f finding) bool { return f.pkg != nil && f.pkg.Dev }

// packageKind is the label a finding's package wears for the project's own package, for the kind of
// dependency it is, or for a match made only through a CPE, short and in full, or empty for a
// dependency the application ships that was matched in its own ecosystem. A package with more than
// one mark wears the first of own, dev, provided and cpe, the reason its suppression records.
func packageKind(f finding) (short, full string) {
	switch {
	case f.pkg != nil && f.pkg.Own:
		return ownLabel, ownLabelFull
	case isDev(f):
		return devLabel, devLabelFull
	case f.pkg != nil && f.pkg.Provided:
		return providedLabel, providedLabelFull
	case f.pkg != nil && f.pkg.CPEMatch:
		return cpeLabel, cpeLabelFull
	}
	return "", ""
}

// labeledWhere is a finding's location with the kind of directory it sits under beside it,
// `tests/fixture.yaml · test`, or the location alone for a finding in shipped code. For the compact
// cell, markdown and the HTML report; the default view paints the two apart.
func labeledWhere(f finding, where string) string {
	if f.nonShipping != "" {
		where += " · " + f.nonShipping
	}
	if note := asideNote(f.aside); note != "" {
		where += " · " + note
	}
	if note := platformNote(f.platforms); note != "" {
		where += " · " + note
	}
	return where
}

// platformNote names the builds a finding's code is in, where only another platform's build holds
// it: "windows/amd64 build", "windows/amd64 and darwin/arm64 builds". Empty for code the machine's
// own build holds.
func platformNote(ps []string) string {
	switch len(ps) {
	case 0:
		return ""
	case 1:
		return ps[0] + " build"
	}
	return strings.Join(ps[:len(ps)-1], ", ") + " and " + ps[len(ps)-1] + " builds"
}

// lastKinds names what a listing puts after the rest, in the order it lists them: the kinds of
// finding set aside, then docs, examples and tests.
func lastKinds(fs []finding) []string {
	words := []struct{ aside, nonShipping, word string }{
		{aside: sarif.AsideGenerated, word: "generated code"},
		{aside: sarif.AsideTooling, word: "developer tools"},
		{aside: sarif.AsidePinned, word: "pinned actions"},
		{aside: sarif.AsideKernelHeaders, word: "kernel headers"},
		{aside: sarif.AsideWriteAccess, word: "write-access-only workflow steps"},
		{nonShipping: "docs", word: "docs"},
		{nonShipping: "example", word: "examples"},
		{nonShipping: "test", word: "tests"},
	}
	var out []string
	for _, w := range words {
		if slices.ContainsFunc(fs, func(f finding) bool {
			return w.aside != "" && f.nonShipping == "" && f.aside == w.aside || w.nonShipping != "" && f.nonShipping == w.nonShipping
		}) {
			out = append(out, w.word)
		}
	}
	return out
}

// asideNote is the label a finding set aside wears beside its location, or "" for none. A tool's
// dependency is named as a tool's, not as harmless, and the label says only what the files say:
// where the tool runs, a developer's machine or a pipeline, is not in them.
func asideNote(aside string) string {
	switch aside {
	case sarif.AsideGenerated:
		return "generated"
	case sarif.AsideTooling:
		return "developer tool"
	case sarif.AsidePinned:
		return "pinned by actions.lock"
	case sarif.AsideKernelHeaders:
		return "kernel headers: no kernel code in this package"
	case sarif.AsideWriteAccess:
		return "values set only with write access"
	}
	return aside
}

// writeAccessNote names the values a workflow step inserts into its script, for the line under a row
// marked `↓ write access only`: "only people with write access set github.event_name,
// inputs.version". "" for every other finding, a finding that kept its band among them.
func writeAccessNote(f finding) string {
	if f.aside != sarif.AsideWriteAccess || f.writeAccess == nil || len(f.writeAccess.Values) == 0 {
		return ""
	}
	return "only people with write access set " + strings.Join(f.writeAccess.Values, ", ")
}

// heldAsWriteAccess reports whether the band was held at P4 because only people with write access
// set the values the finding's workflow step inserts. Not where it was at P4 already, which nothing
// moved.
func heldAsWriteAccess(f finding) bool {
	return f.priorityCap == scanpolicy.WriteAccessCap
}

// kernelHeadersNote names the kernel headers package and the kernel source a scanner matched the
// advisory through, for the line under the row: "linux-libc-dev matched through linux, the kernel
// source it is built from". "" for every other finding.
func kernelHeadersNote(f finding) string {
	if f.aside != sarif.AsideKernelHeaders || f.pkg == nil || f.pkg.Upstream == "" {
		return ""
	}
	return f.pkg.Name + " matched through " + f.pkg.Upstream + ", the kernel source it is built from"
}

// heldAsKernelHeaders reports whether the band was held at P4 because the finding is a kernel
// advisory on a kernel headers package. Not where it was at P4 already, which nothing moved.
func heldAsKernelHeaders(f finding) bool {
	return f.priorityCap == scanpolicy.KernelHeadersCap
}

// heldAsDebianUnimportant reports whether the band was held at P4 because Debian's security tracker
// rates the finding's CVE unimportant for the release. Not where it was at P4 already.
func heldAsDebianUnimportant(f finding) bool {
	return f.priorityCap == scanpolicy.DebianUnimportantCap
}

// distroStatement is the distribution's statement about the finding, "Debian rates it unimportant
// for trixie", on the line under the row and as the HTML report links it, and distroURL the
// tracker's page it links to, where the reasoning behind the rating is kept. The console leaves the
// link to the HTML report and report.json: the line it would go on is cut at the terminal's edge,
// and the row's rule id already names the CVE the page is for. Both "" where the run read none.
func distroStatement(f finding) string {
	r := f.distroStatement
	if r == nil {
		return ""
	}
	return distroName(r.Distro) + " rates it " + r.Urgency + " for " + r.Release
}

func distroURL(f finding) string {
	if f.distroStatement == nil {
		return ""
	}
	return f.distroStatement.URL
}

// distroName is a distribution as a sentence names it.
func distroName(d string) string {
	if d == "debian" {
		return "Debian"
	}
	return d
}

// nonShippingNote counts the counted findings under docs, examples or tests, in the words their
// suppression gives as its reason where a setting sets them aside, or "" for none. Where every one of
// them is in a test, of n, it says test files, which a Go test file outside a test directory is too.
func nonShippingNote(n, tests int) string {
	if n == 0 {
		return ""
	}
	if tests == n {
		return english.Count(n, "finding") + " in test files"
	}
	return english.Count(n, "finding") + " " + sarif.JustificationNonShipping
}

// compactFix is the Fix cell of the compact listing: the package and the release to move to, the
// package and why there is none, or the phrase for a finding that is not about a package.
//
// The package is named even here, where width is scarcest, because one CVE in two packages is
// otherwise two identical rows. The installed version is what gives way: the row says what to
// move to, and the default view says what is there now. Fit shortens the Summary after it first,
// so a long name costs the summary rather than the fix.
func compactFix(f finding) string {
	// The image rather than the package inside it, which the reader cannot upgrade. The summary
	// beside it says what is wrong; the package stays in the default view and the evidence.
	if u := imageUpdate(f); u != "" {
		return u
	}
	name, fixed := packageFix(f, false)
	if short, _ := packageKind(f); name != "" && short != "" {
		name = short + " " + name
	}
	switch {
	case fixed != "":
		return name + " → " + fixed
	case name != "":
		return name + " · " + fixPhrase(f)
	}
	return fixPhrase(f)
}

// upgradeLabel is the dependency this finding is about and what to do with it, or "" for a
// finding that is not about one.
//
// The version to move to is the only instruction on the row, so it is stated rather than left in
// the middle of a sentence somebody else wrote. Its absence is a real answer and says so.
func upgradeLabel(f finding) string {
	if f.pkg == nil || f.pkg.Name == "" {
		return ""
	}
	label := f.pkg.Name
	if f.pkg.Version != "" {
		label += " " + f.pkg.Version
	}
	if f.pkg.FixedVersion != "" {
		return label + " → " + f.pkg.FixedVersion
	}
	return label + ", no fix available"
}

// notesFor is the lines under a row: what the finding is, and anything that argued with its band.
//
// One line where it fits. A mark is two words and a line of its own for it is a line of mostly
// nothing, which on a listing of several hundred is most of the screen.
func notesFor(col tui.Painter, f finding) []string {
	// Everything except the finding's own sentence. These are short, fixed statements, and it is
	// the sentence that gives way to fit them rather than the other way round.
	fixed := make([]notePart, 0, 4)
	// The mark first, so the marks align down the list and how much of a backlog has been argued
	// with is readable without reading a row. The same placement, and the same reason, as the
	// dashboard's.
	if m := movedBy(f); m != nil {
		text := m.text()
		fixed = append(fixed, notePart{plain: text, painted: col.Paint(m.style, text)})
	}
	if w := notBuiltWord(f.reachability); w != "" {
		fixed = append(fixed, notePart{plain: w, painted: w})
	}
	fixed = append(fixed, reasoning(col, f)...)

	room := messageWidth
	painted := make([]string, 0, len(fixed)+1)
	for _, p := range fixed {
		room -= len(p.plain) + len(" · ")
		painted = append(painted, p.painted)
	}
	sep := col.Paint(cDim, " · ")

	title := findingTitle(f)
	switch {
	case title == "":
		if len(painted) == 0 {
			return nil
		}
		return []string{strings.Join(painted, sep)}

	// The sentence, cut to what the rest of the line leaves it.
	//
	// Cut rather than moved to a line of its own. A mark is two words, and a two-word line between
	// two rows that are one line each reads as a row that broke rather than one that is long,
	// which is worse than losing the tail of a sentence already being cut at a fixed width.
	case room >= minTitleWidth:
		// After the mark, so the sentence follows what argued with its band, and before anything
		// that stands behind it.
		with := make([]string, 0, len(painted)+1)
		if len(painted) > 0 {
			with = append(with, painted[0])
		}
		with = append(with, col.Paint(cDim, elide(title, room)))
		if len(painted) > 1 {
			with = append(with, painted[1:]...)
		}
		return []string{strings.Join(with, sep)}

	// Several things argued about one finding and nothing is left for the sentence beside them, so
	// it takes a line. Cutting it to a fragment would read as a different sentence, and a fragment
	// somebody cannot place is worth less than a line.
	default:
		return append(painted, col.Paint(cDim, findingSummary(title)))
	}
}

// minTitleWidth is the least room a finding's own sentence is worth keeping on a shared line.
//
// Below it the sentence is cut to a fragment that reads as a different sentence, which is the
// point at which a line of its own costs less than the ambiguity.
const minTitleWidth = 40

// notePart is one statement under a row, in plain text for measuring and painted for writing.
type notePart struct{ plain, painted string }

// findingTitle is the finding's own sentence with the part the row already states removed.
//
// A dependency finding's message opens by naming the package and the version to move to, because
// the message has to stand alone in a report with no columns. On a row that shows both, repeating
// them costs a third of the line and the end of the sentence is what falls off.
func findingTitle(f finding) string {
	// Trimmed before it is shortened, or the sentence is cut to make room for the words about to
	// be removed, and a row whose prefix is long ends up quoting a third of its own explanation.
	msg := strings.Join(strings.Fields(strings.ReplaceAll(f.message, "\n", " ")), " ")
	// The reasoning line shows the rating, so the label is read once, and the sentence keeps the
	// room.
	if f.rating != nil && f.rating.Detail == sarif.NotScoredYet {
		msg = strings.TrimSuffix(msg, sarif.MessageNotScoredYet)
	}
	if prefix := upgradeLabel(f) + ": "; prefix != ": " {
		msg = strings.TrimPrefix(msg, prefix)
	}
	return findingSummary(msg)
}

// reasoning is what stands behind a band beyond the mark that opens the line: the scanner's own
// rating where it set the severity, which properties a declared converter set, the route that keeps
// a finding where it is, who lowered one, what a second scanner said, and the floor a control, or a
// converter's raise, insisted on.
//
// The rating leads because it is the first input to the band, and the only one the severity column
// rests on directly.
func reasoning(col tui.Painter, f finding) []notePart {
	var parts []notePart
	for _, note := range []string{
		moreFilesNote(f),
		ratingNote(f.rating),
		distroRatingNote(f),
		converterRaised(f),
		converterSet(f.converter),
		// Ahead of the call path. Every finding it lowers is reachable, since a finding is never
		// lowered twice, and a long path would push the reason for its mark past the terminal's edge.
		shippedEvidence(f.shipped),
		kernelHeadersNote(f),
		writeAccessNote(f),
		reachabilityPath(f.reachability),
		undecidedReason(f.reachability),
		notBuiltEvidence(f.reachability),
		unreachableCredit(f.reachability),
		unreachableStanding(f.reachability),
		sarif.AgreementNote(f.alsoFoundBy, f.severity, f.reporter),
		controlFloorNote(f),
		historicalNote(f.historical),
	} {
		if note != "" {
			parts = append(parts, notePart{plain: note, painted: col.Paint(cDim, note)})
		}
	}
	return parts
}

// converterRaised is the reason a declared converter's raise gave for the finding's band, where the
// raise moved it. Early on the line, beside the rating, because it is the band's whole premise and
// carries no mark of its own.
func converterRaised(f finding) string {
	if f.priorityFloor == "" || f.controlFloor() {
		return ""
	}
	return f.priorityFloor
}

// controlFloorNote is the reason a control's floor gave for the band, which the `↑ floor` mark
// opens the line with.
func controlFloorNote(f finding) string {
	if !f.controlFloor() {
		return ""
	}
	return f.priorityFloor
}

// converterSet says which of the finding's properties a declared converter set, "converter
// npm-audit: package, cwe", or "" for a finding no converter wrote or one it set nothing of Draugr's
// on. The row's reporter already names the converter; this says which facts rest on its word.
func converterSet(c *sarif.Converter) string {
	if c == nil || len(c.Set) == 0 {
		return ""
	}
	return "converter " + c.Name + ": " + strings.Join(c.Set, ", ")
}

// moreFilesNote says how many files beside the row's own hold the flaw, in the words the actions view
// uses for the same fact, or "" where it is in one. Beside the row's location, so a reader does not
// fix one file and take the flaw to be gone.
func moreFilesNote(f finding) string {
	n := sarif.OtherFiles(f.alsoFoundBy, lineSuffix.ReplaceAllString(f.location, ""))
	if n == 0 {
		return ""
	}
	return fmt.Sprintf("and %d more", n)
}

// ratingNote is the scanner's rating a finding's severity was read from, "impact high · likelihood
// high", or "" where the level or a score set it.
//
// Printed because the severity column alone cannot be checked: Semgrep writes `error` for most of
// its rules, and a reader seeing "critical" beside a rule that said `error` needs the words that
// made the difference.
func ratingNote(r *sarif.Rating) string {
	if r == nil {
		return ""
	}
	return r.Detail
}

// distroRatingNote is the distribution's own rating beside the higher score, "Ubuntu rates this flaw
// low; NVD scores it 9.8", or "" where the distribution gave none or agrees. It never says the score
// set the priority, which a signal or a cap can move away from it.
//
// The console leaves the distribution's page to the HTML report and report.json, because a line this
// long is cut at the terminal's edge.
//
// Where the run read the distribution's own tracker, its word and release stand in place of the
// scanner's translation of them: "Debian rates it unimportant for trixie; NVD scores it 9.8".
func distroRatingNote(f finding) string {
	r, stated := f.distroRating, distroStatement(f)
	if r == nil {
		return stated
	}
	note := r.Distro + " rates this flaw " + string(r.Severity)
	if r.Distro == "Debian" && r.Severity == sarif.SeverityLow {
		// Trivy gives "low" for Debian's "unimportant" and for the "low" of its older entries alike
		// (severityFromUrgency, pkg/vulnsrc/debian/debian.go in trivy-db), and does not say which it
		// read. "Unimportant" says the flaw does not affect the package Debian built or is no problem
		// in practice, so both words are given and neither is chosen.
		note = "Debian marks this flaw unimportant or low"
	}
	if stated != "" {
		note = stated
	}
	if r.ScoreSource != "" {
		note += fmt.Sprintf("; %s scores it %.1f", r.ScoreSource, r.Score)
	}
	return note
}

// distroRatingURL is the distribution's page for the flaw, or "" where there is none to open.
func distroRatingURL(f finding) string {
	if u := distroURL(f); u != "" {
		return u
	}
	if f.distroRating == nil {
		return ""
	}
	return f.distroRating.URL
}

// blobLinker turns a finding's location into a URL somebody can open.
type blobLinker struct {
	// revisions is the commit each repository was read at, keyed by the URL the descriptor named.
	revisions map[string]string
}

// blobLinks reads the run's own record of what was scanned.
func blobLinks(d Data) blobLinker {
	revs := make(map[string]string, len(d.Repositories))
	for _, r := range d.Repositories {
		// A working-tree scan read files that are in nobody's commit, so a link to the revision
		// would point at content that is not what was scanned.
		if r.Revision != "" && !r.WorkingTree {
			revs[r.URL] = r.Revision
		}
	}
	return blobLinker{revisions: revs}
}

// forFinding is where the reader can see the line this finding is about, or "" when there is
// nowhere honest to point.
//
// Pinned to the commit that was read rather than to a branch. A repository scan reads a revision,
// and a link to the tip shows whatever is there now: the same path, a different file, and a line
// number that lands somewhere unrelated. A link that is silently wrong is worse than no link,
// which is also why nothing is linked when the revision is unknown.
func (b blobLinker) forFinding(f finding) string {
	rev, ok := b.revisions[f.repository]
	if !ok || f.location == "" {
		return ""
	}
	path, line, _ := strings.Cut(f.location, ":")
	base, ok := blobBase(f.repository)
	if !ok {
		return ""
	}
	url := base + "/" + rev + "/" + path
	if line != "" {
		// The two hosts that serve most repositories agree on the anchor, and one that does not
		// understand it still opens the file.
		url += "#L" + line
	}
	return url
}

// blobBase is the part of a file's URL before the revision, for the hosting a URL can be read as.
//
// Only https remotes, and only the path shape both GitHub and GitLab use. An SSH remote names a
// host that may serve nothing over the web, and a self-hosted forge may use another shape
// entirely; guessing produces a link that opens something wrong rather than nothing.
func blobBase(repo string) (string, bool) {
	if !strings.HasPrefix(repo, "https://") {
		return "", false
	}
	trimmed := strings.TrimSuffix(strings.TrimSuffix(repo, "/"), ".git")
	host, path, ok := strings.Cut(strings.TrimPrefix(trimmed, "https://"), "/")
	if !ok || path == "" {
		return "", false
	}
	switch host {
	case "github.com", "gitlab.com":
		return trimmed + "/blob", true
	}
	return "", false
}

// movement is one mark on a row whose band was argued with: which way it went, what argued, and
// the Movement menu's value for it.
type movement struct {
	key string
	// signal is the signal an escalation's mark is for, and empty on every other mark.
	signal string
	glyph  string
	label  string
	style  tui.Style
	// cve is the CVE KEV or EPSS matched where the row's rule id names none, the one among the
	// finding's aliases. Empty otherwise, where the rule id beside the mark already names it.
	cve string
}

// named is the label as a row prints it: the CVE beside it where the row does not otherwise name
// the one the catalog lists. Apart from label because the Movement menu's value is the signal,
// shared by every row it counts.
func (m movement) named() string {
	if m.cve == "" {
		return m.label
	}
	return m.label + " (" + m.cve + ")"
}

// text is the mark as one piece of a line: the glyph, then the label as the row prints it.
func (m movement) text() string {
	return strings.TrimSpace(m.glyph + " " + m.named())
}

// rankedSeverity is the rating the band was computed from, which is the scanner's own only where
// nothing argued with it: sarif.Result.RankedSeverity, taken when the finding was built.
//
// Read from the one accessor rather than worked out here, because a severity gate judges the same
// value. Two derivations of it are two answers to "which severity failed this run", and the
// report printing one while the gate read the other is the disagreement this exists to prevent.
//
// What the scanner said is not lost: the row is marked, and the line underneath says what it was
// raised or lowered from and what did it. The machine formats carry the scanner's rating
// unchanged, because that is what the scanner claimed.
func rankedSeverity(f finding) sarif.Severity {
	return f.ranked
}

// loweredAsUnreachable reports whether a reachability verdict moved this finding's band down.
//
// RankedAs is set only where the verdict changed the severity the band was computed from. A verdict
// that exploitation outranked, or one on a finding already at the lowest band, carries none and
// moved nothing.
func loweredAsUnreachable(f finding) bool {
	r := f.reachability
	return r != nil && r.State == sarif.ReachabilityUnreachable && r.RankedAs != ""
}

// loweredAsNotShipped reports whether the images built from the finding's dependency file moved its
// band down, none of their binaries installing its version. RankedAs is set only where that changed
// the severity the band was computed from, as loweredAsUnreachable's is.
func loweredAsNotShipped(f finding) bool {
	s := f.shipped
	return s != nil && s.State == sarif.ShippedAbsent && s.RankedAs != ""
}

// band is the priority cell.
//
// What argued with the band is on the line under the row rather than in this column: a column is
// as wide as its widest row, so "P1 (↑ EPSS 0.87)" sets it at sixteen characters and every row
// without a mark then carries fourteen spaces before the next column, a gap running the length of
// the table to label two rows.
func band(f finding, marked bool) tui.Cell {
	c := tui.Styled(priorityColor(f.priority), dash(f.priority))
	if !marked {
		return c
	}
	// The glyph alone, and only where there is no line underneath to name what moved the band. It
	// fits inside the heading's own width, so a column of two-character values does not grow to
	// carry it and no row pays for the ones that have one.
	if m := movedBy(f); m != nil {
		c.Note, c.NoteStyle = m.glyph, m.style
	}
	return c
}

// The Movement menu's values, one per mark. Untouched is a finding that carries none.
const (
	moveEscalation    = "escalation"
	moveFloor         = "floor"
	moveUnreachable   = "unreachable"
	moveNotShipped    = "not-shipped"
	movePinned        = "pinned"
	moveKernelHeaders = "kernel-headers"
	moveDebian        = "debian-unimportant"
	moveWriteAccess   = "write-access"
	moveMinimum       = "minimum"
	moveHistory       = "history"
	moveListed        = "listed"
	moveUntouched     = "untouched"
)

// consoleMarks is every mark a row can carry, in the order marks applies them, with the glyph, label
// and style each prints with. marks takes every mark it applies from here, so a mark the report can
// show is one this list holds, and the docs' tables of marks are held to it.
//
// An escalation has one mark per signal. EPSS's label is the start of what its row prints, which goes
// on to the score, "↑ EPSS 0.62", because the number is the whole signal and "EPSS" alone says only
// that a prediction exists. KEV and EPSS take the dataset's own color, the pair the dashboard
// reserves for exploitability, deliberately outside the priority ramp, because those four colors
// already mean a band. A reader learns them once and meets them everywhere.
var consoleMarks = []movement{
	{key: moveEscalation, signal: exploit.SignalKEV, glyph: "↑", label: "KEV", style: cAccent},
	{key: moveEscalation, signal: exploit.SignalEPSS, glyph: "↑", label: "EPSS", style: cInfo},
	{key: moveEscalation, signal: dephealth.SignalMalicious, glyph: "↑", label: "malicious", style: tui.StyleStrong},
	{key: moveEscalation, signal: dephealth.SignalDeprecated, glyph: "↑", label: "deprecated", style: tui.StyleStrong},
	// On the catalog and not raised by it: no glyph, because the band did not move.
	{key: moveListed, label: "KEV listed", style: cAccent},
	{key: moveFloor, glyph: "↑", label: "floor", style: cHigh},
	{key: moveUnreachable, glyph: "↓", label: "unreachable", style: cInfo},
	{key: moveNotShipped, glyph: "↓", label: "not shipped", style: cInfo},
	{key: moveKernelHeaders, glyph: "↓", label: "kernel headers", style: cInfo},
	{key: moveDebian, glyph: "↓", label: "unimportant to Debian", style: cInfo},
	{key: moveWriteAccess, glyph: "↓", label: "write access only", style: cInfo},
	{key: movePinned, glyph: "↓", label: "pinned", style: cInfo},
	{key: moveMinimum, glyph: "↑", label: "minimum", style: cHigh},
	{key: moveHistory, glyph: "↩", label: "history", style: cAccent},
}

// consoleMark is the mark consoleMarks holds under key, and for an escalation under its signal. A
// signal the list does not hold is named by itself, in the style a signal without one of its own
// takes, so a new signal still shows on the row before it has an entry.
func consoleMark(key, signal string) movement {
	for _, m := range consoleMarks {
		if m.key == key && m.signal == signal {
			return m
		}
	}
	return movement{key: key, signal: signal, glyph: "↑", label: signal, style: tui.StyleStrong}
}

// escalationMark is the mark a signal's raise prints: its entry in consoleMarks, with EPSS's score in
// the label, and the CVE the signal matched where the rule id names none.
//
// Short, because it sits between a finding's title and the things a reader acts on: the component,
// the scanner and the fix. A publisher's deprecation notice can run to a paragraph and is not this.
// It travels in full in the SARIF and the JSON, and the rendered report has the width to show it; a
// terminal does not, and a sentence here pushes the fix off the screen to repeat a word already in
// the label.
func escalationMark(e *sarif.Escalation) movement {
	m := consoleMark(moveEscalation, e.Signal)
	// The detail EPSS records is the label and the score, "EPSS 0.62".
	if e.Signal == exploit.SignalEPSS && e.Detail != "" {
		m.label = e.Detail
	}
	m.cve = e.CVE
	return m
}

// marks is every mark that stands on this finding, in the order the engine applies them. The one
// rule list behind both the row's mark, movedBy, and the Movement menu's set, movements, so the two
// cannot disagree about a finding.
//
// Exploitation first because it is the only one that can overrule another: an analyzer finding no
// route does not lower a finding that is being exploited. The same order, and the same glyphs, as
// the dashboard.
//
// A raise the verdict then lowered does not stand. The severity beside the mark is the lowered one,
// sarif.Result.RankedSeverity, so the move that decided it is the verdict, and "low ↑ deprecated"
// would name a raise the row does not show. The raise stays in report.json's escalation. A raise
// that overruled the verdict leaves no RankedAs, so it stands.
func marks(f finding) []movement {
	var out []movement
	unreachable := loweredAsUnreachable(f)
	// A kernel headers match held at P4 counts as lowered too: whatever raised the kernel advisory's
	// severity, the band beside the mark is the cap's, and `↑ KEV` beside a P4 would name a raise the
	// row does not show. A write-access-only finding held at P4 is lowered for the same reason, and so
	// is a flaw Debian rates unimportant.
	lowered := unreachable || loweredAsNotShipped(f) || heldAsKernelHeaders(f) || heldAsWriteAccess(f) ||
		heldAsDebianUnimportant(f)
	if e := f.escalation; e != nil && !lowered {
		out = append(out, escalationMark(e))
	}
	// On the catalog and not raised by it, being critical already. Not a movement, the band is where
	// the severity put it, and marked because the catalog is still the reason to fix it first. In the
	// catalog's own words, beside the `↑ KEV` of a finding it did raise.
	if f.escalation == nil && f.exploited != nil && f.exploited.Signal == exploit.SignalKEV && !lowered {
		m := consoleMark(moveListed, "")
		m.cve = f.exploited.CVE
		out = append(out, m)
	}
	// A control that declares its findings are not bounded by where the component sits.
	if f.controlFloor() {
		out = append(out, consoleMark(moveFloor, ""))
	}
	if unreachable {
		out = append(out, consoleMark(moveUnreachable, ""))
	}
	// No binary built from the finding's dependency file installs its version.
	if loweredAsNotShipped(f) {
		out = append(out, consoleMark(moveNotShipped, ""))
	}
	switch {
	case heldAsKernelHeaders(f):
		// Held at P4 because the package holds the kernel's headers and none of its code.
		out = append(out, consoleMark(moveKernelHeaders, ""))
	case heldAsWriteAccess(f):
		// Held at P4 because only people with write access set the values the workflow step inserts.
		out = append(out, consoleMark(moveWriteAccess, ""))
	case heldAsDebianUnimportant(f):
		// Held at P4 because Debian's security tracker rates the flaw unimportant for the release,
		// which in its words means the flaw does not affect the package Debian built.
		out = append(out, consoleMark(moveDebian, ""))
	case f.priorityCap != "":
		// Held at P3 because the repository's lockfile pins the reference the finding is about.
		out = append(out, consoleMark(movePinned, ""))
	}
	// The control's minimum severity raised the scanner's rating, and the floored rating is the one
	// printed: no signal raised it further and no verdict lowered it. Named apart from the context
	// floor's "floor": that one moves the tier and leaves severity alone, this one moves the severity
	// printed beside the mark.
	if f.severityFloor != "" && f.escalation == nil && !lowered {
		out = append(out, consoleMark(moveMinimum, ""))
	}
	// Not a band that moved, and marked for the same reason the others are: the location is a path in
	// a commit rather than in the tree, and a reader who takes it for the current tree reads a finding
	// that is still live as one already cleaned up.
	if f.historical {
		out = append(out, consoleMark(moveHistory, ""))
	}
	return out
}

// movedBy is the row's one mark: the first of marks.
//
// One mark, not one per input. A row has space for the answer and not for the working, and every
// input still states itself in full on the line underneath; the mark is what makes a listing of
// several hundred readable, because how much of a backlog has been argued with is then visible
// without reading a single row.
func movedBy(f finding) *movement {
	if m := marks(f); len(m) > 0 {
		return &m[0]
	}
	return nil
}

// movements is every mark standing on this finding, by its Movement menu value, or untouched where
// none does.
//
// A set where movedBy is one, because the two answer different questions: the row shows the first
// mark, and the filter finds a finding by any of them. A finding a signal raised and a control
// floored carries the signal's mark, and a filter reading only the mark would leave it out of the
// floored ones. Both read marks, so the row's mark is in the set and the set holds nothing the row
// could not have shown, with one exception: ↩ history is a mark and not a value, because a path in a
// commit moves no band, so a finding marked only that is untouched.
func movements(f finding) []string {
	out := []string{}
	for _, mv := range marks(f) {
		if mv.key != moveHistory && mv.key != moveListed {
			out = append(out, mv.key)
		}
	}
	if len(out) == 0 {
		return []string{moveUntouched}
	}
	return out
}

// messageWidth keeps the explanation to one line. Wrapping it would compete with the table for
// the eye; a reader who needs the whole text has --format json.
const messageWidth = 96

// findingSummary condenses a finding's message to a single readable line.
func findingSummary(msg string) string {
	msg = strings.TrimSpace(strings.ReplaceAll(msg, "\n", " "))
	msg = strings.Join(strings.Fields(msg), " ")
	if msg == "" {
		return ""
	}
	if len(msg) > messageWidth {
		msg = strings.TrimSpace(msg[:messageWidth-1]) + "…"
	}
	return msg
}

// wrapMessage folds a message onto lines of at most width, breaking on spaces.
//
// Capped at three lines: a scanner that fails by printing its whole usage screen would otherwise
// bury the report under it, and past three lines a reader wants --log-level trace rather than
// more of the same in a summary.
func wrapMessage(msg string, width int) []string {
	return wrapLines(msg, width, maxMessageLines)
}

// wrapLines folds a message onto lines of at most width, breaking on spaces, and onto at most
// maxLines of them, the last cut short; zero is no limit.
func wrapLines(msg string, width, maxLines int) []string {
	msg = strings.Join(strings.Fields(strings.ReplaceAll(msg, "\n", " ")), " ")
	if msg == "" {
		return nil
	}
	var lines []string
	for len(msg) > width {
		cut := strings.LastIndex(msg[:width], " ")
		if cut <= 0 {
			// One unbroken token longer than the line, a URL, or a path with no spaces in it. Emitted whole
			// and overflowing rather than split at the margin: the reason a URL is in a failure message is
			// so somebody can paste it somewhere, and one broken across two lines cannot be pasted. A long
			// line is untidy; a severed URL is unusable.
			cut = len(msg)
			if end := strings.IndexByte(msg, ' '); end > 0 {
				cut = end
			}
		}
		lines = append(lines, strings.TrimSpace(msg[:cut]))
		msg = strings.TrimSpace(msg[cut:])
		if maxLines > 0 && len(lines) == maxLines-1 {
			break
		}
	}
	// A message that ended in a token longer than the line has nothing left, and an empty last
	// line would print as a blank one under the row.
	if msg == "" {
		return lines
	}
	if len(msg) > width {
		msg = elide(msg, width)
	}
	return append(lines, msg)
}

// maxMessageLines bounds how much of one failure the summary will show.
const maxMessageLines = 3

// writeComponents breaks the verdict down by the part of the application it belongs to.
//
// The controls table answers "is the project shippable". A component is the unit a team owns and
// the unit exposure and criticality are declared on, so it is the unit someone is deciding about,
// and with several of them, "sca FAIL" says the project has a problem and stops.
//
// The clean ones are the point as much as the failing ones: PASS against a named component is
// what someone can take back to their team, and reading it off a truncated findings table by eye
// was the alternative.
func writeComponents(w io.Writer, col tui.Painter, d Data) {
	if len(d.Components) == 0 {
		return
	}
	width := 0
	for _, c := range d.Components {
		width = max(width, len(c.Name))
	}
	if d.Scope != nil {
		for _, name := range d.Scope.SkippedComponents {
			width = max(width, len(name))
		}
	}

	_, _ = fmt.Fprintln(w, heading(col, "Components"))
	for _, c := range d.Components {
		// Dim, as a passing control's is under CONTROLS: one state in one style, and a passing row
		// stays quiet beside the rows that fail.
		verdict, style := "pass", cDim
		if componentFails(d, c) {
			verdict, style = "FAIL", cFail
		}
		// A component with a target no scanner read has not passed, whatever it found in the rest.
		// With nothing found, "no findings" is true only in the sense that none were possible; with
		// findings, they are not the whole picture. Which target, and why, the errors block says once.
		if c.Errored() {
			verdict, style = "ERROR", cFail
		}
		detail := col.Paint(cDim, "no findings")
		if c.Findings > 0 {
			detail = componentBands(col, c.Priorities)
		}
		_, _ = fmt.Fprintf(w, "  %s  %s  %s\n",
			fmt.Sprintf("%-*s", width, c.Name),
			col.Paint(style, fmt.Sprintf("%-5s", verdict)),
			detail)
	}
	// Listed, not omitted. A component absent from this block renders identically to one that
	// passed, and absence is exactly how a reader concludes there was nothing to find.
	if d.Scope != nil {
		for _, name := range d.Scope.SkippedComponents {
			_, _ = fmt.Fprintf(w, "  %s  %s\n",
				fmt.Sprintf("%-*s", width, name),
				col.Paint(cDim, "not scanned"))
		}
	}
	if d.UnattributedFindings > 0 {
		// Project-scoped controls produce these. Omitting them silently would make the parts
		// look like the whole.
		_, _ = fmt.Fprintf(w, "  %s\n", col.Paint(cDim,
			fmt.Sprintf("%s not tied to a component (project-wide controls)",
				english.Count(d.UnattributedFindings, "finding"))))
	}
	_, _ = fmt.Fprintln(w)
}

// componentBands renders a component's P1–P4 counts, omitting empty ones.
func componentBands(col tui.Painter, p [4]int) string {
	labels := [4]string{"P1", "P2", "P3", "P4"}
	var parts []string
	for i, n := range p {
		if n == 0 {
			continue
		}
		parts = append(parts, col.Chip(priorityColor(labels[i]), fmt.Sprintf("%d %s", n, labels[i])))
	}
	if len(parts) == 0 {
		return col.Paint(cDim, "no priorities set")
	}
	return strings.Join(parts, " ")
}

// excludeSummary describes an exclusion by what it selects, so a reader can find it in the Saga.
func excludeSummary(e saga.ExcludeRule) string {
	var parts []string
	for _, m := range excludeMatchers(e) {
		parts = append(parts, m.Key+" "+m.Value)
	}
	return strings.Join(parts, "; ") + " · " + findingSummary(e.Reason)
}

// matcher is one thing an exclusion matches on: the descriptor field, and what was written in it.
//
// A pair rather than a sentence, because the two are different kinds of thing and a surface that
// can tell them apart should. `paths tests*` sets a field name and a glob in one typeface, where a
// reader deciding whether the pattern is right has to work out which half is ours.
type matcher struct{ Key, Value string }

// excludeMatchers is what a rule matches on, keyed by the descriptor field it was written in.
//
// Rules before paths, the order the matching is evaluated in, so a rule carrying both reads in the
// order it applies.
func excludeMatchers(e saga.ExcludeRule) []matcher {
	var out []matcher
	if len(e.Rules) > 0 {
		out = append(out, matcher{"rules", strings.Join(e.Rules, ", ")})
	}
	if len(e.Paths) > 0 {
		out = append(out, matcher{"paths", strings.Join(e.Paths, ", ")})
	}
	return out
}

// controlCounts is what a control accounts for, in bands.
//
// Bands rather than severities, because that is what the rest of the report is about: the verdict
// is a band, the components are broken down by band, and the gate is set in bands by default. A
// row answering in what the scanner called the flaw asked a reader to hold two vocabularies and
// map between them, in the block that is supposed to be the summary.
//
// A run that ranked nothing has no bands to show, and falls back to what it does have. A control
// with no findings says that, where empty bands would read "no priorities set", as though
// something had been left undone.
func controlCounts(col tui.Painter, s summary, control string) string {
	if s.controlFindings[control] == 0 {
		return col.Paint(cDim, "no findings")
	}
	if !s.prioritized {
		return bandsText(col, s.bands[control])
	}
	return componentBands(col, s.controlBands[control])
}

// bandsText renders per-control severity counts, omitting empty bands, each filled with its own
// severity's color.
//
// Filled for the same reason the priority counts are: the count and the word it counts are one
// fact, and a control row is read by shape rather than word by word.
func bandsText(col tui.Painter, b sevCounts) string {
	var parts []string
	if b.critical > 0 {
		parts = append(parts, col.Chip(cCritical, fmt.Sprintf("%d critical", b.critical)))
	}
	if b.high > 0 {
		parts = append(parts, col.Chip(cHigh, fmt.Sprintf("%d high", b.high)))
	}
	if b.medium > 0 {
		parts = append(parts, col.Chip(cMedium, fmt.Sprintf("%d medium", b.medium)))
	}
	if b.low > 0 {
		parts = append(parts, col.Chip(cLow, fmt.Sprintf("%d low", b.low)))
	}
	if len(parts) == 0 {
		return col.Paint(cDim, "no findings")
	}
	return strings.Join(parts, " ")
}

// priorityColor is the band's own color, from the one place that decides it.
func priorityColor(p string) tui.Style { return tui.PriorityStyle(p) }

func severityColor(s sarif.Severity) tui.Style {
	switch s {
	case sarif.SeverityCritical:
		return cCritical
	case sarif.SeverityHigh:
		return cHigh
	case sarif.SeverityMedium:
		return cMedium
	default:
		return cLow
	}
}

// noLocation is what a finding the scanner gave no location shows where its location would be.
//
// Said rather than left as a dash, because a dash reads as a value lost on the way, and the reader
// deciding whether to open the scanner's own output needs to know the scanner wrote none.
const noLocation = "no location from the scanner"

// whereShown is a location as a reader sees it: the location, or noLocation where there is none.
func whereShown(loc string) string {
	if loc == "" {
		return noLocation
	}
	return loc
}

func dash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}

func scoreStr(f finding) string {
	if f.hasScore {
		return fmt.Sprintf("%.1f", f.score)
	}
	return "-"
}

// sortedKeys orders map keys so the report is stable run to run.
func sortedKeys(m map[string][]string) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// writeMeasuredAgainst records what each scanner measured and against what, under the controls it
// describes.
//
// A fact about the run rather than about any finding, and for a compliance control it is the
// first thing asked of the evidence: a report that does not name the standard it applied cannot
// be defended. Aligned to the controls block above it, because it is a continuation of that list
// rather than a new one.
func writeMeasuredAgainst(w io.Writer, col tui.Painter, d Data, width int) {
	lines := provenanceLines(d)
	if len(lines) == 0 {
		return
	}
	_, _ = fmt.Fprintln(w)
	writeMeasuredRows(w, col, lines, width, d.Evidence)
}

// measuredText is a scanner's row, and where the checks it left for a person are listed when this
// view does not list them.
func measuredText(l provenanceLine, evidence bool) string {
	text := l.Label()
	if l.Detail != "" {
		text += " · " + l.Detail
	}
	// Right after the count, so "them" is the checks it counts rather than the scope beside them.
	if l.Unsettled != "" && !evidence {
		text = strings.Replace(text, l.Unsettled, l.Unsettled+" · "+unsettledEvidenceFlag, 1)
	}
	return text
}

// writeMeasuredRows is the MEASURED AGAINST heading and a row per control, the control names
// padded to width.
func writeMeasuredRows(w io.Writer, col tui.Painter, lines []provenanceLine, width int, evidence bool) {
	_, _ = fmt.Fprintln(w, heading(col, "Measured against"))
	for _, l := range lines {
		writeUnder(w, col, width, l.Control, measuredText(l, evidence))
	}
}

// minWrapWidth is the narrowest a control's sentence is wrapped to, however narrow the terminal.
const minWrapWidth = 20

// writeUnder prints a control's row and wraps what it has to say under itself.
//
// Wrapped rather than left to run off the edge. These carry a sentence explaining what a scanner
// covered or could not, and the half a reader acts on is the end of it: a line that leaves the
// screen has taken away the reason and kept the name. The same treatment a control's errors get,
// and for the same reason.
//
// The sentence wraps within the terminal, counting the control's column and the gutters in front of
// it, and within messageWidth where the terminal is wider or there is none. However many lines that
// takes: these are Draugr's own sentences rather than a scanner's output, so none runs to a usage
// screen, and a narrow terminal would otherwise cut off the end a wide one shows.
//
// On a terminal the facts flow between their separators, so a fact such as `commit: not stated`
// keeps its key and its value on one line.
func writeUnder(w io.Writer, col tui.Painter, width int, control, text string) {
	room := messageWidth
	cols := tui.Columns(w)
	if cols > 0 {
		room = min(room, cols)
	}
	textRoom := max(room-width-4, minWrapWidth)
	lines := wrapLines(text, textRoom, 0)
	if cols > 0 {
		lines = flowText(text, textRoom)
	}
	for i, line := range lines {
		name := fmt.Sprintf("%-*s", width, control)
		if i > 0 {
			name = strings.Repeat(" ", width)
		}
		// A fact too wide for the column, such as a digest after its key, starts one gap in from the
		// edge instead, where it has the line's width.
		if cols > 0 && i > 0 && utf8.RuneCountInString(line) > textRoom {
			_, _ = fmt.Fprintf(w, "    %s\n", col.Paint(cDim, line))
			continue
		}
		_, _ = fmt.Fprintf(w, "  %s  %s\n", name, col.Paint(cDim, line))
	}
}

// exploitabilityLine summarizes the feeds a run's severities were enriched from, or "" when
// there were none.
//
// Beside the SBOM line rather than in the findings table: it describes the run, and a reader asking
// "is this data current" is asking about the whole scan rather than any one result.
// exploitabilityLine names the feeds, their dates, and, the part a reader actually wants. What they
// did to this run.
//
// Dates alone say enrichment ran, not whether it changed anything, so the only way to find out
// was to read every finding looking for an escalation note and then wonder whether one had been
// missed. "nothing raised" is a real answer and it takes one word to give.
func exploitabilityLine(feeds []FeedProvenance) string {
	if len(feeds) == 0 {
		return ""
	}
	parts := make([]string, 0, len(feeds))
	for _, f := range feeds {
		part := strings.ToUpper(f.Name)
		if !f.FetchedAt.IsZero() {
			part += " " + f.FetchedAt.UTC().Format(time.DateOnly)
		} else {
			part += " (file)" // supplied by hand: there is no fetch date to give
		}
		if f.Stale {
			part += ", stale"
		}
		parts = append(parts, part)
	}
	return strings.Join(parts, " · ")
}

// scannerDataLine is the state of each data source the run's scanners read, "trivy vulnerability
// database published 2026-10-10, downloaded 2026-10-11", or "" when no scanner reports one.
func scannerDataLine(ds []engine.ScannerData) string {
	parts := make([]string, 0, len(ds))
	for _, d := range ds {
		if p := DataSourceState(d); p != "" {
			parts = append(parts, p)
		}
	}
	return strings.Join(parts, " · ")
}

// DataSourceState is one data source as the tool reports it: the tool and the data, when its
// publisher built it and when this machine downloaded it, each where the tool says, and "refused as
// too old" where the tool will not use the copy. Not "stale", which a feed uses for a copy past its
// maxAge and still read. "" for a source with none of these, which says nothing a reader could
// act on.
//
// Dates rather than ages, so a saved report reads the same on any later day.
func DataSourceState(d engine.ScannerData) string {
	var when []string
	if !d.Published.IsZero() {
		when = append(when, "published "+d.Published.UTC().Format(time.DateOnly))
	}
	if !d.Downloaded.IsZero() {
		when = append(when, "downloaded "+d.Downloaded.UTC().Format(time.DateOnly))
	}
	if d.TooOld != "" {
		when = append(when, "refused as too old")
	}
	if len(when) == 0 {
		return ""
	}
	return d.Tool + " " + d.Name + " " + strings.Join(when, ", ")
}

// unpinnedCacheLine names the images whose findings came from a cache entry that could not be
// content-addressed, or "" when none did.
//
// The cache is content-addressed, and a report that does not say where that held is a report
// claiming more than it knows. An image named by a tag alone has a stable key and unstable bytes:
// the tag may have been rebuilt since the entry was written, and the findings then describe an
// image that is no longer there, a pass over code nobody is running.
//
// It says what to do rather than only what happened, because both answers are one step away: pin
// the digest in the descriptor and the entry becomes content-addressed, or refuse the entry with
// --cache-require-digest and take the re-scan.
func unpinnedCacheLine(refs []string) string {
	if len(refs) == 0 {
		return ""
	}
	// A count, never a list. The rows carry the mark and say which findings this applies to, so naming
	// the references again here answers a question already answered, and on a descriptor with dozens
	// of images it is a list nobody reads at the foot of the one they do.
	//
	// What the count adds is scale: one image out of thirty is a different report from thirty out
	// of thirty, and that is the part the rows cannot say. Which ones, for a run with no findings
	// to mark, is in the JSON and in --evidence.
	return fmt.Sprintf("from cache, %s reused on a tag, so it may describe an earlier build. Pin a digest.",
		english.Count(len(refs), "image"))
}

// historicalNote says that a finding's location is a path in a commit rather than in the tree.
//
// Without it the location column is read as current, and a path that no longer exists reads as
// something already cleaned up. That inference is backwards: a credential reachable from any
// commit is still fetchable by anyone who can clone, so removing it from the tip is not
// remediation and the finding is not stale. One line, because a reader scanning a table of
// findings is counting, not reading.
func historicalNote(historical bool) string {
	if !historical {
		return ""
	}
	return "in git history · path as it was then. Rotate it; deleting it does not unpublish it."
}

// runLine accounts for the run: what it cost, and the numbers that decide whether anything can be
// done about it.
//
// A reader looking at this is asking one question, why did that take so long, and the answer is
// either "it was waiting" or "one control is slow". So it reports how many ran at once and which
// control took longest: the first says whether more parallelism is available, the second says
// whether it would help.
//
// What it no longer reports is how many jobs were answered by an identical one. That is the
// scheduler's own bookkeeping, true and unactionable, and a number nobody can act on teaches a
// reader to skip the line it is on.
//
// Wall-clock rather than the sum of the jobs, because jobs run concurrently and their sum is a
// number that matches nothing the reader experienced.
func runLine(st engine.Stats) string {
	if st.Jobs == 0 || st.Duration <= 0 {
		return ""
	}
	line := fmt.Sprintf("%s in %s", english.Count(st.Jobs, "job"), st.Duration.Round(time.Millisecond))
	// Only where it bound the run. Concurrency is a ceiling, and a run with fewer jobs than the
	// ceiling never reached it: "30 jobs, 32 at a time" is arithmetic that does not add up, and a
	// reader who tries to make it add up is reading a number that was never going to help them.
	if st.Concurrency > 0 && st.Jobs > st.Concurrency {
		line += fmt.Sprintf(", %d at a time", st.Concurrency)
	}
	if name, took := slowestControl(st.ByControl); name != "" {
		// "scanner time" because it is summed across that control's jobs, which ran concurrently:
		// a control can hold more of it than the run took in wall clock, and a number larger than
		// the duration beside it reads as the report contradicting itself.
		line += fmt.Sprintf(" · %s took the most scanner time, %s", name, took.Round(time.Millisecond))
	}
	if st.CacheHits > 0 {
		line += fmt.Sprintf(" · %d from cache", st.CacheHits)
		// The age of the oldest thing this run trusted. Twelve results reused is a different
		// statement an hour old and a day old, and the count alone does not distinguish them.
		if st.OldestCacheAge > 0 {
			line += fmt.Sprintf(", oldest %s", roundAge(st.OldestCacheAge))
		}
	}
	if w := waitSummary(st.ToolWaits); w != "" {
		line += " · " + w
	}
	if r := refreshSummary(st.DataRefresh); r != "" {
		line += " · " + r
	}
	// No full stop. It is a row in a label column now, not a sentence, and it was the only one of
	// the seven that ended in one.
	return line
}

// roundAge renders a cache entry's age at the precision a reader acts on.
//
// Hours from an hour, minutes from a minute, seconds from a second. "19h" and "42m" answer
// "should I re-run"; "19h3m12.4s" asks the reader to do the rounding themselves, in a line already
// carrying four other numbers. Under a second it is milliseconds, the unit the run's own duration
// uses on the same line. Each step keeps the age above zero, because "0s" reads as no age at all
// beside a count of entries that have one.
func roundAge(d time.Duration) time.Duration {
	switch {
	case d >= time.Hour:
		return d.Round(time.Hour)
	case d >= time.Minute:
		return d.Round(time.Minute)
	case d >= time.Second:
		return d.Round(time.Second)
	case d >= time.Millisecond:
		return d.Round(time.Millisecond)
	}
	return d
}

// slowestControl names the control that took longest, summed across its jobs.
//
// The one worth attention, rather than the one with the most jobs: with concurrency the parts do
// not add up to the whole, and somebody deciding whether to raise --jobs needs to know whether one
// control would still be there afterwards.
func slowestControl(byControl map[string]time.Duration) (string, time.Duration) {
	var name string
	var took time.Duration
	for control, d := range byControl {
		// Ties broken by name, so a report built twice reads the same.
		if d > took || (d == took && name != "" && control < name) {
			name, took = control, d
		}
	}
	return name, took
}

// waitSummary says how much of the run was spent queueing for a tool's cache rather than scanning.
//
// The total, once, rather than a line per wait: the waits happen inside concurrent jobs and
// overlap, so a reader adding up individual messages would overstate the cost. Reported next to
// the duration because that is where somebody asking "why did this take so long" is looking, and
// it is the one figure that answers them.
//
// Sub-second totals are not reported. A wait too short to perceive does not explain a slow scan,
// and printing it competes with the findings for the same line.
func waitSummary(waits map[string]time.Duration) string {
	const worthSaying = time.Second
	tools := make([]string, 0, len(waits))
	for tool, d := range waits {
		if d >= worthSaying {
			tools = append(tools, tool)
		}
	}
	if len(tools) == 0 {
		return ""
	}
	sort.Strings(tools)
	parts := make([]string, 0, len(tools))
	for _, tool := range tools {
		parts = append(parts, fmt.Sprintf("%s waiting for the %s cache",
			waits[tool].Round(time.Second), tool))
	}
	return strings.Join(parts, ", ")
}

// refreshWorthSaying is the shortest data refresh a report mentions. A refresh that checked a
// database was current and fetched nothing takes a fraction of a second, and listing it explains
// nothing about a run's duration.
const refreshWorthSaying = time.Second

// refreshed is the run's data refreshes long enough to mention, and their total.
func refreshed(rs []engine.DataRefresh) ([]engine.DataRefresh, time.Duration) {
	var out []engine.DataRefresh
	var total time.Duration
	for _, r := range rs {
		if r.Took >= refreshWorthSaying {
			out = append(out, r)
			total += r.Took
		}
	}
	return out, total
}

// refreshSummary is the --evidence account of the data refreshes worth mentioning: the total, then
// each scanner's data and how long it took.
func refreshSummary(rs []engine.DataRefresh) string {
	list, total := refreshed(rs)
	if len(list) == 0 {
		return ""
	}
	parts := make([]string, 0, len(list))
	for _, r := range list {
		part := r.Scanner
		if len(r.Data) > 0 {
			part += " " + english.And(r.Data)
		}
		part += " " + r.Took.Round(time.Millisecond).String()
		if r.Failed {
			part += ", failed"
		}
		parts = append(parts, part)
	}
	return fmt.Sprintf("%s refreshing scanner data: %s", total.Round(100*time.Millisecond), strings.Join(parts, ", "))
}

// toolBuildLines reports which build of each external scanner ran, and flags the ones Draugr
// cannot vouch for.
//
// One line for everything Draugr fetched and checked, because that is a single fact and does not
// need a row each. Anything weaker gets its own line carrying the reason, because those are the
// ones a reader has to decide about.
func toolBuildLines(tools []ToolBuild) []string {
	if len(tools) == 0 {
		return nil
	}
	var verified, other []string
	for _, t := range tools {
		label := t.Name
		if t.Version != "" {
			label += " " + t.Version
		}
		if t.Level == "pinned" || t.Level == "signed" {
			verified = append(verified, label)
			continue
		}
		other = append(other, label+" · "+t.Reason)
	}
	sort.Strings(verified)
	sort.Strings(other)

	// The fact, not its label. The evidence block puts "scanners" and "unverified" in a column of
	// their own, and a line that names itself as well says it twice.
	var out []string
	if len(verified) > 0 {
		out = append(out, strings.Join(verified, ", "))
	}
	out = append(out, other...)
	return out
}

// repositoryRows is what was read and at which commit, one row per repository.
//
// A table rather than a sentence each. A component may hold several repositories and a descriptor
// may hold many components, so this is the block that grows without bound, and fifty sentences
// each naming a URL in the middle of them cannot be compared.
//
// The host stays. It was dropped on the argument that every row carries the same one, which is
// true of a project whose repositories all live in one place and false of the ones this block
// exists for: a descriptor that reads from a forge and a vendor's mirror has two rows that differ
// only there, and neither says which is which.
func repositoryRows(repos []RepositoryProvenance) [][2]string {
	out := make([][2]string, 0, len(repos))
	for _, r := range repos {
		where := repositoryName(r.URL)
		// Named, because eight characters of hex is not self-evidently anything and this block
		// prints three different kinds of it. A reader who does not already know cannot tell a
		// commit from the digest of a file two rows down.
		var said string
		if rev := r.Short(); rev != "" {
			said = "commit " + rev
		}
		// Clauses after it, each one a fact about the scan, so the revision is always the first
		// thing in this column and always says what it is.
		var notes []string
		if r.WorkingTree {
			notes = append(notes, "working tree")
		}
		// Said rather than left to be inferred from a path that means nothing on anybody else's
		// machine. A checkout with no remote has no portable identity, which is legitimate and is
		// the reason this row cannot name one.
		if localPath(r.URL) {
			notes = append(notes, "no git remote")
		}
		// The uncommitted work is the reason a working-tree scan was asked for, so it is included
		// rather than missing, and the result cannot be reproduced from the revision. Uncommitted
		// files a scan left out are not repeated here: they are a caveat, said in every view.
		if r.WorkingTree && r.Uncommitted > 0 {
			notes = append(notes,
				fmt.Sprintf("%s, not reproducible", english.Count(r.Uncommitted, "uncommitted file")))
		}
		if len(notes) > 0 {
			said = strings.TrimPrefix(said+" · "+strings.Join(notes, " · "), " · ")
		}
		out = append(out, [2]string{where, strings.TrimSpace(said)})
	}
	return out
}

// repositoryName renders a repository the way every other row that names one does.
//
// The scheme goes, because it is the transport rather than the repository, and `.git` goes with
// it: the same repository cloned with and without the suffix is one repository, and a reader
// comparing this against a descriptor fragment's row should not have to notice the difference.
//
// Rendering only. The string this trims is what a finding is identified by downstream, where two
// spellings of one repository are already two, and normalizing it there would make every finding
// recorded under the old spelling a different finding.
func repositoryName(url string) string {
	if localPath(url) {
		return url
	}
	// Only the two that are noise. Every row carries one or the other and neither tells a reader
	// anything, where any other scheme is part of what the address is: dropping it from
	// `file:///srv/mirror` leaves a string that reads as a path on the reader's own machine.
	for _, transport := range []string{"https://", "http://"} {
		if rest, ok := strings.CutPrefix(url, transport); ok {
			url = rest
			break
		}
	}
	return strings.TrimSuffix(url, ".git")
}

// localPath reports whether this is a directory on the machine that scanned rather than a
// repository anybody else can name. It is what `Source()` falls back to when a checkout has no
// remote to resolve.
func localPath(url string) bool {
	return url == "" || strings.HasPrefix(url, ".") || strings.HasPrefix(url, "/") ||
		strings.HasPrefix(url, "~")
}

// sbomLine reports what inventory the run produced.
//
// An assembled project document is called out rather than counted in with the rest: it is the one
// that answers "what does this release contain", and "3 documents" would hide it among the parts
// it was built from.
func sbomLine(docs []sbom.Document) string {
	if len(docs) == 0 {
		return ""
	}
	parts := 0
	project := false
	for _, d := range docs {
		if d.Project {
			project = true
			continue
		}
		parts++
	}
	switch {
	case project && parts > 0:
		return fmt.Sprintf("1 project document + %s (%s)", english.Count(parts, "component document"), docs[0].Format)
	case project:
		return fmt.Sprintf("1 project document (%s)", docs[0].Format)
	default:
		return fmt.Sprintf("%s (%s)", english.Count(parts, "document"), docs[0].Format)
	}
}

// coverageNotes are the lines under the band counts saying the run covered less than all of it: a
// scope narrowed to some components or controls, scan errors the run accepted, and, on a run that
// passes, how much it left unread, since a finding there would have been missed. A run that fails
// already asks to be read on.
//
// Under the counts rather than beside the verdict. The title line is the verdict, what was scanned
// and how long it took, and stays that way; the first line under the counts is still the next
// thing a reader meets, so a PASS covering part of the run is never read on its own.
//
// The component ratio, because "2 of 12" is the fact that changes what the verdict means, and the
// control names, because there are few of them and the names are the answer. Empty for an unscoped
// run with nothing accepted, which is nearly all of them.
func coverageNotes(d Data) []string {
	var out []string
	if sc := d.Scope; sc != nil {
		// Only what narrowed. The components block names each one left out, so this says how many.
		var parts []string
		if n := len(sc.SkippedComponents); n > 0 {
			parts = append(parts, fmt.Sprintf("%d of %d components", len(d.Components), len(d.Components)+n))
		}
		if len(sc.Controls) > 0 {
			parts = append(parts, "the "+english.And(sc.Controls)+" "+english.Choose(len(sc.Controls), "control", "controls"))
		}
		if len(parts) > 0 {
			out = append(out, "Scoped to "+strings.Join(parts, " and ")+".")
		}
	}
	if d.AcceptedErrors {
		if n := len(notReached(d)); n > 0 {
			out = append(out, fmt.Sprintf("Partial: %d of %s not reached, and the run accepted it.",
				n, english.Count(len(d.Run.Targets), "target")))
		} else {
			out = append(out, "Partial: the run accepted its scan errors.")
		}
	}
	if d.Verdict.Verdict != norn.Fail {
		if note := unreadCounted(d.Run.Inputs); note != "" {
			out = append(out, "Partial: "+note+".")
		}
	}
	return out
}

// writeCoverageNotes prints coverageNotes, one line each, in the accent a caveat on every count
// wears.
func writeCoverageNotes(w io.Writer, col tui.Painter, d Data) {
	for _, n := range coverageNotes(d) {
		_, _ = fmt.Fprintf(w, " %s\n", col.Paint(cAccent, n))
	}
}

// writeActions renders the fix list as things to do rather than things that are wrong.
//
// One row per action, each saying how many findings it clears and where. A reader deciding what to
// spend an afternoon on is choosing between actions, and a list of findings makes them do the
// grouping in their head, which for a library carrying a dozen CVEs is a dozen rows describing one
// upgrade.
func writeActions(w io.Writer, col tui.Painter, s summary, d Data, limit int) (listed int) {
	actions, external := groupActions(s.findings, d.Run.Stats.UnpinnedCacheHits, s.copies...)

	if len(actions) == 0 {
		// Everything found belongs to somebody else. Saying "no findings" would be false and
		// saying nothing would be worse, so say exactly that.
		writeWrapped(w, col, cDim, "", externalLine(external))
		if band := narrowedTo(s); band != "" {
			writeWrapped(w, col, cDim, "", band)
		}
		_, _ = fmt.Fprintln(w)
		return 0
	}

	// One list per kind of work, in WorkOrder. Grouped after ranking, so each list keeps the order
	// the ranking gave its actions.
	// Decided over every action, not per list: a list whose rows share one component would
	// otherwise drop the name its neighbors print, and the same component would read as named in
	// one list and missing from the next.
	nameComponents := actionsNameComponents(actions)
	// Decided over every action for the same reason: a list naming no control beside one that does
	// would read as though the first had none.
	nameControls := !oneControl(actions)
	byKind := map[skald.ActionKind][]action{}
	for _, a := range actions {
		byKind[a.kind] = append(byKind[a.kind], a)
	}

	// Every action and every finding, across the lists. Each list says what it holds and how much of
	// it is not shown, so the heading speaks for the whole and the lists account for the rest.
	if total := acrossLists(actions, byKind); total != "" {
		writeHeadline(w, col, heading(col, "What to do"), cDim, total, 2)
	} else {
		_, _ = fmt.Fprintf(w, "%s\n", heading(col, "What to do"))
	}
	// An upgrade here clears only what is listed, so a reader has to know when more is not.
	if band := narrowedTo(s); band != "" {
		writeWrapped(w, col, cDim, "  ", band)
	}
	// Said once for the run, under the count that sets checks apart, because it is the same for
	// every check: a check that finds nothing wrong leaves the code as it is, and the finding returns
	// on every scan until somebody records that decision.
	if _, checks := splitChecks(actions); len(checks) > 0 {
		writeWrapped(w, col, cDim, "  ", checkEnding)
	}
	for _, kind := range listKinds(byKind) {
		as := byKind[kind]
		rows := foldLines(as)
		shown := rows
		// Never cut. Each row is a whole image, there are as many as the descriptor names, and the
		// list exists so the largest reductions are not left below a "not listed" line.
		if limit >= 0 && len(shown) > limit && kind != skald.KindImage {
			shown = shown[:limit]
		}
		// On a terminal too narrow for the count beside the list's name, on the line under it, at the
		// rows' indent.
		_, _ = fmt.Fprintln(w)
		writeHeadline(w, col, listName(kind), cDim, countLine(as), 2)
		// Counted over the whole list, as the headline above it is and as the HTML report counts
		// it. The note says how much of the list the policy could not split, and a reader reads it
		// as that: counted over the rows printed, a list cut at --top claimed a handful where every
		// row past the cut was left whole too.
		for _, note := range policyNotes(as) {
			writeWrapped(w, col, cDim, "  ", note)
		}
		renderActionRows(w, col, shown, d.View == ViewCompact, nameComponents, nameControls)
		if len(shown) < len(rows) {
			_, _ = fmt.Fprintf(w, "  %s\n", col.Paint(cDim, fmt.Sprintf("… and %s not listed",
				english.Count(len(rows)-len(shown), "action"))))
			listed = limit
		}
	}
	if len(external) > 0 {
		writeWrapped(w, col, cDim, "", externalLine(external))
	}
	_, _ = fmt.Fprintln(w)
	return listed
}

// writeTail ends a report with what the run produced and what else it can be asked.
//
// Shared by both listings. A receipt that appears only in the view somebody is not using is one
// nobody sees, which is what a duplicated tail drifts into.
//
// listing is false where no findings were listed and none can be: a run judged on a change that
// introduced nothing. The rows offering another view of them, and a rule to explain, then offer
// nothing, and only what this run makes worth trying is left.
func writeTail(w io.Writer, col tui.Painter, s summary, d Data, listed int, listing bool) {
	writeEffects(w, col, s, d)
	// What stands behind the verdict, under the findings rather than over them.
	//
	// It answers "can I trust this run" where the findings answer "what did it find", and the
	// second question is the one a reader came with. Six paragraphs of provenance between the
	// verdict and the list pushed the list off the screen for a reader who asked for both.
	if d.Evidence {
		_, _ = fmt.Fprintf(w, "%s\n", heading(col, "Evidence"))
		writeEvidence(w, col, d, "  ")
	}
	writeReports(w, col, d)
	writePublished(w, col, d)
	if dense(d) {
		// The dense view leaves out what describes the run and keeps the one row that says where the
		// rest of it is: a compact list of the first few findings is the view most likely to have
		// left most of them out.
		if wantsReport(s, d, listed) {
			t := tui.NewTable(col).Indent("  ").Fit(tui.Columns(w)).MoveLast()
			t.Row(tui.Styled(cDim, htmlReportFlags(d)), tui.Styled(cDim, reportRowSays))
			_, _ = fmt.Fprintln(w, heading(col, "Try"))
			t.Render(w)
		}
		return
	}
	// "Try", because none of it is required and a heading that reads as instructions puts a reader
	// who has already got their answer through a list of things they are apparently expected to do.
	//
	// A row each, rather than a sentence naming two flags with a comma between them. A reader
	// scanning for something to type finds it in a column; the same two flags inside a sentence
	// have to be read whole to find out neither of them applies.
	// Bounded to the terminal, and a command too long to sit beside the others gets its description
	// on the next line, rather than pushing every description over the edge.
	t := tui.NewTable(col).Indent("  ").Fit(tui.Columns(w)).MoveLast()
	rows := 0
	row := func(what, does string) {
		t.Row(tui.Styled(cDim, what), tui.Styled(cDim, does))
		rows++
	}
	// The rows offering another look at the findings, on a run that listed some or that has
	// something else to suggest.
	views := len(s.findings) > 0 && listing || len(d.Suggestions) > 0
	if views && listed > 0 {
		// Only where something was left out. Offering to show everything below a list that is
		// already everything is advice that reads as the product not knowing what it printed. The
		// number is the one printed, which --top sets.
		switch {
		case d.View == ViewActions:
			row("--top 0", "every action, not the first "+english.Word(listed)+" in each list")
		case s.folded:
			row("--top 0", "every finding, one row each")
		default:
			row("--top 0", "every one of them, not the first "+english.Word(listed))
		}
	}
	// Decided here rather than among the caller's tips, because only the renderer knows which
	// blocks it cut, and kept under --no-tips with the other rows that describe this report. Offered
	// where the console left findings out or listed all of them, and not where the run already
	// writes an HTML report, which holds every row.
	if wantsReport(s, d, listed) {
		row(htmlReportFlags(d), reportRowSays)
	}
	// A caveat row standing for several files names none of them; the evidence lists each.
	if c, ok := foldedCaveat(d); ok && !d.Evidence {
		row("--evidence", "each file behind a caveat row such as "+c.what)
	}
	// A first run with nothing found has no findings for another view to show, and the rows would
	// stand between the reader and the one that writes a descriptor.
	if views && listing && (len(s.findings) > 0 || !d.NoDescriptor) {
		if d.View != ViewCompact {
			row("--view compact", "one line each, to see how much there is")
		}
		if d.View == ViewActions {
			// The findings view folds a rule's findings too, so "one row each" needs --top 0 wherever
			// either view would put two on a row.
			switch acts, _ := groupActions(s.findings, nil, s.copies...); {
			case foldsAny(acts):
				row("--view findings --top 0", "every flagged line, one row each")
			case len(foldFindings(s.findings)) < len(s.findings):
				row("--view findings --top 0", "every finding, one row each")
			default:
				row("--view findings", "the findings themselves, one row each")
			}
		} else {
			row("--view actions", "the same findings as a list of things to do")
		}
		if len(s.findings) > 0 {
			// The other answer to a finding besides changing the code: deciding it does not apply.
			// Fixed text, and the id as the rows print it, which config.exclude matches exactly. A
			// run with no descriptor has no config to write it in, so it is offered the command
			// that writes one, which is where imports and ignores are set too.
			if d.NoDescriptor {
				row(initRowWhat, initRowSays)
			} else {
				row(excludeRowWhat, excludeRowSays)
				for _, line := range excludeEntry {
					row(line, "")
				}
			}
			// explain reads the run's report, so a run that wrote none says what it needs; offered
			// bare, the next command the reader types fails with "no scan report here". A run that
			// wrote reports without the SARIF explain reads is first given the run that writes it.
			if flags, ok := sarifReportFlags(d); ok {
				row(flags, explainReadsSays)
			}
			switch {
			case d.ReportsDir == "" && d.PublishedSARIF != "":
				if explainFinds(filepath.Dir(d.PublishedSARIF)) && filepath.Base(d.PublishedSARIF) == Filename("sarif") {
					row("draugr explain <rule>", "what a rule means and how to fix it")
				} else {
					row("draugr explain <rule> -r "+d.PublishedSARIF, "what a rule means and how to fix it")
				}
			case d.ReportsDir == "":
				row("draugr explain <rule>", "what a rule means and how to fix it, from "+defaultReportsDir)
			case explainFinds(d.ReportsDir):
				row("draugr explain <rule>", "what a rule means and how to fix it")
			default:
				row("draugr explain <rule> -r "+filepath.Join(d.ReportsDir, Filename("sarif")), "what a rule means and how to fix it")
			}
		}
	}
	// Whatever this particular run makes worth trying, after the ones that are always true.
	for _, sug := range d.Suggestions {
		row(sug.What, sug.Why)
	}
	if rows == 0 {
		return
	}
	_, _ = fmt.Fprintln(w, heading(col, "Try"))
	t.Render(w)
}

// excludeRowWhat and excludeRowSays are the TRY row naming where a rule that does not apply is set
// aside, under a run that listed findings. It fits 80 columns beside the widest command TRY offers.
const (
	excludeRowWhat = "config.exclude"
	excludeRowSays = "set aside; findings stay, suppressed"
)

// initRowWhat and initRowSays are the TRY row a run with no descriptor gets in place of the
// config.exclude row: the command that writes the file every key the run could name lives in.
const (
	initRowWhat = "draugr init"
	initRowSays = "writes draugr.saga.yaml: imports, ignores and exclusions"
)

// excludeEntry is the entry config.exclude takes, as it is written under the key. rules matches a
// finding's rule id whole, or with `*` for any run of characters (saga.WildcardMatch), so the entry
// asks for the full id: the short name an action's title quotes matches nothing.
//
// A schematic rather than one finding's entry, because it sits under a list rather than beside a
// row, and filled in from the top of that list it would offer to set aside the finding the run
// ranks first to fix. It still shows the narrow form: an entry with rules alone sets aside every
// finding of the rule in every file, including the ones added later, and paths and expires are
// the fields a reader has to know about to write anything narrower. paths takes the finding's file
// as a row prints it, less the line, since paths match files and saga refuses the `:line` form.
//
// The reason fits a rule that does not apply and a risk accepted on purpose alike, in the row's own
// verb, and no line is wider than the widest command TRY offers, so the entry never pushes the
// column of descriptions to the right. An unfilled entry is refused by validate, since the date
// placeholder does not parse.
var excludeEntry = []string{
	"  - rules: [<full rule id>]",
	"    paths: [<file without :line>]",
	"    reason: <why it is set aside>",
	"    expires: <YYYY-MM-DD>",
}

// htmlReportFlags is what to type for an HTML report: -o where the run writes no report files, and
// otherwise --report with the formats it already writes, because --report replaces the list it is
// given rather than adding to it.
func htmlReportFlags(d Data) string {
	if d.ReportsDir == "" {
		return "--report " + strings.Join(suggestedReports, ",") + " -o " + defaultReportsDir
	}
	return "--report " + strings.Join(append(slices.Clone(d.Reports), "html"), ",")
}

// explainReadsSays is what the TRY row writing the SARIF says it gives.
const explainReadsSays = "the report draugr explain reads"

// sarifReportFlags is what to type for the SARIF `draugr explain` reads, on a run that wrote reports
// to -o but left sarif out of --report: the formats it already writes with sarif added, since
// --report replaces the list it is given, and the same -o, so the explain row under it names the
// file that run writes. ok is false where the run wrote no reports, or wrote the SARIF.
func sarifReportFlags(d Data) (string, bool) {
	if d.ReportsDir == "" || slices.Contains(d.Reports, "sarif") {
		return "", false
	}
	return "--report " + strings.Join(append(slices.Clone(d.Reports), "sarif"), ",") + " -o " + d.ReportsDir, true
}

// foundNote is what the FOUND heading says about its rows, in every format.
const foundNote = "read from the tree · what each kind of file turned on"

// writeFound lists what a run read from its repositories to turn its controls on, a row per kind of
// file, in the rows `draugr init` prints for the same tree. Nothing on a run whose descriptor names
// its controls itself, since its reader already wrote down what to scan.
func writeFound(w io.Writer, col tui.Painter, d Data) {
	if len(d.Found) == 0 {
		return
	}
	_, _ = fmt.Fprintf(w, "%s  %s\n", heading(col, "Found"), col.Paint(cDim, foundNote))
	t := tui.NewTable(col).Indent("  ").Fit(tui.Columns(w))
	for _, f := range d.Found {
		files := tui.PlainCell(f.Files)
		if len(f.Paths) > 0 {
			files.Shorten = func(n int) string { return scaffold.PathListWithin(f.Paths, n) }
		}
		t.Row(tui.PlainCell(f.Kind), files, tui.Styled(cDim, f.Did))
	}
	t.Render(w)
	_, _ = fmt.Fprintln(w)
}

// writeSignals names everything that argued with a band, and what each one did.
//
// One section rather than three, because they answer one question: what moved this ranking away
// from what severity alone would have given.
//
// Every row reads the same, because every row is the same kind of thing: something that argued
// with a band, and how much it moved. The colors belong on the marks in the listing below, where a
// reader is looking for the argued-with rows among hundreds; here there are a handful of rows and a
// label on each, and a hue would be decoration on a thing that is already found.
//
// How each one moves a finding is in the HTML and markdown reports, which have the width for it. A
// terminal row that carried the rule would push what the signal did off the line.
func writeSignals(w io.Writer, col tui.Painter, d Data, s summary, onlyUnread bool) {
	rows, notes := signals(d, s)
	if onlyUnread {
		// The compact view keeps what says the answer is less than it appears: findings KEV and EPSS
		// could not check, whether for want of a lookup, for want of an ecosystem's advisories, or
		// because an imported file names no CVE.
		notes = nil
		for _, note := range []string{lookupNote(d, s), advisoriesNote(d, s), unresolvedNote(d, s)} {
			if note != "" {
				notes = append(notes, note)
			}
		}
		if slices.ContainsFunc(rows, func(r signalRow) bool { return r.Name == "KEV" }) {
			notes = append(notes, noCVENotes(d, s)...)
		}
		rows = slices.DeleteFunc(rows, func(r signalRow) bool { return !r.Unread })
	}
	if len(rows) == 0 && len(notes) == 0 {
		return
	}
	// Bounded to the terminal, where what a signal did wraps under itself rather than past the edge.
	t := tui.NewTable(col).Indent("  ").Fit(tui.Columns(w)).WrapLast()
	for _, sig := range rows {
		t.Row(tui.Styled(tui.StyleStrong, sig.Name), tui.Styled(cDim, sig.Did))
	}
	_, _ = fmt.Fprintln(w, heading(col, "Signals"))
	t.Render(w)
	for _, note := range notes {
		writeWrapped(w, col, cDim, "  ", note)
	}
	_, _ = fmt.Fprintln(w)
}

// consulted reports whether a feed was read at all, so a signal that changed nothing can say so
// rather than being indistinguishable from one nobody loaded.
func consulted(d Data, name string) bool {
	for _, f := range d.Exploitability {
		if f.Name == name {
			return true
		}
	}
	return false
}

// writeAccepted names everything that was set aside, and what went wrong with the setting aside.
//
// One block rather than up to five paragraphs. Each of these was a line of its own separated by a
// blank one, so a run with a couple of exclusions and a supplier document spent a third of the
// screen on statements that share a shape: a place a decision lives, and what it did to this run.
//
// Not dimmed. This is where the report says part of itself was set aside, and greying it out puts
// it below the reading threshold of the thing it qualifies; a reader skimming a clean-looking
// report was the failure mode.
//
// A row per place a decision lives, because that is what a reader would go and edit. A supplier's
// document and a rule in the descriptor are answerable to different people, and a comment in the
// code is answerable to nobody, which is why the three never share a count.
// acceptedRow is one line of the accepted, decisions or unmatched blocks: what it is about, what
// happened, and whether it needs somebody. Dimmed where it records a decision, lit where it carries
// a caveat, which is the test the gate line applies to itself.
type acceptedRow struct {
	where string
	said  []string
	lit   bool
	notes []string
	// hint ends the row where it fits on the line, and is the first line under it where it does
	// not, so a long name in the first column never pushes it off the screen.
	hint string
}

// acceptedWidth is the line the ACCEPTED rows are fitted to: the terminal, or 100 columns where
// there is none or it is wider.
const acceptedWidth = 100

// placeHints puts each row's hint on its line where the line has room for it, and under it where it
// has not, measured against the widest name in the first column, which sets where every row's
// statement starts.
func placeHints(w io.Writer, rows []acceptedRow) {
	room := acceptedWidth
	if cols := tui.Columns(w); cols > 0 {
		room = min(room, cols)
	}
	first := 0
	for _, r := range rows {
		first = max(first, utf8.RuneCountInString(r.where))
	}
	for i := range rows {
		r := &rows[i]
		if r.hint == "" {
			continue
		}
		line := 2 + first + 2 + utf8.RuneCountInString(strings.Join(append(r.said, r.hint), " · "))
		if line <= room {
			r.said = append(r.said, r.hint)
		} else {
			r.notes = append([]string{r.hint}, r.notes...)
		}
		r.hint = ""
	}
}

func writeAccepted(w io.Writer, col tui.Painter, d Data, full bool) {
	// said is what happened and lit says whether it needs somebody. Dimmed where the row is a
	// record of a decision, lit where it carries a caveat, which is the test the gate line applies
	// to itself. One style per cell rather than two inside one, so a table still measures its own
	// widths.
	var rows, unmatched []acceptedRow

	// An exclusion past its date stops suppressing. A finding that used to be accepted reappearing
	// with no explanation is the confusing half of expiry; this is the other half, and it is a
	// caveat rather than a record because the findings are back in the counts above. Its own
	// condition rather than a clause of the suppression line, because the run where it matters
	// most is the one where nothing is suppressed any more: every exclusion lapsed, or --controls
	// left out the ones still matching.
	line, lapsed := suppressionLine(d, full), d.Run.LapsedExclusions
	if line != "" || len(lapsed) > 0 {
		r := acceptedRow{where: "config.exclude"}
		if line != "" {
			r.said = append(r.said, strings.TrimPrefix(line, "config.exclude: "))
		}
		if len(lapsed) > 0 {
			r.said = append(r.said, lapsedCount(len(lapsed)))
			r.lit = true
			for _, e := range lapsed {
				// Where it is written rather than who it names, because the line is what a reader
				// edits and its git history is the record of who wrote it.
				parts := []string{"expired " + e.Expires}
				if where := whereWritten(e.Source, e.Line); where != "" {
					parts = append(parts, where)
				}
				r.notes = append(r.notes, strings.Join(append(parts, findingSummary(e.Reason)), " · "))
			}
		}
		rows = append(rows, r)
	}

	// A supplier's own analysis, named separately and just as loudly. A suppression the reader
	// cannot see is the failure this block exists to prevent, and one made by somebody outside the
	// project is the case where seeing it matters most.
	if line := importedLine(d, full); line != "" {
		rows = append(rows, acceptedRow{where: "VEX", said: []string{strings.TrimPrefix(line, "VEX: ")}})
	}

	// A setting that sets a kind of finding aside, named by its key, which is what a reader changes
	// to count them again.
	for _, r := range settingRows(d) {
		rows = append(rows, acceptedRow{where: r.where(), said: []string{r.said()}})
	}

	// What the tool that wrote an imported file suppressed, a row per tool, because that tool is
	// where a reader goes to see or undo it, and Draugr never ran it. Where and why it recorded
	// each are under the row with the other decisions' reasons, under --evidence, and the row says
	// so where they are not, which is also where TRY would have offered it.
	for _, t := range toolAsides(d) {
		r := acceptedRow{where: t.reporter, said: []string{t.said()}}
		if full {
			r.notes = t.notes()
		} else {
			r.hint = evidenceHint
		}
		rows = append(rows, r)
	}

	// A comment in the code. Without this a `nosem` is the one form of acceptance that leaves no
	// trace anywhere, the weakest of the three, added by whoever was editing the file, and the
	// easiest to add without anybody noticing.
	if line := silencedLine(d); line != "" {
		rows = append(rows, acceptedRow{
			where: "scanner exclusions",
			said:  []string{strings.TrimPrefix(line, "scanner exclusions: ")},
		})
	}

	// A file that kept findings from a scanner and left no count: lit, because what it covered is
	// nowhere in the report and the row is the only sign it applied.
	for _, u := range unlistedRows(d) {
		rows = append(rows, acceptedRow{where: u.where, said: []string{u.said}, lit: true})
	}

	// A rule that matched nothing is doing nothing, and read as a clause on the row that counts the
	// ones that worked it arrived at the same volume as them. Usually a typo, a rule id that moved,
	// a path pattern that does not mean what it looks like, or a finding somebody fixed and forgot
	// to stop excusing. In every case the descriptor claims a decision it is not making, which is a
	// thing to go and edit rather than a number to read.
	for _, e := range d.Run.UnmatchedExclusions {
		unmatched = append(unmatched, acceptedRow{where: "config.exclude", said: []string{excludeSummary(e)}, lit: true})
	}
	// Named rather than counted, for the same reason. A supplier statement matching nothing usually
	// means they and the scanner name a package differently, and the name is the whole content of
	// that finding.
	for _, c := range d.Run.UnmatchedClaims {
		unmatched = append(unmatched, acceptedRow{where: "VEX", said: []string{claimSummary(c)}, lit: true})
	}

	draw := func(name string, rs []acceptedRow) {
		if len(rs) == 0 {
			return
		}
		t := tui.NewTable(col).Indent("  ")
		for _, r := range rs {
			style := cDim
			if r.lit {
				style = cAccent
			}
			t.RowWithNotes(r.notes,
				tui.Styled(tui.StyleStrong, r.where),
				tui.Styled(style, strings.Join(r.said, " · ")))
		}
		_, _ = fmt.Fprintln(w, heading(col, name))
		t.Render(w)
		_, _ = fmt.Fprintln(w)
	}
	placeHints(w, rows)
	draw("Accepted", rows)
	writeDecisions(w, col, d, full)
	draw("Unmatched", unmatched)
}

// writeDescriptorSources names every file the descriptor was assembled from, under --evidence: its
// own files, and each configuration file that supplied a control default.
//
// A section rather than a clause on the evidence row. How many files a descriptor is split across
// is the reader's own decision, so the list has no length this can predict, and a set with no end
// is a set that gets its own block rather than a line that grows.
//
// Only where there is more than one. A descriptor that is a single file, with no configuration file
// behind any of its settings, has already been named on the row above, and a section repeating it
// is a heading for one fact.
func writeDescriptorSources(w io.Writer, col tui.Painter, d Data, full bool) {
	if !full || d.Descriptor == nil || len(d.Descriptor.Sources) < 2 {
		return
	}
	_, _ = fmt.Fprintln(w, heading(col, "Descriptor"))
	t := tui.NewTable(col).Indent("  ")
	for _, src := range d.Descriptor.Sources {
		t.Row(tui.Styled(tui.StyleStrong, src.Path),
			tui.Styled(cDim, descriptorSourceNote(src, d.Descriptor.Contributed)))
	}
	t.Render(w)
	_, _ = fmt.Fprintln(w)
}

// descriptorSourceNote says where one file came from and which text it was, and for a
// configuration file, which settings it supplied.
//
// The repository first where there is one: a path alone says which file inside a tree, and a
// fragment pulled from somebody else's repository is a file this checkout does not contain, which
// is the thing a reader cannot work out from the name. The commit is the resolved one rather than
// the branch that was asked for, since a branch moves and only the commit makes a run reproducible.
//
// A configuration file's settings are listed because no committed file holds them: they are the
// values in the merged descriptor a reader of the repository cannot find.
func descriptorSourceNote(src skald.DescriptorSource, contributed map[string][]string) string {
	var parts []string
	if src.Root {
		parts = append(parts, "root")
	}
	if src.Config != "" {
		parts = append(parts, "config")
		if src.Digest != "" {
			parts = append(parts, "digest "+shortDigest(src.Digest))
		}
		if settings := suppliedBy(src.Path, contributed); len(settings) > 0 {
			parts = append(parts, strings.Join(settings, ", "))
		}
		return strings.Join(parts, " · ")
	}
	// Both hashes below are named for the same reason the revision is on the row above: this block
	// prints a commit and a content digest, they look alike, and they answer different questions.
	if src.URL != "" {
		// What was asked for and what it turned out to be, both: a tag is how somebody refers to a
		// version of a shared policy, and the commit is what makes the run reproducible after the
		// tag has moved. The file's own digest is left off here, because the commit already pins
		// the tree it came out of and two hex strings on one row is one too many to compare.
		where := repositoryName(src.URL)
		if src.Revision != "" {
			where += "@" + src.Revision
		}
		parts = append(parts, where)
		if src.Resolved != "" && src.Resolved != src.Revision {
			parts = append(parts, "commit "+shortDigest(src.Resolved))
		}
		return strings.Join(parts, " · ")
	}
	if src.Digest != "" {
		parts = append(parts, "digest "+shortDigest(src.Digest))
	}
	return strings.Join(parts, " · ")
}

// suppliedBy lists the settings contributed names path for, in order.
func suppliedBy(path string, contributed map[string][]string) []string {
	var out []string
	for setting, files := range contributed {
		if slices.Contains(files, path) {
			out = append(out, setting)
		}
	}
	slices.Sort(out)
	return out
}

// writeDecisions accounts for each acceptance separately, under --evidence.
//
// The reason leads, on a line of its own, because it is the only part a reader has to judge. Where
// it is written, what it covers and when it lapses are facts to check the judgment against, and the
// line under them is git's record of who wrote it.
func writeDecisions(w io.Writer, col tui.Painter, d Data, full bool) {
	decs := decisions(d)
	if !full || len(decs) == 0 {
		return
	}
	_, _ = fmt.Fprintln(w, heading(col, "Decisions"))
	for i, dec := range decs {
		if i > 0 {
			_, _ = fmt.Fprintln(w)
		}
		_, _ = fmt.Fprintf(w, "  %s\n", elide(findingSummary(dec.reason), messageWidth))

		var parts []string
		if dec.where != "" {
			parts = append(parts, col.Paint(tui.StyleStrong, dec.where))
		}
		parts = append(parts, col.Paint(cDim, "covers")+" "+english.Count(dec.n, "finding"))
		if said := decisionRules(dec.rules); said != "" {
			parts = append(parts, said)
		}
		parts = append(parts, col.Paint(cDim, lapses(dec.expires)))
		_, _ = fmt.Fprintf(w, "  %s\n", strings.Join(parts, col.Paint(cDim, " · ")))

		if h := dec.history; h != nil {
			// Lit where git cannot say who wrote the line, because that is the one an auditor
			// cannot follow up from the report.
			style := cDim
			if h.Commit == "" {
				style = cAccent
			}
			_, _ = fmt.Fprintf(w, "  %s\n", col.Paint(style, h.String()))
		}
	}
	_, _ = fmt.Fprintln(w)
}

// decisionRules names the rules a decision excused while a reader can hold them, and counts them
// once they cannot.
//
// Two is the line. One rule is the thing excused, and two is still a pair somebody can check the
// reason against. Past that the list stops being read and starts being skipped, and a count says
// as much in four characters. The full list is in the report document, for anyone comparing.
func decisionRules(rules []string) string {
	switch {
	case len(rules) == 0:
		return ""
	case len(rules) <= maxNamedRules:
		return strings.Join(rules, ", ")
	}
	return english.Count(len(rules), "rule")
}

// maxNamedRules is how many rules a decision names before counting them instead.
const maxNamedRules = 2

// lapses says when an acceptance ends, including when it does not.
//
// Always, because an acceptance with no end date is a decision somebody made, and saying nothing
// left it indistinguishable from an expiry the report failed to record.
func lapses(expires string) string {
	if expires == "" {
		return "no expiry"
	}
	return "expires " + expires
}

// claimSummary names a supplier statement nothing matched, by what it is about.
//
// The vulnerability and the package, because that pair is what did not line up: a statement naming
// a package the scanners never reported is the common case, and the name is what a reader compares
// against their own inventory.
func claimSummary(c vex.Claim) string {
	if c.Unidentified {
		return c.Vulnerability + " · names no package URL"
	}
	about := c.Vulnerability
	if c.PURL != "" {
		about += " · " + c.PURL
	}
	if c.NeedsVersion() {
		return about + " · a fixed statement needs a version"
	}
	// A product's own IRI or a CPE is an id OpenVEX allows, and no finding is named by one.
	if c.PURL != "" && !strings.HasPrefix(c.PURL, "pkg:") {
		return about + " · not a package URL"
	}
	return about
}

// checkEnding says what ends an action that asks the reader to check something, when the check
// finds nothing to change.
const checkEnding = "A Check row ends in a change, or in config.exclude with a reason."

// isCheck reports whether an action asks the reader to look at something before changing anything,
// which every instruction opening with "Check" does.
func (a action) isCheck() bool { return strings.HasPrefix(a.title, "Check ") }

// splitChecks divides actions into the ones that change something and the ones that ask for a check
// first, each in the order given.
func splitChecks(as []action) (changes, checks []action) {
	for _, a := range as {
		if a.isCheck() {
			checks = append(checks, a)
		} else {
			changes = append(changes, a)
		}
	}
	return changes, checks
}

// countLine is what a list's heading says it holds: the actions that clear findings, and apart from
// them the checks, whose findings clear only if the check finds something to change.
func countLine(as []action) string {
	changes, checks := splitChecks(as)
	var parts []string
	if len(changes) > 0 {
		parts = append(parts, fmt.Sprintf("%s %s %s", listCount(changes), clears(changes),
			english.Count(cleared(changes), "finding")))
	}
	if len(checks) > 0 {
		on := english.Count(cleared(checks), "finding")
		if len(changes) > 0 {
			on = fmt.Sprintf("%d more", cleared(checks))
		}
		parts = append(parts, english.Count(len(foldLines(checks)), "check")+" on "+on)
	}
	return strings.Join(parts, " · ")
}

// acrossLists is what the heading over the lists counts: the changes and the checks of every list,
// less a part one list holds whole. That list's heading counts it, and the same count over it is one
// number said twice. Empty where every part is one list's.
func acrossLists(as []action, lists map[skald.ActionKind][]action) string {
	holding := func(check bool) (n int) {
		for _, l := range lists {
			if slices.ContainsFunc(l, func(a action) bool { return a.isCheck() == check }) {
				n++
			}
		}
		return n
	}
	changes, checks := splitChecks(as)
	if holding(false) == 1 {
		changes = nil
	}
	if holding(true) == 1 {
		checks = nil
	}
	return countLine(append(changes, checks...))
}

// clears reads as a verb agreeing with the count before it.
func clears(actions []action) string {
	if len(actions) == 1 {
		return "clears"
	}
	return "clear"
}

// cleared is how many findings a set of actions resolves between them, each counted once.
func cleared(actions []action) int {
	groups := make([][]string, len(actions))
	for i, a := range actions {
		groups[i] = fingerprintsOf(a.findings)
	}
	return distinctFindings(groups)
}

// externalLine reports what was found on a surface somebody else operates.
//
// One line however many there are, and it says why rather than only how many: "106 findings" with
// no explanation reads as something withheld, and the reason is the useful half.
func externalLine(external []finding) string {
	if len(external) == 0 {
		return ""
	}
	controls := map[string]bool{}
	for _, f := range external {
		controls[f.control] = true
	}
	names := make([]string, 0, len(controls))
	for c := range controls {
		names = append(names, c)
	}
	sort.Strings(names)
	return fmt.Sprintf("%s on infrastructure operated by your provider (%s), reported, "+
		"and not yours to fix.", english.Count(len(external), "finding"), strings.Join(names, ", "))
}

// renderActions draws the action rows.
func renderActions(w io.Writer, col tui.Painter, actions []action, compact bool) {
	renderActionRows(w, col, foldLines(actions), compact, actionsNameComponents(actions), !oneControl(actions))
}

// renderActionRows is renderActions with whether to name components decided by the caller, which
// draws several lists of one set of actions and decides it once for all of them.
func renderActionRows(w io.Writer, col tui.Painter, actions []action, compact, nameComponents, nameControls bool) {
	const namedLocations = 2
	// Two named locations is a count, and two long paths are 160 characters. The cap has to be a
	// width as well: `where` already counts whatever it does not name, so naming one instead of two
	// costs a reader nothing they cannot get from the link.
	// cols is the terminal's width, or 0 where there is none, which keeps the layout a file or a
	// pipe has always had.
	cols := tui.Columns(w)
	width := cols
	if width <= 0 {
		width = messageWidth + 6
	}
	for _, a := range actions {
		band := a.priority
		if band == "" {
			band = "-"
		}
		title := a.title
		// The version to move to, when every advisory agrees on one. In the title because it is
		// the action, not a footnote to it.
		if v := a.target(); v != "" {
			title += " → " + v
		}
		// The title has the line to itself. It is the sentence saying what to do, it is the longest
		// thing here, and it was sharing the line with a control and a count that pushed it into an
		// ellipsis on every action whose instruction ran past half the terminal.
		// A step past the component's fixes.upgrade says so beside the instruction it qualifies, and
		// on a terminal too narrow for both, on the line under it: the qualifier names the setting a
		// reader changes, so neither it nor the instruction is cut to make room for the other.
		label := a.step.label()
		titleRoom := width - 6
		var under []string
		if label != "" {
			if cols > 0 && !compact && utf8.RuneCountInString(title+"  "+label) > titleRoom {
				under = tui.Wrap(label, titleRoom)
				label = ""
			} else {
				titleRoom -= len(label) + 2
				label = "  " + col.Paint(cDim, label)
			}
		}
		// On a terminal, an instruction too long for the line wraps between words under itself rather
		// than losing its end, which is often what to do. A title quoting the scanner's description
		// of a rule is cut instead, as the scanner's words are everywhere in this listing: the rule it
		// names stands before the quotation, whole.
		titles := []string{elideTitle(title, max(titleRoom, minTitleWidth))}
		if wrapped := tui.Wrap(title, max(titleRoom, minWrapWidth)); cols > 0 && !compact && !strings.HasSuffix(title, "”") && len(wrapped) > 0 {
			titles = wrapped
		}
		_, _ = fmt.Fprintf(w, "  %s  %s%s\n",
			col.Paint(priorityColor(a.priority), fmt.Sprintf("%-2s", band)), titles[0], label)
		for _, line := range titles[1:] {
			_, _ = fmt.Fprintf(w, "      %s\n", line)
		}
		if compact {
			continue
		}
		for _, line := range under {
			_, _ = fmt.Fprintf(w, "      %s\n", col.Paint(cDim, line))
		}
		// What the rule found, under a title that only names the rule. Dim, because it is the
		// scanner's description of the problem and the line above is the instruction.
		if a.summary != "" {
			room := max(width-6, minTitleWidth)
			shown := []string{elide(a.summary, room)}
			switch {
			case cols > 0 && strings.HasPrefix(a.summary, alsoPrefix):
				// What another rule on the line asks for is an instruction too, and wraps like one.
				shown = tui.Wrap(a.summary, max(width-6, minWrapWidth))
			case len(a.findings) > 0 && a.findings[0].detail != "":
				shown = []string{elideOccurrence(a, room)}
			}
			for _, line := range shown {
				_, _ = fmt.Fprintf(w, "      %s\n", col.Paint(cDim, line))
			}
		}
		// Every rule a line of code is flagged by, under a title quoting one of them. Each rule is
		// one more scanner agreeing the line is wrong, and the reader following a link chooses
		// which account to read. An instruction for a rule takes this line too: the title no longer
		// names the rule, and at a narrow width the end of the line below is the first thing cut.
		if a.atOneLine() || a.titleHidesRule() {
			if rules := ruleLine(col, a, max(width-6, minTitleWidth)); rules != "" {
				_, _ = fmt.Fprintf(w, "      %s\n", rules)
			}
		}

		meta := factParts(col, a, nameComponents, nameControls)
		// Budgeted against the whole line rather than against the detail alone. The control and the
		// count sit in front of it now, and measuring only the tail is how a 75-finding action came
		// to draw 137 columns.
		room := width - 6 - metaWidth(a, len(meta), nameComponents, nameControls)
		if cols > 0 {
			writeFactLines(w, col, a, meta, factParts(tui.Plain(), a, nameComponents, nameControls),
				room, width-6, namedLocations)
			continue
		}
		if a.lines > 1 {
			meta = append(meta, col.Paint(cDim, foldedPlaces(a, room)))
		} else if detail := fitDetail(col, a, room, namedLocations); detail != "" {
			meta = append(meta, col.Paint(cDim, detail))
		}
		_, _ = fmt.Fprintf(w, "      %s\n", strings.Join(meta, col.Paint(cDim, " · ")))
	}
}

// factParts are an action's labeled facts, in the order its facts line gives them, before the
// detail: the component, the control, the lines and the findings, and whether it is upstream or
// from the cache.
//
// Labeled and lit the way a finding's facts line is, so the two listings read alike. The count
// carries the accent: it is what ranks one action above another, and a line of one flat grey gives
// a reader nothing to find.
func factParts(col tui.Painter, a action, nameComponents, nameControls bool) []string {
	meta := []string{col.Paint(tui.StyleFixed, english.Count(a.count(), "finding"))}
	if namesLines(a) {
		meta = append([]string{col.Paint(tui.StyleFixed, english.Count(a.lines, "line"))}, meta...)
	}
	if nameControls {
		meta = append([]string{col.Paint(cDim, "control") + " " + a.control}, meta...)
	}
	if nameComponents && a.component != "" {
		meta = append([]string{col.Paint(cDim, "component") + " " + a.component}, meta...)
	}
	if a.upstream {
		meta = append(meta, col.Paint(cDim, "upstream"))
	}
	if a.cached {
		meta = append(meta, col.Paint(cDim, "from cache"))
	}
	return meta
}

// writeFactLines writes an action's facts line on a terminal, line wide: the facts painted as meta
// and measured as plain, and the detail beside them where it fits in room whole, and otherwise on
// lines of its own under them, the way FIX FIRST moves its location. Nothing is cut: a location and
// a rule id are what a reader copies into config.exclude, which matches them only whole.
func writeFactLines(w io.Writer, col tui.Painter, a action, meta, plain []string, room, line, named int) {
	detail, detailPlain, ok := "", "", true
	if a.lines > 1 {
		if ok = room >= foldedRoom(a); ok {
			detailPlain = foldedPlaces(a, room)
			detail = col.Paint(cDim, detailPlain)
		}
	} else if d, p, fits := wholeDetail(col, a, room, named); fits {
		detail, detailPlain = col.Paint(cDim, d), p
	} else {
		ok = false
	}
	if ok && detailPlain != "" {
		meta, plain = append(slices.Clone(meta), detail), append(slices.Clone(plain), detailPlain)
	}
	plain, meta = holdQualifiers(col, plain, meta)
	lines := flowParts(col, plain, meta, line)
	if !ok {
		lines = append(lines, detailLines(col, a, line, named)...)
	}
	for _, l := range lines {
		_, _ = fmt.Fprintf(w, "      %s\n", l)
	}
}

// holdQualifiers joins each qualifier of an action's count, upstream and from cache, to the fact
// before it, so a facts line that wraps keeps them on the count's line. On a line of its own, a
// qualifier reads as the place the action is.
func holdQualifiers(col tui.Painter, plain, painted []string) (heldPlain, heldPainted []string) {
	for i, p := range plain {
		if n := len(heldPlain); n > 0 && (p == "upstream" || p == "from cache") {
			heldPlain[n-1] += partsSep + p
			heldPainted[n-1] += col.Paint(cDim, partsSep) + painted[i]
			continue
		}
		heldPlain, heldPainted = append(heldPlain, p), append(heldPainted, painted[i])
	}
	return heldPlain, heldPainted
}

// wholeDetail is an action's detail in room with nothing in it cut, painted and plain: with named
// locations, then with one and the rule. ok is false where neither fits, and the detail then goes
// on lines of its own. Unlike fitDetail it never gives way by dropping the rule ids: the count
// beside the first one says how many more the action clears, which the title alone does not.
func wholeDetail(col tui.Painter, a action, room, named int) (painted, plain string, ok bool) {
	width := utf8.RuneCountInString
	if p := actionDetail(tui.Plain(), a, named); width(p) <= room {
		return actionDetail(col, a, named), p, true
	}
	if p := actionDetail(tui.Plain(), a, 1); width(p) <= room {
		return actionDetail(col, a, 1), p, true
	}
	return "", "", false
}

// foldedRoom is the least room in which foldedPlaces names a folded row's first line whole, with
// the count of the rest beside it.
func foldedRoom(a action) int {
	// With no room at all, foldedPlaces gives the first line alone and uncut.
	n := utf8.RuneCountInString(foldedPlaces(a, 0))
	seen := map[string]bool{}
	for _, f := range a.findings {
		seen[f.location] = true
	}
	if len(seen) > 1 {
		n += utf8.RuneCountInString(fmt.Sprintf(" · and %d more", len(seen)-1))
	}
	return n
}

// detailLines are an action's detail on lines of its own, under its facts, within room: on one line
// where it fits with named locations, and otherwise the first location, the count of the rest and
// the rule id, as many to a line as fit. Nothing is cut, so a part wider than room has a line to
// itself and runs past it.
func detailLines(col tui.Painter, a action, room, named int) []string {
	if a.lines > 1 {
		return []string{col.Paint(cDim, foldedPlaces(a, max(room, foldedRoom(a))))}
	}
	if utf8.RuneCountInString(actionDetail(tui.Plain(), a, named)) <= room {
		return []string{col.Paint(cDim, actionDetail(col, a, named))}
	}
	var plain, painted []string
	if !a.upstream {
		for _, p := range a.where(1) {
			plain, painted = append(plain, p), append(painted, col.Paint(cDim, p))
		}
	}
	if ref := actionRef(tui.Plain(), a); ref != "" {
		plain, painted = append(plain, ref), append(painted, col.Paint(cDim, actionRef(col, a)))
	}
	return flowParts(col, plain, painted, room)
}

// flowParts joins parts with " · ", as many to a line as fit in room, and breaks only between them.
// plain is each part as it is measured and painted as it is printed. A part wider than room has a
// line to itself, whole.
func flowParts(col tui.Painter, plain, painted []string, room int) []string {
	var lines []string
	var line, measured string
	for i, p := range plain {
		if measured != "" && utf8.RuneCountInString(measured+" · "+p) > room {
			lines = append(lines, line)
			line, measured = "", ""
		}
		if measured != "" {
			line += col.Paint(cDim, " · ")
			measured += " · "
		}
		line += painted[i]
		measured += p
	}
	if measured != "" {
		lines = append(lines, line)
	}
	return lines
}

// writeWrapped writes text at indent in style, and on a terminal, wrapped between words to its
// width, each line under the first. A file or a pipe gets it on one line, as it always has.
func writeWrapped(w io.Writer, col tui.Painter, style tui.Style, indent, text string) {
	lines := []string{text}
	if cols := tui.Columns(w); cols > 0 && text != "" {
		lines = tui.Wrap(text, max(cols-utf8.RuneCountInString(indent), minWrapWidth))
	}
	for _, line := range lines {
		_, _ = fmt.Fprintf(w, "%s%s\n", indent, col.Paint(style, line))
	}
}

// partsSep is what a line of facts puts between them.
const partsSep = " · "

// flowText folds text whose facts are separated by " · " onto lines of at most width: as many facts
// to a line as fit, breaking between them, where a reader expects a break, and dropping the
// separator there. A fact wider than the line wraps between its words, never parting a key from
// its value or a count from its noun, and the fact after it may finish its last line.
func flowText(text string, width int) []string {
	var lines []string
	line := ""
	for _, part := range strings.Split(text, partsSep) {
		switch {
		case line == "":
		case utf8.RuneCountInString(line+partsSep+part) <= width:
			line += partsSep + part
			continue
		default:
			lines, line = append(lines, line), ""
		}
		if wrapped := tui.Wrap(part, width); len(wrapped) > 0 {
			lines = append(lines, wrapped[:len(wrapped)-1]...)
			line = wrapped[len(wrapped)-1]
		}
	}
	if line != "" {
		lines = append(lines, line)
	}
	return lines
}

// writeHeadline writes a heading and the text beside it, text in style after two spaces. On a
// terminal too narrow for both, the text's facts flow onto lines starting under the first of them,
// or at hang where not even the first fits beside the heading; a file or a pipe gets one line.
func writeHeadline(w io.Writer, col tui.Painter, head string, style tui.Style, text string, hang int) {
	cols := tui.Columns(w)
	lead := tui.Width(head) + 2
	if cols <= 0 || lead+utf8.RuneCountInString(text) <= cols {
		_, _ = fmt.Fprintf(w, "%s  %s\n", head, col.Paint(style, text))
		return
	}
	first := strings.Split(text, partsSep)[0]
	if lead+utf8.RuneCountInString(first) > cols {
		_, _ = fmt.Fprintln(w, head)
		for _, line := range flowText(text, max(cols-hang, minWrapWidth)) {
			_, _ = fmt.Fprintf(w, "%s%s\n", strings.Repeat(" ", hang), col.Paint(style, line))
		}
		return
	}
	for i, line := range flowText(text, cols-lead) {
		prefix := head + "  "
		if i > 0 {
			prefix = strings.Repeat(" ", lead)
		}
		_, _ = fmt.Fprintf(w, "%s%s\n", prefix, col.Paint(style, line))
	}
}

// elideTitle fits an action's title into width. A title closing on a quotation keeps its closing
// mark, and the quoted words give way instead, as they do when the title is first written.
func elideTitle(title string, width int) string {
	if utf8.RuneCountInString(title) <= width {
		return title
	}
	open := strings.Index(title, "“")
	if open < 0 || !strings.HasSuffix(title, "”") {
		return elide(title, width)
	}
	inner := strings.TrimSuffix(title[open+len("“"):], "”")
	return quoted(title[:open], inner, width)
}

// namesLines reports whether a row folded from several lines counts them beside its findings. A
// line count equal to the finding count is the same number said twice, and the places after it
// name the lines either way.
func namesLines(a action) bool { return a.lines > 1 && a.lines != a.count() }

// metaWidth is what an action's labeled facts occupy before the detail is added, so the detail
// can be budgeted against what is left rather than against the whole line.
func metaWidth(a action, parts int, named, controls bool) int {
	n := len(english.Count(a.count(), "finding"))
	if controls {
		n += len("control ") + len(a.control)
	}
	if namesLines(a) {
		n += len(english.Count(a.lines, "line"))
	}
	if named && a.component != "" {
		n += len("component ") + len(a.component)
	}
	if a.upstream {
		n += len("upstream")
	}
	if a.cached {
		n += len("from cache")
	}
	return n + parts*utf8.RuneCountInString(" · ")
}

// actionDetail is the line under an action: where it applies, and a way into the findings.
//
// Grouping answers "what do I do" and takes away "what exactly is wrong", which is the question a
// reader has next and the one a rule identifier answers. One is named, linked to whatever the
// scanner published about it, and the rest are counted, a reader following a link is going to read
// one of them, and listing fifty-four identifiers to offer that choice fills the screen.
func actionDetail(col tui.Painter, a action, locations int) string {
	var parts []string
	// Not for an image action: the image is the title, and repeating it underneath says nothing.
	if !a.upstream {
		parts = a.where(locations)
	}
	if ref := actionRef(col, a); ref != "" {
		parts = append(parts, ref)
	}
	return strings.Join(parts, " · ")
}

// actionRef is the rule an action names, linked, and how many more findings it clears. None for an
// action on one line of code, whose rules have a line of their own.
func actionRef(col tui.Painter, a action) string {
	f, ok := a.exemplar()
	if !ok || f.ruleID == "" || a.atOneLine() || a.titleHidesRule() {
		return ""
	}
	ref := col.Link(f.helpURI, f.ruleID)
	if more := a.count() - 1; more > 0 {
		ref += fmt.Sprintf(" +%d", more)
	}
	return ref
}

// ruleLine is the line under the title of an action for one line of code: each scanner, then the
// rules of its that flag the line, each linked to what the scanner published about it. Fitted into
// room by naming fewer rules and counting the rest, the way a row counts the locations it does not
// name. Each id is whole, because config.exclude matches an id exactly and a reader copies it from
// here. So the line names every rule that still fits, a short id after a long one that did not,
// and narrower than the first rule and the count, it runs past room rather than cut the id.
func ruleLine(col tui.Painter, a action, room int) string {
	groups := a.rulesByTool()
	total := 0
	for _, g := range groups {
		total += len(g.rules)
	}
	if total == 0 {
		return ""
	}
	named := make([]bool, total)
	for i := range named {
		named[i] = true
		if utf8.RuneCountInString(namedRules(tui.Plain(), groups, named)) > room {
			named[i] = false
		}
	}
	if !slices.Contains(named, true) {
		named[0] = true
	}
	return namedRules(col, groups, named)
}

// namedRules writes the rules named marks, by scanner, in the order rulesByTool gives them, and
// counts the rest.
func namedRules(col tui.Painter, groups []toolRules, named []bool) string {
	parts := make([]string, 0, len(groups)+1)
	i, rest := 0, 0
	for _, g := range groups {
		names := make([]string, 0, len(g.rules))
		for _, f := range g.rules {
			if named[i] {
				names = append(names, col.Link(f.helpURI, f.ruleID))
			} else {
				rest++
			}
			i++
		}
		if len(names) == 0 {
			continue
		}
		part := strings.Join(names, ", ")
		if g.tool != "" {
			part = col.Paint(cDim, g.tool+":") + " " + part
		}
		parts = append(parts, part)
	}
	if rest > 0 {
		parts = append(parts, col.Paint(cDim, fmt.Sprintf("and %d more", rest)))
	}
	return strings.Join(parts, col.Paint(cDim, " · "))
}

// fitDetail is an action's detail fitted into room, naming up to named locations.
//
// What gives way, in order: the locations past the first, which `where` then counts; the
// directories in front of the first; and the rule reference. The file name and the count of what
// is not named survive longest, because they say what to edit and that there is more than one place
// to edit it.
func fitDetail(col tui.Painter, a action, room, named int) string {
	width := utf8.RuneCountInString
	if width(actionDetail(tui.Plain(), a, named)) <= room {
		return actionDetail(col, a, named)
	}
	var places []string
	if !a.upstream {
		places = a.where(1)
	}
	join := func(ps []string, ref string) string {
		if ref != "" {
			ps = append(append([]string{}, ps...), ref)
		}
		return strings.Join(ps, " · ")
	}
	for _, ref := range []struct{ plain, painted string }{
		{actionRef(tui.Plain(), a), actionRef(col, a)},
		{},
	} {
		plain := join(places, ref.plain)
		if width(plain) <= room {
			return join(places, ref.painted)
		}
		if len(places) == 0 {
			continue
		}
		if first, ok := clipDirs(places[0], room-(width(plain)-width(places[0]))); ok {
			return join(append([]string{first}, places[1:]...), ref.painted)
		}
	}
	// Narrower than a file name: whole parts while they fit, and the first cut where none does.
	parts := append(append([]string{}, places...), actionRef(tui.Plain(), a))
	var kept []string
	for _, p := range parts {
		if p == "" || width(join(append(kept, p), "")) > room {
			break
		}
		kept = append(kept, p)
	}
	if len(kept) == 0 {
		if len(places) == 0 {
			// Only the rule id, and no room for it. Cut, it would name a rule config.exclude does
			// not match, so the row goes without it.
			return ""
		}
		return elide(parts[0], max(room, minTitleWidth))
	}
	return join(kept, "")
}

// clipDirs shortens a location to width by dropping its leading directories, whole, and keeps the
// file name. It reports false where even "…/" and the file name do not fit, or there is no
// directory to drop.
func clipDirs(place string, width int) (string, bool) {
	segs := strings.Split(place, "/")
	for i := 1; i < len(segs); i++ {
		if out := "…/" + strings.Join(segs[i:], "/"); utf8.RuneCountInString(out) <= width {
			return out, true
		}
	}
	return "", false
}

// actionsNameComponents reports whether the list spans more than one component, which is when an
// action has to say whose it is. With one component every row would say the same name.
func actionsNameComponents(actions []action) bool {
	first := ""
	for _, a := range actions {
		if a.component == "" {
			continue
		}
		if first == "" {
			first = a.component
		} else if a.component != first {
			return true
		}
	}
	return false
}

// elideFront keeps the end of a sentence that does not fit, cut at a word.
//
// For a sentence whose useful part is its last: a misconfiguration names the object first, which the
// row's location already gives, and the setting to change last. Cutting the tail would leave "Container
// 'api' of Pod 'demo-api' should set…", which says everything except the answer.
func elideFront(msg string, width int) string {
	r := []rune(msg)
	if len(r) <= width || width < 2 {
		return msg
	}
	tail := string(r[len(r)-width+1:])
	if i := strings.IndexByte(tail, ' '); i >= 0 && i < len(tail)-1 {
		tail = tail[i+1:]
	}
	return "…" + tail
}

// The caveat on every band of a run where no component declares exposure or criticality, in the words
// each report prints it.
const (
	unclassifiedRead     = "No component declares exposure or criticality, so every one is read as public and critical."
	unclassifiedClassify = "`draugr classify` asks how exposed and critical each one is."
)

// elide shortens the last line of a wrapped message, at a word boundary where there is one.
//
// Cutting mid-word leaves a fragment that reads as a different word, a truncated identifier or
// version looks like a real one, and a reader cannot tell which they are looking at. Where the line
// is a single long token there is no boundary to find, and cutting it is the only option. The same
// holds where the last boundary falls in the first half of the line: "Signed by a/b/c.yml@refs/heads/main"
// would keep "Signed by" and lose the thing it says, which is worse than a cut identifier ending in a
// mark that says it was cut.
func elide(msg string, width int) string {
	if width <= 1 {
		return "…"
	}
	// Nothing to elide. Callers that wrap already know the line is too long; a caller fitting a
	// value into a column does not, and every short one would otherwise be cut at the width.
	if len(msg) <= width {
		return msg
	}
	cut := strings.LastIndex(msg[:width-1], " ")
	if cut < (width-1)/2 {
		cut = width - 1
		for cut > 0 && !utf8.RuneStart(msg[cut]) {
			cut--
		}
	}
	return strings.TrimSpace(msg[:cut]) + "…"
}

// writeEvidence prints what makes a run defensible: which tools ran, what they measured against,
// what the scan did to its targets, which revision it read, and what it cost.
//
// Not in the default view. Each of these is justified on its own and together they are most of what
// precedes the findings, a developer opening a terminal is asking what to fix, and answers to a
// question they have not asked push the answer to the one they have off the screen.
//
// Three things deliberately stay in the default view instead of moving here, because they are not
// evidence but warnings, and removing them would change what the report means: a control that did
// not run, a finding suppressed with nobody accepting it, and a cache hit on a mutable reference.
func writeEvidence(w io.Writer, col tui.Painter, d Data, indent string) {
	width := tui.Columns(w) - len(indent) - evidenceLabel
	if width <= 0 {
		width = messageWidth
	}
	// cut is a row cut to the width rather than wrapped: a list of checks reads down its id column,
	// and a wrapped title would sit under it.
	type row struct {
		label, value string
		cut          bool
	}
	var rows []row
	add := func(label, value string) {
		if value != "" {
			rows = append(rows, row{label: label, value: value})
		}
	}

	for i, l := range toolBuildLines(d.Tools) {
		label := "scanners"
		if i > 0 {
			label = "unverified"
		}
		add(label, l)
	}
	add("run", runLine(d.Run.Stats))
	add("memory", memoryEvidence(d.Run.Stats))
	for i, r := range repositoryRows(d.Repositories) {
		label := "scanned"
		// One label for the set. A component may hold several repositories, and repeating the word
		// down the column would read as several different kinds of fact.
		if i > 0 {
			label = ""
		}
		add(label, strings.TrimSpace(r[0]+"  "+r[1]))
	}
	for i, r := range ownOutputRows(d.Run.Inputs, d.Run.Targets) {
		label := "own report"
		if i > 0 {
			label = ""
		}
		add(label, strings.Join([]string{r.Control, r.Component, r.File, r.Reason}, " · "))
	}
	for i, l := range missedLines(d.Run.Inputs, d.Run.Targets) {
		label := "missed"
		if i > 0 {
			label = ""
		}
		add(label, l)
	}
	// The files a caveat row folded together, each by its path, which the row does not name.
	for i, l := range foldedLines(unreadByComponent(d.Run.Inputs, d.Run.Targets)) {
		label := "unread"
		if i > 0 {
			label = ""
		}
		add(label, l)
	}
	// The checks the run left for a person, which are not findings and are listed nowhere else on the
	// screen: the coverage line counts them and says they are here.
	heads, checks := unsettledRows(d)
	for i, head := range heads {
		label := "unsettled"
		if i > 0 {
			label = ""
		}
		add(label, head)
		for _, c := range checks[i] {
			rows = append(rows, row{value: c, cut: true})
		}
	}
	// What the run wrote, where the rest of what it did is. Not beside the findings: Draugr writes
	// a report, a SARIF file and whatever else the descriptor asked for without announcing any of
	// them, and one artifact naming itself there reads as the important one.
	add("sbom", sbomLine(d.Run.SBOMs))
	add("feeds", exploitabilityLine(d.Exploitability))
	add("data", scannerDataLine(d.Run.Stats.Data))
	add("descriptor", descriptorLine(d.Descriptor))
	add("ci", ciLine(d.CI))
	// Last, because a verdict is the thing everything above stands behind, and the gate is what
	// turned findings into that verdict.
	add("gate", gateLine(d))

	for _, r := range rows {
		if r.cut {
			// Indented under the row that counts them, outside the cut, which trims what it shortens.
			_, _ = fmt.Fprintf(w, "%s%s  %s\n", indent,
				col.Paint(cDim, tui.Pad("", evidenceLabel)), col.Paint(cDim, truncate(r.value, width-2)))
			continue
		}
		for i, part := range wrapMessage(r.value, width) {
			label := r.label
			if i > 0 {
				label = ""
			}
			_, _ = fmt.Fprintf(w, "%s%s%s\n", indent,
				col.Paint(cDim, tui.Pad(label, evidenceLabel)), col.Paint(cDim, part))
		}
	}
	if len(rows) > 0 {
		_, _ = fmt.Fprintln(w)
	}
}

// evidenceLabel is how wide the label column is. Wide enough for "descriptor", which is the
// longest of them, and fixed so every value starts at the same place.
const evidenceLabel = 12

// unscannedDetail says what a component has that nothing managed to examine.
//
// Counted by kind and against what the component declared, because three lines naming each registry
// path is not what a reader needs here, the control's error above already carries why, and this row
// answers what, and how much of it.
func unscannedDetail(us []engine.Unscanned, declared map[string]int) string {
	byKind := map[string]int{}
	for _, u := range us {
		byKind[kindNoun(u.Kind)]++
	}
	kinds := make([]string, 0, len(byKind))
	for kind := range byKind {
		kinds = append(kinds, kind)
	}
	sort.Strings(kinds)
	parts := make([]string, 0, len(kinds))
	for _, kind := range kinds {
		// "3 of 3" and "3 of 30" are different situations. One is a component nothing looked at, the
		// other a gap in one that was mostly covered. And the bare count reads as the first either way.
		total := declared[kind]
		if kind == "cluster" {
			total += declared["kubernetes"]
		}
		if total > 0 {
			parts = append(parts, fmt.Sprintf("%d/%d %s", byKind[kind], total, english.Noun(total, kind)))
			continue
		}
		parts = append(parts, english.Count(byKind[kind], kind))
	}
	return strings.Join(parts, ", ") + " not scanned"
}

// writeGate says what policy the verdict was produced under.
//
// In the default view only when the gate lets through something a default gate would have caught,
// because that is the case a reader cannot see any other way: a pass under a narrowed gate looks
// exactly like a pass under a full one, and --no-gate exits 0 on a verdict of FAIL. A stricter gate
// needs no announcement. It can only fail more, and the failure says so itself.
//
// Under --evidence the gate is stated whatever it is, including when it is the default. An
// auditor's question about a verdict is what it was measured against, and "the default" is an
// answer only if the report says so rather than leaving it to be assumed.
func writeGate(w io.Writer, col tui.Painter, d Data, full bool, indent string) {
	g := d.Gate
	// Printed unasked when it is not the default, and always under --evidence. A rule nobody chose
	// is not news; a rule somebody chose qualifies every pass above it.
	if !full && !g.chosen() {
		return
	}

	if g.Disabled {
		// The strongest case in the file: the command exits 0 on a verdict of FAIL, so anything
		// reading the exit code is told the opposite of what this report says.
		_, _ = fmt.Fprintf(w, "%s%s\n\n", indent, col.Paint(tui.StyleAccent,
			"Gate off (--no-gate) · this verdict does not decide the exit code."))
		return
	}

	line := gateSentence(d)

	// Dimmed when it is only a record, lit when it is a caveat. A narrowed gate qualifies every
	// pass in the report above it, and dimming it puts it below the reading threshold of the
	// thing it qualifies.
	style := cDim
	if g.weakened() {
		style = tui.StyleAccent
	}
	_, _ = fmt.Fprintf(w, "%s%s\n\n", indent, col.Paint(style, line+"."))
}

// gateLine is the gate for the evidence block, where the label column already says "gate".
//
// Trimmed here rather than dropped from gateSentence, which the rendered reports share and which
// carries the word because nothing labels it there.
func gateLine(d Data) string {
	return strings.TrimPrefix(gateSentence(d), "Gate: ")
}

// gateSentence is the rule a verdict was produced under, in one clause.
//
// One question, so one clause. The gate asks either what a scanner called the flaw or what band it
// lands in here, and a line that could say both left a reader with two candidates for why their
// build was red.
//
// Shared with the rendered reports rather than phrased again there. A second wording is a second
// thing to keep true, and it is the one that drifts.
func gateSentence(d Data) string {
	g := d.Gate
	if g.Disabled {
		return "off (--no-gate) · this verdict does not decide the exit code"
	}
	// The gate that decided the verdict, which on a run given a --base and a gate on new findings is
	// that gate. Stating the whole run's gate there would name a rule that decided nothing.
	if g.judgesChange() {
		line := "Gate: fails on " + ThresholdWords(g.FailOnNew) + " among findings new since " + g.baseName()
		if g.FailOnNewFrom != "" {
			line += " · " + g.FailOnNewFrom
		}
		return line
	}
	if g.Threshold == "" && len(g.PerControl) == 0 {
		band := g.FailOnPriority
		if band == "" {
			band = norn.DefaultPriority
		}
		line := fmt.Sprintf("Gate: fails on %s", band)
		if overrides := renderOverrides(g.PerControlBand, ""); overrides != "" {
			line += " · " + overrides
		}
		return line
	}
	line := fmt.Sprintf("Gate: fails on %s severity", g.Threshold)
	if overrides := gateOverrides(g); overrides != "" {
		line += " · " + overrides
	}
	return line
}

// gateOverrides renders the per-control thresholds in a stable order.
//
// Named rather than counted: which control was exempted is the whole content of the exemption,
// and "2 controls" answers nothing a reader wanted to know.
func gateOverrides(g GateSettings) string {
	as := make(map[string]string, len(g.PerControl))
	for name, sev := range g.PerControl {
		as[name] = string(sev)
	}
	return renderOverrides(as, " severity")
}

// renderOverrides is the same in either vocabulary: the per-control thresholds, named, in a stable
// order.
func renderOverrides(overrides map[string]string, unit string) string {
	if len(overrides) == 0 {
		return ""
	}
	controls := make([]string, 0, len(overrides))
	for name := range overrides {
		controls = append(controls, name)
	}
	sort.Strings(controls)

	parts := make([]string, 0, len(controls))
	for _, name := range controls {
		// A statement rather than an exception to the sentence before it. "fails on P1, except
		// licenses on P2" asks a reader to hold the first clause and subtract from it; the control
		// says what it fails on, in the same words the gate above it used.
		parts = append(parts, fmt.Sprintf("%s fails on %s%s", name, overrides[name], unit))
	}
	return strings.Join(parts, " · ")
}

// descriptorLine says which descriptor drove the run and whether it was one file.
//
// The digest first, because it is the part that answers a question: two runs carrying the same one
// were asked the same thing. Fragments are counted rather than listed. The full list is in
// report.json, and an auditor comparing files is reading that, not a terminal.
//
// A configuration file is not a fragment and is not counted as one. Its control defaults are in the
// merged digest all the same, so the row says the digest includes them. Two runs of one descriptor
// under different configuration files carry different digests, and this row is where a reader
// learns why.
func descriptorLine(d *skald.DescriptorRef) string {
	if d == nil || len(d.Sources) == 0 {
		return ""
	}
	root := d.Sources[0].Path
	for _, s := range d.Sources {
		if s.Root {
			root = s.Path
			break
		}
	}
	fragments, configured := -1, false // -1 for the root
	for _, s := range d.Sources {
		if s.Config != "" {
			configured = true
			continue
		}
		fragments++
	}
	line := root
	if fragments > 0 {
		line += fmt.Sprintf(" + %s", english.Count(fragments, "fragment"))
	}
	if d.Digest != "" {
		// Named, because eight characters of hex is not self-evidently anything. It is the digest
		// of the merged document, fragments folded in, which is what makes two runs comparable when
		// the descriptor is assembled from several files.
		line += " · merged digest " + shortDigest(d.Digest)
	}
	if configured {
		line += " · includes config defaults"
	}
	return line
}

// shortDigest keeps a digest recognizable without spending a line on it. Twelve hex characters is
// what git settled on for the same job.
//
// A tag or a branch name reaches this too, from a fragment's resolved revision, and comes back
// unchanged: anything already shorter than a shortened digest is already the thing a reader reads.
func shortDigest(d string) string {
	hex := strings.TrimPrefix(d, "sha256:")
	if len(hex) > 12 {
		hex = hex[:12]
	}
	return hex
}

// ciLine names the job, so a report read later can be traced back to the pipeline that produced it.
func ciLine(c *ci.Context) string {
	if c == nil || !c.Detected() {
		return ""
	}
	line := c.System
	for _, part := range []string{c.Repository, jobPath(c), c.JobID()} {
		if part != "" {
			line += " · " + part
		}
	}
	return line
}

// jobPath is "workflow/job", or whichever of the two the platform names.
func jobPath(c *ci.Context) string {
	switch {
	case c.Workflow != "" && c.Job != "":
		return c.Workflow + "/" + c.Job
	case c.Workflow != "":
		return c.Workflow
	default:
		return c.Job
	}
}

// kindNoun is the word a reader uses for a target kind: a Kubernetes target is a cluster.
func kindNoun(kind string) string {
	switch kind {
	case "":
		return "target"
	case "kubernetes":
		return "cluster"
	}
	return kind
}

// missingSet is the scan errors a run reported as tools `draugr tools install` fetches.
type missingSet []engine.MissingTool

// installableMissing keeps the missing tools Draugr can install. A tool it cannot is left to its
// own message, which says where to get it.
func installableMissing(all []engine.MissingTool) missingSet {
	var out missingSet
	for _, m := range all {
		if m.Provisionable {
			out = append(out, m)
		}
	}
	return out
}

// tool reports which missing tool a control's error message is about.
func (s missingSet) tool(control, msg string) (string, bool) {
	for _, m := range s {
		if m.Control == control && m.Message == msg {
			return m.Tool, true
		}
	}
	return "", false
}

// only is the tools a control was missing when that accounts for every error it reported, sorted,
// and nil otherwise.
func (s missingSet) only(control string, msgs []string) []string {
	var tools []string
	for _, msg := range msgs {
		tool, ok := s.tool(control, msg)
		if !ok {
			return nil
		}
		tools = appendOnce(tools, tool)
	}
	sort.Strings(tools)
	return tools
}

// install is the one command that installs every missing tool, and the controls it unblocks.
func (s missingSet) install() (string, []string) {
	var tools, controls []string
	for _, m := range s {
		tools = appendOnce(tools, m.Tool)
		controls = appendOnce(controls, m.Control)
	}
	if len(tools) == 0 {
		return "", nil
	}
	sort.Strings(tools)
	sort.Strings(controls)
	return "draugr tools install " + strings.Join(tools, " "), controls
}

func appendOnce(list []string, v string) []string {
	for _, x := range list {
		if x == v {
			return list
		}
	}
	return append(list, v)
}

// listKinds is the kinds of work the actions hold, in WorkOrder, then any kind WorkOrder does not
// name in the order its first action appears. Never dropped: an action with a kind no list names
// is still work, and leaving it out would make the list say there is less to do than there is.
func listKinds[T any](byKind map[skald.ActionKind][]T) []skald.ActionKind {
	var out []skald.ActionKind
	named := map[skald.ActionKind]bool{}
	for _, k := range skald.WorkOrder {
		named[k] = true
		if len(byKind[k]) > 0 {
			out = append(out, k)
		}
	}
	var rest []skald.ActionKind
	for k := range byKind {
		if !named[k] {
			rest = append(rest, k)
		}
	}
	slices.Sort(rest)
	return append(out, rest...)
}

// listName is what a list is called: its kind's name, or for a kind without one, the kind itself.
func listName(k skald.ActionKind) string {
	if n := k.ListName(); n != "" {
		return n
	}
	if k == "" {
		return "Other"
	}
	return string(k)
}
