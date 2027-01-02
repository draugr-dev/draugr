package diff

import (
	"encoding/json"
	"fmt"
	"io"
	"strings"
	"unicode/utf8"

	"github.com/draugr-dev/draugr/internal/english"
	"github.com/draugr-dev/draugr/pkg/prioritization"
	fixlist "github.com/draugr-dev/draugr/pkg/report"
	"github.com/draugr-dev/draugr/pkg/sarif"
	"github.com/draugr-dev/draugr/pkg/tui"
)

// Formats lists the diff output formats, sorted.
func Formats() []string { return []string{"console", "json", "markdown", "sarif"} }

// Render writes the diff in the named format. Unknown formats error.
func Render(w io.Writer, format string, r Result, opts Options) error {
	switch format {
	// Everything that states a number works from the counted result. The SARIF is what code scanning
	// receives, and sarif.ForCodeScanning, which renderSARIF writes it through, leaves out the same
	// copies, so it holds one result per flaw too. See Result.Counted.
	case "", "console":
		return renderConsole(w, r.Counted(), opts)
	case "markdown":
		return renderMarkdown(w, r.Counted(), opts)
	case "json":
		return renderJSON(w, r.Counted())
	case "sarif":
		return renderSARIF(w, r, opts.Declared)
	default:
		return fmt.Errorf("unknown diff format %q (available: %v)", format, Formats())
	}
}

// renderSARIF writes the new findings, and only those, as a SARIF report.
//
// For code scanning on a pull request. An upload of the whole repository annotates a reviewer with
// hundreds of findings the branch did not cause, and the ones it did are indistinguishable among
// them. Which is how a review surface stops being read. This is the answer to the question a pull
// request actually asks.
//
// Fixed and unchanged are deliberately absent rather than empty. A fixed finding is no longer
// there to annotate, and an unchanged one is the pre-existing noise this exists to remove; a
// consumer wanting the whole picture has the head scan's own report.
func renderSARIF(w io.Writer, r Result, declared sarif.Declarations) error {
	// With the rules those findings cite. Without them a code-scanning alert arrives as a bare
	// identifier: no description, and whatever link can be guessed from the id's shape rather than
	// the advisory the scanner actually named.
	rules := map[string]sarif.Rule{}
	for _, f := range r.New {
		if rule, ok := r.Rules[f.RuleID]; ok {
			rules[f.RuleID] = rule
		}
	}
	rep := sarif.Report{Tool: "draugr-diff", Results: r.New, Rules: rules}
	// Filed under the head scan's category. Code scanning compares a pull request's analysis with the
	// base branch's analysis in the same category, so a file with none is compared with nothing, and
	// code scanning warns on the pull request that the branch's analysis was not found. A head with no
	// category writes none, as the head did.
	data, err := rep.MarshalSARIFWith(sarif.MarshalOptions{AutomationID: r.AutomationID})
	if err != nil {
		return err
	}
	// In the form code scanning accepts, since that is where this goes: code scanning refuses a whole
	// upload over one location it cannot parse, and a new finding on an image carries the image's
	// reference as its location. The head scan's results.sarif keeps it. A new finding on an image the
	// head's descriptor declares goes on the line that declares it. And one result per flaw: a second
	// scanner's copy of a finding counted under another is left out, since code scanning would open
	// an alert for it.
	data, _, err = sarif.ForCodeScanning(data, declared)
	if err != nil {
		return err
	}
	_, err = w.Write(data)
	return err
}

// View is how much of each row a listing draws, the same names `draugr scan` takes and with the
// same meaning, so a reader who has learned one has learned the other.
type View string

// The views.
const (
	ViewFindings View = "findings"
	ViewActions  View = "actions"
	ViewCompact  View = "compact"
	// ViewVerdict draws no listing: the verdict, the gate and the count of findings in each band by
	// state, new and fixed always among them. For a console or a comment that people other than the
	// ones who can fix the findings read, such as a public repository's CI log or pull request. JSON
	// and SARIF ignore it.
	ViewVerdict View = "verdict"
)

// Views lists them, sorted, for the flag's own help.
func Views() []string { return []string{"actions", "compact", "findings", "verdict"} }

// Options are what the caller asked for, beyond the comparison itself.
type Options struct {
	View View
	// Top caps the listing. Zero shows everything, which is the default here and not on `scan`:
	// a diff is already narrowed to what one change did, and hiding part of that removes the thing
	// the command exists to show. The flag is for the dependency bump that introduces forty.
	Top int
	// Declared is where the head's descriptor declares each image, for the sarif format, which places
	// a new finding on an image on that line. Nil leaves such a finding with no location.
	Declared sarif.Declarations
}

// changeStates is the four states in the order a reader meets them, with the mark each one wears
// in a forge comment.
//
// Emoji only in markdown. A terminal has the priority ramp to find a row by and a comment has
// nothing, so the mark is what separates four counts in one line of a paragraph somebody skims.
var changeStates = []struct {
	change Change
	emoji  string
}{
	{ChangeNew, "🔺"},
	{ChangeUnaccepted, "⚠️"},
	{ChangeAccepted, "🤝"},
	{ChangeFixed, "✅"},
}

// counts is how many findings are in each state, in order.
func counts(r Result) []int {
	return []int{len(r.New), len(r.Unaccepted), len(r.Accepted), len(r.Fixed)}
}

// headline counts the states, naming only the ones that happened.
//
// A run with nothing accepted should not have to read past "0 accepted" to find the number that is
// not zero. Unchanged is always named, because zero there is the answer rather than noise: a diff
// of two identical scans has to say it compared something.
func headline(r Result, emoji bool) []string {
	parts := heldCounts(r, emoji)
	// First of all, because no count after it covers what those controls would have found.
	if part := r.unrunCount(); part != "" {
		if emoji {
			part = "⚠️ " + part
		}
		parts = append(parts, part)
	}
	// Before the counts, because every count after it describes a scan that did not read the change.
	// A reader who takes only the first line has to learn that from it.
	if part := r.leftOutCount(); part != "" {
		if emoji {
			part = "⚠️ " + part
		}
		parts = append(parts, part)
	}
	for i, n := range counts(r) {
		if n == 0 {
			continue
		}
		part := fmt.Sprintf("%d %s", n, changeStates[i].change)
		if emoji {
			part = changeStates[i].emoji + " " + part
		}
		parts = append(parts, part)
	}
	if n := len(r.Moved); n > 0 {
		part := fmt.Sprintf("%d moved", n)
		if emoji {
			part = "↪️ " + part
		}
		parts = append(parts, part)
	}
	if n := len(r.Reranked); n > 0 {
		part := fmt.Sprintf("%d reranked (%s)", n, directions(r.Reranked))
		if emoji {
			part = "↕️ " + part
		}
		parts = append(parts, part)
	}
	// With no base nothing can be unchanged, and a zero there would read as a measurement.
	if r.NoBase {
		if len(parts) == 0 {
			parts = append(parts, "0 new")
		}
		return parts
	}
	return append(parts, fmt.Sprintf("%d unchanged", len(r.Unchanged)))
}

// heldCounts counts what failed the run by itself, before any finding: the controls the base ran
// that this change stops or narrows, and the files it adds or edits that can set findings aside.
// Empty unless the gate is set and they decide it.
//
// They lead the headline because they are why it says FAIL. A run failed by an ignore file has no
// new finding to count, and a header of "1 accepted  0 unchanged" beside FAIL leaves the reader to
// guess which count failed it.
func heldCounts(r Result, emoji bool) []string {
	if !r.Gate.Stated() || !r.Held.Fails() {
		return nil
	}
	stopped, narrowed := splitDropped(r.Held.Dropped)
	var parts []string
	add := func(n int, what, done string) {
		if n == 0 {
			return
		}
		part := english.Count(n, what) + " " + done
		if emoji {
			part = "⏸️ " + part
		}
		parts = append(parts, part)
	}
	add(len(stopped), "control", "stopped")
	add(len(narrowed), "control", "narrowed")
	add(len(r.Held.Files), "file", english.Choose(len(r.Held.Files), "needs trust", "need trust"))
	return parts
}

// splitUnchanged separates the unchanged findings still counting from the ones suppressed in both
// scans, which are still accepted.
func splitUnchanged(fs []sarif.Result) (open, held []sarif.Result) {
	for _, f := range fs {
		if f.Suppressed() {
			held = append(held, f)
		} else {
			open = append(open, f)
		}
	}
	return open, held
}

// verdict is what the gate decided, or empty where nothing was asked of this run. A head scan that
// could not run a control fails whether or not a gate was asked for, as the scan itself does.
func verdict(r Result) (string, bool) {
	if r.UnrunFails() {
		return "FAIL", true
	}
	if !r.Gate.Stated() {
		return "", false
	}
	failed := len(r.Tripped) > 0 || r.Held.Fails() || r.LeftOutFails()
	return map[bool]string{true: "FAIL", false: "pass"}[failed], failed
}

func loc(f string, line int) string {
	if f == "" {
		return "-"
	}
	if line > 0 {
		return fmt.Sprintf("%s:%d", f, line)
	}
	return f
}

func dash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}

// upgrade is the package this finding is about and the release that clears it.
//
// The target is advice, so it is drawn only where something is still to be done. On a fixed row it
// would name a version nobody may have gone to: the diff knows the finding is gone, not how it
// left, and removing the dependency outright produces the same row.
func upgrade(e Entry) (label, fix string) {
	pkg := e.Package
	if pkg == nil || pkg.Name == "" {
		return "", ""
	}
	label = pkg.Name
	if pkg.Version != "" {
		label += " " + pkg.Version
	}
	if e.Change == ChangeFixed || pkg.FixedVersion == "" {
		return label, ""
	}
	return label + " →", pkg.FixedVersion
}

// manyComponents reports whether the rows name more than one, which is the rule the scan report
// follows and the only time the column says anything.
//
// It matters most here: a pull-request comment is the multi-component case, one change touches one
// service in a monorepo, and the first question is whether the finding is yours. Two components
// sharing a dependency otherwise produce rows identical in every visible column. A project with
// one component gets a column repeating itself, and in a comment that width is scarce.
//
// Read over every state rather than over the new and fixed ones alone. A change whose only news is
// an acceptance ending used to lose the column entirely.
func manyComponents(es []Entry) bool {
	var first string
	for i, e := range es {
		if i == 0 {
			first = e.Component
			continue
		}
		if e.Component != first {
			return true
		}
	}
	return false
}

// anyUpgrade reports whether any row has a package to name. A column every row leaves empty is a
// heading paid for and never used.
func anyUpgrade(es []Entry) bool {
	for _, e := range es {
		if label, _ := upgrade(e); label != "" {
			return true
		}
	}
	return false
}

// oneObjectScanner is the scanner every row comes from, where the rows are checks listing objects
// and one scanner made them all, and "" otherwise.
//
// Such a set is one control's checks over a cluster or an account, run by the one scanner that
// control has, so a Scanner column repeats the same name on every row. It is said once over the
// set instead. A set from several scanners, or from a scanner whose findings list no objects, keeps
// the column it always had.
func oneObjectScanner(es []Entry) string {
	if len(es) == 0 {
		return ""
	}
	tool, objects := es[0].Tool, false
	for _, e := range es {
		if e.Tool != tool {
			return ""
		}
		objects = objects || len(e.Objects) > 0
	}
	if !objects {
		return ""
	}
	return tool
}

// changedHeading is what the changed findings' heading says, and the rows listed under it: how many
// changed, or the top of them --top keeps, the one scanner every row comes from where
// oneObjectScanner names one, and the order. Shared by the console and the comment, so both drop
// the Scanner column for the same sets.
func changedHeading(entries []Entry, opts Options) (heading string, shown []Entry, scanner string) {
	shown = entries
	heading = fmt.Sprintf("%d", len(entries))
	if opts.Top > 0 && len(entries) > opts.Top {
		shown = entries[:opts.Top]
		heading = fmt.Sprintf("top %d of %d", opts.Top, len(entries))
	}
	scanner = oneObjectScanner(entries)
	if scanner != "" {
		heading += " from " + scanner
	}
	return heading + ", by priority", shown, scanner
}

// --- console ---

func renderConsole(w io.Writer, r Result, opts Options) error {
	col := tui.For(w)

	line := []string{col.Paint(tui.StyleMuted, "DRAUGR DIFF")}
	if v, failed := verdict(r); v != "" {
		style := tui.StylePass
		if failed {
			style = tui.StyleFail
		}
		line = append(line, col.Chip(style, v))
	}
	// The first count is what the reader came for and the rest is context.
	counts := headline(r, false)
	line = append(line, col.Paint(tui.StyleStrong, counts[0]))
	for _, part := range counts[1:] {
		line = append(line, col.Paint(tui.StyleMuted, part))
	}
	_, _ = fmt.Fprintf(w, "%s\n\n", strings.Join(line, "  "))

	if opts.View == ViewVerdict {
		drawBandRows(w, col, verdictBandRows(r))
	} else {
		writeBandRows(w, col, r)
	}
	writeGate(w, col, r)
	writeUnrun(w, col, r)
	writeUnread(w, col, r)
	writeLeftOut(w, col, r)
	if r.NoBase {
		_, _ = fmt.Fprintf(w, "%s\n\n", col.Paint(tui.StyleMuted, noBaseNote+"."))
	}
	if opts.View == ViewVerdict {
		writeVerdictTry(w, col, r)
		return nil
	}

	entries := r.Changed()
	switch {
	case len(entries) == 0 && len(r.Objects) == 0:
		// Not in the color of a pass where the scan left the change out: nothing about it was checked.
		style := tui.StylePass
		if len(r.LeftOut) > 0 || len(r.Unrun) > 0 || len(r.UnreadBy) > 0 {
			style = tui.StyleAccent
		}
		_, _ = fmt.Fprintln(w, col.Paint(style, nothingChanged(r)))
	case len(entries) == 0:
	case opts.View == ViewActions:
		writeDiffActions(w, col, entries, r.Rules, opts)
	default:
		writeChanged(w, col, r, entries, opts)
	}
	writeObjects(w, col, r, opts, len(entries) == 0)
	writeMoved(w, col, r, opts)
	writeReranked(w, col, r, opts)
	writeMoreFiles(w, col, r, opts, false)
	if len(entries) > 0 || len(r.Moved) > 0 || len(r.Reranked) > 0 || len(r.InMoreFiles) > 0 {
		writeTry(w, col, r, opts, entries)
	}
	return nil
}

// writeChanged lists every finding the change touched, in one table.
func writeChanged(w io.Writer, col tui.Painter, r Result, entries []Entry, opts Options) {
	heading, shown, scanner := changedHeading(entries, opts)
	_, _ = fmt.Fprintf(w, "%s  %s\n", col.Paint(tui.StyleMuted, "CHANGED"), col.Paint(tui.StyleMuted, heading))

	withComponent := manyComponents(shown)
	cols := []string{"Change", "Priority", "Severity", "Rule"}
	if scanner == "" {
		cols = append(cols, "Scanner")
	}
	if withComponent {
		cols = append(cols, "Component")
	}
	cols = append(cols, "Location")
	withUpgrade := anyUpgrade(shown)
	if withUpgrade {
		cols = append(cols, "Upgrade")
	}
	t := tui.NewTable(col, cols...).Indent("  ").StyledNotes().Fit(tui.Columns(w)).Lift(3)

	for _, e := range shown {
		// Bold is what a reader reads first and costs no color, which keeps the ramp the band's.
		// A hue here would collide with the severities two columns over.
		mark := tui.Styled(tui.StyleMuted, e.Change.Mark()+" "+string(e.Change))
		if e.Change.NeedsSomebody() {
			mark = tui.Styled(tui.StyleStrong, e.Change.Mark()+" "+string(e.Change))
		}
		label, fix := upgrade(e)
		cells := []tui.Cell{
			mark,
			tui.Styled(tui.PriorityStyle(e.Priority), dash(e.Priority)),
			tui.PlainCell(string(e.RankedSeverity())),
			{Text: e.RuleID, URL: r.HelpURI(e.RuleID)},
		}
		if scanner == "" {
			cells = append(cells, tui.PlainCell(dash(e.Tool)))
		}
		if withComponent {
			cells = append(cells, tui.PlainCell(dash(e.Component)))
		}
		cells = append(cells, tui.Styled(tui.StyleMuted, loc(e.Location.URI, e.Location.StartLine)))
		if withUpgrade {
			cells = append(cells, tui.Cell{Text: label, Style: tui.StyleMuted, Note: fix, NoteStyle: tui.StyleFixed})
		}
		if opts.View == ViewCompact {
			t.Row(cells...)
			continue
		}
		t.RowWithNotes(rowNotes(e), cells...)
	}
	t.Render(w)
	if len(shown) < len(entries) {
		_, _ = fmt.Fprintf(w, "\n%s\n", col.Paint(tui.StyleMuted,
			fmt.Sprintf("… and %d changed findings not listed.", len(entries)-len(shown))))
	}
}

// rowNotes is what goes under a row: which other scanners found the same flaw, then what the
// finding says.
//
// The agreement line comes first because it qualifies the row above it rather than the sentence
// below it, and it is the same line, from the same function, that a scan report draws. A reader
// who enabled a second scanner can see it working here too; without it a correlated flaw is drawn
// exactly like one only one tool found, and the second appears to have found nothing.
func rowNotes(e Entry) []string {
	notes := make([]string, 0, 3)
	if here := acceptedHere(e); here != "" {
		notes = append(notes, here)
	}
	if e.Correlation != nil {
		if note := sarif.AgreementNote(e.Correlation.AlsoFoundBy, e.Severity(""), e.Reporter()); note != "" {
			notes = append(notes, note)
		}
	}
	return append(notes, findingTitle(e))
}

// action is one thing to do and the findings it covers.
type action struct {
	what  string
	lead  Entry
	group []Entry
	// line is the line of code the action is, for findings at one line; nil for any other action.
	line *fixlist.CodeLine
	// lines are the lines of code a folded row stands for, line among them, where foldLines put
	// several lines that say the same thing on one row; nil otherwise.
	lines []fixlist.CodeLine
}

// component is the one every finding in the action belongs to, or "" where they span several.
func (a action) component() string {
	c := a.group[0].Component
	for _, e := range a.group[1:] {
		if e.Component != c {
			return ""
		}
	}
	return c
}

// groupChanges turns what a change did into the things somebody would do about it.
//
// One remediation usually covers many findings: six advisories in one library are one upgrade, and
// four rules flagging one line of code are one edit. Only where the fix genuinely is one fix, which
// for a dependency means the package and for code the line, keyed by fixlist.LineKey so a line is
// one action in a diff exactly when it is one in the scan's fix list. A rule that flags two lines
// is two actions, because each line is its own edit. An acceptance that ended is its own kind of
// work, because the thing to do is decide again rather than upgrade.
//
// Shared by both formats. A work list that is a different shape depending on where it is read is
// two answers to one question.
func groupChanges(entries []Entry, rules map[string]sarif.Rule) (actions []action, covered int) {
	results := make([]sarif.Result, len(entries))
	for i, e := range entries {
		results[i] = e.Result
	}
	// Placed over every state, so an imported SARIF file's finding at a line joins its component's
	// repository as it does in the scan.
	placed := fixlist.PlaceLines(results)
	index := map[string]int{}
	lines := map[int]bool{}
	for i, e := range entries {
		if !e.Change.NeedsSomebody() {
			continue
		}
		e.Result = placed[i]
		covered++
		key, onLine := fixlist.LineKey(e.Result)
		if !onLine {
			label, _ := upgrade(e)
			if key = strings.TrimSuffix(label, " →"); key == "" {
				key = e.RuleID
			}
		}
		key = string(e.Change) + "\x00" + key
		if at, ok := index[key]; ok {
			actions[at].group = append(actions[at].group, e)
			continue
		}
		index[key] = len(actions)
		lines[len(actions)] = onLine
		actions = append(actions, action{lead: e, group: []Entry{e}})
	}
	for i := range actions {
		if lines[i] {
			group := make([]sarif.Result, len(actions[i].group))
			for j, e := range actions[i].group {
				group[j] = e.Result
			}
			line := fixlist.LineOf(rules, group)
			actions[i].line = &line
		}
		actions[i].what = actions[i].title()
	}
	return foldLines(actions), covered
}

// foldLines puts the actions for single lines that say the same thing on one row, as the scan's fix
// list does: one rule across three hundred lines is three hundred edits, but a reviewer decides
// about the rule once, and three hundred rows of one sentence bury every other row in the comment.
// The row takes the place of the first of them, so the list keeps its order.
//
// One row per change, band, component and repository, for the reasons the scan gives: a row spanning
// two bands would rank as the worse, two components are two owners, and two repositories'
// main.go:12 are two files. A line asking for a second change says so, so it keeps a row of its own.
func foldLines(actions []action) []action {
	out := make([]action, 0, len(actions))
	at := map[string]int{}
	for _, a := range actions {
		if a.line == nil {
			out = append(out, a)
			continue
		}
		k := strings.Join([]string{string(a.lead.Change), a.lead.Priority, a.component(), a.line.Repository,
			a.line.Title, a.line.Summary}, "\x00")
		i, ok := at[k]
		if !ok {
			at[k] = len(out)
			out = append(out, a)
			continue
		}
		if out[i].lines == nil {
			out[i].lines = []fixlist.CodeLine{*out[i].line}
		}
		out[i].lines = append(out[i].lines, *a.line)
		out[i].group = append(out[i].group[:len(out[i].group):len(out[i].group)], a.group...)
	}
	return out
}

// placesRoom is how much of a comment row a folded row's places take, and the least they take on a
// terminal. The places say where to start; every one of them is in the report.
const placesRoom = 100

// where is the row's line of code, or for a folded row how many lines it stands for and where they
// are, the places within room columns.
func (a action) where(withRepository bool, room int) string {
	if len(a.lines) > 1 {
		count := english.Count(len(a.lines), "line") + " · "
		return count + fixlist.FoldedPlaces(a.lines, withRepository, max(room-utf8.RuneCountInString(count), 20))
	}
	return a.line.Where(withRepository)
}

// title is what to do, in the imperative.
//
// The verb is the change's, not the package's. An accepted finding is a decision somebody already
// made and the thing to do is read it, not upgrade anything; an acceptance that ended has to be
// made again. Presenting either as an upgrade tells a reviewer to do work that is not theirs and
// hides the decision that is. A new finding at a line of code takes the fix list's own title.
func (a action) title() string {
	label, _ := upgrade(a.lead)
	subject := strings.TrimSuffix(label, " →")
	if subject == "" {
		subject = a.lead.RuleID
	}
	if a.line != nil {
		subject = a.line.Location
	}
	switch {
	case a.lead.Change == ChangeUnaccepted:
		return "Decide on " + subject + " again"
	case a.lead.Change == ChangeAccepted:
		return "Review the acceptance of " + subject
	case a.line != nil:
		return a.line.Title
	case label == "":
		return "Fix " + subject
	}
	return "Upgrade " + subject
}

// span reports whether the actions' findings belong to more than one component, and whether they
// were found in more than one repository. Either is when a row has to name it: the same path at
// the same line in two repositories, or in two components sharing one, is two actions whose rows
// would otherwise read alike.
func span(actions []action) (components, repositories bool) {
	var component, repository string
	for _, a := range actions {
		for _, e := range a.group {
			switch {
			case e.Component == "":
			case component == "":
				component = e.Component
			case e.Component != component:
				components = true
			}
			switch {
			case e.Repository == "":
			case repository == "":
				repository = e.Repository
			case e.Repository != repository:
				repositories = true
			}
		}
	}
	return components, repositories
}

// actionHeading is the line over the actions: how many there are and what they clear, or how many
// are listed when --top holds some back.
func actionHeading(actions []action, covered int, opts Options) (heading string, shown []action, held int) {
	shown = actions
	if opts.Top > 0 && len(actions) > opts.Top {
		shown, held = actions[:opts.Top], len(actions)-opts.Top
	}
	verb := "clear"
	if len(actions) == 1 {
		verb = "clears"
	}
	heading = fmt.Sprintf("%s %s %s", english.Count(len(actions), "action")+onLines(actions), verb,
		english.Count(covered, "finding"))
	if held > 0 {
		heading = fmt.Sprintf("top %d of %s · %s", opts.Top, english.Count(len(actions), "action"),
			english.Count(covered, "finding"))
	}
	return heading, shown, held
}

// onLines is " on N lines" where every action is about lines of code and some row stands for several,
// as the scan's fix list counts a list of them: the rows are what a reviewer decides about, the lines
// what they will edit. "" otherwise.
func onLines(actions []action) string {
	lines := 0
	for _, a := range actions {
		if a.line == nil {
			return ""
		}
		lines += max(len(a.lines), 1)
	}
	if lines == len(actions) {
		return ""
	}
	return " on " + english.Count(lines, "line")
}

// writeDiffActions groups what a change introduced into the things somebody would do about it.
func writeDiffActions(w io.Writer, col tui.Painter, entries []Entry, rules map[string]sarif.Rule, opts Options) {
	actions, covered := groupChanges(entries, rules)
	// The same sentence the scan report's fix list uses, so one reader has learned both.
	// Nothing to do is a result, and a heading of zeros over a blank space is not how to say it.
	if len(actions) == 0 {
		_, _ = fmt.Fprintf(w, "%s\n  %s\n", col.Paint(tui.StyleMuted, "WHAT TO DO"),
			col.Paint(tui.StylePass, fmt.Sprintf("Nothing. %s changed and none of it needs anybody.",
				english.Count(len(entries), "finding"))))
		return
	}

	// --top caps the listing, and in this view the listing is the actions. A flag that quietly did
	// nothing in one view would be the same silence as a scanner that did not run.
	heading, shown, held := actionHeading(actions, covered, opts)
	_, _ = fmt.Fprintf(w, "%s  %s\n", col.Paint(tui.StyleMuted, "WHAT TO DO"),
		col.Paint(tui.StyleMuted, heading))
	nameComponents, nameRepositories := span(actions)
	for _, a := range shown {
		meta := fmt.Sprintf("control %s · %s", dash(a.lead.Control), english.Count(len(a.group), "finding"))
		if c := a.component(); nameComponents && c != "" {
			meta = "component " + c + " · " + meta
		}
		_, _ = fmt.Fprintf(w, "  %s  %s  %s\n",
			col.Paint(tui.PriorityStyle(a.lead.Priority), dash(a.lead.Priority)),
			col.Paint(tui.StyleStrong, a.what+upgradeTarget(a)),
			col.Paint(tui.StyleMuted, meta))
		if a.line != nil {
			if a.line.Summary != "" {
				_, _ = fmt.Fprintf(w, "      %s\n", col.Paint(tui.StyleMuted, a.line.Summary))
			}
			_, _ = fmt.Fprintf(w, "      %s%s\n",
				col.Paint(tui.StyleMuted, a.where(nameRepositories, consolePlaces(w, a))+" · "), consoleRules(col, a.line.Rules))
			continue
		}
		// One rule named and the rest counted, because a row listing six identifiers is six things
		// to read to learn one thing to do.
		rules := a.lead.RuleID
		if more := len(a.group) - 1; more > 0 {
			rules += fmt.Sprintf(" +%d", more)
		}
		_, _ = fmt.Fprintf(w, "      %s\n", col.Paint(tui.StyleMuted,
			loc(a.lead.Location.URI, a.lead.Location.StartLine)+" · "+rules))
	}
	if held > 0 {
		_, _ = fmt.Fprintf(w, "\n  %s\n", col.Paint(tui.StyleMuted,
			fmt.Sprintf("… and %s not listed.", english.Count(held, "action"))))
	}
	if rest := len(entries) - covered; rest > 0 {
		_, _ = fmt.Fprintf(w, "\n  %s\n", col.Paint(tui.StyleMuted,
			fmt.Sprintf("%s nobody has to act on.", english.Count(rest, "finding"))))
	}
}

// consolePlaces is the room a folded row's places have on the terminal: the line under the row, less
// its indent and the rules that close it, so the row stays one line wide.
func consolePlaces(w io.Writer, a action) int {
	width := tui.Columns(w)
	if width <= 0 {
		width = placesRoom
	}
	rules := utf8.RuneCountInString(consoleRules(tui.Plain(), a.line.Rules))
	return width - len("      ") - len(" · ") - rules
}

// consoleRules is every rule at a line of code, by scanner, each linked to what the scanner
// published about it: the line the scan's fix list draws under the same action.
func consoleRules(col tui.Painter, groups []fixlist.LineRules) string {
	parts := make([]string, 0, len(groups))
	for _, g := range groups {
		names := make([]string, 0, len(g.Rules))
		for _, r := range g.Rules {
			names = append(names, col.Link(r.HelpURI, r.Name))
		}
		part := strings.Join(names, ", ")
		if g.Tool != "" {
			part = col.Paint(tui.StyleMuted, g.Tool+":") + " " + part
		}
		parts = append(parts, part)
	}
	return strings.Join(parts, col.Paint(tui.StyleMuted, " · "))
}

// markdownRules is consoleRules for a comment: each rule as code, linked where the scanner
// published a page for it.
func markdownRules(groups []fixlist.LineRules) string {
	parts := make([]string, 0, len(groups))
	for _, g := range groups {
		names := make([]string, 0, len(g.Rules))
		for _, r := range g.Rules {
			name := "`" + r.Name + "`"
			if r.HelpURI != "" {
				name = "[" + name + "](" + r.HelpURI + ")"
			}
			names = append(names, name)
		}
		part := strings.Join(names, ", ")
		if g.Tool != "" {
			part = g.Tool + ": " + part
		}
		parts = append(parts, part)
	}
	return strings.Join(parts, " · ")
}

// cell is text made safe for a markdown table cell, where a pipe would end the cell early.
func cell(s string) string { return strings.ReplaceAll(s, "|", `\|`) }

// writeGate states the rule the verdict came from, or says none was asked for.
//
// It comes before the listing, the order the pull-request comment uses, so the rule is read before
// the findings it was applied to and a long table cannot push it off the screen.
func writeGate(w io.Writer, col tui.Painter, r Result) {
	if !r.Gate.Stated() {
		return
	}
	_, _ = fmt.Fprintf(w, "%s\n", col.Paint(tui.StyleMuted, "Gate: "+r.Gate.Sentence()+"."))
	if note := r.Gate.BaseNote(); note != "" {
		_, _ = fmt.Fprintf(w, "%s\n", col.Paint(tui.StyleMuted, note+"."))
	}
	for _, note := range r.Held.Notes() {
		_, _ = fmt.Fprintf(w, "%s\n", col.Paint(tui.StyleMuted, note+"."))
	}
	_, _ = fmt.Fprintln(w)
}

// writeUnrun says which controls either scan could not run, in the color of a failure where that
// fails the diff.
func writeUnrun(w io.Writer, col tui.Painter, r Result) {
	notes := r.UnrunNotes()
	if len(notes) == 0 {
		return
	}
	style := tui.StyleAccent
	if r.UnrunFails() {
		style = tui.StyleFail
	}
	for _, note := range notes {
		_, _ = fmt.Fprintf(w, "%s\n", col.Paint(style, note+"."))
	}
	_, _ = fmt.Fprintln(w)
}

// writeUnread says which controls left files unread in the head scan.
func writeUnread(w io.Writer, col tui.Painter, r Result) {
	if note := r.UnreadNote(); note != "" {
		_, _ = fmt.Fprintf(w, "%s\n\n", col.Paint(tui.StyleAccent, note+"."))
	}
}

// writeLeftOut says which repositories' uncommitted files the head scan left out, whether or not a
// gate was asked for, because without it a diff with nothing new reads as a change that adds nothing.
func writeLeftOut(w io.Writer, col tui.Painter, r Result) {
	notes := r.LeftOutNotes()
	if len(notes) == 0 {
		return
	}
	for _, note := range notes {
		_, _ = fmt.Fprintf(w, "%s\n", col.Paint(tui.StyleAccent, note+"."))
	}
	_, _ = fmt.Fprintln(w)
}

// writeTry offers what else this run can be asked, and only what applies to it.
func writeTry(w io.Writer, col tui.Painter, r Result, opts Options, entries []Entry) {
	t := tui.NewTable(col).Indent("  ")
	row := func(what, does string) {
		t.Row(tui.Styled(tui.StyleMuted, what), tui.Styled(tui.StyleMuted, does))
	}
	if opts.Top > 0 && (len(entries) > opts.Top || len(r.Reranked) > opts.Top || len(r.InMoreFiles) > opts.Top) {
		row("--top 0", "every one of them, not the first "+fmt.Sprint(opts.Top))
	}
	if opts.View != ViewCompact {
		row("--view compact", "one line each, to see how much there is")
	}
	if opts.View != ViewActions && len(r.New) > 0 {
		row("--view actions", "the same findings as a list of things to do")
	}
	if !r.Gate.Stated() {
		row("--fail-on-new P1", "no gate was set; this makes the diff decide the exit code")
	}
	row("--format markdown", "the comment a pull request gets")
	_, _ = fmt.Fprintf(w, "\n%s\n", col.Paint(tui.StyleMuted, "TRY"))
	t.Render(w)
}

// writeVerdictTry is TRY under --view verdict: the view that lists what changed, where something did.
func writeVerdictTry(w io.Writer, col tui.Painter, r Result) {
	if len(r.Changed()) == 0 && len(r.Moved) == 0 && len(r.Reranked) == 0 && len(r.Objects) == 0 &&
		len(r.InMoreFiles) == 0 {
		return
	}
	t := tui.NewTable(col).Indent("  ")
	t.Row(tui.Styled(tui.StyleMuted, "--view findings"), tui.Styled(tui.StyleMuted, "each change, with its rule and where it is"))
	_, _ = fmt.Fprintln(w, col.Paint(tui.StyleMuted, "TRY"))
	t.Render(w)
}

// --- markdown ---

func renderMarkdown(w io.Writer, r Result, opts Options) error {
	if opts.View == ViewVerdict {
		_, _ = fmt.Fprintln(w, "## Draugr diff")
		_, _ = fmt.Fprintln(w)
		writeMarkdownVerdictOf(w, r, verdictBandRows(r))
		return nil
	}
	render := renderMarkdownTable
	if opts.View == ViewActions {
		render = renderMarkdownActions
	}
	if err := render(w, r, opts); err != nil {
		return err
	}
	writeMarkdownObjects(w, r)
	writeMarkdownMoved(w, r, opts)
	writeMarkdownReranked(w, r, opts)
	writeMarkdownMoreFiles(w, r, opts)
	return nil
}

// renderMarkdownActions is the comment for a pipeline that wants the work rather than the list.
//
// Six advisories in one library are one upgrade, and a comment that says so is one a reviewer acts
// on where a table of six rows is one they scroll past. Set it in the pipeline template rather than
// per run: which of the two a team wants is a property of how they review, not of the change.
func renderMarkdownActions(w io.Writer, r Result, opts Options) error {
	_, _ = fmt.Fprintln(w, "## Draugr diff")
	_, _ = fmt.Fprintln(w)
	writeMarkdownVerdict(w, r)

	entries := r.Changed()
	if len(entries) == 0 {
		// An object that left a check is a change, which the list after this says.
		if len(r.Objects) == 0 {
			_, _ = fmt.Fprintln(w, nothingChanged(r))
		}
		return nil
	}

	actions, covered := groupChanges(entries, r.Rules)
	if len(actions) == 0 {
		_, _ = fmt.Fprintf(w, "Nothing here is work. %s changed and none of it needs anybody.\n",
			english.Count(len(entries), "finding"))
		return nil
	}
	heading, shown, held := actionHeading(actions, covered, opts)
	_, _ = fmt.Fprintf(w, "### What to do · %s\n\n", heading)
	// The component gets a column only where the actions span several, the rule the findings table
	// follows, and for the same reason: two components' rows are otherwise identical.
	nameComponents, nameRepositories := span(actions)
	if nameComponents {
		_, _ = fmt.Fprintln(w, "| Priority | What to do | Component | Control | Findings | Where |")
		_, _ = fmt.Fprintln(w, "|---|---|---|---|---:|---|")
	} else {
		_, _ = fmt.Fprintln(w, "| Priority | What to do | Control | Findings | Where |")
		_, _ = fmt.Fprintln(w, "|---|---|---|---:|---|")
	}
	for _, a := range shown {
		where := loc(a.lead.Location.URI, a.lead.Location.StartLine) + " · `" + a.lead.RuleID + "`"
		if more := len(a.group) - 1; more > 0 {
			where += fmt.Sprintf(" +%d", more)
		}
		what := a.what
		if a.line != nil {
			where = a.where(nameRepositories, placesRoom) + " · " + markdownRules(a.line.Rules)
			// The description under a title that names a rule, as the console draws it. A break
			// rather than a newline, which would end the table row.
			if a.line.Summary != "" {
				what += "<br>" + a.line.Summary
			}
		}
		component := ""
		if nameComponents {
			component = " " + dash(a.component()) + " |"
		}
		_, _ = fmt.Fprintf(w, "| %s | %s |%s %s | %d | %s |\n",
			dash(a.lead.Priority), cell(what), component, dash(a.lead.Control), len(a.group), cell(where))
	}
	if held > 0 {
		_, _ = fmt.Fprintf(w, "\n_…and %s not listed._\n", english.Count(held, "action"))
	}
	if rest := len(entries) - covered; rest > 0 {
		_, _ = fmt.Fprintf(w, "\n_%s nobody has to act on._\n", english.Count(rest, "finding"))
	}
	return nil
}

// writeMarkdownVerdict opens the comment with what the gate decided, the counts by band, and the
// rule the verdict was measured against.
//
// The rule sits above the list rather than under it, because a change with forty rows would
// otherwise leave the sentence explaining a FAIL somewhere a reviewer has to scroll to.
func writeMarkdownVerdict(w io.Writer, r Result) {
	writeMarkdownVerdictOf(w, r, bandRows(r))
}

// writeMarkdownVerdictOf is writeMarkdownVerdict with the band strips given.
func writeMarkdownVerdictOf(w io.Writer, r Result, rows []bandRow) {
	counts := strings.Join(headline(r, true), " · ")
	if v, failed := verdict(r); v != "" {
		mark := "✅"
		if failed {
			mark = "❌"
		}
		_, _ = fmt.Fprintf(w, "%s **%s** · %s\n\n", mark, v, counts)
	} else {
		_, _ = fmt.Fprintf(w, "**%s**\n\n", counts)
	}
	writeMarkdownBands(w, rows)
	if r.Gate.Stated() {
		_, _ = fmt.Fprintf(w, "_Gate: %s._\n\n", r.Gate.Sentence())
		if note := r.Gate.BaseNote(); note != "" {
			_, _ = fmt.Fprintf(w, "_%s._\n\n", note)
		}
		for _, note := range r.Held.Notes() {
			_, _ = fmt.Fprintf(w, "_%s._\n\n", note)
		}
	}
	for _, note := range r.UnrunNotes() {
		_, _ = fmt.Fprintf(w, "_%s._\n\n", note)
	}
	if note := r.UnreadNote(); note != "" {
		_, _ = fmt.Fprintf(w, "_%s._\n\n", note)
	}
	for _, note := range r.LeftOutNotes() {
		_, _ = fmt.Fprintf(w, "_%s._\n\n", note)
	}
	if r.NoBase {
		_, _ = fmt.Fprintf(w, "_%s._\n\n", noBaseNote)
	}
}

// noBaseNote says why every finding is new when there is no base scan.
const noBaseNote = "Base: none, so every finding is new"

// writeMarkdownBands is the terminal's band strips as lines of a comment, each only where it
// has something in it. A bold count stands in for the terminal's filled chip.
func writeMarkdownBands(w io.Writer, rows []bandRow) {
	var lines []string
	for _, row := range rows {
		if row.counts == ([4]int{}) && !row.always {
			continue
		}
		parts := []string{"_" + row.label + "_"}
		for i, n := range row.counts {
			part := fmt.Sprintf("%d P%d", n, i+1)
			if n > 0 {
				part = "**" + part + "**"
			}
			parts = append(parts, part)
		}
		lines = append(lines, strings.Join(parts, " · "))
	}
	if len(lines) > 0 {
		// An HTML break rather than a trailing backslash, which not every forge reads as one.
		_, _ = fmt.Fprintf(w, "%s\n\n", strings.Join(lines, "<br>\n"))
	}
}

func renderMarkdownTable(w io.Writer, r Result, opts Options) error {
	_, _ = fmt.Fprintln(w, "## Draugr diff")
	_, _ = fmt.Fprintln(w)
	writeMarkdownVerdict(w, r)

	entries := r.Changed()
	if len(entries) == 0 {
		// An object that left a check is a change, which the list after this says.
		if len(r.Objects) == 0 {
			_, _ = fmt.Fprintln(w, nothingChanged(r))
		}
		return nil
	}

	heading, shown, scanner := changedHeading(entries, opts)
	_, _ = fmt.Fprintf(w, "### Changed · %s\n\n", heading)

	// No column for the finding's own sentence. This is the comment a pull request gets, where a
	// reviewer has the inline annotations and the rule's own link, and a column of prose is what
	// makes the table too wide to read in the width a comment is given.
	withComponent := manyComponents(shown)
	cols := []string{"Change", "Priority", "Severity", "Rule"}
	if scanner == "" {
		cols = append(cols, "Scanner")
	}
	if withComponent {
		cols = append(cols, "Component")
	}
	cols = append(cols, "Location")
	withUpgrade := anyUpgrade(shown)
	if withUpgrade {
		cols = append(cols, "Upgrade")
	}
	head := "| " + strings.Join(cols, " | ") + " |"
	rule := "|" + strings.Repeat("---|", len(cols))
	_, _ = fmt.Fprintln(w, head)
	_, _ = fmt.Fprintln(w, rule)
	for _, e := range shown {
		component := ""
		if withComponent {
			component = " " + dash(e.Component) + " |"
		}
		// Linked to what the scanner published. A reader deciding whether a new finding matters is
		// one click from the advisory rather than one search, and in a comment the link is the only
		// way there.
		id := "`" + e.RuleID + "`"
		if u := r.HelpURI(e.RuleID); u != "" {
			id = "[" + id + "](" + u + ")"
		}
		label, fix := upgrade(e)
		if fix != "" {
			label += " " + fix
		}
		change := string(e.Change)
		if e.Change.NeedsSomebody() {
			change = "**" + change + "**"
		}
		// The one note this table carries, since it has no column for prose: an acceptance the
		// change made itself, in a comment, which the table would otherwise draw as any other.
		if here := acceptedHere(e); here != "" {
			change += "<br>_" + cell(strings.TrimPrefix(here, "accepted ")) + "_"
		}
		up := ""
		if withUpgrade {
			up = " " + dash(label) + " |"
		}
		tool := ""
		if scanner == "" {
			tool = " " + dash(e.Tool) + " |"
		}
		_, _ = fmt.Fprintf(w, "| %s | %s | %s | %s |%s%s %s |%s\n",
			change, dash(e.Priority), e.RankedSeverity(), id, tool, component,
			loc(e.Location.URI, e.Location.StartLine), up)
	}
	if len(shown) < len(entries) {
		_, _ = fmt.Fprintf(w, "\n_…and %s not listed._\n",
			english.Count(len(entries)-len(shown), "changed finding"))
	}
	return nil
}

// --- json ---

type jsonDiff struct {
	Summary jsonSummary    `json:"summary"`
	New     []sarif.Result `json:"new"`
	Fixed   []sarif.Result `json:"fixed"`
	Moved   []jsonMove     `json:"moved"`
	// Reranked is each finding whose band changed and nothing else did, raised ones first.
	Reranked []jsonRerank `json:"reranked"`
	// InMoreFiles are the unchanged and reranked findings the head has in more files than the base
	// did, absent where there are none.
	InMoreFiles []jsonMoreFiles `json:"inMoreFiles,omitempty"`
	// NoBase is present, and true, when there was no base scan to compare against.
	NoBase bool `json:"noBase,omitempty"`
	// HeldToBase is what the base's declaration decided beyond the head's, absent where nothing.
	HeldToBase *jsonHeld `json:"heldToBase,omitempty"`
	// LeftOut are the head's repositories whose uncommitted files the head scan did not read, absent
	// where it left none out.
	LeftOut []sarif.RepositoryRef `json:"leftOut,omitempty"`
	// CouldNotRun are the controls the head scan could not run, and NoBaseFor those the base scan
	// could not run where the head's did, each absent where there were none.
	CouldNotRun []string `json:"couldNotRun,omitempty"`
	NoBaseFor   []string `json:"noBaseFor,omitempty"`
	// UnreadBy are the controls that left files unread in the head scan.
	UnreadBy []string `json:"unreadBy,omitempty"`
	// NotCompared are the base's findings from a control the head scan could not run, which are not
	// fixed, absent where there were none.
	NotCompared []sarif.Result `json:"notCompared,omitempty"`
}

// jsonHeld is Held as the JSON format carries it.
type jsonHeld struct {
	// Unrecorded is true where the base report recorded no declaration, so the head's decided alone.
	Unrecorded bool `json:"unrecorded,omitempty"`
	// Raised are new findings at the band the base's classification gives them, with the band the
	// head's gave them.
	Raised []jsonRerank `json:"raised,omitempty"`
	// Dropped are the controls the base ran and the head does not; component is absent for a
	// project-wide control.
	Dropped []jsonDropped `json:"dropped,omitempty"`
	// Unscanned are the base's findings from a dropped control, which are not fixed.
	Unscanned []sarif.Result `json:"unscanned,omitempty"`
	// SelfAccepted are new findings excused by an exclusion the base did not have, gated as new.
	SelfAccepted []sarif.Result `json:"selfAccepted,omitempty"`
	// Files are the files outside the descriptor the head adds or changes that can set findings
	// aside or change what a scanner finds; repository is absent for a VEX document or a setting's
	// file.
	Files []jsonFile `json:"files,omitempty"`
	// Trusted is true where --trust-descriptor-change was given: the head's declaration decided the
	// gate, and the lists above are what the base's would have decided.
	Trusted bool `json:"trusted,omitempty"`
	// Digest names the head's declaration, the value --trust-descriptor-change takes to trust it.
	Digest string `json:"digest,omitempty"`
	// TrustNamedOther is a --trust-descriptor-change value naming another declaration, so the
	// base's decided.
	TrustNamedOther string `json:"trustNamedOther,omitempty"`
}

// jsonDropped is a dropped control.
type jsonDropped struct {
	Component string `json:"component,omitempty"`
	Control   string `json:"control"`
}

// jsonFile is a file the head adds or changes, with which of the two.
type jsonFile struct {
	Repository string `json:"repository,omitempty"`
	Path       string `json:"path"`
	// Change is "added" or "changed".
	Change string `json:"change"`
	// BaseUnread says why a file the base report's release did not record could not be read at
	// the base's commit, where it could not, so it is held as added: "commitMissing" where the
	// checkout lacks the commit, "commitUnknown" where the base names none it can be read at.
	BaseUnread Unread `json:"baseUnread,omitempty"`
}

// heldJSON is h for the JSON format, nil where the base decided nothing beyond the head.
func heldJSON(h Held) *jsonHeld {
	if !h.Unrecorded && !h.Trusted && h.TrustNamedOther == "" &&
		len(h.Raised)+len(h.Dropped)+len(h.Unscanned)+len(h.SelfAccepted)+len(h.Files) == 0 {
		return nil
	}
	out := &jsonHeld{Unrecorded: h.Unrecorded, Unscanned: h.Unscanned, SelfAccepted: h.SelfAccepted,
		Trusted: h.Trusted, Digest: h.Digest, TrustNamedOther: h.TrustNamedOther}
	for _, f := range h.Files {
		change := "changed"
		if f.Added {
			change = "added"
		}
		out.Files = append(out.Files, jsonFile{Repository: f.Repository, Path: f.Path, Change: change, BaseUnread: f.BaseUnread})
	}
	for _, rr := range h.Raised {
		out.Raised = append(out.Raised, jsonRerank{Finding: rr.Result, FromPriority: rr.From, Direction: "raised"})
	}
	for _, d := range h.Dropped {
		out.Dropped = append(out.Dropped, jsonDropped{Component: d.Component, Control: d.Control})
	}
	return out
}

// jsonMove is a finding as head has it, with the component and band it had in base.
type jsonMove struct {
	Finding       sarif.Result `json:"finding"`
	FromComponent string       `json:"fromComponent"`
	FromPriority  string       `json:"fromPriority,omitempty"`
}

// jsonRerank is a finding as head has it, with the band it had in base.
type jsonRerank struct {
	Finding      sarif.Result `json:"finding"`
	FromPriority string       `json:"fromPriority"`
	// Direction is "raised" where head ranks the finding more urgent than base did, "lowered"
	// otherwise.
	Direction string `json:"direction"`
	// Changed is each input to the band that base and head recorded differently. Absent where
	// neither records a difference: the row says nothing rather than guessing.
	Changed []Cause `json:"changed,omitempty"`
}

// jsonMoreFiles is a finding as head has it, with the files only head has it in and the files base
// had it in.
type jsonMoreFiles struct {
	Finding    sarif.Result `json:"finding"`
	AddedFiles []string     `json:"addedFiles"`
	BaseFiles  []string     `json:"baseFiles"`
}

type jsonSummary struct {
	New      int `json:"new"`
	Fixed    int `json:"fixed"`
	Moved    int `json:"moved"`
	Reranked int `json:"reranked"`
	// Raised and Lowered divide Reranked by direction.
	Raised  int `json:"raised"`
	Lowered int `json:"lowered"`
	// Unchanged leaves the reranked findings out, so no finding is counted twice.
	Unchanged int `json:"unchanged"`

	NewBySeverity   SeverityCounts `json:"newBySeverity"`
	FixedBySeverity SeverityCounts `json:"fixedBySeverity"`
	NewByPriority   PriorityCounts `json:"newByPriority"`
	FixedByPriority PriorityCounts `json:"fixedByPriority"`
}

func renderJSON(w io.Writer, r Result) error {
	doc := jsonDiff{
		Summary: jsonSummary{
			New: len(r.New), Fixed: len(r.Fixed), Moved: len(r.Moved), Unchanged: len(r.Unchanged),
			NewBySeverity: countSeverities(r.New), FixedBySeverity: countSeverities(r.Fixed),
			NewByPriority: countPriorities(r.New), FixedByPriority: countPriorities(r.Fixed),
		},
		New:         r.New,
		Fixed:       r.Fixed,
		Moved:       make([]jsonMove, 0, len(r.Moved)),
		Reranked:    make([]jsonRerank, 0, len(r.Reranked)),
		NoBase:      r.NoBase,
		HeldToBase:  heldJSON(r.Held),
		LeftOut:     r.LeftOut,
		CouldNotRun: r.Unrun,
		UnreadBy:    r.UnreadBy,
		NoBaseFor:   r.NoBaseFor,
		NotCompared: r.NotCompared,
	}
	for _, m := range r.Moved {
		doc.Moved = append(doc.Moved, jsonMove{Finding: m.Result, FromComponent: m.Was.Component, FromPriority: m.Was.Priority})
	}
	doc.Summary.Reranked = len(r.Reranked)
	for _, rr := range r.Reranked {
		direction := "lowered"
		if rr.Raised() {
			direction = "raised"
			doc.Summary.Raised++
		} else {
			doc.Summary.Lowered++
		}
		doc.Reranked = append(doc.Reranked, jsonRerank{Finding: rr.Result, FromPriority: rr.From, Direction: direction, Changed: rr.Causes()})
	}
	for _, m := range r.InMoreFiles {
		doc.InMoreFiles = append(doc.InMoreFiles, jsonMoreFiles{Finding: m.Result, AddedFiles: m.Added, BaseFiles: m.Base})
	}
	if doc.New == nil {
		doc.New = []sarif.Result{}
	}
	if doc.Fixed == nil {
		doc.Fixed = []sarif.Result{}
	}
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(doc)
}

// writeBandRows draws a strip of band chips for every state a finding in head can be in, each only
// where it has something in it.
//
// Fixed findings get no strip, because it would put the good news in the same red as the bad. The
// strips stay apart rather than summed, because each answers a different question: the gate asks
// about new, unaccepted is a decision that ended, accepted is one this change took, reranked is
// inherited work this change ranked differently, unchanged is work this change inherited as it was,
// and still accepted is what somebody decided to live with before it.
// Every finding in head is in exactly one strip, so the strips add up to the head scan.
func writeBandRows(w io.Writer, col tui.Painter, r Result) {
	drawBandRows(w, col, bandRows(r))
}

// drawBandRows draws the strips writeBandRows lists, each only where it has something in it.
func drawBandRows(w io.Writer, col tui.Painter, rows []bandRow) {
	if drawBandLines(w, col, rows) {
		_, _ = fmt.Fprintln(w)
	}
}

// drawBandLines draws drawBandRows' strips without the blank line after them, and reports whether
// it drew any.
func drawBandLines(w io.Writer, col tui.Painter, rows []bandRow) bool {
	width := 0
	for _, row := range rows {
		if row.counts != ([4]int{}) || row.always {
			width = max(width, len(row.label))
		}
	}
	for _, row := range rows {
		if row.counts == ([4]int{}) && !row.always {
			continue
		}
		label := fmt.Sprintf("%-*s", width, row.label)
		chips := col.BandChips(row.counts)
		// Fixed findings are gone from head, so their strip is not filled the way the work still
		// there is: the count is the same, and nothing in it is anybody's to do.
		if row.gone {
			chips = col.Paint(tui.StyleMuted, tui.Plain().BandChips(row.counts))
		}
		_, _ = fmt.Fprintf(w, " %s  %s\n", col.Paint(tui.StyleMuted, label), chips)
	}
	return width > 0
}

// bandRow is one labeled strip of band counts.
type bandRow struct {
	label  string
	counts [4]int
	// always draws the strip at zero, where the zero is the answer the reader came for.
	always bool
	// gone is a strip of findings no longer in head, drawn without the fill.
	gone bool
}

// verdictBandRows is bandRows with the fixed findings after the changes that are still in head, and
// the new and fixed strips drawn even at zero: under --view verdict the strips are the whole report,
// and "0 new" is what a reader of a change's log looks for first.
func verdictBandRows(r Result) []bandRow {
	rows := bandRows(r)
	out := make([]bandRow, 0, len(rows)+1)
	for _, row := range rows {
		if row.label == string(ChangeNew) {
			row.always = true
		}
		out = append(out, row)
		if row.label == string(ChangeAccepted) {
			out = append(out, bandRow{label: string(ChangeFixed), counts: bands(r.Fixed), always: true, gone: true})
		}
	}
	return out
}

// bandRows is every state of a finding in head, in the order both reports draw them: the changes
// in the headline's order, then the two that did not change.
func bandRows(r Result) []bandRow {
	open, held := splitUnchanged(r.Unchanged)
	return []bandRow{
		{label: string(ChangeNew), counts: bands(r.New)},
		{label: string(ChangeUnaccepted), counts: bands(r.Unaccepted)},
		{label: string(ChangeAccepted), counts: bands(r.Accepted)},
		{label: "moved", counts: bands(movedResults(r.Moved))},
		{label: "reranked", counts: bands(rerankedResults(r.Reranked))},
		{label: "unchanged", counts: bands(open)},
		{label: "still accepted", counts: bands(held)},
	}
}

// bands counts findings by band.
func bands(fs []sarif.Result) [4]int {
	var out [4]int
	for _, f := range fs {
		switch prioritization.Priority(f.Priority) {
		case prioritization.P1:
			out[0]++
		case prioritization.P2:
			out[1]++
		case prioritization.P3:
			out[2]++
		case prioritization.P4:
			out[3]++
		}
	}
	return out
}

// findingTitle is what the finding says, with the package prefix the Upgrade column already shows
// removed, so a row does not quote a third of its own explanation back at the reader.
//
// Stripped from the message rather than rebuilt from the row: a fixed row draws no target, and a
// prefix assembled from what is drawn missed the one the scanner actually wrote, leaving the
// sentence repeating a version the column beside it had just stated.
func findingTitle(e Entry) string {
	msg := strings.Join(strings.Fields(strings.ReplaceAll(e.Message, "\n", " ")), " ")
	if e.Package == nil || e.Package.Name == "" {
		return elide(msg, messageWidth)
	}
	// Only where the message opens with this package, so a sentence that happens to contain a colon
	// keeps all of itself.
	if head, rest, found := strings.Cut(msg, ": "); found && strings.HasPrefix(head, e.Package.Name) {
		msg = rest
	}
	return elide(msg, messageWidth)
}

// messageWidth is how much of a finding's own sentence a row carries, the same as the scan report
// so one finding reads the same length in both.
const messageWidth = 96

func elide(s string, width int) string {
	if len(s) <= width {
		return s
	}
	return strings.TrimRight(s[:width-1], " ") + "…"
}
