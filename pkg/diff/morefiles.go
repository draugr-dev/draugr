package diff

import (
	"fmt"
	"io"
	"slices"
	"strings"

	"github.com/draugr-dev/draugr/internal/english"
	fixlist "github.com/draugr-dev/draugr/pkg/report"
	"github.com/draugr-dev/draugr/pkg/sarif"
	"github.com/draugr-dev/draugr/pkg/tui"
)

// InMoreFiles is a flaw the base already counted that the head has in a file where the base did not
// have it: the head's counted copy, with the files on each side.
//
// The finding is also in Unchanged or Reranked, because one flaw in a package is one finding however
// many files hold the package, and the gate on new findings does not read this. It is listed so a
// reviewer sees that the change put a known flaw somewhere else.
type InMoreFiles struct {
	sarif.Result
	// Added are the files only the head has the flaw in, and Base every file the base had it in,
	// each in name order.
	Added, Base []string
}

// inMoreFiles finds the flaws among known, the head findings the base already counted, that the head
// has in more files than the base did, most urgent first.
//
// More files, not only other ones: a lockfile that was renamed holds the flaw under a path the base
// did not have, and nothing was added. A file where the base had the flaw set aside is not an added
// one either, since the base knew of it there.
func inMoreFiles(base, head, known []sarif.Result) []InMoreFiles {
	isKnown := make(map[string]bool, len(known))
	for _, f := range known {
		isKnown[placeKey(f)] = true
	}
	inBase, inHead := byRule(base), byRule(head)
	flaws, _ := flawsOf(head)
	var out []InMoreFiles
	for _, copies := range flaws {
		counted := head[copies[0]]
		if len(copies) < 2 || counted.Suppressed() || !isKnown[placeKey(counted)] {
			continue
		}
		before, after := map[string]bool{}, map[string]bool{}
		for _, c := range oneOfEachName(head, copies) {
			collectFiles(before, base, inBase, head[c])
			collectFiles(after, head, inHead, head[c])
		}
		added := map[string]bool{}
		for _, c := range copies {
			if f := head[c].Location.URI; f != "" && !before[f] {
				added[f] = true
			}
		}
		gone := 0
		for f := range before {
			if !after[f] {
				gone++
			}
		}
		if len(before) == 0 || len(added) <= gone {
			continue
		}
		out = append(out, InMoreFiles{Result: counted, Added: sortedNames(added), Base: sortedNames(before)})
	}
	slices.SortStableFunc(out, func(a, b InMoreFiles) int {
		switch {
		case moreUrgent(a.Result, b.Result):
			return -1
		case moreUrgent(b.Result, a.Result):
			return 1
		}
		return 0
	})
	return out
}

// oneOfEachName is the first of copies to go by each name. Copies with one name find the same files, so
// looking up every copy would take the square of the number of files for the same answer.
func oneOfEachName(rs []sarif.Result, copies []int) []int {
	seen := map[string]bool{}
	var out []int
	for _, c := range copies {
		if k := flawName(rs[c]); !seen[k] {
			seen[k] = true
			out = append(out, c)
		}
	}
	return out
}

// flawName is what collectFiles reads of a finding: two findings with one name find the same files.
func flawName(r sarif.Result) string {
	pkg := "-"
	if r.Package != nil {
		pkg = "+" + r.Package.Name
	}
	return strings.Join([]string{r.Reporter(), r.RuleID, r.Component, r.Image, sarif.RepositoryIdentity(r.Repository), pkg}, "\x00")
}

// collectFiles adds to files each file where rs, indexed by rule, has the flaw under res's name.
func collectFiles(files map[string]bool, rs []sarif.Result, inRule map[string][]int, res sarif.Result) {
	for _, i := range inRule[res.RuleID] {
		if r := rs[i]; r.Location.URI != "" && r.Reporter() == res.Reporter() && sameFlawIn(r, res) {
			files[r.Location.URI] = true
		}
	}
}

func sortedNames(set map[string]bool) []string {
	out := make([]string, 0, len(set))
	for name := range set {
		out = append(out, name)
	}
	slices.Sort(out)
	return out
}

// moreFilesNote says why the findings under the heading are not new.
const moreFilesNote = "The base already has each of these in another file, so none is new"

// capMoreFiles applies --top to the rows, and says what the heading should read: a count of findings,
// since a bare number after the title reads as a count of files.
func capMoreFiles(ms []InMoreFiles, top int) (shown []InMoreFiles, heading string) {
	if top > 0 && len(ms) > top {
		return ms[:top], fmt.Sprintf("top %d of %s, by priority", top, english.Count(len(ms), "finding"))
	}
	return ms, english.Count(len(ms), "finding") + ", by priority"
}

// asEntries is the rows as the changed findings' tables take them, for the rules on which columns
// a table needs.
func asEntries(ms []InMoreFiles) []Entry {
	out := make([]Entry, len(ms))
	for i, m := range ms {
		out[i] = Entry{Result: m.Result}
	}
	return out
}

// packageName is the package a finding is about with its version, without the release that fixes it:
// the finding is the base's as much as the head's, and its fix is in the scan's own report.
func packageName(res sarif.Result) string {
	label, _ := upgrade(Entry{Result: res})
	return strings.TrimSuffix(label, " →")
}

// writeMoreFiles draws the flaws the base already had that the head has in more files, a row each.
// first is where nothing is listed above it, which then opens without a blank line.
func writeMoreFiles(w io.Writer, col tui.Painter, r Result, opts Options, first bool) {
	if len(r.InMoreFiles) == 0 {
		return
	}
	shown, heading := capMoreFiles(r.InMoreFiles, opts.Top)
	if !first {
		_, _ = fmt.Fprintln(w)
	}
	_, _ = fmt.Fprintf(w, "%s  %s\n", col.Paint(tui.StyleMuted, "IN MORE FILES"), col.Paint(tui.StyleMuted, heading))
	_, _ = fmt.Fprintf(w, "  %s\n\n", col.Paint(tui.StyleMuted, moreFilesNote+"."))
	withComponent := manyComponents(asEntries(shown))
	cols := []string{"Priority", "Severity", "Rule", "Package"}
	if withComponent {
		cols = append(cols, "Component")
	}
	t := tui.NewTable(col, append(cols, "Added in")...).Indent("  ").StyledNotes().Fit(tui.Columns(w)).Lift(2)
	for _, m := range shown {
		cells := []tui.Cell{
			tui.Styled(tui.PriorityStyle(m.Priority), dash(m.Priority)),
			tui.PlainCell(string(m.RankedSeverity())),
			{Text: m.RuleID, URL: r.HelpURI(m.RuleID)},
			tui.PlainCell(dash(packageName(m.Result))),
		}
		if withComponent {
			cells = append(cells, tui.PlainCell(dash(m.Component)))
		}
		cells = append(cells, tui.PlainCell(fixlist.FileList(m.Added)))
		if opts.View == ViewCompact {
			t.Row(cells...)
			continue
		}
		t.RowWithNotes([]string{"already in " + fixlist.FileList(m.Base)}, cells...)
	}
	t.Render(w)
	if len(shown) < len(r.InMoreFiles) {
		_, _ = fmt.Fprintf(w, "\n%s\n", col.Paint(tui.StyleMuted,
			fmt.Sprintf("… and %d not listed.", len(r.InMoreFiles)-len(shown))))
	}
}

// writeMarkdownMoreFiles is writeMoreFiles for the pull-request comment.
func writeMarkdownMoreFiles(w io.Writer, r Result, opts Options) {
	if len(r.InMoreFiles) == 0 {
		return
	}
	shown, heading := capMoreFiles(r.InMoreFiles, opts.Top)
	_, _ = fmt.Fprintf(w, "\n### In more files · %s\n\n%s.\n\n", heading, moreFilesNote)
	withComponent := manyComponents(asEntries(shown))
	cols := []string{"Priority", "Severity", "Rule", "Package"}
	if withComponent {
		cols = append(cols, "Component")
	}
	cols = append(cols, "Added in", "Already in")
	_, _ = fmt.Fprintln(w, "| "+strings.Join(cols, " | ")+" |")
	_, _ = fmt.Fprintln(w, strings.Repeat("|---", len(cols))+"|")
	for _, m := range shown {
		id := "`" + m.RuleID + "`"
		if u := r.HelpURI(m.RuleID); u != "" {
			id = "[" + id + "](" + u + ")"
		}
		component := ""
		if withComponent {
			component = " " + dash(m.Component) + " |"
		}
		_, _ = fmt.Fprintf(w, "| %s | %s | %s | %s |%s %s | %s |\n", dash(m.Priority), m.RankedSeverity(), id,
			cell(dash(packageName(m.Result))), component, cell(fixlist.FileList(m.Added)), cell(fixlist.FileList(m.Base)))
	}
	if len(shown) < len(r.InMoreFiles) {
		_, _ = fmt.Fprintf(w, "\n_…and %d not listed._\n", len(r.InMoreFiles)-len(shown))
	}
}
