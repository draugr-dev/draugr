package cli

import (
	"fmt"
	"io"
	"slices"
	"strings"

	"github.com/draugr-dev/draugr/internal/detect/chosen"
	"github.com/draugr-dev/draugr/internal/inventory"
	"github.com/draugr-dev/draugr/internal/scaffold"
	"github.com/draugr-dev/draugr/pkg/tui"
)

// whereCell is a FOUND row's files as a table cell, which a table bounded to a terminal cuts to
// fewer paths.
func whereCell(r chosen.Row) tui.Cell {
	return tui.Cell{Text: r.Where(), Shorten: func(n int) string { return scaffold.PathListWithin(r.Paths, n) }}
}

// initSays is what init's FOUND block says the scaffold does with the files. named says the
// scaffold writes an image entry live where the tree names the image, as --per-deployable does.
func initSays(r chosen.Row, named bool) string {
	if r.Ignored {
		return "ignore lines, commented"
	}
	if named && r.Commented == "images" {
		return dotJoin(r.On, r.Commented, ", written where the tree names them")
	}
	return dotJoin(r.On, r.Commented, ", commented")
}

// scanSays is what a scan's FOUND section says the run did with them. A scanner in turnedOff is
// written `<name> off`, as the control the scaffold leaves commented out is, so the row never names
// a scanner as on that the run did not run.
//
// On a run with no descriptor, SARIF files say their findings were not read rather than `imports
// off`, which names a block of a file that reader does not have; TRY offers `draugr init`, which
// writes it.
func scanSays(r chosen.Row, turnedOff []string, noDescriptor bool) string {
	if r.Ignored {
		return "scanned · listed last"
	}
	on := make([]string, len(r.On))
	for i, name := range r.On {
		on[i] = name
		if slices.Contains(turnedOff, name) {
			on[i] = name + " off"
		}
	}
	if noDescriptor && r.Off == chosen.OffImports {
		return dotJoin(on, "findings not read", "")
	}
	return dotJoin(on, r.Off, " off")
}

// dotJoin joins what was turned on, and then the block left off with its suffix, where there is
// one.
func dotJoin(on []string, left, suffix string) string {
	parts := slices.Clone(on)
	if left != "" {
		parts = append(parts, left+suffix)
	}
	return strings.Join(parts, " · ")
}

// unreadNote says what the Unread section lists, in the words a scan's own section uses.
const initUnreadNote = "dependency files no scanner can take packages from · their packages will not be checked"

// writeInitSummary prints what init wrote and what needs a person.
func writeInitSummary(w io.Writer, col tui.Painter, t inventory.Tree, opts initOptions, at place, deployed deployedSummary) {
	out := opts.output
	_, _ = fmt.Fprintf(w, "%s wrote %s\n", col.Paint(tui.StylePass, "✓"), out)
	if opts.perDirectory && len(t.Parts) == 0 {
		_, _ = fmt.Fprintf(w, "  --per-directory: no directory below the root holds its own dependency file · wrote one component\n")
	}
	if opts.perDeployable && deployed.count == 0 {
		_, _ = fmt.Fprintf(w, "  --per-deployable: no Dockerfile, Compose service with build: or Kubernetes workload found · wrote one component\n")
	}
	for _, note := range deployed.notes {
		_, _ = fmt.Fprintf(w, "  --per-deployable: %s\n", note)
	}
	_, _ = fmt.Fprintln(w)

	if rows := chosen.Rows(t); len(rows) > 0 {
		_, _ = fmt.Fprintln(w, col.Paint(tui.StyleMuted, "FOUND"))
		tbl := tui.NewTable(col).Indent("  ").Fit(tui.Columns(w))
		for _, r := range rows {
			tbl.Row(tui.PlainCell(r.Kind), whereCell(r), tui.Styled(tui.StyleMuted, initSays(r, deployed.count > 0)))
		}
		tbl.Render(w)
		_, _ = fmt.Fprintln(w)
	}
	if len(t.Unresolved) > 0 {
		_, _ = fmt.Fprintln(w, col.Paint(tui.StyleMuted, "UNREAD")+"  "+col.Paint(tui.StyleMuted, initUnreadNote))
		width := 0
		for _, u := range t.Unresolved {
			width = max(width, len(u.Path))
		}
		for _, u := range t.Unresolved {
			_, _ = fmt.Fprintf(w, "  %-*s  %s\n", width, u.Path, col.Paint(tui.StyleMuted, string(u.Reason)))
		}
		_, _ = fmt.Fprintln(w)
	}
	_, _ = fmt.Fprintln(w, "Next:")
	if at.cd != "" {
		_, _ = fmt.Fprintf(w, "  cd %s\n", at.cd)
	}
	_, _ = fmt.Fprintf(w, "  draugr doctor %s   # check the scanners it needs\n  draugr scan %s\n", at.path, at.path)
}
