package report

import (
	"fmt"
	"io"
	"strings"
	"unicode/utf8"

	"github.com/draugr-dev/draugr/internal/english"
	"github.com/draugr-dev/draugr/pkg/skald"
	"github.com/draugr-dev/draugr/pkg/tui"
)

// The organization's policy, as doctor and a scan show it.
//
// Every word of a verdict comes from the server: each item is joined as `<field>: <found> ·
// <constraint>: <expected>` and each setting's terms as the server's own phrases. Nothing here knows
// what a rule means, so a rule the organization adds reads the same here as on the server's pages.

// policyHeading is the block's first line: what it was judged against, or why it was not.
func policyHeading(col tui.Painter, p *skald.PolicyCheck, project string) string {
	if !p.Checked {
		return heading(col, "Policy") + "  " + col.Paint(cFail, "not checked") + col.Paint(cDim, " · "+p.Reason)
	}
	var parts []string
	if project != "" {
		parts = append(parts, project)
	}
	parts = append(parts, fmt.Sprintf("version %d", p.Version))
	line := heading(col, "Policy") + "  " + strings.Join(parts, col.Paint(cDim, " · "))
	if p.Server != "" {
		line += col.Paint(cDim, " · "+p.Server)
	}
	return line
}

// termPaint lights a term that acts on this run and leaves one that only observes dim.
func termPaint(col tui.Painter, v skald.PolicyVerdict, text string) string {
	if v.Violates() && v.Acts != "" && v.Acts != skald.PolicyNone {
		return col.Paint(cFail, text)
	}
	return col.Paint(cDim, text)
}

// policyRow is one line a block prints: the rule, once per verdict, and one item.
type policyRow struct {
	rule, item string
	// readAt is the line under the row, where the item is about a request.
	readAt  string
	verdict skald.PolicyVerdict
	first   bool
}

// writePolicyRows draws the broken items of a scan's POLICY block, or of the refusal in its place.
func writePolicyRows(w io.Writer, col tui.Painter, rows []policyRow) {
	ruleW, itemW := 0, 0
	for _, r := range rows {
		ruleW = max(ruleW, runeWidth(r.rule))
		itemW = max(itemW, runeWidth(r.item))
	}
	for _, r := range rows {
		rule := ""
		if r.first {
			rule = r.rule
		}
		_, _ = fmt.Fprintf(w, "  %s  %s  %s%s\n", pad(rule, ruleW), pad(r.item, itemW),
			col.Paint(cDim, r.verdict.Profile+" · "), termPaint(col, r.verdict, r.verdict.Term()))
		if r.readAt != "" {
			_, _ = fmt.Fprintf(w, "  %s  %s\n", pad("", ruleW), col.Paint(cDim, r.readAt))
		}
	}
}

func runeWidth(s string) int { return utf8.RuneCountInString(s) }

func pad(s string, width int) string {
	if n := runeWidth(s); n < width {
		return s + strings.Repeat(" ", width-n)
	}
	return s
}

// writePolicy is a scan's POLICY block: each verdict the run breaks, or a line saying none is
// broken or that the policy could not be checked. Nil where the descriptor publishes to no server
// that judges one.
//
// Where the run was published, the servers' verdict on it covers the descriptor's settings as well
// as the findings', so its verdicts replace the pre-flight's. A verdict the wait ended before, or a
// server that could not say, is named on the heading, because neither is a pass.
func writePolicy(w io.Writer, col tui.Painter, p *skald.PolicyCheck) {
	writePolicyBlock(w, col, p, true)
}

// writePolicyBlock is writePolicy, with the broken items listed under the heading where items is
// true and counted on it where it is false. An item quotes the setting it is about, and the
// verdict view names no setting a finding could be recognized by, such as an exclusion's rule.
func writePolicyBlock(w io.Writer, col tui.Painter, p *skald.PolicyCheck, items bool) {
	if p == nil {
		return
	}
	_, _ = fmt.Fprintln(w)
	run := p.Run
	head, shown := p, p
	if run != nil && run.Checked {
		head = run
	}
	if run != nil && (run.Checked || len(run.Verdicts) > 0) {
		shown = run
	}
	var rows []policyRow
	checked, broken := 0, 0
	for _, v := range shown.Verdicts {
		if v.Evaluated() {
			checked++
		}
		if !v.Violates() {
			continue
		}
		broken++
		for i, item := range v.Breaking() {
			rows = append(rows, policyRow{rule: v.Rule, item: item.String(), readAt: item.ReadAt(), verdict: v, first: i == 0})
		}
	}
	line := policyHeading(col, head, "")
	switch {
	case run != nil && !run.Checked:
		line += col.Paint(cDim, " · ") + col.Paint(cFail, "run not checked") + col.Paint(cDim, " · "+run.Reason)
	case run != nil && run.Pending:
		line += col.Paint(cDim, " · ") + col.Paint(cFail, "not decided within --policy-wait")
	case shown.Checked && len(rows) == 0:
		line += col.Paint(cDim, fmt.Sprintf(" · %s checked, none broken", english.Count(checked, "rule")))
	case !items:
		line += col.Paint(cDim, " · ") + col.Paint(cFail, english.Count(broken, "rule")+" broken")
	}
	_, _ = fmt.Fprintln(w, line)
	if items {
		writePolicyRows(w, col, rows)
	}
}

// WritePolicyTable is doctor's POLICY section: every rule that reaches the project, passing and
// broken, with what its setting does to a run that breaks it.
func WritePolicyTable(w io.Writer, col tui.Painter, p *skald.PolicyCheck, project string) {
	WritePolicyTableWith(w, col, p, project, nil)
}

// WritePolicyTableWith is WritePolicyTable with lines printed as given under the heading, such as
// whose login the server was asked with.
func WritePolicyTableWith(w io.Writer, col tui.Painter, p *skald.PolicyCheck, project string, under []string) {
	_, _ = fmt.Fprintln(w, policyHeading(col, p, project))
	for _, line := range under {
		_, _ = fmt.Fprintln(w, line)
	}
	if !p.Checked || len(p.Verdicts) == 0 {
		return
	}
	type row struct {
		rule, profile, mark, result, term, readAt string
		verdict                                   skald.PolicyVerdict
		cont                                      bool
	}
	var rows []row
	for _, v := range p.Verdicts {
		switch {
		case v.Evaluated() && len(v.Items) > 0:
			items := v.Items
			if v.Violates() {
				items = v.Breaking()
			}
			mark := "✓"
			if v.Violates() {
				mark = "✗"
			}
			for i, item := range items {
				r := row{mark: mark, result: item.String(), readAt: item.ReadAt(), verdict: v, cont: i > 0}
				if i == 0 {
					r.rule, r.profile, r.term = v.Rule, v.Profile, v.Term()
				}
				rows = append(rows, r)
			}
		default:
			// Not judged, or asking nothing of this project. The server says why in its detail.
			why := v.Detail
			if why == "" {
				why = strings.ReplaceAll(v.State, "_", " ")
			}
			rows = append(rows, row{rule: v.Rule, profile: v.Profile, mark: "–", result: why, term: v.Term(), verdict: v})
		}
	}
	ruleW, profW, resW := runeWidth("Rule"), runeWidth("Profile"), runeWidth("Result")
	for _, r := range rows {
		ruleW = max(ruleW, runeWidth(r.rule))
		profW = max(profW, runeWidth(r.profile))
		resW = max(resW, runeWidth(r.mark)+1+runeWidth(r.result))
	}
	_, _ = fmt.Fprintln(w, col.Paint(cDim, pad("Rule", ruleW)+"  "+pad("Profile", profW)+"  "+pad("Result", resW)+"  If broken"))
	for _, r := range rows {
		result := pad(r.mark+" "+r.result, resW)
		switch {
		case r.verdict.Violates():
			result = col.Paint(cFail, result)
		case r.verdict.Evaluated():
			result = col.Paint(tui.StyleFixed, result)
		default:
			result = col.Paint(cDim, result)
		}
		_, _ = fmt.Fprintf(w, "%s  %s  %s  %s\n", pad(r.rule, ruleW), pad(r.profile, profW), result,
			termPaint(col, r.verdict, r.term))
		if r.readAt != "" {
			_, _ = fmt.Fprintf(w, "%s  %s  %s\n", pad("", ruleW), pad("", profW), col.Paint(cDim, r.readAt))
		}
	}
}

// WritePolicyRefused is what a scan prints when the policy refuses it before any scanner starts.
func WritePolicyRefused(w io.Writer, col tui.Painter, project, release string, p *skald.PolicyCheck) {
	title := "DRAUGR   " + col.Paint(cFail, "REFUSED") + "   " + project
	if release != "" {
		title += " " + release
	}
	_, _ = fmt.Fprintln(w, title)
	_, _ = fmt.Fprintln(w)
	_, _ = fmt.Fprintln(w, policyHeading(col, p, ""))
	var rows []policyRow
	for _, v := range p.Verdicts {
		if v.Acts != skald.PolicyRefuse {
			continue
		}
		for i, item := range v.Breaking() {
			rows = append(rows, policyRow{rule: v.Rule, item: item.String(), readAt: item.ReadAt(), verdict: v, first: i == 0})
		}
	}
	writePolicyRows(w, col, rows)
	_, _ = fmt.Fprintln(w)
	_, _ = fmt.Fprintln(w, "No scanner ran.")
}
