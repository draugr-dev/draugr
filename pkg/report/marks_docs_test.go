package report

import (
	"os"
	"strconv"
	"strings"
	"testing"

	"github.com/draugr-dev/draugr/pkg/sarif"
)

// The docs restate, by hand, the marks a row can carry and the HTML report's Movement values, in the
// tables a reader looks them up in. A new mark compiles, passes its own tests and shows in the
// output while those tables say nothing about it, and a mark taken out of the code leaves a row
// describing something no report prints. So each table is held to the code's own lists:
// consoleMarks, which marks builds every mark from, and movementMenu, which the Movement menu offers.

// docTable is one table in the docs: the file, and the line its section starts with, which the table
// is the first one after.
type docTable struct {
	file, section string
}

var (
	markTables = []docTable{
		{"../../docs/concepts/prioritization.md", "## Signals"},
		{"../../docs/concepts/reducing-the-noise.md", "## Marks"},
	}
	movementTable = docTable{"../../docs/guides/reports-and-publishers.md", "**Movement narrows by a finding's"}
)

// firstColumn is the first cell of each row of the table, header and separator left out, with the
// backticks a cell sets its value in taken off.
func (d docTable) firstColumn(t *testing.T) []string {
	t.Helper()
	body, err := os.ReadFile(d.file)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(string(body), "\n")
	at := -1
	for i, line := range lines {
		if strings.HasPrefix(line, d.section) {
			at = i
			break
		}
	}
	if at < 0 {
		t.Fatalf("%s has no line starting %q", d.file, d.section)
	}
	var rows []string
	for _, line := range lines[at+1:] {
		if !strings.HasPrefix(line, "|") {
			if rows != nil {
				break
			}
			continue
		}
		cells := strings.Split(line, "|")
		rows = append(rows, strings.Trim(strings.TrimSpace(cells[1]), "`"))
	}
	if len(rows) < 3 {
		t.Fatalf("%s has no table after %q", d.file, d.section)
	}
	return rows[2:]
}

// namesMark reports whether a table's row names the mark. A row names a mark as the console prints
// it, glyph then label, "↓ not shipped". An EPSS mark prints its score after the label, so a row
// that gives an example score, "↑ EPSS 0.62", names the mark whose label is the text before the
// number: the mark's text, a space, and a number and nothing else.
func namesMark(row string, m movement) bool {
	text := m.text()
	if row == text {
		return true
	}
	rest, ok := strings.CutPrefix(row, text+" ")
	if !ok {
		return false
	}
	_, err := strconv.ParseFloat(rest, 64)
	return err == nil
}

// Each table of marks has a row for every mark the report can show, and no row for one it cannot.
func TestTheDocsTablesOfMarksListEveryMark(t *testing.T) {
	for _, table := range markTables {
		rows := table.firstColumn(t)
		for _, m := range consoleMarks {
			found := false
			for _, row := range rows {
				found = found || namesMark(row, m)
			}
			if !found {
				t.Errorf("%s has no row for the mark %q", table.file, m.text())
			}
		}
		for _, row := range rows {
			found := false
			for _, m := range consoleMarks {
				found = found || namesMark(row, m)
			}
			if !found {
				t.Errorf("%s has a row for %q, which is no mark the report prints", table.file, row)
			}
		}
	}
}

// The table of Movement values has a row for every value the HTML report's menu offers, under the
// label it is offered under, and no row for one it does not.
func TestTheDocsTableOfMovementValuesListsEveryValue(t *testing.T) {
	rows := movementTable.firstColumn(t)
	for _, m := range movementMenu {
		found := false
		for _, row := range rows {
			found = found || row == m.label
		}
		if !found {
			t.Errorf("%s has no row for the Movement value %q", movementTable.file, m.label)
		}
	}
	for _, row := range rows {
		found := false
		for _, m := range movementMenu {
			found = found || row == m.label
		}
		if !found {
			t.Errorf("%s has a row for %q, which is no value the Movement menu offers", movementTable.file, row)
		}
	}
}

// An escalation's mark is its signal's entry in consoleMarks, so the tables held to that list are
// held to what a row prints. EPSS carries the score its detail records, every other signal its label
// alone, and a signal with no entry of its own is named on the row rather than left blank.
func TestAnEscalationsMarkIsItsSignalsEntry(t *testing.T) {
	for _, c := range []struct {
		e    sarif.Escalation
		want string
	}{
		{sarif.Escalation{Signal: "kev", Detail: "on KEV"}, "↑ KEV"},
		{sarif.Escalation{Signal: "epss", Detail: "EPSS 0.62"}, "↑ EPSS 0.62"},
		{sarif.Escalation{Signal: "epss"}, "↑ EPSS"},
		{sarif.Escalation{Signal: "deprecated", Detail: "deprecated in favor of another package"}, "↑ deprecated"},
		{sarif.Escalation{Signal: "unlisted"}, "↑ unlisted"},
	} {
		m := escalationMark(&c.e)
		if got := m.text(); got != c.want {
			t.Errorf("%s escalation with detail %q prints %q, want %q", c.e.Signal, c.e.Detail, got, c.want)
		}
		if m.key != moveEscalation {
			t.Errorf("%s escalation files under %q, want %q", c.e.Signal, m.key, moveEscalation)
		}
	}
}
