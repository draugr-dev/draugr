package tui

import (
	"slices"
	"strings"
	"testing"
	"unicode/utf8"
)

// Wrap breaks between words, and never between a key and its value, a count and its noun, or a word
// and the separator after it, which a reader takes as one.
func TestWrapKeepsWhatReadsAsOneTogether(t *testing.T) {
	for _, tc := range []struct {
		text  string
		width int
		want  []string
	}{
		{"advisory id and no CVE. config.exploitability.advisories: [pypi] looks up their CVEs.", 57,
			[]string{"advisory id and no CVE.", "config.exploitability.advisories: [pypi] looks up their", "CVEs."}},
		{"the scan is also incomplete: 2 caveats fail it", 22,
			[]string{"the scan is also", "incomplete: 2 caveats", "fail it"}},
		{"govulncheck · 2 reachable, 3 unreachable", 13,
			[]string{"govulncheck ·", "2 reachable,", "3 unreachable"}},
		// A word wider than the line has a line to itself, whole.
		{"sha256: 989dfee1ddac26aab9d76c86197c84eb29af9d5a375cd4fa923873fcf61bc6a2 · component: api", 30,
			[]string{"sha256: 989dfee1ddac26aab9d76c86197c84eb29af9d5a375cd4fa923873fcf61bc6a2 ·", "component: api"}},
		{"  runs   of   space  ", 40, []string{"runs of space"}},
		{"", 40, nil},
	} {
		if got := Wrap(tc.text, tc.width); !slices.Equal(got, tc.want) {
			t.Errorf("Wrap(%q, %d) =\n  %q\nwant\n  %q", tc.text, tc.width, got, tc.want)
		}
	}
}

// Width counts what a terminal shows: runes, and nothing for the color and hyperlink sequences a
// painted string carries.
func TestWidthCountsWhatTheTerminalShows(t *testing.T) {
	p := Colored()
	for _, tc := range []struct {
		s    string
		want int
	}{
		{"plain", 5},
		{"a → b", 5},
		{p.Paint(StyleFail, "FAIL") + "  " + p.Link("https://example.com", "CVE-1"), 11},
		{p.Chip(StyleFail, "3 P1"), 6},
	} {
		if got := Width(tc.s); got != tc.want {
			t.Errorf("Width(%q) = %d, want %d", tc.s, got, tc.want)
		}
	}
}

// Under MoveLast, a terminal too narrow for the last column beside the rows that stay puts every
// description under its command, wrapped and whole, where dropping the column would leave each
// command without what it does.
func TestMoveLastPutsEveryDescriptionUnderItsRowOnANarrowTerminal(t *testing.T) {
	build := func(width int) string {
		var b strings.Builder
		NewTable(Colored()).Indent("  ").Fit(width).MoveLast().
			Row(Styled(StyleMuted, "--top 0"), Styled(StyleMuted, "every action, not the first ten in each list")).
			Row(Styled(StyleMuted, "config.exclude"), Styled(StyleMuted, "set aside; findings stay, suppressed")).
			Row(Styled(StyleMuted, "    paths: [<file without :line>]"), Styled(StyleMuted, "")).
			Row(Styled(StyleMuted, "draugr explain <rule>"), Styled(StyleMuted, "what a rule means and how to fix it, from .draugr/out")).
			Render(&b)
		return b.String()
	}
	for _, width := range []int{50, 40} {
		got := build(width)
		plain := escapes(got)
		for _, line := range strings.Split(strings.TrimRight(plain, "\n"), "\n") {
			if n := utf8.RuneCountInString(line); n > width {
				t.Errorf("at %d, a line is %d cells: %q", width, n, line)
			}
			if strings.HasSuffix(line, " ") {
				t.Errorf("at %d, a line ends in white space: %q", width, line)
			}
		}
		for _, want := range []string{
			"  --top 0\n    every action, not the first ten in",
			"  config.exclude\n    set aside; findings stay, suppressed\n",
		} {
			if !strings.Contains(plain, want) {
				t.Errorf("at %d, want %q:\n%s", width, want, plain)
			}
		}
		if words := strings.Join(strings.Fields(plain), " "); !strings.Contains(words, "draugr explain <rule> what a rule means and how to fix it, from .draugr/out") ||
			strings.Contains(plain, "…") {
			t.Errorf("at %d, a description is cut:\n%s", width, plain)
		}
	}
}

// Under WrapLast, a last cell wider than its column wraps under the column, beside its row, and the
// rows that fit are written as they always were.
func TestWrapLastWrapsALongCellUnderItsColumn(t *testing.T) {
	var b strings.Builder
	NewTable(Plain()).Indent("  ").Fit(50).WrapLast().
		Row(PlainCell("KEV"), PlainCell("nothing listed")).
		Row(PlainCell("reachability"), PlainCell("govulncheck · 2 reachable, 3 unreachable")).
		Render(&b)
	want := "  KEV           nothing listed\n" +
		"  reachability  govulncheck · 2 reachable,\n" +
		"                3 unreachable\n"
	if got := b.String(); got != want {
		t.Errorf("got\n%s\nwant\n%s", got, want)
	}
	// A column narrower than minLastColumn moves each cell under its row instead.
	b.Reset()
	NewTable(Plain()).Indent("  ").Fit(30).WrapLast().
		Row(PlainCell("reachability"), PlainCell("govulncheck · 2 reachable, 3 unreachable")).
		Render(&b)
	if want := "  reachability\n    govulncheck · 2 reachable,\n    3 unreachable\n"; b.String() != want {
		t.Errorf("got\n%s\nwant\n%s", b.String(), want)
	}
}

// escapes is s with the sequences a colored painter writes taken out.
func escapes(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); {
		if s[i] == 0x1b {
			i = escapeEnd(s, i)
			continue
		}
		b.WriteByte(s[i])
		i++
	}
	return b.String()
}
