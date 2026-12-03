package report

import (
	"bytes"
	"regexp"
	"strings"
	"testing"

	"github.com/draugr-dev/draugr/pkg/tui"
)

// passStyle matches a row's verdict where it is pass, and the escape sequence it is drawn in.
var passStyle = regexp.MustCompile(`\x1b\[([0-9;]+)mpass\b`)

// A passing control and a passing component draw pass in one style, in every palette, so a reader
// does not take them for two states. It is the muted style, so a passing row stays quiet beside the
// rows that fail.
func TestAPassingControlAndComponentDrawPassAlike(t *testing.T) {
	t.Setenv("COLUMNS", "")
	for _, pal := range tui.Palettes() {
		paint := tui.FullColorPainter().In(pal)
		var b bytes.Buffer
		if err := (consoleReporter{paint: &paint}).Render(&b, goldenGroupedData()); err != nil {
			t.Fatal(err)
		}
		out := b.String()
		// The headings are painted, so each block runs from its word to the blank line after it.
		block := func(heading string) string {
			i := strings.Index(out, heading+"\x1b[0m\n")
			if i < 0 {
				return ""
			}
			b, _, _ := strings.Cut(out[i:], "\n\n")
			return b
		}
		controls, components := block("CONTROLS"), block("COMPONENTS")
		inControls, inComponents := passStyle.FindStringSubmatch(controls), passStyle.FindStringSubmatch(components)
		if inControls == nil || inComponents == nil {
			t.Fatalf("%s: no passing control or component to compare:\n%s", pal, out)
		}
		muted := passStyle.FindStringSubmatch(paint.Paint(cDim, "pass"))
		if inControls[1] != inComponents[1] || inComponents[1] != muted[1] {
			t.Errorf("%s: pass is %q under CONTROLS and %q under COMPONENTS, want both %q", pal,
				inControls[1], inComponents[1], muted[1])
		}
	}
}

// The HTML report draws every row's pass, control or component, in the muted class, and keeps the
// pass color for the run's own verdict.
func TestTheHTMLReportDrawsEveryPassingRowMuted(t *testing.T) {
	html := renderWith(t, htmlReporter{}, goldenGroupedData())
	rows := regexp.MustCompile(`<span class="([a-z]+)">(?:pass|PASS)</span>`).FindAllStringSubmatch(html, -1)
	if len(rows) < 2 {
		t.Fatalf("%d passing rows in the HTML report, want a control and a component", len(rows))
	}
	for _, r := range rows {
		if r[1] != "passed" {
			t.Errorf("a passing row is drawn %q: %s", r[1], r[0])
		}
	}
}
