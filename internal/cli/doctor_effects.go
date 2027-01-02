package cli

import (
	"cmp"
	"fmt"
	"io"
	"slices"
	"strings"

	"github.com/draugr-dev/draugr/internal/english"
	"github.com/draugr-dev/draugr/pkg/engine"
	"github.com/draugr-dev/draugr/pkg/plugin"
	"github.com/draugr-dev/draugr/pkg/saga"
	"github.com/draugr-dev/draugr/pkg/tui"
)

// plannedEffect is something a scanner of the descriptor's scan does beyond reading its target, and
// whether the scan would run it.
type plannedEffect struct {
	Scanner string            `json:"scanner"`
	Kind    plugin.EffectKind `json:"kind"`
	Detail  string            `json:"detail"`
	// Consent is effectAccepted or effectRefused for an effect that needs accepting, and empty for
	// one that does not.
	Consent string `json:"consent,omitempty"`
}

// The answers plannedEffect.Consent holds.
const (
	effectAccepted = "accepted"
	effectRefused  = "refused"
)

// plannedEffects is each effect the jobs have, once per scanner. Read off the jobs rather than the
// scanners, because an option or a target can give a job an effect the scanner does not always have.
func plannedEffects(reg *engine.Registry, jobs []engine.PlannedJob, model *saga.Model, allowed []string) []plannedEffect {
	accepted := map[string]bool{}
	for _, k := range slices.Concat(model.Config.AllowEffects, allowed) {
		accepted[strings.ToLower(strings.TrimSpace(k))] = true
	}
	var out []plannedEffect
	for _, pj := range jobs {
		sc, ok := reg.Scanner(pj.Job.Scanner)
		if !ok {
			continue
		}
		for _, e := range plugin.EffectsForJob(sc.Info(), pj.Job) {
			p := plannedEffect{Scanner: pj.Job.Scanner, Kind: e.Kind, Detail: e.Detail}
			if e.Kind.RequiresConsent() {
				p.Consent = effectRefused
				if accepted[string(e.Kind)] {
					p.Consent = effectAccepted
				}
			}
			if !slices.Contains(out, p) {
				out = append(out, p)
			}
		}
	}
	slices.SortFunc(out, func(a, b plannedEffect) int {
		return cmp.Or(strings.Compare(a.Scanner, b.Scanner), strings.Compare(string(a.Kind), string(b.Kind)),
			strings.Compare(a.Detail, b.Detail))
	})
	return out
}

// writePlannedEffects lists what the scan does besides reading, under the heading and columns
// `draugr controls` uses, with the answer to whether it would run.
func writePlannedEffects(w io.Writer, effects []plannedEffect) {
	if len(effects) == 0 {
		return
	}
	col := tui.For(w)
	_, _ = fmt.Fprintf(w, "\n%s  %s\n", doctorHeading(col, "Effects"),
		col.Paint(tui.StyleMuted, "(what this scan's scanners do besides reading)"))
	t := tui.NewTable(col, "Scanner", "Effect", "Consent", "What happens").Indent("  ")
	for _, e := range effects {
		consent := tui.Styled(tui.StyleMuted, "not needed")
		switch e.Consent {
		case effectAccepted:
			consent = tui.Styled(tui.StylePass, "✓ accepted")
		case effectRefused:
			consent = tui.Styled(tui.StyleFail, "✗ not accepted")
		}
		t.Row(tui.PlainCell(e.Scanner), tui.Styled(tui.StyleMedium, string(e.Kind)), consent,
			tui.Styled(tui.StyleMuted, e.Detail))
	}
	t.Render(w)
}

// effectAdvice names the scanners the scan would refuse to run and how to accept what they do, or
// "" when it would refuse none.
func effectAdvice(effects []plannedEffect) string {
	var scanners, kinds []string
	for _, e := range effects {
		if e.Consent != effectRefused {
			continue
		}
		if !slices.Contains(scanners, e.Scanner) {
			scanners = append(scanners, e.Scanner)
		}
		if !slices.Contains(kinds, string(e.Kind)) {
			kinds = append(kinds, string(e.Kind))
		}
	}
	if len(scanners) == 0 {
		return ""
	}
	slices.Sort(kinds)
	// "Add to", never the whole line to write: the Saga may accept another effect already, and a
	// line copied over it would drop that one.
	return fmt.Sprintf("the scan would not run %s without accepting %s: add %s to config.allowEffects in your "+
		"Saga, or to --allow-effects here and on the scan",
		english.And(scanners), english.And(kinds), english.And(kinds))
}
