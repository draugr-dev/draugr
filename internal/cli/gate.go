package cli

import (
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"

	"github.com/draugr-dev/draugr/internal/english"
	"github.com/draugr-dev/draugr/internal/scanpolicy"
	"github.com/draugr-dev/draugr/pkg/diff"
	"github.com/draugr-dev/draugr/pkg/engine"
	"github.com/draugr-dev/draugr/pkg/saga"
	"github.com/draugr-dev/draugr/pkg/sarif"
	"github.com/draugr-dev/draugr/pkg/skald"
)

// resolveGate settles which of the two questions this run is asking, from the flags and the
// descriptor.
//
// A run has one gate. Severity rates a flaw in the abstract; priority folds in what the descriptor
// says about the component it was found in. Answering both leaves a verdict with two possible
// reasons and nothing on the page saying which one produced it.
//
// Three rules, in order:
//
//   - A flag chooses the mode and replaces whatever the descriptor chose. `--fail-on critical`
//     against a descriptor that gates on priority is somebody saying "this run, judge the
//     scanner's number", not a contradiction to refuse. The descriptor is the standing policy and
//     the flag is this run, which is the precedence every other scan setting uses.
//   - Both flags together is refused, for the reason the descriptor refuses both: one of them
//     would be doing nothing, and the person who passed it would have no way to tell which.
//   - Otherwise the descriptor decides, and validation has already refused one that sets both.
//   - Otherwise the default: the priority band. The ranking this product computes is the one it
//     should be judged by, and a tool whose default gate is the number a scanner printed has its
//     central claim switched off until somebody configures it.
func resolveGate(flagFailOn, flagPriority string, gate *saga.GateConfig) (sarif.Severity, string, error) {
	// The deprecated spelling still resolves, so a pipeline that predates the merge keeps working.
	// Refused beside the normalized one for the reason the descriptor refuses the pair: one of
	// them would be doing nothing and the person who passed it could not tell which.
	if flagFailOn != "" && flagPriority != "" {
		return "", "", errBothGates
	}
	chosen := flagFailOn
	if chosen == "" {
		chosen = flagPriority
	}
	kind, value, err := saga.ParseGate(chosen)
	if err != nil {
		return "", "", fmt.Errorf("--fail-on: %w", err)
	}
	if err := flagAgreesWithControls(flagFailOn, chosen, kind, gate); err != nil {
		return "", "", err
	}
	switch kind {
	case saga.GateSeverity:
		return sarif.Severity(value), "", nil
	case saga.GatePriority:
		return "", value, nil
	}
	// Nothing on the command line, so the descriptor's standing policy, in whichever spelling it
	// used, or the default band where it names none. Resolved in scanpolicy because the MCP scan
	// tool reads the same descriptor and has to reach the same verdict.
	failOn, band := scanpolicy.DescriptorGate(gate)
	return failOn, band, nil
}

// errBothGates is what somebody passing both flags is told. It names the choice rather than the
// mistake: they wanted both, and what they have to decide is which question they are asking.
var errBothGates = errors.New(
	"--fail-on and --fail-on-priority are two spellings of one decision and a run has one gate. " +
		"--fail-on now takes either vocabulary: a band (P1-P4) or a severity " +
		"(critical, high, medium, low)")

// flagAgreesWithControls refuses a gate flag in the other vocabulary from the descriptor's
// per-control thresholds.
//
// The flag may replace the descriptor's failOn in either vocabulary, because failOn is one
// threshold and the flag is a whole one in its place. A per-control threshold is different: it
// refines the run's gate for one control and keeps applying under the flag, so the two have to ask
// the same question. Across vocabularies neither can be applied faithfully. A severity for one
// control turns the run into a severity gate with no threshold for every other control, which then
// passes whatever they found; a band for one control is never read on a severity gate. Translating
// one into the other would be inventing policy, and dropping the threshold would quietly undo a
// reviewed decision, so the run is refused before the scan and told both ways out, as validation
// refuses the same mix written in the descriptor.
func flagAgreesWithControls(flagFailOn, chosen string, kind saga.GateKind, gate *saga.GateConfig) error {
	if kind == saga.GateNone || gate == nil || len(gate.Controls) == 0 {
		return nil
	}
	flag := "--fail-on"
	if flagFailOn == "" {
		flag = "--fail-on-priority"
	}
	var other []string
	for control, threshold := range gate.Controls {
		got, _, err := saga.ParseGate(threshold)
		if err != nil || got == saga.GateNone || got == kind {
			continue
		}
		other = append(other, fmt.Sprintf("%s (%s)", control, threshold))
	}
	if len(other) == 0 {
		return nil
	}
	slices.Sort(other)
	asked, askedMany, theirs, theirsMany := "a priority band", "priority bands", "severity", "severities"
	flagWords, controlWords := saga.GateSeverityWords(), saga.Priorities
	if kind == saga.GateSeverity {
		asked, askedMany, theirs, theirsMany = "a severity", "severities", "priority band", "priority bands"
		flagWords, controlWords = saga.Priorities, saga.GateSeverityWords()
	}
	// The way out names --fail-on even when the deprecated spelling was passed, because only
	// --fail-on takes a severity.
	return fmt.Errorf("%s %s is %s, and config.gate.controls sets %s for %s. One run gates in "+
		"one vocabulary, so both cannot apply. Pass --fail-on as a %s (%s), or write "+
		"config.gate.controls as %s (%s)",
		flag, chosen, asked, english.Choose(len(other), "a "+theirs, theirsMany), english.And(other),
		theirs, strings.Join(flagWords, ", "), askedMany, strings.Join(controlWords, ", "))
}

// reportUnreachableGate says when the band this run gates on is one the descriptor's own
// classifications cannot produce.
//
// Refused when no component can reach it, because the gate is then inert for the whole run: every
// scan passes it, including one carrying an actively exploited critical vulnerability, and the
// output is identical to a gate that worked and found nothing. Somebody who set this asked for the
// strictest gate the product offers, and silence is the opposite of the answer.
//
// Reported and continued when only some components are affected. That is an ordinary descriptor,
// a restricted internal tool beside a public API, and the run is still meaningful for the rest.
func reportUnreachableGate(out io.Writer, model *saga.Model, band string) error {
	unreachable := scanpolicy.Unreachable(*model, band)
	if len(unreachable) == 0 {
		return nil
	}
	var b strings.Builder
	if len(unreachable) == len(model.Components) {
		fmt.Fprintf(&b, "this gate cannot fire: no component here can produce %s.\n", band)
	} else {
		fmt.Fprintf(&b, "%d of %s cannot produce %s, so this gate does not judge them:\n",
			len(unreachable), english.Count(len(model.Components), "component"), band)
	}
	for _, line := range unreachable {
		fmt.Fprintf(&b, "  %s\n", line)
	}
	// What to do, not only what is wrong. All three are real answers and which one is right is a
	// question about the application, not about the descriptor.
	b.WriteString("Gate on a band they can reach, classify them for what they are, " +
		"or set config.gate.failOn to judge severity instead.")

	if len(unreachable) == len(model.Components) {
		return errors.New(b.String())
	}
	_, _ = fmt.Fprintln(out, b.String())
	return nil
}

// resolveDiffGate is resolveGate for the differential gate, which asks the same question about a
// smaller set: what the change introduced rather than what the repository carries.
//
// A flag replaces the descriptor's gate.failOnNew for one run, the precedence resolveGate gives
// --fail-on over failOn. Both `draugr diff` and `draugr scan --base` resolve it here, so the two
// cannot read one descriptor differently.
//
// No default here, and that is the difference. An absent gate on `scan` means the run is still
// judged, on the band; an absent one here means the diff is reported and decides nothing, which is
// what the two scans either side of a `draugr diff` are for.
func resolveDiffGate(flagFailOn, flagPriority string, gate *saga.GateConfig) (sarif.Severity, string, error) {
	if flagFailOn != "" && flagPriority != "" {
		return "", "", errBothDiffGates
	}
	chosen := flagFailOn
	if chosen == "" {
		chosen = flagPriority
	}
	kind, value, err := saga.ParseGate(chosen)
	if err != nil {
		return "", "", fmt.Errorf("--fail-on-new: %w", err)
	}
	if kind == saga.GateNone {
		kind, value = gate.ResolvedNew()
	}
	switch kind {
	case saga.GateSeverity:
		return sarif.Severity(value), "", nil
	case saga.GatePriority:
		return "", value, nil
	}
	return "", "", nil
}

// newGateSetting is the gate on new findings as report.json states it: the band or the severity
// it fails at, or empty where none is set.
func newGateSetting(failOn sarif.Severity, band string) string {
	if band != "" {
		return band
	}
	return string(failOn)
}

// errNewFindings is what `draugr diff` exits with when its gate on new findings trips. `draugr scan
// --base` names the base as well, which it has to hand; see baseGate.failure.
func errNewFindings(n int) error {
	return fmt.Errorf("differential gate: %s at or above the threshold", english.Count(n, "new finding"))
}

// gateFailure is what `draugr diff` exits with when its gate fails, nil where it passed: the new
// findings that met the threshold, and any control the base ran that the head does not, which fails
// the change because nothing it adds there was looked for.
func gateFailure(r diff.Result) error {
	if !r.Gate.Stated() {
		return nil
	}
	if r.LeftOutFails() {
		if err := gateFailure(r.WithoutLeftOut()); err != nil {
			return fmt.Errorf("%w, and %s", err, r.LeftOutSentence())
		}
		return fmt.Errorf("differential gate: %s", r.LeftOutSentence())
	}
	switch {
	case len(r.Tripped) > 0 && r.Held.Fails():
		return fmt.Errorf("differential gate: %s at or above the threshold, and %s",
			english.Count(len(r.Tripped), "new finding"), r.Held.DroppedSentence())
	case len(r.Tripped) > 0:
		return errNewFindings(len(r.Tripped))
	case r.Held.Fails():
		return fmt.Errorf("differential gate: %s", r.Held.DroppedSentence())
	}
	return nil
}

// diffFailure is what a diff exits with: its gate's failure, and a head scan that could not run a
// control, which fails the diff whatever gate was asked for, as it fails the scan. Comparing the
// findings of a control that read nothing at the head says nothing about the change.
func diffFailure(r diff.Result) error {
	gate := gateFailure(r)
	if !r.UnrunFails() {
		return gate
	}
	unwaived := slices.DeleteFunc(slices.Clone(r.Unrun), engine.Waivable)
	why, hint := strings.Join(r.Unrun, ", ")+" could not run", " (use --allow-scan-errors to accept partial results)"
	if len(unwaived) > 0 {
		why = strings.Join(unwaived, ", ") + " could not run"
		hint = ". --allow-scan-errors does not apply: it accepts a failed scanner, and no scanner ran"
	}
	if gate != nil {
		return fmt.Errorf("%w; the head scan is also incomplete: %s", gate, why)
	}
	return fmt.Errorf("head scan incomplete: %s%s", why, hint)
}

// notWaivable is a control whose failure --allow-scan-errors cannot accept.
func notWaivable(control string) bool { return !engine.Waivable(control) }

var errBothDiffGates = errors.New(
	"--fail-on-new and --fail-on-new-priority are two spellings of one decision and a run has " +
		"one gate. --fail-on-new now takes either vocabulary: a band (P1-P4) or a severity " +
		"(critical, high, medium, low)")

// resolveFailOnCaveats is the kinds of caveat that fail this run, and the setting that named them
// for the exit message: --fail-on-caveats when it was passed, the descriptor's
// gate.failOnCaveats otherwise. "none" on the command line fails on none for one run.
func resolveFailOnCaveats(flag []string, set bool, gate *saga.GateConfig) ([]saga.CaveatKind, string, error) {
	if !set {
		if gate == nil {
			return nil, "", nil
		}
		return gate.FailOnCaveats, "config.gate.failOnCaveats", nil
	}
	if len(flag) == 1 && flag[0] == "none" {
		return nil, "--fail-on-caveats", nil
	}
	kinds := make([]saga.CaveatKind, 0, len(flag))
	for _, f := range flag {
		k := saga.CaveatKind(strings.TrimSpace(f))
		if !k.Valid() {
			return nil, "", fmt.Errorf("--fail-on-caveats: %q is not a kind of caveat; write %s, or none",
				f, strings.Join(namesOf(saga.CaveatKinds), ", "))
		}
		if !slices.Contains(kinds, k) {
			kinds = append(kinds, k)
		}
	}
	return kinds, "--fail-on-caveats", nil
}

// declaredNew is a descriptor's config.gate.failOnNew as a scan records it in its sarif report,
// empty where it sets none.
func declaredNew(gate *saga.GateConfig) string {
	_, value := gate.ResolvedNew()
	return value
}

// withBaseGate holds a comparison to at least the gate its base scan recorded, where no
// --fail-on-new was typed.
//
// The head's descriptor is part of the change being judged. Read alone, a pull request that deletes
// config.gate.failOnNew, or loosens it, is judged by the weaker gate it introduces, and passes a
// finding its base would have failed. So the base's recorded gate applies beside the head's, and the
// stricter of the two decides: in one vocabulary the lower threshold, in two both. A typed
// --fail-on-new is the pipeline's own decision and replaces both, as it replaces the descriptor's.
//
// It returns the gate in force, with Base and Head set where the base's decides more than the head's
// alone.
func withBaseGate(failOn sarif.Severity, band string, typed bool, head *saga.GateConfig, base sarif.Report) diff.Gate {
	g := diff.Gate{FailOn: failOn, FailOnPriority: band}
	if typed {
		return g
	}
	recorded, ok := skald.GateOfReport(base)
	if !ok {
		return g
	}
	kind, value, err := saga.ParseGate(recorded)
	if err != nil {
		return g
	}
	stricter := false
	switch kind {
	case saga.GateSeverity:
		sev := sarif.Severity(value)
		if failOn == "" || (failOn.AtLeast(sev) && failOn != sev) {
			g.FailOn, stricter = sev, true
		}
	case saga.GatePriority:
		if band == "" || rankOf(value) < rankOf(band) {
			g.FailOnPriority, stricter = value, true
		}
	}
	if stricter {
		g.Base, g.Head = value, declaredNew(head)
	}
	return g
}
