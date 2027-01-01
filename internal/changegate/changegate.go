// Package changegate compares a change's scan with its base's and decides whether the change passes.
//
// `draugr diff`, `draugr scan --base` and the MCP tool diff_reports all answer that question, so they
// answer it here. A caller that compared the findings alone would miss what else fails a change: a
// control it turned off, a file it added that sets findings aside, or a scanner that could not run.
package changegate

import (
	"context"
	"fmt"
	"slices"
	"strings"

	"github.com/draugr-dev/draugr/internal/english"
	"github.com/draugr-dev/draugr/internal/scanpolicy"
	"github.com/draugr-dev/draugr/pkg/diff"
	"github.com/draugr-dev/draugr/pkg/engine"
	"github.com/draugr-dev/draugr/pkg/prioritization"
	"github.com/draugr-dev/draugr/pkg/saga"
	"github.com/draugr-dev/draugr/pkg/sarif"
	"github.com/draugr-dev/draugr/pkg/skald"
)

// Options is how a change is judged.
type Options struct {
	// FailOn and FailOnPriority are the gate on new findings, a severity or a band, from the setting
	// or from the descriptor. Typed is set where somebody gave it for this run, which replaces the
	// gate the base recorded.
	FailOn         sarif.Severity
	FailOnPriority string
	Typed          bool
	// Gate is the head descriptor's gate block, nil where it sets none or none was read, which
	// DescriptorRead tells apart.
	Gate           *saga.GateConfig
	DescriptorRead bool
	// MinPriority drops new findings below a band, and Repository those of other repositories.
	MinPriority, Repository string
	// Trust is --trust-descriptor-change; see Compare.
	Trust string
	// AllowScanErrors accepts a head scan that could not run a scanner.
	AllowScanErrors bool
}

// Judge compares head with base and applies the gate. Failure of the result is the verdict. It
// returns an error where the two reports cannot be compared.
func Judge(ctx context.Context, baseName string, base sarif.Report, headName string, head sarif.Report, opts Options) (diff.Result, error) {
	headBand, _ := skald.MinPriorityOfReport(head)
	if err := ComparableBands(baseName, base, headName, headBand, opts.MinPriority); err != nil {
		return diff.Result{}, err
	}
	compared, err := Compare(ctx, baseName, base, headName, head, opts.Trust)
	if err != nil {
		return diff.Result{}, err
	}
	return opts.apply(compared, base, head), nil
}

// JudgeWithoutBase is Judge for a head with nothing to compare it with, so every finding is new.
func JudgeWithoutBase(head sarif.Report, opts Options) diff.Result {
	return opts.apply(diff.CompareWithoutBase(head), sarif.Report{}, head)
}

// apply narrows a comparison to what is judged and records the gate and everything that decides it.
func (opts Options) apply(compared diff.Result, base, head sarif.Report) diff.Result {
	// Narrowed after the comparison, never before it: a diff computed from filtered inputs reads
	// every finding the filter removed as fixed.
	result := compared.NarrowNew(opts.MinPriority).OnlyRepository(opts.Repository)

	// The gate travels with the result so every rendering states what the verdict was measured
	// against, and so the verdict itself is computed once rather than in each format.
	// Held to at least the gate the base recorded: the head's descriptor is part of the change.
	result.Gate = WithBaseGate(opts.FailOn, opts.FailOnPriority, opts.Typed, opts.Gate, base)
	result.Gate.HeadUnread = result.Gate.Base != "" && !opts.DescriptorRead
	result.Tripped = result.GateNew(result.Gate.FailOn, result.Gate.FailOnPriority)
	// What the scan said as an uncommitted-files caveat, said where the reader looks for whether the
	// change adds anything, and failing the diff where it fails the scan.
	result.LeftOut = diff.LeftOutOf(head)
	result.Gate.FailOnUncommitted = opts.Gate != nil && slices.Contains(opts.Gate.FailOnCaveats, saga.CaveatUncommittedFiles)
	// What either scan could not run, which the findings alone never say: a control that did not
	// run has no findings on that side, the same as one that ran and found nothing.
	result = result.WithUnrun(base, head)
	result.UnreadBy = head.UnreadBy
	result.UnrunAccepted = opts.AllowScanErrors && len(result.Unrun) > 0 && !slices.ContainsFunc(result.Unrun, notWaivable)
	return result
}

// Compare is the comparison `draugr diff` makes and `draugr scan --base` makes, one
// function so the two cannot classify one pair of reports differently: refused where the reports
// did not cover the same ground, and otherwise every finding classified by diff.Compare.
//
// trust is --trust-descriptor-change, the digest of a declaration to let decide in the base's place,
// for a change that edits its descriptor on purpose. It is typed in the pipeline, which a pull
// request's descriptor cannot reach, and it names one declaration: a switch left in the pipeline
// once its pull request merges trusts no later edit. The comparison still says what the base's
// declaration would have decided.
func Compare(ctx context.Context, baseName string, base sarif.Report, headName string, head sarif.Report, trust string) (diff.Result, error) {
	if err := ComparableScopes(baseName, base, headName, head); err != nil {
		return diff.Result{}, err
	}
	// Held to what the base declared: the head's descriptor is part of the change, so it cannot
	// lower the rank of what the change adds, stop a control the base ran, or excuse its own finding.
	baseDeclared, recorded := skald.DeclaredOfReport(base)
	headDeclared, _ := skald.DeclaredOfReport(head)
	digest := skald.DeclaredDigest(headDeclared)
	// Before the base is read as not having a file its release never recorded: the checkout this
	// runs in holds the base's commit, and the file as that commit has it is the base's evidence.
	baseDeclared, older := readOlderBase(ctx, workingDir(), base, baseDeclared, headDeclared)
	compared := diff.Compare(base, head)
	if trust != "" && trust == digest {
		compared = compared.TrustChange(baseDeclared, headDeclared, recorded, scanpolicy.RankUnder)
	} else {
		compared = compared.HoldToBase(baseDeclared, headDeclared, recorded, scanpolicy.RankUnder)
		compared.Held.TrustNamedOther = trust
	}
	older.markUnread(&compared.Held)
	compared.Held.Digest = digest
	return compared, nil
}

// ComparableScopes refuses to compare two reports that did not cover the same ground.
//
// Every finding present in the base and absent from the head is reported as fixed. That is
// correct when both scans looked at the same things, and confidently wrong when one of them was
// scoped: a diff of a one-component head against a twelve-component base announces that eleven
// components' worth of findings were resolved, and a gate on new findings passes it.
//
// Refusing rather than warning, because the failure is silent and the output is not obviously
// wrong. It is a list of fixes, which is the thing a reader was hoping to see. A warning above
// a plausible answer is a warning that gets read after the decision.
func ComparableScopes(basePath string, base sarif.Report, headPath string, head sarif.Report) error {
	baseScope, baseScoped := skald.ScopeOfReport(base)
	headScope, headScoped := skald.ScopeOfReport(head)
	if baseScope == headScope {
		return nil
	}
	describe := func(path, scope string, scoped bool) string {
		if !scoped {
			return path + " covered everything the descriptor declares"
		}
		return path + " was scoped to " + scope
	}
	return fmt.Errorf("these reports do not describe the same scan:\n  %s\n  %s\n"+
		"a finding the head did not look for would be reported as fixed. Re-run the scoped side "+
		"unscoped, or scope both the same way",
		describe(basePath, baseScope, baseScoped), describe(headPath, headScope, headScoped))
}

// ComparableBands refuses to compare two reports narrowed to bands the comparison would misread.
//
// A report written with --artifact-min-priority, or delivered by a publisher with minPriority, holds only
// the findings at or above its band, and says so inside itself. Compared with a report holding more,
// every finding below that band reads as new, when the base is the narrower one, or as fixed, when
// the head is. A gate on new findings then fails a change that introduced nothing, or a reader is
// told that findings were resolved when they were only left out.
//
// headBand is the band the head was narrowed to, "" where it holds every finding, as a scan in
// progress does. minPriority is the band below which the comparison reports nothing new, from
// `draugr diff --min-priority`; a base narrowed to it or below covers what is judged. Refused rather
// than judged at the narrower band, so a gate never silently judges a band other than the one
// configured.
func ComparableBands(basePath string, base sarif.Report, headPath, headBand, minPriority string) error {
	baseBand, baseNarrowed := skald.MinPriorityOfReport(base)
	// Narrowed to P4 holds every banded finding, and narrowing keeps the unbanded ones, so it holds
	// what a whole report holds.
	if rankOf(baseBand) <= rankOf("P4") {
		baseBand, baseNarrowed = "", false
	}
	if rankOf(headBand) <= rankOf("P4") {
		headBand = ""
	}
	if headBand != "" && (!baseNarrowed || rankOf(headBand) > rankOf(baseBand)) {
		baseHolds := "holds every band"
		if baseNarrowed {
			baseHolds = "was narrowed to " + baseBand
		}
		return fmt.Errorf("these reports were not narrowed to the same band:\n  %s %s\n  %s was narrowed to %s\n"+
			"every %s finding in the base would be reported as fixed. Narrow the base to %s too, or "+
			"write the head without narrowing it", basePath, baseHolds, headPath, headBand, bandsBelow(headBand), headBand)
	}
	if !baseNarrowed {
		return nil
	}
	reach := headBand
	if minPriority != "" && (reach == "" || rankOf(minPriority) > rankOf(reach)) {
		reach = minPriority
	}
	if reach != "" && rankOf(reach) >= rankOf(baseBand) {
		return nil
	}
	headHolds := "holds every band"
	if headBand != "" {
		headHolds = "was narrowed to " + headBand
	}
	fix := "Write the base without narrowing it (no --artifact-min-priority or minPriority)"
	if headPath != ThisScan {
		fix += ", or pass --min-priority " + baseBand
	}
	return fmt.Errorf("these reports were not narrowed to the same band:\n  %s was narrowed to %s\n  %s %s\n"+
		"every %s finding in the head would be reported as new. %s",
		basePath, baseBand, headPath, headHolds, bandsBelow(baseBand), fix)
}

// rankOf is a band's urgency, P1 highest, as prioritization ranks it.
func rankOf(band string) int { return prioritization.Priority(strings.ToUpper(band)).Rank() }

// bandsBelow names the bands less urgent than band, such as "P3 or P4" below P2.
func bandsBelow(band string) string {
	var below []string
	for _, b := range []string{"P1", "P2", "P3", "P4"} {
		if rankOf(b) < rankOf(band) {
			below = append(below, b)
		}
	}
	if len(below) == 1 {
		return below[0]
	}
	return strings.Join(below[:len(below)-1], ", ") + " or " + below[len(below)-1]
}

// ThisScan names the run in progress where a message compares it with its base, in the place
// `draugr diff` names the head report's path.
const ThisScan = "this scan"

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

// Failure is what a diff exits with: its gate's failure, and a head scan that could not run a
// control, which fails the diff whatever gate was asked for, as it fails the scan. Comparing the
// findings of a control that read nothing at the head says nothing about the change.
func Failure(r diff.Result) error {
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

// DeclaredNew is a descriptor's config.gate.failOnNew as a scan records it in its sarif report,
// empty where it sets none.
func DeclaredNew(gate *saga.GateConfig) string {
	_, value := gate.ResolvedNew()
	return value
}

// WithBaseGate holds a comparison to at least the gate its base scan recorded, where no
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
func WithBaseGate(failOn sarif.Severity, band string, typed bool, head *saga.GateConfig, base sarif.Report) diff.Gate {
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
		g.Base, g.Head = value, DeclaredNew(head)
	}
	return g
}
