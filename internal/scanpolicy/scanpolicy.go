// Package scanpolicy holds the scoring choices a scan makes, so every entry point into Draugr
// makes the same ones. The CLI and the MCP server both run scans; if they prioritized
// differently, the answer an agent gave and the answer CI gave would diverge for no reason a
// user could see.
package scanpolicy

import (
	"slices"

	"github.com/draugr-dev/draugr/internal/controllers"
	"github.com/draugr-dev/draugr/pkg/dephealth"
	"github.com/draugr-dev/draugr/pkg/engine"
	"github.com/draugr-dev/draugr/pkg/exploit"
	"github.com/draugr-dev/draugr/pkg/norn"
	"github.com/draugr-dev/draugr/pkg/prioritization"
	"github.com/draugr-dev/draugr/pkg/saga"
	"github.com/draugr-dev/draugr/pkg/sarif"
)

// DefaultPrioritizer scores a finding from its severity and the component's declared exposure
// and criticality, optionally escalating on exploitability. expl may be nil, in which case
// enrichment is skipped.
func DefaultPrioritizer(expl *exploit.Source) engine.Prioritizer {
	return PrioritizerWith(expl, nil)
}

// PinnedCap is the reason a pinned action's finding is held at P3, as the report prints it.
const PinnedCap = "pinned to a commit by .github/workflows/actions.lock"

// KernelHeadersCap is the reason a kernel advisory matched to a kernel headers package is held at P4,
// as the report prints it.
const KernelHeadersCap = "kernel headers, which hold no kernel code"

// DebianUnimportantCap is the reason a Debian package's finding is held at P4 because Debian's
// security tracker rates its CVE unimportant for the release, as the report prints it.
const DebianUnimportantCap = "rated unimportant by Debian's security tracker for this release"

// WriteAccessCap is the reason a GitHub Actions shell-injection finding whose step inserts only
// values people with write access set is held at P4, as the report prints it.
const WriteAccessCap = "only people with write access set the values the step inserts"

// PrioritizerWith is DefaultPrioritizer plus the dependency-health signal, which is off unless a
// descriptor asked for it.
//
// Both enrichments may fire on one finding and they answer different questions: exploitability asks
// whether this flaw is being used, dependency health asks whether the package should be depended on
// at all. Neither is automatically the stronger claim, so the higher resulting severity wins and
// the escalation recorded is the one that produced it.
//
// Exploitability takes a tie. Where both reach the same band, the statement about this specific
// flaw is the more useful thing for a reader to be shown, and a malicious package that only ties is
// one whose flaw was already critical.
func PrioritizerWith(expl *exploit.Source, health *dephealth.Source) engine.Prioritizer {
	matrices := prioritization.DefaultMatrices()
	return func(control string, exposure saga.Exposure, criticality saga.Criticality, res sarif.Result) engine.Priority {
		floor := controllers.SeverityFloor(control)
		sev := res.Severity(floor)
		// Recorded only where it moved the rating, so the finding carries what it was ranked on and
		// RankedSeverity read back from a report agrees with the band without the control table.
		var held sarif.Severity
		if sev != res.Severity("") {
			held = floor
		}
		// nil-safe on both: a no-op when no source is loaded, and the escalation is nil unless
		// something actually moved. Asked about the finding's CVE rather than its rule id, which for
		// a finding named by its advisory carries the CVE only among the aliases.
		cve := exploit.CVE(res)
		// A finding that names no CVE anywhere is looked up in the advisory database the run read, by
		// its Go or GitHub advisory id. Kept where an earlier ranking already found it, so ranking the
		// finding again after reachability arrives keys it on the same CVE.
		lookup := res.CVELookup
		if cve == "" {
			if lookup = expl.Lookup(res); lookup != nil {
				cve = lookup.CVEs[0]
			}
		}
		sev, esc := expl.Explain(sev, cve)
		// Read apart from the escalation, because a finding the scanner already rated critical is on
		// KEV, raises nothing, and is still the one to fix first in its band.
		exploited := expl.Exploited(cve)
		// The CVE is named on the record where the row does not name it, so a reader of a
		// `GHSA-…` row raised on KEV can find the entry in the catalog.
		if !exploit.Matchable(res.RuleID) {
			if esc != nil {
				esc.CVE = cve
			}
			if exploited != nil {
				exploited.CVE = cve
			}
		}
		// Whether anything so far stands against an unreachable verdict, read from the table that
		// every signal has to declare itself in. Recorded as we go, because a later signal can
		// replace the escalation that carries the answer. A listing stands whether or not it raised
		// anything, or a critical finding on KEV would be the one exploited flaw a call graph could
		// rank down.
		overrules := (esc != nil && OverrulesUnreachable[esc.Signal]) ||
			(exploited != nil && OverrulesUnreachable[exploited.Signal])

		// Keyed on the package rather than on the rule, which is the difference from
		// exploitability: the subject is the dependency, and the finding is only how it came to
		// somebody's attention. A finding about no package, which is most of sast, iac and
		// secrets, carries no purl and is left alone.
		//
		// The two health signals are not interchangeable here, and the split is the whole of it.
		// Malicious is a claim about the package being dangerous now, which is the same kind of
		// claim as exploitation and overrules an unreachable verdict for the same reason.
		// Deprecated is a claim about who is maintaining it, which says nothing about whether this
		// flaw can fire in this codebase, so a proof that nothing reaches it still stands.
		if res.Package != nil && res.Package.PURL != "" {
			base := res.Severity(floor)
			// hesc is the escalation health.Explain found, not an error, so reading hsev beside it is
			// the point rather than a value used after a failure.
			// nosemgrep: trailofbits.go.invalid-usage-of-modified-variable.invalid-usage-of-modified-variable
			if hsev, hesc := health.Explain(base, res.Package.PURL); hesc != nil {
				stands := OverrulesUnreachable[hesc.Signal]
				// A signal that does not stand against an unreachable verdict is not applied to a
				// finding about to be ranked down, rather than applied and then undone. Raising and
				// lowering the same finding leaves an escalation claiming a band the report does not
				// show, and a record that disagrees with the number beside it is worse than none.
				applies := stands || (res.Reachability.RankAt(sev) == sev && res.Shipped.RankAt(sev) == sev)
				if applies && hsev.Rank() > sev.Rank() {
					sev, esc = hsev, hesc
				}
				overrules = overrules || stands
			}
		}
		// Reachability ranks a finding down when nothing can reach it, but never one that
		// exploitation, or a malicious package, just raised.
		//
		// The asymmetry is confidence in a negative rather than observation against prediction.
		// An unreachable verdict is an absence claim: it says analysis found no route today, on one
		// revision, and reflection, dynamic dispatch and code generation all defeat a call graph.
		// The route appears the day somebody writes the call. A wrong absence claim costs most
		// exactly where the flaw is one people are already exploiting, so "we could not find a
		// path" does not overturn "this is being used".
		//
		// Not the reason KEV outranks EPSS, which is a different comparison. Those two answer the
		// same question, is this being exploited, and the one that observed it beats the one that
		// predicted it. This pair answers two questions about two subjects: exploitation is about
		// the world, reachability is about this codebase, and neither is automatically the stronger
		// claim. What decides it is which claim is easier to be wrong about.
		//
		// A finding no binary built from its dependency file installs is lowered for the same reason
		// and under the same rule, and only where reachability did not already lower it: both say the
		// vulnerable code does not run, so the two together are still one step.
		var rankedAs, shippedAs sarif.Severity
		if !overrules {
			if lowered := res.Reachability.RankAt(sev); lowered != sev {
				sev, rankedAs = lowered, lowered
			} else if lowered := res.Shipped.RankAt(sev); lowered != sev {
				sev, shippedAs = lowered, lowered
			}
		}
		// Debian's own statement about the package it built, read last because it decides the band
		// whatever moved the severity: see bandOf. Recorded on the copy ranked, so bandOf and a report
		// read back with RankUnder hold the band for the same reason.
		res.DistroStatement = expl.DistroStatement(res)
		band, floorReason, capped := bandOf(matrices, control, exposure, criticality, sev, res)
		return engine.Priority{
			DistroStatement: res.DistroStatement,
			Cap:             capped,
			Band:            string(band),
			Escalation:      esc,
			Exploited:       exploited,
			CVELookup:       lookup,
			Floor:           floorReason,
			RankedAs:        rankedAs,
			ShippedAs:       shippedAs,
			SeverityFloor:   held,
		}
	}
}

// bandOf is the band a finding of the ranked severity sev takes on a component of the given
// classification, with the reason a control's floor or a converter's raise decided it and the cap
// that held it, each empty where none did.
func bandOf(matrices prioritization.Matrices, control string, exposure saga.Exposure, criticality saga.Criticality,
	sev sarif.Severity, res sarif.Result) (band prioritization.Priority, floorReason, capped string) {
	// The context tier first, so a control that declares exposure does not bound its findings
	// replaces the component's tier rather than second-guessing the band that came out of it.
	// Severity still decides the row: a critical secret and a high one must not collapse into
	// one band because they share a control.
	tier := matrices.ContextOf(exposure, criticality)
	if floor, reason := controllers.ContextFloor(control); floor.Rank() > tier.Rank() {
		tier, floorReason = floor, reason
	}
	band = matrices.PriorityOf(tier, sev)
	// A mutable action tag the repository's actions.lock pins to a commit, for that workflow or
	// for every workflow that calls the composite action it is in, is held at P3: GitHub runs the locked commit for a workflow the lockfile covers, so the tag
	// moving no longer changes what runs. Still counted and listed, below the gate's default.
	if res.Aside == sarif.AsidePinned && band.Rank() > prioritization.P3.Rank() {
		band, capped = prioritization.P3, PinnedCap
	}
	// A kernel advisory a scanner matched to a kernel headers package through the kernel source it
	// is built from is held at P4, whatever the advisory's severity or exploitation: the package holds
	// the kernel's headers and none of its code, and a container runs on its host's kernel. Still
	// counted and listed, so the reader sees it was judged and why.
	if res.Aside == sarif.AsideKernelHeaders && band.Rank() > prioritization.P4.Rank() {
		band, capped = prioritization.P4, KernelHeadersCap
	}
	// A Debian package's flaw that Debian's security tracker rates unimportant for the image's release
	// is held at P4 the same way, KEV and EPSS included. The tracker's statement is that the flaw does
	// not affect the package Debian built for that release, which is the package in the image, while
	// exploitation data describes the builds that hold the flaw. Still counted and listed, with the
	// tracker's page, so a reader can check the rating.
	if res.DistroStatement != nil && band.Rank() > prioritization.P4.Rank() {
		band, capped = prioritization.P4, DebianUnimportantCap
	}
	// A shell injection in a workflow step whose every inserted value is the event's name, the kind
	// of ref, or an input only somebody with write access chooses is held at P4: whoever could inject
	// through it can already change the workflow. Still counted and listed, and a descriptor keeps
	// the band with config.controls.sast.semgrep.writeAccessInputs: report, which leaves the mark off.
	if res.Aside == sarif.AsideWriteAccess && band.Rank() > prioritization.P4.Rank() {
		band, capped = prioritization.P4, WriteAccessCap
	}
	// A declared converter's raise, last, so it is a floor under everything above: it moves a band
	// up to the one it names and never down. The engine keeps a stamp only on a finding read from
	// a file the descriptor declares a converter for.
	if r := converterRaise(res); r != nil {
		if want := prioritization.Priority(r.Priority); want.Rank() > band.Rank() {
			band, floorReason = want, res.Converter.RaiseNote()
		}
	}
	return band, floorReason, capped
}

// RankUnder is the band a finding read back from a report takes on a component classified with
// exposure and criticality, from what the finding recorded about its ranking: the ranked severity,
// after every signal and the control's minimum, and the control that reported it.
//
// For a comparison that holds a change to its base's classification. It ranks the finding as the
// scan did, with the classification swapped, so the two cannot disagree about any other input.
func RankUnder(res sarif.Result, exposure saga.Exposure, criticality saga.Criticality) string {
	band, _, _ := bandOf(prioritization.DefaultMatrices(), res.Control, exposure, criticality, res.RankedSeverity(), res)
	return string(band)
}

// converterRaise is the raise a converter asked for on res, nil where none did.
func converterRaise(res sarif.Result) *sarif.Raise {
	if res.Converter == nil {
		return nil
	}
	return res.Converter.Raise
}

// GateThresholds converts a descriptor's gate block into the per-control map a Policy takes.
// Nil when unset, which leaves every control on the default threshold.
//
// Here rather than beside either caller for the reason in the package doc. A verdict is the
// answer Draugr exists to give, and one entry point applying the descriptor's gate while another
// applied a fixed default would have an agent and CI disagree about the same descriptor. With
// nothing in either answer to show which policy produced it.
//
// Validation has already refused a per-control threshold in the other vocabulary from the gate, so
// the two maps are never both populated and a value that parses as neither cannot reach here.
//
// Returned as two maps because a threshold only means something in the vocabulary its gate asks
// in. Parsing every value as a severity and keeping what survived silently discarded a band, which
// is the whole per-control block on a band gate, and a band gate is the default.
func GateThresholds(g *saga.GateConfig) (map[string]sarif.Severity, map[string]string) {
	if g == nil || len(g.Controls) == 0 {
		return nil, nil
	}
	severities := map[string]sarif.Severity{}
	bands := map[string]string{}
	for control, want := range g.Controls {
		if slices.Contains(saga.Priorities, want) {
			bands[control] = want
			continue
		}
		if sev, err := sarif.ParseSeverity(want); err == nil {
			severities[control] = sev
		}
	}
	if len(severities) == 0 {
		severities = nil
	}
	if len(bands) == 0 {
		bands = nil
	}
	return severities, bands
}

// DescriptorGate is the gate a descriptor sets with no flag to replace it: its failOn, in
// whichever vocabulary it was written, or the default band where it writes none. One answer for
// every entry point, so `draugr scan` and the MCP scan tool cannot judge one descriptor two ways.
func DescriptorGate(g *saga.GateConfig) (sarif.Severity, string) {
	switch kind, value := g.Resolved(); kind {
	case saga.GateSeverity:
		return sarif.Severity(value), ""
	case saga.GatePriority:
		return "", value
	}
	return "", saga.DefaultGateBand
}

// GateForControls is the descriptor's gate as a run of these controls reads it: the per-control
// thresholds of controls outside the run left out, and everything else as written. Empty
// controls means every control, and returns the gate unchanged.
//
// A threshold for a control the run does not judge decides nothing in it, and has to stay out of
// the policy as well as out of the flag's check. Kept in the policy, a severity for one such
// control would still turn the run into a severity gate, with no threshold for the controls that
// did run.
func GateForControls(g *saga.GateConfig, controls []string) *saga.GateConfig {
	if g == nil || len(controls) == 0 || len(g.Controls) == 0 {
		return g
	}
	out := *g
	out.Controls = make(map[string]string, len(g.Controls))
	for control, threshold := range g.Controls {
		if slices.Contains(controls, control) {
			out.Controls[control] = threshold
		}
	}
	return &out
}

// Policy is the policy a run is judged by: the gate it resolved, a severity or a band, refined by
// the descriptor's per-control thresholds.
//
// Built here rather than by each caller, because a policy assembled by hand can name a severity
// beside a band, and norn reads any severity as a severity gate: the band is then never asked.
func Policy(failOn sarif.Severity, band string, g *saga.GateConfig) norn.Policy {
	perControl, perControlBand := GateThresholds(g)
	return norn.Policy{
		FailOn:         failOn,
		PerControl:     perControl,
		FailOnPriority: band,
		PerControlBand: perControlBand,
	}
}
