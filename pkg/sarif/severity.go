package sarif

import (
	"fmt"
	"strings"
)

// Severity is Draugr's normalized, cross-control severity ladder. Unlike Level (the SARIF
// wire values error/warning/note), Severity is what prioritization ranks on: it splits a
// numeric CVSS-style score into four bands so a dependency CVE, a leaked secret, and an IaC
// misconfiguration can share one ordered list. See docs/concepts.md (prioritization).
type Severity string

// Severity bands, from most to least severe.
const (
	SeverityCritical Severity = "critical"
	SeverityHigh     Severity = "high"
	SeverityMedium   Severity = "medium"
	SeverityLow      Severity = "low"
)

// Rank orders severities (higher is worse): critical=4, high=3, medium=2, low=1,
// empty/unknown=0.
func (s Severity) Rank() int {
	switch s {
	case SeverityCritical:
		return 4
	case SeverityHigh:
		return 3
	case SeverityMedium:
		return 2
	case SeverityLow:
		return 1
	default:
		return 0
	}
}

// AtLeast reports whether s is at least as severe as other.
func (s Severity) AtLeast(other Severity) bool { return s.Rank() >= other.Rank() }

// Escalate returns the next-higher severity level; critical is already the maximum. Used by
// exploitability enrichment to bump a finding one level.
func (s Severity) Escalate() Severity {
	switch s {
	case SeverityLow:
		return SeverityMedium
	case SeverityMedium:
		return SeverityHigh
	default: // high → critical, critical → critical
		return SeverityCritical
	}
}

// Deescalate returns the next-lower severity level; low is already the minimum. Used by
// reachability analysis to rank a finding one level down when nothing can reach it.
//
// One level, not several, and never to nothing. A call graph is evidence about how the code is
// called today, not a proof that the flaw cannot be triggered. Reflection and dynamic dispatch
// are invisible to it, and the call that makes it reachable can be written tomorrow. Ranking it
// below the things that are reachable is the useful part; making it disappear would be a
// different and unsupported claim.
func (s Severity) Deescalate() Severity {
	switch s {
	case SeverityCritical:
		return SeverityHigh
	case SeverityHigh:
		return SeverityMedium
	case SeverityMedium:
		return SeverityLow
	default: // low → low, unknown → unknown
		return s
	}
}

// SeverityFromScore maps a numeric CVSS-style score (0–10) to a band, using the standard
// CVSS v3 ranges. Exported for a scanner that reads a score from somewhere other than
// security-severity and has to band it the way every other score is banded.
func SeverityFromScore(score float64) Severity {
	switch {
	case score >= 9.0:
		return SeverityCritical
	case score >= 7.0:
		return SeverityHigh
	case score >= 4.0:
		return SeverityMedium
	default:
		return SeverityLow
	}
}

// severityFromLevel maps a SARIF level to a band, for findings that carry no numeric score
// (e.g. secrets, SAST, IaC). error→high, warning→medium, note/none→low.
func severityFromLevel(l Level) Severity {
	switch l {
	case LevelError:
		return SeverityHigh
	case LevelWarning:
		return SeverityMedium
	default:
		return SeverityLow
	}
}

// NotScoredYet is the rating, and the end of the message, of a vulnerability its source has not
// scored yet, which ranks as high until a score arrives: Trivy's UNKNOWN, Grype's Unknown, an OSV
// record with no severity. A report that shows the rating's detail beside the message, as the
// console does, trims MessageNotScoredYet from the message so the label is read once.
const NotScoredYet = "not scored yet"

// MessageNotScoredYet ends the message of a vulnerability not scored yet.
const MessageNotScoredYet = " (" + NotScoredYet + ")"

// Severity resolves a finding's normalized severity, in the order the SARIF/prioritization
// design prescribes:
//
//  1. the finding's numeric score (CVSS / SARIF security-severity), if present;
//  2. otherwise the scanner's own rating, where one decided it (see Rating);
//  3. otherwise its SARIF level;
//  4. then raised to floor if floor is more severe (a control-default floor, e.g. a leaked
//     secret is never "low"). Pass an empty floor for no floor.
func (r Result) Severity(floor Severity) Severity {
	base := severityFromLevel(r.Level)
	switch {
	case r.HasScore:
		base = SeverityFromScore(r.Score)
	case r.Rating != nil && r.Rating.Severity.Rank() > 0:
		base = r.Rating.Severity
	}
	if floor.Rank() > base.Rank() {
		return floor
	}
	return base
}

// RankedSeverity is the severity the finding's priority band was computed from: its own rating
// held at the control's minimum severity, then moved by every signal that argued with it.
//
// The order is the prioritizer's, read back from what it recorded on the finding:
//
//  1. the rating, the score, the scanner's rating or the SARIF level as Severity resolves it, held
//     at SeverityFloor where the control's floor raised it;
//  2. Escalation.To, where exploitability data or dependency health raised it;
//  3. Reachability.RankedAs, where an unreachable verdict lowered it, or Shipped.RankedAs, where no
//     binary built from the finding's dependency file installs its version. Last because these are
//     applied last: a deprecated package can raise a low finding to medium and a proof that nothing
//     reaches it can then lower it back, and the band was computed from the lowered value. At most
//     one of the two is set, since a finding is lowered one step at most.
//
// This is the severity the console, markdown and HTML print beside the band, and the one a
// severity gate judges. The machine formats carry the scanner's own rating unchanged beside the
// records that moved it, so a reader can check this value against them.
func (r Result) RankedSeverity() Severity {
	if r.Reachability != nil && r.Reachability.State == ReachabilityUnreachable && r.Reachability.RankedAs != "" {
		return r.Reachability.RankedAs
	}
	if r.Shipped != nil && r.Shipped.State == ShippedAbsent && r.Shipped.RankedAs != "" {
		return r.Shipped.RankedAs
	}
	if r.Escalation != nil && r.Escalation.To != "" {
		return r.Escalation.To
	}
	return r.Severity(r.SeverityFloor)
}

// legacyLevelWords maps the SARIF level a gate used to be set to onto the band it means.
//
// The two ladders are not the same length. SARIF has three rungs and severity four. So this is
// the direction that loses nothing: every level names exactly one band, while `critical` had no
// level of its own and had to travel as `error`.
var legacyLevelWords = map[string]Severity{
	string(LevelError):   SeverityHigh,
	string(LevelWarning): SeverityMedium,
	string(LevelNote):    SeverityLow,
}

// ParseSeverity reads a severity band from a flag or a descriptor.
//
// It also accepts the SARIF levels the gate used to take, mapped to the band each one means, so a
// pipeline written against the older vocabulary keeps working rather than failing at the point it
// is least convenient. What it will not do is guess: an unrecognized word is an error, because a
// threshold nobody can parse silently becoming the default is a gate that passes for a reason its
// author never chose.
func ParseSeverity(s string) (Severity, error) {
	word := strings.ToLower(strings.TrimSpace(s))
	switch sev := Severity(word); sev {
	case SeverityCritical, SeverityHigh, SeverityMedium, SeverityLow:
		return sev, nil
	}
	if sev, ok := legacyLevelWords[word]; ok {
		return sev, nil
	}
	return "", fmt.Errorf("%q is not a severity: use critical, high, medium or low", s)
}

// Severities lists the bands a gate may be set to, most to least severe.
var Severities = []string{
	string(SeverityCritical), string(SeverityHigh), string(SeverityMedium), string(SeverityLow),
}
