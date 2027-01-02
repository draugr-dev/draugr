// Package skald renders scan results and verdicts into evidence: a JSON summary and
// merged SARIF. A skald is the poet who records deeds, here, the record of a scan.
package skald

import (
	"encoding/json"
	"fmt"
	"io"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/draugr-dev/draugr/pkg/ci"
	"github.com/draugr-dev/draugr/pkg/engine"
	"github.com/draugr-dev/draugr/pkg/norn"
	"github.com/draugr-dev/draugr/pkg/prioritization"
	"github.com/draugr-dev/draugr/pkg/saga"
	"github.com/draugr-dev/draugr/pkg/sarif"
)

// jsonReport is the JSON evidence document.
type jsonReport struct {
	// Draugr and Scanners are what produced this document, as opposed to what it describes.
	//
	// Three questions are asked of a stored report and none of them could be answered from it:
	// whether this finding set is comparable to that one, which runs predate a scanner's
	// correction, and whether this run can be reproduced. `draugr doctor` reports what is on the
	// machine now; the report is what survives.
	Draugr   *Build        `json:"draugr,omitempty"`
	Scanners []scannerUsed `json:"scanners,omitempty"`
	// Project is what a platform files this run under. First, because it is the identity of the
	// thing the rest of the document is about.
	Project string      `json:"project,omitempty"`
	Release releaseInfo `json:"release"`
	Verdict string      `json:"verdict"`
	// Scope is what the run was narrowed to, absent when it was not narrowed at all.
	//
	// First, beside the verdict, because it qualifies it. A consumer reading this document has
	// to be able to tell a verdict about the release from a verdict about part of it, and the
	// rest of the document looks the same either way.
	Scope *scopeInfo `json:"scope,omitempty"`
	// Gate is the policy that turned the controls below into the verdict above. Without it a
	// consumer has the outcome and not the rule, so "why did this fail" is answerable only from
	// the descriptor in the repository, which is not in this document and may not be reachable
	// from wherever it is being read.
	Gate     *gateReport     `json:"gate,omitempty"`
	Controls []controlReport `json:"controls"`
	// NotMeasured names a scanner that was planned and then not run because it could not answer the
	// question its target asked. Distinct from an error: nothing went wrong, and the run is not
	// incomplete, but a scanner that quietly did not run is indistinguishable, in the rest of this
	// document, from one that ran and found nothing.
	NotMeasured []notMeasuredReport `json:"notMeasured,omitempty"`
	// Targets is what became of each distinct target the run planned, in doctor's identities:
	// reached, failed or skipped, why, and the components that declared it. What lets a reader say
	// "two repositories declared, one reached" without parsing a scanner's error.
	Targets []engine.TargetOutcome `json:"targets,omitempty"`
	// DependencyFiles is what the dependency scans read, per component and control, and the
	// dependency files in the tree none of them read, with the reason. A manifest no scanner could
	// read contributes no findings, which is the same thing a clean one contributes.
	DependencyFiles []dependencyFilesReport `json:"dependencyFiles,omitempty"`
	// UnreadChecks are the checks a scan could not evaluate, per component, control and service,
	// with every check and the reason. A check whose read was denied can pass, fail or say nothing,
	// so its absence from the findings is not a result.
	UnreadChecks []unreadChecksReport `json:"unreadChecks,omitempty"`
	// UnsettledChecks are the checks a scanner left for a person, one entry each. They are not
	// findings and are not counted in priorities or the gate; an entry config.exclude names carries
	// the reason given, which is how a review is recorded.
	UnsettledChecks []unsettledCheckReport `json:"unsettledChecks,omitempty"`
	// NotChecked is what the run was meant to examine and did not: a declared surface whose every
	// control is off, or, on a run with no descriptor, files that call for a scanner this machine
	// cannot run. Listed whether or not the gate fails on it.
	NotChecked []NotChecked `json:"notChecked,omitempty"`
	// Found is what the run read from its repositories to decide which controls to turn on, on a
	// run with no descriptor or one that sets config.detect: a row per kind of file, the files, and
	// what the run did with them. What answers "why did iac run" from the report alone, since the
	// descriptor that ran says `detect: true` and not which file turned iac on. Absent for a run
	// whose descriptor names its controls itself.
	Found []Found `json:"found,omitempty"`
	// UnboundImports are the imported SARIF files that name no commit, per component. Their findings
	// are in the report, and nothing in them shows they describe the code this run scanned.
	UnboundImports []UnboundImport `json:"unboundImports,omitempty"`
	// ScopedImports are the imported SARIF files a repository's paths: and ignore: narrowed, per
	// component: how many findings they left out of it, and how many they could not be applied to,
	// and the files whose repeated findings were counted once. A finding left out or folded is in no
	// other count of this document, so without this its absence reads the same as a file that never
	// reported it.
	ScopedImports []ScopedImport `json:"scopedImports,omitempty"`
	// UnlistedSetAsides are the scanners' configuration files that kept findings from a scanner
	// without listing what they kept, per repository: a `.semgrepignore`, or a `.gitleaks.toml`
	// with an allowlist. What they kept is in no other part of this document, so without this a
	// finding they hid reads the same as one never made.
	UnlistedSetAsides []engine.UnlistedSetAside `json:"unlistedSetAsides,omitempty"`
	// Effects is which scanner effects the run accepted after --allow-effects, beside what the
	// descriptor declared, and which effects its scanners had. Always present.
	Effects effectsReport `json:"effects"`
	// SBOMs are the documents config.sbom asked for: each one the run wrote, with its file and
	// digest, and each it could not produce, with the reason. Absent when the run wrote none and
	// recorded no failure.
	SBOMs      *sbomsReport    `json:"sboms,omitempty"`
	Priorities *priorityCounts `json:"priorities,omitempty"`
	// Suppressed are the findings a config.exclude rule set aside, in the bands they were ranked
	// into. Counted apart from Priorities rather than folded in: an excused finding is not work,
	// and a count that mixes them says neither how much there is to do nor how much was signed off.
	// Absent when nothing was excused.
	Suppressed *suppressedCounts `json:"suppressed,omitempty"`
	// Exploitability names the datasets that enriched this run's severities, so a report can
	// be checked against the data it was computed from. Absent when no enrichment ran.
	Exploitability []FeedProvenance `json:"exploitability,omitempty"`
	// Consulted is each dataset the run ranked with as results.sarif records it: what it is, as of
	// when, how many records it held, and for a lookup made during the run that did not answer in
	// full, why and how many packages it was asked about. The datasets read from a file are also in
	// Exploitability, with where they came from; a lookup such as dependency health is only here.
	// Without it a run whose lookup failed reads like one that never asked. Absent when none was.
	Consulted []sarif.Consulted `json:"consulted,omitempty"`
	// ScannerData is the state of each data source the run's scanners read: the tool, the data,
	// its version, when its publisher built it and when this machine downloaded it, as the tools
	// report them. Beside Exploitability because both answer how current the data behind a finding
	// was. Absent when no scanner reports its data.
	ScannerData []ScannerData `json:"scannerData,omitempty"`
	// Reachability summarizes what reachability analysis concluded, so a consumer can see the
	// analysis ran and how much of it landed. Absent when none ran.
	Reachability *reachabilityInfo `json:"reachability,omitempty"`
	// Repositories is which repository was read and at which commit. What makes the report
	// reproducible, and the answer to "does this describe my change or last week's".
	Repositories []sarif.RepositoryRef `json:"repositories,omitempty"`
	// Descriptor is the Saga that turned a repository into this set of checks.
	//
	// Without it the report says what was found and never what was asked for, so "why did this run
	// cover sca and not images" has no answer from the artifact, and an exclusion that suppressed a
	// finding came from a file nobody can name.
	Descriptor *DescriptorRef `json:"descriptor,omitempty"`
	// ComponentLabels is each declared component's labels, by component name, as the descriptor
	// writes them after its fragments merge. Every declared component has an entry, `{}` where it
	// declares none, so a component with no findings, or outside a narrowed run's scope, still says
	// whose it is. Absent from a document written before this existed, which is how a reader tells
	// "no labels" from "not recorded".
	ComponentLabels map[string]map[string]string `json:"componentLabels,omitempty"`
	// CI is the job this scan ran in. Absent outside CI, and absent rather than guessed on a
	// platform Draugr does not recognize.
	CI *ci.Context `json:"ci,omitempty"`
	// Policy is what the run's pre-flight learned of the organization's policy: the server, the
	// version judged against, and each verdict. Absent where the descriptor publishes to no
	// draugr-api server.
	Policy *PolicyCheck `json:"policy,omitempty"`
	// FailedCaveats are the caveats of a kind gate.failOnCaveats lists: what the run did not cover
	// that the gate counts as an error. Every caveat, failing or not, is also in the field of its
	// kind: notChecked, notMeasured, dependencyFiles, unreadChecks or unboundImports.
	FailedCaveats []FailedCaveat `json:"failedCaveats,omitempty"`
	// Actions are the fix list: each thing to do, the findings it clears and where, most urgent
	// first. The grouping the console's `--view actions` prints, from the same function.
	Actions  []Action        `json:"actions,omitempty"`
	Findings []findingReport `json:"findings,omitempty"`
	Stats    statsInfo       `json:"stats"`
}

// sortedControls names the controls in a scan-error map, in a stable order.
func sortedControls(errs map[string][]string) []string {
	out := make([]string, 0, len(errs))
	for name := range errs {
		out = append(out, name)
	}
	sort.Strings(out)
	return out
}

// scopeInfo mirrors engine.Scope in the report document.
// scannerUsed is one scanner that ran, and what it was.
//
// Only scanners that ran, whether they succeeded or failed: one listed with a version having never
// executed claims coverage that did not happen, and a control that was skipped is already reported
// under notMeasured.
type scannerUsed struct {
	Name string `json:"name"`
	// Version is what the scanner reported through plugin.CacheVersioner, in the producer's own
	// spelling: "trivy@0.69.3;db@2026-09-12T13:01:09Z". Absent where nothing could be read. That
	// interface documents what goes in it and why an unreadable one stays empty.
	Version string `json:"version,omitempty"`
	// Failed is each job of this scanner that returned an error, and where. Absent when every job
	// succeeded. A scanner left out on failing would read the same as one nobody configured, and its
	// error under the control would name a tool the list says did not run.
	Failed []scannerFailure `json:"failed,omitempty"`
}

// scannerFailure is one job a scanner failed, named as targets[] names its target.
type scannerFailure struct {
	Control   string `json:"control"`
	Component string `json:"component,omitempty"`
	Kind      string `json:"kind,omitempty"`
	Target    string `json:"target,omitempty"`
	// Detail is the error in the scanner's words, as the control's scanErrors carries it.
	Detail string `json:"detail"`
}

// scannersOf lists the scanners this run used, sorted, one entry per tool however many jobs it ran.
//
// Read back from what the engine recorded as having run, the scanners each control reported from
// and the jobs that failed, rather than from the registry, so the list is what executed rather than
// what was available. A scanner whose control was planned and then skipped is not here, and neither
// is one the descriptor never reached. The version comes from the provenance a scan recorded, and a
// scanner that reported none is still listed, without one: provenance alone would leave it out, and
// a scanner that ran and found nothing would read as one nobody configured.
func scannersOf(run engine.Result) []scannerUsed {
	used := map[string]*scannerUsed{}
	entry := func(name string) *scannerUsed {
		if _, ok := used[name]; !ok {
			used[name] = &scannerUsed{Name: name}
		}
		return used[name]
	}
	for _, scanners := range run.Reported {
		for _, s := range scanners {
			entry(s)
		}
	}
	for _, name := range sortedControlNames(run) {
		for _, p := range run.Controls[name].Report.Provenance {
			// draugr/scope and its siblings account for the run rather than for a tool.
			if strings.HasPrefix(p.Tool, "draugr/") {
				continue
			}
			if e := entry(p.Tool); e.Version == "" {
				e.Version = p.Version
			}
		}
	}
	// After the provenance, so a version a successful scan recorded is the one kept. Already in
	// order: the engine sorts its failures by scanner and then by where they happened.
	for _, f := range run.FailedScans {
		e := entry(f.Scanner)
		if e.Version == "" {
			e.Version = f.Version
		}
		e.Failed = append(e.Failed, scannerFailure{
			Control: f.Control, Component: f.Component, Kind: f.Kind, Target: f.Target, Detail: f.Detail,
		})
	}
	out := make([]scannerUsed, 0, len(used))
	for _, e := range used {
		out = append(out, *e)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

type scopeInfo struct {
	Components        []string `json:"components,omitempty"`
	Controls          []string `json:"controls,omitempty"`
	SkippedComponents []string `json:"skippedComponents,omitempty"`
}

// suppressedCounts are the excused findings, in the bands they were ranked into.
//
// Absent when nothing was excused, so a document with the block is one where somebody made a
// decision rather than one reporting zero. Total is stated as well as the bands, because the
// interesting question about a suppression is usually how many rather than which band.
type suppressedCounts struct {
	Total int `json:"total"`
	priorityCounts
}

// priorityCounts tallies findings by priority band (present when prioritization ran).
type priorityCounts struct {
	P1 int `json:"p1"`
	P2 int `json:"p2"`
	P3 int `json:"p3"`
	P4 int `json:"p4"`
	// Distinct is how many distinct findings the bands count, present only where it is fewer: a
	// finding several components report is counted once in each, at each component's band
	// (engine.DistinctFindings).
	Distinct int `json:"distinct,omitempty"`
}

// findingReport is one ranked finding, emitted when a minimum priority filter is set.
type findingReport struct {
	Priority string  `json:"priority,omitempty"`
	Level    string  `json:"level"`
	Score    float64 `json:"score,omitempty"`
	Control  string  `json:"control"`
	Tool     string  `json:"tool,omitempty"`
	RuleID   string  `json:"ruleId,omitempty"`
	Message  string  `json:"message,omitempty"`
	Location string  `json:"location,omitempty"`
	// NoLocation says the scanner gave the finding no location, which is why Location is absent.
	NoLocation bool `json:"noLocation,omitempty"`
	// Fingerprint is the finding's identity, the `fingerprint` property of its result in
	// results.sarif and the value an action lists for the findings it clears.
	Fingerprint string `json:"fingerprint,omitempty"`
	// Escalation says why this finding's severity was raised, when exploitability data raised
	// it. A consumer acting on the priority can then say what the priority rests on.
	Escalation *sarif.Escalation `json:"escalation,omitempty"`
	// Exploited names the catalog of observed exploitation that lists this finding, whether or not
	// the listing raised its severity. The action that clears it ranks first in its band on it.
	Exploited *sarif.Match `json:"exploited,omitempty"`
	// DistroStatement is the distribution's own rating of the flaw for the package it built, where the
	// run read one and it holds the band: Debian's security tracker rating the CVE unimportant for the
	// release, with the tracker's page for it. Absent where the run read no such rating.
	DistroStatement *sarif.DistroStatement `json:"distroStatement,omitempty"`
	// CVELookup is the CVE an advisory database lists for a finding that named none, and the record
	// that lists it, so a consumer can tell a CVE the scanner stated from one Draugr looked up.
	CVELookup *sarif.CVELookup `json:"cveLookup,omitempty"`
	// Reachability says whether this project's code can reach the vulnerable code, and carries
	// the call path when it can. Same reason as Escalation, in the other direction: a consumer
	// acting on a band that reachability lowered can say what lowered it.
	Reachability *sarif.Reachability `json:"reachability,omitempty"`
	// Shipped is what the Go binaries built from the finding's go.mod install of its package, where
	// the component's images hold one, so a consumer can say what lowered a band it moved and which
	// image a finding it left alone ships in.
	Shipped *sarif.Shipped `json:"shipped,omitempty"`
	// Rating is the scanner's own rating where it decided the severity, the fields as the scanner
	// wrote them beside the severity they gave. `level` stays the scanner's word, and without this
	// a consumer holding a P1 on a `warning` has nothing to account for it. A `secrets` finding's
	// level is `error`, and its rating holds the level the scanner wrote.
	Rating *sarif.Rating `json:"rating,omitempty"`
	// DistroRating is the distribution's own rating of the flaw in the package it built, where it is
	// lower than the severity of the score, with the distribution's page for the CVE. Never ranked on.
	DistroRating *sarif.DistroRating `json:"distroRating,omitempty"`
	// SeverityFloor is the minimum severity the control holds its findings at, where it raised this
	// one's rating. With escalation and reachability it is the rest of what a consumer needs to
	// recompute the severity the band, and a severity gate, read.
	SeverityFloor sarif.Severity `json:"severityFloor,omitempty"`
	// PriorityCap is why the band was held below what severity and context gave, such as an action
	// actions.lock pins to a commit. Absent where nothing held it down.
	PriorityCap string `json:"priorityCap,omitempty"`
	// Historical says the finding comes from a commit rather than the current tree, so its
	// location is the path the file had in that commit. A consumer without the mark reads a
	// location the checkout lacks as a finding already fixed, when a credential in history is still
	// readable by anyone who can clone.
	Historical bool `json:"historical,omitempty"`
	// Dev says the finding's package is a development dependency, as a scanner that tells the two
	// apart reported it. Absent on a runtime dependency and wherever no scanner said, so absence is
	// not a claim the package ships.
	Dev bool `json:"dev,omitempty"`
	// Provided says the finding's package is supplied by the runtime the application is deployed
	// into, as its pom.xml declares it in provided or system scope. Absent on a dependency the
	// application ships and wherever no manifest said.
	Provided bool `json:"provided,omitempty"`
	// CPEMatch says the scanner matched the finding's package to the advisory only through a CPE
	// built from its name and version. Absent wherever any match used the package's own ecosystem.
	CPEMatch bool `json:"cpeMatch,omitempty"`
	// Own says the finding's package is the project itself, as the dependency file it was found in
	// records it, rather than a dependency. Absent on every package fetched from somewhere else.
	Own bool `json:"own,omitempty"`
	// FixedRelease is the release that clears the finding, absent wherever Draugr chose none
	// (sarif.Package.FixedRelease).
	FixedRelease string `json:"fixedRelease,omitempty"`
	// NonShipping is the kind of directory the finding's file sits under where it holds
	// documentation, examples or tests, or test for a Go test file: docs, example or test. Absent for
	// a finding in shipped code and for a control that does not mark one, such as licenses.
	NonShipping string `json:"nonShipping,omitempty"`
	// Aside is why a counted finding is listed after the rest: generated, tooling, pinned,
	// kernel-headers or write-access. Absent for every other finding.
	Aside string `json:"aside,omitempty"`
	// WriteAccess is what Draugr read in the workflow of a GitHub Actions shell-injection finding:
	// the values its step inserts, where only people with write access set each and the finding is
	// held at P4, or why it keeps its band. Absent on every other finding.
	WriteAccess *sarif.WriteAccess `json:"writeAccess,omitempty"`
	// Scanner is the Draugr scanner that reported the finding, such as trivy-config, as `draugr
	// controls` lists it; tool is the name the tool gives itself. Absent on a finding read from an
	// older results.sarif.
	Scanner string `json:"scanner,omitempty"`
	// Platforms are the platforms, as GOOS/GOARCH, whose build alone holds the code the finding lies
	// in, where a Go analyzer read it in a run for a platform beside the machine's own. Absent for
	// code the machine's own build holds.
	Platforms []string `json:"platforms,omitempty"`
	// Undecided says the finding is a benchmark check the scanner referred to a person rather than
	// decided, so nothing was seen to fail. Absent on every finding a scanner reached a verdict on.
	Undecided bool `json:"undecided,omitempty"`
	// PrivilegeDrop is the line of the image's entrypoint script that starts the application as
	// another user, on a Dockerfile finding that says the image runs as root. Evidence that orders the
	// finding after the rest of its band and leaves the band as it is. Absent on every other finding.
	PrivilegeDrop *sarif.PrivilegeDrop `json:"privilegeDrop,omitempty"`
	// BaseUser is the base image that sets a user other than root, on a Dockerfile finding that says
	// the image runs as root. Evidence that orders the finding as PrivilegeDrop does. Absent on every
	// other finding.
	BaseUser *sarif.BaseUser `json:"baseUser,omitempty"`
	// CWE are the CWE ids of the flaw, where the file the finding was read from states them: a
	// declared converter's, or one of the tool imports that read a CWE. Absent on every other finding.
	CWE []string `json:"cwe,omitempty"`
	// Converter is the declared converter that wrote the finding: its name, contract version, the
	// SHA-256 of the file read, which of Draugr's properties it set, and any raise it asked for.
	// Absent on a finding no converter wrote, so a consumer can tell the properties a converter
	// vouches for from a scanner's own.
	Converter *sarif.Converter `json:"converter,omitempty"`
	// Suppressed says a config.exclude rule set this finding aside, with the reason somebody gave.
	//
	// Kept in the list rather than filtered out of it, which is what "suppress, don't delete"
	// means where a machine reads it: an excused finding stays visible with its justification. It
	// was in this list already and said nothing about itself, so it read as work, which is the
	// half that made it wrong.
	Suppressed *suppressionNote `json:"suppressed,omitempty"`
}

// suppressionNote is why a finding is not being counted as work.
type suppressionNote struct {
	Justification string `json:"justification,omitempty"`
	// Origin says whose decision this was: empty or "saga" for this project's own rule, "vex" for a
	// supplier's claim it accepted, "tool" for a directive written beside the line, "scanner" for
	// an entry in the scanner's own ignore file, and "setting" for a control's setting such as
	// config.controls.sca.devDependencies, which Source then names (sarif.OriginSaga and the rest).
	Origin string `json:"origin,omitempty"`
	// Author, Asserted, Source, StatementID and Digest say where an imported claim came from: who
	// asserted it and when, the document, the statement within it, and the sha256 of the document as
	// read. Source also names the descriptor file a rule was written in, where there are several.
	Author      string `json:"author,omitempty"`
	Asserted    string `json:"asserted,omitempty"`
	Source      string `json:"source,omitempty"`
	StatementID string `json:"statementId,omitempty"`
	Digest      string `json:"digest,omitempty"`
	// EveryVersion says an imported claim gave the package no version, and so covers every one.
	EveryVersion bool `json:"everyVersion,omitempty"`
	// Line is the line in Source a descriptor rule starts at. Source and Line match the rule's
	// entry in descriptor.exclusions, which carries git's record of it.
	Line int `json:"line,omitempty"`
}

// Provenance is what produced a run, as opposed to what it found.
//
// Grouped rather than added as three more parameters: these travel together, and the renderer's
// signature is already long enough that a caller passing them in the wrong order would compile.
type Provenance struct {
	Descriptor *DescriptorRef
	CI         *ci.Context
	// Gate is the policy the verdict was judged against. Absent on a document written by a caller
	// that did not have it, which is why the field it renders is omitted rather than defaulted: a
	// consumer must be able to tell "the gate was the default" from "nobody said".
	Gate *Gate
	// Build is the Draugr that produced the run, and the commit it was built from. Known only to
	// the command that ran, and gone when the process exits.
	Build *Build
	// Actions are the run's findings grouped into things to do. Grouped by the caller, because the
	// grouping is report's and report renders through this package.
	Actions []Action
	// Policy is the pre-flight's check against the organization's policy, nil where none was asked
	// for.
	Policy *PolicyCheck
	// FailedCaveats are the run's caveats of a kind the gate fails on. Decided by the caller,
	// because a caveat is read off the report's own data.
	FailedCaveats []FailedCaveat
	// NotChecked and UnboundImports are the run's caveats of those two kinds, every one of them.
	NotChecked     []NotChecked
	UnboundImports []UnboundImport
	// Found is what the run read from its repositories to turn its controls on, nil where the
	// descriptor named them itself.
	Found []Found
	// ComponentLabels is each declared component's labels by name, with an entry for every
	// component the descriptor declares, labeled or not.
	ComponentLabels map[string]map[string]string
}

// Found is one kind of file a run read from its repositories to decide which controls to turn on.
type Found struct {
	// Kind names what was found, an ecosystem or a kind of file: go, Dockerfile, Terraform. A
	// repository config.detect could not read is a row of kind repository.
	Kind string `json:"kind"`
	// Paths are the files, every one of them, relative to their repository, or joined to its url
	// where the run read more than one.
	Paths []string `json:"paths,omitempty"`
	// Did is what the run did with them, in the words the report prints: the controls and scanners
	// they turned on, each one the run did not run written `<name> off`.
	Did string `json:"did"`
}

// NotChecked is a not-checked caveat: a surface or files the run did not examine.
type NotChecked struct {
	// Component is the component it is about.
	Component string `json:"component,omitempty"`
	// What is the surface, such as hosts or images, or the files, joined into one list.
	What string `json:"what"`
	// Controls are the controls that would have examined a surface, every one of them off. Absent
	// for files, which no control was set to examine.
	Controls []string `json:"controls,omitempty"`
	// Paths are the files What names, every one by its own path. Absent for a surface.
	Paths []string `json:"paths,omitempty"`
	// Reason is why, in the words the report prints.
	Reason string `json:"reason"`
}

// UnboundImport is an unbound-imports caveat: an imported SARIF file that names no commit.
type UnboundImport struct {
	// Component is the component that imported it.
	Component string `json:"component,omitempty"`
	// File is the imported file, as the descriptor names it, or for a service's alerts the service,
	// `Dependabot`.
	File string `json:"file"`
	// Controls are the controls that read it.
	Controls []string `json:"controls,omitempty"`
	// Reason is why, in the words the report prints.
	Reason string `json:"reason"`
}

// ScopedImport is one imported SARIF file in one component where the import did not count every
// finding the file lists as one of its own: a repository's paths: or ignore: left a finding out or
// could not be applied to one, or a finding repeated another exactly and was counted once.
type ScopedImport struct {
	// Component is the component that imported it.
	Component string `json:"component,omitempty"`
	// File is the imported file, as the descriptor names it.
	File string `json:"file"`
	// Controls are the controls that read it.
	Controls []string `json:"controls,omitempty"`
	// OutsidePaths counts the findings left out because their file is outside the paths: of the
	// repository they were placed in.
	OutsidePaths int `json:"outsidePaths,omitempty"`
	// Ignored counts the findings left out because that repository's ignore: matches their file.
	Ignored int `json:"ignored,omitempty"`
	// NotScoped counts the findings kept whole because the file establishes no one repository of the
	// component's, whose scope would apply. They are in the report and counted.
	NotScoped int `json:"notScoped,omitempty"`
	// Folded counts the findings that repeated another of the file's exactly and were counted once.
	Folded int `json:"folded,omitempty"`
}

// scopedImportsOf reads, from the import scanner's provenance, the counts it recorded for each file
// and component, once however many controls read the file: the same file read against the same
// repositories is scoped the same way under each.
func scopedImportsOf(run engine.Result) []ScopedImport {
	var out []ScopedImport
	type key struct{ component, file string }
	at := map[key]int{}
	for _, name := range sortedControlNames(run) {
		for _, p := range run.Controls[name].Report.Provenance {
			if p.Tool != sarif.ImportScanner || len(p.Detail) == 0 {
				continue
			}
			var k key
			for _, f := range p.Fields {
				switch f.Key {
				case "component":
					k.component = f.Value
				case "file", "source":
					// A service's alerts are named by the source and repository in place of a file.
					k.file = f.Value
				}
			}
			var s ScopedImport
			for _, d := range p.Detail {
				n, err := strconv.Atoi(d.Value)
				if err != nil {
					continue
				}
				switch d.Key {
				case sarif.ImportOutsidePaths:
					s.OutsidePaths = n
				case sarif.ImportIgnored:
					s.Ignored = n
				case sarif.ImportNotScoped:
					s.NotScoped = n
				case sarif.ImportFolded:
					s.Folded = n
				}
			}
			if s.OutsidePaths+s.Ignored+s.NotScoped+s.Folded == 0 {
				continue
			}
			i, seen := at[k]
			if !seen {
				s.Component, s.File = k.component, k.file
				i = len(out)
				at[k] = i
				out = append(out, s)
			}
			if !slices.Contains(out[i].Controls, name) {
				out[i].Controls = append(out[i].Controls, name)
			}
		}
	}
	return out
}

// componentLabels is labels with an empty map in place of a component's nil one, so the document
// writes `{}` for a component that declares no labels rather than `null`, which reads as unknown.
func componentLabels(labels map[string]map[string]string) map[string]map[string]string {
	if len(labels) == 0 {
		return nil
	}
	out := make(map[string]map[string]string, len(labels))
	for name, l := range labels {
		if l == nil {
			l = map[string]string{}
		}
		out[name] = l
	}
	return out
}

// FailedCaveat is a caveat whose kind the gate lists in failOnCaveats, so it failed the run as an
// error does, or was accepted as one under --allow-scan-errors.
type FailedCaveat struct {
	// Component is the component it is about.
	Component string `json:"component"`
	// What is the surface, scanner, file or cloud service it names.
	What string `json:"what"`
	// Kind is its kind, as gate.failOnCaveats names it.
	Kind saga.CaveatKind `json:"kind"`
	// Detail is why, in the words the report prints.
	Detail string `json:"detail"`
}

// Build identifies the Draugr that produced a report.
//
// The document already names release.version, which is the version of the software being scanned.
// Nothing in it said which version did the scanning, so two reports a month apart that disagree
// could not be told apart: the code changed, or Draugr did, and the CI logs that would have said
// are long gone.
type Build struct {
	Version string `json:"version,omitempty"`
	Commit  string `json:"commit,omitempty"`
}

// Gate is the policy a verdict was produced under, and whether it decided the exit code.
//
// The policy is norn's own rather than a copy of its four fields: a second declaration of the same
// rule is a second thing to keep true, and the copy is the one that drifts.
type Gate struct {
	Policy norn.Policy
	// Disabled is --no-gate: the verdict is reported and the command still exits 0.
	Disabled bool
	// FailOnCaveats are the kinds of caveat that fail the run as an error does.
	FailOnCaveats []saga.CaveatKind
	// FailOnNew is the threshold at which a finding new since the base scan fails the run, a band
	// or a severity, as config.gate.failOnNew or --fail-on-new set it. Empty where neither did.
	FailOnNew string
	// New is the run's comparison with a base scan, nil where no comparison ran.
	New *NewFindings
	// WholeRun is the outcome of Policy over every finding, on a run the gate on new findings
	// judged instead. Empty on any other run, whose verdict is that outcome.
	WholeRun norn.Verdict
}

// NewFindings is a run's comparison with the base scan it was given.
type NewFindings struct {
	// Base is each repository the base scan read and the revision it read, as the base's SARIF
	// records them.
	Base []sarif.RepositoryRef
	// Introduced are the findings this run reports and the base does not, without a second
	// scanner's copy of one already counted.
	Introduced []sarif.Result
	// Tripped are the introduced findings that met FailOnNew, the ones the gate failed the run on.
	// Empty where none did, and where FailOnNew is empty.
	Tripped []sarif.Result
	// Dropped are the controls the base's descriptor turned on that this run's does not. Each fails
	// the gate on new findings by itself: what the change adds where the control ran was never
	// looked for, so no count of new findings can say the change is clean.
	Dropped []DroppedControl
	// Files are the files outside the descriptor this run adds or reads with other content than the
	// base did, that can set findings aside or change what a scanner finds. Each fails the gate on
	// new findings by itself, as a dropped control does.
	Files []HeldFile
	// Trusted is set where --trust-descriptor-change let this run's descriptor decide: Dropped and
	// Files then say what the base would have held and fail nothing.
	Trusted bool
}

// HeldFile is a file this run adds, or reads with other content than its base did, that can set
// findings aside or change what a scanner finds.
type HeldFile struct {
	// Repository is the URL of the repository whose checkout held a scanner's file, absent for a
	// VEX document or a file a setting names.
	Repository string `json:"repository,omitempty"`
	// Path is the file's path as the run records it.
	Path string `json:"path"`
	// Change is "added" or "changed".
	Change string `json:"change"`
}

// DroppedControl is a control the base scan ran that this run does not.
type DroppedControl struct {
	// Component is the base's component the control was on, absent for a project-wide control.
	Component string `json:"component,omitempty"`
	// Control is the control's name.
	Control string `json:"control"`
}

// gateReport is the gate as the JSON document states it.
type gateReport struct {
	// Threshold is the severity band that fails a control, on a run that gates on severity.
	//
	// Absent on a run that gates on the band, rather than empty: exactly one of this and
	// FailOnPriority is set, because a run asks one question and a document naming both is the
	// contradiction one descriptor field exists to prevent. An empty string would be a severity
	// gate present and set to nothing, which is neither.
	Threshold string `json:"threshold,omitempty"`
	// PerControl are the controls judged against a different band. Only on a severity gate, which
	// is the only kind they refine.
	PerControl map[string]string `json:"perControl,omitempty"`
	// FailOnPriority is the band that fails a control, on a run that gates on the band. Written
	// out including the default, because nothing downstream can look up what our default is.
	FailOnPriority string `json:"failOnPriority,omitempty"`
	// Disabled says the verdict did not decide the exit code, so anything reading that code was
	// told the opposite of what this document says.
	Disabled bool `json:"disabled,omitempty"`
	// FailOnCaveats are the kinds of caveat that fail the run as an error does, as
	// gate.failOnCaveats or --fail-on-caveats named them. Absent when it fails on none.
	FailOnCaveats []saga.CaveatKind `json:"failOnCaveats,omitempty"`
	// FailOnNew is the gate on new findings in force, from gate.failOnNew or --fail-on-new. Absent
	// when neither set it.
	FailOnNew string `json:"failOnNew,omitempty"`
	// New is the comparison with a base scan, present only when one ran. FailOnNew present and New
	// absent is a gate on new findings that was asked for and had no base to apply to.
	New *newReport `json:"new,omitempty"`
	// WholeRun is the outcome of the threshold above over every finding, pass or fail, on a run
	// whose verdict new.verdict decided. Kept so the document answers how the whole run stands
	// against its own gate, which the top-level verdict of such a run does not say. Absent on any
	// other run, where the top-level verdict is that outcome.
	WholeRun string `json:"wholeRun,omitempty"`
}

// newReport is the comparison with a base scan as the JSON document states it.
type newReport struct {
	Base baseReport `json:"base"`
	// Introduced counts the new findings by band.
	Introduced priorityCounts `json:"introduced"`
	// Dropped are the controls the base ran and this run does not, absent where there are none.
	Dropped []DroppedControl `json:"dropped,omitempty"`
	// Files are the files outside the descriptor this run adds or changes that can set findings
	// aside or change what a scanner finds, absent where there are none.
	Files []HeldFile `json:"files,omitempty"`
	// DescriptorChangeTrusted is true where --trust-descriptor-change let this run's descriptor
	// decide, so a dropped control fails nothing and the ranking and exclusions are this run's.
	DescriptorChangeTrusted bool `json:"descriptorChangeTrusted,omitempty"`
	// Verdict is the gate on new findings' outcome, pass or fail. Absent where no threshold was
	// set: the comparison is then reported and decides nothing, and a verdict nobody asked for
	// would be one the document invented.
	Verdict string `json:"verdict,omitempty"`
}

// baseReport identifies the scan a run was compared against, by what that scan's SARIF records.
type baseReport struct {
	// Commit is the revision the base read, where it read one repository. Absent where it read
	// several, whose revisions differ, so that no one of them is reported as the base's.
	Commit string `json:"commit,omitempty"`
	// Repositories is each repository the base read and its revision, in the shape of the
	// document's own repositories.
	Repositories []sarif.RepositoryRef `json:"repositories,omitempty"`
}

// describeNew renders a comparison with a base scan, nil where none ran.
func describeNew(n *NewFindings, failOnNew string) *newReport {
	if n == nil {
		return nil
	}
	out := &newReport{Base: baseReport{Repositories: n.Base, Commit: oneRevision(n.Base)}, Dropped: n.Dropped,
		Files: n.Files, DescriptorChangeTrusted: n.Trusted}
	for _, f := range n.Introduced {
		switch prioritization.Priority(f.Priority) {
		case prioritization.P1:
			out.Introduced.P1++
		case prioritization.P2:
			out.Introduced.P2++
		case prioritization.P3:
			out.Introduced.P3++
		case prioritization.P4:
			out.Introduced.P4++
		}
	}
	if failOnNew != "" {
		out.Verdict = string(norn.Pass)
		if len(n.Tripped) > 0 || (len(n.Dropped)+len(n.Files) > 0 && !n.Trusted) {
			out.Verdict = string(norn.Fail)
		}
	}
	return out
}

// oneRevision is the revision every repository was read at, or empty where they were read at
// several, or one of them at a revision git could not report.
//
// Every entry has to agree. One repository spelled two ways, `…/api.git` and `…/api`, is two
// entries at one revision and still one commit; two repositories are two commits, and naming
// either as the base's would report one of them as the whole.
func oneRevision(repos []sarif.RepositoryRef) string {
	rev := ""
	for _, r := range repos {
		if r.Revision == "" || (rev != "" && r.Revision != rev) {
			return ""
		}
		rev = r.Revision
	}
	return rev
}

// describeGate renders the gate, filling in the default threshold rather than emitting an empty
// band. An unset threshold is our default, not an absent rule, and a reader cannot tell the two
// apart from a blank.
func describeGate(g *Gate) *gateReport {
	if g == nil {
		return nil
	}
	// One of the two, never both. An empty FailOn does not mean "the default severity" any more,
	// it means this run asks the other question, and filling in a threshold there wrote a document
	// claiming a severity gate that was not in force beside the band that was. The console said
	// `Gate: fails on P1.` and the document said `{"threshold":"high","failOnPriority":"P1"}`,
	// which is the contradiction one field exists to prevent, reintroduced one layer down.
	out := &gateReport{
		Disabled: g.Disabled, FailOnCaveats: g.FailOnCaveats,
		FailOnNew: g.FailOnNew, New: describeNew(g.New, g.FailOnNew),
		WholeRun: string(g.WholeRun),
	}
	if g.Policy.GatesOnSeverity() {
		out.Threshold = string(g.Policy.FailOn)
	} else {
		band := g.Policy.PriorityBand()
		if band == "" {
			band = norn.DefaultPriority
		}
		out.FailOnPriority = band
	}
	// Whichever half the gate reads. A per-control threshold in the other vocabulary decides
	// nothing, so writing it here would be the document claiming a rule fired that did not.
	applied := map[string]string{}
	if g.Policy.GatesOnSeverity() {
		for name, sev := range g.Policy.PerControl {
			if sev != "" {
				applied[name] = string(sev)
			}
		}
	} else {
		for name, band := range g.Policy.PerControlBand {
			if band != "" {
				applied[name] = band
			}
		}
	}
	if len(applied) > 0 {
		out.PerControl = applied
	}
	return out
}

// DescriptorRef identifies the descriptor a run was produced from.
//
// Both halves are needed and neither substitutes for the other: Digest says whether two runs were
// asked the same question, and Sources says which files that question was assembled from.
type DescriptorRef struct {
	// Digest is over the merged, environment-substituted descriptor, serialized canonically.
	//
	// No file on disk has this content. A digest over the root file alone would call two runs
	// identical when a fragment between them changed, and different when a comment moved.
	Digest string `json:"digest,omitempty"`
	// Sources are the files it was assembled from, root first.
	Sources []DescriptorSource `json:"sources,omitempty"`
	// Effective is the merged, environment-substituted descriptor as YAML. The same bytes Digest is
	// taken over.
	//
	// Sent because a digest is worth nothing to somebody who cannot reproduce it, and because the
	// question a reader actually has is "what did this run apply", which no list of filenames
	// answers. It holds less than the report beside it: the findings, their locations and every
	// suppression's reason are already in that, and a descriptor never carries a
	// credential. The schema has no field for one, only for the name of a variable.
	//
	// A few kilobytes against a report that is already larger.
	Effective string `json:"effective,omitempty"`
	// Contributed names the fragments each control setting came from, keyed "control.option", for
	// the settings a fragment is allowed to carry, and the configuration file behind each control
	// default that reached the descriptor, keyed by the setting's dotted path.
	//
	// Sources says which files were merged and Effective says what the merged descriptor holds.
	// Neither answers which of those files expects an identity nobody reading the root descriptor
	// declared, and that is the question a reviewer of an included policy is asking. Nor which
	// value in Effective no committed file holds, because a configuration file outside the
	// repository supplied it.
	//
	// Absent when every setting came from the descriptor itself, which is the ordinary case.
	Contributed map[string][]string `json:"contributed,omitempty"`
	// Exclusions are the merged descriptor's config.exclude entries, in its order: where each is
	// written, and what git's history says about that line.
	Exclusions []Exclusion `json:"exclusions,omitempty"`
}

// Exclusion is one config.exclude entry: every field it sets, the file and line it is written at,
// and git's record of who last changed it.
//
// The record of who set a finding aside is the repository's history of the entry. The report carries it where the history is reliable and says why where it
// is not, so a platform reading the report can show it without the checkout.
//
// The entry's own fields travel with it because a reason is only auditable against what it
// matches: "fixtures hold fake credentials" is a claim about some paths and some rules, and a
// reader holding the report and not the descriptor has no other way to see which.
type Exclusion struct {
	// Source is the descriptor or fragment, named as results.sarif's suppression `source` names it,
	// and Line the line the entry starts at. Together they match a suppressed finding's `source`
	// and `line`.
	Source string `json:"source"`
	Line   int    `json:"line,omitempty"`
	// Rules and Paths are the entry's matchers as written, wildcards and trailing slashes kept.
	Rules []string `json:"rules,omitempty"`
	Paths []string `json:"paths,omitempty"`
	// Reason is the entry's reason, so a reader can tell one entry from the next.
	Reason string `json:"reason"`
	// Expires is the entry's expiry date, YYYY-MM-DD, absent where it sets none.
	Expires string `json:"expires,omitempty"`
	// VEX is the claim the entry makes for `--report vex`, absent where it makes none.
	VEX *ExclusionVEX `json:"vex,omitempty"`
	// GitHistory is what git's history says about the entry. Absent where nobody asked, as a caller
	// building a report from a model does.
	GitHistory *saga.LineHistory `json:"gitHistory,omitempty"`
}

// ExclusionVEX is an exclusion's `vex` block: the status it claims, and the justification from
// VEX's vocabulary where it gives one.
type ExclusionVEX struct {
	Status        string `json:"status"`
	Justification string `json:"justification,omitempty"`
}

// DescriptorSource is one file a descriptor was assembled from.
type DescriptorSource struct {
	// Path is the file as the descriptor that named it wrote it. A configuration file is named as
	// `draugr config show` names it: from the working directory, or from the home directory.
	Path string `json:"path,omitempty"`
	// Config marks a configuration file that supplied control defaults, by where it was found:
	// machine, project, --config or DRAUGR_CONFIG. Contributed names the settings it supplied.
	Config string `json:"config,omitempty"`
	// URL, Revision and Resolved locate a fragment fetched from another repository. Revision is what
	// was asked for and Resolved is the commit that turned out to be, a branch moves, so only the
	// second makes the run reproducible.
	URL      string `json:"url,omitempty"`
	Revision string `json:"revision,omitempty"`
	Resolved string `json:"resolved,omitempty"`
	// Digest is over the file as committed, before ${{ VAR }} substitution: it answers "is this
	// the same file somebody reviewed", which is a question about the text, not the run.
	Digest string `json:"digest,omitempty"`
	// Root marks the descriptor the resolution started from.
	Root bool `json:"root,omitempty"`
}

// DescriptorFrom renders a resolution as the report's descriptor block, or nil when there was
// none, a scan driven entirely from flags has no descriptor to record, and an empty block would
// claim otherwise.
func DescriptorFrom(res *saga.Resolved) *DescriptorRef {
	if res == nil || len(res.Sources) == 0 {
		return nil
	}
	out := &DescriptorRef{
		Digest:    res.Digest(),
		Effective: res.Effective(),
		Sources:   make([]DescriptorSource, 0, len(res.Sources)),
	}
	for _, s := range res.Sources {
		out.Sources = append(out.Sources, DescriptorSource{
			Path: s.Path, Config: s.Config, URL: s.URL, Revision: s.Revision, Resolved: s.Resolved,
			Digest: s.Digest, Root: s.Root,
		})
	}
	if res.Model != nil && len(res.Model.Config.ControlSources) > 0 {
		out.Contributed = make(map[string][]string, len(res.Model.Config.ControlSources))
		for setting, files := range res.Model.Config.ControlSources {
			out.Contributed[setting] = append([]string(nil), files...)
		}
	}
	if res.Model != nil {
		out.Exclusions = ExclusionsFrom(res.Model.Config.Exclude)
	}
	return out
}

// ExclusionsFrom renders exclusion rules as the report's descriptor.exclusions, or nil for none.
func ExclusionsFrom(rules []saga.ExcludeRule) []Exclusion {
	if len(rules) == 0 {
		return nil
	}
	out := make([]Exclusion, 0, len(rules))
	for _, r := range rules {
		e := Exclusion{
			Source: r.Source, Line: r.Line, Reason: r.Reason, Expires: r.Expires,
			Rules: slices.Clone(r.Rules), Paths: slices.Clone(r.Paths),
		}
		if r.VEX != nil {
			e.VEX = &ExclusionVEX{Status: r.VEX.Status, Justification: r.VEX.Justification}
		}
		if r.History != nil {
			h := *r.History
			e.GitHistory = &h
		}
		out = append(out, e)
	}
	return out
}

// FeedProvenance is one exploitability dataset as a run saw it: where it came from, when, and
// whether it was already older than the run allowed for.
type FeedProvenance struct {
	Name      string     `json:"name"`
	URL       string     `json:"url,omitempty"`
	FetchedAt *time.Time `json:"fetchedAt,omitempty"`
	SHA256    string     `json:"sha256,omitempty"`
	Stale     bool       `json:"stale,omitempty"`
}

// releaseInfo is what was assessed. Its version, and nothing else: what a release is called is
// the project's name, and it is `project` at the top of this document.
type releaseInfo struct {
	Version string `json:"version"`
}

type controlReport struct {
	Name    string `json:"name"`
	Verdict string `json:"verdict"`
	// Highest is the most severe ranked severity among the control's judged findings: the severity
	// printed beside each band, after the control's minimum severity and every signal, and the value
	// a severity gate compared against threshold.
	Highest         string `json:"highest"`
	HighestPriority string `json:"highestPriority,omitempty"`
	Threshold       string `json:"threshold"`
	Errors          int    `json:"errors"`
	Warnings        int    `json:"warnings"`
	Notes           int    `json:"notes"`
	Total           int    `json:"total"`
	// ScanErrors are what stopped this control finishing, in the scanner's own words.
	//
	// Present is the whole signal; there is no separate flag saying so. A run that failed because a
	// scanner never started and one that failed on what it found are the same `fail` above, and they
	// call for different things. The first is a broken pipeline, the second is work. When this is set
	// the counts describe what the scanners that did run found, which is not the same as what is
	// there.
	ScanErrors []string `json:"scanErrors,omitempty"`
	// Reported names the scanners that returned a report for this control, the ones its counts come
	// from. Present beside scanErrors only, and absent where no scanner reported, so a clean run's
	// document is unchanged.
	Reported []string `json:"reported,omitempty"`
}

// controlVerdict is a control's verdict as the document states it. A control with a scan error
// fails whatever the scanners that did run found, because their counts describe part of what was
// asked, and the console marks the same control ERROR from the same fact.
func controlVerdict(run engine.Result, control string, judged norn.Verdict) string {
	if run.Incomplete(control) {
		return string(norn.Fail)
	}
	return string(judged)
}

// reportedBeside is the scanners that reported for control, on a control with a scan error only.
func reportedBeside(run engine.Result, control string) []string {
	if !run.Incomplete(control) {
		return nil
	}
	return run.Reported[control]
}

// notMeasuredReport is a job that was planned and then not run.
type notMeasuredReport struct {
	Control   string `json:"control"`
	Scanner   string `json:"scanner"`
	Component string `json:"component,omitempty"`
	Reason    string `json:"reason"`
}

type dependencyFilesReport struct {
	Component string `json:"component,omitempty"`
	Control   string `json:"control"`
	// Scanners are the scanners that accounted for what they read.
	Scanners []string `json:"scanners"`
	// Read counts the files at least one of them took every package from. Always 0 for iac, whose
	// scanner lists only the Terraform files calling a module it could not load.
	Read int `json:"read"`
	// Unread are the files they did not read in full, those read in part marked Partly. A file is
	// counted once, under Read or under Unread.
	Unread []unreadFileReport `json:"unread,omitempty"`
	// Missed are the files a scanner read no packages from where another of these scanners read
	// them, one entry per file and scanner. Read counts them and Unread does not list them.
	Missed []missedFileReport `json:"missed,omitempty"`
	// DraugrOutput are the files none of them read that an earlier Draugr run wrote, a report in a
	// folder holding a report Draugr wrote, each with its reason. A record, not a caveat: the gate
	// does not count them, and neither Read nor Unread does.
	DraugrOutput []unreadFileReport `json:"draugrOutput,omitempty"`
}

type unreadChecksReport struct {
	Component string   `json:"component,omitempty"`
	Control   string   `json:"control"`
	Service   string   `json:"service"`
	Checks    []string `json:"checks"`
	// PartlyRead are the checks that returned results from the reads they were allowed: their
	// findings are in the report, and they are not decided.
	PartlyRead []string `json:"partlyRead,omitempty"`
	Reason     string   `json:"reason"`
	// Kind is the reason's kind: "denied", a read the credential was refused, or "precondition", one
	// the account cannot answer. Absent where the scanner does not say.
	Kind string `json:"kind,omitempty"`
}

type unsettledCheckReport struct {
	Component string `json:"component,omitempty"`
	Control   string `json:"control"`
	Scanner   string `json:"scanner"`
	// RuleID is the rule the check reports under, as config.exclude takes it.
	RuleID   string `json:"ruleId"`
	Title    string `json:"title,omitempty"`
	Location string `json:"location"`
	// Kind is why it was not decided: "manual", a check the benchmark leaves to a person, or
	// "no-resources", one with nothing of its kind to check.
	Kind       string           `json:"kind"`
	Suppressed *suppressionNote `json:"suppressed,omitempty"`
}

type unreadFileReport struct {
	Repository string `json:"repository,omitempty"`
	Path       string `json:"path"`
	Reason     string `json:"reason"`
	// Partly marks a file the scans took some packages from and not all; Reason says what was left.
	Partly bool `json:"partly,omitempty"`
	// Extent is "no-code" for a file with no code to check and "not-fully-traced" for one the scanner
	// opened and stopped tracing data through. Absent for every other unread file.
	Extent string `json:"extent,omitempty"`
}

// missedFileReport is a dependency file one scanner of a control read no packages from while
// another scanner of the control read it. A record, not a caveat: the gate does not count it.
type missedFileReport struct {
	Repository string `json:"repository,omitempty"`
	Path       string `json:"path"`
	Scanner    string `json:"scanner"`
	Reason     string `json:"reason"`
}

type statsInfo struct {
	Jobs      int `json:"jobs"`
	Scans     int `json:"scans"`
	CacheHits int `json:"cacheHits"`
	// Cache says what a reused finding rests on. Counts alone cannot: a run told not to cache and
	// a run whose every entry had expired both report zero hits, and they are not the same run.
	Cache       cacheInfo `json:"cache"`
	Deduped     int       `json:"deduped"`
	Concurrency int       `json:"concurrency"`

	// DurationMs is wall-clock for the run, ByControlMs is each control's job time summed
	// across its jobs, and ToolWaitsMs is time spent queueing for a tool's own cache instead of
	// scanning. Milliseconds, named in the key: a bare number of unstated units is a figure a
	// consumer has to guess at, and the guess is silent when it is wrong.
	//
	// Here rather than on each control row because "why did this take so long" is one question,
	// and answering it from three places means correlating them first. The console and the HTML
	// report have shown these since the engine started recording them; this document is what CI
	// keeps, which makes it the copy anyone still has when they come to ask.
	//
	// Wall-clock and the per-control sum are different numbers and neither substitutes: jobs run
	// concurrently, so the parts add up to more than the whole. The sum is what identifies the
	// control worth looking at; the wall-clock is what the person waited.
	//
	// Omitted rather than zero when the engine did not record them. Zero milliseconds is a claim that
	// a run took no time, which is never true, unlike `cacheHits: 0`, where zero is a measurement and
	// belongs in the document.
	DurationMs  int64            `json:"durationMs,omitempty"`
	ByControlMs map[string]int64 `json:"byControlMs,omitempty"`
	ToolWaitsMs map[string]int64 `json:"toolWaitsMs,omitempty"`
	// OrderWaitsMs is time each scanner's jobs waited for other jobs before starting, in
	// milliseconds, keyed by the scanner that waited: for other scanners' jobs on the same target to
	// finish (ReadsAfter), or for another job to release a resource both use whole (Exclusive).
	OrderWaitsMs map[string]int64 `json:"orderWaitsMs,omitempty"`
	// DataRefresh is each scanner's data refresh before the jobs started, in milliseconds. Part of
	// durationMs, and on a run that downloaded a database usually most of what it took beyond the
	// run before.
	DataRefresh []dataRefresh `json:"dataRefresh,omitempty"`
	// PeakToolMemoryBytes is the largest resident memory any single tool process reached, not a
	// sum. Omitted where the platform does not report it.
	PeakToolMemoryBytes uint64 `json:"peakToolMemoryBytes,omitempty"`
	// PeakDraugrMemoryBytes is the largest resident memory Draugr's own process reached, the tools
	// left out. Omitted where the platform does not report it.
	PeakDraugrMemoryBytes uint64 `json:"peakDraugrMemoryBytes,omitempty"`
	// JobMemory is each job's largest tool process, for the jobs that ran a tool.
	JobMemory []jobMemory `json:"jobMemory,omitempty"`
}

// jobMemory is the largest resident memory one tool process of a job reached.
type jobMemory struct {
	Scanner   string `json:"scanner"`
	Control   string `json:"control"`
	Component string `json:"component,omitempty"`
	Kind      string `json:"kind,omitempty"`
	Target    string `json:"target,omitempty"`
	PeakBytes uint64 `json:"peakBytes"`
}

// dataRefresh is one scanner's data refresh: the data, how long it took, and whether it failed.
type dataRefresh struct {
	Scanner string   `json:"scanner"`
	Data    []string `json:"data,omitempty"`
	Ms      int64    `json:"ms"`
	Failed  bool     `json:"failed,omitempty"`
}

// cacheInfo describes the cache a run was given and what it took from it.
//
// Together these answer the question a reused finding raises, which is whether to believe it: a
// result reused from a day-old entry restored out of another branch's archive is a different claim
// from one written an hour ago on this machine.
type cacheInfo struct {
	// Enabled is the fact the counts cannot carry. Everything else is meaningless without it.
	Enabled bool `json:"enabled"`
	// Dir is the directory as it was given, neither resolved nor probed. Enough to recognize a CI
	// cache from a local one; what restored an archive into it is the pipeline's fact.
	Dir string `json:"dir,omitempty"`
	// TTL is how long an entry stays usable. Empty when there is no expiry, which `--cache-ttl 0`
	// selects and which means a hit has no upper bound on its age.
	TTL string `json:"ttl,omitempty"`
	// ReadOnly reports a cache this run served from and did not write to.
	ReadOnly bool `json:"readOnly,omitempty"`
	// Hits repeats cacheHits inside the object so a consumer reading only this key has the count
	// beside the caveats that qualify it.
	Hits int `json:"hits"`
	// OldestHit is when the oldest reused entry was written. An instant rather than an age,
	// because a duration is true only at the moment it is computed and a report is read later.
	OldestHit *time.Time `json:"oldestHit,omitempty"`
	// Unpinned names targets whose reused result could not be content-addressed, today images the
	// descriptor identifies by a tag alone. Such a hit is right about its key and possibly wrong
	// about the image: the tag can have been rebuilt since, and nothing in the reused report says
	// so.
	Unpinned []string `json:"unpinned,omitempty"`
}

// cacheInfoFrom renders what the engine recorded about the cache.
//
// An absent description means no cache was configured, which is reported as such rather than as an
// empty object: `enabled: false` is an answer, and a missing key is not.
func cacheInfoFrom(st engine.Stats) cacheInfo {
	if st.Cache == nil {
		return cacheInfo{}
	}
	out := cacheInfo{
		Enabled:  true,
		Dir:      st.Cache.Dir,
		ReadOnly: st.Cache.ReadOnly,
		Hits:     st.CacheHits,
		Unpinned: st.UnpinnedCacheHits,
	}
	if st.Cache.TTL > 0 {
		out.TTL = st.Cache.TTL.String()
	}
	if !st.OldestCacheHit.IsZero() {
		at := st.OldestCacheHit.UTC()
		out.OldestHit = &at
	}
	return out
}

// millis converts a duration for the report, rounding rather than truncating.
//
// Rounding because truncation reports anything under a millisecond as 0, and a 0 inside a map
// whose presence means "measured" reads as "took no time" rather than "too fast to matter".
func millis(d time.Duration) int64 {
	if d <= 0 {
		return 0
	}
	return int64(d.Round(time.Millisecond) / time.Millisecond)
}

// millisBy converts a per-key duration map, dropping nothing: a control that ran is a control
// with a time, and omitting the fast ones would make the map read as a partial list.
func millisBy(in map[string]time.Duration) map[string]int64 {
	if len(in) == 0 {
		return nil
	}
	out := make(map[string]int64, len(in))
	for k, d := range in {
		out[k] = millis(d)
	}
	return out
}

// RenderJSON writes a JSON evidence summary combining the run result and the verdict.
// Controls are emitted in name order for stable output. When minPriority is non-empty (e.g.
// "P2"), a ranked `findings` list of findings at or above that band is included; priority
// counts are always included when the run was prioritized.
func RenderJSON(w io.Writer, release saga.Release, run engine.Result, verdict norn.Result, minPriority string) error {
	return RenderJSONWith(w, release, run, verdict, minPriority, sarif.MarshalOptions{})
}

// RenderJSONWith is RenderJSON with marshaling options; Compact drops the indentation.
func RenderJSONWith(w io.Writer, release saga.Release, run engine.Result, verdict norn.Result, minPriority string, opts sarif.MarshalOptions) error {
	return RenderJSONWithFeeds(w, release, run, verdict, minPriority, nil, opts)
}

// RenderJSONWithFeeds is RenderJSONWith plus the exploitability datasets the run used.
//
// Deprecated: use RenderJSONFor, which carries the project. This one emits a document naming no
// project at all, a platform files it under nothing, and there is no longer a release name for one
// to fall back to.
func RenderJSONWithFeeds(w io.Writer, release saga.Release, run engine.Result, verdict norn.Result, minPriority string, feeds []FeedProvenance, opts sarif.MarshalOptions) error {
	return RenderJSONFor(w, "", release, run, verdict, minPriority, feeds, opts, Provenance{})
}

// RenderJSONFor is RenderJSONWithFeeds with the project the run belongs to.
//
// A separate function rather than another parameter on the three above, which are kept for callers
// outside this repository and say what they leave out.
func RenderJSONFor(w io.Writer, project string, release saga.Release, run engine.Result, verdict norn.Result, minPriority string, feeds []FeedProvenance, opts sarif.MarshalOptions, prov Provenance) error {
	doc := jsonReport{
		Draugr:          prov.Build,
		Scanners:        scannersOf(run),
		Descriptor:      prov.Descriptor,
		ComponentLabels: componentLabels(prov.ComponentLabels),
		CI:              prov.CI,
		Project:         project,
		Release:         releaseInfo{Version: release.Version},
		Verdict:         string(verdict.Verdict),
		Scope:           scopeOf(run),
		Gate:            describeGate(prov.Gate),
		Actions:         prov.Actions,
		Policy:          prov.Policy,
		FailedCaveats:   prov.FailedCaveats,
		NotChecked:      prov.NotChecked,
		Found:           prov.Found,
		UnboundImports:  prov.UnboundImports,
		ScopedImports:   scopedImportsOf(run),
		ScannerData:     ScannerDataFrom(run.Stats.Data),
		Stats: statsInfo{
			Jobs:         run.Stats.Jobs,
			Scans:        run.Stats.Scans,
			CacheHits:    run.Stats.CacheHits,
			Cache:        cacheInfoFrom(run.Stats),
			Deduped:      run.Stats.Deduped,
			Concurrency:  run.Stats.Concurrency,
			DurationMs:   millis(run.Stats.Duration),
			ByControlMs:  millisBy(run.Stats.ByControl),
			ToolWaitsMs:  millisBy(run.Stats.ToolWaits),
			OrderWaitsMs: millisBy(run.Stats.OrderWaits),
			DataRefresh:  dataRefreshFrom(run.Stats.DataRefresh),

			PeakToolMemoryBytes:   run.Stats.PeakToolMemory,
			PeakDraugrMemoryBytes: run.Stats.PeakOwnMemory,
			JobMemory:             jobMemoryFrom(run.Stats.JobMemory),
		},
	}
	doc.UnlistedSetAsides = run.Unlisted
	seen := make(map[string]bool, len(verdict.Controls))
	for _, oc := range verdict.Controls {
		seen[oc.Control] = true
		doc.Controls = append(doc.Controls, controlReport{
			Name:            oc.Control,
			Verdict:         controlVerdict(run, oc.Control, oc.Verdict),
			Highest:         string(oc.Highest),
			HighestPriority: oc.HighestPriority,
			Threshold:       string(oc.Threshold),
			Errors:          oc.Counts.Error,
			Warnings:        oc.Counts.Warning,
			Notes:           oc.Counts.Note,
			Total:           oc.Counts.Total(),
			ScanErrors:      run.ScanErrors[oc.Control],
			Reported:        reportedBeside(run, oc.Control),
		})
	}
	// A control that produced nothing at all has no outcome to attach to, so listing only the
	// outcomes drops it entirely, and a consumer counting controls sees a shorter list rather than a
	// failure. That is the whole complaint this document exists to answer, so it is listed with the
	// counts it truly has: none.
	for _, name := range sortedControls(run.ScanErrors) {
		if seen[name] {
			continue
		}
		doc.Controls = append(doc.Controls, controlReport{
			Name:       name,
			Verdict:    controlVerdict(run, name, norn.Fail),
			Highest:    string(sarif.LevelNone),
			ScanErrors: run.ScanErrors[name],
			Reported:   reportedBeside(run, name),
		})
	}
	sort.Slice(doc.Controls, func(i, j int) bool { return doc.Controls[i].Name < doc.Controls[j].Name })

	for _, sk := range run.Skipped {
		doc.NotMeasured = append(doc.NotMeasured, notMeasuredReport{
			Control: sk.Control, Scanner: sk.Scanner, Component: sk.Component, Reason: sk.Reason,
		})
	}
	doc.Targets = run.Targets
	doc.Effects = effectsOf(run)
	doc.SBOMs = sbomsOf(run)

	for _, cov := range run.Inputs {
		files := dependencyFilesReport{
			Component: cov.Component, Control: cov.Control, Scanners: cov.Scanners, Read: cov.Read,
		}
		for _, u := range cov.Unread {
			if u.Partly {
				files.Read-- // the engine counts a file read in part as read; here it is counted once
			}
			files.Unread = append(files.Unread, unreadFileReport{
				Repository: u.Repository, Path: u.Path, Reason: u.Reason, Partly: u.Partly, Extent: string(u.Extent),
			})
		}
		for _, m := range cov.Missed {
			files.Missed = append(files.Missed, missedFileReport{
				Repository: m.Repository, Path: m.Path, Scanner: m.Scanner, Reason: m.Reason,
			})
		}
		for _, o := range cov.DraugrOutput {
			files.DraugrOutput = append(files.DraugrOutput, unreadFileReport{Repository: o.Repository, Path: o.Path, Reason: o.Reason})
		}
		doc.DependencyFiles = append(doc.DependencyFiles, files)
	}

	for _, g := range run.UnreadChecks {
		doc.UnreadChecks = append(doc.UnreadChecks, unreadChecksReport{
			// An empty list rather than null where every check of the service was read in part.
			Component: g.Component, Control: g.Control, Service: g.Group, Checks: append([]string{}, g.Checks...),
			PartlyRead: g.PartlyRead, Reason: g.Reason, Kind: g.Kind,
		})
	}

	names := make([]string, 0, len(run.Controls))
	for name := range run.Controls {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		for _, u := range run.Controls[name].Report.UnsettledChecks {
			doc.UnsettledChecks = append(doc.UnsettledChecks, unsettledCheckReport{
				Component: u.Component, Control: name, Scanner: u.Scanner, RuleID: u.RuleID,
				Title: u.Title, Location: u.Location, Kind: u.Kind,
				Suppressed: suppressionOf(sarif.Result{Suppression: u.Suppression}),
			})
		}
	}

	doc.Priorities, doc.Suppressed, doc.Findings = summarizePriorities(run, minPriority)
	doc.Exploitability = feeds
	doc.Consulted = run.Consulted
	doc.Reachability = reachabilityOf(run)

	reports := make([]sarif.Report, 0, len(run.Controls))
	for _, cr := range run.Controls {
		reports = append(reports, cr.Report)
	}
	doc.Repositories = sarif.RepositoriesIn(reports)
	sort.Slice(doc.Repositories, func(i, j int) bool {
		if doc.Repositories[i].URL != doc.Repositories[j].URL {
			return doc.Repositories[i].URL < doc.Repositories[j].URL
		}
		return doc.Repositories[i].Revision < doc.Repositories[j].Revision
	})

	enc := json.NewEncoder(w)
	if !opts.Compact {
		enc.SetIndent("", "  ")
	}
	return enc.Encode(doc)
}

// summarizePriorities tallies findings by priority band and, when minPriority is set, builds
// a ranked list of findings at or above it. Returns nil counts when the run was not
// prioritized (no finding carries a priority).
//
// Counted over what the gate judges, which is what every other counter in this codebase already
// does and this one did not. `Counts()` skips a suppressed finding and a second scanner's copy of
// one already counted, with the reasoning written beside it; `highestPriority` in the gate skips
// both; this counted everything. So one document could say a project had a P1, that the gate fails
// on P1, and that the verdict was pass, all three correct and reading as a contradiction.
//
// Excused findings are counted apart rather than dropped. An exclusion keeps a finding in the
// report with the reason somebody gave, and a summary that loses it entirely is the deletion that
// exclusion exists to avoid, the count just stops being mixed in with the work.
func summarizePriorities(run engine.Result, minPriority string) (*priorityCounts, *suppressedCounts, []findingReport) {
	var counts priorityCounts
	var excused suppressedCounts
	var findings []findingReport
	prioritized := false
	minRank := prioritization.Priority(minPriority).Rank()

	for _, name := range sortedControlNames(run) {
		for _, res := range run.Controls[name].Report.Results {
			if res.Priority == "" {
				continue
			}
			prioritized = true
			// A second scanner's copy of a flaw already counted. Skipped outright rather than
			// counted apart: it is not a finding anybody set aside, it is one already in the
			// number above under the other tool's rule id, and reporting one vulnerability as two
			// is the arithmetic that makes a backlog look worse than the system is.
			if res.Correlated() {
				continue
			}
			into := &counts
			if res.Suppressed() {
				into = &excused.priorityCounts
				excused.Total++
			}
			switch prioritization.Priority(res.Priority) {
			case prioritization.P1:
				into.P1++
			case prioritization.P2:
				into.P2++
			case prioritization.P3:
				into.P3++
			case prioritization.P4:
				into.P4++
			}
			if minRank > 0 && prioritization.Priority(res.Priority).Rank() >= minRank {
				findings = append(findings, toFinding(name, res))
			}
		}
	}
	if !prioritized {
		return nil, nil, nil
	}
	sortFindings(findings)
	if n := engine.DistinctFindings(run.Controls); n < counts.P1+counts.P2+counts.P3+counts.P4 {
		counts.Distinct = n
	}
	if excused.Total == 0 {
		return &counts, nil, findings
	}
	return &counts, &excused, findings
}

func toFinding(control string, res sarif.Result) findingReport {
	loc := res.Location.URI
	if loc != "" && res.Location.StartLine > 0 {
		loc = fmt.Sprintf("%s:%d", loc, res.Location.StartLine)
	}
	return findingReport{
		Suppressed:      suppressionOf(res),
		Priority:        res.Priority,
		Level:           string(res.Level),
		Score:           res.Score,
		Control:         control,
		Tool:            res.Tool,
		Scanner:         res.Scanner,
		RuleID:          res.RuleID,
		Message:         res.Message,
		Location:        loc,
		NoLocation:      loc == "",
		Fingerprint:     res.Fingerprint(),
		Escalation:      res.Escalation,
		Exploited:       res.Exploited,
		CVELookup:       res.CVELookup,
		Reachability:    res.Reachability,
		Shipped:         res.Shipped,
		Rating:          res.Rating,
		DistroRating:    res.DistroRating,
		SeverityFloor:   res.SeverityFloor,
		PriorityCap:     res.PriorityCap,
		Historical:      res.Historical,
		Dev:             res.Package != nil && res.Package.Dev,
		Provided:        res.Package != nil && res.Package.Provided,
		CPEMatch:        res.Package != nil && res.Package.CPEMatch,
		Own:             res.Package != nil && res.Package.Own,
		FixedRelease:    fixedReleaseOf(res),
		NonShipping:     res.NonShipping,
		Aside:           res.Aside,
		WriteAccess:     res.WriteAccess,
		Platforms:       res.Platforms,
		Undecided:       res.Undecided,
		PrivilegeDrop:   res.PrivilegeDrop,
		BaseUser:        res.BaseUser,
		CWE:             res.CWE,
		Converter:       res.Converter,
		DistroStatement: res.DistroStatement,
	}
}

// fixedReleaseOf is the release that clears a finding, or "" where its package names none.
func fixedReleaseOf(res sarif.Result) string {
	if res.Package == nil {
		return ""
	}
	return res.Package.FixedRelease
}

// sortFindings orders most-urgent first: by priority, then numeric score, then SARIF level,
// then rule id for stability.
func sortFindings(fs []findingReport) {
	sort.Slice(fs, func(i, j int) bool {
		a, b := fs[i], fs[j]
		if ra, rb := prioritization.Priority(a.Priority).Rank(), prioritization.Priority(b.Priority).Rank(); ra != rb {
			return ra > rb
		}
		if a.Score != b.Score {
			return a.Score > b.Score
		}
		if la, lb := sarif.Level(a.Level).Rank(), sarif.Level(b.Level).Rank(); la != lb {
			return la > lb
		}
		return a.RuleID < b.RuleID
	})
}

func sortedControlNames(run engine.Result) []string {
	names := make([]string, 0, len(run.Controls))
	for name := range run.Controls {
		names = append(names, name)
	}
	sort.Strings(names)
	return names
}

// MergedSARIF combines all controls' reports into one SARIF report.
func MergedSARIF(run engine.Result) sarif.Report {
	names := sortedControlNames(run)
	reports := make([]sarif.Report, 0, len(names))
	for _, name := range names {
		rep := run.Controls[name].Report
		// Stamped here because this is the last place the control is known. A run holds reports
		// keyed by control and the merged document holds none, so a finding that does not carry
		// its own control arrives downstream unable to say which check made it.
		stamped := make([]sarif.Result, len(rep.Results))
		copy(stamped, rep.Results)
		for i := range stamped {
			if stamped[i].Control == "" {
				stamped[i].Control = name
			}
		}
		rep.Results = stamped
		reports = append(reports, rep)
	}
	merged := sarif.Merge(reports...)
	// A scoped run stamps what it covered. SARIF carries the results and nothing about what was not
	// looked at, so without this a scan of one component and a scan of twelve are indistinguishable
	// to any consumer that reloads the file, and the one that matters, `draugr diff`, would read
	// every unscanned finding as fixed.
	if prov, ok := ScopeProvenance(run.Scope); ok {
		merged.Provenance = append(merged.Provenance, prov)
	}
	// And what the descriptor declared, so a comparison that reads this file as its base can hold the
	// change to the classification, controls and exclusions the base committed to.
	merged.Provenance = append(merged.Provenance, DeclaredProvenance(run.Declared)...)
	// And which exploitability data the run had loaded. A consumer explaining a band needs to
	// tell "not on KEV" from "KEV was not consulted", and only the run knows which it was.
	merged.Consulted = run.Consulted
	return merged
}

// ScopeProvenanceTool is the provenance entry a scoped run stamps on its SARIF.
const ScopeProvenanceTool = "draugr/scope"

// ScopeProvenance renders a scope as a SARIF provenance entry, and reports whether there was one
// to render.
//
// Provenance is the right carrier and already says so: it is what a run states about itself
// rather than about what it found, and it survives a round trip through the file.
func ScopeProvenance(scope engine.Scope) (sarif.Provenance, bool) {
	if scope.Empty() {
		return sarif.Provenance{}, false
	}
	p := sarif.Provenance{Tool: ScopeProvenanceTool}
	if len(scope.Components) > 0 {
		p.Fields = append(p.Fields, sarif.Field{Key: "components", Value: strings.Join(scope.Components, ",")})
	}
	if len(scope.Controls) > 0 {
		p.Fields = append(p.Fields, sarif.Field{Key: "controls", Value: strings.Join(scope.Controls, ",")})
	}
	// What was asked for, beside what it came to. A selector and a component list are different
	// claims: "everything labeled team=web" covers whatever carries that label on the day it runs,
	// so two runs naming the same components may have been asked different questions, and a run
	// whose set shrank because somebody moved a label looks from here like a run that was narrowed
	// on purpose.
	if sel := scope.Selectors(); len(sel) > 0 {
		for _, f := range sel {
			p.Fields = append(p.Fields, sarif.Field{Key: f.Key, Value: f.Value})
		}
	}
	return p, true
}

// MinPriorityProvenanceTool is the provenance entry a priority-narrowed report stamps on its
// SARIF.
const MinPriorityProvenanceTool = "draugr/min-priority"

// MinPriorityProvenance renders a declared priority band as a SARIF provenance entry, and reports
// whether there was one to render.
//
// The same carrier and the same reason as a scope: a run states what it left out, not only what it
// found. And the same hazard if it does not, a narrowed file and a complete one are
// indistinguishable to anything that reloads them, so `draugr diff` would read every finding below
// the band as fixed.
func MinPriorityProvenance(band string) (sarif.Provenance, bool) {
	if band == "" {
		return sarif.Provenance{}, false
	}
	return sarif.Provenance{
		Tool:   MinPriorityProvenanceTool,
		Fields: []sarif.Field{{Key: "band", Value: band}},
	}, true
}

// GateProvenanceTool is the provenance entry a scan stamps on its SARIF to record its
// descriptor's config.gate.failOnNew.
const GateProvenanceTool = "draugr/gate"

// GateProvenance renders the gate on new findings a descriptor set, its config.gate.failOnNew, as a
// SARIF provenance entry, and reports whether there was one to render.
//
// A report compared later as somebody's base carries the gate of the commit it scanned. A pull
// request is judged against what its base already enforces: its own descriptor is part of the change
// under review, and a change that deletes or loosens the gate would otherwise be judged by the
// weaker gate it introduces. Recorded from the descriptor rather than from --fail-on-new, because the
// descriptor is what the base commit committed to.
func GateProvenance(failOnNew string) (sarif.Provenance, bool) {
	if failOnNew == "" {
		return sarif.Provenance{}, false
	}
	return sarif.Provenance{
		Tool:   GateProvenanceTool,
		Fields: []sarif.Field{{Key: "failOnNew", Value: failOnNew}},
	}, true
}

// GateOfReport is the config.gate.failOnNew a loaded report's scan was run under, and whether it
// recorded one. The inverse of GateProvenance. A report written before scans recorded it, or by a
// scan whose descriptor set none, reads as none.
func GateOfReport(rep sarif.Report) (string, bool) {
	for _, p := range rep.Provenance {
		if p.Tool != GateProvenanceTool {
			continue
		}
		for _, f := range p.Fields {
			if f.Key == "failOnNew" && f.Value != "" {
				return f.Value, true
			}
		}
	}
	return "", false
}

// MinPriorityOfReport reports the band a loaded report was narrowed to, and whether it was
// narrowed at all. The inverse of MinPriorityProvenance, for a consumer reading a file somebody
// else wrote.
func MinPriorityOfReport(rep sarif.Report) (string, bool) {
	for _, p := range rep.Provenance {
		if p.Tool != MinPriorityProvenanceTool {
			continue
		}
		for _, f := range p.Fields {
			if f.Key == "band" {
				return f.Value, true
			}
		}
	}
	return "", false
}

// ScopeOfReport describes what a loaded report was scoped to, and reports whether it was scoped
// at all. The inverse of ScopeProvenance, for a consumer reading a file somebody else wrote.
func ScopeOfReport(rep sarif.Report) (string, bool) {
	for _, p := range rep.Provenance {
		if p.Tool != ScopeProvenanceTool {
			continue
		}
		parts := make([]string, 0, len(p.Fields))
		for _, f := range p.Fields {
			parts = append(parts, f.Key+"="+f.Value)
		}
		return strings.Join(parts, " "), true
	}
	return "", false
}

// WriteSARIF writes the merged run results as SARIF 2.1.0 JSON.
func WriteSARIF(w io.Writer, run engine.Result) error {
	return WriteSARIFWith(w, run, sarif.MarshalOptions{})
}

// WriteSARIFWith is WriteSARIF with marshaling options.
func WriteSARIFWith(w io.Writer, run engine.Result, opts sarif.MarshalOptions) error {
	return WriteSARIFNarrowed(w, run, "", opts)
}

// WriteSARIFNarrowed writes a SARIF report that says which priority band it was narrowed to.
//
// The caller has already dropped the findings below the band; what this adds is the statement that
// it did. A file that is a subset and does not say so is the failure this whole provenance
// mechanism exists to prevent, most sharply for `draugr diff`, which would otherwise report every
// omitted finding as fixed.
func WriteSARIFNarrowed(w io.Writer, run engine.Result, band string, opts sarif.MarshalOptions) error {
	merged := MergedSARIF(run)
	if prov, ok := MinPriorityProvenance(band); ok {
		merged.Provenance = append(merged.Provenance, prov)
	}
	data, err := merged.MarshalSARIFWith(opts)
	if err != nil {
		return err
	}
	_, err = w.Write(data)
	return err
}

// scopeOf renders a run's scope, or nil when the run was not scoped.
//
// nil rather than an empty object, so an unscoped report is byte-identical to what it has always
// been and the field's presence is what carries the meaning.
func scopeOf(run engine.Result) *scopeInfo {
	if run.Scope.Empty() {
		return nil
	}
	return &scopeInfo{
		Components:        run.Scope.Components,
		Controls:          run.Scope.Controls,
		SkippedComponents: run.Scope.SkippedComponents,
	}
}

// reachabilityInfo mirrors engine.ReachabilitySummary in the report document.
//
// Totals plus a breakdown per analyzer. Both are needed: a consumer gating on "how much of this
// run is undetermined" wants the total, and one asking "which tool said so, and how" needs the
// analyzer, because more than one can run and they do not reach their answers the same way.
type reachabilityInfo struct {
	Analyzers []analyzerReachabilityInfo `json:"analyzers"`
	// Reachable, Unreachable and Unknown are the totals across every analyzer. Unknown is
	// reported rather than folded into a total, because it says how much of the answer is
	// missing, and an unreachable count alone cannot express that.
	Reachable   int `json:"reachable"`
	Unreachable int `json:"unreachable"`
	Unknown     int `json:"unknown"`
}

// analyzerReachabilityInfo is one analyzer's contribution.
type analyzerReachabilityInfo struct {
	Analyzer    string `json:"analyzer"`
	Reachable   int    `json:"reachable"`
	Unreachable int    `json:"unreachable"`
	Unknown     int    `json:"unknown"`
	// Contributed counts findings only this analyzer reported, kept rather than folded away.
	Contributed int `json:"contributed,omitempty"`
}

// reachabilityOf renders the run's reachability summary, or nil when no analyzer ran.
func reachabilityOf(run engine.Result) *reachabilityInfo {
	r := run.Reachability
	if !r.Ran() {
		return nil
	}
	out := &reachabilityInfo{
		Reachable:   r.Reachable,
		Unreachable: r.Unreachable,
		Unknown:     r.Unknown,
	}
	for _, a := range r.Analyzers {
		out.Analyzers = append(out.Analyzers, analyzerReachabilityInfo{
			Analyzer:    a.Analyzer,
			Reachable:   a.Reachable,
			Unreachable: a.Unreachable,
			Unknown:     a.Unknown,
			Contributed: a.Contributed,
		})
	}
	return out
}

// suppressionOf is the note a suppressed finding carries, or nil.
//
// Nil rather than an empty object on a finding nobody excused: a reader scanning the list for what
// was set aside should find the key only where somebody made a decision.
func suppressionOf(res sarif.Result) *suppressionNote {
	if !res.Suppressed() || res.Suppression == nil {
		return nil
	}
	s := res.Suppression
	return &suppressionNote{
		Justification: s.Justification, Origin: s.Origin,
		Author: s.Author, Asserted: s.Asserted, Source: s.Source, StatementID: s.StatementID, Digest: s.Digest,
		EveryVersion: s.EveryVersion, Line: s.Line,
	}
}

// dataRefreshFrom carries the engine's data refreshes into the document.
func dataRefreshFrom(rs []engine.DataRefresh) []dataRefresh {
	out := make([]dataRefresh, 0, len(rs))
	for _, r := range rs {
		out = append(out, dataRefresh{Scanner: r.Scanner, Data: r.Data, Ms: r.Took.Milliseconds(), Failed: r.Failed})
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

// jobMemoryFrom is each job's tool memory as report.json writes it, nil where no job ran a tool.
func jobMemoryFrom(ms []engine.JobMemory) []jobMemory {
	if len(ms) == 0 {
		return nil
	}
	out := make([]jobMemory, 0, len(ms))
	for _, m := range ms {
		out = append(out, jobMemory{Scanner: m.Scanner, Control: m.Control, Component: m.Component,
			Kind: m.Kind, Target: m.Target, PeakBytes: m.PeakBytes})
	}
	return out
}

// ScannerData is one data source a run read, as report.json and `draugr doctor --json` write it. A
// time a tool does not report is absent rather than written as some other time.
type ScannerData struct {
	Tool       string     `json:"tool"`
	Data       string     `json:"data"`
	Version    string     `json:"version,omitempty"`
	Published  *time.Time `json:"published,omitempty"`
	Downloaded *time.Time `json:"downloaded,omitempty"`
	TooOld     string     `json:"tooOld,omitempty"`
}

// ScannerDataFrom is the written form of each data source, nil for none.
func ScannerDataFrom(ds []engine.ScannerData) []ScannerData {
	if len(ds) == 0 {
		return nil
	}
	at := func(t time.Time) *time.Time {
		if t.IsZero() {
			return nil
		}
		t = t.UTC()
		return &t
	}
	out := make([]ScannerData, 0, len(ds))
	for _, d := range ds {
		out = append(out, ScannerData{
			Tool: d.Tool, Data: d.Name, Version: d.Version,
			Published: at(d.Published), Downloaded: at(d.Downloaded), TooOld: d.TooOld,
		})
	}
	return out
}
