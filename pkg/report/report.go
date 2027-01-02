// Package report renders a scan result in a chosen format. Each format is a Reporter over a
// common Data value, so the CLI (and, later, the branch diff) can emit console/markdown/HTML
// for humans, JUnit for CI test panels, and JSON/SARIF for machines through one interface.
package report

import (
	"bytes"
	"fmt"
	"io"
	"path"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/draugr-dev/draugr/internal/english"
	"github.com/draugr-dev/draugr/internal/nonshipping"
	"github.com/draugr-dev/draugr/internal/scanpolicy"
	"github.com/draugr-dev/draugr/pkg/ci"
	"github.com/draugr-dev/draugr/pkg/engine"
	"github.com/draugr-dev/draugr/pkg/exploit"
	"github.com/draugr-dev/draugr/pkg/norn"
	"github.com/draugr-dev/draugr/pkg/plugin"
	"github.com/draugr-dev/draugr/pkg/prioritization"
	"github.com/draugr-dev/draugr/pkg/saga"
	"github.com/draugr-dev/draugr/pkg/sarif"
	"github.com/draugr-dev/draugr/pkg/skald"
)

// Scope is what a run was narrowed to, and what it therefore did not cover.
//
// A scoped run is a real verdict about a real subset, which is why it still gates. It is only
// dangerous when it is indistinguishable from a whole one, so this travels into every artifact the
// run produces, and every rendering says what was left out.
type Scope struct {
	// Components and Controls are what the caller asked for; an empty list means that axis was
	// not restricted.
	Components []string `json:"components,omitempty"`
	Controls   []string `json:"controls,omitempty"`
	// SkippedComponents are declared components this run did not scan.
	//
	// Named rather than counted: "10 not scanned" tells a reader they are missing something and
	// not which thing, and the answer is one they already have.
	SkippedComponents []string `json:"skippedComponents,omitempty"`
}

// ProjectName is which project this run belongs to.
//
// The one accessor. Everything that renders the name of the thing being scanned reads this, which
// is why the field it used to fall back to could be removed in one place rather than in thirty.
func (d Data) ProjectName() string { return d.Project }

// Data is everything a reporter needs to render a scan.
type Data struct {
	// Project is which project this run belongs to, and what a platform files it under.
	Project     string
	Release     saga.Release
	Run         engine.Result
	Verdict     norn.Result
	MinPriority string
	// Scope describes what the run was narrowed to, and is nil when it was not narrowed at all.
	//
	// A pointer so that every unscoped report. Which is nearly all of them, renders and serializes
	// exactly as it did before. Its presence is the signal: an artifact carrying a scope is a partial
	// answer, and a consumer that finds one has been told so rather than having to infer it from a
	// component list that looks complete.
	Scope *Scope
	// TopN caps how many findings the console "Fix first" table shows: 0 uses the default,
	// a negative value shows all, and a positive value shows that many. Ignored by other formats.
	TopN int
	// Evidence restores the blocks that make a run defensible, tool provenance, what each control
	// measured against, declared effects, the scanned revision, job and cache counts.
	//
	// Off by default. A developer at a terminal is asking what to fix, and answers to questions
	// they have not asked push the answer to the one they have off the screen. An auditor is a
	// real reader, just not the default one, and asks for this.
	Evidence bool
	// Descriptor is the Saga this run was produced from: the digest of the merged, effective
	// document and the files it was assembled from.
	//
	// Nil for a scan with no descriptor, which is a real case and not an error.
	Descriptor *skald.DescriptorRef
	// Policy is what the run's pre-flight learned of the organization's policy, nil where the
	// descriptor publishes to no draugr-api server or the run did not ask.
	Policy *skald.PolicyCheck
	// CI is the job the scan ran in, and nil outside one.
	//
	// It exists once, in the process doing the work, and is gone when that process exits. A
	// platform receiving this report can see a repository URL and cannot see which workflow
	// produced the scan.
	CI *ci.Context
	// Gate records the policy the verdict was produced under.
	//
	// A verdict is only as meaningful as the gate behind it, and a gate can be narrowed or turned off
	// entirely from the command line. Without this the report shows a verdict and no way to tell what
	// it was measured against, the same gap that suppression closes for findings, where the question
	// is never "did the scanner run" but "who decided this was acceptable".
	Gate GateSettings
	// Requested is the scope as the caller asked for it, before labels, exposure and criticality
	// were resolved to component names. Scope holds the resolved form, which changes whenever a
	// component gains or loses a label; anything keyed on what was asked for reads this one.
	Requested engine.Scope
	// Incomplete reports a run that failed because a scanner could not finish: an error nothing
	// waived, or a waivable one without --allow-scan-errors. The verdict already says fail; this
	// says the failure is about what was not looked at.
	Incomplete bool
	// Labels holds each declared component's labels by component name, with an entry for every
	// component the descriptor declares, labeled or not. A publisher covering part of a run by
	// label reads it, and report.json carries it as componentLabels; the reports a person reads do
	// not.
	Labels map[string]map[string]string

	// View is what the report shows and how densely, one setting rather than two that have to be
	// combined. The zero value is ViewFindings.
	View View
	// Uncovered is what this descriptor declares and no enabled control examines.
	Uncovered []Gap
	// Unexamined are the files that called for a scanner this machine cannot run, on a run whose
	// controls were read off its repositories, which turned that scanner off. Each is a not-checked
	// caveat.
	Unexamined []Unexamined
	// Found is what a run read from its repositories to turn its controls on, a row per kind of
	// file: a run with no descriptor, or one whose descriptor sets config.detect. Nil for a run whose
	// descriptor names its controls itself. The report does not read the tree; the caller that did
	// passes what it found.
	Found []Found
	// FailOnCaveats is the kinds of caveat the gate fails the run on, as gate.failOnCaveats or
	// --fail-on-caveats set them. A caveat of a listed kind is reported with the errors.
	FailOnCaveats []saga.CaveatKind
	// FailOnCaveatsFrom names the setting that listed them, config.gate.failOnCaveats or
	// --fail-on-caveats, so the caveats block can say where to change it.
	FailOnCaveatsFrom string
	// Suggestions are the things this particular run makes worth trying, decided by the caller
	// because they depend on how it was invoked rather than on what it found.
	Suggestions []Suggestion
	// ReportsDir is the directory this run writes its report files into, as -o names it, and empty
	// where it writes none. Reports are the formats it writes there. The console reads both to offer
	// the HTML report where it cut a block short, naming only the flags the run lacks.
	ReportsDir string
	Reports    []string
	// PublishedSARIF is the file a `file` publisher writes this run's full SARIF to, on a run with
	// no -o that publishes, and empty otherwise. The console is rendered before those publishers
	// write, so the caller names it from the descriptor, and the `draugr explain` row hands it over
	// rather than sending the reader to a folder this run did not write.
	PublishedSARIF string
	// Published are the runs the draugr-api servers recorded, set once the run has gone to them and
	// empty where it went to none. The report a server receives is rendered before it is recorded,
	// so only what this machine shows and writes afterwards can name them.
	Published []PublishedRun
	// Publishing names where the run's other publishers deliver its reports, as the descriptor
	// names each destination, and is empty where none will. They deliver once the console is
	// printed, so the caller names them from the descriptor, and one that cannot deliver logs why.
	// Only the verdict view prints them, as the place its findings went.
	Publishing []string
	// Unclassified reports that no component declares exposure or criticality.
	//
	// A caveat on every band in the report: with nothing declared, each component is read as public
	// and critical, which is the most severe reading. A reader who does not know that is reading a
	// ranking as though it described their application.
	Unclassified bool
	// NoDescriptor reports that the run read no descriptor and scanned what the tree called for,
	// as `draugr scan` does with no draugr.saga.yaml. Such a reader has no descriptor and no config,
	// so a line naming one of their keys points at a file they do not have: the report says what
	// the run did in other words, and offers `draugr init`, which writes the file.
	NoDescriptor bool
	// Generated and Version stamp a report with when it ran and what produced it. A report
	// offered as evidence has to answer both; a reader who cannot tell whether they are looking
	// at today's scan or last quarter's has nothing they can rely on. Zero values are omitted,
	// so a caller that does not set them still renders a valid report.
	Generated time.Time
	Version   string
	// Commit is the commit the Draugr binary was built from, empty when it was not stamped. A
	// version alone does not identify a development build, and those produce most runs of an
	// unreleased change.
	Commit string
	// VEX names the author and product for the "vex" format. Nil falls back to the release,
	// which is enough for a valid document and not enough for a publishable one.
	VEX *saga.VEXConfig
	// Components breaks the verdict down by the part of the application it belongs to, when
	// there is more than one. Optional: a caller that does not compute it renders as before.
	Components []ComponentVerdict
	// Exploitability describes the feeds that enriched this run's severities, if any. Empty
	// when no enrichment was configured, in which case nothing about it is rendered.
	//
	// A report that raised a finding to critical has to be able to say on what data, obtained
	// when. "KEV said so" is not reproducible; "on KEV as of 2026-08-01" is.
	Exploitability []FeedProvenance
	// Repositories is which repository each scan read, and at which commit. Derived from what the
	// scanners recorded rather than from the descriptor, because the descriptor usually names no
	// revision at all. And "the default branch" is not something a reader can check out.
	Repositories []RepositoryProvenance
	// Tools records the build of each external scanner the run used, and whether Draugr can
	// vouch for it. Empty when nothing external ran.
	//
	// A scan runs whatever is on PATH, which is right. An operator may have an experimental build or a
	// fork, and blocking them would be Draugr mistaking "I cannot verify this" for "this is wrong".
	// But a report that cannot say which build produced its findings cannot be reproduced, so the
	// answer is to record it.
	Tools []ToolBuild
	// UnattributedFindings counts findings that belong to no component, which a project-scoped
	// control produces. Reported alongside the component breakdown, because a breakdown
	// that silently omits them makes the parts look like the whole.
	UnattributedFindings int
	// AcceptedErrors is a run whose scan errors --allow-scan-errors accepted, which passes covering
	// less than it was asked to.
	AcceptedErrors bool
	// Change draws the run's comparison with its base, on a run the gate on new findings judged.
	// Nil on any other run, and the console then prints the scan's own layout.
	Change ChangeView
	// Declared is where each image the run scanned is declared in the repository it ran in, as
	// ImageDeclarations finds it. The copy of the report that goes to code scanning places a finding
	// on an image there; every other report keeps the image reference as its location. Nil where the
	// caller found none, and a finding on an image then goes to code scanning with no location.
	Declared sarif.Declarations
}

// ToolBuild is the build of one external scanner, as this run found it.
type ToolBuild struct {
	// Name is the executable, e.g. "trivy".
	Name string
	// Version is what it reports, or what Draugr recorded when it installed it.
	Version string
	// Level is how strongly Draugr can vouch for this build: pinned, signed, checksum, unverified, or
	// external. Not a boolean, because those are genuinely different claims, an unsigned checksum
	// proves the download was not corrupted without proving upstream published it, and collapsing that
	// into "unattested" discards a difference a reader may care about.
	Level string
	// Reason renders the level for someone who has not read its definition.
	Reason string
}

// Gap is one surface a descriptor declares that no enabled control looks at.
//
// Carried in the report rather than left to whoever renders it, because a run that examined
// everything except the thing a component exposes to the internet reads exactly like one that
// examined everything, and the difference is the descriptor's own words.
type Gap struct {
	// Component and Surface name what was declared and went unexamined.
	Component, Surface string
	// Controls are the ones that would have looked at it, every one of them off.
	Controls []string
}

// Unexamined is a set of files that called for a scanner the machine running the scan cannot run.
//
// Only a run whose controls were read off its repositories has them: one with no descriptor, or
// one whose descriptor sets config.detect. A scanner a descriptor names that cannot run is an error,
// because somebody asked for it. One the files chose is reported as what went unexamined rather
// than failing over a tool nobody asked for.
type Unexamined struct {
	// Component holds the files.
	Component string
	// Files are the files that called for the scanner, joined into one list for a reader, which may
	// name only the first of them.
	Files string
	// Paths are the same files, every one by its own path.
	Paths []string
	// Why names what the machine is missing, and the command that installs it where Draugr can.
	Why string
}

// Found is one kind of file a run read from its repositories to turn its controls on: its kind, the
// files, and what the run did with them.
type Found struct {
	// Kind names what was found, an ecosystem or a kind of file: go, copied JavaScript, Dockerfile.
	Kind string
	// Files are the files, joined into one list.
	Files string
	// Paths are the same files, every one of them, from which a console too narrow for Files cuts
	// a shorter list.
	Paths []string
	// Did is what the run did with them: the controls and scanners it turned on, and each one it
	// left off, written `<name> off`.
	Did string
}

// uncoveredColumns label the two vocabularies doctor's "Not checked" block puts side by side.
//
// A surface is a word the reader wrote in their own descriptor and a control is a word from
// Draugr's, and for `images`, `hosts` and `repositories` they are spelled the same. Unlabeled and
// adjacent they read as one word repeated, and `api images … images` says nothing about which is
// which.
var uncoveredColumns = []string{"Component", "Surface", "Controls off"}

// UncoveredColumns are the column names doctor's "Not checked" block is headed with.
func UncoveredColumns() []string { return append([]string{}, uncoveredColumns...) }

// Suggestion is something a reader may try, and the reason it is worth trying.
//
// Two fields rather than a sentence. A sentence naming a flag has to be read whole to find out
// whether it applies, where a column of flags is scanned for the one that does.
type Suggestion struct {
	// What to type, or the key to add to the descriptor.
	What string
	// Why, in a clause. Not an instruction: none of this is required, and a reader who already has
	// their answer should be able to pass over the whole block.
	Why string
}

// View is what a report shows and how densely.
//
// One setting rather than a shape flag and a density flag that have to be combined. The three are
// answers to one question, what does this reader want to see, and as two flags four combinations
// exist of which two mean the same thing. It also gives the machine formats the same word: a
// consumer that acts on a report rather than reading it asks for the same view as somebody who
// already knows what they are looking at.
type View string

// The views. Findings is the default, and is the one that explains itself.
const (
	// ViewFindings is a row per finding with what it is, and what argued with its band, underneath.
	//
	// The default, and the fuller one, for the reason it carries any reasoning at all: a reader
	// meeting a ranking for the first time is deciding whether to believe it, and the line under
	// each row is where a band accounts for itself.
	ViewFindings View = "findings"
	// ViewActions is a row per thing to do, each saying how many findings it clears.
	//
	// A reader deciding what to spend an afternoon on is choosing between actions, and a list of
	// findings makes them do that grouping in their head. Not the default, because a list of fixes
	// above the controls that produced them reads as instructions from a tool the reader has not
	// yet decided to trust.
	ViewActions View = "actions"
	// ViewCompact is one line per finding, and in json and sarif no indentation and no relayed
	// rule prose.
	//
	// For a reader who already knows what they are looking at and is asking how much there is, and
	// for a consumer that parses rather than reads.
	ViewCompact View = "compact"
	// ViewVerdict is the verdict, the count in each band and where the findings went, and no
	// finding: no rule, location, package or message.
	//
	// For a log somebody other than the people who can fix the findings can read, such as a public
	// repository's CI log. It changes only what the console prints: json, sarif and every file a run
	// writes or publishes are the findings view's, so code scanning still receives every finding.
	ViewVerdict View = "verdict"
)

// Filed is d as a report written to a file or delivered by a publisher is rendered from: under
// --view verdict, the findings view, and otherwise d. The verdict view keeps findings out of a log;
// a file is read by whoever the run hands it to, and a report that left them out would read as a
// scan that found none, which code scanning, for one, takes as every alert fixed.
func (d Data) Filed() Data {
	if d.View == ViewVerdict {
		d.View = ViewFindings
	}
	return d
}

// Views lists every view, the default first. The one list `draugr config validate` checks
// `output.view` against and the config schema offers, so the two cannot name different sets.
func Views() []View { return []View{ViewFindings, ViewActions, ViewCompact, ViewVerdict} }

// Summary is one line on what the view shows, for a schema or a list of choices. "" for a name that
// is not a view.
func (v View) Summary() string {
	switch v {
	case ViewFindings:
		return "A row per finding, with what argued with its band underneath."
	case ViewActions:
		return "A row per thing to do, each saying how many findings it clears."
	case ViewCompact:
		return "One line per finding."
	case ViewVerdict:
		return "The verdict, the count in each band and where the findings went, naming no finding."
	}
	return ""
}

// RepositoryProvenance is one repository as this run read it.
//
// An alias rather than a copy: the JSON report is rendered by pkg/skald, which cannot import this
// package, and two structs that must agree eventually will not.
type RepositoryProvenance = sarif.RepositoryRef

// FeedProvenance is one exploitability dataset as this run saw it.
type FeedProvenance struct {
	// Name is the signal: "kev" or "epss".
	Name string
	// URL is where the copy came from. Empty for a file the operator supplied, which is its own useful
	// statement. The data was brought in by hand.
	URL string
	// FetchedAt is when it was obtained. Zero for a file path, which has no fetch to record.
	FetchedAt time.Time
	// SHA256 is the digest of the bytes that were read.
	SHA256 string
	// Stale reports that the copy was older than the run's configured maxAge. Recorded here and
	// not only warned about in the logs, because the logs of the run that produced a report are
	// exactly where nobody looks six weeks later.
	Stale bool
}

// ComponentVerdict is one component's outcome, judged by the same policy as the run.
//
// The unit a team owns, and the unit exposure and criticality are declared on. So the unit someone
// is actually deciding about. The controls table answers "is the project shippable", which is a
// different and usually less useful question than "is my service".
type ComponentVerdict struct {
	Name string
	// Exposure and Criticality are what the descriptor declared this component to be, and empty
	// where it declared nothing.
	//
	// Carried beside the verdict because they are half of why the verdict is what it is: the same
	// finding bands differently on a public, critical service and an internal, supporting one, and
	// a reader comparing two rows of this table without them is comparing two numbers whose
	// difference has no visible cause.
	Exposure    string
	Criticality string
	// Verdict is the run's policy applied to this component's findings alone. Computed by
	// running the same norn.Policy rather than re-deciding, so the parts cannot disagree with
	// the whole about what failing means.
	Verdict norn.Verdict
	// Controls names the controls that failed for this component, in order.
	Controls []string
	// Priorities counts this component's findings by band, highest first (P1…P4).
	Priorities [4]int
	// Findings is the total, suppressed ones excluded, the same rule the counts follow.
	Findings int
	// Declared counts what the descriptor gave this component, by target kind. It is the denominator:
	// "3 images not scanned" does not say whether that is all of them or three of thirty, and those
	// are different situations. One is a component nobody looked at, the other is a gap in one that
	// was mostly covered.
	Declared map[string]int
	// Unscanned is what this component has that no scanner managed to look at.
	//
	// A component whose every image failed to pull has had nothing examined, and without this it
	// renders as passing with no findings. Which is the report asserting something no scanner
	// established. The same reasoning already keeps a component the scope excluded out of the pass
	// list; a component the scan could not reach is the same situation arrived at later.
	Unscanned []engine.Unscanned
	// FailedCaveats are this component's caveats of a kind gate.failOnCaveats lists. Like a finding
	// past the gate, each fails the component, which reads FAIL unless the run accepts its errors.
	FailedCaveats []FailedCaveat
}

// Errored reports whether a target of this component went unread by every scanner, which leaves it
// without a verdict the gate accepts. ERROR means that and nothing else: a caveat that fails the
// run is a reason to FAIL, said by the caveat block, rather than a scanner that broke.
func (c ComponentVerdict) Errored() bool { return len(c.Unscanned) > 0 }

// componentFails reports whether a component reads FAIL: a finding past the gate, or a caveat of
// its that fails the run. Under --allow-scan-errors a caveat fails nothing, so only findings count.
func componentFails(d Data, c ComponentVerdict) bool {
	return c.Verdict == norn.Fail || len(c.FailedCaveats) > 0 && !d.AcceptedErrors
}

// classHalf is one half of a component's classification, exposure or criticality, as the ranking
// read it.
type classHalf struct {
	// Value is the level the component's findings were ranked with.
	Value string
	// Assumed marks a half the descriptor did not declare, so Value is the level the ranking put
	// in its place.
	Assumed bool
}

// rankedClass returns the exposure and criticality a component's findings were ranked with.
//
// Read through prioritization rather than restated here, so the classification a reader sees is
// the one the bands beside it were computed from. A copy of the fallback in this package would be a
// second rule free to drift from the first.
func rankedClass(c ComponentVerdict) (exposure, criticality classHalf) {
	e, assumedE := prioritization.RankedExposure(saga.Exposure(c.Exposure))
	cr, assumedC := prioritization.RankedCriticality(saga.Criticality(c.Criticality))
	return classHalf{Value: string(e), Assumed: assumedE}, classHalf{Value: string(cr), Assumed: assumedC}
}

// Reporter renders Data in one format.
type Reporter interface {
	Format() string
	Render(w io.Writer, d Data) error
}

// formatSummaries is what each format is for, in one line.
//
// Beside the registry rather than in whatever renders a list of formats, because there have been
// three such lists: the schema's completion help, the catalog's table and the publishers guide's.
// Three wordings of one fact are three things to keep true, and the two nobody is looking at are
// the ones that go stale.
//
// A sentence, capitalized, because these are read in an editor's completion popup beside the
// value they describe.
// #nosec G101 -- format names and what each one writes. One of them is the GitLab secret-detection
// report, so the word appears in a description; no value here is or resembles a credential.
var formatSummaries = map[string]string{
	"console":  "The terminal report, for a run somebody is watching.",
	"evidence": "The console report plus what makes it defensible: tools, revisions, and what each control measured against.",
	"html":     "A self-contained page, for attaching to a ticket or an audit.",
	"json":     "The whole run as one document, for a platform or a script.",
	"junit":    "One failed test per finding, or per new finding that met a gate on new findings, and one test in error per control with a scan error, for a CI test panel.",
	"markdown": "The report as prose and tables, for a merge request comment or a wiki.",
	"sarif":    "SARIF 2.1.0, which code scanning and editors read.",
	"template": "Your own layout, from --template or --template-file.",
	"vex":      "An OpenVEX document saying which vulnerabilities apply to this product.",

	CodeScanningFormat: "The sarif report as GitHub code scanning accepts it, for an upload-sarif step: a finding on an image is on the line that declares it, and one with no file, such as a host's, has no location.",

	"gitlab-codequality":         "GitLab Code Quality: every finding, in the merge request, on any tier.",
	"gitlab-sast":                "GitLab's own security schema, for its Vulnerability Report. A build artifact rather than an upload.",
	"gitlab-dependency-scanning": "The same, for vulnerable dependencies.",
	"gitlab-secret-detection":    "The same, for leaked credentials.",
	"gitlab-container-scanning":  "The same, for vulnerable packages in a container image.",
	"gitlab-cyclonedx":           "The SBOM as GitLab reads it, filling the Dependency List and License Compliance.",
}

// Summary is what a format is for, or "" for a name this build does not render.
//
// The one place that answers it. An editor's completion, the catalog's table and any listing
// written later read this rather than composing a sentence of their own.
func Summary(format string) string { return formatSummaries[format] }

// reporters is the built-in format registry.
var reporters = map[string]Reporter{
	"console":  consoleReporter{},
	"markdown": markdownReporter{},
	"html":     htmlReporter{},
	"junit":    junitReporter{},
	"json":     jsonReporter{},
	"sarif":    sarifReporter{},
	"vex":      vexReporter{},

	CodeScanningFormat: codeScanningReporter{},

	// GitLab's own schemas. Delivered as build artifacts the runner collects, which is why they are
	// reporters and not a publisher. GitLab has no endpoint to upload to.
	"gitlab-sast": gitlabSecurityReporter{
		format: "gitlab-sast", scanType: "sast",
		// GitLab files infrastructure-as-code scanning under SAST, as Draugr's `iac` control is.
		controls: []string{"sast", "iac"},
	},
	"gitlab-dependency-scanning": gitlabSecurityReporter{
		format: "gitlab-dependency-scanning", scanType: "dependency_scanning",
		controls: []string{"sca"}, needsPackage: true,
	},
	"gitlab-secret-detection": gitlabSecurityReporter{
		format: "gitlab-secret-detection", scanType: "secret_detection",
		controls: []string{"secrets"}, needsCommit: true,
	},
	// What stands behind the verdict, as a document. Read from a path by somebody keeping it,
	// which is why it is a document format rather than one --format prints.
	"evidence": evidenceReporter{},

	"gitlab-container-scanning": gitlabSecurityReporter{
		format: "gitlab-container-scanning", scanType: "container_scanning",
		controls: []string{"images"}, needsPackage: true, needsImage: true,
	},
	"gitlab-codequality": gitlabCodeQualityReporter{},
	"gitlab-cyclonedx":   gitlabSBOMReporter{},
}

// StreamFormats are the formats `--format` accepts: the ones whose natural destination is a
// stream, so a terminal, a pipe or a redirect all make sense.
//
// html and junit are deliberately absent. An HTML report is a styled document with its CSS inlined,
// and printing four thousand lines of it because someone typed a plausible-looking flag is not a
// thing to explain away. A JUnit file is read by a CI runner from a path, never by a person. Both
// are produced with --report into an output directory, which is the only place they were ever
// useful.
//
// Narrow on purpose. Every format offered here is one a reader has to rule out.
var StreamFormats = []string{"console", "markdown", "json", "sarif", "vex", "template"}

// documentFormats are produced as files rather than printed. Named so the error for
// `--format html` can say where the format did go rather than only that it is not here.
var documentFormats = map[string]bool{
	"html": true, "junit": true,
	// A GitLab runner reads these from a path declared in `artifacts: reports:`. Nobody reads one,
	// so printing several thousand lines of JSON at somebody is not the answer to typing the name.
	"gitlab-sast": true, "gitlab-secret-detection": true, "gitlab-codequality": true,
	"gitlab-dependency-scanning": true,
	"gitlab-container-scanning":  true,
	"evidence":                   true,
	"gitlab-cyclonedx":           true,
	// Uploaded from a path. `--format sarif` is the SARIF to print.
	CodeScanningFormat: true,
}

// StreamFormat reports whether a format may be written to stdout, and if not, why.
func StreamFormat(format string) error {
	if slices.Contains(StreamFormats, format) {
		return nil
	}
	if documentFormats[format] {
		return fmt.Errorf(
			"%s is a document, not something to print: use `--report %s` with `-o <dir>`", format, format)
	}
	return fmt.Errorf("unknown format %q for --format (available: %s)",
		format, strings.Join(StreamFormats, ", "))
}

// For returns the reporter for a format name.
func For(format string) (Reporter, error) {
	r, ok := reporters[format]
	if !ok {
		return nil, fmt.Errorf("unknown report format %q (available: %v)", format, Formats())
	}
	return r, nil
}

// Formats lists the available format names, sorted.
func Formats() []string {
	out := make([]string, 0, len(reporters))
	for f := range reporters {
		out = append(out, f)
	}
	sort.Strings(out)
	return out
}

// jsonReporter and sarifReporter delegate to the existing skald renderers so all formats share
// one interface.
type jsonReporter struct{}

func (jsonReporter) Format() string { return "json" }
func (jsonReporter) Render(w io.Writer, d Data) error {
	return skald.RenderJSONFor(w, d.ProjectName(), d.Release, d.Run, d.Verdict, d.MinPriority,
		d.JSONFeeds(), d.marshalOptions(), d.JSONProvenance())
}

// JSONProvenance is what produced the run, as the JSON document records it: the descriptor, the CI
// job, the gate and the Draugr build.
//
// One function for every path that writes the document, the -o artifact, --format json and the
// reporter a publisher uses, so the same run cannot record different provenance depending on
// where it was sent. A platform receiving the document by publisher reads the build from it to
// know which Draugr produced the run.
func (d Data) JSONProvenance() skald.Provenance {
	gate := d.Gate.skald()
	gate.FailOnCaveats = d.FailOnCaveats
	p := skald.Provenance{Descriptor: d.Descriptor, CI: d.CI, Gate: gate, Policy: d.Policy, FailedCaveats: FailedCaveats(d), ComponentLabels: d.Labels}
	p.NotChecked, p.UnboundImports = caveatsOfKinds(d)
	for _, f := range d.Found {
		p.Found = append(p.Found, skald.Found{Kind: f.Kind, Paths: f.Paths, Did: f.Did})
	}
	reports := make(map[string]sarif.Report, len(d.Run.Controls))
	for name, cr := range d.Run.Controls {
		reports[name] = cr.Report
	}
	p.Actions = ActionsFor(reports)
	if d.Version != "" || d.Commit != "" {
		p.Build = &skald.Build{Version: d.Version, Commit: d.Commit}
	}
	return p
}

// JSONFeeds is the exploitability data the run was ranked against, as the JSON document records it.
func (d Data) JSONFeeds() []skald.FeedProvenance { return skaldFeeds(d.Exploitability) }

// skaldFeeds converts the report's feed provenance into the JSON document's shape.
func skaldFeeds(feeds []FeedProvenance) []skald.FeedProvenance {
	if len(feeds) == 0 {
		return nil
	}
	out := make([]skald.FeedProvenance, 0, len(feeds))
	for _, f := range feeds {
		e := skald.FeedProvenance{Name: f.Name, URL: f.URL, SHA256: f.SHA256, Stale: f.Stale}
		if !f.FetchedAt.IsZero() {
			t := f.FetchedAt.UTC()
			e.FetchedAt = &t
		}
		out = append(out, e)
	}
	return out
}

// BuildLabel is the Draugr that produced a report, spelled for somebody reading it.
//
// A binary not built from a release tag is stamped "dev", which in a footer reads as though "dev"
// were the version number. Only the formats a person reads use this; the rest carry what Data
// holds, which is what a consumer comparing two reports can compare.
func BuildLabel(build string) string {
	if build == "" || build == "dev" {
		return "(development build)"
	}
	return "v" + strings.TrimPrefix(build, "v")
}

type sarifReporter struct{}

func (sarifReporter) Format() string { return "sarif" }
func (sarifReporter) Render(w io.Writer, d Data) error {
	return skald.WriteSARIFNarrowed(w, FilterByPriority(d.Run, d.MinPriority), d.MinPriority, d.marshalOptions())
}

// codeScanningReporter writes the sarif report as GitHub code scanning accepts it, for a workflow that
// uploads it with github/codeql-action/upload-sarif.
//
// A finding about something other than a file, an image or a host, carries that thing as its location
// in the sarif report, and code scanning refuses a whole upload over one location it cannot parse.
// The sarif report keeps it, because `draugr diff` and `draugr explain` take a finding's identity from
// it; this one writes it into the finding's properties instead. See sarif.ForCodeScanning.
type codeScanningReporter struct{}

// CodeScanningFormat is the report a workflow uploads to GitHub code scanning itself.
const CodeScanningFormat = "code-scanning"

func (codeScanningReporter) Format() string { return CodeScanningFormat }
func (codeScanningReporter) Render(w io.Writer, d Data) error {
	return WriteCodeScanning(w, d.Declared, func(w io.Writer) error { return sarifReporter{}.Render(w, d) })
}

// WriteCodeScanning writes what render writes, a sarif report, as GitHub code scanning accepts it,
// with a finding on an image placed on the line declared names for it.
func WriteCodeScanning(w io.Writer, declared sarif.Declarations, render func(io.Writer) error) error {
	var buf bytes.Buffer
	if err := render(&buf); err != nil {
		return err
	}
	doc, _, err := sarif.ForCodeScanning(buf.Bytes(), declared)
	if err != nil {
		return err
	}
	_, err = w.Write(doc)
	return err
}

// FilterByPriority drops findings below the requested band, returning a copy so the caller's run is
// untouched. The same Data is rendered in several formats and delivered to publishers.
//
// Findings the scanner never prioritized are kept. An empty Priority means prioritization did
// not run for that finding, not that it ranked low, and silently dropping it would be the worst
// reading of an unset field.
//
// Only the results need filtering: the emitted rules[] is derived from the results that remain, so
// a rule nobody matched leaves with them. That is where most of the size saving comes from, on
// Draugr's demo repository, filtering to P1 takes the compact SARIF from 82 KB to 32 KB.
func FilterByPriority(run engine.Result, minPriority string) engine.Result {
	if minPriority == "" {
		return run
	}
	out := run
	out.Controls = make(map[string]plugin.ControlResult, len(run.Controls))
	for name, cr := range run.Controls {
		kept := make([]sarif.Result, 0, len(cr.Report.Results))
		for _, res := range cr.Report.Results {
			if res.Priority == "" || atOrAbove(res.Priority, minPriority) {
				kept = append(kept, res)
			}
		}
		cr.Report.Results = kept
		out.Controls[name] = cr
	}
	return out
}

// locationOf renders a finding's location as path:line, or just the path when the scanner gave
// no line.
func locationOf(res sarif.Result) string {
	if res.Location.URI != "" && res.Location.StartLine > 0 {
		return fmt.Sprintf("%s:%d", res.Location.URI, res.Location.StartLine)
	}
	return res.Location.URI
}

// erroredControls names controls that failed without producing any report at all, so they have
// no verdict entry to hang an ERROR on. Sorted, so a report is reproducible.
func erroredControls(d Data) []string {
	seen := make(map[string]bool, len(d.Verdict.Controls))
	for _, c := range d.Verdict.Controls {
		seen[c.Control] = true
	}
	var out []string
	for name := range d.Run.ScanErrors {
		if !seen[name] {
			out = append(out, name)
		}
	}
	sort.Strings(out)
	return out
}

// AutomationID is what a run writes to SARIF's runs[].automationDetails.id, and it decides
// whether two analyses of one commit can coexist.
//
// GitHub code scanning splits the id on its last "/" into a category and a run id, and an upload
// replaces whatever it last received under the same tool and category. A report carrying no id is
// filed under the empty category, so a monorepo publishing two products over one commit keeps
// only whichever pipeline finished last, with nothing in either run saying so. An upload made
// through the code-scanning API cannot correct this from outside: that endpoint takes no category
// of its own, and the id in the file is the only thing it reads.
//
// The id is the project and, when the run was narrowed, what it was narrowed to. Both are asked
// for rather than found, which is what makes the id identical on every run of the same product,
// and an identical id is what lets an alert fixed in one run resolve instead of reappearing under
// a new category. The trailing "/" puts all of it in the category and leaves the run id empty.
//
// Empty when there is no project and no narrowing. That is a scan with no descriptor at all, and
// also an ordinary descriptor that never set project:, which the schema does not require.
func AutomationID(project string, scope engine.Scope) string {
	parts := make([]string, 0, 3)
	if project != "" {
		parts = append(parts, automationSegment(project))
	}
	if len(scope.Components) > 0 {
		parts = append(parts, "components:"+automationList(scope.Components))
	}
	if len(scope.Controls) > 0 {
		parts = append(parts, "controls:"+automationList(scope.Controls))
	}
	if len(parts) == 0 {
		return ""
	}
	return strings.Join(parts, "/") + "/"
}

// automationList renders one axis of a scope, sorted, so that --components api,web and
// --components web,api are one category rather than two.
func automationList(names []string) string {
	sorted := slices.Clone(names)
	slices.Sort(sorted)
	for i, n := range sorted {
		sorted[i] = automationSegment(n)
	}
	return strings.Join(sorted, ",")
}

// automationSegment keeps a name out of the category/run-id split, which is made on the last "/"
// in the whole id.
func automationSegment(s string) string { return strings.ReplaceAll(s, "/", "-") }

// importedVulnerability reports a finding read from another tool's file that is about a
// vulnerability, by an advisory id or a package, the findings KEV and EPSS could be asked about. A
// rule of the tool's own about a line of code, such as Bandit's B602, is not one.
func importedVulnerability(res sarif.Result) bool {
	return res.Scanner == plugin.ImportScanner && (res.Package != nil || res.VulnerabilityID() != "")
}

// scannerShown is the name the HTML report gives the scanner behind a finding: Draugr's name for
// it, as `draugr controls` lists it, so `trivy-config` and `trivy-fs` read as the two scanners they
// are rather than as one tool spelled `Trivy` and `trivy`. A finding imported from another tool's
// SARIF, and one read from a file that recorded no scanner, keep the tool's own name: an import is
// about that tool, and `sarif-import` would name nobody's tool. The console and the markdown report
// print the tool, as they always have, so text quoted from them stays true.
func scannerShown(res sarif.Result) string {
	if res.Scanner == "" || res.Scanner == plugin.ImportScanner {
		return res.Tool
	}
	return res.Scanner
}

// controlFloor reports whether a control's context floor set the finding's band, which the `↑ floor`
// mark and the Signals row count. A declared converter's raise is explained in the same field, and
// is said under the row in the converter's own words instead.
func (f finding) controlFloor() bool {
	return f.priorityFloor != "" && f.priorityFloor != f.converter.RaiseNote()
}

// scannerName is the name the HTML report shows for the finding's scanner: scannerShown's, or the
// tool's own where the finding records no scanner.
func (f finding) scannerName() string {
	if f.scanner != "" {
		return f.scanner
	}
	return f.tool
}

// --- shared summary used by the human reporters ---

type finding struct {
	// repeats is how many further findings a row of the findings view stands for (foldFindings), and
	// repeatFiles how many files, or images under a provenance rule, they and the row's own finding are in. Zero on a finding not folded.
	repeats, repeatFiles int
	// priorityCap is why the band was held below what severity and context gave
	// (sarif.Result.PriorityCap), empty where nothing held it down.
	priorityCap string
	// distroStatement is the distribution's statement about the flaw in the package it built
	// (sarif.Result.DistroStatement), nil where the run read none.
	distroStatement *sarif.DistroStatement
	// scanner is the name the HTML report gives the scanner behind the finding (scannerShown), where
	// tool is the name the tool gives itself and stays the finding's identity.
	scanner string
	// reporter is who gave this account of the finding (sarif.Result.Reporter), which the other
	// copies of a correlated flaw are named by.
	reporter string
	// module is the downloaded Terraform module the finding lies in, nil where it lies in none.
	module *sarif.Module
	// privilegeDrop is the line of the image's entrypoint script that starts the application as
	// another user, on a finding saying the image runs as root. It lists the finding after the rest of
	// its band, which is unchanged; the scanner's detail sentence names the line.
	privilegeDrop *sarif.PrivilegeDrop
	// baseUser is the base image that sets a user other than root, on the same kind of finding, and
	// lists it the same way.
	baseUser *sarif.BaseUser
	// detail is the scanner's sentence about this occurrence, where the message is the rule's title.
	detail                                             string
	control, ruleID, tool, priority, location, message string
	// fingerprint identifies the finding across runs.
	fingerprint string
	// failsGate says this finding is one the gate failed the run on. Set by summarize, on a run that
	// failed, and nowhere else: the fix list and report.json rank without it.
	failsGate bool
	// component is which part of the application the finding belongs to, empty for a
	// project-scoped control. A location alone is ambiguous once a descriptor has more than one.
	component string
	// repository is which repository it was found in, for a component that has more than one.
	// Paths are repository-relative, so two of them produce identical-looking rows.
	repository string
	// helpURI is where the rule is documented: what the scanner published, or a URL derived
	// from a well-known identifier. Empty when we have nowhere honest to point.
	helpURI string
	// acceptedVia names the authority that set a suppressed finding aside: this project's own
	// descriptor, a supplier's document, or a comment in the source. Empty for an active finding.
	//
	// Carried on the finding rather than derived where it is rendered, because the three are
	// counted apart everywhere else and a list that drops the distinction turns a supplier's
	// assertion into a decision this project made.
	acceptedVia string
	// justification is why a suppressed finding was set aside. Empty for an active finding.
	justification string
	// dismissedBy is who dismissed an imported finding in the service it was read from, where the
	// service records a person. Empty for every other finding.
	dismissedBy string
	// decision is decisionKey of a suppressed finding, so the HTML report lists it under the
	// decision that covers it. recorded is recordedIn, and expires when its suppression lapses.
	// All three empty for an active finding.
	decision, recorded, expires string
	// escalation is why this finding's severity was raised, if it was.
	escalation *sarif.Escalation
	// exploited is the KEV listing of this finding's CVE, whether or not it raised the severity.
	exploited *sarif.Match
	// rating is the scanner's own rating where it decided the severity, so the severity column can
	// be checked against what the scanner said.
	rating *sarif.Rating
	// distroRating is the distribution's own, lower rating (sarif.Result.DistroRating), nil where it
	// gave none or agrees with the score.
	distroRating *sarif.DistroRating
	// reachability is what analysis concluded about this finding, when an analyzer covered it.
	reachability *sarif.Reachability
	// shipped is what the binaries built from the finding's dependency file install of its package,
	// where the component's images hold one.
	shipped *sarif.Shipped
	// shipsWouldLower is set where `ships: images` on the finding's component would lower it.
	shipsWouldLower bool
	// alsoFoundBy is what the other scanners said about this same flaw, when more than one did.
	alsoFoundBy []sarif.Observation
	// priorityFloor is why this finding outranks what the component's classification alone would
	// give it. Empty when the classification accounts for the band.
	priorityFloor string
	// converter is the declared converter that wrote the finding and what it set on it, nil for a
	// finding no converter wrote.
	converter *sarif.Converter
	// severityFloor is the control's minimum severity where it raised the scanner's rating, and empty
	// where the rating was at or above it.
	severityFloor sarif.Severity
	// historical marks a finding that describes a commit rather than the current tree, so its
	// location is a path that may no longer exist.
	historical bool
	// nonShipping is the kind of directory, docs, example or test, the finding's file sits under,
	// empty for a finding in shipped code. It is the label the finding wears beside its location, and
	// it lists the finding after every one in shipped code.
	nonShipping string
	// aside is why a counted finding is listed after the rest though it is not under docs, examples
	// or tests (sarif.Result.Aside): generated, tooling, pinned, kernel-headers or write-access. Shown
	// beside the location in the words asideNote gives it.
	aside string
	// writeAccess is what Draugr read in the workflow of a GitHub Actions shell-injection finding
	// (sarif.Result.WriteAccess). Its values are named under a row marked `↓ write access only`; the
	// reason a finding kept its band is report.json's alone.
	writeAccess *sarif.WriteAccess
	// uses is the `uses:` reference a GitHub Actions mutable-tag finding is on (sarif.Result.Uses),
	// which decides the finding a folded row shows (foldLead). Never printed.
	uses string
	// platforms are the platforms whose build alone holds the code the finding lies in, as
	// GOOS/GOARCH, where a Go analyzer read that code in a run for a platform beside the machine's
	// own (sarif.Result.Platforms). Shown beside the location, because the reader's own build may
	// never have compiled that file.
	platforms []string
	// remediation is what kind of action would resolve this, which decides whether it belongs in
	// a list of things to fix at all.
	remediation sarif.Remediation
	// pkg is the dependency the finding is about, when it is about one. Carried because an
	// upgrade is one action however many findings it clears, and the package plus the version
	// that fixes it is what says two findings share that action.
	pkg *sarif.Package
	// imageBuiltUpstream marks a finding in an image somebody else publishes, which changes what
	// the reader can do about it and therefore how it groups.
	builtUpstream bool
	// operatingSystem is the release an image finding came from, for the same reason: moving off
	// a release past end of service life is one action for everything in that layer.
	operatingSystem string
	// upgradePolicy is the component's fixes.upgrade, patch or minor, which the fix list splits this
	// finding's upgrade by. Empty for the default, major.
	upgradePolicy string
	// policyFrom is the descriptor key that set upgradePolicy, `config.fixes.upgrade` or the
	// component's own. Empty in a report written before it was recorded.
	policyFrom string
	// image is the container image a finding was found in, for the controls that scan one. The
	// location is not always the image: a license Trivy read from a file is located at the file.
	image string
	// ruleSummary is the one-line description the scanner published for the rule, when it
	// published one. A finding's message describes this occurrence; this describes every
	// occurrence, which is what a row standing for several of them needs.
	ruleSummary string
	level       sarif.Level
	// severity is the scanner's own rating, before the control's floor and any signal.
	severity sarif.Severity
	// ranked is the severity the band was computed from, sarif.Result.RankedSeverity, and the one
	// every human format prints beside the band.
	ranked   sarif.Severity
	score    float64
	hasScore bool
}

// sevCounts tallies findings by normalized severity band.
type sevCounts struct{ critical, high, medium, low int }

func (c *sevCounts) add(s sarif.Severity) {
	switch s {
	case sarif.SeverityCritical:
		c.critical++
	case sarif.SeverityHigh:
		c.high++
	case sarif.SeverityMedium:
		c.medium++
	default:
		c.low++
	}
}

type summary struct {
	// folded says the findings view put several findings on one row (foldFindings).
	folded bool
	// minPriority is the band the listing was filtered to, and hidden how many findings that removed,
	// reported so a short list next to large counts isn't mystifying.
	minPriority    string
	hidden         int
	hiddenBy       map[string][]finding // the same findings, by control
	verdict        norn.Verdict
	prioritized    bool
	p1, p2, p3, p4 int
	bands          map[string]sevCounts // per-control severity counts, for a run nothing ranked
	// controlBands is the same breakdown in the vocabulary the rest of the report speaks: how many
	// of each band a control accounts for. The verdict, the components and the gate all talk about
	// bands, and the control rows were the one place still answering in what a scanner called the
	// flaw rather than in what Draugr decided about it.
	controlBands map[string][4]int
	// controlFindings counts each control's findings, suppressed ones aside, whatever their band
	// or severity, so a control with none says so rather than describing empty counts.
	controlFindings map[string]int
	findings        []finding // sorted most-urgent first
	// copies are the findings correlation counted under another, suppressed ones aside. Nothing
	// counts them, and the fix list reads them for their locations, because a copy in a second
	// manifest is a second place to make the change.
	copies []finding
	// bySignal is how many findings each dataset moved up a band, and floored how many a control's
	// own rule raised. Counted over every finding, not only the ones shown: --top and
	// --min-priority narrow the listing, and "nothing raised" has to mean nothing in the run
	// rather than nothing on this page.
	bySignal map[string]int
	floored  int
	// notShipped is how many findings were lowered because no binary in their component's images
	// installs their version. Counted over every finding, for the reason bySignal is.
	notShipped int
	// kernelHeaders is how many findings are kernel advisories a scanner matched to a kernel headers
	// package through its kernel source (sarif.AsideKernelHeaders), each ranked P4. Counted over every
	// finding, for the reason bySignal is.
	kernelHeaders int
	// debianUnimportant is how many findings Debian's security tracker held at P4 by rating their CVE
	// unimportant for the release (scanpolicy.DebianUnimportantCap). Counted over every finding, for
	// the reason bySignal is.
	debianUnimportant int
	// writeAccess is how many findings are workflow shell injections whose step inserts only values
	// people with write access set (sarif.AsideWriteAccess), each ranked P4. Counted over every
	// finding, for the reason bySignal is.
	writeAccess int
	// shipsUnset counts, by component, the findings `ships: images` would lower: no binary in the
	// component's images installs their version, and the component does not declare its images are
	// everything it ships. Counted over every finding, for the reason bySignal is.
	shipsUnset map[string]int
	// matchable is how many findings name a CVE, in the rule id or among the aliases, the findings
	// KEV and EPSS could raise. Counted over every finding, for the reason onKEV is.
	matchable int
	// needsLookup is how many findings name no CVE and do name a Go or GitHub advisory id, the
	// findings KEV and EPSS reach only through the Go vulnerability database. Counted over every
	// finding, for the reason onKEV is.
	needsLookup int
	// importedNoCVE is how many findings read from another tool's file are about a vulnerability or
	// a package and name no CVE, which KEV and EPSS therefore never see. Counted over every finding,
	// for the reason matchable is.
	importedNoCVE int
	// importedNeedsLookup is how many of those importedNoCVE counts also need the lookup, so a run
	// whose lookup note already counts them does not count them twice.
	importedNeedsLookup int
	// byEcosystem counts the findings that name no CVE and do name an advisory id, by the OSV.dev
	// ecosystem whose advisories could give them one (exploit.OSVEcosystem). importedByEcosystem
	// counts the imported ones among them, for the reason importedNeedsLookup does.
	byEcosystem, importedByEcosystem map[string]int
	// bySource counts the findings whose CVE an OSV.dev record gave, by the record's source and
	// license, for the attribution those licenses ask for.
	bySource map[sourceLicense]int
	// onKEV is how many findings KEV lists, whether or not it raised them. Counted over every
	// finding, for the reason bySignal is.
	onKEV int
	// nonShipping is how many counted findings sit under docs, examples or tests. Counted over every
	// finding, for the reason bySignal is: the listing names the ones it shows, and a cut listing
	// cannot say how many of the rest there are.
	nonShipping int
	// nonShippingTests is how many of those are in tests, so a note over tests alone can say so.
	nonShippingTests int
	// aside is how many counted findings are listed after the rest for a reason of their own, such
	// as code a generator wrote, so the heading does not call the order priority alone.
	aside int
	// gateFailing is how many counted findings fail the gate on a run that failed, and
	// gateFailingNonShipping and gateFailingTests how many of them sit under docs, examples or tests,
	// and in tests. gateFailingControls counts those non-shipping ones by the control they were
	// reported under, since only some controls take the setting that sets them aside.
	// Counted over every finding, for the reason bySignal is: a listing cut at ten rows still has to
	// say what fails the run.
	gateFailing, gateFailingNonShipping, gateFailingTests int
	gateFailingControls                                   map[string]int
	// gateFirst says the findings view moved what fails the gate ahead of findings that do not
	// (gateFailingFirst), which the heading then names as the order.
	gateFirst bool

	// What the run could not do, and what it set aside. A report that omits these describes a thinner
	// run rather than a broken one. And a reader cannot tell the difference, which is the reading that
	// matters: a control whose scanner never ran found nothing because it looked at nothing.
	scanErrors map[string][]string // per control, what stopped it completing
	errored    []string            // controls that produced no report at all, so have no verdict row
	// effects are what the run did to its targets beyond reading them. Recorded because a scan
	// that sent traffic to a live endpoint is a thing that happened, and a report is where you
	// look to find out what happened.
	effects    []plugin.Effect
	suppressed int // findings a config.exclude rule matched
	// excluded lists those findings with the reason each was set aside. The count alone answers
	// "was anything hidden"; an auditor's question is "who decided this was acceptable, and
	// when", which needs the reason next to the finding.
	excluded   []finding
	sboms      int // SBOM documents produced
	sbomFormat string
}

// summarize collects priority counts and a ranked finding list from a run.
func summarize(d Data) summary {
	s := summary{
		verdict:         d.Verdict.Verdict,
		bands:           map[string]sevCounts{},
		scanErrors:      d.Run.ScanErrors,
		controlFindings: map[string]int{},
		effects:         d.Run.Effects,
		errored:         erroredControls(d),
		sboms:           len(d.Run.SBOMs),
	}
	// What config.exclude set aside, in findings as the bands count them.
	s.suppressed, _ = excludedCounts(d)
	if s.sboms > 0 {
		s.sbomFormat = string(d.Run.SBOMs[0].Format)
	}
	names := make([]string, 0, len(d.Run.Controls))
	for name := range d.Run.Controls {
		names = append(names, name)
	}
	sort.Strings(names)
	// The gate's own test, applied per finding, and only on a run it failed: on a passing run no
	// finding fails it, and asking would only cost the time.
	gate, judged := d.Gate.skald().Policy, d.Verdict.Verdict == norn.Fail

	for _, name := range names {
		rep := d.Run.Controls[name].Report
		for _, res := range rep.Results {
			// A flaw another finding is already counted for. In the report, deliberately not a second row
			// in the list of things to fix. The row that is there names it, and the action that clears it
			// names the copy's file as well as its own.
			if res.Correlated() {
				if !res.Suppressed() {
					s.copies = append(s.copies, findingOf(name, rep, res))
				}
				continue
			}
			// Suppressed by a Saga exclusion: still in the report, deliberately not in the
			// list of things to fix. The count is reported separately so the reader knows
			// findings were set aside rather than never found.
			if res.Suppressed() {
				s.excluded = append(s.excluded, finding{
					control: name, ruleID: res.RuleID, tool: res.Tool, scanner: scannerShown(res), priority: res.Priority,
					component:  res.Component,
					repository: res.Repository,
					location:   locationOf(res), message: res.Message,
					severity:      res.Severity(""),
					ranked:        res.RankedSeverity(),
					acceptedVia:   acceptedVia(res),
					justification: res.Suppression.Justification,
					dismissedBy:   dismissedBy(res.Suppression),
					decision:      decisionKey(res),
					recorded:      recordedIn(res),
					expires:       res.Suppression.Expires,
					helpURI:       rep.HelpURI(res.RuleID),
					pkg:           findingPackage(name, res.Package),
				})
				continue
			}
			if res.Priority != "" {
				s.prioritized = true
				at := s.controlBands[name]
				switch prioritization.Priority(res.Priority) {
				case prioritization.P1:
					s.p1++
					at[0]++
				case prioritization.P2:
					s.p2++
					at[1]++
				case prioritization.P3:
					s.p3++
					at[2]++
				case prioritization.P4:
					s.p4++
					at[3]++
				}
				if s.controlBands == nil {
					s.controlBands = map[string][4]int{}
				}
				s.controlBands[name] = at
			}
			s.controlFindings[name]++
			b := s.bands[name]
			b.add(res.RankedSeverity())
			s.bands[name] = b
			if res.Escalation != nil {
				if s.bySignal == nil {
					s.bySignal = map[string]int{}
				}
				s.bySignal[res.Escalation.Signal]++
			}
			if exploitedOf(res) != nil {
				s.onKEV++
			}
			if exploit.CVE(res) != "" {
				s.matchable++
			} else if importedVulnerability(res) {
				s.importedNoCVE++
				if exploit.NeedsLookup(res) {
					s.importedNeedsLookup++
				}
			}
			if eco := exploit.OSVEcosystem(res); eco != "" {
				s.byEcosystem = countUp(s.byEcosystem, eco)
				if importedVulnerability(res) {
					s.importedByEcosystem = countUp(s.importedByEcosystem, eco)
				}
			}
			if l := res.CVELookup; l != nil && l.Source != "" {
				if s.bySource == nil {
					s.bySource = map[sourceLicense]int{}
				}
				s.bySource[sourceLicense{l.Source, l.License}]++
			}
			if exploit.NeedsLookup(res) {
				s.needsLookup++
			}
			// A converter's raise explains its band in the same field and is no control's floor, which
			// is what the Signals row counts.
			if res.PriorityFloor != "" && !res.RaisedByConverter() {
				s.floored++
			}
			if sh := res.Shipped; sh != nil && sh.State == sarif.ShippedAbsent && sh.RankedAs != "" {
				s.notShipped++
			}
			if res.Aside == sarif.AsideKernelHeaders {
				s.kernelHeaders++
			}
			if res.PriorityCap == scanpolicy.DebianUnimportantCap {
				s.debianUnimportant++
			}
			if res.Aside == sarif.AsideWriteAccess {
				s.writeAccess++
			}
			if shipsWouldLower(res) {
				s.shipsUnset = countUp(s.shipsUnset, res.Component)
			}
			if res.NonShipping != "" {
				s.nonShipping++
				if res.NonShipping == nonshipping.Test {
					s.nonShippingTests++
				}
			} else if res.Aside != "" {
				s.aside++
			}
			f := findingOf(name, rep, res)
			if judged && gate.FindingFails(f.control, res) {
				f.failsGate = true
				s.countGateFailing(f)
			}
			s.findings = append(s.findings, f)
		}
	}
	sortFindings(s.findings)
	sortFindings(s.copies)
	// --min-priority narrows the listing, not the counts: you still see that 13 P3s exist while
	// working on the P1s. This matches the JSON report, so every format answers alike.
	if d.MinPriority != "" {
		s.minPriority = d.MinPriority
		kept := s.findings[:0]
		for _, f := range s.findings {
			if atOrAbove(f.priority, d.MinPriority) {
				kept = append(kept, f)
				continue
			}
			if s.hiddenBy == nil {
				s.hiddenBy = map[string][]finding{}
			}
			s.hiddenBy[f.control] = append(s.hiddenBy[f.control], f)
		}
		s.hidden = len(s.findings) - len(kept)
		s.findings = kept
	}
	return s
}

// countGateFailing counts a finding that fails the gate, and where it sits.
func (s *summary) countGateFailing(f finding) {
	s.gateFailing++
	if f.nonShipping == "" {
		return
	}
	s.gateFailingNonShipping++
	if f.nonShipping == nonshipping.Test {
		s.gateFailingTests++
	}
	if s.gateFailingControls == nil {
		s.gateFailingControls = map[string]int{}
	}
	s.gateFailingControls[f.control]++
}

// findingOf is one result as the human reporters and the fix list hold it.
//
// One constructor for the console, the HTML report, report.json's actions and the MCP server's
// fix list. The grouping keys on these fields, so two copies of this conversion are two answers
// to "what does this change clear" for the same scan.
//
// The control is the one the result names where it names one, and otherwise the report it was
// filed under. A run files results by control and leaves the field empty; a merged results.sarif
// has one report and every result carries its own, stamped when the run's reports were merged.
// findingPackage is the package a finding of control is about, as the reports read it. A license
// finding's package keeps its development mark and loses its name and version: every report reads a
// named package as one to upgrade, and no version changes a license. licensePackage names it from the
// rule id instead, as it does for a report written before the scanner named it.
func findingPackage(control string, p *sarif.Package) *sarif.Package {
	if control != "licenses" || p == nil {
		return p
	}
	kept := *p
	kept.Name, kept.Version, kept.PURL = "", "", ""
	return &kept
}

func findingOf(control string, rep sarif.Report, res sarif.Result) finding {
	if res.Control != "" {
		control = res.Control
	}
	return finding{
		control: control, ruleID: res.RuleID, tool: res.Tool, scanner: scannerShown(res), reporter: res.Reporter(),
		priority:        res.Priority,
		fingerprint:     res.Fingerprint(),
		escalation:      res.Escalation,
		exploited:       exploitedOf(res),
		rating:          res.Rating,
		distroRating:    res.DistroRating,
		reachability:    res.Reachability,
		shipped:         res.Shipped,
		shipsWouldLower: shipsWouldLower(res),
		alsoFoundBy:     alsoFoundBy(res),
		priorityFloor:   res.PriorityFloor,
		converter:       res.Converter,
		priorityCap:     res.PriorityCap,
		distroStatement: res.DistroStatement,
		severityFloor:   res.SeverityFloor,
		historical:      res.Historical,
		nonShipping:     res.NonShipping,
		aside:           res.Aside,
		writeAccess:     res.WriteAccess,
		uses:            res.Uses,
		platforms:       res.Platforms,
		component:       res.Component,
		repository:      res.Repository,
		location:        locationOf(res), message: res.Message,
		level: res.Level, severity: res.Severity(""), ranked: res.RankedSeverity(),
		helpURI: rep.HelpURI(res.RuleID),
		score:   res.Score, hasScore: res.HasScore,
		remediation:     res.Remediation(),
		builtUpstream:   res.BuiltUpstream,
		pkg:             findingPackage(control, res.Package),
		module:          res.Module,
		privilegeDrop:   res.PrivilegeDrop,
		baseUser:        res.BaseUser,
		operatingSystem: res.OperatingSystem,
		upgradePolicy:   res.UpgradePolicy,
		policyFrom:      res.UpgradePolicyFrom,
		image:           res.Image,
		ruleSummary:     rep.Rules[res.RuleID].ShortDescription,
		detail:          res.Detail,
	}
}

// atOrAbove reports whether a finding's priority is at least the requested band. An unprioritized
// finding has no band to compare, so a priority filter excludes it rather than guessing.
func atOrAbove(got, want string) bool {
	order := map[string]int{"P1": 4, "P2": 3, "P3": 2, "P4": 1}
	g, ok := order[strings.ToUpper(got)]
	if !ok {
		return false
	}
	return g >= order[strings.ToUpper(want)]
}

// maxLaterRank is laterRank's last place, a finding under docs, examples or tests.
const maxLaterRank = 2

// laterRank places a finding in the order before its band does: 0 for the rest, 1 for a finding set
// aside (generated code, a tool's dependency, a pinned action, an image's kernel headers, a workflow
// step only people with write access set the values of), 2 for one under docs, examples or tests.
// The aside findings come before docs and tests because generated code and the tools that run in CI
// are still part of what runs, kernel headers ship in the image, and the workflow still runs; a test
// fixture is not.
//
// groupActions ranks an action by the least of its findings' ranks, so the fix lists and the findings
// agree on what comes last.
func laterRank(f finding) int {
	switch {
	case f.nonShipping != "":
		return maxLaterRank
	case f.aside != "":
		return 1
	}
	return 0
}

// notRoot reports whether a finding saying an image runs as root carries evidence that its
// application does not: an entrypoint script that drops root, or a base image that sets a user.
func (f finding) notRoot() bool { return f.privilegeDrop != nil || f.baseUser != nil }

// droppedOrder places a finding inside its band: 1 where the image's application is known to run as
// another user (notRoot), which lists it after the rest, and 0 otherwise. groupActions ranks an action by the least of its findings', so an action clearing one
// finding without that evidence ranks as that finding does.
func droppedOrder(f finding) int {
	if f.notRoot() {
		return 1
	}
	return 0
}

// reachabilityOrder ranks what reachability analysis said of a finding, for ordering inside a band:
// 2 where a call path reaches the vulnerable code, 1 where no analysis gave an answer, and 0 where a
// verdict says nothing reaches it. A not-built mark is evidence that moves nothing, so it ranks as
// no answer.
func reachabilityOrder(f finding) int {
	switch {
	case f.reachability == nil:
		return 1
	case f.reachability.State == sarif.ReachabilityReachable:
		return 2
	case f.reachability.State == sarif.ReachabilityUnreachable:
		return 0
	}
	return 1
}

// sortFindings orders most-urgent first: shipped code before docs, examples and tests, then by
// priority, then numeric score, then SARIF level.
func sortFindings(fs []finding) {
	sort.SliceStable(fs, func(i, j int) bool {
		a, b := fs[i], fs[j]
		if c := rankOrder(a, b); c != 0 {
			return c < 0
		}
		// Then by where, so two findings that rank alike keep one order whichever order the scanner
		// wrote them in. A tool that reports concurrently writes them differently on every run, and
		// a list that reorders between two runs of the same commit reads as a change.
		if a.component != b.component {
			return a.component < b.component
		}
		if a.repository != b.repository {
			return a.repository < b.repository
		}
		if a.location != b.location {
			return placeBefore(a.location, b.location)
		}
		return a.ruleID < b.ruleID
	})
}

// placeBefore orders two locations in one repository, for findings nothing else tells apart. The first
// is the one a row covering several files names, so it is the file most worth opening.
//
// A Dockerfile or Compose file named for CI or tests comes after one that may be deployed. Then the
// files compare without their lines: compared with them, Dockerfile.e2e:1 sorts before Dockerfile:1,
// because a dot sorts before a colon.
func placeBefore(a, b string) bool {
	fileA, fileB := lineSuffix.ReplaceAllString(a, ""), lineSuffix.ReplaceAllString(b, "")
	if la, lb := builtForTests(fileA), builtForTests(fileB); la != lb {
		return lb
	}
	if fileA != fileB {
		return fileA < fileB
	}
	return a < b
}

// builtForTests reports whether file is a Dockerfile or a Compose file that declares nothing
// deployed. Only those two, whose names say what they build: a source file named for a test may hold
// the code that ships.
func builtForTests(file string) bool {
	words := nonshipping.NameWords(path.Base(file))
	declares := slices.ContainsFunc(words, func(w string) bool {
		return w == "dockerfile" || w == "containerfile" || w == "compose"
	})
	return declares && nonshipping.NotDeployed(file) != ""
}

// rankOrder compares two findings on everything sortFindings ranks by before where they are:
// negative where a comes first, positive where b does, and zero where only their places would
// order them.
func rankOrder(a, b finding) int {
	// Every finding in shipped code before any under docs, examples or tests, whatever their bands.
	//
	// Not within each band. A band reads the component's exposure and criticality, which describe
	// what the component ships, so a P1 in a test fixture is ranked for a place it does not run.
	// Ordered within bands, the fixtures of a chart repository fill every row of the list ten
	// thousand to one, and the shipped chart's findings are on a page nobody reaches. The band is
	// unchanged and so is the gate, which counts both.
	if ma, mb := laterRank(a), laterRank(b); ma != mb {
		return firstIf(ma < mb)
	}
	if ra, rb := prioritization.Priority(a.priority).Rank(), prioritization.Priority(b.priority).Rank(); ra != rb {
		return firstIf(ra > rb)
	}
	// Within a band, a finding the image's own entrypoint already answers comes after the rest: a
	// Dockerfile that sets no USER, whose entrypoint script starts the application as another user on
	// every path a start as root takes.
	//
	// Not by changing the band, which is only the evidence of one script that Draugr read, and the
	// finding is still counted where the scanner put it. Before every other key in the band, because
	// a finding whose fix is already in place is not the one to start on, however its severity reads.
	if da, db := droppedOrder(a), droppedOrder(b); da != db {
		return firstIf(da < db)
	}
	// Within a band, what somebody can act on comes first.
	//
	// Not by changing the band. Priority feeds the gate, and demoting a finding because nobody here
	// can fix it would weaken a build gate as a side effect of annotating a descriptor, a policy
	// change arriving as metadata, where the mechanism for "we accept this" already exists and
	// records who decided. The risk is also unchanged: a vulnerable control plane is exactly as
	// dangerous whether or not the fix is yours to apply.
	//
	// Ordering is the honest half of it. Two findings that matter equally, and one of them
	// has somewhere for the reader to start.
	if ao, bo := actionableRank(a), actionableRank(b); ao != bo {
		return firstIf(ao > bo)
	}
	// Then what is being exploited, as the fix list ranks its actions: a finding on KEV before one
	// EPSS scored, before neither. A critical on KEV is not raised, so its severity does not set it
	// apart from the critical beside it, and the catalog listing it is the reason to fix it first.
	if xa, xb := exploitationSignal(a), exploitationSignal(b); xa != xb {
		return firstIf(xa > xb)
	}
	// Then what reachability analysis found: a call path to the vulnerable code before no answer,
	// and no answer before a verdict that nothing reaches it. Before severity, because an unreachable
	// finding was lowered a level and can still share a band and a severity with a reachable one,
	// and then its higher score from before the verdict would put it first. The bands are unchanged.
	if ra, rb := reachabilityOrder(a), reachabilityOrder(b); ra != rb {
		return firstIf(ra > rb)
	}
	// Severity before the number behind it. Not every scanner publishes a score, and ordering
	// on the number alone sinks a critical nothing scored below every high that was, which on
	// a list headed "fix first" is the one place that cannot be wrong. The rating the band was
	// computed from is the comparable thing; the score refines it where both have one.
	if sa, sb := severityRank(rankedSeverity(a)), severityRank(rankedSeverity(b)); sa != sb {
		return firstIf(sa > sb)
	}
	if a.score != b.score {
		return firstIf(a.score > b.score)
	}
	if la, lb := levelRank(a.level), levelRank(b.level); la != lb {
		return firstIf(la > lb)
	}
	return 0
}

// firstIf is rankOrder's answer for a comparison that has decided: -1 where a comes first, 1 where
// b does.
func firstIf(aFirst bool) int {
	if aFirst {
		return -1
	}
	return 1
}

// severityRank orders the four ratings, with an unrated finding below all of them: a scanner that
// said nothing about how bad this is has not said it is worse than one that did.
func severityRank(sev sarif.Severity) int {
	switch sev {
	case sarif.SeverityCritical:
		return 4
	case sarif.SeverityHigh:
		return 3
	case sarif.SeverityMedium:
		return 2
	case sarif.SeverityLow:
		return 1
	default:
		return 0
	}
}

func levelRank(l sarif.Level) int {
	switch l {
	case sarif.LevelError:
		return 3
	case sarif.LevelWarning:
		return 2
	case sarif.LevelNote:
		return 1
	default:
		return 0
	}
}

// provenanceLine is one scanner's account of one control's run, ready to render.
type provenanceLine struct {
	Control string
	Tool    string
	Version string
	Detail  string
	// Unsettled is the count of checks the scanner left for a person as Detail words it, which the
	// console follows with where they are listed. Empty where it left none.
	Unsettled string
}

// provenanceLines collects what each scanner said about the run, in control order.
//
// A finding answers "what is wrong". Evidence also has to answer "what was measured, and against
// what", and for a compliance control that second question is the one an auditor asks first. The
// benchmark is chosen from the cluster rather than stated in the descriptor, so without this the
// report gives no way to know which standard produced it.
func provenanceLines(d Data) []provenanceLine {
	names := make([]string, 0, len(d.Run.Controls))
	for name := range d.Run.Controls {
		names = append(names, name)
	}
	sort.Strings(names)

	// A reachability analyzer accounts for its coverage in its own block, beside the counts that
	// statement qualifies. What else it says, such as the database it read, belongs here.
	analyzers := map[string]bool{}
	for _, a := range d.Run.Reachability.Analyzers {
		analyzers[a.Analyzer] = true
	}

	var out []provenanceLine
	for _, name := range names {
		for _, p := range d.Run.Controls[name].Report.Provenance {
			p.Fields = withUnsettled(d, name, p, coverageNamed(d, p))
			if analyzers[p.Tool] {
				p.Fields = withoutField(p.Fields, "coverage")
			}
			// The repository and revision are reported once for the run, not once per control:
			// five controls reading one checkout is one fact, and repeating it five times in a
			// block headed "measured against" is how a useful section becomes wallpaper.
			p.Fields = withoutRepositoryFields(p.Fields)
			// The analyses an import of GitHub's alerts found at another commit are counted in its
			// commit field; their names are for a reader checking that count.
			if p.Tool == plugin.ImportScanner && !d.Evidence {
				p.Fields = withoutField(p.Fields, sarif.ImportAnalysesElsewhere)
			}
			// A version with nothing else to say does not earn a line here. This block answers what
			// a control was measured against, which for a compliance control is the standard it
			// applied, and a row per scanner carrying only a build string turns that into a
			// version list. Which build ran is answered under Evidence, by the block that also
			// says how strongly Draugr can vouch for it, and in the report document itself.
			detail := p.Describe()
			if detail == "" {
				continue
			}
			out = append(out, provenanceLine{
				Control: name, Tool: p.Tool, Version: p.Version, Detail: detail,
				Unsettled: unsettledNote(d, name, p),
			})
		}
	}
	return out
}

// coverageNamed is p's fields with its coverage note naming the component it is about, in a run
// with more than one component. One component's tree holding no Go module says nothing about
// another's, and unnamed, the note reads as the control's beside findings it made elsewhere. With
// one component there is nothing to tell apart.
func coverageNamed(d Data, p sarif.Provenance) []sarif.Field {
	if p.Component == "" || len(d.Components) < 2 {
		return p.Fields
	}
	out := make([]sarif.Field, len(p.Fields))
	copy(out, p.Fields)
	for i := range out {
		if out[i].Key == "coverage" {
			out[i].Value = p.Component + ": " + out[i].Value
		}
	}
	return out
}

// withoutField drops every field with the given key, leaving the rest in order.
func withoutField(fields []sarif.Field, key string) []sarif.Field {
	out := make([]sarif.Field, 0, len(fields))
	for _, f := range fields {
		if f.Key != key {
			out = append(out, f)
		}
	}
	return out
}

// analyzerCoverage is what an analyzer said about how far it got, joined into one clause.
func analyzerCoverage(d Data, analyzer string) string {
	var said []string
	for _, name := range sortedControlNames(d) {
		for _, p := range d.Run.Controls[name].Report.Provenance {
			if p.Tool != analyzer {
				continue
			}
			for _, f := range coverageNamed(d, p) {
				if f.Key == "coverage" {
					said = append(said, f.Value)
				}
			}
		}
	}
	return strings.Join(said, " · ")
}

// maxFailureLength holds an analyzer's failure to a few lines of the block. ERRORS has the whole of it.
const maxFailureLength = 300

// analyzerFailures says where an analyzer failed and why, one clause per reason, or "" where it
// failed nowhere. Without it the counts beside it read as an answer about the whole run, and a
// reader of this block alone isn't told what to fix.
func analyzerFailures(d Data, analyzer string) string {
	var reasons []string
	components := map[string][]string{}
	for _, f := range d.Run.FailedScans {
		if f.Scanner != analyzer {
			continue
		}
		reason := strings.TrimPrefix(strings.Join(strings.Fields(f.Detail), " "), "run "+analyzer+": ")
		reason = truncate(reason, maxFailureLength)
		if _, ok := components[reason]; !ok {
			reasons = append(reasons, reason)
			components[reason] = nil
		}
		if f.Component != "" && !slices.Contains(components[reason], f.Component) {
			components[reason] = append(components[reason], f.Component)
		}
	}
	said := make([]string, 0, len(reasons))
	for _, reason := range reasons {
		where := ""
		// With one component there is nothing to tell apart, as coverageNamed has it.
		if len(d.Components) > 1 && len(components[reason]) > 0 {
			where = " in " + english.And(components[reason])
		}
		said = append(said, "failed"+where+": "+reason)
	}
	return strings.Join(said, " · ")
}

// joinSaid joins the clauses that say something.
func joinSaid(clauses ...string) string {
	return strings.Join(slices.DeleteFunc(clauses, func(s string) bool { return s == "" }), " · ")
}

// sortedControlNames orders the run's controls, so a report built twice reads the same.
func sortedControlNames(d Data) []string {
	names := make([]string, 0, len(d.Run.Controls))
	for name := range d.Run.Controls {
		names = append(names, name)
	}
	sort.Strings(names)
	return names
}

// Label renders the tool and version as one string, the version omitted when unknown.
func (p provenanceLine) Label() string {
	if p.Version == "" {
		return p.Tool
	}
	return p.Tool + " " + p.Version
}

// dedupeMessages collapses identical failures, noting how many jobs hit each.
//
// The engine records one entry per job, which is right: each belongs to a real job and the SARIF
// and the JSON report should keep them. In a summary it reads differently, two components whose
// scanner binary is missing produce the same sentence twice, and two identical lines invite the
// reader to look for the difference between them. There isn't one: the message is the same missing
// binary either way, and the duplicate carries nothing about which job it came from.
func dedupeMessages(msgs []string) []string {
	seen := map[string]int{}
	order := make([]string, 0, len(msgs))
	for _, m := range msgs {
		if _, ok := seen[m]; !ok {
			order = append(order, m)
		}
		seen[m]++
	}
	out := make([]string, 0, len(order))
	for _, m := range order {
		if n := seen[m]; n > 1 {
			m = fmt.Sprintf("%s (%d jobs)", m, n)
		}
		out = append(out, m)
	}
	return out
}

// suppressionLine renders the one-line account of what was set aside, and under `full` by whom.
//
// Named for where the decision lives rather than opening with a count, so the lines that report an
// acceptance all begin with the thing a reader would go and edit, and read as one set.
//
// Who accepted it is behind `full`. A descriptor with thirty exclusions signed by eight people
// prints eight names on one line every run, and the question they answer, who decided this was
// acceptable, is asked of the evidence rather than of a scan somebody is reading to find out what
// to fix. It stays in report.json and in the SARIF beside the result it justifies either way.
func suppressionLine(d Data, full bool) string {
	n, locations := excludedCounts(d)
	if n == 0 {
		return ""
	}
	line := "config.exclude: " + suppressedCount(n, locations)
	if !full {
		return line
	}
	// Only named when there is more than one, so a descriptor that is a single file reads exactly
	// as it did before fragments existed. The breakdown answers a question that only arises once
	// the exclusions live somewhere other than the file you opened.
	if sources := suppressionSources(d); len(sources) > 1 {
		var where []string
		// How many files a descriptor is split across is the customer's decision, so this is a list
		// with no end a reader can predict. Named while it is a set somebody reads, counted once it
		// is a set they scan past, and the fragments are sorted by weight so the ones named are the
		// ones carrying most of the exclusions.
		if len(sources) > mostSourcesNamed {
			line = fmt.Sprintf("config.exclude: %s · across %s",
				suppressedCount(n, locations), english.Count(len(sources), "file"))
			return line
		}
		for _, src := range sources {
			where = append(where, fmt.Sprintf("%d from %s", src.n, src.name))
		}
		line = fmt.Sprintf("config.exclude: %s · %s",
			suppressedCount(n, locations), strings.Join(where, ", "))
	}
	// Who accepted what used to be appended here, and it is a table now: one row per decision,
	// carrying the reason as well as the name, which a clause in a sentence has no room for. A
	// count and a roll call of the same findings on one line is the same fact twice.
	return line
}

// mostSourcesNamed is how many descriptor files the breakdown names before it counts them instead.
//
// Four fits the line at every width the report is read at, and past four the names stop being a
// thing somebody reads and become a thing they scan past on the way to the number.
const mostSourcesNamed = 4

// importedLine renders the one-line account of what a supplier's own analysis excused, and under
// `full` which supplier said so.
//
// The same shape as the exclusion line, for the same reason: three suppliers named on one line is
// three names a reader scans past on every run, and it is the evidence they belong to.
func importedLine(d Data, full bool) string {
	n := d.Run.Imported
	if n == 0 {
		return ""
	}
	line := fmt.Sprintf("VEX: %s excused", english.Count(n, "finding"))
	if !full {
		return line
	}
	authors, counts := importedAttribution(d)
	var parts []string
	for _, who := range authors {
		parts = append(parts, fmt.Sprintf("%d asserted by %s", counts[who], who))
	}
	if len(parts) > 0 {
		line += " · " + strings.Join(parts, ", ")
	}
	return line
}

// silencedLine renders the one-line account of what a comment in the source set aside.
//
// A third line rather than a third number on an existing one, and for the same reason the imported
// count is its own: the three answer the auditor's question with different people at the end of
// them. A descriptor rule was written where whoever owns the descriptor can see it. A supplier's
// claim is answerable by the supplier. This one was written wherever it was convenient, in a
// comment or in the scanner's own configuration, and nobody else necessarily knows it is there.
// Which is exactly why it is the one most worth printing.
func silencedLine(d Data) string {
	n := nativeSilenced(d)
	if n == 0 {
		return ""
	}
	// The count and nothing else, in the word the other rows use. What makes this row the weakest
	// of the three, an exclusion with no author and no date, set outside the descriptor, is the
	// argument for printing it rather than something to print on it: the label says which row this
	// is and the documentation says what the label means.
	return fmt.Sprintf("scanner exclusions: %s suppressed", english.Count(n, "finding"))
}

// unlistedRow is one scanner's configuration file that kept findings from it without listing them:
// where is the file, with its repository where the run read more than one, and said what it did.
type unlistedRow struct{ where, said string }

// unlistedRows are the rows for the configuration files that kept findings from a scanner and left
// no record of them, one per repository, file and scanner. Silenced counts what a scanner reported
// as set aside; these reported nothing, so the row names the file in place of a count.
func unlistedRows(d Data) []unlistedRow {
	repos := map[string]bool{}
	for _, c := range d.Run.Declared.Components {
		for _, r := range c.Repositories {
			repos[r] = true
		}
	}
	out := make([]unlistedRow, 0, len(d.Run.Unlisted))
	for _, u := range d.Run.Unlisted {
		where := u.File
		if len(repos) > 1 && u.Repository != "" {
			where += " in " + path.Base(strings.TrimRight(u.Repository, "/"))
		}
		said := "kept some files from " + u.Scanner + "; what it covered is not listed"
		switch {
		case u.Scanner == "gitleaks":
			said = "its allowlist kept some findings from " + u.Scanner + "; what it covered is not listed"
		case path.Base(u.File) != ".semgrepignore":
			said = "can set aside " + u.Scanner + " findings without listing them"
		}
		out = append(out, unlistedRow{where: where, said: said})
	}
	return out
}

// nativeSilenced counts what the scanners this run started set aside on their own: the engine's
// count of every scanner's exclusion, less the ones an imported file's tool recorded, which
// toolAsides names by that tool.
func nativeSilenced(d Data) int {
	n := d.Run.Silenced
	for _, row := range toolAsides(d) {
		n -= row.n
	}
	return max(n, 0)
}

// toolAside is what Draugr set aside because the tool that wrote an imported file suppressed it:
// the tool as the report names its findings (sarif.Result.Reporter), how many, and each place and
// reason the tool recorded.
type toolAside struct {
	reporter string
	n        int
	reasons  []toolReason
	// service is where a person set the findings aside, for a row no tool suppressed: GitHub's
	// alerts, or another service an import reads, such as SonarQube. Empty for a tool's row.
	service string
}

// asideLabel names the ACCEPTED row a set-aside imported finding is counted on: the tool as the
// report names its findings, or for an alert dismissed in GitHub the service and the tool whose
// analysis raised it, `GitHub code scanning (CodeQL)`, or the service alone where the tool is it.
func asideLabel(res sarif.Result) string {
	s := res.Suppression
	if s == nil || s.Service == "" {
		return res.Reporter()
	}
	if res.Tool == "" || res.Tool == s.Service {
		return s.Service
	}
	return s.Service + " (" + res.Tool + ")"
}

// toolReason is one place and reason a tool recorded for findings it suppressed: where
// (sarif.SuppressedIn), the justification as the file wrote it, empty for none, how many, and the
// rules.
type toolReason struct {
	in, why string
	// who is who dismissed the findings, where the service they were dismissed in records a person,
	// and empty where the tool records nobody.
	who   string
	n     int
	rules []string
}

// recordedWhere is where the tool recorded the suppression as a reason line says it: in the code or in
// its settings for a file's tool, and dismissed in the service for an alert dismissed there.
func recordedWhere(s *sarif.Suppression) string {
	if s.Service != "" {
		return s.Where()
	}
	return sarif.SuppressedIn(s.Kind)
}

// dismissedBy is who dismissed a finding in the service an import read it from, empty where the
// suppression was read from a file, which has no field for a person.
func dismissedBy(s *sarif.Suppression) string {
	if s == nil || s.Service == "" {
		return ""
	}
	return s.Author
}

// whoOf is who a reason's findings were dismissed by as the Who column shows it, or that the tool
// recorded nobody.
func (r toolReason) whoOf() string {
	if r.who == "" {
		return whoCell
	}
	return r.who
}

// reason is the justification as a cell shows it, under a heading that already says it is one.
func (r toolReason) reason() string {
	if strings.TrimSpace(r.why) == "" {
		return sarif.GivenReason("")
	}
	return findingSummary(r.why)
}

// said is the row's statement: what the tool did, and what Draugr did with it.
func (t toolAside) said() string {
	switch {
	case t.service == "":
		return english.Count(t.n, "finding") + " the tool suppressed, not counted"
	case sarif.GitHubService(t.service):
		return english.Count(t.n, "alert") + " dismissed in GitHub, not counted"
	}
	return english.Count(t.n, "finding") + " set aside in " + t.service + ", not counted"
}

// evidenceHint ends the console's row where the reasons are not under it, saying where they are.
const evidenceHint = "--evidence lists why"

// whoCell is sarif.WhoNotRecorded under a column already headed Who.
var whoCell = strings.TrimPrefix(sarif.WhoNotRecorded, "who: ")

// notes are the row's reasons, one line each, as --evidence shows them under it, after a line
// saying who suppressed them is unrecorded. Said rather than left out, because a SARIF suppression
// has no field for a person, and a reader should not take a missing name for one the report
// dropped. Once for the tool rather than on every line, since it holds for every finding the file
// holds, and a reason line that carried it too would run past the edge of the screen.
//
// A service that records who dismissed an alert, as GitHub does, names them on each reason line
// instead, and the line saying nobody is recorded is left out where every reason names someone.
func (t toolAside) notes() []string {
	out := make([]string, 0, len(t.reasons)+1)
	if slices.ContainsFunc(t.reasons, func(r toolReason) bool { return r.who == "" }) {
		out = append(out, sarif.WhoNotRecorded)
	}
	for _, r := range t.reasons {
		in := r.in
		if r.who != "" {
			in += " by " + r.who
		}
		parts := []string{in, findingSummary(sarif.GivenReason(r.why)), english.Count(r.n, "finding")}
		if rules := decisionRules(r.rules); rules != "" {
			parts = append(parts, rules)
		}
		out = append(out, strings.Join(parts, " · "))
	}
	return out
}

// toolAsides groups the findings an imported file's tool suppressed by that tool, most first, then
// by name, and within a tool by where and why, most first.
//
// By tool, because the tool is where a reader goes to see or undo the decision, and two files the
// same tool wrote are one place to look. Every copy counts, as the engine's count of the scanners'
// own exclusions does, so the rows and the scanner exclusions line together sum to that count.
func toolAsides(d Data) []toolAside {
	type at struct{ in, why, who string }
	byTool := map[string]*toolAside{}
	reasons := map[string]map[at]*toolReason{}
	var order []*toolAside
	for _, cr := range d.Run.Controls {
		for _, res := range cr.Report.Results {
			if !res.SetAsideInImport() {
				continue
			}
			who := asideLabel(res)
			row := byTool[who]
			if row == nil {
				row = &toolAside{reporter: who, service: res.Suppression.Service}
				byTool[who], reasons[who] = row, map[at]*toolReason{}
				order = append(order, row)
			}
			row.n++
			// Where, with the last day it holds where the tool recorded one, so an acceptance written to end
			// says when beside where it was written.
			where := recordedWhere(res.Suppression)
			if res.Suppression.Expires != "" {
				where += " until " + res.Suppression.Expires
			}
			k := at{where, strings.TrimSpace(res.Suppression.Justification), dismissedBy(res.Suppression)}
			r := reasons[who][k]
			if r == nil {
				r = &toolReason{in: k.in, why: k.why, who: k.who}
				reasons[who][k] = r
			}
			r.n++
			if res.RuleID != "" && !slices.Contains(r.rules, res.RuleID) {
				r.rules = append(r.rules, res.RuleID)
			}
		}
	}
	out := make([]toolAside, 0, len(order))
	for _, row := range order {
		for _, r := range reasons[row.reporter] {
			slices.Sort(r.rules)
			row.reasons = append(row.reasons, *r)
		}
		sort.Slice(row.reasons, func(i, j int) bool {
			a, b := row.reasons[i], row.reasons[j]
			if a.n != b.n {
				return a.n > b.n
			}
			if a.in != b.in {
				return a.in < b.in
			}
			if a.why != b.why {
				return a.why < b.why
			}
			return a.who < b.who
		})
		out = append(out, *row)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].n != out[j].n {
			return out[i].n > out[j].n
		}
		return out[i].reporter < out[j].reporter
	})
	return out
}

// settingRow is what one setting set aside: the key that decided, the reason each finding carries,
// and how many.
type settingRow struct {
	key, reason string
	// n counts findings as the bands and report.json do, a flaw that correlation counts once
	// counted once; locations counts every scanner's copy, one per file it was found in.
	n, locations int
}

// said is the row's statement, in the words the other rows use.
func (r settingRow) said() string {
	return fmt.Sprintf("%s · %s", suppressedCount(r.n, r.locations), r.reason)
}

// suppressedCount is a count of suppressed findings, in the unit the bands and report.json use,
// with the locations they were found at where those are more: one advisory on a package two
// lockfiles hold is one finding at two locations.
func suppressedCount(findings, locations int) string {
	if locations > findings {
		return fmt.Sprintf("%s suppressed at %s", english.Count(findings, "finding"), english.Count(locations, "location"))
	}
	return english.Count(findings, "finding") + " suppressed"
}

// where is the row's key with the value it holds, `config.controls.sca.devDependencies: suppress`,
// which is what a reader reads to see why these were set aside and edits to count them again.
func (r settingRow) where() string {
	return r.key + ": " + settingValue(r.key)
}

// settingValue is the value a setting holds when it sets findings aside. A setting that counts them
// sets nothing aside, so the row only ever states the one value: suppress, or false for the
// deprecated includeDevDeps it is read from.
func settingValue(key string) string {
	if strings.HasSuffix(key, ".includeDevDeps") {
		return "false"
	}
	return "suppress"
}

// settingRows counts the findings a control's setting set aside, one row per key and reason, most
// first, then by key so a report is reproducible.
//
// A row per key because the key is what a reader edits, and a component that set its own is a
// different line from the project's. A flaw correlation counts once is one finding here too, so
// the rows sum to report.json's suppressed total, and every scanner's copy counts as a location.
func settingRows(d Data) []settingRow {
	type at struct{ key, reason string }
	findings, locations := map[at]int{}, map[at]int{}
	for _, cr := range d.Run.Controls {
		for _, res := range cr.Report.Results {
			if !res.SetAsideBySetting() {
				continue
			}
			k := at{res.Suppression.Source, res.Suppression.Justification}
			locations[k]++
			if !res.Correlated() {
				findings[k]++
			}
		}
	}
	out := make([]settingRow, 0, len(locations))
	for k, n := range locations {
		out = append(out, settingRow{key: k.key, reason: k.reason, n: findings[k], locations: n})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].n != out[j].n {
			return out[i].n > out[j].n
		}
		if out[i].key != out[j].key {
			return out[i].key < out[j].key
		}
		return out[i].reason < out[j].reason
	})
	return out
}

// alsoFoundBy is what the other scanners said about this same flaw.
func alsoFoundBy(res sarif.Result) []sarif.Observation {
	if res.Correlation == nil {
		return nil
	}
	return res.Correlation.AlsoFoundBy
}

// reachabilityBlock reports what reachability analysis concluded, as a labeled block: a row per
// analyzer, then the caveats that apply.
//
// A block rather than a sentence, and a row per analyzer rather than a total, because more than one
// analyzer can run and they do not answer the same question the same way, one may follow a call
// graph and another a framework's routing, over different ecosystems. Summed into a single figure
// they would read as one verdict of uniform strength, which is the claim readers are told to be
// most careful of.
//
// The caveats are printed once beneath the rows rather than per analyzer, because they describe
// what Draugr does with a verdict, which does not vary by tool.
func reachabilityBlock(d Data) (rows []string, notes []string) {
	r := d.Run.Reachability
	if !r.Ran() {
		return nil, nil
	}
	width := 0
	for _, a := range r.Analyzers {
		if n := len(a.Analyzer); n > width {
			width = n
		}
	}
	for _, a := range r.Analyzers {
		// An analyzer that decided nothing has one thing to say, and it is not a pair of zeros.
		// The counts are the answer where there is one; where there is none, why there is none is
		// the answer, and printing both put a sentence about finding no module beside a count of
		// what was decided, which reads as the report contradicting itself.
		if a.Reachable+a.Unreachable+a.Unknown == 0 {
			said := joinSaid(analyzerCoverage(d, a.Analyzer), analyzerFailures(d, a.Analyzer))
			if said == "" {
				said = "no verdict on any finding"
			}
			rows = append(rows, fmt.Sprintf("%-*s  %s", width, a.Analyzer, said))
			continue
		}
		row := fmt.Sprintf("%-*s  %d reachable, %d unreachable", width, a.Analyzer, a.Reachable, a.Unreachable)
		if a.Unknown > 0 {
			row += fmt.Sprintf(", %d unknown", a.Unknown)
		}
		if a.Contributed > 0 {
			row += fmt.Sprintf(" (%s only it reported)", english.Count(a.Contributed, "finding"))
		}
		row = joinSaid(row, analyzerFailures(d, a.Analyzer))
		rows = append(rows, row)
	}
	if r.Unknown > 0 {
		// Named whenever there is any, because it is the qualifier on everything above it: a
		// dependency no analysis decided has not been found safe. Said of the verdict and not of the
		// coverage, because an analyzer can cover a dependency and still have nothing to decide on,
		// which the finding's own line then says (undecidedReason).
		//
		// "no analyzer" rather than "the analyzer", which is the same count read as a statement
		// about one tool. The block above prints a row per analyzer precisely because more than
		// one can run, and unknown is the state where none of them reached a verdict.
		//
		// "unknown" rather than a second word for it. It is the value the descriptor, the schema
		// and `report.json` all carry, and a reader who meets one word in the terminal and goes
		// looking for it in the documentation should find the same one.
		notes = append(notes, "Unknown means no analyzer reached a verdict. Those are ranked as reported.")
	}
	return rows, notes
}

// reachabilityPath is the line under a finding naming the call path that keeps it where it is, or
// "" where analysis had nothing to say.
//
// Only the reachable verdict, because that is the one with something to add: nothing moved, and
// the reason the finding stands is a path through the reader's own code. A verdict that lowered a
// band is marked on the row instead, and says who lowered it.
func reachabilityPath(r *sarif.Reachability) string {
	if r == nil || r.State != sarif.ReachabilityReachable {
		return ""
	}
	out := "reachable"
	// A path from code only another platform builds is one the reader's own build may never compile,
	// so the build it is in is named: "reachable in the windows/amd64 build".
	if note := platformNote(r.Platforms); note != "" {
		out += " in the " + note
	}
	if p := shortestCallPath(r.Paths); p != "" {
		out += ": " + p
	}
	return out + attribution(r)
}

// undecidedReason says why an analyzer that ran gave no verdict, and who it was: "module used, the
// advisory names no function (govulncheck, 2026-12-29)". "" where the analyzer gave no reason.
func undecidedReason(r *sarif.Reachability) string {
	if r == nil || r.State != sarif.ReachabilityUnknown || r.Reason == "" {
		return ""
	}
	return r.Reason + attribution(r)
}

// unreachableCredit names who decided a finding is never called, and when.
//
// The mark on the row says the band was lowered; this is the part a reader would otherwise have to
// take on trust. A call graph does not see reflection or code generated tomorrow, so which
// analyzer ran and which day it ran are what make the claim one somebody can argue with.
//
// Not the method. Every method that lowers a band is one Draugr treats as evidence of absence, so
// naming it here separates two analyzers a reader would act on identically, at the cost of the
// line the finding's own sentence shares. Where the method decided something the reader cannot
// otherwise see, it is named: see unreachableStanding.
func unreachableCredit(r *sarif.Reachability) string {
	if r == nil || r.State != sarif.ReachabilityUnreachable || r.RankedAs == "" {
		return ""
	}
	if len(r.Programs) > 0 {
		// A finding on an image does not say which program it is about, and this verdict is about them.
		return "no vulnerable function in " + sarif.ProgramList(r.Programs) + attribution(r)
	}
	credit := strings.TrimSuffix(strings.TrimPrefix(attribution(r), " ("), ")")
	if r.Build == nil || len(r.Build.Platforms) == 0 || credit == "" {
		return credit
	}
	// The build the call graph covered, beside who drew it: a verdict of no path holds for the
	// platforms analyzed, and a binary for another may still make the call.
	return strings.Replace(credit, r.Analyzer, r.Analyzer+" on "+english.And(r.Build.Platforms), 1)
}

// notBuiltWord is the facts line's word for a finding on a module the analyzed build does not
// compile, or "" for any other. It says what was read and carries no arrow: the band did not move,
// because the platforms analyzed may not be all that ship.
func notBuiltWord(r *sarif.Reachability) string {
	if r == nil || r.State != sarif.ReachabilityNotBuilt {
		return ""
	}
	return "not built"
}

// notBuiltEvidence names the build a module is missing from, and who read it, for the line under the
// row: "not in the linux/amd64 build analyzed, no extra build tags (govulncheck, 2026-11-16)". Only
// the build that was read, because a module compiled only for another platform or under a tag nobody
// set is still in somebody's binary. "" for any other state.
func notBuiltEvidence(r *sarif.Reachability) string {
	if r == nil || r.State != sarif.ReachabilityNotBuilt {
		return ""
	}
	return notBuiltNote(r.Build) + attribution(r)
}

// notBuiltNote names the build a module is missing from: its platforms and the build tags set.
func notBuiltNote(b *sarif.AnalyzedBuild) string {
	if b == nil || len(b.Platforms) == 0 {
		return "not in the build analyzed"
	}
	out := "not in the " + platformNote(b.Platforms) + " analyzed"
	if len(b.Platforms) > 1 {
		out = "in none of the " + platformNote(b.Platforms) + " analyzed"
	}
	if len(b.Tags) == 0 {
		return out + ", no extra build tags"
	}
	return out + ", " + english.Choose(len(b.Tags), "build tag ", "build tags ") + english.And(b.Tags)
}

// unreachableStanding reports an unreachable verdict that left the band where it was.
//
// The row carries no mark in that case, so without this line the finding reads as one nothing was
// ever said about. Two things put a verdict here, and the reader's next move differs by which: a
// method whose negative Draugr does not treat as evidence of absence, where the verdict is a lead
// worth following by hand; and an analyzer that did not say how it decided, where it is not.
//
// A finding already at the lowest band is neither. Nothing moved because there was nowhere to move
// it, and the analyzer was believed.
func unreachableStanding(r *sarif.Reachability) string {
	if r == nil || r.State != sarif.ReachabilityUnreachable || r.RankedAs != "" {
		return ""
	}
	if sarif.ProvesAbsence(r.Method) {
		return ""
	}
	credit := attribution(r)
	switch {
	case r.Method != "":
		return "unreachable · " + r.Method + " · band unchanged" + credit
	case credit != "":
		return "unreachable · method not stated · band unchanged" + credit
	default:
		// Nothing said who decided or how. "method not stated" on its own has no subject, and a
		// line whose subject a reader has to guess at is worse than one that names both absences.
		return "unreachable · no analyzer or method named · band unchanged"
	}
}

// attribution names the analyzer and the day it ran. A reachability verdict describes one
// revision of the code, so a claim without a date is not one a reader can check.
func attribution(r *sarif.Reachability) string {
	if r.Analyzer == "" {
		return ""
	}
	if r.AsOf == "" {
		return " (" + r.Analyzer + ")"
	}
	return " (" + r.Analyzer + ", " + r.AsOf + ")"
}

// shortestCallPath renders the shortest route as one line, which is what a reader needs before
// deciding whether to open the full evidence in the JSON or the SARIF.
func shortestCallPath(paths []sarif.CallPath) string {
	shortest, ok := sarif.ShortestCallPath(paths)
	if !ok {
		return ""
	}
	return shortest.String()
}

// importedAttribution counts imported suppressions by the author who asserted them.
//
// A document with no author is reported as such rather than skipped. A claim nobody signed is
// still a claim somebody chose to accept, and its anonymity is the most interesting thing about it.
func importedAttribution(d Data) (authors []string, counts map[string]int) {
	counts = map[string]int{}
	for _, cr := range d.Run.Controls {
		for _, res := range cr.Report.Results {
			if !res.Imported() {
				continue
			}
			who := res.Suppression.Author
			if who == "" {
				who = "an unnamed author"
			}
			if _, seen := counts[who]; !seen {
				authors = append(authors, who)
			}
			counts[who]++
		}
	}
	sort.Strings(authors)
	return authors, counts
}

// sourceCount is one file's contribution to the suppressions in a run.
type sourceCount struct {
	name string
	n    int
}

// suppressionSources counts suppressions per originating file, most first, then by name so a
// report is reproducible.
func suppressionSources(d Data) []sourceCount {
	counts := map[string]int{}
	for _, cr := range d.Run.Controls {
		for _, res := range cr.Report.Results {
			if res.Suppression == nil || res.Suppression.Source == "" {
				continue
			}
			// A supplier's claim is counted and attributed by importedLine, which names the
			// author rather than the file. Counting it here as well made the breakdown sum to
			// more than the total it was breaking down.
			//
			// The scanner's own carry a file too, and it is the scanner's file rather than a
			// fragment of this descriptor. Counted here it read as a `config.exclude` rule, which
			// says this project signed something it never saw.
			//
			// A setting's Source is the key that decided, not a file, and settingRows counts it.
			if res.Imported() || res.SetAsideByScanner() || res.SetAsideBySetting() || res.Correlated() {
				continue
			}
			counts[res.Suppression.Source]++
		}
	}
	out := make([]sourceCount, 0, len(counts))
	for name, n := range counts {
		out = append(out, sourceCount{name: name, n: n})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].n != out[j].n {
			return out[i].n > out[j].n
		}
		return out[i].name < out[j].name
	})
	return out
}

// RepositoriesFrom collects which repository each scan read, and at which commit.
func RepositoriesFrom(run engine.Result) []RepositoryProvenance {
	names := make([]string, 0, len(run.Controls))
	for name := range run.Controls {
		names = append(names, name)
	}
	sort.Strings(names)
	reports := make([]sarif.Report, 0, len(names))
	for _, name := range names {
		reports = append(reports, run.Controls[name].Report)
	}
	return sarif.RepositoriesIn(reports)
}

// withoutRepositoryFields drops the fields that belong to the report-level repository line.
func withoutRepositoryFields(fields []sarif.Field) []sarif.Field {
	out := make([]sarif.Field, 0, len(fields))
	for _, f := range fields {
		switch f.Key {
		case "repository", "revision", "uncommitted", "uncommittedUnread":
		default:
			out = append(out, f)
		}
	}
	return out
}

// actionableRank orders findings of equal priority by whether the reader can do something.
//
// Three steps rather than a boolean, because "upgrade this" and "move the release underneath you"
// are both actions and the first is smaller. Nothing here changes what a finding is worth, only
// which of two equally urgent ones is worth reading first.
//
// A finding about no package, in the reader's own code, configuration, Dockerfile or a committed
// secret, ranks with an upgrade (editFixed). sarif.Result.Remediation gives it RemediationNone, because no
// package version clears it, but an edit the reader makes does, and that is as much somewhere to
// start as an upgrade is. Ranked with a package nobody has fixed, every advisory with a fixed
// version would come before it in its band, whatever exploitation, reachability and severity say.
func actionableRank(f finding) int {
	switch f.remediation {
	case sarif.RemediationUpgrade:
		return 3
	case sarif.RemediationUpstream:
		return 2
	case sarif.RemediationNone:
		if editFixed(f) {
			return 3
		}
		return 1
	case sarif.RemediationExternal:
		// Still reported, still counted, still failing the gate if policy says so, last within its band
		// because the reader cannot start here.
		return 0
	default:
		return 1
	}
}

// editFixed reports whether a finding is cleared by an edit the reader makes rather than by a
// package version: one about no package, from a control that reads the reader's own code,
// configuration or credentials. Like the fix column, it goes by the control rather than by whether a
// package came with it: a dependency or image scanner that reported no package metadata has still
// reported a dependency, and a license is a decision about one. Something somebody else builds is not
// the reader's to edit.
func editFixed(f finding) bool {
	if f.pkg != nil && f.pkg.Name != "" || f.builtUpstream {
		return false
	}
	switch f.control {
	case "sca", "images", "licenses":
		return false
	}
	return true
}

// GateSettings is the policy a verdict was produced under, as the report states it.
//
// Held here rather than recomputed from the Saga: the effective gate is the descriptor, the
// configuration and the flags resolved together, and a reporter deriving it a second time is how
// the report and the verdict come to disagree about the run they describe.
type GateSettings struct {
	// Threshold is the severity band that fails a control by default.
	Threshold sarif.Severity
	// PerControl overrides Threshold for named controls, on a severity gate.
	PerControl map[string]sarif.Severity
	// FailOnPriority additionally fails on a priority band, when set.
	FailOnPriority string
	// PerControlBand overrides the band for named controls, on a band gate. The other half of
	// PerControl: a threshold only applies in the vocabulary its gate asks in, so exactly one of
	// these is ever populated.
	PerControlBand map[string]string
	// Disabled is --no-gate: the verdict is reported and the command still exits 0.
	Disabled bool
	// FailOnNew is the gate on new findings in force, from config.gate.failOnNew or --fail-on-new,
	// and empty where neither set one.
	FailOnNew string
	// FailOnNewFrom names the setting FailOnNew came from, config.gate.failOnNew or --fail-on-new,
	// for the line that states the gate.
	FailOnNewFrom string
	// DeclaredNew is the descriptor's own config.gate.failOnNew, whatever --fail-on-new said, and
	// empty where it sets none. The sarif report records it, so a later comparison reading this scan
	// as its base holds a change to at least the gate its base committed to.
	DeclaredNew string
	// HeldToBase is set where FailOnNew is the base scan's recorded config.gate.failOnNew, applied
	// because this scan's descriptor sets a weaker one or none.
	HeldToBase bool
	// HeldNotes say what the base's declaration decided beyond this scan's, a sentence each: a
	// control the base ran that this scan does not, new findings ranked by the base's
	// classification, and findings excused by an exclusion the change adds. Empty where nothing.
	HeldNotes []string
	// New is the run's comparison with a base scan, nil where none ran.
	New *skald.NewFindings
	// BasePath is the file --base named, which names the base where its SARIF records no revision.
	BasePath string
	// WholeRun is the outcome of the gate above over every finding, on a run the gate on new
	// findings judged instead. Empty on any other run, whose verdict is that outcome.
	WholeRun norn.Verdict
}

// judgesChange reports whether the gate on new findings decides this run's verdict: a --base was
// compared and a threshold for what it introduced is set. The whole run's outcome is then recorded
// in WholeRun and decides nothing.
func (g GateSettings) judgesChange() bool { return g.New != nil && g.FailOnNew != "" }

// baseName is the base as the report quotes it.
func (g GateSettings) baseName() string { return BaseName(g.New.Base, g.BasePath) }

// GateForReport is the run's gate in the shape the JSON document states it, for a caller writing
// that document through skald rather than through this package's reporters.
func (d Data) GateForReport() *skald.Gate { return d.Gate.skald() }

// skald renders the gate into the JSON document's shape, so that document states the rule its
// verdict came from rather than only the outcome.
//
// The zero value is a real gate, our default threshold, no overrides, not an absent one, so it
// converts like any other. A document that omits the block was written by a caller that never had
// the policy, which is a different thing and reads as one.
func (g GateSettings) skald() *skald.Gate {
	return &skald.Gate{
		Policy: norn.Policy{
			FailOn:         g.Threshold,
			PerControl:     g.PerControl,
			FailOnPriority: g.FailOnPriority,
			PerControlBand: g.PerControlBand,
		},
		Disabled:  g.Disabled,
		FailOnNew: g.FailOnNew,
		New:       g.New,
		WholeRun:  g.WholeRun,
	}
}

// weakened reports whether the gate lets through something the default gate would have caught.
//
// Only a weakening is worth interrupting the default view for. A stricter gate can only fail more
// than a reader expects, which is visible in the verdict itself; a looser one produces a pass that
// looks like every other pass.
func (g GateSettings) weakened() bool {
	// The only case that can still be ranked. The command exits 0 on a verdict of fail, so
	// anything reading the exit code is told the opposite of what the report says.
	//
	// Nothing else is comparable any more. A severity gate and the default priority gate ask
	// different questions, and which is the looser depends on the component: `failOn: critical`
	// catches less than P1 where a component is unclassified and more where it is restricted, so
	// there is no ordering to call one a weakening of the other. Ranking them anyway would put a
	// caveat on runs that do not have one and leave it off runs that do.
	return g.Disabled
}

// chosen reports whether this gate is anything other than the default.
//
// What decides whether the rule is printed without being asked for. The default needs no stating:
// it is what a reader who has configured nothing already has. Anything else is a decision that
// qualifies every pass above it, and one a reader cannot recover from the verdict alone, since the
// two modes answer different questions rather than the same question at different strictness.
func (g GateSettings) chosen() bool {
	if g.Disabled || g.Threshold != "" || len(g.PerControl) > 0 {
		return true
	}
	return g.FailOnPriority != "" && g.FailOnPriority != norn.DefaultPriority
}

// decision is one acceptance: where it is written, git's record of it, why, when it lapses,
// and how many findings it covers.
type decision struct {
	// key is decisionKey of every finding this decision covers.
	key string
	// entry is the exclusion as the report's descriptor block records it, every field it set, nil
	// where the block holds no entry at this file and line, as in a report built from a model.
	entry *skald.Exclusion
	// where is the exclusion's file and line as `file:line`, its file alone where the line is not
	// known, or empty where the suppression names neither.
	where string
	// history is what git's history says about that line, nil where the report carries none.
	history *saga.LineHistory
	reason  string
	expires string
	n       int
	// rules are the distinct rules this decision set aside, in the order they were met.
	//
	// A reason is only auditable against what it excused. "Not a real secret" is a judgment about
	// a particular rule matching a particular file, and printed alone it is a sentence nobody can
	// check: the reader cannot tell whether it covers one planted test fixture or every secret the
	// scanner can find.
	rules []string
}

// acceptedVia names the authority that set a finding aside, in the words the console already uses
// for the same three counts.
//
// A reader looking at a list of accepted findings is asking who accepted them, and the three
// answers are not interchangeable: a rule in this descriptor is a decision somebody here signed, a
// supplier's document is an assertion whose author can be asked about it, and a comment in the
// source was written by whoever was editing the file, possibly to get a build green.
func acceptedVia(res sarif.Result) string {
	switch {
	case res.Imported() && res.Suppression.EveryVersion:
		return "VEX (covers every version)"
	case res.Imported():
		return "VEX"
	case res.SetAsideInImport():
		// The tool that wrote the file and where it recorded the suppression, which is where a
		// reader goes to see or undo it.
		if res.Suppression.Service != "" {
			// The row's own name, which already names the service it was set aside in.
			return asideLabel(res)
		}
		return res.Reporter() + ", " + res.Suppression.Where()
	case res.SilencedInSource():
		return "source directive"
	case res.SetAsideByScanner():
		return "scanner config"
	case res.SetAsideBySetting():
		// The key, because it is what a reader changes to count these again.
		return res.Suppression.Source
	default:
		return "config.exclude"
	}
}

// decisions groups suppressed findings by the exclusion that set them aside.
//
// The account an auditor comes for, and the one a single count cannot give: a count says how much
// was set aside and nothing about why any of it was acceptable, though every suppressed finding
// carries the reason.
//
// Keyed on where the exclusion is written, why and until when together. Each exclusion is a line
// somebody wrote in one commit, and its history is that line's, so two entries with the same reason
// are two decisions with two histories. A suppression that names no line, as one read from an
// older report, falls back to the reason and the date alone.
//
// Who last changed the exclusion is git's record, from the report's descriptor block.
//
// Only what this project decided. A supplier's analysis and a comment in the source are both
// reasons a finding stopped counting, and neither is a decision anybody here recorded: counting
// either among them answers the auditor's question with the wrong name.
func decisions(d Data) []decision {
	entries := exclusionEntries(d)
	index := map[string]*decision{}
	var order []*decision
	for _, cr := range d.Run.Controls {
		for _, res := range cr.Report.Results {
			key := decisionKey(res)
			if key == "" {
				continue
			}
			sup := res.Suppression
			if got, ok := index[key]; ok {
				got.n++
				if !slices.Contains(got.rules, res.RuleID) && res.RuleID != "" {
					got.rules = append(got.rules, res.RuleID)
				}
				continue
			}
			dec := &decision{
				key: key, where: whereWritten(sup.Source, sup.Line),
				reason: sup.Justification, expires: sup.Expires, n: 1,
			}
			if e := entries[exclusionKey{sup.Source, sup.Line}]; e != nil {
				dec.entry, dec.history = e, e.GitHistory
			}
			if res.RuleID != "" {
				dec.rules = []string{res.RuleID}
			}
			index[key] = dec
			order = append(order, dec)
		}
	}
	// Most findings first, then by where, so the order is a property of the run rather than of map
	// iteration and two readings of one report agree.
	sort.SliceStable(order, func(i, j int) bool {
		if order[i].n != order[j].n {
			return order[i].n > order[j].n
		}
		if order[i].where != order[j].where {
			return order[i].where < order[j].where
		}
		if order[i].reason != order[j].reason {
			return order[i].reason < order[j].reason
		}
		return order[i].expires < order[j].expires
	})
	out := make([]decision, 0, len(order))
	for _, dec := range order {
		out = append(out, *dec)
	}
	return out
}

// exclusionKey names an exclusion by the file and line it is written at, as a suppression does.
type exclusionKey struct {
	source string
	line   int
}

// decisionKey names the decision a finding was set aside by, or nothing for a finding no decision
// of this project's set aside: an open one, a supplier's claim, a scanner's own exclusion, or a
// setting, which names a kind of finding and has no line anybody wrote about this one.
//
// Where the exclusion is written, why and until when together, for the reason decisions gives. One
// function, so a finding and the decision it is listed under cannot disagree about which that is.
func decisionKey(res sarif.Result) string {
	if !res.Suppressed() || res.Imported() || res.SetAsideByScanner() || res.SetAsideBySetting() {
		return ""
	}
	sup := res.Suppression
	return whereWritten(sup.Source, sup.Line) + "\x00" + sup.Justification + "\x00" + sup.Expires
}

// Where a suppression is recorded, as the Accepted tab's Recorded in menu offers it. The
// authorities the console's ACCEPTED block counts apart.
const (
	recordedExclude = "exclude"
	recordedVEX     = "vex"
	recordedScanner = "scanner"
	recordedSetting = "setting"
	recordedImport  = "import"
)

// recordedIn names where a suppressed finding's suppression is recorded. A directive in the source
// and a scanner's own ignore file are both the scanner's, as the console counts them. The tool of an
// imported file is apart from both, as the console names it apart.
func recordedIn(res sarif.Result) string {
	switch {
	case res.Imported():
		return recordedVEX
	case res.SetAsideInImport():
		return recordedImport
	case res.SetAsideByScanner():
		return recordedScanner
	case res.SetAsideBySetting():
		return recordedSetting
	}
	return recordedExclude
}

// exclusionEntries indexes the report's descriptor block by where each exclusion is written: its
// fields as the descriptor wrote them, and git's record of it.
func exclusionEntries(d Data) map[exclusionKey]*skald.Exclusion {
	out := map[exclusionKey]*skald.Exclusion{}
	if d.Descriptor == nil {
		return out
	}
	for i, e := range d.Descriptor.Exclusions {
		if e.Line > 0 {
			out[exclusionKey{e.Source, e.Line}] = &d.Descriptor.Exclusions[i]
		}
	}
	return out
}

// whereWritten names an exclusion by its file and line as `file:line`, or its file alone where the
// line is not known, or nothing.
func whereWritten(source string, line int) string {
	if source != "" && line > 0 {
		return fmt.Sprintf("%s:%d", source, line)
	}
	return source
}

// excludedCounts counts what config.exclude set aside, in findings as the bands count them and in
// locations, every scanner's copy. A run whose results carry no such suppression falls back to the
// engine's total, which a report built from a summary rather than from results holds alone.
func excludedCounts(d Data) (findings, locations int) {
	for _, cr := range d.Run.Controls {
		for _, res := range cr.Report.Results {
			if !res.Suppressed() || res.Imported() || res.SetAsideByScanner() || res.SetAsideBySetting() {
				continue
			}
			locations++
			if !res.Correlated() {
				findings++
			}
		}
	}
	if locations == 0 {
		return d.Run.Suppressed, d.Run.Suppressed
	}
	return findings, locations
}

// shippedEvidence names the version of a finding's package each binary built from its dependency
// file installs, for the line under a row the `↓ not shipped` mark lowered: "dockerd in docker:dind
// installs v1.46.0", "app in app:1.2 does not install it". Every binary where two at most were built from the file, and
// their count beyond that. "" for a finding the verdict did not lower: one a binary installs stands
// where it is, and so does one an unread image leaves in doubt, whose image the run's errors name.
func shippedEvidence(s *sarif.Shipped) string {
	if s == nil || s.State != sarif.ShippedAbsent || s.RankedAs == "" {
		return ""
	}
	if len(s.Binaries) > 2 {
		return fmt.Sprintf("in none of the %d binaries built from it", len(s.Binaries))
	}
	parts := make([]string, 0, len(s.Binaries))
	for _, b := range s.Binaries {
		installs := "does not install it"
		if b.Version != "" {
			installs = "installs " + b.Version
		}
		parts = append(parts, path.Base(b.Path)+" in "+shortImage(b.Image)+" "+installs)
	}
	return strings.Join(parts, ", ")
}

// shortImage is an image reference without its digest, which is 71 characters a reader does not
// compare by eye, or the digest's first twelve hex digits where the image is named by digest alone.
func shortImage(ref string) string {
	if name, _, ok := strings.Cut(ref, "@"); ok && name != "" {
		return name
	}
	if d, ok := strings.CutPrefix(ref, "sha256:"); ok && len(d) > 12 {
		return "sha256:" + d[:12]
	}
	return ref
}

// lapsedCount says how many exclusions passed their date, in the words the console and the
// Markdown report share.
func lapsedCount(n int) string {
	return fmt.Sprintf("%d expired and no longer suppressing", n)
}
