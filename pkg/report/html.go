package report

import (
	"html/template"
	"io"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/draugr-dev/draugr/internal/english"
	"github.com/draugr-dev/draugr/internal/upgrade"
	"github.com/draugr-dev/draugr/pkg/engine"
	"github.com/draugr-dev/draugr/pkg/norn"
	"github.com/draugr-dev/draugr/pkg/sarif"
	"github.com/draugr-dev/draugr/pkg/skald"
)

// htmlReporter renders a self-contained HTML report, a single file with inline CSS, viewable in
// any browser and shareable as a build artifact. Leads with the verdict, priority counts,
// per-control severity, and the full ranked finding list.
type htmlReporter struct{}

func (htmlReporter) Format() string { return "html" }

// htmlView is the template model: a summary plus display-ready strings.
type htmlView struct {
	// Unclassified says no component declares exposure or criticality, and UnclassifiedRead is the
	// caveat's first sentence, shared with the console.
	Unclassified     bool
	UnclassifiedRead string

	Verdict string // "PASS" | "FAIL"
	Pass    bool
	// Change is what the change introduced and how the gate on new findings judged it, on a run
	// judged on its change. The header names it beside the verdict, because that verdict is about
	// the change and every count around it is about the whole run.
	Change         *changeView
	MoreFilesTitle string
	Release        string
	Prioritized    bool
	P1, P2, P3, P4 int
	Controls       []htmlControl
	// Components breaks the verdict down by the part of the application it belongs to.
	//
	// The controls table answers whether the project is shippable. A component is the unit a team
	// owns and the unit exposure and criticality are declared on, so with several of them a failing
	// control says the project has a problem and stops short of saying whose.
	//
	// Unattributed is how many findings belong to no component, because project-wide controls
	// produce those and a table that omits them makes the parts look like the whole.
	Components   []htmlComponent
	Unattributed int
	// Found is the console's FOUND section: what a run read from the tree to turn its controls on,
	// and what it turned on for each kind of file. Empty for a run whose descriptor names its
	// controls itself.
	Found []Found
	// Caveats is the console's CAVEATS block under each component. A shared report is the copy read
	// by somebody who never saw the console, and without it a component nothing checked reads as a
	// clean one.
	Caveats htmlCaveats
	// EmptyLine is what a run that lists no findings closes on: emptyLine.
	EmptyLine string
	Findings  []htmlFinding
	// Provenance is what each scanner said about its own run, the standard applied, how much of it
	// was decided, what it was scoped to. A shared HTML report is the copy that reaches someone who
	// did not run the scan, so it is the one that most needs to say what was measured rather than
	// only what was found.
	Provenance []provenanceLine
	// Repositories is which repository was read and at which commit. The thing that makes the
	// report reproducible, and the answer to "does this describe my change or the last release".
	Repositories []RepositoryProvenance
	// Actions is the fix list: one row per thing to do, and how many findings it clears.
	//
	// Always the whole run, never what the menus narrowed. The band chips in the strip are never
	// filtered either, and these two have to agree: a work list that shrank because somebody
	// ticked P1 reads as "less to do" rather than "less shown", and it disagrees with the counts
	// two lines above it with nothing on screen to say why.
	Actions []htmlAction
	// PolicyNotes say where fixes.upgrade could not apply, counted over every action. The page's
	// script recounts them over what a narrowing leaves.
	PolicyNotes []string
	External    int

	// Scanned is Repositories as a reader meets them. A report travels, so a repository has to be
	// named by something that means the same thing wherever it is opened.
	Scanned []htmlRepo
	// OwnOutput are the files no scanner read that an earlier Draugr run wrote. Not caveats, so the
	// caveats block leaves them out; listed with the evidence so the page still accounts for every
	// file the run skipped, as report.json does.
	OwnOutput []ownOutputRow
	// Exploitability names the datasets that raised severities, with the date each was obtained. A
	// shared report claiming a finding is critical has to be able to say on what data. And this is
	// the copy most likely to be read by someone who cannot re-run the scan.
	Exploitability []htmlFeed
	// Errors, Suppressed and SBOM describe what the run couldn't do and what it set aside. A
	// shared report that omits them describes a thinner run rather than a broken one, and the
	// reader has no way to tell which they are looking at.
	Errors []htmlError
	// Registries and Unreached are the targets no scanner could read, named as the console's errors
	// block names them: images a registry refused under that registry, then each other target with
	// its reason. NotReached counts them against every target the run planned, and Errors keeps
	// only what a control said that no target accounts for.
	Registries []htmlRegistry
	Unreached  []htmlUnreached
	NotReached string
	// Suppressed, Imported and Silenced are the three authorities that can set a finding aside, and
	// they are counted apart because they answer an auditor differently: this project decided, a
	// supplier asserts, or whoever was editing the file wrote a comment the scanner honored. One
	// total can only report the weakest of the three, and a note that names `config.exclude` over a
	// list holding all three claims we accepted things nobody here ever saw.
	Suppressed int
	Imported   int
	Silenced   int
	// ToolAside is what the tool of each imported file set aside, a row per tool, apart from
	// Silenced, which counts only the scanners this run started.
	ToolAside []htmlToolAside
	// Settings is what a control's setting set aside, a row per key and reason, and Unlisted each
	// configuration file that kept findings from a scanner without listing them. Both are rows of
	// the console's ACCEPTED block and the Markdown report's Accepted table, in the same words, so
	// the page names every source of a set-aside the other two formats name.
	Settings    []htmlSetAside
	Unlisted    []htmlSetAside
	SBOMCount   int
	SBOMFormat  string
	MinPriority string // set when the listing was filtered, so the page can say so
	Hidden      int
	// NonShipping counts the counted findings under docs, examples or tests, as the console's line
	// beside the bands does. Empty for none.
	NonShipping string
	// Signals is what argued with the ranking: an exploitation catalog, a prediction, a control's
	// own floor, a reachability verdict. Absent from this format entirely, which made the rendered
	// report the one place a reader could not find out why a finding outranked its severity.
	Signals []signalRow
	// SignalNotes qualify the rows as they do under the console's, such as what an unknown
	// reachability count means.
	SignalNotes []string
	// Decisions is one row per acceptance. This is the copy somebody keeps, so it carries the
	// account rather than the count: who, why, and until when.
	Decisions []htmlDecision
	// Accepted is the strip over the Accepted tab's decisions and findings.
	Accepted htmlAccepted
	// Unmatched are the rules that suppressed nothing. In a report read apart from the descriptor,
	// nothing else would say the line was dead.
	Unmatched []htmlUnmatched
	// Gate is the rule the verdict was produced under. A verdict nobody can check is a claim.
	Gate string
	// Excluded are the findings that were set aside, each with the reason given and the authority
	// that gave it. The count alone answers "was anything hidden"; an auditor asks who decided it
	// was acceptable, which needs both the reason and the name next to the finding.
	Excluded []htmlFinding
	// Facets are the distinct values the filter controls offer, so the toolbar only ever shows
	// options that match something.
	// The menus above the findings. Priority and severity are the product's own vocabulary, so
	// every value is offered with a zero where this run has none; a reader cannot tell "no P1s
	// here" from "this filter does not exist" when the option is simply absent. Control and
	// component are the project's, so they offer what appears.
	Priorities, Severities       []htmlFacet
	ControlNames, ComponentNames []htmlFacet
	// Fixes and Scanners are the project's too: which kinds of work this run needs, and which
	// tools reported anything.
	Fixes, Scanners []htmlFacet
	// Movements offers each mark a finding can carry, in the labels Draugr uses wherever it lists
	// findings. Every value is offered because the vocabulary is Draugr's own, and a finding carrying
	// two marks counts under both, so the counts can add up to more than the list.
	Movements []htmlFacet
	// Changes offers each state a listed finding is in against the base, on a run judged on its
	// change, and StateMarks the sign each changed state wears.
	Changes    []htmlFacet
	StateMarks map[string]string
	// SARIFHref and TSVHref are data: URIs. Downloads that work with no JavaScript and under any
	// content-security policy.
	SARIFHref, TSVHref template.URL
	SARIFTooBig        bool
	Generated, Version string
	Duration           string
	// Published are the runs the draugr-api servers recorded, named at the foot beside what produced
	// the report.
	Published []PublishedRun
	// Slowest names the controls that took longest, worst first. A job count says nothing about
	// where the time went; with concurrency the parts do not sum to the whole, and the control
	// worth looking at is the slow one.
	Slowest   []htmlTiming
	CacheHits int
}

type htmlTiming struct {
	Control, Duration string
	Pct               int // share of the summed control time, for the bar
}

type htmlError struct{ Control, Message string }

// htmlRegistry is one registry that refused images, with its answer and the command that changes
// it, or no command where logging in would not. NoDaemon is the second cause and its fix where no
// Docker daemon was reachable, Socket the other way to read the image and what it grants, and Mount
// the flag that way takes.
type htmlRegistry struct {
	Host, Said, Login, Local, NoDaemon, Socket, Mount string
	Images                                            []htmlUnreached
}

// htmlUnreached is one target no scanner could read. Name is as the console names it, an image's
// digest shortened, and Full is the whole reference.
type htmlUnreached struct {
	Kind, Name, Full, Components, Why string
}

// htmlComponent is one component's row: the classification it was ranked with, how its own
// findings ranked, and what nothing was able to look at.
type htmlComponent struct {
	Name string
	// Exposure and Criticality are the classification this component's findings were ranked with,
	// each marked where the descriptor left it out and the ranking assumed it. Half of why two
	// components with the same finding hold different bands, and without them the difference
	// between two rows has no visible cause. Zero on a skipped row, which nothing ranked.
	Exposure, Criticality classHalf

	Verdict string // "PASS" | "FAIL" | "ERROR" | "not scanned"
	Fail    bool
	// Errored marks a component whose scans failed and which therefore found nothing in the sense
	// that nothing was possible. Distinct from a pass, which this row must not be read as.
	Errored bool
	// Skipped marks a declared component this run's scope left out. Listed rather than omitted,
	// because an absent row reads exactly like one that passed.
	Skipped        bool
	Prioritized    bool
	P1, P2, P3, P4 int
	Findings       int
	Unscanned      string // "2/3 repositories not scanned", empty where everything was reached
	// Failed names the controls this component did not pass. Carried for the strip and not for the
	// table: which control failed is the next question once somebody has narrowed to one component,
	// and a column of it across every row is a second controls table read sideways.
	Failed []string
}

// htmlCaveats is the run's caveats by component, and what the gate made of them.
type htmlCaveats struct {
	Groups []htmlCaveatGroup
	// Setting is the gate's kinds and where they were set, `config.gate.failOnCaveats: unread-files`,
	// and empty unless a caveat of one of them is in this run.
	Setting string
	// Fail is set while a caveat fails the run, and Accepted where --allow-scan-errors passed it.
	// The tab wears the fail color for the first and not the second, as the verdict does.
	Fail, Accepted bool
	// Failing counts the caveats the gate fails on, for the note the console's CAVEATS heading
	// carries, in its words.
	Failing int
}

// htmlCaveatGroup opens with the component's own row from the Components table, so its verdict and
// what the run did not cover are read together. The row holds the name alone where the run has no
// breakdown by component.
type htmlCaveatGroup struct {
	Component htmlComponent
	Rows      []htmlCaveat
}

// htmlCaveat is one caveat: its kind, as failOnCaveats spells it, what it names, and why.
type htmlCaveat struct {
	Kind, What, Why string
	// Mark is "fails" on a caveat the gate fails on, "accepted" on one --allow-scan-errors accepted,
	// and empty on the rest.
	Mark string
}

type htmlControl struct {
	Control  string
	Fail     bool
	Errored  bool // its scanner failed: whatever it reported is partial
	NoReport bool // it produced nothing at all, so has no counts to show
	// Unread counts the files its scans did not read in full, as `11 files unread`, empty for none.
	Unread string
	// Bands are how many findings landed in each priority, which is the vocabulary the verdict, the
	// components and the gate all speak. The severities stay for a run that ranked nothing, where
	// they are all there is.
	P1, P2, P3, P4              int
	Prioritized                 bool
	Critical, High, Medium, Low int
}

// htmlChip is one band count as a row draws it.
type htmlChip struct {
	Class, Text string
	Zero        bool
}

// htmlDecision is one acceptance: why, where it is written, when it lapses, how many findings it
// covers and in which bands, and, opened, every field the entry set, git's record of it and
// the findings themselves. The count alone says how much was set aside and never what was
// acceptable about it.
//
// The closed row is one line of facts. A matcher list on every row wraps the list into a wall a
// reviewer cannot scan, so the fields wait in the opened row, where the reader has asked for them.
type htmlDecision struct {
	Reason, Where, Expires string
	// Lapsed marks an entry past its date, which suppresses nothing and stays listed so a reader
	// sees why its findings are back.
	Lapsed bool
	N      int
	// Prioritized is set where any covered finding holds a band, and P1 to P4 count them.
	Prioritized    bool
	P1, P2, P3, P4 int
	// Fields are the entry's own, in the descriptor's order, one per field it set.
	Fields []htmlField
	// History is git's record of the entry, empty where the report carries none, and Unavailable
	// marks a record that says why git could not name a commit.
	History     string
	Unavailable bool
	Covered     []htmlFinding
	// Filter is what the Accepted tab's strip reads off the row.
	Filter htmlFilter
}

// htmlField is one field of an exclusion entry: its name, and the values written in it.
type htmlField struct {
	Label  string
	Values []string
	// Sep goes between the values: a comma for a list, a dot between a VEX status and its
	// justification, which are two different things.
	Sep string
}

// htmlFilter is a decision row's values for each menu of the Accepted tab's strip. A decision
// stands for several findings and holds every value any of them holds, one per line, so ticking
// a severity keeps each decision that covers a finding of it.
type htmlFilter struct {
	P, S, C, M, SC, Via, Ends, Q string
}

// The Ends menu's values: an acceptance with a date still ahead, one past it, and one with none.
const (
	endsInDate = "in-date"
	endsLapsed = "lapsed"
	endsNone   = "none"
)

// recordedMenu and endsMenu are the Accepted tab's own menus, each value with the label it is
// offered under.
var (
	recordedMenu = []struct{ key, label string }{
		{recordedExclude, "config.exclude"},
		{recordedVEX, "VEX"},
		{recordedScanner, "scanner exclusions"},
		{recordedImport, "imported tool"},
		{recordedSetting, "setting"},
	}
	endsMenu = []struct{ key, label string }{
		{endsInDate, "in date"},
		{endsLapsed, "lapsed"},
		{endsNone, "no end date"},
	}
)

// htmlAccepted is the Accepted tab's strip: the menus over its decisions and its findings, each
// option counted over the findings.
type htmlAccepted struct {
	Priorities, Recorded, Ends, Severities []htmlFacet
	Components, Controls, Scanners         []htmlFacet
}

// htmlUnmatched is a rule that suppressed nothing, named by what a reader would go and edit.
//
// The matchers stay a list of pairs rather than one sentence: the descriptor field and the pattern
// written in it are different kinds of thing, and a reader deciding whether the pattern is right
// should not have to work out which half is ours.
type htmlUnmatched struct {
	Source   string
	Matchers []matcher
	Reason   string
}

// licenseFix is what a license finding asks of the reader: a decision, since no release of a
// package changes the license it carries. A package in an image somebody else builds comes with the
// image, and a license read from a file belongs to the file.
func licenseFix(f finding) string {
	switch {
	case licensePackage(f) == "":
		return "review the file's license"
	case f.builtUpstream:
		return "accept the license, or use another image"
	}
	return "replace the package, or accept its license"
}

// fixPhrase says what to do about a finding, in one clause.
//
// For a package: there is a release that ends it, there is no release yet, or somebody else has to
// publish one. For everything else the answer depends on where the problem lives, which is a
// property of the control that found it. "Change the code" is right for a flaw in code somebody
// owns and wrong everywhere else: a signature mismatch, a server header and a host on a blocklist
// have no code to change, and an instruction nobody can carry out is worse than none, because it
// teaches a reader that this column is not worth reading.
func fixPhrase(f finding) string {
	// A generated file is rewritten the next time its generator runs, so a change made to it is lost.
	if f.aside == sarif.AsideGenerated {
		return "change the generator, then regenerate"
	}
	// The pin holds only while the lockfile matches the workflows, which `gh actions-lock --verify`
	// checks.
	if f.aside == sarif.AsidePinned {
		return "keep actions.lock verified in CI"
	}
	if u := imageUpdate(f); u != "" {
		return u
	}
	// Every version of a malicious package is malicious, so a release that clears one advisory
	// leaves the package in place: it has to go. Before the upgrade case for that reason.
	if maliciousPackage(f) {
		return "remove the package"
	}
	if f.pkg != nil && f.pkg.Name != "" {
		if f.pkg.FixedVersion != "" {
			if r := fixedRelease(f); r != "" {
				return "upgrade to " + r
			}
			return "none listed above " + f.pkg.Version
		}
		if f.builtUpstream {
			return "somebody else publishes it"
		}
		return "no upgrade published"
	}
	// Which control found it, rather than whether a package came with it. A dependency scanner
	// that reported no package metadata has still reported a dependency, and telling somebody to
	// change their code about a CVE in a lockfile is an instruction they cannot carry out.
	switch f.control {
	case "licenses":
		return licenseFix(f)
	case "sca", "images":
		return "no package reported"
	case "provenance":
		return provenanceFix(f.ruleID)
	case "secrets":
		// Removing it from the code leaves it in history and leaves it valid. The credential is the
		// thing that leaked, so it is the thing to replace.
		if f.nonShipping != "" {
			// Under docs, examples or tests a credential is often a placeholder, and no scanner
			// verifies one. A real one sits in the same history as the shipped code's.
			return "rotate the credential if it is real"
		}
		return "rotate the credential"
	case "headers":
		return headersFix(f.ruleID)
	case "tls":
		return "change the server's configuration"
	case "iac":
		// The kind of work its action is filed under, so the views agree. See ruleKind.
		return "change the infrastructure"
	case "kubernetes":
		return "change the cluster's configuration"
	case "cloud":
		return "change the account's configuration"
	case "threats":
		return "stop contacting the host"
	}
	return "change the code"
}

// headersFix says what to do about a header finding. Most are the server's configuration; the
// ones comparing the policy with its page have two fixes, the policy or the page, and which is
// right depends on whether the content was meant to be there.
func headersFix(rule string) string {
	switch {
	case strings.HasPrefix(rule, "headers/csp-blocks-inline-"):
		return "move it into a file, or allow it by hash"
	case strings.HasPrefix(rule, "headers/csp-blocks-"):
		return "allow the origin, or stop loading from it"
	}
	return "change the server's configuration"
}

// provenanceFix says what to do about a signature finding: the instruction the actions view titles
// it with, so the two views give one answer. Three rules, three different next steps, because the
// three situations share nothing but the control that noticed them.
func provenanceFix(rule string) string {
	if i := instructionOf(rule); i != "" {
		return strings.ToLower(i[:1]) + i[1:]
	}
	return "check the signature"
}

// fixedRelease is the release a finding's row names to move to: the lowest that clears it by its
// package's ecosystem order (upgradeTarget).
//
// A scanner may list one fix per maintained release line, as Trivy's "2.3.2, 2.2.5" does for Flask,
// and the first it lists is not the lowest. From 2.0.1, 2.2.5 is the smaller upgrade. Where the
// ecosystem cannot be ordered, the first listed is named. results.sarif keeps the whole list.
//
// Empty where every release listed is at or below the one installed: none of them is an upgrade, and
// fixPhrase says none is listed above it. A newer release may still fix the flaw unlisted, so the
// phrase says what the scanner listed rather than that nothing fixes it.
func fixedRelease(f finding) string {
	if v := upgradeTarget([]finding{f}); v != "" {
		return v
	}
	if upgrade.NoneNewer(f.pkg) {
		return ""
	}
	if fixes := fixesOf(f); len(fixes) > 0 {
		return fixes[0]
	}
	return strings.TrimSpace(f.pkg.FixedVersion)
}

type htmlFinding struct {
	Priority, Severity, SevClass, Score, RuleID, Control, Tool, Component, Location, Message string
	// Detail is the scanner's sentence about this occurrence, beneath the rule's title.
	Detail string
	// Instruction is what to do about the line, beneath the scanner's own words.
	Instruction string
	// Full is the scanner's whole message, set only where Message had to be shortened to fit a
	// row. The row opens to it, so the list stays one line per finding and nothing a scanner said
	// is lost to the report.
	Full string
	// Upgrade is the dependency and the release that clears it, which is the only instruction on
	// the row. Empty for a finding that is not about a package.
	Upgrade string
	// FixKind is Fix as a menu offers it. Every release is a different phrase, and a menu listing
	// "upgrade to 2.10.1" beside "upgrade to 4.17.21" offers one value per package rather than one
	// kind of work, so every upgrade is one option.
	FixKind string
	// Fix is what to do about this finding, as a phrase rather than a version diff.
	//
	// Always set. A column carrying "jinja2 2.10 → 2.10.1" is empty for every finding that is not
	// about a package, which is most of iac, sast and secrets, and a reader learns to skip it. A
	// phrase answers for all of them, and says so in the words the plane already uses. The console
	// differs on purpose: its Fix First rows name the package and the release, because there the
	// row has to tell one CVE in two packages apart, and Upgrade does that job here.
	Fix string
	// MovedGlyph and MovedLabel name what argued with this finding's band, in the words the console
	// uses. MovedDir is "up" or "down" where the band moved, and empty for a mark that moved nothing,
	// so the chip can wear the color of the direction rather than of whatever raised it.
	MovedGlyph, MovedLabel, MovedDir string
	// Movement is every mark standing on the finding, as space-separated keys from movements, which
	// the Movement menu matches against. MovedLabel names one of them, and this holds them all.
	Movement string
	// Change is "new" for a finding the run's base did not have and "unchanged" for one it did, on a
	// run judged on its change, and empty on any other run.
	Change string
	// AddedIn is the files the change put this finding in and the ones that already had it, where the
	// base had it in others. Empty on any other finding.
	AddedIn string
	// MoreKey is the row of the Change section that counts this finding, where AddedIn is set.
	MoreKey string
	// Accepted is why an accepted finding was set aside and until when, on a run judged on its
	// change, where a reviewer is being asked to approve the acceptance.
	Accepted string
	// Signals is every key from signalKeys the finding carries, space-separated, which a count
	// followed from the Signals section narrows the list to.
	Signals string
	// HelpURI documents the rule. Rendered as a link because this is the one format where a
	// link costs nothing, and a rule id names a finding without explaining it.
	HelpURI string
	// Distro is the distribution's own, lower rating beside the score that outranks it, and DistroURL
	// its page for the CVE, which the text links to. Both empty where there is none.
	Distro, DistroURL string
	// AcceptedVia names the authority that set this finding aside: a rule in this project's
	// descriptor, a supplier's document, or a comment in the source. Only set for a suppressed
	// finding, and set for every one of them, because a row with a reason and no author reads as a
	// decision this project made whoever actually made it.
	AcceptedVia string
	// Justification is why the finding was set aside. Only set for suppressed findings.
	Justification string
	// DismissedBy is who dismissed an imported finding in the service it was read from, such as
	// GitHub, empty where the tool recorded nobody.
	DismissedBy string
	// Recorded and Ends are a suppressed finding's values for the Accepted tab's Recorded in and
	// Ends menus, and empty for an open one.
	Recorded, Ends string
	// Package is the dependency the finding is about and its version, empty where it is about none.
	Package string
	// NonShipping is the kind of directory, docs, example or test, the finding's file sits under,
	// shown beside its location. Empty for a finding in shipped code.
	NonShipping string
	// Aside is why the finding is listed after the rest though it may ship, in the words the
	// console gives it beside the location. Empty for every other finding.
	Aside string
	// Platforms names the builds the finding's code is in where only another platform's build holds
	// it, "windows/amd64 build", as the console prints it beside the location.
	Platforms string
	// Shipped is the version each binary installs, "yq in mikefarah/yq:4.44.3 installs v0.16.0",
	// where that lowered the finding: the reason for its `not shipped` mark, as the console gives it.
	Shipped string
	// KernelHeaders names the kernel headers package and the kernel source a scanner matched the
	// advisory through, as the console gives it under the row. Empty for every other finding.
	KernelHeaders string
	// WriteAccess names the values a workflow step inserts where only people with write access set
	// them, as the console gives it under the row. Empty for every other finding.
	WriteAccess string
	// Search is the lower-cased haystack the filter box matches against, precomputed so the
	// page does not rebuild it per keystroke.
	Search string
	// ActionKey is the action that clears this finding, so the list can be narrowed to exactly
	// what one row of the fix list covers. Empty where nobody running the scan can act on it,
	// which is the set the fix list leaves out.
	ActionKey string
}

func (htmlReporter) Render(w io.Writer, d Data) error {
	s := summarize(d)

	view := htmlView{
		Provenance:     provenanceLines(d),
		Repositories:   d.Repositories,
		Scanned:        htmlRepos(d.Repositories),
		OwnOutput:      ownOutputRows(d.Run.Inputs, d.Run.Targets),
		Exploitability: htmlFeeds(d.Exploitability),
		Pass:           s.verdict != norn.Fail,
		Prioritized:    s.prioritized,
		P1:             s.p1, P2: s.p2, P3: s.p3, P4: s.p4,
		Suppressed:  s.suppressed,
		Imported:    d.Run.Imported,
		Silenced:    nativeSilenced(d),
		ToolAside:   htmlToolAsides(d),
		Settings:    htmlSettings(d),
		Unlisted:    htmlUnlisted(d),
		SBOMCount:   s.sboms,
		SBOMFormat:  s.sbomFormat,
		MinPriority: strings.ToUpper(s.minPriority),
		Hidden:      s.hidden,
		NonShipping: nonShippingNote(s.nonShipping, s.nonShippingTests),
	}
	view.Registries, view.Unreached, view.NotReached = htmlUnreachedTargets(d)
	for _, name := range sortedKeys(s.scanErrors) {
		// A target's failure is said once, by target, as the console says it.
		var own []string
		for _, msg := range s.scanErrors[name] {
			if !targetError(d, name, msg) {
				own = append(own, msg)
			}
		}
		for _, msg := range dedupeMessages(own) {
			view.Errors = append(view.Errors, htmlError{Control: name, Message: wholeError(msg)})
		}
	}
	view.SARIFHref, view.SARIFTooBig = buildSARIFDownload(d)
	view.TSVHref = buildTSVDownload(s)
	if !d.Generated.IsZero() {
		view.Generated = d.Generated.UTC().Format("2006-01-02 15:04:05 UTC")
	}
	view.Version = BuildLabel(d.Version)
	view.Published = d.Published
	view.Duration, view.Slowest = timings(d.Run.Stats)
	view.CacheHits = d.Run.Stats.CacheHits
	view.Excluded, view.Decisions, view.Accepted = htmlAcceptances(d, s.excluded)
	view.Verdict = "PASS"
	if s.verdict == norn.Fail {
		view.Verdict = "FAIL"
	}
	if name := d.ProjectName(); name != "" {
		view.Release = name
		if d.Release.Version != "" {
			view.Release += " " + d.Release.Version
		}
	}
	for _, c := range d.Verdict.Controls {
		b, at := s.bands[c.Control], s.controlBands[c.Control]
		_, bad := s.scanErrors[c.Control]
		view.Controls = append(view.Controls, htmlControl{
			Control: c.Control, Fail: c.Verdict == norn.Fail, Errored: bad,
			Prioritized: s.prioritized,
			P1:          at[0], P2: at[1], P3: at[2], P4: at[3],
			Critical: b.critical, High: b.high, Medium: b.medium, Low: b.low,
			Unread: unreadNote(d.Run.Inputs, c.Control),
		})
	}
	// A caveat that fails the run fails the control it names, as a finding past the gate does.
	failingCaveat := caveatControls(d)
	for i := range view.Controls {
		view.Controls[i].Fail = view.Controls[i].Fail || failingCaveat[view.Controls[i].Control]
	}
	if d.Gate.judgesChange() {
		view.Change = changeViewFor(d, s.prioritized)
		view.MoreFilesTitle = moreFilesTitle
	}
	// Controls that produced no report at all have no verdict entry. Omitting them is how a
	// run that could not check something reads as a run that checked it and found nothing.
	for _, name := range s.errored {
		view.Controls = append(view.Controls, htmlControl{Control: name, Errored: true, NoReport: true})
	}
	view.Components = htmlComponents(d, s)
	view.Found = d.Found
	view.Caveats = htmlCaveatBlock(d, view.Components)
	view.EmptyLine, _ = emptyLine(s, d)
	view.Unattributed = d.UnattributedFindings
	prio, sev, ctl, comp := map[string]int{}, map[string]int{}, map[string]int{}, map[string]int{}
	fixes, tools, moved := map[string]int{}, map[string]int{}, map[string]int{}
	introduced := map[string]bool{}
	changes := map[string]int{}
	var stateOf map[string]string
	inMore := map[string]MoreFiles{}
	if d.Gate.judgesChange() {
		for _, r := range d.Gate.New.Introduced {
			introduced[r.Fingerprint()] = true
		}
		states := statesOf(d)
		stateOf = headStates(states)
		for _, m := range states.InMoreFiles {
			inMore[m.Fingerprint()] = m
		}
	}
	for _, f := range s.findings {
		hf := toHTMLFinding(f)
		if d.Gate.judgesChange() {
			hf.Change = stateUnchanged
			if st, ok := stateOf[f.fingerprint]; ok {
				hf.Change = st
			}
			changes[hf.Change]++
			if m, ok := inMore[f.fingerprint]; ok {
				hf.AddedIn, hf.MoreKey = addedIn(m), moreFilesKey(m)
				hf.Search += " " + strings.ToLower(hf.AddedIn)
			}
		}
		view.Findings = append(view.Findings, hf)
		prio[hf.Priority]++
		sev[hf.Severity]++
		ctl[hf.Control]++
		comp[hf.Component]++
		fixes[hf.FixKind]++
		tools[hf.Tool]++
		for _, m := range strings.Fields(hf.Movement) {
			moved[m]++
		}
	}
	// The same grouping the console prints and the control plane's "What to do" shows, from the
	// same function. A fix list that is a different shape depending on where it is read is three
	// answers to one question.
	grouped, external := groupActions(s.findings, d.Run.Stats.UnpinnedCacheHits, s.copies...)
	view.External = len(external)
	// A finding's action is the one the grouping put it in. An upgrade split by fixes.upgrade puts
	// findings of one package in two actions, which the finding's own key cannot tell apart.
	keyOf := map[string]string{}
	for _, a := range grouped {
		for _, f := range a.findings {
			if f.fingerprint != "" {
				keyOf[f.fingerprint] = a.key
			}
		}
	}
	folded := foldLines(grouped)
	for _, a := range folded {
		for _, f := range a.findings {
			if f.fingerprint != "" {
				keyOf[f.fingerprint] = a.key
			}
		}
	}
	for i, f := range s.findings {
		if k, ok := keyOf[f.fingerprint]; ok && f.fingerprint != "" {
			view.Findings[i].ActionKey = k
		}
	}
	view.PolicyNotes = policyNotes(grouped)
	nameComponents := actionsNameComponents(grouped)
	for _, a := range folded {
		ha := toHTMLAction(a)
		if !nameComponents {
			ha.Component = ""
		}
		ha.New, ha.NewPriority = countNew(a, introduced)
		for _, f := range a.findings {
			if stateOf[f.fingerprint] == stateUnaccepted {
				ha.Unaccepted++
			}
		}
		view.Actions = append(view.Actions, ha)
	}
	// On a run judged on its change, what the change introduced leads both lists, in their own order,
	// so the backlog above it does not hide it.
	if d.Gate.judgesChange() {
		leadAction := func(a htmlAction) int { return 2*boolRank(a.New > 0) + boolRank(a.Unaccepted > 0) }
		slices.SortStableFunc(view.Actions, func(a, b htmlAction) int { return leadAction(b) - leadAction(a) })
		if view.Change != nil {
			var touched []htmlAction
			for _, a := range view.Actions {
				if a.New > 0 || a.Unaccepted > 0 {
					touched = append(touched, a)
				}
			}
			view.Change.capActions(newestFirst(touched))
		}
		// New first, then the findings whose acceptance ended, which want a decision made again.
		lead := func(f htmlFinding) int {
			return 2*boolRank(f.Change == stateNew) + boolRank(f.Change == stateUnaccepted)
		}
		slices.SortStableFunc(view.Findings, func(a, b htmlFinding) int { return lead(b) - lead(a) })
		// The findings the change fixed and the ones it accepted are listed here too, where search,
		// the menus and paging already work, and shown only when somebody asks for their state: the
		// run counts neither, so neither belongs in its list by default.
		states := statesOf(d)
		for _, st := range []struct {
			key string
			fs  []sarif.Result
		}{{stateAccepted, states.Accepted}, {stateFixed, states.Fixed}} {
			for _, r := range sortedByBand(st.fs) {
				hf := toHTMLFinding(findingOf(r.Control, sarif.Report{}, r))
				hf.Change = st.key
				if st.key == stateAccepted && r.Suppression != nil {
					hf.Accepted = findingSummary(r.Suppression.Justification)
					if r.Suppression.Expires != "" {
						hf.Accepted += " · until " + r.Suppression.Expires
					}
				}
				changes[st.key]++
				view.Findings = append(view.Findings, hf)
			}
		}
	}
	view.Signals, view.SignalNotes = signals(d, s)
	for _, e := range d.Run.UnmatchedExclusions {
		view.Unmatched = append(view.Unmatched, htmlUnmatched{
			Source: "config.exclude", Matchers: excludeMatchers(e), Reason: findingSummary(e.Reason),
		})
	}
	for _, c := range d.Run.UnmatchedClaims {
		// A claim has no field to name: the vulnerability and the package are both values, and the
		// pair is what did not line up.
		view.Unmatched = append(view.Unmatched, htmlUnmatched{
			Source: "VEX", Matchers: []matcher{{Key: "statement", Value: claimSummary(c)}},
		})
	}
	// Without its own prefix: the row it sits in is labeled `gate`, and a value that names itself
	// again says the same word twice.
	view.Gate = strings.TrimPrefix(gateSentence(d), "Gate: ")
	if d.Unclassified {
		view.Unclassified, view.UnclassifiedRead = true, unclassifiedRead
	}
	view.Priorities = ourVocabulary([]string{"P1", "P2", "P3", "P4"}, prio)
	view.Severities = ourVocabulary([]string{"critical", "high", "medium", "low"}, sev)
	view.ControlNames = theirVocabulary(ctl)
	view.ComponentNames = theirVocabulary(comp)
	view.Fixes = theirVocabulary(fixes)
	view.Scanners = theirVocabulary(tools)
	view.Movements = movementFacets(moved)
	if d.Gate.judgesChange() {
		for _, st := range []string{stateNew, stateUnaccepted, stateAccepted, stateFixed, stateMoved, stateReranked, stateUnchanged} {
			if changes[st] > 0 {
				view.Changes = append(view.Changes, htmlFacet{Value: st, Count: changes[st]})
			}
		}
		view.StateMarks = stateMarks
	}
	return htmlTemplate.Execute(w, view)
}

// htmlAcceptances is the Accepted tab: every finding set aside, one row per decision that set them
// aside with the findings each covers, and the strip's menus counted over the findings.
//
// A decision lists its findings from the same summary the Findings sub-view lists, joined by
// decisionKey, so the two views of the tab cannot disagree about which finding a decision covers.
func htmlAcceptances(d Data, excluded []finding) ([]htmlFinding, []htmlDecision, htmlAccepted) {
	var rows []htmlFinding
	covered := map[string][]htmlFinding{}
	prio, sev, via, ends := map[string]int{}, map[string]int{}, map[string]int{}, map[string]int{}
	comp, ctl, tools := map[string]int{}, map[string]int{}, map[string]int{}
	for _, f := range excluded {
		hf := toHTMLFinding(f)
		hf.Recorded, hf.Ends = f.recorded, endsOf(f.expires, false)
		// The reason and the authority too, because "which of these did we accept as test data" is
		// a question somebody types.
		hf.Search += " " + strings.ToLower(f.justification+" "+f.acceptedVia)
		rows = append(rows, hf)
		if f.decision != "" {
			covered[f.decision] = append(covered[f.decision], hf)
		}
		prio[hf.Priority]++
		sev[hf.Severity]++
		via[hf.Recorded]++
		ends[hf.Ends]++
		comp[hf.Component]++
		ctl[hf.Control]++
		tools[hf.Tool]++
	}

	var decs []htmlDecision
	for _, dec := range decisions(d) {
		hd := htmlDecision{N: dec.n, Where: dec.where, Expires: dec.expires, Reason: dec.reason}
		if h := dec.history; h != nil {
			hd.History, hd.Unavailable = h.Summary(), h.Commit == ""
		}
		var rules, paths []string
		var vex *skald.ExclusionVEX
		if e := dec.entry; e != nil {
			rules, paths, vex = e.Rules, e.Paths, e.VEX
		}
		hd.Fields = entryFields(rules, paths, dec.expires, vex)
		hd.Covered = byBand(covered[dec.key])
		decs = append(decs, withFilter(hd, rules, paths))
	}
	// Past its date an entry sets nothing aside, and its findings are back among the open ones. It
	// is still a decision somebody wrote, and listed here a reader learns why those findings came
	// back without reading the descriptor.
	entries := exclusionEntries(d)
	for _, r := range d.Run.LapsedExclusions {
		hd := htmlDecision{Where: whereWritten(r.Source, r.Line), Expires: r.Expires, Reason: r.Reason, Lapsed: true}
		h := r.History
		if e := entries[exclusionKey{r.Source, r.Line}]; e != nil && e.GitHistory != nil {
			h = e.GitHistory
		}
		if h != nil {
			hd.History, hd.Unavailable = h.Summary(), h.Commit == ""
		}
		var vex *skald.ExclusionVEX
		if r.VEX != nil {
			vex = &skald.ExclusionVEX{Status: r.VEX.Status, Justification: r.VEX.Justification}
		}
		hd.Fields = entryFields(r.Rules, r.Paths, r.Expires, vex)
		decs = append(decs, withFilter(hd, r.Rules, r.Paths))
	}

	strip := htmlAccepted{
		Priorities: ourVocabulary([]string{"P1", "P2", "P3", "P4"}, prio),
		Recorded:   labeledVocabulary(recordedMenu, via),
		Ends:       labeledVocabulary(endsMenu, ends),
		Severities: ourVocabulary([]string{"critical", "high", "medium", "low"}, sev),
		Components: theirVocabulary(comp),
		Controls:   theirVocabulary(ctl),
		Scanners:   theirVocabulary(tools),
	}
	return rows, decs, strip
}

// htmlToolAside is how many findings one imported file's tool suppressed, named as the console's
// ACCEPTED row names it.
type htmlToolAside struct {
	Reporter string
	N        int
	// Said is the row's statement, as the console's says it.
	Said string
}

// htmlToolAsides are the page's rows for toolAsides. Where and why each finding was set aside is
// on the finding's own row in the Accepted tab.
func htmlToolAsides(d Data) []htmlToolAside {
	var out []htmlToolAside
	for _, t := range toolAsides(d) {
		out = append(out, htmlToolAside{Reporter: t.reporter, N: t.n, Said: t.said()})
	}
	return out
}

// htmlSetAside is one source of a set-aside the page names by where it was decided, a setting's
// key or a scanner's configuration file, with the console's statement of what it set aside.
type htmlSetAside struct{ Where, Said string }

// htmlSettings are the page's rows for settingRows.
func htmlSettings(d Data) []htmlSetAside {
	var out []htmlSetAside
	for _, r := range settingRows(d) {
		out = append(out, htmlSetAside{Where: r.where(), Said: r.said()})
	}
	return out
}

// htmlUnlisted are the page's rows for unlistedRows. Nothing else on the page shows what such a
// file covered, because the scanner reported nothing, so the row is the only sign it applied.
func htmlUnlisted(d Data) []htmlSetAside {
	var out []htmlSetAside
	for _, u := range unlistedRows(d) {
		out = append(out, htmlSetAside{Where: u.where, Said: u.said})
	}
	return out
}

// endsOf names an acceptance's value in the Ends menu.
func endsOf(expires string, lapsed bool) string {
	switch {
	case lapsed:
		return endsLapsed
	case expires != "":
		return endsInDate
	}
	return endsNone
}

// entryFields are an exclusion entry's fields as the opened row lists them: each one the entry
// set, in the order the descriptor's reference gives them.
//
// The values are listed as written. Chips would read as filters somebody can press, and YAML would
// hand the reader a syntax to parse for a fact the label already states.
func entryFields(rules, paths []string, expires string, vex *skald.ExclusionVEX) []htmlField {
	var out []htmlField
	if len(rules) > 0 {
		out = append(out, htmlField{Label: "Rules", Values: rules, Sep: ", "})
	}
	if len(paths) > 0 {
		out = append(out, htmlField{Label: "Paths", Values: paths, Sep: ", "})
	}
	if expires != "" {
		out = append(out, htmlField{Label: "Expires", Values: []string{expires}})
	}
	if vex != nil {
		values := []string{vex.Status}
		if vex.Justification != "" {
			values = append(values, vex.Justification)
		}
		out = append(out, htmlField{Label: "VEX", Values: values, Sep: " · "})
	}
	return out
}

// byBand orders a decision's findings most urgent first, as every list in the report is, and then
// by where each is, so the findings in one file read down it.
func byBand(fs []htmlFinding) []htmlFinding {
	rank := map[string]int{"P1": 0, "P2": 1, "P3": 2, "P4": 3}
	order := func(p string) int {
		if r, ok := rank[p]; ok {
			return r
		}
		return len(rank)
	}
	sort.SliceStable(fs, func(i, j int) bool {
		if a, b := order(fs[i].Priority), order(fs[j].Priority); a != b {
			return a < b
		}
		if fs[i].Location != fs[j].Location {
			return fs[i].Location < fs[j].Location
		}
		return fs[i].RuleID < fs[j].RuleID
	})
	return fs
}

// withFilter fills in a decision's bands and the values the Accepted tab's strip reads off it.
//
// The search covers what a reviewer would type to find a decision: its reason and file, what it
// matches, and the rule, component, package and location of each finding it covers.
func withFilter(hd htmlDecision, rules, paths []string) htmlDecision {
	var p, s, c, m, sc []string
	words := []string{hd.Reason, hd.Where}
	words = append(words, rules...)
	words = append(words, paths...)
	for _, f := range hd.Covered {
		switch f.Priority {
		case "P1":
			hd.P1++
		case "P2":
			hd.P2++
		case "P3":
			hd.P3++
		case "P4":
			hd.P4++
		}
		p, s, c, m, sc = addOnce(p, f.Priority), addOnce(s, f.Severity), addOnce(c, f.Control),
			addOnce(m, f.Component), addOnce(sc, f.Tool)
		words = append(words, f.RuleID, f.Component, f.Package, f.Location)
	}
	// Nor the placeholder a missing value is drawn as, nor nothing.
	words = slices.DeleteFunc(words, func(w string) bool { return w == "" || w == "-" })
	hd.Prioritized = hd.P1+hd.P2+hd.P3+hd.P4 > 0
	hd.Filter = htmlFilter{
		P: strings.Join(p, "\n"), S: strings.Join(s, "\n"), C: strings.Join(c, "\n"),
		M: strings.Join(m, "\n"), SC: strings.Join(sc, "\n"),
		Via: recordedExclude, Ends: endsOf(hd.Expires, hd.Lapsed),
		Q: strings.ToLower(strings.Join(words, " ")),
	}
	return hd
}

// addOnce appends v to a set kept in the order its values were met.
func addOnce(set []string, v string) []string {
	if v == "" || slices.Contains(set, v) {
		return set
	}
	return append(set, v)
}

// htmlComponents is the per-component verdict the console prints, as table rows.
//
// The clean components are the point as much as the failing ones: a pass against a named component
// is what somebody takes back to their team, and a shared report is the copy that reaches the
// people who did not run the scan and cannot read it off the findings table by eye.
func htmlComponents(d Data, s summary) []htmlComponent {
	if len(d.Components) == 0 {
		return nil
	}
	out := make([]htmlComponent, 0, len(d.Components))
	for _, c := range d.Components {
		row := htmlComponent{
			Name: c.Name, Verdict: "PASS", Fail: c.Verdict == norn.Fail,
			Prioritized: s.prioritized,
			P1:          c.Priorities[0], P2: c.Priorities[1], P3: c.Priorities[2], P4: c.Priorities[3],
			Findings: c.Findings,
			Failed:   c.Controls,
		}
		row.Exposure, row.Criticality = rankedClass(c)
		if row.Fail {
			row.Verdict = "FAIL"
		}
		// A component with a target no scanner read has not passed, whatever it found in the rest,
		// which is the console's rule. With nothing found, "no findings" is true only in the sense
		// that none were possible; with findings, they are not the whole picture.
		// A caveat that fails the run fails the component, as a finding past the gate does.
		if !row.Fail && componentFails(d, c) {
			row.Verdict, row.Fail = "FAIL", true
		}
		if len(c.Unscanned) > 0 {
			row.Unscanned = unscannedDetail(c.Unscanned, c.Declared)
			row.Verdict, row.Errored, row.Fail = "ERROR", true, false
		}
		out = append(out, row)
	}
	if d.Scope != nil {
		for _, name := range d.Scope.SkippedComponents {
			out = append(out, htmlComponent{Name: name, Verdict: "not scanned", Skipped: true})
		}
	}
	return out
}

// htmlCaveatBlock is the console's CAVEATS block by component, read from the same list, so the two
// cannot disagree about what the run did not cover.
func htmlCaveatBlock(d Data, components []htmlComponent) htmlCaveats {
	var out htmlCaveats
	rows := map[string]htmlComponent{}
	for _, c := range components {
		rows[c.Name] = c
	}
	mark := "fails"
	if d.AcceptedErrors {
		mark = "accepted"
	}
	failing := false
	for _, g := range caveatsByComponent(caveats(d)) {
		row, ok := rows[g.component]
		if !ok {
			row = htmlComponent{Name: g.component}
		}
		group := htmlCaveatGroup{Component: row}
		for _, c := range g.caveats {
			hc := htmlCaveat{Kind: string(c.key), What: c.what, Why: c.detail}
			if c.fails(d) {
				hc.Mark, failing = mark, true
			}
			group.Rows = append(group.Rows, hc)
		}
		out.Groups = append(out.Groups, group)
	}
	if failing {
		out.Setting = caveatSetting(d)
		out.Fail, out.Accepted = !d.AcceptedErrors, d.AcceptedErrors
		fails, _ := splitCaveats(d)
		out.Failing = len(fails)
	}
	return out
}

// timings renders the run's wall-clock and a worst-first control breakdown.
//
// Percentages are of the summed control time rather than of wall-clock: controls run in
// parallel, so shares of the elapsed time would add up to well over 100 and read as a bug.
func timings(st engine.Stats) (total string, slowest []htmlTiming) {
	if st.Duration <= 0 {
		return "", nil
	}
	var sum time.Duration
	for _, d := range st.ByControl {
		sum += d
	}
	for name, d := range st.ByControl {
		t := htmlTiming{Control: name, Duration: humanDuration(d)}
		if sum > 0 {
			t.Pct = int(float64(d) / float64(sum) * 100)
		}
		slowest = append(slowest, t)
	}
	sort.Slice(slowest, func(i, j int) bool {
		if slowest[i].Pct != slowest[j].Pct {
			return slowest[i].Pct > slowest[j].Pct
		}
		return slowest[i].Control < slowest[j].Control // stable when two tie
	})
	return humanDuration(st.Duration), slowest
}

// humanDuration rounds to something a reader can compare at a glance rather than to nanoseconds.
func humanDuration(d time.Duration) string {
	switch {
	case d >= time.Minute:
		return d.Round(time.Second).String()
	case d >= time.Second:
		return d.Round(100 * time.Millisecond).String()
	default:
		return d.Round(time.Millisecond).String()
	}
}

func toHTMLFinding(f finding) htmlFinding {
	// The rating the band was computed from, so a row does not contradict the band beside it, and
	// the mark that moved it. Both are what the console shows for the same finding.
	sev := rankedSeverity(f)
	var glyph, label, dir string
	if m := movedBy(f); m != nil {
		glyph, label = m.glyph, m.named()
		switch m.glyph {
		case "↑":
			dir = "up"
		case "↓":
			dir = "down"
		}
	}
	fix := fixPhrase(f)
	var pkgName, pkgLabel string
	if f.pkg != nil {
		pkgName = f.pkg.Name
		pkgLabel = strings.TrimSpace(f.pkg.Name + " " + f.pkg.Version)
	}
	if pkgName == "" {
		pkgName = licensePackage(f)
		pkgLabel = pkgName
	}
	kind := fix
	if strings.HasPrefix(fix, "upgrade to ") {
		kind = "upgrade"
	}
	title := findingTitle(f)
	full := strings.Join(strings.Fields(f.message), " ")
	if full == title {
		full = ""
	}
	return htmlFinding{
		Priority: dash(f.priority), Severity: string(sev), SevClass: "sev-" + string(sev),
		Score: scoreStr(f), RuleID: f.ruleID, Control: f.control, Tool: dash(f.scannerName()),
		Component: dash(f.component),
		Location:  whereShown(f.location), Message: title, Full: full, HelpURI: f.helpURI,
		Distro: distroRatingNote(f), DistroURL: distroRatingURL(f),
		Detail:        f.addedDetail(),
		Instruction:   findingInstruction(f),
		Upgrade:       upgradeLabel(f),
		Fix:           fix,
		FixKind:       kind,
		MovedGlyph:    glyph,
		MovedLabel:    label,
		MovedDir:      dir,
		Movement:      strings.Join(movements(f), " "),
		Signals:       strings.Join(signalKeys(f), " "),
		AcceptedVia:   f.acceptedVia,
		Justification: f.justification,
		DismissedBy:   f.dismissedBy,
		Package:       pkgLabel,
		NonShipping:   f.nonShipping,
		Aside:         asideNote(f.aside),
		Platforms:     platformNote(f.platforms),
		Shipped:       shippedEvidence(f.shipped),
		KernelHeaders: kernelHeadersNote(f),
		WriteAccess:   writeAccessNote(f),
		ActionKey:     actionKeyFor(f),
		// What the row shows is what it finds.
		Search: strings.ToLower(strings.Join(
			[]string{f.ruleID, f.control, f.scannerName(), f.tool, f.component, f.location, f.message, f.detail, findingInstruction(f), f.priority, string(sev), fix, pkgName, f.nonShipping, asideNote(f.aside)}, " ")),
	}
}

// actionKeyFor is the action a finding belongs to, or empty where it belongs to none.
//
// The same key the grouping uses, from the same function, so a row in the fix list and the rows it
// claims to cover cannot disagree about which they are.
func actionKeyFor(f finding) string {
	if f.remediation == sarif.RemediationExternal {
		return ""
	}
	key, _, _, _ := actionFor(f)
	return key
}

// htmlAction is one thing to do, rendered.
type htmlAction struct {
	// New counts the findings it clears that the run's base did not have, on a run judged on its
	// change, and NewPriority is the worst band among them.
	New         int
	NewPriority string
	// Unaccepted counts the findings it clears whose acceptance ended since the base.
	Unaccepted int
	Key        string
	Title      string
	Summary    string
	// Lines is how many lines of code the row stands for, above one on a folded row.
	Lines    int
	Priority string
	// Component the action belongs to, set only where the list spans more than one.
	Component string
	// Policy marks a step past the component's fixes.upgrade, "major, past config.fixes.upgrade: minor".
	Policy string
	// NotApplied is the policy that could not apply to this action, and Ecosystem the ecosystem it
	// is in, for the note counting such actions. Both empty for every other action.
	NotApplied string
	Ecosystem  string
	Control    string
	Clears     int
	Upstream   bool
	Cached     bool
	Where      string
	// Rules are the rules an action for one line of code clears, by the scanner that reported them,
	// as the console lists them under the title.
	Rules []htmlToolRules
}

// htmlToolRules is one scanner's rules under an action for one line of code.
type htmlToolRules struct {
	Tool  string
	Rules []string
}

// htmlFoldedRoom is how much of a folded row's lines the report's fact line holds before counting the
// rest. The row's findings button opens every one of them.
const htmlFoldedRoom = 120

// toHTMLAction renders an action the way the console renders one, so the two agree line for line.
func toHTMLAction(a action) htmlAction {
	title := a.title
	// The version to move to, when every advisory agrees on one. In the title because it is the
	// action rather than a footnote to it.
	if v := a.target(); v != "" {
		title += " → " + v
	}
	out := htmlAction{
		Lines: a.lines,
		Key:   a.key, Title: title, Summary: a.summary, Priority: a.priority,
		Component: a.component, Control: a.control, Policy: a.step.label(),
		Clears: a.count(), Upstream: a.upstream, Cached: a.cached,
	}
	if out.Priority == "" {
		out.Priority = "-"
	}
	// Not for an image action: the image is the title, and repeating it underneath says nothing.
	if !a.upstream {
		out.Where = strings.Join(a.where(2), " · ")
		if a.lines > 1 {
			out.Where = foldedPlaces(a, htmlFoldedRoom)
		}
	}
	if a.step != nil && !a.step.applies {
		out.NotApplied, out.Ecosystem = string(a.step.policy), ecosystemName(a)
	}
	// Each rule by its whole id, as the console's line under an action prints it: config.exclude
	// matches the id whole, and a short name copied from here would set nothing aside.
	if a.atOneLine() || a.titleHidesRule() {
		for _, g := range a.rulesByTool() {
			names := make([]string, 0, len(g.rules))
			for _, f := range g.rules {
				names = append(names, f.ruleID)
			}
			out.Rules = append(out.Rules, htmlToolRules{Tool: g.tool, Rules: names})
		}
	}
	return out
}

// htmlRepo is one scanned repository as the report states it.
type htmlRepo struct {
	Name        string
	Revision    string
	Uncommitted string
	Local       bool
}

// uncommittedCell is what the repository table says of a checkout's uncommitted files, or "" for none.
func uncommittedCell(r RepositoryProvenance) string {
	switch {
	case r.UncommittedUnread != "":
		return "not counted"
	case r.Uncommitted > 0:
		return strconv.Itoa(r.Uncommitted) + " uncommitted"
	}
	return ""
}

// htmlRepos names each repository by something portable, and says so when there is nothing
// portable to use.
//
// A descriptor may write `url: .`, and Draugr resolves that to the remote the checkout came from,
// which is what a reader elsewhere can act on. Where there is no remote there is no portable name,
// and the literal "." is worse than useless in a document somebody attaches to a ticket: it points
// at a working directory the reader does not have. The absolute path at least says which checkout
// on which machine, and the commit is what actually identifies the code either way.
func htmlRepos(refs []RepositoryProvenance) []htmlRepo {
	out := make([]htmlRepo, 0, len(refs))
	for _, r := range refs {
		e := htmlRepo{Name: r.URL, Revision: r.Short(), Uncommitted: uncommittedCell(r)}
		if e.Revision == "" {
			e.Revision = "unknown"
		}
		if !strings.Contains(r.URL, "://") && !strings.Contains(r.URL, "@") {
			e.Local = true
			if abs, err := filepath.Abs(r.URL); err == nil {
				e.Name = abs
			}
		}
		out = append(out, e)
	}
	return out
}

// htmlFacet is one option in a filter menu: the value, and how many findings carry it.
//
// The count is on the option rather than only on the result, because a menu that says how much
// each choice would leave is one a reader can plan with instead of one they have to try.
type htmlFacet struct {
	Value string
	// Label is what the menu shows where it differs from the value it matches, and empty where the
	// value is its own name.
	Label string
	Count int
}

// movementMenu is the Movement menu's values in order, each with the label it is offered under.
var movementMenu = []struct{ key, label string }{
	{moveEscalation, "raised by a signal"},
	{moveFloor, "floored by a control"},
	{moveUnreachable, "lowered as unreachable"},
	{moveNotShipped, "lowered as not shipped"},
	{movePinned, "held at P3, pinned by actions.lock"},
	{moveKernelHeaders, "held at P4, kernel headers with no kernel code"},
	{moveDebian, "held at P4, rated unimportant by Debian"},
	{moveWriteAccess, "held at P4, write access only"},
	{moveMinimum, "raised to a minimum severity"},
	{moveUntouched, "ranked from severity alone"},
}

// movementFacets offers every movement with its count, a zero where this run has none, for the
// reason ourVocabulary does.
func movementFacets(counts map[string]int) []htmlFacet {
	return labeledVocabulary(movementMenu, counts)
}

// labeledVocabulary is ourVocabulary for a menu whose values are offered under labels.
func labeledVocabulary(menu []struct{ key, label string }, counts map[string]int) []htmlFacet {
	out := make([]htmlFacet, 0, len(menu))
	for _, m := range menu {
		out = append(out, htmlFacet{Value: m.key, Label: m.label, Count: counts[m.key]})
	}
	return out
}

// ourVocabulary lists every value the product defines, in the product's order, whether or not this
// run produced any.
//
// A band with no findings is a fact worth stating. Dropping the option makes "none here" and "this
// build does not rank" look the same, and the first is a result while the second is a gap.
func ourVocabulary(all []string, counts map[string]int) []htmlFacet {
	out := make([]htmlFacet, 0, len(all))
	for _, v := range all {
		out = append(out, htmlFacet{Value: v, Count: counts[v]})
	}
	return out
}

// theirVocabulary lists what this run actually produced, alphabetically.
//
// Controls and components are the project's words rather than ours, so there is no set to
// enumerate: offering one that appears nowhere would be inventing a name for somebody's estate.
func theirVocabulary(counts map[string]int) []htmlFacet {
	out := make([]htmlFacet, 0, len(counts))
	for v, n := range counts {
		if v == "" {
			continue
		}
		out = append(out, htmlFacet{Value: v, Count: n})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Value < out[j].Value })
	return out
}

// htmlTemplate is parsed once at package init; html/template escapes all interpolated values.
var htmlTemplate = template.Must(template.New("report").Funcs(template.FuncMap{
	// dict lets one menu template serve every dimension. Four near-identical blocks is four places
	// to fix a menu, and the one nobody edits is the one that drifts.
	"dict": func(pairs ...any) map[string]any {
		out := make(map[string]any, len(pairs)/2)
		for i := 0; i+1 < len(pairs); i += 2 {
			key, _ := pairs[i].(string)
			out[key] = pairs[i+1]
		}
		return out
	},
	// The same pluralization the console uses, so one finding is a finding here too. "1 finding(s)"
	// is a sentence nobody would write by hand and the only reason it survives is that it is never
	// read aloud.
	"plural": english.Count,
	"join":   func(items []string) string { return strings.Join(items, ", ") },
}).Parse(htmlDoc))

const htmlDoc = `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Draugr report{{if .Release}} · {{.Release}}{{end}}</title>
<style>
  /* Draugr's palette, the same tokens and the same values the control plane uses, so a report a
   * developer opens and the fleet view their security lead opens are recognizably one product.
   *
   * Dark first, because that is where the product lives, with a light override for a reader whose
   * machine says so and for print. Every color is a token: a hex written into a rule is a color
   * the other theme never received, and the theme nobody looked at is the one somebody opens. */
  :root {
    color-scheme: dark light;

    --bg: #0b0e11;
    --surface: #12161b;
    --surface-sunken: #0e1216;
    --line: #232a31;
    --line-strong: #2f3841;

    --text: #e6e8ea;
    --muted: #9aa4ae;
    --faint: #78838d;

    --accent: #e8b84b;
    --accent-quiet: rgb(232 184 75 / 12%);
    --accent-text: #e8b84b;
    --on-accent: #0b0e11;

    /* The priority ramp, and it is not invented here: these are the values the console already
     * prints and the dashboard already draws, so a band means one color everywhere.
     *
     * A band as text is --pN, a shade of its fill that clears 4.5:1 on every surface and on the
     * band's own quiet fill. Anything filled, a strip, a chip, a bar, takes the ramp itself from
     * --pN-fill and labels it with --on-pN-fill. TestEveryLabelClearsAAInEveryTheme measures both. */
    --p1: #e9635b;
    --p2: #e8b84b;
    --p3: #7ca6b8;
    --p4: #859198;
    --p1-fill: #e5534b;
    --p2-fill: #e8b84b;
    --p3-fill: #7ca6b8;
    --p4-fill: #6b7680;
    /* Dark ink on the red fill in both themes: white on it is 3.7:1. */
    --on-p1-fill: #0b0e11;
    --on-p2-fill: #16110a;
    --on-p3-fill: #0a1116;
    /* White rather than the body ink: the page's own text color on the P4 fill measures 3.78:1,
     * under the floor, and white clears it at 4.64:1. */
    --on-p4-fill: #ffffff;
    /* The quiet fills a priority chip in a list sits on, the band's own hue under its own ink. */
    --p1-quiet: rgb(229 83 75 / 14%);
    --p2-quiet: rgb(232 184 75 / 14%);
    --p3-quiet: rgb(124 166 184 / 14%);
    --p4-quiet: rgb(107 118 128 / 16%);

    --pass: #3589e9;
    --fail: #e5534b;
    --on-pass: #06120a;
    --on-fail: #120605;

    --radius: 6px;
    --control-height: 37px;
  }

  /* An explicit choice wins over the system in both directions, which is what makes the toggle
   * reversible. Light is also what somebody printing this wants: a page of near-black costs a
   * cartridge, and the print rule below only helps whoever remembers to preview. */
  /* An explicit choice wins over the system in both directions, which is what makes the toggle
   * reversible: without the :not() a reader who picks dark on a light machine gets light back.
   * Light is also what somebody printing wants, because a page of near-black costs a cartridge and
   * the print rule below only helps whoever remembers to preview.
   *
   * The same tokens twice, because CSS has no way to name a block and apply it from two places,
   * and the alternative is a light theme that only one of the two routes reaches. */
  :root[data-theme="light"] {

  --bg: #ffffff;
  --surface: #f6f7f8;
  --surface-sunken: #eef1f3;
  --line: #dfe3e7;
  --line-strong: #c3cad1;

  --text: #10161c;
  --muted: #55606b;
  --faint: #646f78;

  --accent: #a97d12;
  --accent-quiet: rgb(232 184 75 / 26%);
  --accent-text: #7d5a08;
  --on-accent: #0b0e11;

  /* The fills keep their hue, because a band that changed color with the theme would be two
  * scales for one set of numbers. Only the text moves, to a shade dark enough for white, and
  * P1's leans to crimson: a red and a gold that dark are one color to a deutan reader, and
  * TestP1AndP2StayApartForADeutanReader holds them apart. */
  --p1: #b02a52;
  --p2: #7c5f0e;
  --p3: #34637a;
  --p4: #5f646e;
  --p1-quiet: rgb(192 52 43 / 11%);
  --p2-quiet: rgb(232 184 75 / 26%);
  --p3-quiet: rgb(124 166 184 / 22%);
  --p4-quiet: rgb(107 118 128 / 11%);

  --pass: #1d6ccc;
  --fail: #c0342b;
  --on-pass: #ffffff;
  --on-fail: #ffffff;
  }

  @media (prefers-color-scheme: light) {
    :root:not([data-theme="dark"]) {

    --bg: #ffffff;
    --surface: #f6f7f8;
    --surface-sunken: #eef1f3;
    --line: #dfe3e7;
    --line-strong: #c3cad1;

    --text: #10161c;
    --muted: #55606b;
    --faint: #646f78;

    --accent: #a97d12;
    --accent-quiet: rgb(232 184 75 / 26%);
    --accent-text: #7d5a08;
    --on-accent: #0b0e11;

    /* The fills keep their hue, because a band that changed color with the theme would be two
    * scales for one set of numbers. Only the text moves, to a shade dark enough for white, and
    * P1's leans to crimson: a red and a gold that dark are one color to a deutan reader, and
    * TestP1AndP2StayApartForADeutanReader holds them apart. */
    --p1: #b02a52;
    --p2: #7c5f0e;
    --p3: #34637a;
    --p4: #5f646e;
    --p1-quiet: rgb(192 52 43 / 11%);
    --p2-quiet: rgb(232 184 75 / 26%);
    --p3-quiet: rgb(124 166 184 / 22%);
    --p4-quiet: rgb(107 118 128 / 11%);

    --pass: #1d6ccc;
    --fail: #c0342b;
    --on-pass: #ffffff;
    --on-fail: #ffffff;
    }
  }

  * { box-sizing: border-box; }

  /* Once, for everything. A rule that sets display outranks the hidden attribute's own
   * display:none, so any element given both is hidden in the markup and visible on screen. Fixing
   * it per rule fixes the one that was noticed; this fixes the ones that are not. */
  [hidden] { display: none !important; }

  body {
    font: 15px/1.55 "Space Grotesk", ui-sans-serif, system-ui, -apple-system, "Segoe UI", Roboto, sans-serif;
    background: var(--bg);
    color: var(--text);
    margin: 0 auto;
    max-width: 64rem;
    padding: 2.25rem 1.25rem 4rem;
  }

  h1, h2, h3 { font-weight: 600; letter-spacing: -0.01em; }
  h1 { font-size: 1.05rem; margin: 0; }
  h2 { font-size: 1.05rem; margin: 2.25rem 0 .5rem; }
  h3.sub { font-size: .82rem; margin: 1.5rem 0 .4rem; color: var(--muted);
           text-transform: uppercase; letter-spacing: .12em; font-weight: 500; }

  code, .mono { font-family: "JetBrains Mono", ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; }
  code { font-size: .86em; }
  a { color: inherit; }

  /* The verdict strip: what the run decided, what it was about, and the shape of what it found,
   * in one band at the top. Three separate things on three lines made a reader assemble the answer
   * from parts; the plane puts them together and so does this. */
  .strip {
    display: flex; flex-wrap: wrap; align-items: center; gap: .75rem 1.1rem;
    background: var(--surface);
    border: 1px solid var(--line);
    border-radius: var(--radius);
    padding: .85rem 1rem;
    margin: 0 0 1.25rem;
  }
  .mark { font-family: "JetBrains Mono", ui-monospace, monospace; font-size: .78rem;
          letter-spacing: .22em; color: var(--muted); text-transform: uppercase; }
  .verdict {
    font-family: "JetBrains Mono", ui-monospace, monospace;
    font-size: .8rem; font-weight: 600; letter-spacing: .1em;
    padding: .2rem .6rem; border-radius: 4px; text-transform: uppercase;
  }
  .verdict.pass { background: var(--pass); color: var(--on-pass); }
  .verdict.fail { background: var(--fail); color: var(--on-fail); }
  .rel { color: var(--muted); font-size: .9rem; margin: 0; }
  /* How long the run took, beside what it decided. A fact about the run belongs with the run: in a
   * colophon it reads as a note about the document, and somebody asking whether a scan is worth
   * putting in a pull request has to hunt for the one number that answers them. */
  .took {
    font-family: "JetBrains Mono", ui-monospace, monospace;
    font-size: .78rem; color: var(--faint); margin: 0;
  }
  .strip .spacer { flex: 1 1 auto; }
  .change-verdict { display: flex; flex-wrap: wrap; align-items: center; gap: .5rem .9rem; margin: .4rem 0 1rem; }
  .change-verdict .sevs { margin-left: 0; }
  table.change .sevs { display: inline-flex; margin-left: 0; }
  .change-acts { margin: 0 0 .5rem; }
  /* A fix, or a count with no band, is not work, so it does not wear a band's fill. */
  .sev.plain { background: transparent; color: var(--text); border-color: var(--line); }
  table.change.states td:first-child .mk { font-family: "JetBrains Mono", ui-monospace, monospace; }
  .sub-h { font-size: .95rem; font-weight: 600; margin: 1.1rem 0 .2rem; }
  .sub-h code { font-weight: 500; }
  /* One quiet mark beside a heading whose words a reader may not know; it opens their definitions. */
  .defmark {
    font: inherit; font-size: .75rem; line-height: 1; width: 1.25rem; height: 1.25rem; padding: 0;
    border: 1px solid var(--line); border-radius: 4px; background: transparent; color: var(--muted);
    cursor: pointer; vertical-align: middle;
  }
  .defmark:hover { color: var(--text); border-color: var(--muted); }
  dialog.defs { max-width: 40rem; border: 1px solid var(--line); border-radius: var(--radius);
                background: var(--surface); color: var(--text); padding: 1rem 1.25rem; }
  dialog.defs::backdrop { background: rgba(0, 0, 0, .35); }
  table.change.states { width: auto; }
  table.change.states td.sym { width: 1.25rem; color: var(--muted); }
  a.chg-go.cell { text-decoration: none; }
  /* A fixed finding's band, outlined: it is gone, and nothing about it is work. */
  .pri.gone { background: transparent; border: 1px solid var(--line); color: var(--muted); }
  .change-acts .act { cursor: default; }
  /* Fixed columns, so the control and component tables line up as one list read down. */
  table.change:not(.states) { table-layout: fixed; }
  table.change:not(.states) th:first-child { width: 20%; }
  table.change:not(.states) th:nth-child(2) { width: 9%; }
  /* A commit in a heading keeps its case and spacing, so it reads as the revision to look up. */
  thead th .rev { text-transform: none; letter-spacing: normal; }

  /* Bands as chips carrying the ramp, rather than colored words. A count nobody can find is a
   * count nobody reads, and the ramp is the one thing a reader already knows how to read. */
  /* Three states rather than two, so a reader who chose one has a way back to following their
   * machine. Without it the first press is irreversible.
   *
   * In the nav rather than beside the verdict: everything in that strip is something the run
   * decided, and a control for how the page looks sitting among them reads as one more fact about
   * the scan. */
  /* All three at once, current one lit, so the options are visible and any of them is one press
   * away. A single cycling control hides both: a reader cannot see that a third state exists, and
   * reaching the far one takes two presses at something whose label has already changed.
   *
   * Drawn rather than named, because the names do not carry equally. A sun and a moon are read
   * without being learned; "Auto" means nothing until somebody has pressed it and watched what
   * happened. A circle half filled says half of each, which is what it does. */
  .themes { display: inline-flex; gap: .1rem; }
  .rung { display: inline-flex; align-items: center; padding: .35rem .5rem; }
  .rung svg { display: block; }

  .bands { display: flex; gap: .35rem; flex-wrap: wrap; }
  .band {
    font-family: "JetBrains Mono", ui-monospace, monospace;
    font-size: .78rem; font-weight: 500;
    padding: .2rem .5rem; border-radius: 4px; white-space: nowrap;
  }
  .band.b1 { background: var(--p1-fill); color: var(--on-p1-fill); }
  .band.b2 { background: var(--p2-fill); color: var(--on-p2-fill); }
  .band.b3 { background: var(--p3-fill); color: var(--on-p3-fill); }
  .band.b4 { background: var(--p4-fill); color: var(--on-p4-fill); }
  .band.zero { background: transparent; color: var(--faint); border: 1px solid var(--line); }

  /* The report's own sections, as a tab row. Outlined pills read as filters, which is what the
   * controls below them are, and two different kinds of thing wearing one treatment is how a
   * reader learns to press the wrong one. A tab row is unbordered, sits on a rule, and is the
   * shape this product already uses for "where in here am I". */
  .tabs {
    display: flex; flex-wrap: wrap; align-items: center; gap: .15rem;
    margin: 0 0 1.75rem; padding-bottom: .3rem;
    border-bottom: 1px solid var(--line);
  }
  .tabs .spacer { flex: 1 1 auto; }
  .tab {
    padding: .35rem .75rem; white-space: nowrap; text-decoration: none;
    border: 0; border-radius: var(--radius); background: none;
    color: var(--muted); font: inherit; font-size: .86rem; font-weight: 500; cursor: pointer;
  }
  .tab:hover { color: var(--text); }
  .tab.err { color: var(--p1); }
  /* The section the reader is in, which for an anchored document is whichever they last followed.
   * :target is the browser's own answer and costs no script. */
  .tab:is(:target, .on) { background: var(--accent-quiet); color: var(--accent-text); font-weight: 600; }

  table { border-collapse: collapse; width: 100%; margin: .4rem 0 1.25rem; font-size: .88rem; }
  th, td { text-align: left; padding: .45rem .7rem; vertical-align: top; }
  thead th {
    font-size: .74rem; font-weight: 500; text-transform: uppercase; letter-spacing: .1em;
    color: var(--faint); border-bottom: 1px solid var(--line-strong); white-space: nowrap;
  }
  tbody td, tbody th { border-bottom: 1px solid var(--line); }
  td.num, th.num { text-align: right; font-family: "JetBrains Mono", ui-monospace, monospace; }

  /* A finding is two rows: what it is, then what it says. The second carries the sentence somebody
   * reads, so it gets the body ink and the first stays quiet. */
  tr.meta td { border-bottom: 0; padding-bottom: .1rem; color: var(--muted); }
  tr.msg td { border-bottom: 1px solid var(--line); padding-top: 0; color: var(--text); }

  .pri { font-family: "JetBrains Mono", ui-monospace, monospace; font-weight: 600; }
  .pri.P1 { color: var(--p1); }
  .pri.P2 { color: var(--p2); }
  .pri.P3 { color: var(--p3); }
  .pri.P4 { color: var(--p4); }
  .sev-critical { color: var(--p1); font-weight: 600; }
  .sev-high { color: var(--p1); }
  .sev-medium { color: var(--p2); }
  .sev-low { color: var(--faint); }
  .err { color: var(--p1); font-weight: 600; }
  .ok { color: var(--pass); }
  /* A passing control or component, in the muted color the console draws it in, so the rows that
     fail are the ones the eye lands on. The run's own verdict keeps the pass color. */
  .passed { color: var(--muted); }

  /* Controls as rows rather than a grid of four number columns. The question is which control
   * failed and what it found, and a row answers it left to right; a table made a reader scan four
   * columns of mostly zeros to find the one that was not. A severity with nothing in it stays,
   * quiet, because "0 critical" is a result and an absent column is a gap. */
  ul.controls { list-style: none; padding: 0; margin: .4rem 0 1.25rem; }
  .ctl {
    display: flex; align-items: baseline; flex-wrap: wrap; gap: .5rem .9rem;
    padding: .55rem .8rem; border: 1px solid var(--line); border-radius: var(--radius);
    background: var(--surface); margin-bottom: .35rem;
  }
  .ctl.bad { border-color: var(--p1); }
  .ctl-name { font-weight: 600; min-width: 8rem; }
  /* The words the console prints, spelled the same way. text-transform would show the same thing
   * and leave the document saying something else: a screen reader reads the source, and so does
   * anybody who copies a line out of the page. */
  .ctl-verdict {
    font-family: "JetBrains Mono", ui-monospace, monospace;
    font-size: .76rem; letter-spacing: .1em; min-width: 4rem;
  }
  .ctl-none { color: var(--faint); font-size: .84rem; font-style: italic; }
  .sevs { display: flex; gap: .35rem; flex-wrap: wrap; margin-left: auto; }
  .sev {
    font-family: "JetBrains Mono", ui-monospace, monospace; font-size: .74rem;
    padding: .1rem .45rem; border-radius: 3px; white-space: nowrap;
    border: 1px solid transparent;
  }
  .sev.s-critical { background: var(--p1-fill); color: var(--on-p1-fill); }
  .sev.s-high     { background: var(--p1-fill); color: var(--on-p1-fill); }
  .sev.s-medium   { background: var(--p2-fill); color: var(--on-p2-fill); }
  .sev.s-low      { background: var(--p4-fill); color: var(--on-p4-fill); }
  /* The bands wear the same chips, from the same ramp, because a control's counts and the strip
   * above them are now the same measurement and a second palette would say otherwise. */
  .sev.s-p1 { background: var(--p1-fill); color: var(--on-p1-fill); }
  .sev.s-p2 { background: var(--p2-fill); color: var(--on-p2-fill); }
  .sev.s-p3 { background: var(--p3-fill); color: var(--on-p3-fill); }
  .sev.s-p4 { background: var(--p4-fill); color: var(--on-p4-fill); }
  .sev.zero { background: transparent; color: var(--faint); border-color: var(--line); }

  /* Components as a table, where the controls above them are rows: a reader compares components
   * against each other and a control against the gate, and comparing means a column to run down.
   * The same chips, because a component's bands and the strip in the header are one measurement. */
  table.components th[scope="row"] { font-weight: 600; white-space: nowrap; }
  table.components .sevs { display: inline-flex; margin-left: 0; vertical-align: middle; }
  /* Keyed on a class rather than a position, so a column added before the verdict cannot take its
   * style. */
  table.components td.outcome {
    font-family: "JetBrains Mono", ui-monospace, monospace;
    font-size: .76rem; letter-spacing: .1em; white-space: nowrap;
  }
  .cls { color: var(--muted); white-space: nowrap; }
  /* A half the descriptor left out shows the level the ranking assumed in its place, faint and
   * followed by the word, so the mark survives a black-and-white print and a screen reader. In the
   * table a declared half takes the body ink, which is what sets the faint one apart. */
  table.components td.cls { color: var(--text); }
  .cls .asm, .cls .tag { color: var(--faint); }
  .cls .tag { font-size: .78rem; margin-left: .35rem; }
  /* A table wider than the screen scrolls inside its own box, and the page stays put. */
  .scroll { overflow-x: auto; }
  .none { color: var(--faint); font-style: italic; }
  /* The gap sits under the bands rather than beside them. A component can be partly scanned and
   * hold findings worth acting on, and either fact read alone is wrong. */
  .gap { display: block; margin-top: .25rem; color: var(--p1); font-size: .82rem; }
  tr.skipped th[scope="row"] { color: var(--muted); font-weight: 500; }

  /* What moved a band, beside the rating it moved. Muted: the row is already found by its band,
   * and the mark is the reason rather than the alarm. */
  .moved { color: var(--muted); font-size: .74rem; white-space: nowrap; }
  /* A date is one token. Wrapped across two lines it reads as two values. */
  .when { white-space: nowrap; }

  /* The descriptor field a rule was written in, beside what was written in it. Set apart because
   * they are different kinds of thing: one is our vocabulary and the other is theirs, and one
   * typeface for both leaves a reader working out which half to check. */
  .mk { color: var(--faint); font-size: .78rem; }
  .why { color: var(--muted); }
  .why::before { content: "· "; color: var(--faint); }

  /* Sections fold. Native disclosure rather than script, so a report opened from a file, an email
   * attachment or a viewer that strips scripts folds exactly the same way, and the keyboard and
   * screen-reader behavior is the browser's rather than ours to reimplement.
   *
   * Open on arrival, every one of them. A report is read once and kept; a section closed before
   * anybody asked is one a reader has to know to look for, and the fold is for putting away what
   * you have read rather than for deciding what somebody sees first. */
  .fold { margin: 0 0 1.4rem; }
  .fold > summary {
    cursor: pointer; list-style: none; display: flex; align-items: center; gap: .5rem;
    margin: 1.6rem 0 .7rem; border-radius: 4px;
  }
  .fold > summary::-webkit-details-marker { display: none; }
  /* The marker turns rather than swaps, so the control says which way the section will move. */
  .fold > summary::before {
    content: ""; flex: none; width: 0; height: 0; border-style: solid;
    border-width: .3rem 0 .3rem .42rem; border-color: transparent transparent transparent var(--faint);
    transition: transform .12s ease;
  }
  .fold[open] > summary::before { transform: rotate(90deg); }
  @media (prefers-reduced-motion: reduce) { .fold > summary::before { transition: none; } }
  .fold > summary:focus-visible { outline: 2px solid var(--accent); outline-offset: 2px; }
  .fold > summary .sec {
    font-size: 1.02rem; font-weight: 600; color: var(--text); letter-spacing: -.01em;
  }
  .fold.sub { margin: 0 0 1rem; }
  .fold.sub > summary { margin: 1.1rem 0 .5rem; }

  /* Printed reports carry everything. A folded section is a reading convenience and must not
   * decide what reaches an auditor's copy. */
  @media print {
    .fold > summary::before { display: none; }
    .fold > summary { cursor: default; }
    .rows .hint { display: none; }
  }
  /* A finding is a row in a panel, the shape the plane's lists use: chips in a fixed gutter, then
   * what it is, then a line of labeled context underneath. Columns were the wrong shape for this
   * content and no width answered it: a version pair runs to sixty-five characters, a rule id to
   * fifty, a location to forty, and seven columns of that in one reading column means something is
   * always cut. The thing that was always cut was the one column carrying an instruction. */
  .rows {
    border: 1px solid var(--line); border-radius: var(--radius);
    background: var(--surface-sunken); overflow: hidden; margin-top: 10px;
  }
  .rows > .f, .rows > .act {
    display: grid; grid-template-columns: 132px minmax(0, 1fr); gap: 16px; align-items: baseline;
    padding: 13px 8px; border-bottom: 1px solid var(--line);
  }
  /* Past the page, or narrowed away. One class for both, because either way the row is not shown
   * and the count line says how many were not. */
  .rows > .cut { display: none; }
  .rows > .opens, .rows > .act { cursor: pointer; }
  .rows > .opens:hover, .rows > .act:hover { background: var(--surface); }
  .rows .chips { display: flex; gap: 6px; align-items: baseline; }
  .rows .pri {
    display: inline-block; min-width: 30px; padding: 2px 0; border-radius: 2px; text-align: center;
    font: 600 11px "JetBrains Mono", ui-monospace, monospace;
  }
  .rows .pri.P1 { background: var(--p1-quiet); }
  .rows .pri.P2 { background: var(--p2-quiet); }
  .rows .pri.P3 { background: var(--p3-quiet); }
  .rows .pri.P4 { background: var(--p4-quiet); }
  /* Severity outlined and priority filled, so the two ratings never read as one: the band is the
   * decision, and the severity is one of the things it was decided from. */
  .rows .sevchip {
    padding: 2px 7px; border-radius: 2px; border: 1px solid var(--line-strong); white-space: nowrap;
    font: 400 11px "JetBrains Mono", ui-monospace, monospace; color: var(--text);
  }
  .rows .sevchip.sev-critical { border-color: var(--p1-fill); }
  .rows .sevchip.sev-high { border-color: var(--p2-fill); }
  .rows .sevchip.sev-medium { border-color: var(--p3-fill); }
  .rows .sevchip.sev-low { border-color: var(--p4-fill); }
  .rows .what { min-width: 0; overflow-wrap: anywhere; }
  .rows .rule { line-height: 1.45; }
  .rows .rule .id, .rows .rule .name {
    font: 500 15px "Space Grotesk", ui-sans-serif, system-ui, sans-serif; color: var(--text);
  }
  .rows .rule .id a { text-decoration: none; }
  .rows .rule .id a:hover { text-decoration: underline; }
  .rows .rule .said { font-size: 13px; color: var(--muted); }
  /* A row whose message was shortened opens to the whole of it. A disclosure rather than a dialog:
   * it needs no script, the search box already matches the whole message, printing opens it with
   * every other fold, and the rows around it stay where they were. Closed, it holds one line and
   * the message runs to an ellipsis; open, the full message takes the summary's place rather than
   * repeating it. */
  .rows summary.rule {
    display: flex; align-items: baseline; gap: 7px; min-width: 0;
    white-space: nowrap; list-style: none;
  }
  .rows summary.rule::-webkit-details-marker { display: none; }
  .rows summary.rule .id { flex: none; }
  .rows summary.rule .said { overflow: hidden; text-overflow: ellipsis; min-width: 0; }
  .rows details[open] > summary .said,
  .rows details[open] > summary .hint { display: none; }
  /* Says the row opens, on every row that does, without hovering: a touch screen has no hover, and
   * a report is often read by somebody who was sent it. Hidden from assistive technology, which
   * already announces the summary as a collapsed disclosure. */
  .rows .hint {
    flex: none; padding: .02rem .4rem; font-size: .7rem; white-space: nowrap; color: var(--muted);
    border: 1px solid var(--line-strong); border-radius: 999px;
  }
  .rows .opens:hover .hint { color: var(--text); border-color: var(--muted); }
  .rows .full { margin: .25rem 0 .1rem; line-height: 1.5; color: var(--text); }
  /* The context line. Labeled in the vocabulary the rest of the product uses, and small, because
   * it answers "where" after the row has already answered "what". */
  .rows .sub { margin-top: 3px; font-size: 12.5px; color: var(--muted); }
  .rows .lbl {
    font: 10px "JetBrains Mono", ui-monospace, monospace; letter-spacing: .08em;
    text-transform: uppercase; color: var(--faint);
  }
  .rows .faint { color: var(--faint); }
  /* What moved a band, first on the line, in the color of the direction it moved. The Signals
   * table draws the same mark, so a reader matches a signal's rule to the rows it marked. */
  :is(.rows, .signals) .moved {
    display: inline-flex; align-items: center; gap: 3px; padding: 0 5px; margin-right: 6px;
    border: 1px solid var(--line); border-radius: 4px; font-size: 11.5px; color: var(--text);
    white-space: nowrap;
  }
  :is(.rows, .signals) .moved.up { border-color: var(--p1); }
  :is(.rows, .signals) .moved.up .g { color: var(--p1); font-weight: 700; }
  :is(.rows, .signals) .moved.down { border-color: var(--p3); }
  :is(.rows, .signals) .moved.down .g { color: var(--p3); }
  /* In the table the mark is the cell's own size, because there it is the rule being read. The
   * condition after it is the qualifier and sits back, and a value the run set is read. */
  .signals .moved { font-size: inherit; }
  .signals .how { color: var(--muted); }
  .signals .how code { color: var(--text); }
  /* A path has no space to break at, and three of them joined are wider than a phone. */
  .found code { overflow-wrap: anywhere; }
  /* The count is the way into the rows behind it. A fix list that says "5 findings" and cannot
   * show which five asks a reader to take it on trust, and the five are already on the page. */
  .rows .act-clears {
    font: inherit; padding: 0; border: 0; background: none; color: var(--accent-text); cursor: pointer;
    text-decoration: underline; text-underline-offset: 2px;
  }

  /* A decision is a row that opens. Closed, it is the reason and one line of facts, with the bands
   * of what it covers at the right edge; the line never wraps, because a list of decisions is read
   * down the reasons and a second line on some rows breaks that. Opened, it lists the entry's
   * fields and the findings it covers. A native disclosure, so it opens without scripts and prints
   * open with every other fold. */
  .rows > .dec { border-bottom: 1px solid var(--line); }
  .rows > .dec > summary {
    display: flex; align-items: baseline; gap: 16px; padding: 13px 8px;
    cursor: pointer; list-style: none;
  }
  .rows > .dec > summary::-webkit-details-marker { display: none; }
  .rows > .dec > summary:hover, .rows > .dec[open] > summary { background: var(--surface); }
  .rows > .dec > summary:focus-visible { outline: 2px solid var(--accent); outline-offset: -2px; }
  .rows > .dec > summary .what { flex: 1 1 auto; }
  .rows > .dec > summary .rule { display: flex; align-items: baseline; gap: 7px; }
  .rows > .dec > summary .sevs { flex: none; }
  .rows .facts { white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }
  .rows .facts code { font-size: 12px; }
  .dec-open { padding: 4px 8px 12px; background: var(--surface); }
  .entry {
    display: grid; grid-template-columns: max-content minmax(0, 1fr); gap: 5px 18px;
    margin: 4px 0 12px; font-size: 13px;
  }
  .entry dt {
    font: 10px "JetBrains Mono", ui-monospace, monospace; letter-spacing: .08em;
    text-transform: uppercase; color: var(--faint); padding-top: 3px;
  }
  .entry dd { margin: 0; color: var(--text); overflow-wrap: anywhere; }
  .covered { list-style: none; margin: 0; padding: 0; border-top: 1px solid var(--line); }
  .covered li {
    display: flex; flex-wrap: wrap; align-items: baseline; gap: 0 8px;
    padding: 7px 0; border-bottom: 1px solid var(--line); font-size: 13px; color: var(--muted);
  }
  .covered li:last-child { border-bottom: 0; }
  .covered .id { color: var(--text); font-weight: 500; overflow-wrap: anywhere; }
  .covered .id a { text-decoration: none; }
  .covered .id a:hover { text-decoration: underline; }
  .covered code { font-size: 12px; overflow-wrap: anywhere; }

  /* The count line over a list and the page size beside it, then paging inside the panel's foot.
   * A report of a thousand findings drawn at once is a page nobody reaches the bottom of, and the
   * downloads and the sections below it went with the bottom. */
  .listbar { display: flex; align-items: center; justify-content: space-between; padding: 12px 2px 8px; }
  .lcount { font: 12px "JetBrains Mono", ui-monospace, monospace; color: var(--muted); }
  .sizes { display: flex; align-items: center; gap: 6px; font-size: 12px; color: var(--faint); }
  .size {
    padding: 4px 11px; border: 1px solid var(--line-strong); border-radius: 2px; background: none;
    color: var(--muted); font: 11px "JetBrains Mono", ui-monospace, monospace; cursor: pointer;
  }
  .size:hover { border-color: var(--accent); color: var(--text); }
  .size.on { border-color: transparent; background: var(--accent-quiet); color: var(--accent-text); font-weight: 600; }
  .next {
    display: block; width: 100%; padding: 12px 8px 4px; border: 0; background: none;
    color: var(--accent-text); font: inherit; font-size: 13px; font-weight: 500; text-align: left; cursor: pointer;
  }
  .next:hover { background: var(--surface); }
  .rest { margin: 0; padding: 0 8px 10px; font: 12px "JetBrains Mono", ui-monospace, monospace; color: var(--muted); }
  .nomatch { margin: 10px 0 0; padding: 30px 8px; color: var(--muted); border-bottom: 1px solid var(--line); }
  .nomatch b { display: block; font-weight: 500; color: var(--text); }
  .nomatch span { display: block; margin-top: 3px; font-size: 13px; }

  /* Two views of one set, and the toggle between them. The plane leads with the work and keeps the
   * list beside it, because a reader opening a report is deciding what to do rather than scanning
   * output. Hidden until scripts run: without them both sections render, each under its own
   * heading, which is a complete document rather than a dead control over half of one. The same
   * row picks one subsection at a time where a section holds several. */
  .views { display: flex; gap: .35rem; margin: 0 0 .9rem; }
  .views.panes { margin-top: .2rem; }
  .view {
    font: inherit; font-size: .86rem; padding: .35rem .8rem; cursor: pointer;
    border: 1px solid var(--line-strong); border-radius: 4px;
    background: var(--surface); color: var(--muted);
  }
  .view:hover { color: var(--text); border-color: var(--accent); }
  .view.on { background: var(--accent); border-color: var(--accent); color: var(--on-accent); font-weight: 600; }

  /* Sections as tabs, once the script has sorted the page into them. The verdict and the tab row
   * stay pinned while a long list scrolls under them, so the answer and the way to the rest of the
   * report are never more than a glance away. Without scripts the page is one document read top to
   * bottom, and a pinned header over it would cover every heading an anchor jumps to. */
  body.tabbed .pin {
    position: sticky; top: 0; z-index: 20; background: var(--bg);
    padding-top: .6rem; margin: -.6rem 0 1.5rem;
  }
  body.tabbed .pin .tabs { margin-bottom: 0; }
  body.tabbed [id] { scroll-margin-top: calc(var(--pin, 0px) + .75rem); }
  body.tabbed details.fold:not(.sub) > summary,
  body.tabbed .paned > details.fold.sub > summary { display: none; }
  .off { display: none !important; }

  .errors { border-left: 2px solid var(--p1); padding: .1rem 0 .1rem .9rem; margin: 0 0 1.5rem; list-style: none; }
  .errors li { margin: .25rem 0; }
  .errors .unreached { list-style: none; padding-left: 1rem; margin: .2rem 0 .35rem; }

  /* A caveat is a row in the findings' panel: the kind in the chip gutter, what it names, and the
   * reason under it. Each component opens with its own line, carrying what the Components table
   * says about it, so a verdict and what the run did not cover are read together. The key carries
   * the console heading's note in its words, and its color: the fail color while caveats fail the
   * run, the accent where --allow-scan-errors accepted them. */
  .cv-key { display: block; margin-top: .2rem; }
  .cv-key.fails { color: var(--p1); }
  .cv-key.accepted { color: var(--accent-text); }
  .rows > .cv {
    display: grid; grid-template-columns: 150px minmax(0, 1fr); gap: 16px; align-items: baseline;
    padding: 11px 8px; border-bottom: 1px solid var(--line);
  }
  .rows > .cv:last-child { border-bottom: 0; }
  .rows > .cv-head {
    display: flex; flex-wrap: wrap; align-items: baseline; gap: .25rem .8rem;
    padding: 9px 8px; background: var(--surface); border-bottom: 1px solid var(--line);
  }
  .rows > .cv + .cv-head { border-top: 1px solid var(--line-strong); }
  .cv-head .cv-comp { font-weight: 600; }
  .cv-head .cls { font-size: .84rem; }
  .cv-head .cv-verdict { font-family: "JetBrains Mono", ui-monospace, monospace; font-size: .76rem; letter-spacing: .1em; }
  .rows .cvchip {
    padding: 2px 7px; border-radius: 2px; border: 1px solid var(--line-strong); white-space: nowrap;
    font: 400 11px "JetBrains Mono", ui-monospace, monospace; color: var(--text);
  }
  .rows .cvchip.fails { border-color: var(--p1); color: var(--p1); font-weight: 600; }
  .rows .cvchip.accepted { border-color: var(--accent); color: var(--accent-text); font-weight: 600; }

  .note { color: var(--muted); font-size: .86rem; margin: .35rem 0 1rem; max-width: 46rem; }
  .empty, .just { color: var(--faint); font-style: italic; }

  code.cmd {
    background: var(--surface); border: 1px solid var(--line); border-radius: 4px;
    padding: .08rem .35rem; white-space: nowrap;
  }
  pre.cmd {
    background: var(--surface); border: 1px solid var(--line); border-radius: var(--radius);
    padding: .6rem .8rem; overflow-x: auto; font-size: .84rem; margin: .4rem 0 1rem;
    font-family: "JetBrains Mono", ui-monospace, monospace;
  }

  /* Search and menus in one strip, the dashboard's, so a reader who has learned it there does not
   * learn it again here. Priority and fix lead because they decide what to do first; the rest fold
   * behind Narrow, which carries how many of them are narrowing while they are out of sight. */
  .bar { display: flex; flex-wrap: wrap; gap: 6px; align-items: center; margin: 0 0 28px; }
  .bar:has(+ .tokens:not(:empty)) { margin-bottom: 12px; }
  .bar input[type=search] {
    flex: 1 1 auto; min-width: 0; min-height: var(--control-height); box-sizing: border-box; padding: 0 11px;
    font: 13px "JetBrains Mono", ui-monospace, monospace; color: var(--text); background: var(--surface);
    border: 1px solid var(--line-strong); border-radius: var(--radius);
  }
  .bar input[type=search]::placeholder { color: var(--faint); }
  .bar input[type=search]:focus-visible { outline: 2px solid var(--accent); outline-offset: 1px; }

  /* A filter menu, a chip that opens a list of ticks rather than a one-of control: choosing P1 and
   * P2 asks for both, because that is what filtering over a set of values means. The chip carries
   * how many are ticked. A closed menu that is narrowing the list has to say so, or the list reads
   * as unfiltered. */
  .menu-anchor { position: relative; display: inline-flex; min-height: var(--control-height); }
  .menu-anchor.folded:not(.shown) { display: none; }
  .chip-menu, .narrow {
    display: inline-flex; align-items: center; min-height: var(--control-height); box-sizing: border-box;
    padding: 0 10px; border: 1px solid var(--line-strong); border-radius: 3px; background: none;
    color: var(--muted); font: inherit; font-size: 12.5px; cursor: pointer;
  }
  .chip-menu:hover { border-color: var(--accent); color: var(--text); }
  .chip-menu.on { color: var(--text); border-color: var(--accent); }
  .chip-menu:focus-visible, .narrow:focus-visible { outline: 2px solid var(--accent); outline-offset: 1px; }
  .chip-menu .c, .menu-row .c {
    font: 10.5px "JetBrains Mono", ui-monospace, monospace; color: var(--faint); margin-left: 5px;
  }
  .chip-menu .c::before { content: "· "; }
  .caret { color: var(--faint); margin-left: 4px; }
  .narrow { border-radius: var(--radius); background: var(--surface); color: var(--text); font-size: 12px; }
  .narrow.open { background: var(--accent); border-color: var(--accent); color: var(--on-accent); font-weight: 600; }

  .menu {
    position: absolute; top: calc(100% + 6px); left: 0; z-index: 40; min-width: 244px; padding: 6px;
    box-sizing: border-box; border: 1px solid var(--line-strong); border-radius: 4px;
    background: var(--surface); box-shadow: 0 8px 24px rgb(0 0 0 / 28%);
    display: flex; flex-direction: column; max-height: min(58vh, 460px);
  }
  /* Anchored to whichever edge keeps it on the page. The last chip in the strip sits near the
   * right margin, and a menu that opens off the edge is a menu whose counts nobody can read. */
  .menu.right { left: auto; right: 0; }
  .menu-head {
    padding: 4px 6px 6px; font-size: 10.5px; letter-spacing: .07em;
    text-transform: uppercase; color: var(--faint);
  }
  .menu-options { overflow-y: auto; min-height: 0; }
  .menu-row {
    display: flex; justify-content: space-between; gap: 16px;
    padding: 4px 6px; font-size: 13px; color: var(--text); cursor: pointer;
  }
  .menu-row:hover { background: var(--surface-sunken); }
  .menu-row > span:first-child { display: flex; align-items: baseline; white-space: nowrap; }
  .menu-row input { margin: 0 8px 0 0; }
  /* A value nothing here carries stays in the list and says zero. Which narrowings exist is part
   * of what the strip teaches, and removing the option answers a different question from the one
   * the reader asked. It is disabled rather than hidden, so nobody spends a click on it. */
  .menu-row:has(input:disabled) { color: var(--faint); cursor: default; }

  /* What is on, each beside what turns it off. A reader has to be able to see the state of the
   * list without opening a menu, and a filtered list nobody can tell is filtered is one somebody
   * reads as the whole set. */
  .tokens { display: flex; flex-wrap: wrap; gap: 6px; margin: 0 0 28px; }
  .tokens:empty { display: none; }
  .token {
    padding: 3px 8px; border-radius: 3px; border: 1px solid var(--accent); background: var(--surface-sunken);
    color: var(--text); font: inherit; font-size: 12.5px; cursor: pointer;
  }
  .token .x { color: var(--faint); margin-left: 6px; }
  .token:hover .x { color: var(--text); }
  .clear {
    display: inline-flex; align-items: center; gap: 5px; padding: 3px 9px; border-radius: var(--radius);
    border: 1px solid var(--line-strong); background: var(--surface); color: var(--text);
    font: inherit; font-size: 12.5px; cursor: pointer;
  }
  .clear:hover { border-color: var(--accent); background: var(--surface-sunken); }
  .clear .x { color: var(--faint); }

  /* The component the reader narrowed to, between the menus and the count. Above the list rather
   * than in it, because it describes the whole of what is below and nothing in the list says it. */
  .focus {
    display: flex; flex-wrap: wrap; align-items: baseline; gap: .4rem .7rem;
    padding: .5rem .75rem; margin: 0 0 .45rem;
    border: 1px solid var(--line); border-left: 3px solid var(--accent);
    border-radius: var(--radius); background: var(--surface);
  }
  .focus-name { font-weight: 600; }
  .focus-verdict { font-family: "JetBrains Mono", ui-monospace, monospace; font-size: .76rem; letter-spacing: .1em; }
  .focus-facts { color: var(--muted); font-size: .84rem; margin-left: auto; }

  .dl { display: flex; gap: .4rem; flex-wrap: wrap; align-items: center; margin: 0 0 1rem; }
  .dl a {
    display: inline-block; padding: .3rem .7rem; text-decoration: none; font-size: .84rem;
    border: 1px solid var(--line); border-radius: 4px; color: var(--muted);
  }
  .dl a:hover { color: var(--text); border-color: var(--line-strong); }

  .bar-track {
    display: inline-block; width: 8rem; height: .5rem; background: var(--line);
    border-radius: 3px; overflow: hidden; vertical-align: middle; margin-right: .45rem;
  }
  .bar-fill { display: block; height: 100%; background: var(--p3-fill); }

  footer {
    color: var(--faint); font-size: .82rem; margin-top: 2.5rem;
    border-top: 1px solid var(--line); padding-top: .8rem;
  }

  :focus-visible { outline: 2px solid var(--accent); outline-offset: 2px; }

  /* Phone widths. No text under 12px, anything pressed with a finger at least 24px tall (WCAG 2.2,
   * 2.5.8), and every row's text wrapping inside the row. Nothing here applies on a wider screen,
   * so the desktop layout and every color stay as they are. */
  @media (max-width: 40rem) {
    .rows .lbl, .rows .pri, .rows .sevchip, .rows .hint, .rows .moved,
    thead th, .sev, .moved, .size, .chip-menu .c, .menu-row .c, .menu-head { font-size: 12px; }
    code { font-size: max(.86em, 12px); }
    .rows summary.rule, .rows .act-clears { min-height: 24px; }
    .rows .act-clears { display: inline-flex; align-items: center; }
    /* The chips start the first line of a finding, a thing to do and a caveat, and the text runs
     * on beside them and then under them, so every line after the first has the row's full width.
     * A float rather than the grid, whose gutter is as tall as the row. Its height is held under
     * one line of the title, so a second line starts at the row's edge whatever the chips' font
     * measures; the chips center in it. A cut row keeps the display: none it already has. */
    .rows > :is(.f, .act, .cv):not(.cut) { display: flow-root; }
    .rows > :is(.f, .act, .cv) > .chips {
      float: left; height: 21px; margin-right: 10px; align-items: center;
    }
    /* The summary of a row that opens wraps like any other title. A summary held to one line
     * leaves the message a few characters beside the chips, and pushes a long rule id and the mark
     * saying the row opens past the panel's edge, which cuts them off. The id breaks inside itself
     * where it has no space to break at (the overflow-wrap on .what), and a no-break space keeps
     * the mark on the same line as the message's last word. */
    .rows summary.rule { display: block; white-space: normal; }
    .rows summary.rule .said::after { content: "\a0"; }
    .rows summary.rule .hint { margin-left: 4px; }
    /* The id's link takes padding to reach 24px, where an inline-block would make it one box that
     * cannot break across lines. Padding on an inline box widens what a finger can press and
     * leaves the line where it is. */
    .rows .rule .id a { padding: 3px 0; }
    /* Three columns under unbroken headings are wider than a phone, and what a signal did is the
     * column pushed off it. The heading and the mark wrap instead. */
    .signals th, .signals .moved { white-space: normal; }
    .signals .moved { align-items: baseline; }
    :is(.signals, .found) th, :is(.signals, .found) td { padding-left: .4rem; padding-right: .4rem; }
    .rows .cvchip { font-size: 12px; }
    /* A decision's facts wrap on a phone, where one line holds too little of them to be worth
     * keeping to it, and its bands go under them. */
    .rows > .dec > summary { flex-wrap: wrap; }
    .rows .facts { white-space: normal; }
    .rows .facts code, .covered code { font-size: 12px; }
    /* The components table closes up its cells and headings, meets the page's margin at both
     * edges, wraps a hyphenated name and puts an assumed mark under its value, so its five columns
     * fit a 390px screen. Anything wider scrolls inside .scroll. */
    table.components th, table.components td { padding-left: .25rem; padding-right: .25rem; }
    table.components tr > :first-child { padding-left: 0; }
    table.components tr > :last-child { padding-right: 0; }
    table.components thead th { letter-spacing: .02em; }
    table.components th[scope="row"] { white-space: normal; }
    table.components .cls .tag { display: block; margin-left: 0; }
  }

  @media print {
    body.tabbed .pin { position: static; }
    .off { display: revert !important; }
    body.tabbed details.fold:not(.sub) > summary,
    body.tabbed .paned > details.fold.sub > summary { display: revert; }
    .tools, .views, .listbar, .next, .rest, .dl { display: none !important; }
    .rows > .cut { display: grid; }
    .rows > .dec.cut { display: block; }
    body { max-width: none; background: #fff; color: #000; }
    tr { break-inside: avoid; }
    /* Paper does not scroll, so a scroll box would cut the table at its edge. */
    .scroll { overflow: visible; }
    a::after { content: " (" attr(href) ")"; font-size: .8em; color: #444; }
  }
</style>
</head>
<body>
<div class="pin">
<header class="strip">
  <span class="mark">Draugr</span>
  <h1><span class="verdict {{if .Pass}}pass{{else}}fail{{end}}">{{.Verdict}}</span></h1>
  {{if .Release}}<p class="rel">{{.Release}}</p>{{end}}
  {{if .Duration}}<p class="took">{{.Duration}}{{if .CacheHits}} · {{.CacheHits}} from cache{{end}}</p>{{end}}
  <span class="spacer"></span>
  {{if .Prioritized}}<span class="bands">
    <span class="band {{if .P1}}b1{{else}}zero{{end}}">{{.P1}} P1</span>
    <span class="band {{if .P2}}b2{{else}}zero{{end}}">{{.P2}} P2</span>
    <span class="band {{if .P3}}b3{{else}}zero{{end}}">{{.P3}} P3</span>
    <span class="band {{if .P4}}b4{{else}}zero{{end}}">{{.P4}} P4</span>
  </span>{{end}}
</header>

<nav class="tabs" aria-label="Sections of this report">
  <a class="tab" href="#findings-h">Findings</a>
  {{if .Change}}<a class="tab{{if .Change.Fail}} err{{end}}" href="#change">Change</a>{{end}}
  {{if .Signals}}<a class="tab" href="#signals">Signals</a>{{end}}
  {{if .Controls}}<a class="tab" href="#controls">Controls</a>{{end}}
  {{if .Found}}<a class="tab" href="#found">Found</a>{{end}}
  {{if .Components}}<a class="tab" href="#components">Components</a>{{end}}
  {{if .Caveats.Groups}}<a class="tab{{if .Caveats.Fail}} err{{end}}" href="#caveats">Caveats</a>{{end}}
  {{if .Errors}}<a class="tab err" href="#errors">Errors</a>{{end}}
  {{if or .Suppressed .Decisions .Unmatched .Excluded .Findings}}<a class="tab" href="#suppressed">Accepted</a>{{end}}
  {{if or .Gate .SBOMCount .Slowest .Scanned .OwnOutput .Provenance .Exploitability}}<a class="tab" href="#timing">Evidence</a>{{end}}
  <a class="tab" href="#about">About</a>
  <span class="spacer"></span>
  <span class="themes" id="themes" hidden role="group" aria-label="Color theme">
    <button type="button" class="tab rung" data-theme="system" title="Follow this machine" aria-label="Follow this machine">
      <svg viewBox="0 0 16 16" width="14" height="14" aria-hidden="true" focusable="false">
        <circle cx="8" cy="8" r="5.8" fill="none" stroke="currentColor" stroke-width="1.3"/>
        <path fill="currentColor" d="M8 2.2a5.8 5.8 0 0 0 0 11.6z"/>
      </svg>
    </button>
    <button type="button" class="tab rung" data-theme="light" title="Light, and the one to print" aria-label="Light, and the one to print">
      <svg viewBox="0 0 16 16" width="14" height="14" aria-hidden="true" focusable="false">
        <circle cx="8" cy="8" r="3.1" fill="currentColor"/>
        <path fill="none" stroke="currentColor" stroke-width="1.3" stroke-linecap="round"
              d="M8 1.3v1.6M8 13.1v1.6M1.3 8h1.6M13.1 8h1.6M3.3 3.3l1.1 1.1M11.6 11.6l1.1 1.1M12.7 3.3l-1.1 1.1M4.4 11.6l-1.1 1.1"/>
      </svg>
    </button>
    <button type="button" class="tab rung" data-theme="dark" title="Dark" aria-label="Dark">
      <svg viewBox="0 0 16 16" width="14" height="14" aria-hidden="true" focusable="false">
        <path fill="currentColor" d="M13.4 10.1A5.9 5.9 0 0 1 5.9 2.6a5.9 5.9 0 1 0 7.5 7.5z"/>
      </svg>
    </button>
  </span>
</nav>
</div>

{{if .Prioritized}}
{{if .Unclassified}}
<p class="note"><strong>{{.UnclassifiedRead}}</strong> <code>draugr classify</code>
asks how exposed and critical each one is. <strong>P1</strong> is act now, <strong>P4</strong> is track it.</p>
{{else}}
<p class="note">Priority combines how severe a finding is with how exposed and how business-critical
the component is, so the same issue ranks differently on a public API than on an internal tool.
<strong>P1</strong> is act now, <strong>P4</strong> is track it.</p>
{{end}}
{{end}}

{{with .Change}}
<details class="fold" open><summary id="change"><span class="sec">Change</span></summary>
<p class="note">Fails on a finding new since <code>{{.Base}}</code> at {{.Threshold}} or above.</p>
<div class="change-verdict">
  <span><span class="{{if .Fail}}err{{else}}ok{{end}}">{{if .Fail}}FAIL{{else}}PASS{{end}}</span>&ensp;{{.Said}}</span>
</div>
{{if .Caveats}}<p class="note"><span class="err">FAIL</span> The run also fails on {{if eq .CaveatCount 1}}a caveat, which counts{{else}}{{.CaveatCount}} caveats, which count{{end}} whether or not <code>{{.Base}}</code> had {{if eq .CaveatCount 1}}it{{else}}them{{end}}. <a href="#caveats">Caveats</a> lists {{if eq .CaveatCount 1}}it{{else}}them{{end}}.</p>{{end}}
{{if .States}}<h3 class="sub-h">Since <code>{{.Base}}</code> <button type="button" class="defmark" aria-haspopup="dialog" data-open="state-defs" title="What each state means">?</button></h3>
<dialog id="state-defs" class="defs">
<table class="provenance">
<thead><tr><th scope="col">State</th><th scope="col">A finding is here when it is</th></tr></thead>
{{range .States}}<tr><td><span class="mk">{{.Key}}</span></td><td>{{.When}}</td></tr>{{end}}
</table>
<p class="note"><a href="{{.Guide}}" target="_blank" rel="noopener noreferrer">Every state in full</a></p>
<form method="dialog"><button type="submit" class="tab">Close</button></form>
</dialog>
<table class="provenance change states">
{{range .States}}<tr><td class="mk sym">{{.Mark}}</td><td><span class="mk">{{.Key}}</span></td><td class="num">{{if .Listed}}<a class="chg-go" href="#findings-h" data-state="{{.Key}}" data-title="{{.Key}} since {{$.Change.Base}}">{{.N}}</a>{{else}}<a href="#suppressed">{{.N}}</a>{{end}}</td><td>{{template "statechips" .Bands}}</td></tr>{{end}}
</table>{{end}}
{{if .Actions}}<h3 class="sub-h">What to do about this change</h3>
<div class="rows change-acts">
{{range .Actions}}<div class="act">
  <span class="chips"><span class="pri {{.Priority}}">{{.Priority}}</span></span>
  <div class="what">
    <div class="rule"><span class="name">{{.Title}}</span>{{if .Policy}} <span class="faint">{{.Policy}}</span>{{end}}</div>
    <div class="sub">{{if .Component}}<span class="lbl">component</span> {{.Component}}<span class="faint"> · </span>{{end}}{{if .New}}<a class="chg-go" href="#findings-h" data-state="new" data-a="{{.Key}}" data-title="{{.Title}}">{{.New}} new at {{.NewPriority}}</a>{{end}}{{if and .New .Unaccepted}}<span class="faint"> · </span>{{end}}{{if .Unaccepted}}<a class="chg-go" href="#findings-h" data-state="unaccepted" data-a="{{.Key}}" data-title="{{.Title}}">{{.Unaccepted}} unaccepted</a>{{end}}{{if .Where}}<span class="faint"> · </span>{{.Where}}{{end}}</div>
  </div>
</div>{{end}}
</div>
<p class="note">{{if .ActionsMore}}{{plural .ActionsMore "more action"}}. {{end}}Every action this change touches, in What to do:{{if .OnNew}} <a class="chg-go" href="#findings-h" data-state="new" data-view="work" data-title="new since {{.Base}}">{{plural .OnNew "action"}} on new findings</a>{{end}}{{if and .OnNew .OnUnaccepted}}<span class="faint"> · </span>{{end}}{{if .OnUnaccepted}} <a class="chg-go" href="#findings-h" data-state="unaccepted" data-view="work" data-title="unaccepted since {{.Base}}">{{plural .OnUnaccepted "action"}} on unaccepted ones</a>{{end}}</p>{{end}}
{{with .InMoreFiles}}{{if .N}}<h3 class="sub-h">{{$.MoreFilesTitle}}</h3>
<p class="note"><code>{{$.Change.Base}}</code> already has each of these flaws in another file, so the gate on new findings does not count them.</p>
<table class="provenance more-files">
<thead><tr><th scope="col">Package</th>{{if .Component}}<th scope="col">Component</th>{{end}}<th scope="col">Added in</th><th scope="col">Already in</th><th scope="col" colspan="2">Findings</th></tr></thead>
{{$many := .Component}}{{range .Rows}}<tr><td>{{.Name}}</td>{{if $many}}<td>{{.Component}}</td>{{end}}<td>{{.Added}}</td><td>{{.Base}}</td><td><a class="chg-go" href="#findings-h" data-state="more" data-more="{{.Key}}" data-title="{{.Name}} in more files since {{$.Change.Base}}">{{.N}}</a></td><td>{{template "statechips" .Bands}}</td></tr>{{end}}
</table>
{{if .More}}<p class="note">{{plural .More "more row"}}. <a class="chg-go" href="#findings-h" data-state="more" data-title="in more files since {{$.Change.Base}}">All {{.N}} findings in more files</a></p>{{end}}{{end}}{{end}}
{{if .Controls}}<h3 class="sub-h">Where</h3>
<table class="provenance change">
<thead><tr><th scope="col">Control</th><th scope="col">Gate</th>{{range .Cols}}<th scope="col">{{index $.StateMarks .}} {{.}}</th>{{end}}</tr></thead>
{{range .Controls}}{{$name := .Name}}<tr><td>{{.Name}}</td><td>{{if .Fail}}<span class="err">FAIL</span>{{else}}<span class="passed">pass</span>{{end}}</td>{{range $i, $cell := .Cells}}<td>{{if $cell}}<a class="chg-go cell" href="#findings-h" data-state="{{index $.Change.Cols $i}}" data-c="{{$name}}" data-title="{{index $.Change.Cols $i}} in {{$name}}">{{template "statechips" $cell}}</a>{{end}}</td>{{end}}</tr>{{end}}
</table>{{end}}
{{if .Components}}<table class="provenance change">
<thead><tr><th scope="col">Component</th><th scope="col">Gate</th>{{range .Cols}}<th scope="col">{{index $.StateMarks .}} {{.}}</th>{{end}}</tr></thead>
{{range .Components}}{{$name := .Name}}<tr><td>{{.Name}}</td><td>{{if .Fail}}<span class="err">FAIL</span>{{else}}<span class="passed">pass</span>{{end}}</td>{{range $i, $cell := .Cells}}<td>{{if $cell}}<a class="chg-go cell" href="#findings-h" data-state="{{index $.Change.Cols $i}}" data-m="{{$name}}" data-title="{{index $.Change.Cols $i}} in {{$name}}">{{template "statechips" $cell}}</a>{{end}}</td>{{end}}</tr>{{end}}
</table>{{end}}
</details>
{{end}}
{{if .Signals}}
<details class="fold" open><summary id="signals"><span class="sec">Signals</span></summary>
<p class="note">What argued with this run's ranking, and how many findings each one moved.</p>
<table class="provenance signals">
<thead><tr><th scope="col">Signal</th><th scope="col">How it moves a finding</th><th scope="col">This run</th></tr></thead>
{{range .Signals}}<tr><td><code>{{.Name}}</code></td><td class="how"><span class="moved {{.Moves.Dir}}"><span class="g">{{.Moves.Glyph}}</span>{{.Moves.Change}}</span> {{.Moves.Condition}}{{with .Moves.Value}} <code>{{.}}</code>{{end}}{{.Moves.Rest}}</td><td>{{.DidHTML}}</td></tr>{{end}}
</table>
{{range .SignalNotes}}<p class="note">{{.}}</p>{{end}}
</details>
{{end}}
{{if .Controls}}
<details class="fold" open><summary id="controls"><span class="sec">Controls</span></summary>
{{if .Change}}<p class="note">Verdicts and counts of the whole run. What the change added is under <a href="#change">Change</a>.</p>{{end}}
<ul class="controls">
{{range .Controls}}<li class="ctl{{if .Errored}} bad{{end}}">
  <span class="ctl-name">{{.Control}}</span>
  <span class="ctl-verdict">{{if .Errored}}<span class="err">ERROR</span>{{else if .Fail}}<span class="err">FAIL</span>{{else}}<span class="passed">pass</span>{{end}}</span>
  {{if .NoReport}}<span class="ctl-none">nothing to report, this control did not run</span>
  {{else if .Prioritized}}<span class="sevs">
    <span class="sev s-p1{{if not .P1}} zero{{end}}">{{.P1}} P1</span>
    <span class="sev s-p2{{if not .P2}} zero{{end}}">{{.P2}} P2</span>
    <span class="sev s-p3{{if not .P3}} zero{{end}}">{{.P3}} P3</span>
    <span class="sev s-p4{{if not .P4}} zero{{end}}">{{.P4}} P4</span>
  </span>
  {{else}}<span class="sevs">
    <span class="sev s-critical{{if not .Critical}} zero{{end}}">{{.Critical}} critical</span>
    <span class="sev s-high{{if not .High}} zero{{end}}">{{.High}} high</span>
    <span class="sev s-medium{{if not .Medium}} zero{{end}}">{{.Medium}} medium</span>
    <span class="sev s-low{{if not .Low}} zero{{end}}">{{.Low}} low</span>
  </span>{{end}}
  {{if .Unread}}<span class="ctl-none">{{.Unread}}</span>{{end}}
</li>{{end}}
</ul>
</details>
{{end}}
{{if .Found}}
<details class="fold" open><summary id="found"><span class="sec">Found</span></summary>
<p class="note">What the run read from the tree, and what each kind of file turned on.</p>
<table class="provenance found">
<thead><tr><th scope="col">Kind</th><th scope="col">Files</th><th scope="col">This run</th></tr></thead>
{{range .Found}}<tr><td>{{.Kind}}</td><td><code>{{.Files}}</code></td><td>{{.Did}}</td></tr>{{end}}
</table>
</details>
{{end}}
{{if .Components}}
<details class="fold" open><summary id="components"><span class="sec">Components</span></summary>
{{if .Change}}<p class="note">The verdict for each part of the application on all of its findings, under the
gate on the whole run. What the change added is under <a href="#change">Change</a>.</p>
{{else}}<p class="note">The verdict for each part of the application on its own findings, under the same gate
as the run.</p>{{end}}
<div class="scroll">
<table class="components">
<thead><tr>
  <th scope="col">Component</th>
  <th scope="col">Exposure</th>
  <th scope="col">Criticality</th>
  <th scope="col">Verdict</th>
  <th scope="col">{{if .Prioritized}}Priority{{else}}Findings{{end}}</th>
</tr></thead>
<tbody>
{{range .Components}}<tr{{if .Skipped}} class="skipped"{{end}}>
  <th scope="row">{{.Name}}</th>
  <td class="cls">{{if not .Skipped}}{{template "class" .Exposure}}{{end}}</td>
  <td class="cls">{{if not .Skipped}}{{template "class" .Criticality}}{{end}}</td>
  <td class="outcome">{{if .Skipped}}<span class="none">not scanned</span>{{else if .Errored}}<span class="err">ERROR</span>{{else if .Fail}}<span class="err">FAIL</span>{{else}}<span class="passed">PASS</span>{{end}}</td>
  <td>
    {{if .Skipped}}
    {{else if and .Prioritized .Findings}}<span class="sevs">
      <span class="sev s-p1{{if not .P1}} zero{{end}}">{{.P1}} P1</span>
      <span class="sev s-p2{{if not .P2}} zero{{end}}">{{.P2}} P2</span>
      <span class="sev s-p3{{if not .P3}} zero{{end}}">{{.P3}} P3</span>
      <span class="sev s-p4{{if not .P4}} zero{{end}}">{{.P4}} P4</span>
    </span>
    {{else if .Findings}}{{plural .Findings "finding"}}
    {{else if not .Errored}}<span class="none">no findings</span>{{end}}
    {{if .Unscanned}}<span class="gap">{{.Unscanned}}</span>{{end}}
  </td>
</tr>{{end}}
</tbody>
</table>
</div>
{{if .Unattributed}}<p class="note">{{plural .Unattributed "finding"}} not tied to a component
(project-wide controls).</p>{{end}}
</details>
{{end}}

{{with .Caveats}}{{if .Groups}}
<details class="fold" open><summary id="caveats"><span class="sec">Caveats</span></summary>
<p class="note">Shortfalls in what the run covered, by component.
{{- if .Accepted}}<span class="cv-key accepted">{{.Failing}} accepted by <code>--allow-scan-errors</code> · <code>{{.Setting}}</code></span>
{{- else if .Fail}}<span class="cv-key fails">{{.Failing}} {{if eq .Failing 1}}fails{{else}}fail{{end}} the run · <code>{{.Setting}}</code></span>
{{- else}}<span class="cv-key">do not fail the run · <code>config.gate.failOnCaveats</code> lists the kinds that do</span>{{end}}</p>
<div class="rows">
{{range .Groups}}{{with .Component}}<div class="cv-head"><span class="cv-comp">{{if .Name}}{{.Name}}{{else}}<span class="none">no component</span>{{end}}</span>
  {{- /* The pair the Components table and the focus strip show, from the same template. A component
       the scope skipped, or one with no row in that table, was not ranked and shows none. */ -}}
  {{- if .Exposure.Value}}<span class="cls">{{template "class" .Exposure}} · {{template "class" .Criticality}}</span>{{end}}
  {{- if .Verdict}}<span class="cv-verdict">{{if .Skipped}}<span class="none">not scanned</span>{{else if .Errored}}<span class="err">ERROR</span>{{else if .Fail}}<span class="err">FAIL</span>{{else}}<span class="passed">PASS</span>{{end}}</span>{{end}}</div>{{end}}
{{range .Rows}}<div class="cv">
  <span class="chips"><span class="cvchip{{with .Mark}} {{.}}{{end}}">{{if .Mark}}✗ {{end}}{{.Kind}}</span></span>
  <div class="what"><div class="rule"><span class="name">{{.What}}</span></div><div class="sub">{{.Why}}</div></div>
</div>
{{end}}{{end}}</div>
</details>
{{end}}{{end}}

{{if or .Errors .Registries .Unreached}}
<h3 id="errors" class="err">Errors</h3>
<p class="note">{{with .NotReached}}{{.}}. {{end}}A control in this list stopped before it finished,
and none of its findings are in this report. Scanning again with <code class="cmd">--log-level trace</code>
prints each scanner's full output.</p>
<pre class="cmd">draugr scan &lt;saga.yaml&gt; --log-level trace</pre>
<ul class="errors">
{{range .Registries}}<li><strong>{{.Host}}</strong> · {{.Said}}
<ul class="unreached">{{range .Images}}<li><code title="{{.Full}}">{{.Name}}</code> · {{.Components}}</li>{{end}}</ul>
{{with .Login}}<code class="cmd">{{.}}</code> then scan again{{end}}{{with .Local}}{{.}}{{end}}{{if .NoDaemon}}<br>{{.NoDaemon}}<br>{{.Socket}} <code class="cmd">{{.Mount}}</code>{{end}}</li>
{{end}}{{range .Unreached}}<li><strong>{{.Kind}}</strong> <code title="{{.Full}}">{{.Name}}</code> · {{.Components}} · {{.Why}}</li>
{{end}}{{range .Errors}}<li><strong>{{.Control}}</strong> · {{.Message}}</li>{{end}}
</ul>
{{end}}

<details class="fold" open><summary id="findings-h"><span class="sec">Findings{{if .MinPriority}} · {{.MinPriority}} and above{{end}}</span></summary>

{{if .Actions}}
<div class="views" id="views" hidden>
  <button type="button" class="view on" data-view="work">What to do</button>
  <button type="button" class="view" data-view="all">All findings</button>
</div>
{{end}}

{{if .Findings}}
<div class="tools" id="tools" hidden>
  <div class="bar">
    <input type="search" id="q" placeholder="Find a rule, a package, a file or a message" aria-label="Find a finding">
    {{template "menu" dict "K" "p" "Label" "Priority" "Options" .Priorities "Token" "priority"}}
    {{template "menu" dict "K" "fix" "Label" "Fix" "Options" .Fixes}}
    <button type="button" class="narrow" id="narrow" aria-expanded="false">Narrow ▾</button>
    {{template "menu" dict "K" "s" "Label" "Severity" "Options" .Severities "Folded" true "Token" "severity"}}
    {{if .Changes}}{{template "menu" dict "K" "change" "Label" "Change" "Options" .Changes}}{{end}}
    {{template "menu" dict "K" "movement" "Label" "Movement" "Options" .Movements "Folded" true "Multi" true}}
    {{template "menu" dict "K" "m" "Label" "Component" "Options" .ComponentNames "Folded" true "Token" "component"}}
    {{template "menu" dict "K" "c" "Label" "Control" "Options" .ControlNames "Folded" true "Token" "control"}}
    {{template "menu" dict "K" "sc" "Label" "Scanner" "Options" .Scanners "Folded" true "Token" "scanner"}}
  </div>
  <div class="tokens" id="tokens"></div>
  {{range .Components}}{{if not .Skipped}}
  <div class="focus" data-m="{{.Name}}" hidden>
    <span class="focus-name">{{.Name}}</span>
    <span class="cls">{{template "class" .Exposure}} · {{template "class" .Criticality}}</span>
    <span class="focus-verdict">{{if .Errored}}<span class="err">ERROR</span>{{else if .Fail}}<span class="err">FAIL</span>{{else}}<span class="passed">PASS</span>{{end}}</span>
    {{if and .Prioritized .Findings}}<span class="sevs">
      <span class="sev s-p1{{if not .P1}} zero{{end}}">{{.P1}} P1</span>
      <span class="sev s-p2{{if not .P2}} zero{{end}}">{{.P2}} P2</span>
      <span class="sev s-p3{{if not .P3}} zero{{end}}">{{.P3}} P3</span>
      <span class="sev s-p4{{if not .P4}} zero{{end}}">{{.P4}} P4</span>
    </span>{{end}}
    <span class="focus-facts">
      {{/* The count only where the bands are not shown. With them it is their sum, and the line
           under this one already says how many the filter left. */}}
      {{if not (and .Prioritized .Findings)}}{{plural .Findings "finding"}}{{if or .Failed .Unscanned}} · {{end}}{{end}}
      {{- if .Failed}}failing {{join .Failed}}{{if .Unscanned}} · {{end}}{{end}}
      {{- if .Unscanned}}{{.Unscanned}}{{end}}
    </span>
  </div>
  {{end}}{{end}}
</div>
{{end}}

{{if .Actions}}
<section id="work">
  <h3 class="sub js-off">What to do</h3>
  <p class="note">One row per thing to do rather than per finding.</p>
  {{template "listbar"}}
  <div class="note" id="policy-na"{{if not .PolicyNotes}} hidden{{end}}>{{range .PolicyNotes}}<div>{{.}}</div>{{end}}</div>
  <div class="rows" id="acts">
  {{range .Actions}}<div class="act" data-a="{{.Key}}" data-title="{{.Title}}"{{if .NotApplied}} data-na="{{.NotApplied}}" data-eco="{{.Ecosystem}}"{{end}}>
    <span class="chips"><span class="pri {{.Priority}}">{{.Priority}}</span></span>
    <div class="what">
      <div class="rule"><span class="name">{{.Title}}</span>{{if .Policy}} <span class="faint">{{.Policy}}</span>{{end}}{{if .New}} <span class="moved up"><span class="g">+</span>{{.New}} new</span>{{end}}{{if .Unaccepted}} <span class="moved up"><span class="g">!</span>{{.Unaccepted}} unaccepted</span>{{end}}</div>
      {{if .Summary}}<div class="sub">{{.Summary}}</div>{{end}}
      {{if .Rules}}<div class="sub">{{range $i, $g := .Rules}}{{if $i}}<span class="faint"> · </span>{{end}}{{if $g.Tool}}<span class="lbl">{{$g.Tool}}:</span> {{end}}{{join $g.Rules}}{{end}}</div>{{end}}
      <div class="sub">{{if .Component}}<span class="lbl">component</span> {{.Component}}<span class="faint"> · </span>{{end}}<span class="lbl">control</span> {{.Control}}<span class="faint"> · </span><button type="button" class="act-clears" data-a="{{.Key}}" data-title="{{.Title}}">{{plural .Clears "finding"}}</button>{{if gt .Lines 1}}<span class="faint"> · </span>{{plural .Lines "line"}}{{end}}{{if .Upstream}}<span class="faint"> · </span>upstream{{end}}{{if .Cached}}<span class="faint"> · </span>from cache{{end}}{{if .Where}}<span class="faint"> · </span>{{.Where}}{{end}}</div>
    </div>
  </div>{{end}}
  {{template "paging"}}
  </div>
  {{template "nomatch"}}
  {{if .External}}<p class="note">{{plural .External "finding"}} are somebody else's to fix, so they are
  reported rather than listed as work.</p>{{end}}
</section>
{{end}}

<section id="all">
<h3 class="sub js-off">All findings</h3>
{{if .MinPriority}}<p class="note">{{if .Hidden}}{{plural .Hidden "lower-priority finding"}} {{if eq .Hidden 1}}is{{else}}are{{end}} not listed, and the counts still describe the whole run{{else}}The counts describe the whole run{{end}}.</p>{{end}}
{{if .NonShipping}}<p class="note">{{.NonShipping}}, counted and listed after the rest.</p>{{end}}

{{if .Findings}}
{{template "listbar"}}
<div class="rows" id="findings">
{{range .Findings}}<div class="f" data-p="{{.Priority}}" data-s="{{.Severity}}" data-movement="{{.Movement}}"{{with .Change}} data-change="{{.}}"{{end}}{{if .AddedIn}} data-more="{{.MoreKey}}"{{end}} data-sig="{{.Signals}}" data-c="{{.Control}}" data-m="{{.Component}}" data-fix="{{.FixKind}}" data-sc="{{.Tool}}" data-a="{{.ActionKey}}" data-q="{{.Search}}">
  <span class="chips"><span class="pri {{.Priority}}{{if eq .Change "fixed"}} gone{{end}}">{{.Priority}}</span><span class="sevchip {{.SevClass}}">{{.Severity}}</span></span>
  <div class="what">
    {{if .Full}}<details class="more"><summary class="rule">{{template "rule" .}}<span class="hint" aria-hidden="true">more</span></summary><p class="full">{{.Full}}</p></details>
    {{- else}}<div class="rule">{{template "rule" .}}</div>{{end}}
    <div class="sub">{{if and .Change (ne .Change "unchanged")}}<span class="moved{{if or (eq .Change "new") (eq .Change "unaccepted")}} up{{end}}"><span class="g">{{index $.StateMarks .Change}}</span>{{.Change}}</span>{{end}}{{if .MovedLabel}}<span class="moved {{.MovedDir}}"><span class="g">{{.MovedGlyph}}</span>{{.MovedLabel}}</span>{{end}}{{if .Component}}<span class="lbl">component</span> {{.Component}}<span class="faint"> · </span>{{end}}{{if .Location}}{{.Location}}<span class="faint"> · </span>{{end}}{{if .AddedIn}}{{.AddedIn}}<span class="faint"> · </span>{{end}}{{if .NonShipping}}{{.NonShipping}}<span class="faint"> · </span>{{end}}{{if .Aside}}{{.Aside}}<span class="faint"> · </span>{{end}}{{if .Platforms}}{{.Platforms}}<span class="faint"> · </span>{{end}}{{if .Shipped}}{{.Shipped}}<span class="faint"> · </span>{{end}}{{if .KernelHeaders}}{{.KernelHeaders}}<span class="faint"> · </span>{{end}}{{if .Distro}}{{if .DistroURL}}<a href="{{.DistroURL}}" target="_blank" rel="noopener noreferrer">{{.Distro}}</a>{{else}}{{.Distro}}{{end}}<span class="faint"> · </span>{{end}}{{if .WriteAccess}}{{.WriteAccess}}<span class="faint"> · </span>{{end}}<span class="lbl">scanner</span> {{.Tool}}<span class="faint"> · </span><span class="lbl">fix</span> {{.Fix}}</div>
    {{with .Accepted}}<div class="sub"><span class="lbl">accepted</span> {{.}}</div>{{end}}
  </div>
</div>{{end}}
{{template "paging"}}
</div>
{{template "nomatch"}}
{{else}}
<p>{{.EmptyLine}}</p>
{{end}}

<p class="dl">
  {{if .SARIFHref}}<a href="{{.SARIFHref}}" download="results.sarif">⬇ SARIF</a>{{end}}
  {{if .TSVHref}}<a href="{{.TSVHref}}" download="findings.tsv">⬇ TSV</a>{{end}}
  {{if .SARIFTooBig}}<span class="note">SARIF too large to embed · re-run with <code class="cmd">-o &lt;dir&gt;</code>.</span>{{end}}
</p>
</section>
</details>

{{/* A rule's advisory opens in a new tab. The report holds what the reader has filtered, folded and
   scrolled to, and a link that replaced it would throw that away. noreferrer keeps the report's
   address, often a CI artifact or a file path, from reaching the advisory's host. */}}
{{define "statechips"}}{{with .}}<span class="sevs">{{range .}}<span class="sev {{.Class}}">{{.Text}}</span>{{end}}</span>{{end}}{{end}}
{{define "class"}}{{if .Assumed}}<span class="asm">{{.Value}}</span><span class="tag">assumed</span>{{else}}{{.Value}}{{end}}{{end}}
{{define "ruleid"}}{{if .HelpURI}}<a href="{{.HelpURI}}" target="_blank" rel="noopener noreferrer">{{.RuleID}}</a>{{else}}{{.RuleID}}{{end}}{{end}}
{{define "rule"}}<span class="id">{{template "ruleid" .}}</span>{{if .Message}}<span class="said"><span class="faint"> · </span>{{.Message}}</span>{{end}}{{if .Detail}}<div class="sub">{{.Detail}}</div>{{end}}{{if .Instruction}}<div class="sub">{{.Instruction}}</div>{{end}}{{end}}
{{/* Multi marks a menu whose rows each hold a set of values, space-separated, rather than one.
     Token names the menu in each token it leaves, "priority P1", where the value alone would not
     say which menu it came from; a menu whose labels are phrases leaves the phrase alone. */}}
{{define "menu"}}
<span class="menu-anchor{{if .Folded}} folded{{end}}" data-k="{{.K}}"{{if .Multi}} data-multi{{end}}>
  <button class="chip-menu" type="button" aria-expanded="false" aria-haspopup="true">
    {{.Label}}<span class="c" hidden></span><span class="caret" aria-hidden="true">&#9662;</span>
  </button>
  <div class="menu" hidden role="group" aria-label="{{.Label}}"{{with .Token}} data-token="{{.}}"{{end}}>
    <div class="menu-head">{{.Label}}</div>
    <div class="menu-options">
      {{range .Options}}
      <label class="menu-row">
        <span><input type="checkbox" data-k="{{$.K}}" value="{{.Value}}"{{if .Label}} data-label="{{.Label}}"{{end}}{{if not .Count}} disabled{{end}}>{{or .Label .Value}}</span>
        <span class="c">{{.Count}}</span>
      </label>
      {{end}}
    </div>
  </div>
</span>
{{end}}
{{define "listbar"}}<div class="listbar" hidden>
  <span class="lcount"></span>
  <span class="sizes">Show <button type="button" class="size" data-n="25">25</button><button type="button" class="size" data-n="50">50</button><button type="button" class="size" data-n="100">100</button></span>
</div>{{end}}
{{define "paging"}}<button type="button" class="next" hidden></button><p class="rest" hidden></p>{{end}}
{{define "nomatch"}}<p class="nomatch" hidden><b>Nothing here matches.</b><span>Take a narrowing off to widen it.</span></p>{{end}}
{{/* How a finding is set aside: the entry the descriptor takes, the one TRY prints in the console,
     with the id as a row prints it and the finding's file. Shown under every run with findings, not
     only one that already set something aside, because a reader who has never written an exclusion
     is the one who needs the syntax. */}}
{{define "exclude-how"}}<p class="note">To set a finding aside, add an entry under <code class="cmd">config.exclude</code>
in the descriptor: the rule id whole as this report prints it (or <code class="cmd">*</code> for any run of
characters) and the file without its line. Without <code class="cmd">paths</code>, it covers every finding of
the rule in every file. Set-aside findings stay in this report, marked suppressed with the reason, and count
again after the <code class="cmd">expires</code> date. The
<a href="https://draugr.dev/docs/latest/reference/saga-schema/#configexclude" target="_blank" rel="noopener noreferrer">reference for config.exclude</a>
lists the other fields.</p>
<pre class="cmd">config:
  exclude:
    - rules: [&lt;full rule id&gt;]
      paths: [&lt;file without :line&gt;]
      reason: &lt;why it is set aside&gt;
      expires: &lt;YYYY-MM-DD&gt;</pre>{{end}}

{{if or .Suppressed .Imported .Silenced .ToolAside .Settings .Unlisted .Decisions .Unmatched .Excluded .Findings}}
<details class="fold" open><summary id="suppressed"><span class="sec">Accepted</span></summary>
{{- if or .Suppressed .Imported .Silenced .ToolAside .Settings .Unlisted .Decisions .Unmatched .Excluded}}
<p class="note">
{{- if .Suppressed}}<code class="cmd">config.exclude</code>: {{plural .Suppressed "finding"}} suppressed. {{end -}}
{{- if .Imported}}VEX: {{plural .Imported "finding"}} excused. {{end -}}
{{- range .Settings}}<code class="cmd">{{.Where}}</code>: {{.Said}}. {{end -}}
{{- range .ToolAside}}{{.Reporter}}: {{.Said}}. {{end -}}
{{- if .Silenced}}Scanner exclusions: {{plural .Silenced "finding"}} suppressed. {{end -}}
{{- range .Unlisted}}<code>{{.Where}}</code>: {{.Said}}. {{end -}}
{{- if not (or .Suppressed .Imported .Silenced .ToolAside .Settings .Unlisted)}}Set aside by <code class="cmd">config.exclude</code>.{{end -}}
</p>
{{- else}}
<p class="note">Nothing in this run is set aside.</p>
{{- end}}
{{template "exclude-how"}}
{{if or .Decisions .Excluded}}{{with .Accepted}}
<div class="tools" id="accepted-tools" hidden>
  <div class="bar">
    <input type="search" placeholder="Find a reason, a file, a rule, a path or a package" aria-label="Find an accepted finding">
    {{template "menu" dict "K" "p" "Label" "Priority" "Options" .Priorities "Token" "priority"}}
    {{template "menu" dict "K" "via" "Label" "Recorded in" "Options" .Recorded "Token" "recorded in"}}
    {{template "menu" dict "K" "ends" "Label" "Ends" "Options" .Ends}}
    <button type="button" class="narrow" aria-expanded="false">Narrow ▾</button>
    {{template "menu" dict "K" "s" "Label" "Severity" "Options" .Severities "Folded" true "Token" "severity"}}
    {{template "menu" dict "K" "m" "Label" "Component" "Options" .Components "Folded" true "Token" "component"}}
    {{template "menu" dict "K" "c" "Label" "Control" "Options" .Controls "Folded" true "Token" "control"}}
    {{template "menu" dict "K" "sc" "Label" "Scanner" "Options" .Scanners "Folded" true "Token" "scanner"}}
  </div>
  <div class="tokens"></div>
</div>
{{end}}{{end}}
{{if .Decisions}}
<details class="fold sub" open><summary class="sub"><span class="sub">Decisions</span></summary>
<section id="decisions">
{{template "listbar"}}
<div class="rows">
{{range .Decisions}}<details class="dec" data-set data-p="{{.Filter.P}}" data-s="{{.Filter.S}}" data-c="{{.Filter.C}}" data-m="{{.Filter.M}}" data-sc="{{.Filter.SC}}" data-via="{{.Filter.Via}}" data-ends="{{.Filter.Ends}}" data-q="{{.Filter.Q}}">
  <summary>
    <div class="what">
      <div class="rule"><span class="name">{{if .Reason}}{{.Reason}}{{else}}<span class="none">no reason recorded</span>{{end}}</span><span class="hint" aria-hidden="true">more</span></div>
      <div class="sub facts">config.exclude
        {{- if .Where}}<span class="faint"> · </span>written in <code>{{.Where}}</code>{{end}}
        {{- if .Lapsed}}<span class="faint"> · </span><span class="err">lapsed {{.Expires}}</span>{{else if .Expires}}<span class="faint"> · </span>lapses {{.Expires}}{{else}}<span class="faint"> · </span>does not lapse{{end}}
        {{- if .N}}<span class="faint"> · </span>{{plural .N "finding"}}{{else}}<span class="faint"> · </span>no findings{{end}}</div>
    </div>
    {{if .Prioritized}}<span class="sevs">
      <span class="sev s-p1{{if not .P1}} zero{{end}}">{{.P1}} P1</span>
      <span class="sev s-p2{{if not .P2}} zero{{end}}">{{.P2}} P2</span>
      <span class="sev s-p3{{if not .P3}} zero{{end}}">{{.P3}} P3</span>
      <span class="sev s-p4{{if not .P4}} zero{{end}}">{{.P4}} P4</span>
    </span>{{end}}
  </summary>
  <div class="dec-open">
    <dl class="entry">
      {{range .Fields}}{{$f := .}}<dt>{{.Label}}</dt><dd>{{range $i, $v := .Values}}{{if $i}}{{$f.Sep}}{{end}}<code>{{$v}}</code>{{end}}</dd>
      {{end}}<dt>Written in</dt><dd>{{if .Where}}<code>{{.Where}}</code>{{else}}<span class="none">not recorded</span>{{end}}</dd>
      <dt>Last changed</dt><dd>{{if .Unavailable}}<span class="err">{{.History}}</span>{{else if .History}}{{.History}}{{else}}<span class="none">not recorded</span>{{end}}</dd>
    </dl>
    {{if .Covered}}<ul class="covered">
    {{range .Covered}}<li><span class="pri {{.Priority}}">{{.Priority}}</span><span class="id">{{template "ruleid" .}}</span>
      {{- if and .Component (ne .Component "-")}}<span class="faint"> · </span><span class="lbl">component</span> {{.Component}}{{end}}
      {{- if .Package}}<span class="faint"> · </span><span class="lbl">package</span> {{.Package}}{{else if and .Location (ne .Location "-")}}<span class="faint"> · </span><code>{{.Location}}</code>{{end}}</li>
    {{end}}</ul>{{else if .Lapsed}}<p class="note">Past its date this entry sets nothing aside, so the findings it matched are open again.</p>{{end}}
  </div>
</details>
{{end}}
{{template "paging"}}
</div>
{{template "nomatch"}}
</section>
</details>
{{end}}

{{if .Excluded}}
<details class="fold sub" open><summary class="sub"><span class="sub">Findings</span></summary>
<section id="accepted">
{{template "listbar"}}
<div class="rows">
{{range .Excluded}}<div class="f" data-p="{{.Priority}}" data-s="{{.Severity}}" data-c="{{.Control}}" data-m="{{.Component}}" data-sc="{{.Tool}}" data-via="{{.Recorded}}" data-ends="{{.Ends}}" data-q="{{.Search}}">
  <span class="chips"><span class="pri {{.Priority}}">{{.Priority}}</span><span class="sevchip {{.SevClass}}">{{.Severity}}</span></span>
  <div class="what">
    {{if .Full}}<details class="more"><summary class="rule">{{template "rule" .}}<span class="hint" aria-hidden="true">more</span></summary><p class="full">{{.Full}}</p></details>
    {{- else}}<div class="rule">{{template "rule" .}}</div>{{end}}
    <div class="sub"><span class="lbl">recorded in</span> {{.AcceptedVia}}<span class="faint"> · </span>{{if .Component}}<span class="lbl">component</span> {{.Component}}<span class="faint"> · </span>{{end}}{{if .Location}}{{.Location}}<span class="faint"> · </span>{{end}}<span class="lbl">control</span> {{.Control}}</div>
    <div class="sub"><span class="lbl">reason</span> {{if .Justification}}{{.Justification}}{{else if eq .Recorded "import"}}<span class="none">no reason given</span>{{else}}<span class="none">no reason recorded</span>{{end}}
      {{- if eq .Recorded "import"}}<span class="faint"> · </span><span class="lbl">who</span> {{if .DismissedBy}}{{.DismissedBy}}{{else}}<span class="none">not recorded by the tool</span>{{end}}{{end}}</div>
  </div>
</div>{{end}}
{{template "paging"}}
</div>
{{template "nomatch"}}
</section>
</details>
{{end}}

{{if .Unmatched}}
<details class="fold sub" open><summary class="sub"><span class="sub">Unmatched</span></summary>
<p class="note">These rules suppressed nothing.</p>
<table class="provenance">
<thead><tr><th scope="col">Source</th><th scope="col">Rule</th></tr></thead>
{{range .Unmatched}}<tr>
  <td><code>{{.Source}}</code></td>
  <td>{{range .Matchers}}<span class="mk">{{.Key}}</span> <code>{{.Value}}</code> {{end}}{{if .Reason}}<span class="why">{{.Reason}}</span>{{end}}</td>
</tr>{{end}}
</table>
</details>
{{end}}
</details>
{{end}}

{{if or .Gate .SBOMCount .Slowest .Scanned .OwnOutput .Provenance .Exploitability}}
<details class="fold" open><summary id="timing"><span class="sec">Evidence</span></summary>
<p class="note">What stands behind the verdict rather than what it found.</p>

{{if or .Gate .SBOMCount}}
<table class="provenance">
<tbody>
{{if .Gate}}<tr><td><span class="mk">gate</span></td><td>{{.Gate}}</td></tr>{{end}}
{{if .SBOMCount}}<tr><td><span class="mk">sbom</span></td><td>{{plural .SBOMCount "document"}} ({{.SBOMFormat}})</td></tr>{{end}}
</tbody>
</table>
{{end}}

{{if .Scanned}}
<details class="fold sub" open><summary class="sub"><span class="sub">Scanned</span></summary>
<table class="provenance">
<thead><tr><th scope="col">Repository</th><th scope="col">Revision</th><th scope="col">Not included</th></tr></thead>
<tbody>
{{range .Scanned}}<tr>
  <td>{{.Name}}{{if .Local}} <span class="ctl-none">local checkout, no remote</span>{{end}}</td>
  <td><code>{{.Revision}}</code></td>
  <td>{{if .Uncommitted}}{{.Uncommitted}}{{else}}&mdash;{{end}}</td>
</tr>{{end}}
</tbody>
</table>
</details>
{{end}}

{{if .OwnOutput}}
<details class="fold sub" open><summary class="sub"><span class="sub">Draugr's own reports, not scanned</span></summary>
<table class="provenance">
<thead><tr><th scope="col">Control</th><th scope="col">Component</th><th scope="col">File</th><th scope="col">Reason</th></tr></thead>
<tbody>
{{range .OwnOutput}}<tr><td>{{.Control}}</td><td>{{.Component}}</td><td><code>{{.File}}</code></td><td>{{.Reason}}</td></tr>{{end}}
</tbody>
</table>
</details>
{{end}}

{{if .Provenance}}
<details class="fold sub" open><summary class="sub"><span class="sub">Measured against</span></summary>
<table class="provenance">
<thead><tr><th scope="col">Control</th><th scope="col">Scanner</th><th scope="col">Run</th></tr></thead>
<tbody>
{{range .Provenance}}<tr><td>{{.Control}}</td><td>{{.Label}}</td><td>{{.Detail}}</td></tr>{{end}}
</tbody>
</table>
</details>
{{end}}

{{if .Exploitability}}
<details class="fold sub" open><summary class="sub"><span class="sub">Exploitability data</span></summary>
<table class="provenance">
<thead><tr><th scope="col">Feed</th><th scope="col">Obtained</th><th scope="col">Digest</th></tr></thead>
<tbody>
{{range .Exploitability}}<tr><td>{{.Name}}</td><td>{{.Obtained}}</td><td>{{.Digest}}</td></tr>{{end}}
</tbody>
</table>
</details>
{{end}}


{{if .Slowest}}
<details class="fold sub" open><summary class="sub"><span class="sub">Timing</span></summary>
<p class="note">Time spent per control, worst first.</p>
<table>
<thead><tr><th scope="col">Control</th><th scope="col" class="num">Time</th><th scope="col">Share of scanner time</th></tr></thead>
<tbody>
{{range .Slowest}}<tr>
  <td>{{.Control}}</td>
  <td class="num">{{.Duration}}</td>
  <td><span class="bar-track"><span class="bar-fill" style="width:{{.Pct}}%"></span></span> {{.Pct}}%</td>
</tr>{{end}}
</tbody>
</table>
</details>
{{end}}
</details>
{{end}}

<footer id="about">
  Generated by <strong>Draugr</strong>{{if .Version}} {{.Version}}{{end}}{{if .Generated}} · {{.Generated}}{{end}}.
  {{range .Published}}<br>Published to {{.Server}} as {{if .URL}}<a href="{{.URL}}">run {{.Run}}</a>{{else}}run <code>{{.Run}}</code>{{end}} in {{.Project}}.{{if .Duplicate}} The server had already recorded this run.{{end}}
  {{end}}  <br>A passing verdict means the controls you configured found nothing they were looking for; it is not a guarantee of security.
</footer>
<script>
// Progressive enhancement, and deliberately so: everything above renders complete without this.
// The toolbar starts hidden and is revealed here, so a reader with scripts disabled, or an email
// client or artifact viewer that strips them, sees the full table rather than dead controls that
// do nothing.
(function () {
  // A folded section still prints. A browser does not render a closed disclosure's content, so a
  // reader who put a section away and then printed would hand somebody a report missing it, which
  // is the one thing a fold must never decide. Reopened before the dialog and restored after, so
  // the screen looks the way they left it.
  var reopened = [];
  window.addEventListener("beforeprint", function () {
    reopened = [];
    document.querySelectorAll("details:not([open])").forEach(function (el) {
      reopened.push(el);
      el.open = true;
    });
  });
  window.addEventListener("afterprint", function () {
    reopened.forEach(function (el) { el.open = false; });
    reopened = [];
  });

  // The theme chooser, first and on its own: it is the one control that is worth having even when
  // there is nothing to filter, and a report with no findings still gets printed.
  var themeBox = document.getElementById("themes");
  if (themeBox) {
    var rungs = Array.prototype.slice.call(themeBox.querySelectorAll(".rung"));
    var read = function () {
      try { return localStorage.getItem("draugr-report-theme") || "system"; } catch (e) { return "system"; }
    };
    var applyTheme = function (name) {
      if (name === "system") delete document.documentElement.dataset.theme;
      else document.documentElement.dataset.theme = name;
      rungs.forEach(function (r) {
        var on = r.dataset.theme === name;
        r.classList.toggle("on", on);
        r.setAttribute("aria-pressed", String(on));
      });
      // A file:// document may have no storage at all, and a choice that lasts the session beats
      // refusing to make one.
      try {
        if (name === "system") localStorage.removeItem("draugr-report-theme");
        else localStorage.setItem("draugr-report-theme", name);
      } catch (e) { /* the choice lasts as long as the page does */ }
    };
    themeBox.hidden = false;
    applyTheme(read());
    rungs.forEach(function (r) {
      r.addEventListener("click", function () { applyTheme(r.dataset.theme); });
    });
  }

  // Sections as tabs. Every element after the pinned row belongs to the section whose heading it
  // follows, and one section shows at a time; the headings go, because the tab row names them. A
  // section holding several subsections shows one of those at a time too, under a second row.
  // Before the findings, because a report with none still has sections to move between.
  var pin = document.querySelector(".pin");
  var nav = pin && pin.querySelector("nav.tabs");
  if (pin && nav) {
    var tabs = Array.prototype.slice.call(nav.querySelectorAll("a.tab"));
    var ids = tabs.map(function (t) { return t.getAttribute("href").slice(1); });
    // What the pinned row covers, measured, so an anchor lands below it rather than under it.
    var measure = function () {
      document.documentElement.style.setProperty("--pin", pin.offsetHeight + "px");
    };
    if (window.ResizeObserver) new ResizeObserver(measure).observe(pin);
    measure();
    document.body.classList.add("tabbed");

    var pane = {}, current = ids[0];
    ids.forEach(function (id) { pane[id] = []; });
    for (var node = pin.nextElementSibling; node; node = node.nextElementSibling) {
      if (node.tagName === "SCRIPT") continue;
      var head = node.matches("details.fold:not(.sub)") && node.querySelector(":scope > summary[id]");
      if (head && pane[head.id]) current = head.id;
      if (node.id && pane[node.id]) current = node.id;
      // A heading that is hidden cannot be pressed to open its section again.
      if (node.matches("details.fold")) node.open = true;
      pane[current].push(node);
    }

    var subOf = {};
    Array.prototype.forEach.call(document.querySelectorAll("details.fold:not(.sub)"), function (top) {
      var subs = Array.prototype.slice.call(top.querySelectorAll(":scope > details.fold.sub"));
      if (subs.length < 2) return;
      var parent = top.querySelector(":scope > summary").id;
      var row = document.createElement("div");
      row.className = "views panes";
      subs.forEach(function (sub) {
        var sum = sub.querySelector(":scope > summary");
        var name = sum.textContent.trim();
        var id = parent + "-" + name.toLowerCase().replace(/[^a-z0-9]+/g, "-");
        sum.id = id;
        sub.open = true;
        var b = document.createElement("button");
        b.type = "button";
        b.className = "view";
        b.textContent = name;
        b.dataset.sub = id;
        b.addEventListener("click", function () { history.pushState(null, "", "#" + id); route(); });
        row.appendChild(b);
        subOf[id] = { top: parent, el: sub, row: row, subs: subs };
      });
      top.classList.add("paned");
      // Above a strip that narrows the subsections, because the strip belongs to what is shown
      // under the row rather than to the row.
      top.insertBefore(row, top.querySelector(":scope > .tools") || subs[0]);
    });

    var showSub = function (id) {
      var s = subOf[id];
      s.subs.forEach(function (x) { x.classList.toggle("off", x !== s.el); });
      Array.prototype.forEach.call(s.row.children, function (b) {
        b.classList.toggle("on", b.dataset.sub === id);
        b.setAttribute("aria-pressed", String(b.dataset.sub === id));
      });
    };
    // A second row with nothing chosen shows its first subsection rather than none of them.
    var firstSubs = function () {
      var seen = {};
      Object.keys(subOf).forEach(function (id) {
        var top = subOf[id].top;
        if (seen[top]) return;
        seen[top] = true;
        if (!subOf[id].row.querySelector(".on")) showSub(id);
      });
    };
    var showPane = function (id) {
      ids.forEach(function (k) {
        pane[k].forEach(function (n) { n.classList.toggle("off", k !== id); });
      });
      tabs.forEach(function (t) {
        var on = t.getAttribute("href") === "#" + id;
        t.classList.toggle("on", on);
        if (on) t.setAttribute("aria-current", "true"); else t.removeAttribute("aria-current");
      });
      firstSubs();
    };
    // The address says which section is open, so a link to one opens it and Back returns. A strip
    // that counts whichever list is shown hears when that changes.
    var route = function () {
      go();
      document.dispatchEvent(new CustomEvent("draugr:pane"));
    };
    var go = function () {
      var h = decodeURIComponent(location.hash.slice(1));
      var target = h && document.getElementById(h);
      if (!target || pane[h]) { showPane(target ? h : ids[0]); window.scrollTo(0, 0); return; }
      if (subOf[h]) { showPane(subOf[h].top); showSub(h); window.scrollTo(0, 0); return; }
      var owner = ids.filter(function (k) {
        return pane[k].some(function (n) { return n.contains(target); });
      })[0];
      if (owner) showPane(owner);
      Object.keys(subOf).forEach(function (k) { if (subOf[k].el.contains(target)) showSub(k); });
      target.scrollIntoView();
    };
    window.addEventListener("hashchange", route);
    window.addEventListener("popstate", route);
    route();
  }

  // A strip narrows lists: a search box, menus whose ticks add up within a menu and narrow across
  // menus, a token for each narrowing, Clear filters, and paging under each list. One machine for
  // every list in the report, so the Findings tab and the Accepted tab narrow the same way and a
  // fix to one is a fix to both.
  //
  // cfg.sets are the lists of rows the strip narrows, and cfg.counted() the one its menus count.
  // cfg.keep, cfg.narrowed, cfg.tokens and cfg.clear add a narrowing that is not a menu. cfg.paint
  // runs once the rows are marked and before the lists are drawn, and cfg.after runs last.
  var strips = [], pageSize = 50;
  try { pageSize = Number(localStorage.getItem("draugr-report-page-size")) || 50; } catch (e) { /* the default */ }
  // One menu open at a time across the page, and the page takes the click that closes it.
  function closeMenus() { strips.forEach(function (s) { s.close(); }); }
  document.addEventListener("click", closeMenus);
  document.addEventListener("keydown", function (e) { if (e.key === "Escape") closeMenus(); });
  function rowsOf(els) {
    return Array.prototype.map.call(els, function (el) { return { el: el, d: el.dataset, ok: true }; });
  }
  // The whole row opens its message, not only the line the disclosure owns. A link inside the row
  // keeps its own meaning, the summary toggles itself natively, and a click that ends a text
  // selection is somebody copying a path rather than asking for more.
  function opens(rows) {
    rows.forEach(function (r) {
      var more = r.el.querySelector("details.more");
      if (!more) return;
      r.el.classList.add("opens");
      r.el.addEventListener("click", function (e) {
        if (e.target.closest("a, summary")) return;
        if (String(window.getSelection && window.getSelection()) !== "") return;
        more.open = !more.open;
      });
    });
  }

  function strip(tools, cfg) {
    tools.hidden = false;
    // Ticks within one menu add up, and the menus narrow each other. Choosing P1 and P2 asks for
    // both rather than replacing one with the other; across menus it is an and, because each
    // answers a different question. Nothing ticked in a menu is no constraint from that menu.
    var dims = Array.prototype.map.call(tools.querySelectorAll(".menu-anchor"), function (a) {
      var boxes = Array.prototype.slice.call(a.querySelectorAll("input[type=checkbox]"));
      var menu = a.querySelector(".menu");
      return {
        k: a.dataset.k, anchor: a, folded: a.classList.contains("folded"), multi: a.hasAttribute("data-multi"),
        button: a.querySelector(".chip-menu"), menu: menu, token: menu.dataset.token || "",
        badge: a.querySelector(".chip-menu .c"), boxes: boxes,
      };
    });
    var q = tools.querySelector("input[type=search]");
    var narrow = tools.querySelector(".narrow");
    var tokenBox = tools.querySelector(".tokens");
    var s = { q: "", open: false, panels: [], dims: dims };

    function ticked(d) {
      return d.boxes.filter(function (b) { return b.checked; }).map(function (b) { return b.value; });
    }
    // The values a row holds in one menu: one for most menus, and every one that applies for a
    // set-valued menu, where a finding two inputs moved matches either value and counts under both.
    // A row standing for several findings holds every value any of them holds, one per line.
    function held(r, d) {
      var v = r.d[d.k] || "";
      if (r.d.set !== undefined) return v.split("\n");
      return d.multi ? v.split(" ") : [v];
    }
    function passes(r, skip) {
      for (var i = 0; i < dims.length; i++) {
        var d = dims[i];
        if (d.k === skip) continue;
        var on = ticked(d);
        if (on.length && !held(r, d).some(function (v) { return on.indexOf(v) >= 0; })) return false;
      }
      return true;
    }
    function searched(r) { return !s.q || r.d.q.indexOf(s.q) >= 0; }
    function kept(r) { return !cfg.keep || cfg.keep(r); }
    function narrowed() {
      return s.q || (cfg.narrowed && cfg.narrowed()) || dims.some(function (d) { return ticked(d).length; });
    }
    s.ticked = ticked;
    s.passes = passes;
    s.searched = searched;

    s.close = function () {
      dims.forEach(function (d) {
        d.menu.hidden = true;
        d.button.setAttribute("aria-expanded", "false");
      });
    };
    dims.forEach(function (d) {
      d.button.addEventListener("click", function (e) {
        e.stopPropagation();
        var wasOpen = !d.menu.hidden;
        closeMenus();
        if (wasOpen) return;
        d.menu.hidden = false;
        d.button.setAttribute("aria-expanded", "true");
        // Measured rather than assumed: which chips sit near the right margin depends on how the
        // strip wrapped, which depends on the window.
        d.menu.classList.remove("right");
        if (d.menu.getBoundingClientRect().right > document.documentElement.clientWidth - 8) {
          d.menu.classList.add("right");
        }
        var first = d.menu.querySelector("input:not([disabled])");
        if (first) first.focus();
      });
      d.menu.addEventListener("click", function (e) { e.stopPropagation(); });
      d.boxes.forEach(function (b) { b.addEventListener("change", function () { s.reset(); }); });
    });
    narrow.addEventListener("click", function () { s.open = !s.open; s.render(); });
    q.addEventListener("input", function () { s.q = q.value.trim().toLowerCase(); s.reset(); });

    // The count over each list, the page size beside it, and paging in the panel's foot.
    // whole, where given, says which rows count toward the list's total: a row listed only when
    // somebody asks for it is not one of them until then.
    s.panel = function (section, items, noun, whole) {
      if (!section) return null;
      var p = {
        items: items, noun: noun, whole: whole, bar: section.querySelector(".listbar"),
        rows: section.querySelector(".rows"), next: section.querySelector(".next"),
        rest: section.querySelector(".rest"), empty: section.querySelector(".nomatch"),
      };
      p.bar.hidden = false;
      p.sizes = Array.prototype.slice.call(p.bar.querySelectorAll(".size"));
      p.sizes.forEach(function (b) {
        b.addEventListener("click", function () {
          pageSize = Number(b.dataset.n);
          try { localStorage.setItem("draugr-report-page-size", String(pageSize)); } catch (e) { /* this page only */ }
          // One page size for the whole report, as the stored choice is.
          strips.forEach(function (x) { x.reset(); });
        });
      });
      p.next.addEventListener("click", function () { p.cap += pageSize; s.render(); });
      return p;
    };
    function paint(p) {
      var matched = p.items.filter(function (x) { return x.ok; }).length, shown = 0;
      p.items.forEach(function (x) {
        var visible = x.ok && shown < p.cap;
        if (visible) shown++;
        x.el.classList.toggle("cut", !visible);
      });
      var total = p.whole ? p.items.filter(p.whole).length : p.items.length;
      p.bar.querySelector(".lcount").textContent = matched === total
        ? counted(matched, p.noun)
        : matched.toLocaleString() + " of " + total.toLocaleString();
      p.sizes.forEach(function (b) { b.classList.toggle("on", Number(b.dataset.n) === pageSize); });
      var left = matched - shown;
      p.next.hidden = p.rest.hidden = left <= 0;
      p.next.textContent = "Show " + Math.min(pageSize, left) + " more";
      p.rest.textContent = shown.toLocaleString() + " of " + matched.toLocaleString();
      p.bar.hidden = p.rows.hidden = !matched;
      p.empty.hidden = !!matched;
    }
    function token(label, title, off) {
      var t = document.createElement("button");
      t.type = "button";
      t.className = "token";
      t.title = title;
      t.appendChild(document.createTextNode(label));
      var x = document.createElement("span");
      x.className = "x";
      x.textContent = "×";
      t.appendChild(x);
      t.addEventListener("click", function () { off(); s.reset(); });
      tokenBox.appendChild(t);
    }

    s.render = function () {
      cfg.sets.forEach(function (set) {
        set.forEach(function (r) { r.ok = passes(r) && searched(r) && kept(r); });
      });
      if (cfg.paint) cfg.paint();
      s.panels.forEach(paint);

      var folded = 0, rows = cfg.counted();
      dims.forEach(function (d) {
        var on = ticked(d).length;
        if (d.folded) {
          folded += on;
          d.anchor.classList.toggle("shown", s.open);
        }
        d.badge.textContent = on ? String(on) : "";
        d.badge.hidden = !on;
        d.button.classList.toggle("on", on > 0);
        // Each option counts what ticking it would show, given every other narrowing that is on.
        var c = {};
        rows.forEach(function (r) {
          if (!passes(r, d.k) || !searched(r) || !kept(r)) return;
          held(r, d).forEach(function (v) { c[v] = (c[v] || 0) + 1; });
        });
        d.boxes.forEach(function (b) {
          b.closest(".menu-row").querySelector(".c").textContent = (c[b.value] || 0).toLocaleString();
          b.disabled = !c[b.value] && !b.checked;
        });
      });
      narrow.textContent = "Narrow" + (folded ? " " + folded : "") + " " + (s.open ? "▴" : "▾");
      narrow.classList.toggle("open", s.open);
      narrow.setAttribute("aria-expanded", String(s.open));

      // Every narrowing that is on, each carrying the way to take it off, and one control that takes
      // them all off, offered only when something is narrowed. A token names its menu where the
      // value alone would not say which menu it came from.
      while (tokenBox.firstChild) tokenBox.removeChild(tokenBox.firstChild);
      dims.forEach(function (d) {
        d.boxes.forEach(function (b) {
          var name = b.dataset.label || b.value;
          var label = d.token ? d.token + " " + name : name.toLowerCase();
          if (b.checked) token(label, "Stop filtering by " + name, function () { b.checked = false; });
        });
      });
      if (cfg.tokens) cfg.tokens(token);
      if (narrowed()) {
        var clear = document.createElement("button");
        clear.type = "button";
        clear.className = "clear";
        var x = document.createElement("span");
        x.className = "x";
        x.textContent = "✕";
        clear.appendChild(x);
        clear.appendChild(document.createTextNode(" Clear filters"));
        clear.addEventListener("click", function () {
          dims.forEach(function (d) { d.boxes.forEach(function (b) { b.checked = false; }); });
          q.value = "";
          s.q = "";
          if (cfg.clear) cfg.clear();
          s.reset();
        });
        tokenBox.appendChild(clear);
      }
      if (cfg.after) cfg.after();
    };
    // A narrowing starts every list from its first page again.
    s.reset = function () {
      s.panels.forEach(function (p) { p.cap = pageSize; });
      s.render();
    };
    strips.push(s);
    return s;
  }
  function counted(n, noun) { return n.toLocaleString() + " " + noun + (n === 1 ? "" : "s"); }

  // The Accepted tab narrows its decisions and its findings with one strip. A decision matches
  // where any finding it covers does, and the menus count whichever of the two lists is shown.
  var acceptedTools = document.getElementById("accepted-tools");
  if (acceptedTools) {
    var decBox = document.getElementById("decisions"), accBox = document.getElementById("accepted");
    var decs = decBox ? rowsOf(decBox.querySelectorAll(".rows > .dec")) : [];
    var accs = accBox ? rowsOf(accBox.querySelectorAll(".rows > .f")) : [];
    opens(accs);
    var shown = function (box) { return !!box && !box.closest(".off"); };
    var accepted = strip(acceptedTools, {
      sets: [decs, accs],
      counted: function () { return shown(accBox) ? accs : decs; },
      // Gone over a subsection it does not narrow, such as the rules that matched nothing.
      after: function () { acceptedTools.classList.toggle("off", !shown(decBox) && !shown(accBox)); },
    });
    accepted.panels = [accepted.panel(decBox, decs, "decision"), accepted.panel(accBox, accs, "finding")].filter(Boolean);
    document.addEventListener("draugr:pane", function () { accepted.render(); });
    accepted.reset();
  }

  var tools = document.getElementById("tools");
  var list = document.getElementById("findings");
  if (!tools || !list) return;
  var rows = rowsOf(list.querySelectorAll(":scope > .f"));
  opens(rows);
  var focus = Array.prototype.slice.call(tools.querySelectorAll(".focus"));

  // A narrowing set by following an action rather than by a menu. Held apart from the menus
  // because it is not a dimension somebody browses: it is one row of the fix list, and the way
  // out of it is the token it leaves in the row above.
  var act = { key: "", title: "" };
  // The same for a count followed from the Signals section, which narrows to the findings that carry
  // its key in data-sig.
  var sig = { key: "", title: "" };
  function inSignal(r) { return !sig.key || (" " + (r.d.sig || "") + " ").indexOf(" " + sig.key + " ") >= 0; }
  // The same for a link from the Change section: the findings in one state against the base, of one
  // action or of all of them.
  var chg = { state: "", a: "", c: "", m: "", more: "", title: "" };
  function inChange(r) {
    return !chg.state || ((chg.state === "more" ? r.d.more !== undefined && (!chg.more || r.d.more === chg.more) : r.d.change === chg.state) && (!chg.a || r.d.a === chg.a) &&
      (!chg.c || r.d.c === chg.c) && (!chg.m || r.d.m === chg.m));
  }
  // A finding the change fixed or accepted is not one the run counts, so it is listed only when
  // somebody asks for its state, from the Change section or the Change menu.
  function asked(state) {
    if (chg.state === state) return true;
    var d = findings && findings.dims.filter(function (x) { return x.k === "change"; })[0];
    return !!d && findings.ticked(d).indexOf(state) >= 0;
  }
  function counts(r) { return (r.d.change !== "fixed" && r.d.change !== "accepted") || asked(r.d.change); }

  // Two views of one set. What to do leads and the list sits behind the toggle; the headings that
  // separate them without scripts go, because the toggle names them.
  var views = document.getElementById("views");
  var work = document.getElementById("work");
  var all = document.getElementById("all");
  function showView(which) {
    if (!views) return;
    work.classList.toggle("off", which !== "work");
    all.classList.toggle("off", which !== "all");
    Array.prototype.forEach.call(views.querySelectorAll(".view"), function (b) {
      b.classList.toggle("on", b.dataset.view === which);
      b.setAttribute("aria-pressed", String(b.dataset.view === which));
    });
  }
  if (views && work) {
    views.hidden = false;
    Array.prototype.forEach.call(document.querySelectorAll(".js-off"), function (h) { h.classList.add("off"); });
    Array.prototype.forEach.call(views.querySelectorAll(".view"), function (b) {
      b.addEventListener("click", function () { showView(b.dataset.view); });
    });
    showView("work");
  }

  // One row per action, and a row is the way into the findings it clears. Following it opens the
  // list already narrowed to them; the token it leaves is how a reader gets back.
  var byAct = {};
  rows.forEach(function (r) { (byAct[r.d.a] = byAct[r.d.a] || []).push(r); });
  var acts = Array.prototype.map.call(document.querySelectorAll("#acts > .act"), function (el) {
    var a = {
      el: el, key: el.dataset.a, label: el.dataset.title || "", ok: true,
      count: el.querySelector(".act-clears"),
    };
    a.title = a.label.toLowerCase();
    a.total = (byAct[a.key] || []).length;
    el.addEventListener("click", function () {
      act.key = a.key;
      act.title = a.label;
      showView("all");
      findings.reset();
      window.scrollTo(0, 0);
    });
    return a;
  });

  // A count in the Signals section is the way into the findings it counts. Following it opens the
  // list narrowed to them, and the token it leaves is how a reader gets back. The link's address
  // opens the Findings section, so it still goes somewhere without this.
  Array.prototype.forEach.call(document.querySelectorAll("button.defmark[data-open]"), function (b) {
    var dlg = document.getElementById(b.dataset.open);
    if (!dlg || !dlg.showModal) return;
    b.addEventListener("click", function () { dlg.showModal(); });
  });

  Array.prototype.forEach.call(document.querySelectorAll("a.chg-go"), function (el) {
    el.addEventListener("click", function () {
      chg.state = el.dataset.state || "";
      chg.a = el.dataset.a || "";
      chg.c = el.dataset.c || "";
      chg.m = el.dataset.m || "";
      chg.more = el.dataset.more || "";
      chg.title = el.dataset.title || "";
      showView(el.dataset.view || "all");
      findings.reset();
    });
  });

  Array.prototype.forEach.call(document.querySelectorAll("a.sig-go"), function (el) {
    el.addEventListener("click", function () {
      sig.key = el.dataset.sig;
      sig.title = el.dataset.title || "";
      showView("all");
      findings.reset();
    });
  });

  // Where fixes.upgrade could not apply, counted over the actions a narrowing leaves, as the list's
  // own count is, and gone when it leaves none.
  var naNote = document.getElementById("policy-na");
  function policyNote() {
    if (!naNote) return;
    var by = {};
    acts.forEach(function (a) {
      var p = a.el.dataset.na;
      if (!a.ok || !p) return;
      by[p] = by[p] || {};
      by[p][a.el.dataset.eco] = (by[p][a.el.dataset.eco] || 0) + 1;
    });
    while (naNote.firstChild) naNote.removeChild(naNote.firstChild);
    ["patch", "minor", "major"].forEach(function (p) {
      if (!by[p]) return;
      var names = Object.keys(by[p]).sort(function (x, y) { return by[p][y] - by[p][x] || (x < y ? -1 : 1); });
      var n = names.reduce(function (sum, e) { return sum + by[p][e]; }, 0);
      var line = document.createElement("div");
      line.textContent = ["policy " + p, "not applied to " + counted(n, "action")]
        .concat(names.map(function (e) { return e + " " + by[p][e]; })).join(" · ");
      naNote.appendChild(line);
    });
    naNote.hidden = !naNote.firstChild;
  }

  var findings = strip(tools, {
    sets: [rows],
    counted: function () { return rows.filter(counts); },
    keep: function (r) { return (!act.key || r.d.a === act.key) && inSignal(r) && inChange(r) && counts(r); },
    narrowed: function () { return act.key || sig.key || chg.state; },
    tokens: function (token) {
      if (chg.state) token(chg.a ? chg.state + " · " + chg.title.toLowerCase() : chg.title, "Show every finding again", function () { chg.state = chg.a = chg.c = chg.m = chg.more = chg.title = ""; });
      if (sig.key) token(sig.title, "Show every finding again", function () { sig.key = sig.title = ""; });
      if (act.key) token(act.title.toLowerCase(), "Show every finding again", function () { act.key = act.title = ""; });
    },
    clear: function () { act.key = act.title = sig.key = sig.title = chg.state = chg.a = chg.c = chg.m = chg.more = chg.title = ""; },
    // Under a narrowing each action says how many of its findings are left, and one with none
    // left goes. A search that names the action keeps all of its findings.
    paint: function () {
      acts.forEach(function (a) {
        var titled = findings.q && a.title.indexOf(findings.q) >= 0, n = 0;
        (byAct[a.key] || []).forEach(function (r) { if (findings.passes(r) && inSignal(r) && inChange(r) && (titled || findings.searched(r))) n++; });
        a.ok = n > 0;
        a.count.textContent = (n === a.total ? "" : n + " of ") + counted(a.total, "finding");
      });
    },
    after: function () {
      policyNote();
      // What the reader narrowed to, said once above the list. Only for a single component: the
      // facts on it are that component's verdict, its failing controls and its gaps, and there is
      // no such thing for two, because a strip averaging them is a number nothing holds.
      var m = findings.dims.filter(function (d) { return d.k === "m"; }).map(findings.ticked)[0] || [];
      var only = m.length === 1 ? m[0] : "";
      focus.forEach(function (el) { el.hidden = el.dataset.m !== only; });
    },
  });
  findings.panels = [findings.panel(work, acts, "action"), findings.panel(all, rows, "finding", counts)].filter(Boolean);
  findings.reset();
})();
</script>
</body>
</html>
`

// htmlFeed is one exploitability dataset, rendered.
type htmlFeed struct {
	Name     string
	Obtained string
	Digest   string
}

// htmlFeeds renders feed provenance for the template, resolving each field to the string the
// reader should see rather than leaving the template to decide.
func htmlFeeds(feeds []FeedProvenance) []htmlFeed {
	if len(feeds) == 0 {
		return nil
	}
	out := make([]htmlFeed, 0, len(feeds))
	for _, f := range feeds {
		obtained := "supplied as a file"
		if !f.FetchedAt.IsZero() {
			obtained = f.FetchedAt.UTC().Format(time.DateOnly)
		}
		if f.Stale {
			obtained += " (stale)"
		}
		digest := f.SHA256
		if len(digest) > 12 {
			digest = "sha256:" + digest[:12]
		}
		out = append(out, htmlFeed{Name: f.Name, Obtained: obtained, Digest: digest})
	}
	return out
}

// newBandChips are the counts of new findings by band, zeros drawn dimmed as the header's are.
func newBandChips(counts [4]int) []htmlChip {
	classes := [4]string{"s-p1", "s-p2", "s-p3", "s-p4"}
	out := make([]htmlChip, 4)
	for i := range out {
		out[i] = htmlChip{Class: classes[i], Text: strconv.Itoa(counts[i]) + " P" + strconv.Itoa(i+1), Zero: counts[i] == 0}
	}
	return out
}

// boolRank is 1 for true, for ordering by a condition.
func boolRank(b bool) int {
	if b {
		return 1
	}
	return 0
}
