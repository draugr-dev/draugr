package mcp

import (
	"cmp"
	"context"
	"fmt"
	"os"
	"os/exec"
	"slices"
	"sort"
	"strings"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/draugr-dev/draugr/internal/changegate"
	"github.com/draugr-dev/draugr/internal/detect"
	"github.com/draugr-dev/draugr/internal/detect/chosen"
	"github.com/draugr-dev/draugr/internal/english"
	"github.com/draugr-dev/draugr/internal/enrich"
	"github.com/draugr-dev/draugr/internal/exploitdata"
	"github.com/draugr-dev/draugr/internal/git"
	"github.com/draugr-dev/draugr/internal/needs"
	"github.com/draugr-dev/draugr/internal/registry"
	"github.com/draugr-dev/draugr/internal/scanpolicy"
	"github.com/draugr-dev/draugr/internal/surfaces"
	"github.com/draugr-dev/draugr/internal/tools"
	"github.com/draugr-dev/draugr/pkg/engine"
	"github.com/draugr-dev/draugr/pkg/plugin"
	"github.com/draugr-dev/draugr/pkg/prioritization"
	"github.com/draugr-dev/draugr/pkg/report"
	"github.com/draugr-dev/draugr/pkg/saga"
	"github.com/draugr-dev/draugr/pkg/sarif"
	"github.com/draugr-dev/draugr/pkg/skald"
	"github.com/draugr-dev/draugr/pkg/surveyor"
)

// EmptyInput is the argument type for tools that take none. The SDK derives a schema from the
// input type, and an empty struct is how you say "no arguments" rather than "any arguments".
type EmptyInput struct{}

// --- list_controls ---

// Control is one control an agent could enable.
type Control struct {
	Name            string   `json:"name" jsonschema:"the control's name, as used under config.controls in a Saga"`
	Scope           string   `json:"scope" jsonschema:"whether the control runs per component or once for the project"`
	Purpose         string   `json:"purpose" jsonschema:"what the control checks for"`
	DefaultScanners []string `json:"defaultScanners" jsonschema:"scanners that run when the control is enabled"`
	OptInScanners   []string `json:"optInScanners,omitempty" jsonschema:"additional scanners, each enabled explicitly under config.controls.<control>.<scanner>.enabled"`
	// ScannerOptions is what each of this control's scanners accepts in its Saga block, keyed by
	// scanner name. An entry present but empty means that scanner accepts no options; anything
	// else written under its block is rejected before the scan runs.
	ScannerOptions map[string][]plugin.Option `json:"scannerOptions,omitempty" jsonschema:"options each scanner accepts in its Saga block, keyed by scanner name; an empty list means it accepts none"`
}

// ControlsOutput is the list_controls result.
type ControlsOutput struct {
	Controls []Control `json:"controls"`
	// Hint is where the agent should put what it learned. Returning capability without saying
	// how to use it just moves the guesswork somewhere else.
	Hint string `json:"hint"`
}

// ListControls reports the controls this build registers.
func ListControls(reg *engine.Registry) ControlsOutput {
	serving := map[string][]string{}
	for _, s := range reg.Scanners() {
		info := s.Info()
		for _, c := range info.Controls {
			serving[c] = append(serving[c], info.Name)
		}
	}
	options := map[string][]plugin.Option{}
	for _, s := range reg.Scanners() {
		info := s.Info()
		// Always an entry, even when the list is empty. A scanner missing from this map and a
		// scanner accepting nothing look identical to a caller otherwise, and they lead to
		// opposite next steps: write the option, or stop trying.
		opts := plugin.Options(info.ConfigSchema)
		if opts == nil {
			opts = []plugin.Option{}
		}
		options[info.Name] = opts
	}
	out := ControlsOutput{
		Hint: "Enable a control under config.controls.<name> in the Saga, or per component. " +
			"An opt-in scanner additionally needs config.controls.<control>.<scanner>.enabled: true. " +
			"A scanner accepts only the options listed in scannerOptions, anything else is " +
			"rejected when the descriptor is validated, so do not invent keys.",
	}
	for _, ctrl := range reg.Controllers() {
		info := ctrl.Info()
		isDefault := map[string]bool{}
		for _, d := range info.DefaultScanners {
			isDefault[d] = true
		}
		var optIn []string
		for _, s := range serving[info.Name] {
			if !isDefault[s] {
				optIn = append(optIn, s)
			}
		}
		sort.Strings(optIn)
		out.Controls = append(out.Controls, Control{
			Name:            info.Name,
			Scope:           string(info.Scope),
			Purpose:         info.Summary,
			DefaultScanners: info.DefaultScanners,
			OptInScanners:   optIn,
			ScannerOptions:  scannerOptionsFor(options, info.DefaultScanners, optIn),
		})
	}
	sort.Slice(out.Controls, func(i, j int) bool { return out.Controls[i].Name < out.Controls[j].Name })
	return out
}

// scannerOptionsFor narrows the registry-wide option map to the scanners one control can use, so
// a caller reading a control's entry sees the keys it may write and no others.
func scannerOptionsFor(all map[string][]plugin.Option, sets ...[]string) map[string][]plugin.Option {
	out := map[string][]plugin.Option{}
	for _, names := range sets {
		for _, n := range names {
			if opts, ok := all[n]; ok {
				out[n] = opts
			}
		}
	}
	return out
}

// --- validate_saga ---

// ValidateInput accepts a descriptor either by path or inline.
type ValidateInput struct {
	Path    string `json:"path,omitempty" jsonschema:"path to a Saga descriptor on disk"`
	Content string `json:"content,omitempty" jsonschema:"the descriptor's YAML content, for validating an edit before writing it"`
}

// ValidateOutput reports whether the descriptor is usable.
type ValidateOutput struct {
	Valid bool `json:"valid"`
	// Error is why it isn't, in the same words the CLI would use.
	Error string `json:"error,omitempty"`
	// Components and Controls describe what the descriptor actually asks for, which is how an
	// agent checks that a descriptor says what it intended rather than merely parsing.
	Components []string `json:"components,omitempty"`
	Controls   []string `json:"controls,omitempty"`
	// Detect is the descriptor's config.detect, under which a scan also turns on what the
	// repositories' files call for. Controls lists only what the descriptor writes, so without it a
	// descriptor `draugr init` wrote reads as one that checks nothing.
	Detect bool `json:"detect,omitempty" jsonschema:"true when the descriptor sets config.detect: a scan also turns on the controls its repositories' files call for, which controls does not list"`
}

// ValidateSagaTool validates a descriptor from a path or inline content.
func ValidateSagaTool(_ context.Context, _ *mcp.CallToolRequest, in ValidateInput) (*mcp.CallToolResult, ValidateOutput, error) {
	switch {
	case in.Path == "" && in.Content == "":
		return nil, ValidateOutput{}, fmt.Errorf("give either path or content")
	case in.Path != "" && in.Content != "":
		return nil, ValidateOutput{}, fmt.Errorf("give path or content, not both")
	}

	var model *saga.Model
	var err error
	if in.Path != "" {
		model, err = saga.LoadFile(in.Path)
	} else {
		model, err = saga.Load([]byte(in.Content))
	}
	if err != nil {
		// A validation failure is the answer, not a tool failure, returning it as an error would make
		// the agent think the call went wrong rather than the descriptor.
		return nil, ValidateOutput{Valid: false, Error: err.Error()}, nil
	}

	out := ValidateOutput{Valid: true, Detect: model.Config.Detect}
	enabled := map[string]bool{}
	for i := range model.Components {
		out.Components = append(out.Components, model.Components[i].Name)
	}
	for name := range model.Config.Controls {
		enabled[name] = true
	}
	for i := range model.Components {
		for name := range model.Components[i].Controls {
			enabled[name] = true
		}
	}
	for name := range enabled {
		out.Controls = append(out.Controls, name)
	}
	sort.Strings(out.Controls)
	return nil, out, nil
}

// --- summarize_report ---

// SummarizeInput points at a report already on disk.
type SummarizeInput struct {
	Path string `json:"path" jsonschema:"path to the results.sarif draugr scan wrote; report.json beside it holds the verdict and the fix list, and names each finding only by its fingerprint"`
	// MinPriority narrows the list the way --min-priority does on the CLI.
	MinPriority string `json:"minPriority,omitempty" jsonschema:"only return findings at this priority or above: p1, p2, p3 or p4"`
	// Limit caps how many findings come back. Context is the scarce resource here.
	Limit int `json:"limit,omitempty" jsonschema:"maximum findings to return; defaults to 20"`
}

// Finding is one prioritized result, flattened to what a reader needs to act.
type Finding struct {
	Priority string `json:"priority,omitempty" jsonschema:"P1 (act now) through P4 (lowest)"`
	// Severity and RankedSeverity are two different answers, and both are returned because each
	// explains the other. RankedSeverity is what the report prints and what a severity gate judges;
	// Severity is the input to that ranking, kept so a reader can see what moved it. A client that
	// read Severity before RankedSeverity existed keeps reading the same value.
	Severity       string  `json:"severity" jsonschema:"the scanner's own rating (critical, high, medium or low), before the control's minimum severity or any signal moved it; a severity gate reads rankedSeverity, not this"`
	RankedSeverity string  `json:"rankedSeverity" jsonschema:"the severity this finding was ranked at (critical, high, medium or low), after the control's minimum severity and every signal; the one the report prints and a severity gate such as --fail-on high or failOnNew judges"`
	Score          float64 `json:"score,omitempty" jsonschema:"CVSS-style numeric severity, when the scanner gave one"`
	RuleID         string  `json:"ruleId"`
	Scanner        string  `json:"scanner,omitempty"`
	Location       string  `json:"location,omitempty" jsonschema:"file:line, image reference, or endpoint"`
	Message        string  `json:"message"`
	HelpURI        string  `json:"helpUri,omitempty" jsonschema:"where the rule is documented, for background beyond the remediation below"`

	// What follows is what turns a report into work. Without it an assistant can say a finding is
	// critical and cannot say what to do about it, so it either guesses a fix or sends the reader to
	// a search engine for text this report already contains.

	// Remediation is the fix in the scanner's own words, not a summary of it.
	Remediation string `json:"remediation,omitempty" jsonschema:"how to fix this, as the scanner published it; prefer this over inferring a fix from the message"`
	// Action classifies what kind of fix it is, so an assistant can tell work it can do from
	// work that belongs to whoever publishes the image or operates the cluster.
	Action string `json:"action,omitempty" jsonschema:"upgrade (a fixed version exists here), upstream (the fix is in an image or OS somebody else publishes), external (not this project's to change), or none (no fix published anywhere)"`
	// Package names what to upgrade and to what.
	Package      string `json:"package,omitempty" jsonschema:"the package this finding is in"`
	Version      string `json:"version,omitempty" jsonschema:"the version installed"`
	FixedVersion string `json:"fixedVersion,omitempty" jsonschema:"the first release that resolves it; absent means no fix is published, which is a different answer from unknown"`
	Ecosystem    string `json:"ecosystem,omitempty" jsonschema:"the package manager the name belongs to: pip, npm, gem. A name alone is ambiguous across ecosystems"`
	PURL         string `json:"purl,omitempty" jsonschema:"package URL, portable across ecosystems"`
	// Component ties a finding to the part of the system it was found in, which is what its
	// priority was computed from.
	Component string `json:"component,omitempty" jsonschema:"the component in the descriptor this finding belongs to"`
	// Image and OSEndOfLife answer "why can I not just upgrade this".
	Image       string `json:"image,omitempty" jsonschema:"the image this finding is in, when it came from one"`
	OSEndOfLife bool   `json:"osEndOfLife,omitempty" jsonschema:"the operating system release is past end of service life, so no fix will be published for it"`

	// The evidence behind the rank, as fields rather than a sentence, so an assistant asked "why is
	// this P1" or "can we even reach it" answers from what Draugr decided rather than guessing.
	SeverityFloor string        `json:"severityFloor,omitempty" jsonschema:"the minimum severity this finding's control holds its findings at, present only where it raised the scanner's rating"`
	Reachability  *Reachability `json:"reachability,omitempty" jsonschema:"whether this project's code, or a program in the image, reaches the vulnerable code, when a reachability analyzer ran"`
	Shipped       *Shipped      `json:"shipped,omitempty" jsonschema:"the version of this finding's package that each Go binary built from its go.mod installs, when the component declares images"`
	Escalation    *Escalation   `json:"escalation,omitempty" jsonschema:"the exploitability signal that raised this finding's severity, when one did"`
	AlsoFoundBy   []string      `json:"alsoFoundBy,omitempty" jsonschema:"other scanners that reported the same flaw; counted once, under this finding"`
}

// Reachability is a reachability analyzer's verdict on one dependency finding.
type Reachability struct {
	State    string   `json:"state" jsonschema:"reachable, unreachable, or unknown (the analyzer ran and could not tell); not-built means the module is in none of the packages the analyzed build compiled, evidence that does not change the ranking"`
	Analyzer string   `json:"analyzer" jsonschema:"the tool that decided"`
	Method   string   `json:"method,omitempty" jsonschema:"how it decided, for example symbol-level call graph"`
	RankedAs string   `json:"rankedAs,omitempty" jsonschema:"the severity the finding was ranked at after reachability was applied, when it moved"`
	Symbols  []string `json:"symbols,omitempty" jsonschema:"the vulnerable functions the analyzer looked for"`
	Path     []string `json:"path,omitempty" jsonschema:"one call path from this project's code to a vulnerable function, outermost first"`
	Programs []string `json:"programs,omitempty" jsonschema:"for a finding in an image, the Go programs in it that were read"`
	Reason   string   `json:"reason,omitempty" jsonschema:"what the state rests on, where the analyzer could say: why an unknown one was not decided, or that a program in an image does not contain the vulnerable function"`
}

// Shipped is what the binaries built from a finding's dependency file install of its package.
type Shipped struct {
	State    string          `json:"state" jsonschema:"installed (a binary built from the file installs this version), not-installed (none does, so the finding is ranked one level lower), or unknown (an image the component declares was not read, so nothing moved)"`
	Binaries []ShippedBinary `json:"binaries" jsonschema:"the binaries built from the dependency file"`
	Unread   []string        `json:"unread,omitempty" jsonschema:"the images not read, when state is unknown"`
	RankedAs string          `json:"rankedAs,omitempty" jsonschema:"the severity the finding was ranked at, when not-installed moved it"`
}

// ShippedBinary is one binary built from a dependency file.
type ShippedBinary struct {
	Image   string `json:"image" jsonschema:"the image the binary is in"`
	Path    string `json:"path" jsonschema:"where the binary is in the image"`
	Version string `json:"version,omitempty" jsonschema:"the version of the package it installs, absent where it installs none"`
}

// Escalation is an exploitability signal that raised a finding's severity.
type Escalation struct {
	From   string `json:"from" jsonschema:"the severity before this signal raised it: the scanner's rating, held at severityFloor where that is present"`
	To     string `json:"to" jsonschema:"the severity this signal raised it to"`
	Signal string `json:"signal" jsonschema:"kev (observed exploitation) or epss (predicted probability of exploitation)"`
	Detail string `json:"detail"`
	AsOf   string `json:"asOf,omitempty" jsonschema:"the day the dataset was obtained, YYYY-MM-DD"`
	CVE    string `json:"cve,omitempty" jsonschema:"the CVE the dataset matched, present where the finding's rule id names none"`
}

// Accepted is a finding a recorded decision took out of the ranking, with the decision.
//
// Returned beside the findings rather than among them: an accepted risk handed back as work is
// one an assistant proposes to fix against the owner's decision. Returned at all because a count
// on its own cannot answer why, until when, or where the decision is written, and those are the
// questions. The git history of a descriptor rule's line records who wrote it, and report.json
// carries that history in descriptor.exclusions, where results.sarif does not.
//
// A value report.json's suppressed note also carries goes under the key it has there, so a client
// reading this beside report.json or results.sarif finds one value under one key.
type Accepted struct {
	RuleID           string `json:"ruleId"`
	Severity         string `json:"severity" jsonschema:"the scanner's own rating, before the control's minimum severity or any signal moved it"`
	RankedSeverity   string `json:"rankedSeverity" jsonschema:"the severity this finding was ranked at, after the control's minimum severity and every signal; the one the report prints. A suppressed finding fails no gate"`
	Location         string `json:"location,omitempty"`
	Component        string `json:"component,omitempty"`
	Package          string `json:"package,omitempty"`
	Version          string `json:"version,omitempty"`
	Justification    string `json:"justification" jsonschema:"the reason recorded with the decision"`
	Expires          string `json:"expires,omitempty" jsonschema:"YYYY-MM-DD the acceptance lapses; empty means it does not"`
	Origin           string `json:"origin,omitempty" jsonschema:"saga (a rule in the descriptor), vex (a supplier's statement this project accepted), tool or scanner (an annotation in the source)"`
	Author           string `json:"author,omitempty" jsonschema:"who made an imported VEX statement"`
	Asserted         string `json:"asserted,omitempty" jsonschema:"when an imported VEX statement was made"`
	EveryVersion     bool   `json:"everyVersion,omitempty" jsonschema:"an imported VEX statement names the package by a URL with no version, so it covers every version, later ones included"`
	Source           string `json:"source,omitempty" jsonschema:"the descriptor, fragment or VEX document the decision was written in"`
	Line             int    `json:"line,omitempty" jsonschema:"for a rule in the descriptor, the line in source it starts at; report.json carries that line's git history in descriptor.exclusions[].gitHistory"`
	VEXStatus        string `json:"vexStatus,omitempty" jsonschema:"not_affected, affected or fixed; empty reads as affected"`
	VEXJustification string `json:"vexJustification,omitempty" jsonschema:"why the product is not affected, from VEX's fixed vocabulary"`
}

// Feed is an exploitability dataset the scan had loaded.
type Feed struct {
	Signal    string  `json:"signal" jsonschema:"kev, epss, dependency-health, or govulndb (the Go vulnerability database, read to find the CVE of a finding named only by a Go or GitHub advisory id)"`
	AsOf      string  `json:"asOf,omitempty" jsonschema:"the day the copy was obtained, YYYY-MM-DD; empty for a file supplied by hand"`
	Stale     bool    `json:"stale,omitempty" jsonschema:"the copy was older than the scan's maxAge when it was read"`
	Entries   int     `json:"entries,omitempty"`
	Threshold float64 `json:"threshold,omitempty" jsonschema:"the EPSS probability at or above which a finding was raised"`
	Failed    string  `json:"failed,omitempty" jsonschema:"why a lookup made during the scan did not answer in full; entries then counts what it did answer. Its signals were not checked for the rest"`
	Asked     int     `json:"asked,omitempty" jsonschema:"how many packages a lookup that failed was asked about; entries of asked answered"`
}

// SummarizeOutput is the ranked answer to "what should I fix?".
type SummarizeOutput struct {
	Total int `json:"total" jsonschema:"findings the report judged, before any priority filter; excludes suppressed"`
	// Suppressed is reported rather than hidden: an assistant that cannot see a decision was
	// made cannot tell an accepted risk from one nobody has looked at.
	Suppressed int        `json:"suppressed,omitempty" jsonschema:"findings a recorded decision took out of the ranking; not part of total"`
	Returned   int        `json:"returned"`
	Counts     Counts     `json:"counts" jsonschema:"every finding total counts, by rankedSeverity, before any priority filter"`
	Findings   []Finding  `json:"findings"`
	Accepted   []Accepted `json:"accepted,omitempty" jsonschema:"the suppressed findings with why, until when and where each decision is written, most severe first, capped at limit; report each as a decision, never as work to fix"`
	// Feeds is empty when no exploitability data was loaded, which is the answer to "was this
	// checked against KEV" and not an omission.
	Feeds []Feed `json:"feeds,omitempty" jsonschema:"exploitability datasets the scan consulted; absent means no finding was checked against KEV or EPSS"`
	Next  string `json:"next" jsonschema:"the first thing to do: of the first actions at or above minPriority in fix_list's lists for this report, the one with the highest priority, the earlier list on a tie; the action's title is quoted"`
	Note  string `json:"note,omitempty"`
}

// Counts tallies the whole report, not just what was returned. A narrowed list shouldn't make the
// rest of the backlog look like it vanished.
type Counts struct {
	Critical int `json:"critical"`
	High     int `json:"high"`
	Medium   int `json:"medium"`
	Low      int `json:"low"`
}

// defaultLimit caps a summary. An agent pays for every finding it reads, and the point of
// prioritization is that the first few are the ones that matter.
const defaultLimit = 20

// SummarizeReportTool reads a report from disk and returns it ranked.
func SummarizeReportTool(_ context.Context, _ *mcp.CallToolRequest, in SummarizeInput) (*mcp.CallToolResult, SummarizeOutput, error) {
	if in.Path == "" {
		return nil, SummarizeOutput{}, fmt.Errorf("path is required")
	}
	data, err := os.ReadFile(in.Path)
	if err != nil {
		return nil, SummarizeOutput{}, fmt.Errorf("read report: %w", err)
	}
	rep, err := sarif.FromSARIF(data)
	if err != nil {
		return nil, SummarizeOutput{}, fmt.Errorf("%s: %w", in.Path, err)
	}
	return nil, summarize(rep, actionsOf(rep), in.MinPriority, in.Limit), nil
}

// actionsOf is the fix list for a results.sarif read from disk. One entry under any name: each
// result carries the control it came from, which the grouping keys on.
func actionsOf(rep sarif.Report) []report.Action {
	return report.ActionsFor(map[string]sarif.Report{"": rep})
}

// summarize ranks, filters and truncates a report, and names the first of actions, the report's fix
// list, as the thing to do next.
func summarize(rep sarif.Report, actions []report.Action, minPriority string, limit int) SummarizeOutput {
	if limit <= 0 {
		limit = defaultLimit
	}
	out := SummarizeOutput{}

	findings := make([]Finding, 0, len(rep.Results))
	var accepted []Accepted
	for _, res := range rep.Results {
		// The same flaw from a second scanner is counted once, under the finding that names it in
		// alsoFoundBy, as the gate counts it.
		if res.Correlated() {
			continue
		}
		// A suppressed finding is a decision somebody recorded, not work to hand back. Counting it puts
		// an accepted risk into the answer to "what should I fix", where an assistant will propose
		// fixing something the owner signed off. It goes back in its own list, with the reason, which
		// is the whole content of the decision.
		if res.Suppressed() {
			out.Suppressed++
			accepted = append(accepted, acceptedFrom(res))
			continue
		}
		// Counted by the severity the finding was ranked at, as the report's bands count it and the
		// gate judges it. Counted by the scanner's rating, a floored secret would sit under medium in
		// the same answer whose verdict failed on it at high.
		switch res.RankedSeverity() {
		case sarif.SeverityCritical:
			out.Counts.Critical++
		case sarif.SeverityHigh:
			out.Counts.High++
		case sarif.SeverityMedium:
			out.Counts.Medium++
		default:
			out.Counts.Low++
		}
		if !atOrAbove(res.Priority, minPriority) {
			continue
		}
		findings = append(findings, findingFrom(rep, res))
	}
	sortFindings(findings)

	out.Total = out.Counts.Critical + out.Counts.High + out.Counts.Medium + out.Counts.Low
	out.Returned = len(findings)
	if len(findings) > limit {
		out.Note = fmt.Sprintf(
			"showing the %d highest-priority of %d matching findings; raise limit to see more",
			limit, len(findings))
		findings = findings[:limit]
		out.Returned = limit
	}
	out.Findings = findings
	sortAccepted(accepted)
	if len(accepted) > limit {
		accepted = accepted[:limit]
	}
	out.Accepted = accepted
	for _, c := range rep.Consulted {
		out.Feeds = append(out.Feeds, Feed{
			Signal: c.Signal, AsOf: c.AsOf, Stale: c.Stale, Entries: c.Entries, Threshold: c.Threshold, Failed: c.Failed, Asked: c.Asked,
		})
	}
	out.Next = nextStep(out, actions, minPriority)
	return out
}

// nextStep names what to do first: the action fix_list leads with for the same report.
//
// From the fix list rather than from the findings in the summary. The summary orders findings by
// priority, severity and score, which knows nothing of exploitation evidence or of whether a fix
// exists, so its first finding can be a flaw with no fix while fix_list leads with an upgrade
// clearing one on KEV. An assistant handed both is handed two answers, and one ranking is the only
// way not to. The action's own title also says what kind of work it is: a change to code, a
// credential to rotate, a dependency to move.
//
// Deterministic: the same report gives the same instruction, so an assistant's advice can be traced
// to a result rather than to its own reading of one.
func nextStep(out SummarizeOutput, actions []report.Action, minPriority string) string {
	if out.Total == 0 {
		return "Nothing to fix in the controls that ran."
	}
	if a, ok := firstAction(actions, minPriority); ok {
		return startWith(a)
	}
	// Findings at or above the floor and no action for any of them: every one is on a surface
	// somebody else operates, which the fix list leaves out.
	if out.Returned > 0 {
		within := ""
		if minPriority != "" {
			within = " at or above " + strings.ToUpper(minPriority)
		}
		return fmt.Sprintf("Every finding%s is on a surface somebody else operates. Report them to "+
			"whoever operates it; nothing in this project changes them.", within)
	}
	return fmt.Sprintf("Nothing at or above %s. Lower minPriority to see the %d below it.",
		strings.ToUpper(minPriority), out.Total)
}

// firstAction is the action fix_list leads with for minPriority.
//
// fix_list returns one list per kind of work, and each list's head is its first action at or above
// minPriority. The heads are compared by band, because priority is the one key that means the same
// in every list: a P1 credential comes before a P3 upgrade whichever list is returned first.
// Between heads in one band the earlier list in skald.WorkOrder leads, which is the order fix_list
// returns them in. The keys below the band do not compare across lists, which is why there are
// lists.
func firstAction(actions []report.Action, minPriority string) (report.Action, bool) {
	var first report.Action
	found := false
	for _, list := range report.ListsOf(actions) {
		for _, a := range list.Actions {
			if !atOrAbove(a.Priority, minPriority) {
				continue
			}
			if !found || bandRank(a.Priority) > bandRank(first.Priority) {
				first, found = a, true
			}
			break
		}
	}
	return first, found
}

// bandRank orders priorities, an unprioritized action below every band.
func bandRank(p string) int { return prioritization.Priority(strings.ToUpper(p)).Rank() }

// startWith is the instruction to take one action: its title and target as fix_list states them,
// where it applies, and how many findings it clears.
//
// The title is quoted because it is the action's own wording, which an assistant can find in
// fix_list, and because some titles carry a comma of their own.
func startWith(a report.Action) string {
	title := a.Title
	if a.Target != "" {
		title += " → " + a.Target
	}
	s := `Start with "` + title + `"`
	if where := placesOf(a); where != "" {
		s += " in " + where
	}
	s += ", which clears " + english.Count(a.Clears, "finding")
	// The reason it leads, where KEV or EPSS raised one of its findings. Without it the count is
	// the only fact in the sentence, and an assistant repeats it as the reason, which it is not:
	// exploitation ranks above how many findings an action clears.
	if e := a.Exploitation; e != nil && e.RuleID != "" && e.Detail != "" {
		verb := " is " // "on KEV"
		if e.Signal == "epss" {
			verb = " has " // "EPSS 0.87"
		}
		s += " and leads because " + e.RuleID + verb + e.Detail
	}
	s += ". "
	switch a.Kind {
	case skald.KindWait, skald.KindDecide:
		// Replacing, accepting and waiting are all answers here, and only one of them clears anything.
		return s + "Record an acceptance with an expiry for any finding kept, then scan again."
	default:
		return s + "Then scan again to confirm " + english.Choose(a.Clears, "it is", "they are") + " gone."
	}
}

// placesOf names where an action applies, as the console's row does: the first two places, then
// how many more. Empty for something somebody else publishes, which the title already names.
func placesOf(a report.Action) string {
	if a.Upstream {
		return ""
	}
	const named = 2
	n := min(named, len(a.Where), len(a.Locations))
	names := slices.Clone(a.Where[:n])
	if rest := len(a.Locations) - n; rest > 0 {
		names = append(names, fmt.Sprintf("%d more", rest))
	}
	return english.And(names)
}

// acceptedFrom converts a suppressed result and the decision behind it.
func acceptedFrom(res sarif.Result) Accepted {
	s := res.Suppression
	a := Accepted{
		RuleID: res.RuleID, Severity: string(res.Severity("")), RankedSeverity: string(res.RankedSeverity()),
		Location:  locationOf(res),
		Component: res.Component, Justification: s.Justification,
		Expires: s.Expires, Origin: s.Origin, Author: s.Author, Asserted: s.Asserted, EveryVersion: s.EveryVersion, Source: s.Source,
		Line: s.Line, VEXStatus: s.VEXStatus, VEXJustification: s.VEXJustification,
	}
	if p := res.Package; p != nil {
		a.Package, a.Version = p.Name, p.Version
	}
	return a
}

// sortAccepted puts the most severe first, by the severity the report prints for each, then orders by
// rule and location so two runs over one report list the decisions in the same order.
func sortAccepted(as []Accepted) {
	sort.SliceStable(as, func(i, j int) bool {
		a, b := as[i], as[j]
		if sa, sb := sarif.Severity(a.RankedSeverity).Rank(), sarif.Severity(b.RankedSeverity).Rank(); sa != sb {
			return sa > sb
		}
		if a.RuleID != b.RuleID {
			return a.RuleID < b.RuleID
		}
		return a.Location < b.Location
	})
}

// locationOf renders a result's location as file:line, or the URI alone.
func locationOf(res sarif.Result) string {
	loc := res.Location.URI
	if loc != "" && res.Location.StartLine > 0 {
		loc = fmt.Sprintf("%s:%d", loc, res.Location.StartLine)
	}
	return loc
}

// findingFrom converts a result into the shape this server returns.
//
// One conversion for every tool here, so a finding an assistant reads from a diff carries the
// same fields as one it reads from a summary. Two of these would drift, and the drift would look
// like a finding losing its remediation for a reason nobody could see.
func findingFrom(rep sarif.Report, res sarif.Result) Finding {
	loc := locationOf(res)
	f := Finding{
		Priority:       res.Priority,
		Severity:       string(res.Severity("")),
		RankedSeverity: string(res.RankedSeverity()),
		SeverityFloor:  string(res.SeverityFloor),
		Score:          res.Score,
		RuleID:         res.RuleID,
		Scanner:        res.Tool,
		Location:       loc,
		Message:        res.Message,
		HelpURI:        rep.HelpURI(res.RuleID),
		Remediation:    remediationText(rep, res),
		Action:         string(res.Remediation()),
		Component:      res.Component,
		Image:          res.Image,
		OSEndOfLife:    res.OSEndOfLife,
	}
	if p := res.Package; p != nil {
		f.Package, f.Version = p.Name, p.Version
		f.FixedVersion, f.Ecosystem, f.PURL = p.FixedVersion, p.Ecosystem, p.PURL
	}
	if r := res.Reachability; r != nil {
		f.Reachability = &Reachability{
			State: string(r.State), Analyzer: r.Analyzer, Method: r.Method,
			RankedAs: string(r.RankedAs), Symbols: r.Symbols, Programs: r.Programs, Reason: r.Reason,
		}
		// Said outright, because "unreachable" alone reads as a claim about calls, and here the function
		// is not in the program at all.
		if r.Method == sarif.MethodProgramSymbols && r.State == sarif.ReachabilityUnreachable && r.Reason == "" {
			f.Reachability.Reason = "no vulnerable function is in " + sarif.ProgramList(r.Programs)
		}
		if len(r.Paths) > 0 {
			for _, fr := range r.Paths[0].Frames {
				f.Reachability.Path = append(f.Reachability.Path, frameText(fr))
			}
		}
	}
	if s := res.Shipped; s != nil {
		f.Shipped = &Shipped{State: string(s.State), Unread: s.Unread, RankedAs: string(s.RankedAs)}
		for _, b := range s.Binaries {
			f.Shipped.Binaries = append(f.Shipped.Binaries, ShippedBinary(b))
		}
	}
	if e := res.Escalation; e != nil {
		f.Escalation = &Escalation{
			From: string(e.From), To: string(e.To), Signal: e.Signal, Detail: e.Detail, AsOf: e.AsOf, CVE: e.CVE,
		}
	}
	if c := res.Correlation; c != nil {
		for _, o := range c.AlsoFoundBy {
			f.AlsoFoundBy = append(f.AlsoFoundBy, o.Tool)
		}
	}
	return f
}

// frameText renders one call frame as package.function, with file:line when the analyzer gave it.
func frameText(fr sarif.CallFrame) string {
	name := fr.Function
	if fr.Package != "" {
		name = fr.Package + "." + fr.Function
	}
	if fr.File != "" && fr.Line > 0 {
		return fmt.Sprintf("%s (%s:%d)", name, fr.File, fr.Line)
	}
	return name
}

// remediationText returns what the scanner published about how to fix a rule.
//
// From the report rather than a lookup: scanners record their remediation in the rule, Draugr
// carries it through, and it is already on disk beside the finding. An assistant sent to a help
// URI for the same text pays a network round trip for it, and for a benchmark that URI is a
// registration form in front of a PDF. So the answer is reachable only to a reader who is not an
// assistant.
//
// Empty when it would only repeat the message, which is the common case for a scanner that gives
// no separate remediation. Repeating the finding as its own fix reads like advice and is not.
func remediationText(rep sarif.Report, res sarif.Result) string {
	rule, ok := rep.Rules[res.RuleID]
	if !ok {
		return ""
	}
	fix := strings.TrimSpace(rule.FullDescription)
	if fix == "" || fix == strings.TrimSpace(rule.ShortDescription) || fix == strings.TrimSpace(res.Message) {
		return ""
	}
	return fix
}

// atOrAbove reports whether a finding's priority clears the requested floor. An unprioritized
// finding is always kept: silently dropping findings because the Saga lacks classification
// would answer a different question than the one asked.
func atOrAbove(got, want string) bool {
	if want == "" || got == "" {
		return true
	}
	return prioritization.Priority(strings.ToUpper(got)).Rank() >=
		prioritization.Priority(strings.ToUpper(want)).Rank()
}

// sortFindings puts the most urgent first: priority, then ranked severity, then score. Ranked
// severity is what the report orders a band by, so a floored secret sorts beside the highs it was
// ranked with rather than among the mediums its scanner put it with.
func sortFindings(fs []Finding) {
	rank := map[string]int{"P1": 4, "P2": 3, "P3": 2, "P4": 1}
	sort.SliceStable(fs, func(i, j int) bool {
		a, b := fs[i], fs[j]
		if ra, rb := rank[strings.ToUpper(a.Priority)], rank[strings.ToUpper(b.Priority)]; ra != rb {
			return ra > rb
		}
		if sa, sb := sarif.Severity(a.RankedSeverity).Rank(), sarif.Severity(b.RankedSeverity).Rank(); sa != sb {
			return sa > sb
		}
		return a.Score > b.Score
	})
}

// --- scan (opt-in) ---

// ScanInput selects what to scan.
type ScanInput struct {
	Path        string `json:"path" jsonschema:"path to the Saga descriptor to scan"`
	MinPriority string `json:"minPriority,omitempty" jsonschema:"only return findings at this priority or above: p1, p2, p3 or p4"`
	Limit       int    `json:"limit,omitempty" jsonschema:"maximum findings to return; defaults to 20"`
}

// ScanOutput is the verdict plus the ranked findings behind it, and the boundary of what it
// describes.
//
// Scope is not decoration. A verdict arriving on its own reads as the answer to whatever question
// prompted the scan, and the question is usually broader than the one Draugr answers: an assistant
// asked whether a repository is safe to ship, handed a PASS, has every reason to stop. Naming the
// controls that ran and the surfaces nothing looked at makes the floor visible as a floor.
type ScanOutput struct {
	Verdict string `json:"verdict" jsonschema:"pass or fail, by the same policy the CI gate applies"`
	// FailedCaveats are why a verdict with no finding over the gate fails: what the scan did not
	// cover, of a kind the descriptor asks to fail the run on.
	FailedCaveats []report.FailedCaveat `json:"failedCaveats,omitempty" jsonschema:"gaps in the scan that the descriptor's config.gate.failOnCaveats says must fail the run; any entry makes the verdict fail even when no finding is over the gate, so report them as the reason; kind is the caveat kind, what the surface, scanner or files, and detail why"`
	// Controls that actually ran, so the caller can see the scope rather than infer it.
	Controls []string `json:"controls" jsonschema:"the controls this scan ran; nothing outside them was examined"`
	// Uncovered names surfaces the descriptor declares that no enabled control looked at.
	Uncovered []string `json:"uncovered,omitempty" jsonschema:"what this descriptor declares that the scan did not examine: a surface no enabled control looks at, or a control or target whose scanner the descriptor turns off"`
	// Unread names the dependency files in scope that no scanner took packages from, the
	// Terraform files calling a module no scanner loaded, the files the secrets scan skipped, and
	// the source files Semgrep skipped or did not finish.
	Unread []UnreadFile `json:"unread,omitempty" jsonschema:"dependency files no scanner took packages from, Terraform files calling a module no scanner loaded, Helm charts Trivy could not render, files the secrets scanner skipped, and source files Semgrep skipped or did not finish; what they declare or hold was not checked"`
	// NotChecked names the files that called for a scanner config.detect turned on and this
	// machine cannot run. The scan turned that scanner off rather than failing a control the
	// descriptor never named, so the verdict says nothing about these files.
	NotChecked []NotCheckedFiles `json:"notChecked,omitempty" jsonschema:"files whose scanner config.detect turned on and this machine cannot run, so the scan turned it off and did not check them; the verdict says nothing about them, and installing what reason names checks them on the next scan"`
	// Unexamined is the same sentence for everything no control covers at all.
	Unexamined string `json:"unexamined" jsonschema:"what a Draugr scan does not examine, whatever the verdict"`
	// Delivered names where the descriptor's publishers put the report, so a caller can point
	// the user at a file, or read it back later instead of scanning again.
	Delivered []string `json:"delivered,omitempty" jsonschema:"where this run's reports were delivered, from the descriptor's config.publishers"`
	SummarizeOutput
}

// UnreadFile is a dependency file no scanner serving a control took packages from, a file calling
// a Terraform module no scanner loaded, a file the secrets scan skipped, a .gitleaksignore whose
// entries naming a commit set nothing aside, or a source file Semgrep skipped or did not finish.
type UnreadFile struct {
	Component  string   `json:"component"`
	Repository string   `json:"repository,omitempty"`
	Path       string   `json:"path"`
	Reason     string   `json:"reason" jsonschema:"no lockfile, no pinned versions, a count of requirements not pinned or not read with their names where few, for a pom.xml a count of dependency versions not resolved or transitive dependencies not resolved, no packages read, 'not parsed:' and the parser's error, modules not loaded, 'archive extension, not read' with what to do, no files read, 'over 1 MB, not scanned' with what to do, for a .gitleaksignore a count of entries naming a commit that set nothing aside with why, or a count of rules that timed out with their ids"`
	Controls   []string `json:"controls" jsonschema:"the controls whose scanners did not read it"`
}

// NotCheckedFiles are the files in one component that called for a scanner this machine cannot
// run, the not-checked caveat `draugr scan` reports for them.
type NotCheckedFiles struct {
	Component string   `json:"component"`
	Paths     []string `json:"paths"`
	Reason    string   `json:"reason" jsonschema:"what this machine lacks, such as 'gosec needs Go', with the command that installs it where draugr tools install can"`
}

// notCheckedFiles is each caveat as the scan returns it.
func notCheckedFiles(unexamined []report.Unexamined) []NotCheckedFiles {
	var out []NotCheckedFiles
	for _, u := range unexamined {
		out = append(out, NotCheckedFiles{Component: u.Component, Paths: u.Paths, Reason: u.Why})
	}
	return out
}

// unreadFiles lists each unread file once per component, with every control that missed it.
func unreadFiles(inputs []engine.InputCoverage) []UnreadFile {
	var out []UnreadFile
	index := map[[3]string]int{}
	for _, c := range inputs {
		for _, u := range c.Unread {
			k := [3]string{c.Component, u.Repository, u.Path}
			i, ok := index[k]
			if !ok {
				i = len(out)
				index[k] = i
				out = append(out, UnreadFile{Component: c.Component, Repository: u.Repository, Path: u.Path, Reason: u.Reason})
			}
			out[i].Controls = append(out[i].Controls, c.Control)
		}
	}
	return out
}

// unexaminedNote is what a passing verdict does not mean. It is constant because the classes it
// names are constant: they are properties of what scanners do, not of any particular descriptor.
const unexaminedNote = "This verdict covers the controls above and nothing else. It does not " +
	"examine trust boundaries, whether a build context carries secrets into an image, how " +
	"credentials are passed to subprocesses, protocol assumptions, or authorization logic. If " +
	"the question was whether this is safe to ship rather than whether it passes the gate, read " +
	"the code as well."

// lookPath finds a binary as the scan's scanners will, to tell which scanner config.detect chose
// cannot run here. A var so a test can stand for a machine without a tool.
var lookPath = exec.LookPath

// scanTool builds the scan handler over reg. It's a closure rather than a bare function because
// the registry is the one thing a scan can't derive from its arguments.
func scanTool(reg *engine.Registry, mode ScanMode, cfg ConfigLoader) mcp.ToolHandlerFor[ScanInput, ScanOutput] {
	return func(ctx context.Context, req *mcp.CallToolRequest, in ScanInput) (*mcp.CallToolResult, ScanOutput, error) {
		if in.Path == "" {
			return nil, ScanOutput{}, fmt.Errorf("path is required")
		}
		// Loaded before the prompt, because the prompt describes what the descriptor asks for.
		// A question that names only a path asks the reader to approve something it has not
		// described, and the reader is usually not the person who wrote the file.
		model, err := saga.LoadFile(in.Path)
		if err != nil {
			return nil, ScanOutput{}, fmt.Errorf("load %s: %w", in.Path, err)
		}
		// The controls config.detect turns on, as `draugr scan` turns them on, before the consent
		// below describes what will run.
		detected, err := detect.Apply(model)
		if err != nil {
			return nil, ScanOutput{}, fmt.Errorf("load %s: %w", in.Path, err)
		}
		// The configuration merged in before the plan, so the consent below describes the scan that
		// will run: a controller default can enable a control, or a scanner with an effect, that the
		// descriptor alone does not.
		settings, err := cfg.apply(ctx, model)
		if err != nil {
			return nil, ScanOutput{}, err
		}
		// A scanner detect chose that this machine cannot run is turned off and its files named, by
		// the function `draugr scan` calls, so the same tree passes with the same caveat from either
		// side rather than failing a control nobody named here. After the configuration is merged, as
		// `draugr scan` orders it, so it judges the scanners that would run, and before the plan, so
		// the consent does not describe a scanner that will not run. Every control is in scope: MCP
		// has no --controls.
		turnedOff, notChecked := chosen.TurnOffUnrunnable(reg, detected, model,
			func(string) bool { return true }, lookPath)
		// The job count and the tool limits as `draugr scan` takes them from the same files. MCP has
		// no flags, so scan.* decides each one it sets.
		var limits scanpolicy.Limits
		limits.Configure(settings, nil)
		if err := limits.Check(nil); err != nil {
			return nil, ScanOutput{}, err
		}
		plan, err := planScan(reg, model)
		if err != nil {
			return nil, ScanOutput{}, fmt.Errorf("plan %s: %w", in.Path, err)
		}
		if needsApproval(mode, plan) {
			ask, err := consent(req, describeScan(plan, in.Path), refusal(mode, plan, in.Path))
			if err != nil {
				return nil, ScanOutput{}, err
			}
			if ask != nil {
				// The question, not an answer: the call ends here and the client asks it, then calls again
				// carrying the reply. Returning a result rather than blocking on one is what the protocol
				// requires from 2026-07-28, and the SDK asks on behalf of clients too old to do it themselves,
				// so this one path serves both.
				return ask, ScanOutput{}, nil
			}
		}
		// The descriptor's enrichments, loaded by the function `draugr scan` calls, so the same
		// findings rank the same from either side. Feeds from the cache only: a fetch reaches the
		// network and writes to ~/.draugr/feeds, which is more than the consent above describes,
		// and a feed that is missing fails the call rather than ranking without it. Dependency
		// health does reach the network, and the consent names it.
		exploitSettings := exploitdata.FromDescriptor(model.Config.Exploitability, exploitdata.DefaultThreshold)
		exploitSettings.CacheOnly = true
		enrichment, err := enrich.Load(ctx, exploitSettings, model.Config.DependencyHealth, os.Stderr)
		if err != nil {
			return nil, ScanOutput{}, fmt.Errorf("load exploitability data: %w", err)
		}
		feedProv := enrichment.Feeds
		// Shared for this run, as the CLI does, an assistant asking for a scan should not pay for five
		// clones of one repository either.
		pool := git.NewPool()
		defer pool.Close()
		ctx = limits.Context(git.WithPool(ctx, pool))
		run, runErr := engine.New(reg, slices.Concat(enrichment.Options, []engine.Option{
			engine.WithRevisionResolver(git.ResolveRevision),
			engine.WithTreeResolver(git.ResolveTree),
			engine.WithModuleResolver(git.ModuleRoots),
			engine.WithRegistryCredentials(registry.HasCredential),
			engine.WithScannersOff(turnedOff),
		}, limits.Options())...).Run(ctx, *model)
		if runErr != nil {
			// Say so rather than swallowing it: a partial scan that reads as complete is worse
			// than an error, because the agent will report "no findings" with confidence.
			return nil, ScanOutput{}, fmt.Errorf("scan: %w", runErr)
		}
		reports := make(map[string]sarif.Report, len(run.Controls))
		for name, cr := range run.Controls {
			reports[name] = cr.Report
		}
		// The descriptor's gate, not a fixed default. A Saga that gates licenses at critical or
		// fails on P1 says so for a reason, and an agent reporting a verdict under a policy the
		// project did not choose disagrees with the project's own CI about its own descriptor.
		failOn, band := scanpolicy.DescriptorGate(model.Config.Gate)
		verdict := scanpolicy.Policy(failOn, band, model.Config.Gate).Evaluate(reports)

		controls := make([]string, 0, len(run.Controls))
		for name := range run.Controls {
			controls = append(controls, name)
		}
		sort.Strings(controls)

		// The descriptor's reports and publishers, exactly as `draugr scan` runs them.
		//
		// An assistant scanning on someone's behalf is the case where the artifact matters most,
		// because a conversation is the least durable place a result can land: the session closes
		// and the finding is gone. A descriptor declaring `publishers: [{kind: file, dir: …}]` is
		// asking for the opposite. Honoring the controls, the exclusions and the gate from a
		// descriptor while dropping two of its blocks is also the silent no-op this project
		// refuses everywhere else.
		data := reportData(ctx, model, run, verdict, in.MinPriority, feedProv, notChecked)
		// A caveat of a kind the descriptor's gate lists fails the run, as it fails `draugr scan`, before
		// the reports are delivered, so a delivered report and this answer give one verdict.
		failedCaveats := failOnCaveats(&data)
		delivered, publishErr := deliver(ctx, model, data)

		// The run names what the prioritizer consulted; the per-control reports do not carry it.
		merged := sarif.Merge(collect(reports)...)
		merged.Consulted = run.Consulted
		out := ScanOutput{
			Verdict:         string(data.Verdict.Verdict),
			FailedCaveats:   failedCaveats,
			Controls:        controls,
			Uncovered:       append(surfaces.Uncovered(model), engine.UnservedLines(run.Unserved)...),
			Unread:          unreadFiles(run.Inputs),
			NotChecked:      notCheckedFiles(notChecked),
			Unexamined:      unexaminedNote,
			Delivered:       delivered,
			SummarizeOutput: summarize(merged, report.ActionsFor(reports), in.MinPriority, in.Limit),
		}
		// A delivery failure is returned rather than folded into the verdict: the findings are
		// real either way, and a caller told "fail" without being told the upload never happened
		// will report a scan that was filed when it was not.
		if publishErr != nil {
			return nil, out, fmt.Errorf("scan completed but publishing failed: %w", publishErr)
		}
		return nil, out, nil
	}
}

func collect(m map[string]sarif.Report) []sarif.Report {
	names := make([]string, 0, len(m))
	for k := range m {
		names = append(names, k)
	}
	sort.Strings(names) // deterministic merge order
	out := make([]sarif.Report, 0, len(m))
	for _, n := range names {
		out = append(out, m[n])
	}
	return out
}

// consentRequestID names the one question this tool asks.
//
// The client echoes it back with the answer, so it has to be stable across the two calls and
// distinct from anything else the server might ask in future.
const consentRequestID = "draugr.scan.approve"

// consent decides whether this call may scan.
//
// Returns a result to send back while the question is unanswered, and nil once it has been
// answered with a yes. Every other outcome is an error, and every one of them means no scan: a
// declined prompt, a canceled one, a client that cannot ask, an answer that does not parse. The
// failure of consent is never a scan.
//
// Asking by returning a request rather than blocking on one is what the protocol requires from
// version 2026-07-28, which forbids a server sending `elicitation/create` while it is serving a
// request. The SDK performs the round trip for clients too old to do it themselves and re-invokes
// this handler with the answer, so both generations take this one path.
//
// cannot is what a client that has no way to ask is told, after the reason it cannot answer.
func consent(req *mcp.CallToolRequest, message, cannot string) (*mcp.CallToolResult, error) {
	if req == nil || req.Params == nil {
		return nil, fmt.Errorf("scan needs approval but there is nothing to ask through; " +
			"start the server with --scan=always to run scans without asking")
	}
	// Refused here rather than left to the round trip. A client that never declared elicitation
	// cannot answer this question however it is asked, and the SDK's own failure for that case.
	// "client does not support elicitation". Is meaningless to somebody who chose --scan=ask from a
	// docs page and has no idea their client does not implement it. The way out is worth naming while
	// there is still a message to name it in.
	if req.Session != nil {
		if init := req.Session.InitializeParams(); init == nil || init.Capabilities == nil ||
			init.Capabilities.Elicitation == nil {
			return nil, fmt.Errorf("scan needs your approval, but this client can't prompt for it "+
				"(no elicitation support). %s", cannot)
		}
	}

	answer, answered := req.Params.InputResponses[consentRequestID]
	if !answered {
		// The description travels with the question. A prompt naming only a path asks somebody to
		// approve something it has not described, and the reader is rarely whoever wrote the file.
		//
		// The schema is not optional even when it asks for nothing: RequestedSchema has no omitempty, so
		// leaving it unset puts `"requestedSchema": null` on the wire, and a client holding to the spec
		// rejects the request. Which fails --scan=ask before it can ask.
		return &mcp.CallToolResult{
			InputRequests: mcp.InputRequestMap{
				consentRequestID: &mcp.ElicitParams{
					Mode:    "form",
					Message: message,
					RequestedSchema: map[string]any{
						"type":       "object",
						"properties": map[string]any{},
					},
				},
			},
		}, nil
	}

	elicited, ok := answer.(*mcp.ElicitResult)
	if !ok {
		// An answer of the wrong shape is not a yes. Reading it as one would turn a protocol
		// mismatch into an unapproved scan, the single outcome this must never produce.
		return nil, fmt.Errorf("scan approval came back in a form Draugr does not understand (%T). %s",
			answer, cannot)
	}
	if elicited.Action != "accept" {
		return nil, fmt.Errorf("scan declined")
	}
	return nil, nil
}

// refusal is what a client that cannot prompt is told instead of being asked.
//
// Under the effects mode the scan was stopped for what it does, so the refusal names each effect and
// destination and the command that runs the same scan outside the assistant. Restarting with
// --scan=always is left out there: it removes the question for every scan in the session, which is a
// larger decision than the one this scan raised.
func refusal(mode ScanMode, p scanPlan, path string) string {
	if mode == ScanEffects {
		return fmt.Sprintf("This scan does more than read a local copy:\n  %s\nRun it outside the assistant with `draugr scan %s`.",
			strings.Join(p.reasons(), "\n  "), path)
	}
	return fmt.Sprintf("Run `draugr scan %s` yourself, or restart the server with --scan=always to allow scans without asking.", path)
}

// --- check_tools ---

// CheckToolsInput optionally narrows the check to what one descriptor actually needs.
type CheckToolsInput struct {
	Path string `json:"path,omitempty" jsonschema:"path to the Saga descriptor about to be scanned; without it, every tool Draugr knows about is checked, including ones this project never runs"`
}

// ToolStatus is one external tool Draugr would execute.
type ToolStatus struct {
	Name      string `json:"name"`
	Installed bool   `json:"installed"`
	Version   string `json:"version,omitempty"`
	Path      string `json:"path,omitempty"`
	Category  string `json:"category,omitempty" jsonschema:"scanner (backs a control) or utility (supporting, e.g. git)"`
	Optional  bool   `json:"optional,omitempty" jsonschema:"absence of an optional tool fails no control; for a scanner config.detect turned on, the scan names the files it would have read as not checked"`
	// Install is the command a person would run. Draugr will not run it for you.
	Install string `json:"install,omitempty"`
}

// CheckToolsOutput is the answer to "can Draugr actually scan here?".
type CheckToolsOutput struct {
	Ready   bool         `json:"ready" jsonschema:"true when nothing required is missing"`
	Tools   []ToolStatus `json:"tools"`
	Missing []string     `json:"missing,omitempty" jsonschema:"required tools that are absent"`
	// Remedy is the single command that installs everything missing.
	Remedy string `json:"remedy,omitempty"`
	Note   string `json:"note"`
}

// checkToolsTool builds the check_tools handler, which reports which external scanners are present.
//
// This exists because of what Draugr does when one is missing: the control can't run, and a scan
// that can't run is not a pass. An assistant that hits that needs to say what's wrong and what
// fixes it. Which is a question about the machine, and answering it is free.
//
// Given a descriptor, the tools required are the ones `draugr doctor` requires for it, from the
// same function and over the same configuration, so the two cannot disagree about whether a machine
// is ready. A tool counted here and not there stops an assistant before a scan that would have run.
//
// It deliberately stops there. Draugr will not install anything on a user's behalf over MCP:
// that's a write to their machine, and their client already has a permission model for running
// commands which is stronger than anything this server could offer. Report the command; let the
// person approve it where they already approve such things.
func checkToolsTool(reg *engine.Registry, cfg ConfigLoader) mcp.ToolHandlerFor[CheckToolsInput, CheckToolsOutput] {
	return func(ctx context.Context, _ *mcp.CallToolRequest, in CheckToolsInput) (*mcp.CallToolResult, CheckToolsOutput, error) {
		required := tools.All()
		if in.Path != "" {
			model, err := saga.LoadFile(in.Path)
			if err != nil {
				return nil, CheckToolsOutput{}, fmt.Errorf("load %s: %w", in.Path, err)
			}
			detected, err := detect.Apply(model)
			if err != nil {
				return nil, CheckToolsOutput{}, fmt.Errorf("load %s: %w", in.Path, err)
			}
			if _, err := cfg.apply(ctx, model); err != nil {
				return nil, CheckToolsOutput{}, err
			}
			// A tool only a scanner detect chose needs is optional, as doctor marks it: the scan
			// turns that scanner off and names its files rather than failing, so its absence does not
			// stop a scan from running.
			required = chosen.OptionalTools(reg, detected, model, needs.Tools(reg, model))
		}
		return nil, checkTools(ctx, required), nil
	}
}

// checkTools detects each of required and says what is missing and the command that installs it.
func checkTools(ctx context.Context, required []tools.Tool) CheckToolsOutput {
	out := CheckToolsOutput{Ready: true}
	for _, t := range required {
		st := tools.Detect(ctx, t, nil, nil)
		s := ToolStatus{
			Name: t.Binary, Installed: st.Found, Version: st.Version,
			Path: st.Path, Category: t.Category, Optional: t.Optional,
		}
		if !st.Found {
			s.Install = t.InstallHint
			if !t.Optional {
				out.Ready = false
				out.Missing = append(out.Missing, t.Binary)
			}
		}
		out.Tools = append(out.Tools, s)
	}
	sort.Strings(out.Missing)

	switch {
	case len(out.Missing) > 0:
		out.Remedy = "draugr tools install " + strings.Join(out.Missing, " ")
		out.Note = "Controls backed by a missing scanner cannot run, and a scan that cannot run " +
			"reports a failure rather than a pass. Draugr will not install these for you. Run " +
			"the remedy command, or ask the user to."
	default:
		out.Note = "Everything required is present."
	}
	return out
}

// ExplainInput asks what a rule means and how to fix it.
type ExplainInput struct {
	RuleID string `json:"ruleId" jsonschema:"the rule to explain, in full or by the part that is unambiguous: 4.3.1 finds kube-bench/cis/4.3.1"`
	Path   string `json:"path" jsonschema:"path to a results.sarif produced by draugr scan"`
}

// ExplainOutput is what the scan already recorded about a rule.
type ExplainOutput struct {
	RuleID      string   `json:"ruleId"`
	Description string   `json:"description,omitempty" jsonschema:"what the check is, in full rather than the truncated line a report shows"`
	Remediation string   `json:"remediation,omitempty" jsonschema:"how to fix it, as the scanner published it"`
	HelpURI     string   `json:"helpUri,omitempty"`
	FoundIn     []string `json:"foundIn,omitempty" jsonschema:"where this rule fired, capped"`
	Note        string   `json:"note,omitempty"`
}

// ExplainRuleTool answers what a finding means and what to change.
//
// A rule id and a truncated line is enough to rank a finding and not enough to decide anything.
// The answer is already in the report: scanners publish remediation text and Draugr records it.
// Without this an assistant is left to fetch a help URI, a network round trip for text on disk,
// and for a benchmark a registration form in front of a PDF, which is not an answer at all.
func ExplainRuleTool(_ context.Context, _ *mcp.CallToolRequest, in ExplainInput) (*mcp.CallToolResult, ExplainOutput, error) {
	if in.RuleID == "" || in.Path == "" {
		return nil, ExplainOutput{}, fmt.Errorf("ruleId and path are both required")
	}
	data, err := os.ReadFile(in.Path)
	if err != nil {
		return nil, ExplainOutput{}, fmt.Errorf("read report: %w", err)
	}
	rep, err := sarif.FromSARIF(data)
	if err != nil {
		return nil, ExplainOutput{}, fmt.Errorf("%s: %w", in.Path, err)
	}

	id, rule, err := matchRule(rep, in.RuleID)
	if err != nil {
		return nil, ExplainOutput{}, err
	}
	out := ExplainOutput{
		RuleID:      id,
		Description: strings.TrimSpace(rule.ShortDescription),
		Remediation: strings.TrimSpace(rule.FullDescription),
		HelpURI:     rule.HelpURI,
		FoundIn:     locationsOf(rep, id),
	}
	if out.Remediation == out.Description {
		// Repeating the check as its own fix reads like advice and is not.
		out.Remediation = ""
	}
	if out.Remediation == "" {
		out.Note = "this scanner published no remediation for the rule; helpUri is where it documents it"
	}
	return nil, out, nil
}

// matchRule finds the rule a query names: exactly first, then by suffix.
//
// A reader, or an assistant relaying one, retypes the part that identifies the check rather than
// the namespace in front of it. An ambiguous abbreviation lists what it could have meant instead
// of choosing: picking one would explain a rule nobody asked about, and the caller would have no
// way to tell.
func matchRule(rep sarif.Report, query string) (string, sarif.Rule, error) {
	if rule, ok := rep.Rules[query]; ok {
		return query, rule, nil
	}
	var matched []string
	for id := range rep.Rules {
		if strings.HasSuffix(id, "/"+query) || strings.EqualFold(id, query) || report.NamesRule(id, query) {
			matched = append(matched, id)
		}
	}
	sort.Strings(matched)
	switch len(matched) {
	case 0:
		return "", sarif.Rule{}, fmt.Errorf("no rule %q in this report, only rules this scan "+
			"reported are here, and the id is the one in a finding's ruleId", query)
	case 1:
		return matched[0], rep.Rules[matched[0]], nil
	default:
		return "", sarif.Rule{}, fmt.Errorf("%q matches %s. Name one of them",
			query, strings.Join(matched, ", "))
	}
}

// locationsOf lists where a rule fired, deduplicated and capped.
func locationsOf(rep sarif.Report, id string) []string {
	const most = 5
	seen := map[string]bool{}
	var out []string
	total := 0
	for _, res := range rep.Results {
		if res.RuleID != id || res.Location.URI == "" || seen[res.Location.URI] {
			continue
		}
		seen[res.Location.URI] = true
		total++
		if len(out) < most {
			out = append(out, res.Location.URI)
		}
	}
	if total > most {
		out = append(out, fmt.Sprintf("and %d more", total-most))
	}
	return out
}

// FixListInput asks what to do about a report.
type FixListInput struct {
	Path string `json:"path" jsonschema:"path to a results.sarif produced by draugr scan"`
	// Limit is per list, as the console's --top is: a cut across the lists would spend its rows on
	// whichever kind of work comes first and leave the others with none.
	//
	// No cap by default. The console's three rows per list are for a screen; an assistant has no
	// screen, and it reads a short list as the whole of what matters. Actions inside one band often
	// tie on every key, so a cut falls at an arbitrary place among them. The actions are returned
	// without their findings, so every list whole is small next to what a summary of the findings
	// costs.
	Limit int `json:"limit,omitempty" jsonschema:"maximum actions per list, except the image list, which is never cut; every action when omitted"`
	// Kind narrows the answer to one list, the way the console shows a list per kind of work. Asked
	// what a developer should change first, the code list answers it.
	Kind string `json:"kind,omitempty" jsonschema:"only the list for one kind of work: image (update an image the descriptor says somebody else builds), bump (upgrade a dependency), code (change the application's code or its server's configuration), infrastructure (change infrastructure code or a live setting), credential (remove and rotate a committed secret), wait (for somebody else's release) or decide (accept or replace, e.g. a license). Omit for every list"`
}

// FixListOutput is the work a report implies, rather than the findings in it, as the lists the
// console's "What to do" prints: one per kind of work.
//
// The counts mean what the console's headings mean: Clears is what the actions returned clear, each
// finding counted once, and the totals say what the limit left out.
type FixListOutput struct {
	Lists  []FixList `json:"lists" jsonschema:"one list per kind of work, ordered image, bump, code, infrastructure, credential, wait, decide; a kind with no action has no list"`
	Clears int       `json:"clears" jsonschema:"findings the returned actions clear between them, each counted once"`
	// TotalActions and TotalClears are every list whole, so a reply can say how much the actions
	// returned leave.
	TotalActions int    `json:"totalActions" jsonschema:"actions in every list, including any a limit left out"`
	TotalClears  int    `json:"totalClears" jsonschema:"findings the actions in every list clear between them, each counted once"`
	Note         string `json:"note,omitempty"`
}

// FixList is one kind of work's actions, the way the console prints one of its lists.
//
// Lists rather than one sequence because the ranking cannot weigh one kind of work against another
// inside a band. Its keys there are exploitation evidence, then severity, then count, and only a
// published CVE carries exploitation evidence, so a single sequence puts every exploited dependency
// above every flaw in the project's own code, and the two are different people's work.
type FixList struct {
	Kind skald.ActionKind `json:"kind" jsonschema:"image, bump, code, infrastructure, credential, wait or decide"`
	Name string           `json:"name" jsonschema:"the list's name as the console prints it"`
	// Actions are the list's actions, or its first Limit when one is set.
	Actions      []report.Action `json:"actions" jsonschema:"things to do, most urgent first: by priority, then exploitation, then severity, then how many findings each clears"`
	TotalActions int             `json:"totalActions" jsonschema:"actions in this list, including any a limit left out"`
	TotalClears  int             `json:"totalClears" jsonschema:"findings this list's actions clear between them, each counted once"`
}

// FixListTool answers "what should I do" with actions rather than findings.
//
// One remediation usually clears many findings: eight vulnerabilities in one library are one
// upgrade, and every package inside an image somebody else publishes is one newer image. An
// assistant handed the findings has to work that out for itself, and will do it differently each
// time, so this is report.ActionsFor, the grouping the terminal prints and report.json records,
// split by report.ListsOf into the console's lists. Each result in results.sarif names the control
// that found it, which the grouping keys on.
func FixListTool(_ context.Context, _ *mcp.CallToolRequest, in FixListInput) (*mcp.CallToolResult, FixListOutput, error) {
	if in.Path == "" {
		return nil, FixListOutput{}, fmt.Errorf("path is required")
	}
	data, err := os.ReadFile(in.Path)
	if err != nil {
		return nil, FixListOutput{}, fmt.Errorf("read report: %w", err)
	}
	rep, err := sarif.FromSARIF(data)
	if err != nil {
		return nil, FixListOutput{}, fmt.Errorf("%s: %w", in.Path, err)
	}

	actions := actionsOf(rep)
	if in.Kind != "" {
		kind := skald.ActionKind(in.Kind)
		if kind.ListName() == "" {
			return nil, FixListOutput{}, fmt.Errorf("kind %q is not one of %s", in.Kind, kindNames())
		}
		actions = slices.DeleteFunc(actions, func(a skald.Action) bool { return a.Kind != kind })
	}
	out := FixListOutput{TotalActions: len(actions), TotalClears: report.Cleared(actions), Lists: []FixList{}}
	var shown []report.Action
	cut := false
	for _, l := range report.ListsOf(actions) {
		list := FixList{Kind: l.Kind, Name: l.Kind.ListName(), TotalActions: len(l.Actions),
			TotalClears: report.Cleared(l.Actions), Actions: l.Actions}
		// The images somebody else builds are never cut, as the console never cuts them: each is a
		// whole image, and the list exists so the largest reductions are not left out.
		if in.Limit > 0 && len(list.Actions) > in.Limit && l.Kind != skald.KindImage {
			list.Actions, cut = list.Actions[:in.Limit], true
		}
		// Without their findings. The most urgent actions of a real project carry hundreds of them,
		// many times the size of the list itself, and an assistant asking what to do is answered by
		// the counts. report.json names them by fingerprint, and results.sarif holds each one.
		for i := range list.Actions {
			shown = append(shown, list.Actions[i])
			list.Actions[i].Fingerprints = nil
		}
		out.Lists = append(out.Lists, list)
	}
	out.Clears = report.Cleared(shown)
	switch {
	case cut && in.Kind != "":
		out.Note = fmt.Sprintf(
			"showing the %d most urgent of %d actions; omit limit to see every one", in.Limit, len(actions))
	case cut:
		out.Note = fmt.Sprintf("showing up to %s from each list, most urgent first; a list's "+
			"totalActions counts the rest; omit limit to see every one", english.Count(in.Limit, "action"))
	}
	return nil, out, nil
}

// DiffInput compares two reports.
type DiffInput struct {
	BasePath string `json:"basePath" jsonschema:"path to the results.sarif from the base revision"`
	HeadPath string `json:"headPath" jsonschema:"path to the results.sarif from the revision being proposed"`
	// FailOnNew mirrors the flag CI uses, so an assistant can ask the question the pipeline
	// will ask rather than a different one.
	FailOnNew string `json:"failOnNew,omitempty" jsonschema:"the threshold CI passes to draugr diff --fail-on-new: a priority band (P1-P4), which folds in the component's declared exposure and criticality, or a severity (critical, high, medium, low), compared with each new finding's rankedSeverity. Pass it whenever CI has one; without it only the gate the base scan recorded applies"`
	Limit     int    `json:"limit,omitempty" jsonschema:"maximum findings to return in each list; defaults to 20"`
}

// DiffOutput says what a change introduced and what it resolved.
type DiffOutput struct {
	NewCount   int `json:"newCount" jsonschema:"findings present in head and absent from base"`
	FixedCount int `json:"fixedCount" jsonschema:"findings present in base and absent from head"`
	MovedCount int `json:"movedCount,omitempty" jsonschema:"findings in both scans under a different component, as splitting or renaming a component reports them; neither new nor fixed, and no gate reads them"`
	// RerankedCount is reported because a change that only declares context, or brings in a
	// signal, moves bands and nothing else; an assistant given new and fixed alone would say the
	// change did nothing.
	RerankedCount int `json:"rerankedCount,omitempty" jsonschema:"findings in both scans, in the same component, whose priority band changed (declared exposure or criticality, an exploitation signal, a reachability verdict); neither new nor fixed, and no gate reads them"`
	RaisedCount   int `json:"raisedCount,omitempty" jsonschema:"of rerankedCount, the findings the head ranks more urgent than the base did"`
	// InMoreFilesCount is reported because such a flaw is in neither NewCount nor FixedCount, and a
	// change that only adds a second copy of a vulnerable package would read as having done nothing.
	InMoreFilesCount int `json:"inMoreFilesCount,omitempty" jsonschema:"findings in both scans that the change put in another file too, as adding a vulnerable package to a second lockfile does; not new, and no gate reads them"`
	// New is what the change introduced, most urgent first, carrying the same remediation and
	// package detail a summary does.
	New []Finding `json:"new,omitempty"`
	// Fixed is named rather than only counted, because it is the half of a change worth saying
	// out loud and an assistant summarizing a diff has nothing else to praise.
	Fixed       []Finding     `json:"fixed,omitempty"`
	InMoreFiles []InMoreFiles `json:"inMoreFiles,omitempty" jsonschema:"the findings inMoreFilesCount counts, most urgent first, with the files the change put each in"`
	// NotComparedCount and Excused are what a count of new and fixed findings leaves out, and a
	// change that hides a finding shows up in one of them.
	NotComparedCount int       `json:"notComparedCount,omitempty" jsonschema:"findings in base that head did not look for, because the change turned off or narrowed their control, or it could not run; they are not fixed"`
	ExcusedCount     int       `json:"excusedCount,omitempty" jsonschema:"new findings set aside by an exclusion this change adds; not in newCount, and the gate counts them as new until the exclusion merges"`
	Excused          []Finding `json:"excused,omitempty" jsonschema:"the findings excusedCount counts"`
	// WouldFail is absent only where no gate was asked for and nothing else fails the comparison, so
	// an assistant never has to read a missing field as a pass.
	WouldFail   *bool    `json:"wouldFail,omitempty" jsonschema:"whether draugr diff would fail this change. A control that could not run in head fails it. With a gate, so does a new finding that meets it, a control the change turns off or narrows, or an edited file that can set findings aside. Absent when there is no gate and every control ran"`
	Reason      string   `json:"reason,omitempty" jsonschema:"why it would fail, in the words draugr diff exits with"`
	Notes       []string `json:"comparisonNotes,omitempty" jsonschema:"notes on the comparison: where the base's gate or descriptor overrides the change's, controls that could not run or read every file, and uncommitted files that were not compared"`
	GateApplied string   `json:"gateApplied,omitempty" jsonschema:"the threshold for new findings: failOnNew, or the gate the base scan recorded when failOnNew was not given"`
	Note        string   `json:"note,omitempty"`
}

// InMoreFiles is a flaw the base already counted that the change put in another file.
type InMoreFiles struct {
	Finding    Finding  `json:"finding"`
	AddedFiles []string `json:"addedFiles" jsonschema:"the files only the head scan has it in, at most limit of them"`
	BaseFiles  []string `json:"baseFiles" jsonschema:"the files the base scan had it in, at most limit of them"`
	// The counts are of every file, since a list cut at the limit reads as the whole of it.
	AddedFilesCount int `json:"addedFilesCount" jsonschema:"how many files only the head scan has it in"`
	BaseFilesCount  int `json:"baseFilesCount" jsonschema:"how many files the base scan had it in"`
}

// DiffReportsTool compares two scans and reports what the change introduced.
//
// The question in a coding session is almost never "what is wrong with this repository". It is
// "did what I just wrote make it worse". A project with two hundred inherited findings answers the
// first question the same way before and after a change, which tells an assistant nothing about
// the change. This is the same comparison `draugr diff` makes, so the answer an assistant gives
// and the answer the pull request gate gives cannot differ.
func DiffReportsTool(ctx context.Context, _ *mcp.CallToolRequest, in DiffInput) (*mcp.CallToolResult, DiffOutput, error) {
	if in.BasePath == "" || in.HeadPath == "" {
		return nil, DiffOutput{}, fmt.Errorf("basePath and headPath are both required")
	}
	base, err := readSARIF(in.BasePath)
	if err != nil {
		return nil, DiffOutput{}, err
	}
	head, err := readSARIF(in.HeadPath)
	if err != nil {
		return nil, DiffOutput{}, err
	}

	limit := in.Limit
	if limit <= 0 {
		limit = defaultLimit
	}
	judged := changegate.Options{Typed: in.FailOnNew != ""}
	if in.FailOnNew != "" {
		// Either vocabulary, the same as the flag it mirrors. An assistant asking "would CI fail"
		// has to be able to ask it the way the pipeline asks it, and most pipelines gate on a band.
		kind, value, err := saga.ParseGate(in.FailOnNew)
		if err != nil {
			return nil, DiffOutput{}, fmt.Errorf("failOnNew: %w", err)
		}
		if kind == saga.GateSeverity {
			judged.FailOn = sarif.Severity(value)
		} else {
			judged.FailOnPriority = value
		}
	}
	// The verdict `draugr diff` gives: held to the base's descriptor and files, and failing where a
	// control could not run.
	verdict, err := changegate.Judge(ctx, in.BasePath, base, in.HeadPath, head, judged)
	if err != nil {
		return nil, DiffOutput{}, err
	}
	// Without its digest the notes leave out how to trust the change over the base. That is for a
	// person to decide, and the failing pipeline prints it to them.
	verdict.Held.Digest = ""
	failure := changegate.Failure(verdict)
	res := verdict.Counted()
	rules := sarif.Report{Rules: res.Rules}

	out := DiffOutput{NewCount: len(res.New), FixedCount: len(res.Fixed), MovedCount: len(res.Moved),
		RerankedCount: len(res.Reranked), NotComparedCount: len(res.Held.Unscanned) + len(res.NotCompared),
		ExcusedCount: len(res.Held.SelfAccepted), InMoreFilesCount: len(res.InMoreFiles)}
	for _, r := range res.Reranked {
		if r.Raised() {
			out.RaisedCount++
		}
	}
	out.New = findingsFrom(rules, res.New, limit)
	out.Fixed = findingsFrom(rules, res.Fixed, limit)
	for _, f := range res.Held.SelfAccepted[:min(limit, len(res.Held.SelfAccepted))] {
		out.Excused = append(out.Excused, findingFrom(rules, f))
	}
	for _, m := range res.InMoreFiles[:min(limit, len(res.InMoreFiles))] {
		out.InMoreFiles = append(out.InMoreFiles, InMoreFiles{
			Finding:    findingFrom(rules, m.Result),
			AddedFiles: m.Added[:min(limit, len(m.Added))], BaseFiles: m.Base[:min(limit, len(m.Base))],
			AddedFilesCount: len(m.Added), BaseFilesCount: len(m.Base)})
	}
	if res.Gate.Stated() || failure != nil {
		fails := failure != nil
		out.WouldFail = &fails
		out.GateApplied = cmp.Or(res.Gate.FailOnPriority, string(res.Gate.FailOn))
	}
	if failure != nil {
		out.Reason = failure.Error()
	}
	if note := res.Gate.BaseNote(); note != "" {
		out.Notes = append(out.Notes, note)
	}
	out.Notes = append(out.Notes, slices.Concat(res.Held.Notes(), res.UnrunNotes(), res.LeftOutNotes())...)
	if note := res.UnreadNote(); note != "" {
		out.Notes = append(out.Notes, note)
	}
	if len(res.New) > limit {
		out.Note = fmt.Sprintf("showing the %d most urgent of %d new findings; raise limit to see more",
			limit, len(res.New))
	}
	return nil, out, nil
}

// readSARIF loads a report, saying which path failed rather than only that one did.
func readSARIF(path string) (sarif.Report, error) {
	// #nosec G304 -- the report to read is an argument of the tool call, and a caller that can
	// reach this server can already read its own files. Refusing a path they named would make
	// every read-a-report tool useless for the case it exists for.
	data, err := os.ReadFile(path)
	if err != nil {
		return sarif.Report{}, fmt.Errorf("read %s: %w", path, err)
	}
	rep, err := sarif.FromSARIF(data)
	if err != nil {
		return sarif.Report{}, fmt.Errorf("%s: %w", path, err)
	}
	return rep, nil
}

// findingsFrom converts results into the shape this server returns everywhere, capped.
func findingsFrom(rules sarif.Report, results []sarif.Result, limit int) []Finding {
	out := make([]Finding, 0, min(len(results), limit))
	for _, res := range results {
		if res.Suppressed() {
			continue
		}
		if len(out) == limit {
			break
		}
		out = append(out, findingFrom(rules, res))
	}
	return out
}

// SurveyRequest is one surveyor and what to point it at.
type SurveyRequest struct {
	Surveyor string `json:"surveyor" jsonschema:"which surveyor to run; list_surveyors names them"`
	Ref      string `json:"ref,omitempty" jsonschema:"what to survey: a Kubernetes namespace, a GitHub organization, a GitLab group, an Azure DevOps project"`
}

// SurveyInput asks one or more surveyors what is out there.
type SurveyInput struct {
	// Surveys is a list because an application is rarely one surface. The repositories in an
	// organization and the images running in a namespace are the same application described twice,
	// and merging them into one descriptor is the point. Running them separately gives two
	// descriptors that each look complete.
	Surveys []SurveyRequest `json:"surveys" jsonschema:"the surveyors to run; results merge into one descriptor"`
	Name    string          `json:"name,omitempty" jsonschema:"project name for the descriptor"`
	Version string          `json:"version,omitempty" jsonschema:"release version for the descriptor; omitted when empty"`
}

// SurveyOutput is a descriptor to look at, not a file that appeared on disk.
type SurveyOutput struct {
	// Saga is the descriptor as YAML, for the caller to show, edit and write itself.
	Saga string `json:"saga" jsonschema:"the descriptor this survey produced, as YAML"`
	// Components names what was found, so a caller can say what it discovered without parsing.
	Components []string `json:"components,omitempty"`
	// Controls are the ones the discovered surface turned on.
	Controls []string `json:"controls,omitempty"`
	Note     string   `json:"note,omitempty"`
	// Warning carries what the survey could not reach. A survey that half worked and reads as
	// complete is the failure worth naming: the descriptor looks finished and is not.
	Warning string `json:"warning,omitempty"`
}

// SurveyTool discovers a surface and returns a descriptor for it.
//
// It returns the descriptor rather than writing one. A tool that writes a file is a tool that has
// to ask first, and merging into an existing descriptor carries decisions. Which exposure wins,
// what a narrower scope means. That belong with the person who owns the file. Handing back YAML
// lets an assistant show it, validate it with validate_saga, and let a human decide where it goes.
//
// Writing a descriptor by hand from get_saga_schema is the alternative, and it is guesswork about
// a live system: which namespaces exist, which images are actually running, at which digest.
func SurveyTool(reg *surveyor.Registry) mcp.ToolHandlerFor[SurveyInput, SurveyOutput] {
	return func(ctx context.Context, _ *mcp.CallToolRequest, in SurveyInput) (*mcp.CallToolResult, SurveyOutput, error) {
		if len(in.Surveys) == 0 {
			return nil, SurveyOutput{}, fmt.Errorf("surveys is required, list_surveyors names them")
		}
		requests := make([]surveyor.Request, 0, len(in.Surveys))
		for _, s := range in.Surveys {
			if s.Surveyor == "" {
				return nil, SurveyOutput{}, fmt.Errorf("each survey needs a surveyor, list_surveyors names them")
			}
			requests = append(requests, surveyor.Request{
				Surveyor: s.Surveyor,
				Scope:    plugin.SurveyScope{Ref: s.Ref},
			})
		}
		out := SurveyOutput{}
		// Reading frag after err is the contract, as the comment under the call says, and what the
		// rule below would otherwise flag.
		// nosemgrep: trailofbits.go.invalid-usage-of-modified-variable.invalid-usage-of-modified-variable
		frag, err := reg.Run(ctx, requests)
		if err != nil {
			// Run returns what it did gather alongside the error, so a survey that lost one source is still
			// worth handing back, with the loss named, because a descriptor that is missing half a cluster
			// looks exactly like one for a smaller cluster.
			if len(frag.Components) == 0 {
				return nil, SurveyOutput{}, fmt.Errorf("survey: %w", err)
			}
			out.Warning = "the survey did not complete; this descriptor may be missing part of " +
				"the surface: " + err.Error()
		}

		name := in.Name
		if name == "" && len(in.Surveys) == 1 {
			name = in.Surveys[0].Ref
		}
		if name == "" {
			name = "unnamed"
		}
		model := saga.Model{Project: name, Release: saga.Release{Version: in.Version}}
		surveyor.Apply(&model, frag)
		// Without this the descriptor declares images and enables nothing to look at them, a scan that
		// examines nothing and passes, which is the verdict this project is otherwise careful never to
		// produce.
		out.Controls = surfaces.EnableControls(&model, frag.Components)

		data, err := saga.Marshal(&model)
		if err != nil {
			return nil, SurveyOutput{}, fmt.Errorf("render descriptor: %w", err)
		}
		out.Saga = string(data)
		for _, c := range model.Components {
			out.Components = append(out.Components, c.Name)
		}
		out.Note = "not written to disk, validate it with validate_saga, then write it where the " +
			"project keeps its descriptor"
		return nil, out, nil
	}
}

// ListSurveyorsOutput names what can be discovered.
type ListSurveyorsOutput struct {
	Surveyors []SurveyorInfo `json:"surveyors"`
	Hint      string         `json:"hint"`
}

// SurveyorInfo is one surveyor and what it finds.
type SurveyorInfo struct {
	Name     string   `json:"name"`
	Provides []string `json:"provides" jsonschema:"what it discovers: repositories, images, hosts"`
}

// ListSurveyorsTool names the surveyors this build has.
//
// From the registry rather than a list written here, so a surveyor added to Draugr is reachable
// without anyone remembering to mention it in two places.
func ListSurveyorsTool(reg *surveyor.Registry) mcp.ToolHandlerFor[struct{}, ListSurveyorsOutput] {
	return func(_ context.Context, _ *mcp.CallToolRequest, _ struct{}) (*mcp.CallToolResult, ListSurveyorsOutput, error) {
		out := ListSurveyorsOutput{
			Hint: "run one with survey, then validate_saga the descriptor it returns. Each reads " +
				"a live system with whatever credentials this machine already has: a kubeconfig, " +
				"GITHUB_TOKEN, GITLAB_TOKEN, AZURE_DEVOPS_EXT_PAT.",
		}
		for _, name := range reg.Names() {
			s, ok := reg.Get(name)
			if !ok {
				continue
			}
			info := SurveyorInfo{Name: name}
			for _, k := range s.Info().Provides {
				info.Provides = append(info.Provides, string(k))
			}
			out.Surveyors = append(out.Surveyors, info)
		}
		return nil, out, nil
	}
}

// kindNames lists the kinds fix_list accepts, in the order the console shows its lists.
func kindNames() string {
	names := make([]string, len(skald.WorkOrder))
	for i, k := range skald.WorkOrder {
		names[i] = string(k)
	}
	return strings.Join(names, ", ")
}
