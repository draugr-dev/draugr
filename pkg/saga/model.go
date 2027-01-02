package saga

import (
	"bytes"
	"fmt"
	"maps"
	"net/url"
	"path"
	"reflect"
	"slices"
	"strings"
	"time"

	"github.com/draugr-dev/draugr/pkg/sarif"
	"gopkg.in/yaml.v3"
)

// Model is a parsed Saga descriptor, the declarative account of an application's security surface
// plus the controller configuration that drives a scan.
type Model struct {
	// Project is which project this descriptor describes, and the name a platform files its runs
	// under. Lowercase letters, digits and dashes.
	Project string  `yaml:"project,omitempty"`
	Release Release `yaml:"release,omitempty"`
	Config  Config  `yaml:"config,omitempty"`
	// Clusters are the Kubernetes clusters the components run on, each declared once by a name the
	// components' `kubernetes:` entries refer to.
	Clusters map[string]Cluster `yaml:"clusters,omitempty"`
	// Accounts are the cloud accounts the components run in, each declared once by a name the
	// components' `cloud:` entries refer to.
	Accounts   map[string]Account `yaml:"accounts,omitempty"`
	Components []Component        `yaml:"components,omitempty"`
	Fragments  []FragmentRef      `yaml:"fragments,omitempty"`
	References []Reference        `yaml:"references,omitempty"`

	// clusterConflicts records a cluster name two documents defined differently, found while
	// fragments merged, for Validate to refuse. Merging keeps the first definition and carries on,
	// so every conflict is reported at once rather than one per run.
	clusterConflicts []string
	// accountConflicts is clusterConflicts for accounts.
	accountConflicts []string
	// textWarnings names each value written unquoted where a field takes text, in this file and in
	// the fragments merged into it, for a run and `draugr validate` to print.
	textWarnings []string
	// substituted holds each pipeline variable a `${{ }}` reference in this file, or in a fragment
	// merged into it, was replaced with, by name, for AsWritten to put the references back.
	substituted map[string]string
}

// AsWritten is value with each pipeline variable a `${{ NAME }}` reference put into it written back
// as the reference, in every string it holds, at any depth of a setting's maps and lists. Values of
// other types, and a model that substituted nothing, are returned as they are.
//
// For what a run records about a descriptor rather than what it runs. A pipeline sets its variables
// for each job, so a value substituted from one, a path under a fresh temporary directory, differs
// from one scan to the next while the descriptor is unchanged, and a pull request cannot change it.
// The reference is what the descriptor wrote and what a change to it would change. Where a literal
// happens to equal a variable's value it reads as the reference too, which names the same setting
// in that pipeline.
func (m *Model) AsWritten(value any) any {
	if len(m.substituted) == 0 {
		return value
	}
	// Longest value first, so a value that holds another is put back whole; by name among equals,
	// so two runs put back the same references.
	names := make([]string, 0, len(m.substituted))
	for name, v := range m.substituted {
		if v != "" {
			names = append(names, name)
		}
	}
	slices.SortFunc(names, func(a, b string) int {
		if d := len(m.substituted[b]) - len(m.substituted[a]); d != 0 {
			return d
		}
		return strings.Compare(a, b)
	})
	var written func(v any) any
	written = func(v any) any {
		switch v := v.(type) {
		case string:
			for _, name := range names {
				v = strings.ReplaceAll(v, m.substituted[name], "${{ "+name+" }}")
			}
			return v
		case ControllerSettings:
			out := make(ControllerSettings, len(v))
			for k, item := range v {
				out[k] = written(item)
			}
			return out
		case map[string]any:
			out := make(map[string]any, len(v))
			for k, item := range v {
				out[k] = written(item)
			}
			return out
		case []any:
			out := make([]any, len(v))
			for i, item := range v {
				out[i] = written(item)
			}
			return out
		case []string:
			out := make([]string, len(v))
			for i, item := range v {
				out[i] = written(item).(string)
			}
			return out
		}
		return v
	}
	return written(value)
}

// SettingsAsWritten is AsWritten for a control's settings, nil where s is.
func (m *Model) SettingsAsWritten(s ControllerSettings) ControllerSettings {
	if s == nil {
		return nil
	}
	out, _ := m.AsWritten(s).(ControllerSettings)
	return out
}

// TextWarnings names each value YAML reads as a number or a boolean that the descriptor, or a
// fragment merged into it, wrote unquoted in a field that takes text. The value loads as written,
// and each warning says how to quote it.
func (m *Model) TextWarnings() []string { return m.textWarnings }

// Release identifies what is being assessed. Its version, and nothing else: what a release is
// called is the project's name, and naming it twice let a descriptor state two.
//
// Optional. A version labels the reports and the VEX product identifier, and nothing a scan finds
// or decides depends on it, so a descriptor without one scans the same code to the same verdict.
type Release struct {
	Version string `yaml:"version,omitempty"`
}

// ProjectName is which project this descriptor describes.
//
// Kept as an accessor now that it reads one field, because every call site went through it and the
// field it used to fall back to was removed in one place rather than in thirty.
func (m *Model) ProjectName() string { return m.Project }

// Config holds global, per-controller configuration. Each controller's config tree is
// free-form (scanner-specific keys live under it); use ControllerEnabled to read the
// common "enabled" flag.
type Config struct {
	// Controls is the per-control configuration: which of them run, and what each is told.
	//
	// Named for what a reader meets everywhere else. `draugr controls` lists them, the catalog
	// names them, every concept behind a `?` calls them controls, and `config.gate.controls`
	// seventeen lines from here already did. A controller is the Go type that plans the jobs, and
	// that word belongs in the code rather than in the file people write.
	Controls map[string]ControllerSettings `yaml:"controls,omitempty"`

	// Detect turns on the controls and scanners the repositories' files call for, the ones `draugr
	// scan .` turns on for the same files with no descriptor: sca, secrets and sast always, then
	// gosec and govulncheck for a go.mod, iac for a Dockerfile or other infrastructure file, and the
	// dependency scanners for the files only they read.
	//
	// Controls laid over what was detected rather than instead of it. A control written under
	// Controls is set as written, so `sast: {enabled: false}` turns sast off and settings under iac
	// apply, and every control the descriptor does not name stays as detected.
	//
	// Off unless written. A descriptor without it runs the controls it names and nothing else, which
	// is what every descriptor written before this field meant, including one that names none at
	// all because it only imports another tool's results.
	//
	// Read from the repositories on this machine. A repository named by a remote URL is fetched only
	// once the scan runs, after the controls are decided, so detect does not read it and the run
	// names it as unread rather than leaving the reader to wonder why a control it called for is off.
	Detect bool `yaml:"detect,omitempty"`

	// ControlSources names the fragments each control setting arrived from, keyed
	// "control.option", for the settings FragmentControlOptions admits, and the configuration file
	// behind each control default that reached the descriptor, keyed by the setting's dotted path,
	// as "secrets.gitleaks.history".
	//
	// A descriptor's own values are not listed: they came from the file in front of the reader.
	// What this answers is which included file expects an identity nobody reading the descriptor
	// declared, which is the attribution that makes carrying the setting in a fragment safe, and
	// which file outside the repository set a value the descriptor does not hold.
	//
	// Never written by hand, so it is not part of the descriptor's schema.
	ControlSources map[string][]string `yaml:"-" json:"-"`

	// Controllers is the older spelling, still read so no descriptor breaks.
	//
	// Deprecated: write `controls`. Folded into Controls when a descriptor loads, so nothing else
	// has to know both names.
	Controllers map[string]ControllerSettings `yaml:"controllers,omitempty"`
	// Publishers are the destinations that rendered reports are delivered to.
	Publishers []PublisherConfig `yaml:"publishers,omitempty"`
	// Gate tunes the pass/fail thresholds. Policy belongs in the descriptor rather than in a
	// flag every pipeline has to remember to pass.
	Gate *GateConfig `yaml:"gate,omitempty"`
	// Exclude suppresses findings that match, with a stated reason. Suppressed findings are still
	// reported. They just stop counting toward the verdict.
	Exclude []ExcludeRule `yaml:"exclude,omitempty"`
	// VEX names the author and product for a generated VEX document (`--report vex`). Optional;
	// without it Draugr falls back to the release, which produces a valid document rather than a
	// publishable one.
	VEX *VEXConfig `yaml:"vex,omitempty"`
	// VEXSources are exploitability claims applied to every component in the project.
	//
	// The project-wide half of `components[].vex`, for the case that is common inside one
	// organization: a platform team publishes one document covering everything they ship, and the
	// twelve projects consuming it should say so once rather than repeat a URL on every component.
	//
	// Scoping is still done by the document. A statement names the package it is about, so a
	// project-wide source excuses a finding only where the identifiers match, listing it here widens
	// which findings are *considered*, not what a given statement is allowed to claim.
	VEXSources []VEXSource `yaml:"vexSources,omitempty"`
	// SBOM turns on Software Bill of Materials generation for this project's repositories and
	// images. It is evidence rather than a control: an SBOM is an inventory, it finds nothing,
	// and it never affects the verdict.
	SBOM *SBOMConfig `yaml:"sbom,omitempty"`
	// Exploitability raises a finding's severity by real-world signals, CISA KEV and FIRST EPSS.
	// Before it is ranked, so "what to fix first" reflects what is being exploited rather than only
	// what could be.
	Exploitability *ExploitabilityConfig `yaml:"exploitability,omitempty"`
	// Reachability ranks a dependency finding down when this project's code cannot reach the
	// vulnerable part of it, so "what to fix first" reflects what the code actually calls.
	//
	// Exploitability's mirror image, and here for the same reason: both decide how findings are
	// ranked, and a decision that can move a finding across the gate belongs somewhere a team
	// reviews rather than in a list of tools to run.
	Reachability *ReachabilityConfig `yaml:"reachability,omitempty"`
	// DependencyHealth ranks a finding up when the dependency it is in has been deprecated by its
	// publisher or flagged as malicious, so a flaw in something nobody is maintaining outranks the
	// same flaw in something that ships a fix next week.
	//
	// The third enrichment, and off unless asked for. The other two read a local cache; this one
	// sends the list of packages a scan found to a third party, which is a disclosure a team should
	// agree to in a pull request rather than discover in a proxy log.
	DependencyHealth *DependencyHealthConfig `yaml:"dependencyHealth,omitempty"`
	// CI sets what a run records about the continuous-integration job it ran in.
	CI *CIConfig `yaml:"ci,omitempty"`
	// Fixes shapes what the fix list recommends: how large a version step an upgrade action may
	// propose. It changes the advice and never the gate, which counts every finding either way.
	Fixes *FixesConfig `yaml:"fixes,omitempty"`
	// AllowEffects acknowledges scanner effects that would otherwise stop a run, the kinds a scanner
	// declares when it does more to a target than read it ("mutate", "privilege").
	//
	// In the descriptor rather than only a flag, because it is a decision about what may be
	// done to your systems: reviewed in a pull request, and applied identically by every
	// pipeline instead of remembered by whoever wrote the workflow.
	AllowEffects EffectPermissions `yaml:"allowEffects,omitempty"`
}

// GateConfig tunes which findings fail the build.
type GateConfig struct {
	// FailOn is the threshold that fails the build, written in either vocabulary.
	//
	// `P1` asks what band a finding landed in for the component it was found in, folding in the
	// exposure and criticality declared below. `high` asks what the scanner called the flaw on its
	// own terms. One field rather than two, so writing both is not expressible: a verdict with two
	// possible reasons cannot be read back to the rule that produced it, and a shape nobody can
	// write is a better guarantee than an error about it.
	//
	// Empty is the default, which is P1. The ranking this product computes is the one it judges
	// by, and a tool whose default gate is the number a scanner printed has its central claim
	// switched off until somebody configures it.
	FailOn string `yaml:"failOn,omitempty"`

	// Controls sets a per-control threshold, overriding FailOn for that control only.
	//
	// The same vocabulary as FailOn, because the run asks one question: a band under a severity
	// gate, or a severity under a band gate, is a second question asked of one control and puts
	// the reader back where two keys left them.
	//
	// A refinement of FailOn, so it needs one.
	//
	// This exists because one threshold cannot serve every control. License policy is owned by
	// legal and vulnerability policy by security; "fail the build on a forbidden license but
	// only warn on a medium CVE" is a reasonable position that a single global threshold makes
	// unsayable.
	Controls map[string]string `yaml:"controls,omitempty"`

	// FailOnPriority also fails the build on any finding at or above a priority band.
	//
	// Deprecated: write the band in FailOn instead, which takes either vocabulary. Still read, so
	// a descriptor that predates the merge keeps working, and refused alongside FailOn because
	// the two together are the contradiction one field exists to prevent.
	//
	// Severity rates a flaw in the abstract; priority folds in what the descriptor says about the
	// component it was found in. A team that has classified its components usually wants the gate on
	// the second, and until now could only say so with a flag. Which every pipeline has to remember,
	// and which nothing reviews.
	//
	// In the descriptor for the same reason as the rest of this block: it is a decision about
	// this application, reviewed in a pull request and applied identically by every runner. A
	// --fail-on-priority flag still overrides it, so a stricter run stays possible without
	// editing the file.
	//
	// This is the default gate. A descriptor that names nothing fails on P1, because the ranking
	// this product computes is the one it should be judged by.
	FailOnPriority string `yaml:"failOnPriority,omitempty"`

	// FailOnCaveats lists the kinds of caveat that fail the run as an error does. A caveat of a
	// listed kind is reported with the errors, its component reads ERROR, and
	// --allow-scan-errors accepts it as it accepts any other error. Empty, the default, fails on
	// none.
	//
	// Off by default, because a caveat often follows from a choice somebody made: a descriptor
	// narrowed on purpose declares surfaces no enabled control looks at, and failing the run for
	// that teaches a reader to stop reading caveats. Per kind, because the kinds mean different
	// things. An unread check usually means the scan's identity is missing a grant, the strongest
	// case for failing a run meant to read everything; an unread file is a hygiene rule some
	// teams enforce; a scope a scanner cannot honor follows from the descriptor itself.
	//
	// In the descriptor for the reason the rest of this block is: it is policy, reviewed with the
	// rest of the gate. --fail-on-caveats overrides it for one run.
	FailOnCaveats []CaveatKind `yaml:"failOnCaveats,omitempty"`

	// FailOnNew is the threshold at which a new finding fails the build: one this scan reports and
	// the base scan it is compared against does not. The same vocabulary as FailOn, a band or a
	// severity. Empty applies no gate to new findings.
	//
	// Applied where a comparison is made, `draugr scan --base` and `draugr diff`, and overridden for
	// one run by their --fail-on-new. In the descriptor for the reason the rest of this block is:
	// a pipeline's gate on what a change introduces is policy, and a flag in a workflow file is
	// reviewed by whoever owns the workflow rather than with the rest of the gate.
	//
	// Independent of FailOn's vocabulary. The two gates ask about different sets of findings, the
	// whole backlog and what one change added, and a team gating the backlog on P1 while refusing
	// any new high is stating two policies rather than contradicting itself.
	FailOnNew string `yaml:"failOnNew,omitempty"`
}

// CaveatKind is a kind of caveat: a shortfall in what a run covered that does not, unless
// gate.failOnCaveats lists its kind, fail the run.
type CaveatKind string

// The kinds of caveat, in the order the report names them.
const (
	// CaveatNotChecked is a part of the component the run did not examine: a surface it declares
	// that no enabled control looks at, or a file that needs a scanner this machine cannot run,
	// where config.detect turned the scanner on or the scan has no descriptor.
	CaveatNotChecked CaveatKind = "not-checked"
	// CaveatNotMeasured is a scanner that cannot honor a component's scope, so it did not run
	// for that component.
	CaveatNotMeasured CaveatKind = "not-measured"
	// CaveatUnreadFiles is a file whose contents no scanner read in full, in a repository that was
	// read: a dependency file, a Terraform file calling a module that was not loaded or not
	// evaluated, a Helm chart that was not rendered, a file the secrets scan skipped, a source file
	// Semgrep skipped or did not finish, or an image whose operating system the scanner does not
	// support.
	CaveatUnreadFiles CaveatKind = "unread-files"
	// CaveatUnreadChecks is a cloud check the scan could not evaluate, or could evaluate only in part,
	// because a read it needs was denied.
	CaveatUnreadChecks CaveatKind = "unread-checks"
	// CaveatUnboundImports is an imported file that states no revision, so nothing shows it
	// describes the code being scanned.
	CaveatUnboundImports CaveatKind = "unbound-imports"
	// CaveatUncommittedFiles is a local repository with uncommitted changes the scan did not read,
	// because it read the committed revision. --working-tree reads them.
	CaveatUncommittedFiles CaveatKind = "uncommitted-files"
)

// CaveatKinds are the values gate.failOnCaveats accepts, in the order the report names them.
var CaveatKinds = []CaveatKind{CaveatNotChecked, CaveatNotMeasured, CaveatUnreadFiles, CaveatUnreadChecks, CaveatUnboundImports,
	CaveatUncommittedFiles}

// Valid reports whether k is a known kind of caveat.
func (k CaveatKind) Valid() bool { return slices.Contains(CaveatKinds, k) }

// GateThresholds lists the severity bands a gate may be set to, most to least severe.
//
// The bands the report prints, so a threshold reads the same as the counts beside it. The SARIF
// levels a gate used to take. Error, warning, note. Are still accepted and mapped onto the band
// each one means, so a descriptor written against the older vocabulary keeps working.
var GateThresholds = sarif.Severities

// ExcludeRule suppresses findings that match it. Every real repository has paths that are not the
// application, fixtures, examples, generated code. And rules that do not apply to them.
//
// Two properties are deliberate. A reason is **required**, so the why is in the diff where a
// reviewer sees it rather than in someone's memory. And a matched finding is *suppressed*, not
// deleted: it stays in the report marked with its justification, so an exclusion is auditable
// and cannot become a blind spot nobody can see.
type ExcludeRule struct {
	// Paths matches the finding's location. A pattern ending in "/" matches everything beneath
	// that directory; otherwise it is a glob (path.Match) against the whole location, so
	// "*.md" and "test/fixture.go" both work.
	Paths []string `yaml:"paths,omitempty"`
	// Rules matches the finding's rule id. `*` is a wildcard for any run of characters, including
	// separators. A rule id is an opaque string rather than a path, and the ids that most need
	// matching are compound (`license/GPL-3.0-only/github.com/somelib/thing`), so a wildcard that
	// stopped at `/` could not express "this license, any package". A pattern with no `*` matches
	// exactly. There is no escape for a literal `*`; no scanner emits one.
	Rules []string `yaml:"rules,omitempty"`
	// Reason is why this exclusion exists. Required.
	Reason string `yaml:"reason"`
	// Expires is the date this exclusion stops applying, as YYYY-MM-DD.
	//
	// An exclusion accepted "until the upstream fix lands" has nothing that brings the finding back,
	// so the temporary ones become permanent by default. Which is how a suppression mechanism decays
	// into a way of never seeing something again. Past this date the exclusion no longer suppresses
	// and the finding returns, with the report saying it lapsed rather than silently producing a
	// finding that used to be accepted.
	Expires string `yaml:"expires,omitempty"`
	// VEX states what this suppression means as a machine-readable claim about the product,
	// for `--report vex`. Optional: without it the finding is reported as `affected`, which is
	// the claim that is never an overstatement.
	VEX *VEXDecision `yaml:"vex,omitempty"`
	// Source is the file this rule was read from, set by the loader rather than by the
	// descriptor. Splitting exclusions across files is only safe if the report can still say
	// which file authorized each one, so the provenance travels with the rule.
	Source string `yaml:"-"`
	// Line is the line this rule starts at in Source, and File is the file on disk it was read
	// from. Both are set by the loader, as Source is, and zero for a rule built in code. File
	// differs from Source for a fragment fetched from another repository, where it is inside the
	// checkout the fetch made and exists only as long as that checkout does.
	Line int    `yaml:"-"`
	File string `yaml:"-"`
	// History is what git's history says about this rule, set by a caller that asked git. Nil when
	// nobody asked.
	History *LineHistory `yaml:"-"`
}

// expiresLayout is the date format Expires uses, the one every acceptance's expiry is written in.
const expiresLayout = sarif.ExpiresLayout

// ExpiredOn reports whether this exclusion has lapsed as of the given day, by the rule every
// acceptance's expiry is read by (sarif.LapsedOn): it applies throughout the day it names and stops
// the day after. Validate rejects an unparseable date, which never silently drops the suppression.
func (e ExcludeRule) ExpiredOn(now time.Time) bool {
	return sarif.LapsedOn(e.Expires, now)
}

// Matches reports whether a finding at uri with rule id ruleID falls under this exclusion.
//
// When both selectors are set they must both match. That is the narrow reading, "this rule, in
// this place". And it is the safe one: the alternative would silently widen "ignore the test
// fixture's fake key" into "ignore that rule everywhere".
func (e ExcludeRule) Matches(uri, ruleID string) bool {
	if len(e.Paths) == 0 && len(e.Rules) == 0 {
		return false // an empty rule would suppress everything; Validate rejects it too
	}
	if len(e.Paths) > 0 && !matchesAnyPath(e.Paths, uri) {
		return false
	}
	if len(e.Rules) > 0 && !matchesAnyRule(e.Rules, ruleID) {
		return false
	}
	return true
}

// MatchesResult reports whether a finding falls under this exclusion, as Matches does by its file and
// rule id.
//
// A trivy-config finding is also matched by its path percent-encoded, `a%20b/Dockerfile` for
// `a b/Dockerfile`. Draugr printed that form for those findings up to 0.211.0, so it is what an
// exclusion written from a report then names.
func (e ExcludeRule) MatchesResult(res sarif.Result) bool {
	if e.Matches(res.Location.URI, res.RuleID) {
		return true
	}
	if res.Scanner != "trivy-config" {
		return false
	}
	u, err := url.Parse(res.Location.URI)
	return err == nil && e.Matches(u.String(), res.RuleID)
}

// CoversFile reports whether the files this exclusion is limited to include uri. One that names no
// `paths` is limited to none and covers every file.
func (e ExcludeRule) CoversFile(uri string) bool {
	return len(e.Paths) == 0 || matchesAnyPath(e.Paths, uri)
}

// matchesAnyRule reports whether ruleID is covered by any of the patterns, treating `*` as any run
// of characters. Deliberately not path.Match, which is right for the Paths field. Those really are
// paths, but wrong here: package names contain slashes, so segment-wise globbing could not express
// the common case.
func matchesAnyRule(patterns []string, ruleID string) bool {
	for _, p := range patterns {
		if WildcardMatch(p, ruleID) {
			return true
		}
	}
	return false
}

// WildcardMatch reports whether s matches pattern, where `*` matches any run of characters.
// Written out rather than compiled to a regexp: the patterns come from a Saga, and a regexp
// built from user input is a denial-of-service waiting to be discovered.
//
// The dialect for anything whose segments are not path segments: a rule ID, a package name, an
// image reference. `path.Match` is right for `paths:` and wrong here, because all three contain
// slashes that a reader does not mean to anchor on. Exported because it is part of what the
// descriptor means by a pattern, and a second copy would be a second dialect the first time one
// of them was fixed.
func WildcardMatch(pattern, s string) bool {
	parts := strings.Split(pattern, "*")
	if len(parts) == 1 {
		return pattern == s // no wildcard: exact match
	}
	// The first and last segments are anchored; everything between may float.
	if !strings.HasPrefix(s, parts[0]) {
		return false
	}
	s = s[len(parts[0]):]
	last := parts[len(parts)-1]
	for _, mid := range parts[1 : len(parts)-1] {
		i := strings.Index(s, mid)
		if i < 0 {
			return false
		}
		s = s[i+len(mid):]
	}
	return strings.HasSuffix(s, last) && len(s) >= len(last)
}

// matchesAnyPath reports whether uri is covered by any of the patterns.
func matchesAnyPath(patterns []string, uri string) bool {
	if uri == "" {
		return false // nothing to match against; excluding it would be a guess
	}
	for _, p := range patterns {
		if strings.HasSuffix(p, "/") {
			if strings.HasPrefix(uri, p) {
				return true
			}
			continue
		}
		if p == uri {
			return true
		}
		if ok, err := path.Match(p, uri); err == nil && ok {
			return true
		}
	}
	return false
}

// ExploitabilityConfig turns on severity enrichment from real-world exploitability signals and
// says where the data comes from.
//
// In the descriptor rather than only in flags because it is a decision about how findings are
// ranked, and a team that agrees to use KEV needs somewhere to write that down where it gets
// reviewed, not a flag every pipeline has to remember to pass.
type ExploitabilityConfig struct {
	// KEV and EPSS each name a source: a file path, "cache" to read what `draugr feeds update`
	// left without touching the network, or "auto" to fetch when the cache is missing or stale.
	// Empty leaves that signal off; either may be used without the other.
	KEV  string `yaml:"kev,omitempty"`
	EPSS string `yaml:"epss,omitempty"`
	// EPSSThreshold is the EPSS probability (0–1) at or above which a finding's severity is
	// raised one level. Zero means the CLI default.
	//
	// A pointer so "not set" and "deliberately zero" stay distinguishable: zero disables the
	// EPSS bump entirely, which is a thing someone might mean.
	EPSSThreshold *float64 `yaml:"epssThreshold,omitempty"`
	// MaxAge is how old a cached feed may be before "auto" refetches it and a scan warns that
	// it is stale, and before govulncheck stops reading the local Go vulnerability database.
	// Empty means the built-in default of 24 hours, which tracks EPSS being
	// republished daily.
	//
	// Configurable because a runner deliberately pinned to a known copy of the data has a legitimate
	// reason to say "do not tell me it is old", reproducing last quarter's verdict requires last
	// quarter's feed.
	MaxAge string `yaml:"maxAge,omitempty"`
	// Advisories names the ecosystems whose OSV.dev advisories are read to find the CVE of a
	// finding its scanner named only by a GitHub, PyPI, RustSec or Go advisory id, so KEV and EPSS
	// can match it. Each is one archive, fetched and read the way kev and epss are; npm's weighs
	// hundreds of megabytes, which is why each is asked for by name. Empty reads none.
	Advisories []AdvisoryEcosystem `yaml:"advisories,omitempty"`
	// DebianTracker names where Debian's security tracker comes from, with the same three choices
	// as KEV: a file path, "cache" or "auto". A finding on a Debian package whose CVE the tracker
	// rates unimportant for the image's release, at the version installed, then ranks P4, whatever
	// KEV or EPSS say. Empty leaves it off.
	DebianTracker string `yaml:"debianTracker,omitempty"`
}

// AdvisoryEcosystem is an ecosystem whose OSV.dev advisories a scan can read.
type AdvisoryEcosystem string

// The ecosystems config.exploitability.advisories accepts.
const (
	AdvisoryNpm    AdvisoryEcosystem = "npm"
	AdvisoryPyPI   AdvisoryEcosystem = "pypi"
	AdvisoryCrates AdvisoryEcosystem = "crates.io"
	AdvisoryGo     AdvisoryEcosystem = "go"
)

// AdvisoryEcosystems lists every AdvisoryEcosystem, in the order the reference documents them.
var AdvisoryEcosystems = []AdvisoryEcosystem{AdvisoryNpm, AdvisoryPyPI, AdvisoryCrates, AdvisoryGo}

// DependencyHealthConfig turns on ranking by what is known about a dependency itself.
//
// Two signals move a finding and both are statements by somebody who can be named: a package the
// OSSF Malicious Packages Project has flagged, and a version its own publisher has deprecated.
// Health *scores* are deliberately not used; see the package comment on `pkg/dephealth` for the
// evidence against ranking on one.
//
// It never gates on its own. A dependency choice is not a defect, and a build that failed because
// a maintainer walked away is a build people learn to route around.
type DependencyHealthConfig struct {
	// Enabled turns the signal on. False, or an omitted block, leaves it off.
	//
	// A field rather than the block's presence, because this one reaches the network and "I wrote
	// the block to read what it would do" should not be the same act as "I agreed to send our
	// dependency list to deps.dev".
	Enabled bool `yaml:"enabled,omitempty"`
}

// CIConfig sets what a run records about the CI job it ran in.
//
// A run always records who the CI system reports as having started the pipeline and who wrote the
// commit, as a handle and the platform's stable id. An email address is personal data, so it is
// recorded only when asked for.
type CIConfig struct {
	// RecordEmail also records the email addresses the CI system reports for those two people.
	// False, or an omitted block, reads no address at all.
	RecordEmail bool `yaml:"recordEmail,omitempty"`
}

// ReachabilityConfig turns on reachability analysis and names the analyzers that do it.
//
// Beside ExploitabilityConfig rather than in a control's scanner block, because the two are the
// same kind of decision pointing in opposite directions: one raises a finding's rank on evidence
// that it is being exploited, the other lowers it on evidence that this code cannot reach it.
// Both move findings across a gate, and both should be visible in a diff to whoever owns that
// gate.
//
// It is also the honest surface. Every other entry in a control's scanner block adds findings, so
// enabling one there means "check this too". An analyzer named here adds none. It ranks findings
// already found, downward, which can turn a failing gate green. That is not something to discover
// from the reference docs after the fact.
type ReachabilityConfig struct {
	// Analyzers names the tools that decide reachability, e.g. "govulncheck". An analyzer is
	// named rather than inferred so the descriptor says which tool reached the verdict, and so
	// `draugr doctor` can tell you what to install before a scan finds out for you.
	//
	// Empty leaves reachability off, which is the same as omitting the block.
	Analyzers []string `yaml:"analyzers,omitempty"`
}

// ExploitabilitySources are the values KEV and EPSS accept besides a file path.
const (
	// FeedSourceCache reads the cache and never reaches the network.
	FeedSourceCache = "cache"
	// FeedSourceAuto reads the cache, fetching when it is missing or stale.
	FeedSourceAuto = "auto"
)

// SBOMConfig turns on SBOM generation and chooses the document format.
type SBOMConfig struct {
	// Enabled generates one SBOM per distinct repository and image in the project.
	Enabled bool `yaml:"enabled"`
	// Format is the document format. Empty means SBOMCycloneDXJSON.
	Format SBOMFormat `yaml:"format,omitempty"`
	// Scope is what each document covers: one target, the whole project, or both. Empty means
	// SBOMScopeComponent, which is the behavior a descriptor written before this field had.
	Scope SBOMScope `yaml:"scope,omitempty"`
}

// SBOMScope is what a generated SBOM document covers.
//
// The distinction exists because an SBOM is requested per *product*, a customer questionnaire, EO
// 14028 and the CRA all ask for the bill of materials of the thing you shipped, while Draugr scans
// per repository and image. A project with four repositories and three images produces seven
// documents and no answer to the question being asked.
type SBOMScope string

// The scopes a Saga may ask for.
const (
	// SBOMScopeComponent is the default: one document per distinct repository and image.
	SBOMScopeComponent SBOMScope = "component"
	// SBOMScopeProject is one document covering the whole release, assembled along the hierarchy
	// the Saga already declares.
	SBOMScopeProject SBOMScope = "project"
	// SBOMScopeBoth emits the per-target documents and the assembled one. The parts are the
	// evidence for the whole, and an auditor asking where a package came from wants both.
	SBOMScopeBoth SBOMScope = "both"
)

// SBOMScopes lists the valid scopes.
var SBOMScopes = []SBOMScope{SBOMScopeComponent, SBOMScopeProject, SBOMScopeBoth}

// Valid reports whether s is a known scope. The empty value is not valid here; it means "the
// default" to callers, which resolve it before use.
func (s SBOMScope) Valid() bool { return slices.Contains(SBOMScopes, s) }

// Project reports whether this scope asks for an assembled project document.
func (s SBOMScope) Project() bool { return s == SBOMScopeProject || s == SBOMScopeBoth }

// PerTarget reports whether this scope asks for the per-repository and per-image documents.
func (s SBOMScope) PerTarget() bool { return s != SBOMScopeProject }

// SBOMFormat is the document format for a generated SBOM. Both supported formats are open
// specifications that downstream tooling already reads.
type SBOMFormat string

// The SBOM document formats Draugr can emit: the two open specifications, each in both of its
// standard encodings. Which one you want is decided by whatever consumes the document, so the
// choice is yours rather than ours.
//
// Syft can emit more (its own syft-json, GitHub's dependency-snapshot format, a bare PURL list),
// but those are either vendor-specific or not an SBOM. Keeping this list to the interchange
// formats means every document Draugr produces is one a third party can read.
const (
	// SBOMCycloneDXJSON is the default: the OWASP format in JSON, ECMA-424, and the one that
	// composes. A CycloneDX document can carry nested components and describe how complete it is,
	// which is what a document covering a whole project needs. It is also the format security tooling
	// reads most readily, and the one VEX is expressed in.
	SBOMCycloneDXJSON SBOMFormat = "cyclonedx-json"
	// SBOMCycloneDXXML is CycloneDX in XML, which some enterprise tooling still expects.
	SBOMCycloneDXXML SBOMFormat = "cyclonedx-xml"
	// SBOMSPDXJSON is SPDX in JSON, ISO/IEC 5962, and what a procurement or license-compliance
	// process is most likely to ask for by name.
	SBOMSPDXJSON SBOMFormat = "spdx-json"
	// SBOMSPDXTagValue is SPDX in its original tag-value encoding, still required by some
	// compliance tooling.
	SBOMSPDXTagValue SBOMFormat = "spdx-tag-value"
)

// SBOMFormats lists the valid SBOM document formats.
var SBOMFormats = []SBOMFormat{SBOMCycloneDXJSON, SBOMCycloneDXXML, SBOMSPDXJSON, SBOMSPDXTagValue}

// Valid reports whether f is a known SBOM format. The empty value is not valid here; it means
// "the default" to callers, which resolve it before use.
func (f SBOMFormat) Valid() bool { return slices.Contains(SBOMFormats, f) }

// ControllerSettings is a free-form configuration tree for one controller.
type ControllerSettings map[string]any

// ReportConfig selects one report format to render on a scan. Known formats are validated by the
// reporting layer (pkg/report) when the scan runs, not here. The Saga stays a leaf.
type ReportConfig struct {
	Format string `yaml:"format"`
	// Template and TemplateFile supply the Go text/template for the "template" format (set
	// exactly one). Ignored by other formats.
	Template     string `yaml:"template,omitempty"`
	TemplateFile string `yaml:"templateFile,omitempty"`
	// Filename overrides the artifact's default output filename (used by file-based publishers).
	Filename string `yaml:"filename,omitempty"`
	// MinPriority narrows this report to findings at or above a priority band, leaving every
	// other report complete.
	//
	// Per report, because the reports answer to different readers. A SARIF upload becomes review
	// comments somebody reads on every pull request, where a few hundred findings they did not
	// cause is the reason nobody reads any of them; the JSON beside it is evidence, and evidence
	// is not something to trim.
	//
	// Narrowing an artifact is otherwise refused, and for a good reason: a file that claims to be the
	// scan and is not misleads whatever consumes it. What makes this different is that it is
	// declared, written in the descriptor, and stated inside the artifact it produced. A scope
	// somebody chose and can read back is a scope; an undeclared one is the problem.
	MinPriority string `yaml:"minPriority,omitempty"`
}

// Priorities lists the priority bands a report may be narrowed to, most to least urgent.
//
// Spelled here rather than taken from pkg/prioritization, which imports this package. The
// descriptor is a leaf, and a cycle to share four constants is a poor trade.
var Priorities = []string{"P1", "P2", "P3", "P4"}

// PublisherConfig configures one destination for rendered reports. Kind selects the publisher
// (e.g. "file", "github"); the remaining fields are read by that publisher. Known kinds and
// their required fields are validated by the publishing layer (pkg/publish) when the scan runs.
//
// Secrets are never stored here: the github publisher reads its token from an environment
// variable (TokenEnv, default GITHUB_TOKEN), not from the Saga.
type PublisherConfig struct {
	Kind string `yaml:"kind"`
	Dir  string `yaml:"dir,omitempty"` // file: output directory

	// Reports names the formats this destination is given, beyond the ones its kind renders for
	// itself. An entry naming one of those narrows it (`minPriority`, `filename`) rather than
	// adding a second copy. Rendering happens once per distinct report, however many destinations
	// ask for it.
	Reports []ReportConfig `yaml:"reports,omitempty"`

	// github / github-pr-comment: Repo defaults to $GITHUB_REPOSITORY; the token to $GITHUB_TOKEN
	// (or TokenEnv). github: Commit/Ref default to $GITHUB_SHA / $GITHUB_REF.
	Repo   string `yaml:"repo,omitempty"`
	Commit string `yaml:"commit,omitempty"`
	Ref    string `yaml:"ref,omitempty"`
	// TokenEnv names the environment variable holding the token, in place of the kind's own
	// (GITHUB_TOKEN, GITLAB_TOKEN, SYSTEM_ACCESSTOKEN or DRAUGR_API_TOKEN). Any other name must be
	// listed in $DRAUGR_TOKEN_ENVS, which the pipeline sets.
	TokenEnv string `yaml:"tokenEnv,omitempty"`

	// github-pr-comment / azure-pr-comment: posts the markdown report as a sticky pull-request
	// comment. PR defaults to the number parsed from $GITHUB_REF (refs/pull/<n>/merge) or
	// $SYSTEM_PULLREQUEST_PULLREQUESTID; Marker identifies the sticky comment to update
	// (default a Draugr marker).
	PR     int    `yaml:"pr,omitempty"`
	Marker string `yaml:"marker,omitempty"`

	// azure-pr-comment, azure-work-item: Org is the collection URI (default
	// $SYSTEM_TEAMFOUNDATIONCOLLECTIONURI) and Project the team project (default
	// $SYSTEM_TEAMPROJECT). Repo defaults to $BUILD_REPOSITORY_NAME and the token to
	// $SYSTEM_ACCESSTOKEN (or TokenEnv).
	Org     string `yaml:"org,omitempty"`
	Project string `yaml:"project,omitempty"`

	// draugr-api: URL is where the server is reached. The server is $DRAUGR_API_URL, or the
	// machine's configured default, and URL is used only where its origin is that server's or one
	// $DRAUGR_API_ORIGINS lists: the descriptor changes by pull request, and the token goes where
	// URL points. The token comes from $DRAUGR_API_TOKEN (or TokenEnv) and never from this file,
	// which is one people commit.
	URL string `yaml:"url,omitempty"`
	// DefaultURL is publish.apiUrl from a machine's draugr configuration, ~/.draugr/config.yaml or
	// the file --config or $DRAUGR_CONFIG names, carried here so a publisher can consult it after
	// $DRAUGR_API_URL. Never read from a descriptor, `yaml:"-"`, so writing it in a Saga does nothing
	// and the schema does not offer it.
	DefaultURL string `yaml:"-"`
	// ProjectURL is publish.apiUrl from the draugr.config.yaml in the directory being scanned.
	// Committed with the repository like the descriptor, so it is held to URL's rule rather than
	// trusted as DefaultURL is. Never read from a descriptor either.
	ProjectURL string `yaml:"-"`

	// github-issue, gitlab-issue, azure-work-item: one tracking item kept open while the gate fails
	// and closed when it passes.
	//
	// Label finds the items this entry owns and is always applied, `draugr` when unset. Branches
	// are the branches whose runs may open, rewrite or close an item, the repository's default
	// branch when unset, because a passing pull-request run would otherwise close an item the
	// default branch still fails. Select, Split and MinPriority decide which part of the run each
	// item covers; LabelBy names the facts every run keeps on an item as labels; Item is the
	// metadata set on an item when it is created. Children makes each item a parent with a child
	// per action or per control, and MaxChildren caps how many children each parent has open.
	Label       string           `yaml:"label,omitempty"`
	Branches    []string         `yaml:"branches,omitempty"`
	Select      *PublisherSelect `yaml:"select,omitempty"`
	Split       string           `yaml:"split,omitempty"`
	MinPriority string           `yaml:"minPriority,omitempty"`
	Children    string           `yaml:"children,omitempty"`
	MaxChildren *int             `yaml:"maxChildren,omitempty"`
	LabelBy     LabelBy          `yaml:"labelBy,omitempty"`
	Item        *IssueItem       `yaml:"item,omitempty"`
}

// Keys returns every yaml key a publisher entry can write, in the order the struct declares them.
func (PublisherConfig) Keys() []string {
	t := reflect.TypeOf(PublisherConfig{})
	out := make([]string, 0, t.NumField())
	for i := range t.NumField() {
		if key, _, _ := strings.Cut(t.Field(i).Tag.Get("yaml"), ","); key != "" && key != "-" {
			out = append(out, key)
		}
	}
	return out
}

// Written returns the yaml keys of the fields p sets, in the order the struct declares them.
//
// Read off the struct rather than listed, so a field added to PublisherConfig is held to the kinds
// that read it (publish.Unread) without anybody remembering to add it here. A field is written when
// it is not its zero value; an empty `labelBy: []` is written, which is the one place an empty
// list means something.
func (p PublisherConfig) Written() []string {
	v := reflect.ValueOf(p)
	t := v.Type()
	var out []string
	for i := range t.NumField() {
		key, _, _ := strings.Cut(t.Field(i).Tag.Get("yaml"), ",")
		if key == "" || key == "-" || v.Field(i).IsZero() {
			continue
		}
		out = append(out, key)
	}
	return out
}

// ChildLimit is the most children each parent may have open: maxChildren, or MaxChildrenLimit
// when it is unset.
func (p PublisherConfig) ChildLimit() int {
	if p.MaxChildren == nil {
		return MaxChildrenLimit
	}
	return *p.MaxChildren
}

// Children values for an issue publisher: one item holding every action, or a parent with a child
// per action or per control.
const (
	ChildrenNone     = "none"
	ChildrenActions  = "actions"
	ChildrenControls = "controls"
)

// ChildKinds lists the values `children` takes.
var ChildKinds = []string{ChildrenNone, ChildrenActions, ChildrenControls}

// MaxChildrenLimit is the most children a parent may have open, and the default of `maxChildren`.
// GitHub allows 100 sub-issues per parent.
const MaxChildrenLimit = 100

// Facts an issue publisher keeps on an item as labels, each named `draugr:<fact>:<value>`.
const (
	LabelByPriority    = "priority"
	LabelByControl     = "control"
	LabelByExposure    = "exposure"
	LabelByCriticality = "criticality"
	LabelByIncomplete  = "incomplete"
)

// LabelFacts lists the values `labelBy` takes.
var LabelFacts = []string{LabelByPriority, LabelByControl, LabelByExposure, LabelByCriticality, LabelByIncomplete}

// factLabelPrefix begins the name of every label an issue publisher keeps for a fact.
const factLabelPrefix = "draugr:"

// LabelBy is the facts an issue publisher keeps as labels. Unset keeps the priority alone, and an
// empty list keeps none.
//
// A type of its own so that an empty list survives being written back out: omitempty drops an
// empty slice, which would turn `labelBy: []` into the default in `draugr validate --resolved`.
type LabelBy []string

// IsZero reports an unset list, the only one omitempty may drop.
func (l LabelBy) IsZero() bool { return l == nil }

// Facts is the list in effect: the one written, or the priority alone when none was.
func (l LabelBy) Facts() []string {
	if l == nil {
		return []string{LabelByPriority}
	}
	return l
}

// FactLabel names the label that carries one value of a fact, `draugr:control:sca`. The incomplete
// fact has no value and is `draugr:incomplete`.
func FactLabel(fact, value string) string {
	if value == "" {
		return factLabelPrefix + fact
	}
	return factLabelPrefix + fact + ":" + value
}

// IsFactLabel reports whether a label is one an issue publisher keeps for a fact, whichever facts an
// entry names, compared without regard to case as forges compare labels.
func IsFactLabel(name string) bool {
	lower := strings.ToLower(name)
	if lower == FactLabel(LabelByIncomplete, "") {
		return true
	}
	for _, f := range LabelFacts {
		if f != LabelByIncomplete && strings.HasPrefix(lower, factLabelPrefix+f+":") {
			return true
		}
	}
	return false
}

// Split values for an issue publisher: one item for everything the entry covers, or one per
// control or per component within it.
const (
	SplitNone      = "none"
	SplitControl   = "control"
	SplitComponent = "component"
)

// Splits lists the values `split` takes.
var Splits = []string{SplitNone, SplitControl, SplitComponent}

// PublisherSelect is the part of a run an issue publisher's items cover, with the meaning of
// `--components`, `--labels` and `--controls`. A list matches any of its values, every label must
// match, and the fields together narrow.
type PublisherSelect struct {
	Components []string          `yaml:"components,omitempty"`
	Labels     map[string]string `yaml:"labels,omitempty"`
	Controls   []string          `yaml:"controls,omitempty"`
}

// IsZero reports a selection that names nothing, which covers the whole run.
func (s *PublisherSelect) IsZero() bool {
	return s == nil || (len(s.Components) == 0 && len(s.Labels) == 0 && len(s.Controls) == 0)
}

// IssueItem is the metadata an issue publisher sets when it creates an item, in the forge's own
// vocabulary. After that the item belongs to whoever triages it: a later run adds back a
// configured label that has gone missing and changes nothing else.
type IssueItem struct {
	// Labels are applied beside the tracking label and never used to find an item, so changing
	// them does not orphan one.
	Labels []string `yaml:"labels,omitempty"`
	// Assignees are logins on GitHub and usernames on GitLab.
	Assignees []string `yaml:"assignees,omitempty"`
	// Milestone is a milestone's title, resolved to its number when the item is created.
	Milestone string `yaml:"milestone,omitempty"`
	// Type is an issue type the organization defines on GitHub, issue, incident or task on GitLab,
	// and a work item type on Azure DevOps.
	Type string `yaml:"type,omitempty"`
	// Confidential is whether a GitLab issue is visible only to project members, true when unset.
	Confidential *bool `yaml:"confidential,omitempty"`

	// Tags are applied to an Azure DevOps work item beside the tracking tag, as Labels are
	// elsewhere.
	Tags []string `yaml:"tags,omitempty"`
	// AssignedTo is the identity an Azure DevOps work item is assigned to: an email address, or a
	// display name the organization resolves to one person.
	AssignedTo string `yaml:"assignedTo,omitempty"`
	// AreaPath and IterationPath place an Azure DevOps work item, the project root when unset.
	AreaPath      string `yaml:"areaPath,omitempty"`
	IterationPath string `yaml:"iterationPath,omitempty"`
	// Priority is an Azure DevOps work item's priority, 1 to 4, the process default when unset.
	Priority *int `yaml:"priority,omitempty"`
	// Fields sets other Azure DevOps fields by reference name, `Custom.Team`. A field Draugr or
	// another key already sets is refused.
	Fields map[string]string `yaml:"fields,omitempty"`
}

// AzureOwnedFields are the Azure DevOps fields `item.fields` may not set: the ones the publisher
// writes itself, and the ones another `item` key sets.
var AzureOwnedFields = []string{
	"System.Title", "System.Description", "System.State", "System.Reason", "System.Tags",
	"System.WorkItemType", "System.History", "System.AssignedTo", "System.AreaPath",
	"System.IterationPath", "Microsoft.VSTS.Common.Priority",
}

// AzureFieldKeys names the `item` key that sets each Azure DevOps field one sets, so a refusal
// names the key the reader wrote.
var AzureFieldKeys = map[string]string{
	"System.AssignedTo":              "item.assignedTo",
	"System.AreaPath":                "item.areaPath",
	"System.IterationPath":           "item.iterationPath",
	"Microsoft.VSTS.Common.Priority": "item.priority",
	"System.Tags":                    "item.tags",
	"System.WorkItemType":            "item.type",
}

// Component is one logical part of an application: its repositories, images, hosts, and
// infrastructure, plus optional per-component controller overrides and risk classification.
type Component struct {
	Name        string            `yaml:"name"`
	Labels      map[string]string `yaml:"labels,omitempty"`
	Exposure    Exposure          `yaml:"exposure,omitempty"`
	Criticality Criticality       `yaml:"criticality,omitempty"`
	// BuiltBy is who publishes this component's targets, unless one of them says otherwise.
	//
	// Here as well as on each target because a component that is entirely somebody else's software, a
	// vendor console, an open-source service you run from source. Otherwise needs the field written
	// on every repository and every image, and a target added later silently defaults back to `self`.
	BuiltBy BuiltBy `yaml:"builtBy,omitempty"`
	// Fixes overrides config.fixes for this component's findings.
	Fixes        *FixesConfig `yaml:"fixes,omitempty"`
	Repositories []Repository `yaml:"repositories,omitempty"`
	Images       []Image      `yaml:"images,omitempty"`
	// Ships says how this component reaches the people who run it. ShipsImages states that the
	// images it declares are everything it ships, which is what lets a Go dependency finding that no
	// binary in them installs be lowered as not shipped.
	//
	// A statement rather than an inference, because no scan can see a program shipped some other
	// way, such as a release archive, and a finding on a package only that program uses would be
	// lowered although it ships. Unset, nothing is lowered as not shipped.
	Ships Ships  `yaml:"ships,omitempty"`
	Hosts []Host `yaml:"hosts,omitempty"`
	// Kubernetes are the clusters this component runs on, by name from `clusters:`, checked by the
	// kubernetes control.
	Kubernetes []ClusterRef `yaml:"kubernetes,omitempty"`
	// Cloud are the cloud accounts this component runs in, by name from `accounts:`, checked by the
	// cloud control.
	Cloud []AccountRef `yaml:"cloud,omitempty"`
	// Controls overrides the project's per-control configuration for this component.
	Controls map[string]ControllerSettings `yaml:"controls,omitempty"`

	// Controllers is the older spelling, still read. Deprecated: write `controls`.
	Controllers map[string]ControllerSettings `yaml:"controllers,omitempty"`
	// VEX are exploitability claims somebody else made about this component, read and applied to
	// its findings.
	//
	// Scoped to the component rather than the descriptor, and that is the whole safety argument:
	// a claim is an assertion by one supplier about one artifact, and a document that could reach
	// another component's findings would turn one vendor's assurance into a suppression somewhere
	// nobody was looking.
	//
	// Note the asymmetry with `config.vex`, which is not a mistake: that describes the document
	// Draugr **writes** about your product, this lists documents Draugr **reads** about a supplier's.
	// A component does not author claims about itself.
	VEX []VEXSource `yaml:"vex,omitempty"`
	// Imports are files another tool wrote about this component, each read into one of
	// Draugr's controls as though one of its scanners had produced it, so the findings are ranked by
	// this component's exposure and criticality and judged by the same gate.
	//
	// On the component rather than the control, because a finding's priority depends on whose it
	// is, and a file declared here belongs to this component and no other.
	Imports []Import `yaml:"imports,omitempty"`
}

// Import is one file another tool wrote, or one service's alerts, read into a control.
type Import struct {
	// Control is the control the file's findings belong to, such as sast or sca. Named rather than
	// inferred from the tool's rules: a guess that put findings under the wrong control would leave
	// nothing to show it.
	Control string `yaml:"control"`
	// File is the file, resolved relative to where Draugr runs, as every path in a descriptor is.
	// Exactly one of File and Source.
	File string `yaml:"file,omitempty"`
	// Source names a service whose alerts for the component's repository are read in place of a
	// file: ImportSourceGitHubCodeScanning, ImportSourceGitHubDependabot or ImportSourceSonarQube.
	// Exactly one of File and Source.
	//
	// One source per import, as one file is, so each has its own control, suppressions setting and
	// line in the report: code-scanning alerts belong in sast and Dependabot's in sca.
	Source string `yaml:"source,omitempty"`
	// TokenEnv names the environment variable holding the token a source is read with, GITHUB_TOKEN
	// when unset. Any other name must be listed in $DRAUGR_TOKEN_ENVS, which the pipeline sets, as
	// for a publisher: the descriptor changes by pull request, and the token goes to the service.
	// Source only. The token itself is never written here.
	TokenEnv string `yaml:"tokenEnv,omitempty"`
	// Repository is the repository whose alerts a source reads, as owner/name. Optional where the
	// component declares one repository, whose address names it; required where it declares several,
	// one import per repository, because the alerts of one would otherwise be read as another's.
	// Source only.
	Repository string `yaml:"repository,omitempty"`
	// Project is the SonarQube project whose issues and hotspots a sonarqube source reads, its project
	// key. Required by that source and refused by every other: SonarQube names a project by its own key,
	// which no repository address gives.
	Project string `yaml:"project,omitempty"`
	// Format is what the file is: ImportFormatSARIF, the default, or a tool's own JSON, which
	// Draugr reads with the reader its own run of that tool uses. A dependency scanner's SARIF
	// states the package and its fixed version only in prose, and govulncheck's carries no call
	// path, so its own JSON is what keeps them.
	Format string `yaml:"format,omitempty"`
	// Severity reads the rating a tool Draugr has no table for writes into the file. Optional; a
	// file without it is rated by Draugr's own table for its tool, or else by its SARIF level. SARIF
	// only: a tool's own JSON is rated as Draugr's run of that tool rates it.
	Severity *ImportSeverity `yaml:"severity,omitempty"`
	// Commit is the commit the file describes, which holds it to the commit this run reads as the
	// file's own runs[].versionControlProvenance does, for a tool that writes none. Typically
	// `${{ GITHUB_SHA }}`, the commit the pipeline checked out for the tool. Optional; a file
	// neither names a commit for is read unbound.
	//
	// A variable the environment does not set here leaves the reference in place instead of failing
	// the load, and the file is read unbound (CommitUnset): a descriptor written for CI still runs on
	// a laptop, and nothing claims a commit it was not given.
	Commit string `yaml:"commit,omitempty"`
	// Suppressions says what a finding the file's tool suppressed does here: honor, the default,
	// sets it aside and names the tool, where and why; count counts it, with that in its detail.
	//
	// Per import rather than once for the descriptor, because the files are not equally trusted. A
	// team may accept the triage recorded in one tool's console and not the comments another tool
	// reads from the code, and one switch would make them take both or neither.
	Suppressions ImportSuppressions `yaml:"suppressions,omitempty"`
	// Converter declares the converter that wrote a draugr-converter file, and is required for that
	// format and refused for any other.
	//
	// In the descriptor rather than in the file, because the descriptor is what a team reviews. The
	// file is written by a CI step on every run, and a file that granted itself properties could set
	// whatever its writer liked. What a converter may set is the fixed list in pkg/converter, which
	// Sets narrows and cannot widen.
	Converter *ImportConverter `yaml:"converter,omitempty"`
}

// ImportConverter is the converter an import's file comes from: its name, the contract version it
// writes, and which of Draugr's result properties it may set.
type ImportConverter struct {
	// Name is the converter's name, which the file has to state as its converter.name.
	Name string `yaml:"name"`
	// Contract is the contract version the converter writes, converter.Version.
	Contract int `yaml:"contract"`
	// Sets are the properties the converter may set, each one of converter.Properties. Empty lets it
	// set none, so its findings are only what the tool reported.
	Sets []string `yaml:"sets,omitempty"`
}

// The formats an import's Format names.
const (
	// ImportFormatSARIF is a SARIF 2.1.0 log, the format an import has when it names none.
	ImportFormatSARIF = "sarif"
	// ImportFormatTrivyJSON is the JSON `trivy fs --format json` writes.
	ImportFormatTrivyJSON = "trivy-json"
	// ImportFormatGovulncheckJSON is the stream `govulncheck -format json` writes.
	ImportFormatGovulncheckJSON = "govulncheck-json"
	// ImportFormatGrypeJSON is the JSON `grype dir:<path> -o json` writes.
	ImportFormatGrypeJSON = "grype-json"
	// ImportFormatOSVScannerJSON is the JSON `osv-scanner scan --format json` writes.
	ImportFormatOSVScannerJSON = "osv-scanner-json"
	// ImportFormatVeracodePipelineJSON is the results.json Veracode's Pipeline Scan writes with
	// `-jo true`.
	ImportFormatVeracodePipelineJSON = "veracode-pipeline-json"
	// ImportFormatGitLabSAST is a SAST report in GitLab's security report format, the
	// gl-sast-report.json GitLab's analyzers write and other tools write for GitLab.
	ImportFormatGitLabSAST = "gitlab-sast"
	// ImportFormatGitLabDependencyScanning is a dependency scanning report in GitLab's security report
	// format, the gl-dependency-scanning-report.json GitLab's analyzers write.
	ImportFormatGitLabDependencyScanning = "gitlab-dependency-scanning"
	// ImportFormatJFrogSimpleJSON is the simple-json JFrog's CLI writes with jf audit --format
	// simple-json, which holds a scan's dependency, SAST, secrets and IaC findings together. Each import
	// of it reads the results of its own control, so the file is imported once into each of sca, sast,
	// secrets and iac (ImportFormatControls).
	ImportFormatJFrogSimpleJSON = "jfrog-simple-json"
	// ImportFormatCheckmarxOneJSON is the JSON Checkmarx One's CLI writes with cx results show
	// --report-format json, which holds a scan's SAST, SCA and KICS results together. Each import of it
	// reads the results of its own control, so the file is imported once into each of sast, sca and
	// iac (ImportFormatControls).
	ImportFormatCheckmarxOneJSON = "checkmarx-one-json"
	// ImportFormatMendJSON is the JSON Mend's CLI writes of a dependency scan with mend dep --format
	// json --export-results <file>, a list of the libraries it found and their vulnerabilities.
	ImportFormatMendJSON = "mend-json"
	// ImportFormatTwistcliJSON is the JSON Prisma Cloud's twistcli writes of an image scan with
	// twistcli images scan --output-file <file>, the image's vulnerable packages.
	ImportFormatTwistcliJSON = "twistcli-json"
	// ImportFormatAquaJSON is the JSON Aqua's scanner writes of an image scan with scannercli scan
	// --jsonfile <file>, the image's packages and their vulnerabilities.
	ImportFormatAquaJSON = "aqua-json"
	// ImportFormatSemgrepJSON is the JSON Semgrep writes with semgrep ci --json-output=<file> or semgrep
	// scan --json-output=<file>, which holds a scan's code and Supply Chain results together. Each import
	// of it reads the results of its own control, so the file is imported once into each of sast and sca
	// (ImportFormatControls).
	ImportFormatSemgrepJSON = "semgrep-json"
	// ImportFormatSnykJSON is the JSON Snyk's CLI writes of an open-source dependency test with snyk test
	// --json-file-output=<file>: one project's vulnerable packages, or a list of projects' with
	// --all-projects.
	ImportFormatSnykJSON = "snyk-json"
	// ImportFormatConverter is the file a declared converter writes, in the versioned contract
	// pkg/converter reads.
	ImportFormatConverter = "draugr-converter"
)

// ImportFormats are the values an import's format accepts.
var ImportFormats = []string{ImportFormatSARIF, ImportFormatTrivyJSON, ImportFormatGovulncheckJSON, ImportFormatGrypeJSON,
	ImportFormatOSVScannerJSON, ImportFormatVeracodePipelineJSON, ImportFormatGitLabSAST,
	ImportFormatGitLabDependencyScanning, ImportFormatJFrogSimpleJSON, ImportFormatCheckmarxOneJSON, ImportFormatMendJSON,
	ImportFormatTwistcliJSON, ImportFormatAquaJSON, ImportFormatSemgrepJSON, ImportFormatSnykJSON,
	ImportFormatConverter}

// ImportFormatControls are the controls an import of a format may name, by format, for a format that
// holds several tools' results or only one control's. A format absent here is read whole into
// whichever control the import names.
var ImportFormatControls = map[string][]string{
	ImportFormatCheckmarxOneJSON: {"sast", "sca", "iac"},
	// Semgrep's JSON holds its code results and its Supply Chain results; its Secrets results, which it
	// may hold too, are not read.
	ImportFormatSemgrepJSON: {"sast", "sca"},
	// Mend's dependency scan holds vulnerable libraries only, so an import into any other control
	// would read packages as that control's findings.
	ImportFormatMendJSON: {"sca"},
	// Snyk's open-source test holds vulnerable packages only; its license issues are not read.
	ImportFormatSnykJSON: {"sca"},
	// twistcli's file is an image scan: its vulnerabilities are the image's packages, and its
	// compliance results, which are not read, describe how the image is built.
	ImportFormatTwistcliJSON: {"images"},
	// Aqua's scanner JSON is an image scan: its vulnerabilities are the image's packages, and its
	// sensitive data, malware and assurance results, which are not read, are not packages.
	ImportFormatAquaJSON: {"images"},
	// Trivy's JSON is read for its vulnerabilities only: a filesystem scan's into sca and an image
	// scan's into images, which the reader holds to the file's ArtifactType.
	ImportFormatTrivyJSON: {"sca", "images"},
	// govulncheck reports vulnerable Go modules, each read at the go.mod of the module it analyzed.
	ImportFormatGovulncheckJSON: {"sca"},
	// The reader takes a Grype directory scan only, whose matches are the repository's dependencies.
	ImportFormatGrypeJSON: {"sca"},
	// The reader takes lockfile and SBOM results only, and refuses an image or a git source.
	ImportFormatOSVScannerJSON: {"sca"},
	// Veracode Pipeline Scan is a static analysis of the built application; its flaws are code
	// findings with a file, a line and a CWE.
	ImportFormatVeracodePipelineJSON: {"sast"},
	// A GitLab SAST report holds code findings; GitLab writes dependency findings to a report of
	// their own, read as gitlab-dependency-scanning.
	ImportFormatGitLabSAST: {"sast"},
	// A GitLab dependency scanning report holds vulnerable packages only.
	ImportFormatGitLabDependencyScanning: {"sca"},
	// jf audit's file holds its dependency, SAST, secrets and IaC scans together, and each import of
	// it reads its own control's.
	ImportFormatJFrogSimpleJSON: {"sca", "sast", "secrets", "iac"},
}

// ImportFormatReadsByControl reports whether what a file of format reads as depends on the control it
// is imported into: a file holding several controls' results is read for that control's, and a Trivy
// file is refused in the control its scan does not belong to. One file imported into two controls is
// then two reads. A format bound to one control reads the same in the only control it may name.
func ImportFormatReadsByControl(format string) bool {
	return len(ImportFormatControls[format]) > 1
}

// The services an import's Source names.
const (
	// ImportSourceGitHubCodeScanning is a repository's GitHub code-scanning alerts, read from GitHub's
	// REST API.
	ImportSourceGitHubCodeScanning = "github-code-scanning"
	// ImportSourceGitHubDependabot is a repository's Dependabot alerts, read from GitHub's REST API.
	ImportSourceGitHubDependabot = "github-dependabot"
	// ImportSourceSonarQube is a SonarQube project's security issues and hotspots, read from the Web
	// API of SonarQube Cloud or of the server $SONAR_HOST_URL names.
	ImportSourceSonarQube = "sonarqube"
)

// ImportSources are the values an import's source accepts.
var ImportSources = []string{ImportSourceGitHubCodeScanning, ImportSourceGitHubDependabot, ImportSourceSonarQube}

// ImportSourceControls are the controls an import of a source may name, for a source whose findings
// belong to one control. SonarQube's security issues and hotspots are code findings, at a file and
// line under a rule.
var ImportSourceControls = map[string][]string{ImportSourceSonarQube: {"sast"}}

// Name is what the import reads as a reader is told it: the file, or the source and the project and
// repository it names, `github-code-scanning acme/api` or `sonarqube acme_api`.
func (i Import) Name() string {
	if i.Source == "" {
		return i.File
	}
	return strings.Join(strings.Fields(i.Source+" "+i.Project+" "+i.Repository), " ")
}

// ReadFormat is the format the import's file is read as: Format, or SARIF where it names none.
func (i Import) ReadFormat() string {
	if i.Format == "" {
		return ImportFormatSARIF
	}
	return i.Format
}

// ImportSuppressions is what an import does with the findings its file records as suppressed.
type ImportSuppressions string

// What an import does with a finding the file's tool suppressed.
const (
	// ImportSuppressionsHonor is the default: a finding whose every suppression is accepted, or
	// states no status, is set aside, stays in the report, and names the tool, where and why.
	ImportSuppressionsHonor ImportSuppressions = "honor"
	// ImportSuppressionsCount counts every finding in the file, so only the descriptor's own
	// exclusions set any of them aside. Each one the tool suppressed says so in its detail.
	ImportSuppressionsCount ImportSuppressions = "count"
)

// ImportSuppressionsValues are the values imports[].suppressions accepts.
var ImportSuppressionsValues = []ImportSuppressions{ImportSuppressionsHonor, ImportSuppressionsCount}

// Valid reports whether the value is one Draugr defines. Empty is the default, honor.
func (s ImportSuppressions) Valid() bool {
	return s == "" || slices.Contains(ImportSuppressionsValues, s)
}

// Honored reports whether the file's own suppressions set findings aside.
func (s ImportSuppressions) Honored() bool { return s != ImportSuppressionsCount }

// ImportSeverity names the result property a tool states its rating in, and the severity each of
// its values means.
//
// Declared rather than guessed: a word such as "Major" means a different band to every tool that
// writes it, and only the team that runs the tool knows which one it is.
type ImportSeverity struct {
	// Property is the result property holding the rating, read from the result and else from its
	// rule, the way SARIF lets a result inherit its rule's properties.
	Property string `yaml:"property"`
	// Values maps each value the tool writes to a severity: critical, high, medium or low. A value
	// it does not name leaves the finding on its SARIF level.
	Values map[string]string `yaml:"values"`
}

// VEXSource is where one supplier's VEX document comes from.
//
// Exactly one of Path, URL or Repository. Three ways rather than one because a supplier's document
// is somewhere different in every arrangement that actually occurs: committed alongside your
// descriptor, published at a URL, or living in a repository of theirs.
//
// Naming a source is the opt-in. There is no trust setting: a document you pointed at is one you
// accepted, and the report names its author on every finding it excused so the judgement stays
// with the reader rather than being made by a flag.
type VEXSource struct {
	// Path is a document on disk, resolved **relative to where Draugr runs**, not to the descriptor,
	// and not to the repository. That is the same rule every other path in a descriptor follows (see
	// HostSpec.Path), and stating it here is deliberate: a path whose base a reader has to guess is
	// one that works on a laptop and silently misses in CI.
	Path string `yaml:"path,omitempty"`
	// URL is a document to fetch over HTTPS. Fetched once per run and cached; the report records
	// the URL, when it was fetched and the digest of what came back, so a run stays reproducible
	// from its own evidence rather than from the network still agreeing later.
	URL string `yaml:"url,omitempty"`
	// Repository is a document inside a git repository, for a supplier who publishes VEX there
	// rather than at a stable URL.
	Repository *VEXRepository `yaml:"repository,omitempty"`
}

// VEXRepository locates a VEX document inside a git repository.
//
// Cloned with the same machinery as any other repository Draugr reads, which means it
// authenticates the same way: whatever credentials git already has on the machine, an SSH key, a
// credential helper, the header a CI checkout configured. Draugr holds no credentials of its own,
// which is why a private supplier repository works and why no token belongs in this descriptor.
type VEXRepository struct {
	// URL is the repository holding the document.
	URL string `yaml:"url"`
	// Ref is the branch, tag or commit to read. Empty takes the default branch.
	//
	// Worth pinning for a claim you are gating on: a branch moves, and a supplier revising their
	// analysis would change what your gate accepts with nothing in your descriptor having
	// changed. Either way the report records the commit actually read, so the run can be
	// reproduced after the fact even when this was left open.
	Ref string `yaml:"ref,omitempty"`
	// Path is the document's path inside the repository.
	Path string `yaml:"path"`
}

// Exposure is a component's risk-exposure level. How reachable it is to an attacker, and so how
// likely a weakness in it is to be hit. It is one axis of risk prioritization; higher exposure
// ranks a component's findings higher. The levels are a fixed ladder: an organization may redefine
// what each means, but not the count. Exposure may be proposed by a surveyor from topology and
// confirmed by a human. See docs/concepts.md (prioritization).
type Exposure string

// Exposure levels, from most to least exposed.
const (
	ExposurePublic        Exposure = "public"        // internet-facing, no authentication
	ExposureAuthenticated Exposure = "authenticated" // internet-facing, behind authentication
	ExposureInternal      Exposure = "internal"      // reachable within the environment
	ExposureRestricted    Exposure = "restricted"    // namespace- / network-policy-scoped
)

// Criticality is a component's business-criticality level, the operational impact if it fails or
// is compromised. It is the other axis of risk prioritization and is always human-declared, as it
// cannot be inferred from code. The levels are a fixed ladder with org-defined meaning. See
// docs/concepts.md (prioritization).
type Criticality string

// Criticality levels, from most to least critical.
const (
	CriticalityCritical   Criticality = "critical"   // failure causes outage or data loss
	CriticalityImportant  Criticality = "important"  // degraded functionality, no immediate outage
	CriticalitySupporting Criticality = "supporting" // limited operational impact
)

// Exposures lists the valid exposure levels, most to least exposed.
var Exposures = []Exposure{ExposurePublic, ExposureAuthenticated, ExposureInternal, ExposureRestricted}

// Criticalities lists the valid criticality levels, most to least critical.
var Criticalities = []Criticality{CriticalityCritical, CriticalityImportant, CriticalitySupporting}

// Valid reports whether e is a known exposure level. The empty value (unclassified) is not
// valid here; callers decide how to treat unset exposure.
func (e Exposure) Valid() bool { return slices.Contains(Exposures, e) }

// Valid reports whether c is a known criticality level. The empty value (unclassified) is
// not valid here; callers decide how to treat unset criticality.
func (c Criticality) Valid() bool { return slices.Contains(Criticalities, c) }

// Repository is a source repository at a revision, optionally scoped to part of its tree.
type Repository struct {
	URL      string `yaml:"url"`
	Revision string `yaml:"revision,omitempty"`
	// Paths restricts the scan to these directories and files. Empty scans the whole repository.
	//
	// A file at the repository root belongs to a component only when an entry names it. Components
	// sharing a repository would otherwise each scan the root lockfile, Dockerfile and anything
	// committed beside them, and report every finding there once per component. The scanners' own
	// configuration at the root is the exception, kept for every component, because it decides how
	// a tree is scanned rather than being part of one. An entry the repository does not hold is
	// refused at checkout: it would narrow the scan to nothing and report the silence as clean.
	Paths []string `yaml:"paths,omitempty"`
	// Ignore removes matching paths from the scan, applied after Paths so it can carve out of
	// one. Gitignore-style: a trailing `/` is a directory, `*` matches within a path segment,
	// `**` across them.
	Ignore []string `yaml:"ignore,omitempty"`
	// BuiltBy says who publishes this repository: "self" (the default) or "upstream" for one this
	// component uses and somebody else maintains. Falls back to the component's own `builtBy`.
	//
	// It decides what the report tells a reader to do. A denied license in the dependency tree of a
	// repository this team does not publish is not a license they chose and not one they can swap
	// out: the answers are to stop using the component or to record an exception, and "change the
	// code" is neither. The same holds for a vulnerable dependency, a flaw in the source, and a
	// credential committed there. The declaration is about who can change the thing, which does not
	// vary by what found the problem.
	//
	// Declared rather than detected, for the reason an image's is: a git remote is not a statement
	// of ownership. Plenty of teams publish from a fork and plenty consume from one.
	//
	// It changes the action and nothing else. The finding keeps its severity and its band, a flaw in
	// somebody else's software is exactly as dangerous. And it is still counted and still reaches the
	// gate.
	BuiltBy BuiltBy `yaml:"builtBy,omitempty"`
}

// Image is a container image reference. Digest is the immutable content digest
// ("sha256:…") of the image the tag pointed to; when present it makes result caching
// content-addressed (a rebuilt image under the same tag re-scans). A surveyor can capture
// the running digest, or you can pin it by hand for reproducible caches.
type Image struct {
	Image  string `yaml:"image"`
	Digest string `yaml:"digest,omitempty"`
	// BuiltBy says who builds this image: "self" (the default) or "upstream" for one this
	// component runs but somebody else publishes.
	//
	// It decides what the report tells a reader to do about a vulnerable package inside it. Nobody
	// running a scan can upgrade a library inside an image they do not build. The fix is a newer
	// image, or a wait for whoever publishes it. Advice they cannot take, at the top of a list called
	// "fix first", teaches them the list is not worth reading.
	//
	// Declared rather than detected, because nothing in an image says who built it. Defaults to
	// "self" so a descriptor that says nothing keeps describing its own work, which is the common
	// case for a hand-written one. A surveyed cluster is the case that needs saying.
	BuiltBy BuiltBy `yaml:"builtBy,omitempty"`
	// SignedBy names the signer this image is expected to carry, from
	// `config.controls.provenance.signers`, whatever the signers' own patterns say.
	//
	// The exception, not the rule. A signer states which images it covers, so a project whose
	// registry is its own needs nothing here; this is for the one image that came from somewhere
	// else, or the one built by a pipeline the others are not.
	SignedBy string `yaml:"signedBy,omitempty"`
	// File and Line are where this image is declared: the descriptor or fragment on disk, as an
	// absolute path where one could be made, and the line its `image:` key is on. Both are set by the
	// loader rather than by the descriptor, and empty for an image built in code or found by a survey.
	//
	// A finding inside the image has no file of its own, and the line that names the image is the
	// one a reader edits to move to a newer image, so the copy of a run that goes to code scanning
	// places the finding there.
	File string `yaml:"-" json:"-"`
	Line int    `yaml:"-" json:"-"`
}

// PinnedRef names the image by its repository and digest, `<repository>@<digest>`, where `digest`
// is declared beside it, and returns `image` as written otherwise.
//
// One artifact can be declared two ways, `image: <repository>:<tag>` with a separate `digest:`, or
// with the digest written into `image`, and this is the spelling both arrive at. A tag beside a
// declared digest is dropped, because the digest is what names the bytes. The tag is cut only
// after the last slash: a registry with a port puts a colon in the host, and cutting at the first
// one would name the registry rather than the image.
func (i Image) PinnedRef() string {
	if i.Digest == "" {
		return i.Image
	}
	name, _, _ := strings.Cut(i.Image, "@")
	if slash := strings.LastIndex(name, "/"); strings.Contains(name[slash+1:], ":") {
		name = name[:slash+1+strings.Index(name[slash+1:], ":")]
	}
	if name == "" {
		return i.Digest
	}
	return name + "@" + i.Digest
}

// BuiltBy says who publishes a thing Draugr scans: a repository, an image, or every target on a
// component at once.
type BuiltBy string

// Who builds an image.
const (
	// BuiltBySelf is the default: this team builds it, so a package inside it is theirs to
	// upgrade.
	BuiltBySelf BuiltBy = "self"
	// BuiltByUpstream is an image this team runs and somebody else publishes. Upstream rather
	// than "vendor": the publisher is as often an open-source project as a company.
	BuiltByUpstream BuiltBy = "upstream"
)

// Valid reports whether the value is one Draugr defines.
func (b BuiltBy) Valid() bool { return b == BuiltBySelf || b == BuiltByUpstream }

// Ships is how a component reaches the people who run it.
type Ships string

// How a component ships.
const (
	// ShipsImages is a component whose declared images are everything it ships.
	ShipsImages Ships = "images"
)

// ShipsValues are the values ships accepts.
var ShipsValues = []Ships{ShipsImages}

// Valid reports whether the value is one Draugr defines.
func (s Ships) Valid() bool { return s == ShipsImages }

// FixesConfig is what the fix list may recommend.
type FixesConfig struct {
	// Upgrade is the largest version step an upgrade action proposes: patch, minor or major.
	// Findings only a larger step clears get an action of their own, marked beyond the policy.
	Upgrade UpgradeStep `yaml:"upgrade,omitempty"`
}

// UpgradeStep is a size of version change, by which number of a semantic version moves.
type UpgradeStep string

// Upgrade steps, smallest first.
const (
	UpgradePatch UpgradeStep = "patch"
	UpgradeMinor UpgradeStep = "minor"
	UpgradeMajor UpgradeStep = "major"
)

// UpgradeSteps are the values fixes.upgrade accepts, smallest first.
var UpgradeSteps = []UpgradeStep{UpgradePatch, UpgradeMinor, UpgradeMajor}

// Valid reports whether u is a known upgrade step. Empty is not valid here; it means unset.
func (u UpgradeStep) Valid() bool { return slices.Contains(UpgradeSteps, u) }

// UpgradePolicy is the largest version step the fix list may propose for this component's
// findings: the component's own fixes.upgrade, else the project's, else major.
func (comp Component) UpgradePolicy(cfg Config) UpgradeStep {
	if comp.Fixes != nil && comp.Fixes.Upgrade != "" {
		return comp.Fixes.Upgrade
	}
	if cfg.Fixes != nil && cfg.Fixes.Upgrade != "" {
		return cfg.Fixes.Upgrade
	}
	return UpgradeMajor
}

// UpgradePolicyFrom names the key UpgradePolicy read, as a reader would find it in the descriptor:
// `components["web"].fixes.upgrade` or `config.fixes.upgrade`. Empty where neither is written and
// the policy is the default.
func (comp Component) UpgradePolicyFrom(cfg Config) string {
	if comp.Fixes != nil && comp.Fixes.Upgrade != "" {
		return fmt.Sprintf("components[%q].fixes.upgrade", comp.Name)
	}
	if cfg.Fixes != nil && cfg.Fixes.Upgrade != "" {
		return "config.fixes.upgrade"
	}
	return ""
}

// BuiltByValues are the values builtBy accepts.
var BuiltByValues = []BuiltBy{BuiltBySelf, BuiltByUpstream}

// Host is a running endpoint. Type is "browser" (browser-facing UI) or "api" (programmatic);
// it tunes which security-header checks apply. Optional; defaults to "browser".
type Host struct {
	Name string `yaml:"name"`
	URL  string `yaml:"url"`
	Type string `yaml:"type,omitempty"`
	// Auth authenticates the dynamic scan of this endpoint. Absent means probe it anonymously.
	Auth *HostAuth `yaml:"auth,omitempty"`
	// Spec drives the dynamic scan from an OpenAPI document instead of crawling.
	Spec *HostSpec `yaml:"spec,omitempty"`
}

// HostSpec points the dynamic scan at an OpenAPI document describing this endpoint.
//
// An API usually has no HTML to crawl, so probing it blind reaches whatever a scanner can guess.
// A specification lists every route and method the service declares, which turns guessing into
// exercising what is actually there.
type HostSpec struct {
	// Path is the OpenAPI or Swagger document, resolved like every other path in a
	// descriptor: relative to where Draugr runs, not to the descriptor or the repository.
	Path string `yaml:"path"`
	// Methods are the HTTP methods to exercise. Empty means GET and HEAD.
	//
	// A specification lists POST, PUT and DELETE too, and a scanner handed one will exercise them, a
	// scan of a staging API that deletes its fixtures is a scan nobody runs twice. Naming a write
	// method here is how that is accepted: explicit, per endpoint, and visible in review.
	Methods []string `yaml:"methods,omitempty"`
}

// HostAuth says how to authenticate to an endpoint, by naming the environment variable that holds
// the credential.
//
// There is deliberately no field for the credential itself. A descriptor is committed, so a token
// written into one is a leaked token. And `secrets` would rightly flag it. Making the value
// inexpressible is a stronger guarantee than warning about it.
type HostAuth struct {
	// Type is "bearer", an `Authorization: Bearer <token>` header, or "header" for a named one.
	Type string `yaml:"type"`
	// Header is the header name, required when Type is "header" (e.g. X-API-Key).
	Header string `yaml:"header,omitempty"`
	// TokenEnv names the environment variable holding the credential.
	TokenEnv string `yaml:"tokenEnv"`
}

// Cluster is a Kubernetes cluster's own facts, declared once under `clusters:` and shared by every
// component that runs on it.
type Cluster struct {
	// Context is the kubeconfig context that reaches the cluster. Empty means the kubeconfig's current
	// context. Kept apart from the cluster's name, which is what reports and components use, so a
	// descriptor works on a machine whose contexts are named differently: `${{ KUBE_CONTEXT }}`.
	Context string `yaml:"context,omitempty"`
	// OperatedBy says who runs the cluster: "self", or "provider" for a managed service.
	//
	// It states a fact rather than a judgement, and what follows from it. That a finding about the
	// provider's half is not something this team can go and fix. Is derived rather than asserted.
	// "managed" was the obvious word and is ambiguous: managed by whom, and a managed service is
	// still yours to pay for.
	//
	// Declared rather than detected, because whether a cluster is managed is a fact about a
	// contract and not something visible in what a scanner reads. The same argument that puts
	// exposure and criticality on a component.
	//
	// It narrows what it excuses. On a managed cluster the provider runs the control plane, the
	// API server and etcd; RBAC, Pod Security and network policy remain the team's, and those
	// are usually the findings that matter. Marking a whole cluster as somebody else's problem
	// would hide the half that is not.
	OperatedBy OperatedBy `yaml:"operatedBy,omitempty"`
	// Benchmark is the CIS benchmark kube-bench audits this cluster against, such as cis-1.10 or
	// eks-1.5.0. Empty lets kube-bench choose from the cluster's version. A fact about the cluster
	// rather than a setting of the control: two clusters on different versions need different ones.
	Benchmark string `yaml:"benchmark,omitempty"`
	// Version is the Kubernetes version kube-bench selects a benchmark from, when it cannot read it
	// from the cluster. Ignored when Benchmark is set.
	Version string `yaml:"version,omitempty"`
}

// ClusterRef is one component's use of a cluster declared under `clusters:`.
type ClusterRef struct {
	// Cluster names an entry under `clusters:`.
	Cluster string `yaml:"cluster"`
	// Namespaces narrows the audit to the namespaces this component owns. Empty means the whole
	// cluster, and only a component declaring the whole cluster runs the cluster-wide checks.
	//
	// On a shared cluster the cluster is not the unit anyone owns. Most of what the benchmark's
	// policies section examines is namespace-scoped, so a team owning three namespaces of eighty
	// otherwise receives seventy-seven namespaces' worth of findings it cannot act on. And a number
	// that will never reach zero is a number people stop reading.
	//
	// It also fixes what the component's risk classification means. `exposure` and `criticality`
	// describe a component, so declaring them against a whole shared cluster asserts them on
	// everybody else's workloads too.
	Namespaces []string `yaml:"namespaces,omitempty"`
}

// OperatedBy says who runs a cluster.
type OperatedBy string

// Who operates a surface.
const (
	// OperatedBySelf is the default: this team runs it, so every finding is theirs to act on.
	OperatedBySelf OperatedBy = "self"
	// OperatedByProvider is a managed service, where part of the surface is not reachable by
	// the team that owns the workloads on it.
	OperatedByProvider OperatedBy = "provider"
)

// Valid reports whether the value is one Draugr defines.
func (o OperatedBy) Valid() bool {
	return o == OperatedBySelf || o == OperatedByProvider
}

// OperatedByValues are the values operatedBy accepts.
var OperatedByValues = []OperatedBy{OperatedBySelf, OperatedByProvider}

// FragmentRef names Saga fragments to merge into the descriptor that lists it.
//
// A fragment adds scope or adds attributed suppressions; it can never change policy. That is what
// makes splitting a descriptor safe to review: including a file cannot quietly lower the gate or
// switch a control off, so the worst a `fragments:` entry can do is add findings or add
// suppressions that are individually attributed and counted in the report.
type FragmentRef struct {
	// Path selects the fragment files. Globs are the same dialect as `paths:` and `ignore:`, `*`
	// within a segment, `**` across them, so `**/draugr.saga-fragment.yaml` collects one fragment
	// from every component in a monorepo. Relative to the file that names it, so a fragment keeps
	// working when its directory moves.
	Path string `yaml:"path"`
	// URL is a git repository to read the fragments from. Empty means the local filesystem.
	URL string `yaml:"url,omitempty"`
	// Revision is the branch, tag or commit to read. Required when URL is set, and deliberately
	// not defaulted to the repository's default branch: a fragment that tracks a moving branch is
	// a gate that changes with no commit in your own repository. The revision a run resolved to
	// is recorded in the report, so a tag that moves is visible afterwards.
	Revision string `yaml:"revision,omitempty"`
}

// Remote reports whether this reference reads from another repository.
func (f FragmentRef) Remote() bool { return f.URL != "" }

// String names the reference the way an error should, so a message about one fragment among
// several says which.
func (f FragmentRef) String() string {
	if f.Remote() {
		return fmt.Sprintf("%s@%s %s", f.URL, f.Revision, f.Path)
	}
	return f.Path
}

// Reference links a manual/human security control (e.g. threat model, architecture diagram).
type Reference struct {
	Type string `yaml:"type"`
	Link string `yaml:"link"`
}

// Indent is how many spaces a Saga is written with.
//
// Shared because several commands write the same file, a survey creates it, `classify` sets
// exposure and criticality in place, `validate --resolved` prints it merged, and each one that
// picks its own indent reindents the whole document as a side effect of changing two fields. A
// two-field edit that rewrites sixty lines is a diff nobody can review, and the encoder's default
// is not a decision anyone made.
const Indent = 2

// Fragment is a partial Saga: what a `fragments:` entry loads, and what a Surveyor contributes.
//
// One type for both because the merge is the same. A surveyor that discovers a cluster and a file
// a person wrote are both saying "here is some more of the application", and having two merges
// would mean two answers to what a repeated component name means.
type Fragment struct {
	// Components are merged by name, a repeated name unions the two surfaces rather than replacing or
	// colliding, so a component described in two places ends up whole.
	Components []Component `yaml:"components,omitempty"`
	// Clusters are clusters this fragment's components run on. A name another document also defines
	// must carry the same facts there, or the descriptor is refused naming both.
	Clusters map[string]Cluster `yaml:"clusters,omitempty"`
	// Accounts are cloud accounts this fragment's components run in, held to the same rule.
	Accounts map[string]Account `yaml:"accounts,omitempty"`
	// Config is the subset of a Saga's config a fragment may carry.
	Config FragmentConfig `yaml:"config,omitempty"`
	// Fragments are further fragments this one pulls in, resolved relative to it.
	Fragments []FragmentRef `yaml:"fragments,omitempty"`
	// ExposureReasons explains, per component name, what topology a proposed `exposure` was read
	// from, "an Ingress routes into it", and so on.
	//
	// Never serialized: it is evidence about a proposal rather than part of the descriptor, and a
	// fragment somebody writes by hand has no use for it. It exists so a survey can put the
	// reasoning beside the value it wrote, where the value gets reviewed.
	ExposureReasons map[string]string `yaml:"-" json:"-"`
	// SignerReasons explains, per signer name, which image's signature a proposed `signers:` entry
	// was read from.
	//
	// Not serialized, for the same reason as ExposureReasons, and needed more. A signer is a
	// statement about who is trusted to sign, so a reader reviewing one is being asked to accept a
	// policy rather than to correct an inventory, and the question they have is which image this
	// came off.
	SignerReasons map[string]string `yaml:"-" json:"-"`
	// Source names the file this fragment was read from, so what it contributes can be attributed
	// to it. Set by the resolver, and empty for a fragment a surveyor built in memory.
	//
	// Never serialized, for the same reason as ExposureReasons: it is a fact about where the
	// document came from rather than part of the document.
	Source string `yaml:"-" json:"-"`

	// textWarnings is Model.textWarnings for this fragment, carried to the descriptor it merges into.
	textWarnings []string
	// substituted is Model.substituted for this fragment, carried to the descriptor it merges into.
	substituted map[string]string
}

// TextWarnings is Model.TextWarnings for a fragment on its own.
func (f Fragment) TextWarnings() []string { return f.textWarnings }

// FragmentConfig is the part of Config a fragment is allowed to set.
//
// A separate type rather than a validated Config, so the restriction is enforced by the decoder
// and shows up in the published schema. An editor says `gate` is not allowed here, rather than the
// user finding out when a scan behaves unexpectedly.
type FragmentConfig struct {
	// Exclude suppresses findings that match, with a stated reason. Appended to whatever the
	// descriptor and other fragments already carry.
	Exclude []ExcludeRule `yaml:"exclude,omitempty"`
	// Controls carries the control settings a fragment is allowed to contribute, which is a short
	// list held in FragmentControlOptions rather than everything a descriptor may write.
	//
	// Appended, never replacing, and refused outright for anything not on that list. A fragment
	// that could reach a control's settings in full could switch it off, which is the one thing
	// including a file must never be able to do.
	Controls map[string]ControllerSettings `yaml:"controls,omitempty"`
}

// ControllerEnabled reports whether the named controller is enabled at the project level.
// A controller is enabled when its config entry exists and its "enabled" key is not
// explicitly false. Absent entries are considered disabled.
func (c Config) ControllerEnabled(name string) bool {
	settings, ok := c.Controls[name]
	if !ok {
		return false
	}
	return settingsEnabled(settings)
}

// ControllerEnabled reports whether the named controller is enabled for this component,
// falling back to the project-level setting when the component has no override.
func (comp Component) ControllerEnabled(name string, project Config) bool {
	if settings, ok := comp.Controls[name]; ok {
		return settingsEnabled(settings)
	}
	return project.ControllerEnabled(name)
}

// settingsEnabled reads the "enabled" flag, defaulting to true when the entry exists but
// omits the flag.
func settingsEnabled(settings ControllerSettings) bool {
	v, ok := settings["enabled"]
	if !ok {
		return true
	}
	enabled, ok := v.(bool)
	return ok && enabled
}

// MergeSettings is over laid on top of under, as a component's settings for a control lie on top of
// the project's: keys in over win, and where both hold a map under one key the two merge key by key.
// Neither input is changed.
//
// One merge for every reader of a control's settings, so what a scan ran with and what its report
// records it ran with cannot be worked out two ways.
func MergeSettings(under, over map[string]any) map[string]any {
	out := make(map[string]any, len(under)+len(over))
	maps.Copy(out, under)
	for k, v := range over {
		if um, ok := settingsMap(out[k]); ok {
			if om, ok := settingsMap(v); ok {
				out[k] = MergeSettings(um, om)
				continue
			}
		}
		out[k] = v
	}
	return out
}

// settingsMap is v as a map where it is one. A nested mapping decodes into the enclosing named
// map type, ControllerSettings, which an assertion to map[string]any alone would miss.
func settingsMap(v any) (map[string]any, bool) {
	switch m := v.(type) {
	case map[string]any:
		return m, true
	case ControllerSettings:
		return map[string]any(m), true
	default:
		return nil, false
	}
}

// Marshal renders a descriptor as YAML, at the indentation Draugr writes.
//
// Here rather than beside any one caller, because the indent is the whole point and every writer
// has to agree on it. yaml.Marshal's default is four spaces, which is not a choice anybody made,
// and a file written with it is reindented end to end the first time something else edits a field
// in it, turning a one-line change into a whole-file diff nobody can review.
func Marshal(doc any) ([]byte, error) {
	var buf bytes.Buffer
	enc := yaml.NewEncoder(&buf)
	enc.SetIndent(Indent)
	if err := enc.Encode(doc); err != nil {
		return nil, err
	}
	if err := enc.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// PublishedBy resolves who publishes a repository: what it declares, else what its component
// declares, else self.
//
// Most specific wins, which is the rule `controllers:` already follows. One answer to "how do
// overrides work" rather than one per field.
func (comp Component) PublishedBy(repo Repository) BuiltBy {
	return resolveBuiltBy(repo.BuiltBy, comp.BuiltBy)
}

// PublishesImage resolves the same for an image.
func (comp Component) PublishesImage(img Image) BuiltBy {
	return resolveBuiltBy(img.BuiltBy, comp.BuiltBy)
}

// resolveBuiltBy takes the first value anybody set, and self when nobody did.
func resolveBuiltBy(own, fallback BuiltBy) BuiltBy {
	if own != "" {
		return own
	}
	if fallback != "" {
		return fallback
	}
	return BuiltBySelf
}
