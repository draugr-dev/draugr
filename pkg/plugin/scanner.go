package plugin

import (
	"context"
	"encoding/json"
	"time"

	"github.com/draugr-dev/draugr/internal/netpolicy"
	"github.com/draugr-dev/draugr/pkg/sarif"
)

// Scanner wraps a single security tool and runs one kind of scan. It is the atomic unit
// of work. Implementations must be side-effect-free with respect to the target and must
// honor ctx cancellation. Output is normalized to SARIF.
//
// A scan that read part of its target and failed on the rest returns a *PartialScanError holding
// what it read.
type Scanner interface {
	Info() ScannerInfo
	Scan(ctx context.Context, target Target, cfg Config) (sarif.Report, error)
}

// PartialScanError is the error of a scan that read part of its target and failed on the rest, such
// as a tool run once per module whose run over one module failed. Report holds what the scan read.
//
// The engine records Err against the control as it records any failed scan, so the control is in
// error and the run is incomplete, and keeps Report beside it. A failure on one module then costs the
// findings of that module and not those of every other. The report is not cached, so the next run
// scans the target again.
type PartialScanError struct {
	Report sarif.Report
	Err    error
}

// Error is Err's message.
func (e *PartialScanError) Error() string { return e.Err.Error() }

// Unwrap returns Err.
func (e *PartialScanError) Unwrap() error { return e.Err }

// DataSource is reference data a scanner reads to do its work: a vulnerability database, a rule
// pack, a template set. Fetched independently of any target, which is what separates it from the
// network a scan touches to reach the thing it is scanning.
//
// Declared rather than left in each scanner, for two readers. A pipeline behind an egress allowlist
// needs the hosts, and `draugr doctor` is where somebody looks for them; and a scanner that reads
// something has to warm it once per run rather than once per job, which is checkable only against a
// declaration. A scanner whose rules are compiled into its own binary declares none, and that is an
// answer rather than an omission.
type DataSource struct {
	// Name is what the data is, in the words a reader meets elsewhere: "vulnerability database",
	// "rule pack", "template set".
	Name string
	// Hosts are what the tool contacts to fetch or refresh it. More than one where the tool has
	// fallbacks, in the order it tries them.
	Hosts []string
	// Local is how to point the tool at a copy already on disk, spelled the way the tool spells
	// it: "--jsrepo <file>", "--skip-db-update". Empty where the tool offers nothing of the kind,
	// which is a fact about the tool and worth stating.
	Local string
	// PerScan marks data the tool fetches on every invocation, with no cache Draugr can warm.
	// The run then contacts Hosts once per job rather than once, and there is nothing to put on a
	// machine before it starts.
	//
	// The difference between a scanner that works behind an allowlist and one that also works
	// without a network, which is the question an operator is actually asking.
	PerScan bool
	// OnFirstUse marks data fetched once per run, by the first job that reads it, rather than
	// before the jobs start. For a tool whose data comes in parts, one per ecosystem, where which parts
	// a run needs is known only once a job has read its target: the scanner's Prewarm cannot fetch
	// them, and the hosts are contacted during the scan rather than before it.
	OnFirstUse bool
	// Providers names the clouds whose scans contact Hosts, spelled as a descriptor's `provider:`
	// is: "gcp", "aws", "azure". Empty for data a scan reads whatever it checks. A scanner that
	// serves several clouds declares it, so an allowlist built for one cloud's scan is not widened
	// by another cloud's hosts.
	Providers []string
}

// CacheVersioner is an optional interface a Scanner may implement to say what version of the tool
// and its data produced a result, so that an update to either invalidates cached results rather
// than waiting out the TTL.
//
// The engine calls CacheVersion once per scan job, whether or not caching is enabled: the key
// needs it when caching is on, and the report records it either way, so a stored result can say
// what produced it. Memoize any probe. Unlike Info(), this may perform I/O, and a scanner that
// shells out on every job pays for it on every job.
//
// Return "" when the version cannot be determined. The key then falls back to Info().Version and
// the report records an absence, both of which are better than a placeholder: an invented version
// makes two genuinely different tools look identical to whatever compares them later.
type CacheVersioner interface {
	CacheVersion(ctx context.Context) string
}

// Rate is how often a scanner may run: Requests in each Per.
//
// Expressed as a rate rather than a delay because that is how the services publishing one express
// it. "4 requests per minute" is copied from a vendor's page without arithmetic, and a value
// someone has to convert is a value someone converts wrongly.
type Rate struct {
	Requests int
	Per      time.Duration
}

// Interval is the spacing the engine applies between calls: the rate, spread evenly.
//
// Evenly rather than in bursts. A burst of four followed by a minute of silence obeys the letter
// of "4 per minute" and is exactly the shape that trips a vendor's throttle, because their window
// is rarely aligned with ours. Spacing them also means a run that is interrupted has consumed
// what it appeared to.
func (r Rate) Interval() time.Duration {
	if r.Requests <= 0 || r.Per <= 0 {
		return 0
	}
	return r.Per / time.Duration(r.Requests)
}

// RateLimited is an optional interface a Scanner may implement when it must not be called more
// often than some limit, almost always because it calls a hosted API that publishes one.
//
// The engine waits **before** taking a concurrency slot, so a scanner spacing its calls fifteen
// seconds apart does not hold workers idle while everything else queues behind it. A rate limit
// is one scanner's constraint and must not become the run's.
//
// Given the job's Config because the limit is often a property of the caller's account rather
// than of the service: the same API commonly allows a few requests a minute on a free key and
// hundreds on a paid one. A scanner that hardcoded the free tier would throttle a customer who
// had paid not to be.
//
// A zero Rate means no limit.
type RateLimited interface {
	RateLimit(cfg Config) Rate
}

// HistoryReader is an optional interface a Scanner may implement to say that its answer depends on
// the repository's commit history rather than only on the tree at one revision.
//
// It changes what a cached result may be keyed on. A job that reads a tree can be keyed on the
// content of the part it reads, so a monorepo commit touching one component leaves every other
// component's entry valid. A job that reads history cannot: two commits can carry an identical
// tree and different history, a revert of a revert or an empty commit, and a key over the tree
// would serve one run's answer to the other.
//
// Gitleaks in history mode is the case this exists for. A scanner that does not implement it is
// taken to read the tree, which is true of everything else.
type HistoryReader interface {
	ReadsHistory(cfg Config) bool
}

// SettingFiler is an optional interface a Scanner may implement to name the files and directories
// its settings point it at, such as a ruleset or a template directory, as the descriptor writes
// them. They are read relative to where Draugr runs.
//
// The engine records each one's digest beside the descriptor's declaration. A pull request that
// edits a ruleset in place leaves the setting that names it as it was, and still changes what the
// scanner finds as surely as a new setting would.
type SettingFiler interface {
	SettingFiles(cfg Config) []string
}

// Prewarmer is an optional interface a Scanner may implement to warm shared, expensive state once
// before a run's concurrent fan-out, e.g. downloading a vulnerability database, so that many
// parallel scans don't each cold-start it (a thundering herd). The engine calls Prewarm once per
// distinct scanner, before scans start; a returned error is best-effort (logged, not fatal. The
// scan will surface any real problem). Implementations should memoize.
type Prewarmer interface {
	Prewarm(ctx context.Context) error
}

// LocalDataReader is an optional interface a Scanner may implement to say that a job with cfg reads a
// copy of its data the descriptor names, and so needs nothing fetched. The engine does not call
// Prewarm for such a job, which on a runner with no egress would wait for a host it cannot reach.
type LocalDataReader interface {
	ReadsLocalData(cfg Config) bool
}

// DataState is what a scanner can say about one data source as it stands on this machine.
type DataState struct {
	// Name is the data source's name, as ScannerInfo.Data gives it.
	Name string
	// Version is the tool's identifier for this copy: a schema version, a template-set release, a
	// bundle digest. Empty where the tool gives none.
	Version string
	// Published is when the data's publisher built it, and Downloaded when this machine fetched it.
	// Either is zero where the tool does not say.
	Published  time.Time
	Downloaded time.Time
	// TooOld is the tool's own verdict that this copy is past the age it accepts, in its words.
	// Empty where the tool accepts it or has no such rule.
	TooOld string
}

// DataStater is an optional interface a Scanner may implement to report the state of the data it
// reads: its version, when it was published and when it was downloaded. The engine asks once per
// distinct scanner after the warm-up, so the state describes the data the run used.
type DataStater interface {
	DataState(ctx context.Context) []DataState
}

// OriginDraugr marks a scanner whose detection logic is Draugr's own rather than an external
// tool's. It is the value the registry stamps on every built-in native scanner.
const OriginDraugr = "draugr"

// ExclusiveGoPackageLoad is the ScannerInfo.Exclusive resource of a scanner that loads a Go
// module's packages with the go command, which compiles them with as many processes as the
// machine's CPUs, or as the per-tool bound allows where the run limits tool threads.
const ExclusiveGoPackageLoad = "go-package-load"

// ExclusiveTerraformModuleCache is the ScannerInfo.Exclusive resource of a scanner that runs Trivy
// over Terraform. Trivy downloads a remote module into one directory under the system's temporary
// directory, removing it and cloning in place with no lock. A second job using that module then
// either fails to load it or reads the directory while the first is still writing, and reports
// nothing from it with no error, so the repository reads as clean.
const ExclusiveTerraformModuleCache = "terraform-module-cache"

// ScannerInfo describes a scanner and its capabilities.
type ScannerInfo struct {
	// Name is the scanner identifier, e.g. "trivy".
	Name string
	// Binary is the external executable the scanner shells out to, e.g. "trivy". Empty for
	// scanners that need no external tool. Used by `draugr doctor` to check availability.
	Binary string
	// AlsoRequires names further executables that must be present for the scanner to work.
	//
	// Some tools shell out in turn: kube-bench's CIS policy checks are scripts that invoke
	// kubectl, so a machine with kube-bench and no kubectl fails at scan time rather than at
	// `draugr doctor`. Declaring the whole requirement is what lets the preflight check be
	// worth running.
	AlsoRequires []string
	// Version is the scanner/plugin version; it participates in the cache key.
	Version string
	// Data is the reference data this scanner reads to do its work, and nil for one whose rules
	// travel in its own binary. See DataSource.
	Data []DataSource
	// Origin names who publishes the tool this scanner runs, the upstream project, not the scanner's
	// author. "aquasecurity" for Trivy and kube-bench, "projectdiscovery" for Nuclei, "draugr" for a
	// scanner whose detection logic is Draugr's own.
	//
	// Read rather than declared, when it can be: OriginDraugr is stamped by the registry for
	// built-ins, and a plugin's Origin is stamped by whatever loaded it. A scanner that could name
	// its own origin could claim one, and the whole value of the field is that a reader can trust
	// it. "which of these is a third party executing on my machine" is a supply-chain question, and
	// an answer the subject supplies is not an answer.
	Origin string
	// Controls are the security controls this scanner can serve, e.g. ["images"].
	Controls []string
	// TargetKinds are the target kinds this scanner accepts.
	TargetKinds []TargetKind
	// Reachability marks a scanner that decides whether existing findings can be reached rather
	// than producing findings of its own.
	//
	// It changes how the scanner is selected, and that is the point. Every other scanner under a
	// control adds findings, so enabling one from the control's scanner block means "check this
	// too". A reachability analyzer adds none and instead ranks findings already there *down*, which
	// can turn a failing gate green. So it is enabled from config.reachability, beside
	// config.exploitability, where a decision about how findings are ranked is reviewed rather than
	// buried in a list of tools.
	Reachability bool
	// ClusterWide marks a scanner whose findings always describe a whole cluster, whatever the
	// target asked for.
	//
	// A component narrows its infrastructure surface with `namespaces`, and a scanner that cannot
	// honor that has two ways to behave and only one of them is honest: report the cluster against a
	// component that claims part of it, or refuse. Refusing is what they do, but a scanner only
	// finds out once it has been handed a target, which is partway through a run, after a cluster
	// has been contacted.
	//
	// Declared here so the descriptor can be refused instead: the pairing is visible in the file,
	// and `draugr validate` is the cheap place to be told.
	ClusterWide bool
	// ModuleManifest names the file marking the root of the build unit this scanner analyzes
	// whole, `go.mod` for a Go analyzer. Empty for a scanner that reads files one at a time.
	//
	// Such an analyzer type-checks packages, and a package needs every package it imports, so a
	// checkout narrowed to one component's `paths` can leave nothing that compiles. Set, the engine
	// widens a scoped job to the modules its paths belong to and gives each finding to the
	// component whose paths hold its file. A file-by-file analyzer reads each module once however
	// many components share it; a Reachability analyzer is run once per component, starting from
	// the component's own paths (RepositoryTarget.Entry).
	ModuleManifest string
	// ReadsAfter names the scanners whose jobs on a target must finish before this scanner's job on
	// the same target starts. A repository is the same target whatever paths each job reads. Empty
	// for a scanner whose result depends on nothing another scanner leaves behind.
	//
	// It exists for state outside the target that one tool fills and another reads. Loading a Go
	// module's packages downloads the modules it needs into the shared module cache, and a license
	// read from that cache depends on whether the download had finished. Run concurrently, the
	// reader sees whatever had landed when it looked, and two scans of one tree disagree.
	//
	// Declared rather than coded into one scanner so the engine can schedule it. Only jobs planned
	// in the same run are waited for, a job that fails releases its readers as surely as one that
	// succeeds, a waiting job holds no concurrency slot, and the time spent waiting is reported
	// under this scanner's name with the run's other waits. The declarations across a registry
	// must not form a cycle; a run that plans one reports it and orders nothing.
	ReadsAfter []string
	// ReadsAfterRun widens ReadsAfter to the whole run: this scanner's job waits for every job of
	// the named scanners, on any target, rather than only those on its own. For state the run's
	// targets share, as every repository's Go loaders fill one module cache, so a module another
	// repository downloads is either in the cache for every read of it or for none.
	ReadsAfterRun bool
	// Exclusive names a resource this scanner's jobs use whole. Jobs of every scanner declaring the
	// same name never run at the same time in one run, on any target. Empty for a scanner whose
	// jobs may run beside each other.
	//
	// It exists for a tool whose own parallelism already fills what Draugr lets each tool use: the
	// machine's CPUs, or the bound each tool is held to where the run limits tool threads. Loading a
	// Go module's packages starts up to that many compile processes, so two loads at once take
	// twice it, and a run over many Go repositories takes memory in proportion to how many it loads
	// together. One load at a time keeps the run within it. It serves too
	// for a tool whose jobs corrupt each other's shared state, as ExclusiveTerraformModuleCache says.
	//
	// Declared rather than coded into one scanner so the engine can schedule it. A job takes the
	// resource after the jobs it reads after have finished and before its concurrency slot, so a
	// job waiting for the resource holds no slot, and a job holding it releases it when it ends,
	// however it ends. The time spent waiting is reported under this scanner's name with the run's
	// other ordering waits. Use a declared constant, such as ExclusiveGoPackageLoad, so scanners
	// that share a resource name it the same way.
	Exclusive string
	// ConfigSchema is a JSON Schema for Config; it drives validation and the config wizard.
	ConfigSchema json.RawMessage
	// Effects declare what this scanner does to a target beyond reading it. Empty. The common case.
	// Means it reads an artifact and nothing else.
	//
	// Draugr surfaces these before a scan runs and records them in the report afterwards, and
	// refuses to run a scanner whose effects have not been acknowledged. A scanner that omits an
	// effect it has is worse than one that overstates: the point is that nothing consequential
	// happens to a target without the operator having agreed to it.
	Effects []Effect
}

// EffectKind categorizes what a scanner does beyond reading its target.
type EffectKind string

// The kinds of effect a scanner can declare.
//
// The distinction that matters is the **target**. Fetching a vulnerability database from a vendor
// is a network call, but it is not a consequence for the thing being scanned, and it is not an
// effect. Sending traffic to the customer's endpoint is. And so is sending the customer's data to
// somebody else, which is a consequence for them rather than for the target.
const (
	// EffectNetwork sends traffic to the target rather than reading an artifact. Probing a host
	// you do not own is unlawful in many jurisdictions, which is why it is worth stating even
	// though it changes nothing.
	EffectNetwork EffectKind = "network"
	// EffectDisclosure sends information about the target to a third party. The target is
	// unaffected; somebody else learns something about it.
	//
	// Distinct from EffectNetwork because the risk is a different one and lands on a different
	// party. Network traffic asks whether you are entitled to probe a host. This asks whether you
	// are content for a vendor to know what you just told them, a hostname, a dependency manifest, a
	// repository's source. Reported as the same kind, a reputation lookup and a source-code upload
	// would be indistinguishable in a report, and they are not remotely the same decision.
	//
	// Detail carries what is actually sent, which is where the whole range lives.
	EffectDisclosure EffectKind = "disclosure"
	// EffectMutate creates or changes something that outlives the scan.
	EffectMutate EffectKind = "mutate"
	// EffectPrivilege needs access beyond what reading the target requires.
	EffectPrivilege EffectKind = "privilege"
)

// RequiresConsent reports whether an effect must be acknowledged before a scanner runs.
//
// Mutating a target or asking for elevated access is a decision someone should make on purpose.
//
// Network traffic and disclosure are declared and recorded but not gated: the controls that do
// them exist to do them, and demanding consent per run for the thing the control is *for* trains
// people to agree without reading. Both carry an obligation that is stated rather than enforced.
// That you are entitled to probe the host, and that you are content for the third party to know
// what you sent. A scanner that discloses also needs a credential the operator had to go and
// obtain, so the decision was already made somewhere it could be thought about.
//
// An organization wanting to forbid disclosure outright wants a policy, not a per-run prompt.
// That belongs in configuration rather than here, where it would become a keystroke everybody
// learns to skip.
func (k EffectKind) RequiresConsent() bool {
	return k == EffectMutate || k == EffectPrivilege
}

// Effect is something a scanner does to a target beyond reading it.
type Effect struct {
	Kind EffectKind
	// Detail is one line, addressed to whoever has to approve it: what will happen, in terms of
	// the target rather than the implementation.
	Detail string
	// Option is the boolean option in the scanner's Saga block that gives a job this effect, and
	// empty for an effect every job has. A job whose config leaves the option unset or false does
	// not have the effect. Declared here rather than decided inside the scanner, so a listing can
	// say which option turns it on before any descriptor is read.
	Option string
	// Default is the Option's value where the config leaves it unset: true for an option that is on
	// unless somebody turns it off.
	Default bool
	// Online marks an effect that happens only by reaching the internet, which a run under
	// --offline does not do, so an offline job does not have it.
	Online bool
	// Spec marks an effect a job has only where its target is a host that declares spec, an
	// OpenAPI document the scan takes its requests from. Read from the target rather than the
	// scanner's Saga block, so EffectsFor, which sees only the block, never includes it.
	Spec bool
	// Source marks an effect a job has only where its target is an import that names this source, a
	// service whose alerts are read in place of a file (FileTarget.Source). Read from the target, as
	// Spec is, so EffectsFor never includes it, and an import of a file never has it.
	Source string
}

// EffectsFor is the effects a job of the scanner described by info has under cfg: every effect
// with no Option, and each one whose Option is true, as cfg sets it or as its Default leaves it,
// less any Online effect when this process is offline. An effect marked Spec or Source depends on
// the job's target, which cfg does not hold, so it is left out; EffectsForJob includes it.
func EffectsFor(info ScannerInfo, cfg Config) []Effect {
	return EffectsForJob(info, ScanJob{Config: cfg})
}

// EffectsForJob is the effects job has, as EffectsFor gives them for its config, each effect
// marked Spec where the job's target is a host that declares spec, and each marked Source where it
// is an import of that source.
func EffectsForJob(info ScannerInfo, job ScanJob) []Effect {
	cfg := job.Config
	host, _ := job.Target.(HostTarget)
	file, _ := job.Target.(FileTarget)
	var out []Effect
	for _, e := range info.Effects {
		if e.Spec && host.Spec == nil {
			continue
		}
		if e.Source != "" && file.Source != e.Source {
			continue
		}
		if e.Option != "" {
			on, set := cfg[e.Option].(bool)
			if !set {
				on = e.Default
			}
			if !on {
				continue
			}
		}
		if e.Online && netpolicy.Offline() {
			continue
		}
		out = append(out, e)
	}
	return out
}

// EffectKinds is every effect a scanner can declare, most consequential first.
//
// Exported so the Saga schema's `allowEffects` enum is generated from the taxonomy rather than
// restated beside it. The two were maintained separately, which meant adding a kind left the
// schema rejecting a value Draugr accepts, an editor disagreeing with the binary, which is the
// same drift the generated control names exist to prevent.
func EffectKinds() []EffectKind {
	return []EffectKind{EffectMutate, EffectPrivilege, EffectNetwork, EffectDisclosure}
}

// Describe explains a kind in one line, for a schema tooltip or a listing.
func (k EffectKind) Describe() string {
	switch k {
	case EffectMutate:
		return "creates or changes something that outlives the scan"
	case EffectPrivilege:
		return "needs access beyond what reading the target requires"
	case EffectNetwork:
		return "sends traffic to the target rather than reading an artifact"
	case EffectDisclosure:
		return "sends information about the target to a third party"
	default:
		return string(k)
	}
}
