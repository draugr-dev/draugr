// Package engine orchestrates a run: it expands a Saga into scan jobs
// (controllers × components), executes them with bounded parallelism, and aggregates
// each control's results. Content-hash caching and the full describe→publish pipeline
// build on this.
package engine

import (
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"net/url"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"
	"go.opentelemetry.io/otel/metric"
	"go.opentelemetry.io/otel/trace"

	"github.com/draugr-dev/draugr/internal/english"
	"github.com/draugr-dev/draugr/internal/git"
	"github.com/draugr-dev/draugr/internal/netpolicy"
	"github.com/draugr-dev/draugr/internal/toolexec"
	"github.com/draugr-dev/draugr/internal/tools"
	"github.com/draugr-dev/draugr/internal/upgrade"
	"github.com/draugr-dev/draugr/internal/version"
	"github.com/draugr-dev/draugr/internal/versionorder"
	"github.com/draugr-dev/draugr/pkg/cache"
	"github.com/draugr-dev/draugr/pkg/dephealth"
	"github.com/draugr-dev/draugr/pkg/plugin"
	"github.com/draugr-dev/draugr/pkg/prioritization"
	"github.com/draugr-dev/draugr/pkg/saga"
	"github.com/draugr-dev/draugr/pkg/sarif"
	"github.com/draugr-dev/draugr/pkg/sbom"
	"github.com/draugr-dev/draugr/pkg/vex"
)

// Engine plans and runs scans against a registry of controllers and scanners.
type Engine struct {
	reg         *Registry
	concurrency int
	cache       cache.Cache
	// build names the Draugr binary running the scan, version.Build, and scopes every cache key.
	build string
	// cacheable, when set, vetoes caching for targets it rejects.
	cacheable func(plugin.Target) bool
	// reportedOff names scanners the caller turned off and reports itself, which Unserved leaves out.
	reportedOff []string
	// resolveRevision turns a repository's revision into the commit it names, so a cache entry is
	// keyed on what was scanned rather than on a name that moves. Nil means nothing can answer,
	// and an unpinned repository is then not cached at all.
	resolveRevision func(ctx context.Context, url, revision string) (string, error)
	// resolveTree identifies the content of a scoped job's own subtree, so a job reading part of a
	// repository is keyed on the part rather than on the whole. Nil falls back to the commit.
	resolveTree func(ctx context.Context, url, commit string, paths []string) (string, error)
	// resolveModules lists the module directories a scoped job has to analyze whole. Nil keeps every
	// job's paths as written.
	resolveModules ModuleResolver
	// revisions memoizes that per run. A descriptor naming one repository from several components
	// would otherwise ask the same question once per control.
	revisions   map[string]string
	revisionsMu sync.Mutex
	// workingTree scans repositories as they are on disk rather than at their committed revision.
	workingTree bool
	// resolveRemote names a local checkout by its remote. See WithRemoteResolver.
	resolveRemote RemoteResolver
	prioritize    Prioritizer
	// resolveHealth fills `health` with what is known about the packages this run found, and
	// health is handed to the prioritizer before any of them are known. Nil unless a descriptor
	// asked for the signal.
	resolveHealth DependencyHealthResolver
	health        *dephealth.Source
	// imagePrograms reads the Go programs in images, nil where nothing was supplied.
	imagePrograms ImagePrograms
	// skipPrewarm suppresses the pre-run warm-up of shared scanner state (Trivy's database,
	// Nuclei's templates), which is the only part of a scan that reaches the network on its own.
	skipPrewarm bool
	sbomGen     sbom.Generator
	// vex are supplier documents already resolved by the caller. Resolved outside the engine on
	// purpose: reading one may mean a network fetch or a git clone, and the engine reaches the
	// network only through the scanners it runs.
	vex vex.Set
	// progress, when set, receives a snapshot as each job starts and finishes.
	progress ProgressFunc
	// allowEffects are scanner effects accepted for this invocation, layered over the Saga's.
	allowEffects []string
	// scope narrows the run to named components and controls; the zero value scans everything.
	scope Scope
	// consulted names the exploitability datasets available to the prioritizer. Told to the
	// engine rather than derived from it: the prioritizer is a closure, and what it can answer
	// from is not something the engine can inspect.
	consulted []sarif.Consulted
	// contextFloors names the controls the prioritizer ranks at a context tier of their own. Told
	// to the engine for the same reason as consulted.
	contextFloors []string
	// registryCredential says whether this machine holds a credential for a registry. See
	// WithRegistryCredentials.
	registryCredential func(ctx context.Context, host string) (bool, error)
	// localImage says whether the local Docker daemon holds an image, and whether any daemon
	// answered. See WithLocalImages.
	localImage func(ctx context.Context, ref string) (held, reachable bool)
}

// Prioritizer computes a finding's priority band from its control and its component's risk
// classification. Injected via WithPrioritization so the engine stays decoupled from the
// prioritization matrices and per-control minimum severities; nil disables priority stamping.
type Prioritizer func(control string, exposure saga.Exposure, criticality saga.Criticality, res sarif.Result) Priority

// Priority is what a Prioritizer decided, and why where there is a why.
//
// A struct rather than a bare band because the band alone states a conclusion and withholds its
// premise, and because the next thing worth explaining about a ranking will not be the last.
type Priority struct {
	// Band is the action band, P1–P4. Empty leaves the finding unstamped.
	Band string
	// Escalation is set when exploitability data raised the severity the band was computed
	// from. Nil when the scanner's own rating stood.
	Escalation *sarif.Escalation
	// Exploited is the catalog of observed exploitation that lists the finding, whether or not it
	// raised the severity. Nil where none does.
	Exploited *sarif.Match
	// CVELookup is the CVE an advisory database lists for a finding that names none itself, the one
	// KEV and EPSS were asked about. Nil where the finding names its CVE or nothing was found.
	CVELookup *sarif.CVELookup
	// Floor explains a band that the component's classification alone does not account for,
	// because the control declared that exposure does not bound its findings. Empty when the
	// matrices' own answer stood.
	Floor string
	// RankedAs is the severity the band was computed from when reachability analysis lowered it.
	// Empty when nothing lowered it, which is every finding that is reachable, unanalyzed, or
	// already at the bottom band.
	RankedAs sarif.Severity
	// ShippedAs is the severity the band was computed from when no binary built from the finding's
	// dependency file installs its version. Empty when that did not lower it, which includes every
	// finding reachability already lowered: a finding moves down one step at most.
	ShippedAs sarif.Severity
	// SeverityFloor is the control's minimum severity, set only where it raised the rating the band
	// was computed from. Empty where the control declares no floor or the rating was already at or
	// above it.
	SeverityFloor sarif.Severity
	// Cap explains a band held below what the severity and context gave, as sarif.Result.PriorityCap
	// records it. Empty when nothing held it down.
	Cap string
}

// Option configures an Engine.
type Option func(*Engine)

// WithConcurrency sets the maximum number of scan jobs running at once. Values < 1 are
// ignored (the default is used).
func WithConcurrency(n int) Option {
	return func(e *Engine) {
		if n >= 1 {
			e.concurrency = n
		}
	}
}

// WithCache enables result caching: a cache hit for a job's key reuses the stored report
// instead of re-scanning. A nil cache disables caching (the default).
func WithCache(c cache.Cache) Option {
	return func(e *Engine) { e.cache = c }
}

// WithCacheableTarget restricts caching to targets the predicate accepts.
//
// Draugr's cache is content-addressed, which holds only while a target's identity is its content.
// A container image named by a mutable tag breaks that: the name is stable while the bytes behind
// it are not. This is the hook for a caller that would rather re-scan than be wrong about one.
//
// Nil accepts everything, which is the default.
func WithCacheableTarget(fn func(plugin.Target) bool) Option {
	return func(e *Engine) { e.cacheable = fn }
}

// WithRevisionResolver lets the engine learn which commit a repository's revision names.
//
// A cache entry has to be keyed on what was scanned. A revision like `main`, or none at all, names
// whatever the branch points at now, so an entry stored under it outlives the commit it described
// and the next run at any commit is served the previous one's findings. The direction that shows
// up is a stale failure; the direction that does not is a clean answer about a commit that
// introduced something.
//
// Injected rather than built in, because resolving means running git, and the engine deliberately
// knows nothing about how a repository is fetched. Without one, an unpinned repository is scanned
// normally and not cached: a slower run is a fair price, and a wrong answer is not.
func WithRevisionResolver(fn func(ctx context.Context, url, revision string) (string, error)) Option {
	return func(e *Engine) { e.resolveRevision = fn }
}

// WithTreeResolver supplies the identity of a scoped job's own subtree at a commit.
//
// Without one, every job over a repository is keyed on that repository's commit, so a monorepo
// commit touching one component invalidates every other component's cached result. A monorepo
// takes a commit every few minutes, which is where the cache was going to matter most.
func WithTreeResolver(fn func(ctx context.Context, url, commit string, paths []string) (string, error)) Option {
	return func(e *Engine) { e.resolveTree = fn }
}

// WithModuleResolver supplies the module directories a scoped job has to analyze whole. See
// ModuleResolver.
//
// Without one, a scanner that analyzes whole modules reads a component's paths as written, which
// works for a component holding its own module and leaves nothing that compiles for one holding
// part of a module.
func WithModuleResolver(fn ModuleResolver) Option {
	return func(e *Engine) { e.resolveModules = fn }
}

// WithWorkingTree scans repositories as they are on disk, uncommitted work included, instead of
// at their committed revision.
//
// Also refuses to cache what it scans. A working tree's content changes between two runs at the
// same revision, so a content-addressed cache keyed on the revision would serve the previous
// edit's findings. Which is the exact opposite of what somebody iterating on a fix needs.
func WithWorkingTree() Option {
	return func(e *Engine) {
		e.workingTree = true
		prev := e.cacheable
		e.cacheable = func(t plugin.Target) bool {
			if r, ok := t.(plugin.RepositoryTarget); ok && r.WorkingTree {
				return false
			}
			return prev == nil || prev(t)
		}
	}
}

// WithPrioritization stamps each finding with a priority band computed by p. Priority is
// applied per run (never cached), since it depends on the component's current classification.
func WithPrioritization(p Prioritizer) Option {
	return func(e *Engine) { e.prioritize = p }
}

// WithConsulted records which exploitability datasets the prioritizer could answer from, so the
// result can say so whether or not any of them moved a finding.
//
// Separate from WithPrioritization because the prioritizer is a function: what it consults is
// closed over and cannot be read back out. A caller that enriches without calling this produces a
// run whose evidence cannot distinguish "not on KEV" from "KEV was never loaded". Which is the
// distinction that makes a band explainable.
func WithConsulted(feeds []sarif.Consulted) Option {
	return func(e *Engine) { e.consulted = feeds }
}

// WithContextFloors names the controls whose findings the prioritizer ranks at a context tier of
// their own, whatever the component declares, so the result can say a floor applied whether or not
// it raised anything.
//
// Separate from WithPrioritization for the reason WithConsulted is: which controls the prioritizer
// floors is closed over and cannot be read back out. A run that ranks with a floor and does not
// record it reports a floor that raised nothing exactly as it reports one that never applied.
func WithContextFloors(controls []string) Option {
	return func(e *Engine) { e.contextFloors = controls }
}

// WithRegistryCredentials supplies how to find out whether this machine holds a credential for a
// container registry, so an image the registry refused says whether a login was missing.
//
// Asked after the scans, once for each registry that refused an image, and never for one that did
// not. Injected rather than built in, because the answer comes from the machine's own container
// configuration, which can mean running a credential helper. Nil leaves the question unanswered, and
// the refusal is reported without it.
func WithRegistryCredentials(fn func(ctx context.Context, host string) (bool, error)) Option {
	return func(e *Engine) { e.registryCredential = fn }
}

// WithLocalImages lets the engine ask whether the local Docker daemon holds an image, and whether
// any daemon answered, so an image a registry refused says when it was built here and never pushed,
// or when no daemon could be asked. Asked after the scans, only for refused images. Nil leaves the
// question unanswered.
func WithLocalImages(fn func(ctx context.Context, ref string) (held, reachable bool)) Option {
	return func(e *Engine) { e.localImage = fn }
}

// ProgressEvent is what a run is doing at one moment: how much is done, and what is in flight.
//
// A snapshot rather than a stream of starts and stops, because the consumer renders a line and a
// line shows a state. Reconstructing that state from events is work every consumer would repeat,
// and get subtly differently.
type ProgressEvent struct {
	// Total is how many jobs were planned, and Complete how many have finished. Including those that
	// failed, were served from cache, or shared a scan with an identical job. A reader watching this
	// wants to know when it ends, and every one of those ends it.
	Total    int
	Complete int
	// Running names what is in flight as "control/scanner", sorted so the line does not reorder
	// itself between updates for reasons that mean nothing.
	Running []string
	// Steps is the same run broken down by what is doing the work, so a display can show a
	// scanner finishing rather than vanishing. Sorted by name, so it does not reorder itself
	// between updates for reasons that mean nothing to a reader watching it.
	Steps []ProgressStep
	// Failed is how many jobs have failed so far.
	//
	// Reported while the run continues because the answer changes what a reader does with the
	// next twenty seconds. A scan whose every image job is failing to authenticate is one to
	// stop and fix, and learning that only from the report means waiting out a run that was
	// never going to cover them.
	Failed int
	// Refreshing names the scanner data being refreshed before the jobs start, such as "trivy
	// vulnerability database", and is empty once the jobs have begun. On a first run that refresh
	// can be most of the wait, and a display showing no job moving cannot say why without it.
	Refreshing string
}

// ProgressStep is one control/scanner pair and how its jobs are going.
//
// Planned up front rather than discovered as work starts, so the display can show what has not
// begun as well as what has: a reader watching a list that only grows cannot tell a scanner that
// is slow from one that has not been reached.
type ProgressStep struct {
	// Control and Scanner name the work. Together they are how a reader recognizes it.
	Control string
	Scanner string
	// Total is how many jobs this pair has, and the rest is where they have got to.
	Total   int
	Done    int
	Failed  int
	Running int
	// RunningSince is when this step's earliest still-running job started, zero when none is.
	//
	// A time rather than a duration, so a display can recompute the elapsed figure whenever it
	// repaints. Progress is reported when a job starts or finishes, and a step with one slow job
	// produces no events at all while it runs. Which is exactly when somebody is asking whether it is
	// working.
	RunningSince time.Time
}

// Name is how the step is identified in a display.
func (s ProgressStep) Name() string { return s.Control + "/" + s.Scanner }

// ProgressFunc receives a snapshot whenever a job starts or finishes.
//
// Called while the run holds its lock, so it must not block: it exists to update a display, and a
// display that stalls the scan it describes is worse than no display.
type ProgressFunc func(ProgressEvent)

// WithProgress reports what a run is doing while it does it.
//
// A scan plans one job per repository, image, host and cluster and runs them concurrently, and the
// slow ones are the interesting ones, an image pulling, a benchmark Job waiting to be scheduled.
// Without this a run that is working and a run that is stuck are indistinguishable for as long as
// they last, which on a first scan is minutes.
func WithProgress(fn ProgressFunc) Option {
	return func(e *Engine) { e.progress = fn }
}

// WithoutPrewarm skips the pre-run warm-up of shared scanner state.
//
// For a run that must not refresh scanner data. The scan still happens against whatever each tool
// already has on disk, and a tool with nothing on disk reports that itself. Which is a more
// specific message than the engine could produce on its behalf. Offline (netpolicy.Offline) the
// engine skips the warm-up whether or not this is given, so a caller cannot forget it.
func WithoutPrewarm() Option {
	return func(e *Engine) { e.skipPrewarm = true }
}

// RemoteResolver reports the repository a local checkout was cloned from, or "" when the path is
// not a local checkout, has no remote, or should not be resolved.
//
// Injected because resolving one means running git, which lives in internal/, the same arrangement
// as the SBOM generator. It also makes "do not resolve" expressible by simply not supplying one,
// which is what a vendored copy or an air-gapped mirror wants: there the path is the more truthful
// answer, because the remote is absent or names something the tree no longer matches.
type RemoteResolver func(path string) string

// WithScope narrows the run to named components and controls. The zero Scope scans everything.
func WithScope(sc Scope) Option {
	return func(e *Engine) { e.scope = sc }
}

// WithRemoteResolver names local checkouts by the repository they came from.
func WithRemoteResolver(r RemoteResolver) Option {
	return func(e *Engine) { e.resolveRemote = r }
}

// WithSBOM supplies the generator used when a Saga enables config.sbom. Injected rather than
// imported so pkg/engine stays free of a concrete tool, exactly as it does for scanners. Nil
// (the default) means a Saga asking for SBOMs gets an error rather than silence.
func WithSBOM(g sbom.Generator) Option {
	return func(e *Engine) { e.sbomGen = g }
}

// WithVEX supplies exploitability claims somebody else made, already resolved.
//
// Takes documents rather than descriptor sources because resolving a source can mean fetching a
// URL or cloning a repository, and an engine that did either would be reaching the network on its
// own account, the one thing the prewarm and the deterministic-core rule exist to keep out of it.
// The caller reads them; the engine only applies them.
func WithVEX(set vex.Set) Option {
	return func(e *Engine) { e.vex = set }
}

// WithAllowedEffects accepts scanner effects for this invocation, on top of whatever the Saga
// accepts. Backs the --allow-effects flag.
func WithAllowedEffects(kinds []string) Option {
	return func(e *Engine) { e.allowEffects = kinds }
}

// New creates an Engine over the given registry. By default it runs as many jobs at once as
// toolexec.DefaultJobs gives for this machine.
func New(reg *Registry, opts ...Option) *Engine {
	e := &Engine{reg: reg, concurrency: defaultConcurrency(), build: version.Build()}
	for _, opt := range opts {
		opt(e)
	}
	return e
}

// peakToolMemory reads Stats.PeakToolMemory. A variable so a test can give it a value of its own
// rather than whatever processes the test binary has run.
var peakToolMemory = toolexec.PeakMemory

// peakOwnMemory reads Stats.PeakOwnMemory, a variable for the same reason.
var peakOwnMemory = toolexec.OwnPeakMemory

// memoryLimit reads Stats.MemoryLimit, a variable so a test can hold a run to a limit of its own.
var memoryLimit = toolexec.MemoryLimit

// defaultConcurrency is how many jobs run at once when nobody chose: one per CPU or per two GiB of
// memory this process may use, whichever is fewer (toolexec.DefaultJobs). A variable so a test can
// hold it to a machine of its own.
var defaultConcurrency = toolexec.DefaultJobs

// PlannedJob is a scan job tagged with the control that produced it and the risk
// classification of the component it targets (empty for project-scoped controls).
type PlannedJob struct {
	Control string
	Job     plugin.ScanJob
	// Component names the part of the application being scanned, empty for a project-scoped
	// control. Carried alongside the classification rather than derived from it: exposure and
	// criticality say what a component is worth, and a reader also has to know which one it was.
	Component   string
	Exposure    saga.Exposure
	Criticality saga.Criticality
	// Labels are what the component declares about itself, carried onto every finding it produces.
	Labels map[string]string
	// UpgradePolicy is the largest version step the fix list may propose for this component's
	// dependency findings, empty where it is the default of major.
	UpgradePolicy saga.UpgradeStep
	// UpgradePolicyFrom is the descriptor key that set UpgradePolicy, `config.fixes.upgrade` or the
	// component's own. Empty with UpgradePolicy.
	UpgradePolicyFrom string
	// owner decides which of a module-wide analysis's findings are this job's, for a job widened
	// to the modules its paths belong to. Nil for every other job. See widenToModules.
	owner *moduleOwner
}

// Plan expands the model into scan jobs. Only registered controllers that are enabled
// (project-level for project-scoped controllers, per-component for component-scoped ones)
// are planned. Controllers are visited in name order for determinism.
func (e *Engine) Plan(model saga.Model) ([]PlannedJob, error) {
	var planned []PlannedJob
	var errs []error
	permitted := allowedEffects(model.Config.AllowEffects, e.allowEffects)

	for _, name := range sortedControllerNames(e.reg.controllers) {
		ctrl := e.reg.controllers[name]
		switch ctrl.Info().Scope {
		case plugin.ScopeProject:
			if !e.scope.includesControl(name) || !model.Config.ControllerEnabled(name) {
				continue
			}
			jobs, err := ctrl.Plan(model, nil)
			if err != nil {
				errs = append(errs, fmt.Errorf("plan %s: %w", name, err))
				continue
			}
			jobs, verrs := e.validateConfigs(name, jobs, permitted)
			errs = append(errs, verrs...)
			planned = appendJobs(planned, name, nil, model.Config, e.resolveRemotes(e.markWorkingTree(jobs)))
		case plugin.ScopeComponent:
			if !e.scope.includesControl(name) {
				continue
			}
			for i := range model.Components {
				comp := &model.Components[i]
				if !e.scope.IncludesComponent(comp.Name) || !comp.ControllerEnabled(name, model.Config) {
					continue
				}
				jobs, err := ctrl.Plan(model, comp)
				if err != nil {
					errs = append(errs, fmt.Errorf("plan %s/%s: %w", name, comp.Name, err))
					continue
				}
				jobs, verrs := e.validateConfigs(name+"/"+comp.Name, jobs, permitted)
				errs = append(errs, verrs...)
				planned = appendJobs(planned, name, comp, model.Config, e.resolveRemotes(e.markWorkingTree(jobs)))
			}
		}
	}
	e.markCertificateReported(planned)
	imported, ierrs := e.planImports(model)
	planned = append(planned, imported...)
	errs = append(errs, ierrs...)
	slog.Debug("planned scan jobs", "jobs", len(planned), "controls", len(e.reg.controllers))
	for _, pj := range planned {
		// Identity, not the struct. A repository's URL and its resolved remote both carry whatever
		// credentials were used to fetch it, a CI runner writes a token straight into the remote, and
		// formatting the target printed them into the log. Identity is credential-free by construction,
		// which is the property this relies on.
		slog.Debug("planned job",
			"control", pj.Control, "scanner", pj.Job.Scanner,
			"target", pj.Job.Target.Identity(), "target_kind", pj.Job.Target.Kind())
	}
	return planned, errors.Join(errs...)
}

// validateConfigs drops any job whose Config fails its scanner's declared ConfigSchema, so a
// mistyped or ill-typed Saga option is rejected before scanning rather than silently ignored.
// It returns the surviving jobs and each distinct refusal once. Jobs for an unregistered scanner
// pass through (the run reports the missing scanner); scanners without a schema are not checked.
//
// Once rather than per job, because a component listing several repositories plans one job each,
// and an effect nobody accepted or an option the scanner rejects is refused the same way for every
// one of them: the reader has one thing to fix, and the console cuts a row after its first lines.
func (e *Engine) validateConfigs(label string, jobs []plugin.ScanJob, permitted map[plugin.EffectKind]bool) ([]plugin.ScanJob, []error) {
	var kept []plugin.ScanJob
	var errs []error
	seen := map[string]bool{}
	refuse := func(err error) {
		if !seen[err.Error()] {
			seen[err.Error()] = true
			errs = append(errs, err)
		}
	}
	for _, job := range jobs {
		if scanner, ok := e.reg.Scanner(job.Scanner); ok {
			info := scanner.Info()
			if schema := info.ConfigSchema; len(schema) > 0 {
				if err := plugin.ValidateConfig(schema, job.Config); err != nil {
					refuse(fmt.Errorf("%s/%s: %w", label, job.Scanner, err))
					continue
				}
			}
			// The effects this job has: an effect an option turns on is asked for only where the
			// job's config sets it.
			info.Effects = plugin.EffectsForJob(info, job)
			if err := consentFor(info, permitted); err != nil {
				refuse(fmt.Errorf("%s/%s: %w", label, job.Scanner, err))
				continue
			}
		}
		kept = append(kept, job)
	}
	return kept, errs
}

// consentFor refuses a scanner whose declared effects have not been accepted.
//
// Checked while planning, so a job that is not permitted to do what it would do never starts:
// it checks out no repository and reaches no cluster. And the message says what the scanner would have
// done rather than only that it was blocked, because a refusal nobody can act on is its own kind
// of dead end.
func consentFor(info plugin.ScannerInfo, allowed map[plugin.EffectKind]bool) error {
	// Every unaccepted effect, not the first. A scanner may declare several, the kube-bench Job both
	// creates something and runs it privileged, and reporting one at a time makes accepting them a
	// sequence of scans, each ending in a refusal naming an effect the previous run did not mention.
	// The decision is whether to let this scanner do all of it, so it has to be asked once.
	var kinds []string
	var described []string
	for _, effect := range info.Effects {
		if !effect.Kind.RequiresConsent() || allowed[effect.Kind] {
			continue
		}
		kinds = append(kinds, string(effect.Kind))
		described = append(described, fmt.Sprintf("%s: %s", effect.Kind, effect.Detail))
	}
	if len(kinds) == 0 {
		return nil
	}
	// The remedy before what each effect does. The console shows a planning error in three lines and
	// cuts the rest, so a remedy after the details was the part cut first, and how much of it showed
	// depended on how long a scanner's description of its effect was.
	return fmt.Errorf(
		"this scanner has %s that %s not been accepted. Add %s to config.allowEffects in your Saga, "+
			"or pass --allow-effects %s. %s",
		english.Choose(len(kinds), "an effect", "effects"),
		english.Choose(len(kinds), "has", "have"),
		english.Choose(len(kinds), "it", "them"),
		strings.Join(kinds, ","),
		strings.Join(described, "; "))
}

// dedupeEffects collapses the same effect reported by several jobs, in a stable order.
func dedupeEffects(all []plugin.Effect) []plugin.Effect {
	if len(all) == 0 {
		return nil
	}
	seen := make(map[plugin.Effect]bool, len(all))
	out := make([]plugin.Effect, 0, len(all))
	for _, e := range all {
		if !seen[e] {
			seen[e] = true
			out = append(out, e)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Kind != out[j].Kind {
			return out[i].Kind < out[j].Kind
		}
		return out[i].Detail < out[j].Detail
	})
	return out
}

// allowedEffects merges what the descriptor accepts with what this invocation was told to allow.
func allowedEffects(fromSaga, fromFlag []string) map[plugin.EffectKind]bool {
	allowed := make(map[plugin.EffectKind]bool, len(fromSaga)+len(fromFlag))
	for _, list := range [][]string{fromSaga, fromFlag} {
		for _, k := range list {
			if k = strings.ToLower(strings.TrimSpace(k)); k != "" {
				allowed[plugin.EffectKind(k)] = true
			}
		}
	}
	return allowed
}

// Result is the outcome of a run: one aggregated ControlResult per control, plus run
// statistics.
type Result struct {
	Controls map[string]plugin.ControlResult
	Stats    Stats
	// Scope is what the run was narrowed to, empty when it was not narrowed at all.
	//
	// Carried on the result rather than left with the caller because every artifact a result
	// becomes has to be able to say so. A scoped report.json shaped exactly like an unscoped one
	// is a partial answer that anything downstream will read as a complete one.
	Scope Scope
	// Suppressed counts findings a config.exclude rule matched. They are still present in the
	// reports, marked with their justification. This is how many stopped counting.
	Suppressed int
	// LapsedExclusions are exclusions past their expiry date, which no longer suppress anything.
	// Reported so a finding that used to be accepted does not simply reappear with nothing to
	// say why.
	LapsedExclusions []saga.ExcludeRule
	// UnmatchedExclusions are rules that matched no finding in this run. Reported because an
	// exclusion doing nothing is indistinguishable from one that is working: it is usually a
	// typo, a rule id that moved, or a finding someone already fixed and forgot to stop excusing.
	UnmatchedExclusions []saga.ExcludeRule
	// Silenced counts findings the scanner set aside on its own: a directive in the source such as
	// a Semgrep `nosem`, or a rule in the scanner's own configuration such as a `.trivyignore`
	// line.
	//
	// Counted apart from Suppressed and Imported because it is the weakest of the three and the
	// only one nobody reviewed. A descriptor rule was written where whoever owns the descriptor
	// can see it; a supplier's claim is answerable by the supplier. This one was written wherever
	// it was convenient, possibly to get a build green, and folding it into either total would let
	// that hide inside a stronger answer.
	//
	// One count for both of the scanner's own, because what the number is for is true of each. The
	// finding itself carries which of the two it was.
	Silenced int
	// Unlisted are the scanners' configuration files that kept findings from a scanner without
	// listing them, one per repository, file and scanner: a `.semgrepignore`, or a `.gitleaks.toml`
	// with an allowlist. Silenced cannot count what these kept, since no scanner reported it, so the
	// run names the file instead.
	Unlisted []UnlistedSetAside
	// Imported counts findings excused by a claim somebody else made, a supplier's VEX document
	// rather than a rule in this descriptor. Counted apart from Suppressed because they answer the
	// auditor's question differently: one says we accepted this, the other says our supplier states
	// it does not apply, and a single total can only report the weaker of the two.
	Imported int
	// DevDependencies counts findings in development dependencies that a component's
	// config.controls.sca.devDependencies set aside. Apart from Suppressed because nobody judged
	// these findings: the setting names a kind of finding, and each carries OriginSetting.
	DevDependencies int
	// ProvidedDependencies counts findings in dependencies the runtime provides that a component's
	// config.controls.sca.providedDependencies set aside, apart from Suppressed for the reason
	// DevDependencies is.
	ProvidedDependencies int
	// CPEMatches counts findings a scanner matched only through a CPE that a component's
	// sca or images cpeMatches set aside, apart from Suppressed for the reason DevDependencies is.
	CPEMatches int
	// OwnPackages counts findings about the project's own package that a component's
	// config.controls.sca.ownPackages set aside, apart from Suppressed for the reason DevDependencies
	// is.
	OwnPackages int
	// NonShipping counts findings under documentation, examples or tests that a component's
	// nonShippingPaths, under sast, iac or sca, set aside, apart from Suppressed for the reason
	// DevDependencies is. The findings it counted are not here: they carry the mark and count.
	NonShipping int
	// DetectSecretsBaselines counts findings on the hashes a detect-secrets baseline records that a
	// component's config.controls.secrets.detectSecretsBaselines set aside, apart from Suppressed
	// for the reason DevDependencies is.
	DetectSecretsBaselines int
	// VEX is the supplier documents this run read, with what each contributed. Present even when
	// a document excused nothing, which is the case worth seeing: a document matching no finding
	// looks exactly like one that was never configured.
	VEX []vex.Resolved
	// UnmatchedClaims are supplier statements nothing in this run matched, for the same reason
	// UnmatchedExclusions exists. Usually it means the supplier and the scanner name a package
	// differently, which is a real finding about the document rather than a quiet no-op.
	UnmatchedClaims []vex.Claim
	// Effects records what this run did to its targets beyond reading them, deduplicated. Only
	// scans that actually executed count: a cache hit means the traffic was not sent this time,
	// and a record of effects has to describe what happened rather than what was configured.
	Effects []plugin.Effect
	// Consent is which effects the run accepted, after --allow-effects, beside what the
	// descriptor's config.allowEffects declared.
	Consent EffectConsent
	// Skipped are jobs that were planned and then not run, because the scanner could not answer
	// the question the target asked. Reported because a scanner that quietly does not run is
	// indistinguishable, in the output, from one that ran and found nothing.
	Skipped []SkippedJob
	// Unserved is what an enabled control did not check because the descriptor turned off the scanner
	// that would have.
	Unserved []Unserved
	// FailedScans are the jobs whose scanner returned an error, one per job, each with the scanner's
	// version and the target it was reading. A failed job leaves no report and so no provenance, and
	// without this a scanner that ran and failed reads the same, in an account of what ran, as one
	// that was never configured.
	FailedScans []FailedScan
	// Reported names, per control, the scanners whose jobs returned a report, sorted: from a scan,
	// from the cache or from a scan shared with another job. Beside FailedScans it says which of a
	// control's scanners its counts come from when another of them failed. Recorded here rather than
	// read off the reports' provenance, which a scanner reporting no version does not leave.
	Reported map[string][]string
	// Targets is what became of each distinct target the run planned: read, failed or skipped, and
	// the components that declared it. A count of what was declared beside what was reached is the
	// one thing a reader of the report cannot otherwise get without parsing scanner text.
	Targets []TargetOutcome
	// Inputs is what the dependency scans read, per component and control, with the dependency
	// files in the tree that none of them read. Reported because a scan that could not read a
	// manifest finds nothing in it, and that reads as a clean result.
	Inputs []InputCoverage
	// UnreadChecks are the checks a scan could not evaluate, by component and service, each with
	// the reason. Reported because a check whose read was denied can pass, fail or say nothing, and
	// none of those is a result.
	UnreadChecks []UnreadChecks
	// Scanners names every scanner this run used, deduplicated and sorted.
	//
	// Recorded because a report has to be able to say which tools produced its findings. The SARIF
	// driver name is the tool's own and does not identify the scanner Draugr selected, so nothing
	// downstream could work it out. Cache hits count: the key includes the tool version, so a hit
	// describes the same build as the run that stored it.
	Scanners []string
	// SBOMs are the Software Bills of Materials produced when the Saga enables config.sbom.
	// Evidence rather than judgement: they carry no findings and never affect the verdict.
	SBOMs []sbom.Document
	// SBOMFailures are the documents config.sbom asked for and the run did not produce, each with
	// its reason. Each one is also a ScanErrors entry under (sbom); this is the same failure with
	// the target it was about.
	SBOMFailures []SBOMFailure
	// Consulted names the exploitability datasets this run had loaded, whether or not any of
	// them moved a finding. Carried for the same reason VEX documents are carried even when they
	// excused nothing: a dataset that fired for nothing looks exactly like one nobody loaded.
	Consulted []sarif.Consulted
	// ContextFloors names the controls whose findings this run ranked at a context tier of their
	// own, whatever the component declares: the controls a report's floor row is about. Empty when
	// the caller did not say, which a report reads as no floor applied.
	ContextFloors []string
	// ScanErrors records, per control, what stopped it completing, a missing scanner binary, a tool
	// that exited badly, a plan that couldn't be built. A control listed here checked less than it
	// was asked to, so its absence of findings is not evidence of absence, and callers that treat an
	// empty report as "clean" would be wrong.
	ScanErrors map[string][]string
	// MissingTools names the scan errors that are a tool absent from this machine, one entry per
	// control and tool, sorted. Each entry's Message is the ScanErrors entry it explains, word for
	// word, so a renderer can say it more briefly without losing the rest.
	MissingTools []MissingTool
	// Reachability summarizes what a reachability analyzer concluded about this run's dependency
	// findings, and is zero when none ran.
	Reachability ReachabilitySummary
	// Correlated counts flaws that more than one scanner reported, and which are therefore
	// counted once rather than once per scanner. Zero when no two scanners agreed on anything,
	// which includes every run with one scanner per control.
	Correlated int
	// Declared is what the descriptor declared for the part of it this run covered: each
	// component's classification and controls, and the exclusions in force. results.sarif records
	// it so a later comparison can hold a change to what its base declared.
	Declared Declarations
}

// ReachabilitySummary counts what reachability analysis concluded, so a reader can see the
// analysis happened and how far it got.
//
// Unknown is reported rather than folded into a total, because it is the number that says how
// much of the answer is missing. A run reporting forty unreachable and nothing unknown is a
// different claim from one reporting four and thirty-six, and a single "unreachable" count cannot
// tell them apart.
//
// Broken down per analyzer rather than summed, because more than one can run: they cover different
// ecosystems and reach their answers by different methods, and a single total would present a
// framework heuristic and a call graph as one number. It is also the shape that cannot silently
// pick a winner, one analyzer named for a run that used two is a report that is right about half
// of itself.
type ReachabilitySummary struct {
	// Analyzers are the per-tool breakdowns, ordered by name. Empty when none ran.
	Analyzers []AnalyzerReachability
	// Reachable, Unreachable and Unknown are the totals across every analyzer.
	Reachable   int
	Unreachable int
	Unknown     int
}

// Ran reports whether any reachability analyzer contributed to this run.
func (r ReachabilitySummary) Ran() bool { return len(r.Analyzers) > 0 }

// with is the summary with the analyzer named among those that ran. Its verdicts are counted by
// recountReachability, once correlation has decided which copies count.
func (r ReachabilitySummary) with(analyzer string) ReachabilitySummary {
	if !slices.ContainsFunc(r.Analyzers, func(a AnalyzerReachability) bool { return a.Analyzer == analyzer }) {
		r.Analyzers = append(slices.Clone(r.Analyzers), AnalyzerReachability{Analyzer: analyzer})
	}
	return r
}

// AnalyzerReachability is one analyzer's contribution.
type AnalyzerReachability struct {
	// Analyzer names the tool, e.g. "govulncheck".
	Analyzer string
	// Reachable, Unreachable and Unknown count findings this analyzer decided.
	Reachable   int
	Unreachable int
	Unknown     int
	// Contributed counts findings this analyzer reported that no other scanner did, and which
	// are therefore kept as findings in their own right rather than folded away.
	Contributed int
}

// Stats summarizes execution, including cache effectiveness.
type Stats struct {
	Jobs      int
	Scans     int
	CacheHits int
	// UnpinnedCacheHits names the targets whose result came from a cache entry that could not be
	// content-addressed, today, images the descriptor identifies by a tag alone. Sorted and
	// deduplicated.
	//
	// A hit like that is right about its key and possibly wrong about the image: the tag can have
	// been rebuilt and repushed since, and nothing about the reused report would say so. Draugr
	// cannot know without asking the registry, so it reports which results rest on that
	// assumption instead of presenting them as though they did not.
	UnpinnedCacheHits []string
	// OldestCacheHit is when the oldest reused entry was written, zero when nothing was reused
	// or the cache cannot say. An instant rather than an age: a duration is only true at the
	// moment it is computed, and a kept report is read later.
	OldestCacheHit time.Time
	// OldestCacheAge is that same entry's age at the moment it was reused, for the console, which
	// is read now and where a date is a thing to subtract rather than a thing to know. Recorded
	// here because rendering holds no clock: the console is a pure function of this struct, which
	// is what lets a golden test pin it.
	OldestCacheAge time.Duration
	// Cache describes the cache this run was given, and is nil when it was given none. That
	// distinction is the one the counts cannot carry: a run told not to cache and a run whose
	// every entry had expired both report zero hits.
	Cache *cache.Description
	// Deduped counts jobs that reused an identical scan already running/completed in this run
	// (in-run singleflight), rather than scanning or hitting the persistent cache.
	Deduped int
	// Concurrency is the maximum number of scan jobs run in parallel for this run (the
	// effective value after applying WithConcurrency or the machine default).
	Concurrency int
	// PeakToolMemory is the largest resident memory, in bytes, that any single tool process
	// reached, read from the operating system once the jobs and SBOMs are done. One process, not a
	// sum across those that ran at once. Zero where the platform does not report it.
	//
	// Recorded because a run that came close to exhausting the machine otherwise finishes looking
	// like any other, and the next, larger one is the run that fails.
	PeakToolMemory uint64
	// PeakOwnMemory is the largest resident memory, in bytes, Draugr's own process reached, read
	// with PeakToolMemory and leaving the tools out. Zero where the platform does not report it.
	// Draugr holds what the tools report, and reads and decodes their output, so a run's memory is
	// this as well as the tools'.
	PeakOwnMemory uint64
	// MemoryLimit is the memory, in bytes, this process may use: the machine's, or the lowest
	// cgroup limit above it where that is lower. Zero where neither is known. Beside the two peaks
	// so a reader can tell a run that came close to being killed from one that did not.
	MemoryLimit uint64
	// JobMemory is, for each job that ran a tool, the largest resident memory one of its tool
	// processes reached, with the processes that process waited for, sorted by scanner, then
	// target. A job served from the cache, or by another job's identical scan, ran none and has no
	// entry.
	JobMemory []JobMemory
	// Duration is wall-clock for the whole run, and ByControl is how long each control's jobs
	// took summed across them. Reported because "why is this slow" is a question a job count
	// cannot answer: with concurrency the parts do not add up to the whole, and the control
	// worth attention is the slowest one rather than the one with the most jobs.
	Duration  time.Duration
	ByControl map[string]time.Duration
	// Unscanned names what each component has that none of its jobs read: one entry per component
	// and target, carrying the failed job that was going to look at it. A target two components
	// declare appears once for each of them, and a target-level count reads Targets instead.
	//
	// Recorded per target rather than only per control, because a control's error says a scan
	// failed and not what went unexamined. A component whose every image failed to pull has had
	// nothing looked at, and a report that cannot say so has to describe it as passing.
	Unscanned []Unscanned
	// Failures are the failed jobs behind each target no scanner reached, every one of them rather
	// than one per target, leaving out a job whose tool was not installed. Each carries the error its control reports, so a renderer that names the
	// target once can leave that error out of the control's own; a failure on a target another
	// scanner read is not here, and stays the control's error alone.
	Failures []Unscanned

	// ToolWaits is time the run spent queueing for a tool's own cache rather than scanning,
	// summed per tool. Reported because a run that took three times as long deserves a reason,
	// and because these waits are Draugr's own doing: it plans concurrent jobs that share one
	// tool cache, so the contention is a cost of the scheduling rather than a fault of the tool.
	ToolWaits map[string]time.Duration

	// OrderWaits is time a scanner's jobs spent waiting for other jobs' work, summed per waiting
	// scanner: for the jobs it reads after on the same target to finish (ScannerInfo.ReadsAfter),
	// and for the job holding a resource it uses whole to end (ScannerInfo.Exclusive), which may be
	// a job of the same scanner on another target. Kept apart from ToolWaits, which the console
	// words as a wait for that tool's own cache: an ordering wait is for other jobs' work, and the
	// waiting scanner has no cache of its own being contended.
	OrderWaits map[string]time.Duration

	// DataRefresh is how long each scanner took to refresh its data before the jobs started, in
	// the order the scanners were warmed. The run's duration includes it, and on a run that
	// downloaded a database it is most of the difference from the run before, so a reader asking
	// why this one took longer gets the answer rather than a slower total.
	DataRefresh []DataRefresh

	// Data is the state of each data source the run's scanners read, as the tools report it after
	// the warm-up: its version, when it was published and when this machine downloaded it. One
	// entry per tool and data source, so the database four Trivy scanners share appears once.
	Data []ScannerData
}

// ScannerData is one data source a run read, and the tool that reads it.
type ScannerData struct {
	// Tool is the executable that reads the data, or the scanner's name for one Draugr runs itself.
	Tool string
	plugin.DataState
}

// DataRefresh is one scanner's warm-up: the data it refreshes and how long that took.
type DataRefresh struct {
	// Scanner is the scanner's name, and Data the names its ScannerInfo gives what it refreshes,
	// such as "vulnerability database". Data is empty for a scanner that declares none.
	Scanner string
	Data    []string
	Took    time.Duration
	// Failed is true where the refresh returned an error. The run continues with whatever is on
	// disk, as it always has, and the time spent trying is still time the run took.
	Failed bool
}

// Unscanned is one job that did not produce a report, and the target it was for.
type Unscanned struct {
	// Control and Scanner say which check did not happen.
	Control string
	Scanner string
	// Component is the part of the application it belonged to, empty for a project-wide control.
	Component string
	// Kind is the target kind, "image", "repository", "host", and Target names the instance. Together
	// they are what a reader needs to know what went unexamined.
	Kind   string
	Target string
	// Detail is why the job produced nothing, in the scanner's words.
	Detail string

	// target is the planned target itself, for the run's account of each target's outcome.
	target plugin.Target
	// toolMissing is a job whose tool was not on the machine, or could not start there, so it never
	// tried the target.
	toolMissing bool
	// refusal is the registry's answer when the target is an image its registry declined to serve.
	refusal *Refusal
}

// FailedScan is one job whose scanner returned an error, and which scanner it was.
type FailedScan struct {
	// Scanner and Version name the scanner that failed. Version is what it reported through
	// plugin.CacheVersioner, or its static version, and is empty where neither said anything.
	Scanner string
	Version string
	// Control and Component are the job's; Component is empty for a project-wide control.
	Control   string
	Component string
	// Kind and Target name the target as Targets names it, so the two can be read together. Both
	// are empty for a job with no target.
	Kind   string
	Target string
	// Detail is the scanner's error, the same text as the control's ScanErrors entry for it.
	Detail string
}

// JobMemory is the largest resident memory, in bytes, one tool process of a job reached, with the
// processes that process waited for, such as a Go build's compile processes or Semgrep's workers.
type JobMemory struct {
	// Scanner, Control and Component are the job's; Component is empty for a project-wide control.
	Scanner   string
	Control   string
	Component string
	// Kind and Target name the target as Targets names it. Both are empty for a job with no target.
	Kind   string
	Target string
	// PeakBytes is the largest resident memory of one of the job's tool processes.
	PeakBytes uint64
}

// jobMemoryFor records the memory of a job's tools.
func jobMemoryFor(pj PlannedJob, peak uint64) JobMemory {
	m := JobMemory{Scanner: pj.Job.Scanner, Control: pj.Control, Component: pj.Component, PeakBytes: peak}
	if pj.Job.Target != nil {
		m.Kind, m.Target = outcomeIdentity(pj.Job.Target)
	}
	return m
}

// failedScanFor records the scanner behind a failed job.
func failedScanFor(pj PlannedJob, ver string, err error) FailedScan {
	f := FailedScan{Scanner: pj.Job.Scanner, Version: ver, Control: pj.Control, Component: pj.Component, Detail: err.Error()}
	if pj.Job.Target != nil {
		f.Kind, f.Target = outcomeIdentity(pj.Job.Target)
	}
	return f
}

// Incomplete reports whether a scan error was recorded against control: a job of it failed, or it
// could not be planned. A report decides that a control is in error from this, so the console's
// ERROR and report.json's verdict for one control rest on the same fact.
func (r Result) Incomplete(control string) bool {
	_, ok := r.ScanErrors[control]
	return ok
}

// Partial splits an incomplete control's scanners into the ones that reported and the ones that
// failed, each sorted. reported holds only scanners that failed no job of the control, so the two
// never name one scanner. Both are empty unless the control has a scanner on each side, so a control
// whose every scanner failed a job, or whose one scanner read one target and failed on another,
// names nothing.
func (r Result) Partial(control string) (reported, failed []string) {
	for _, f := range r.FailedScans {
		if f.Control == control && !slices.Contains(failed, f.Scanner) {
			failed = append(failed, f.Scanner)
		}
	}
	for _, s := range r.Reported[control] {
		if !slices.Contains(failed, s) {
			reported = append(reported, s)
		}
	}
	if len(reported) == 0 || len(failed) == 0 {
		return nil, nil
	}
	slices.Sort(reported)
	slices.Sort(failed)
	return reported, failed
}

// sortedReported turns the scanners each control reported from into sorted lists, nil for none.
func sortedReported(by map[string]map[string]bool) map[string][]string {
	if len(by) == 0 {
		return nil
	}
	out := make(map[string][]string, len(by))
	for control, scanners := range by {
		out[control] = slices.Sorted(maps.Keys(scanners))
	}
	return out
}

// sortFailedScans orders failed jobs by scanner, then by where they failed, and drops exact repeats:
// two jobs a controller planned for one target and component, failing alike, are one fact. Jobs
// finish in whatever order the scheduler gives them, and a report has to say the same thing twice.
func sortFailedScans(in []FailedScan) []FailedScan {
	if len(in) == 0 {
		return nil
	}
	out := slices.Clone(in)
	slices.SortFunc(out, func(a, b FailedScan) int {
		return cmp.Or(
			strings.Compare(a.Scanner, b.Scanner),
			strings.Compare(a.Control, b.Control),
			strings.Compare(a.Component, b.Component),
			strings.Compare(a.Kind, b.Kind),
			strings.Compare(a.Target, b.Target),
			strings.Compare(a.Detail, b.Detail),
			strings.Compare(a.Version, b.Version),
		)
	})
	return slices.Compact(out)
}

// MissingTool is a control that could not run a scanner because its executable is not installed.
type MissingTool struct {
	Control string
	// Tool is the executable as it was looked up, "trivy".
	Tool string
	// Provisionable is whether `draugr tools install` fetches it.
	Provisionable bool
	// Message is the control's ScanErrors entry for this failure.
	Message string
}

// missingTool is the executable a scan error says was not found, or "" for any other failure.
func missingTool(err error) string {
	var e *exec.Error
	if errors.As(err, &e) && errors.Is(e.Err, exec.ErrNotFound) {
		return filepath.Base(e.Name)
	}
	return ""
}

// limitAdvice is what a scan whose tool was killed adds where the run did not limit its tools'
// threads. No ": " inside it, so a report that shows a failure's last clause as its reason keeps
// the kill and the advice together.
const limitAdvice = "Rerun with `--limit-tool-threads`, or set `scan.limitToolThreads` to true, " +
	"to bound each tool's threads and memory."

// adviseOnKill is err, with limitAdvice after it where a tool of the job was killed
// (toolexec.ErrKilled) and the run gave its tools the whole machine. The kernel kills the process
// using the most memory when memory runs out, and a run without the limit lets each job's tool size
// itself to every core, which is what the limit takes back. A run already under the limit is told
// nothing new: the limit it would name is the one it ran with.
//
// A tool Draugr stopped at the run's memory bound (toolexec.ErrOverMemoryBound) is told how to raise
// the bound first, and the thread limit after it where the run did not have it, since a tool held to
// fewer threads may fit under the same bound.
func adviseOnKill(ctx context.Context, err error) error {
	if errors.Is(err, toolexec.ErrOverMemoryBound) {
		advice := boundAdvice
		if !toolexec.LimitsThreads(ctx) {
			advice += " " + boundLimitAdvice
		}
		return advisedError{err: err, advice: advice}
	}
	if !errors.Is(err, toolexec.ErrKilled) || toolexec.LimitsThreads(ctx) {
		return err
	}
	return advisedError{err: err, advice: limitAdvice}
}

// boundAdvice is what a scan whose tool was stopped at the memory bound adds, and boundLimitAdvice
// what follows it where the run did not limit its tools' threads. No ": " inside either, as for
// limitAdvice.
const (
	boundAdvice      = "Raise `--tool-memory`, or `scan.toolMemory`, to let it finish."
	boundLimitAdvice = "`--limit-tool-threads` may let it fit under the same bound."
)

// advisedError is an error followed by a sentence saying what to do about it. It is the error it
// carries, to errors.Is and errors.As.
type advisedError struct {
	err    error
	advice string
}

func (e advisedError) Error() string {
	return strings.TrimSuffix(e.err.Error(), ".") + ". " + e.advice
}

func (e advisedError) Unwrap() error { return e.err }

// missingTools pairs each control's missing-tool failures with the message recorded for them.
func missingTools(found []MissingTool) []MissingTool {
	seen := map[string]bool{}
	var out []MissingTool
	for _, m := range found {
		key := m.Control + "\x00" + m.Tool + "\x00" + m.Message
		if seen[key] {
			continue
		}
		seen[key] = true
		m.Provisionable = tools.Provisionable(m.Tool)
		out = append(out, m)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Control != out[j].Control {
			return out[i].Control < out[j].Control
		}
		return out[i].Tool < out[j].Tool
	})
	return out
}

// scanOutcome is the raw result of obtaining a job's report (via cache or a fresh scan),
// shared across identical jobs by the in-run singleflight before per-job priority stamping.
type scanOutcome struct {
	report sarif.Report
	cached bool
	// storedAt is when the reused entry was written, zero for a fresh scan or a cache that
	// cannot say. The age of the oldest thing a run trusted is the question a reader has, and
	// only the entry knows it.
	storedAt time.Time
	// version is what the scanner reported, carried on a failure, which has no report to stamp it on.
	version string
	// partial marks a failed scan that read part of its target (plugin.PartialScanError): report is
	// what it read, kept beside the failure.
	partial bool
}

// cacheGet reads an entry and, where the cache can say, when it was written.
//
// A cache that does not implement StampedGetter still answers the question it was asked; the run
// simply reports no age rather than a wrong one.
func cacheGet(c cache.Cache, key string) (sarif.Report, time.Time, bool) {
	if g, ok := c.(cache.StampedGetter); ok {
		return g.GetStamped(key)
	}
	rep, hit := c.Get(key)
	return rep, time.Time{}, hit
}

// effectiveKey returns the job's cache key, computing one from the scan inputs when the
// controller did not set it. The version component reflects the scanner's tool/data version:
// a CacheVersioner (e.g. Trivy, folding in its vuln-DB version) takes precedence over the
// static ScannerInfo.Version, so an updated database invalidates cached results.
func effectiveKey(ctx context.Context, job plugin.ScanJob, scanner plugin.Scanner) string {
	if job.CacheKey != "" {
		return string(job.CacheKey)
	}
	return string(plugin.ComputeCacheKey(job.Scanner, scannerVersion(ctx, scanner), job.Target, job.Config))
}

// buildScopedKey folds the Draugr build into a cache key, so an entry one build wrote is never
// served to another.
//
// Draugr reads each tool's output itself, and the key's scanner version names only the tool. A
// change to how Draugr parses that output, classifies a file or explains why one went unread
// changes what the same tool run should produce, and an entry keyed without the build would keep
// answering with the previous reading until its TTL ran out.
//
// Applied where an entry is read and written rather than inside plugin.ComputeCacheKey, so a key a
// controller computed for itself is scoped too. The singleflight identity is computed without it,
// because it is compared only within one process, where the build cannot differ. The result is a
// hex SHA-256 like the key it replaces, so the revision is still appended after an "@" and the
// entry is still stored under a plain file name.
func buildScopedKey(key, build string) string {
	sum := sha256.Sum256([]byte(key + "\x00draugr\x00" + build))
	return hex.EncodeToString(sum[:])
}

// revisionKey is what a cached result is pinned to: the content of the part this job reads, or the
// repository's commit where that cannot be narrowed.
//
// A job scoped with `paths:` sees a pruned checkout, so nothing outside its own subtree can reach
// the scanner, and a key naming the whole repository names content the job could not read. In a
// monorepo, which is one repository carved into components, that meant a commit touching one
// component invalidated every other component's entry. Measured on a two-component tree: a warm
// run served twelve jobs from cache, and a one-file commit to one component took that to zero.
//
// Two cases keep the commit, and both are narrower rather than weaker:
//
//   - A job that reads the commit history. Two commits can carry an identical tree and different
//     history, so a tree key would serve one run's answer to the other.
//   - Anything a tree identity cannot be read for: a remote repository, an unscoped job whose
//     subtree is the whole tree, a path absent at that commit.
func (e *Engine) revisionKey(ctx context.Context, scanner plugin.Scanner, job plugin.ScanJob, commit string) string {
	if commit == "" || e.resolveTree == nil {
		return commit
	}
	repo, ok := job.Target.(plugin.RepositoryTarget)
	if !ok || len(repo.Paths) == 0 {
		return commit
	}
	if hr, ok := scanner.(plugin.HistoryReader); ok && hr.ReadsHistory(job.Config) {
		return commit
	}
	tree, err := e.resolveTree(ctx, repo.URL, commit, repo.Paths)
	if err != nil || tree == "" {
		return commit
	}
	return tree
}

// scannerVersion identifies everything that decides what a scanner answers: a CacheVersioner's
// reading, which folds in the tool's data where the data is what moves the answer, over the static
// ScannerInfo.Version.
//
// It reads as the producer spells it, `trivy@0.69.3;db@2026-07-15T00:56:58Z`, because the tool and
// the database behind it are two facts a reader needs and one of them explains a run that found
// something yesterday's did not. A template set six months old finds a different set of problems
// from the same binary.
//
// Empty when nothing could be read, which the caller records as an absence. A version invented to
// fill the field would make two genuinely different tools look identical, in a cache key and in a
// report alike.
func scannerVersion(ctx context.Context, scanner plugin.Scanner) string {
	if cv, ok := scanner.(plugin.CacheVersioner); ok {
		if v := cv.CacheVersion(ctx); v != "" {
			return v
		}
	}
	return scanner.Info().Version
}

// recordProvenance stamps the scanner and its version onto what the scan returned.
//
// Done here rather than in each scanner so a scanner cannot forget: every report says what
// produced it, including scanners written later by someone who never read this comment. A
// scanner that already added an entry for itself keeps its fields and gains the version.
func recordProvenance(report *sarif.Report, tool, version string) {
	// Every entry the tool wrote, not the first. One invocation can account for itself more than
	// once, govulncheck writes a row per module and another saying what it could not cover, and
	// stamping one of them leaves the rest reading as a run by a version nobody can name, beside
	// a sibling that names one.
	var found bool
	for i := range report.Provenance {
		if report.Provenance[i].Tool != tool {
			continue
		}
		found = true
		if report.Provenance[i].Version == "" {
			report.Provenance[i].Version = version
		}
	}
	if found || version == "" {
		return // nothing to say about a scanner that reports no version
	}
	report.Provenance = append(report.Provenance, sarif.Provenance{Tool: tool, Version: version})
}

// Run plans and executes scans with bounded concurrency, then aggregates per control.
// Scan errors do not abort the run; they are collected and returned (joined) alongside
// whatever results succeeded. Honors ctx cancellation.
func (e *Engine) Run(ctx context.Context, model saga.Model) (Result, error) {
	planned, planErr := e.Plan(model)
	// A scanner that cannot answer the question a target asks does not run against it. Done
	// here rather than in the controller because only the registry knows what a scanner can
	// do, and the rule is about the scanner rather than about any one control.
	planned, skipped := dropUnnarrowable(e.reg, planned)
	planned = excludeClaimedNamespaces(planned)
	planned = e.widenToModules(ctx, planned, model)

	ctx, runSpan := tracer.Start(ctx, "engine.run",
		trace.WithAttributes(attribute.Int("jobs", len(planned))))
	defer runSpan.End()

	// Collects any time a scanner spends queueing for its tool's cache, so it can be reported
	// once against the run rather than a line per wait. Installed per run, so a second Run in
	// the same process starts from zero.
	waits := &plugin.WaitRecorder{}
	orderWaits := &plugin.WaitRecorder{}
	ctx = plugin.WithWaitRecorder(ctx, waits)

	var (
		mu sync.Mutex
		wg sync.WaitGroup
		// reports holds each job's report at the job's own position in the plan, nil for a job
		// that produced none. Indexed rather than appended, so what a control aggregates is in the
		// order the jobs were planned and not the order they finished in. Merge keeps the first
		// description it sees of a rule and the first copy of a finding, so an appended slice would
		// let whichever scanner or component finished first decide what the report says, and two
		// runs over the same inputs would write different files.
		reports = make([]*sarif.Report, len(planned))
		ctlErrs = make(map[string][]string)
		missing []MissingTool
		errs    []error
		stats   = Stats{Jobs: len(planned), Concurrency: e.concurrency, ByControl: map[string]time.Duration{}}
		// A set, because a component's image can be reached by more than one scanner and the
		// point is which images the reader should distrust, not how many times each was reused.
		unpinnedHits = map[string]struct{}{}
		// running is what is in flight, keyed by job so two jobs of the same shape can both be
		// in it; complete counts every job that has stopped, however it stopped.
		running  = map[int]string{}
		complete int
		// failed counts jobs that ended without a report, so a watcher sees trouble as it
		// happens rather than after the run.
		failed int
		// unscanned records what each of those jobs was going to look at.
		unscanned []Unscanned
		// failedScans records the scanner behind each of those jobs, with the version it reported.
		failedScans []FailedScan
		// reportedBy is, per control, the scanners some job of that control returned a report from.
		reportedBy = map[string]map[string]bool{}
		// examined is every target some scanner did produce a report for, by the component whose
		// job read it. A target one scanner failed on and another read is not unexamined, and
		// reporting it as such would be the mirror of the bug this exists to fix: a claim about
		// coverage nothing established. Kept per component because each component's verdict
		// rests on its own jobs, and another component's job reading the target says nothing
		// about whether this one's did.
		examined = map[string]bool{}
		// reached is examined at the grain a run's account of its targets uses: a repository by its
		// source and revision whatever paths a job read, a cluster by its name whatever namespaces.
		reached = map[string]bool{}
		// steps is per control/scanner state, keyed by name and seeded from the plan so a
		// display can show work that has not started as well as work that has finished.
		steps    = planSteps(planned)
		effects  []plugin.Effect
		runStart = time.Now()
		sem      = make(chan struct{}, e.concurrency)
		sf       = &sfGroup{}
		canceled bool
	)
	if planErr != nil {
		// Runs before any worker goroutine starts; the concurrent appends below are
		// mutex-guarded, so this is not a data race.
		errs = append(errs, planErr) // nosem: trailofbits.go.racy-append-to-slice.racy-append-to-slice
		// Planning failures aren't attributable to one control, but they still mean the run is
		// incomplete, so they need somewhere to be reported from.
		ctlErrs[planningPseudoControl] = append(ctlErrs[planningPseudoControl], planErr.Error()) // nosem: trailofbits.go.racy-append-to-slice.racy-append-to-slice
	}

	// after is, per job, the jobs it waits for before it starts (ScannerInfo.ReadsAfter), and
	// finished[i] closes once job i has stopped, however it stopped.
	after, orderErr := readsAfter(e.reg, planned)
	if orderErr != nil {
		// Before any worker goroutine starts; see above.
		errs = append(errs, orderErr)                                                             // nosem: trailofbits.go.racy-append-to-slice.racy-append-to-slice
		ctlErrs[planningPseudoControl] = append(ctlErrs[planningPseudoControl], orderErr.Error()) // nosem: trailofbits.go.racy-append-to-slice.racy-append-to-slice
	}
	finished := make([]chan struct{}, len(planned))
	for i := range finished {
		finished[i] = make(chan struct{})
	}
	// exclusive is a lock per resource the planned scanners declare (ScannerInfo.Exclusive), held by
	// one job at a time across every target.
	exclusive := newExclusiveLocks(e.reg, planned)

	// What an enabled control leaves unchecked because its scanner is off. Nothing is planned for it,
	// so nothing below can fail over it. Where the control's settings require the check, it is the
	// control's error, and otherwise a caveat the report draws from the result.
	unserved := e.Unserved(model)
	required := unservedErrors(unserved)
	for control, msgs := range required {
		// Before any worker goroutine starts; see above.
		for _, msg := range msgs {
			errs = append(errs, fmt.Errorf("%s: %s", control, msg)) // nosem: trailofbits.go.racy-append-to-slice.racy-append-to-slice
		}
		ctlErrs[control] = append(ctlErrs[control], msgs...) // nosem: trailofbits.go.racy-append-to-slice.racy-append-to-slice
	}

	// A run with nothing to do is not a clean run.
	//
	// With no control enabled, or none whose surface the components carry, the engine has nothing to
	// execute and every downstream stage behaves exactly as it would for a spotless application: no
	// findings, no failures, PASS. The two are indistinguishable in the output, and the wrong one is
	// far more likely, a descriptor written by hand and never finished, or generated by discovery,
	// which describes a surface without enabling anything to check it.
	//
	// Reported the same way a control that could not run is, because it is the same failure one
	// level up: the gate answered without having looked.
	//
	// A descriptor that only asks for an SBOM is exempt: it enables no control and plans no job,
	// but it does produce the evidence it was asked for, so the run did what the descriptor said.
	if len(planned) == 0 && planErr == nil && len(required) == 0 && !sbomRequested(model) {
		// Runs before any worker goroutine starts; see above.
		ctlErrs[planningPseudoControl] = append(ctlErrs[planningPseudoControl], //nolint:gocritic // same pre-goroutine window as the planErr append
			nothingRan(unserved))
	}

	// Warm shared scanner state (e.g. Trivy's vuln DB) once per distinct scanner, before the
	// concurrent fan-out, so parallel scans don't each cold-start it. Best-effort.
	warmed := make(map[string]bool)
	var refreshed []DataRefresh
	toWarm := planned
	if e.skipPrewarm || netpolicy.Offline() {
		// Said once, up front, rather than left for each scanner to hint at later. Whatever is
		// on disk is what the run gets; a scanner with nothing on disk says so in its own terms,
		// which is more specific than anything this loop could say for it.
		//
		// A separate slice, because `planned` is the scan itself: emptying it would skip the run
		// rather than the warm-up.
		slog.InfoContext(ctx, "offline: not refreshing scanner data, using what is on disk")
		toWarm = nil
	}
	for _, pj := range toWarm {
		if ctx.Err() != nil {
			break
		}
		name := pj.Job.Scanner
		if warmed[name] {
			continue
		}
		if sc, ok := e.reg.Scanner(name); ok {
			// Before the scanner is marked as warmed, because another of its jobs may need the fetch.
			if local, ok := sc.(plugin.LocalDataReader); ok && local.ReadsLocalData(pj.Job.Config) {
				continue
			}
			warmed[name] = true
			if pw, ok := sc.(plugin.Prewarmer); ok {
				began := time.Now()
				// Named on the progress display only once it has taken a second. Most refreshes find
				// the data current and return at once, and naming each would flash a line per
				// scanner that says nothing about the wait.
				done := make(chan error, 1)
				go func() { done <- pw.Prewarm(ctx) }()
				var err error
				select {
				case err = <-done:
				case <-time.After(refreshShownAfter):
					if e.progress != nil {
						e.progress(ProgressEvent{
							Total: len(planned), Steps: stepSnapshot(steps),
							Refreshing: refreshLabel(name, dataNames(sc.Info().Data)),
						})
					}
					err = <-done
				}
				refreshed = append(refreshed, DataRefresh{
					Scanner: name, Data: dataNames(sc.Info().Data), Took: time.Since(began), Failed: err != nil,
				})
				if err != nil {
					// A span event is for someone already reading traces because they suspect
					// this. Anyone else gets whatever the scanner says later about a symptom of
					// it, which is how a template set that never downloaded surfaced as a
					// complaint about the descriptor.
					// A tool that is not installed is said once, by the control that needed it,
					// with the command that installs it. A warning here would say it again, above
					// the report, in a log line's register.
					logAt := slog.LevelWarn
					if missingTool(err) != "" {
						logAt = slog.LevelDebug
					}
					slog.Log(ctx, logAt, "scanner prewarm failed", "scanner", name, "error", err.Error())
					runSpan.AddEvent("prewarm failed", trace.WithAttributes(
						attribute.String("scanner", name), attribute.String("error", err.Error())))
				}
			}
		}
	}

	// report emits a snapshot. Called with mu held, which is what makes Complete and Running describe
	// the same instant. Computed separately they can disagree, and a line claiming more jobs running
	// than remain is the kind of wrong that makes a reader distrust the whole display.
	report := func() {
		if e.progress == nil {
			return
		}
		inFlight := make([]string, 0, len(running))
		for _, name := range running {
			inFlight = append(inFlight, name)
		}
		sort.Strings(inFlight)
		e.progress(ProgressEvent{
			Total: len(planned), Complete: complete, Running: inFlight, Failed: failed,
			Steps: stepSnapshot(steps),
		})
	}
	if e.progress != nil {
		mu.Lock()
		report()
		mu.Unlock()
	}

	// Declared before any job starts, so the run's checkouts are removed as the last job reading
	// each one ends rather than all at once when the run does.
	checkouts := e.declareCheckouts(ctx, planned, model)

	gates := newRateGates()
	// The jobs of each scanner not yet finished, for plugin.Sharers: a job learns how many runs of its
	// tool it shares the machine with, and the last of them learns it has the machine to itself.
	unfinished := map[string]int{}
	for _, pj := range planned {
		unfinished[pj.Job.Scanner]++
	}
	// The jobs not yet finished, for toolexec.WithJobs: where the run limits tool threads
	// (toolexec.WithThreadLimit) or shares worker pools, a job's tools get the bound divided among
	// the jobs that can run beside it, and the last of a run's jobs gets it whole. Jobs whose scanners
	// take turns at a resource (ScannerInfo.Exclusive) count once per resource, since only one of
	// them runs at a time.
	remaining := newUnfinishedJobs(e.reg, planned)
	for jobIndex, pj := range planned {
		if ctx.Err() != nil {
			canceled = true
			break
		}
		wg.Add(1)
		go func(pj PlannedJob, jobIndex int) {
			defer wg.Done()
			// The job has stopped reading its checkout, however it stopped: a cache hit, a failure
			// and a canceled wait included. Deferred early, so it runs after the job's other steps.
			if key, ok := checkouts[jobIndex]; ok {
				defer git.PoolFrom(ctx).Done(key)
			}
			// Deferred before the job's other steps, so it runs after all of them: a job waiting to
			// read after this one starts once this one's slot is free and its outcome recorded.
			defer close(finished[jobIndex])

			// A job that reads what another job on its target leaves behind waits for it here,
			// before the rate limit and before a slot, for the same reason the rate limit is
			// waited out first: a waiting job holding a slot can starve the job it waits for, and
			// under `-j 1` it would wait forever.
			if after != nil {
				waitToRead(ctx, orderWaits, pj.Job.Scanner, after[jobIndex], finished)
			}

			// A job whose scanner uses a resource whole (ScannerInfo.Exclusive) takes it here: after
			// the jobs it reads after have finished, so it never holds the resource while waiting
			// for them, and before the rate limit and a slot, so a job waiting for it holds no slot
			// the job holding it needs. Released when the job ends, however it ends.
			if sc, ok := e.reg.Scanner(pj.Job.Scanner); ok {
				release, ok := exclusive.acquire(ctx, orderWaits, pj.Job.Scanner, sc.Info().Exclusive)
				if !ok {
					return // the run was canceled while waiting
				}
				defer release()
			}

			// A scanner's rate limit is waited out *before* a concurrency slot is taken, and
			// that ordering is the whole design. A hosted API allowing four calls a minute means
			// fifteen seconds of waiting per call; spent holding a worker, four such jobs would
			// idle half a default pool and every other control would queue behind a scanner it
			// has nothing to do with. One scanner's constraint must not become the run's.
			//
			// The cost is a goroutine per planned job rather than per worker. Goroutines blocked
			// on a timer are cheap, and the semaphore below still bounds what actually runs.
			if sc, ok := e.reg.Scanner(pj.Job.Scanner); ok {
				if err := gates.wait(ctx, sc, pj.Job.Scanner, pj.Job.Config); err != nil {
					return // the run was canceled while waiting
				}
			}

			sem <- struct{}{}
			defer func() { <-sem }()

			// Marked here rather than when the goroutine starts: every planned job has a goroutine
			// immediately, and a display claiming eleven jobs running on a four-way pool describes
			// something the machine is not doing.
			mu.Lock()
			running[jobIndex] = pj.Control + "/" + pj.Job.Scanner
			if st := steps[stepKey(pj)]; st.Running == 0 {
				st.RunningSince = time.Now()
				st.Running++
			} else {
				st.Running++
			}
			report()
			mu.Unlock()
			defer func() {
				mu.Lock()
				delete(running, jobIndex)
				complete++
				if st := steps[stepKey(pj)]; st != nil {
					if st.Running > 0 {
						st.Running--
					}
					if st.Running == 0 {
						st.RunningSince = time.Time{}
					}
					// Finished, however it finished, the same rule Complete follows. Failed is counted separately
					// and is a subset, so a display can say "3 of 3, 2 failed" rather than leaving a step that
					// ended badly looking unfinished forever.
					st.Done++
				}
				report()
				mu.Unlock()
			}()

			// How many runs of this job's scanner share the machine now: those not finished, at most
			// the jobs the pool runs at once, and one for a scanner whose jobs take turns.
			mu.Lock()
			sharers := min(unfinished[pj.Job.Scanner], cap(sem))
			beside := min(remaining.atOnce(), cap(sem))
			mu.Unlock()
			if sc, ok := e.reg.Scanner(pj.Job.Scanner); ok && sc.Info().Exclusive != "" {
				sharers = 1
			}
			defer func() {
				mu.Lock()
				unfinished[pj.Job.Scanner]--
				remaining.finish(pj.Job.Scanner)
				mu.Unlock()
			}()

			jobStart := time.Now()
			// The job's own tool processes report their memory here, a failed or killed one too,
			// which is the job a reader most needs the figure for.
			var jobPeak toolexec.MemoryPeak
			defer func() {
				if peak := jobPeak.Bytes(); peak > 0 {
					mu.Lock()
					stats.JobMemory = append(stats.JobMemory, jobMemoryFor(pj, peak))
					mu.Unlock()
				}
			}()
			jobCtx, span := tracer.Start(toolexec.WithMemoryPeak(toolexec.WithJobs(plugin.WithSharers(ctx, sharers), beside), &jobPeak),
				"engine.scan", trace.WithAttributes(
					attribute.String("control", pj.Control),
					attribute.String("scanner", pj.Job.Scanner),
				))
			defer span.End()

			scanner, ok := e.reg.Scanner(pj.Job.Scanner)
			if !ok {
				err := fmt.Errorf("no scanner %q for control %q", pj.Job.Scanner, pj.Control)
				span.RecordError(err)
				span.SetStatus(codes.Error, "scanner not found")
				mu.Lock()
				errs = append(errs, err)
				ctlErrs[pj.Control] = append(ctlErrs[pj.Control], err.Error())
				failed++
				unscanned = append(unscanned, unscannedFor(pj, err))
				failedScans = append(failedScans, failedScanFor(pj, "", err))
				steps[stepKey(pj)].Failed++
				mu.Unlock()
				return
			}
			span.SetAttributes(attribute.String("target.kind", string(pj.Job.Target.Kind())))

			// Collapse identical concurrent jobs (same scanner+target+config) to a single scan.
			// The version-less identity is cheap (no DB-version probe) and constant within a run.
			ident := string(plugin.ComputeCacheKey(pj.Job.Scanner, "", pj.Job.Target, pj.Job.Config))
			out, shared, scanErr := sf.do(ident, func() (any, error) {
				// What ran, asked for whether or not this job caches. The report has to say what
				// produced it, and a run without caching is still a run somebody will come back to
				// and ask whether two results are comparable. Probed at most once per tool per
				// process and only for scanners that reach here, which is to say only for ones
				// that actually ran; the static version stands in where nothing resolved it, and
				// an unreadable version stays empty rather than being invented.
				var key string
				version := scannerVersion(jobCtx, scanner)
				if version == "" {
					version = scanner.Info().Version
				}
				// A vetoed target is scanned as though caching were off: no lookup, no store.
				// Checked once here so the two cannot disagree about whether this job caches.
				caches := e.cache != nil && (e.cacheable == nil || e.cacheable(pj.Job.Target))
				// What the key has to name, for a target whose revision can move. Empty for
				// everything else, whose identity already says exactly what was read.
				var commit string
				if caches {
					var known bool
					commit, known = e.commitOf(jobCtx, pj.Job.Target)
					caches = known
				}
				if caches {
					key = string(plugin.ComputeCacheKey(pj.Job.Scanner, version, pj.Job.Target, pj.Job.Config))
					if pj.Job.CacheKey != "" {
						key = string(pj.Job.CacheKey)
					}
					// After the controller's key is taken, for the same reason as the revision below.
					key = buildScopedKey(key, e.build)
					// Appended rather than folded into the identity, so a controller that computed
					// its own key gets the same protection as one that did not.
					if at := e.revisionKey(jobCtx, scanner, pj.Job, commit); at != "" {
						key += "@" + at
					}
					if at := workingFilesKey(scanner, pj.Job.Target); at != "" {
						key += "@" + at
					}
					rep, storedAt, hit := cacheGet(e.cache, key)
					if hit {
						slog.DebugContext(jobCtx, "cache hit",
							"control", pj.Control, "scanner", pj.Job.Scanner, "key", key)
						cacheHitCounter.Add(jobCtx, 1, metric.WithAttributes(attribute.String("control", pj.Control)))
						return scanOutcome{report: rep, cached: true, storedAt: storedAt}, nil
					}
				}
				slog.DebugContext(jobCtx, "scanning",
					"control", pj.Control, "scanner", pj.Job.Scanner,
					"target_kind", pj.Job.Target.Kind())
				start := time.Now()
				rep, err := scanner.Scan(jobCtx, pj.Job.Target, pj.Job.Config)
				scanDuration.Record(jobCtx, time.Since(start).Seconds(),
					metric.WithAttributes(attribute.String("scanner", pj.Job.Scanner)))
				if partial, ok := errors.AsType[*plugin.PartialScanError](err); ok {
					// What the scan read is kept beside its failure, and not cached: the next run
					// scans the target again rather than reusing a report known to be incomplete.
					rep = partial.Report
					rep.SortResults()
					recordProvenance(&rep, pj.Job.Scanner, version)
					return scanOutcome{report: rep, version: version, partial: true}, err
				}
				if err != nil {
					// The version goes with the failure: a report naming the scanner that failed has to
					// be able to say which build of it did.
					return scanOutcome{version: version}, err
				}
				// Before caching, so a cache hit carries the same account, in the same order, as a fresh
				// scan.
				rep.SortResults()
				recordProvenance(&rep, pj.Job.Scanner, version)
				if caches {
					// The raw findings; priority is stamped per run. A write that fails costs the
					// next run a scan rather than this one a result, so it is reported, not raised.
					if err := e.cache.Put(key, rep); err != nil {
						slog.WarnContext(jobCtx, "cache write failed; the next run scans this job again",
							"control", pj.Control, "scanner", pj.Job.Scanner, "error", err.Error())
					}
				}
				slog.DebugContext(jobCtx, "scan complete",
					"control", pj.Control, "scanner", pj.Job.Scanner,
					"findings", len(rep.Results),
					"duration", time.Since(start).Round(time.Millisecond).String())
				scanCounter.Add(jobCtx, 1, metric.WithAttributes(attribute.String("scanner", pj.Job.Scanner)))
				return scanOutcome{report: rep}, nil
			})
			failedOut, _ := out.(scanOutcome)
			if scanErr != nil {
				scanErr = adviseOnKill(jobCtx, scanErr)
				span.RecordError(scanErr)
				span.SetStatus(codes.Error, "scan failed")
				mu.Lock()
				if !shared { // record the underlying error once, not once per collapsed job
					errs = append(errs, fmt.Errorf("scan %s/%s: %w", pj.Control, pj.Job.Scanner, scanErr))
					// No scanner prefix: the scanner already names itself when it wraps the
					// failure ("run nuclei: …"), and adding it again reads as a stutter in
					// the one line a reader scans to find out what broke.
					ctlErrs[pj.Control] = append(ctlErrs[pj.Control], scanErr.Error())
					if tool := missingTool(scanErr); tool != "" {
						missing = append(missing, MissingTool{Control: pj.Control, Tool: tool, Message: scanErr.Error()})
					}
					failed++
					steps[stepKey(pj)].Failed++
				}
				// What went unread is recorded for every job, collapsed or not. Two components that
				// declare one image share its scan, and the component whose job reused the failure
				// has had that image examined no more than the one whose job ran it. Recorded only
				// for the job that ran, the other would pass with its image unread, and which one
				// that was would depend on which job reached the scan first.
				//
				// A scan that read part of the target examined it, and what it missed is in its error.
				if !failedOut.partial {
					unscanned = append(unscanned, unscannedFor(pj, scanErr))
				}
				// Per job for the same reason: each component's job names the scanner that failed it.
				failedScans = append(failedScans, failedScanFor(pj, failedOut.version, scanErr))
				mu.Unlock()
				if !failedOut.partial {
					return
				}
			}
			res := out.(scanOutcome)
			mu.Lock()
			examined[examinedKey(pj.Component, pj.Job.Target)] = true
			reached[outcomeKey(pj.Job.Target)] = true
			if reportedBy[pj.Control] == nil {
				reportedBy[pj.Control] = map[string]bool{}
			}
			reportedBy[pj.Control][pj.Job.Scanner] = true
			mu.Unlock()
			span.SetAttributes(attribute.Bool("cache.hit", res.cached), attribute.Bool("dedup", shared))
			jobTook := time.Since(jobStart)
			recordFindings(jobCtx, pj.Control, res.report)
			report := e.stampJobFields(pj.owner.attribute(res.report), pj)
			mu.Lock()
			stats.ByControl[pj.Control] += jobTook
			if !res.cached {
				effects = append(effects, plugin.EffectsForJob(scanner.Info(), pj.Job)...)
			}
			reports[jobIndex] = &report
			switch {
			case shared:
				stats.Deduped++
			case res.cached:
				stats.CacheHits++
				if !res.storedAt.IsZero() && (stats.OldestCacheHit.IsZero() || res.storedAt.Before(stats.OldestCacheHit)) {
					stats.OldestCacheHit = res.storedAt
					stats.OldestCacheAge = time.Since(res.storedAt)
				}
				// Recorded per hit rather than per job: a target only rests on this assumption
				// when its result was actually reused. A fresh scan of a tag scanned whatever the
				// tag points at now, which is the right answer whether or not it moved.
				if !plugin.ContentAddressed(pj.Job.Target) {
					unpinnedHits[pj.Job.Target.Identity()] = struct{}{}
				}
			default:
				stats.Scans++
			}
			mu.Unlock()
		}(pj, jobIndex)
	}
	wg.Wait()
	if canceled {
		errs = append(errs, ctx.Err())
	}
	stats.UnpinnedCacheHits = slices.Sorted(maps.Keys(unpinnedHits))
	// Read from the reports while each is still beside the job that wrote it, which names the
	// repository as the descriptor writes it, and taken out of them before the controls aggregate:
	// the declaration records each file once, where every scanner that read the checkout repeats it.
	scannerFiles, unlisted := takeConfigFiles(planned, reports)
	e.settleCoverageNotes(planned, reports)
	byCtl := make(map[string][]sarif.Report)
	for i, pj := range planned {
		if reports[i] != nil {
			byCtl[pj.Control] = append(byCtl[pj.Control], *reports[i])
		}
	}
	// Asked of the cache rather than passed alongside it, so a caller cannot describe one cache
	// and hand over another.
	if d, ok := e.cache.(cache.Describer); ok {
		desc := d.Describe()
		stats.Cache = &desc
	}

	// Evidence, after the controls: an SBOM describes what a component contains rather than
	// judging it, so it never reaches the verdict. A failure is still recorded, because
	// "you asked for an inventory and did not get one" must not pass quietly.
	docs, sbomFailures := e.generateSBOMs(ctx, model)
	for _, f := range sbomFailures {
		ctlErrs[sbomPseudoControl] = append(ctlErrs[sbomPseudoControl], f.Reason)
	}

	stats.Duration = time.Since(runStart)
	stats.PeakToolMemory, _ = peakToolMemory()
	stats.PeakOwnMemory, _ = peakOwnMemory()
	stats.MemoryLimit = memoryLimit()
	slices.SortFunc(stats.JobMemory, func(a, b JobMemory) int {
		return cmp.Or(cmp.Compare(a.Scanner, b.Scanner), cmp.Compare(a.Kind, b.Kind), cmp.Compare(a.Target, b.Target),
			cmp.Compare(a.Control, b.Control), cmp.Compare(a.Component, b.Component))
	})
	stats.ToolWaits = waits.Totals()
	stats.OrderWaits = orderWaits.Totals()
	stats.DataRefresh = refreshed
	stats.Data = dataStates(ctx, e.reg, planned)
	stats.Unscanned = trulyUnscanned(unscanned, examined)
	for _, u := range unscanned {
		if u.target != nil && !u.toolMissing && !reached[outcomeKey(u.target)] {
			stats.Failures = append(stats.Failures, u)
		}
	}
	targets := targetOutcomes(planned, skipped, unscanned, reached)
	noteCredentials(ctx, targets, e.registryCredential)
	noteLocalImages(ctx, targets, e.localImage)
	res := Result{
		Targets:   targets,
		Controls:  make(map[string]plugin.ControlResult),
		Stats:     stats,
		Scope:     e.scope,
		Consulted: e.consulted,
		Effects:   dedupeEffects(effects),
		Scanners:  distinctScanners(planned),
		SBOMs:     docs,
	}
	// Every floor the prioritizer holds, whether or not its control ran. Which of them ran is in
	// Controls, and a report reads the two together.
	res.ContextFloors = e.contextFloors
	res.Consent = effectConsent(model.Config.AllowEffects, e.allowEffects)
	res.Declared = e.declarations(model, time.Now())
	workingFiles, workingUnlisted := e.workingFiles(planned)
	res.Declared.Files = slices.Concat(scannerFiles, workingFiles, e.vexFiles(&model), e.settingFiles(planned, &model))
	sortDeclaredFiles(res.Declared.Files)
	res.Unlisted = slices.Concat(unlisted, workingUnlisted)
	sortUnlisted(res.Unlisted)
	res.SBOMFailures = sbomFailures
	res.Skipped = skipped
	res.Unserved = unserved
	res.FailedScans = sortFailedScans(failedScans)
	res.Reported = sortedReported(reportedBy)
	res.Inputs = inputCoverage(byCtl)
	res.UnreadChecks = unreadChecks(byCtl)
	if len(ctlErrs) > 0 {
		res.ScanErrors = ctlErrs
	}
	res.MissingTools = missingTools(missing)
	for _, control := range sortedReportKeys(byCtl) {
		ctrl, ok := e.reg.Controller(control)
		if !ok {
			continue
		}
		slog.Debug("aggregating control", "control", control, "reports", len(byCtl[control]))
		aggregate := ctrl.Aggregate
		if ua, ok := ctrl.(plugin.UncheckedAggregator); ok {
			aggregate = func(reports []sarif.Report) (plugin.ControlResult, error) {
				return ua.AggregateUnchecked(reports, unservedCount(unserved, control))
			}
		}
		cr, err := aggregate(byCtl[control])
		if err != nil {
			errs = append(errs, fmt.Errorf("aggregate %s: %w", control, err))
			ctlErrs[control] = append(ctlErrs[control], "aggregate: "+err.Error())
			continue
		}
		res.Controls[control] = cr
	}

	// Dependency health before reachability, so the ranking a reachability verdict is compared
	// against already includes anything the dependency itself said. Both are enrichment that can
	// only run once the scanners have produced something to enrich.
	//
	// Recorded here rather than with the feeds the prioritizer was built with, because until now
	// there was nothing to record: the lookup happens after the scanners, and a source asked before
	// it has answered nothing.
	consulted, sent := e.applyDependencyHealth(ctx, res.Controls, model)
	if len(consulted) > 0 {
		res.Consulted = append(slices.Clone(res.Consulted), consulted...)
	}
	// Not a scanner's effect, so no scanner declares it, and the lookup sends the packages this run
	// found to a third party all the same. Recorded once it was asked, whether or not it answered,
	// because a request that failed partway may still have reached the service.
	if sent {
		res.Effects = dedupeEffects(append(slices.Clone(res.Effects),
			plugin.Effect{Kind: plugin.EffectDisclosure, Detail: dephealth.Disclosure}))
	}

	// Reachability first, so a suppression decision is made against a fully enriched finding and
	// an excused finding still carries the evidence about whether anything could reach it.
	res.Reachability = e.applyReachability(res.Controls, model)
	if ran, unread := e.applyImagePrograms(ctx, res.Controls, model); ran {
		res.Reachability = res.Reachability.with(e.imagePrograms.Analyzer())
		if len(unread) > 0 {
			byCtl["images"] = append(byCtl["images"], sarif.Report{Inputs: unread})
			res.Inputs = inputCoverage(byCtl)
		}
	}
	// After reachability, so a finding an analyzer already lowered is not lowered a second time, and
	// one it found reachable is not lowered at all (see scanpolicy).
	e.applyShipped(res.Controls, model)

	// Every scanner's copy of a package in a file takes the development and provided marks one of
	// them carries, before anything decides what to set aside, so the decision reads the same mark on
	// each copy.
	markDevCopies(res.Controls)
	// And each finding under documentation, examples or tests takes that mark, for the same reason.
	e.markNonShipping(res.Controls, model)
	// And each dependency of a developer tool rather than of the application.
	markToolDependencies(res.Controls, model)
	// And each finding with a fix takes the one release to move to.
	nameFixedReleases(res.Controls)

	// Exclusions apply after aggregation, to what every consumer will see. Doing it here rather than
	// per scanner means one syntax covers every tool, including ones added later. And it is what
	// makes suppress-rather-than-delete possible at all: a finding a scanner never produced cannot be
	// marked.
	res.Suppressed, res.LapsedExclusions, res.UnmatchedExclusions =
		applyExclusions(res.Controls, model.Config.Exclude, time.Now())
	covered := e.scope.Resolve(model).covers(model)
	if !covered("") {
		// A rule names findings by rule id and path, whichever control produced them, so in a run
		// that left a control or a component out nothing says its finding was not in the part that
		// did not run. "Matched nothing" would be a claim this run cannot make.
		res.UnmatchedExclusions = nil
	}
	// After the descriptor's own rules, so a finding this project already decided about keeps the
	// reason this project gave. A supplier's claim is additional evidence, not an override: where
	// both have something to say, the local decision is the one whose author can be asked about it.
	res.Imported, res.VEX, res.UnmatchedClaims = applyVEX(res.Controls, e.vex, covered)
	// After both, so a finding somebody decided about keeps their reason rather than the setting's.
	res.OwnPackages = e.applyOwnPackages(res.Controls, model)
	res.DevDependencies = e.applyDevDependencies(res.Controls, model)
	res.ProvidedDependencies = e.applyProvidedDependencies(res.Controls, model)
	res.CPEMatches = e.applyCPEMatches(res.Controls, model)
	res.NonShipping = e.applyNonShipping(res.Controls, model)
	res.DetectSecretsBaselines = e.applyDetectSecretsBaselines(res.Controls, model)
	// Last, so exclusions and supplier claims match exactly what they matched before a second
	// scanner was added, and a decision about a flaw reaches every scanner's copy of it.
	correlated, alsoSuppressed := applyCorrelation(res.Controls)
	res.Correlated = correlated
	res.Suppressed += alsoSuppressed
	// After correlation, which already gives a paired import its native copy's suppression.
	res.Suppressed += applyInSourceSuppressions(res.Controls)
	res.Reachability = recountReachability(res.Controls, res.Reachability)
	// After correlation, so a check two scanners report is listed once.
	res.Suppressed -= setUnsettledApart(res.Controls)
	// Counted after everything that creates suppressions, so what is left carrying the tool's own
	// origin is exactly what a scanner silenced rather than what this project decided.
	res.Silenced = countSilenced(res.Controls)
	numberRepeatedLineHashes(res.Controls)
	return res, errors.Join(errs...)
}

// numberRepeatedLineHashes tells apart the run's findings whose content fingerprints are the same,
// over every control at once and in the order of the control names, so the numbering is the same on
// every run of the same tree. See sarif.NumberRepeatedLineHashes.
func numberRepeatedLineHashes(controls map[string]plugin.ControlResult) {
	names := make([]string, 0, len(controls))
	for name := range controls {
		names = append(names, name)
	}
	sort.Strings(names)
	var all []*sarif.Result
	for _, name := range names {
		results := controls[name].Report.Results
		for i := range results {
			all = append(all, &results[i])
		}
	}
	sarif.NumberRepeatedLineHashes(all)
}

// resolveRemotes names each local checkout by the repository it came from.
//
// Here rather than in each controller for the reason markWorkingTree is: every controller builds
// its own RepositoryTarget, so doing it at the source would be a change in each one and a
// silently missing resolution in whichever is written next.
//
// It changes the target's identity, and therefore its cache key, deliberately. A laptop scanning
// `.` and a pipeline scanning the remote are the same repository at the same revision, and until
// now they were two unrelated sources that could not share a cache entry or be diffed against each
// other.
func (e *Engine) resolveRemotes(jobs []plugin.ScanJob) []plugin.ScanJob {
	if e.resolveRemote == nil {
		return jobs
	}
	resolved := map[string]string{}
	for i, j := range jobs {
		r, ok := j.Target.(plugin.RepositoryTarget)
		if !ok || r.URL == "" {
			continue
		}
		url, seen := resolved[r.URL]
		if !seen {
			// The resolver answers "" for anything that is not a local checkout with a remote,
			// so the engine needs no notion of what a path or a remote looks like.
			url = e.resolveRemote(r.URL)
			resolved[r.URL] = url
		}
		if url == "" {
			continue // no remote: the path is the only name this repository has
		}
		r.Remote = url
		jobs[i].Target = r
		// The controller computed the cache key from the target it planned, so it has to be
		// recomputed against the one that will actually be scanned.
		if jobs[i].CacheKey != "" {
			jobs[i].CacheKey = plugin.ComputeCacheKey(j.Scanner, "", r, j.Config)
		}
	}
	return jobs
}

// markWorkingTree flags every repository target so the scanner reads the checkout on disk.
//
// Applied here rather than where each controller builds its targets: every controller constructs
// its own RepositoryTarget, so setting the flag at the source would be a change in each one and a
// silently missing flag in whichever is written next. Every planned job funnels through here.
//
// The cache key changes with the flag (RepositoryTarget.Identity), so a working-tree scan and a
// committed one cannot be confused for each other.
func (e *Engine) markWorkingTree(jobs []plugin.ScanJob) []plugin.ScanJob {
	if !e.workingTree {
		return jobs
	}
	for i, j := range jobs {
		r, ok := j.Target.(plugin.RepositoryTarget)
		if !ok {
			continue
		}
		r.WorkingTree = true
		jobs[i].Target = r
		// The cache key is computed by the controller from the target it planned, so it has to be
		// recomputed against the one that will actually be scanned.
		if jobs[i].CacheKey != "" {
			jobs[i].CacheKey += "+worktree"
		}
	}
	return jobs
}

// appendJobs tags a controller's jobs with the component they belong to, so a finding can say what
// it is about without the descriptor in hand.
//
// comp is nil for a project-scoped control, which belongs to no component and therefore carries no
// classification, no labels and no upgrade policy.
// markCertificateReported sets HostTarget.CertificateReported on every host job whose endpoint a
// control verifying certificates also has a job for, in the same component and this same run.
//
// From what was planned rather than from what the descriptor enables, so a run narrowed to leave
// that control out reads every endpoint verified, as before: nothing in such a run would report a
// certificate the other jobs read past.
func (e *Engine) markCertificateReported(planned []PlannedJob) {
	type endpoint struct{ component, url string }
	verified := map[endpoint]bool{}
	verifiers := map[string]bool{}
	for _, pj := range planned {
		ctrl, ok := e.reg.controllers[pj.Control]
		if !ok || !ctrl.Info().VerifiesCertificates {
			continue
		}
		verifiers[pj.Control] = true
		if host, ok := pj.Job.Target.(plugin.HostTarget); ok {
			verified[endpoint{pj.Component, plugin.SourceURL(host.URL)}] = true
		}
	}
	if len(verified) == 0 {
		return
	}
	for i := range planned {
		host, ok := planned[i].Job.Target.(plugin.HostTarget)
		if !ok || verifiers[planned[i].Control] || !verified[endpoint{planned[i].Component, plugin.SourceURL(host.URL)}] {
			continue
		}
		host.CertificateReported = true
		planned[i].Job.Target = host
	}
}

func appendJobs(dst []PlannedJob, control string, comp *saga.Component, cfg saga.Config, jobs []plugin.ScanJob) []PlannedJob {
	var p PlannedJob
	if comp != nil {
		p = PlannedJob{
			Component: comp.Name, Exposure: comp.Exposure,
			Criticality: comp.Criticality, Labels: comp.Labels,
		}
		if policy := comp.UpgradePolicy(cfg); policy != saga.UpgradeMajor {
			p.UpgradePolicy, p.UpgradePolicyFrom = policy, comp.UpgradePolicyFrom(cfg)
		}
	}
	p.Control = control
	for _, j := range jobs {
		p.Job = j
		dst = append(dst, p)
	}
	return dst
}

// statesCoverage reports whether a provenance entry says how much of its target a scanner covered.
func statesCoverage(p sarif.Provenance) bool {
	return slices.ContainsFunc(p.Fields, func(f sarif.Field) bool { return f.Key == "coverage" })
}

// settleCoverageNotes takes a reachability analyzer's note that it found nothing to analyze out of a
// job's report where another job of the same analyzer and component had something: it analyzed it, or
// failed on it. The note is about one tree, and is printed about the component, where "no go.mod
// found" beside a go.mod nothing could read sends a reader looking for a file that is there.
//
// reports is indexed as planned is, nil for a job that returned none.
func (e *Engine) settleCoverageNotes(planned []PlannedJob, reports []*sarif.Report) {
	type key struct{ control, scanner, component string }
	analyzes := func(pj PlannedJob) bool {
		sc, ok := e.reg.Scanner(pj.Job.Scanner)
		return ok && sc.Info().Reachability
	}
	had := map[key]bool{}
	for i, pj := range planned {
		if analyzes(pj) && (reports[i] == nil || !slices.ContainsFunc(reports[i].Provenance, statesCoverage)) {
			had[key{pj.Control, pj.Job.Scanner, pj.Component}] = true
		}
	}
	for i, pj := range planned {
		if reports[i] == nil || !had[key{pj.Control, pj.Job.Scanner, pj.Component}] {
			continue
		}
		// Copied, because a cached or deduplicated report is shared with other components' jobs.
		provenance := slices.Clone(reports[i].Provenance)
		for j, p := range provenance {
			if statesCoverage(p) {
				provenance[j].Component = ""
				provenance[j].Fields = slices.DeleteFunc(slices.Clone(p.Fields), func(f sarif.Field) bool { return f.Key == "coverage" })
			}
		}
		reports[i].Provenance = provenance
	}
}

// stampJobFields returns a copy of report with the per-run facts about the job that produced it:
// which component it belongs to, who publishes what was scanned, and the priority band its
// classification earns.
//
// All of them are per-run rather than cached, and for the same reason. Two jobs can share a cache
// key while belonging to different components with different classifications, and two components
// can share a repository while disagreeing about who publishes it. The cached findings must never
// be mutated, so the slice is copied.
func (e *Engine) stampJobFields(report sarif.Report, pj PlannedJob) sarif.Report {
	// Copied before stamping: a cached or deduplicated report is shared by every component that
	// scans the same repository, and each has to carry its own name.
	if len(report.Inputs) > 0 {
		inputs := make([]sarif.Input, len(report.Inputs))
		copy(inputs, report.Inputs)
		for i := range inputs {
			inputs[i].Component = pj.Component
		}
		report.Inputs = inputs
	}
	if len(report.Inventory) > 0 {
		inventory := make([]sarif.InventoryPackage, len(report.Inventory))
		copy(inventory, report.Inventory)
		for i := range inventory {
			inventory[i].Component = pj.Component
		}
		report.Inventory = inventory
	}
	if len(report.Images) > 0 {
		images := slices.Clone(report.Images)
		for i := range images {
			images[i].Component = pj.Component
		}
		report.Images = images
	}
	// A coverage note is about the tree this job read, so it carries the component the tree belongs
	// to. Merged per control without it, a note that one component's paths hold no Go code reads as
	// true of every component the control scanned, beside the findings it made in the others.
	if slices.ContainsFunc(report.Provenance, statesCoverage) {
		provenance := make([]sarif.Provenance, len(report.Provenance))
		copy(provenance, report.Provenance)
		for i := range provenance {
			if statesCoverage(provenance[i]) {
				provenance[i].Component = pj.Component
			}
		}
		report.Provenance = provenance
	}
	if len(report.Unchecked) > 0 {
		unchecked := make([]sarif.Unchecked, len(report.Unchecked))
		copy(unchecked, report.Unchecked)
		for i := range unchecked {
			unchecked[i].Component = pj.Component
		}
		report.Unchecked = unchecked
	}
	// A check a scanner left undecided is about the target this job read, as an unread one is.
	if len(report.UnsettledChecks) > 0 {
		unsettled := make([]sarif.UnsettledCheck, len(report.UnsettledChecks))
		copy(unsettled, report.UnsettledChecks)
		for i := range unsettled {
			unsettled[i].Component = pj.Component
		}
		report.UnsettledChecks = unsettled
	}
	// A verdict about a package is matched to findings by component, as a finding's own verdict is.
	if len(report.PackageVerdicts) > 0 {
		verdicts := make([]sarif.PackageVerdict, len(report.PackageVerdicts))
		copy(verdicts, report.PackageVerdicts)
		for i := range verdicts {
			verdicts[i].Component = pj.Component
		}
		report.PackageVerdicts = verdicts
	}
	if len(report.Results) == 0 {
		return report
	}
	// Asked of the target rather than written by whichever scanner produced the finding. It was set
	// inside the Trivy scanner while it only described images, which made remembering it the duty of
	// every scanner written next, and a scanner that forgets does not fail. It reports somebody
	// else's software as the reader's to fix.
	upstream := false
	if u, ok := pj.Job.Target.(plugin.UpstreamPublished); ok {
		upstream = u.BuiltUpstream()
	}
	// Only the import of a file the descriptor declares a converter for carries a converter's stamp,
	// and with it a raise the prioritizer below honors. A scanner parsing a tool's SARIF reads the
	// property bag Draugr writes, and a tool naming the stamp's key would otherwise raise its own
	// findings.
	declared := false
	if ft, ok := pj.Job.Target.(plugin.FileTarget); ok && ft.Converter != nil {
		declared = true
	}
	out := report
	out.Results = make([]sarif.Result, len(report.Results))
	copy(out.Results, report.Results)
	for i := range out.Results {
		out.Results[i].Component = pj.Component
		// Which of Draugr's scanners reported it. A scanner that reads several tools' output, as an
		// import does, has named each finding's tool already, and that name is the one shown.
		if out.Results[i].Scanner == "" {
			out.Results[i].Scanner = pj.Job.Scanner
		}
		// Never cleared: a scanner that already knows more than the descriptor does, kube-bench deciding
		// which controls the provider runs. Must not have that answer overwritten by a target that
		// simply does not declare one.
		if upstream {
			out.Results[i].BuiltUpstream = true
		}
		// The classification that produced the band, traveling with the finding it explains. The
		// prioritizer below reads the same two values; recording them is what lets a reader check
		// its arithmetic without the descriptor in hand.
		out.Results[i].Exposure = string(pj.Exposure)
		out.Results[i].Criticality = string(pj.Criticality)
		if !declared {
			out.Results[i].Converter = nil
		}
		out.Results[i].Labels = withLabels(pj.Labels, out.Results[i].Labels, out.Results[i].Converter)
		// The policy the fix list splits this finding's upgrade by, recorded on the finding so a
		// report read back without the descriptor, by `fix_list` or `draugr diff`, gives the same
		// advice. Only on a finding about a package, which is the only kind an upgrade is for.
		if pj.UpgradePolicy != "" && out.Results[i].Package != nil && pj.Control != "licenses" {
			out.Results[i].UpgradePolicy = string(pj.UpgradePolicy)
			out.Results[i].UpgradePolicyFrom = pj.UpgradePolicyFrom
		}
		if e.prioritize != nil {
			p := e.prioritize(pj.Control, pj.Exposure, pj.Criticality, out.Results[i])
			out.Results[i].Priority = p.Band
			out.Results[i].Escalation = p.Escalation
			out.Results[i].Exploited = p.Exploited
			out.Results[i].CVELookup = p.CVELookup
			out.Results[i].PriorityFloor = p.Floor
			out.Results[i].PriorityCap = p.Cap
			out.Results[i].SeverityFloor = p.SeverityFloor
		}
	}
	return out
}

// withLabels are the labels a finding carries: its component's, and where a declared converter set
// labels on it, those too. A key in both keeps the component's value, because the descriptor's
// labels are the organization's own vocabulary and a converter adds to it rather than redefining it.
// A new map, since the component's is shared by every finding of the job.
func withLabels(component, own map[string]string, conv *sarif.Converter) map[string]string {
	if conv == nil || len(own) == 0 {
		return component
	}
	merged := make(map[string]string, len(own)+len(component))
	maps.Copy(merged, own)
	maps.Copy(merged, component)
	return merged
}

func sortedControllerNames(m map[string]plugin.Controller) []string {
	names := make([]string, 0, len(m))
	for k := range m {
		names = append(names, k)
	}
	sort.Strings(names)
	return names
}

func sortedReportKeys(m map[string][]sarif.Report) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

// sbomRequested reports whether the descriptor asks for SBOM evidence.
func sbomRequested(model saga.Model) bool {
	return model.Config.SBOM != nil && model.Config.SBOM.Enabled
}

// planningPseudoControl is where a planning failure is reported, since it belongs to the run
// rather than to any one control.
const planningPseudoControl = "(planning)"

// Waivable reports whether a failure under this control name is one --allow-scan-errors can
// accept.
//
// The flag means "a scanner could not run and I accept a partial result". The reader has other
// controls that did run and is choosing to proceed on those. A planning failure is not a scanner:
// it is the run saying there was nothing to do at all, so there is no partial result to accept.
// Treating the two alike turns the flag into "pass anyway", and a PASS that means "we did not
// look" is the worst thing this tool can print.
//
// (sbom) stays waivable on purpose. A missing SBOM is missing evidence, not a missing check, the
// controls still ran and their verdict still means something.
func Waivable(control string) bool { return control != planningPseudoControl }

// applyExclusions marks findings matched by a Saga exclusion and returns how many. The finding
// stays in the report carrying its justification, so an exclusion is auditable rather than a
// hole; Counts skips suppressed results, so the summary and the verdict simply stop seeing it.
//
// Summaries are recomputed afterwards because a controller built them from the unsuppressed
// report during Aggregate.
func applyExclusions(controls map[string]plugin.ControlResult, rules []saga.ExcludeRule, now time.Time) (suppressed int, lapsed, unmatched []saga.ExcludeRule) {
	if len(rules) == 0 {
		return 0, nil, nil
	}
	// An expired exclusion stops suppressing, and is reported as having lapsed. Dropping it
	// silently would produce a finding that used to be accepted with nothing to say why it came
	// back; keeping it would let "until the upstream fix lands" mean forever, which is how a
	// suppression mechanism decays into a way of never seeing something again.
	active := make([]saga.ExcludeRule, 0, len(rules))
	for _, r := range rules {
		if r.ExpiredOn(now) {
			lapsed = append(lapsed, r)
			continue
		}
		active = append(active, r)
	}
	rules = active

	// An exclusion that matches nothing is doing nothing, and looks identical to one that is working.
	// That is worth saying on its own, a rule kept after the finding it excused was fixed is stale,
	// and a rule that never matched is usually a typo or an id that moved.
	matched := make([]bool, len(rules))

	// What correlation reads to keep a rule that names paths in the files it names, where the same
	// flaw is also in another file (correlateGroup).
	files := make([]*sarif.FileScope, len(rules))
	for i, rule := range rules {
		if len(rule.Paths) > 0 {
			files[i] = &sarif.FileScope{Covers: rule.CoversFile}
		}
	}

	total := 0
	for name, cr := range controls {
		n := 0
		for i := range cr.Report.Results {
			res := &cr.Report.Results[i]
			if res.Suppressed() {
				continue // already suppressed upstream; leave the original reason intact
			}
			for ri, rule := range rules {
				if rule.MatchesResult(*res) {
					matched[ri] = true
					// Said rather than left to be inferred. A reader of the report asks who decided
					// this was acceptable, and the answer is different for each of the three
					// origins; with none recorded, a rule that named nobody was indistinguishable
					// from a comment somebody wrote in the file, which is the weakest of the three
					// and the one nobody reviewed.
					res.Suppression = &sarif.Suppression{
						Kind: "external", Justification: rule.Reason, Origin: sarif.OriginSaga,
						Expires: rule.Expires, Source: rule.Source, Line: rule.Line,
					}
					res.Suppression.LimitTo(files[ri])
					if rule.VEX != nil {
						res.Suppression.VEXStatus = rule.VEX.Status
						res.Suppression.VEXJustification = rule.VEX.Justification
					}
					n++
					break
				}
			}
		}
		if n > 0 {
			counts := cr.Report.Counts()
			cr.Summary = plugin.Summary{Errors: counts.Error, Warnings: counts.Warning, Notes: counts.Note}
			controls[name] = cr
			total += n
		}
	}
	for i, ok := range matched {
		if !ok {
			unmatched = append(unmatched, rules[i])
		}
	}
	return total, lapsed, unmatched
}

// sbomPseudoControl is where SBOM generation failures are reported. SBOMs are evidence, not a
// control, but a failure still has to land somewhere a caller will look. And it makes the run
// incomplete for the same reason a missing scanner does: you asked for something, and silence
// would let you believe you got it.
const sbomPseudoControl = "(sbom)"

// generateSBOMs takes one inventory per distinct repository and image in the model, and returns
// the documents with every one that could not be produced.
//
// Deduplicated by target identity: several controls scan the same repository, and an SBOM of it
// is the same document however many controls touched it. A repository's identity carries its
// scope, so two components on different paths of one repository each get an inventory of their
// own part, the part their controls scanned. Ordered by component then target so a run is
// reproducible and two runs diff cleanly.
func (e *Engine) generateSBOMs(ctx context.Context, model saga.Model) ([]sbom.Document, []SBOMFailure) {
	cfg := model.Config.SBOM
	if cfg == nil || !cfg.Enabled {
		return nil, nil
	}
	format := cfg.Format
	if format == "" {
		format = sbom.DefaultFormat
	}
	scope := cfg.Scope
	if scope == "" {
		scope = saga.SBOMScopeComponent
	}
	if e.sbomGen == nil {
		return nil, []SBOMFailure{{Scope: scope, Format: format,
			Reason: "sbom generation is enabled but no generator is configured"}}
	}

	ctx, span := tracer.Start(ctx, "engine.sbom")
	defer span.End()

	var docs []sbom.Document
	var failed []SBOMFailure
	pool := git.PoolFrom(ctx)
	for _, st := range e.sbomTargets(model) {
		if ctx.Err() != nil {
			// One failure for the rest of the run rather than one per target it never reached:
			// the reason belongs to the run, and repeating it per target adds nothing.
			failed = append(failed, SBOMFailure{Scope: saga.SBOMScopeComponent, Format: format, Reason: ctx.Err().Error()})
			return docs, failed
		}
		doc, err := e.sbomGen.Generate(ctx, st.component, st.target, cfg.Format)
		if key, ok := sbomCheckoutKey(st.target); ok {
			pool.Done(key)
		}
		if err != nil {
			failed = append(failed, SBOMFailure{
				Scope: saga.SBOMScopeComponent, Component: st.component, Target: sbom.TargetName(st.target),
				Format: format, Reason: err.Error(),
			})
			continue
		}
		docs = append(docs, doc)
	}

	if scope.Project() {
		var err error
		if docs, err = appendProjectSBOM(e.sbomGen, model.ProjectName(), model.Release, cfg.Format, scope, docs); err != nil {
			failed = append(failed, SBOMFailure{Scope: saga.SBOMScopeProject, Format: format, Reason: err.Error()})
		}
	}
	slog.DebugContext(ctx, "generated SBOMs", "documents", len(docs), "errors", len(failed))
	return docs, failed
}

// appendProjectSBOM assembles the per-target documents into one covering the release, and, for
// scope: project. Drops the parts it was built from.
//
// A generator that cannot assemble produces an error rather than the per-target documents it can
// manage. The descriptor asked for a document covering the product; quietly delivering seven
// documents covering repositories would be a green run that answered a different question.
func appendProjectSBOM(gen sbom.Generator, project string, release saga.Release,
	format saga.SBOMFormat, scope saga.SBOMScope, docs []sbom.Document,
) ([]sbom.Document, error) {
	asm, ok := gen.(sbom.Assembler)
	if !ok {
		return docs, errors.New("config.sbom.scope asks for a project document, " +
			"but the configured SBOM generator cannot assemble one")
	}
	assembled, err := asm.Assemble(project, release, format, docs)
	if err != nil {
		return docs, err
	}
	if scope == saga.SBOMScopeProject {
		// The parts were generated because assembling needs them; the descriptor asked only for
		// the whole. scope: both is how you keep the evidence alongside the summary.
		return []sbom.Document{assembled}, nil
	}
	return append(docs, assembled), nil
}

// distinctScanners names the scanners a run used, sorted.
//
// From the planned jobs rather than from the findings: a scanner that ran and found nothing still
// produced this report's silence, and a reader asking which tools it was deserves the same answer
// either way.
func distinctScanners(planned []PlannedJob) []string {
	seen := map[string]bool{}
	var out []string
	for _, pj := range planned {
		if pj.Job.Scanner == "" || seen[pj.Job.Scanner] {
			continue
		}
		seen[pj.Job.Scanner] = true
		out = append(out, pj.Job.Scanner)
	}
	sort.Strings(out)
	return out
}

// unscannedFor records what a failed job was going to examine.
func unscannedFor(pj PlannedJob, err error) Unscanned {
	u := Unscanned{Control: pj.Control, Scanner: pj.Job.Scanner, Component: pj.Component, target: pj.Job.Target}
	if t := pj.Job.Target; t != nil {
		u.Kind, u.Target = string(t.Kind()), t.Identity()
	}
	if err != nil {
		u.Detail = strings.TrimSpace(err.Error())
		// A tool absent, or present and unable to start, never tried the target.
		u.toolMissing = errors.Is(err, exec.ErrNotFound) || errors.Is(err, toolexec.ErrCannotStart)
		u.refusal = refusalOf(pj.Job.Target, err)
	}
	return u
}

// stepKey identifies the control/scanner pair a job belongs to.
func stepKey(pj PlannedJob) string { return pj.Control + "/" + pj.Job.Scanner }

// planSteps seeds a step per control/scanner in the plan, with its job count.
//
// From the plan rather than from work as it starts, so a display can show what has not begun. A
// list that only grows cannot tell a scanner that is slow from one that has not been reached, and
// those call for different patience.
func planSteps(planned []PlannedJob) map[string]*ProgressStep {
	steps := map[string]*ProgressStep{}
	for _, pj := range planned {
		key := stepKey(pj)
		st, ok := steps[key]
		if !ok {
			st = &ProgressStep{Control: pj.Control, Scanner: pj.Job.Scanner}
			steps[key] = st
		}
		st.Total++
	}
	return steps
}

// stepSnapshot copies the steps for a caller, sorted by name.
//
// A copy because the caller reads it outside the lock, and sorted because a display that reorders
// itself between updates is one a reader cannot follow.
func stepSnapshot(steps map[string]*ProgressStep) []ProgressStep {
	out := make([]ProgressStep, 0, len(steps))
	for _, st := range steps {
		out = append(out, *st)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name() < out[j].Name() })
	return out
}

// examinedKey identifies a target, for one component, across the scanners that look at it.
func examinedKey(component string, t plugin.Target) string {
	var kind, id string
	if t != nil {
		kind, id = string(t.Kind()), t.Identity()
	}
	return unscannedKey(component, kind, id)
}

// unscannedKey is examinedKey spelled from what an Unscanned entry carries.
func unscannedKey(component, kind, target string) string {
	return component + "\x00" + kind + "\x00" + target
}

// trulyUnscanned drops failures for targets another scanner read for the same component, and
// collapses the rest to one entry per component and target.
//
// Two scanners can serve one control and both plan a job for the same image. If one fails and the
// other succeeds, the image was examined. Reporting it as unscanned would be a claim about
// coverage that nothing established, which is exactly the failure this data exists to prevent,
// pointed the other way. And where both fail, the target went unexamined once, not twice.
//
// Both rules hold within a component and never across components. Two components that declare one
// image each rest their verdict on it, so each keeps its own entry: collapsed into one, the entry
// would name whichever component's job failed first, and the other would read as passing with its
// image unread. For the same reason one component's job reading the image does not excuse
// another's failing on it.
func trulyUnscanned(unscanned []Unscanned, examined map[string]bool) []Unscanned {
	var out []Unscanned
	seen := map[string]bool{}
	for _, u := range unscanned {
		key := unscannedKey(u.Component, u.Kind, u.Target)
		if examined[key] || seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, u)
	}
	return out
}

// applyVEX marks findings a supplier's own analysis excuses, and reports what each document did.
//
// The sibling of applyExclusions, and deliberately the same shape: the finding stays in the report
// carrying who said it did not apply, so an imported claim is auditable rather than a hole. What
// differs is whose decision it records. And that difference is the entire reason to read a
// supplier's document instead of retyping it into config.exclude, where it would become
// indistinguishable from a decision this project made and is answerable for.
//
// Only a claim that excuses exposure suppresses. A supplier saying `affected` is telling you
// something worth reporting and must never be the reason a finding stops counting.
//
// covered says whether a component's whole surface ran, "" asking it of the project. A claim is
// reported as unmatched only where everything it could have matched ran: in a run that left out a
// component or a control, a supplier's statement about a package in an image the run never scanned
// matched nothing because nothing was looked at, which is not the same as matching nothing.
func applyVEX(controls map[string]plugin.ControlResult, set vex.Set, covered func(component string) bool) (imported int, docs []vex.Resolved, unmatched []vex.Claim) {
	if set.Empty() {
		return 0, nil, nil
	}
	// One index per component. A supplier's claim about their artifact must not reach another
	// component's findings. That is how one vendor's assurance becomes a suppression somewhere nobody
	// was looking, so the index a finding is asked about is built from what its own component
	// declared, plus whatever the project declared for everything.
	indexes := map[string]*vex.Index{}
	used := map[string]map[vex.Claim]bool{}
	applied := map[string]int{} // by document location, for provenance

	indexFor := func(component string) *vex.Index {
		if ix, ok := indexes[component]; ok {
			return ix
		}
		var claims []vex.Claim
		for _, r := range set.For(component) {
			for _, c := range r.Document.Claims(r.Provenance.Location) {
				c.Digest = r.Provenance.Digest
				claims = append(claims, c)
			}
		}
		ix := vex.NewIndex(claims)
		indexes[component] = ix
		used[component] = map[vex.Claim]bool{}
		return ix
	}

	for name, cr := range controls {
		n := 0
		for i := range cr.Report.Results {
			res := &cr.Report.Results[i]
			ix := indexFor(res.Component)
			purl := ""
			if res.Package != nil {
				purl = res.Package.PURL
			}
			// The vulnerability the finding is about, not the rule id it was reported under.
			// Grype appends the package to the identifier, so matching the rule id honored a
			// supplier's statement for one scanner's findings and silently ignored the other's.
			vuln := res.VulnerabilityID()
			if vuln == "" {
				vuln = res.RuleID
			}
			claim, covering, ok := ix.Lookup(vuln, purl)
			if !ok {
				continue
			}
			// Recorded as used whatever the status, because a claim that matched a finding was read and
			// acted on. Reporting `affected` as unmatched would tell a supplier their correct statement was
			// ignored.
			for _, c := range covering {
				used[res.Component][c] = true
			}
			// This project already decided on the finding, and its own reason stands. Asked after the claim
			// is recorded: a statement that names an excluded finding correctly is not one that lined up
			// with nothing, and listing it sends the reader to look for a naming mismatch.
			if res.Suppressed() || !vex.Suppresses(claim.Status) {
				continue
			}
			res.Suppression = &sarif.Suppression{
				Kind:             "external",
				Origin:           sarif.OriginVEX,
				Justification:    claimReason(claim),
				Author:           claim.Author,
				Asserted:         claim.Timestamp,
				Source:           claim.Source,
				StatementID:      claim.StatementID,
				EveryVersion:     claim.EveryVersion(),
				Digest:           claim.Digest,
				VEXStatus:        claim.Status,
				VEXJustification: claim.Justification,
			}
			applied[claim.Source]++
			n++
		}
		if n > 0 {
			counts := cr.Report.Counts()
			cr.Summary = plugin.Summary{Errors: counts.Error, Warnings: counts.Warning, Notes: counts.Note}
			controls[name] = cr
			imported += n
		}
	}

	// Every component that declared a source gets an index even when no finding reached it, so a
	// document whose claims matched nothing is still reported rather than silently absent.
	for component := range set.ByComponent {
		indexFor(component)
	}
	// A project document's claims are in every component's index, so one is unmatched only when no
	// component's findings matched it. Asking each index on its own would report a claim that did its
	// job in one component as unmatched by every other.
	project := map[string]bool{}
	for _, r := range set.Project {
		project[r.Provenance.Location] = true
	}
	missedBy := map[vex.Claim]int{}
	for component, ix := range indexes {
		for _, c := range ix.Unmatched(used[component]) {
			switch {
			case project[c.Source]:
				missedBy[c]++
			case covered(component):
				unmatched = append(unmatched, c)
			}
		}
	}
	for c, n := range missedBy {
		if n == len(indexes) && covered("") {
			unmatched = append(unmatched, c)
		}
	}
	sort.Slice(unmatched, func(i, j int) bool {
		if unmatched[i].Vulnerability != unmatched[j].Vulnerability {
			return unmatched[i].Vulnerability < unmatched[j].Vulnerability
		}
		return unmatched[i].PURL < unmatched[j].PURL
	})

	docs = set.Documents()
	for i := range docs {
		docs[i].Provenance.Applied = applied[docs[i].Provenance.Location]
	}
	return imported, docs, unmatched
}

// claimReason is the prose a suppression carries for an imported claim.
//
// A justification from VEX's vocabulary is machine-readable and says nothing to a person reading
// the report, so the supplier's own words are preferred where they gave any. Neither is a
// legitimate state. A bare `not_affected` is a claim with no stated grounds. And it says so rather
// than inventing a reason on the supplier's behalf.
func claimReason(c vex.Claim) string {
	switch {
	case c.Statement != "":
		return c.Statement
	case c.Justification != "":
		return c.Justification
	}
	return "no grounds stated"
}

// applyReachability folds a reachability analyzer's verdicts onto the findings other scanners
// reported, and re-derives the priority band for anything it moved.
//
// Here rather than in a controller for two reasons. Priority is stamped per job, before a control
// aggregates, so a controller folding this in would arrive after the band was already computed;
// and doing it once for every control means a second reachability analyzer, or a second sca
// scanner, needs no change here.
//
// The fold is what keeps a noise-reduction feature from adding noise. A reachability analyzer is
// also a vulnerability scanner, and reporting its findings alongside the ones already present
// would report every Go vulnerability twice under two different identifiers. So a verdict is moved
// onto the existing finding and the analyzer's copy is dropped, except where nothing else reported
// it, which is kept, because a vulnerability only one tool found is exactly the one that must not
// disappear.
func (e *Engine) applyReachability(controls map[string]plugin.ControlResult, model saga.Model) ReachabilitySummary {
	// Index the analyzers' verdicts by what identifies a dependency finding everywhere else:
	// the component and repository it was found in, the manifest that declared it, the package it
	// is about, and the vulnerability id.
	//
	// The component, the repository and the manifest are part of the key deliberately. A
	// component may hold several repositories, a repository several Go modules, and two
	// components may share one repository while each scans only its own paths. The same
	// dependency can be called in one of these and merely required in another, and a key without
	// all three would give every finding one verdict and a call path through code its own
	// component may not contain.
	verdicts := map[reachKey]*sarif.Reachability{}
	analyzers := map[string]*AnalyzerReachability{}
	for _, cr := range controls {
		for i := range cr.Report.Results {
			res := &cr.Report.Results[i]
			if res.Reachability == nil || res.Package == nil {
				continue
			}
			if _, ok := analyzers[res.Reachability.Analyzer]; !ok {
				analyzers[res.Reachability.Analyzer] = &AnalyzerReachability{Analyzer: res.Reachability.Analyzer}
			}
			key := reachKeyOf(*res)
			verdicts[key] = strongerReachability(verdicts[key], res.Reachability)
		}
	}
	// Verdicts about every advisory on a package, keyed as a finding's are without the rule: a Go
	// module the analyzer's build never compiled, on which it has no finding of its own.
	packageVerdicts := map[reachKey]*sarif.Reachability{}
	for _, cr := range controls {
		for i := range cr.Report.PackageVerdicts {
			v := &cr.Report.PackageVerdicts[i]
			if _, ok := analyzers[v.Reachability.Analyzer]; !ok {
				analyzers[v.Reachability.Analyzer] = &AnalyzerReachability{Analyzer: v.Reachability.Analyzer}
			}
			key := reachKey{component: v.Component, repository: v.Repository, manifest: v.Path, pkg: v.Package}
			packageVerdicts[key] = strongerReachability(packageVerdicts[key], &v.Reachability)
		}
	}
	// The other identifiers an analyzer reported for its finding reach a copy keyed on any of them,
	// and record which of the analyzer's findings each one came from, so that finding folds too.
	// Only an identifier the analyzer did not also report as a finding of its own: one it reported
	// twice it has said are two findings, and each keeps its own.
	aliasOf := map[reachKey][]reachKey{}
	for _, cr := range controls {
		for _, res := range cr.Report.Results {
			if res.Reachability == nil || res.Package == nil {
				continue
			}
			own := reachKeyOf(res)
			for _, alias := range aliasReachKeys(own, res) {
				if _, reported := verdicts[alias]; reported || slices.Contains(aliasOf[alias], own) {
					continue
				}
				aliasOf[alias] = append(aliasOf[alias], own)
			}
		}
	}
	// verdictFor is the strongest verdict reaching another scanner's finding, and the analyzer
	// findings it came from: an analyzer finding under the same identifier or one the analyzer named
	// beside its own, or under an identifier the scanner itself named beside the finding's.
	verdictFor := func(res sarif.Result) (*sarif.Reachability, []reachKey) {
		own := reachKeyOf(res)
		from := slices.Clone(aliasOf[own])
		if _, ok := verdicts[own]; ok {
			from = append(from, own)
		}
		for _, alias := range aliasReachKeys(own, res) {
			if _, ok := verdicts[alias]; ok && !slices.Contains(from, alias) {
				from = append(from, alias)
			}
		}
		var verdict *sarif.Reachability
		for _, src := range from {
			verdict = strongerReachability(verdict, verdicts[src])
		}
		// Only where no verdict names the advisory. An analyzer has a finding of its own only on a
		// package it analyzed, so the two do not meet for one package in one file, and where they
		// did, the one about this advisory is the closer reading.
		if verdict == nil {
			own.rule = ""
			verdict = packageVerdicts[own]
		}
		return verdict, from
	}
	// An analyzer that ran and decided nothing still ran, and a block that omits it is
	// indistinguishable from a descriptor that never enabled one. It stamps its own provenance
	// whatever it found, so that is what says it was here.
	for _, cr := range controls {
		for _, p := range cr.Report.Provenance {
			if sc, ok := e.reg.Scanner(p.Tool); !ok || !sc.Info().Reachability {
				continue
			}
			if _, ok := analyzers[p.Tool]; !ok {
				analyzers[p.Tool] = &AnalyzerReachability{Analyzer: p.Tool}
			}
		}
	}
	if len(verdicts) == 0 && len(analyzers) == 0 {
		return ReachabilitySummary{}
	}

	// Which verdicts another scanner's finding will carry, decided before anything is dropped. An
	// analyzer's copy and the finding it duplicates can arrive in either order, within one control's
	// results or across two controls, and deciding as the loop goes would keep the analyzer's copy
	// whenever it came first.
	folded := map[reachKey]bool{}
	for _, cr := range controls {
		for _, res := range cr.Report.Results {
			if res.Reachability != nil {
				continue
			}
			_, from := verdictFor(res)
			for _, src := range from {
				folded[src] = true
			}
		}
	}
	for name, cr := range controls {
		kept := cr.Report.Results[:0]
		for i := range cr.Report.Results {
			res := cr.Report.Results[i]
			switch {
			case res.Reachability != nil:
				// An analyzer's own finding. Keep it only where nothing else reported the same
				// vulnerability in the same package, under any identifier either of them named.
				if folded[reachKeyOf(res)] {
					continue
				}
				analyzers[res.Reachability.Analyzer].Contributed++
			default:
				verdict, _ := verdictFor(res)
				if verdict == nil {
					break
				}
				// Copied per finding: one analyzer verdict covers every identifier the advisory
				// is known by, but RankedAs is a fact about this finding's own severity, and a
				// shared struct would record whichever was banded last for all of them.
				verdictCopy := *verdict
				res.Reachability = &verdictCopy
				e.reband(&res, name, model)
			}
			kept = append(kept, res)
		}
		cr.Report.Results = kept
		counts := cr.Report.Counts()
		cr.Summary = plugin.Summary{Errors: counts.Error, Warnings: counts.Warning, Notes: counts.Note}
		controls[name] = cr
	}

	// Counted after the fold so the numbers describe the findings a reader will see, not the
	// analyzers' intermediate ones.
	var summary ReachabilitySummary
	for _, cr := range controls {
		for _, res := range cr.Report.Results {
			if res.Reachability == nil {
				continue
			}
			a := analyzers[res.Reachability.Analyzer]
			switch res.Reachability.State {
			case sarif.ReachabilityReachable:
				a.Reachable++
				summary.Reachable++
			case sarif.ReachabilityUnreachable:
				a.Unreachable++
				summary.Unreachable++
			case sarif.ReachabilityUnknown:
				a.Unknown++
				summary.Unknown++
			}
		}
	}
	for _, name := range slices.Sorted(maps.Keys(analyzers)) {
		summary.Analyzers = append(summary.Analyzers, *analyzers[name])
	}
	return summary
}

// recountReachability counts the verdicts again once correlation has marked the copies it counts
// once, so a flaw two scanners reported is one finding in the summary, as it is in the priority
// bands and the fix list beside it. Each analyzer's Contributed is kept as applyReachability
// counted it.
//
// A flaw is counted once, under the strongest verdict among its copies. Verdicts are per manifest
// and correlation is not, so one flaw can be reachable from go.mod and unreachable from
// tools/go.mod, and the summary counts that flaw reachable because something in the component
// calls it. The counted copy's own verdict is not enough, because where the two bands tie it can be
// the unreachable copy, and where only one module was analyzed it can carry no verdict.
func recountReachability(controls map[string]plugin.ControlResult, s ReachabilitySummary) ReachabilitySummary {
	if !s.Ran() {
		return s
	}
	analyzers := map[string]*AnalyzerReachability{}
	for _, a := range s.Analyzers {
		analyzers[a.Analyzer] = &AnalyzerReachability{Analyzer: a.Analyzer, Contributed: a.Contributed}
	}
	var out ReachabilitySummary
	for _, cr := range controls {
		// Grouped as applyCorrelation grouped them, per control and by flawGroups.
		groups := flawGroups(cr.Report)
		strongest := make([]*sarif.Reachability, len(groups))
		groupOf := map[int]int{}
		for g, idxs := range groups {
			for _, i := range idxs {
				groupOf[i] = g
				if r := cr.Report.Results[i].Reachability; r != nil {
					strongest[g] = strongerReachability(strongest[g], r)
				}
			}
		}
		for i, res := range cr.Report.Results {
			if res.Correlated() {
				continue
			}
			verdict := res.Reachability
			if g, ok := groupOf[i]; ok {
				verdict = strongest[g]
			}
			if verdict == nil {
				continue
			}
			a, ok := analyzers[verdict.Analyzer]
			if !ok {
				a = &AnalyzerReachability{Analyzer: verdict.Analyzer}
				analyzers[a.Analyzer] = a
			}
			switch verdict.State {
			case sarif.ReachabilityReachable:
				a.Reachable++
				out.Reachable++
			case sarif.ReachabilityUnreachable:
				a.Unreachable++
				out.Unreachable++
			case sarif.ReachabilityUnknown:
				a.Unknown++
				out.Unknown++
			}
		}
	}
	for _, name := range slices.Sorted(maps.Keys(analyzers)) {
		out.Analyzers = append(out.Analyzers, *analyzers[name])
	}
	return out
}

// strongerReachability keeps the verdict that claims more exposure, for the case where two
// analyzers cover the same dependency.
//
// Reachable outranks unreachable, and unreachable outranks undetermined, the same direction as
// every other conflict this codebase resolves, and the only safe one. Two analyzers disagreeing
// about whether a path exists means one of them found a path the other could not follow, and an
// analysis that failed to find something is much weaker evidence than one that found it.
func strongerReachability(existing, candidate *sarif.Reachability) *sarif.Reachability {
	if candidate.StrongerThan(existing) {
		return candidate
	}
	return existing
}

// reachKey identifies one vulnerability in one package, as one component's scan of one
// repository reported it.
type reachKey struct {
	// component is the component whose job produced the finding, empty for a project-scoped one.
	component  string
	repository string
	// manifest is the file the dependency was declared in: a Go module's go.mod.
	manifest string
	pkg      string
	// rule is the vulnerability the finding is about, from reachRule.
	rule string
}

// reachRule is the vulnerability a finding is about, the identifier a verdict is matched on.
//
// The vulnerability rather than the rule id, because scanners decorate the id: Grype reports
// CVE-2026-78663-golang.org/x/net where govulncheck and Trivy report CVE-2026-78663. A key on the
// string would leave the decorated copy without a verdict, and correlation, which counts the copy
// claiming the most exposure, would then count that one, since a verdict of unreachable lowers the
// band of the copy carrying it. A rule id that names no recognized vulnerability is matched as it
// stands.
func reachRule(res sarif.Result) string {
	if id := res.VulnerabilityID(); id != "" {
		return id
	}
	return res.RuleID
}

// reachKeyOf is the key a finding's verdict is matched on, under the finding's own vulnerability.
//
// In the repository correlation places the finding in (placedRepository), so a verdict read from an
// imported govulncheck file reaches the native copies in the repository the import established, as
// a govulncheck run's verdict does, and an imported finding whose repository nothing establishes
// meets none.
func reachKeyOf(res sarif.Result) reachKey {
	return reachKey{res.Component, placedRepository(res), res.Location.URI, packageName(res), reachRule(res)}
}

// aliasReachKeys are own under each other identifier the finding's scanner named for it.
//
// govulncheck reports a flaw with no CVE under its GitHub advisory id and names the Go id beside it,
// where Grype reports the same flaw from the Go database under the Go id. The verdict reaches that
// copy only through the identifier govulncheck named.
func aliasReachKeys(own reachKey, res sarif.Result) []reachKey {
	ids := res.AliasVulnerabilityIDs()
	if len(ids) == 0 {
		return nil
	}
	keys := make([]reachKey, 0, len(ids))
	for _, id := range ids {
		key := own
		key.rule = id
		keys = append(keys, key)
	}
	return keys
}

// packageName is the package a finding is about, or "" for a finding that is not about one.
func packageName(res sarif.Result) string {
	if res.Package == nil {
		return ""
	}
	return res.Package.Name
}

// reband recomputes a finding's priority after an enrichment has attached something new to it.
//
// Named for what it does rather than for who calls it: reachability and dependency health both
// arrive after ranking and both need the band worked out again from the same inputs.
//
// The band is derived from the component's declared exposure and criticality, which the
// prioritizer needs and a finding does not carry, so they are read back from the descriptor by
// the component the finding was stamped with.
func (e *Engine) reband(res *sarif.Result, control string, model saga.Model) {
	if e.prioritize == nil {
		return
	}
	exposure, criticality := classificationOf(model, res.Component)
	// Re-stamped as well as re-read: a reband that changed the working must not leave the finding
	// carrying the inputs to the band it used to have.
	res.Exposure, res.Criticality = string(exposure), string(criticality)
	p := e.prioritize(control, exposure, criticality, *res)
	res.Priority = p.Band
	res.Escalation = p.Escalation
	res.Exploited = p.Exploited
	res.CVELookup = p.CVELookup
	res.PriorityFloor = p.Floor
	res.PriorityCap = p.Cap
	res.SeverityFloor = p.SeverityFloor
	if res.Reachability != nil {
		res.Reachability.RankedAs = p.RankedAs
	}
	if res.Shipped != nil {
		res.Shipped.RankedAs = p.ShippedAs
	}
}

// classificationOf reads a component's declared exposure and criticality back out of the
// descriptor. Zero values for a project-scoped finding, which belongs to no one component.
func classificationOf(model saga.Model, component string) (saga.Exposure, saga.Criticality) {
	for i := range model.Components {
		if model.Components[i].Name == component {
			return model.Components[i].Exposure, model.Components[i].Criticality
		}
	}
	return "", ""
}

// countSilenced counts findings a scanner suppressed on the author's instruction.
//
// These arrive already suppressed, from a comment in the file rather than from anything in the
// descriptor, so nothing in the engine creates them, and counting them is the only thing that
// makes them visible. A form of acceptance that reaches no total is one nobody can audit.
func countSilenced(controls map[string]plugin.ControlResult) int {
	n := 0
	for _, cr := range controls {
		for _, res := range cr.Report.Results {
			if res.SetAsideByScanner() {
				n++
			}
		}
	}
	return n
}

// applyCorrelation marks a flaw reported by more than one scanner so it is counted once.
//
// Here rather than in sarif.Merge, which deduplicates within a run on Fingerprint and deliberately
// includes the tool: two scanners are two accounts and both belong in the evidence. That is right,
// and its consequence is that nothing correlates across them, four CVEs found by two scanners are
// reported as eight findings, under rule ids that do not match, at severities that disagree.
//
// After exclusions and VEX, so matching those is unchanged and a decision about the flaw, on any
// member of a group, excuses the whole flaw. A reader who excluded a vulnerability excused the
// vulnerability, not one tool's report of it, and leaving the other copy counted would be an
// exclusion that silently stopped working the day a second scanner was added.
//
// A decision limited to files covers every scanner's copy in those files and no copy elsewhere
// (limitedToFiles). One package locked in an example and in the application is one flaw with two
// copies, and setting the example aside says nothing about the application.
//
// A setting's suppression is the exception, because it is about one copy rather than the flaw: a
// development dependency in one lockfile says nothing about the same package shipped from another.
// So is an alert's dismissal in the service it was imported from, such as a Dependabot alert a
// person dismissed in GitHub: it was made about that service's alert, in that service, and nothing
// in this repository records it, so it never sets the control's own scanners' copies aside (see
// aboutOneCopy). Where a group has no decision about the whole flaw, its copies set aside are
// correlated apart from the ones that count. The counted row then lists only copies that count, and the
// set-aside ones stay a finding of their own under ACCEPTED, rather than being counted under a row
// they do not belong to and leaving ACCEPTED to report locations with no finding.
//
// A finding imported from another tool's SARIF file is correlated with the control's own scanners'
// findings: a dependency finding by package and advisory, as two native scanners' are, and a code
// finding with the native finding of the same rule at the same line (codeGroups). Without it a tool
// both imported and run counts every flaw twice, sometimes at two priorities.
func applyCorrelation(controls map[string]plugin.ControlResult) (groups, extraSuppressed int) {
	for _, cr := range controls {
		results := cr.Report.Results
		pickCheck := func(results []sarif.Result, idxs []int) int {
			return countedCheckOf(results, cr.Report.Rules, idxs)
		}
		for _, idxs := range correlationGroups(results) {
			g, extra := correlateGroup(results, idxs, strongestOf)
			groups, extraSuppressed = groups+g, extraSuppressed+extra
		}
		for _, idxs := range codeGroups(results, cr.Report.Rules) {
			g, extra := correlateGroup(results, idxs, strongestOf)
			groups, extraSuppressed = groups+g, extraSuppressed+extra
		}
		for _, idxs := range checkGroups(results, cr.Report.Rules) {
			g, extra := correlateGroup(results, idxs, pickCheck)
			groups, extraSuppressed = groups+g, extraSuppressed+extra
		}
	}
	g, extra := correlateSameChecks(controls)
	groups, extraSuppressed = groups+g, extraSuppressed+extra
	for name, cr := range controls {
		counts := cr.Report.Counts()
		cr.Summary = plugin.Summary{Errors: counts.Error, Warnings: counts.Warning, Notes: counts.Note}
		controls[name] = cr
	}
	return groups, extraSuppressed
}

// correlateSameChecks counts once the copies of one check that two tools report on one resource
// (sameCheckGroupsOf), across every control rather than within each. Two tools can file one check
// under two controls: Trivy reports a Dockerfile with no USER under iac, and Semgrep, whose Dockerfile
// rules run with the code's, under sast. Counted within each control, that one missing line is two
// findings at two priorities with two fixes, though one USER line clears both.
//
// The counted copy keeps its own control, and a copy counted under it stays in its own, marked as
// counted elsewhere, so each control's report still lists everything its scanners found.
func correlateSameChecks(controls map[string]plugin.ControlResult) (groups, extraSuppressed int) {
	names := make([]string, 0, len(controls))
	for name := range controls {
		names = append(names, name)
	}
	sort.Strings(names)
	type place struct {
		control string
		index   int
	}
	var copies []checkCopy
	var where []place
	for _, name := range names {
		cr := controls[name]
		for i, res := range cr.Report.Results {
			copies = append(copies, checkCopy{res: res, rules: cr.Report.Rules, control: name})
			where = append(where, place{name, i})
		}
	}
	for _, idxs := range sameCheckGroupsOf(copies) {
		results := make([]sarif.Result, len(idxs))
		local := make([]int, len(idxs))
		for k, j := range idxs {
			results[k], local[k] = copies[j].res, k
		}
		g, extra := correlateGroup(results, local, strongestOf)
		groups, extraSuppressed = groups+g, extraSuppressed+extra
		for k, j := range idxs {
			controls[where[j].control].Report.Results[where[j].index] = results[k]
		}
	}
	return groups, extraSuppressed
}

// correlateGroup counts one flaw's copies once, under the copy pick chooses, and says how many
// groups it counted and how many copies a decision about the flaw newly excused.
func correlateGroup(results []sarif.Result, idxs []int, pick func([]sarif.Result, []int) int) (groups, extraSuppressed int) {
	if len(idxs) < 2 {
		return 0, 0
	}
	parts := [][]int{idxs}
	reason := suppressionIn(results, idxs)
	scoped := scopedDecisions(results, idxs)
	for _, i := range idxs {
		if results[i].Suppressed() {
			continue
		}
		// A decision about the flaw applies to every scanner's copy of it, and one limited to files to
		// every scanner's copy in them.
		decision := reason
		if decision == nil {
			decision = decisionOn(scoped, results[i].Location.URI)
		}
		if decision != nil {
			copied := *decision
			results[i].Suppression = &copied
			extraSuppressed++
		}
	}
	if reason == nil {
		parts = apartSetAside(results, idxs)
	}
	for _, part := range parts {
		if len(part) < 2 {
			continue
		}
		groups++
		correlate(results, part, pick(results, part))
	}
	return groups, extraSuppressed
}

// scopedDecision is a decision limited to files, with the files it covers.
type scopedDecision struct {
	suppression *sarif.Suppression
	covers      func(uri string) bool
}

// scopedDecisions is the decisions among one flaw's copies that are limited to files, in the copies'
// order.
func scopedDecisions(results []sarif.Result, idxs []int) []scopedDecision {
	var out []scopedDecision
	for _, i := range idxs {
		if results[i].Suppression == nil || aboutOneCopy(results[i]) || !limitedToFiles(results, idxs, i) {
			continue
		}
		covers := func(uri string) bool { return uri == results[i].Location.URI }
		if files := results[i].Suppression.Files(); files != nil {
			covers = files.Covers
		}
		out = append(out, scopedDecision{suppression: results[i].Suppression, covers: covers})
	}
	return out
}

// decisionOn is the first decision that covers a file, or nil when none does.
func decisionOn(decisions []scopedDecision, uri string) *sarif.Suppression {
	for _, d := range decisions {
		if d.covers(uri) {
			return d.suppression
		}
	}
	return nil
}

// limitedToFiles reports whether the decision on copy i of a flaw covers only some files.
//
// An exclusion that names `paths` does. So does an entry in a scanner's own ignore file that names
// paths, such as one in .trivyignore.yaml, and the scanner's report does not say whether it did. What
// shows it is the same scanner still reporting the flaw in another file: an entry about the flaw
// alone would have set that copy aside too.
func limitedToFiles(results []sarif.Result, idxs []int, i int) bool {
	sup := results[i].Suppression
	if sup.Files() != nil {
		return true
	}
	if sup.Origin != sarif.OriginScanner && sup.Origin != sarif.OriginTool {
		return false
	}
	return slices.ContainsFunc(idxs, func(j int) bool {
		return results[j].Reporter() == results[i].Reporter() &&
			results[j].Location.URI != results[i].Location.URI && !setAsideByTool(results[j])
	})
}

// setAsideByTool reports whether the scanner that found a copy set it aside itself.
func setAsideByTool(res sarif.Result) bool {
	return res.Suppression != nil &&
		(res.Suppression.Origin == sarif.OriginScanner || res.Suppression.Origin == sarif.OriginTool)
}

// apartSetAside splits one flaw's copies into those that count and those set aside, leaving out a
// part with no copies. Asked only where no decision is about the whole flaw.
func apartSetAside(results []sarif.Result, idxs []int) [][]int {
	var counted, setAside []int
	for _, i := range idxs {
		if results[i].Suppressed() {
			setAside = append(setAside, i)
		} else {
			counted = append(counted, i)
		}
	}
	var parts [][]int
	for _, part := range [][]int{counted, setAside} {
		if len(part) > 0 {
			parts = append(parts, part)
		}
	}
	return parts
}

// correlate counts one flaw's copies once, under primary, which names the others.
func correlate(results []sarif.Result, idxs []int, primary int) {
	var others []sarif.Observation
	for _, i := range idxs {
		if i == primary {
			continue
		}
		others = append(others, sarif.Observation{
			Tool:     results[i].Reporter(),
			RuleID:   results[i].RuleID,
			Severity: results[i].Severity(""),
			Score:    results[i].Score,
			Location: results[i].Location.URI,
		})
	}
	sort.Slice(others, func(a, b int) bool { return others[a].Tool < others[b].Tool })
	results[primary].Correlation = &sarif.Correlation{AlsoFoundBy: others}
	// The distribution's rating is about the flaw, whichever scanner read it, and the copy counted is
	// the one a reader sees.
	for _, i := range idxs {
		if results[primary].DistroRating == nil {
			results[primary].DistroRating = results[i].DistroRating
		}
	}
	takeFix(results, idxs, primary)
	for _, i := range idxs {
		if i != primary {
			results[i].Correlation = &sarif.Correlation{CountedUnder: results[primary].Reporter()}
		}
	}
}

// takeFix gives the counted copy of a flaw the fixed version another copy names, where it names none
// of its own. Without it the report says no fix exists for a flaw one of its scanners knows the fix of.
//
// A copy matched only through a CPE is passed over: its fix is the upstream product's release, which
// the package's own ecosystem may not publish. So is a fix read for another version of the package,
// unless that fix is an upgrade from the counted copy's version too.
func takeFix(results []sarif.Result, idxs []int, primary int) {
	pkg := results[primary].Package
	if pkg == nil || pkg.FixedVersion != "" {
		return
	}
	for _, i := range idxs {
		other := results[i].Package
		if other == nil || other.FixedVersion == "" || other.CPEMatch {
			continue
		}
		// A copy, because a scanner may hand several findings the same package value.
		fixed := *pkg
		fixed.FixedVersion = other.FixedVersion
		fixed.FixedRelease = upgrade.Target([]*sarif.Package{&fixed})
		if pkg.Version != other.Version && fixed.FixedRelease == "" {
			continue
		}
		results[primary].Package = &fixed
		return
	}
}

// flawGroups is every set of a control's findings that correlation counts once: the copies of one
// vulnerability in one dependency, an imported finding and its native copy at one line of code, and
// the copies of one benchmark check on one target, and two tools' findings of one setting on one
// resource. applyCorrelation reads the check apart from the others, because it picks the counted copy
// of a check differently.
//
// No two share a finding. A vulnerability key needs a package and a vulnerability, which a benchmark
// check carries neither of; codeGroups leaves out any finding about a package, which every finding
// correlationKeyOf keys is, and any rule that implements a benchmark check; checkGroups leaves out
// any finding correlationKeyOf keys; and sameCheckGroups leaves out all three kinds, and every
// imported finding, which is the only kind codeGroups pairs.
func flawGroups(rep sarif.Report) [][]int {
	groups := append(correlationGroups(rep.Results), codeGroups(rep.Results, rep.Rules)...)
	groups = append(groups, checkGroups(rep.Results, rep.Rules)...)
	return append(groups, sameCheckGroups(rep.Results, rep.Rules)...)
}

// unplaced is the repository an imported finding is correlated in where nothing establishes one. It
// names no repository a scanner reports, so such a finding meets no native copy.
const unplaced = "\x00unplaced"

// placedRepository is the repository a finding is correlated in: its own, or for an imported finding,
// which names none, the one the import established from the descriptor and the file
// (sarif.Result.ImportedRepository), and otherwise unplaced.
//
// Never worked out from the other findings. A component declaring two repositories with findings in
// only one would place a file about the other there, and merge its finding with a copy it is not,
// taking a flaw out of the count on a guess.
func placedRepository(res sarif.Result) string {
	if res.Repository != "" || res.Scanner != plugin.ImportScanner {
		return res.Repository
	}
	if res.ImportedRepository != "" {
		return res.ImportedRepository
	}
	return unplaced
}

// codeKey identifies one line of code as a finding of one tool's rules reports it.
type codeKey struct {
	component, repository, image, location string
	line                                   int
	// product is the tool whose rules the finding names, without its edition (toolProduct): a rule id
	// belongs to the tool that emitted it, so Bandit's B602 and Semgrep's rule about the same call are
	// two rules even at one line.
	product string
}

// codeGroups pairs each imported code finding with the native finding of the same rule at the same
// line, the imported one first or second by index, the pairs in the order of their first finding.
//
// A code finding is one about a line of code rather than a package: a Semgrep or Bandit rule, a
// leaked credential. Nothing but the rule and the line says two such findings are one flaw, and the
// rule only within one tool, so a pair is the same tool's rule at the same file and line, in the same
// component and repository. Only an imported finding is paired, and only with a native one: an import
// beside a native run of the same tool is the case that counts one flaw twice, Semgrep's file
// imported into sast, which runs Semgrep.
//
// A Semgrep rule loaded from a file has an id prefixed with the rules directory, dotted, and the
// native scanner removes the part that comes from the path it was configured with
// (renameSemgrepRules in internal/scanners). An imported file's ids keep whatever prefix the machine
// that wrote it gave them, `rules.no-eval` where the native one reports `no-eval`. A Semgrep id that
// ends in the native id after a dot is taken for the same rule only where the two findings also say
// the same thing, because a registry rule `….no-eval` and a local rule `no-eval` can both fire on one
// line and be two rules. The same id is preferred where both are at the line, and needs no more.
//
// An imported finding is at the line in the repository the import established for it (see
// placedRepository), and one with none meets no native finding.
//
// A pair is made only where each side has exactly one match. A rule reported twice at one line, at
// two columns, cannot be paired copy to copy from the line alone, and those findings stay counted
// apart, which is what they were before.
func codeGroups(results []sarif.Result, rules map[string]sarif.Rule) [][]int {
	var order []codeKey
	imported, native := map[codeKey][]int{}, map[codeKey][]int{}
	for i, res := range results {
		key, ok := codeKeyOf(res, rules)
		if !ok {
			continue
		}
		if _, seen := imported[key]; !seen {
			if _, seen := native[key]; !seen {
				order = append(order, key)
			}
		}
		if res.Scanner == plugin.ImportScanner {
			imported[key] = append(imported[key], i)
		} else {
			native[key] = append(native[key], i)
		}
	}
	var pairs [][]int
	claims := map[int]int{}
	for _, key := range order {
		for _, i := range imported[key] {
			j, ok := sameRuleAt(results, i, native[key], key.product)
			if !ok {
				continue
			}
			pairs = append(pairs, []int{min(i, j), max(i, j)})
			claims[i]++
			claims[j]++
		}
	}
	var groups [][]int
	for _, p := range pairs {
		if claims[p[0]] == 1 && claims[p[1]] == 1 {
			groups = append(groups, p)
		}
	}
	sort.SliceStable(groups, func(a, b int) bool { return groups[a][0] < groups[b][0] })
	return groups
}

// applyInSourceSuppressions sets aside a counting imported code finding where a native scanner's
// finding of the same rule at the same line was suppressed in the code it read, and returns how many
// it set aside.
//
// A repository's own GitHub code-scanning alerts are often what Draugr uploaded of its own runs, so
// an alert names Draugr as its tool and does not pair with the native finding (codeGroups keys on
// the tool). Where the native scanner read a `#nosec` or `nosemgrep` at that line in this commit's
// code, the alert is the same flaw, and counting it would bring back every suppression the code
// carries. That is evidence from the code being scanned, so the alert takes the native finding's
// suppression, origin and justification as they are.
//
// It runs one way only. An imported finding never sets a native one aside, and two findings that
// both count are left to correlation, which this does not change. The tool the import names is the
// one Draugr's upload tagged its rule with (sarif.Result.ImportedTool), else its own; the rule is
// matched as codeGroups matches it (sameRuleAt).
func applyInSourceSuppressions(controls map[string]plugin.ControlResult) int {
	n := 0
	for name, cr := range controls {
		results := cr.Report.Results
		silenced := map[codeKey][]int{}
		for i, res := range results {
			if res.Scanner == plugin.ImportScanner || !res.SilencedInSource() {
				continue
			}
			if key, ok := codeKeyOf(res, cr.Report.Rules); ok {
				silenced[key] = append(silenced[key], i)
			}
		}
		if len(silenced) == 0 {
			continue
		}
		for i := range results {
			res := &results[i]
			if res.Scanner != plugin.ImportScanner || res.Suppressed() {
				continue
			}
			key, ok := codeKeyOf(*res, cr.Report.Rules)
			if !ok {
				continue
			}
			if res.ImportedTool != "" {
				key.product = toolProduct(res.ImportedTool)
			}
			j, ok := sameRuleAt(results, i, silenced[key], key.product)
			if !ok {
				continue
			}
			taken := *results[j].Suppression
			res.Suppression = &taken
			// The import's detail ends saying the finding counts, where something else dismissed or
			// suppressed it; that end is no longer true, and what it said before it still is.
			res.Detail, _, _ = strings.Cut(res.Detail, " · counted")
			n++
		}
		controls[name] = cr
	}
	return n
}

// codeKeyOf is the line a code finding is keyed on, and false for a finding that is not about a line
// of code or names no rule: one about a package, which includes every finding correlationKeyOf keys,
// one of a benchmark check, or one with no file, line or tool.
func codeKeyOf(res sarif.Result, rules map[string]sarif.Rule) (codeKey, bool) {
	if res.Package != nil || res.RuleID == "" || res.Location.URI == "" || res.Location.StartLine <= 0 {
		return codeKey{}, false
	}
	if _, check := benchmarkCheckOf(rules[res.RuleID]); check {
		return codeKey{}, false
	}
	product := toolProduct(res.Tool)
	if product == "" {
		return codeKey{}, false
	}
	return codeKey{
		component: res.Component, repository: placedRepository(res), image: res.Image,
		location: res.Location.URI, line: res.Location.StartLine, product: product,
	}, true
}

// toolProduct is a tool's name without its edition, lowercased: `Semgrep OSS` is semgrep, and the
// `Trivy` a file names and the `trivy` Draugr's scanner names are both trivy.
func toolProduct(tool string) string {
	fields := strings.Fields(tool)
	if len(fields) == 0 {
		return ""
	}
	return strings.ToLower(fields[0])
}

// sameRuleAt is the one native finding among candidates that reports the imported finding's rule,
// and false where none does or more than one could. The same id first; then, for Semgrep, a native
// id the imported one ends in after a dot, where the two also say the same thing (see codeGroups).
func sameRuleAt(results []sarif.Result, imported int, candidates []int, product string) (int, bool) {
	id := results[imported].RuleID
	message := strings.TrimSpace(results[imported].Message)
	var same, suffixed []int
	for _, j := range candidates {
		switch other := results[j].RuleID; {
		case other == id:
			same = append(same, j)
		case product == "semgrep" && strings.HasSuffix(id, "."+other) && strings.TrimSpace(results[j].Message) == message:
			suffixed = append(suffixed, j)
		}
	}
	switch {
	case len(same) == 1:
		return same[0], true
	case len(same) == 0 && len(suffixed) == 1:
		return suffixed[0], true
	}
	return 0, false
}

// checkKey identifies one check of one benchmark revision, read from one target.
type checkKey struct {
	component, repository, image, location string
	// check is the taxon's key, which carries the benchmark revision: a check number means a
	// different thing between revisions, so 5.1.1 of two revisions is two checks.
	check string
}

// checkGroups sorts a control's findings into the benchmark checks that more than one scanner
// reported, each check's findings ascending and the checks in the order of their first finding.
//
// Two scanners can audit one benchmark: kube-bench and Draugr's own policies scanner both read
// section 5 of the CIS Kubernetes Benchmark. Their rule ids differ on purpose, since an id belongs to
// the tool that emitted it, so the rule's taxon is what says the two findings are one check. Without
// it every check both scanners report is counted twice.
//
// A check is joined only where each scanner reported it once. A scanner that maps several of its
// own checks to one benchmark number, or reports one check per resource, has said those are
// several findings, and which of them another scanner's copy belongs with cannot be known. Those
// stay counted apart, which is what they were before.
//
// Only a benchmark's checks join, never a class of flaw: two findings of one CWE are two flaws.
func checkGroups(results []sarif.Result, rules map[string]sarif.Rule) [][]int {
	var order []checkKey
	members := map[checkKey][]int{}
	for i, res := range results {
		if _, keyed := correlationKeyOf(res); keyed {
			continue
		}
		check, ok := benchmarkCheckOf(rules[res.RuleID])
		if !ok {
			continue
		}
		key := checkKey{
			component: res.Component, repository: res.Repository, image: res.Image,
			location: res.Location.URI, check: check,
		}
		if _, seen := members[key]; !seen {
			order = append(order, key)
		}
		members[key] = append(members[key], i)
	}
	var groups [][]int
	for _, key := range order {
		idxs := members[key]
		tools := map[string]bool{}
		once := true
		for _, i := range idxs {
			if tools[results[i].Tool] {
				once = false
				break
			}
			tools[results[i].Tool] = true
		}
		if once && len(tools) > 1 {
			groups = append(groups, idxs)
		}
	}
	return groups
}

// sameCheckKey identifies one tool's findings of one rule in one file.
type sameCheckKey struct {
	component, repository, image, location string
	// product is the tool, as toolProduct names it, and rule its rule id as sameCheckRuleID compares it.
	product, rule string
}

// sameCheckGroups pairs a finding whose rule says it checks the same setting as another tool's rule
// (sarif.SameCheckAs) with that tool's finding of that rule on the same resource, the pairs ascending
// and in the order of their first finding.
//
// Two IaC scanners checking one setting write rule ids that share nothing, KICS a UUID and Trivy
// KSV-0017, so the rule's statement is what says the two are one check. The resource is the region:
// Trivy reports a Kubernetes container's checks at the lines of the whole container, and KICS
// reports the same setting at one line inside it, so a finding is the other tool's copy where its
// line falls inside that finding's region, in the same file of the same repository and component.
// A finding with no end line is a region of one line. A check of a file as a whole arrives with
// the whole file as its region, as trivy-config gives Trivy's no-HEALTHCHECK check of a Dockerfile.
//
// The line places a finding, and the names confirm it: where both findings name the resource they
// are about (sarif.Result.Resource), and the names or the containers differ, they are two
// resources and no pair, whatever the lines say. A scanner can report a finding at a line inside a
// neighboring resource while naming the right one. A finding that names nothing is placed by its
// line alone, as a Dockerfile's findings are.
//
// A pair is made only where each side has exactly one match. Two containers in one region, two
// statements on one rule, or a tool reporting a rule twice at one place cannot be paired copy to copy,
// and those findings stay counted apart, which is what they were before: a duplicate counted twice is
// visible, and a finding counted under another resource's is not.
//
// Left out: a finding about a package or a benchmark check, which the other groups key; an imported
// finding, which codeGroups pairs with its native copy; and a finding inside a downloaded module,
// which is placed at the block that calls the module rather than at the resource.
func sameCheckGroups(results []sarif.Result, rules map[string]sarif.Rule) [][]int {
	copies := make([]checkCopy, len(results))
	for i, res := range results {
		copies[i] = checkCopy{res: res, rules: rules}
	}
	return sameCheckGroupsOf(copies)
}

// checkCopy is one finding as sameCheckGroupsOf reads it: the finding, the rules of the report it
// is in, and the control that report belongs to.
type checkCopy struct {
	res     sarif.Result
	rules   map[string]sarif.Rule
	control string
}

// sameCheckGroupsOf groups each finding of a check with the findings that other tools' rules say
// are the same check on the same resource (see sameCheckGroups), the groups ascending and in the
// order of their first finding. copies may come from several controls.
//
// Within one control a group is a pair, made only where each side has exactly one match, as
// sameCheckGroups says. A finding another control's tool also claims gains that copy too, and every
// claimer from another control besides: Semgrep's missing-user rules fire on an ENTRYPOINT and on a
// CMD that no USER precedes, so a Dockerfile with both and no USER is one missing line that Semgrep
// reports twice and Trivy once. Two claimers from the finding's own control still pair with neither,
// which keeps KICS's two DS-0002 queries apart where both report in one file.
func sameCheckGroupsOf(copies []checkCopy) [][]int {
	eligible := func(c checkCopy) bool {
		res := c.res
		if res.Scanner == plugin.ImportScanner || res.Module != nil || res.Location.URI == "" {
			return false
		}
		if _, keyed := correlationKeyOf(res); keyed {
			return false
		}
		_, check := benchmarkCheckOf(c.rules[res.RuleID])
		return !check && toolProduct(res.Tool) != ""
	}
	targets := map[sameCheckKey][]int{}
	for i, c := range copies {
		if !eligible(c) {
			continue
		}
		res := c.res
		key := sameCheckKey{
			component: res.Component, repository: res.Repository, image: res.Image,
			location: res.Location.URI, product: toolProduct(res.Tool), rule: sameCheckRuleID(res.RuleID),
		}
		targets[key] = append(targets[key], i)
	}
	if len(targets) == 0 {
		return nil
	}
	type pair struct{ claimer, target int }
	seen := map[[2]int]bool{}
	var pairs []pair
	claims := map[int]int{}
	for i, c := range copies {
		res := c.res
		if !eligible(c) || res.Location.StartLine <= 0 {
			continue
		}
		for _, taxon := range c.rules[res.RuleID].Taxa {
			tool, id, ok := taxon.SameCheck()
			if !ok || toolProduct(tool) == toolProduct(res.Tool) {
				continue
			}
			key := sameCheckKey{
				component: res.Component, repository: res.Repository, image: res.Image,
				location: res.Location.URI, product: toolProduct(tool), rule: sameCheckRuleID(id),
			}
			var within []int
			for _, j := range targets[key] {
				if regionCovers(copies[j].res.Location, res.Location.StartLine) &&
					!namesTwoResources(copies[j].res.Resource, res.Resource) {
					within = append(within, j)
				}
			}
			if len(within) != 1 {
				// Counted as a claim all the same, so a finding that could be either of two copies pairs
				// with neither.
				claims[i] += len(within)
				continue
			}
			both := [2]int{min(i, within[0]), max(i, within[0])}
			if seen[both] {
				continue
			}
			seen[both] = true
			pairs = append(pairs, pair{claimer: i, target: within[0]})
			claims[i]++
			claims[within[0]]++
		}
	}
	claimers := map[int][]int{}
	var order []int
	for _, p := range pairs {
		if _, ok := claimers[p.target]; !ok {
			order = append(order, p.target)
		}
		claimers[p.target] = append(claimers[p.target], p.claimer)
	}
	var groups [][]int
	for _, t := range order {
		own, alone := 0, claims[t] == len(claimers[t])
		for _, i := range claimers[t] {
			alone = alone && claims[i] == 1
			if copies[i].control == copies[t].control {
				own++
			}
		}
		if !alone || own > 1 {
			continue
		}
		group := append([]int{t}, claimers[t]...)
		sort.Ints(group)
		groups = append(groups, group)
	}
	sort.SliceStable(groups, func(a, b int) bool { return groups[a][0] < groups[b][0] })
	return groups
}

// regionCovers reports whether line falls inside the region loc reports: from its start line to its
// end line, or the start line alone where it has no end.
func regionCovers(loc sarif.Location, line int) bool {
	if loc.StartLine <= 0 {
		return false
	}
	return line >= loc.StartLine && line <= max(loc.EndLine, loc.StartLine)
}

// namesTwoResources reports whether two findings name different resources: both name the resource
// and the names differ, or both name the container and those differ. A finding that names neither,
// or names it in a form its scanner's parser does not read, contradicts nothing, so the line alone
// decides as it does for every finding without names.
func namesTwoResources(a, b sarif.Resource) bool {
	differ := func(x, y string) bool { return x != "" && y != "" && x != y }
	return differ(a.Name, b.Name) || differ(a.Container, b.Container)
}

// sameCheckRuleID is a rule id as a statement of the same check compares it: upper case, without
// an AVD- prefix, dashes, or the zeros a trailing number is padded with. Trivy has written one check
// as KSV017, AVD-KSV-0017 and KSV-0017 across its releases, and a statement written against one
// spelling holds for the others.
func sameCheckRuleID(id string) string {
	id = strings.ReplaceAll(strings.TrimPrefix(strings.ToUpper(strings.TrimSpace(id)), "AVD-"), "-", "")
	end := len(id)
	for end > 0 && id[end-1] >= '0' && id[end-1] <= '9' {
		end--
	}
	if end == len(id) {
		return id
	}
	digits := strings.TrimLeft(id[end:], "0")
	if digits == "" {
		digits = "0"
	}
	return id[:end] + digits
}

// countedCheckOf chooses which scanner's copy of one benchmark check is counted.
//
// A copy that decided the check comes before one that referred it to a person, so a check one
// scanner settled is ranked by that verdict and not by another scanner's prompt to review it.
//
// Then a copy that says what failed comes before one that restates the check. kube-bench's copy of a
// section 5 check is the check's title at one level for every check, while Draugr's names the objects
// at fault and ranks the check by whose they are, lower where they are all the distribution's. Taking
// the stronger of the two would raise a check on the strength of a level that rates nothing, and list
// it without the objects a reader has to change.
//
// Between copies that are alike in both, the stronger counts, as it does for a vulnerability.
func countedCheckOf(results []sarif.Result, rules map[string]sarif.Rule, idxs []int) int {
	best := idxs[0]
	for _, i := range idxs[1:] {
		if a, b := results[i].SetAsideBySetting(), results[best].SetAsideBySetting(); a != b {
			if !a {
				best = i
			}
			continue
		}
		if a, b := results[i].Undecided, results[best].Undecided; a != b {
			if !a {
				best = i
			}
			continue
		}
		if a, b := restatesCheck(results[i], rules), restatesCheck(results[best], rules); a != b {
			if !a {
				best = i
			}
			continue
		}
		if strongerFinding(results[i], results[best]) {
			best = i
		}
	}
	return best
}

// restatesCheck reports whether a finding says no more than its rule's description of the check.
func restatesCheck(res sarif.Result, rules map[string]sarif.Rule) bool {
	return strings.TrimSpace(res.Message) == strings.TrimSpace(rules[res.RuleID].ShortDescription)
}

// benchmarkCheckOf is the one benchmark check a rule implements, keyed with its revision, and false
// for a rule that implements none or more than one.
//
// A CIS benchmark numbers checks, and its taxonomy is named for it ("CIS-Kubernetes", "CIS Amazon
// Web Services Foundations Benchmark"). A check without its revision is left out, because its number
// alone could name another check in another revision.
func benchmarkCheckOf(rule sarif.Rule) (string, bool) {
	var found string
	for _, t := range rule.Taxa {
		if !strings.HasPrefix(t.Taxonomy, "CIS") || t.ID == "" || t.Version == "" {
			continue
		}
		if found != "" && found != t.Key() {
			return "", false
		}
		found = t.Key()
	}
	return found, found != ""
}

// correlationKey identifies one flaw in one dependency in one repository or image.
type correlationKey struct {
	// component and repository are the subject rather than the observation. The same package at the
	// same version in two components is two flaws: two teams, two places to fix, and two
	// classifications, so one can be P1 and the other P4. Collapsing them would take a finding off
	// the component that has it and count it under a component that cannot fix it.
	//
	// Both are needed. A monorepo declares several components over one repository URL scoped by
	// `paths:`, so the repository is identical across them and only the component tells them apart.
	component  string
	repository string
	// image is the container a finding was read from. A component can declare several images, and
	// an image finding carries no repository, so the same package in two of them would otherwise
	// key alike and one image's finding would be counted under the other's.
	image string
	pkg   string
	vuln  string
}

// correlationKeyOf is the key a finding correlates on, and false for a finding that cannot.
//
// Each part is load-bearing. The vulnerability rather than the rule id, because two scanners spell
// the same advisory differently. The package as its purl, because a name alone is ambiguous across
// ecosystems and the purl is what both tools agree on. And the repository or the image, because a
// component can hold several of each and the same dependency in two of them is two things to fix.
//
// A package with no purl is keyed on what it does carry, its ecosystem, name and version
// (packageNameKey): Grype reports a library it identified inside a binary that way, and a Cargo
// workspace member, and the same flaw in the same version in two DLLs is one thing to fix, as it is
// in two lockfiles. correlationGroups joins such a copy to the one purl-keyed copy of the same
// package.
//
// A finding with no package, no vulnerability identity, or a package short of those facts does not
// correlate. That is most of them, a leaked credential, a misconfigured resource, and inventing a
// key for those would collapse findings that are not the same flaw.
func correlationKeyOf(res sarif.Result) (correlationKey, bool) {
	vuln := res.VulnerabilityID()
	if vuln == "" || res.Package == nil {
		return correlationKey{}, false
	}
	pkg := correlationPURL(res.Package.PURL)
	if pkg == "" {
		var ok bool
		if pkg, ok = packageNameKey(res.Package); !ok {
			return correlationKey{}, false
		}
	}
	return correlationKey{
		component: res.Component, repository: res.Repository, image: res.Image,
		pkg: pkg, vuln: vuln,
	}, true
}

// spellPythonVersions is results with each Python package's version in its one PEP 440 spelling, so
// `jinja2==2.10` from a tool that copies requirements.txt and `2.10.0` from one that resolves it are
// the same dependency to everything that compares them. The results passed in keep what their
// scanners wrote.
//
// A version some copy read from a range is left as every copy wrote it. A range's minimum is not what
// installs, and the same number elsewhere pins it: joinRangeMinimums alone decides which pinned copy
// such a copy belongs with.
func spellPythonVersions(results []sarif.Result) []sarif.Result {
	type subject struct{ component, repository, image, pkg, version string }
	subjectOf := func(res sarif.Result) (subject, bool) {
		if res.Package == nil || packageKind(res.Package) != "pypi" {
			return subject{}, false
		}
		id, ok := packageIdentity(res.Package)
		return subject{res.Component, placedRepository(res), res.Image, id, versionorder.PyPIVersion(res.Package.Version)}, ok
	}
	ranged := map[subject]bool{}
	for _, res := range results {
		if s, ok := subjectOf(res); ok && readFromRange(res) {
			ranged[s] = true
		}
	}
	spelled := slices.Clone(results)
	for i, res := range results {
		s, ok := subjectOf(res)
		if !ok || ranged[s] {
			continue
		}
		pkg := *res.Package
		pkg.Version, pkg.PURL = s.version, versionorder.PyPIPURL(pkg.PURL)
		spelled[i].Package = &pkg
	}
	return spelled
}

// packageNameKey keys a package on its package URL type, name and version, and false for a package
// short of any of them.
//
// The type comes from the package URL where there is one, and otherwise from the ecosystem the
// scanner reported, in the URL's terms: Trivy calls a Cargo package's ecosystem cargo and Grype
// calls it rust-crate, and both mean pkg:cargo. An ecosystem with no known URL type is kept as the
// scanner wrote it, so its copies meet only those reported the same way. A Go module's path and a
// Python package's name are folded as their package URLs fold them, since one scanner may write the
// name as published and another as the URL spells it. A Go module's version is compared with its
// leading "v", which some scanners leave off, as correlationPURL compares it.
func packageNameKey(p *sarif.Package) (string, bool) {
	id, ok := packageIdentity(p)
	if !ok || p.Version == "" {
		return "", false
	}
	version := p.Version
	if packageKind(p) == "golang" {
		version = versionorder.GoModuleVersion(version)
	}
	return id + "\x00" + version, true
}

// packageKind is a package's URL type: its package URL's where it has one, else the type of the
// ecosystem its scanner reported, else that ecosystem as written.
func packageKind(p *sarif.Package) string {
	kind := purlType(p.PURL)
	if kind == "" {
		if kind = versionorder.PURLType(p.Ecosystem); kind == "" {
			kind = p.Ecosystem
		}
	}
	return kind
}

// packageIdentity is a package's URL type and name as packageNameKey keys them, without the
// version, and false for a package short of either.
func packageIdentity(p *sarif.Package) (string, bool) {
	kind := packageKind(p)
	if kind == "" || p.Name == "" {
		return "", false
	}
	name := p.Name
	switch kind {
	case "golang":
		name = strings.ToLower(name)
	case "pypi":
		name = strings.ReplaceAll(strings.ToLower(name), "_", "-")
	}
	return "\x00" + kind + "\x00" + name, true
}

// purlType is a package URL's type, lowercased, and empty for anything that is not a package URL.
func purlType(purl string) string {
	rest, ok := strings.CutPrefix(purl, "pkg:")
	if !ok {
		return ""
	}
	t, _, ok := strings.Cut(rest, "/")
	if !ok {
		return ""
	}
	return strings.ToLower(t)
}

// correlationGroups sorts a control's findings into the flaws correlation counts once each: the
// indexes of each flaw's findings, ascending, with the flaws in the order of their first finding. A
// finding correlationKeyOf has no key for is in none of them.
//
// Findings sharing a key are one flaw. Two keys that differ only in the vulnerability are one flaw
// too where a finding under one of them names the other among its own aliases: retire.js reports an
// advisory under its CVE and names its GitHub advisory id beside it, where Trivy reports the same
// advisory under the GitHub id alone. The alias has to come from the finding itself, which is a
// scanner saying both identifiers name the flaw it found, and never from a database linking two
// advisories after the fact, which can link two flaws with different affected ranges.
//
// Two flaws are not joined where one scanner reported each of them. That scanner has said the two
// identifiers are two findings, and joining them on another scanner's alias would count one of its
// findings under the other, taking a flaw out of the count.
//
// A copy keyed without a package URL joins the copies keyed on one where both name the same package
// (packageNameKey): Grype gives a Cargo workspace member no package URL and Trivy gives it
// pkg:cargo/<name>@<version>, and both report one flaw. It joins only where exactly one URL-keyed
// flaw has that name. Two would mean the scanners wrote two URLs for what reads as one package, and
// picking one of them would be a guess.
//
// An imported finding names no repository and is keyed in the one the import established for it
// (placedRepository), so Trivy's file imported into sca meets trivy-fs's copy of the same advisory in
// the same package. Who reported a copy is its Reporter rather than its tool's name, so that import
// and Draugr's own Trivy run are two scanners, as they are two runs, while two copies from one file
// are still one scanner's.
//
// A copy whose version is a range's minimum joins the copy a file pinning the package in the same
// directory reports, whichever scanner reported each (joinRangeMinimums): both are one scanner's
// account of the same requirement, read once from the manifest and once from its lockfile.
//
// An alert that names no installed version, only the versions its advisory affects, such as a
// Dependabot alert, joins the one native copy of the same advisory in the same package and manifest
// whose installed version is inside that range (alertCopies). Without a version it has no key of its
// own, so an alert that matches nothing is in no group, as before.
func correlationGroups(results []sarif.Result) [][]int {
	results = spellPythonVersions(results)
	parent := make([]int, len(results))
	keys := make([]correlationKey, len(results))
	keyed := make([]bool, len(results))
	first := map[correlationKey]int{}
	root := func(i int) int {
		for parent[i] != i {
			parent[i] = parent[parent[i]]
			i = parent[i]
		}
		return i
	}
	for i := range results {
		parent[i] = i
		keys[i], keyed[i] = correlationKeyOf(results[i])
		if !keyed[i] {
			continue
		}
		keys[i].repository = placedRepository(results[i])
		if j, seen := first[keys[i]]; seen {
			parent[i] = root(j)
		} else {
			first[keys[i]] = i
		}
	}

	tools := map[int]map[string]bool{}
	for i := range results {
		if !keyed[i] {
			continue
		}
		r := root(i)
		if tools[r] == nil {
			tools[r] = map[string]bool{}
		}
		tools[r][results[i].Reporter()] = true
	}
	join := func(i, j int) {
		a, b := root(i), root(j)
		if a == b || sharesTool(tools[a], tools[b]) {
			return
		}
		parent[b] = a
		for tool := range tools[b] {
			tools[a][tool] = true
		}
		delete(tools, b)
	}

	// The URL-keyed flaw each package name names, or -1 where more than one does.
	named := map[correlationKey]int{}
	for i := range results {
		if !keyed[i] || results[i].Package.PURL == "" {
			continue
		}
		k := keys[i]
		var ok bool
		if k.pkg, ok = packageNameKey(results[i].Package); !ok {
			continue
		}
		if j, seen := named[k]; seen && (j < 0 || root(j) != root(i)) {
			named[k] = -1
		} else if !seen {
			named[k] = i
		}
	}
	for i := range results {
		if !keyed[i] || results[i].Package.PURL != "" {
			continue
		}
		if j, seen := named[keys[i]]; seen && j >= 0 {
			join(j, i)
		}
	}

	for i := range results {
		if !keyed[i] {
			continue
		}
		for _, id := range correlationAliases(results[i]) {
			other := keys[i]
			other.vuln = id
			if j, seen := first[other]; seen {
				join(i, j)
			}
			// The other scanner's copy may key its package another way: a copy with a package URL is
			// keyed on the URL, and a copy without one on its name and version, so the id is looked
			// up under both, as the join through named above matches two copies under one id.
			// govulncheck's file gives a Go module's package URL, and Trivy's SARIF gives none.
			if results[i].Package.PURL == "" {
				if j, seen := named[other]; seen && j >= 0 {
					join(j, i)
				}
			} else if pkg, ok := packageNameKey(results[i].Package); ok {
				other.pkg = pkg
				if j, seen := first[other]; seen {
					join(i, j)
				}
			}
		}
	}

	joinRangeMinimums(results, keys, keyed, parent, root)

	for _, p := range alertCopies(results, keys, keyed, root) {
		native, alert := p[0], p[1]
		keyed[alert] = true
		tools[alert] = map[string]bool{results[alert].Reporter(): true}
		join(native, alert)
	}

	var groups [][]int
	at := map[int]int{}
	for i := range results {
		if !keyed[i] {
			continue
		}
		r := root(i)
		g, ok := at[r]
		if !ok {
			g = len(groups)
			at[r] = g
			groups = append(groups, nil)
		}
		groups[g] = append(groups[g], i)
	}
	return groups
}

// correlationAliases are the identifiers a finding joins another scanner's copy of the same flaw on:
// the aliases its own scanner reported, and, where it names no CVE, the one CVE an advisory
// database's record lists among that record's aliases (sarif.CVELookup).
//
// The record's CVE only where it lists exactly one. A record listing two would join both of another
// scanner's copies, one per CVE, into one, and count two findings as one. The lookup itself answers
// only from one record that names the finding, and reads a record's aliases, the ids of the same
// vulnerability in other databases, never ids it lists as related. The join still needs the same
// correlationKey apart from the id, the component, repository or image, and package and version, and
// two scanners (sharesTool), as every join does.
func correlationAliases(res sarif.Result) []string {
	ids := res.AliasVulnerabilityIDs()
	if l := res.CVELookup; l != nil && len(l.CVEs) == 1 {
		ids = append(slices.Clone(ids), l.CVEs[0])
	}
	return ids
}

// besideKey identifies one advisory in one package, whatever its version, in one directory of one
// repository or image.
type besideKey struct {
	component, repository, image, vuln, pkg, dir string
}

// joinRangeMinimums joins a copy whose version was read from a range's minimum (sarif.Package.Range)
// to the copy of the same advisory in the same package that a file pinning it in the same directory
// reports: `pillow>=10.4` in requirements.txt, read as 10.4, beside `pillow` at 10.4.0 in uv.lock.
// The two key apart only because a range's minimum and a pin spell the version differently, and the
// pinned file is the one that says what installs.
//
// After every other join, so a pinned flaw already holds each scanner's copy of it and one flaw
// reported by two scanners in the same directory is not taken for two pins. A range copy joins only
// where exactly one pinned flaw beside it matches. Two would be two files pinning the package
// differently, uv.lock at 10.4.0 and poetry.lock at 11.0.0, and joining the range copy to both would
// count the two pins as one flaw; picking one of them would be a guess. The range copy is then
// counted on its own, as it is where nothing beside it pins the package.
//
// Same-directory only. A lockfile elsewhere in the repository installs for another project, and says
// nothing about what this manifest's range resolves to.
func joinRangeMinimums(results []sarif.Result, keys []correlationKey, keyed []bool, parent []int, root func(int) int) {
	besideOf := func(i int) (besideKey, bool) {
		if !keyed[i] || results[i].Location.URI == "" {
			return besideKey{}, false
		}
		id, ok := packageIdentity(results[i].Package)
		if !ok {
			return besideKey{}, false
		}
		k := keys[i]
		return besideKey{
			component: k.component, repository: k.repository, image: k.image,
			vuln: k.vuln, pkg: id, dir: path.Dir(results[i].Location.URI),
		}, true
	}
	// The pinned copy each directory's package and advisory names, or -1 where more than one flaw
	// does.
	pinned := map[besideKey]int{}
	for i := range results {
		if readFromRange(results[i]) {
			continue
		}
		k, ok := besideOf(i)
		if !ok {
			continue
		}
		if j, seen := pinned[k]; seen && (j < 0 || root(j) != root(i)) {
			pinned[k] = -1
		} else if !seen {
			pinned[k] = i
		}
	}
	for i := range results {
		if !readFromRange(results[i]) {
			continue
		}
		k, ok := besideOf(i)
		if !ok {
			continue
		}
		if j, seen := pinned[k]; seen && j >= 0 {
			if a, b := root(i), root(j); a != b {
				parent[a] = b
			}
		}
	}
}

// alertPlace is where an alert and a native copy of its advisory must both be to be one flaw: the
// same component, repository or image, manifest file, and package.
type alertPlace struct {
	component, repository, image, file, pkg string
}

// alertCopies pairs each alert (affectedOnly) with the native copy of the same flaw, as {native,
// alert}, in the alerts' order. A native copy is one correlationKeyOf keyed, which names the version
// installed, in the alert's place (alertPlace), naming the alert's advisory under any of the ids
// either reports (advisoryIDs), and with its installed version inside the alert's range
// (inAffected).
//
// Each condition holds the join to what the alert itself says. The manifest because the same
// package can be installed at two versions by two lockfiles, and the alert is about one of them. The
// range because an advisory's affected versions are what tie it to an installation: a copy outside
// them is another flaw, or a scanner's mistake, and counting the two once would hide one of them.
// A copy whose version is a range's minimum is left out, as its version is not what installs.
//
// An alert joins only where its matches are one flaw. Two would be two installed versions of the
// package in one file, both inside the range, and joining the alert to both would count two flaws as
// one; picking one would be a guess. Where nothing matches, or a version or a range does not parse,
// the alert stays a finding of its own.
func alertCopies(results []sarif.Result, keys []correlationKey, keyed []bool, root func(int) int) [][2]int {
	natives := map[alertPlace][]int{}
	for j := range results {
		if !keyed[j] || readFromRange(results[j]) || results[j].Location.URI == "" {
			continue
		}
		id, ok := packageIdentity(results[j].Package)
		if !ok {
			continue
		}
		k := keys[j]
		p := alertPlace{k.component, k.repository, k.image, path.Clean(results[j].Location.URI), id}
		natives[p] = append(natives[p], j)
	}
	var pairs [][2]int
	for i := range results {
		a := results[i]
		if keyed[i] || !affectedOnly(a) || a.Location.URI == "" {
			continue
		}
		id, ok := packageIdentity(a.Package)
		if !ok {
			continue
		}
		ids := advisoryIDs(a)
		match, many := -1, false
		for _, j := range natives[alertPlace{a.Component, placedRepository(a), a.Image, path.Clean(a.Location.URI), id}] {
			if !slices.ContainsFunc(advisoryIDs(results[j]), func(v string) bool { return slices.Contains(ids, v) }) {
				continue
			}
			if in, ok := inAffected(results[j].Package, a.Package.Affected); !ok || !in {
				continue
			}
			if match >= 0 && root(match) != root(j) {
				many = true
				break
			}
			match = j
		}
		if match >= 0 && !many {
			pairs = append(pairs, [2]int{match, i})
		}
	}
	return pairs
}

// affectedOnly reports whether a finding names an advisory and a package by the versions the advisory
// affects rather than the version installed.
func affectedOnly(res sarif.Result) bool {
	return res.VulnerabilityID() != "" && res.Package != nil && res.Package.Version == "" && res.Package.Affected != ""
}

// advisoryIDs are every id a finding names its advisory by: its own and the ones it joins another
// scanner's copy on (correlationAliases).
func advisoryIDs(res sarif.Result) []string {
	return append([]string{res.VulnerabilityID()}, correlationAliases(res)...)
}

// inAffected reports whether the package's installed version is inside affected, a range written as
// GitHub's advisories write one: comma-separated bounds, each an operator (=, <, <=, >, >=) and a
// version, such as `>= 2.0-beta9, < 2.15.0`. ok is false where the range or a version does not parse,
// or the package's ecosystem has no order, and then whether it is inside is unknown.
func inAffected(p *sarif.Package, affected string) (in, ok bool) {
	eco := versionorder.Ecosystem(p.PURL, p.Ecosystem)
	golang := packageKind(p) == "golang"
	parse := func(s string) (versionorder.Version, bool) {
		if golang {
			s = versionorder.GoModuleVersion(s)
		}
		return versionorder.Parse(eco, s)
	}
	installed, ok := parse(p.Version)
	if !ok {
		return false, false
	}
	in, bounds := true, 0
	for bound := range strings.SplitSeq(affected, ",") {
		bound = strings.TrimSpace(bound)
		op := strings.TrimRight(bound[:len(bound)-len(strings.TrimLeft(bound, "<>="))], " ")
		v, ok := parse(strings.TrimSpace(bound[len(op):]))
		if !ok {
			return false, false
		}
		order, ok := installed.Compare(v)
		if !ok {
			return false, false
		}
		switch op {
		case "=":
			in = in && order == 0
		case "<":
			in = in && order < 0
		case "<=":
			in = in && order <= 0
		case ">":
			in = in && order > 0
		case ">=":
			in = in && order >= 0
		default:
			return false, false
		}
		bounds++
	}
	return in, bounds > 0
}

// readFromRange reports whether a finding's package version is a range's minimum rather than a pin.
func readFromRange(res sarif.Result) bool {
	return res.Package != nil && res.Package.Range != ""
}

// sharesTool reports whether any scanner reported findings in both sets. The sets hold each copy's
// Reporter, compared as written: the tool names one scanner writes do not vary in case between its
// own findings, and an import is told from a native run of the same tool by its Reporter, not by
// how either spells the tool.
func sharesTool(a, b map[string]bool) bool {
	for tool := range a {
		if b[tool] {
			return true
		}
	}
	return false
}

// correlationPURL is a package URL as two scanners' reports of one dependency agree on it.
//
// Trivy lowercases a Go module's path in the package URL and Grype keeps its case, so
// `github.com/Azure/go-ntlmssp` arrives as two URLs differing only by case. Within one component,
// repository and vulnerability, two Go package URLs differing only by case are one dependency
// reported twice, so the comparison ignores case. A Go module's version is compared with its leading
// "v" too, as go.mod writes it, so `golang.org/x/text@0.3.0` from a tool that leaves the "v" off is
// the same dependency as `golang.org/x/text@v0.3.0`. A pseudo-version and a +incompatible suffix are
// kept as written. Every other ecosystem is compared as written, a Python package's version in the
// spelling spellPythonVersions gives it. The finding keeps the URL its scanner wrote; only the key is
// folded.
//
// An operating system's package (deb, rpm, apk) is written differently by the two image scanners,
// and every difference is one of notation. Grype adds `upstream=` naming the source package where
// it differs from the binary's (`login` from `shadow`); an epoch is a qualifier in Trivy's URL and
// a version prefix in Grype's (`epoch=1` against `1:4.13`); and Alpine's `distro` is `3.24.2` in
// one and `alpine-3.24.2` in the other. The key drops `upstream`, reads the epoch either way, and
// compares `distro` without the namespace in front of it.
//
// A Dart package from pub.dev is `pkg:pub/jose@0.3.4` in Trivy's URL and
// `pkg:pub/jose@0.3.4?hosted_url=pub.dev` in Grype's. pub.dev is the registry a package comes from
// when nothing names another, so the key drops `hosted_url` where it names pub.dev and keeps it
// where it names any other host, whose package is a different one that shares the name.
func correlationPURL(purl string) string {
	switch {
	case strings.HasPrefix(purl, "pkg:pub/"):
		return pubPURL(purl)
	case strings.HasPrefix(purl, "pkg:golang/"):
		return strings.ToLower(versionorder.GoPURL(purl))
	case strings.HasPrefix(purl, "pkg:deb/"), strings.HasPrefix(purl, "pkg:rpm/"), strings.HasPrefix(purl, "pkg:apk/"):
		return osPackagePURL(purl)
	}
	return purl
}

// pubDefaultHosts are the ways a package URL names pub.dev as a Dart package's registry.
var pubDefaultHosts = []string{"pub.dev", "https://pub.dev", "https://pub.dev/", "pub.dartlang.org", "https://pub.dartlang.org"}

// pubPURL is a Dart package URL keyed without a `hosted_url` qualifier naming pub.dev, and as
// written otherwise.
func pubPURL(purl string) string {
	base, query, ok := strings.Cut(purl, "?")
	if !ok {
		return purl
	}
	qs, err := url.ParseQuery(query)
	if err != nil || !slices.Contains(pubDefaultHosts, strings.ToLower(qs.Get("hosted_url"))) {
		return purl
	}
	qs.Del("hosted_url")
	if len(qs) == 0 {
		return base
	}
	return base + "?" + qs.Encode()
}

// osPackagePURL is an operating system package's URL in the one notation correlationPURL compares,
// or the URL as written where it does not parse as one.
func osPackagePURL(purl string) string {
	base, query, _ := strings.Cut(purl, "?")
	at := strings.LastIndex(base, "@")
	if at < 0 {
		return purl
	}
	path, rawVersion := base[:at], base[at+1:]
	version, err := url.PathUnescape(rawVersion)
	if err != nil {
		return purl
	}
	qs, err := url.ParseQuery(query)
	if err != nil {
		return purl
	}
	qs.Del("upstream")
	if epoch, rest, ok := strings.Cut(version, ":"); ok && qs.Get("epoch") == "" {
		qs.Set("epoch", epoch)
		version = rest
	}
	if qs.Get("epoch") == "0" {
		qs.Del("epoch")
	}
	// pkg:<type>/<namespace>/<name>: the namespace is the distribution, alpine or debian.
	if parts := strings.Split(strings.TrimPrefix(path, "pkg:"), "/"); len(parts) >= 3 {
		if d := qs.Get("distro"); d != "" {
			qs.Set("distro", strings.TrimPrefix(d, parts[1]+"-"))
		}
	}
	return path + "@" + version + "?" + qs.Encode()
}

// strongestOf picks the finding a group is counted under: the one claiming most exposure.
//
// The band first, because the bands, the fix list and the gate read the counted finding's, and a
// band already holds every enrichment's judgment of its copy, exploitation raising it and an
// unreachable verdict lowering it. One group can span Go modules, one calling the vulnerable
// function and another only requiring it, and counting the second module's lowered copy would rank
// the flaw below the module that reaches it. Every enrichment that moves a band runs before
// correlation, so the band compared here is the one the report shows.
//
// Severity next, because that is the number a reader acts on, and reporting the lower of two
// disagreeing opinions would be the report arguing itself down. Without prioritization every band
// is empty and severity decides.
//
// Ties break toward the finding reported under the **canonical identifier**, the one whose rule id
// is the advisory and nothing else. Scanners decorate: Grype reports CVE-2018-1000656-flask
// because one advisory can affect several packages in a scan. Both are legitimate, but the
// undecorated one is what a reader can look up, what an exclusion is most likely already written
// against, and what another tool will call it. Tool name is the last resort, so the same run twice
// produces the same report.
//
// Before all of that, a copy over one a setting set aside. A setting sets a copy aside for what it
// is in its own file and does not reach the others (see suppressionIn), so where one copy is a
// development dependency and another is not, the flaw is counted under the one that ships.
func strongestOf(results []sarif.Result, idxs []int) int {
	best := idxs[0]
	for _, i := range idxs[1:] {
		if a, b := results[i].SetAsideBySetting(), results[best].SetAsideBySetting(); a != b {
			if !a {
				best = i
			}
			continue
		}
		// Then a copy in shipped code over one under docs, examples or tests, so a flaw both a go.mod
		// and a tests/go.mod hold is counted under the module that ships.
		if a, b := results[i].NonShipping == "", results[best].NonShipping == ""; a != b {
			if a {
				best = i
			}
			continue
		}
		// Then a copy in a file that pins the version over one read from a range's minimum, so a flaw
		// a requirements.txt range and the uv.lock beside it both report is counted at the lockfile,
		// which says what installs. Only between copies in the same band: a range copy ranked higher
		// keeps the count, so preferring the pin never ranks the flaw lower.
		if a, b := !readFromRange(results[i]), !readFromRange(results[best]); a != b && samePriority(results[i], results[best]) {
			if a {
				best = i
			}
			continue
		}
		// Then a copy naming the version installed over an alert naming only the versions affected, so
		// the counted row says what to upgrade from. Only between copies in the same band, as above.
		if a, b := !affectedOnly(results[i]), !affectedOnly(results[best]); a != b && samePriority(results[i], results[best]) {
			if a {
				best = i
			}
			continue
		}
		if strongerFinding(results[i], results[best]) {
			best = i
		}
	}
	return best
}

// samePriority reports whether two findings are in the same band.
func samePriority(a, b sarif.Result) bool {
	return prioritization.Priority(a.Priority).Rank() == prioritization.Priority(b.Priority).Rank()
}

// strongerFinding reports whether a should be counted in preference to b.
func strongerFinding(a, b sarif.Result) bool {
	if pa, pb := prioritization.Priority(a.Priority).Rank(), prioritization.Priority(b.Priority).Rank(); pa != pb {
		return pa > pb
	}
	if ra, rb := a.Severity("").Rank(), b.Severity("").Rank(); ra != rb {
		return ra > rb
	}
	if a.Score != b.Score {
		return a.Score > b.Score
	}
	if a.Level.Rank() != b.Level.Rank() {
		return a.Level.Rank() > b.Level.Rank()
	}
	if ca, cb := a.RuleID == a.VulnerabilityID(), b.RuleID == b.VulnerabilityID(); ca != cb {
		return ca
	}
	return a.Tool < b.Tool
}

// suppressionIn returns the decision already made about this flaw, or nil when none was.
//
// A suppression aboutOneCopy names is not one, and neither is one limited to files (limitedToFiles).
func suppressionIn(results []sarif.Result, idxs []int) *sarif.Suppression {
	for _, i := range idxs {
		if results[i].Suppression != nil && !aboutOneCopy(results[i]) && !limitedToFiles(results, idxs, i) {
			return results[i].Suppression
		}
	}
	return nil
}

// aboutOneCopy reports whether a finding's suppression sets aside that copy alone, never the
// other copies of its flaw.
//
// A setting's does. It sets a copy aside for what that copy is, a development dependency in its own
// file, and the same package can be a runtime dependency in another file the group holds. Spread to
// that copy it would take a shipped flaw out of the count.
//
// So does a dismissal in the service an alert was imported from (Suppression.Service), such as a
// Dependabot or code-scanning alert a person dismissed in GitHub. It is recorded only in that
// service, about that alert, by whoever may dismiss alerts there, and the descriptor names it
// nowhere. Spread to the control's own scanners' copies it would set a flaw aside on a decision the
// repository holds no record of, and a dismissed alert that ranked higher would carry the flaw out of
// the count with it. The alert stays set aside on its own, saying who dismissed it; a reader who
// means the decision for every copy writes it in config.exclude.
func aboutOneCopy(res sarif.Result) bool {
	return res.SetAsideBySetting() || (res.Suppression != nil && res.Suppression.Service != "")
}

// commitOf returns the commit a target was read at, and whether that is known.
//
// Not known means not cached. A repository whose revision names a branch, or names nothing, is
// scanned and its result thrown away rather than stored under a name that will mean something else
// tomorrow. The scan is correct either way; only the saving is lost.
//
// Everything that is not a repository answers ("", true): an image is named by its digest or its
// tag, a host by its URL, and their identities already say exactly what was read.
func (e *Engine) commitOf(ctx context.Context, t plugin.Target) (string, bool) {
	if file, ok := t.(plugin.FileTarget); ok && file.Source != "" {
		// A service's alerts change with nothing in the descriptor or the tree changing: somebody
		// dismisses one, or the service analyzes a new commit. Nothing names what was read, so it is
		// read again on every run.
		return "", false
	}
	repo, ok := t.(plugin.RepositoryTarget)
	if !ok {
		return "", true
	}
	if repo.WorkingTree {
		// Unreachable while WithWorkingTree vetoes these, and the honest answer if that changes:
		// a working tree has no commit that describes it.
		return "", false
	}
	if repo.Pinned() {
		return repo.Revision, true
	}
	if e.resolveRevision == nil {
		return "", false
	}

	id := repo.Source() + "@" + repo.Revision
	e.revisionsMu.Lock()
	defer e.revisionsMu.Unlock()
	if commit, seen := e.revisions[id]; seen {
		return commit, commit != ""
	}
	commit, err := e.resolveRevision(ctx, repo.URL, repo.Revision)
	if err != nil {
		slog.DebugContext(ctx, "not caching a repository whose revision could not be resolved",
			"url", repo.Source(), "revision", repo.Revision, "err", err)
		commit = ""
	}
	if e.revisions == nil {
		e.revisions = map[string]string{}
	}
	// Stored either way, including the failure, so one unreachable remote is asked about once.
	e.revisions[id] = commit
	return commit, commit != ""
}

// DependencyHealthResolver answers what is known about the packages a run found.
//
// A function rather than a client, so pkg/engine holds no opinion about where the answer comes
// from and no HTTP. The caller supplies one that reaches a service, or one that reads a fixture.
type DependencyHealthResolver func(ctx context.Context, purls []string) error

// WithDependencyHealth supplies the resolver and the source it fills.
//
// Both, because the source is handed to the prioritizer before a scan and filled after one: the
// packages are not known until the scanners have run. The engine calls the resolver once, between
// aggregation and ranking, and rebands what it changed.
func WithDependencyHealth(resolve DependencyHealthResolver, src *dephealth.Source) Option {
	return func(e *Engine) { e.resolveHealth, e.health = resolve, src }
}

// applyDependencyHealth asks about every package this run found, then reranks the findings the
// answer moves. It returns what the run's evidence records about the lookup: the dataset as
// consulted, with why it did not answer in full where it did not, and nothing where nothing was
// asked; and whether the packages were sent, which the run records as a disclosure.
//
// Under --offline it asks nothing. The lookup is the one part of a scan that sends what the run
// found to a third party, and a run told to make no network calls is a run somebody expects to have
// kept its dependency list on the machine. The dataset is still recorded, as not asked and why, so
// the malicious and deprecated rows say they were not read rather than disappearing.
//
// Every package means every package a finding names and every package a dependency scan listed
// without one. A package flagged as malicious rarely carries an advisory, so a lookup that read the
// findings alone would ask about the packages already known to be vulnerable and never about the
// one that is malware. A flagged package with no finding is reported as one (addMaliciousPackages).
//
// A resolver that fails does not stop the run. This signal never gates, so a lookup that did not
// happen costs a reader a line of evidence rather than a verdict, which is the same trade the
// Nuclei template cache makes. That line is recorded, though: whatever it did answer still ranks,
// and the failure is kept beside it, so a report can tell "checked and nothing was raised" from
// "could not check".
func (e *Engine) applyDependencyHealth(ctx context.Context, controls map[string]plugin.ControlResult, model saga.Model) ([]sarif.Consulted, bool) {
	if e.resolveHealth == nil || e.health == nil {
		return nil, false
	}
	seen := map[string]bool{}
	var purls []string
	ask := func(purl string) {
		if purl == "" || seen[purl] {
			return
		}
		seen[purl] = true
		purls = append(purls, purl)
	}
	for _, cr := range controls {
		for _, res := range cr.Report.Results {
			if res.Package != nil {
				ask(res.Package.PURL)
			}
		}
		for _, p := range cr.Report.Inventory {
			ask(p.PURL)
		}
	}
	if len(purls) == 0 {
		return nil, false
	}
	if netpolicy.Offline() {
		return []sarif.Consulted{{Signal: dephealth.DatasetName, Asked: len(purls), Offline: true,
			Failed: "not asked, because " + netpolicy.Because()}}, false
	}
	sort.Strings(purls) // so two runs over one tree ask the same question in the same order
	consulted := e.health.Consulted
	if err := e.resolveHealth(ctx, purls); err != nil {
		consulted = func() []sarif.Consulted {
			c := e.health.Consulted()
			if len(c) == 0 {
				c = []sarif.Consulted{{Signal: dephealth.DatasetName}}
			}
			c[0].Failed = err.Error()
			c[0].Asked = len(purls)
			return c
		}
	}
	if e.health.Empty() {
		return consulted(), true
	}
	e.addMaliciousPackages(controls)
	for name, cr := range controls {
		for i := range cr.Report.Results {
			if cr.Report.Results[i].Package == nil || cr.Report.Results[i].Package.PURL == "" {
				continue
			}
			e.reband(&cr.Report.Results[i], name, model)
		}
		controls[name] = cr
	}
	return consulted(), true
}

// planImports plans a job for each file, or each service's alerts, a component imports, under the
// control the descriptor names.
//
// Planned here rather than by a controller, because an import is no controller's decision: the
// descriptor said which control the findings belong to, and the control's own planning would only
// repeat it. The control's results gather the import's report with its scanners', so the findings
// are ranked and gated with everything else the control found.
func (e *Engine) planImports(model saga.Model) ([]PlannedJob, []error) {
	var planned []PlannedJob
	var errs []error
	for i := range model.Components {
		comp := &model.Components[i]
		if !e.scope.IncludesComponent(comp.Name) {
			continue
		}
		for _, imp := range comp.Imports {
			if !e.scope.includesControl(imp.Control) {
				continue
			}
			if _, ok := e.reg.controllers[imp.Control]; !ok {
				errs = append(errs, fmt.Errorf("plan import %s for %s: %q is not a control this build provides",
					imp.Name(), comp.Name, imp.Control))
				continue
			}
			target := plugin.FileTarget{Path: imp.File, Component: comp.Name, Severity: imp.Severity,
				Commit: imp.Commit, Format: imp.Format, Control: imp.Control, CountSuppressed: !imp.Suppressions.Honored(),
				Source: imp.Source, TokenEnv: imp.TokenEnv, Repository: imp.Repository, Project: imp.Project, Converter: imp.Converter}
			if imp.File != "" {
				target.Digest = fileDigest(imp.File)
			}
			if unset := imp.CommitUnset(); unset != "" {
				target.Commit, target.CommitUnset = "", unset
			}
			for _, r := range comp.Repositories {
				// With its paths and ignore, which decide which of the file's findings are this
				// component's, as they decide which files its own scanners read.
				repo := plugin.RepositoryTarget{URL: r.URL, Revision: r.Revision, WorkingTree: e.workingTree,
					Paths: r.Paths, Ignore: r.Ignore}
				// Resolved as a scanned repository's is, so the repository an imported finding is
				// placed in is named as its native copy's is (sarif.Result.ImportedRepository).
				if e.resolveRemote != nil && r.URL != "" {
					repo.Remote = e.resolveRemote(r.URL)
				}
				target.Repositories = append(target.Repositories, repo)
			}
			planned = appendJobs(planned, imp.Control, comp, model.Config,
				[]plugin.ScanJob{{Scanner: plugin.ImportScanner, Target: target}})
		}
	}
	return planned, errs
}

// fileDigest is the SHA-256 of a file, or empty when it cannot be read. The scan that reads it
// reports why; the digest only has to keep two different files from sharing a cache entry.
func fileDigest(path string) string {
	data, err := os.ReadFile(path) // #nosec G304 -- a file the descriptor names for import
	if err != nil {
		return ""
	}
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

// dataNames lists the names a scanner gives the data it reads, once each.
func dataNames(data []plugin.DataSource) []string {
	var out []string
	for _, d := range data {
		// Data fetched on every scan has no copy to refresh, and a refresh does not touch it. Nor does
		// it touch data fetched by the first job that reads it.
		if d.Name != "" && !d.PerScan && !d.OnFirstUse && !slices.Contains(out, d.Name) {
			out = append(out, d.Name)
		}
	}
	return out
}

// refreshShownAfter is how long a data refresh runs before the progress display names it.
var refreshShownAfter = time.Second

// refreshLabel names one scanner's data refresh for a reader: the scanner, then what it
// refreshes, "trivy vulnerability database". A scanner that declares no data is named alone.
func refreshLabel(scanner string, data []string) string {
	if len(data) == 0 {
		return scanner + " data"
	}
	return scanner + " " + english.And(data)
}

// dataStates asks each distinct scanner the run planned for the state of its data.
//
// Asked whether or not the warm-up ran. An offline run reads whatever is on disk, and how old that
// is matters most then.
func dataStates(ctx context.Context, reg *Registry, planned []PlannedJob) []ScannerData {
	asked := map[string]bool{}
	var scanners []plugin.Scanner
	for _, pj := range planned {
		name := pj.Job.Scanner
		if asked[name] {
			continue
		}
		asked[name] = true
		if sc, ok := reg.Scanner(name); ok {
			scanners = append(scanners, sc)
		}
	}
	return DataStates(ctx, scanners)
}

// DataStates asks each scanner that reports its data (plugin.DataStater) for that data's state, in
// the order given, and keeps one entry per tool and data source: the database four Trivy scanners
// share appears once.
func DataStates(ctx context.Context, scanners []plugin.Scanner) []ScannerData {
	seen := map[string]bool{}
	var out []ScannerData
	for _, sc := range scanners {
		if ctx.Err() != nil {
			break
		}
		ds, ok := sc.(plugin.DataStater)
		if !ok {
			continue
		}
		tool := sc.Info().Binary
		if tool == "" {
			tool = sc.Info().Name
		}
		for _, st := range ds.DataState(ctx) {
			key := tool + "\x00" + st.Name
			if seen[key] {
				continue
			}
			seen[key] = true
			out = append(out, ScannerData{Tool: tool, DataState: st})
		}
	}
	return out
}
