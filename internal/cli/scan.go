package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/draugr-dev/draugr/internal/builtins"
	"github.com/draugr-dev/draugr/internal/changegate"
	"github.com/draugr-dev/draugr/internal/detect"
	"github.com/draugr-dev/draugr/internal/enrich"
	"github.com/draugr-dev/draugr/internal/exploitdata"
	"github.com/draugr-dev/draugr/internal/git"
	"github.com/draugr-dev/draugr/internal/netpolicy"
	"github.com/draugr-dev/draugr/internal/outfile"
	"github.com/draugr-dev/draugr/internal/preflight"
	"github.com/draugr-dev/draugr/internal/registry"
	sbomgen "github.com/draugr-dev/draugr/internal/sbom"
	"github.com/draugr-dev/draugr/internal/tools"
	"github.com/draugr-dev/draugr/internal/version"
	"github.com/draugr-dev/draugr/internal/vexload"
	"github.com/draugr-dev/draugr/pkg/cache"
	"github.com/draugr-dev/draugr/pkg/ci"
	"github.com/draugr-dev/draugr/pkg/config"
	"github.com/draugr-dev/draugr/pkg/engine"
	"github.com/draugr-dev/draugr/pkg/norn"
	"github.com/draugr-dev/draugr/pkg/plugin"
	"github.com/draugr-dev/draugr/pkg/prioritization"
	"github.com/draugr-dev/draugr/pkg/publish"
	"github.com/draugr-dev/draugr/pkg/report"
	"github.com/draugr-dev/draugr/pkg/saga"
	"github.com/draugr-dev/draugr/pkg/sarif"
	"github.com/draugr-dev/draugr/pkg/skald"
	"github.com/draugr-dev/draugr/pkg/tui"

	"github.com/draugr-dev/draugr/internal/english"
	"github.com/draugr-dev/draugr/internal/scanpolicy"
)

type scanOptions struct {
	outputDir          string
	reports            []string
	failOn             string
	noGate             bool
	workingTree        bool
	failOnPriority     string
	cacheDir           string
	cacheTTL           time.Duration
	cacheReadOnly      bool
	cacheRequireDigest bool
	evidence           bool
	minPriority        string
	// artifactMinPriority narrows the written artifacts as well, which --min-priority
	// deliberately does not. Separate because they answer to different readers: one trims a
	// terminal, the other changes a file another program acts on.
	artifactMinPriority string
	allowEffects        []string
	kevFile             string
	epssFile            string
	epssThreshold       float64
	// setFlags names the flags the user actually typed. Needed because the descriptor supplies
	// defaults for the same settings, and a flag with a non-zero default. --epss-threshold is
	// 0.5, cannot be told apart from an unset one by its value.
	setFlags map[string]bool
	// limits are --jobs, --limit-tool-threads and --share-workers, with scan.* folded under them.
	limits        scanpolicy.Limits
	format        string
	template      string
	templateFile  string
	noPublish     bool
	requirePolicy bool
	// policyWait is how long to wait, in all, for the servers' verdict on the published run.
	policyWait time.Duration
	top        int
	// topConfigured is output.top having set top, which chooses a number as --top does.
	topConfigured   bool
	noTips          bool
	components      []string
	labels          []string
	exposure        []string
	criticality     []string
	controls        []string
	allowScanErrors bool
	// failOnCaveats is --fail-on-caveats as typed, read only when setFlags says it was passed.
	failOnCaveats []string
	// base is --base: the results.sarif of the scan this one is compared against, so the run can
	// gate on what it reports that the base does not.
	base string
	// failOnNew is --fail-on-new as typed, which replaces config.gate.failOnNew for this run.
	failOnNew string
	// trustDescriptorChange is --trust-descriptor-change: the digest of the descriptor that decides
	// the comparison with --base instead of the base's, where this run's is that one.
	trustDescriptorChange string
	view                  string
	// group and compact are the two flags --view replaces, kept so a pipeline written against
	// them keeps working while it says so.
	group   string
	compact bool
}

// scanFlagGroups is how `draugr scan --help` is organized: a heading per question a reader
// arrives with, rather than one alphabetical list of thirty-odd flags.
//
// Order is deliberate and is not alphabetical either. It runs from what a scan looks at, through
// what its answer means, to how the answer is delivered. The order the decisions are actually
// made in.
var scanFlagGroups = []flagGroup{
	{"What is scanned", []string{"components", "labels", "exposure", "criticality", "controls", "working-tree"}},
	{"What fails the build", []string{
		"fail-on", "fail-on-priority", "fail-on-caveats", "base", "fail-on-new", "trust-descriptor-change", "no-gate", "allow-scan-errors",
	}},
	{"Exploitability data", []string{"kev", "epss", "epss-threshold"}},
	{"Output", []string{
		"format", "output", "report", "view", "group", "compact", "evidence", "top",
		"min-priority", "artifact-min-priority", "template", "template-file", "no-tips",
	}},
	{"Caching", []string{"cache-dir", "cache-ttl", "cache-read-only", "cache-require-digest"}},
	{"Running the scan", []string{"jobs", "limit-tool-threads", "share-workers", "tool-memory", "allow-effects", "no-publish", "policy", "policy-wait"}},
}

func newScanCommand() *cobra.Command {
	opts := &scanOptions{}
	cmd := &cobra.Command{
		Use:   "scan [saga.yaml | dir]",
		Short: "Scan an application described by a Saga (or a directory) and produce a verdict",
		Long: "Load a Saga descriptor, run the applicable security controls, and produce\n" +
			"pass/fail evidence. Exits non-zero when the policy verdict is fail.\n\n" +
			"Zero-config: with no Saga, point it at a directory (or omit the argument for the\n" +
			"current one). Draugr scans that repository with " + ZeroConfigControls() + ",\n" +
			"plus the controls and scanners `draugr init` would enable for its files, such as\n" +
			"iac for a Dockerfile or Terraform, and gosec and govulncheck for a go.mod. The\n" +
			"report's FOUND section lists what it read, and a scanner the tree calls for that\n" +
			"cannot run here is reported as a not-checked caveat.\n\n" +
			"Answers you give every time, the cache, scanner builds, how you like the report,\n" +
			"belong in draugr.config.yaml rather than on this command line. `draugr config show`\n" +
			"prints what is in effect and where each setting came from.",
		Args: cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			target := ""
			if len(args) == 1 {
				target = args[0]
			}
			opts.setFlags = changedFlags(cmd)
			return runScan(cmd.Context(), target, *opts, builtins.Registry(), cmd.OutOrStdout())
		},
	}
	cmd.Flags().StringVarP(&opts.outputDir, "output", "o", "", "directory to write reports into (see --report; default report.json and results.sarif)")
	cmd.Flags().BoolVar(&opts.workingTree, "working-tree", false,
		"scan repositories as they are on disk, uncommitted work included, for iterating on a "+
			"fix without committing. The result is not reproducible and the report says so")
	cmd.Flags().BoolVar(&opts.noGate, "no-gate", false,
		"report the verdict but exit 0 on a fail, for producing a report to compare later, "+
			"where draugr diff is the gate")
	cmd.Flags().StringVar(&opts.failOn, "fail-on", "",
		"what fails the gate: a priority band (P1-P4, the default is P1) or a severity "+
			"(critical, high, medium, low)")
	cmd.Flags().StringVar(&opts.failOnPriority, "fail-on-priority", "",
		"deprecated: write the band in --fail-on, which takes either vocabulary")
	_ = cmd.Flags().MarkDeprecated("fail-on-priority", "use --fail-on, which takes a band or a severity")
	// The kinds come from saga.CaveatKinds, the list the flag is checked against, so a new kind is
	// offered here the moment the descriptor accepts it.
	cmd.Flags().StringSliceVar(&opts.failOnCaveats, "fail-on-caveats", nil,
		"kinds of caveat that fail the run as an error does: "+strings.Join(namesOf(saga.CaveatKinds), ", ")+
			", or none; overrides config.gate.failOnCaveats")
	cmd.Flags().StringVar(&opts.base, "base", "",
		"the `results.sarif` of the scan to compare against; a finding this scan reports and the "+
			"base does not is new, and config.gate.failOnNew or --fail-on-new judges it")
	cmd.Flags().StringVar(&opts.failOnNew, "fail-on-new", "",
		"the gate on new findings: a priority band (P1-P4) or a severity (critical, high, medium, "+
			"low); overrides config.gate.failOnNew")
	cmd.Flags().StringVar(&opts.trustDescriptorChange, "trust-descriptor-change", "",
		"`digest` of the descriptor that decides the comparison in place of the base's; a comparison "+
			"held to its base prints it")
	cmd.Flags().BoolVar(&opts.evidence, "evidence", false,
		"also print what stands behind the verdict: tool provenance, what each control measured "+
			"against, the scanned revision, and what the run cost")
	cmd.Flags().StringVar(&opts.view, "view", string(report.ViewFindings),
		"what the report shows: `findings` (a block each: what it is, what is known about it, and "+
			"where), actions (a row per thing to do), compact (one line each; in json and sarif, "+
			"no indentation and no rule prose) or verdict (the verdict, the count in each band and "+
			"where the reports went, naming no finding; the console only)")
	cmd.Flags().StringVar(&opts.group, "group", "",
		"deprecated: --view findings or --view actions")
	_ = cmd.Flags().MarkDeprecated("group", "use --view, which also covers what --compact did")
	cmd.Flags().StringVar(&opts.cacheDir, "cache-dir", "", "enable content-hash caching in this directory")
	cmd.Flags().DurationVar(&opts.cacheTTL, "cache-ttl", 24*time.Hour, "cache entry lifetime (0 = no expiry)")
	cmd.Flags().BoolVar(&opts.cacheReadOnly, "cache-read-only", false,
		"read the cache but never write it, for a run whose results should not be trusted by the next one")
	cmd.Flags().BoolVar(&opts.cacheRequireDigest, "cache-require-digest", false,
		"do not cache an image identified only by a tag: a tag can be rebuilt, so a hit can be right about the key and wrong about the image")
	cmd.Flags().StringVar(&opts.minPriority, "min-priority", "", "list findings at or above this priority band (P1-P4)")
	cmd.Flags().StringVar(&opts.artifactMinPriority, "artifact-min-priority", "",
		"narrow the sarif, code-scanning and json reports -o writes to this band, and record the band in the two SARIF ones; "+
			"--min-priority alone leaves SARIF complete")
	cmd.Flags().StringSliceVar(&opts.allowEffects, "allow-effects", nil,
		"accept scanner effects for this run ("+saga.EffectKindList()+"); config.allowEffects is the reviewed equivalent")
	cmd.Flags().StringVar(&opts.kevFile, "kev", "", "CISA KEV catalog: a file path, or `auto`/`cache` to read ~/.draugr/feeds. A CVE on it is escalated to critical")
	cmd.Flags().StringVar(&opts.epssFile, "epss", "", "FIRST EPSS scores: a file path, or `auto`/`cache` to read ~/.draugr/feeds. A CVE at/above --epss-threshold is bumped one level")
	cmd.Flags().Float64Var(&opts.epssThreshold, "epss-threshold", exploitdata.DefaultThreshold, "EPSS probability (0-1) that triggers a severity bump; 0 turns EPSS off")
	cmd.Flags().IntVarP(&opts.limits.Jobs, scanpolicy.JobsFlag, "j", 0,
		"max scan jobs to run in parallel (0 = auto, one per CPU or per 2 GiB of memory, whichever is fewer); reported as stats.concurrency (also scan.jobs in draugr.config.yaml)")
	cmd.Flags().BoolVar(&opts.limits.LimitToolThreads, scanpolicy.LimitToolThreadsFlag, false,
		"hold each tool's threads and Go build processes to its job's share of the parallelism bound "+
			"(half the CPUs or one per 4 GiB of memory, whichever is fewer), for less memory and a slower run; "+
			"each tool otherwise sizes itself to the machine (also scan.limitToolThreads in draugr.config.yaml)")
	cmd.Flags().BoolVar(&opts.limits.ShareWorkers, scanpolicy.ShareWorkersFlag, false,
		"hold Semgrep's analysis processes and Trivy's files in flight to each job's share of the parallelism bound, "+
			"for less memory and CPU and a slower run where a long Semgrep job starts beside many short ones; "+
			"implies --limit-tool-threads (also scan.shareWorkers in draugr.config.yaml)")
	cmd.Flags().StringVar(&opts.limits.ToolMemory, scanpolicy.ToolMemoryFlag, "",
		"stop a tool once it and the processes it starts use more than this much resident memory, such as 8GiB, "+
			"failing its control and keeping the rest of the scan; Linux only, no bound by default "+
			"(also scan.toolMemory in draugr.config.yaml)")
	cmd.Flags().StringVar(&opts.format, "format", "console",
		"what to print: "+strings.Join(report.StreamFormats, ", "))
	// Built from the registry, not restated. --format already does this; --report listed its
	// formats by hand, so a format could ship, work, and be undiscoverable from the one place a
	// user looks for the list.
	cmd.Flags().StringSliceVar(&opts.reports, "report", nil,
		"formats to write into -o ("+strings.Join(report.Formats(), ", ")+"); default json,sarif")
	cmd.Flags().StringVar(&opts.template, "template", "", "inline Go text/template (with --format template)")
	cmd.Flags().StringVar(&opts.templateFile, "template-file", "", "Go text/template file (with --format template)")
	cmd.Flags().BoolVar(&opts.noPublish, "no-publish", false, "skip the Saga's configured publishers (still writes -o artifacts and stdout)")
	cmd.Flags().BoolVar(&opts.requirePolicy, "policy", false,
		"require the organization's policy check against the draugr-api server the descriptor publishes to; "+
			"not being able to check it is then an error")
	cmd.Flags().DurationVar(&opts.policyWait, "policy-wait", publish.DefaultPolicyWait,
		"total time to wait for the draugr-api servers' policy verdict on the published run; a verdict not decided by then "+
			"is named on the POLICY line, and is an error under --policy (0 = do not wait)")
	cmd.Flags().IntVar(&opts.top, "top", 10, "console: max rows in the ranked list; findings of one rule share a row (0 = every finding, one row each)")
	cmd.Flags().BoolVar(&opts.noTips, "no-tips", false,
		"suppress the console's contextual tips and progress line (also DRAUGR_NO_TIPS, or output.tips: false in draugr.config.yaml)")
	cmd.Flags().StringSliceVar(&opts.components, "components", nil,
		"scan only these components; the verdict says what it covered")
	cmd.Flags().StringSliceVar(&opts.labels, "labels", nil,
		"scan only components carrying these `key=value` labels; repeat for more, "+
			"one key twice means either value")
	cmd.Flags().StringSliceVar(&opts.exposure, "exposure", nil,
		"scan only components declaring one of these exposures: "+
			strings.Join(namesOf(saga.Exposures), ", "))
	cmd.Flags().StringSliceVar(&opts.criticality, "criticality", nil,
		"scan only components declaring one of these criticalities: "+
			strings.Join(namesOf(saga.Criticalities), ", "))
	cmd.Flags().StringSliceVar(&opts.controls, "controls", nil,
		"run only these controls; the verdict says what it covered")
	cmd.Flags().BoolVar(&opts.allowScanErrors, "allow-scan-errors", false,
		"treat a control that couldn't run as a warning rather than a failure (best-effort scanning)")
	cmd.Flags().BoolVar(&opts.compact, "compact", false, "deprecated: --view compact")
	_ = cmd.Flags().MarkDeprecated("compact", "use --view compact")

	useFlagGroups(cmd, scanFlagGroups)

	return cmd
}

// runScan executes the full pipeline: describe → plan → scan → aggregate → judge → report.
// target is a Saga file, a directory to scan zero-config, or "" for the current directory.
// scanInstallOffer is the offer a scan makes before it runs. A variable so tests can answer it.
var scanInstallOffer = defaultInstallOffer()

func runScan(ctx context.Context, target string, opts scanOptions, reg *engine.Registry, w io.Writer) error {
	// Refused before the descriptor is read. An effect no scanner declares accepts nothing, so the
	// run would proceed without the effect it was meant to accept and report.json would still list
	// the typo as allowed.
	if err := errors.Join(saga.CheckEffects("--allow-effects", opts.allowEffects)...); err != nil {
		return err
	}
	resolved, detected, err := scanResolved(target)
	if err != nil {
		return err
	}
	// The reports this run writes are its own output. Written inside a repository it scans, they
	// are not work the scan left out, and counting them would say so.
	ctx = git.WithOwnOutput(ctx, opts.outputDir)
	model := resolved.Model
	if detected.isSynthesized() {
		// To stderr so it never pollutes a machine-readable stdout format (json/sarif).
		// Names the shape rather than one filename: a reader whose file is called `web.saga.yaml`
		// would otherwise read "no draugr.saga.yaml here" as a filename mismatch and rename it,
		// when the real answer is that the file is somewhere else.
		_, _ = io.WriteString(os.Stderr, zeroConfigNotice(model))
	}
	if detected != nil {
		writeUnreadRepositories(os.Stderr, detected.result)
	}
	rootLocalRepositories(ctx, model)
	// Refused before anything runs, as validate refuses it: an exclusion naming a line matches no
	// finding, and a run that went ahead would count the finding its author believes is set aside.
	if err := checkExclusionLines(ctx, model); err != nil {
		return err
	}
	// Organization defaults are merged *underneath* the descriptor, so the engine sees one
	// effective Saga and nothing downstream has to know there were two files. Merged after the
	// descriptor has been validated on its own, so an error still names what the author wrote.
	cfg, supplied, err := applyConfigDefaults(ctx, model)
	if err != nil {
		return err
	}
	// The merged digest is taken over those defaults, so each file that supplied one is a source of
	// the descriptor that ran, and the report says which settings came from it.
	for _, c := range supplied {
		resolved.AddConfig(c.source, c.settings)
	}
	// The descriptor, its fragments and the configuration files say how to scan, and are not code
	// the scan reads. Uncommitted, as the descriptor `draugr init` just wrote is, they are no file
	// the scan left out.
	ctx = git.WithOwnInputs(ctx, localSources(resolved.Sources)...)
	cacheOptionsFrom(&opts, cfg.Cache)
	outputOptionsFrom(&opts, cfg.Output)
	opts.limits.Configure(cfg.Scan, opts.setFlags)
	// After the defaults are merged, so a deprecated setting the configuration file supplied is named
	// as well as one the descriptor wrote.
	writeDescriptorWarnings(os.Stderr, reg, model)

	// Validated before anything runs, and against this descriptor. A misspelled name matches
	// nothing, scans nothing, and passes. The "we did not look" verdict the scope is otherwise
	// careful not to produce, reached by typo.
	scope := engine.Scope{
		Components: opts.components, Controls: opts.controls, Labels: opts.labels,
		Exposure: exposures(opts.exposure), Criticality: criticalities(opts.criticality),
	}
	if err := scope.Validate(*model, controlNames(reg)); err != nil {
		return err
	}
	// Resolved once, here, where the descriptor is: everything downstream reads what was left out
	// off the scope rather than needing the descriptor again. A rendered report knows what ran,
	// not what was declared. The request is kept too, for what is keyed on it.
	requested := scope
	scope = scope.Resolve(*model)
	// Before the checks below and the scanners, so a person at a terminal who is missing a scanner
	// can install it and get the scan they asked for rather than one with controls marked ERROR.
	scanInstallOffer.run(ctx, reg, model, scope, cfg)
	// With the offer answered, a scanner the tree chose that still cannot run here is turned off and
	// named as a caveat, rather than failing a control nobody configured. Looked up on the PATH the
	// offer looked on, so the two cannot disagree about what is installed.
	var unexamined []report.Unexamined
	var found []report.Found
	if detected != nil {
		unexamined = detected.turnOffUnrunnable(reg, scope, scanInstallOffer.lookPath)
		found = detected.found(reg)
	}

	minPriority, err := validatePriority("--min-priority", opts.minPriority)
	if err != nil {
		return err
	}
	if err := checkTemplateFlags(opts); err != nil {
		return err
	}
	if t := opts.epssThreshold; opts.setFlags["epss-threshold"] && !(t >= 0 && t <= 1) { // false for NaN too
		return fmt.Errorf("--epss-threshold is %v, but EPSS is a probability (0–1)", t)
	}
	if opts.artifactMinPriority, err = validatePriority("--artifact-min-priority", opts.artifactMinPriority); err != nil {
		return err
	}
	noteNothingToNarrow(os.Stderr, opts)
	// Before the scan, not after. A typo discovered once the scanners have finished is a wasted
	// pipeline minute for a mistake that was visible on the command line.
	// The gate as this run reads it: a per-control threshold for a control --controls leaves out
	// decides nothing here, so it neither refuses the flag nor changes the run's gate.
	gate := scanpolicy.GateForControls(model.Config.Gate, scope.Controls)
	failOn, failOnPriority, err := resolveGate(opts.failOn, opts.failOnPriority, gate)
	if err != nil {
		return err
	}
	failOnCaveats, caveatSetting, err := resolveFailOnCaveats(opts.failOnCaveats, opts.setFlags["fail-on-caveats"], model.Config.Gate)
	if err != nil {
		return err
	}
	// The gate on new findings and the base it compares against, both read before the scan: a
	// mistyped threshold, a base that names no file and a base of another scope are all visible
	// now, and each would otherwise be learned once the scanners had finished.
	againstBase, err := newBaseGate(opts, model.Config.Gate, scope)
	if err != nil {
		return err
	}
	if !opts.noGate {
		againstBase.noteUnapplied(os.Stderr)
	}
	// Before the scanners run, because the answer does not depend on what they find and a wasted
	// pipeline is a poor way to learn that the gate was never going to fire.
	//
	// Not under --no-gate. Refusing a run because its gate cannot fire, on the flag that exists to
	// stop the gate deciding anything, is the check arguing with the person who already answered
	// it. `draugr diff` gating the pair either side of it is the ordinary case.
	//
	// To stderr, so a json or sarif report on stdout stays one document a pipeline can parse.
	if !opts.noGate {
		if err := reportUnreachableGate(os.Stderr, model, failOnPriority); err != nil {
			return err
		}
	}
	if err := checkWorkingTree(opts.workingTree, model); err != nil {
		return err
	}
	// The same check `validate` runs, here as well, because a run is where it costs something. A
	// format this build cannot render and a destination with nothing to deliver are both visible
	// in the descriptor and were both reported once every scanner had finished.
	if !opts.noPublish {
		if err := checkReportNames(model); err != nil {
			return err
		}
		// A credential the environment does not let the descriptor name, or a server it does not
		// let the descriptor choose, refuses the publisher. Said now rather than once every scanner
		// has finished. Offline, a publisher that would deliver off this machine is held rather than
		// run, so its credential is not asked for.
		deliver, _ := publish.HeldOffline(model.Config.Publishers)
		for _, cfg := range deliver {
			if err := publish.CheckCredential(cfg); err != nil {
				return fmt.Errorf("no scanner ran: %w", err)
			}
		}
		if err := refuseBrokenTemplates(deliver); err != nil {
			return fmt.Errorf("no scanner ran: %w", err)
		}
	}
	// The organization's policy, before any tool runs, so a refused run costs nothing. Asked where
	// the run will be published, or where --policy demands it: a scan with --no-publish, the diff
	// workflow's two sides among them, is judged nowhere and would spend the token's allowance for
	// nothing.
	var orgPolicy *skald.PolicyCheck
	if !opts.noPublish || opts.requirePolicy {
		held := ""
		if netpolicy.Offline() {
			held = policyOffline
		}
		orgPolicy, err = checkOrgPolicy(ctx, model, resolved.Effective(), held)
		if err != nil {
			return err
		}
		if opts.requirePolicy {
			if err := requirePolicy(orgPolicy); err != nil {
				return err
			}
		}
		if orgPolicy != nil && orgPolicy.Outcome == skald.PolicyRefuse {
			// Where a person reads it. A machine format on stdout stays one parseable document, and
			// the error below is what a pipeline acts on.
			out := w
			if opts.format != "" && opts.format != "console" {
				out = os.Stderr
			}
			report.WritePolicyRefused(out, tui.For(out), model.ProjectName(), model.Release.Version, orgPolicy)
			return fmt.Errorf("the organization's policy refuses this run: %s", refusedRules(orgPolicy))
		}
	}
	// Through LogWriter: the dependency-health lookup runs mid-scan, while the progress line is
	// drawn, and its warning would otherwise land on the end of that line.
	enrichment, err := enrich.Load(ctx, exploitSettings(opts, model.Config.Exploitability),
		model.Config.DependencyHealth, LogWriter(os.Stderr))
	if err != nil {
		return err
	}
	feedProv := enrichment.Feeds

	if opts.limits.Jobs < 0 {
		return fmt.Errorf("--jobs must be >= 0 (0 = auto)")
	}
	if err := opts.limits.Check(opts.setFlags); err != nil {
		return err
	}
	if opts.top < 0 {
		return fmt.Errorf("--top must be >= 0 (0 = show all)")
	}
	if err := resolveView(&opts); err != nil {
		return err
	}

	eopts := append(enrichment.Options,
		engine.WithSBOM(sbomgen.New()),
		// So a cache entry names the commit it describes rather than a branch that has moved
		// under it. One `ls-remote` per repository, against the server a clone would use anyway,
		// and only when caching is on.
		engine.WithRevisionResolver(git.ResolveRevision),
		engine.WithTreeResolver(git.ResolveTree),
		engine.WithModuleResolver(git.ModuleRoots),
		// Name a local checkout by the repository it came from, so a scan here and a scan in a
		// pipeline recognize each other as one source rather than two.
		engine.WithRemoteResolver(func(path string) string {
			if !git.IsLocalPath(path) {
				return ""
			}
			return git.RemoteURL(context.Background(), path)
		}),
		// So an image a registry refused says whether this machine has a login for it, read where
		// the scanners read one.
		engine.WithRegistryCredentials(registry.HasCredential),
		engine.WithLocalImages(preflight.LookInDaemon),
	)
	if netpolicy.Offline() {
		eopts = append(eopts, engine.WithoutPrewarm())
	}
	// Supplier claims are read here rather than inside the engine, because reading one may mean an
	// HTTPS fetch or a git clone. A source that cannot be read fails the run: a scan that quietly
	// dropped a supplier's analysis would report more findings than the last one with nothing
	// saying why, which reads as a codebase that got worse.
	vexSet, err := (&vexload.Loader{}).Load(ctx, model)
	if err != nil {
		return fmt.Errorf("vex: %w", err)
	}
	if !vexSet.Empty() {
		eopts = append(eopts, engine.WithVEX(vexSet))
	}
	if opts.cacheDir != "" {
		var c cache.Cache = cache.NewLocal(opts.cacheDir, opts.cacheTTL)
		if opts.cacheReadOnly {
			c = cache.ReadOnly(c)
		}
		if opts.cacheRequireDigest {
			eopts = append(eopts, engine.WithCacheableTarget(digestPinnedOnly))
		}
		eopts = append(eopts, engine.WithCache(c))
	}
	eopts = append(eopts, opts.limits.Options()...)
	if detected != nil {
		// Each is a caveat of its own already, naming the files it would have read.
		eopts = append(eopts, engine.WithScannersOff(detected.turnedOff))
	}
	// Drawn on stderr so a report on stdout stays a report, and only for somebody watching one.
	progress := newProgressLine(os.Stderr, opts)
	if progress != nil {
		eopts = append(eopts, engine.WithProgress(progress.update))
		defer progress.done()
	}
	if len(opts.allowEffects) > 0 {
		eopts = append(eopts, engine.WithAllowedEffects(opts.allowEffects))
	}
	if opts.workingTree {
		eopts = append(eopts, engine.WithWorkingTree())
	}
	if !scope.Empty() {
		eopts = append(eopts, engine.WithScope(scope))
	}

	// One checkout per repository for this run, shared by every scanner that asks for the same one.
	// Owned by the invocation rather than the engine: no checkout outlives this run. The engine
	// declares which jobs will read each one, so each is removed when the last of them is done.
	pool := git.NewPool()
	defer pool.Close()
	ctx = opts.limits.Context(git.WithPool(ctx, pool))

	// The error is deliberately not logged here. Every failure it joins is also recorded against a
	// control in run.ScanErrors, a planning failure against a pseudo-control precisely so it has
	// somewhere to be reported from, so the report prints each one under the control it belongs to,
	// and the command exits naming the control that could not run. Logging the join as well puts a
	// third copy of the same sentences on the screen, the longest of them first, above the report
	// that explains them.
	run, _ := engine.New(reg, eopts...).Run(ctx, *model)

	// Erased here rather than only on the way out. The deferred call runs when this function
	// returns, which is after the report has been written, so the line describing a run in progress
	// stays on the terminal while the report prints over it, and the verdict arrives welded to a job
	// counter. The run is finished at this point and the line has nothing left to say; done is
	// idempotent, so the defer remains as the path for an early return.
	progress.done()

	reports := make(map[string]sarif.Report, len(run.Controls))
	for name, cr := range run.Controls {
		reports[name] = cr.Report
	}
	policy := scanpolicy.Policy(failOn, failOnPriority, gate)
	verdict := policy.Evaluate(reports)
	components, unattributed := componentVerdicts(policy, model, reports, scope, run.Stats.Unscanned)
	// Compared before the report is built, so every document the run writes or publishes states the
	// gate on new findings beside the verdict rather than leaving it to a later command.
	compared, err := againstBase.compare(ctx, run)
	if err != nil {
		return err
	}
	// A run given a --base and a gate on new findings is judged on its change, as `draugr diff` judges
	// a pair of scans: the gate on new findings gives the verdict, and the whole run's outcome against
	// its own gate is recorded and decides nothing. The reasons below that a run fails whatever its
	// findings say still apply.
	var wholeRun norn.Verdict
	if againstBase.judges(compared) {
		wholeRun, verdict.Verdict = verdict.Verdict, norn.Pass
		if compared.tripped > 0 || compared.result.Held.Fails() {
			verdict.Verdict = norn.Fail
		}
	}
	// A control that couldn't run didn't find nothing. It found out nothing. Reporting that as a
	// pass makes the gate a false negative exactly when it matters: in CI, where a scanner failing
	// to provision is the common case and the warning scrolls past unread.
	unwaived, waived := splitScanErrors(run.ScanErrors)
	incomplete := len(unwaived) > 0 || (len(waived) > 0 && !opts.allowScanErrors)
	// gateFails is whether the run fails on its findings or its organization's policy, kept apart from
	// the verdict a scan that did not finish also fails. A run that fails both ways names both when it
	// exits, and accepting the partial results changes its outcome only where this is false.
	gateFails := verdict.Verdict == norn.Fail
	if incomplete {
		verdict.Verdict = norn.Fail
	}
	// A setting in force that the descriptor breaks fails the gate, whatever the findings say.
	if orgPolicy != nil && orgPolicy.Outcome == skald.PolicyFail {
		verdict.Verdict = norn.Fail
		gateFails = true
	}

	format := opts.format
	if format == "" {
		format = "console"
	}
	// Checked here rather than when the reporter is looked up, so the message can say where a
	// document format did go instead of only that it is not a printable one.
	if err := report.StreamFormat(format); err != nil {
		return err
	}
	if len(opts.reports) > 0 && opts.outputDir == "" {
		return fmt.Errorf("--report needs somewhere to write: pass -o <dir>")
	}
	for _, f := range opts.reports {
		if _, err := report.For(f); err != nil {
			return err
		}
	}
	// Which build of each scanner ran, resolved once: the evidence block reports it and a tip is
	// gated on it, and deriving it twice is two answers to one question.
	builds := toolBuilds(ctx, run)
	data := report.Data{
		Project:     model.ProjectName(),
		Release:     model.Release,
		Run:         run,
		Verdict:     verdict,
		MinPriority: minPriority,
		TopN:        topN(&opts),
		Evidence:    opts.evidence,
		// Built from the same policy the verdict came from, so the report cannot describe a gate
		// the run did not use.
		Gate: report.GateSettings{
			Threshold:      policy.FailOn,
			PerControl:     policy.PerControl,
			FailOnPriority: policy.FailOnPriority,
			PerControlBand: policy.PerControlBand,
			Disabled:       opts.noGate,
			FailOnNew:      againstBase.setting(),
			FailOnNewFrom:  againstBase.from,
			DeclaredNew:    changegate.DeclaredNew(model.Config.Gate),
			HeldToBase:     againstBase.gate.Base != "",
			HeldNotes:      compared.result.Held.Notes(),
			New:            compared.findings,
			BasePath:       againstBase.basePath,
			WholeRun:       wholeRun,
		},
		Change:     againstBase.view(compared),
		View:       report.View(opts.view),
		Uncovered:  uncoveredFor(model),
		Unexamined: unexamined,
		Found:      found,
		Suggestions: scanSuggestions(tipContext{
			model: model, run: run, verdict: verdict, opts: &opts, tools: builds,
			noDescriptor: detected.isSynthesized(),
		}),
		ReportsDir: opts.outputDir,
		// Only where a file publisher will write: -o names its own folder, and --no-publish runs none.
		PublishedSARIF: publishedSARIF(opts.outputDir == "" && !opts.noPublish, model.Config.Publishers),
		// With nothing declared, every component is read as public and critical. The report says so
		// beside the counts rather than leaving a reader to take a ranking as a statement about their
		// application.
		Unclassified:         !usesRiskClassification(model),
		NoDescriptor:         detected.isSynthesized(),
		Components:           components,
		Scope:                reportScope(scope),
		Requested:            requested,
		Incomplete:           incomplete,
		Labels:               componentLabels(model),
		UnattributedFindings: unattributed,
		AcceptedErrors:       len(waived) > 0 && opts.allowScanErrors,
		Exploitability:       feedProv,
		Tools:                builds,
		Repositories:         report.RepositoriesFrom(run),
		VEX:                  model.Config.VEX,
		// What produced this run, as opposed to what it found. Both are known only here and are
		// gone when the process exits: a platform reading the report can see which controls ran
		// and not what enabled them, and can see a repository and not which pipeline scanned it.
		Descriptor: skald.DescriptorFrom(resolved),
		Policy:     orgPolicy,
		CI:         detectedCI(model.Config.CI),
		// Stamped so a rendered report can say when it ran and what produced it. A report
		// offered as evidence has to answer both, and only the CLI knows either.
		Generated: time.Now(),
		Version:   reportVersion(),
		Commit:    buildCommit(),
		// The repository code scanning files the run under is the one Draugr runs in, so an image is
		// placed only where a file in it declares the image.
		Declared: report.ImageDeclarations(model, git.RepositoryPaths(ctx, ".")),
	}
	// Settled before the console renders, so it lists only files this run writes.
	var unwritten []error
	data.Reports, unwritten = writable(reportFormats(&opts), data)
	// A caveat of a kind the gate lists fails the run as an error does, and is accepted the way an
	// error is. Decided once the report data exists, because a caveat is read off the same data the
	// report prints, so the two cannot disagree about which ones there were.
	data.FailOnCaveats, data.FailOnCaveatsFrom = failOnCaveats, caveatSetting
	failedCaveats := report.FailedCaveats(data)
	if len(failedCaveats) > 0 {
		markCaveatComponents(data.Components, failedCaveats)
		if opts.allowScanErrors {
			data.AcceptedErrors = true
		} else {
			incomplete = true
			data.Incomplete = true
			verdict.Verdict = norn.Fail
			data.Verdict = verdict
		}
	}
	// The run goes to the draugr-api servers before anything is rendered. A server judges a rule over
	// findings only once they arrive, and what it decides is a reason the run fails, so it has to be
	// known before the console, the artifacts and the other publishers say what happened.
	//
	// Held rather than returned: a run that both failed its gate and could not publish is two
	// facts, and the gate is the one the command exists to report. Returning here named the
	// publisher as the outcome and never mentioned the verdict, which sends a reader to fix a
	// token when what actually happened is that the build should not ship.
	var publishErr error
	if !opts.noPublish {
		var got publish.Judged
		got, publishErr = publish.Judge(ctx, model.Config.Publishers, data, opts.policyWait)
		// Before anything renders, so the console and the reports written below name where it went.
		data.Published = got.Runs
		judged := got.Check
		// The pre-flight asked the same servers, so it is never nil where a server judged the run.
		if judged != nil && orgPolicy != nil {
			orgPolicy.Run = judged
			if judged.Fails() {
				verdict.Verdict = norn.Fail
				data.Verdict = verdict
				gateFails = true
			}
		}
		// The publishers delivering after the console, named so the verdict view can say where the
		// findings it leaves out went. Offline, the ones held say so themselves.
		later, _ := publish.HeldOffline(publish.ExceptAPI(model.Config.Publishers))
		for _, cfg := range later {
			data.Publishing = append(data.Publishing, publish.Destination(cfg))
		}
	}
	// A template can parse and still fail on what it names. Held until the reports are written and
	// delivered, which do not depend on it, so the scan need not run again for them.
	var renderErr error
	if format == "template" {
		art, err := report.Build(saga.ReportConfig{
			Format: "template", Template: opts.template, TemplateFile: opts.templateFile,
		}, data)
		renderErr = err
		if _, err := w.Write(art.Bytes); err != nil {
			return err
		}
	} else {
		reporter, err := report.For(format)
		if err != nil {
			return err
		}
		if err := reporter.Render(w, data); err != nil {
			return err
		}
	}
	if opts.outputDir != "" {
		// Named rather than failed on: a pipeline template asks for every report its platform reads,
		// whether or not this descriptor has something to put in each.
		for _, reason := range unwritten {
			slog.WarnContext(ctx, "report not written", "because", reason)
		}
		if err := writeArtifacts(opts.outputDir, opts.reports, data, model.Release, run, verdict, minPriority, opts.artifactMinPriority); err != nil {
			return err
		}
	}
	// Deliver each remaining publisher's reports (Saga config.publishers), with the servers' verdict
	// in them. --no-publish suppresses this so a caller (e.g. the diff workflow, which scans both
	// sides of a PR) can produce artifacts without triggering side effects like a code-scanning
	// upload.
	if !opts.noPublish {
		publishErr = errors.Join(publishErr, publish.Run(ctx, publish.ExceptAPI(model.Config.Publishers), data))
	}
	// What the run came to, with the template and the publishers that failed beside it.
	also := func(outcome error) error {
		if renderErr != nil {
			outcome = fmt.Errorf("%w (the template also failed: %w)", outcome, renderErr)
		}
		return alsoPublish(outcome, publishErr)
	}

	if incomplete {
		// A run that fails its gate as well fails whatever is accepted, so the gate leads and the flag
		// that accepts partial results is not offered: following it would only fail the run again on
		// a reason the message never gave. --no-gate takes the gate's exit away, so it leaves the scan
		// error the run's only reason.
		var gate error
		if gateFails && !opts.noGate {
			gate = againstBase.failure(compared, orgPolicy)
		}
		return also(incompleteError(gate, unwaived, waived, failedCaveats, caveatSetting, opts.allowScanErrors))
	}
	// --no-gate suppresses the *verdict's* exit code only. A scan that could not run still fails,
	// above: the flag says "I am producing a report to compare later, and the comparison is the
	// gate", not "ignore whatever happened". `|| true` in a pipeline cannot tell the two apart, and
	// swallows the scan error that leaves no report for the diff to read.
	//
	// On a run the gate on new findings judged, the verdict is that gate's, and the message names
	// the organization's policy beside it where that failed too. report.json states the whole run's
	// outcome either way.
	if verdict.Verdict == norn.Fail && !opts.noGate {
		return also(againstBase.failure(compared, orgPolicy))
	}
	if opts.requirePolicy {
		if err := requireRunPolicy(orgPolicy, opts.policyWait); err != nil {
			return also(err)
		}
	}
	if renderErr != nil {
		return alsoPublish(renderErr, publishErr)
	}
	// A failed delivery and a failed gate look the same in a checks list, so the message says which
	// this is. Under --no-gate the verdict may still be a fail, and then it claims no pass.
	if publishErr != nil && verdict.Verdict == norn.Pass {
		return fmt.Errorf("the gate passed, but publishing failed: %w", publishErr)
	}
	return publishErr
}

// alsoPublish folds a publishing failure into the run's outcome without displacing it.
//
// Both are worth knowing and only one can be the exit message, so the run's own outcome leads:
// a gate that failed is what the reader has to act on, and a publisher that could not deliver
// the evidence is the second sentence rather than the first. When the run itself was fine, runScan
// reports the publishing failure as the outcome.
func alsoPublish(outcome, publishErr error) error {
	if publishErr == nil {
		return outcome
	}
	return fmt.Errorf("%w (publishing also failed: %w)", outcome, publishErr)
}

// checkTemplateFlags refuses a template that cannot be rendered, and one nothing would read, before any
// scanner runs.
func checkTemplateFlags(opts scanOptions) error {
	const inline, file = "--template", "--template-file"
	if opts.format != "template" {
		for _, f := range []struct{ flag, value string }{{inline, opts.template}, {file, opts.templateFile}} {
			if f.value != "" {
				return fmt.Errorf("%s does nothing without --format template; add that, or remove %s", f.flag, f.flag)
			}
		}
		return nil
	}
	switch {
	case opts.template == "" && opts.templateFile == "":
		return fmt.Errorf("--format template needs %s or %s", inline, file)
	case opts.template != "" && opts.templateFile != "":
		return fmt.Errorf("give %s or %s, not both", inline, file)
	}
	flag := inline
	if opts.templateFile != "" {
		flag = file
	}
	if err := report.CheckTemplate(saga.ReportConfig{Template: opts.template, TemplateFile: opts.templateFile}); err != nil {
		return fmt.Errorf("%s: %w", flag, err)
	}
	return nil
}

// resolveView settles what the report shows, folding in the two flags --view replaces.
//
// --group and --compact were one question asked twice. Four combinations existed where three
// answers do, and two of them meant the same thing, so a reader had to work out that
// "--group action --compact" was a thing at all. Both still work and both say what to write
// instead; an explicit --view wins over either, because that is the one the caller typed
// deliberately.
func resolveView(opts *scanOptions) error {
	switch {
	case opts.setFlags["view"]:
	case opts.compact:
		opts.view = string(report.ViewCompact)
	case opts.group == "action":
		opts.view = string(report.ViewActions)
	case opts.group == "none":
		opts.view = string(report.ViewFindings)
	case opts.group != "":
		return fmt.Errorf("--group %q is not action or none; --view replaces it", opts.group)
	}
	// Empty is unset rather than mistyped: a caller building the options directly, or a test, gets
	// the same default the flag does rather than an error about a flag it never set.
	var names []string
	for _, v := range report.Views() {
		if opts.view == "" || report.View(opts.view) == v {
			return nil
		}
		names = append(names, string(v))
	}
	return fmt.Errorf("--view %q is not %s or %s", opts.view,
		strings.Join(names[:len(names)-1], ", "), names[len(names)-1])
}

// topChosen reports whether --top or output.top chose how many rows to list.
func (o *scanOptions) topChosen() bool { return o.setFlags["top"] || o.topConfigured }

// topN is report.Data.TopN for this run: 0 where neither --top nor the configuration chose a
// number, so each view applies its own default, ten findings or three actions per list.
func topN(opts *scanOptions) int {
	if !opts.topChosen() {
		return 0
	}
	return fixFirstLimit(opts.top)
}

// fixFirstLimit maps the --top flag to report.Data.TopN: 0 (show all) becomes -1, and any
// positive value passes through. The default (10) therefore shows ten rows, as before.
func fixFirstLimit(top int) int {
	if top == 0 {
		return -1
	}
	return top
}

// validatePriority validates and upper-cases a priority-band flag value. Empty is allowed
// (feature disabled); flag names the flag for the error message, which takes the shape of the
// --fail-on refusal so a band mistyped in either flag reads the same.
func validatePriority(flag, v string) (string, error) {
	if v == "" {
		return "", nil
	}
	up := strings.ToUpper(v)
	switch prioritization.Priority(up) {
	case prioritization.P1, prioritization.P2, prioritization.P3, prioritization.P4:
		return up, nil
	default:
		return "", fmt.Errorf("%s: %q is not a priority band (%s)", flag, v, strings.Join(saga.Priorities, ", "))
	}
}

// exposures and criticalities carry the flag's words through unchanged, including a wrong one.
//
// Converted rather than validated here, so the error comes from Scope.Validate with the other
// scope problems and names the values that are right. A flag that rejected its own value would
// report one typo in a different voice from the rest.
// namesOf renders a closed vocabulary for a flag's own help, so the values are learnable without
// running the command and reading the error.
func namesOf[T ~string](vals []T) []string {
	out := make([]string, 0, len(vals))
	for _, v := range vals {
		out = append(out, string(v))
	}
	return out
}

func exposures(vals []string) []saga.Exposure {
	out := make([]saga.Exposure, 0, len(vals))
	for _, v := range vals {
		out = append(out, saga.Exposure(v))
	}
	return out
}

func criticalities(vals []string) []saga.Criticality {
	out := make([]saga.Criticality, 0, len(vals))
	for _, v := range vals {
		out = append(out, saga.Criticality(v))
	}
	return out
}

// reportVersion is the Draugr that produced a report, as the binary was stamped.
//
// Raw rather than labeled: three of the formats carrying it are read by machines, and a report
// that answers "which Draugr produced this" with "(development build)" cannot be compared with
// another. The renderers a person reads turn it into a label themselves.
func reportVersion() string { return strings.TrimPrefix(version.Version, "v") }

// buildCommit is the commit the binary was built from, or "" when the build was not stamped.
func buildCommit() string {
	if version.Commit == "none" {
		return ""
	}
	return version.Commit
}

// defaultArtifacts is what -o writes when --report says nothing: the two a pipeline already
// depends on.
var defaultArtifacts = []string{"json", "sarif"}

// reportFormats is what -o writes on this run, and nil where the run writes no report files.
func reportFormats(opts *scanOptions) []string {
	switch {
	case opts.outputDir == "":
		return nil
	case len(opts.reports) == 0:
		return defaultArtifacts
	}
	return opts.reports
}

// writable splits the formats a run was asked to write into those with something in them and the
// reason each of the others has nothing.
func writable(formats []string, data report.Data) (written []string, unwritten []error) {
	for _, f := range formats {
		if err := report.NothingToWrite(f, data); err != nil {
			unwritten = append(unwritten, err)
			continue
		}
		written = append(written, f)
	}
	return written, unwritten
}

// bandedArtifacts are the formats --artifact-min-priority narrows.
var bandedArtifacts = []string{"sarif", report.CodeScanningFormat, "json"}

// noteNothingToNarrow says on w that --artifact-min-priority was passed to a run that writes none of
// the files it narrows. Said rather than refused, because the run is complete without it.
func noteNothingToNarrow(w io.Writer, opts scanOptions) {
	if opts.artifactMinPriority == "" {
		return
	}
	why := "without -o <dir> this run writes none"
	if opts.outputDir != "" {
		if len(opts.reports) == 0 || slices.ContainsFunc(opts.reports, func(f string) bool {
			return slices.Contains(bandedArtifacts, f)
		}) {
			return
		}
		why = "--report names none of them"
	}
	note := "--artifact-min-priority narrows the sarif, code-scanning and json reports, and " + why + ", so it changed nothing."
	if cols := tui.Columns(w); cols > 0 {
		note = strings.Join(tui.Wrap(note, cols), "\n")
	}
	_, _ = fmt.Fprintln(w, note)
}

// firstNonEmpty returns the first value that is set.
func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if v != "" {
			return v
		}
	}
	return ""
}

// writeArtifacts renders the requested formats into dir.
//
// The formats are rendered through the same reporters that serve --format and the Saga's
// publishers, so an HTML file written here and one delivered by a publisher cannot differ.
func writeArtifacts(dir string, formats []string, data report.Data, release saga.Release,
	run engine.Result, verdict norn.Result, minPriority, declared string,
) error {
	if err := git.MakeOutputDir(context.Background(), dir); err != nil {
		return err
	}
	if len(formats) == 0 {
		formats = defaultArtifacts
	}
	data = data.Filed()

	for _, format := range formats {
		name := report.Filename(format)
		// json and sarif go through skald directly, as they always have. They are written complete
		// regardless of --min-priority, because a file that claims to be the scan and is not misleads
		// whatever consumes it, most sharply `draugr diff`, which reads a missing finding as a fixed
		// one.
		//
		// `declared` is the exception, and the difference is that it was asked for, with
		// --artifact-min-priority. The artifact then states the band inside itself, so a consumer
		// can tell a narrowed file from a whole one rather than having to assume. A publisher's
		// minPriority is not a request for it: it narrows what that publisher delivers.
		switch format {
		case "json":
			if err := writeTo(filepath.Join(dir, name), func(w io.Writer) error {
				// Named, because a document with no project in it is one a platform files under nothing. And
				// there is no release name left for it to be recovered from.
				return skald.RenderJSONFor(w, data.ProjectName(), release, run, verdict,
					firstNonEmpty(declared, minPriority), data.JSONFeeds(), sarif.MarshalOptions{}, data.JSONProvenance())
			}); err != nil {
				return err
			}
		case "sarif":
			if err := writeTo(filepath.Join(dir, name), func(w io.Writer) error {
				// Named, because the file is what gets uploaded to code scanning, usually by an
				// action rather than by Draugr, and an upload with no automation id in it
				// replaces the last one filed under the empty category. See report.AutomationID.
				return skald.WriteSARIFNarrowed(w, report.FilterByPriority(run, declared), declared, data.SARIFOptions())
			}); err != nil {
				return err
			}
		case report.CodeScanningFormat:
			// The same document, narrowed the same way, in the form code scanning accepts.
			if err := writeTo(filepath.Join(dir, name), func(w io.Writer) error {
				return report.WriteCodeScanning(w, data.Declared, func(w io.Writer) error {
					return skald.WriteSARIFNarrowed(w, report.FilterByPriority(run, declared), declared, data.SARIFOptions())
				})
			}); err != nil {
				return err
			}
		default:
			r, err := report.For(format)
			if err != nil {
				return err
			}
			path := filepath.Join(dir, name)
			err = writeTo(path, func(w io.Writer) error { return r.Render(w, data) })
			if errors.Is(err, report.ErrNothingToWrite) {
				// An earlier run's file at this path would be collected as this run's.
				if err = os.Remove(path); errors.Is(err, fs.ErrNotExist) {
					err = nil
				}
			}
			if err != nil {
				return err
			}
		}
	}

	// SBOMs are evidence of the run and belong with the rest of it, so -o writes them too
	// rather than making them reachable only through a configured publisher.
	for _, a := range report.SBOMArtifacts(run.SBOMs) {
		if err := outfile.Write(filepath.Join(dir, a.Filename), 0o600, a.Bytes); err != nil {
			return fmt.Errorf("write %s: %w", a.Filename, err)
		}
	}
	return nil
}

// writeTo creates path from what render writes.
func writeTo(path string, render func(io.Writer) error) error {
	if err := outfile.Render(path, 0o666, render); err != nil {
		return fmt.Errorf("write %s: %w", filepath.Base(path), err)
	}
	return nil
}

// splitScanErrors separates failures --allow-scan-errors cannot accept from those it can.
// Both lists are sorted, so the message is stable between runs.
func splitScanErrors(scanErrors map[string][]string) (unwaived, waived []string) {
	for control := range scanErrors {
		if engine.Waivable(control) {
			waived = append(waived, control)
		} else {
			unwaived = append(unwaived, control)
		}
	}
	sort.Strings(unwaived)
	sort.Strings(waived)
	return unwaived, waived
}

// componentVerdicts judges each component on its own findings, and counts those belonging to
// none.
//
// The same policy, re-run over a partition of the same findings, not a second implementation of
// the gate. Reproducing "what counts as failing" in the reporter is how the parts come to
// disagree with the whole, and the disagreement would surface as a component reading PASS under a
// headline that says FAIL.
//
// Findings with no component come from project-scoped controls. They are
// counted rather than assigned: a breakdown that quietly omits them makes the parts look like
// the whole.
func componentVerdicts(
	policy norn.Policy, model *saga.Model, reports map[string]sarif.Report,
	scope engine.Scope, unscanned []engine.Unscanned,
) ([]report.ComponentVerdict, int) {
	if model == nil || len(model.Components) < 2 {
		// One component repeats what the headline already said. The breakdown exists to tell
		// components apart, and there is nothing to tell apart.
		return nil, 0
	}
	byComponent := map[string]map[string]sarif.Report{}
	unattributed := 0

	for control, rep := range reports {
		for _, res := range rep.Results {
			if res.Suppressed() {
				continue // the counts skip these, so the breakdown must too
			}
			if res.Component == "" {
				unattributed++
				continue
			}
			if byComponent[res.Component] == nil {
				byComponent[res.Component] = map[string]sarif.Report{}
			}
			r := byComponent[res.Component][control]
			r.Tool = rep.Tool
			r.Results = append(r.Results, res)
			byComponent[res.Component][control] = r
		}
	}
	// Every declared component *that ran* gets a row, including the ones with nothing against
	// them. A clean component is the answer someone can take back to their team, and building
	// the list from the findings would drop exactly those.
	//
	// A component the scope left out is not one of them, and must not appear here as passing:
	// nothing looked at it, so a `pass` beside its name would be the report asserting something
	// no scanner established. It is listed separately as `not scanned`.
	out := make([]report.ComponentVerdict, 0, len(model.Components))
	byName := make(map[string]saga.Component, len(model.Components))
	for _, c := range model.Components {
		byName[c.Name] = c
	}
	names := make([]string, 0, len(model.Components))
	for _, c := range model.Components {
		if scope.IncludesComponent(c.Name) {
			names = append(names, c.Name)
		}
	}
	sort.Strings(names)
	for _, name := range names {
		res := policy.Evaluate(byComponent[name])
		cv := report.ComponentVerdict{
			Name: name, Verdict: res.Verdict,
			Exposure:    string(byName[name].Exposure),
			Criticality: string(byName[name].Criticality),
		}
		for _, c := range res.Controls {
			if c.Verdict == norn.Fail {
				cv.Controls = append(cv.Controls, c.Control)
			}
		}
		for _, rep := range byComponent[name] {
			for _, r := range rep.Results {
				// A second scanner's copy of a flaw already counted, which the bands, the controls
				// and the gate all skip. Counted here alone, one report gave two answers for one
				// set, and the larger one was on the row naming the team. Reporting one
				// vulnerability as two is the arithmetic correlation exists to prevent.
				//
				// Suppressed findings are already out: they are dropped where the reports are
				// grouped above, for the same reason.
				if r.Correlated() {
					continue
				}
				cv.Findings++
				if band := priorityBand(r.Priority); band >= 0 {
					cv.Priorities[band]++
				}
			}
		}
		for _, u := range unscanned {
			if u.Component == name {
				cv.Unscanned = append(cv.Unscanned, u)
			}
		}
		if len(cv.Unscanned) > 0 {
			cv.Declared = declaredTargets(byName[name])
		}
		out = append(out, cv)
	}
	// Failing first: the reader is looking for what stops them shipping, and an alphabetical
	// list buries it behind whatever happens to start with an early letter.
	sort.SliceStable(out, func(i, j int) bool {
		return out[i].Verdict == norn.Fail && out[j].Verdict != norn.Fail
	})
	return out, unattributed
}

// priorityBand maps a priority label to its index, or -1 when unset.
func priorityBand(p string) int {
	switch p {
	case "P1":
		return 0
	case "P2":
		return 1
	case "P3":
		return 2
	case "P4":
		return 3
	}
	return -1
}

// digestPinnedOnly refuses to cache an image identified only by a mutable tag.
//
// A tag is a name, not content. Rebuild and re-push `acme/api:latest` and the cache key is
// unchanged, so the next scan reports the previous image's findings and is entirely convinced.
// Every other target Draugr scans is content-addressed already, a commit, a digest, a normalized
// endpoint. Which is why this is the one exception worth being able to switch off.
//
// Off by default: the reader who pins digests loses nothing, and refusing to cache tags outright
// would punish the common case to prevent an uncommon one. Turning it on is for a pipeline that
// would rather re-scan than be wrong.
func digestPinnedOnly(t plugin.Target) bool {
	img, ok := t.(plugin.ImageTarget)
	if !ok {
		return true // not an image; nothing about it is mutable behind our back
	}
	return img.Digest != ""
}

// configuredAPIURLs splits publish.apiUrl by who wrote it.
//
// machine is from ~/.draugr/config.yaml, or from the one file --config or $DRAUGR_CONFIG names,
// which the operator of the machine chose. project is from the draugr.config.yaml in the directory
// being scanned, which is committed with the repository and changes by pull request like the
// descriptor, so the draugr-api publisher holds it to the descriptor's rule.
func configuredAPIURLs(res config.Resolved, wd string) (machine, project string) {
	for _, src := range res.Sources {
		url := src.File.Publish.APIURL
		switch {
		case url == "":
		case configOrigin(src.Path, wd) == originProject:
			project = url
		default:
			machine = url
		}
	}
	return machine, project
}

// Where a configuration file was found, as a run's descriptor block records it. A file named by
// --config or $DRAUGR_CONFIG is recorded by the name of the flag or variable, which is what
// explicitSource calls it.
const (
	originMachine = "machine"
	originProject = "project"
)

// configOrigin names where a configuration file was found: the flag or variable that named it,
// since a named file is read alone; project for the draugr.config.yaml in wd; and machine for
// ~/.draugr/config.yaml.
func configOrigin(path, wd string) string {
	switch {
	case config.Explicit(rootConfigPath) != "":
		return explicitSource()
	case path == config.ProjectFile(wd):
		return originProject
	default:
		return originMachine
	}
}

// configSource is a configuration file whose control defaults reached the descriptor, as the
// descriptor block records it, and the settings it supplied.
type configSource struct {
	source   saga.Source
	settings []string
}

// applyConfigDefaults merges the machine/organization controller defaults under the descriptor,
// and returns each file whose defaults reached it.
//
// Under, not over: a project that has an opinion keeps it, and inherits the rest. The
// alternative, defaults that a Saga cannot override. Is a guarantee a CLI cannot keep, because
// the config lives on a machine the same person controls.
func applyConfigDefaults(ctx context.Context, model *saga.Model) (config.File, []configSource, error) {
	wd, err := os.Getwd()
	if err != nil {
		return config.File{}, nil, err
	}
	res, err := loadConfig(wd)
	if err != nil {
		return config.File{}, nil, err
	}
	// The organization's default endpoint, carried to the publishers that may want it. Applied
	// here rather than merged into the descriptor's url, because the two are trusted differently:
	// the machine's configuration names where the token may go, and the descriptor only asks.
	machineURL, projectURL := configuredAPIURLs(res, wd)
	for i := range model.Config.Publishers {
		model.Config.Publishers[i].DefaultURL = machineURL
		model.Config.Publishers[i].ProjectURL = projectURL
	}

	if len(res.File.Controls) == 0 {
		return res.File, nil, nil
	}
	merged, supplied := res.MergeControls(model.Config.Controls, model.Components)
	model.Config.Controls = merged
	// Said once, at debug: a reader wondering why a control behaved unexpectedly needs to know a
	// second file had a say. The report names each file and what it supplied, and `draugr config
	// show` names the file behind every setting.
	slog.DebugContext(ctx, "merged controller defaults from configuration",
		"files", len(res.Sources), "controls", len(res.File.Controls))
	sources := make([]configSource, 0, len(supplied))
	for _, s := range supplied {
		// Named as `config show` names it, so a report carries no home directory and a reader can
		// match the row to that command's.
		sources = append(sources, configSource{
			source: saga.Source{
				Path: displayPath(s.Source.Path, wd), Digest: s.Source.Digest,
				Config: configOrigin(s.Source.Path, wd),
			},
			settings: s.Settings,
		})
	}
	return res.File, sources, nil
}

// outputOptionsFrom folds the configured rendering preferences under the flags.
//
// Same rule as the cache settings, and the same reason: a typed flag cannot tell "not passed"
// from "passed its zero value", so the test is whether it was typed. Without that, `--top 0`
// (show everything, deliberately) would read as absent and a configured cap would override an
// explicit instruction.
func outputOptionsFrom(opts *scanOptions, cfg config.OutputSettings) {
	d := untypedOutput(cfg, opts.setFlags)
	if d.view != "" {
		opts.view = d.view
	}
	if d.evidence != nil {
		opts.evidence = *d.evidence
	}
	if d.top != 0 {
		opts.top = d.top
		opts.topConfigured = true
	}
	if cfg.Tips != nil && !opts.setFlags["no-tips"] {
		opts.noTips = !*cfg.Tips
	}
}

// tipsOff reports whether the console's advisory output, the tips and the progress line, is off.
// The first source that answers decides: --no-tips as typed, then DRAUGR_NO_TIPS, then output.tips,
// which outputOptionsFrom has folded into noTips.
func (o *scanOptions) tipsOff() bool {
	if o.setFlags["no-tips"] {
		return o.noTips
	}
	return tipsDisabled() || o.noTips
}

// configuredOutput is what output.* sets for the rendering flags a command was not given. Each
// field is its zero value where the flag was typed or the file is silent.
type configuredOutput struct {
	view     string
	evidence *bool
	// top is never zero when set: `top: 0` in the file means the built-in default, so it sets
	// nothing, where `--top 0` asks for every row.
	top int
}

// untypedOutput folds output.* under the flags named in typed, the rule `scan` and `diff` share,
// so the two commands read one file the same way.
func untypedOutput(cfg config.OutputSettings, typed map[string]bool) configuredOutput {
	var d configuredOutput
	if cfg.View != "" && !typed["view"] {
		d.view = cfg.View
	}
	if cfg.Evidence != nil && !typed["evidence"] {
		d.evidence = cfg.Evidence
	}
	if cfg.Top != 0 && !typed["top"] {
		d.top = cfg.Top
	}
	return d
}

// cacheOptionsFrom folds the configured cache settings under the flags.
//
// A typed flag cannot distinguish "not passed" from "passed its zero value", so the check is
// whether it was *typed*, otherwise `--cache-ttl 0` (no expiry, deliberately) would read as
// absent and the configured value would override an explicit instruction.
func cacheOptionsFrom(opts *scanOptions, cfg config.CacheSettings) {
	if cfg.Dir != "" && !opts.setFlags["cache-dir"] {
		opts.cacheDir = cfg.Dir
	}
	// Present means written in the file, so `ttl: 0s` asks for no expiry as `--cache-ttl 0` does.
	if cfg.TTL != nil && !opts.setFlags["cache-ttl"] {
		opts.cacheTTL = *cfg.TTL
	}
	// Booleans only ever turn on: a config that says read-only means somebody decided this
	// machine's results should not be trusted by the next run, and a flag's absence is not an
	// argument against that. --cache-read-only=false is still honored, because it was typed.
	if config.On(cfg.ReadOnly) && !opts.setFlags["cache-read-only"] {
		opts.cacheReadOnly = true
	}
	if config.On(cfg.RequireDigest) && !opts.setFlags["cache-require-digest"] {
		opts.cacheRequireDigest = true
	}
}

// toolBuilds reports the build of each external scanner the run actually used.
//
// Derived from the results rather than from the registry: a scanner that was configured but never
// ran has no bearing on how these findings were produced, and listing it would pad the evidence
// with tools that did nothing.
//
// Native scanners are skipped, their rules ship in this binary, so "which build" is answered by
// Draugr's own version, which the report already stamps.
func toolBuilds(ctx context.Context, run engine.Result) []report.ToolBuild {
	binaries := map[string]bool{}
	for _, name := range run.Scanners {
		// The registry is the only thing that maps a scanner to its executable. A finding's Tool is the
		// SARIF driver name the tool gives itself, "Trivy" for trivy-fs, so matching on it finds
		// no binary and the report would name no build at all.
		if sc, ok := builtins.Registry().Scanner(name); ok {
			if b := sc.Info().Binary; b != "" {
				binaries[b] = true
			}
		}
	}
	if len(binaries) == 0 {
		return nil
	}

	names := make([]string, 0, len(binaries))
	for b := range binaries {
		names = append(names, b)
	}
	sort.Strings(names)

	out := make([]report.ToolBuild, 0, len(names))
	for _, b := range names {
		a := tools.AttestFound(b, "")
		// The version of a tool Draugr installed comes from its install record. A tool the operator
		// brought has no record, so it had none. And that is the one this section exists for. The whole
		// reason a scan runs whatever is on PATH rather than refusing it is that the report can still
		// say which build produced the findings; without a version it says only that Draugr did not
		// install it, which is a fact about Draugr rather than about the run, and cannot be reproduced
		// from.
		if a.Version == "" {
			a.Version = probeVersion(ctx, b)
		}
		out = append(out, report.ToolBuild{
			Name: a.Tool, Version: a.Version, Level: string(a.Level),
			Reason: tools.DescribeFor(a.Level, a.Tool),
		})
	}
	return out
}

// probeVersion asks a tool on PATH what version it is, or returns "" if it will not say.
//
// Best-effort and bounded: this runs after a scan has finished, to describe what produced it, and
// a tool that hangs on `--version` must not hold the report. Nothing here fails the run. A
// missing version is the state this improves on, not a regression to guard against.
func probeVersion(ctx context.Context, binary string) string {
	t, ok := tools.Catalog()[binary]
	// A tool run from its image has no version probe; the image it is found at names the release.
	if !ok || (len(t.VersionArgs) == 0 && t.Image == "") {
		return ""
	}
	ctx, cancel := context.WithTimeout(ctx, versionProbeTimeout)
	defer cancel()
	if st := tools.Detect(ctx, t, nil, nil); st.Found {
		return st.Version
	}
	return ""
}

// versionProbeTimeout bounds the extra call. Two seconds is far longer than any of these take and
// far shorter than a reader waiting on a report will tolerate.
const versionProbeTimeout = 2 * time.Second

// zeroConfigNotice is the line a zero-config scan prints before it runs. It names the directory by
// its absolute path, because the url the synthesized descriptor records for the working directory
// is the `.` that `init` writes.
//
// One line. What the run read from the tree, and what each kind of file turned on, is the report's
// FOUND section, which the HTML and markdown reports carry as well.
func zeroConfigNotice(m *saga.Model) string {
	dir := m.Components[0].Repositories[0].URL
	if abs, err := filepath.Abs(dir); err == nil {
		dir = abs
	}
	return fmt.Sprintf("No *.saga.yaml here, scanning %s.\n\n", dir)
}

// writeUnreadRepositories warns, before the scan runs, of each repository config.detect could not
// read. The controls it would have turned on for that repository's files alone are off, and a
// reader who set detect expecting them is told now rather than left to notice a control missing
// from the report. The report's FOUND section says it again, for whoever reads the run later.
func writeUnreadRepositories(w io.Writer, res *detect.Result) {
	for _, u := range res.Unread {
		_, _ = fmt.Fprintf(w, "warning: config.detect did not read %s (%s): %s. A control only its files "+
			"call for is off unless config.controls turns it on.\n",
			u.URL, english.And(u.Components), detect.UnreadReason)
	}
}

// checkWorkingTree refuses --working-tree for a descriptor Draugr cannot honor it for.
//
// A remote repository has no working tree. Falling back to the committed revision would produce a
// report that looks like the one asked for and describes something else, and the whole reason to
// ask is that you want to see work that is not committed yet.
func checkWorkingTree(enabled bool, model *saga.Model) error {
	if !enabled || model == nil {
		return nil
	}
	var remote []string
	for _, c := range model.Components {
		for _, r := range c.Repositories {
			if !git.IsLocalPath(r.URL) {
				remote = append(remote, r.URL)
			}
		}
	}
	if len(remote) > 0 {
		return fmt.Errorf("--working-tree needs a local checkout, and %s %s a remote: "+
			"scan without the flag, or point the descriptor at a path",
			strings.Join(remote, ", "), english.Choose(len(remote), "is", "are"))
	}
	return nil
}

// reportScope describes a scoped run for the report, and returns nil for an unscoped one.
//
// nil rather than an empty struct so an unscoped report renders and serializes exactly as it
// always has. The presence of a scope is the signal, and inventing an empty one for every run
// would turn that signal into a field consumers have to interpret.
func reportScope(scope engine.Scope) *report.Scope {
	if scope.Empty() {
		return nil
	}
	return &report.Scope{
		Components:        scope.Components,
		Controls:          scope.Controls,
		SkippedComponents: scope.SkippedComponents,
	}
}

// declaredTargets counts what a component's descriptor gave it, by target kind.
//
// The denominator for what went unscanned. Taken from the descriptor rather than from the jobs,
// because a target no scanner was planned for produced no job at all. And it is still something
// the component has that nothing looked at.
func declaredTargets(c saga.Component) map[string]int {
	counts := map[string]int{}
	for kind, n := range map[string]int{
		string(plugin.TargetImage):      len(c.Images),
		string(plugin.TargetRepository): len(c.Repositories),
		string(plugin.TargetHost):       len(c.Hosts),
		string(plugin.TargetKubernetes): len(c.Kubernetes),
		string(plugin.TargetAccount):    len(c.Cloud),
		string(plugin.TargetFile):       len(c.Imports),
	} {
		if n > 0 {
			counts[kind] = n
		}
	}
	return counts
}

// undeliveredReports names the formats a descriptor declared that this run cannot write.
//

// detectedCI is the CI job this scan is running in, or nil.
//
// A pointer so that "not in CI" is absent from a report rather than an empty object, which a
// consumer would have to distinguish from a platform that was recognized and told us nothing.
//
// Email addresses are read only when the descriptor asked for them.
func detectedCI(cfg *saga.CIConfig) *ci.Context {
	c := ci.Detect()
	if cfg != nil && cfg.RecordEmail {
		c = ci.DetectWithEmail()
	}
	if c.Detected() {
		return &c
	}
	return nil
}

// componentLabels is each declared component's labels by name, with an entry for every component.
func componentLabels(model *saga.Model) map[string]map[string]string {
	out := make(map[string]map[string]string, len(model.Components))
	for i := range model.Components {
		out[model.Components[i].Name] = model.Components[i].Labels
	}
	return out
}

// incompleteError is the error a scan exits with when it did not finish or a caveat the gate lists
// failed it. gate is the run's failure on its findings or its policy, nil where those pass.
//
// Where the gate fails too it leads, since the findings fail the run with or without what is
// missing, and --allow-scan-errors is left out because accepting the partial results would not let
// the run pass.
func incompleteError(gate error, unwaived, waived []string, failedCaveats []report.FailedCaveat, caveatSetting string, allowScanErrors bool) error {
	var why, hint string
	switch {
	case len(unwaived) > 0:
		// Distinct from a policy failure: nothing was necessarily found, the scan just didn't
		// finish. Saying so is the difference between a bug report and a shrug.
		//
		// The flag is only offered when it would actually help. Recommending it for a planning failure
		// sent readers to a green PASS over a scan that had checked nothing, the flag accepts a scanner
		// that failed, and there was no scanner.
		why = strings.Join(unwaived, ", ") + " could not run"
		hint = ". --allow-scan-errors does not apply: it accepts a failed scanner, and no scanner ran"
	case len(waived) > 0 && !allowScanErrors:
		why = strings.Join(waived, ", ") + " could not run"
		if len(failedCaveats) > 0 {
			why += fmt.Sprintf(", and %s under %s", caveatClause(failedCaveats), caveatSetting)
		}
		hint = " (use --allow-scan-errors to accept partial results)"
	default:
		// Nothing failed to run; the gate fails on what the run did not cover.
		why = fmt.Sprintf("%s under %s", caveatClause(failedCaveats), caveatSetting)
		hint = " (use --allow-scan-errors to accept partial results)"
	}
	if gate == nil {
		return fmt.Errorf("scan incomplete: %s%s", why, hint)
	}
	return fmt.Errorf("%w; the scan is also incomplete: %s", gate, why)
}

// caveatClause says how many caveats fail the run, for the exit message.
func caveatClause(failed []report.FailedCaveat) string {
	return english.Count(len(failed), "caveat") + " " + map[bool]string{true: "fails", false: "fail"}[len(failed) == 1] + " it"
}

// markCaveatComponents records, on each component's row, the caveats of its that fail the run, so
// the row reads FAIL as it does for a finding past the gate.
func markCaveatComponents(components []report.ComponentVerdict, failed []report.FailedCaveat) {
	for i := range components {
		for _, c := range failed {
			if c.Component == components[i].Name {
				components[i].FailedCaveats = append(components[i].FailedCaveats, c)
			}
		}
	}
}

// localSources are the files on this machine a descriptor was assembled from: the descriptor, each
// fragment it named by path, and each configuration file that supplied a default. A fragment from
// another repository is not in any repository this run reads uncommitted.
func localSources(sources []saga.Source) []string {
	var out []string
	for _, s := range sources {
		if s.URL == "" {
			out = append(out, s.Path)
		}
	}
	return out
}

// publishedSARIF is the file the first `file` publisher writes this run's full SARIF to, where
// publishers run: the path `draugr explain -r` reads. A SARIF narrowed by minPriority leaves rules
// out, so explain would not find them in it, and is passed over. Empty where none writes one.
func publishedSARIF(publishing bool, pubs []saga.PublisherConfig) string {
	if !publishing {
		return ""
	}
	for _, p := range pubs {
		if p.Kind != "file" || p.Dir == "" {
			continue
		}
		for _, r := range p.Reports {
			if r.Format != "sarif" || r.MinPriority != "" {
				continue
			}
			name := r.Filename
			if name == "" {
				name = report.Filename("sarif")
			}
			return filepath.Join(p.Dir, name)
		}
	}
	return ""
}
