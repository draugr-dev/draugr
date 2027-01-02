package scanners

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"github.com/draugr-dev/draugr/internal/git"
	"github.com/draugr-dev/draugr/internal/manifests"
	"github.com/draugr-dev/draugr/internal/toolconfig"
	"github.com/draugr-dev/draugr/internal/toolexec"
	"github.com/draugr-dev/draugr/pkg/plugin"
	"github.com/draugr-dev/draugr/pkg/sarif"
)

// repoScanner runs a tool over a checked-out source repository. It checks out the
// RepositoryTarget, runs the tool against the local path, and parses its SARIF output.
// checkout and run are injectable for testing.
type repoScanner struct {
	info plugin.ScannerInfo
	args func(dir string, cfg plugin.Config) []string
	// argsList, when set, replaces args with several commands run over the same checkout, whose
	// outputs are concatenated before parsing.
	//
	// For a tool that answers per module rather than per repository. A repository can hold more than
	// one, and running once at the root reports on whichever the root happens to be. Or fails, when
	// the root is not a module at all. Returning no commands means the tool has nothing to answer for
	// here, which is different from failing and is reported as such. entry is the target's Entry,
	// where a call-graph analysis starts, and empty for a target that names none.
	argsList func(dir string, entry []string, cfg plugin.Config) [][]string
	// unreadOnFailure, where set, names the files a failed run of argsList leaves unanalyzed, each as
	// an unread input. The scan still fails, and the report beside the failure lists them where every
	// other file a scanner did not read is listed: a reader, or a script, looking there for what was
	// not checked would otherwise find nothing, with the failure one level away.
	unreadOnFailure func(dir string, err error) []sarif.Input
	checkout        func(ctx context.Context, url, revision string, scope git.Scope) (git.Tree, func(), error)
	// parse decodes the tool's output. Nil means the tool emits SARIF.
	parse func(out []byte, dir string, cfg plugin.Config) (sarif.Report, error)
	run   func(ctx context.Context, dir string, argv []string) ([]byte, error)
	// runLogged, when set, runs the main pass in place of run and returns, beside the tool's output,
	// what its log says it found in the tree and could not read, each as an unread input, added to
	// the inputs the parser records. For a tool that reports such a gap only in its log and exits 0.
	runLogged func(ctx context.Context, dir string, argv []string) ([]byte, []sarif.Input, error)
	// cacheVersion, when set, contributes a tool/data version to the cache key (see
	// plugin.CacheVersioner). Nil for scanners with no dynamic version.
	cacheVersion func(ctx context.Context) string
	// prewarm, when set, warms shared tool state before a run (see plugin.Prewarmer). Nil for
	// scanners with nothing to warm.
	prewarm func(ctx context.Context) error
	// dataState reports the state of the data the tool reads, when one is wired.
	dataState func(ctx context.Context) []plugin.DataState
	// preflight, when set, runs before the checkout and refuses the scan with its error. For a
	// scanner that can tell before running that it has nothing trustworthy to read, which is better
	// reported as "could not run" than discovered in its output. It receives the job's config, for a
	// scanner whose options decide what it would read.
	preflight func(ctx context.Context, cfg plugin.Config) error
	// wantsHistory reports whether this scan needs the repository's commit history rather than
	// only the tree. Nil for the scanners that read a tree, which is all but one.
	wantsHistory func(cfg plugin.Config) bool
	// historyArgs, when it returns an argv, runs a second command over the same checkout whose
	// findings describe commits rather than the tree. Its results are marked Historical, kept only
	// where their path falls inside the target's scope, and merged with the first pass's.
	//
	// Two passes rather than one over history, because the two answer different questions and a
	// reader needs both: what is in the tree now, at the path it is at now, and what is reachable
	// from a commit. One pass over history alone reports every finding at the path it had when it
	// was introduced, so anything since renamed looks like something already dealt with.
	historyArgs func(dir string, cfg plugin.Config) []string
	// parseFile, when set, reads the history pass's report from its file rather than whole, and
	// secretsFile reads the secrets from it the same way. For a tool whose history report grows
	// with the history.
	parseFile   func(path, dir string, cfg plugin.Config) (sarif.Report, error)
	secretsFile func(path string) []string
	// secrets, when set, returns the secret each result in one pass's output matched, in the order
	// decode returns those results, with "" where the output does not say. It is how a history
	// finding is recognized as a credential the tree pass already reported (see dropStillInTree).
	secrets func(out []byte) []string
	// accounts says the parser records every dependency file the tool read packages from in the
	// report's Inputs, so the files in the tree it did not read can be named beside them.
	accounts bool
	// inventory, when set, asks the tool for a second report, beside its findings, that names the
	// files it read packages from. For a tool whose findings format has nowhere to say so.
	inventory *inventoryOutput
	// spreadPoms gives each pom.xml that declares a vulnerable Maven package the finding the tool
	// reported in another pom only (see spreadPomFindings).
	spreadPoms bool
	// unlisted, when set, names the configuration files at the root of the checkout in dir that
	// this run of the tool honors and that keep findings from it without listing what they kept.
	unlisted func(dir string, cfg plugin.Config) []string
	// named, when set, names the files the tool's configuration files point it at, by their path from
	// the root of the checkout in dir, for a tool internal/toolconfig does not answer for.
	named func(dir string, cfg plugin.Config) []namedFile
	// settingFiles, when set, names the files and directories the job's settings point the tool
	// at, as written (see plugin.SettingFiler).
	settingFiles func(cfg plugin.Config) []string
}

// SettingFiles names the files and directories the job's settings point the tool at, as written,
// none where the scanner names none (implements plugin.SettingFiler).
func (s repoScanner) SettingFiles(cfg plugin.Config) []string {
	if s.settingFiles == nil {
		return nil
	}
	return s.settingFiles(cfg)
}

// inventoryOutput is a second report a tool writes to a file, listing what it read.
type inventoryOutput struct {
	// args are the arguments that make the tool write it to path.
	args func(path string) []string
	// parse reads it into the files the tool took packages from, repository-relative, and the
	// packages it listed, for dependency health to ask about the ones no finding names.
	parse func(out []byte, dir string) ([]sarif.Input, []sarif.InventoryPackage, error)
}

// ReportPathToken marks the argv slot where a tool wants a path to write its report to. The
// harness replaces it with a real file and reads that back.
//
// A tool that *opens* a file cannot be pointed at /dev/stdout. That is a symlink to the process's
// own fd 1, and opening it is not the same as writing to the descriptor it inherited: where stdout
// is a pipe. Which is every containerised runner, the open lands somewhere the parent never reads,
// and the tool exits 0 having written nothing. The parse then fails on empty input and blames the
// JSON.
const ReportPathToken = "{{draugr:report-path}}" // #nosec G101 -- an argv placeholder, not a credential

// runReporting runs argv and returns what the tool produced: its stdout, or the file it was
// pointed at when the argv asks for one.
func (s repoScanner) runReporting(ctx context.Context, dir string, argv []string) ([]byte, error) {
	return runToReport(ctx, dir, argv, s.run)
}

// runToReport is runReporting with the run given, for a pass that runs the tool its own way.
func runToReport(ctx context.Context, dir string, argv []string, run func(ctx context.Context, dir string, argv []string) ([]byte, error)) ([]byte, error) {
	if !slices.Contains(argv, ReportPathToken) {
		return run(ctx, dir, argv)
	}
	path, remove, err := runToReportFile(ctx, dir, argv, run)
	if err != nil {
		return nil, err
	}
	defer remove()
	return os.ReadFile(path) // #nosec G304 -- a path runToReportFile just created
}

// runToReportFile runs argv as runToReport does and leaves the report in a file, returning its
// path and what removes it, for a report too large to hold whole. A tool that writes its report
// to standard output has that written to the file.
func runToReportFile(ctx context.Context, dir string, argv []string, run func(ctx context.Context, dir string, argv []string) ([]byte, error)) (string, func(), error) {
	f, err := os.CreateTemp("", "draugr-report-*.sarif")
	if err != nil {
		return "", nil, err
	}
	path := f.Name()
	remove := func() { _ = os.Remove(path) }
	if err := f.Close(); err != nil {
		remove()
		return "", nil, err
	}
	i := slices.Index(argv, ReportPathToken)
	if i < 0 {
		out, err := run(ctx, dir, argv)
		if err == nil {
			err = os.WriteFile(path, out, 0o600)
		}
		if err != nil {
			remove()
			return "", nil, err
		}
		return path, remove, nil
	}
	argv = slices.Clone(argv)
	argv[i] = path
	if _, err := run(ctx, dir, argv); err != nil {
		remove()
		return "", nil, err
	}
	return path, remove, nil
}

// readHistory reads a history pass's report from path, and the secret each result matched where
// the scanner reports them. A scanner that reads its report from the file does so one result at a
// time; any other reads it whole.
func (s repoScanner) readHistory(path, dir string, cfg plugin.Config) (sarif.Report, []string, error) {
	if s.parseFile != nil {
		report, err := s.parseFile(path, dir, cfg)
		if err != nil {
			return sarif.Report{}, nil, fmt.Errorf("parse %s output: %w", s.info.Name, err)
		}
		var secrets []string
		if s.secretsFile != nil {
			secrets = s.secretsFile(path)
		}
		return report, secrets, nil
	}
	out, err := os.ReadFile(path) // #nosec G304 -- a report path this scan created
	if err != nil {
		return sarif.Report{}, nil, err
	}
	report, err := s.decode(out, dir, cfg)
	if err != nil {
		return sarif.Report{}, nil, err
	}
	var secrets []string
	if s.secrets != nil {
		secrets = s.secrets(out)
	}
	return report, secrets, nil
}

// runInventoried runs argv as runReporting does and, when the scanner has an inventory, has the
// tool write it too and reads it into inputs.
//
// A tool that ran and wrote no inventory is an error rather than an empty list: an empty list says
// the tool read nothing, which would report every file in the tree as unread.
func (s repoScanner) runInventoried(ctx context.Context, dir string, argv []string, inputs *[]sarif.Input,
	packages *[]sarif.InventoryPackage,
) ([]byte, error) {
	if s.inventory == nil {
		return s.runReporting(ctx, dir, argv)
	}
	f, err := os.CreateTemp("", "draugr-inventory-*.json")
	if err != nil {
		return nil, err
	}
	path := f.Name()
	if err := f.Close(); err != nil {
		return nil, err
	}
	defer func() { _ = os.Remove(path) }()

	out, err := s.runReporting(ctx, dir, append(slices.Clone(argv), s.inventory.args(path)...))
	if err != nil {
		return nil, err
	}
	data, err := os.ReadFile(path) // #nosec G304 -- a path this function just created
	if err != nil {
		return nil, err
	}
	if len(data) == 0 {
		return nil, errors.New("wrote no inventory, so what it read cannot be accounted for")
	}
	*inputs, *packages, err = s.inventory.parse(data, dir)
	if err != nil {
		return nil, fmt.Errorf("read its inventory: %w", err)
	}
	return out, nil
}

// accountInputs adds the dependency files in the tree that no input names, each with the reason
// it contributed nothing, and gives a requirements file read in part the reason for the rest.
func accountInputs(dir string, read []sarif.Input) []sarif.Input {
	names := make(map[string]bool, len(read))
	for _, in := range read {
		names[in.Path] = true
	}
	out := slices.Clone(read)
	for i, in := range out {
		if in.Unread != "" {
			continue
		}
		if reason, ok := manifests.PartlyPinned(dir, in.Path, in.Packages); ok {
			out[i].Unread = string(reason)
		}
	}
	for _, u := range manifests.Account(dir, names) {
		out = append(out, sarif.Input{Path: u.Path, Unread: string(u.Reason)})
	}
	return out
}

// CacheVersion reports the scanner's tool/data version for the cache key, when one is wired
// (implements plugin.CacheVersioner). Empty otherwise.
func (s repoScanner) CacheVersion(ctx context.Context) string {
	if s.cacheVersion == nil {
		return ""
	}
	return s.cacheVersion(ctx)
}

// ReadsHistory reports whether this scan needs the repository's commit history rather than only
// the tree (implements plugin.HistoryReader). False for the scanners that read a tree, which is
// all but one.
func (s repoScanner) ReadsHistory(cfg plugin.Config) bool {
	return s.wantsHistory != nil && s.wantsHistory(cfg)
}

// Prewarm warms shared tool state before a run, when one is wired (implements
// plugin.Prewarmer). No-op otherwise.
func (s repoScanner) Prewarm(ctx context.Context) error {
	if s.prewarm == nil {
		return nil
	}
	return s.prewarm(ctx)
}

// DataState reports the state of the tool's data, when a reader is wired (implements
// plugin.DataStater). Nil otherwise.
func (s repoScanner) DataState(ctx context.Context) []plugin.DataState {
	if s.dataState == nil {
		return nil
	}
	return s.dataState(ctx)
}

func newRepoScanner(info plugin.ScannerInfo, args func(string, plugin.Config) []string) repoScanner {
	return repoScanner{info: info, args: args, checkout: git.Checkout, run: execArgvInDir}
}

// newRepoScannerWithParser is newRepoScanner for a tool that doesn't speak SARIF. Everything else,
// checkout, argv, path rewriting, tool stamping. Is identical; only the decoding differs. parse
// receives the checkout directory as well as the output, because a tool that reports a package
// rather than a location may need to look in the tree to find one.
func newRepoScannerWithParser(
	info plugin.ScannerInfo,
	args func(string, plugin.Config) []string,
	parse func(out []byte, dir string, cfg plugin.Config) (sarif.Report, error),
) repoScanner {
	s := newRepoScanner(info, args)
	s.parse = parse
	return s
}

// Info describes the scanner.
func (s repoScanner) Info() plugin.ScannerInfo { return s.info }

// Scan checks out the repository target and runs the tool against it.
func (s repoScanner) Scan(ctx context.Context, target plugin.Target, cfg plugin.Config) (sarif.Report, error) {
	repo, ok := target.(plugin.RepositoryTarget)
	if !ok {
		return sarif.Report{}, fmt.Errorf("%s: unsupported target %T (want repository)", s.info.Name, target)
	}
	if repo.URL == "" {
		return sarif.Report{}, fmt.Errorf("%s: repository target has no url", s.info.Name)
	}
	if s.preflight != nil {
		if err := s.preflight(ctx, cfg); err != nil {
			return sarif.Report{}, fmt.Errorf("%s: %w", s.info.Name, err)
		}
	}

	scope := git.Scope{Paths: repo.Paths, Ignore: repo.Ignore}
	if s.wantsHistory != nil {
		scope.History = s.wantsHistory(cfg)
	}
	checkout := s.checkout
	if repo.WorkingTree {
		checkout = func(ctx context.Context, url, _ string, scope git.Scope) (git.Tree, func(), error) {
			return git.CheckoutWorkingTree(ctx, url, scope)
		}
	}
	// Share the checkout with the other scanners in this run when there is a pool to share it
	// through. Keyed with git.Key, which names everything that changes the tree: url, revision,
	// scope, and whether it is a working tree. The engine declares each planned job under the same
	// key, which is what lets the pool remove the checkout once the last job reading it is done.
	//
	// Without a pool, a scanner used directly, or a test. It clones for itself, as it always did.
	materialize := func(ctx context.Context) (git.Tree, func(), error) {
		return checkout(ctx, repo.URL, repo.Revision, scope)
	}
	var tree git.Tree
	var cleanup func()
	var err error
	if pool := git.PoolFrom(ctx); pool != nil {
		// History is asked for by a scanner's config, so it is part of the scope the key names.
		// Without it a run where one scanner wants history and another does not would share
		// whichever checkout was materialized first, and half the time that is the shallow one,
		// which reports clean over a history nobody read.
		tree, cleanup, err = pool.Checkout(ctx, git.Key(repo.URL, repo.Revision, repo.WorkingTree, scope), materialize)
	} else {
		tree, cleanup, err = materialize(ctx)
	}
	if err != nil {
		return sarif.Report{}, fmt.Errorf("%s: %w", s.info.Name, err)
	}
	defer cleanup()
	dir := tree.Dir

	var out []byte
	var inputs []sarif.Input
	var packages []sarif.InventoryPackage
	if s.argsList != nil {
		for _, argv := range s.argsList(dir, repo.Entry, cfg) {
			part, err := s.runReporting(ctx, dir, argv)
			if err != nil {
				return s.failedRun(dir, repo, tree, cfg, fmt.Errorf("run %s: %w", s.info.Name, err))
			}
			out = append(out, part...)
		}
	} else {
		var err error
		if s.runLogged != nil {
			out, inputs, err = s.runLogged(ctx, dir, s.args(dir, cfg))
		} else {
			out, err = s.runInventoried(ctx, dir, s.args(dir, cfg), &inputs, &packages)
		}
		if err != nil {
			return sarif.Report{}, fmt.Errorf("run %s: %w", s.info.Name, err)
		}
	}
	report, err := s.decode(out, dir, cfg)
	failures, partial := errors.AsType[*moduleFailures](err)
	switch {
	case partial && !failures.read:
		return sarif.Report{}, fmt.Errorf("run %s %w", s.info.Name, failures)
	case err != nil && !partial:
		return sarif.Report{}, err
	}
	switch {
	case s.inventory != nil:
		report.Inputs = inputs
		report.Inventory = append(report.Inventory, packages...)
	case s.runLogged != nil:
		// Beside what the parser read from the report: the log names what the tool could not read,
		// and the report what it did.
		report.Inputs = append(report.Inputs, inputs...)
	}
	// A history pass that fails leaves the tree pass's findings standing: they read the checkout,
	// which the history pass does not change. The scan is partial rather than lost.
	var historyErr error
	if s.historyArgs != nil {
		if argv := s.historyArgs(dir, cfg); len(argv) > 0 {
			// Left on disk rather than read: a history pass's report grows with the history, and
			// readHistory takes what it needs from the file.
			path, remove, err := runToReportFile(ctx, dir, argv, s.run)
			switch {
			case err != nil && ctx.Err() != nil:
				return sarif.Report{}, fmt.Errorf("run %s over the history of %s: %w", s.info.Name, repo.Source(), err)
			case err != nil:
				historyErr = historyFailed(s.info.Name, repo.Source(), err)
			default:
				histReport, histSecrets, err := s.readHistory(path, dir, cfg)
				remove()
				if err != nil {
					return sarif.Report{}, err
				}
				if s.secrets != nil {
					histReport.Results = dropStillInTree(dir,
						report.Results, s.secrets(out), histReport.Results, histSecrets)
				}
				histReport.Results = scopeHistory(histReport.Results, dir, scope)
				report = sarif.Merge(report, histReport)
			}
		}
	}
	if report.Tool == "" {
		report.Tool = s.info.Name
	}
	if s.accounts || s.inventory != nil {
		report.Inputs = accountInputs(dir, report.Inputs)
	}
	for i := range report.Inputs {
		report.Inputs[i].Scanner = s.info.Name
		report.Inputs[i].Repository = repo.Source()
	}
	for i := range report.Inventory {
		report.Inventory[i].Scanner = s.info.Name
		report.Inventory[i].Repository = repo.Source()
		report.Inventory[i].Path = repoRelPath(dir, report.Inventory[i].Path)
	}
	for i := range report.PackageVerdicts {
		report.PackageVerdicts[i].Repository = repo.Source()
		report.PackageVerdicts[i].Path = repoRelPath(dir, report.PackageVerdicts[i].Path)
	}
	for i := range report.Results {
		if report.Results[i].Tool == "" {
			report.Results[i].Tool = s.info.Name
		}
		// Findings are reported against the temporary checkout directory; rewrite their paths to be
		// repo-relative so downstream consumers (e.g. GitHub code scanning) can anchor them to files in
		// the repository. The message can also embed the absolute path (e.g. Gitleaks: "…detected secret
		// for file <dir>/x"); strip it there too so messages are stable across scans, otherwise `draugr
		// diff` sees the same finding as new+fixed because the temp dir differs between the base and
		// head scans.
		report.Results[i].Location.URI = repoRelPath(dir, report.Results[i].Location.URI)
		report.Results[i].Message = stripCheckoutDir(dir, report.Results[i].Message)
		// Which repository this came from. The path above is now relative to it, so without this two
		// repositories sharing a path produce one finding, the same secret in two projects reported
		// once, and nothing to say the second exists.
		report.Results[i].Repository = repo.Source()
	}
	// After the paths are repository-relative, and while the checkout still exists. Both matter:
	// the fingerprint is looked up by the path a consumer will see, and the file it hashes is only
	// on disk until this function returns.
	if s.spreadPoms {
		spreadPomFindings(&report, dir)
	}
	locatePomLines(report.Results, dir)
	stampLineHashes(report.Results, dir)
	markPomScopes(report.Results, dir)
	markOwnPackages(report.Results, dir)
	markGoToolModules(report.Results, dir, scope)
	markGoTestModules(report.Results, dir, scope)
	markDetectSecretsBaselines(report.Results, dir)
	report.Provenance = append(report.Provenance, s.provenance(repo, tree, cfg))
	switch {
	case partial && historyErr != nil:
		return report, &plugin.PartialScanError{Report: report,
			Err: errors.Join(fmt.Errorf("run %s %w", s.info.Name, failures), historyErr)}
	case partial:
		return report, &plugin.PartialScanError{Report: report, Err: fmt.Errorf("run %s %w", s.info.Name, failures)}
	case historyErr != nil:
		return report, &plugin.PartialScanError{Report: report, Err: historyErr}
	}
	return report, nil
}

// failedRun is the scan's answer when a run of argsList fails: the failure, with a report naming the
// files left unread beside it where the scanner names them (unreadOnFailure), and the failure alone
// where it names none.
func (s repoScanner) failedRun(dir string, repo plugin.RepositoryTarget, tree git.Tree, cfg plugin.Config, err error) (sarif.Report, error) {
	if s.unreadOnFailure == nil {
		return sarif.Report{}, err
	}
	inputs := s.unreadOnFailure(dir, err)
	if len(inputs) == 0 {
		return sarif.Report{}, err
	}
	for i := range inputs {
		inputs[i].Scanner = s.info.Name
		inputs[i].Repository = repo.Source()
	}
	report := sarif.Report{Tool: s.info.Name, Inputs: inputs,
		Provenance: []sarif.Provenance{s.provenance(repo, tree, cfg)}}
	return report, &plugin.PartialScanError{Report: report, Err: err}
}

// historyFailed is the error of a history pass that did not finish, naming the repository and the
// pass. A tool the kernel killed most often ran out of memory, which on a history pass grows with
// the history, so the error says what lowers it before what was kept.
func historyFailed(scanner, repository string, err error) error {
	advice := ""
	if errors.Is(err, toolexec.ErrKilled) {
		advice = " Run the scan on a machine with more memory, or set `history: false`."
	}
	return fmt.Errorf("run %s over the history of %s: %w.%s Findings in the checkout are reported; "+
		"findings only in its history were not read", scanner, repository, err, advice)
}

// moduleFailures is the error a per-module parser returns for the modules whose runs failed, beside
// the report of the modules whose runs did not. Its message names each failed module's go.mod and
// the run's error, as `over tools/go.mod: exit status 1: …`, and follows `run <scanner>`.
type moduleFailures struct {
	// failed holds one entry per failed module, `over <go.mod>: <error>`.
	failed []string
	// read says at least one module's run wrote a report, so the report returned beside this error
	// holds findings to keep. Without one, the scan read nothing and fails as any other.
	read bool
}

func (e *moduleFailures) Error() string { return strings.Join(e.failed, "; ") }

// provenance is repoProvenance for this scanner's run over tree, with the scanners' configuration
// files the checkout held, and those of them this scanner honored that leave no record of what
// they kept from it.
//
// Recorded while the checkout exists, since nothing after the scan can read it. Each of the files
// can set findings aside or change what a scanner finds, and a change that adds or edits one is
// held to its base the way a change to the descriptor is.
func (s repoScanner) provenance(repo plugin.RepositoryTarget, tree git.Tree, cfg plugin.Config) sarif.Provenance {
	p := repoProvenance(s.info.Name, repo.Source(), tree)
	if tree.Dir == "" {
		return p
	}
	recorded := map[string]bool{}
	record := func(name string) {
		path := filepath.Join(tree.Dir, filepath.FromSlash(name))
		if info, err := os.Stat(path); err != nil || info.IsDir() || recorded[name] {
			return
		}
		if digest, ok := git.TreeDigest(tree.Dir, name); ok {
			p.Detail = append(p.Detail, sarif.Field{Key: sarif.DetailConfigFile + name, Value: digest})
			recorded[name] = true
		}
	}
	for _, name := range git.RootConfig() {
		record(name)
	}
	for _, name := range toolconfig.Files(s.info.Binary, tree.Dir) {
		record(name)
	}
	if s.named != nil {
		for _, file := range s.named(tree.Dir, cfg) {
			if digest, ok := namedDigest(tree, file); ok && !recorded[file.name] {
				p.Detail = append(p.Detail, sarif.Field{Key: sarif.DetailConfigFile + file.name, Value: digest})
				recorded[file.name] = true
			}
		}
	}
	if s.unlisted != nil {
		for _, name := range s.unlisted(tree.Dir, cfg) {
			// A file the scanner reads below the root, such as a .semgrepignore in a subdirectory,
			// sets findings aside as the root's does, so it is held to its base the same way.
			record(name)
			p.Detail = append(p.Detail, sarif.Field{Key: sarif.DetailUnlistedSetAside + name, Value: s.info.Name})
		}
	}
	return p
}

// repoProvenance records which repository this scanner read, and at which commit.
//
// Stamped per scanner rather than once per run because each one checks out independently, so on a
// branch that moves mid-scan they can genuinely see different commits. Recording what each
// actually read is the only honest option; asserting a single revision for the run would be an
// assumption dressed as evidence.
func repoProvenance(scanner, url string, tree git.Tree) sarif.Provenance {
	fields := []sarif.Field{{Key: "repository", Value: url}}
	if tree.Revision != "" {
		fields = append(fields, sarif.Field{Key: "revision", Value: tree.Revision})
	}
	if tree.Dirty > 0 {
		fields = append(fields, sarif.Field{Key: "uncommitted", Value: strconv.Itoa(tree.Dirty)})
	}
	if tree.DirtyUnread != "" {
		fields = append(fields, sarif.Field{Key: "uncommittedUnread", Value: tree.DirtyUnread})
	}
	if tree.WorkingTree {
		fields = append(fields, sarif.Field{Key: "workingTree", Value: "true"})
	}
	return sarif.Provenance{Tool: scanner, Fields: fields}
}

// decode turns the tool's output into a report, via SARIF unless the scanner supplied its own
// parser.
func (s repoScanner) decode(out []byte, dir string, cfg plugin.Config) (sarif.Report, error) {
	if s.parse != nil {
		report, err := s.parse(out, dir, cfg)
		if _, ok := errors.AsType[*moduleFailures](err); ok {
			return report, err
		}
		if err != nil {
			return sarif.Report{}, fmt.Errorf("parse %s output: %w", s.info.Name, err)
		}
		return report, nil
	}
	report, err := sarif.FromSARIF(out)
	if err != nil {
		return sarif.Report{}, fmt.Errorf("parse %s SARIF: %w", s.info.Name, err)
	}
	return report, nil
}

// stripCheckoutDir removes the checkout-directory prefix from any absolute paths embedded in a
// finding message, making messages repo-relative and stable across scans (different temp dirs).
func stripCheckoutDir(dir, msg string) string {
	if dir == "" || msg == "" {
		return msg
	}
	return strings.ReplaceAll(msg, dir+string(filepath.Separator), "")
}

// scopeHistory marks a history pass's results as Historical and keeps those whose path falls
// inside scope.
//
// The checkout can narrow the tree to a component's paths, but git history cannot be narrowed:
// every commit in the repository is walked, including those touching files another component
// owns. Without this, two components sharing a repository each report the other's secrets, and a
// secret rotated by its owner stays open under a component whose team has no way to fix it. A
// result with no path is kept, because nothing about it places it outside the scope and dropping
// it would hide a finding without saying so.
func scopeHistory(results []sarif.Result, dir string, scope git.Scope) []sarif.Result {
	narrowed := len(scope.Paths) > 0 || len(scope.Ignore) > 0
	kept := results[:0]
	for _, r := range results {
		r.Historical = true
		if uri := repoRelPath(dir, r.Location.URI); narrowed && uri != "" && !scope.Contains(uri) {
			continue
		}
		kept = append(kept, r)
	}
	return kept
}

// dropStillInTree removes the history findings that are a credential the tree pass also reported,
// so a secret still in the tree is counted once, as the tree finding, at the path it has now.
//
// A secret committed and never removed is found by both passes. The two copies differ in line and
// message and so in fingerprint, and both would count at the gate as two things to rotate where
// there is one. The tree copy is the one kept: it names the file as the checkout has it.
//
// Two findings are one credential when they share the rule, the repository-relative path and the
// secret itself. The line is left out, because edits above a secret move it between the commit that
// introduced it and the tree. The path is kept in, so a history finding is never folded into a tree
// finding somewhere else: an exclusion written for one path would otherwise silence a copy of the
// credential at another. The secret is kept in, so a value replaced in place at the same path and
// line still reports the old one, which remains readable in history. A result whose secret is
// unknown on either side is never matched, and results the secrets do not line up with are all
// kept: a duplicate reported twice is visible, and a credential dropped as a duplicate is not.
//
// Whether the scanner set the finding aside is kept in too. An allow comment added to the tree
// after the secret was committed covers the line as it is now, and the commit that introduced the
// secret without it is still a finding. Folding that into the suppressed tree copy would record an
// acceptance of a commit nobody marked.
//
// The secrets are compared in memory and written nowhere.
func dropStillInTree(dir string, tree []sarif.Result, treeSecrets []string, hist []sarif.Result, histSecrets []string) []sarif.Result {
	if len(tree) != len(treeSecrets) || len(hist) != len(histSecrets) {
		return hist
	}
	key := func(r sarif.Result, secret string) string {
		return fmt.Sprint(r.RuleID, "\x00", repoRelPath(dir, r.Location.URI), "\x00", secret, "\x00", r.Suppression != nil)
	}
	inTree := make(map[string]bool, len(tree))
	for i, r := range tree {
		if treeSecrets[i] != "" {
			inTree[key(r, treeSecrets[i])] = true
		}
	}
	kept := hist[:0:0]
	for i, r := range hist {
		if histSecrets[i] != "" && inTree[key(r, histSecrets[i])] {
			continue
		}
		kept = append(kept, r)
	}
	return kept
}

// repoRelPath rewrites an absolute finding path that lives under the checkout dir into a path
// relative to it. Already-relative paths, and absolute paths outside the checkout, are left
// unchanged. A leading "file://" scheme is stripped first.
func repoRelPath(dir, uri string) string {
	if uri == "" {
		return uri
	}
	uri = strings.TrimPrefix(uri, "file://")
	if !filepath.IsAbs(uri) {
		return uri
	}
	rel, err := filepath.Rel(dir, uri)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return uri // outside the checkout, leave it alone
	}
	return filepath.ToSlash(rel)
}

// execArgv and execArgvInDir are thin aliases for toolexec.Run, kept so scanner call sites read
// the way they always have. The implementation moved to internal/toolexec when SBOM generation
// needed the same "run it and say what you ran" behavior without being a scanner.
//
// Vars so a test can substitute the exec without arranging binaries on PATH. Which is what makes
// it possible to check that a constructor wired the cache-lock retry, rather than only that the
// retry itself works.
var execArgv = func(ctx context.Context, argv []string) ([]byte, error) {
	return toolexec.Run(ctx, "", argv)
}

var execArgvInDir = func(ctx context.Context, dir string, argv []string) ([]byte, error) {
	return toolexec.Run(ctx, dir, argv)
}

// execArgvInDirWithEnv is execArgvInDir with variables layered over the environment, each "K=V",
// for a tool whose environment differs from one run to the next.
var execArgvInDirWithEnv = func(ctx context.Context, dir string, argv, env []string) ([]byte, error) {
	return toolexec.RunWithEnv(ctx, dir, argv, env)
}

// execArgvCombined runs a tool and reads both streams, for a command whose answer is a message
// rather than a report, several tools write those to stderr.
func execArgvCombined(ctx context.Context, argv []string) ([]byte, error) {
	return toolexec.RunCombined(ctx, "", argv)
}

// newRepoScannerPerModule is newRepoScannerWithParser for a tool that answers per module rather
// than per repository: argsList returns one command per module found, and their outputs are
// concatenated before parse sees them.
func newRepoScannerPerModule(
	info plugin.ScannerInfo,
	argsList func(dir string, entry []string, cfg plugin.Config) [][]string,
	parse func(out []byte, dir string, cfg plugin.Config) (sarif.Report, error),
) repoScanner {
	s := repoScanner{info: info, checkout: git.Checkout, run: execArgvInDir}
	s.argsList = argsList
	s.parse = parse
	return s
}
