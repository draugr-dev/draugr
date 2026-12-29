package scanners

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"go/build"
	"io"
	"io/fs"
	"maps"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"golang.org/x/mod/modfile"

	"github.com/draugr-dev/draugr/internal/english"
	"github.com/draugr-dev/draugr/internal/git"
	"github.com/draugr-dev/draugr/internal/toolexec"
	"github.com/draugr-dev/draugr/internal/tools"
	"github.com/draugr-dev/draugr/pkg/plugin"
	"github.com/draugr-dev/draugr/pkg/sarif"
)

// govulncheckScanner is the scanner name, and the descriptor key that enables it.
const govulncheckScanner = "govulncheck"

// NewGovulncheck returns the govulncheck scanner: reachability analysis for Go modules.
//
// It answers a different question from the other sca scanners. Trivy reads a manifest and says
// which dependencies have known vulnerabilities; govulncheck builds a call graph from the
// packages that are actually in the build and says which of those vulnerabilities this code can
// reach. The two are complementary rather than competing, which is why what this produces is
// folded onto existing findings rather than reported alongside them.
func NewGovulncheck() plugin.Scanner {
	s := newRepoScannerPerModule(
		plugin.ScannerInfo{
			Name:           govulncheckScanner,
			Origin:         "Go team",
			Data:           govulncheckData,
			Reachability:   true,
			Binary:         "govulncheck",
			Controls:       []string{"sca"},
			TargetKinds:    []plugin.TargetKind{plugin.TargetRepository},
			ConfigSchema:   json.RawMessage(noScannerOptions),
			ModuleManifest: "go.mod",
			// govulncheck loads a module's packages with `go`, whose compile processes fill the
			// machine, or the bound each tool runs under where the run limits tool threads, so it
			// takes its turn with every other Go package load.
			Exclusive: plugin.ExclusiveGoPackageLoad,
		},
		govulncheckArgs,
		parseGovulncheck,
	)
	s.cacheVersion = govulncheckCacheVersion
	s.preflight = func(ctx context.Context, _ plugin.Config) error { return govulncheckPreflight(ctx) }
	s.prewarm = refreshGovulnDB
	s.run = onRuntime(s.info.Binary, onBuildGo(onUnloaded(onGoWork(onGoPlatform(inModuleDir(execArgvInDirWithEnv))))))
	s.unreadOnFailure = govulncheckUnfinished
	return s
}

// govulncheckUnfinished names every go.mod a failed govulncheck job was given as unread, with why.
//
// A run that govulncheck started and did not finish, killed or exiting with an error other than a
// load failure (onUnloaded), fails the job, and the job's verdicts go with it: no module of the
// checkout was analyzed, the ones whose runs had finished included. Each is named, so the files
// reachability was never checked for are listed where every other unread file is.
//
// Nothing is named for a run refused before govulncheck started, such as a module newer than its
// build Go (onBuildGo), or a tool that could not start: the job then read nothing of the
// repository, and the report says so of the repository as a whole.
func govulncheckUnfinished(dir string, err error) []sarif.Input {
	_, exited := errors.AsType[*exec.ExitError](err)
	killed := errors.Is(err, toolexec.ErrKilled)
	if !killed && (!exited || errors.Is(err, toolexec.ErrCannotStart)) {
		return nil
	}
	reason := "govulncheck: did not finish, so no Go module here was analyzed"
	switch {
	case errors.Is(err, toolexec.ErrOverMemoryBound):
		reason = "govulncheck: used more memory than --tool-memory allows and was stopped, so no Go module here was analyzed"
	case killed:
		reason = "govulncheck: was killed before it finished, most likely for lack of memory, so no Go module here was analyzed"
	}
	runs, _ := govulncheckPlan(dir)
	var inputs []sarif.Input
	for _, r := range runs {
		gomod := "go.mod"
		if rel, ok := relSlash(dir, r.mod); ok && rel != "." {
			gomod = rel + "/go.mod"
		}
		if !slices.ContainsFunc(inputs, func(in sarif.Input) bool { return in.Path == gomod }) {
			inputs = append(inputs, sarif.Input{Path: gomod, Unread: reason, Analysis: true})
		}
	}
	return inputs
}

// inModuleDir runs govulncheck with the module its argv names (`-C <module>`) as its working
// directory.
//
// govulncheck decides which standard-library advisories apply from `go env GOVERSION`, which it runs
// in its own working directory rather than in the module `-C` names. The go command there picks the
// toolchain from the go.mod, or go.work, it finds, so run from the checkout root the root module's
// `go` line, or no module's at all, would set the standard-library version for every module in the
// repository. Run from the module, it is the Go that module builds with.
func inModuleDir(run func(ctx context.Context, dir string, argv, env []string) ([]byte, error)) func(ctx context.Context, dir string, argv, env []string) ([]byte, error) {
	return func(ctx context.Context, dir string, argv, env []string) ([]byte, error) {
		if i := slices.Index(argv, "-C"); i >= 0 && i+1 < len(argv) {
			dir = argv[i+1]
		}
		return run(ctx, dir, argv, env)
	}
}

// lookRuntime finds a runtime on PATH. A variable so a test can take one off it.
var lookRuntime = exec.LookPath

// onRuntime runs a tool only where the runtime the tool catalog says it runs on is on PATH, and
// otherwise refuses with that runtime named.
//
// The tool's own answer names a symptom or nothing at all. govulncheck loads a module's packages
// with `go`, and with no `go` it reports "no go.mod file" over a module that has one; gosec exits 0
// having analyzed nothing. Checked where the tool runs rather than before the checkout, so a tree
// holding no module, where nothing runs, still reports that it holds none.
func onRuntime(binary string, run func(ctx context.Context, dir string, argv []string) ([]byte, error)) func(ctx context.Context, dir string, argv []string) ([]byte, error) {
	rt := tools.Catalog()[binary].Runtime
	if rt.Binary == "" {
		return run
	}
	return func(ctx context.Context, dir string, argv []string) ([]byte, error) {
		if _, err := lookRuntime(rt.Binary); err != nil {
			return nil, fmt.Errorf("%s needs %s, and no `%s` is on PATH", binary, rt.Name, rt.Binary)
		}
		return run(ctx, dir, argv)
	}
}

// govulncheckCacheVersion is the scanner and database version a cached result was made with.
// Against a local copy the probe reads that copy, so refreshing it invalidates the cache.
// A run that cannot happen, offline with no usable local copy, has no version to key on, and asking
// govulncheck for one without -db would ask vuln.go.dev for the database's date.
func govulncheckCacheVersion(ctx context.Context) string {
	choice := resolveGovulnDB()
	if choice.err != nil {
		return ""
	}
	if choice.url == "" {
		return sharedGovulncheckVersion.version(ctx)
	}
	return localGovulncheckVersion(choice.url).version(ctx)
}

var (
	localVersionMu     sync.Mutex
	localVersionProbes = map[string]*toolVersionProbe{}
)

// localGovulncheckVersion is the version probe for one local database, created on first use.
func localGovulncheckVersion(url string) *toolVersionProbe {
	localVersionMu.Lock()
	defer localVersionMu.Unlock()
	if p, ok := localVersionProbes[url]; ok {
		return p
	}
	p := &toolVersionProbe{
		argv: []string{"govulncheck", "-db", url, "-version"}, extract: govulncheckVersion, run: execArgvCombined,
	}
	localVersionProbes[url] = p
	return p
}

// govulncheckArgs builds one `govulncheck -C <module> -format json <patterns>` per Go module in the
// checkout that holds a package to build (govulncheckModules), the patterns being `./...` unless
// entry narrows them (govulncheckPatterns).
//
// Per module rather than once at the root, because a repository is not required to be one. A
// polyglot repository keeps its Go service in a subdirectory, a monorepo keeps several, and
// running once at the root answers for whichever the root happens to be. Or fails outright when
// the root holds no go.mod, which would fail the whole control for a repository that simply is
// not Go.
//
// No commands when there is no Go module. That is reported rather than passed off as a clean
// result: see the provenance parseGovulncheck writes.
//
// No flag makes it fail on findings, so there is no exit code to neutralize the way Trivy's
// --exit-code 0 does; in JSON mode it reports and exits 0.
//
// Deliberately not -test. Analyzing tests would report vulnerabilities reachable only from code
// that never ships, and the finding a developer cannot act on is the one that teaches them to
// ignore the report.
// -db only for a local copy that passed its checks (resolveGovulnDB). govulncheck reports "No
// vulnerabilities found" and exits 0 against an empty or unreadable database, so a mirror that was
// never populated, or one that went stale, would read as a clean result; the checks are what make
// a local copy safe to pass. Without one, govulncheck queries vuln.go.dev, and a machine with no
// route to it is refused before anything runs.
//
// A module holding code the host does not build that imports a package outside the standard
// library gets a run for each platform that builds it, from the packages holding that code
// (govulncheckPlan).
func govulncheckArgs(dir string, entry []string, _ plugin.Config) [][]string {
	db := resolveGovulnDB().url
	mods := goModuleDirs(dir)
	runs, _ := govulncheckPlan(dir)
	out := make([][]string, 0, len(runs))
	for _, r := range runs {
		argv := []string{"govulncheck", "-C", r.mod}
		if db != "" {
			argv = append(argv, "-db", db)
		}
		argv = append(argv, "-format", "json")
		if r.build == nil {
			out = append(out, append(argv, govulncheckPatterns(dir, r.mod, mods, entry)...))
			continue
		}
		out = append(out, withGoPlatform(append(argv, platformPatterns(r.mod, r.build)...), r.build.Platform))
	}
	return out
}

// govulncheckPlanned is one run of govulncheck govulncheckArgs plans: over a module for the host, or
// for a platform beside it where build is set.
type govulncheckPlanned struct {
	mod   string
	build *platformBuild
}

// govulncheckPlan lists govulncheck's runs over the checkout at dir: each module holding a package
// the host builds (govulncheckModules), and for each Go module a run for every platform of
// analyzedGoPlatforms that builds code of the module the host does not, where that code imports a
// package outside the standard library.
//
// A run for another platform starts from the packages holding that code alone. A path into a
// dependency only that platform takes starts in that code, because the rest of the module builds
// the same everywhere and the host's run has followed it.
//
// Code for another platform that imports only the standard library gets no run: a dependency's
// advisory is what such a run is for, and one on the Go standard library is fixed by the same
// upgrade of Go whatever calls it. It is returned beside the runs, by module, for the caveat
// saying what was not checked (stdlibOnlyInputs).
func govulncheckPlan(dir string) ([]govulncheckPlanned, map[string][]platformBuild) {
	tags := goflagsTags(os.Getenv("GOFLAGS"))
	hosted := govulncheckModules(dir)
	var runs []govulncheckPlanned
	stdlibOnly := map[string][]platformBuild{}
	for _, mod := range goModuleDirs(dir) {
		if slices.Contains(hosted, mod) {
			runs = append(runs, govulncheckPlanned{mod: mod})
		}
		builds := goModulePlatforms(mod, tags, hostGoPlatform).Builds
		for i := range builds {
			if !builds[i].Imports {
				stdlibOnly[mod] = append(stdlibOnly[mod], builds[i])
				continue
			}
			runs = append(runs, govulncheckPlanned{mod: mod, build: &builds[i]})
		}
	}
	return runs, stdlibOnly
}

// platformPatterns are the package patterns of a run for another platform over the module at mod:
// the directories of the packages holding the code only that platform builds.
func platformPatterns(mod string, b *platformBuild) []string {
	var out []string
	for _, d := range b.Dirs {
		rel, ok := relSlash(mod, d)
		if !ok {
			continue
		}
		if rel == "." {
			out = append(out, ".")
			continue
		}
		out = append(out, "./"+rel)
	}
	return out
}

// govulncheckPatterns are the packages one module's run starts from: the ones entry holds, or the
// whole module when entry holds none of them.
//
// Components carved out of one module share its checkout, because a package does not type-check
// without the packages it imports, and each is analyzed from its own code. Run over the whole
// module, govulncheck reports one call path per vulnerable function, so a component whose code
// never makes the call could only be told unknown. Run from the component's own packages, the
// same silence is a sound unreachable, and a call only another component makes is not evidence
// about this one.
//
// entry is repository-relative, as the descriptor writes paths. A path in a nested module belongs
// to that module's run, a directory with no Go package in it starts nothing, and a file starts
// the package it is in. A path holding the whole module, or none of it, leaves `./...`.
func govulncheckPatterns(root, mod string, mods, entry []string) []string {
	whole := []string{"./..."}
	modRel, ok := relSlash(root, mod)
	if !ok || len(entry) == 0 {
		return whole
	}
	var modules []string
	for _, m := range mods {
		if rel, ok := relSlash(root, m); ok {
			modules = append(modules, rel)
		}
	}
	var patterns []string
	for _, e := range entry {
		p := path.Clean(strings.TrimPrefix(filepath.ToSlash(e), "./"))
		if p == "." || p == modRel || (modRel != "." && strings.HasPrefix(modRel, p+"/")) {
			return whole
		}
		if m, ok := git.InnermostModule(p, modules); !ok || m != modRel {
			continue
		}
		inMod := p
		if modRel != "." {
			inMod = strings.TrimPrefix(p, modRel+"/")
		}
		info, err := os.Stat(filepath.Join(root, filepath.FromSlash(p)))
		switch {
		case err != nil:
			continue
		case info.IsDir():
			if holdsGoPackage(filepath.Join(root, filepath.FromSlash(p))) {
				patterns = append(patterns, "./"+inMod+"/...")
			}
		case strings.HasSuffix(p, ".go") && !strings.HasSuffix(p, "_test.go"):
			pkg := path.Dir(inMod)
			if pkg != "." {
				pkg = "./" + pkg
			}
			patterns = append(patterns, pkg)
		}
	}
	if len(patterns) == 0 {
		return whole
	}
	slices.Sort(patterns)
	return slices.Compact(patterns)
}

// relSlash is target relative to root, slash-separated, "." for root itself.
func relSlash(root, target string) (string, bool) {
	rel, err := filepath.Rel(root, target)
	if err != nil || rel == ".." || strings.HasPrefix(rel, "../") {
		return "", false
	}
	return filepath.ToSlash(rel), true
}

// holdsGoPackage reports whether dir, or a directory under it in the same module, holds a Go file
// that is part of a build. A pattern matching no package fails the run, so a directory of
// templates or a frontend is no place to start from.
//
// Part of a build under the build constraints the go command applies by default, on this machine,
// with any `-tags` GOFLAGS sets: a file behind `//go:build tools` or `//go:build ignore`, or one for
// another platform, is not. A module of tool imports alone holds nothing to build, and govulncheck
// fails over it with "no packages matched". Directories `./...` passes by, vendor/, testdata/ and
// any whose name starts with `.` or `_`, are passed by here too.
func holdsGoPackage(dir string) bool {
	ctx := build.Default
	ctx.GOOS, ctx.GOARCH = hostGoPlatform.OS, hostGoPlatform.Arch
	ctx.BuildTags = goflagsTags(os.Getenv("GOFLAGS"))
	found := false
	_ = filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		switch {
		case err != nil:
			return filepath.SkipDir
		case d.IsDir():
			switch d.Name() {
			case "vendor", "testdata", ".git":
				return filepath.SkipDir
			}
			if p != dir {
				if strings.HasPrefix(d.Name(), ".") || strings.HasPrefix(d.Name(), "_") {
					return filepath.SkipDir
				}
				if _, err := os.Stat(filepath.Join(p, "go.mod")); err == nil {
					return filepath.SkipDir
				}
			}
			return nil
		}
		name := d.Name()
		if !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			return nil
		}
		// A file whose constraints cannot be read is counted, so govulncheck runs and says why.
		if match, err := ctx.MatchFile(filepath.Dir(p), name); match || err != nil {
			found = true
			return filepath.SkipAll
		}
		return nil
	})
	return found
}

// goflagsTags reads the build tags a GOFLAGS value sets with `-tags` or `--tags`, comma-separated,
// as the go command reads them.
func goflagsTags(goflags string) []string {
	var tags []string
	for _, f := range strings.Fields(goflags) {
		v, ok := strings.CutPrefix(strings.TrimPrefix(strings.TrimPrefix(f, "-"), "-"), "tags=")
		if !ok || !strings.HasPrefix(f, "-") {
			continue
		}
		tags = nil
		for _, t := range strings.Split(v, ",") {
			if t = strings.TrimSpace(t); t != "" {
				tags = append(tags, t)
			}
		}
	}
	return tags
}

// govulncheckModules lists the modules govulncheck runs over: each one goModuleDirs finds that
// holds a package to build. A module with nothing to build is passed by without a word, because
// there is no code in it for a call graph to start from.
func govulncheckModules(root string) []string {
	var out []string
	for _, mod := range goModuleDirs(root) {
		if holdsGoPackage(mod) {
			out = append(out, mod)
		}
	}
	return out
}

// goModuleDirs lists the directories under root holding a go.mod, outermost first.
//
// Nested modules are still visited: a module inside another is its own build with its own
// dependency graph, and the outer one's analysis says nothing about it. Vendored trees and
// testdata are not. Vendor/ is a copy of somebody else's modules, and testdata is by convention
// not part of the build.
func goModuleDirs(root string) []string {
	var out []string
	_ = filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil //nolint:nilerr // an unreadable directory is not a reason to fail the scan
		}
		if d.IsDir() {
			switch d.Name() {
			case "vendor", "testdata", ".git":
				return filepath.SkipDir
			}
			return nil
		}
		if d.Name() == "go.mod" {
			out = append(out, filepath.Dir(path))
		}
		return nil
	})
	sort.Strings(out)
	return out
}

// govulncheckMessage is one message in govulncheck's output stream.
//
// The stream is concatenated JSON objects rather than one document or one object per line, so it
// is decoded with a streaming decoder in a loop. Each message carries exactly one of these.
type govulncheckMessage struct {
	Config  *govulncheckConfig  `json:"config,omitempty"`
	SBOM    *govulncheckSBOM    `json:"SBOM,omitempty"`
	OSV     *govulncheckOSV     `json:"osv,omitempty"`
	Finding *govulncheckFinding `json:"finding,omitempty"`
	// Unloaded is Draugr's, never govulncheck's: written in place of a run that could not load its
	// module (see onUnloaded), so the stream still holds one run per module.
	Unloaded *govulncheckUnloaded `json:"draugrUnloaded,omitempty"`
}

// govulncheckConfig is the run's own account of what it was able to do.
type govulncheckConfig struct {
	// ScanLevel is "symbol", "package" or "module". Only "symbol" supports a claim that
	// something is unreachable; the others cannot see a call.
	ScanLevel string `json:"scan_level"`
	// ScanMode is "source" or "binary".
	ScanMode string `json:"scan_mode"`
	// ScannerName and ScannerVersion name the govulncheck that wrote the stream, which an imported
	// file is reported under.
	ScannerName    string `json:"scanner_name"`
	ScannerVersion string `json:"scanner_version"`
}

// govulncheckSBOM lists what the analysis actually covered.
//
// The field that makes an unreachable verdict safe to state. A module missing from this list was
// never analyzed for a call path, so a call graph's silence about it is not "nothing reaches it". Why
// it is missing decides the rest. A run that did not load its module wrote no SBOM and looked at
// nothing. A run that loaded cleanly at symbol level lists every module its packages compile, so a
// requirement missing from it is not in the build analyzed, which is shown as evidence and moves
// nothing (notBuiltVerdicts).
type govulncheckSBOM struct {
	// Roots are the packages the run's patterns matched. The module holding them is how a run is
	// matched to the go.mod it came from.
	Roots   []string `json:"roots"`
	Modules []struct {
		Path    string `json:"path"`
		Version string `json:"version"`
	} `json:"modules"`
}

// govulncheckOSV is an advisory the run considered. Most are never referenced by a finding;
// the stream carries the slice of the database that was relevant to the build.
type govulncheckOSV struct {
	ID      string   `json:"id"`
	Summary string   `json:"summary"`
	Aliases []string `json:"aliases"`
	// Affected carries the vulnerable symbols, which are worth reporting whether or not any of
	// them is called: they are what makes an unreachable verdict checkable by hand.
	Affected []struct {
		Package struct {
			Name      string `json:"name"`
			Ecosystem string `json:"ecosystem"`
		} `json:"package"`
		EcosystemSpecific struct {
			Imports []struct {
				Path    string   `json:"path"`
				Symbols []string `json:"symbols"`
			} `json:"imports"`
		} `json:"ecosystem_specific"`
	} `json:"affected"`
}

// govulncheckFinding is one vulnerability at one granularity.
//
// The same advisory is reported more than once, once for the module being in the build, once for
// the vulnerable package being imported, and once per call path when a vulnerable symbol is
// actually called. The three are distinguished only by how much of Trace is filled in, so
// reachability is derived from the set of a vulnerability's findings rather than read off any one
// of them.
type govulncheckFinding struct {
	OSV          string             `json:"osv"`
	FixedVersion string             `json:"fixed_version"`
	Trace        []govulncheckFrame `json:"trace"`
}

// govulncheckFrame is one entry in a finding's trace. Traces are ordered callee first.
type govulncheckFrame struct {
	Module   string `json:"module"`
	Version  string `json:"version"`
	Package  string `json:"package"`
	Function string `json:"function"`
	// Receiver is the receiver's type where the function is a method, "*Writer" for Close on a
	// *Writer. Without it two methods of one name read as the same call.
	Receiver string `json:"receiver"`
	Position *struct {
		Filename string `json:"filename"`
		Line     int    `json:"line"`
	} `json:"position"`
}

// parseGovulncheck converts govulncheck's JSON stream into SARIF results carrying reachability.
//
// One result per (advisory alias, module), because that is the shape the rest of the pipeline
// already speaks: an advisory with three CVEs is three findings to every other scanner, and
// emitting one would leave two of them with no reachability while looking like a complete answer.
func parseGovulncheck(out []byte, dir string, _ plugin.Config) (sarif.Report, error) {
	return parseGovulncheckAt(out, dir, time.Now())
}

// parseGovulncheckAt is parseGovulncheck with the moment of the analysis passed in rather than read
// from the wall clock, so a test can fix the day a verdict is dated.
func parseGovulncheckAt(out []byte, dir string, now time.Time) (sarif.Report, error) {
	var plan []govulncheckPlanned
	var stdlibOnly map[string][]platformBuild
	if dir != "" {
		plan, stdlibOnly = govulncheckPlan(dir)
	}
	if len(out) == 0 {
		// Silence over a tree that holds modules is runs that wrote nothing, not a tree with none.
		if len(plan) > 0 {
			return sarif.Report{}, fmt.Errorf("govulncheck wrote 0 runs for %s", plannedGovulncheckRuns(plan))
		}
		coverage := "no go.mod found, so nothing here carries a verdict"
		if dir != "" && len(goModuleDirs(dir)) > 0 {
			coverage = "no Go package builds here under the default build tags"
		}
		// No module was found, so nothing ran. Reported rather than returned as a clean result:
		// a tree this analyzer could not answer for must not be indistinguishable from one where
		// it looked and found everything unreachable. The findings keep no verdict, which is the
		// honest outcome, and the report says why there is none.
		//
		// Not a claim about the repository. A component scopes a repository by paths, so one
		// repository is scanned as several trees, and this is about the tree it was given. The
		// report prints it only where the analyzer decided nothing at all, so it never sits beside
		// a count of what it decided somewhere else.
		return sarif.Report{
			Tool: govulncheckScanner,
			Provenance: []sarif.Provenance{{
				Tool: govulncheckScanner,
				Fields: []sarif.Field{{
					Key:   "coverage",
					Value: coverage,
				}},
			}},
		}, nil
	}

	msgs, err := decodeGovulncheckStream(out)
	if err != nil {
		return sarif.Report{}, err
	}

	// One run per module, each starting with its config message, and each judged on its own: what
	// one module calls says nothing about another, and a verdict reached over the union of two
	// builds would lend one module's call path to the other's finding.
	manifests := goModuleManifests(dir)
	asOf := now.UTC().Format("2006-01-02")
	runs := splitGovulncheckRuns(msgs)
	// One run per module and platform, as govulncheckArgs ran them. Fewer means a module whose run
	// printed nothing, and its findings would be absent from a report that looks complete.
	if len(plan) > 0 && len(runs) != len(plan) {
		return sarif.Report{}, fmt.Errorf("govulncheck wrote %d runs for %s", len(runs), plannedGovulncheckRuns(plan))
	}
	var inputs []sarif.Input
	var host, other []sarif.Result
	unloaded := unloadedModules(runs, plan)
	for i, run := range runs {
		var build *platformBuild
		if i < len(plan) {
			build = plan[i].build
		}
		// A module that did not load is named as unread, and has no results: its findings keep the
		// band the manifest scanner gave them, with no verdict.
		if u := run[0].Unloaded; u != nil {
			// The host's reason is the one to give: the same go.mod listed again for another
			// platform would replace it, and read as though only that platform failed.
			if u.Platform != "" && i < len(plan) && unloaded[plan[i].mod] {
				continue
			}
			reason := u.Reason
			if u.Platform != "" {
				reason = strings.Replace(reason, "govulncheck: ", "govulncheck for "+u.Platform+": ", 1)
			}
			inputs = append(inputs, sarif.Input{Path: u.GoMod, Unread: reason, Analysis: true})
			continue
		}
		// The same holds for its runs for other platforms when the host's did not load: a verdict
		// from another platform's build would rank the module's findings on code the host's build,
		// never analyzed, may not hold.
		if i < len(plan) && unloaded[plan[i].mod] {
			continue
		}
		rs := govulncheckRunResults(run, manifests, asOf)
		if build == nil {
			host = append(host, rs...)
			continue
		}
		for j := range rs {
			reach := *rs[j].Reachability
			reach.Platforms = []string{build.Platform.String()}
			rs[j].Reachability = &reach
		}
		other = append(other, rs...)
	}
	results := withPlatformVerdicts(host, other)
	if len(plan) > 0 {
		withAnalyzedBuilds(dir, results, plan, runs)
	}
	inputs = append(inputs, stdlibOnlyInputs(dir, stdlibOnly)...)
	var notBuilt []sarif.PackageVerdict
	if len(plan) > 0 {
		notBuilt = notBuiltVerdicts(dir, plan, runs, asOf)
	}
	return sarif.Report{Tool: govulncheckScanner, Results: results, Inputs: inputs, PackageVerdicts: notBuilt,
		Provenance: []sarif.Provenance{{
			Tool:   govulncheckScanner,
			Fields: []sarif.Field{{Key: "database", Value: resolveGovulnDB().describe()}},
		}}}, nil
}

// moduleBuild is what govulncheck's runs over one module read of its build, gathered across the
// runs for the machine's own platform and for the others beside it.
type moduleBuild struct {
	// clean says every run over the module loaded it and analyzed it at symbol level, and wrote the
	// SBOM that lists what it compiled.
	clean bool
	// platforms are the platforms the runs built for, the machine's own first.
	platforms []string
	// built are the module paths in any run's SBOM.
	built map[string]bool
}

// notBuiltVerdicts gives each requirement of a module's go.mod that no run over the module compiled
// the state sarif.ReachabilityNotBuilt, located at that go.mod. runs are the runs plan planned, in
// the same order.
//
// govulncheck's SBOM lists the module of every package the run loaded, the dependencies those
// packages import included, so after a run that loaded cleanly it is the build analyzed. A
// requirement missing from it is compiled into none of the packages analyzed. govulncheck reports
// advisories only for the modules in its SBOM, so a finding on such a requirement comes from a
// manifest scanner, and the evidence travels beside the results for the engine to move onto it.
//
// It is evidence shown beside the finding and moves no band. The platforms analyzed may not be all
// the platforms the module ships for, and a requirement compiled only for one of the others is in
// that binary. Even so, a requirement is marked only where the reading of the build analyzed is
// certain, because a mark that misstates the build is wrong evidence:
//
//   - Every run over the module, for every platform, loaded it at symbol level and wrote an SBOM. A
//     run that failed to load analyzed nothing, and its module keeps the unread-files caveat and no
//     verdict.
//   - The requirement is in no run's SBOM, for any platform, so a module only another platform's
//     code compiles is not marked.
//   - Nothing replaces it. The SBOM names a replaced module by its replacement, so a replaced
//     requirement would read as missing while it is built. The go.mod's replace directives are read,
//     and those of the go.work governing the module where the workspace uses it.
//   - The go.mod, and that go.work, can be read and parsed.
func notBuiltVerdicts(dir string, plan []govulncheckPlanned, runs [][]govulncheckMessage, asOf string) []sarif.PackageVerdict {
	order, builds := moduleBuilds(plan, runs)
	tags := goflagsTags(os.Getenv("GOFLAGS"))
	var out []sarif.PackageVerdict
	for _, mod := range order {
		b := builds[mod]
		if !b.clean {
			continue
		}
		gomod, ok := relSlash(dir, filepath.Join(mod, "go.mod"))
		if !ok {
			continue
		}
		required, ok := unreplacedRequirements(dir, mod)
		if !ok {
			continue
		}
		for _, path := range required {
			if b.built[path] {
				continue
			}
			out = append(out, sarif.PackageVerdict{Path: gomod, Package: path, Reachability: sarif.Reachability{
				State:    sarif.ReachabilityNotBuilt,
				Analyzer: govulncheckScanner,
				Method:   sarif.MethodNotBuilt,
				AsOf:     asOf,
				Build:    &sarif.AnalyzedBuild{Platforms: slices.Clone(b.platforms), Tags: slices.Clone(tags)},
			}})
		}
	}
	return out
}

// withAnalyzedBuilds gives each unreachable verdict in results the build its module was analyzed
// over: the platforms govulncheck ran for, the machine's own first, and the build tags set. A call
// graph covers the build it compiled, so a verdict of no path is a claim about those platforms, and
// the report names them beside the band it lowered.
func withAnalyzedBuilds(dir string, results []sarif.Result, plan []govulncheckPlanned, runs [][]govulncheckMessage) {
	_, builds := moduleBuilds(plan, runs)
	byManifest := map[string][]string{}
	for mod, b := range builds {
		if gomod, ok := relSlash(dir, filepath.Join(mod, "go.mod")); ok {
			byManifest[gomod] = b.platforms
		}
	}
	tags := goflagsTags(os.Getenv("GOFLAGS"))
	for i := range results {
		r := results[i].Reachability
		if r == nil || r.State != sarif.ReachabilityUnreachable {
			continue
		}
		platforms, ok := byManifest[results[i].Location.URI]
		if !ok {
			continue
		}
		reach := *r
		reach.Build = &sarif.AnalyzedBuild{Platforms: slices.Clone(platforms), Tags: slices.Clone(tags)}
		results[i].Reachability = &reach
	}
}

// moduleBuilds gathers, per module, what govulncheck's runs over it read of its build, with the
// modules in the order plan first names them. runs are the runs plan planned, in the same order.
func moduleBuilds(plan []govulncheckPlanned, runs [][]govulncheckMessage) ([]string, map[string]*moduleBuild) {
	var order []string
	builds := map[string]*moduleBuild{}
	for i, run := range runs {
		if i >= len(plan) {
			break
		}
		mod := plan[i].mod
		b, ok := builds[mod]
		if !ok {
			b = &moduleBuild{clean: true, built: map[string]bool{}}
			builds[mod] = b
			order = append(order, mod)
		}
		platform := hostGoPlatform.String()
		if plan[i].build != nil {
			platform = plan[i].build.Platform.String()
		}
		// A platform whose run did not load the module analyzed nothing, so it is not named as built.
		if run[0].Unloaded == nil && !slices.Contains(b.platforms, platform) {
			b.platforms = append(b.platforms, platform)
		}
		scanLevel, sbom := "", false
		for _, m := range run {
			switch {
			case m.Unloaded != nil:
				b.clean = false
			case m.Config != nil:
				scanLevel = m.Config.ScanLevel
			case m.SBOM != nil:
				sbom = true
				for _, built := range m.SBOM.Modules {
					b.built[built.Path] = true
				}
			}
		}
		if scanLevel != "symbol" || !sbom {
			b.clean = false
		}
	}
	return order, builds
}

// unreplacedRequirements are the module paths the go.mod of the module at mod requires, in the
// checkout at root, less any a replace directive names: the go.mod's own, and those of the go.work
// governing the module where the workspace uses it. False where either file cannot be read or
// parsed, which marks nothing.
func unreplacedRequirements(root, mod string) ([]string, bool) {
	path := filepath.Join(mod, "go.mod")
	raw, err := os.ReadFile(path) // #nosec G304 -- a go.mod inside the checkout
	if err != nil {
		return nil, false
	}
	// Parse rather than ParseLax, which drops replace directives as a dependency's go.mod would.
	mf, err := modfile.Parse(path, raw, nil)
	if err != nil {
		return nil, false
	}
	replaced := map[string]bool{}
	for _, r := range mf.Replace {
		replaced[r.Old.Path] = true
	}
	if work := governingGoWork(root, mod); work != "" {
		raw, err := os.ReadFile(work) // #nosec G304 -- the go.work governing a module in the checkout, or the one GOWORK names
		if err != nil {
			return nil, false
		}
		wf, err := modfile.ParseWork(work, raw, nil)
		if err != nil {
			return nil, false
		}
		if usesModule(wf, filepath.Dir(work), mod) {
			for _, r := range wf.Replace {
				replaced[r.Old.Path] = true
			}
		}
	}
	var out []string
	for _, r := range mf.Require {
		if !replaced[r.Mod.Path] && !slices.Contains(out, r.Mod.Path) {
			out = append(out, r.Mod.Path)
		}
	}
	return out, true
}

// plannedGovulncheckRuns says what govulncheckPlan planned, for the error of a count of runs that
// does not match it: "2 modules", or "2 modules and 1 run for another platform".
func plannedGovulncheckRuns(plan []govulncheckPlanned) string {
	mods := 0
	for _, r := range plan {
		if r.build == nil {
			mods++
		}
	}
	said := english.Count(mods, "module")
	if other := len(plan) - mods; other > 0 {
		said += " and " + english.Count(other, "run") + " for another platform"
	}
	return said
}

// withPlatformVerdicts folds the verdicts of runs for platforms beside the host into the host's,
// one result per advisory identifier, module and go.mod.
//
// A call into a vulnerable function from code only another platform builds makes the finding
// reachable, whatever the host's run said: that code ships in that platform's build. A call into a
// module whose advisory names no function replaces the host's verdict that nothing calls it, for the
// same reason. Otherwise the
// host's verdict stands, because it is over the whole module and a platform's run starts from part
// of it. A finding the host's run did not report, in a module only another platform's code
// imports, takes that platform's verdict. Each verdict from a platform's run names it.
func withPlatformVerdicts(host, other []sarif.Result) []sarif.Result {
	key := func(r sarif.Result) string {
		name := ""
		if r.Package != nil {
			name = r.Package.Name
		}
		return r.RuleID + "\x00" + name + "\x00" + r.Location.URI
	}
	out := slices.Clone(host)
	at := make(map[string]int, len(out))
	for i, r := range out {
		at[key(r)] = i
	}
	for _, r := range other {
		k := key(r)
		i, ok := at[k]
		if !ok {
			at[k] = len(out)
			out = append(out, r)
			continue
		}
		had, got := out[i].Reachability, r.Reachability
		switch {
		case got.State != sarif.ReachabilityReachable && len(got.UsedFrom) == 0:
		case got.StrongerThan(had):
			out[i] = r
		case len(had.Platforms) > 0 && !had.StrongerThan(got):
			// Reachable, or used, on two platforms beside the host: the verdict names both.
			both := *had
			both.Platforms = append(slices.Clone(had.Platforms), got.Platforms...)
			out[i].Reachability = &both
		}
	}
	return out
}

// stdlibOnlyInputs names each go.mod whose module holds code only another platform builds that
// imports nothing outside the standard library, which govulncheck did not check for advisories on
// the Go standard library (govulncheckPlan). Relative to the checkout at dir.
func stdlibOnlyInputs(dir string, stdlibOnly map[string][]platformBuild) []sarif.Input {
	mods := slices.Sorted(maps.Keys(stdlibOnly))
	var out []sarif.Input
	for _, mod := range mods {
		rel, ok := relSlash(dir, filepath.Join(mod, "go.mod"))
		if !ok {
			continue
		}
		var names []string
		files := map[string]bool{}
		for _, b := range stdlibOnly[mod] {
			names = append(names, b.Platform.String())
			for f := range b.Files {
				files[f] = true
			}
		}
		out = append(out, sarif.Input{Path: rel, Unread: stdlibOnlyReason(names, len(files)), Analysis: true})
	}
	return out
}

// stdlibOnlyReason is why govulncheck did not check a module's code for other platforms, in the
// words the caveat prints beside its go.mod: "Go standard-library advisories not checked for
// windows/amd64-only code · 2 files", the files being that code. Short enough for the console's
// reason column with one platform.
func stdlibOnlyReason(platforms []string, files int) string {
	only := make([]string, len(platforms))
	for i, p := range platforms {
		only[i] = p + "-only"
	}
	return fmt.Sprintf("Go standard-library advisories not checked for %s code · %s",
		strings.Join(only, " or "), english.Count(files, "file"))
}

// unloadedModules are the modules of plan whose run for the host did not load. A run for another
// platform covers only the packages with code for it, so the host's run is the one that analyzes
// the module, and without it a module has no verdict.
func unloadedModules(runs [][]govulncheckMessage, plan []govulncheckPlanned) map[string]bool {
	unloaded := map[string]bool{}
	for i, run := range runs {
		if i < len(plan) && plan[i].build == nil && run[0].Unloaded != nil {
			unloaded[plan[i].mod] = true
		}
	}
	return unloaded
}

// splitGovulncheckRuns divides a concatenated stream into one slice per govulncheck run. Each run
// opens with a config message, or is a module that did not load; anything before the first belongs
// to a run of its own.
func splitGovulncheckRuns(msgs []govulncheckMessage) [][]govulncheckMessage {
	var runs [][]govulncheckMessage
	for _, m := range msgs {
		if m.Config != nil || m.Unloaded != nil || len(runs) == 0 {
			runs = append(runs, nil)
		}
		runs[len(runs)-1] = append(runs[len(runs)-1], m)
	}
	return runs
}

// govulncheckRunResults turns one module's run into results located at that module's go.mod.
func govulncheckRunResults(run []govulncheckMessage, manifests map[string]string, asOf string) []sarif.Result {
	var scanLevel string
	manifest := "go.mod"
	analyzed := map[string]bool{}
	advisories := map[string]*govulncheckOSV{}
	byVuln := map[govulncheckKey][]govulncheckFinding{}
	for _, m := range run {
		switch {
		case m.Config != nil:
			scanLevel = m.Config.ScanLevel
		case m.SBOM != nil:
			for _, mod := range m.SBOM.Modules {
				analyzed[mod.Path] = true
			}
			if path, ok := govulncheckManifest(m.SBOM.Roots, manifests); ok {
				manifest = path
			}
		case m.OSV != nil:
			advisories[m.OSV.ID] = m.OSV
		case m.Finding != nil && len(m.Finding.Trace) > 0:
			// The vulnerable module is the deepest frame, and traces are callee first.
			key := govulncheckKey{OSV: m.Finding.OSV, Module: m.Finding.Trace[0].Module}
			byVuln[key] = append(byVuln[key], *m.Finding)
		}
	}
	results := make([]sarif.Result, 0, len(byVuln))
	for _, key := range sortedGovulncheckKeys(byVuln) {
		for _, r := range govulncheckResults(key, byVuln[key], advisories[key.OSV], analyzed, scanLevel, asOf) {
			r.Location.URI = manifest
			results = append(results, r)
		}
	}
	return results
}

// govulncheckManifest finds the go.mod of the module a run analyzed, from the packages it matched.
//
// A root is a package, and equals its module's path only when the package sits at the module
// root. Commands under cmd/ or a directory per binary do not, so a root is matched to the
// longest module path that contains it. The longest, because a nested module's path extends
// the outer module's, and the outer one also contains every package of the nested one.
func govulncheckManifest(roots []string, manifests map[string]string) (string, bool) {
	for _, root := range roots {
		best := ""
		for mod := range manifests {
			if (root == mod || strings.HasPrefix(root, mod+"/")) && len(mod) > len(best) {
				best = mod
			}
		}
		if best != "" {
			return manifests[best], true
		}
	}
	return "", false
}

// goModuleManifests maps each module path under root to its go.mod, relative to root.
func goModuleManifests(root string) map[string]string {
	out := map[string]string{}
	if root == "" {
		return out
	}
	for _, dir := range goModuleDirs(root) {
		path := filepath.Join(dir, "go.mod")
		name := goModulePath(path)
		rel, err := filepath.Rel(root, path)
		if name == "" || err != nil {
			continue
		}
		out[name] = filepath.ToSlash(rel)
	}
	return out
}

// goModulePath reads the module path a go.mod declares, or "" if it declares none.
func goModulePath(gomod string) string {
	raw, err := os.ReadFile(gomod) // #nosec G304 -- a go.mod inside the checkout
	if err != nil {
		return ""
	}
	for _, line := range strings.Split(string(raw), "\n") {
		fields := strings.Fields(line)
		if len(fields) >= 2 && fields[0] == "module" {
			return strings.Trim(fields[1], `"`)
		}
	}
	return ""
}

// govulncheckKey identifies a vulnerability in a module. Both halves are needed: one advisory can
// affect more than one module, and one module has more than one advisory.
type govulncheckKey struct {
	OSV    string
	Module string
}

// sortedGovulncheckKeys orders the keys so a run produces the same report twice.
func sortedGovulncheckKeys(m map[govulncheckKey][]govulncheckFinding) []govulncheckKey {
	keys := make([]govulncheckKey, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		if keys[i].OSV != keys[j].OSV {
			return keys[i].OSV < keys[j].OSV
		}
		return keys[i].Module < keys[j].Module
	})
	return keys
}

// decodeGovulncheckStream reads the concatenated JSON objects govulncheck writes.
func decodeGovulncheckStream(out []byte) ([]govulncheckMessage, error) {
	dec := json.NewDecoder(strings.NewReader(string(out)))
	var msgs []govulncheckMessage
	for {
		var m govulncheckMessage
		err := dec.Decode(&m)
		if errors.Is(err, io.EOF) {
			return msgs, nil
		}
		if err != nil {
			return nil, fmt.Errorf("decode govulncheck output: %w", err)
		}
		msgs = append(msgs, m)
	}
}

// govulncheckResults turns one vulnerability in one module into a result per identifier it is
// known by.
func govulncheckResults(
	key govulncheckKey,
	findings []govulncheckFinding,
	advisory *govulncheckOSV,
	analyzed map[string]bool,
	scanLevel string,
	asOf string,
) []sarif.Result {
	reach := &sarif.Reachability{
		State:    govulncheckState(findings, key.Module, analyzed, scanLevel),
		Analyzer: govulncheckScanner,
		Method:   sarif.MethodCallGraph,
		Symbols:  govulncheckSymbols(advisory, key.Module),
		AsOf:     asOf,
	}
	if reach.State == sarif.ReachabilityReachable {
		reach.Paths = govulncheckPaths(findings)
		if !namesWhere(advisory, key.Module) {
			// govulncheck counts every function of the module as vulnerable here, so a route it found
			// shows that the module is used, and nothing about where the flaw is.
			reach.State, reach.Reason = sarif.ReachabilityUnknown, usedNoFunctionNamed
			for _, p := range reach.Paths {
				if file := p.EntryFile(); !slices.Contains(reach.UsedFrom, file) {
					reach.UsedFrom = append(reach.UsedFrom, file)
				}
			}
			slices.Sort(reach.UsedFrom)
			reach.Paths = nil
		}
	}

	pkg := &sarif.Package{
		Name:         key.Module,
		Version:      govulncheckModuleVersion(findings),
		FixedVersion: strings.TrimPrefix(govulncheckFixedVersion(findings), "v"),
		Ecosystem:    "gomod",
	}
	pkg.PURL = govulncheckPURL(pkg.Name, pkg.Version)

	var results []sarif.Result
	for _, id := range govulncheckIdentifiers(key.OSV, advisory) {
		results = append(results, sarif.Result{
			Tool:   govulncheckScanner,
			RuleID: id,
			// The Go vulnerability database publishes no severity, so there is none to report.
			// Absent, this normalizes to warning; where another scanner rated the same finding,
			// the fold keeps that scanner's rating rather than replacing it with this one.
			Level:        sarif.LevelWarning,
			Message:      govulncheckMessageText(key, advisory, reach),
			Location:     sarif.Location{URI: "go.mod"},
			Package:      pkg,
			Reachability: reach,
			Aliases:      govulncheckAliases(id, key.OSV, advisory),
		})
	}
	return results
}

// usedNoFunctionNamed is the reason on a finding whose module the program calls into and whose
// advisory names no function.
const usedNoFunctionNamed = "module used, the advisory names no function"

// namesWhere reports whether the advisory says where in the module the flaw is: the functions, or a
// package with none named.
//
// A package with no function is the database's own claim about the whole package. "If omitted, any
// program which imports this package will be marked vulnerable" (internal/osv/osv.go in
// golang.org/x/vuln), so a call into it is a call into what the advisory describes. An entry with no
// package either, which a record copied from another database and not reviewed commonly has, locates
// nothing. True where the run printed no advisory, since nothing then shows that it names none.
func namesWhere(advisory *govulncheckOSV, module string) bool {
	if advisory == nil {
		return true
	}
	listed := false
	for _, aff := range advisory.Affected {
		if aff.Package.Name != module {
			continue
		}
		if len(aff.EcosystemSpecific.Imports) > 0 {
			return true
		}
		listed = true
	}
	return !listed
}

// govulncheckAliases are the identifiers of the advisory a finding was reported from, other than
// the rule id: the Go id first, then the advisory's aliases as the Go vulnerability database lists
// them.
//
// The entry govulncheck printed is one record with one affected range, so its identifiers name the
// flaw this finding is about. A scanner reading the Go database reports a flaw with no CVE under
// its Go id, where this finding carries the GitHub advisory id, and correlation and the verdict's
// fold match that copy through these.
func govulncheckAliases(rule, osvID string, advisory *govulncheckOSV) []string {
	ids := []string{osvID}
	if advisory != nil {
		ids = append(ids, advisory.Aliases...)
	}
	var out []string
	for _, id := range ids {
		if id != "" && id != rule && !slices.Contains(out, id) {
			out = append(out, id)
		}
	}
	return out
}

// govulncheckState decides the verdict, and refuses to state the strong one without grounds.
//
// Reachable is a positive observation and needs nothing else: a call path was found. Unreachable
// is a claim about absence, and absence is only meaningful if something looked, so it requires
// both that the run was analyzing symbols and that this module was in what it analyzed. Anything
// else is unknown, which is the honest answer and the one that keeps a report from implying a
// check that never ran.
func govulncheckState(findings []govulncheckFinding, module string, analyzed map[string]bool, scanLevel string) sarif.ReachabilityState {
	for _, f := range findings {
		for _, frame := range f.Trace {
			if frame.Function != "" {
				return sarif.ReachabilityReachable
			}
		}
	}
	if scanLevel == "symbol" && analyzed[module] {
		return sarif.ReachabilityUnreachable
	}
	return sarif.ReachabilityUnknown
}

// govulncheckPaths converts the traces that reached a symbol into call paths, reversed.
//
// govulncheck orders a trace callee first, the vulnerable function, then whatever called it.
// Reversing it puts this project's own code at the top, which is the order a reader follows.
//
// Shortest first, and in one order between runs: govulncheck lists the same paths in a different
// order each time, and two reports of one commit would differ by it.
func govulncheckPaths(findings []govulncheckFinding) []sarif.CallPath {
	var paths []sarif.CallPath
	for _, f := range findings {
		if !govulncheckCalled(f) {
			continue
		}
		frames := make([]sarif.CallFrame, 0, len(f.Trace))
		for i := len(f.Trace) - 1; i >= 0; i-- {
			t := f.Trace[i]
			if t.Function == "" {
				continue
			}
			frame := sarif.CallFrame{Function: govulncheckFunction(t), Package: t.Package, Module: t.Module}
			if t.Position != nil {
				frame.File, frame.Line = t.Position.Filename, t.Position.Line
			}
			frames = append(frames, frame)
		}
		if len(frames) > 0 {
			paths = append(paths, sarif.CallPath{Frames: frames})
		}
	}
	slices.SortFunc(paths, func(a, b sarif.CallPath) int {
		return cmp.Or(cmp.Compare(len(a.Frames), len(b.Frames)), strings.Compare(fmt.Sprint(a.Frames), fmt.Sprint(b.Frames)))
	})
	return paths
}

// govulncheckFunction is a frame's function as Go qualifies it: the receiver's type and the method
// for a method (Writer.Close), the name alone otherwise.
func govulncheckFunction(t govulncheckFrame) string {
	if t.Receiver == "" {
		return t.Function
	}
	return strings.TrimPrefix(t.Receiver, "*") + "." + t.Function
}

// govulncheckCalled reports whether a finding names a called symbol.
func govulncheckCalled(f govulncheckFinding) bool {
	for _, t := range f.Trace {
		if t.Function != "" {
			return true
		}
	}
	return false
}

// govulncheckSymbols lists the vulnerable functions the advisory names for this module.
func govulncheckSymbols(advisory *govulncheckOSV, module string) []string {
	if advisory == nil {
		return nil
	}
	seen := map[string]bool{}
	var out []string
	for _, aff := range advisory.Affected {
		if aff.Package.Name != module {
			continue
		}
		for _, imp := range aff.EcosystemSpecific.Imports {
			for _, sym := range imp.Symbols {
				qualified := sym
				if imp.Path != "" {
					qualified = imp.Path + "." + sym
				}
				if !seen[qualified] {
					seen[qualified] = true
					out = append(out, qualified)
				}
			}
		}
	}
	sort.Strings(out)
	return out
}

// govulncheckIdentifiers lists every identifier this advisory should be reported under.
//
// The CVEs where there are any, for the reason retire.js picks the same way: a CVE is what a reader
// can look up, what an exclusion is most likely written against, and what every other scanner and
// every exploitability feed keys on. An advisory with several CVEs becomes several findings,
// because that is how the manifest scanners report it.
//
// Without a CVE, the GitHub advisory ids, which are what Trivy and Grype report the same flaw
// under. Reported under the Go id, this finding would not match their copies, so the verdict would
// not reach them, they would be ranked without it, and the flaw would be counted twice. The Go id
// is used only for an advisory with neither a CVE nor a GitHub id.
func govulncheckIdentifiers(osvID string, advisory *govulncheckOSV) []string {
	if advisory == nil {
		return []string{osvID}
	}
	for _, prefix := range []string{"CVE-", "GHSA-"} {
		if ids := aliasesWith(advisory.Aliases, prefix); len(ids) > 0 {
			return ids
		}
	}
	return []string{osvID}
}

// aliasesWith returns the aliases starting with prefix, deduplicated and sorted.
func aliasesWith(aliases []string, prefix string) []string {
	var out []string
	seen := map[string]bool{}
	for _, alias := range aliases {
		if strings.HasPrefix(strings.ToUpper(alias), prefix) && !seen[alias] {
			seen[alias] = true
			out = append(out, alias)
		}
	}
	sort.Strings(out)
	return out
}

// govulncheckModuleVersion reports the vulnerable module's version, read from the trace frame
// that names it.
func govulncheckModuleVersion(findings []govulncheckFinding) string {
	for _, f := range findings {
		for _, t := range f.Trace {
			if t.Version != "" {
				return t.Version
			}
		}
	}
	return ""
}

// govulncheckFixedVersion reports the first release that resolves the finding, when there is one.
func govulncheckFixedVersion(findings []govulncheckFinding) string {
	for _, f := range findings {
		if f.FixedVersion != "" {
			return f.FixedVersion
		}
	}
	return ""
}

// govulncheckPURL builds a Go module package URL.
//
// The module path keeps its case: Go module paths are case-sensitive, and lowercasing would make
// pkg:golang/github.com/Masterminds/semver a different package from the one that was scanned.
func govulncheckPURL(module, version string) string {
	if module == "" {
		return ""
	}
	purl := "pkg:golang/" + module
	if version != "" {
		purl += "@" + version
	}
	return purl
}

// govulncheckMessageText describes the finding, leading with the advisory's own summary and
// naming the Go advisory id, which the rule id drops in favor of the CVE.
func govulncheckMessageText(key govulncheckKey, advisory *govulncheckOSV, reach *sarif.Reachability) string {
	summary := ""
	if advisory != nil {
		summary = advisory.Summary
	}
	if summary == "" {
		summary = "vulnerability in " + key.Module
	}
	var b strings.Builder
	b.WriteString(key.Module)
	b.WriteString(": ")
	b.WriteString(summary)
	b.WriteString(" (")
	b.WriteString(key.OSV)
	b.WriteString(")")
	switch reach.State {
	case sarif.ReachabilityReachable:
		b.WriteString(", reachable: ")
		b.WriteString(govulncheckPathSummary(reach.Paths))
	case sarif.ReachabilityUnreachable:
		b.WriteString(govulncheckNeverCalled)
	case sarif.ReachabilityUnknown:
		b.WriteString(", reachability not determined")
		if reach.Reason != "" {
			b.WriteString(": " + reach.Reason)
		}
	}
	return b.String()
}

// govulncheckNeverCalled closes the message of a finding govulncheck found unreachable.
const govulncheckNeverCalled = ", the vulnerable code is never called"

// govulncheckPathSummary renders the shortest call path as one line, which is what a reader needs
// before deciding whether to open the full evidence.
func govulncheckPathSummary(paths []sarif.CallPath) string {
	shortest, ok := sarif.ShortestCallPath(paths)
	if !ok {
		return "a call path exists"
	}
	return shortest.String()
}
