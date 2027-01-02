package scanners

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"

	"github.com/draugr-dev/draugr/internal/netpolicy"
	"github.com/draugr-dev/draugr/internal/toolexec"

	"github.com/draugr-dev/draugr/pkg/plugin"
	"github.com/draugr-dev/draugr/pkg/sarif"
)

// semgrepDefaultRuleset is the OSS default rule pack, used when no ruleset is configured.
const semgrepDefaultRuleset = "p/default"

// semgrepConfigSchema is the JSON Schema for Semgrep's Saga config (controllers.sast.semgrep): the
// ruleset, and how a GitHub Actions shell-injection finding whose values only people with write
// access set is ranked (see markWriteAccess). additionalProperties:false rejects mistyped keys.
const semgrepConfigSchema = `{
  "type": "object",
  "additionalProperties": false,
  "properties": {
    "config": {
      "type": "string",
      "default": "p/default",
      "description": "Ruleset to run: a Semgrep registry ref (e.g. p/owasp-top-ten), a URL, or a rules file or directory on disk, resolved relative to where Draugr runs. Defaults to p/default."
    },
    "writeAccessInputs": {
      "type": "string",
      "default": "lower",
      "anyOf": [
        { "const": "lower", "description": "Rank such a finding P4 and mark it write access only. The default." },
        { "const": "report", "description": "Keep the band its severity gives." }
      ],
      "description": "How a GitHub Actions run-shell-injection finding is ranked where only people with write access to the repository set every value its step inserts: the event's name, the kind of ref, and inputs of a workflow dispatched by hand."
    }
  }
}`

// NewSemgrep returns a Scanner that runs Semgrep over a checked-out repository for static
// application security testing (SAST). It serves the "sast" control.
func NewSemgrep() plugin.Scanner {
	s := newRepoScanner(
		plugin.ScannerInfo{
			Name:         "semgrep",
			Origin:       "semgrep",
			Data:         semgrepData,
			Binary:       "semgrep",
			Controls:     []string{"sast"},
			TargetKinds:  []plugin.TargetKind{plugin.TargetRepository},
			ConfigSchema: json.RawMessage(semgrepConfigSchema),
		},
		semgrepArgs,
	)
	s.cacheVersion = sharedSemgrepVersion.version
	// The scan asks semgrep.dev whether a newer Semgrep exists, separately from --metrics=off and
	// separately from the rule pack it fetches. A version check is not part of scanning, and a run
	// that has said it has no network should not make one.
	s.run = withSemgrepJobs(withSemgrepJSON(runSemgrepInDir))
	s.parse = parseSemgrep
	s.preflight = semgrepPreflight
	s.settingFiles = semgrepSettingFiles
	s.unlisted = semgrepUnlisted
	s.named = semgrepIncluded
	return s
}

// withSemgrepJobs gives a Semgrep run the `--jobs` semgrepJobs chooses, and leaves a run it chooses
// none for to Semgrep's own default.
func withSemgrepJobs(run func(ctx context.Context, dir string, argv []string) ([]byte, error)) func(context.Context, string, []string) ([]byte, error) {
	return func(ctx context.Context, dir string, argv []string) ([]byte, error) {
		if jobs, ok := semgrepJobs(ctx, runtime.GOMAXPROCS(0)); ok && len(argv) > 2 {
			argv = slices.Insert(slices.Clone(argv), 2, "--jobs", strconv.Itoa(jobs))
		}
		return run(ctx, dir, argv)
	}
}

// semgrepJobs is the --jobs of a Semgrep run under ctx on a machine with cpus CPUs, and false where
// the run keeps Semgrep's own default.
//
// Semgrep starts round(0.85 × min(16, CPUs)) analysis processes, counting the CPUs it can see and not
// what else is running, and stops analyzing a function after a fixed wall-clock time. Four runs at
// once on 16 CPUs then hold 56 processes, finish less of each file, and report fewer findings,
// different ones from one scan to the next. Each run of several gets `--jobs` at the CPUs divided
// among them, at least 1 and never more than Semgrep's own default. A run alone gets the number
// semgrepAlone measured for this many CPUs, and keeps the default on any other.
//
// A run whose operator asked to share worker pools (toolexec.SharesWorkers) gets its job's share
// of the bound instead (toolexec.Workers), which the jobs running at once of every scanner divide
// among them. Semgrep is not a Go program, so GOMAXPROCS, which bounds the Go tools, does not reach
// it.
func semgrepJobs(ctx context.Context, cpus int) (int, bool) {
	if toolexec.SharesWorkers(ctx) {
		return toolexec.Workers(ctx, semgrepDefaultJobs(cpus)), true
	}
	if n := plugin.Sharers(ctx); n > 1 {
		return semgrepShare(cpus, n), true
	}
	jobs, ok := semgrepAlone[cpus]
	return jobs, ok
}

// semgrepAlone is the --jobs of a run alone, by the CPUs Draugr may use. Semgrep's processes slow
// each other down, and a function it does not finish in time goes partly unchecked, so fewer of
// them finish more files in no more time.
//
// It holds only the counts measured in https://github.com/draugr-dev/draugr/issues/2907. Half the
// CPUs was the better number on each of them, which says nothing about a count that is not here.
var semgrepAlone = map[int]int{2: 1, 8: 4, 16: 8}

// semgrepShare is the --jobs of one of sharers Semgrep runs on a machine with cpus CPUs: the CPUs
// divided among them, rounded down, at least 1 and at most Semgrep's own default.
func semgrepShare(cpus, sharers int) int {
	return max(1, min(semgrepDefaultJobs(cpus), cpus/max(1, sharers)))
}

// semgrepDefaultJobs is the --jobs Semgrep chooses for itself on a machine with cpus CPUs.
func semgrepDefaultJobs(cpus int) int {
	return max(1, int(math.Round(0.85*float64(min(16, cpus)))))
}

// semgrepConfigSetting is where a descriptor sets the ruleset, for an error to name.
const semgrepConfigSetting = "config.controls.sast.semgrep.config"

// semgrepPreflight refuses an offline scan whose ruleset Semgrep would fetch.
//
// Semgrep downloads a registry ruleset on every invocation and keeps no copy, so there is nothing
// to warm and nothing to fall back on. Left to run, it reaches the registry on a machine that has
// said it has no network, or fails on the fetch with an error about a download rather than about
// the setting that caused it.
func semgrepPreflight(_ context.Context, cfg plugin.Config) error {
	if !netpolicy.Offline() {
		return nil
	}
	config, _ := cfg["config"].(string)
	if config == "" {
		return fmt.Errorf("cannot run offline: %s is unset, and Semgrep fetches its default, %s, from %s; "+
			"set it to a rules file or directory on disk",
			semgrepConfigSetting, semgrepDefaultRuleset, semgrepRegistryHost())
	}
	host, remote := semgrepRemoteHost(config)
	if !remote {
		return nil
	}
	return fmt.Errorf("cannot run offline: %s is %s, which Semgrep fetches from %s; "+
		"set it to a rules file or directory on disk", semgrepConfigSetting, config, host)
}

// semgrepRemoteHost reports whether Semgrep fetches config rather than reading it from disk, and
// the host it fetches from.
//
// The classification is Semgrep's own, from its config resolver: "r2c", a URL, the product names
// (code, policy, secrets, supply-chain, comma-joined), a registry id starting r/, p/ or s/, and
// "auto" are remote, and anything else is a path. Matching it exactly matters in both directions:
// a remote config treated as a path fetches under --offline, and a path treated as remote refuses
// a scan that would have run.
func semgrepRemoteHost(config string) (string, bool) {
	if u, err := url.Parse(config); err == nil && u.Scheme != "" && u.Host != "" {
		return u.Host, true
	}
	if config == "r2c" {
		return "semgrep.dev", true
	}
	if config == "auto" || semgrepProductNames(config) {
		return semgrepRegistryHost(), true
	}
	switch {
	case strings.HasPrefix(config, "r/"), strings.HasPrefix(config, "p/"), strings.HasPrefix(config, "s/"):
		return semgrepRegistryHost(), true
	}
	return "", false
}

// semgrepProductNames reports whether config is a comma-joined list of Semgrep product names, each
// of which Semgrep resolves against its AppSec Platform.
func semgrepProductNames(config string) bool {
	for name := range strings.SplitSeq(config, ",") {
		switch name {
		case "code", "policy", "secrets", "supply-chain":
		default:
			return false
		}
	}
	return true
}

// semgrepRegistryHost is the host Semgrep resolves registry ids against: SEMGREP_URL's when it is
// set, semgrep.dev otherwise.
func semgrepRegistryHost() string {
	if u, err := url.Parse(os.Getenv("SEMGREP_URL")); err == nil && u.Host != "" {
		return u.Host
	}
	return "semgrep.dev"
}

// semgrepReports is what one Semgrep run writes: the SARIF it prints, which the findings are read
// from, and the JSON report it writes beside it, which keeps each rule's metadata and lists the
// files Semgrep did not finish.
//
// Each is kept as Semgrep wrote it, so output that is not JSON reaches the SARIF parser as it was
// and fails there with the error every SARIF scanner gives.
type semgrepReports struct {
	SARIF []byte
	JSON  []byte
}

// semgrepReportsHead opens the output withSemgrepJSON returns. The SARIF's length in bytes and a
// newline follow it, then the SARIF and the JSON as Semgrep wrote them.
//
// Joined end to end rather than encoded as a JSON document holding both: a byte string in JSON is
// base64, which made a third copy of each report a third larger, and decoding it made a fourth. Both
// reports grow with the findings.
const semgrepReportsHead = "draugr-semgrep-reports "

// bytes is the reports joined as semgrepReportsHead describes.
func (r semgrepReports) bytes() []byte {
	head := semgrepReportsHead + strconv.Itoa(len(r.SARIF)) + "\n"
	out := make([]byte, 0, len(head)+len(r.SARIF)+len(r.JSON))
	return append(append(append(out, head...), r.SARIF...), r.JSON...)
}

// readSemgrepReports splits output withSemgrepJSON returned into the two reports, each sharing
// out's memory rather than copied from it.
func readSemgrepReports(out []byte) (semgrepReports, error) {
	rest, ok := bytes.CutPrefix(out, []byte(semgrepReportsHead))
	size, rest, found := bytes.Cut(rest, []byte("\n"))
	n, err := strconv.Atoi(string(size))
	if !ok || !found || err != nil || n < 0 || n > len(rest) {
		return semgrepReports{}, errors.New("not the reports withSemgrepJSON returns")
	}
	return semgrepReports{SARIF: rest[:n:n], JSON: rest[n:]}, nil
}

// semgrepJSONPath marks the argv slot for the file Semgrep writes its JSON report to, which
// withSemgrepJSON creates for each run.
const semgrepJSONPath = "{{draugr:semgrep-json-path}}"

// withSemgrepJSON runs Semgrep through run, and returns both reports the run writes as one
// semgrepReports document.
//
// One run in two formats. The SARIF is what the findings, their locations, fingerprints and
// suppressions are read from, and it drops every rule's metadata except a confidence tag. The JSON
// keeps the metadata and lists the files Semgrep skipped or did not finish, and is read for those
// alone.
func withSemgrepJSON(run func(ctx context.Context, dir string, argv []string) ([]byte, error)) func(context.Context, string, []string) ([]byte, error) {
	return func(ctx context.Context, dir string, argv []string) ([]byte, error) {
		slot := slices.Index(argv, semgrepJSONPath)
		if slot < 0 {
			return nil, errors.New("the semgrep command has no slot for its JSON report")
		}
		f, err := os.CreateTemp("", "draugr-semgrep-*.json")
		if err != nil {
			return nil, err
		}
		path := f.Name()
		if err := f.Close(); err != nil {
			return nil, err
		}
		defer func() { _ = os.Remove(path) }()

		argv = slices.Clone(argv)
		argv[slot] = path
		out, err := run(ctx, dir, argv)
		if err != nil {
			return nil, err
		}
		doc, err := os.ReadFile(path) // #nosec G304 -- a path this function just created
		if err != nil {
			return nil, err
		}
		// A run that printed its findings and wrote no metadata would rank every one of them on its
		// level, and the report would not say so.
		if len(bytes.TrimSpace(doc)) == 0 {
			return nil, errors.New("semgrep wrote no JSON report beside its SARIF, so its rules' ratings cannot be read")
		}
		return semgrepReports{SARIF: out, JSON: doc}.bytes(), nil
	}
}

// parseSemgrep reads the reports one Semgrep run wrote, rates each result from its rule's
// metadata, reports each rule from a local config under the id its rules file declares, and lists
// each file Semgrep skipped for its size or did not finish as an unread input (see semgrepUnread).
//
// Semgrep prefixes the id of a rule loaded from disk with the directory of the file it came from,
// as written in --config, dots for slashes: `/home/alice/rules/x.yaml` declaring `no-eval` reports
// `home.alice.rules.no-eval`. The same rule then has a different id on every machine, so an
// exclusion written on one misses on another and a baseline taken in CI reads a local run's
// findings as all new. The part of the prefix that comes from the configured path is removed; for
// a configured directory, the part that comes from a subdirectory inside it is kept, which keeps
// two rules declaring one id in different subdirectories apart.
func parseSemgrep(out []byte, dir string, cfg plugin.Config) (sarif.Report, error) {
	reports, err := readSemgrepReports(out)
	if err != nil {
		return sarif.Report{}, fmt.Errorf("read Semgrep's reports: %w", err)
	}
	report, err := sarif.FromSARIF(reports.SARIF)
	if err != nil {
		return sarif.Report{}, err
	}
	doc, err := decodeSemgrepJSON(reports.JSON)
	if err != nil {
		return sarif.Report{}, err
	}
	// Before the ids are shortened: the JSON names each rule by the id Semgrep reported.
	rateSemgrep(&report, doc)
	config := semgrepConfig(cfg)
	prefixes := semgrepRulePrefixes(config)
	report.Inputs = semgrepUnread(doc, dir, semgrepRuleLanguages(config), prefixes)
	for _, prefix := range prefixes {
		renameSemgrepRules(&report, prefix)
	}
	// After the ids are shortened, so a rule matches by the id the table names.
	markSemgrepSameChecks(&report)
	markGenerated(dir, report.Results)
	report.Results = dropLocalActions(dir, report.Results)
	markActions(dir, report.Results)
	markWriteAccess(dir, report.Results, cfg)
	return report, nil
}

// semgrepRulePrefixes are the prefixes Semgrep may have put on the ids of rules loaded from
// config, the value passed to --config, or none when config is not a path on disk (a registry ref
// such as p/default, or a URL).
//
// Semgrep builds the prefix from the path as given, leaving out "/", "." and "..".
func semgrepRulePrefixes(config string) []string {
	if _, remote := semgrepRemoteHost(config); remote || !filepath.IsAbs(config) {
		return nil
	}
	path := config
	info, err := os.Stat(path)
	if err != nil {
		return nil
	}
	given := config
	if !info.IsDir() {
		given = filepath.Dir(config)
	}
	var out []string
	if p := dottedPrefix(given); p != "" {
		out = append(out, p)
	}
	// The path may reach Semgrep through a symlink, /tmp on macOS for one, and a Semgrep that
	// resolves it prefixes with the target.
	if resolved, err := filepath.EvalSymlinks(path); err == nil {
		if !info.IsDir() {
			resolved = filepath.Dir(resolved)
		}
		if p := dottedPrefix(resolved); p != "" && (len(out) == 0 || p != out[0]) {
			out = append(out, p)
		}
	}
	return out
}

// dottedPrefix is a directory path in the form Semgrep prefixes rule ids with, "" for none.
func dottedPrefix(path string) string {
	var parts []string
	for _, part := range strings.Split(filepath.ToSlash(path), "/") {
		if part != "" && part != "." && part != ".." {
			parts = append(parts, part)
		}
	}
	if len(parts) == 0 {
		return ""
	}
	return strings.Join(parts, ".") + "."
}

// renameSemgrepRules removes prefix from every rule id that carries it, in the results and in the
// rule metadata, where Semgrep also writes the id into the name and the short description.
func renameSemgrepRules(report *sarif.Report, prefix string) {
	renamed := map[string]string{}
	for id := range report.Rules {
		if short, ok := strings.CutPrefix(id, prefix); ok && short != "" {
			renamed[id] = short
		}
	}
	for i := range report.Results {
		id := report.Results[i].RuleID
		if short, ok := strings.CutPrefix(id, prefix); ok && short != "" {
			renamed[id] = short
			report.Results[i].RuleID = short
		}
	}
	for old, short := range renamed {
		rule, ok := report.Rules[old]
		if !ok {
			continue
		}
		delete(report.Rules, old)
		if rule.Name == old {
			rule.Name = short
		}
		rule.ShortDescription = strings.ReplaceAll(rule.ShortDescription, old, short)
		report.Rules[short] = rule
	}
}

// runSemgrepInDir runs Semgrep with its update check off.
func runSemgrepInDir(ctx context.Context, dir string, argv []string) ([]byte, error) {
	return toolexec.RunWithEnv(ctx, dir, argv, []string{"SEMGREP_ENABLE_VERSION_CHECK=0"})
}

// semgrepConfig is the value passed to --config: the default ruleset when none is configured, a
// ruleset Semgrep fetches as given, and a path on disk made absolute against Draugr's working
// directory, where the reference says a path in scanner options resolves.
//
// Semgrep runs in the scan directory, so a relative path handed to it as written resolves inside
// the clone, or inside the component's directory for a repository scoped by paths, and names a
// file that is not there.
func semgrepConfig(cfg plugin.Config) string {
	config, _ := cfg["config"].(string)
	if config == "" {
		return semgrepDefaultRuleset
	}
	if _, remote := semgrepRemoteHost(config); remote {
		return config
	}
	if abs, err := filepath.Abs(config); err == nil {
		return abs
	}
	return config
}

// semgrepArgs builds `semgrep scan --sarif --json-output <file> ... <dir>`.
//
//   - --json-output writes the same results as JSON to a file beside the SARIF, for the rule
//     metadata the SARIF leaves out (see withSemgrepJSON).
//   - --verbose has the JSON list the files Semgrep skipped, with the reason, under
//     paths.skipped, which it leaves out otherwise (see semgrepUnread). What it adds to stderr is
//     not read; the SARIF is the same.
//   - --time has the JSON list, under time.fixpoint_timeouts, each place taint analysis stopped at
//     Semgrep's time limit for one function (see semgrepUnread). The SARIF is the same.
//   - --disable-nosem has the JSON list the results a nosemgrep comment hid, whose rules' metadata it
//     leaves out otherwise (see rateSemgrep). Those results stay hidden: the SARIF holds the same
//     results either way, each one a comment covers marked suppressed.
//   - --max-target-bytes and --timeout-threshold restate Semgrep's defaults, so the reason an
//     unread file is given states the limit the run applied.
//   - --no-error keeps the process successful when findings exist (findings live in the
//     SARIF report, not the exit code; the controller judges severity).
//   - --metrics=off avoids sending scan telemetry to the Semgrep registry.
//   - --config selects the ruleset: the "config" option (a registry ref or a path/URL to the
//     team's own rules) when set, else p/default, the OSS default rule pack. (Semgrep's "auto"
//     config is deliberately not used: it refuses to run with metrics disabled.)
//   - --x-ignore-semgrepignore-files with an --exclude per entry of Semgrep's built-in ignore list,
//     less the test files nonShippingPaths labels, where no .semgrepignore applies (see semgrepIgnoreArgs).
func semgrepArgs(dir string, cfg plugin.Config) []string {
	ruleset := semgrepConfig(cfg)
	argv := []string{
		"semgrep", "scan",
		"--sarif",
		"--json-output", semgrepJSONPath,
		"--verbose",
		"--time",
		"--disable-nosem",
		"--max-target-bytes", strconv.Itoa(semgrepMaxTargetBytes),
		"--timeout-threshold", strconv.Itoa(semgrepTimeoutThreshold),
		"--no-error",
		"--metrics=off",
		"--config", ruleset,
	}
	return append(append(argv, semgrepIgnoreArgs(dir)...), dir)
}
