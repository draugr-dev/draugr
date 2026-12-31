package scanners

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"sync"

	"github.com/draugr-dev/draugr/internal/netpolicy"
	"github.com/draugr-dev/draugr/internal/tools"

	"github.com/draugr-dev/draugr/pkg/plugin"
	"github.com/draugr-dev/draugr/pkg/sarif"
)

// NewRetireJS returns a Scanner that runs retire.js over a checked-out repository to find known
// vulnerable JavaScript that never appears in a lockfile. It serves the "sca" control, opt-in
// beside Trivy rather than instead of it.
//
// Lockfile-based SCA answers for what the package manager installed. Front-end code routinely
// ships JavaScript it did not: a library pulled from a CDN, a vendored file under static/, bundled
// output shipped without its manifest. retire.js fingerprints those by content, which is the only
// way to identify a file whose provenance was never recorded.
//
// The gap matters because of its shape rather than its size. A repository serving a five-year-old
// jQuery scans clean today. The control runs, reports, and passes, so nothing about the output
// suggests anywhere left to look.
func NewRetireJS() plugin.Scanner {
	s := newRepoScannerWithParser(
		plugin.ScannerInfo{
			Name:         "retirejs",
			Origin:       "RetireJS",
			Data:         retireJSData,
			Binary:       "retire",
			Controls:     []string{"sca"},
			TargetKinds:  []plugin.TargetKind{plugin.TargetRepository},
			ConfigSchema: json.RawMessage(noScannerOptions),
		},
		retireJSArgs,
		parseRetireJS,
	)
	s.cacheVersion = sharedRetireJSVersion.version
	s.prewarm = sharedRetireJSRepo.warm
	s.dataState = retireData
	s.run = retireRun(execArgvInDir)
	s.unlisted = retireUnlisted
	return s
}

// retireRun runs retire.js and, when it fails, says what retire.js said.
//
// retire.js reports a failure in the `errors` array of the JSON it prints on stdout, exits 1, and
// writes nothing to stderr, so the message built from stderr is Go's `exit status 1` alone. A
// download that failed and a crash read the same, and neither names the URL or the cause.
//
// Offline, it runs only against a local copy of the advisory database. retireJSArgs passes
// --jsrepo when there is one; without it retire.js downloads the database itself.
func retireRun(run func(ctx context.Context, dir string, argv []string) ([]byte, error)) func(context.Context, string, []string) ([]byte, error) {
	return func(ctx context.Context, dir string, argv []string) ([]byte, error) {
		if netpolicy.Offline() && !slices.Contains(argv, "--jsrepo") {
			cache := retireCache()
			where, copyIt := "on this machine", "copy its data folder"
			if cache != "" {
				where, copyIt = "in "+cache, "copy "+cache
			}
			return nil, fmt.Errorf("retire.js cannot run offline: its advisory database is not %s, and it "+
				"would download one from GitHub (%s). Scan once on a machine with a network, then %s to "+
				"this one", where, netpolicy.Because(), copyIt)
		}
		out, err := run(ctx, dir, argv)
		if err == nil {
			return out, nil
		}
		var report struct {
			Errors []json.RawMessage `json:"errors"`
		}
		if json.Unmarshal(out, &report) != nil || len(report.Errors) == 0 {
			return out, err
		}
		said := make([]string, 0, len(report.Errors))
		for _, e := range report.Errors {
			said = append(said, retireError(e))
		}
		return out, fmt.Errorf("%s (%w)", strings.Join(said, "; "), err)
	}
}

// retireError renders one entry of retire.js's `errors` array. A failed download is a sentence,
// and a filesystem error is Node's error object, `{"code":"ENOENT","syscall":"mkdir","path":…}`,
// which reads as its code, the call and the path.
func retireError(raw json.RawMessage) string {
	var text string
	if json.Unmarshal(raw, &text) == nil {
		return text
	}
	var obj struct {
		Message string `json:"message"`
		Code    string `json:"code"`
		Syscall string `json:"syscall"`
		Path    string `json:"path"`
	}
	if json.Unmarshal(raw, &obj) != nil {
		return string(raw)
	}
	if obj.Message != "" {
		return obj.Message
	}
	return strings.TrimSpace(strings.Join([]string{obj.Code, obj.Syscall, obj.Path}, " "))
}

// retireJSRepoWarmer fetches the advisory database once, before the jobs fan out.
//
// retire.js honors its own cache, so a warm one costs nothing however many jobs run. A cold one
// does not survive concurrency: three jobs starting together all find nothing, all fetch, and all
// write their own copy, which shows up as duplicate files a millisecond apart. Nothing prunes
// them, so the directory grows by a copy of the database per job per expiry.
//
// Warmed by running the tool against an empty directory, which takes about a fifth of a second and
// asks retire.js to populate its cache the way it would anyway. Draugr does not fetch the file
// itself: the URL and the format are retire.js's, and a copy Draugr placed would be Draugr's to
// keep valid against a tool that can change both.
type retireJSRepoWarmer struct {
	once sync.Once
	err  error
	run  func(ctx context.Context, dir string, argv []string) ([]byte, error)
	// cacheDir is where the tool keeps its copy. A field rather than a call, so a test says which
	// directory it means: read from the environment, this would answer about the machine running
	// the test rather than about the case being tested.
	cacheDir func() string
}

var sharedRetireJSRepo = &retireJSRepoWarmer{run: retireRun(execArgvInDir), cacheDir: retireCache}

func (w *retireJSRepoWarmer) warm(ctx context.Context) error {
	w.once.Do(func() {
		cache := w.cacheDir()
		if cache == "" {
			return
		}
		if netpolicy.Offline() {
			// Nothing to fetch, and the scan reads whatever copy is already there. Said here
			// rather than left to the tool, because "offline with no local copy" is a different
			// problem from "offline", and only one of them stops the scan.
			if retireLocalRepo(cache) == "" {
				w.err = fmt.Errorf("offline and no cached retire.js advisory database in %s: "+
					"copy one across, or run once with a network", cache)
			}
			return
		}
		empty, err := os.MkdirTemp("", "draugr-retire-warm-")
		if err != nil {
			w.err = err
			return
		}
		defer func() { _ = os.RemoveAll(empty) }()
		if _, err := w.run(ctx, "", []string{
			"retire", "--path", empty, "--outputformat", "json", "--exitwith", "0",
			"--cachedir", cache,
		}); err != nil {
			w.err = err
			return
		}
		pruneRetireCache(cache)
	})
	return w.err
}

// retireIndex is retire.js's own cache index: each source URL against the copy it last wrote.
type retireIndex map[string]struct {
	Date int64  `json:"date"`
	File string `json:"file"`
}

// readRetireIndex reads the cache index, or nil where there is none to read.
func readRetireIndex(cache string) retireIndex {
	body, err := os.ReadFile(filepath.Join(cache, "index.json")) // #nosec G304 -- a path Draugr owns
	if err != nil {
		return nil
	}
	var idx retireIndex
	if json.Unmarshal(body, &idx) != nil {
		return nil
	}
	return idx
}

// retireLocalRepo is the cached advisory database retire.js would read, or "" where there is none.
func retireLocalRepo(cache string) string {
	for _, entry := range readRetireIndex(cache) {
		if entry.File == "" {
			continue
		}
		path := filepath.Join(cache, entry.File)
		if _, err := os.Stat(path); err == nil {
			return path
		}
	}
	return ""
}

// pruneRetireCache removes copies of the database the index no longer names.
//
// Each expiry leaves the previous copy behind, at roughly 420 KB a time, so a directory nothing
// tidies grows without limit while holding one useful file. Failing to remove one is not worth
// failing a scan over.
func pruneRetireCache(cache string) {
	keep := map[string]bool{"index.json": true}
	for _, entry := range readRetireIndex(cache) {
		keep[entry.File] = true
	}
	entries, err := os.ReadDir(cache)
	if err != nil {
		return
	}
	for _, e := range entries {
		if e.IsDir() || keep[e.Name()] || !strings.HasSuffix(e.Name(), ".json") {
			continue
		}
		_ = os.Remove(filepath.Join(cache, e.Name()))
	}
}

// retireJSArgs builds `retire --path <dir> --outputformat json --exitwith 0`.
//
// --exitwith 0 because retire.js exits 13 when it finds something, and a scanner that fails on
// findings makes the exit code the verdict. Severity is the controller's job and the findings
// belong in the report; this is the same reason Trivy is run with --exit-code 0.
//
// --cachedir moves the advisory database out of /tmp and into the directory Draugr already owns.
// retire.js bundles no database. It fetches one on first use and caches it. So the default
// location means a CI runner downloads it every job, and an air-gapped machine has nowhere to be
// handed one. Under ~/.draugr/data it travels with everything else the air-gapped guide says to
// copy across.
func retireJSArgs(dir string, _ plugin.Config) []string {
	argv := []string{"retire", "--path", dir, "--outputformat", "json", "--exitwith", "0"}
	cache := retireCache()
	if cache == "" {
		return argv
	}
	argv = append(argv, "--cachedir", cache)
	// Offline, point the tool at the copy already on disk. Warming is not enough on its own:
	// retire.js checks its cache at scan time too, so a run whose copy has expired reaches out
	// again, once per job, on a machine that has said it has no network.
	if netpolicy.Offline() {
		if local := retireLocalRepo(cache); local != "" {
			argv = append(argv, "--jsrepo", local)
		}
	}
	return argv
}

// retireCacheDir is where the advisory database is kept, or "" when Draugr cannot work out a home
// directory, in which case retire.js uses its own default rather than the scan failing over a
// cache location.
func retireCacheDir() string {
	return tools.ScanDataDir("retire")
}

// retireCache is retireCacheDir, created. retire.js makes the last directory of --cachedir and not
// its parents, so on a machine where nothing has written under ~/.draugr/data yet every run fails
// with ENOENT before it reads a file. "" where the directory cannot be made, so retire.js falls back
// to its own default rather than failing over where it keeps a cache.
func retireCache() string {
	dir := retireCacheDir()
	if dir == "" || os.MkdirAll(dir, 0o750) != nil {
		return ""
	}
	return dir
}

// retireReport is the part of retire.js's JSON output Draugr reads.
type retireReport struct {
	Data []struct {
		File    string `json:"file"`
		Results []struct {
			Component string `json:"component"`
			// NPMName is the library's package name on npm, where retire.js's advisory repository
			// records one: "dompurify" for the component it calls "DOMPurify".
			NPMName string `json:"npmname"`
			Version string `json:"version"`
			// Detection is how the library was recognized, "filecontent", "filename", "uri".
			Detection       string             `json:"detection"`
			Vulnerabilities []retireVulnerable `json:"vulnerabilities"`
		} `json:"results"`
	} `json:"data"`
}

type retireVulnerable struct {
	// Below is the first version that is not affected, which is the fix.
	Below       string   `json:"below"`
	Severity    string   `json:"severity"`
	CWE         []string `json:"cwe"`
	Identifiers struct {
		Summary  string   `json:"summary"`
		CVE      []string `json:"CVE"`
		GitHubID string   `json:"githubID"`
		Issue    string   `json:"issue"`
		Bug      string   `json:"bug"`
		RetID    string   `json:"retid"`
	} `json:"identifiers"`
}

// parseRetireJS converts retire.js's JSON into SARIF results.
func parseRetireJS(out []byte, _ string, _ plugin.Config) (sarif.Report, error) {
	var report retireReport
	if err := json.Unmarshal(out, &report); err != nil {
		return sarif.Report{}, fmt.Errorf("decode retire.js output: %w", err)
	}
	var results []sarif.Result
	for _, entry := range report.Data {
		for _, found := range entry.Results {
			name := retirePackageName(found.Component, found.NPMName)
			for _, v := range found.Vulnerabilities {
				level, score, hasScore := retireSeverity(v.Severity)
				rule := retireRuleID(found.Component, v)
				results = append(results, sarif.Result{
					Tool:     "retirejs",
					RuleID:   rule,
					Aliases:  retireAliases(rule, v),
					Level:    level,
					Score:    score,
					HasScore: hasScore,
					Message:  retireMessage(name, found.Version, found.Detection, v),
					Location: sarif.Location{URI: entry.File},
					Package: &sarif.Package{
						Name:         name,
						Version:      found.Version,
						FixedVersion: v.Below,
						PURL:         retirePURL(name, found.Version),
						Ecosystem:    "npm",
					},
				})
			}
		}
	}
	return sarif.Report{Tool: "retirejs", Results: results}, nil
}

// retirePackageName is the name a library's findings carry: its npm package name where retire.js
// gives one, and the component name retire.js identifies it by where it does not.
//
// The two differ for libraries named one way in their own banner and another on npm, DOMPurify and
// dompurify, underscore.js and underscore. The npm name is the one a lockfile scanner reports, so a
// vendored copy and the installed package carry one package URL and correlation can count their
// shared flaws once.
func retirePackageName(component, npmName string) string {
	if npmName != "" {
		return npmName
	}
	return component
}

// retireAliases are the advisory's identifiers other than the one the rule id carries: each CVE and
// the GitHub advisory id, in that order. retire.js lists them together on one entry, so they are its
// statement that the identifiers name one flaw, and correlation matches another scanner's copy keyed
// on any of them.
func retireAliases(rule string, v retireVulnerable) []string {
	var ids []string
	for _, id := range append(slices.Clone(v.Identifiers.CVE), v.Identifiers.GitHubID) {
		if id != "" && id != rule && !slices.Contains(ids, id) {
			ids = append(ids, id)
		}
	}
	return ids
}

// retireRuleID picks the most portable identifier the advisory carries.
//
// A CVE first, because it is the one a reader can look up and the one an exclusion is most likely
// to be written against. Then the GitHub advisory. Only when an advisory has neither does the rule
// fall back to retire.js's own identifier, prefixed, so it cannot be mistaken for a CVE, and
// stable, so a suppression written against it keeps working.
func retireRuleID(component string, v retireVulnerable) string {
	if len(v.Identifiers.CVE) > 0 && v.Identifiers.CVE[0] != "" {
		return v.Identifiers.CVE[0]
	}
	if v.Identifiers.GitHubID != "" {
		return v.Identifiers.GitHubID
	}
	for _, local := range []string{v.Identifiers.RetID, v.Identifiers.Issue, v.Identifiers.Bug} {
		if local != "" {
			return "retirejs:" + component + ":" + local
		}
	}
	// Nothing identifies it but the fix boundary, which is still stable for a given advisory.
	return "retirejs:" + component + ":below-" + v.Below
}

// retireMessage says what was found, in which library, and what fixes it. The library is named as
// its package is, so the message opens with the subject the report draws from the package.
func retireMessage(name, version, detection string, v retireVulnerable) string {
	summary := strings.TrimSpace(v.Identifiers.Summary)
	if summary == "" {
		summary = "known vulnerability"
	}
	// The version to move to goes with the library, before the advisory's own words, the same shape
	// every other dependency finding takes. A line has to fit a column and the advisory decides how
	// long its half is, so anything after it is the part that gets cut.
	subject := fmt.Sprintf("%s %s", name, version)
	if v.Below != "" {
		subject += " → " + v.Below
	} else {
		subject += ", no fix available"
	}
	msg := subject + ": " + summary
	// How the library was recognized, because it is the answer to "why is this not in my lockfile", a
	// file matched by content is one the package manager never installed.
	if detection != "" {
		msg += fmt.Sprintf(" [detected by %s]", detection)
	}
	if cwes := nonEmpty(v.CWE); len(cwes) > 0 {
		sort.Strings(cwes)
		msg += " (" + strings.Join(cwes, ", ") + ")"
	}
	return msg
}

// retirePURL builds the package URL for a library retire.js named, from retirePackageName.
//
// npm, because that is the ecosystem retire.js identifies against even for a file that was never
// installed from it, the vendored copy of jQuery and the npm package are the same library, and
// saying so is what lets a consumer correlate them.
func retirePURL(name, version string) string {
	if name == "" {
		return ""
	}
	purl := "pkg:npm/" + name
	if version != "" {
		purl += "@" + version
	}
	return purl
}

// retireSeverity maps retire.js's severity to a SARIF level and a CVSS-style score, set together
// so counts and prioritization agree. An unrecognized severity gets no score and falls to a note.
func retireSeverity(sev string) (sarif.Level, float64, bool) {
	switch strings.ToLower(strings.TrimSpace(sev)) {
	case "critical":
		return sarif.LevelError, 9.5, true
	case "high":
		return sarif.LevelError, 8.0, true
	case "medium":
		return sarif.LevelWarning, 5.0, true
	case "low":
		return sarif.LevelNote, 2.0, true
	default:
		return sarif.LevelNote, 0, false
	}
}
