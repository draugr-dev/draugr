package scanners

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/draugr-dev/draugr/internal/netpolicy"
	"github.com/draugr-dev/draugr/pkg/plugin"
	"github.com/draugr-dev/draugr/pkg/sarif"
)

// realRetireOutput is what retire.js 5.4.3 printed for a vendored jQuery 1.8.3, abridged to three
// of the seven advisories it found, one with a CVE, one with only a GitHub id, and one with
// neither, because those are the three branches the rule id has to handle.
//
// Real output rather than an invention: a fixture somebody wrote by hand tests the parser against
// the shape they imagined, which is the shape the parser already handles.
const realRetireOutput = `{"version":"5.4.3","start":"2026-08-15T18:06:00.030Z","data":[
{"file":"/tmp/checkout/site/static/jquery.min.js","results":[
{"version":"1.8.3","component":"jquery","npmname":"jquery","detection":"filecontent","vulnerabilities":[
{"info":["https://nvd.nist.gov/vuln/detail/CVE-2012-6708"],"below":"1.9.0b1","severity":"medium",
 "identifiers":{"summary":"Selector interpreted as HTML","CVE":["CVE-2012-6708"],"bug":"11290",
 "githubID":"GHSA-2pqj-h3vj-pqgw"},"cwe":["CWE-64","CWE-79"]},
{"info":["https://github.com/advisories/GHSA-q4m3-2j7h-f7xw"],"below":"1.9.0","atOrAbove":"1.2.1",
 "severity":"high","identifiers":{"summary":"Cross-Site Scripting via load","githubID":"GHSA-q4m3-2j7h-f7xw"},
 "cwe":["CWE-79"]},
{"info":["https://github.com/jquery/jquery.com/issues/162"],"below":"2.999.999","severity":"low",
 "identifiers":{"summary":"jQuery 1.x and 2.x are End-of-Life","retid":"73","issue":"162"},
 "cwe":["CWE-1104"]}],
"licenses":["MIT"]}]}],"messages":[],"errors":[],"time":0.366}`

func TestRetireJSInfo(t *testing.T) {
	info := NewRetireJS().Info()
	if info.Name != "retirejs" {
		t.Errorf("name = %q", info.Name)
	}
	if info.Binary != "retire" {
		t.Errorf("binary = %q, want the command npm installs", info.Binary)
	}
	if len(info.Controls) != 1 || info.Controls[0] != "sca" {
		t.Errorf("controls = %v", info.Controls)
	}
}

// TestRetireJSArgsNeverFailOnFindings pins the flag without which the exit code becomes the
// verdict: retire.js exits 13 when it finds anything.
func TestRetireJSArgsNeverFailOnFindings(t *testing.T) {
	argv := retireJSArgs("/tmp/checkout", nil)
	i := slices.Index(argv, "--exitwith")
	if i < 0 || argv[i+1] != "0" {
		t.Errorf("argv must pass --exitwith 0, or a finding fails the scan: %v", argv)
	}
	if !slices.Contains(argv, "json") {
		t.Errorf("argv must ask for JSON: %v", argv)
	}
	if i := slices.Index(argv, "--path"); i < 0 || argv[i+1] != "/tmp/checkout" {
		t.Errorf("argv must scan the checkout: %v", argv)
	}
}

// TestParseRetireJSReadsRealOutput checks the whole conversion against output the tool actually
// produced.
func TestParseRetireJSReadsRealOutput(t *testing.T) {
	report, err := parseRetireJS([]byte(realRetireOutput), "/tmp/checkout", nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(report.Results) != 3 {
		t.Fatalf("want one finding per advisory, got %d", len(report.Results))
	}

	first := report.Results[0]
	if first.RuleID != "CVE-2012-6708" {
		t.Errorf("rule id = %q, want the CVE, the identifier a reader can look up and the one an "+
			"exclusion is most likely written against", first.RuleID)
	}
	if first.Level != sarif.LevelWarning {
		t.Errorf("medium should be a warning, got %v", first.Level)
	}
	// Package identity is what lets a vendored file and the npm package be recognized as one
	// library, and what carries these findings into the platform report formats.
	if first.Package == nil {
		t.Fatal("no package identity")
	}
	if first.Package.Name != "jquery" || first.Package.Version != "1.8.3" {
		t.Errorf("package = %+v", first.Package)
	}
	if first.Package.FixedVersion != "1.9.0b1" {
		t.Errorf("fixed version = %q", first.Package.FixedVersion)
	}
	if first.Package.PURL != "pkg:npm/jquery@1.8.3" {
		t.Errorf("purl = %q", first.Package.PURL)
	}
	// The location is the file retire.js matched, absolute, the repository scanner rewrites it to a
	// repo-relative path afterwards, as it does for every scanner.
	if first.Location.URI != "/tmp/checkout/site/static/jquery.min.js" {
		t.Errorf("location = %q", first.Location.URI)
	}
	if !strings.Contains(first.Message, "detected by filecontent") {
		t.Errorf("the message should say how the library was recognized, which is the answer to "+
			"'why is this not in my lockfile': %q", first.Message)
	}
}

// TestRetireRuleIDPrefersThePortableIdentifier covers all three branches, because an unstable rule
// id breaks every suppression written against it.
func TestRetireRuleIDPrefersThePortableIdentifier(t *testing.T) {
	report, err := parseRetireJS([]byte(realRetireOutput), "/tmp/checkout", nil)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"CVE-2012-6708", "GHSA-q4m3-2j7h-f7xw", "retirejs:jquery:73"}
	for i, w := range want {
		if report.Results[i].RuleID != w {
			t.Errorf("rule id[%d] = %q, want %q", i, report.Results[i].RuleID, w)
		}
	}
	// The fallback is prefixed so it cannot be read as a CVE by anything matching on shape.
	if strings.HasPrefix(report.Results[2].RuleID, "CVE-") {
		t.Error("a retire.js-local identifier must not look like a CVE")
	}
}

// TestRetireRuleIDIsAVulnerability covers every way the fallback forms a rule id, over component
// names as retire.js's advisory repository spells them. A rule id the vulnerability pattern does not
// recognize goes uncorrelated, so one advisory counts once per vendored copy, and is left out of the
// VEX document.
func TestRetireRuleIDIsAVulnerability(t *testing.T) {
	for _, tc := range []struct {
		component              string
		retid, issue, bug, fix string
	}{
		{component: "jquery", retid: "73", issue: "162"},
		{component: "jquery", issue: "11974"},
		{component: "AlaSQL", bug: "SNYK-JS-ALASQL-1082932"},
		{component: "jquery-mobile", fix: "1.0RC2"},
		{component: "jquery-validation", fix: "1.20.0"},
		{component: "DOMPurify", retid: "24"},
		{component: "jquery.prettyPhoto", retid: "1"},
		{component: "@angular/core", retid: "44"},
	} {
		var v retireVulnerable
		v.Below = tc.fix
		v.Identifiers.RetID, v.Identifiers.Issue, v.Identifiers.Bug = tc.retid, tc.issue, tc.bug
		rule := retireRuleID(tc.component, v)
		if got := (sarif.Result{RuleID: rule}).VulnerabilityID(); got != rule {
			t.Errorf("%q is vulnerability %q, want the whole rule id", rule, got)
		}
	}
}

func TestRetireJSSeverities(t *testing.T) {
	for _, c := range []struct {
		in    string
		level sarif.Level
		score float64
		has   bool
	}{
		{"critical", sarif.LevelError, 9.5, true},
		{"high", sarif.LevelError, 8.0, true},
		{"medium", sarif.LevelWarning, 5.0, true},
		{"low", sarif.LevelNote, 2.0, true},
		{"", sarif.LevelNote, 0, false},
		{"nonsense", sarif.LevelNote, 0, false},
	} {
		level, score, has := retireSeverity(c.in)
		if level != c.level || score != c.score || has != c.has {
			t.Errorf("retireSeverity(%q) = %v, %v, %v", c.in, level, score, has)
		}
	}
}

func TestParseRetireJSRejectsGarbage(t *testing.T) {
	if _, err := parseRetireJS([]byte("not json"), "/d", nil); err == nil {
		t.Error("unparseable output should error rather than report a clean scan")
	}
	// An empty run is a real answer, not a failure: a repository with no front-end assets.
	report, err := parseRetireJS([]byte(`{"version":"5.4.3","data":[],"errors":[]}`), "/d", nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(report.Results) != 0 {
		t.Errorf("want no findings, got %d", len(report.Results))
	}
}

func TestRetirePURL(t *testing.T) {
	for _, c := range []struct{ name, version, want string }{
		{"jquery", "1.8.3", "pkg:npm/jquery@1.8.3"},
		{"jquery", "", "pkg:npm/jquery"},
		{"", "1.0", ""},
	} {
		if got := retirePURL(c.name, c.version); got != c.want {
			t.Errorf("retirePURL(%q, %q) = %q, want %q", c.name, c.version, got, c.want)
		}
	}
}

// TestRetireJSIsSelectableOnSCA is the check a unit test of the scanner alone cannot make: a
// scanner a control will not select is one the descriptor accepts and nothing runs.
func TestRetireJSIsSelectableOnSCA(t *testing.T) {
	info := NewRetireJS().Info()
	if !slices.Contains(info.Controls, "sca") {
		t.Fatalf("retirejs does not serve sca: %v", info.Controls)
	}
	if len(info.TargetKinds) != 1 || info.TargetKinds[0] != plugin.TargetRepository {
		t.Errorf("target kinds = %v, want a repository", info.TargetKinds)
	}
}

// writeRetireCache lays out a cache directory the way retire.js does: an index naming the copy it
// last wrote, beside whatever copies it has written over time.
func writeRetireCache(t *testing.T, dir, current string, others ...string) {
	t.Helper()
	idx := `{"https://example.invalid/jsrepository-v5.json":{"date":1,"file":"` + current + `"}}`
	if err := os.WriteFile(filepath.Join(dir, "index.json"), []byte(idx), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, f := range append([]string{current}, others...) {
		if err := os.WriteFile(filepath.Join(dir, f), []byte("{}"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

// The local copy is the one the index names, which is what gets handed to --jsrepo.
func TestRetireLocalRepoFindsWhatTheIndexNames(t *testing.T) {
	dir := t.TempDir()
	writeRetireCache(t, dir, "111.json", "222.json")
	if got, want := retireLocalRepo(dir), filepath.Join(dir, "111.json"); got != want {
		t.Errorf("retireLocalRepo = %q, want %q", got, want)
	}
}

// No index, or an index naming a file that is gone, is no local copy. Handing --jsrepo a path that
// is not there would fail at the tool rather than saying what is missing.
func TestRetireLocalRepoDeclinesWhatIsNotThere(t *testing.T) {
	empty := t.TempDir()
	if got := retireLocalRepo(empty); got != "" {
		t.Errorf("retireLocalRepo on an empty dir = %q", got)
	}

	stale := t.TempDir()
	idx := `{"u":{"date":1,"file":"gone.json"}}`
	if err := os.WriteFile(filepath.Join(stale, "index.json"), []byte(idx), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := retireLocalRepo(stale); got != "" {
		t.Errorf("retireLocalRepo with a missing file = %q", got)
	}

	broken := t.TempDir()
	if err := os.WriteFile(filepath.Join(broken, "index.json"), []byte("not json"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := retireLocalRepo(broken); got != "" {
		t.Errorf("retireLocalRepo with an unreadable index = %q", got)
	}
}

// Copies the index no longer names are removed, so the directory stops growing by one database per
// expiry. The current copy and the index itself survive, and so does anything that is not a copy.
func TestPruneRetireCacheKeepsWhatIsInUse(t *testing.T) {
	dir := t.TempDir()
	writeRetireCache(t, dir, "111.json", "222.json", "333.json")
	if err := os.WriteFile(filepath.Join(dir, "notes.txt"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}

	pruneRetireCache(dir)

	left := map[string]bool{}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		left[e.Name()] = true
	}
	for _, want := range []string{"index.json", "111.json", "notes.txt"} {
		if !left[want] {
			t.Errorf("pruning removed %q", want)
		}
	}
	for _, gone := range []string{"222.json", "333.json"} {
		if left[gone] {
			t.Errorf("pruning kept %q, so the directory still grows per expiry", gone)
		}
	}
}

// Pruning a directory that is not there is not worth failing a scan over.
func TestPruneRetireCacheSurvivesNoDirectory(t *testing.T) {
	pruneRetireCache(filepath.Join(t.TempDir(), "nope"))
}

// The warm runs the tool once, however many times it is asked.
func TestTheWarmFetchesOnce(t *testing.T) {
	var calls int
	dir := t.TempDir()
	w := &retireJSRepoWarmer{cacheDir: func() string { return dir },
		run: func(_ context.Context, _ string, argv []string) ([]byte, error) {
			calls++
			if argv[0] != "retire" {
				t.Errorf("warm ran %q", argv[0])
			}
			return nil, nil
		}}
	for range 3 {
		if err := w.warm(context.Background()); err != nil {
			t.Fatalf("warm: %v", err)
		}
	}
	if calls != 1 {
		t.Errorf("warm ran the tool %d times; concurrent jobs would each fetch", calls)
	}
}

// A warm that could not run says so, rather than leaving every job to find out separately.
func TestTheWarmReportsWhatWentWrong(t *testing.T) {
	dir := t.TempDir()
	w := &retireJSRepoWarmer{cacheDir: func() string { return dir },
		run: func(context.Context, string, []string) ([]byte, error) {
			return nil, errors.New("retire: not found")
		}}
	if err := w.warm(context.Background()); err == nil {
		t.Error("a warm that failed reported nothing")
	}
}

// Offline, the warm fetches nothing and refuses by name when there is no copy to read.
func TestTheWarmOfflineNeedsACopyToPointAt(t *testing.T) {
	t.Setenv("DRAUGR_OFFLINE", "1")
	var calls int
	dir := t.TempDir()
	w := &retireJSRepoWarmer{cacheDir: func() string { return dir },
		run: func(context.Context, string, []string) ([]byte, error) {
			calls++
			return nil, nil
		}}
	err := w.warm(context.Background())
	if calls != 0 {
		t.Error("the warm reached out on a machine that said it has no network")
	}
	if err == nil || !strings.Contains(err.Error(), "offline") {
		t.Errorf("warm err = %v, want one naming what is missing", err)
	}
}

// retire.js reports a failed advisory download in the `errors` array of the JSON it prints on
// stdout, exits 1 and writes nothing to stderr: its real output against a repository it cannot
// reach. A message built from stderr alone is `exit status 1`, which names neither the URL nor the
// cause, at scan time or at prewarm.
func TestRetireJSFailureNamesWhatRetireSaid(t *testing.T) {
	const out = `{"version":"5.7.0","start":"2026-10-05T03:27:34.350Z","data":[],"messages":[],` +
		`"errors":["Error downloading: https://127.0.0.1:9/jsrepository.json: Error: connect ECONNREFUSED 127.0.0.1:9"],` +
		`"time":0.005,"vulnerabilityRepositories":["https://127.0.0.1:9/jsrepository.json"]}`
	failing := []string{"sh", "-c", "printf '%s' '" + out + "'; exit 1"}

	for name, run := range map[string]func(context.Context, string, []string) ([]byte, error){
		"scan":    NewRetireJS().(repoScanner).run,
		"prewarm": sharedRetireJSRepo.run,
	} {
		t.Run(name, func(t *testing.T) {
			_, err := run(context.Background(), "", failing)
			if err == nil {
				t.Fatal("a failed run was accepted")
			}
			for _, want := range []string{"https://127.0.0.1:9/jsrepository.json", "ECONNREFUSED", "exit status 1"} {
				if !strings.Contains(err.Error(), want) {
					t.Errorf("want %q in: %v", want, err)
				}
			}
		})
	}

	// A failure with nothing in `errors` keeps the error it had.
	if _, err := retireRun(execArgvInDir)(context.Background(), "", []string{"sh", "-c", "exit 1"}); err == nil ||
		err.Error() != "exit status 1" {
		t.Errorf("err = %v, want the run's own error", err)
	}
}

// A filesystem failure arrives as Node's error object rather than a sentence, and still reaches the
// reader as the code, the call and the path. Output from retire.js 5.7.0 with a --cachedir whose
// parent does not exist.
func TestRetireJSFailureNamesAnErrorObject(t *testing.T) {
	const out = `{"version":"5.7.0","start":"2026-10-17T04:10:22.633Z","data":[],"messages":[],` +
		`"errors":[{"errno":-2,"code":"ENOENT","syscall":"mkdir","path":"/home/u/.draugr/data/retirejs"}],` +
		`"time":0.001,"vulnerabilityRepositories":["https://raw.githubusercontent.com/RetireJS/retire.js/master/repository/jsrepository-v5.json"]}`
	_, err := retireRun(execArgvInDir)(context.Background(), "", []string{"sh", "-c", "printf '%s' '" + out + "'; exit 1"})
	if err == nil || !strings.Contains(err.Error(), "ENOENT mkdir /home/u/.draugr/data/retirejs (exit status 1)") {
		t.Errorf("err = %v", err)
	}
	for raw, want := range map[string]string{
		`{"message":"socket hang up","code":"ECONNRESET"}`: "socket hang up",
		`42`: "42",
	} {
		if got := retireError([]byte(raw)); got != want {
			t.Errorf("retireError(%s) = %q, want %q", raw, got, want)
		}
	}
}

// The cache directory exists before retire.js runs, parents included, because retire.js creates
// only the last one and a fresh machine has none of them.
func TestRetireCacheIsCreatedWithItsParents(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	dir := retireCache()
	if want := filepath.Join(home, ".draugr", "data", "retirejs"); dir != want {
		t.Fatalf("retireCache = %q, want %q", dir, want)
	}
	if fi, err := os.Stat(dir); err != nil || !fi.IsDir() {
		t.Errorf("not created: %v", err)
	}
	if args := strings.Join(retireJSArgs("/src", plugin.Config{}), " "); !strings.Contains(args, "--cachedir "+dir) {
		t.Errorf("args = %s", args)
	}

	// Where the directory cannot be made, retire.js keeps its own default.
	blocked := t.TempDir()
	t.Setenv("HOME", blocked)
	if err := os.WriteFile(filepath.Join(blocked, ".draugr"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if got := retireCache(); got != "" {
		t.Errorf("retireCache under a file = %q, want none", got)
	}
}

// Offline, retire.js runs only against a local copy of its advisory database: without --jsrepo it
// would download the database itself, so the run is refused before retire.js starts.
func TestRetireJSRefusesOfflineWithoutALocalCopy(t *testing.T) {
	offline(t)
	ran := false
	run := retireRun(func(context.Context, string, []string) ([]byte, error) { ran = true; return []byte(`{}`), nil })
	_, err := run(context.Background(), "", []string{"retire", "--path", "."})
	if err == nil || !strings.HasPrefix(err.Error(), "retire.js cannot run offline") ||
		!strings.Contains(err.Error(), netpolicy.Because()) || ran {
		t.Errorf("without a copy: err = %v, ran = %v", err, ran)
	}
	if _, err := run(context.Background(), "", []string{"retire", "--path", ".", "--jsrepo", "/copy/jsrepository.json"}); err != nil || !ran {
		t.Errorf("with a copy: err = %v, ran = %v", err, ran)
	}
}
