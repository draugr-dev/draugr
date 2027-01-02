package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/draugr-dev/draugr/internal/feeds"
	"github.com/draugr-dev/draugr/pkg/saga"
)

// cacheHome points feeds.Dir() at a temporary home and returns the cache directory.
func cacheHome(t *testing.T) string {
	t.Helper()
	t.Setenv("HOME", t.TempDir())
	dir, err := feeds.Dir()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(dir, 0o750); err != nil {
		t.Fatal(err)
	}
	return dir
}

// seed writes a feed file and a manifest entry aged by the given duration.
func seed(t *testing.T, dir string, n feeds.Name, body string, age time.Duration) {
	t.Helper()
	if err := os.WriteFile(feeds.Path(dir, n), []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	m := map[feeds.Name]feeds.Record{}
	manifest := filepath.Join(dir, ".draugr-feeds.json")
	if data, err := os.ReadFile(manifest); err == nil { // #nosec G304 -- under the test's temp dir
		_ = json.Unmarshal(data, &m)
	}
	m[n] = feeds.Record{
		URL:       feeds.URL(n),
		FetchedAt: time.Now().Add(-age),
		SHA256:    strings.Repeat("a", 64),
		Bytes:     int64(len(body)),
	}
	data, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(manifest, data, 0o600); err != nil {
		t.Fatal(err)
	}
}

const kevJSON = `{"vulnerabilities":[{"cveID":"CVE-2021-44228"}]}`

func TestFeedNames(t *testing.T) {
	if got, err := feedNames(nil); err != nil || len(got) != len(feeds.Names()) {
		t.Errorf("no arguments should mean every feed: %v %v", got, err)
	}
	if got, err := feedNames([]string{"KEV"}); err != nil || len(got) != 1 || got[0] != feeds.KEV {
		t.Errorf("case should not matter: %v %v", got, err)
	}
	if _, err := feedNames([]string{"nvd"}); err == nil {
		t.Error("an unknown feed was accepted")
	}
}

func TestFeedsStatus(t *testing.T) {
	dir := cacheHome(t)
	now := time.Now()

	var buf bytes.Buffer
	feedsStatus(&buf, dir, now, defaultFeedLimit())
	if !strings.Contains(buf.String(), "Nothing cached") {
		t.Errorf("an empty cache should say so plainly:\n%s", buf.String())
	}

	seed(t, dir, feeds.KEV, kevJSON, 2*time.Hour)
	buf.Reset()
	feedsStatus(&buf, dir, now, defaultFeedLimit())
	got := buf.String()
	if !strings.Contains(got, "2 hours") || !strings.Contains(got, "sha256:") {
		t.Errorf("missing age or digest:\n%s", got)
	}
	if !strings.Contains(got, "epss and govulndb are not cached. Run `draugr feeds update epss govulndb`") {
		t.Errorf("should name the feed that is still missing:\n%s", got)
	}
	if strings.Contains(got, "stale") {
		t.Errorf("two hours is not stale:\n%s", got)
	}

	seed(t, dir, feeds.EPSS, "cve,epss\n", 50*time.Hour)
	buf.Reset()
	feedsStatus(&buf, dir, now, defaultFeedLimit())
	if got := buf.String(); !strings.Contains(got, "(stale)") {
		t.Errorf("a two-day-old feed is stale:\n%s", got)
	}

	// A stale Go database is refused by a scan rather than read, and the status says so instead
	// of promising the report will merely be marked stale.
	seed(t, dir, feeds.GoVulnDB, "", 50*time.Hour)
	buf.Reset()
	feedsStatus(&buf, dir, now, defaultFeedLimit())
	got = buf.String()
	if !strings.Contains(got, "govulndb older than") || !strings.Contains(got, "A scan fetches it again before it runs") {
		t.Errorf("a stale Go database should be named as unread:\n%s", got)
	}
	if strings.Contains(got, "govulndb older than 1 day. A scan uses it") || strings.Contains(got, "and govulndb older") {
		t.Errorf("the Go database was given the exploitability feeds' consequence:\n%s", got)
	}
}

// stubFetch replaces the real fetch for the duration of a test, writing body into the cache
// and recording it, so the command can be exercised end to end without a network.
func stubFetch(t *testing.T, body string, err error) *int {
	t.Helper()
	calls := 0
	prev := fetchFeed
	t.Cleanup(func() { fetchFeed = prev })
	fetchFeed = func(_ context.Context, dir string, n feeds.Name, _ *http.Client) (feeds.Record, error) {
		calls++
		if err != nil {
			return feeds.Record{}, err
		}
		seed(t, dir, n, body, 0)
		return feeds.Load(dir)[n], nil
	}
	return &calls
}

func TestUpdateFeeds(t *testing.T) {
	dir := cacheHome(t)
	calls := stubFetch(t, kevJSON, nil)

	cmd := newFeedsCommand()
	var buf bytes.Buffer
	cmd.SetOut(&buf)

	if err := updateFeeds(cmd, dir, feeds.Names(), false, defaultFeedLimit()); err != nil {
		t.Fatal(err)
	}
	if *calls != len(feeds.Names()) {
		t.Errorf("fetched %d feeds, want %d", *calls, len(feeds.Names()))
	}
	if got := buf.String(); !strings.Contains(got, "kev") || !strings.Contains(got, "epss") {
		t.Errorf("both feeds should be reported:\n%s", got)
	}

	// A second run leaves a current copy alone. Refetching 10 MiB because someone ran the
	// command twice is the behavior that makes people stop running it.
	buf.Reset()
	before := *calls
	if err := updateFeeds(cmd, dir, feeds.Names(), false, defaultFeedLimit()); err != nil {
		t.Fatal(err)
	}
	if *calls != before {
		t.Errorf("a current cache was refetched (%d extra calls)", *calls-before)
	}
	if !strings.Contains(buf.String(), "current") {
		t.Errorf("should say why it did nothing:\n%s", buf.String())
	}

	// --force overrides that.
	if err := updateFeeds(cmd, dir, feeds.Names(), true, defaultFeedLimit()); err != nil {
		t.Fatal(err)
	}
	if *calls != before+len(feeds.Names()) {
		t.Errorf("--force did not refetch: %d calls, want %d", *calls, before+len(feeds.Names()))
	}
}

func TestUpdateFeedsStopsAtTheFirstFailure(t *testing.T) {
	dir := cacheHome(t)
	calls := stubFetch(t, "", errors.New("cisa is down"))

	cmd := newFeedsCommand()
	cmd.SetOut(io.Discard)
	err := updateFeeds(cmd, dir, feeds.Names(), false, defaultFeedLimit())
	if err == nil {
		t.Fatal("a failed fetch was reported as success")
	}
	if !strings.Contains(err.Error(), "cisa is down") {
		t.Errorf("the upstream error should survive: %v", err)
	}
	// One attempt, not two: a partial success the next scan cannot distinguish from a full one
	// is worse than a clean stop.
	if *calls != 1 {
		t.Errorf("kept going after a failure: %d calls", *calls)
	}
}

func TestShort(t *testing.T) {
	if got := short(strings.Repeat("a", 64)); got != "sha256:"+strings.Repeat("a", 12) {
		t.Errorf("short digest = %q", got)
	}
	if got := short("abc"); got != "abc" {
		t.Errorf("a short string should pass through: %q", got)
	}
}

func TestExploitSettingsDescriptorOnly(t *testing.T) {
	th := 0.1
	got := exploitSettings(scanOptions{epssThreshold: 0.5, setFlags: map[string]bool{}},
		&saga.ExploitabilityConfig{KEV: "cache", EPSS: "auto", EPSSThreshold: &th, MaxAge: "168h"})

	if got.KEV != "cache" || got.EPSS != "auto" {
		t.Errorf("descriptor sources ignored: %+v", got)
	}
	if got.Threshold != 0.1 {
		t.Errorf("threshold = %v, want the descriptor's 0.1, the flag's default must not win", got.Threshold)
	}
	if got.MaxAge != 168*time.Hour {
		t.Errorf("maxAge = %v, want 168h", got.MaxAge)
	}
	// The error a reader gets should name the thing they would edit.
	if got.KEVFrom != "config.exploitability.kev" {
		t.Errorf("kevFrom = %q", got.KEVFrom)
	}
}

func TestExploitSettingsFlagsOverride(t *testing.T) {
	th := 0.1
	cfg := &saga.ExploitabilityConfig{KEV: "cache", EPSS: "cache", EPSSThreshold: &th}
	opts := scanOptions{
		kevFile: "/tmp/kev.json", epssThreshold: 0.9,
		setFlags: map[string]bool{"kev": true, "epss-threshold": true},
	}
	got := exploitSettings(opts, cfg)

	if got.KEV != "/tmp/kev.json" || got.KEVFrom != "--kev" {
		t.Errorf("--kev did not win: %+v", got)
	}
	if got.Threshold != 0.9 {
		t.Errorf("threshold = %v, want the flag's 0.9", got.Threshold)
	}
	// --epss was not typed, so the descriptor still supplies it.
	if got.EPSS != "cache" || got.EPSSFrom != "config.exploitability.epss" {
		t.Errorf("an untyped flag should not clear the descriptor: %+v", got)
	}
}

func TestExploitSettingsThresholdTypedAtItsDefault(t *testing.T) {
	// --epss-threshold 0.5 is the default *value*, and passing it deliberately must still beat
	// a descriptor that says otherwise. This is why resolution reads which flags were typed
	// rather than comparing against defaults.
	th := 0.1
	got := exploitSettings(
		scanOptions{epssThreshold: 0.5, setFlags: map[string]bool{"epss-threshold": true}},
		&saga.ExploitabilityConfig{EPSS: "cache", EPSSThreshold: &th})
	if got.Threshold != 0.5 {
		t.Errorf("threshold = %v, want 0.5, an explicit flag at its default value still wins", got.Threshold)
	}
}

func TestExploitSettingsNoFlagProvenance(t *testing.T) {
	// A programmatic caller has no flag information, so a nil setFlags cannot mean "the caller set
	// nothing". Its values have to be honored rather than silently dropped.
	got := exploitSettings(scanOptions{kevFile: "/tmp/kev.json", epssThreshold: 0.3}, nil)
	if got.KEV != "/tmp/kev.json" || got.Threshold != 0.3 {
		t.Errorf("programmatic options were dropped: %+v", got)
	}
	if got.MaxAge != feeds.DefaultMaxAge {
		t.Errorf("maxAge = %v, want the default", got.MaxAge)
	}
}

func TestExploitSettingsOffByDefault(t *testing.T) {
	got := exploitSettings(scanOptions{epssThreshold: 0.5, setFlags: map[string]bool{}}, nil)
	if got.KEV != "" || got.EPSS != "" {
		t.Errorf("enrichment should be off with neither a flag nor a descriptor: %+v", got)
	}
}

// A fetch that fails with a copy already on disk must not fail the run.
//
// This step exists so a scan cannot rank everything as though nothing were exploited. A cached
// catalog does not do that. It ranks on data of a known age, and the report says how old. So
// blocking a pipeline on somebody else's outage buys nothing when the answer is already here,
// which is what a release blocked on a 403 from CISA costs.
func TestUpdateFeedsKeepsTheCachedCopyWhenAFetchFails(t *testing.T) {
	dir := cacheHome(t)
	// Stale, so the fetch is attempted rather than skipped as current.
	for _, n := range feeds.Names() {
		seed(t, dir, n, kevJSON, 30*24*time.Hour)
	}
	stubFetch(t, "", errors.New("unexpected status 403 Forbidden"))

	cmd := newFeedsCommand()
	var buf bytes.Buffer
	cmd.SetOut(&buf)

	if err := updateFeeds(cmd, dir, feeds.Names(), false, defaultFeedLimit()); err != nil {
		t.Fatalf("a cached copy should survive a failed fetch: %v", err)
	}
	got := buf.String()
	// Both feeds, because stopping at the first would leave the second unattempted for a reason
	// that no longer stops anything.
	for _, n := range feeds.Names() {
		if !strings.Contains(got, string(n)) {
			t.Errorf("%s was not reported:\n%s", n, got)
		}
	}
	// The age is the point: a reader has to be able to tell how old the ranking now is.
	if !strings.Contains(got, "kept the cached copy") || !strings.Contains(got, "403") {
		t.Errorf("should say what it kept and why:\n%s", got)
	}
	// And the file is still there to be scanned with.
	if len(feeds.Load(dir)) != len(feeds.Names()) {
		t.Errorf("a failed fetch removed the cache: %v", feeds.Load(dir))
	}
}

// With nothing cached there is no answer to keep, and a scan would rank everything as though
// nothing were exploited. That is the case the hard failure exists for, and it stays.
func TestUpdateFeedsStillFailsWithAnEmptyCache(t *testing.T) {
	dir := cacheHome(t)
	stubFetch(t, "", errors.New("unexpected status 403 Forbidden"))

	cmd := newFeedsCommand()
	cmd.SetOut(io.Discard)
	if err := updateFeeds(cmd, dir, feeds.Names(), false, defaultFeedLimit()); err == nil {
		t.Fatal("a failed fetch with no cache was reported as success")
	}
}

// Whichever source won has to name itself. A threshold in a report without its source is a line
// somebody drew that nobody can attribute. And the answer decides whether a band a reader
// disputes is a policy or an accident.
func TestExploitSettingsThresholdNamesWhatSetIt(t *testing.T) {
	th := 0.1
	for _, tc := range []struct {
		name string
		opts scanOptions
		cfg  *saga.ExploitabilityConfig
		want string
	}{
		{
			"nothing set it",
			scanOptions{epssThreshold: 0.5, setFlags: map[string]bool{}},
			&saga.ExploitabilityConfig{EPSS: "cache"},
			"the default",
		},
		{
			"the descriptor set it",
			scanOptions{epssThreshold: 0.5, setFlags: map[string]bool{}},
			&saga.ExploitabilityConfig{EPSS: "cache", EPSSThreshold: &th},
			"config.exploitability.epssThreshold",
		},
		{
			"the flag set it, over a descriptor that also did",
			scanOptions{epssThreshold: 0.9, setFlags: map[string]bool{"epss-threshold": true}},
			&saga.ExploitabilityConfig{EPSS: "cache", EPSSThreshold: &th},
			"--epss-threshold",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := exploitSettings(tc.opts, tc.cfg); got.ThresholdFrom != tc.want {
				t.Errorf("thresholdFrom = %q, want %q", got.ThresholdFrom, tc.want)
			}
		})
	}
}

// sagaWithMaxAge is a descriptor whose config.exploitability.maxAge is the given duration.
func sagaWithMaxAge(maxAge string) string {
	return `
project: app
release:
  version: "1.0"
config:
  exploitability:
    epss: auto
    maxAge: ` + maxAge + `
components:
  - name: c
    images:
      - image: repo/x:1
`
}

// The status and the update read the limit a scan of the same descriptor reads. A week-long
// maxAge makes a two-day-old copy current for `auto`, so the status must not mark it stale and
// the update must not refetch it.
func TestFeedsHonorTheDescriptorsMaxAge(t *testing.T) {
	dir := cacheHome(t)
	for _, n := range feeds.Names() {
		seed(t, dir, n, kevJSON, 50*time.Hour)
	}
	path := writeSaga(t, sagaWithMaxAge("168h"))

	limit, err := resolveFeedLimit(path, "feeds status --saga")
	if err != nil {
		t.Fatal(err)
	}
	if limit.maxAge != 168*time.Hour {
		t.Fatalf("maxAge = %v, want the descriptor's 168h", limit.maxAge)
	}

	var buf bytes.Buffer
	feedsStatus(&buf, dir, time.Now(), limit)
	got := buf.String()
	if strings.Contains(got, "stale)") || strings.Contains(got, "older than") {
		t.Errorf("a two-day-old copy is current under a 168h maxAge:\n%s", got)
	}
	if want := "Stale after 168h · config.exploitability.maxAge in " + path; !strings.Contains(got, want) {
		t.Errorf("the status should name the limit and the file it came from, want %q:\n%s", want, got)
	}

	calls := stubFetch(t, kevJSON, nil)
	cmd := newFeedsCommand()
	buf.Reset()
	cmd.SetOut(&buf)
	if err := updateFeeds(cmd, dir, feeds.Names(), false, limit); err != nil {
		t.Fatal(err)
	}
	if *calls != 0 {
		t.Errorf("refetched %d feeds the descriptor's maxAge calls current", *calls)
	}
	if !strings.Contains(buf.String(), "current (2 days old)") || !strings.Contains(buf.String(), "Stale after 168h") {
		t.Errorf("the update should say each copy is current and under which limit:\n%s", buf.String())
	}

	// The same cache is stale under the default limit, and is fetched.
	if err := updateFeeds(cmd, dir, feeds.Names(), false, defaultFeedLimit()); err != nil {
		t.Fatal(err)
	}
	if *calls != len(feeds.Names()) {
		t.Errorf("fetched %d feeds under the default limit, want %d", *calls, len(feeds.Names()))
	}
}

// A shorter maxAge marks a copy stale that the default would call current, and the stale lines
// state that limit rather than the default's day.
func TestFeedsStatusShorterMaxAge(t *testing.T) {
	dir := cacheHome(t)
	seed(t, dir, feeds.EPSS, "cve,epss\n", 3*time.Hour)
	seed(t, dir, feeds.GoVulnDB, "", 3*time.Hour)
	limit, err := resolveFeedLimit(writeSaga(t, sagaWithMaxAge("2h")), "feeds status --saga")
	if err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	feedsStatus(&buf, dir, time.Now(), limit)
	got := buf.String()
	for _, want := range []string{"3 hours (stale)", "epss older than 2 hours", "govulndb older than 2 hours"} {
		if !strings.Contains(got, want) {
			t.Errorf("missing %q:\n%s", want, got)
		}
	}
}

// Zero is how a pinned runner says a copy never goes stale, and the line says that rather than
// "stale after 0s".
func TestFeedsMaxAgeZeroIsNeverStale(t *testing.T) {
	dir := cacheHome(t)
	seed(t, dir, feeds.KEV, kevJSON, 90*24*time.Hour)
	path := writeSaga(t, sagaWithMaxAge("0s"))
	limit, err := resolveFeedLimit(path, "feeds status --saga")
	if err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	feedsStatus(&buf, dir, time.Now(), limit)
	got := buf.String()
	if strings.Contains(got, "(stale)") {
		t.Errorf("a 0s maxAge is never stale:\n%s", got)
	}
	if want := "Never stale · config.exploitability.maxAge in " + path; !strings.Contains(got, want) {
		t.Errorf("want %q:\n%s", want, got)
	}
}

func TestResolveFeedLimit(t *testing.T) {
	// The cache is the machine's, so a descriptor in the working directory is not read: one that
	// is broken, ambiguous, or needs variables and git access must not change what a cache command
	// does there.
	for name, files := range map[string][]string{
		"one descriptor here":      {"draugr.saga.yaml"},
		"two descriptors here":     {"a.saga.yaml", "b.saga.yaml"},
		"a broken descriptor here": {"broken.saga.yaml"},
	} {
		t.Run("without --saga, "+name+" is not read", func(t *testing.T) {
			dir := t.TempDir()
			for _, f := range files {
				body := sagaWithMaxAge("72h")
				if strings.HasPrefix(f, "broken") {
					body = "release: [\n"
				}
				writeSagaAt(t, dir, f, body)
			}
			t.Chdir(dir)
			limit, err := resolveFeedLimit("", "feeds status --saga")
			if err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(limit, defaultFeedLimit()) || limit.maxAge != feeds.DefaultMaxAge {
				t.Errorf("limit = %+v, want the default", limit)
			}
			if want := "Stale after 24h · default · --saga applies a descriptor's config.exploitability.maxAge"; limit.line() != want {
				t.Errorf("line = %q, want %q", limit.line(), want)
			}
		})
	}
	t.Run("a descriptor without maxAge is the default, and says so", func(t *testing.T) {
		path := writeSaga(t, sagaWithImage)
		limit, err := resolveFeedLimit(path, "feeds status --saga")
		if err != nil {
			t.Fatal(err)
		}
		if limit.maxAge != feeds.DefaultMaxAge {
			t.Errorf("limit = %+v, want the default", limit)
		}
		if want := "Stale after 24h · default · " + path + " sets no config.exploitability.maxAge"; limit.line() != want {
			t.Errorf("line = %q, want %q", limit.line(), want)
		}
	})
	t.Run("--saga naming a directory with no descriptor is refused", func(t *testing.T) {
		dir := t.TempDir()
		_, err := resolveFeedLimit(dir, "feeds status --saga")
		if err == nil || !strings.Contains(err.Error(), "--saga: no *.saga.yaml in "+dir) {
			t.Errorf("err = %v, want a refusal naming the directory", err)
		}
	})
	t.Run("an invalid descriptor is refused", func(t *testing.T) {
		if _, err := resolveFeedLimit(writeSaga(t, sagaWithMaxAge("a week")), "feeds status --saga"); err == nil {
			t.Error("an unparseable maxAge was accepted")
		}
	})
	t.Run("a missing --saga file is refused", func(t *testing.T) {
		if _, err := resolveFeedLimit(filepath.Join(t.TempDir(), "nope.saga.yaml"), "feeds status --saga"); err == nil {
			t.Error("a missing descriptor was accepted")
		}
	})
}

// The commands themselves, so the flag is proven to reach the limit rather than only the
// function the flag is meant to call.
func TestFeedsCommandsReadSaga(t *testing.T) {
	dir := cacheHome(t)
	for _, n := range feeds.Names() {
		seed(t, dir, n, kevJSON, 50*time.Hour)
	}
	path := writeSaga(t, sagaWithMaxAge("168h"))
	calls := stubFetch(t, kevJSON, nil)

	for _, args := range [][]string{{"status", "--saga", path}, {"update", "--saga", path}} {
		cmd := newFeedsCommand()
		var buf bytes.Buffer
		cmd.SetOut(&buf)
		cmd.SetErr(io.Discard)
		cmd.SetArgs(args)
		if err := cmd.Execute(); err != nil {
			t.Fatalf("%v: %v", args, err)
		}
		if !strings.Contains(buf.String(), "Stale after 168h") {
			t.Errorf("%v did not apply the descriptor's limit:\n%s", args, buf.String())
		}
	}
	if *calls != 0 {
		t.Errorf("update refetched %d current feeds", *calls)
	}

	for _, sub := range []string{"status", "update"} {
		cmd := newFeedsCommand()
		cmd.SetOut(io.Discard)
		cmd.SetErr(io.Discard)
		cmd.SetArgs([]string{sub, "--saga", t.TempDir()})
		if err := cmd.Execute(); err == nil {
			t.Errorf("feeds %s accepted a --saga with no descriptor", sub)
		}
	}
}

// The help says which feeds a scan fetches on its own, since a reader deciding whether a scan
// touches the network reads it there: kev and epss when set to auto, and govulndb when a copy
// somebody fetched is refused. A help that says a scan never fetches is wrong for both.
func TestFeedsHelpSaysWhenAScanFetches(t *testing.T) {
	long := newFeedsCommand().Long
	for _, want := range []string{"kev, epss  when", "says auto", "govulndb   online", "fails its checks"} {
		if !strings.Contains(long, want) {
			t.Errorf("draugr feeds --help does not say %q:\n%s", want, long)
		}
	}
	if strings.Contains(long, "never fetches") || strings.Contains(long, "without the network") {
		t.Errorf("draugr feeds --help says a scan does not fetch:\n%s", long)
	}
}

// A descriptor naming OSV.dev advisories puts their feeds on the status, missing until fetched, and
// an update with no feed named fetches them beside the others. Without a descriptor an advisory feed
// is listed only once something cached it.
func TestFeedsCommandsCarryTheAdvisoriesADescriptorNames(t *testing.T) {
	dir := cacheHome(t)
	for _, n := range feeds.Names() {
		seed(t, dir, n, kevJSON, time.Hour)
	}
	path := writeSaga(t, `
project: app
release:
  version: "1.0"
config:
  exploitability:
    kev: cache
    advisories: [crates.io]
components:
  - name: c
    images:
      - image: repo/x:1
`)
	run := func(args ...string) string {
		t.Helper()
		cmd := newFeedsCommand()
		var buf bytes.Buffer
		cmd.SetOut(&buf)
		cmd.SetErr(io.Discard)
		cmd.SetArgs(args)
		if err := cmd.Execute(); err != nil {
			t.Fatalf("%v: %v", args, err)
		}
		return buf.String()
	}

	if got := run("status"); strings.Contains(got, "osv-") {
		t.Errorf("an advisory feed nothing asked for was listed:\n%s", got)
	}
	got := run("status", "--saga", path)
	if !strings.Contains(got, "osv-crates.io is not cached. Run `draugr feeds update osv-crates.io`") ||
		!strings.Contains(got, "OSV.dev advisories for crates.io · https://storage.googleapis.com/osv-vulnerabilities/crates.io/all.zip") {
		t.Errorf("the descriptor's advisories are missing from the status:\n%s", got)
	}

	calls := stubFetch(t, `[{"id":"RUSTSEC-2016-0001","aliases":["CVE-2016-10931"]}]`, nil)
	if got := run("update", "--saga", path); !strings.Contains(got, "osv-crates.io fetching") || *calls != 1 {
		t.Errorf("update fetched %d feeds, want only osv-crates.io:\n%s", *calls, got)
	}
	if got := run("status"); !strings.Contains(got, "osv-crates.io") || strings.Contains(got, "not cached") {
		t.Errorf("a cached advisory feed is listed without a descriptor:\n%s", got)
	}
	if _, err := feedNames([]string{"osv-npm"}); err != nil {
		t.Errorf("an advisory feed named on the command line: %v", err)
	}
	if _, err := feedNames([]string{"osv-maven"}); err == nil || !strings.Contains(err.Error(), "osv-npm") ||
		!strings.Contains(err.Error(), "debian-tracker") {
		t.Errorf("err = %v, want the known feeds, advisory ones and the Debian tracker included", err)
	}
}

// A descriptor setting debianTracker puts the tracker on the status, missing until fetched, and an
// update with no feed named fetches it beside the others. Without a descriptor it is listed only once
// something cached it, and a stale copy is said not to be read.
func TestFeedsCommandsCarryTheDebianTrackerADescriptorSets(t *testing.T) {
	dir := cacheHome(t)
	for _, n := range feeds.Names() {
		seed(t, dir, n, kevJSON, time.Hour)
	}
	path := writeSaga(t, `
project: app
release:
  version: "1.0"
config:
  exploitability:
    debianTracker: cache
components:
  - name: c
    images:
      - image: debian:13
`)
	run := func(args ...string) string {
		t.Helper()
		cmd := newFeedsCommand()
		var buf bytes.Buffer
		cmd.SetOut(&buf)
		cmd.SetErr(io.Discard)
		cmd.SetArgs(args)
		if err := cmd.Execute(); err != nil {
			t.Fatalf("%v: %v", args, err)
		}
		return buf.String()
	}

	if got := run("status"); strings.Contains(got, "debian-tracker") {
		t.Errorf("a tracker nothing asked for was listed:\n%s", got)
	}
	got := run("status", "--saga", path)
	if !strings.Contains(got, "debian-tracker is not cached. Run `draugr feeds update debian-tracker`") ||
		!strings.Contains(got, "salsa.debian.org · https://security-tracker.debian.org/tracker/data/json") {
		t.Errorf("the descriptor's tracker is missing from the status:\n%s", got)
	}

	calls := stubFetch(t, `{"releases":{"13":"trixie"},"unimportant":{"trixie":{"openssh":{"CVE-2026-123158":["1:10.0p1-7+deb13u4"]}}}}`, nil)
	if got := run("update", "--saga", path); !strings.Contains(got, "debian-tracker fetching") || *calls != 1 {
		t.Errorf("update fetched %d feeds, want only debian-tracker:\n%s", *calls, got)
	}
	if got := run("status"); !strings.Contains(got, "debian-tracker") || strings.Contains(got, "not cached") {
		t.Errorf("a cached tracker is listed without a descriptor:\n%s", got)
	}

	seed(t, dir, feeds.DebianTracker, "{}", 48*time.Hour)
	if got := run("status"); !strings.Contains(got, "debian-tracker older than 24 hours. A scan does not read it") {
		t.Errorf("a stale tracker is not said to be unread:\n%s", got)
	}
}
