package scanners

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/draugr-dev/draugr/internal/feeds"
	"github.com/draugr-dev/draugr/internal/netpolicy"
	"github.com/draugr-dev/draugr/pkg/plugin"
)

func TestMain(m *testing.M) {
	// No test reads the developer's own ~/.draugr/feeds. A copy fetched there would otherwise
	// change what govulncheck is pointed at, and a test that passes on one machine fails on the
	// next for a reason nobody can see.
	findLocalGoVulnDB = func(time.Time, time.Duration) (feeds.LocalGoVulnDB, error) {
		return feeds.LocalGoVulnDB{}, feeds.ErrNoLocalGoVulnDB
	}
	// Nor the developer's own govulncheck: the Go it was built with would decide which test modules
	// a scan refuses. A test that is about that names a build Go itself.
	govulncheckBuildGo = func() string { return "" }
	// Nor fetch the Go vulnerability database: a test about the refresh supplies its own fetch.
	fetchGoVulnDB = func(context.Context) error { return errors.New("no test fetches the Go vulnerability database") }
	// Nor the developer's own Trivy: its version is kept for the process, so one test asking would
	// set the flags every later test builds, and the outcome would depend on what is on PATH and on
	// the order tests ran in. A test about a version sets its own.
	sharedTrivyVersion = &trivyVersionProbe{run: func(context.Context, []string) ([]byte, error) {
		return nil, errors.New("no test reads the machine's Trivy")
	}}
	// Nor a tool directory the developer's shell exported: a test that isolates Draugr's directory
	// by setting HOME reads the temporary home it set. A test about DRAUGR_HOME sets it itself.
	_ = os.Unsetenv("DRAUGR_HOME")
	os.Exit(m.Run())
}

// useGoVulnDB makes find the source of the local database for one test, and resets the choice
// either side of it.
func useGoVulnDB(t *testing.T, find func(time.Time, time.Duration) (feeds.LocalGoVulnDB, error)) {
	t.Helper()
	orig := findLocalGoVulnDB
	findLocalGoVulnDB = find
	SetFeedMaxAge(feeds.DefaultMaxAge)
	t.Cleanup(func() {
		findLocalGoVulnDB = orig
		SetFeedMaxAge(feeds.DefaultMaxAge)
	})
}

var fetched = time.Date(2026, 9, 23, 8, 0, 0, 0, time.UTC)

func localCopy(time.Time, time.Duration) (feeds.LocalGoVulnDB, error) {
	return feeds.LocalGoVulnDB{Path: "/cache/govulndb", Record: feeds.Record{FetchedAt: fetched}}, nil
}

func refusedCopy(time.Time, time.Duration) (feeds.LocalGoVulnDB, error) {
	return feeds.LocalGoVulnDB{}, errors.New("local Go vulnerability database: index/modules.json lists no modules")
}

func noCopy(time.Time, time.Duration) (feeds.LocalGoVulnDB, error) {
	return feeds.LocalGoVulnDB{}, feeds.ErrNoLocalGoVulnDB
}

func offline(t *testing.T) {
	t.Helper()
	netpolicy.SetOffline(true)
	t.Cleanup(func() { netpolicy.SetOffline(false) })
}

func goModule(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "go.mod"), []byte("module example.com/m\n\ngo 1.21\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "main.go"), []byte(goMain), 0o600); err != nil {
		t.Fatal(err)
	}
	return dir
}

func dbArg(argv []string) string {
	if i := slices.Index(argv, "-db"); i >= 0 && i+1 < len(argv) {
		return argv[i+1]
	}
	return ""
}

func TestGovulncheckReadsACheckedLocalCopy(t *testing.T) {
	useGoVulnDB(t, localCopy)
	for _, argv := range govulncheckArgs(goModule(t), nil, plugin.Config{}) {
		if got := dbArg(argv); got != "file:///cache/govulndb" {
			t.Errorf("argv = %v, want -db file:///cache/govulndb", argv)
		}
		// -db is a flag of the scan, so it must come before the package pattern.
		if slices.Index(argv, "-db") > slices.Index(argv, "./...") {
			t.Errorf("-db after the pattern: %v", argv)
		}
	}
	if got := resolveGovulnDB().describe(); got != "local copy, fetched 2026-09-23" {
		t.Errorf("describe = %q", got)
	}
	if err := govulncheckPreflight(context.Background()); err != nil {
		t.Errorf("a usable copy was refused: %v", err)
	}
}

// Offline makes no difference to a usable copy: it is what the operator put there.
func TestGovulncheckReadsTheLocalCopyOffline(t *testing.T) {
	offline(t)
	useGoVulnDB(t, localCopy)
	if err := govulncheckPreflight(context.Background()); err != nil {
		t.Fatalf("offline with a usable copy: %v", err)
	}
	if got := dbArg(govulncheckArgs(goModule(t), nil, plugin.Config{})[0]); got == "" {
		t.Error("offline with a usable copy, and govulncheck was not pointed at it")
	}
}

// govulncheck reports "No vulnerabilities found" and exits 0 against an empty database, so a copy
// that fails its checks must never reach -db, online or off.
func TestGovulncheckNeverReadsARefusedCopy(t *testing.T) {
	useGoVulnDB(t, refusedCopy)
	for _, argv := range govulncheckArgs(goModule(t), nil, plugin.Config{}) {
		if got := dbArg(argv); got != "" {
			t.Errorf("a refused copy was passed to govulncheck: %v", argv)
		}
	}
	// Online, the run queries vuln.go.dev and the report says why the copy was not used.
	if err := govulncheckPreflight(context.Background()); err != nil {
		t.Errorf("online, a refused copy should fall back to vuln.go.dev: %v", err)
	}
	if got := resolveGovulnDB().describe(); !strings.HasPrefix(got, "vuln.go.dev (local Go vulnerability database: ") ||
		!strings.Contains(got, "lists no modules") {
		t.Errorf("describe = %q, want vuln.go.dev with the reason the copy was refused", got)
	}
}

func TestGovulncheckRefusesToRunOfflineWithoutAUsableCopy(t *testing.T) {
	for name, find := range map[string]func(time.Time, time.Duration) (feeds.LocalGoVulnDB, error){
		"refused copy": refusedCopy,
		"no copy":      noCopy,
	} {
		t.Run(name, func(t *testing.T) {
			offline(t)
			useGoVulnDB(t, find)
			err := govulncheckPreflight(context.Background())
			if err == nil || !strings.Contains(err.Error(), "cannot run offline") {
				t.Fatalf("err = %v, want govulncheck refused offline", err)
			}

			// Through Scan, before any checkout: a control error, never a clean result.
			s := NewGovulncheck().(repoScanner)
			_, err = s.Scan(context.Background(), plugin.RepositoryTarget{URL: "https://example.com/r.git"}, nil)
			if err == nil || !strings.Contains(err.Error(), "cannot run offline") {
				t.Errorf("Scan err = %v, want the offline refusal", err)
			}
		})
	}
}

func TestGovulncheckWithNoCopyUsesTheDefaultDatabase(t *testing.T) {
	useGoVulnDB(t, noCopy)
	if got := dbArg(govulncheckArgs(goModule(t), nil, plugin.Config{})[0]); got != "" {
		t.Errorf("-db %q with no local copy", got)
	}
	if got := resolveGovulnDB().describe(); got != "vuln.go.dev" {
		t.Errorf("describe = %q, want vuln.go.dev", got)
	}
}

// The limit the scan configures is the one the lookup is asked to apply.
func TestSetFeedMaxAgeReachesTheLookup(t *testing.T) {
	var asked time.Duration
	useGoVulnDB(t, func(_ time.Time, maxAge time.Duration) (feeds.LocalGoVulnDB, error) {
		asked = maxAge
		return noCopy(time.Time{}, 0)
	})
	SetFeedMaxAge(72 * time.Hour)
	resolveGovulnDB()
	if asked != 72*time.Hour {
		t.Errorf("lookup asked for %v, want 72h", asked)
	}
}

// The choice is made once per run, so every module and every component reads one database and
// the report makes one statement about it.
func TestGovulnDBIsResolvedOnce(t *testing.T) {
	calls := 0
	useGoVulnDB(t, func(now time.Time, maxAge time.Duration) (feeds.LocalGoVulnDB, error) {
		calls++
		return localCopy(now, maxAge)
	})
	for range 3 {
		resolveGovulnDB()
	}
	if calls != 1 {
		t.Errorf("resolved %d times, want once", calls)
	}
}

func TestParseGovulncheckNamesTheDatabase(t *testing.T) {
	useGoVulnDB(t, localCopy)
	out, err := os.ReadFile("testdata/govulncheck-reachable.json")
	if err != nil {
		t.Fatal(err)
	}
	report, err := parseGovulncheck(out, "", plugin.Config{})
	if err != nil {
		t.Fatal(err)
	}
	var got string
	for _, p := range report.Provenance {
		for _, f := range p.Fields {
			if f.Key == "database" {
				got = f.Value
			}
		}
	}
	if got != "local copy, fetched 2026-09-23" {
		t.Errorf("database = %q, want the local copy and its fetch date", got)
	}
}

// Refreshing the local copy must invalidate cached results, so the cache version is read from
// the copy govulncheck will use.
func TestGovulncheckCacheVersionReadsTheLocalCopy(t *testing.T) {
	useGoVulnDB(t, localCopy)
	url := "file:///cache/govulndb"
	var argv []string
	localVersionMu.Lock()
	localVersionProbes[url] = &toolVersionProbe{
		argv: []string{"govulncheck", "-db", url, "-version"}, extract: govulncheckVersion,
		run: func(_ context.Context, a []string) ([]byte, error) {
			argv = a
			return []byte("Scanner: govulncheck@v1.7.0\nDB updated: 2026-09-20 00:00:00 +0000 UTC\n"), nil
		},
	}
	localVersionMu.Unlock()
	t.Cleanup(func() {
		localVersionMu.Lock()
		delete(localVersionProbes, url)
		localVersionMu.Unlock()
	})

	if got, want := govulncheckCacheVersion(context.Background()), "v1.7.0;db@2026-09-20 00:00:00"; got != want {
		t.Errorf("cache version = %q, want %q", got, want)
	}
	if dbArg(argv) != url {
		t.Errorf("version probe argv = %v, want it pointed at the local copy", argv)
	}
	// A second lookup reuses the probe rather than building another.
	if p := localGovulncheckVersion(url); p != localVersionProbes[url] {
		t.Error("the probe for one database was built twice")
	}
	if p := localGovulncheckVersion("file:///elsewhere"); p == localVersionProbes[url] || dbArg(p.argv) != "file:///elsewhere" {
		t.Errorf("a second database shared the first one's probe: %v", p.argv)
	}
}

// useFetch makes fetch the refresh's download for one test.
func useFetch(t *testing.T, fetch func(context.Context) error) {
	t.Helper()
	orig := fetchGoVulnDB
	fetchGoVulnDB = fetch
	t.Cleanup(func() { fetchGoVulnDB = orig })
}

var errStaleCopy = errors.New("local Go vulnerability database fetched 2026-09-20 08:00 UTC, older than 24h")

// A stale local copy is fetched again before the jobs start, so govulncheck reads it on this machine
// rather than sending the module's dependencies to vuln.go.dev.
func TestGovulncheckRefreshesAStaleCopyBeforeTheRun(t *testing.T) {
	refreshed := false
	useGoVulnDB(t, func(now time.Time, maxAge time.Duration) (feeds.LocalGoVulnDB, error) {
		if !refreshed {
			return feeds.LocalGoVulnDB{}, errStaleCopy
		}
		return localCopy(now, maxAge)
	})
	useFetch(t, func(context.Context) error { refreshed = true; return nil })

	if err := NewGovulncheck().(plugin.Prewarmer).Prewarm(context.Background()); err != nil {
		t.Fatalf("Prewarm: %v", err)
	}
	if !refreshed {
		t.Fatal("a stale copy was not fetched again")
	}
	if got := dbArg(govulncheckArgs(goModule(t), nil, plugin.Config{})[0]); got != "file:///cache/govulndb" {
		t.Errorf("-db %q after the refresh, want the local copy", got)
	}
	if got := resolveGovulnDB().describe(); !strings.HasPrefix(got, "local copy") {
		t.Errorf("describe = %q, want the local copy", got)
	}
}

// A refresh that fails leaves the stale copy unread: the run falls back to vuln.go.dev, the
// report says why, and the data refresh is recorded as failed.
func TestGovulncheckNamesAFailedRefresh(t *testing.T) {
	useGoVulnDB(t, func(time.Time, time.Duration) (feeds.LocalGoVulnDB, error) {
		return feeds.LocalGoVulnDB{}, errStaleCopy
	})
	useFetch(t, func(context.Context) error { return errors.New("unexpected status 503 Service Unavailable") })

	err := NewGovulncheck().(plugin.Prewarmer).Prewarm(context.Background())
	if err == nil || !strings.Contains(err.Error(), "503") {
		t.Fatalf("Prewarm err = %v, want the failed fetch", err)
	}
	if got := dbArg(govulncheckArgs(goModule(t), nil, plugin.Config{})[0]); got != "" {
		t.Errorf("-db %q, want no local copy after a failed refresh", got)
	}
	if err := govulncheckPreflight(context.Background()); err != nil {
		t.Errorf("online, a failed refresh should fall back to vuln.go.dev: %v", err)
	}
	want := "vuln.go.dev (" + errStaleCopy.Error() + "; refreshing it failed: unexpected status 503 Service Unavailable)"
	if got := resolveGovulnDB().describe(); got != want {
		t.Errorf("describe = %q\nwant       %q", got, want)
	}
}

// Nothing is fetched for a copy that is current, for a machine that never fetched one, or offline.
func TestGovulncheckRefreshFetchesOnlyAStaleCopyOnline(t *testing.T) {
	for name, tc := range map[string]struct {
		find    func(time.Time, time.Duration) (feeds.LocalGoVulnDB, error)
		offline bool
	}{
		"current copy":       {find: localCopy},
		"no copy":            {find: noCopy},
		"stale copy offline": {find: refusedCopy, offline: true},
	} {
		t.Run(name, func(t *testing.T) {
			if tc.offline {
				offline(t)
			}
			useGoVulnDB(t, tc.find)
			useFetch(t, func(context.Context) error {
				t.Error("fetched the Go vulnerability database")
				return nil
			})
			if err := refreshGovulnDB(context.Background()); err != nil {
				t.Errorf("refresh: %v", err)
			}
		})
	}
}

// Offline with no usable local copy, govulncheck cannot run, and the cache version asks nothing:
// govulncheck's own -version without -db would ask vuln.go.dev for the database's date.
func TestGovulncheckCacheVersionAsksNothingWhenItCannotRun(t *testing.T) {
	offline(t)
	useGoVulnDB(t, noCopy)
	orig := sharedGovulncheckVersion
	t.Cleanup(func() { sharedGovulncheckVersion = orig })
	asked := false
	sharedGovulncheckVersion = &toolVersionProbe{
		argv: []string{"govulncheck", "-version"}, extract: govulncheckVersion,
		run: func(context.Context, []string) ([]byte, error) { asked = true; return nil, nil },
	}
	if got := govulncheckCacheVersion(context.Background()); got != "" || asked {
		t.Errorf("cache version = %q, probe ran = %v; want none and no probe", got, asked)
	}
}
