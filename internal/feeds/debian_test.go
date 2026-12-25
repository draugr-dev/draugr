package feeds

import (
	"bytes"
	"compress/gzip"
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
)

// trackerJSON is shaped as Debian's tracker published its JSON on 2026-12-24, trimmed: openssh's
// CVE-2026-123158 rated unimportant for bookworm and trixie and resolved in sid, a CVE the tracker has
// not rated yet, and unimportant ratings on binutils and golang-1.24, which trixie's security-support
// list marks limited (golang-1.24 through the pattern golang.*), and on rust-sequoia-sqv, which the
// list marks supported over its rust.* pattern.
const trackerJSON = `{
 "openssh": {
  "CVE-2026-123158": {"description": "sshd in OpenSSH before 10.6p2 on Linux, when musl libc is used without PAM, lacks a workaround", "scope": "local",
   "releases": {
    "bookworm": {"status": "open", "repositories": {"bookworm": "1:9.2p1-2+deb12u10", "bookworm-security": "1:9.2p1-2+deb12u9"}, "urgency": "unimportant"},
    "trixie": {"status": "open", "repositories": {"trixie": "1:10.0p1-7+deb13u4", "trixie-security": "1:10.0p1-7+deb13u2"}, "urgency": "unimportant"},
    "sid": {"status": "resolved", "repositories": {"sid": "1:10.6p2-2"}, "fixed_version": "1:10.6p2-1", "urgency": "unimportant"}}},
  "CVE-2026-200001": {"releases": {
    "trixie": {"status": "open", "repositories": {"trixie": "1:10.0p1-7+deb13u4"}, "urgency": "not yet assigned"}}}
 },
 "binutils": {"CVE-2026-300001": {"releases": {"trixie": {"status": "open", "repositories": {"trixie": "2.44-3"}, "urgency": "unimportant"}}}},
 "golang-1.24": {"CVE-2026-300002": {"releases": {"trixie": {"status": "open", "repositories": {"trixie": "1.24.4-1"}, "urgency": "unimportant"}}}},
 "rust-sequoia-sqv": {"CVE-2026-300003": {"releases": {"trixie": {"status": "open", "repositories": {"trixie": "1.3.0-3"}, "urgency": "unimportant"}}}},
 "rust-foo": {"CVE-2026-300004": {"releases": {"trixie": {"status": "open", "repositories": {"trixie": "0.1.0-1"}, "urgency": "unimportant"}}}}
}`

// supportLists are the security-support lists for bookworm and trixie, in the format and with the
// entries debian-security-support published on 2026-12-24, trimmed.
var supportLists = map[string]string{
	"12": "# List of packages whose security support is limited or ends before the distribution EOL\n\n" +
		"binutils                    limited  Only suitable for trusted content\n",
	"13": "# List of packages whose security support is limited or ends before the distribution EOL\n\n" +
		"binutils                    limited  Only suitable for trusted content\n" +
		"golang.*                    limited  See https://www.debian.org/releases/trixie/release-notes/issues.en.html#go-and-rust-based-packages\n" +
		"isc-dhcp                    non-supported   4.4.3-P1-2       2023-07-05  https://lists.isc.org/\n" +
		"rust.*                      limited  See https://www.debian.org/releases/trixie/release-notes/issues.en.html#go-and-rust-based-packages\n" +
		"rust-sequoia-sqv            supported  sequoia sqv is fully supported.\n",
}

// debianStub is a stub of the tracker and the support lists, and what it saw.
type debianStub struct {
	gzipAsked atomic.Bool
	lists     atomic.Int32
}

// serveDebian points the tracker and the support lists at a stub. The tracker answers compressed
// when asked to; a support list missing from lists answers 404.
func serveDebian(t *testing.T, tracker string, lists map[string]string) *debianStub {
	t.Helper()
	stub := &debianStub{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if n, ok := strings.CutPrefix(r.URL.Path, "/support/security-support.deb"); ok {
			body, found := lists[n]
			if !found {
				http.NotFound(w, r)
				return
			}
			stub.lists.Add(1)
			_, _ = w.Write([]byte(body))
			return
		}
		if r.Header.Get("Accept-Encoding") != "gzip" {
			_, _ = w.Write([]byte(tracker))
			return
		}
		stub.gzipAsked.Store(true)
		w.Header().Set("Content-Encoding", "gzip")
		zw := gzip.NewWriter(w)
		_, _ = zw.Write([]byte(tracker))
		_ = zw.Close()
	}))
	t.Cleanup(srv.Close)
	orig, origURL := sources, debianSupportURL
	t.Cleanup(func() { sources, debianSupportURL = orig, origURL })
	sources = map[Name]source{}
	for k, v := range orig {
		sources[k] = v
	}
	s := sources[DebianTracker]
	s.url = srv.URL + "/tracker"
	sources[DebianTracker] = s
	debianSupportURL = srv.URL + "/support/security-support.deb"
	return stub
}

// A fetch asks for the tracker compressed, keeps each unimportant rating with the versions its
// release ships, and leaves out every other urgency, sid, which has no release number, and every
// source the release's security-support list marks limited or non-supported, by name or by pattern,
// unless the list marks it supported.
func TestFetchIndexesTheDebianTracker(t *testing.T) {
	dir := t.TempDir()
	stub := serveDebian(t, trackerJSON, supportLists)
	rec, err := Fetch(context.Background(), dir, DebianTracker, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !stub.gzipAsked.Load() {
		t.Error("the tracker was not asked for gzip")
	}
	if got := stub.lists.Load(); got != 2 {
		t.Errorf("fetched %d security-support lists, want bookworm's and trixie's", got)
	}
	got, err := ReadDebianIndex(Path(dir, DebianTracker))
	if err != nil {
		t.Fatal(err)
	}
	want := DebianIndex{
		Releases: map[string]string{"12": "bookworm", "13": "trixie"},
		Unimportant: map[string]map[string]map[string][]string{
			"bookworm": {"openssh": {"CVE-2026-123158": {"1:9.2p1-2+deb12u10", "1:9.2p1-2+deb12u9"}}},
			"trixie": {
				"openssh":          {"CVE-2026-123158": {"1:10.0p1-7+deb13u2", "1:10.0p1-7+deb13u4"}},
				"rust-sequoia-sqv": {"CVE-2026-300003": {"1.3.0-3"}},
			},
		},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("index = %+v, want %+v", got, want)
	}
	if rec.URL != URL(DebianTracker) || rec.SHA256 == "" || Load(dir)[DebianTracker].SHA256 != rec.SHA256 {
		t.Errorf("record = %+v, manifest = %+v", rec, Load(dir)[DebianTracker])
	}
	if leftovers, _ := filepath.Glob(filepath.Join(dir, ".draugr-feed-*")); len(leftovers) != 0 {
		t.Errorf("the download was left behind: %v", leftovers)
	}
}

// An upstream that ignores the request for gzip is read as it arrives.
func TestAnUncompressedTrackerIsReadToo(t *testing.T) {
	serveDebian(t, trackerJSON, supportLists)
	f, err := os.CreateTemp(t.TempDir(), "tracker-*.json")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.WriteString(trackerJSON); err != nil {
		t.Fatal(err)
	}
	_ = f.Close()
	index, err := indexDebianTracker(context.Background(), http.DefaultClient, f.Name())
	if err != nil || !bytes.Contains(index, []byte("CVE-2026-123158")) {
		t.Errorf("index = %s, %v", index, err)
	}
}

// A fetch fails whole where any part of it does, and keeps the copy already cached: a support list
// that is missing or is not a list, a tracker that is not the tracker's JSON or is larger than the
// cap, and a tracker that rates nothing unimportant for a release Draugr reads.
func TestAFailedDebianFetchKeepsTheCachedIndex(t *testing.T) {
	for name, c := range map[string]struct {
		tracker string
		lists   map[string]string
		cap     int64
		want    string
	}{
		"a list missing":       {trackerJSON, map[string]string{"12": supportLists["12"]}, 0, "security-support list for trixie"},
		"a list unreadable":    {trackerJSON, map[string]string{"12": "<html>sign in</html>", "13": supportLists["13"]}, 0, "status"},
		"a bad pattern":        {trackerJSON, map[string]string{"12": "rust.*( limited\n", "13": supportLists["13"]}, 0, "line 1"},
		"not the tracker":      {`["openssh"]`, supportLists, 0, "not the tracker's JSON"},
		"a bad source":         {`{"openssh": [1]}`, supportLists, 0, "openssh"},
		"over the cap":         {trackerJSON, supportLists, 64, "larger than"},
		"nothing unimportant":  {`{"openssh": {"CVE-1": {"releases": {"sid": {"urgency": "unimportant", "repositories": {"sid": "1"}}}}}}`, supportLists, 0, "rates nothing unimportant"},
		"a truncated document": {trackerJSON[:200], supportLists, 0, "unexpected EOF"},
	} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			serveDebian(t, trackerJSON, supportLists)
			if _, err := Fetch(context.Background(), dir, DebianTracker, nil); err != nil {
				t.Fatal(err)
			}
			serveDebian(t, c.tracker, c.lists)
			if c.cap > 0 {
				orig := maxArchiveBytes
				maxArchiveBytes = c.cap
				t.Cleanup(func() { maxArchiveBytes = orig })
			}
			_, err := Fetch(context.Background(), dir, DebianTracker, nil)
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Errorf("err = %v, want it to mention %q", err, c.want)
			}
			if got, err := ReadDebianIndex(Path(dir, DebianTracker)); err != nil || len(got.Unimportant) != 2 {
				t.Errorf("the cached index was replaced: %+v, %v", got, err)
			}
		})
	}
}

func TestReadDebianIndexRefusesWhatCannotAnswer(t *testing.T) {
	dir := t.TempDir()
	for name, body := range map[string]string{
		"empty.json":   `{}`,
		"bad.json":     "{",
		"norates.json": `{"releases": {"13": "trixie"}, "unimportant": {}}`,
	} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := ReadDebianIndex(filepath.Join(dir, name)); err == nil {
			t.Errorf("%s was read as an index", name)
		}
	}
	if _, err := ReadDebianIndex(filepath.Join(dir, "missing.json")); err == nil {
		t.Error("a missing index was read")
	}
}

// Every codename the table names has a number a security-support list is published under, and no
// two share one.
func TestEveryDebianReleaseHasItsOwnNumber(t *testing.T) {
	seen := map[string]string{}
	for codename, number := range debianReleases {
		if number == "" || seen[number] != "" {
			t.Errorf("%s has number %q, which %q has too", codename, number, seen[number])
		}
		seen[number] = codename
	}
	if Describe(DebianTracker) == "" || URL(DebianTracker) != debianTrackerURL {
		t.Errorf("the tracker feed is described %q at %q", Describe(DebianTracker), URL(DebianTracker))
	}
}
