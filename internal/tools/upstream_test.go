package tools

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// A tool Draugr provisions and cannot ask about is one nothing can notice has gone stale, which is
// the drift the checker exists to end. Held to the installable list rather than to memory.
func TestEveryProvisionedToolHasAnUpstream(t *testing.T) {
	for _, name := range Installable() {
		if _, ok := UpstreamFor(name); !ok {
			t.Errorf("%s is installable and names no upstream, so nothing can tell when it is "+
				"behind; add it to upstreams", name)
		}
	}
	// And the other way: an upstream for something nobody installs is a row that will never be
	// checked against anything.
	installable := map[string]bool{}
	for _, name := range Installable() {
		installable[name] = true
	}
	for name := range upstreams {
		if !installable[name] {
			t.Errorf("%s names an upstream and is not installable", name)
		}
	}
}

// Every pinned tool reports the version it installs, whichever way it is packaged. A tool whose
// pin reads empty compares equal to nothing and is reported current forever.
func TestEveryProvisionedToolReportsItsPinnedVersion(t *testing.T) {
	for _, name := range Installable() {
		if PinnedVersion(name) == "" {
			t.Errorf("%s reports no pinned version", name)
		}
	}
}

// The case that made a separate strategy necessary. A repository holding several modules marks as
// latest whichever release was published most recently, which for golang/vuln is not the newest
// govulncheck: the tags say v1.8.0 and the release says v1.1.4.
func TestTheNewestTagIsFoundWhateverOrderTheyArriveIn(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`[
			{"name":"v1.1.4"},
			{"name":"internal/v0.9.0"},
			{"name":"v1.8.0"},
			{"name":"v1.7.0"},
			{"name":"v2.0.0-rc1"},
			{"name":"not-a-version"}
		]`))
	}))
	t.Cleanup(srv.Close)

	got, err := githubTagAt(context.Background(), srv.Client(), srv.URL)
	if err != nil {
		t.Fatalf("githubTag: %v", err)
	}
	// v1.8.0 over v1.1.4 though the older is listed first, and neither the module-scoped tag nor
	// the release candidate: both are real tags and neither is what Draugr would install.
	if got != "1.8.0" {
		t.Errorf("newest tag = %q, want 1.8.0", got)
	}
}

// A listing larger than any upstream publishes is refused as what it is. Decoding a truncated body
// reports a JSON error, which reads as an upstream answering badly rather than as a limit of ours.
func TestAnOversizeListingIsRefusedAsOne(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("[" + strings.Repeat(`{"name":"v1.0.0"},`, 10)))
	}))
	t.Cleanup(srv.Close)

	prior := maxMetadataForTest
	maxMetadataForTest = 8
	t.Cleanup(func() { maxMetadataForTest = prior })

	_, err := githubTagAt(context.Background(), srv.Client(), srv.URL)
	if err == nil || !strings.Contains(err.Error(), "more than") {
		t.Fatalf("err = %v, want the size refusal", err)
	}
}

// Being behind is a difference, never an ordering. A pin ahead of its upstream is a real state, a
// release withdrawn after Draugr pinned it, and somebody needs to see it rather than have it
// reported as current.
func TestBehindIsADifferenceAndNotAComparison(t *testing.T) {
	for _, tc := range []struct {
		name string
		d    Drift
		want bool
	}{
		{"behind", Drift{Pinned: "1.0.0", Latest: "1.1.0"}, true},
		{"ahead of a withdrawn release", Drift{Pinned: "1.1.0", Latest: "1.0.0"}, true},
		{"current", Drift{Pinned: "1.0.0", Latest: "1.0.0"}, false},
		{"unanswered", Drift{Pinned: "1.0.0", Err: context.Canceled}, false},
		{"answered with nothing", Drift{Pinned: "1.0.0"}, false},
		{"a newer Go minor release", Drift{Pinned: "1.0.0", Latest: "1.0.0", PinnedGo: "go1.27.3", LatestGo: "go1.28.0"}, true},
		{"a newer Go patch release", Drift{Pinned: "1.0.0", Latest: "1.0.0", PinnedGo: "go1.27.3", LatestGo: "go1.27.4"}, false},
		{"the Go it is built with is current", Drift{Pinned: "1.0.0", Latest: "1.0.0", PinnedGo: "go1.27.3", LatestGo: "go1.27.3"}, false},
		{"go.dev unanswered", Drift{Pinned: "1.0.0", Latest: "1.0.0", PinnedGo: "go1.27.3"}, false},
	} {
		if got := tc.d.Behind(); got != tc.want {
			t.Errorf("%s: Behind() = %v, want %v", tc.name, got, tc.want)
		}
	}
}

// upstreamTransport answers every request in-process, keyed by host and path, so the URLs the
// resolvers build are the ones under test rather than a URL a test passes in.
type upstreamTransport struct {
	routes map[string]func(w http.ResponseWriter, r *http.Request)
	seen   []*http.Request
}

func (u *upstreamTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	u.seen = append(u.seen, r)
	rec := httptest.NewRecorder()
	if h, ok := u.routes[r.URL.Host+r.URL.Path]; ok {
		h(rec, r)
	} else {
		rec.WriteHeader(http.StatusNotFound)
	}
	// Set as net/http's own transport sets it, which a relative redirect is resolved against.
	resp := rec.Result()
	resp.Request = r
	return resp, nil
}

func serveJSON(body string) func(http.ResponseWriter, *http.Request) {
	return func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, body) }
}

// redirectTo answers as github.com's releases/latest page does, with a redirect to where.
func redirectTo(where string) func(http.ResponseWriter, *http.Request) {
	return func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Location", where)
		w.WriteHeader(http.StatusFound)
	}
}

// latestRelease is github.com's releases/latest page for repo, redirecting to tag's release.
func latestRelease(repo, tag string) (string, func(http.ResponseWriter, *http.Request)) {
	return "github.com/" + repo + "/releases/latest", redirectTo("https://github.com/" + repo + "/releases/tag/" + tag)
}

// Each kind of upstream is read from the place that kind publishes to, and an upstream that
// answers with nothing usable is an error rather than a version.
func TestLatestReadsEachKindOfUpstream(t *testing.T) {
	tr := &upstreamTransport{routes: map[string]func(http.ResponseWriter, *http.Request){
		"api.github.com/repos/golang/vuln/tags": serveJSON(`[{"name":"v1.1.4"},{"name":"v1.9.0"},{"name":"v1.10.0-rc1"}]`),
		"pypi.org/pypi/semgrep/json":            serveJSON(`{"info":{"version":"1.200.0"}}`),
		"registry.npmjs.org/retire":             serveJSON(`{"dist-tags":{"latest":"5.8.0","next":"6.0.0-beta"}}`),
	}}
	page, redirect := latestRelease("aquasecurity/trivy", "v0.80.1")
	tr.routes[page] = redirect
	client := &http.Client{Transport: tr}
	for tool, want := range map[string]string{
		"trivy": "0.80.1", "govulncheck": "1.9.0", "semgrep": "1.200.0", "retire": "5.8.0",
	} {
		got, err := Latest(context.Background(), client, tool)
		if err != nil || got != want {
			t.Errorf("Latest(%s) = %q, %v; want %q", tool, got, err, want)
		}
	}
	for _, r := range tr.seen {
		// The release page is a redirect, not a JSON document, so it is not asked for one.
		json := r.URL.Host != "github.com"
		if r.Header.Get("User-Agent") != "draugr" || (r.Header.Get("Accept") == "application/json") != json {
			t.Errorf("%s sent without the headers: %v", r.URL, r.Header)
		}
	}
}

func TestLatestRefusesAnEmptyAnswer(t *testing.T) {
	client := &http.Client{Transport: &upstreamTransport{routes: map[string]func(http.ResponseWriter, *http.Request){
		"github.com/aquasecurity/trivy/releases/latest": redirectTo("https://github.com/aquasecurity/trivy/releases"),
		"api.github.com/repos/golang/vuln/tags":         serveJSON(`[{"name":"cmd/v1.0.0"},{"name":"v2"}]`),
		"pypi.org/pypi/semgrep/json":                    serveJSON(`{"info":{}}`),
		"registry.npmjs.org/retire":                     serveJSON(`{"dist-tags":{"next":"6.0.0"}}`),
	}}}
	for tool, want := range map[string]string{
		"trivy":       "aquasecurity/trivy names no latest release",
		"govulncheck": "publishes no vX.Y.Z tag",
		"semgrep":     "pypi names no current version for semgrep",
		"retire":      "npm names no latest version for retire",
	} {
		_, err := Latest(context.Background(), client, tool)
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("Latest(%s) error = %v, want %q", tool, err, want)
		}
	}
	if _, err := Latest(context.Background(), client, "kubectl"); err == nil ||
		!strings.Contains(err.Error(), "no upstream is recorded") {
		t.Errorf("a tool with no upstream: %v", err)
	}
}

// A rate limit and a refusal both answer 403, and need different things from the reader.
func TestARateLimitIsToldApartFromARefusal(t *testing.T) {
	client := &http.Client{Transport: &upstreamTransport{routes: map[string]func(http.ResponseWriter, *http.Request){
		"api.github.com/repos/golang/vuln/tags": func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("X-RateLimit-Remaining", "0")
			w.WriteHeader(http.StatusForbidden)
		},
		"github.com/sigstore/cosign/releases/latest": func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusForbidden)
		},
	}}}
	_, err := Latest(context.Background(), client, "govulncheck")
	if err == nil || err.Error() != "api.github.com rate-limited this machine; it resets shortly, or set GITHUB_TOKEN to raise the limit" {
		t.Errorf("rate limit: %v", err)
	}
	_, err = Latest(context.Background(), client, "cosign")
	if err == nil || !strings.Contains(err.Error(), "answered 403 Forbidden") {
		t.Errorf("refusal: %v", err)
	}
}

// The token goes to GitHub's API and to nothing else, github.com's release pages included, which
// answer without one.
func TestTheGitHubTokenIsSentOnlyToGitHub(t *testing.T) {
	t.Setenv("GITHUB_TOKEN", "test-token")
	tr := &upstreamTransport{routes: map[string]func(http.ResponseWriter, *http.Request){
		"api.github.com/repos/golang/vuln/tags": serveJSON(`[{"name":"v1.0.0"}]`),
		"pypi.org/pypi/semgrep/json":            serveJSON(`{"info":{"version":"1.0.0"}}`),
	}}
	page, redirect := latestRelease("aquasecurity/trivy", "v1.0.0")
	tr.routes[page] = redirect
	client := &http.Client{Transport: tr}
	for _, tool := range []string{"govulncheck", "trivy", "semgrep"} {
		if _, err := Latest(context.Background(), client, tool); err != nil {
			t.Fatalf("%s: %v", tool, err)
		}
	}
	if len(tr.seen) != 3 {
		t.Fatalf("want one request a tool, saw %d", len(tr.seen))
	}
	for _, r := range tr.seen {
		auth := r.Header.Get("Authorization")
		if r.URL.Host == "api.github.com" && auth != "Bearer test-token" {
			t.Errorf("GitHub request without the token: %q", auth)
		}
		if r.URL.Host != "api.github.com" && auth != "" {
			t.Errorf("token sent to %s", r.URL.Host)
		}
	}
}

// Every tool gets a row, the ones that could not be reached included.
func TestOutdatedReportsEveryToolInNameOrder(t *testing.T) {
	trivyPin := PinnedVersion("trivy")
	routes := map[string]func(http.ResponseWriter, *http.Request){}
	for repo, tag := range map[string]string{"aquasecurity/trivy": "v" + trivyPin, "anchore/grype": "v999.0.0"} {
		page, redirect := latestRelease(repo, tag)
		routes[page] = redirect
	}
	drift := Outdated(context.Background(), &http.Client{Transport: &upstreamTransport{routes: routes}})
	// Every installable tool, and the two pins outside `tools install`: the KICS image and the Go
	// that builds Draugr.
	if len(drift) != len(upstreams)+2 {
		t.Fatalf("%d rows for %d tools and 2 other pins", len(drift), len(upstreams))
	}
	byTool := map[string]Drift{}
	for i, d := range drift {
		if i > 0 && drift[i-1].Tool >= d.Tool {
			t.Errorf("not in name order: %s before %s", drift[i-1].Tool, d.Tool)
		}
		byTool[d.Tool] = d
	}
	if d := byTool["trivy"]; d.Behind() || d.Err != nil || d.Pinned != trivyPin {
		t.Errorf("trivy at its pin: %+v", d)
	}
	if d := byTool["grype"]; !d.Behind() || d.Latest != "999.0.0" {
		t.Errorf("grype behind: %+v", d)
	}
	if d := byTool["syft"]; d.Err == nil || d.Behind() {
		t.Errorf("an unreachable upstream reads as current: %+v", d)
	}
	if d := byTool["govulncheck"]; d.Err == nil || d.Behind() || d.PinnedGo != govulncheckToolchain {
		t.Errorf("govulncheck with go.dev unreachable: %+v", d)
	}
	for _, row := range []string{KICSRow, GoRow} {
		if d := byTool[row]; d.Err == nil || d.Behind() || d.Pinned == "" {
			t.Errorf("%s unreachable reads as current, or names no pin: %+v", row, d)
		}
	}
}

// kicsDigest is the digest Docker Hub serves for a KICS tag in these tests. It is made up, so it
// never equals the pinned one: a real image's digest becomes the pin the day the bump moves to it,
// and the case that serves another digest for the pinned tag would then serve the pin itself.
const kicsDigest = "sha256:" + "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

// The KICS image is read from Checkmarx's latest release and from the digest Docker Hub serves for
// that release's tag. It is behind when the release has moved, and when the pinned release's tag
// now names another digest, a tag pushed again. Docker Hub is asked without the GitHub token.
func TestOutdatedReportsTheKICSImageWithItsDigest(t *testing.T) {
	t.Setenv("GITHUB_TOKEN", "test-token")
	pinnedDigest := KICSImage[strings.LastIndex(KICSImage, "@")+1:]
	for _, tc := range []struct {
		name, tag, digest string
		behind, moved     bool
	}{
		{"a newer release", "v9.9.9", kicsDigest, true, false},
		{"the pinned release, unchanged", "v" + KICSVersion, pinnedDigest, false, false},
		{"the pinned release's tag pushed again", "v" + KICSVersion, kicsDigest, true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			page, redirect := latestRelease("Checkmarx/kics", tc.tag)
			tr := &upstreamTransport{routes: map[string]func(http.ResponseWriter, *http.Request){
				page: redirect,
				"hub.docker.com/v2/namespaces/checkmarx/repositories/kics/tags/" + tc.tag: serveJSON(
					`{"name":"` + tc.tag + `","digest":"` + tc.digest + `"}`),
			}}
			var d Drift
			for _, x := range Outdated(context.Background(), &http.Client{Transport: tr}) {
				if x.Tool == KICSRow {
					d = x
				}
			}
			if d.Err != nil || d.Pinned != KICSVersion || d.PinnedDigest != pinnedDigest ||
				d.Latest != strings.TrimPrefix(tc.tag, "v") || d.LatestDigest != tc.digest ||
				d.Behind() != tc.behind || d.DigestMoved() != tc.moved {
				t.Errorf("kics = %+v, want behind %v, digest moved %v", d, tc.behind, tc.moved)
			}
			for _, r := range tr.seen {
				if r.URL.Host == "hub.docker.com" && r.Header.Get("Authorization") != "" {
					t.Error("the GitHub token was sent to Docker Hub")
				}
			}
		})
	}
}

// A digest Docker Hub serves is written into a pin, so anything but a sha256 digest is an error
// rather than a value, and so is an answer with none.
func TestAnImageDigestThatIsNotOneIsRefused(t *testing.T) {
	for name, body := range map[string]string{
		"not a digest": `{"digest":"sha256:../../etc"}`,
		"no digest":    `{"name":"v1"}`,
	} {
		tr := &upstreamTransport{routes: map[string]func(http.ResponseWriter, *http.Request){
			"hub.docker.com/v2/namespaces/checkmarx/repositories/kics/tags/v1": serveJSON(body),
		}}
		if got, err := ImageDigest(context.Background(), &http.Client{Transport: tr}, "checkmarx/kics", "v1"); err == nil {
			t.Errorf("%s: digest %q, want an error", name, got)
		}
	}
	for _, ref := range [][2]string{{"kics", "v1"}, {"checkmarx/kics", "v1/../x"}} {
		if _, err := ImageDigest(context.Background(), nil, ref[0], ref[1]); err == nil {
			t.Errorf("%s:%s asked about", ref[0], ref[1])
		}
	}
}

// The Go that builds Draugr is behind on a patch release too, since a patch release is where Go's
// security fixes land, and it is read from the same go.dev list the Go-built tools are.
func TestOutdatedHoldsDraugrsBuildGoToTheNewestPatch(t *testing.T) {
	pinned := strings.TrimPrefix(BuildGo, "go")
	for _, tc := range []struct {
		name, newest string
		behind       bool
	}{
		{"a newer patch", BuildGo + "9", true},
		{"the pinned release", BuildGo, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tr := &upstreamTransport{routes: map[string]func(http.ResponseWriter, *http.Request){
				"go.dev/dl/": serveJSON(`[{"version":"` + tc.newest + `","stable":true}]`),
			}}
			var d Drift
			for _, x := range Outdated(context.Background(), &http.Client{Transport: tr}) {
				if x.Tool == GoRow {
					d = x
				}
			}
			if d.Err != nil || d.Pinned != pinned || d.Latest != strings.TrimPrefix(tc.newest, "go") || d.Behind() != tc.behind {
				t.Errorf("go = %+v, want behind %v", d, tc.behind)
			}
		})
	}
}

// go.dev's release list, newest first, with a release candidate ahead of the stable releases as it
// is while one is out.
const goDL = `[{"version":"go1.28rc1","stable":false,"files":[]},` +
	`{"version":"go1.27.4","stable":true,"files":[]},{"version":"go1.26.11","stable":true,"files":[]}]`

// govulncheck is behind when go.dev publishes a newer Go minor release than the one it is built
// with, even where its own release has not moved, and not for a patch release. The Go is asked for
// once however many tools it serves.
func TestOutdatedHoldsAGoBuiltToolToTheNewestGoMinor(t *testing.T) {
	newMinor := `[{"version":"go1.99.0","stable":true,"files":[]}]`
	for _, tc := range []struct {
		name, list, latest string
		behind             bool
	}{
		{"a newer minor", newMinor, "go1.99.0", true},
		{"a newer patch alone", `[{"version":"` + govulncheckToolchain + `9","stable":true}]`, govulncheckToolchain + "9", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tr := &upstreamTransport{routes: map[string]func(http.ResponseWriter, *http.Request){
				"api.github.com/repos/golang/vuln/tags": serveJSON(`[{"name":"v` + govulncheckVersion + `"}]`),
				"go.dev/dl/":                            serveJSON(tc.list),
			}}
			var d Drift
			for _, x := range Outdated(context.Background(), &http.Client{Transport: tr}) {
				if x.Tool == "govulncheck" {
					d = x
				}
				if x.Tool != "govulncheck" && (x.PinnedGo != "" || x.LatestGo != "") {
					t.Errorf("%s is not built with Go and carries one: %+v", x.Tool, x)
				}
			}
			if d.Err != nil || d.Behind() != tc.behind || d.Latest != govulncheckVersion ||
				d.LatestGo != tc.latest || d.PinnedGo != govulncheckToolchain {
				t.Errorf("govulncheck = %+v, want behind %v on the Go alone", d, tc.behind)
			}
		})
	}
}

// go.dev is asked once, with mode=json, however many Go-built tools there are.
func TestOutdatedAsksGoDevOnce(t *testing.T) {
	tr := &upstreamTransport{routes: map[string]func(http.ResponseWriter, *http.Request){
		"go.dev/dl/": serveJSON(goDL),
	}}
	_ = Outdated(context.Background(), &http.Client{Transport: tr})
	asked := 0
	for _, r := range tr.seen {
		if r.URL.Host == "go.dev" {
			asked++
			if r.URL.RawQuery != "mode=json" {
				t.Errorf("go.dev asked without mode=json: %s", r.URL)
			}
		}
	}
	if asked != 1 {
		t.Errorf("go.dev asked %d times, want once", asked)
	}
}

// The newest stable release is the answer, a release candidate is skipped, and a list with no
// stable release or a name not shaped like one is an error rather than a toolchain.
func TestLatestGo(t *testing.T) {
	for _, tc := range []struct {
		name, body, want, err string
	}{
		{"skips a release candidate", goDL, "go1.27.4", ""},
		{"no stable release", `[{"version":"go1.28rc1","stable":false}]`, "", "go.dev names no stable Go release"},
		{"a name that is not a release", `[{"version":"go1.27.4; rm -rf /","stable":true}]`, "", "go.dev names no stable Go release"},
		{"not a list", `{}`, "", "cannot unmarshal"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			client := &http.Client{Transport: &upstreamTransport{routes: map[string]func(http.ResponseWriter, *http.Request){
				"go.dev/dl/": serveJSON(tc.body),
			}}}
			got, err := LatestGo(context.Background(), client)
			if got != tc.want || (tc.err == "") != (err == nil) || (err != nil && !strings.Contains(err.Error(), tc.err)) {
				t.Errorf("LatestGo = %q, %v; want %q, %q", got, err, tc.want, tc.err)
			}
		})
	}
}

func TestHostOf(t *testing.T) {
	for url, want := range map[string]string{
		"https://api.github.com/repos/x": "api.github.com",
		"http://example.test":            "example.test",
	} {
		if got := hostOf(url); got != want {
			t.Errorf("hostOf(%q) = %q, want %q", url, got, want)
		}
	}
}

// refuseToken answers 403 with GitHub's error body to a request carrying a token, and the listing to
// one without.
func refuseToken(listing string) func(http.ResponseWriter, *http.Request) {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "" {
			w.WriteHeader(http.StatusForbidden)
			_, _ = io.WriteString(w, `{"message":"Resource not accessible\n by integration","status":"403"}`)
			return
		}
		_, _ = io.WriteString(w, listing)
	}
}

// A token GitHub refuses on a public listing is dropped, and the listing read without it.
func TestARefusedTokenIsDroppedForAPublicListing(t *testing.T) {
	t.Setenv("GITHUB_TOKEN", "test-token")
	tr := &upstreamTransport{routes: map[string]func(http.ResponseWriter, *http.Request){
		"api.github.com/repos/golang/vuln/tags": refuseToken(`[{"name":"v1.9.0"}]`),
	}}
	got, err := Latest(context.Background(), &http.Client{Transport: tr}, "govulncheck")
	if err != nil || got != "1.9.0" {
		t.Errorf("govulncheck: got %q, %v; want 1.9.0", got, err)
	}
	if len(tr.seen) != 2 {
		t.Fatalf("want the listing asked twice, with and then without the token; saw %d requests", len(tr.seen))
	}
	for i, r := range tr.seen {
		if withToken := r.Header.Get("Authorization") != ""; withToken != (i%2 == 0) {
			t.Errorf("request %d to %s: token sent = %v", i, r.URL.Path, withToken)
		}
	}
}

// A refusal says why where the upstream did, and one that holds without the token says both.
func TestARefusalSaysWhy(t *testing.T) {
	t.Setenv("GITHUB_TOKEN", "test-token")
	refuse := func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusForbidden)
		_, _ = io.WriteString(w, `{"message":"Repository access blocked"}`)
	}
	tr := &upstreamTransport{routes: map[string]func(http.ResponseWriter, *http.Request){
		"api.github.com/repos/golang/vuln/tags": refuse,
	}}
	_, err := Latest(context.Background(), &http.Client{Transport: tr}, "govulncheck")
	tags := "https://api.github.com/repos/golang/vuln/tags?per_page=100"
	want := tags + " answered 403 Forbidden: Repository access blocked, and without the token: " +
		tags + " answered 403 Forbidden: Repository access blocked"
	if err == nil || !strings.Contains(err.Error(), want) {
		t.Errorf("got %v\nwant it to hold %q", err, want)
	}
}

// A 404 is about the URL, so it is not asked again without the token, and a body that is not
// GitHub's JSON adds nothing to the status.
func TestANotFoundIsNotAskedAgain(t *testing.T) {
	t.Setenv("GITHUB_TOKEN", "test-token")
	tr := &upstreamTransport{routes: map[string]func(http.ResponseWriter, *http.Request){}}
	_, err := Latest(context.Background(), &http.Client{Transport: tr}, "govulncheck")
	if err == nil || !strings.HasSuffix(err.Error(), "answered 404 Not Found") {
		t.Errorf("not found: %v", err)
	}
	if len(tr.seen) != 1 {
		t.Errorf("a 404 was asked %d times", len(tr.seen))
	}
}

// A release is read from where github.com's releases/latest page points, without following it,
// and an address that is not a release tag of that repository is no version.
func TestALatestReleaseIsReadFromTheRedirect(t *testing.T) {
	page := "github.com/aquasecurity/trivy/releases/latest"
	for _, tc := range []struct {
		name   string
		answer func(http.ResponseWriter, *http.Request)
		want   string // the version, or what the error holds
		ok     bool
	}{
		{"a release", redirectTo("https://github.com/aquasecurity/trivy/releases/tag/v0.76.2"), "0.76.2", true},
		{"a relative address", redirectTo("/aquasecurity/trivy/releases/tag/v0.76.2"), "0.76.2", true},
		{"a tag with no v", redirectTo("https://github.com/aquasecurity/trivy/releases/tag/0.76.2"), "0.76.2", true},
		{"another host", redirectTo("https://example.com/aquasecurity/trivy/releases/tag/v9.9.9"), "names no latest release", false},
		{"another repository", redirectTo("https://github.com/someone/trivy/releases/tag/v9.9.9"), "names no latest release", false},
		{"a tag that is not a version", redirectTo("https://github.com/aquasecurity/trivy/releases/tag/nightly"), `"nightly", which is not a version`, false},
		{"a tag of two segments", redirectTo("https://github.com/aquasecurity/trivy/releases/tag/v1/../x"), "not a version", false},
		{"no address", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusFound) }, "redirected nowhere", false},
		{"no redirect", serveJSON(`<html></html>`), "https://github.com/aquasecurity/trivy/releases/latest answered 200 OK", false},
		{"throttled", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusTooManyRequests) }, "answered 429 Too Many Requests", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tr := &upstreamTransport{routes: map[string]func(http.ResponseWriter, *http.Request){page: tc.answer}}
			client := &http.Client{Transport: tr}
			got, err := Latest(context.Background(), client, "trivy")
			switch {
			case tc.ok && (err != nil || got != tc.want):
				t.Errorf("got %q, %v; want %q", got, err, tc.want)
			case !tc.ok && (err == nil || !strings.Contains(err.Error(), tc.want)):
				t.Errorf("got %q, %v; want an error holding %q", got, err, tc.want)
			}
			if len(tr.seen) != 1 {
				t.Errorf("the redirect was followed: %d requests", len(tr.seen))
			}
			if client.CheckRedirect != nil {
				t.Error("the caller's client was changed")
			}
		})
	}
}
