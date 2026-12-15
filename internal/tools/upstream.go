package tools

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"go/version"
	"io"
	"log/slog"
	"net/http"
	"os"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

// Upstream says where a tool's releases are published and how to read the newest one.
//
// In Draugr rather than in a workflow, so one implementation answers both a person asking what is
// out of date and a pipeline proposing a bump. The alternative is release-API handling written
// twice, in Go and in YAML, where only the half somebody runs by hand stays true.
type Upstream struct {
	// Kind is how the newest version is read. Each is a different answer to the same question and
	// the difference is not cosmetic: see KindGitHubTag.
	Kind Kind
	// Ref names the thing to ask about: "owner/repo" on GitHub, a package name on PyPI or npm.
	Ref string
}

// Kind is a way of finding the newest published version.
type Kind string

const (
	// KindGitHubRelease reads the repository's latest *release*, which is what most projects
	// publish and what their users are told to install.
	KindGitHubRelease Kind = "github-release"
	// KindGitHubTag reads the newest semver *tag* instead.
	//
	// For a repository holding several modules the release marked latest is whichever was
	// published most recently, which is not the newest version of the command Draugr installs:
	// golang/vuln answers v1.1.4 there while its newest tag is v1.8.0. A resolver that trusted
	// the release would hold govulncheck seven minor versions back and report itself current.
	KindGitHubTag Kind = "github-tag"
	// KindPyPI reads the version PyPI serves as current.
	KindPyPI Kind = "pypi"
	// KindNPM reads the version tagged `latest` in the npm registry.
	KindNPM Kind = "npm"
)

// upstreams names where each pinned tool is published.
//
// Every tool Draugr provisions is here. A tool that is installable and absent from this map is one
// nothing can notice has gone stale, which is the drift this exists to end, so a test holds the two
// lists to each other rather than trusting this to be kept up.
var upstreams = map[string]Upstream{
	"trivy":       {KindGitHubRelease, "aquasecurity/trivy"},
	"cosign":      {KindGitHubRelease, "sigstore/cosign"},
	"notation":    {KindGitHubRelease, "notaryproject/notation"},
	"kube-bench":  {KindGitHubRelease, "aquasecurity/kube-bench"},
	"gosec":       {KindGitHubRelease, "securego/gosec"},
	"gitleaks":    {KindGitHubRelease, "gitleaks/gitleaks"},
	"syft":        {KindGitHubRelease, "anchore/syft"},
	"grype":       {KindGitHubRelease, "anchore/grype"},
	"nuclei":      {KindGitHubRelease, "projectdiscovery/nuclei"},
	"osv-scanner": {KindGitHubRelease, "google/osv-scanner"},
	"govulncheck": {KindGitHubTag, "golang/vuln"},
	"semgrep":     {KindPyPI, "semgrep"},
	"retire":      {KindNPM, "retire"},
}

// UpstreamFor reports where a tool is published.
func UpstreamFor(name string) (Upstream, bool) {
	u, ok := upstreams[name]
	return u, ok
}

// Drift is one tool, what Draugr pins, and what its upstream publishes.
type Drift struct {
	// Tool is the tool's name as Draugr and its own command line spell it.
	Tool string
	// Pinned is the version this build installs.
	Pinned string
	// Latest is what the upstream publishes now, empty where the question could not be answered.
	Latest string
	// PinnedGo is the Go release a Go-built tool is built with (GoToolchain), and LatestGo the
	// newest stable release go.dev publishes. Both empty for a tool not built with Go.
	PinnedGo string
	LatestGo string
	// PinnedDigest and LatestDigest are, for an image (the KICS row), the digest the pin names and
	// the one its registry serves for the upstream's newest tag. Both empty for anything else.
	PinnedDigest string
	LatestDigest string
	// Err is why Latest or LatestGo is empty. A network that refused is a different answer from
	// "current", and reporting the second for the first is how a checker comes to report
	// everything current while reaching nothing.
	Err error
}

// Behind reports whether the upstream has moved past the pin, or go.dev past the Go minor release
// a Go-built tool is built with.
//
// Only a difference, never an ordering. Version schemes here are not comparable to each other and
// a pin ahead of its upstream is a real state, a release withdrawn after Draugr pinned it, which
// somebody needs to see rather than have reported as current.
func (d Drift) Behind() bool {
	return d.Err == nil && ((d.Latest != "" && d.Latest != d.Pinned) || d.GoBehind() || d.DigestMoved())
}

// DigestMoved reports whether an image's tag at the pinned version now resolves to another digest
// than the one pinned: the tag was pushed again. The digest is what a scan runs, so a tag that
// moved is a different build of the tool and its queries, and somebody needs to look before it is
// pinned.
func (d Drift) DigestMoved() bool {
	return d.Latest == d.Pinned && d.LatestDigest != "" && d.LatestDigest != d.PinnedDigest
}

// GoBehind reports whether go.dev's newest stable Go is another language version than the one a
// Go-built tool is built with, as go1.28 is to go1.27.3.
//
// The language version and not the release, because a Go only changes which modules the tool can
// load at a new language version. A patch release loads the same modules, and calling the tool
// behind for one would have it rebuilt for nothing.
func (d Drift) GoBehind() bool {
	return d.LatestGo != "" && version.Lang(d.LatestGo) != version.Lang(d.PinnedGo)
}

// PinnedVersion is the version Draugr installs for a tool, whichever way it is packaged.
func PinnedVersion(name string) string {
	if spec, ok := Spec(name); ok {
		return spec.Version
	}
	if v := PythonVersion(name); v != "" {
		return v
	}
	if v := NodeVersion(name); v != "" {
		return v
	}
	return GoVersion(name)
}

// Two pins Draugr keeps outside `tools install`, reported by Outdated beside the tools it installs.
// Nothing installs either, so neither is in upstreams, which holds the installable tools only.
const (
	// KICSRow is the row for the KICS image the kics scanner runs, KICSImage.
	KICSRow = "kics"
	// GoRow is the row for the Go that builds Draugr itself, BuildGo.
	GoRow = "go"
)

// kicsUpstream is where KICS is published.
var kicsUpstream = Upstream{KindGitHubRelease, "Checkmarx/kics"}

// Outdated compares every pinned tool against its upstream, in name order, with the KICS image and
// the Go that builds Draugr among them.
//
// One entry per tool whatever happened, including the ones that could not be reached. A list that
// silently omits a tool nobody could ask about is a list that says everything is fine.
func Outdated(ctx context.Context, client *http.Client) []Drift {
	names := make([]string, 0, len(upstreams))
	for name := range upstreams {
		names = append(names, name)
	}
	sort.Strings(names)

	// Asked once, and only when something is held to it. Every Go-built tool and Draugr's own build
	// are held to the same release list.
	var latestGo string
	var goErr error
	asked := false
	newestGo := func() (string, error) {
		if !asked {
			latestGo, goErr = LatestGo(ctx, client)
			asked = true
		}
		return latestGo, goErr
	}

	out := make([]Drift, 0, len(names)+2)
	for _, name := range names {
		d := Drift{Tool: name, Pinned: PinnedVersion(name), PinnedGo: GoToolchain(name)}
		d.Latest, d.Err = Latest(ctx, client, name)
		if d.PinnedGo != "" {
			g, err := newestGo()
			d.LatestGo = g
			if d.Err == nil {
				d.Err = err
			}
		}
		out = append(out, d)
	}
	out = append(out, kicsDrift(ctx, client))
	build := Drift{Tool: GoRow, Pinned: strings.TrimPrefix(BuildGo, "go")}
	g, err := newestGo()
	build.Latest, build.Err = strings.TrimPrefix(g, "go"), err
	out = append(out, build)
	sort.Slice(out, func(i, j int) bool { return out[i].Tool < out[j].Tool })
	return out
}

// kicsDrift is the KICS image's row: the release Checkmarx publishes now, and the digest Docker Hub
// serves for that release's tag, beside the pinned image.
func kicsDrift(ctx context.Context, client *http.Client) Drift {
	pinnedDigest := KICSImage[strings.LastIndex(KICSImage, "@")+1:]
	d := Drift{Tool: KICSRow, Pinned: KICSVersion, PinnedDigest: pinnedDigest}
	if client == nil {
		client = http.DefaultClient
	}
	latest, err := LatestKICS(ctx, client)
	if err != nil {
		d.Err = err
		return d
	}
	d.Latest = latest
	d.LatestDigest, d.Err = ImageDigest(ctx, client, KICSRegistry, "v"+latest)
	return d
}

// LatestKICS is the newest KICS release Checkmarx publishes, as 2.2.3.
func LatestKICS(ctx context.Context, client *http.Client) (string, error) {
	if client == nil {
		client = http.DefaultClient
	}
	return githubRelease(ctx, client, kicsUpstream.Ref)
}

// KICSRegistry is the Docker Hub repository the KICS image is published to.
const KICSRegistry = "checkmarx/kics"

// dockerHubTags is where Docker Hub answers what a tag of a repository resolves to.
var dockerHubTags = "https://hub.docker.com/v2/namespaces/%s/repositories/%s/tags/%s"

// ImageDigest is the digest Docker Hub serves for repo:tag, as sha256:<hex>. For an image published
// for several platforms it is the index's digest, the one `docker buildx imagetools inspect` prints
// and the one KICSImage pins, so one pin serves every platform.
func ImageDigest(ctx context.Context, client *http.Client, repo, tag string) (string, error) {
	namespace, name, ok := strings.Cut(repo, "/")
	if !ok || !tagLike.MatchString(tag) {
		return "", fmt.Errorf("%s:%s is not an image reference this can ask about", repo, tag)
	}
	if client == nil {
		client = http.DefaultClient
	}
	var answer struct {
		Digest string `json:"digest"`
	}
	if err := getJSON(ctx, client, fmt.Sprintf(dockerHubTags, namespace, name, tag), &answer); err != nil {
		return "", err
	}
	// Written into a pin and pulled by digest, so held to the one shape a digest has.
	if !digestLike.MatchString(answer.Digest) {
		return "", fmt.Errorf("the digest Docker Hub names for %s:%s, %q, is not a digest", repo, tag, answer.Digest)
	}
	return answer.Digest, nil
}

var (
	// tagLike is the shape of an image tag this package asks about.
	tagLike = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}$`)
	// digestLike is the shape of an image digest.
	digestLike = regexp.MustCompile(`^sha256:[a-f0-9]{64}$`)
)

// goReleases is go.dev's list of current Go releases, newest first.
const goReleases = "https://go.dev/dl/?mode=json"

// LatestGo is the newest stable Go release go.dev publishes, as goX.Y.Z.
func LatestGo(ctx context.Context, client *http.Client) (string, error) {
	if client == nil {
		client = http.DefaultClient
	}
	var releases []struct {
		Version string `json:"version"`
		Stable  bool   `json:"stable"`
	}
	if err := getJSON(ctx, client, goReleases, &releases); err != nil {
		return "", err
	}
	for _, r := range releases {
		// Held to the shape of a release, because it is written into a GOTOOLCHAIN and a constant.
		if r.Stable && goReleaseLike.MatchString(r.Version) {
			return r.Version, nil
		}
	}
	return "", errors.New("go.dev names no stable Go release")
}

// goReleaseLike is the shape of a stable Go release's name.
var goReleaseLike = regexp.MustCompile(`^go[0-9]+\.[0-9]+\.[0-9]+$`)

// Latest is the newest version an upstream publishes for a tool.
func Latest(ctx context.Context, client *http.Client, name string) (string, error) {
	up, ok := upstreams[name]
	if !ok {
		return "", fmt.Errorf("%s: no upstream is recorded for it", name)
	}
	if client == nil {
		client = http.DefaultClient
	}
	switch up.Kind {
	case KindGitHubRelease:
		return githubRelease(ctx, client, up.Ref)
	case KindGitHubTag:
		return githubTag(ctx, client, up.Ref)
	case KindPyPI:
		return pypiVersion(ctx, client, up.Ref)
	case KindNPM:
		return npmVersion(ctx, client, up.Ref)
	}
	return "", fmt.Errorf("%s: %q is not a way of finding a version", name, up.Kind)
}

// getJSON reads a JSON document, refusing a body large enough to be an attack on the reader.
//
// GitHub rate-limits by source address for an unauthenticated caller, and a CI runner shares its
// address with everybody else on the pool. So a token is sent where there is one: it reads public
// release listings and nothing else, the variable is the one every CI already sets, and its absence
// is ordinary.
//
// A token GitHub refuses is dropped and the listing asked for again without it. The listings are
// public, so a token only ever raises the limit, and GitHub can refuse a token on a repository that
// answers anybody without one. Failing there would make setting the token worse than leaving it
// unset.
func getJSON(ctx context.Context, client *http.Client, url string, into any) error {
	token := os.Getenv("GITHUB_TOKEN")
	if token == "" || !strings.HasPrefix(url, githubAPI) {
		return getJSONWith(ctx, client, url, "", into)
	}
	err := getJSONWith(ctx, client, url, token, into)
	var refused *refusal
	if !errors.As(err, &refused) || !refused.ofToken() {
		return err
	}
	slog.Debug("GitHub refused the token; asking without it", "url", url, "status", refused.status,
		"reason", refused.message)
	if retry := getJSONWith(ctx, client, url, "", into); retry != nil {
		return fmt.Errorf("%w, and without the token: %w", err, retry)
	}
	return nil
}

// getJSONWith is one request for getJSON, with token as its bearer when it is not empty.
func getJSONWith(ctx context.Context, client *http.Client, url, token string, into any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "draugr")
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		// A rate limit answers 403 like a refusal does, and the two need different things from
		// the reader: one is waiting or a token, the other is a URL that is wrong. GitHub tells
		// them apart in a header, so this does too rather than leaving "403 Forbidden" to mean
		// both.
		if resp.Header.Get("X-RateLimit-Remaining") == "0" {
			return fmt.Errorf("%s rate-limited this machine; it resets shortly, or set "+
				"GITHUB_TOKEN to raise the limit", hostOf(url))
		}
		return &refusal{url: url, status: resp.Status, code: resp.StatusCode,
			message: refusalMessage(resp.Body), withToken: token != ""}
	}
	// A truncated body decodes as a JSON error, which reads as an upstream that answered badly
	// rather than as a limit of ours, so the limit is checked for what it is.
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxMetadataForTest+1))
	if err != nil {
		return err
	}
	if int64(len(body)) > maxMetadataForTest {
		return fmt.Errorf("%s answered with more than %d bytes, which is more than any release "+
			"listing should be", url, maxMetadataForTest)
	}
	return json.Unmarshal(body, into)
}

// refusal is an upstream answering anything but 200, other than a rate limit.
type refusal struct {
	url, status, message string
	code                 int
	withToken            bool
}

// Error names the URL and the status, and the upstream's own reason where it gave one, since the
// status alone says that something was refused and not why.
func (r *refusal) Error() string {
	if r.message == "" {
		return fmt.Sprintf("%s answered %s", r.url, r.status)
	}
	return fmt.Sprintf("%s answered %s: %s", r.url, r.status, r.message)
}

// ofToken says whether the refusal may be of the token rather than of the request: a 401 or 403 to
// a request that carried one. A 404 is about the URL, and is the same with or without a token.
func (r *refusal) ofToken() bool {
	return r.withToken && (r.code == http.StatusUnauthorized || r.code == http.StatusForbidden)
}

// maxRefusalBytes bounds what is read of a refusal's body, which is a sentence and not a listing.
const maxRefusalBytes = 4 << 10

// refusalMessage is the `message` a GitHub-style JSON error body carries, on one line, or "" when
// the body holds none.
func refusalMessage(body io.Reader) string {
	raw, err := io.ReadAll(io.LimitReader(body, maxRefusalBytes))
	if err != nil {
		return ""
	}
	var answer struct {
		Message string `json:"message"`
	}
	if json.Unmarshal(raw, &answer) != nil {
		return ""
	}
	return strings.Join(strings.Fields(answer.Message), " ")
}

// githubAPI is where a token is worth sending, and nowhere else is.
const githubAPI = "https://api.github.com/"

// hostOf names the service in a message, because the full URL is Draugr's business and the reader
// needs to know which upstream went quiet.
func hostOf(url string) string {
	rest := strings.TrimPrefix(strings.TrimPrefix(url, "https://"), "http://")
	host, _, _ := strings.Cut(rest, "/")
	return host
}

// maxMetadataBytes caps a release listing.
//
// Generous, because these documents carry every release a package ever made rather than the one
// being asked about: PyPI answers 1.5 MB for Semgrep and npm 300 KB for retire.js, and both grow
// with every version published. A megabyte was under the first of them, which truncated the JSON
// and reported the tool as unreachable. 64 MiB is far above anything published and far below
// anything that would hurt.
const maxMetadataBytes = 64 << 20

// maxMetadataForTest is the limit actually applied, so a test can shrink it rather than serve
// sixty-four megabytes to prove the guard works.
var maxMetadataForTest int64 = maxMetadataBytes

// githubRelease is the tag of a repository's latest release, read from where github.com's
// releases/latest page redirects, as selfupdate does for Draugr's own.
//
// Not from the REST API's releases/latest. The page answers anybody, while the API limits an
// unauthenticated caller by source address, which a CI runner shares with everybody else on its
// pool, and an organization's IP allow list refuses a token from an address it does not list. A
// hosted runner can meet both at once, and then no request to the API answers. The release the
// page redirects to is the one the API marks latest: the newest that is neither a draft nor a
// prerelease.
func githubRelease(ctx context.Context, client *http.Client, repo string) (string, error) {
	page := githubWeb + repo + "/releases/latest"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, page, nil)
	if err != nil {
		return "", err
	}
	req.Header.Set("User-Agent", "draugr")
	// The redirect is the answer, so it is read rather than followed: following it downloads the
	// release's whole HTML page to learn what its address already says.
	noFollow := *client
	noFollow.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	resp, err := noFollow.Do(req)
	if err != nil {
		return "", err
	}
	defer func() { _ = resp.Body.Close() }()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, maxRefusalBytes))
	if resp.StatusCode < 300 || resp.StatusCode > 399 {
		return "", &refusal{url: page, status: resp.Status, code: resp.StatusCode}
	}
	// A repository with no release redirects to its list of releases rather than to a tag.
	to, err := resp.Location()
	if err != nil {
		return "", fmt.Errorf("%s redirected nowhere: %w", page, err)
	}
	prefix := "/" + repo + "/releases/tag/"
	tag, ok := strings.CutPrefix(to.EscapedPath(), prefix)
	if !ok || to.Host != hostOf(githubWeb) {
		return "", fmt.Errorf("%s names no latest release", repo)
	}
	// The tag becomes a version compared, printed and written into a pin, so it is held to one
	// path segment of plain characters rather than taken as whatever the address holds.
	if !releaseTagLike.MatchString(tag) {
		return "", fmt.Errorf("%s names its latest release %q, which is not a version", repo, tag)
	}
	return strings.TrimPrefix(tag, "v"), nil
}

// githubWeb is github.com's address, where a release page answers without a token.
const githubWeb = "https://github.com/"

// releaseTagLike is the shape of a release tag this package will read as a version.
var releaseTagLike = regexp.MustCompile(`^v?[0-9][0-9A-Za-z.+-]*$`)

// githubTag is the newest semver tag, compared as numbers.
//
// Ordered here rather than taken from the top of the list, because the API returns tags in the
// repository's own order and a repository holding several modules interleaves theirs. Anything
// that is not a plain `vX.Y.Z` is skipped: a prerelease and a module-scoped tag are both real and
// neither is what Draugr would install.
func githubTag(ctx context.Context, client *http.Client, repo string) (string, error) {
	return githubTagAt(ctx, client, "https://api.github.com/repos/"+repo+"/tags?per_page=100")
}

// githubTagAt is githubTag against a given listing, so a test can serve one.
func githubTagAt(ctx context.Context, client *http.Client, url string) (string, error) {
	var tags []struct {
		Name string `json:"name"`
	}
	if err := getJSON(ctx, client, url, &tags); err != nil {
		return "", err
	}
	best := ""
	var bestParts []int
	for _, t := range tags {
		parts, ok := semver(t.Name)
		if !ok {
			continue
		}
		if best == "" || newer(parts, bestParts) {
			best, bestParts = strings.TrimPrefix(t.Name, "v"), parts
		}
	}
	if best == "" {
		return "", fmt.Errorf("%s publishes no vX.Y.Z tag", url)
	}
	return best, nil
}

// semver reads a plain `vX.Y.Z` tag, and reports whether it was one.
func semver(tag string) ([]int, bool) {
	fields := strings.Split(strings.TrimPrefix(tag, "v"), ".")
	if len(fields) != 3 {
		return nil, false
	}
	out := make([]int, 3)
	for i, f := range fields {
		n, err := strconv.Atoi(f)
		if err != nil {
			return nil, false
		}
		out[i] = n
	}
	return out, true
}

// newer reports whether a is a higher version than b.
func newer(a, b []int) bool {
	for i := range a {
		if a[i] != b[i] {
			return a[i] > b[i]
		}
	}
	return false
}

func pypiVersion(ctx context.Context, client *http.Client, pkg string) (string, error) {
	var payload struct {
		Info struct {
			Version string `json:"version"`
		} `json:"info"`
	}
	if err := getJSON(ctx, client, "https://pypi.org/pypi/"+pkg+"/json", &payload); err != nil {
		return "", err
	}
	if payload.Info.Version == "" {
		return "", errors.New("pypi names no current version for " + pkg)
	}
	return payload.Info.Version, nil
}

func npmVersion(ctx context.Context, client *http.Client, pkg string) (string, error) {
	var payload struct {
		DistTags map[string]string `json:"dist-tags"`
	}
	if err := getJSON(ctx, client, "https://registry.npmjs.org/"+pkg, &payload); err != nil {
		return "", err
	}
	if payload.DistTags["latest"] == "" {
		return "", errors.New("npm names no latest version for " + pkg)
	}
	return payload.DistTags["latest"], nil
}
