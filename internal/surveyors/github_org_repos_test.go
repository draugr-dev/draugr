package surveyors

import (
	"bytes"
	"context"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/draugr-dev/draugr/internal/sagatest"
	"github.com/draugr-dev/draugr/pkg/plugin"
)

func TestGitHubOrgReposInfo(t *testing.T) {
	if NewGitHubOrgRepos().Info().Name != "github-org-repos" {
		t.Error("wrong name")
	}
}

func TestGitHubAPIRootFollowsTheInstance(t *testing.T) {
	cases := []struct{ name, url, want string }{
		{"nothing means the hosted service", "", "https://api.github.com"},
		{"an enterprise server, with the path it serves under",
			"https://github.acme.com/api/v3", "https://github.acme.com/api/v3"},
		{"trailing slash trimmed", "https://github.acme.com/api/v3/", "https://github.acme.com/api/v3"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("GITHUB_API_URL", tc.url)
			if got := githubAPIRoot(); got != tc.want {
				t.Errorf("githubAPIRoot() = %q, want %q", got, tc.want)
			}
		})
	}
}

// TestNewGitHubOrgReposUsesTheResolvedRoot is the half a test of githubAPIRoot alone cannot see: a
// resolver nothing calls resolves nothing, and the surveyor would still go to github.com while
// every test passed.
func TestNewGitHubOrgReposUsesTheResolvedRoot(t *testing.T) {
	t.Setenv("GITHUB_API_URL", "https://github.acme.com/api/v3")
	if got := NewGitHubOrgRepos().baseURL; got != "https://github.acme.com/api/v3" {
		t.Errorf("baseURL = %q, want the instance from GITHUB_API_URL", got)
	}
}

func TestGitHubOrgReposRequiresOrg(t *testing.T) {
	_, err := NewGitHubOrgRepos().Survey(context.Background(), plugin.SurveyScope{})
	if err == nil {
		t.Fatal("expected error when org is missing")
	}
}

func TestGitHubOrgReposSurvey(t *testing.T) {
	var gotAuth string
	page := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth = r.Header.Get("Authorization")
		w.Header().Set("Content-Type", "application/json")
		if page == 0 {
			page++
			// Signal a second page via Link header.
			w.Header().Set("Link", fmt.Sprintf(`<%s/next>; rel="next"`, srvURL(r)))
			_, _ = fmt.Fprint(w, `[{"name":"a","clone_url":"https://git/a.git","default_branch":"main"}]`)
			return
		}
		_, _ = fmt.Fprint(w, `[{"name":"b","clone_url":"https://git/b.git","default_branch":"dev"}]`)
	}))
	defer srv.Close()

	g := GitHubOrgRepos{baseURL: srv.URL, httpClient: srv.Client()}
	frag, err := g.Survey(context.Background(), plugin.SurveyScope{Ref: "acme", Config: plugin.Config{"token": "secret"}})
	if err != nil {
		t.Fatal(err)
	}
	sagatest.FragmentAccepted(t, frag)
	if len(frag.Components) != 2 {
		t.Fatalf("want 2 repos across pages, got %d", len(frag.Components))
	}
	if frag.Components[0].Repositories[0].URL != "https://git/a.git" {
		t.Errorf("repo url = %q", frag.Components[0].Repositories[0].URL)
	}
	if gotAuth != "Bearer secret" {
		t.Errorf("auth header = %q, want Bearer secret", gotAuth)
	}
}

func TestGitHubOrgReposHTTPError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer srv.Close()
	g := GitHubOrgRepos{baseURL: srv.URL, httpClient: srv.Client()}
	if _, err := g.Survey(context.Background(), plugin.SurveyScope{Ref: "acme"}); err == nil {
		t.Fatal("expected error on 500")
	}
}

func TestNextLink(t *testing.T) {
	h := `<https://api.github.com/x?page=2>; rel="next", <https://api.github.com/x?page=5>; rel="last"`
	if got := nextLink(h); got != "https://api.github.com/x?page=2" {
		t.Errorf("nextLink = %q", got)
	}
	if got := nextLink(`<https://x>; rel="last"`); got != "" {
		t.Errorf("no next should be empty, got %q", got)
	}
}

// srvURL reconstructs the server base URL from a request, so the next-page Link points
// back at the test server.
func srvURL(r *http.Request) string {
	scheme := "http"
	if r.TLS != nil {
		scheme = "https"
	}
	return scheme + "://" + r.Host
}

func TestSurveyWarnsWhenUnauthenticated(t *testing.T) {
	// The descriptor that results is syntactically fine and omits every private repository. For
	// a security tool that is the worst-shaped incompleteness there is: nothing about the
	// artifact looks unfinished.
	var logged bytes.Buffer
	prior := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&logged, &slog.HandlerOptions{Level: slog.LevelWarn})))
	t.Cleanup(func() { slog.SetDefault(prior) })
	t.Setenv("GITHUB_TOKEN", "")

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "" {
			t.Errorf("no token was set, so none should be sent: %q", r.Header.Get("Authorization"))
		}
		_, _ = w.Write([]byte(`[{"name":"a","clone_url":"https://git/a.git","default_branch":"main"}]`))
	}))
	defer srv.Close()

	g := GitHubOrgRepos{baseURL: srv.URL, httpClient: srv.Client()}
	if _, err := g.Survey(context.Background(), plugin.SurveyScope{Ref: "acme"}); err != nil {
		t.Fatalf("Survey: %v", err)
	}
	for _, want := range []string{"public repositories only", "GITHUB_TOKEN"} {
		if !strings.Contains(logged.String(), want) {
			t.Errorf("the warning should mention %q, got: %s", want, logged.String())
		}
	}
}

func TestSurveyStaysQuietWithAToken(t *testing.T) {
	var logged bytes.Buffer
	prior := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&logged, &slog.HandlerOptions{Level: slog.LevelWarn})))
	t.Cleanup(func() { slog.SetDefault(prior) })

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`[]`))
	}))
	defer srv.Close()

	g := GitHubOrgRepos{baseURL: srv.URL, httpClient: srv.Client()}
	scope := plugin.SurveyScope{Ref: "acme", Config: plugin.Config{"token": "t"}}
	if _, err := g.Survey(context.Background(), scope); err != nil {
		t.Fatalf("Survey: %v", err)
	}
	if strings.Contains(logged.String(), "public repositories only") {
		t.Errorf("an authenticated survey must not warn: %s", logged.String())
	}
}

// A size of 0 is a reason to ask and not an answer: a repository holding one commit reports it too, and
// one left out for it would go unscanned.
func TestGitHubOrgReposSkipsWhatCannotBeScanned(t *testing.T) {
	var asked []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/orgs/acme/repos":
			_, _ = fmt.Fprint(w, `[
				{"name":"old","full_name":"acme/old","clone_url":"https://git/old.git","default_branch":"main","archived":true,"size":0},
				{"name":"off","full_name":"acme/off","clone_url":"https://git/off.git","default_branch":"main","disabled":true,"size":9},
				{"name":"empty","full_name":"acme/empty","clone_url":"https://git/empty.git","default_branch":"main","size":0},
				{"name":"small","full_name":"acme/small","clone_url":"https://git/small.git","default_branch":"main","size":0},
				{"name":"broken","full_name":"acme/broken","clone_url":"https://git/broken.git","default_branch":"main","size":0},
				{"name":"big","full_name":"acme/big","clone_url":"https://git/big.git","default_branch":"main","size":9}]`)
		default:
			asked = append(asked, r.URL.Path)
			switch r.URL.Path {
			case "/repos/acme/empty/commits":
				w.WriteHeader(http.StatusConflict)
			case "/repos/acme/broken/commits":
				w.WriteHeader(http.StatusInternalServerError)
			}
		}
	}))
	defer srv.Close()
	var logs bytes.Buffer
	prev := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&logs, nil)))
	defer slog.SetDefault(prev)

	frag, err := GitHubOrgRepos{baseURL: srv.URL, httpClient: srv.Client()}.Survey(context.Background(),
		plugin.SurveyScope{Ref: "acme", Config: plugin.Config{"token": "x"}})
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, c := range frag.Components {
		names = append(names, c.Name)
	}
	if got := strings.Join(names, " "); got != "small broken big" {
		t.Errorf("components = %q", got)
	}
	if got := strings.Join(asked, " "); got != "/repos/acme/empty/commits /repos/acme/small/commits /repos/acme/broken/commits" {
		t.Errorf("asked %q", got)
	}
	for _, want := range []string{"repository=acme/old reason=archived", "repository=acme/off reason=disabled", `repository=acme/empty reason="no commits"`} {
		if !strings.Contains(logs.String(), want) {
			t.Errorf("no %q in:\n%s", want, logs.String())
		}
	}
}

// A server that cannot be reached for the commits keeps the repository.
func TestGitHubOrgReposKeepsARepositoryItCannotAskAbout(t *testing.T) {
	srv := httptest.NewServer(http.NotFoundHandler())
	srv.Close()
	if (GitHubOrgRepos{baseURL: srv.URL, httpClient: http.DefaultClient}).empty(context.Background(), "acme/a", "") {
		t.Error("called empty without an answer")
	}
}
