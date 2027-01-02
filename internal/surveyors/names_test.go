package surveyors

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"github.com/draugr-dev/draugr/internal/sagatest"
	"github.com/draugr-dev/draugr/pkg/plugin"
)

func TestComponentNamesTellRepositoriesApart(t *testing.T) {
	for _, tc := range []struct{ paths, want []string }{
		{nil, []string{}},
		{[]string{"acme/web", "acme/one/api"}, []string{"web", "api"}},
		{[]string{"acme/one/api", "acme/web", "acme/two/api"}, []string{"one/api", "web", "two/api"}},
		{[]string{"acme/x/one/api", "acme/y/one/api", "acme/two/api"}, []string{"x/one/api", "y/one/api", "two/api"}},
		{[]string{"api", "acme/api"}, []string{"api", "acme/api"}},
		{[]string{"acme/api", "acme/api"}, []string{"acme/api", "acme/api"}},
	} {
		if got := ComponentNames(tc.paths); !slices.Equal(got, tc.want) {
			t.Errorf("ComponentNames(%q) = %q, want %q", tc.paths, got, tc.want)
		}
	}
}

// Two same-named repositories are two components, each with its own exposure to set.
func TestForgeSurveysKeepSameNamedRepositoriesApart(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.URL.Path, "/_apis/") {
			_, _ = fmt.Fprint(w, `{"count":2,"value":[
				{"name":"api","remoteUrl":"https://a/Platform/_git/api","defaultBranch":"refs/heads/main","project":{"name":"Platform"}},
				{"name":"api","remoteUrl":"https://a/Billing/_git/api","defaultBranch":"refs/heads/main","project":{"name":"Billing"}}]}`)
			return
		}
		_, _ = fmt.Fprint(w, `[
			{"path":"api","path_with_namespace":"acme/one/api","http_url_to_repo":"https://g/acme/one/api.git","default_branch":"main"},
			{"path":"api","path_with_namespace":"acme/two/api","http_url_to_repo":"https://g/acme/two/api.git","default_branch":"main"}]`)
	}))
	defer srv.Close()
	for _, tc := range []struct {
		s    plugin.Surveyor
		want []string
	}{
		{GitLabGroupProjects{baseURL: srv.URL, httpClient: srv.Client()}, []string{"one/api", "two/api"}},
		{AzureDevOpsRepos{baseURL: srv.URL, httpClient: srv.Client()}, []string{"Platform/api", "Billing/api"}},
	} {
		frag, err := tc.s.Survey(context.Background(), plugin.SurveyScope{Ref: "acme", Config: plugin.Config{"token": "x"}})
		if err != nil {
			t.Fatal(err)
		}
		sagatest.FragmentAccepted(t, frag)
		var got []string
		for _, c := range frag.Components {
			got = append(got, c.Name)
			if len(c.Repositories) != 1 {
				t.Errorf("%s holds %d repositories", c.Name, len(c.Repositories))
			}
		}
		if !slices.Equal(got, tc.want) {
			t.Errorf("%s: components = %q, want %q", tc.s.Info().Name, got, tc.want)
		}
	}
}
