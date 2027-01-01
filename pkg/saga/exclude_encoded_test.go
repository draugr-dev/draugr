package saga

import (
	"testing"

	"github.com/draugr-dev/draugr/pkg/sarif"
)

// An exclusion written from a report that printed a trivy-config path percent-encoded still covers
// that finding, and covers no other scanner's.
func TestAnEncodedPathStillExcludesATrivyConfigFinding(t *testing.T) {
	at := func(scanner, uri string) sarif.Result {
		return sarif.Result{Scanner: scanner, RuleID: "DS-0002", Location: sarif.Location{URI: uri}}
	}
	for _, tc := range []struct {
		path string
		res  sarif.Result
		want bool
	}{
		{"a%20b/Dockerfile", at("trivy-config", "a b/Dockerfile"), true},
		{"caf%C3%A9/", at("trivy-config", "café/Dockerfile"), true},
		{"a b/", at("trivy-config", "a b/Dockerfile"), true},
		{"a%20b/Dockerfile", at("kics", "a b/Dockerfile"), false},
		{"a%20b/Dockerfile", at("trivy-config", "c d/Dockerfile"), false},
		{"50%25/Dockerfile", at("trivy-config", "50%/Dockerfile"), false},
	} {
		if got := (ExcludeRule{Paths: []string{tc.path}}).MatchesResult(tc.res); got != tc.want {
			t.Errorf("%q on %s's %q = %v, want %v", tc.path, tc.res.Scanner, tc.res.Location.URI, got, tc.want)
		}
	}
}
