package report

import (
	"slices"
	"testing"
)

// A row that covers several files names the first of them.
func TestARowNamesTheFileMostWorthOpening(t *testing.T) {
	for name, want := range map[string][]string{
		"a suffix comes after the plain name": {"Dockerfile:1", "Dockerfile.lighthouse:1"},
		"a test image comes last":             {"Dockerfile:1", "Dockerfile.prod:1", "Dockerfile.ci:1", "Dockerfile.e2e:1"},
		"whatever directory it is in":         {"web/Dockerfile:1", ".devcontainer/Dockerfile:1", "api/test.Dockerfile:1"},
		"a Compose file for tests too":        {"docker-compose.yml:3", "docker-compose.test.yml:3"},
		"other files keep their order":        {"ci.go:2", "main.go:1", "main.go:4"},
		"a file with no line":                 {"go.mod", "go.sum"},
	} {
		t.Run(name, func(t *testing.T) {
			// Whichever order the scanner wrote them in.
			for i := range want {
				var fs []finding
				for _, l := range slices.Concat(want[i:], want[:i]) {
					fs = append(fs, finding{ruleID: "DS-0002", priority: "P1", location: l})
				}
				sortFindings(fs)
				if got := (action{findings: fs}).where(len(fs)); !slices.Equal(got, want) {
					t.Errorf("named %v, want %v", got, want)
				}
			}
		})
	}
}
