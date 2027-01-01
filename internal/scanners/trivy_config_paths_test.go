package scanners

import (
	"context"
	"encoding/json"
	"net/url"
	"os"
	"strings"
	"testing"

	"github.com/draugr-dev/draugr/internal/git"
	"github.com/draugr-dev/draugr/pkg/plugin"
)

// convertLikeTrivy answers the scan with a failed check in each target, and writes the SARIF
// `trivy convert` does: each path through a URL, and a crash on one that is not a URL.
func convertLikeTrivy(t *testing.T, targets []string) func(context.Context, string, []string) ([]byte, []byte, error) {
	return func(_ context.Context, _ string, argv []string) ([]byte, []byte, error) {
		if argv[1] == "fs" {
			var results []map[string]any
			for _, target := range targets {
				results = append(results, map[string]any{"Target": target, "Class": "config", "Type": "dockerfile",
					"Misconfigurations": []any{map[string]any{"ID": "DS-0026", "Status": "FAIL"}}})
			}
			out, err := json.Marshal(map[string]any{"Results": results})
			return out, nil, err
		}
		body, err := os.ReadFile(argv[len(argv)-1])
		if err != nil {
			return nil, nil, err
		}
		var doc struct{ Results []struct{ Target string } }
		if err := json.Unmarshal(body, &doc); err != nil {
			return nil, nil, err
		}
		var results []any
		for _, r := range doc.Results {
			u, err := url.Parse(r.Target)
			if err != nil {
				t.Errorf("convert was handed %q, which stops it", r.Target)
				return nil, nil, err
			}
			results = append(results, map[string]any{"ruleId": "DS-0026", "level": "note",
				"message": map[string]any{"text": "Artifact: " + r.Target + "\nType: dockerfile"},
				"locations": []any{map[string]any{
					"physicalLocation": map[string]any{
						"artifactLocation": map[string]any{"uri": u.String(), "uriBaseId": "ROOTPATH"},
						"region":           map[string]any{"startLine": 1}},
					"message": map[string]any{"text": r.Target}}}})
		}
		out, err := json.Marshal(map[string]any{"version": "2.1.0", "runs": []any{map[string]any{
			"tool": map[string]any{"driver": map[string]any{"name": "Trivy"}}, "results": results}}})
		return out, nil, err
	}
}

// A file's path arrives as the repository has it, over two repositories: a space and an accent are
// not encoded, two folders that encode alike stay apart, and a name that is no URL is read.
func TestAMisconfigurationKeepsItsFilesPath(t *testing.T) {
	was := sharedTrivyVersion.val
	t.Cleanup(func() { sharedTrivyVersion.val = was })
	sharedTrivyVersion.val = "trivy@0.74.0;db@2026-07-15T00:56:58Z"

	// The last is the name the first stand-in would otherwise take.
	targets := []string{"a b/Dockerfile", "café/Dockerfile", "p q/Dockerfile", "p%20q/Dockerfile",
		"50%/Dockerfile", "1:b/Dockerfile", "plain/Dockerfile", "draugr-path-1"}
	for _, repo := range []string{"infra-a", "infra-b"} {
		dir := t.TempDir()
		s := NewTrivyConfig().(repoScanner)
		s.checkout = func(context.Context, string, string, git.Scope) (git.Tree, func(), error) {
			return git.Tree{Dir: dir}, func() {}, nil
		}
		s.runLogged = trivyConfigRun(convertLikeTrivy(t, targets))
		rep, err := s.Scan(context.Background(), plugin.RepositoryTarget{URL: repo}, nil)
		if err != nil {
			t.Fatal(err)
		}
		var got []string
		for _, r := range rep.Results {
			got = append(got, r.Location.URI)
		}
		if strings.Join(got, "\n") != strings.Join(targets, "\n") {
			t.Errorf("%s: paths\n%s\nwant\n%s", repo, strings.Join(got, "\n"), strings.Join(targets, "\n"))
		}
	}
}

// The texts convert writes a path into name the real one, and a report it copies goes in untouched.
func TestTheStandInNameLeavesNoTrace(t *testing.T) {
	report := []byte(`{"Results": [{"Target": "a b/Dockerfile"}]}`)
	_, stands, err := trivyPathsConvertKeeps(report)
	if err != nil || len(stands) != 1 {
		t.Fatalf("stands = %v, %v", stands, err)
	}
	out, err := withTrivyPaths([]byte(`{"runs": [{"results": [{"message": {"text": "Artifact: draugr-path-1\nType: dockerfile"},
  "locations": [{"message": {"text": "draugr-path-1"}, "physicalLocation": {"artifactLocation": {"uri": "draugr-path-1"}}}]}]}]}`), stands)
	if err != nil || strings.Contains(string(out), "draugr-path") || strings.Count(string(out), "a b/Dockerfile") != 3 {
		t.Errorf("got %s, %v", out, err)
	}

	plain := []byte(`{"Results": [{"Target": "app/Dockerfile"}, {"Type": "no target"}]}`)
	if got, stands, err := trivyPathsConvertKeeps(plain); err != nil || stands != nil || string(got) != string(plain) {
		t.Errorf("a report of plain paths was rewritten: %s, %v, %v", got, stands, err)
	}
	for _, bad := range []string{`{`, `{"Results": 1}`, `{"Results": [{"Target": 1}]}`} {
		if _, _, err := trivyPathsConvertKeeps([]byte(bad)); err == nil {
			t.Errorf("%s was read", bad)
		}
	}
	if _, err := withTrivyPaths([]byte(`{`), stands); err == nil {
		t.Error("SARIF that does not parse was read")
	}
}
