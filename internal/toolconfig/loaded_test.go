package toolconfig

import (
	"os"
	"path/filepath"
	"slices"
	"testing"
)

func treeOf(t *testing.T, files map[string]string) string {
	t.Helper()
	dir := t.TempDir()
	for name, body := range files {
		p := filepath.Join(dir, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(p), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

// noOperatorConfig has every tool read the directory's own configuration.
func noOperatorConfig(t *testing.T) {
	t.Helper()
	for _, tool := range tools {
		t.Setenv(tool.env, "")
	}
}

// Whatever name a tool loads its configuration by, Files answers with it, so a report records it.
func TestEveryNameAToolLoadsIsAnsweredFor(t *testing.T) {
	noOperatorConfig(t)
	for binary, tool := range tools {
		for _, name := range slices.Concat(tool.files, tool.ignores) {
			dir := treeOf(t, map[string]string{name: "{}"})
			if got := Files(binary, dir); !slices.Equal(got, []string{name}) {
				t.Errorf("%s: Files = %v, want %s", binary, got, name)
			}
		}
	}
	if got := Files("semgrep", treeOf(t, map[string]string{"trivy.yaml": ""})); len(got) != 0 {
		t.Errorf("a tool with no configuration here: %v", got)
	}
}

func TestTheFilesAConfigurationNamesAreAnsweredFor(t *testing.T) {
	noOperatorConfig(t)
	dir := treeOf(t, map[string]string{
		"trivy.yaml": "ignorefile: ./accepted.txt\nvulnerability:\n  vex: [vex/a.json, vex/a.json, gone.json, repo]\n" +
			"misconfiguration: {helm: {values: [values.yaml]}, terraform: {vars: [x.tfvars]}}\n",
		"accepted.txt": "", "vex/a.json": "{}", "values.yaml": "", "x.tfvars": "", ".trivyignore": "", "other.txt": "",
	})
	want := []string{".trivyignore", "accepted.txt", "trivy.yaml", "values.yaml", "x.tfvars"}
	// One name in a list that is not a file in the directory has the whole setting ignored.
	if got := Files("trivy", dir); !slices.Equal(got, want) {
		t.Errorf("Files = %v, want %v", got, want)
	}
	dir = treeOf(t, map[string]string{"trivy.yaml": "vulnerability: {vex: [vex/a.json, vex/a.json]}\n", "vex/a.json": "{}"})
	if got := Files("trivy", dir); !slices.Equal(got, []string{"trivy.yaml", "vex/a.json"}) {
		t.Errorf("Files = %v", got)
	}

	// The operator's own file replaces the repository's, and the rules beside it still apply.
	t.Setenv("TRIVY_CONFIG", "mine.yaml")
	dir = treeOf(t, map[string]string{"trivy.yaml": "severity: [LOW]", ".trivyignore": ""})
	if got := Files("trivy", dir); !slices.Equal(got, []string{".trivyignore"}) {
		t.Errorf("Files = %v", got)
	}
	if _, keys := Hides("trivy", dir); len(keys) != 0 {
		t.Errorf("Hides = %v", keys)
	}
}

func TestHidesNamesTheSettingsThatLeaveNoRecord(t *testing.T) {
	noOperatorConfig(t)
	for _, tc := range []struct {
		name, binary, file, body string
		except, want             []string
	}{
		{"severity", "trivy", "trivy.yaml", "severity: [CRITICAL]", nil, []string{"severity"}},
		{"keys in any case", "trivy", "trivy.yaml", "Scan: {Skip-Dirs: [web]}", nil, []string{"scan.skip-dirs"}},
		{"a dotted key", "trivy", "trivy.yaml", "pkg.types: [os]", nil, []string{"pkg.types"}},
		{"listed by the tool", "trivy", "trivy.yaml", "timeout: 5m\nscan: {parallel: 2}", nil, nil},
		{"nothing set", "trivy", "trivy.yaml", "severity: []\nscan: {skip-dirs: }\nvulnerability: {ignore-unfixed: false}\npkg: {types: ''}", nil, nil},
		{"another kind of scan's", "trivy", "trivy.yaml", "vulnerability: {type: [os]}\nseverity: LOW", []string{"vulnerability."}, []string{"severity"}},
		{"rules Grype lists", "grype", ".grype.yml", "ignore: [{vulnerability: CVE-1}]\nonly-fixed: true\nfix-channel: {x: {apply: never}}", nil, nil},
		{"paths Grype skips", "grype", ".grype/config.json", `{"exclude":["./web/**"]}`, nil, []string{"exclude"}},
		{"not YAML", "trivy", "trivy.yaml", "severity: [", nil, nil},
		{"no file", "trivy", "other.yaml", "severity: LOW", nil, nil},
		{"no such tool", "semgrep", "trivy.yaml", "severity: LOW", nil, nil},
	} {
		file, got := Hides(tc.binary, treeOf(t, map[string]string{tc.file: tc.body}), tc.except...)
		if !slices.Equal(got, tc.want) || len(got) > 0 && file != tc.file {
			t.Errorf("%s: Hides = %q, %v, want %v", tc.name, file, got, tc.want)
		}
	}
}

// The file of rules a configuration names replaces the tool's own.
func TestRulesAreTheOnesTheToolReads(t *testing.T) {
	noOperatorConfig(t)
	own := map[string]string{".trivyignore": "", ".trivyignore.yaml": ""}
	if got := Rules("trivy", treeOf(t, own)); !slices.Equal(got, []string{".trivyignore", ".trivyignore.yaml"}) {
		t.Errorf("Rules = %v", got)
	}
	own["trivy.yaml"], own["a.txt"] = "ignorefile: a.txt\nseverity: [LOW]\n", ""
	if got := Rules("trivy", treeOf(t, own)); !slices.Equal(got, []string{"a.txt"}) {
		t.Errorf("Rules = %v, want a.txt", got)
	}
	if got := Rules("grype", treeOf(t, map[string]string{".grype.yaml": "ignore: []"})); len(got) != 0 {
		t.Errorf("Rules = %v", got)
	}
}
