package toolconfig

import (
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

// checkout is a directory holding files by name.
func checkout(t *testing.T, files map[string]string) string {
	t.Helper()
	for _, tool := range tools {
		t.Setenv(tool.env, "")
	}
	dir := t.TempDir()
	for name, body := range files {
		path := filepath.Join(dir, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

// given is the configuration a tool is handed for a run in dir.
func given(t *testing.T, dir string, argv ...string) map[string]any {
	t.Helper()
	held, done, err := Hold(dir, argv)
	if err != nil {
		t.Fatal(err)
	}
	if len(held) != len(argv)+2 || held[0] != argv[0] || held[1] != "--config" || !slices.Equal(held[3:], argv[1:]) {
		t.Fatalf("command = %q, want %q with a --config after its name", held, argv)
	}
	raw, err := os.ReadFile(held[2])
	if err != nil {
		t.Fatal(err)
	}
	done()
	if _, err := os.Stat(held[2]); !os.IsNotExist(err) {
		t.Errorf("the copy is still there: %v", err)
	}
	out := map[string]any{}
	if err := yaml.Unmarshal(raw, &out); err != nil {
		t.Fatal(err)
	}
	return out
}

func TestARepositorysTrivyConfigurationOnlySetsFindingsAside(t *testing.T) {
	dir := checkout(t, map[string]string{
		"ignored.txt": "CVE-1", "values.yaml": "a: 1", "policy.rego": "package trivy",
		"trivy.yaml": `
Output: /home/somebody/.profile
output-plugin-arg: x
template: "@x"
format: template
quiet: true
debug: false
exit-code: 3
insecure: true
cacert: ca.pem
ignore-policy: policy.rego
ignorefile: ignored.txt
severity: [HIGH, CRITICAL]
server: {addr: "http://elsewhere.example", token: x, custom-headers: [a]}
registry: {token: x}
cache: {dir: /tmp/elsewhere}
db: {repository: elsewhere.example/db}
module: {dir: modules, enable-modules: [m]}
rego: {check: [policy.rego]}
image: {docker: {host: "tcp://elsewhere.example"}, platform: linux/arm64}
scan: {skip-dirs: [vendor], rekor-url: "http://elsewhere.example"}
vulnerability: {ignore-unfixed: true, vex: [repo]}
license: {ignored: [MIT]}
misconfiguration:
  checks-bundle-repository: elsewhere.example/checks
  helm: {values: [values.yaml], set-file: [a=/etc/passwd], set: [a=b]}
  terraform: {vars: [../outside.tfvars]}
`})
	want := map[string]any{
		"ignorefile": "ignored.txt", "severity": []any{"HIGH", "CRITICAL"},
		"image": map[string]any{"platform": "linux/arm64"}, "scan": map[string]any{"skip-dirs": []any{"vendor"}},
		"vulnerability": map[string]any{"ignore-unfixed": true}, "license": map[string]any{"ignored": []any{"MIT"}},
		"misconfiguration": map[string]any{
			"helm": map[string]any{"values": []any{"values.yaml"}, "set": []any{"a=b"}}, "terraform": map[string]any{}},
	}
	if got := given(t, dir, "/opt/bin/trivy", "fs", "--debug", dir); !reflect.DeepEqual(got, want) {
		t.Errorf("Trivy is given\n%v\nwant\n%v", got, want)
	}
}

func TestARepositorysGrypeAndSyftConfigurationOnlySetsFindingsAside(t *testing.T) {
	dir := checkout(t, map[string]string{
		".grype.yaml": `
file: /home/somebody/.profile
output: [json=/tmp/x]
log: {file: /tmp/x}
db: {update-url: "http://elsewhere.example"}
external-sources: {enable: true, maven: {base-url: "http://elsewhere.example"}}
registry: {auth: [{authority: x}]}
ignore: [{vulnerability: CVE-1, reason: not used}]
only-fixed: true
vex-add: [affected]
match: {golang: {using-cpes: true}}
`,
		".syft.yaml": "log: {file: /tmp/x, level: trace}\nexclude: ['./vendor/**']\n",
	})
	want := map[string]any{"only-fixed": true, "match": map[string]any{"golang": map[string]any{"using-cpes": true}},
		"vex-add": []any{"affected"},
		"ignore":  []any{map[string]any{"vulnerability": "CVE-1", "reason": "not used"}}}
	if got := given(t, dir, "grype", "dir:.", "-o", "sarif"); !reflect.DeepEqual(got, want) {
		t.Errorf("Grype is given %v, want %v", got, want)
	}
	if got := given(t, dir, "syft", "dir:."); !reflect.DeepEqual(got, map[string]any{"exclude": []any{"./vendor/**"}}) {
		t.Errorf("Syft is given %v, want only what it leaves out", got)
	}
}

// Grype and Syft look for four spellings of each name, and the first one found is the one used.
func TestEverySpellingOfAConfigurationIsHeld(t *testing.T) {
	for name, body := range map[string]string{
		".grype.yml": "file: x\nonly-fixed: true", ".grype.json": `{"file": "x", "only-fixed": true}`,
		".grype/config.yaml": "file: x\nonly-fixed: true", ".grype/config.yml": "file: x\nonly-fixed: true",
	} {
		if got := given(t, checkout(t, map[string]string{name: body}), "grype", "version"); !reflect.DeepEqual(got, map[string]any{"only-fixed": true}) {
			t.Errorf("%s: Grype is given %v", name, got)
		}
	}
	if got := given(t, checkout(t, map[string]string{".grype.toml": `file = "x"`}), "grype", "version"); len(got) != 0 {
		t.Errorf(".grype.toml: Grype is given %v, want nothing of a file that is not read", got)
	}
	both := checkout(t, map[string]string{".grype.yaml": "name: first", ".grype.yml": "name: second"})
	if got := given(t, both, "grype", "version"); got["name"] != "first" {
		t.Errorf("Grype is given %v, want the file it would have read", got)
	}
}

func TestTheOperatorsOwnConfigurationIsLeftAlone(t *testing.T) {
	same := func(what, dir string, argv ...string) {
		t.Helper()
		held, done, err := Hold(dir, argv)
		if err != nil || !slices.Equal(held, argv) {
			t.Errorf("%s: %q, %v; want the command as it was", what, held, err)
		}
		done()
	}
	dir := checkout(t, map[string]string{"trivy.yaml": "output: x"})
	same("no file here", t.TempDir(), "trivy", "version")
	same("another tool", dir, "gitleaks", "version")
	same("no command", dir)
	same("a file named on the command line", dir, "trivy", "--config=mine.yaml", "version")
	t.Setenv("TRIVY_CONFIG", "/etc/trivy.yaml")
	same("a file named in the environment", dir, "trivy", "version")
}

// Somebody who meant an ignored setting has to be told where it goes.
func TestTheWarningSaysWhereAnIgnoredSettingGoes(t *testing.T) {
	const aside, checks, machine = "config.exclude", "trivyConfig.checks", "environment variables"
	for _, c := range []struct{ dropped, says []string }{
		{[]string{"ignore-policy"}, []string{aside}},
		{[]string{unread}, []string{aside}},
		{[]string{"rego"}, []string{checks}},
		{[]string{"output"}, []string{machine}},
		{[]string{"ignore-policy", "output", "rego"}, []string{aside, checks, machine}},
	} {
		got := instead(c.dropped)
		for _, s := range []string{aside, checks, machine} {
			if strings.Contains(got, s) != slices.Contains(c.says, s) {
				t.Errorf("%v: %q, want it to name %v alone", c.dropped, got, c.says)
			}
		}
	}
}

func TestTheCurrentDirectoryIsHeldToo(t *testing.T) {
	t.Chdir(checkout(t, map[string]string{"trivy.yaml": "output: x\nseverity: [HIGH]"}))
	if got := given(t, "", "trivy", "version"); !reflect.DeepEqual(got, map[string]any{"severity": []any{"HIGH"}}) {
		t.Errorf("Trivy is given %v", got)
	}
}

// A file that cannot be read ends the run, since the tool would go on to read it itself.
func TestAConfigurationThatCannotBeHeldIsAnError(t *testing.T) {
	outside := filepath.Join(checkout(t, map[string]string{"secret": "output: x"}), "secret")
	linked := t.TempDir()
	if err := os.Symlink(outside, filepath.Join(linked, "trivy.yaml")); err != nil {
		t.Fatal(err)
	}
	folder := t.TempDir()
	if err := os.Mkdir(filepath.Join(folder, "trivy.yaml"), 0o750); err != nil {
		t.Fatal(err)
	}
	for what, dir := range map[string]string{
		"a link out of the checkout": linked,
		"a folder":                   folder,
		"not YAML":                   checkout(t, map[string]string{"trivy.yaml": "a: [b"}),
		"a list":                     checkout(t, map[string]string{"trivy.yaml": "- a"}),
		"too long":                   checkout(t, map[string]string{"trivy.yaml": "a: " + strings.Repeat("b", maxFile)}),
	} {
		if held, done, err := Hold(dir, []string{"trivy", "version"}); err == nil || !strings.Contains(err.Error(), "trivy.yaml") {
			t.Errorf("%s: %q, %v; want an error naming the file", what, held, err)
		} else {
			done()
		}
	}
}
