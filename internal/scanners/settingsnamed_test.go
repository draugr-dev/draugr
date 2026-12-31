package scanners

import (
	"maps"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/draugr-dev/draugr/internal/git"
	"github.com/draugr-dev/draugr/pkg/plugin"
	"github.com/draugr-dev/draugr/pkg/sarif"
)

// recordedBy is what a scanner's report records of the checkout at dir, by path: every configuration
// file, and those it says may have kept findings.
func recordedBy(t *testing.T, sc plugin.Scanner, dir string, cfg plugin.Config) (files map[string]string, unlisted []string) {
	t.Helper()
	if l, ok := sc.(licenseScanner); ok {
		sc = l.repo
	}
	s, ok := sc.(repoScanner)
	if !ok {
		t.Fatalf("%T is no repository scanner", sc)
	}
	tree := git.Tree{Dir: dir, Revision: "1111111111111111111111111111111111111111"}
	rep := sarif.Report{Provenance: []sarif.Provenance{s.provenance(plugin.RepositoryTarget{URL: "https://example.com/api.git"}, tree, cfg)}}
	return configDetail(rep, sarif.DetailConfigFile), slices.Sorted(maps.Keys(configDetail(rep, sarif.DetailUnlistedSetAside)))
}

func TestEachScannerRecordsTheConfigurationItReads(t *testing.T) {
	for _, env := range []string{"TRIVY_CONFIG", "GRYPE_CONFIG"} {
		t.Setenv(env, "")
	}
	const allow = "[[allowlists]]\npaths = ['x']\n"
	for _, tc := range []struct {
		name     string
		scanner  plugin.Scanner
		cfg      plugin.Config
		files    map[string]string
		recorded []string
		unlisted []string
	}{
		{"Retire.js", NewRetireJS(), nil, map[string]string{".retireignore": "web\n", ".retireignore.json": "[]", "web/.retireignore": "x"},
			[]string{".retireignore", ".retireignore.json"}, []string{".retireignore", ".retireignore.json"}},
		{"KICS", NewKICS(), nil, map[string]string{"kics.config": "{}"}, []string{"kics.config"}, []string{"kics.config"}},
		{"Grype's other names", NewGrypeFS(), nil, map[string]string{".grype.yml": "exclude: [./web/**]"}, []string{".grype.yml"}, []string{".grype.yml"}},
		{"Grype's rules, which it lists", NewGrypeFS(), nil, map[string]string{".grype/config.json": `{"ignore":[{"vulnerability":"CVE-1"}]}`}, []string{".grype/config.json"}, nil},
		{"a file trivy.yaml names", NewTrivyFS(), nil, map[string]string{"trivy.yaml": "ignorefile: a.txt", "a.txt": "CVE-1"}, []string{"a.txt", "trivy.yaml"}, nil},
		{"a setting of another kind of Trivy scan", NewTrivyFS(), nil, map[string]string{"trivy.yaml": "misconfiguration: {scanners: [helm]}"}, []string{"trivy.yaml"}, nil},
		{"trivy-config", NewTrivyConfig(), nil, map[string]string{"trivy.yaml": "misconfiguration: {scanners: [helm]}"}, []string{"trivy.yaml"}, []string{"trivy.yaml"}},
		{"trivy-license", NewTrivyLicense(), nil, map[string]string{"trivy.yaml": "severity: [HIGH]"}, []string{"trivy.yaml"}, []string{"trivy.yaml"}},
		{"Gitleaks, two files deep", NewGitleaks(), nil, map[string]string{
			".gitleaks.toml": "[extend]\npath = './rules/a.toml'\n", "rules/a.toml": "[extend]\npath = 'rules/b.toml'\n",
			"rules/b.toml": "[extend]\npath = 'c.toml'\n" + allow, "c.toml": ""},
			[]string{".gitleaks.toml", "rules/a.toml", "rules/b.toml"}, []string{"rules/b.toml"}},
		{"Gitleaks refusing the repository's ruleset", NewGitleaks(), nil, map[string]string{".gitleaks.toml": "[extend]\npath = '../a.toml'\n"}, []string{".gitleaks.toml"}, nil},
		{"Semgrep", NewSemgrep(), nil, map[string]string{
			".semgrepignore": ":include skip.txt\n# :include no.txt\n :include\tsub/more.txt \r\n:include gone.txt\n", "skip.txt": ":include no.txt\n", "no.txt": "x",
			"sub/more.txt": "y", "sub/.semgrepignore": ":include here.txt\n", "sub/here.txt": "z", "here.txt": "z"},
			[]string{".semgrepignore", "skip.txt", "sub/.semgrepignore", "sub/here.txt", "sub/more.txt"}, []string{".semgrepignore", "sub/.semgrepignore"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := writeTree(t, tc.files)
			files, unlisted := recordedBy(t, tc.scanner, dir, tc.cfg)
			if got := slices.Sorted(maps.Keys(files)); !slices.Equal(got, tc.recorded) {
				t.Errorf("recorded %v, want %v", got, tc.recorded)
			}
			if !slices.Equal(unlisted, tc.unlisted) {
				t.Errorf("may have kept findings: %v, want %v", unlisted, tc.unlisted)
			}
			for name, digest := range files {
				if want := git.ContentDigest([]byte(tc.files[name])); digest != want {
					t.Errorf("%s: digest %s, want its content's, %s", name, digest, want)
				}
			}
		})
	}
}

// A ruleset the descriptor names is recorded as a setting's file, and one it extends is read from the
// checkout.
func TestARulesetTheDescriptorNamesExtendsAFileOfTheCheckout(t *testing.T) {
	config := filepath.Join(writeTree(t, map[string]string{"g.toml": "[extend]\npath = 'extra.toml'\n"}), "g.toml")
	dir := writeTree(t, map[string]string{"extra.toml": "x = 1\n", ".gitleaks.toml": "[extend]\npath = 'unused.toml'\n", "unused.toml": ""})
	files, _ := recordedBy(t, NewGitleaks(), dir, plugin.Config{"config": config})
	if _, ok := files["extra.toml"]; !ok || files["unused.toml"] != "" {
		t.Errorf("recorded %v, want extra.toml and not unused.toml", files)
	}
	if got := gitleaksExtended(dir, plugin.Config{"config": filepath.Join(dir, "gone.toml")}); got != nil {
		t.Errorf("a ruleset that is not there extends %v", got)
	}
	for body, name := range map[string]string{"not toml [": "bad.toml", "[extend]\nuseDefault = true\n": "default.toml"} {
		writeInto(t, dir, name, body)
		if got := gitleaksExtended(dir, plugin.Config{"config": filepath.Join(dir, name)}); got != nil {
			t.Errorf("%s extends %v", name, got)
		}
	}
}

// A file outside the checkout is one Semgrep reads and nothing here can vouch for, so no two revisions
// record it alike, and its content is in neither record.
func TestAFileOutsideTheCheckoutIsRecordedAnewAtEachRevision(t *testing.T) {
	parent := writeTree(t, map[string]string{"shared.txt": "web/\n", "tree/.semgrepignore": ":include ../shared.txt\n:include /etc/hostname\n:include link.txt\n"})
	dir := filepath.Join(parent, "tree")
	if err := os.Symlink("../shared.txt", filepath.Join(dir, "link.txt")); err != nil {
		t.Fatal(err)
	}
	s := NewSemgrep().(repoScanner)
	at := func(rev string) map[string]string {
		p := s.provenance(plugin.RepositoryTarget{URL: "r"}, git.Tree{Dir: dir, Revision: rev}, nil)
		return configDetail(sarif.Report{Provenance: []sarif.Provenance{p}}, sarif.DetailConfigFile)
	}
	a, again, b := at("a"), at("a"), at("b")
	for _, name := range []string{"../shared.txt", "/etc/hostname", "link.txt"} {
		if a[name] == "" || a[name] != again[name] || a[name] == b[name] {
			t.Errorf("%s: %q, %q again, %q at another revision", name, a[name], again[name], b[name])
		}
		if a[name] == git.ContentDigest([]byte("web/\n")) {
			t.Errorf("%s: the record is a digest of what is outside", name)
		}
	}
	if a[".semgrepignore"] != b[".semgrepignore"] {
		t.Error("a file of the checkout changed with the revision alone")
	}
}

// A shared ruleset the descriptor names may extend another shared file. That one is held to its content,
// so a change that leaves it alone passes, and one that cannot be read is held.
func TestAFileTheDescriptorsRulesetExtendsIsRecordedByItsContent(t *testing.T) {
	shared := t.TempDir()
	second, third := filepath.Join(shared, "second.toml"), filepath.Join(shared, "third.toml")
	extends := func(path string) string { return "[extend]\npath = '" + path + "'\n" }
	writeInto(t, shared, "first.toml", extends(second))
	writeInto(t, shared, "second.toml", extends(third))
	writeInto(t, shared, "third.toml", "title = 'a'\n")
	writeInto(t, shared, "into.toml", extends("own.toml"))
	dirs := []string{writeTree(t, map[string]string{"a": ""}), writeTree(t, map[string]string{"own.toml": extends(third)})}
	at := func(dir, ruleset, rev string) map[string]string {
		p := NewGitleaks().(repoScanner).provenance(plugin.RepositoryTarget{URL: "r"},
			git.Tree{Dir: dir, Revision: rev}, plugin.Config{"config": filepath.Join(shared, ruleset)})
		return configDetail(sarif.Report{Provenance: []sarif.Provenance{p}}, sarif.DetailConfigFile)
	}
	base := at(dirs[0], "first.toml", "a")
	for _, dir := range dirs {
		if head := at(dir, "first.toml", "b"); base[second] == "" || base[third] == "" || head[second] != base[second] || head[third] != base[third] {
			t.Errorf("unchanged files are recorded as %v and then %v", base, head)
		}
	}
	// The repository's own file chose this one, so its content is in no record.
	if a, b := at(dirs[1], "into.toml", "a"), at(dirs[1], "into.toml", "b"); a[third] == "" || a[third] == b[third] || a[third] == base[third] {
		t.Errorf("a file the repository extends is recorded as %q, then %q", a[third], b[third])
	}
	writeInto(t, shared, "third.toml", "title = 'b'\n")
	if edited := at(dirs[0], "first.toml", "b"); edited[third] == base[third] || edited[second] != base[second] {
		t.Errorf("an edit to third.toml recorded %v, from %v", edited, base)
	}
	if err := os.Remove(third); err != nil {
		t.Fatal(err)
	}
	held := func(state string) {
		now, later := at(dirs[0], "first.toml", "b"), at(dirs[0], "first.toml", "c")
		if now[third] == "" || now[third] == base[third] || now[third] == later[third] {
			t.Errorf("a file that is %s is recorded as %q, then %q", state, now[third], later[third])
		}
	}
	held("missing")
	// A directory in its place is there and no account can read it as a file.
	if err := os.Mkdir(third, 0o700); err != nil {
		t.Fatal(err)
	}
	held("unreadable")
}
