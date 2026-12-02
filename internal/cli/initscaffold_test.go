package cli

import (
	"bytes"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/draugr-dev/draugr/internal/builtins"
	"github.com/draugr-dev/draugr/internal/detect"
	"github.com/draugr-dev/draugr/internal/inventory"
	"github.com/draugr-dev/draugr/internal/sagatest"
	"github.com/draugr-dev/draugr/pkg/saga"
)

// layout writes files under root, creating their directories.
func layout(t *testing.T, root string, files map[string]string) {
	t.Helper()
	for rel, content := range files {
		p := filepath.Join(root, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(p), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

// shop is a repository with something for every line init can write.
var shop = map[string]string{
	"go.mod":                         "module shop\n\nrequire golang.org/x/text v0.3.0\n",
	"main.go":                        "package main\n",
	"Dockerfile":                     "FROM scratch\n",
	"web/package.json":               `{"dependencies": {"left-pad": "1.0.0"}}`,
	"web/static/jquery-1.8.3.min.js": "",
	"ml/setup.py":                    "setup(install_requires=['requests'])\n",
	"deploy/terraform/main.tf":       "",
	"deploy/chart/Chart.yaml":        "apiVersion: v2\nname: shop\n",
	"api/openapi.yaml":               "openapi: 3.0.0\n",
}

// runInitIn runs init in a fresh tree and returns the descriptor and the console output, having
// checked the descriptor is one `draugr validate` accepts.
func runInitIn(t *testing.T, files map[string]string, opts initOptions) (descriptor, console string) {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "shop")
	layout(t, dir, files)
	opts.output = filepath.Join(dir, "draugr.saga.yaml")
	var buf bytes.Buffer
	if err := runInit(dir, opts, &buf); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(opts.output)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := loadWritten(t.Context(), opts.output, false); err != nil {
		t.Fatalf("init wrote a descriptor validate refuses: %v\n%s", err, data)
	}
	sagatest.EditorAcceptsFile(t, opts.output, false)
	return string(data), buf.String()
}

// initDetects runs init in a fresh tree and returns the model a run of what it wrote applies: the
// descriptor as written, with the controls its config.detect turns on for the tree.
func initDetects(t *testing.T, files map[string]string, opts initOptions) (*saga.Model, string) {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "shop")
	layout(t, dir, files)
	opts.output = filepath.Join(dir, "draugr.saga.yaml")
	var buf bytes.Buffer
	if err := runInit(dir, opts, &buf); err != nil {
		t.Fatal(err)
	}
	m, err := saga.LoadFile(opts.output)
	if err != nil {
		t.Fatal(err)
	}
	// The url init wrote is the directory the descriptor sits in, which a run from there reaches.
	if _, err := detect.ApplyWith(m, func(url string) inventory.Tree { return inventory.Read(filepath.Join(dir, url)) }); err != nil {
		t.Fatal(err)
	}
	return m, buf.String()
}

// enabledBlock reports whether the model turns on the scanner block key under control.
func enabledBlock(m *saga.Model, control, key string) bool {
	blk, ok := m.Config.Controls[control][key].(saga.ControllerSettings)
	return ok && blk["enabled"] == true
}

// A tree holding none of what adds a scanner gets the three controls that are always on, and no
// line claiming a file behind it.
func TestInitOnAnEmptyTreeWritesTheBaseline(t *testing.T) {
	t.Parallel()
	files := map[string]string{"README.md": "shop\n"}
	got, console := runInitIn(t, files, initOptions{})
	for _, absent := range []string{"reachability", "retirejs", "grypeFs", "trivyFs", "gosec", "images", "spec:", "Unread", "Directories", " · "} {
		if strings.Contains(got, absent) {
			t.Errorf("empty tree wrote %q:\n%s", absent, got)
		}
	}
	for _, absent := range []string{"FOUND", "UNREAD"} {
		if strings.Contains(console, absent) {
			t.Errorf("empty tree printed %s:\n%s", absent, console)
		}
	}
	m, _ := initDetects(t, files, initOptions{})
	if got := slices.Sorted(maps.Keys(m.Config.Controls)); !slices.Equal(got, zeroConfigControls()) {
		t.Errorf("an empty tree turns on %v, want %v", got, zeroConfigControls())
	}
	if m.Config.Reachability != nil {
		t.Errorf("an empty tree turns on reachability %+v", m.Config.Reachability)
	}
}

func TestInitPrintsWhatItFoundAndWhatIsUnread(t *testing.T) {
	t.Parallel()
	_, got := runInitIn(t, shop, initOptions{})
	for _, want := range []string{
		"wrote ", "FOUND\n",
		"  go ", "sca · gosec · govulncheck",
		"  copied JavaScript ", "retirejs",
		"  read by Grype only ", "grype-fs",
		"  Terraform ", "  Helm ", "iac · images, commented",
		"  OpenAPI ", "hosts spec, commented",
		"UNREAD  " + initUnreadNote + "\n  web/package.json  no lockfile\n",
		"\n  draugr doctor draugr.saga.yaml   # check the scanners it needs\n",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("console missing %q:\n%s", want, got)
		}
	}
}

// Docs, examples and tests directories get an ignore line each in the descriptor, commented out, and a
// FOUND row in init's console and in a zero-config scan's report, which reads the same text and so
// still scans them, secrets included.
func TestInitProposesIgnoringDocsExamplesAndTests(t *testing.T) {
	t.Parallel()
	files := map[string]string{
		"go.mod":                        "module shop\n\nrequire golang.org/x/text v0.3.0\n",
		"docs/examples/values.yaml":     "a: 1\n",
		"examples/app/main.go":          "package main\n",
		"internal/a/testdata/in.json":   "{}",
		"internal/b/testdata/in.json":   "{}",
		"internal/contest/entry.go":     "package contest\n",
		"vendor/x/y/testdata/z.go":      "package z\n",
		"web/__tests__/app.test.js":     "",
		"web/node_modules/m/test/a.js":  "",
		"spec/fixtures/values.yaml":     "a: 1\n",
		"deploy/fixtures/deploy.yaml":   "a: 1\n",
		"services/api/tests/Dockerfile": "FROM scratch\n",
	}
	got, console := runInitIn(t, files, initOptions{})
	want := "        # ignore:\n" +
		"          # Documentation, examples and tests. Their findings are labeled and listed after\n" +
		"          # the shipped code's. Uncommenting a line stops every control reading it, secrets too.\n" +
		"          # - \"**/testdata\"         # tests · internal/a/testdata · internal/b/testdata\n" +
		"          # - deploy/fixtures/      # tests\n" +
		"          # - docs/                 # documentation\n" +
		"          # - examples/             # examples\n" +
		"          # - services/api/tests/   # tests\n" +
		"          # - spec/                 # tests\n" +
		"          # - web/__tests__/        # tests\n"
	if !strings.Contains(got, want) {
		t.Errorf("descriptor missing\n%s\nin\n%s", want, got)
	}
	for _, absent := range []string{"contest", "vendor/", "node_modules", "spec/fixtures"} {
		if strings.Contains(got, absent) {
			t.Errorf("descriptor proposes %q:\n%s", absent, got)
		}
	}
	if !strings.Contains(console, "  docs, examples, tests  deploy/fixtures · docs · examples · +5  ignore lines, commented\n") {
		t.Errorf("console does not list the directories under FOUND:\n%s", console)
	}

	dir := t.TempDir()
	layout(t, dir, files)
	zc, err := synthesize(dir)
	if err != nil {
		t.Fatal(err)
	}
	if ignore := zc.model.Components[0].Repositories[0].Ignore; len(ignore) != 0 {
		t.Errorf("zero-config ignore = %v, want none: init writes them commented out", ignore)
	}
	found := zc.found(builtins.Registry())
	if last := found[len(found)-1]; last.Kind != "docs, examples, tests" || last.Did != "scanned · listed last" {
		t.Errorf("zero-config FOUND ends %+v, want the directories scanned and listed last", last)
	}
}

// A SARIF file in the tree and one a CI step writes each get a FOUND row naming where init saw them,
// in init's console and in a zero-config scan's report, which reads none of them. Draugr's own
// report is neither.
func TestInitNamesTheSARIFItProposesImporting(t *testing.T) {
	t.Parallel()
	files := map[string]string{
		"go.mod":                    "module shop\n\nrequire golang.org/x/text v0.3.0\n",
		"reports/semgrep.sarif":     `{"runs": [{"tool": {"driver": {"name": "Semgrep OSS"}}}]}`,
		".draugr/out/results.sarif": `{"runs": [{"tool": {"driver": {"name": "Draugr"}}}]}`,
		".github/workflows/scan.yml": "jobs:\n  scan:\n    steps:\n" +
			"      - run: trivy fs --format sarif -o trivy.sarif .\n" +
			"      - uses: github/codeql-action/upload-sarif@v3\n        with:\n          sarif_file: trivy.sarif\n",
		".gitlab-ci.yml": "bandit:\n  script: bandit -r app -f sarif -o bandit.sarif\n",
	}
	got, console := runInitIn(t, files, initOptions{})
	for _, want := range []string{
		"    #   - control: sast   # Semgrep · in the tree\n    #     file: reports/semgrep.sarif\n",
		"    #   - control: sca    # Trivy · .github/workflows/scan.yml\n    #     file: trivy.sarif   # not in the tree",
		"    #   - control: sast   # Bandit · .gitlab-ci.yml\n",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("descriptor missing %q:\n%s", want, got)
		}
	}
	for _, want := range []string{
		"  SARIF          reports/semgrep.sarif                        imports, commented\n",
		"  SARIF from CI  .github/workflows/scan.yml · .gitlab-ci.yml  imports, commented\n",
	} {
		if !strings.Contains(console, want) {
			t.Errorf("console missing %q:\n%s", want, console)
		}
	}
	if strings.Contains(got+console, "results.sarif") {
		t.Errorf("Draugr's own report is proposed:\n%s\n%s", got, console)
	}

	dir := t.TempDir()
	layout(t, dir, files)
	zc, err := synthesize(dir)
	if err != nil {
		t.Fatal(err)
	}
	if imports := zc.model.Components[0].Imports; len(imports) != 0 {
		t.Errorf("zero-config imports = %+v, want none: init writes them commented out", imports)
	}
	var did []string
	for _, f := range zc.found(builtins.Registry()) {
		if strings.HasPrefix(f.Kind, "SARIF") {
			did = append(did, f.Kind+": "+f.Did)
		}
	}
	if want := []string{"SARIF: findings not read", "SARIF from CI: findings not read"}; strings.Join(did, "\n") != strings.Join(want, "\n") {
		t.Errorf("zero-config FOUND says %q, want %q", did, want)
	}
}

// --per-directory on a tree with no parts cannot do what it was asked, and says so rather than
// writing one component in silence.
func TestInitPerDirectoryWithNoPartsSaysSo(t *testing.T) {
	t.Parallel()
	got, console := runInitIn(t, map[string]string{"go.mod": "module shop\n\nrequire golang.org/x/text v0.3.0\n"},
		initOptions{perDirectory: true})
	if strings.Count(got, "\n  - name: ") != 1 {
		t.Errorf("want one component:\n%s", got)
	}
	if !strings.Contains(console, "--per-directory: no directory below the root holds its own dependency file") {
		t.Errorf("console does not say --per-directory had nothing to split:\n%s", console)
	}
}

// Two modules that require nothing still get the Go controls, and the console names both under
// FOUND without crediting sca, which has nothing in either to read.
func TestInitProposesTheGoControlsForModulesThatRequireNothing(t *testing.T) {
	t.Parallel()
	files := map[string]string{
		"go.mod":        "module shop\n\ngo 1.26\n",
		"main.go":       "package main\n",
		"tools/go.mod":  "module tools\n\ngo 1.26\n",
		"tools/main.go": "package main\n",
	}
	m, console := initDetects(t, files, initOptions{})
	if r := m.Config.Reachability; r == nil || !slices.Equal(r.Analyzers, []string{"govulncheck"}) {
		t.Errorf("reachability = %+v, want govulncheck", r)
	}
	if !enabledBlock(m, "sast", "gosec") {
		t.Errorf("sast = %v, want gosec on", m.Config.Controls["sast"])
	}
	if !strings.Contains(console, "  go  go.mod · tools/go.mod  gosec · govulncheck\n") {
		t.Errorf("console does not list the modules under FOUND:\n%s", console)
	}
	if strings.Contains(console, "UNREAD") {
		t.Errorf("a go.mod with nothing to resolve is reported unread:\n%s", console)
	}
}

// Where one module requires something and another does not, the one row names both, and sca
// reads the one with requirements.
func TestInitFoundRowNamesEveryGoModule(t *testing.T) {
	t.Parallel()
	_, console := runInitIn(t, map[string]string{
		"go.mod":       "module shop\n\nrequire golang.org/x/text v0.3.0\n",
		"tools/go.mod": "module tools\n\ngo 1.26\n",
	}, initOptions{})
	if !strings.Contains(console, "  go  go.mod · tools/go.mod  sca · gosec · govulncheck\n") {
		t.Errorf("console does not name both modules in one row:\n%s", console)
	}
}

// A file named as a test whose name carries a version is the project's own code, so it does not
// turn retire.js on; a library named for its release still does, in a test directory too.
func TestInitTurnsOnRetireJSForACopiedLibraryAndNotForATest(t *testing.T) {
	t.Parallel()
	npm := map[string]string{
		"package.json":      `{"name": "shop", "dependencies": {"left-pad": "1.0.0"}}`,
		"package-lock.json": `{"name": "shop", "lockfileVersion": 3, "packages": {"node_modules/left-pad": {"version": "1.0.0"}}}`,
	}
	with := func(extra map[string]string) map[string]string {
		files := maps.Clone(npm)
		maps.Copy(files, extra)
		return files
	}

	m, console := initDetects(t, with(map[string]string{
		"tests/release-2.2-notes.test.js": "test('notes', () => {})\n",
		"src/upgrade-1.4.spec.js":         "it('upgrades', () => {})\n",
	}), initOptions{})
	if _, on := m.Config.Controls["sca"]["retirejs"]; on || strings.Contains(console, "copied JavaScript") {
		t.Errorf("init read a test file as a copied library:\n%v\n%s", m.Config.Controls["sca"], console)
	}

	m, console = initDetects(t, with(map[string]string{
		"tests/release-2.2-notes.test.js": "test('notes', () => {})\n",
		"static/jquery-1.8.3.js":          "",
		"spec/fixtures/jquery-3.0.min.js": "",
	}), initOptions{})
	if !enabledBlock(m, "sca", "retirejs") {
		t.Errorf("init did not turn retire.js on for the libraries:\n%v", m.Config.Controls["sca"])
	}
	if !regexp.MustCompile(`\n  copied JavaScript +spec/fixtures/jquery-3\.0\.min\.js · static/jquery-1\.8\.3\.js +retirejs\n`).MatchString(console) {
		t.Errorf("console does not name the libraries alone under FOUND:\n%s", console)
	}
}

// A requirements file named anything but requirements.txt is one Trivy opens only through a file
// pattern, so init writes the pattern that reaches each way such a file is named, and names the
// files behind it.
func TestInitWritesFilePatternsForRequirementsTrivyDoesNotOpen(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		name  string
		files map[string]string
		want  []any
	}{
		{"named", map[string]string{"requirements-dev.txt": "flask==0.12.2\n", "requirements.txt": "click==8.0.0\n"},
			[]any{`pip:requirements[^/]*\.txt$`}},
		{"in a directory", map[string]string{"requirements/test.txt": "pytest==8.0.0\n"},
			[]any{`pip:(^|/)requirements/[^/]+\.txt$`}},
		{"both", map[string]string{"api/dev-requirements.txt": "black==24.1.0\n", "web/requirements/test.txt": "pytest==8.0.0\n"},
			[]any{`pip:requirements[^/]*\.txt$`, `pip:(^|/)requirements/[^/]+\.txt$`}},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			m, console := initDetects(t, c.files, initOptions{})
			blk, _ := m.Config.Controls["sca"]["trivyFs"].(saga.ControllerSettings)
			if got, _ := blk["filePatterns"].([]any); !slices.Equal(got, c.want) {
				t.Errorf("sca.trivyFs.filePatterns = %v, want %v", blk["filePatterns"], c.want)
			}
			if !strings.Contains(console, "read by a file pattern") {
				t.Errorf("console does not list the files under FOUND:\n%s", console)
			}
		})
	}

	// requirements.txt alone is what Trivy opens anyway, and needs no pattern.
	m, _ := initDetects(t, map[string]string{"requirements.txt": "flask==0.12.2\n"}, initOptions{})
	if _, on := m.Config.Controls["sca"]["trivyFs"]; on {
		t.Errorf("init turned on a pattern for requirements.txt: %v", m.Config.Controls["sca"])
	}
}

func TestInitCommandTakesADirectoryAndTheFlag(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	layout(t, dir, map[string]string{"web/package.json": `{"dependencies": {"left-pad": "1.0.0"}}`})
	out := filepath.Join(dir, "draugr.saga.yaml")
	cmd := newInitCommand()
	var buf bytes.Buffer
	cmd.SetOut(&buf)
	cmd.SetArgs([]string{dir, "--per-directory", "-o", out})
	if err := cmd.Execute(); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(out) // #nosec G304 -- the test's own temp path
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), "paths: [web]") {
		t.Errorf("--per-directory did not reach the scaffold:\n%s", data)
	}
}

// --fragment with no -o writes beside the directory it describes, not into the working directory.
func TestInitCommandWritesAFragmentIntoTheDirectory(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	cmd := newInitCommand()
	cmd.SetOut(&bytes.Buffer{})
	cmd.SetArgs([]string{dir, "--fragment"})
	if err := cmd.Execute(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dir, "draugr.saga-fragment.yaml")); err != nil {
		t.Errorf("fragment not written into %s: %v", dir, err)
	}
}

// On a 120-column terminal, no FOUND row is wider than the terminal: a row with deep paths is cut
// to fewer of them with the rest counted, and the rows beside it are not padded out to its width.
// Off a terminal, the list is whole.
func TestInitFoundFitsTheTerminal(t *testing.T) {
	deep := ".config/mise/locks/mise.dev/pypi-docker-hosts/0.2.1/"
	tree := map[string]string{
		deep + "pyproject.toml": "[project]\nname = \"hosts\"\nversion = \"0.2.1\"\ndependencies = [\"requests==2.19.1\"]\n",
		deep + "uv.lock":        "version = 1\n",
		"infra/azure/main.tf":   "resource \"azurerm_resource_group\" \"rg\" {\n  name     = \"rg\"\n  location = \"westeurope\"\n}\n",
	}
	t.Setenv("COLUMNS", "120")
	_, console := runInitIn(t, tree, initOptions{})
	_, block, ok := strings.Cut(console, "FOUND\n")
	if !ok {
		t.Fatalf("no FOUND block:\n%s", console)
	}
	block, _, _ = strings.Cut(block, "\n\n")
	for _, l := range strings.Split(block, "\n") {
		if n := len([]rune(l)); n > 120 {
			t.Errorf("a %d-cell FOUND row on a 120-column terminal: %q", n, l)
		}
	}
	if !strings.Contains(block, "infra/azure  ") {
		t.Errorf("FOUND should name infra/azure:\n%s", block)
	}

	t.Setenv("COLUMNS", "0")
	_, whole := runInitIn(t, tree, initOptions{})
	if !strings.Contains(whole, deep+"pyproject.toml · "+deep+"uv.lock") {
		t.Errorf("off a terminal the list should be whole:\n%s", whole)
	}
}

// init's FOUND row for Rust names OSV-Scanner beside sca where the tree holds a Cargo.lock.
func TestInitSaysOSVScannerReadsACargoLock(t *testing.T) {
	t.Parallel()
	_, console := runInitIn(t, map[string]string{
		"Cargo.toml": "[package]\nname = \"shop\"\nversion = \"0.1.0\"\n\n[dependencies]\nzip = \"0.5\"\n",
		"Cargo.lock": "version = 3\n\n[[package]]\nname = \"zip\"\nversion = \"0.5.6\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\n",
	}, initOptions{})
	if !regexp.MustCompile(`\n  rust +Cargo\.(lock · Cargo\.toml|toml · Cargo\.lock) +sca · osv-scanner\n`).MatchString(console) {
		t.Errorf("FOUND has no rust row naming osv-scanner:\n%s", console)
	}
}
