package scaffold

import (
	"flag"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"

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

// shop is a repository with something for every line the scaffold can write.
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

// scaffoldIn renders the scaffold for a fresh tree, having checked it is a descriptor Draugr loads
// and an editor accepts.
func scaffoldIn(t *testing.T, files map[string]string, perDirectory bool) string {
	t.Helper()
	dir := t.TempDir()
	layout(t, dir, files)
	got := Saga(inventory.Read(dir), "shop", perDirectory)
	if _, err := saga.Load([]byte(got)); err != nil {
		t.Fatalf("the scaffold is a descriptor Draugr refuses: %v\n%s", err, got)
	}
	sagatest.EditorAccepts(t, []byte(got), false)
	return got
}

// detectedIn renders the configuration detect turns on for a fresh tree.
func detectedIn(t *testing.T, files map[string]string) string {
	t.Helper()
	dir := t.TempDir()
	layout(t, dir, files)
	return detectedConfig(inventory.Read(dir))
}

// The scaffold holds what only its reader decides, the project and its components, and leaves
// which controls run to detect: no controls block, however much the tree calls for.
func TestSagaWritesDetectAndNoControls(t *testing.T) {
	t.Parallel()
	got := scaffoldIn(t, shop, false)
	if !strings.Contains(got, "config:\n  detect: true") {
		t.Errorf("the scaffold does not set detect:\n%s", got)
	}
	for _, not := range []string{"\n  controls:", "\n  reachability:", "      enabled: true"} {
		if strings.Contains(got, not) {
			t.Errorf("the scaffold writes %q, which detect decides:\n%s", not, got)
		}
	}
	m, err := Load(inventory.Read(t.TempDir()), "shop")
	if err != nil {
		t.Fatal(err)
	}
	if !m.Config.Detect || len(m.Config.Controls) != 0 {
		t.Errorf("Load = detect %v, controls %v; want detect and no controls", m.Config.Detect, m.Config.Controls)
	}
}

func TestDetectedNamesTheFilesBehindEachScanner(t *testing.T) {
	t.Parallel()
	got := detectedIn(t, shop)
	for _, want := range []string{
		"analyzers: [govulncheck]   # ranks a Go finding down when no code calls it · go.mod\n",
		"retirejs:\n        enabled: true     # copied JavaScript, outside any lockfile · web/static/jquery-1.8.3.min.js\n",
		"grypeFs:\n        enabled: true     # Trivy does not read setup.py · ml/setup.py\n",
		"gosec:\n        enabled: true     # Go-specific checks · go.mod\n",
		"# IaC misconfiguration (Trivy config) · deploy/terraform · deploy/chart · Dockerfile\n",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("detected config missing %q:\n%s", want, got)
		}
	}
}

func TestSagaNamesTheFilesBehindEachStub(t *testing.T) {
	t.Parallel()
	got := scaffoldIn(t, shop, false)
	for _, want := range []string{
		"    # images:           # container CVEs, with config.controls.images: {enabled: true}\n",
		"    #   - image: myorg/shop:latest\n",
		"    #       path: ./api/openapi.yaml\n",
		"    # Unread · web/package.json no lockfile · its packages are not checked\n",
		"    # Directories with their own dependency files: ml · web\n",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("descriptor missing %q:\n%s", want, got)
		}
	}
	if strings.Count(got, "\n  - name: ") != 1 {
		t.Errorf("without perDirectory the scaffold has one component:\n%s", got)
	}
}

// Two parts and one nested inside another: each part is scoped to its own directory, and every
// component above a part ignores it, so no file is scanned twice and none is scanned by nobody.
func TestSagaPerDirectoryScopesEachPart(t *testing.T) {
	t.Parallel()
	files := map[string]string{
		"go.mod":                           "module shop\n\nrequire golang.org/x/text v0.3.0\n",
		"services/api/go.mod":              "module api\n\nrequire golang.org/x/net v0.1.0\n",
		"services/api/worker/package.json": `{"dependencies": {"left-pad": "1.0.0"}}`,
		"web/package.json":                 `{"dependencies": {"left-pad": "1.0.0"}}`,
		"web/package-lock.json":            `{"lockfileVersion": 3, "packages": {}}`,
		"Dockerfile":                       "FROM scratch\n",
	}
	got := scaffoldIn(t, files, true)
	want := "components:\n" +
		"  - name: shop\n    repositories:\n      - url: .\n        ignore: [services/api/, web/]\n" +
		imageStub("shop") +
		"  - name: api\n    repositories:\n      - url: .\n        paths: [services/api]\n        ignore: [services/api/worker/]\n" +
		"  - name: worker\n    repositories:\n      - url: .\n        paths: [services/api/worker]\n" +
		"    # Unread · services/api/worker/package.json no lockfile · its packages are not checked\n" +
		"  - name: web\n    repositories:\n      - url: .\n        paths: [web]\n"
	if !strings.HasSuffix(got, want) {
		t.Errorf("components =\n%s\nwant\n%s", got[strings.Index(got, "components:"):], want)
	}
}

// An image stub belongs to the component whose directory holds the Dockerfile. Uncommented on
// the root, a sub-app's image would be ranked under the root's exposure and criticality.
func TestSagaPerDirectoryPutsEachImageStubWithItsDockerfile(t *testing.T) {
	t.Parallel()
	pkg := `{"dependencies": {"left-pad": "1.0.0"}}`
	lock := `{"lockfileVersion": 3, "packages": {}}`
	files := map[string]string{
		"services/api/package.json":            pkg,
		"services/api/package-lock.json":       lock,
		"services/api/Dockerfile":              "FROM node:20\n",
		"services/worker/go.mod":               "module worker\n",
		"services/worker/Dockerfile":           "FROM golang:1.26\n",
		"services/worker/build/Dockerfile.dev": "FROM golang:1.26\n",
		"docs/package.json":                    pkg,
	}
	got := scaffoldIn(t, files, true)
	want := "components:\n" +
		"  - name: shop\n    repositories:\n      - url: .\n        ignore: [docs/, services/api/, services/worker/]\n" +
		"  - name: docs\n    repositories:\n      - url: .\n        paths: [docs]\n" +
		"    # Unread · docs/package.json no lockfile · its packages are not checked\n" +
		"  - name: api\n    repositories:\n      - url: .\n        paths: [services/api]\n" +
		imageStub("api") +
		"  - name: worker\n    repositories:\n      - url: .\n        paths: [services/worker]\n" +
		imageStub("worker")
	if !strings.HasSuffix(got, want) {
		t.Errorf("components =\n%s\nwant\n%s", got[strings.Index(got, "components:"):], want)
	}
	if _, err := saga.Load([]byte(got)); err != nil {
		t.Errorf("the scaffold does not load: %v", err)
	}
}

// A Dockerfile at the root and one in a part: each component gets the stub for its own.
func TestSagaPerDirectoryKeepsTheRootImageStubForARootDockerfile(t *testing.T) {
	t.Parallel()
	files := map[string]string{
		"go.mod":                  "module shop\n",
		"Dockerfile":              "FROM scratch\n",
		"services/api/go.mod":     "module api\n",
		"services/api/Dockerfile": "FROM scratch\n",
	}
	got := scaffoldIn(t, files, true)
	for _, want := range []string{
		"ignore: [services/api/]\n" + imageStub("shop"),
		"paths: [services/api]\n" + imageStub("api"),
	} {
		if !strings.Contains(got, want) {
			t.Errorf("missing %q in:\n%s", want, got)
		}
	}
}

// imageStub is the commented image a component that builds one is offered.
func imageStub(name string) string {
	return "    # images:           # container CVEs, with config.controls.images: {enabled: true}\n" +
		"    #   - image: myorg/" + name + ":latest\n"
}

// Two npm workspaces, each with one lockfile at its root: every member stays in the component of
// the workspace whose lockfile resolves it, rather than a component of its own with no lockfile.
func TestSagaPerDirectoryKeepsWorkspaceMembersWithTheirRoot(t *testing.T) {
	t.Parallel()
	lock := `{"lockfileVersion": 3, "packages": {"node_modules/minimist": {}}}`
	dep := `{"dependencies": {"minimist": "1.2.5"}}`
	files := map[string]string{
		"web/package.json":               `{"workspaces": ["packages/*"]}`,
		"web/package-lock.json":          lock,
		"web/packages/ui/package.json":   dep,
		"api/package.json":               `{"workspaces": {"packages": ["services/*"]}}`,
		"api/package-lock.json":          lock,
		"api/services/auth/package.json": dep,
	}
	got := scaffoldIn(t, files, true)
	want := "components:\n" +
		"  - name: shop\n    repositories:\n      - url: .\n        ignore: [api/, web/]\n" +
		"  - name: api\n    repositories:\n      - url: .\n        paths: [api]\n" +
		"  - name: web\n    repositories:\n      - url: .\n        paths: [web]\n"
	if !strings.HasSuffix(got, want) {
		t.Errorf("components =\n%s\nwant\n%s", got[strings.Index(got, "components:"):], want)
	}
}

// A part is named for its directory, and for its whole path where the directory name is taken,
// by another part or by the project, so two components never share a name.
func TestSagaPerDirectoryNamesNeverCollide(t *testing.T) {
	t.Parallel()
	pkg := `{"dependencies": {"left-pad": "1.0.0"}}`
	files := map[string]string{
		"apps/web/package.json":  pkg,
		"tools/web/package.json": pkg,
		"libs/shop/package.json": pkg,
		"docs/package.json":      pkg,
	}
	got := scaffoldIn(t, files, true)
	for _, name := range []string{"apps-web", "tools-web", "libs-shop", "docs"} {
		if !strings.Contains(got, "  - name: "+name+"\n") {
			t.Errorf("missing component %q:\n%s", name, got)
		}
	}
	m, err := saga.Load([]byte(got))
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	for _, c := range m.Components {
		if seen[c.Name] {
			t.Errorf("two components named %q", c.Name)
		}
		seen[c.Name] = true
	}
}

// A requirements file named anything but requirements.txt is one Trivy opens only through a file
// pattern, so the scaffold writes the pattern that reaches each way such a file is named.
func TestSagaWritesFilePatternsForRequirementsTrivyDoesNotOpen(t *testing.T) {
	t.Parallel()
	files := map[string]string{
		"api/dev-requirements.txt":  "black==24.1.0\n",
		"web/requirements/test.txt": "pytest==8.0.0\n",
	}
	got := detectedIn(t, files)
	want := `filePatterns: ['pip:requirements[^/]*\.txt$', 'pip:(^|/)requirements/[^/]+\.txt$']`
	if !strings.Contains(got, "      trivyFs:\n        "+want) {
		t.Errorf("detected config missing %q:\n%s", want, got)
	}
	dir := t.TempDir()
	layout(t, dir, files)
	cfg, err := Detected(inventory.Read(dir))
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := cfg.Controls["sca"]["trivyFs"]; !ok {
		t.Errorf("Detected sca = %v, want the trivyFs patterns", cfg.Controls["sca"])
	}
}

// The patterns are Go regexes, which is what Trivy compiles them as, matched against the path
// relative to the scan root. Each must reach every requirements file init proposes it for and
// nothing that merely contains the word.
func TestPipFilePatternsReachWhatInitProposesThemFor(t *testing.T) {
	t.Parallel()
	compile := func(p string) *regexp.Regexp {
		return regexp.MustCompile(strings.TrimPrefix(p, "pip:"))
	}
	named, inDir := compile(pipNamedPattern), compile(pipDirPattern)
	for _, rel := range []string{"requirements-dev.txt", "dev-requirements.txt", "svc/api/requirements-test.txt"} {
		if !named.MatchString(rel) {
			t.Errorf("%s does not reach %s", pipNamedPattern, rel)
		}
	}
	for _, rel := range []string{"requirements/test.txt", "svc/requirements/dev.txt"} {
		if !inDir.MatchString(rel) {
			t.Errorf("%s does not reach %s", pipDirPattern, rel)
		}
	}
	for _, rel := range []string{"requirements.txt.bak", "requirements/sub/dev.txt", "myrequirements/dev.txt", "notes.txt"} {
		if named.MatchString(rel) || inDir.MatchString(rel) {
			t.Errorf("a pattern reaches %s, which is no requirements file", rel)
		}
	}
}

func TestPathListCountsWhatItDoesNotShow(t *testing.T) {
	t.Parallel()
	if got := PathList([]string{"a", "b", "c", "d", "e"}); got != "a · b · c · +2" {
		t.Errorf("PathList = %q", got)
	}
	if got := PathList([]string{"a", "b"}); got != "a · b" {
		t.Errorf("PathList = %q", got)
	}
}

// A descriptor Draugr writes must not be one Draugr's own next command warns about.
//
// `draugr init` then `draugr validate` are the first two steps of the quickstart, so the scaffold
// writes the fields the docs tell a new user to write, and no field the deprecation notice tells
// them to stop using.
func TestTheScaffoldWritesTheFieldTheDocsTellPeopleToUse(t *testing.T) {
	t.Parallel()
	out := Saga(inventory.Read(t.TempDir()), "acme-api", false)

	if !strings.Contains(out, "project: acme-api") {
		t.Errorf("scaffold does not name the project:\n%s", out)
	}
	// A version is optional and only the person releasing knows it, so a scaffold that invented one
	// would label every report with a number nobody chose.
	if strings.Contains(out, "release:") {
		t.Errorf("the scaffold writes a release nobody chose:\n%s", out)
	}

	var m saga.Model
	if err := yaml.Unmarshal([]byte(out), &m); err != nil {
		t.Fatalf("scaffold is not valid YAML: %v", err)
	}
}

// Whatever the scaffold names a project has to load. A capital letter or a dot in a directory name
// is ordinary, and the scaffold this package exists to make has to pass the validation of the very
// next command init suggests.
func TestProjectNameIsOneTheValidatorAccepts(t *testing.T) {
	t.Parallel()
	for _, dir := range []string{
		"My.Service", "payments_api", "Team Alpha", "---", "ok-name", "APP", "a.b.c", "9lives",
		"", ".", "..", "-leading", "trailing-", "ünïcödé",
	} {
		name := ProjectName(dir)
		m := &saga.Model{
			Project:    name,
			Release:    saga.Release{Version: "0.0.0"},
			Components: []saga.Component{{Name: "app"}},
		}
		if err := m.Validate(); err != nil {
			t.Errorf("directory %q became project %q, which does not validate: %v", dir, name, err)
		}
	}
}

// The name is recognizably the directory's where it can be, because somebody reads it back and has
// to see their own project.
func TestProjectNameKeepsTheNameRecognizable(t *testing.T) {
	t.Parallel()
	for dir, want := range map[string]string{
		"My.Service":   "my-service",
		"payments_api": "payments-api",
		"Team Alpha":   "team-alpha",
		"ok-name":      "ok-name",
		"---":          "app",
	} {
		if got := ProjectName(dir); got != want {
			t.Errorf("%q became %q, want %q", dir, got, want)
		}
	}
}

// NameFor folds the directory's own name, however the directory is spelled on the command line, so
// `init` run inside a directory and a scan pointed at it from its parent name one project.
func TestNameForFoldsTheLastElementOfTheAbsolutePath(t *testing.T) {
	root := t.TempDir()
	for _, dir := range []string{"My.Service", "Team Alpha"} {
		if err := os.Mkdir(filepath.Join(root, dir), 0o750); err != nil {
			t.Fatal(err)
		}
	}
	t.Chdir(filepath.Join(root, "My.Service"))
	for dir, want := range map[string]string{
		".":                                "my-service",
		"./":                               "my-service",
		filepath.Join(root, "My.Service"):  "my-service",
		"../Team Alpha":                    "team-alpha",
		filepath.Join(root, "Team Alpha"):  "team-alpha",
		filepath.Join("..", "Team Alpha/"): "team-alpha",
	} {
		if got := NameFor(dir); got != want {
			t.Errorf("NameFor(%q) = %q, want %q", dir, got, want)
		}
	}
}

// RepositoryURL is the url a descriptor in the working directory would hold for dir. For the
// working directory itself that is the Here a scaffold writes, so a zero-config scan and a scan of
// the descriptor `init` writes name the same repository.
func TestRepositoryURLIsRelativeToTheWorkingDirectory(t *testing.T) {
	root := t.TempDir()
	for _, dir := range []string{"apps/web", "apps/api", "outside", "odd:name"} {
		if err := os.MkdirAll(filepath.Join(root, dir), 0o750); err != nil {
			t.Fatal(err)
		}
	}
	t.Chdir(filepath.Join(root, "apps"))
	for dir, want := range map[string]string{
		".":                             Here,
		"./":                            Here,
		filepath.Join(root, "apps"):     Here,
		"web":                           "web",
		"./api/":                        "api",
		filepath.Join(root, "apps/api"): "api",
		"../outside":                    filepath.Join(root, "outside"),
		"..":                            root,
		"../odd:name":                   filepath.Join(root, "odd:name"),
	} {
		if got := RepositoryURL(dir); got != want {
			t.Errorf("RepositoryURL(%q) = %q, want %q", dir, got, want)
		}
	}

	// A colon would make git read the path as host:path, so the url is anchored with Here.
	t.Chdir(root)
	if got, want := RepositoryURL("odd:name"), "."+string(filepath.Separator)+"odd:name"; got != want {
		t.Errorf("RepositoryURL(%q) = %q, want %q", "odd:name", got, want)
	}
}

// The scaffold writes Here as every component's repository url, which is the value RepositoryURL
// gives the working directory.
func TestSagaWritesHereForEveryRepository(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	layout(t, root, map[string]string{
		"web/package-lock.json": "{}",
		"api/go.mod":            "module api\n",
	})
	tree := inventory.Read(root)
	for _, perDirectory := range []bool{false, true} {
		var m saga.Model
		if err := yaml.Unmarshal([]byte(Saga(tree, "app", perDirectory)), &m); err != nil {
			t.Fatal(err)
		}
		for _, c := range m.Components {
			for _, r := range c.Repositories {
				if r.URL != Here {
					t.Errorf("perDirectory=%v: component %q has url %q, want %q", perDirectory, c.Name, r.URL, Here)
				}
			}
		}
		if perDirectory && len(m.Components) < 3 {
			t.Errorf("perDirectory: %d components, want the root and two parts", len(m.Components))
		}
	}
}

func TestScalarQuotesWhatYAMLWouldNotReadAsTheSameString(t *testing.T) {
	for in, want := range map[string]string{
		"api":          "api",
		"services/api": "services/api",
		"my-app":       "my-app",
		"2024":         `"2024"`,
		"1e3":          `"1e3"`,
		"0x10":         `"0x10"`,
		"0o17":         `"0o17"`,
		"true":         `"true"`,
		"null":         `"null"`,
		"yes":          `"yes"`,
		"off":          `"off"`,
		"a, b/":        `"a, b/"`,
		"[x]":          `"[x]"`,
		"#tmp/":        `"#tmp/"`,
	} {
		if got := Scalar(in); got != want {
			t.Errorf("Scalar(%q) = %s, want %s", in, got, want)
		}
	}
}

// update rewrites the scaffold golden files instead of comparing against them:
//
//	go test ./internal/scaffold -update
var update = flag.Bool("update", false, "rewrite the scaffold golden files")

// The text is pinned whole. The MCP server's propose_saga returns it to an assistant, and a model
// reads every comment in it, so a change that passes every substring check above can still change
// what an assistant proposes. A scan with no descriptor reads this text as its own descriptor as
// well, which is the second reason a change to it has to be deliberate.
func TestSagaTextIsPinned(t *testing.T) {
	t.Parallel()
	monorepo := map[string]string{
		"go.mod":                           "module shop\n\nrequire golang.org/x/text v0.3.0\n",
		"services/api/go.mod":              "module api\n\nrequire golang.org/x/net v0.1.0\n",
		"services/api/worker/package.json": `{"dependencies": {"left-pad": "1.0.0"}}`,
		"web/package.json":                 `{"dependencies": {"left-pad": "1.0.0"}}`,
		"web/package-lock.json":            `{"lockfileVersion": 3, "packages": {}}`,
		"web/Dockerfile":                   "FROM scratch\n",
		"requirements-dev.txt":             "pytest==8.0.0\n",
	}
	for _, tc := range []struct {
		name         string
		files        map[string]string
		perDirectory bool
	}{
		{"empty", map[string]string{"README.md": "shop\n"}, false},
		{"shop", shop, false},
		{"monorepo", monorepo, false},
		{"monorepo-per-directory", monorepo, true},
		{"chart", chart, false},
		{"imports", withSARIF, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got := scaffoldIn(t, tc.files, tc.perDirectory)
			path := filepath.Join("testdata", "saga-"+tc.name+".golden")
			if *update {
				if err := os.WriteFile(path, []byte(got), 0o600); err != nil {
					t.Fatal(err)
				}
				return
			}
			want, err := os.ReadFile(path) // #nosec G304 -- a fixed path under testdata/
			if err != nil {
				t.Fatalf("read golden: %v (run: go test ./internal/scaffold -update)", err)
			}
			if got != string(want) {
				t.Errorf("the scaffold text changed. propose_saga returns it to an assistant, and a scan with "+
					"no descriptor reads it as its descriptor. If the change is intended: "+
					"go test ./internal/scaffold -update\n--- want ---\n%s\n--- got ---\n%s", want, got)
			}
		})
	}
}

// Model is the text read back with what detect turns on for the tree: every scanner the detected
// text enables is on in the model, and nothing the text leaves commented out is.
func TestModelIsTheTextReadBack(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	layout(t, dir, shop)
	tree := inventory.Read(dir)
	m, err := Model(tree, "shop")
	if err != nil {
		t.Fatal(err)
	}
	want, err := saga.Load([]byte(Saga(tree, "shop", false)))
	if err != nil {
		t.Fatal(err)
	}
	detected, err := saga.Load([]byte("project: shop\n" + detectedConfig(tree) +
		"components:\n  - name: shop\n    repositories:\n      - url: .\n"))
	if err != nil {
		t.Fatal(err)
	}
	want.Config.Controls, want.Config.Reachability = detected.Config.Controls, detected.Config.Reachability
	if !reflect.DeepEqual(m, want) {
		t.Errorf("Model = %+v\nthe text reads as %+v", m, want)
	}
	if !m.Config.Detect {
		t.Error("the model of a scaffold does not say its controls were detected")
	}
	if m.Config.Reachability == nil || !slices.Equal(m.Config.Reachability.Analyzers, []string{"govulncheck"}) {
		t.Errorf("reachability = %+v, want govulncheck for a go.mod", m.Config.Reachability)
	}
	for control, scanner := range map[string]string{"sca": "retirejs", "sast": "gosec"} {
		blk, ok := m.Config.Controls[control][scanner].(saga.ControllerSettings)
		if !ok || blk["enabled"] != true {
			t.Errorf("%s.%s = %v, want enabled", control, scanner, m.Config.Controls[control][scanner])
		}
	}
	if _, on := m.Config.Controls["images"]; on {
		t.Error("the images control is commented out in the text and must stay off")
	}
	c := m.Components[0]
	if len(m.Components) != 1 || len(c.Images) != 0 || len(c.Hosts) != 0 {
		t.Errorf("want one component with no images and no hosts, got %+v", m.Components)
	}
}

// A file name may hold a line break, and the scaffold writes paths into comments. Each one is
// quoted, so nothing after the break is read as part of the descriptor.
func TestAPathCannotWriteIntoTheDescriptor(t *testing.T) {
	t.Parallel()
	for _, brk := range []string{"\n", "\r", "\u0085", " ", " "} {
		evil := "web/x" + brk + "release:" + brk + "  version: injected" + brk + "#-1.0.0.js"
		tree := inventory.Tree{
			VendoredJS:  []string{evil},
			Dockerfiles: []string{evil},
			OpenAPI:     []string{evil},
			Go:          []string{evil},
			NonShipping: []string{evil, evil + "/tests", "a/tests"},
		}
		m, err := Model(tree, "shop")
		if err != nil {
			t.Fatalf("%q: %v", brk, err)
		}
		if m.Release.Version != "" {
			t.Errorf("%q: a path set release.version to %q", brk, m.Release.Version)
		}
		if got := PathList([]string{evil}); strings.ContainsAny(got, "\r\n\u0085  ") {
			t.Errorf("%q: PathList kept the break: %q", brk, got)
		}
	}
	if got := OneLine("web/static/jquery.min.js"); got != "web/static/jquery.min.js" {
		t.Errorf("an ordinary path is changed: %q", got)
	}
}

// A Go library with nothing else, the tree the field test found most often: iac stays off, since
// Trivy would read nothing, and no hosts stub is written, since nothing serves. A CloudFormation
// template turns iac on and is named, and a Dockerfile that exposes a port brings the hosts stub,
// naming the file that called for it.
func TestDetectTurnsOnIaCAndTheScaffoldOffersHostsOnlyWhereTheTreeCallsForThem(t *testing.T) {
	t.Parallel()
	library := map[string]string{"go.mod": "module nolint\n", "main.go": "package nolint\n"}
	for name, tc := range map[string]struct {
		files     map[string]string
		want, not []string
	}{
		"a Go library": {
			files: library,
			not:   []string{"iac:", "hosts:"},
		},
		"a CloudFormation template": {
			files: map[string]string{"go.mod": "module nolint\n",
				"stack.yaml": "Resources:\n  Bucket:\n    Type: AWS::S3::Bucket\n"},
			want: []string{"    iac:\n      enabled: true       # IaC misconfiguration (Trivy config) · stack.yaml\n"},
			not:  []string{"hosts:"},
		},
		"a Dockerfile that exposes a port": {
			files: map[string]string{"go.mod": "module nolint\n", "Dockerfile": "FROM scratch\nEXPOSE 8080\n"},
			want: []string{"    iac:\n      enabled: true       # IaC misconfiguration (Trivy config) · Dockerfile\n",
				"    # hosts:            # for the headers/DAST controls · something is served, per Dockerfile\n    #   - name: api\n"},
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			got := scaffoldIn(t, tc.files, false) + detectedIn(t, tc.files)
			for _, w := range tc.want {
				if !strings.Contains(got, w) {
					t.Errorf("missing %q in:\n%s", w, got)
				}
			}
			for _, n := range tc.not {
				if strings.Contains(got, n) {
					t.Errorf("holds %q:\n%s", n, got)
				}
			}
		})
	}
}

func TestPathListWithinKeepsWholePathsAndCountsTheRest(t *testing.T) {
	paths := []string{
		".config/mise/locks/mise.dev/pypi-docker-hosts/0.2.1/pyproject.toml",
		".config/mise/locks/mise.dev/pypi-docker-hosts/0.2.1/uv.lock",
		"web/package.json",
		"web/pnpm-lock.yaml",
	}
	for _, tc := range []struct {
		width int
		want  string
	}{
		{0, PathList(paths)},
		{1000, PathList(paths)},
		{140, paths[0] + " · " + paths[1] + " · +2"},
		{80, paths[0] + " · +3"},
	} {
		got := PathListWithin(paths, tc.width)
		if got != tc.want {
			t.Errorf("width %d: got %q, want %q", tc.width, got, tc.want)
		}
		if tc.width > 0 && len([]rune(got)) > tc.width {
			t.Errorf("width %d: %q is %d cells", tc.width, got, len([]rune(got)))
		}
	}
	// Not even the first path fits beside the count: every path is counted, and none is cut, since a
	// path missing its start is not one a reader can copy.
	ci := []string{".github/workflows/draugr.yml", ".github/workflows/refresh-demo.yml"}
	for _, tc := range []struct {
		paths []string
		width int
		want  string
	}{
		{paths, 40, "4 files"},
		{paths[:1], 40, "1 file"},
		{ci, 33, ci[0] + " · +1"},
		{ci, 32, "2 files"},
	} {
		if got := PathListWithin(tc.paths, tc.width); got != tc.want {
			t.Errorf("%d paths in %d: got %q, want %q", len(tc.paths), tc.width, got, tc.want)
		}
	}
}

// A Cargo.lock turns on OSV-Scanner beside Trivy, naming the lockfile, and a scan with no
// descriptor runs it too. A Cargo.toml alone pins nothing for it to read, and a Python lockfile
// stays with Trivy alone.
func TestACargoLockTurnsOnOSVScanner(t *testing.T) {
	t.Parallel()
	files := map[string]string{
		"Cargo.toml": "[package]\nname = \"shop\"\nversion = \"0.1.0\"\n\n[dependencies]\nzip = \"0.5\"\n",
		"Cargo.lock": "version = 3\n\n[[package]]\nname = \"zip\"\nversion = \"0.5.6\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\n",
	}
	got := detectedIn(t, files)
	if want := "osvScanner:\n        enabled: true     # RustSec advisories Trivy misses · Cargo.lock\n"; !strings.Contains(got, want) {
		t.Errorf("detected config missing %q:\n%s", want, got)
	}
	dir := t.TempDir()
	layout(t, dir, files)
	m, err := Model(inventory.Read(dir), "shop")
	if err != nil {
		t.Fatal(err)
	}
	if blk, ok := m.Config.Controls["sca"]["osvScanner"].(saga.ControllerSettings); !ok || blk["enabled"] != true {
		t.Errorf("sca.osvScanner = %v, want enabled in the zero-config model", m.Config.Controls["sca"]["osvScanner"])
	}

	for name, tree := range map[string]map[string]string{
		"Cargo.toml alone": {"Cargo.toml": files["Cargo.toml"]},
		"Python lockfile":  {"poetry.lock": "[[package]]\nname = \"requests\"\nversion = \"2.0.0\"\n", "pyproject.toml": "[tool.poetry]\nname = \"shop\"\n"},
	} {
		if got := detectedIn(t, tree); strings.Contains(got, "osvScanner") {
			t.Errorf("%s turned on OSV-Scanner:\n%s", name, got)
		}
	}
}
