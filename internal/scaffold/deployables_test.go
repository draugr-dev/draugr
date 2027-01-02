package scaffold

import (
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/draugr-dev/draugr/internal/inventory"
	"github.com/draugr-dev/draugr/internal/sagatest"
	"github.com/draugr-dev/draugr/pkg/saga"
)

// deployableTree is one Go module behind two Dockerfiles, a Compose service that builds one of
// them, and a Kubernetes Deployment running the image the other builds.
var deployableTree = map[string]string{
	"go.mod":                  "module example.com/shop\n\nrequire golang.org/x/text v0.3.0\n",
	"cmd/web/main.go":         "package main\n",
	"cmd/web/Dockerfile":      "FROM scratch\n",
	"cmd/job/main.go":         "package main\n",
	"cmd/job/Dockerfile":      "FROM scratch\n",
	"internal/store/a.go":     "package store\n",
	"compose.yaml":            "services:\n  job:\n    build:\n      context: cmd/job\n    image: example/job:2.0\n  db:\n    image: postgres:16\n",
	"deploy/web.yaml":         deployment("Deployment", "web", "example/web:1.2"),
	"docs/getting-started.md": "# Shop\n",
}

// deployment is a Kubernetes workload of kind running one container of image.
func deployment(kind, name, image string) string {
	return "apiVersion: apps/v1\nkind: " + kind + "\nmetadata:\n  name: " + name + "\n" +
		"spec:\n  template:\n    spec:\n      containers:\n        - name: main\n          image: " + image + "\n"
}

// deployablesIn renders the per-deployable scaffold for a fresh tree, having checked it is a
// descriptor Draugr loads and an editor accepts, and returns it with the notes on what was left out.
func deployablesIn(t *testing.T, files map[string]string) (string, []string) {
	t.Helper()
	dir := t.TempDir()
	layout(t, dir, files)
	tree := inventory.Read(dir)
	found, notes := ReadDeployables(dir, tree)
	got := SagaDeployables(dir, tree, found, "shop", Here)
	if _, err := saga.Load([]byte(got)); err != nil {
		t.Fatalf("the scaffold is a descriptor Draugr refuses: %v\n%s", err, got)
	}
	sagatest.EditorAccepts(t, []byte(got), false)
	return got, notes
}

// components is the descriptor from its components: key on.
func components(got string) string {
	return got[strings.Index(got, "components:"):]
}

// One component per deployable. The Dockerfile the Compose service builds is that service's, the
// Deployment's image names the image the other Dockerfile builds, and the go.mod both build from is
// on both, so each ranks the module's dependency findings by its own answers. So is the module's
// code outside both contexts, internal/, so each ranks a finding in it by its own answers too. The
// root component names only what neither builds from.
func TestSagaDeployablesWritesAComponentPerDeployable(t *testing.T) {
	t.Parallel()
	got, notes := deployablesIn(t, deployableTree)
	want := "components:\n" +
		"  - name: shop   # not deployed on its own · the source no Dockerfile, Compose service or workload builds from\n" +
		"    repositories:\n      - url: .\n        paths: [compose.yaml, deploy, docs]\n" +
		"        # ignore:\n" +
		"          # Documentation, examples and tests. Their findings are labeled and listed after\n" +
		"          # the shipped code's. Uncommenting a line stops every control reading it, secrets too.\n" +
		"          # - docs/   # documentation\n" +
		"  - name: web   # deployed by Dockerfile cmd/web/Dockerfile · Kubernetes Deployment web\n" +
		"    repositories:\n      - url: .\n        paths: [cmd/web, go.mod, internal]\n" +
		"    images:             # container CVEs, with config.controls.images: {enabled: true}\n" +
		"      - image: example/web:1.2\n" +
		"  - name: job   # deployed by Compose service job\n" +
		"    repositories:\n      - url: .\n        paths: [cmd/job, go.mod, internal]\n" +
		"    images:             # container CVEs, with config.controls.images: {enabled: true}\n" +
		"      - image: example/job:2.0\n"
	if c := components(got); c != want {
		t.Errorf("components =\n%s\nwant\n%s", c, want)
	}
	if len(notes) != 0 {
		t.Errorf("notes = %q, want none", notes)
	}
}

// Where every file is one a deployable builds from, nothing is left for a root component, and none
// is written. The scanners' configuration at the root is kept by every checkout, and a descriptor a
// run of init wrote before and Draugr's own output describe the tree, so they leave nothing either.
func TestSagaDeployablesWithNothingLeftWritesNoRootComponent(t *testing.T) {
	t.Parallel()
	got, _ := deployablesIn(t, map[string]string{
		"go.mod":                  "module example.com/shop\n",
		"go.sum":                  "",
		".gitleaks.toml":          "",
		"draugr.saga.yaml":        "project: shop\n",
		".draugr/out/report.json": "{}\n",
		"main.go":                 "package main\n",
		"cmd/web/main.go":         "package main\n",
		"cmd/web/Dockerfile":      "FROM scratch\n",
		"cmd/job/main.go":         "package main\n",
		"cmd/job/Dockerfile":      "FROM scratch\n",
		"internal/store/a.go":     "package store\n",
	})
	want := "components:\n" +
		"  - name: job   # deployed by Dockerfile cmd/job/Dockerfile\n" +
		"    repositories:\n      - url: .\n        paths: [cmd/job, go.mod, go.sum, internal, main.go]\n" + imageStub("job") +
		"  - name: web   # deployed by Dockerfile cmd/web/Dockerfile\n" +
		"    repositories:\n      - url: .\n        paths: [cmd/web, go.mod, go.sum, internal, main.go]\n" + imageStub("web")
	if c := components(got); c != want {
		t.Errorf("components =\n%s\nwant\n%s", c, want)
	}
}

// Directories are shared out whole where they can be, and opened where they hold something of
// another unit: a nested module no deployable builds stays on the root while the module's own
// package beside it goes to the deployable; tests stay on the root though they hold Go code; a
// Dockerfile kept outside its context is the deployable's and the file beside it the root's. What a
// directory holds follows it: the fixtures inside a shared package are proposed for ignore on the
// deployable, and an unread dependency file and a served spec go where their directory went.
func TestSagaDeployablesSharesOutDirectoriesWhole(t *testing.T) {
	t.Parallel()
	got, _ := deployablesIn(t, map[string]string{
		"go.mod":                              "module example.com/shop\n",
		"api/main.go":                         "package main\n",
		"build/api.Dockerfile":                "FROM scratch\n",
		"build/README.md":                     "# build\n",
		"compose.yaml":                        "services:\n  api:\n    build:\n      context: api\n      dockerfile: ../build/api.Dockerfile\n",
		"internal/store/a.go":                 "package store\n",
		"internal/store/testdata/fixture.txt": "x\n",
		"internal/api/openapi.yaml":           "openapi: 3.0.0\n",
		"internal/api/handler.go":             "package api\n",
		"internal/plugin/go.mod":              "module example.com/plugin\n",
		"internal/plugin/p.go":                "package plugin\n",
		"test/e2e_test.go":                    "package test\n",
		"tools/package.json":                  `{"dependencies": {"left-pad": "1.0.0"}}`,
	})
	want := "components:\n" +
		"  - name: shop   # not deployed on its own · the source no Dockerfile, Compose service or workload builds from\n" +
		"    repositories:\n      - url: .\n        paths: [build/README.md, compose.yaml, internal/plugin, test, tools]\n" +
		"        # ignore:\n" +
		"          # Documentation, examples and tests. Their findings are labeled and listed after\n" +
		"          # the shipped code's. Uncommenting a line stops every control reading it, secrets too.\n" +
		"          # - test/   # tests\n" +
		"    # Unread · tools/package.json no lockfile · its packages are not checked\n" +
		"  - name: api   # deployed by Compose service api\n" +
		"    repositories:\n      - url: .\n" +
		"        paths: [api, go.mod, build/api.Dockerfile, internal/api, internal/store]\n" +
		"        # ignore:\n" +
		"          # Documentation, examples and tests. Their findings are labeled and listed after\n" +
		"          # the shipped code's. Uncommenting a line stops every control reading it, secrets too.\n" +
		"          # - internal/store/testdata/   # tests\n" +
		imageStub("api") +
		"    # hosts:            # for the headers/DAST controls · something is served, per internal/api/openapi.yaml\n" +
		"    #   - name: api\n    #     url: https://api.example.com\n    #     type: api\n" +
		"    #     spec:\n    #       path: ./internal/api/openapi.yaml\n"
	if c := components(got); c != want {
		t.Errorf("components =\n%s\nwant\n%s", c, want)
	}
}

// A Node package at the root behind two Dockerfiles: its dependency files are on both deployables,
// and so is the note that one of them cannot be read. Code beside it that neither build context
// holds stays on the root, because only Go code is shared out.
func TestSagaDeployablesWithARootPackageNamesItOnEachDeployable(t *testing.T) {
	t.Parallel()
	got, _ := deployablesIn(t, map[string]string{
		"package.json":      `{"dependencies": {"left-pad": "1.0.0"}}`,
		"web/Dockerfile":    "FROM node:22\n",
		"web/server.js":     "require('../lib/db')\n",
		"worker/Dockerfile": "FROM node:22\n",
		"worker/job.js":     "require('../lib/db')\n",
		"lib/db.js":         "module.exports = {}\n",
	})
	unread := "    # Unread · package.json no lockfile · its packages are not checked\n"
	want := "components:\n" +
		"  - name: shop   # not deployed on its own · the source no Dockerfile, Compose service or workload builds from\n" +
		"    repositories:\n      - url: .\n        paths: [lib]\n" +
		"  - name: web   # deployed by Dockerfile web/Dockerfile\n" +
		"    repositories:\n      - url: .\n        paths: [web, package.json]\n" + unread + imageStub("web") +
		"  - name: worker   # deployed by Dockerfile worker/Dockerfile\n" +
		"    repositories:\n      - url: .\n        paths: [worker, package.json]\n" + unread + imageStub("worker")
	if c := components(got); c != want {
		t.Errorf("components =\n%s\nwant\n%s", c, want)
	}
}

// A SARIF file another tool wrote is offered for import on the component whose paths hold it: in
// shared Go code, the deployable's; anywhere else, the root's.
func TestSagaDeployablesOffersEachSARIFFileWhereItsDirectoryWent(t *testing.T) {
	t.Parallel()
	got, _ := deployablesIn(t, map[string]string{
		"go.mod":                "module example.com/shop\n",
		"web/main.go":           "package main\n",
		"web/Dockerfile":        "FROM scratch\n",
		"internal/x.go":         "package internal\n",
		"internal/gosec.sarif":  sarifBy("gosec"),
		"reports/semgrep.sarif": sarifBy("Semgrep OSS"),
	})
	web := strings.Index(got, "  - name: web")
	if web < 0 {
		t.Fatalf("no web component:\n%s", got)
	}
	if i := strings.Index(got, "internal/gosec.sarif"); i < web {
		t.Errorf("the SARIF file in shared code is not offered on web:\n%s", got)
	}
	if i := strings.Index(got, "reports/semgrep.sarif"); i < 0 || i > web {
		t.Errorf("the SARIF file outside every build is not offered on the root:\n%s", got)
	}
}

// A tree that only runs images others build keeps all of itself on the root component, as plain
// init writes it.
func TestSagaDeployablesWithNothingBuiltKeepsTheTreeOnTheRoot(t *testing.T) {
	t.Parallel()
	got, _ := deployablesIn(t, map[string]string{
		"README.md":         "# shop\n",
		"deploy/cache.yaml": deployment("StatefulSet", "cache", "redis:7"),
	})
	if !strings.Contains(got, "  - name: shop   # not deployed on its own · the source no Dockerfile, Compose service or workload builds from\n"+
		"    repositories:\n      - url: .\n  - name: cache") {
		t.Errorf("the root component is not the whole tree:\n%s", got)
	}
}

// A deployable built from the whole tree leaves no root component, and a deployable beside it built
// from a subdirectory still names the module's code it builds from.
func TestSagaDeployablesSharesCodeBesideAWholeTreeBuild(t *testing.T) {
	t.Parallel()
	got, _ := deployablesIn(t, map[string]string{
		"go.mod":              "module example.com/shop\n",
		"Dockerfile":          "FROM scratch\n",
		"main.go":             "package main\n",
		"cmd/job/main.go":     "package main\n",
		"cmd/job/Dockerfile":  "FROM scratch\n",
		"internal/store/a.go": "package store\n",
	})
	want := "components:\n" +
		"  - name: shop   # deployed by Dockerfile Dockerfile\n" +
		"    repositories:\n      - url: .\n" + imageStub("shop") +
		"  - name: job   # deployed by Dockerfile cmd/job/Dockerfile\n" +
		"    repositories:\n      - url: .\n        paths: [cmd/job, go.mod, internal, main.go]\n" + imageStub("job")
	if c := components(got); c != want {
		t.Errorf("components =\n%s\nwant\n%s", c, want)
	}
}

// A paths: list too long for one line is written an entry to a line.
func TestSagaDeployablesWritesALongPathsListOneEntryToALine(t *testing.T) {
	t.Parallel()
	files := map[string]string{"web/Dockerfile": "FROM scratch\n"}
	for _, d := range []string{"alpha", "bravo", "charlie", "delta", "echo", "foxtrot", "golf", "hotel", "india", "juliett", "kilo", "lima", "mike"} {
		files[d+"/notes.txt"] = "x\n"
	}
	got, _ := deployablesIn(t, files)
	if !strings.Contains(got, "        paths:\n          - alpha\n          - bravo\n") || !strings.Contains(got, "          - mike\n  - name: web") {
		t.Errorf("the root's long paths: list is not one entry to a line:\n%s", got)
	}
}

// In a git work tree the root component names only what git lists: build output and local files
// git ignores are not there for a scan to check out, and a paths: entry naming one fails the scan.
func TestSagaDeployablesNamesOnlyWhatGitLists(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	layout(t, dir, map[string]string{
		".gitignore":     "bin/\n.env\n",
		".env":           "TOKEN=x\n",
		"bin/web":        "binary\n",
		"README.md":      "# shop\n",
		"web/Dockerfile": "FROM scratch\n",
	})
	if out, err := exec.Command("git", "-C", dir, "init", "-q").CombinedOutput(); err != nil { // #nosec G204 -- test fixture
		t.Fatalf("git init: %v\n%s", err, out)
	}
	tree := inventory.Read(dir)
	found, _ := ReadDeployables(dir, tree)
	got := SagaDeployables(dir, tree, found, "shop", Here)
	if !strings.Contains(got, "        paths: [.gitignore, README.md]\n") {
		t.Errorf("the root's paths are not git's list:\n%s", got)
	}
}

// A workload whose image no Dockerfile in the tree builds still runs, and still has its own answer
// to who reaches it: a component with that image and no source.
func TestSagaDeployablesGivesAWorkloadNoDockerfileBuildsItsOwnComponent(t *testing.T) {
	t.Parallel()
	files := map[string]string{
		"go.mod":             "module example.com/shop\n",
		"api/Dockerfile":     "FROM scratch\n",
		"deploy/cache.yaml":  deployment("StatefulSet", "cache", "redis:7"),
		"deploy/report.yaml": cronJob("nightly-report", "example/report:3"),
	}
	got, _ := deployablesIn(t, files)
	for _, want := range []string{
		"  - name: cache   # deployed by Kubernetes StatefulSet cache\n" +
			"    images:             # container CVEs, with config.controls.images: {enabled: true}\n" +
			"      - image: redis:7   # no Dockerfile in this tree builds it · add builtBy: upstream to this image if somebody else publishes it\n",
		"  - name: nightly-report   # deployed by Kubernetes CronJob nightly-report\n" +
			"    images:             # container CVEs, with config.controls.images: {enabled: true}\n" +
			"      - image: example/report:3   # no Dockerfile in this tree builds it · add builtBy: upstream to this image if somebody else publishes it\n",
		// A Dockerfile no workload runs keeps the commented stub: nothing names its image.
		"  - name: api   # deployed by Dockerfile api/Dockerfile\n" +
			"    repositories:\n      - url: .\n        paths: [api, go.mod]\n" + imageStub("api"),
	} {
		if !strings.Contains(got, want) {
			t.Errorf("missing\n%s\nin:\n%s", want, got)
		}
	}
	m, err := saga.Load([]byte(got))
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range m.Components {
		if c.Name == "cache" && len(c.Repositories) != 0 {
			t.Errorf("cache has repositories %+v, want none", c.Repositories)
		}
	}
}

// cronJob is a CronJob whose pod runs image, two levels deeper than a Deployment's.
func cronJob(name, image string) string {
	return "apiVersion: batch/v1\nkind: CronJob\nmetadata:\n  name: " + name + "\n" +
		"spec:\n  schedule: \"0 2 * * *\"\n  jobTemplate:\n    spec:\n      template:\n        spec:\n" +
		"          initContainers:\n            - name: migrate\n              image: " + image + "\n" +
		"          containers:\n            - name: main\n              image: " + image + "\n"
}

// Source no deployable builds from stays on the root component, whose paths name it and nothing a
// deployable builds from. A separate dependency file, the tools package, is a unit of its own.
func TestSagaDeployablesLeavesUnbuiltSourceOnTheRoot(t *testing.T) {
	t.Parallel()
	lock := `{"lockfileVersion": 3, "packages": {}}`
	files := map[string]string{
		"web/package.json":        `{"dependencies": {"left-pad": "1.0.0"}}`,
		"web/package-lock.json":   lock,
		"web/Dockerfile":          "FROM node:22\n",
		"tools/package.json":      `{"dependencies": {"left-pad": "1.0.0"}}`,
		"tools/package-lock.json": lock,
	}
	got, _ := deployablesIn(t, files)
	want := "components:\n" +
		"  - name: shop   # not deployed on its own · the source no Dockerfile, Compose service or workload builds from\n" +
		"    repositories:\n      - url: .\n        paths: [tools]\n" +
		"  - name: web   # deployed by Dockerfile web/Dockerfile\n" +
		"    repositories:\n      - url: .\n        paths: [web]\n" + imageStub("web")
	if c := components(got); c != want {
		t.Errorf("components =\n%s\nwant\n%s", c, want)
	}
}

// A Dockerfile at the root builds from the whole tree, so nothing is left for a root component, and
// what the root component would carry goes on the deployable that builds from the root.
func TestSagaDeployablesWithARootContextWritesNoRootComponent(t *testing.T) {
	t.Parallel()
	files := map[string]string{
		"go.mod":           "module example.com/shop\n",
		"Dockerfile":       "FROM scratch\nEXPOSE 8080\n",
		"Dockerfile.job":   "FROM scratch\n",
		"api/openapi.yaml": "openapi: 3.0.0\n",
	}
	got, _ := deployablesIn(t, files)
	want := "components:\n" +
		"  - name: shop   # deployed by Dockerfile Dockerfile\n" +
		"    repositories:\n      - url: .\n" + imageStub("shop") +
		"    # hosts:            # for the headers/DAST controls · something is served, per api/openapi.yaml · Dockerfile\n" +
		"    #   - name: api\n    #     url: https://api.example.com\n    #     type: api\n" +
		"    #     spec:\n    #       path: ./api/openapi.yaml\n" +
		"  - name: job   # deployed by Dockerfile Dockerfile.job\n" +
		"    repositories:\n      - url: .\n" + imageStub("job")
	if c := components(got); c != want {
		t.Errorf("components =\n%s\nwant\n%s", c, want)
	}
}

// Names come from what deploys each component, and two that would collide are told apart by where
// they are, the same way on every run.
func TestSagaDeployablesNamesNeverCollide(t *testing.T) {
	t.Parallel()
	files := map[string]string{
		"apps/web/Dockerfile":  "FROM scratch\n",
		"tools/web/Dockerfile": "FROM scratch\n",
		"shop/Dockerfile":      "FROM scratch\n",
		"compose.yaml":         "services:\n  WEB:\n    build: tools/web\n",
		"k8s/web.yaml":         deployment("Deployment", "web", "\"{{ .Values.image }}\""),
	}
	first, _ := deployablesIn(t, files)
	again, _ := deployablesIn(t, files)
	if first != again {
		t.Errorf("two runs over one tree wrote different descriptors:\n%s\n---\n%s", first, again)
	}
	m, err := saga.Load([]byte(first))
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, c := range m.Components {
		if slices.Contains(names, c.Name) {
			t.Errorf("two components named %q:\n%s", c.Name, first)
		}
		names = append(names, c.Name)
	}
	// The project's name is the root component's, and a long name that still collides is numbered
	// in the order the deployables are listed.
	want := []string{"shop", "apps-web", "compose-web", "shop-2"}
	if !slices.Equal(names, want) {
		t.Errorf("names = %q, want %q\n%s", names, want, first)
	}
}

// Compose's forms: a build given as a string, a context with its own dockerfile, an image named
// with a variable, which is no name init can write, and a context outside the tree, which is left
// out and said so.
func TestReadDeployablesReadsComposeBuilds(t *testing.T) {
	t.Parallel()
	files := map[string]string{
		"services/api/Dockerfile":     "FROM scratch\n",
		"services/api/Dockerfile.dev": "FROM scratch\n",
		"deploy/compose.yml": "services:\n" +
			"  api:\n    build:\n      context: ../services/api\n      dockerfile: Dockerfile.dev\n" +
			"    image: ${REGISTRY}/api:latest\n" +
			"  web:\n    build: ../services/api\n    image: example/web:1\n" +
			"  remote:\n    build: https://github.com/example/remote.git\n" +
			"  outside:\n    build: ../../elsewhere\n",
	}
	got, notes := deployablesIn(t, files)
	for _, want := range []string{
		"  - name: api   # deployed by Compose service api\n" +
			"    repositories:\n      - url: .\n        paths: [services/api]\n" + imageStub("api"),
		"  - name: web   # deployed by Compose service web\n" +
			"    repositories:\n      - url: .\n        paths: [services/api]\n" +
			"    images:             # container CVEs, with config.controls.images: {enabled: true}\n" +
			"      - image: example/web:1\n",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("missing\n%s\nin:\n%s", want, got)
		}
	}
	// Both Dockerfiles are built by a service, so neither is a component of its own.
	if strings.Contains(got, "deployed by Dockerfile") {
		t.Errorf("a Dockerfile a Compose service builds got its own component:\n%s", got)
	}
	wantNotes := []string{
		"deploy/compose.yml service outside builds from outside this tree · no component written; scan that repository on its own",
		"deploy/compose.yml service remote builds from https://github.com/example/remote.git, not this tree · no component written; scan that repository on its own",
	}
	if !slices.Equal(notes, wantNotes) {
		t.Errorf("notes = %q, want %q", notes, wantNotes)
	}
}

// Every workload kind, in a file of several documents, and a document init cannot read.
func TestReadDeployablesReadsEveryWorkloadKind(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	layout(t, dir, map[string]string{
		"k8s/all.yaml": deployment("Deployment", "a", "example/a:1") + "---\n" +
			deployment("StatefulSet", "b", "example/b:1") + "---\n" +
			deployment("DaemonSet", "c", "example/c:1") + "---\n" +
			"apiVersion: batch/v1\nkind: Job\nmetadata:\n  name: d\nspec:\n  template:\n    spec:\n      containers:\n        - image: example/d:1\n" +
			"---\napiVersion: v1\nkind: Service\nmetadata:\n  name: a\n" +
			"---\n" + cronJob("e", "example/e:1") +
			"---\n" + deployment("Deployment", "templated", "\"{{ .Values.image }}\""),
		"k8s/broken.yaml": "apiVersion: apps/v1\nkind: Deployment\nmetadata: [\n",
	})
	tree := inventory.Read(dir)
	found, notes := ReadDeployables(dir, tree)
	var got []string
	for _, d := range found {
		got = append(got, d.DeployedBy()+" "+strings.Join(d.Images, ","))
	}
	want := []string{
		"Kubernetes Deployment a example/a:1",
		"Kubernetes StatefulSet b example/b:1",
		"Kubernetes DaemonSet c example/c:1",
		"Kubernetes Job d example/d:1",
		"Kubernetes CronJob e example/e:1",
	}
	if !slices.Equal(got, want) {
		t.Errorf("deployables = %q, want %q", got, want)
	}
	wantNotes := []string{
		"k8s/all.yaml Deployment templated names no image init can read · left out",
		"k8s/broken.yaml could not be parsed as YAML · its workloads are left out; fix the file and run init again",
	}
	if !slices.Equal(notes, wantNotes) {
		t.Errorf("notes = %q, want %q", notes, wantNotes)
	}
}

// A workload joins the Compose service whose image it runs, at any tag or digest; a Dockerfile
// kept outside its context and a module's go.sum are on the service's paths; and what init cannot
// place is said rather than skipped.
func TestReadDeployablesPlacesEachFileItReads(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	layout(t, dir, map[string]string{
		"go.mod":                 "module example.com/shop\n",
		"go.sum":                 "",
		"api/main.go":            "package main\n",
		"build/api.Dockerfile":   "FROM scratch\n",
		"compose.yaml":           "services:\n  api:\n    build:\n      context: api\n      dockerfile: ../build/api.Dockerfile\n    image: registry.example.com:5000/team/api:1\n  gone:\n    build: missing\n",
		"deploy/api.yaml":        deployment("Deployment", "api", "registry.example.com:5000/team/api@sha256:"+strings.Repeat("a", 64)),
		"examples/Dockerfile":    "FROM scratch\n",
		"examples/k8s/demo.yaml": deployment("Deployment", "demo", "example/demo:1"),
		"bad/compose.yaml":       "services: [\n",
	})
	tree := inventory.Read(dir)
	found, notes := ReadDeployables(dir, tree)
	if len(found) != 1 {
		t.Fatalf("deployables = %+v, want the api service alone", found)
	}
	api := found[0]
	if got, want := api.DeployedBy(), "Compose service api · Kubernetes Deployment api"; got != want {
		t.Errorf("DeployedBy = %q, want %q", got, want)
	}
	if got, want := strings.Join(api.Paths, ","), "api,go.mod,go.sum,build/api.Dockerfile"; got != want {
		t.Errorf("paths = %q, want %q", got, want)
	}
	if len(api.Images) != 2 {
		t.Errorf("images = %q, want the tag and the digest", api.Images)
	}
	wantNotes := []string{
		"bad/compose.yaml could not be parsed as YAML · its services are left out; fix the file and run init again",
		"compose.yaml service gone builds from missing, which this tree does not hold · no component written",
		"skipped examples/Dockerfile, examples/k8s/demo.yaml · files under docs, examples or tests are not deployed",
	}
	if !slices.Equal(notes, wantNotes) {
		t.Errorf("notes = %q, want %q", notes, wantNotes)
	}
	if got := repository("api"); got != "api" {
		t.Errorf("repository(api) = %q", got)
	}
	if got := dockerfileName("svc/Containerfile.worker", true); got != "svc-worker" {
		t.Errorf("dockerfileName = %q, want svc-worker", got)
	}
}

// A Compose override that names the same service again describes the same service, not a second
// one, and gives it the image the base file leaves unnamed.
func TestReadDeployablesReadsAnOverrideAsTheSameService(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	layout(t, dir, map[string]string{
		"web/Dockerfile":       "FROM scratch\n",
		"compose.yaml":         "services:\n  web:\n    build: web\n",
		"compose.override.yml": "services:\n  web:\n    build: web\n    image: example/web:dev\n",
	})
	found, _ := ReadDeployables(dir, inventory.Read(dir))
	if len(found) != 1 || found[0].DeployedBy() != "Compose service web" || !slices.Equal(found[0].Images, []string{"example/web:dev"}) {
		t.Errorf("deployables = %+v, want the one web service with the override's image", found)
	}
}

// With nothing deployed, the descriptor is the one plain init writes.
func TestSagaDeployablesWithNoneIsThePlainScaffold(t *testing.T) {
	t.Parallel()
	got, notes := deployablesIn(t, shopWithoutDockerfile())
	dir := t.TempDir()
	layout(t, dir, shopWithoutDockerfile())
	if want := Saga(inventory.Read(dir), "shop", false); got != want {
		t.Errorf("with no deployable the scaffold differs from plain init's:\n%s\n---\n%s", got, want)
	}
	if len(notes) != 0 {
		t.Errorf("notes = %q", notes)
	}
}

// shopWithoutDockerfile is shop with nothing that builds or deploys.
func shopWithoutDockerfile() map[string]string {
	out := map[string]string{}
	for k, v := range shop {
		if k != "Dockerfile" {
			out[k] = v
		}
	}
	return out
}

// classify reads back what deploys each component from the descriptor init wrote, and nothing from
// a line comment somebody else wrote.
func TestDeployedByReadsWhatInitWrote(t *testing.T) {
	t.Parallel()
	got, _ := deployablesIn(t, deployableTree)
	by := DeployedBy([]byte(got))
	want := map[string]string{
		"shop": "not deployed on its own · the source no Dockerfile, Compose service or workload builds from",
		"web":  "deployed by Dockerfile cmd/web/Dockerfile · Kubernetes Deployment web",
		"job":  "deployed by Compose service job",
	}
	if len(by) != len(want) {
		t.Errorf("DeployedBy = %q, want %q", by, want)
	}
	for k, v := range want {
		if by[k] != v {
			t.Errorf("DeployedBy[%q] = %q, want %q", k, by[k], v)
		}
	}
	hand := "project: p\ncomponents:\n  - name: pricing   # a library checkout imports\n  - {name: flow}\n"
	if by := DeployedBy([]byte(hand)); len(by) != 0 {
		t.Errorf("DeployedBy read %q from a descriptor init did not write", by)
	}
	for _, unreadable := range []string{"components: [\n", "", "components: none\n"} {
		if by := DeployedBy([]byte(unreadable)); len(by) != 0 {
			t.Errorf("DeployedBy(%q) = %q, want none", unreadable, by)
		}
	}
	if by := DeployedBy([]byte("project: p\ncomponents:\n  - name: a   # deployed by Dockerfile Dockerfile\n  - plain\n")); by["a"] != "deployed by Dockerfile Dockerfile" {
		t.Errorf("DeployedBy = %q", by)
	}
}

// A development container, and a Dockerfile or Compose file named for CI, tests or evaluations, is
// skipped with a note, as a file under a directory of tests is. A file whose directory or name only
// suggests it is not deployed keeps its component, with the reason written beside the name for
// whoever classifies it, since .docker/ and Dockerfile.base are sometimes what production runs. A
// Dockerfile named for nothing in particular carries no reason.
func TestReadDeployablesSkipsWhatIsNotDeployedAndFlagsWhatMayNotBe(t *testing.T) {
	t.Parallel()
	files := map[string]string{
		".devcontainer/Dockerfile":         "FROM scratch\n",
		".devcontainer/docker-compose.yml": "services:\n  dev:\n    build: .\n",
		".oss-scanner/Dockerfile":          "FROM scratch\n",
		"Dockerfile.base":                  "FROM scratch\n",
		"Dockerfile.test":                  "FROM scratch\n",
		"app/Dockerfile":                   "FROM scratch\n",
		"fixture/Dockerfile":               "FROM scratch\n",
		"docker-compose.ci.yml":            "services:\n  probe:\n    build: fixture\n",
		"compose.answer-evals.yml":         "services:\n  judge:\n    build: fixture\n",
	}
	got, notes := deployablesIn(t, files)
	for _, want := range []string{
		"# deployed by Dockerfile .oss-scanner/Dockerfile · may not be deployed: .oss-scanner/ is a dot-directory, where a tool keeps its own files · delete this component if nothing deploys it\n",
		"# deployed by Dockerfile Dockerfile.base · may not be deployed: Dockerfile.base is named as a base image that other Dockerfiles build FROM · delete this component if nothing deploys it\n",
		"# deployed by Dockerfile app/Dockerfile\n",
		// No Compose service builds fixture/ any more, so its Dockerfile is a deployable of its own.
		"# deployed by Dockerfile fixture/Dockerfile\n",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("missing %q in:\n%s", want, got)
		}
	}
	for _, gone := range []string{
		"deployed by Dockerfile .devcontainer/Dockerfile",
		"deployed by Compose service dev",
		"deployed by Compose service probe",
		"deployed by Compose service judge",
		"deployed by Dockerfile Dockerfile.test",
	} {
		if strings.Contains(got, gone) {
			t.Errorf("a component is %q:\n%s", gone, got)
		}
	}
	for _, want := range []string{
		"skipped .devcontainer/Dockerfile, .devcontainer/docker-compose.yml · a development container is not deployed",
		"skipped Dockerfile.test, compose.answer-evals.yml, docker-compose.ci.yml · files named for CI, tests or evaluations are not deployed",
	} {
		if !slices.Contains(notes, want) {
			t.Errorf("notes = %q, want one %q", notes, want)
		}
	}
}

// What each path suggests about a deployable, word by word.
func TestMayNotDeployReadsWholeWords(t *testing.T) {
	t.Parallel()
	for rel, want := range map[string]string{
		"Dockerfile":              "",
		"services/api/Dockerfile": "",
		"Dockerfile.database":     "",
		"compose.base.yml":        "",
		"base.Dockerfile":         "may not be deployed: base.Dockerfile is named as a base image that other Dockerfiles build FROM",
		".docker/prod/Dockerfile": "may not be deployed: .docker/ is a dot-directory, where a tool keeps its own files",
	} {
		if got := mayNotDeploy(rel); got != want {
			t.Errorf("mayNotDeploy(%q) = %q, want %q", rel, got, want)
		}
	}
}

// A base image named by its directory carries a reason only where another Dockerfile builds FROM an
// image of that name, whatever build arguments its registry and tag come from.
func TestABaseImageNamedByItsDirectoryCarriesWhatBuildsFromIt(t *testing.T) {
	t.Parallel()
	const from = "ARG REGISTRY=docker.io\nARG VERSION=edge\nFROM --platform=linux/amd64 ${REGISTRY}/openwisp/openwisp-base:${VERSION} AS app\n"
	got, _ := deployablesIn(t, map[string]string{
		"images/openwisp_base/Dockerfile": "FROM scratch\n",
		"images/api/Dockerfile":           from,
		"golang/Dockerfile":               "FROM scratch\n",
		"knowledge-base/Dockerfile":       "FROM scratch\n",
		"worker/Dockerfile":               "FROM golang:1.27\nFROM\nFROM ${BASE}\n",
		"served/web-base/Dockerfile":      "FROM scratch\n",
		"extra/Dockerfile":                "FROM web-base@sha256:abc\n",
		"compose.yml":                     "services:\n  site:\n    build: served/web-base\n",
		// A stage of its own named base is no image, however the tree names a directory.
		"base/Dockerfile": "FROM scratch\n",
		"web/Dockerfile":  "FROM node:24 AS Base\nFROM base AS deps\nFROM base\n",
	})
	for _, want := range []string{
		"# deployed by Dockerfile base/Dockerfile\n",
		"# deployed by Dockerfile images/openwisp_base/Dockerfile · may not be deployed: images/api/Dockerfile builds FROM an image named openwisp-base · delete this component if nothing deploys it\n",
		"# deployed by Dockerfile golang/Dockerfile\n",
		"# deployed by Dockerfile knowledge-base/Dockerfile\n",
		"# deployed by Compose service site\n",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("missing %q in:\n%s", want, got)
		}
	}
	if names := fromNames(t.TempDir(), "Dockerfile"); names != nil {
		t.Errorf("a Dockerfile that cannot be read names %q", names)
	}
}

// Which files declare nothing deployed, word by word: "citadel" holds "ci" and "contest" holds
// "test", and neither is named for them.
func TestNotDeployedReadsWholeWords(t *testing.T) {
	t.Parallel()
	for rel, want := range map[string]string{
		"compose.citadel.yml":           "",
		"contest/Dockerfile":            "",
		"Dockerfile.contest":            "",
		"compose.answer-evals.yml":      "files named for CI, tests or evaluations are not deployed",
		"deploy/docker-compose.e2e.yml": "files named for CI, tests or evaluations are not deployed",
		"Dockerfile_ci":                 "files named for CI, tests or evaluations are not deployed",
		"a/.devcontainer/b/Dockerfile":  "a development container is not deployed",
	} {
		if got := notDeployed(rel); got != want {
			t.Errorf("notDeployed(%q) = %q, want %q", rel, got, want)
		}
	}
}

// A context inside a Go module lists the module's shared code, since a Go binary is often built from
// the whole module outside Docker and copied into an image that shows no Go. Where every stage of the
// Dockerfile starts from another language's runtime or a web server, a comment beside paths says the
// code may not belong there; the code is listed either way, so no finding in it is lost.
func TestSagaDeployablesSaysWhenAnImageBuildsFromAnotherLanguage(t *testing.T) {
	t.Parallel()
	got, _ := deployablesIn(t, map[string]string{
		"go.mod":              "module example.com/shop\n",
		"main.go":             "package main\n",
		"internal/store/a.go": "package store\n",
		"cmd/web/main.go":     "package main\n",
		"cmd/web/Dockerfile":  "FROM scratch\nCOPY web /web\n",
		"fake/app.py":         "print(1)\n",
		"fake/Dockerfile":     "FROM python:3.13-slim\nCOPY app.py /\n",
		"ui/index.html":       "<p>\n",
		"ui/Dockerfile":       "FROM node:22 AS build\nRUN npm ci\nFROM nginx:1.27\nCOPY --from=build /out /usr/share/nginx/html\n",
	})
	for _, want := range []string{
		"      - url: .\n        # internal, main.go: the Go module's shared code, listed because this build context sits inside the module.\n" +
			"        # fake/Dockerfile builds only from python:3.13-slim: delete them from paths if this image runs no Go.\n        paths: [fake, go.mod, internal, main.go]\n",
		"      - url: .\n        # internal, main.go: the Go module's shared code, listed because this build context sits inside the module.\n" +
			"        # ui/Dockerfile builds only from node:22: delete them from paths if this image runs no Go.\n        paths: [ui, go.mod, internal, main.go]\n",
		"      - url: .\n        paths: [cmd/web, go.mod, internal, main.go]\n",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("missing\n%s\nin:\n%s", want, got)
		}
	}
}

// Which Dockerfiles count as building from another language: every stage, stages built on an
// earlier stage aside, and nothing that cannot be read or that runs go.
func TestOtherRuntimeImageNeedsEveryStageToBeAnotherLanguage(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	for name, tc := range map[string]struct{ body, want string }{
		"scratch":  {"FROM scratch\nCOPY app /app\n", ""},
		"alpine":   {"FROM alpine:3.20\nCOPY app /app\n", ""},
		"python":   {"FROM --platform=linux/amd64 docker.io/library/python:3.13\n", "docker.io/library/python:3.13"},
		"go-build": {"FROM golang:1.27 AS build\nRUN go build ./...\nFROM python:3.13\n", ""},
		"runs-go":  {"FROM python:3.13\nRUN apt-get install -y golang && \\\n    go build -o /x ./cmd/x\n", ""},
		"argument": {"ARG BASE=python:3.13\nFROM ${BASE}\n", ""},
		"stages":   {"FROM node:22 AS deps\nFROM deps AS build\nRUN npm run build\nFROM nginx@sha256:abc\n", "node:22"},
		// Any RUN naming a go command counts, an echo too: silence is the side to err on.
		"go-tool":   {"FROM python:3.13\nRUN echo go build is not run here\n", ""},
		"no-from":   {"# empty\n", ""},
		"ignore-go": {"FROM node:22\nRUN cargo build\n", "node:22"},
	} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(tc.body), 0o600); err != nil {
			t.Fatal(err)
		}
		if got := otherRuntimeImage(dir, name); got != tc.want {
			t.Errorf("%s: otherRuntimeImage = %q, want %q", name, got, tc.want)
		}
	}
	if got := otherRuntimeImage(dir, "missing"); got != "" {
		t.Errorf("an unreadable Dockerfile = %q, want \"\"", got)
	}
	if got := otherRuntimeImage(dir, ""); got != "" {
		t.Errorf("no Dockerfile = %q, want \"\"", got)
	}
}

// A Compose service assigned a profile is started only when the profile is active, so a plain
// `docker compose up` leaves it out. It keeps its component, since a real service can carry a
// profile too, and the comment beside its name says why it may not be deployed.
func TestReadDeployablesFlagsAComposeServiceUnderAProfile(t *testing.T) {
	t.Parallel()
	got, _ := deployablesIn(t, map[string]string{
		"web/Dockerfile":     "FROM scratch\n",
		"fixture/Dockerfile": "FROM scratch\n",
		"index/Dockerfile":   "FROM scratch\n",
		"docker-compose.yml": "services:\n" +
			"  web:\n    build: web\n" +
			"  test-site:\n    build: fixture\n    profiles: [fixture]\n" +
			"  semantic:\n    build: index\n    profiles: [indexing, pgvector-only]\n",
	})
	for _, want := range []string{
		"# deployed by Compose service web\n",
		"# deployed by Compose service test-site · may not be deployed: docker compose up skips it unless profile fixture is active · delete this component if nothing deploys it\n",
		"# deployed by Compose service semantic · may not be deployed: docker compose up skips it unless one of profiles indexing, pgvector-only is active · delete this component if nothing deploys it\n",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("missing %q in:\n%s", want, got)
		}
	}
}
