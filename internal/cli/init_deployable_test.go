package cli

import (
	"bytes"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/draugr-dev/draugr/pkg/saga"
)

// deployables is one go.mod behind two Dockerfiles, a Compose service that builds one of them, a
// Kubernetes Deployment running the image the other builds, a StatefulSet running an image nothing
// here builds, and a tools directory nothing deploys.
var deployables = map[string]string{
	"go.mod":              "module example.com/shop\n\nrequire golang.org/x/text v0.3.0\n",
	"cmd/web/main.go":     "package main\n",
	"cmd/web/Dockerfile":  "FROM scratch\nEXPOSE 8080\n",
	"cmd/job/main.go":     "package main\n",
	"cmd/job/Dockerfile":  "FROM scratch\n",
	"internal/store/a.go": "package store\n",
	"compose.yaml":        "services:\n  worker:\n    build:\n      context: cmd/job\n    image: example/worker:2.0\n",
	"deploy/web.yaml": "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: web\n" +
		"spec:\n  template:\n    spec:\n      containers:\n        - name: web\n          image: example/web:1.2\n",
	"deploy/cache.yaml": "apiVersion: apps/v1\nkind: StatefulSet\nmetadata:\n  name: cache\n" +
		"spec:\n  template:\n    spec:\n      containers:\n        - name: cache\n          image: redis:7\n",
	"tools/package.json":      `{"dependencies": {"left-pad": "1.0.0"}}`,
	"tools/package-lock.json": `{"lockfileVersion": 3, "packages": {}}`,
}

// The fixture the issue names: one component per deployable, each with the source it builds from
// and the image it runs, and a descriptor `draugr validate` accepts.
func TestInitPerDeployableWritesAComponentPerDeployable(t *testing.T) {
	got, console := runInitIn(t, deployables, initOptions{perDeployable: true})
	m, err := saga.Load([]byte(got))
	if err != nil {
		t.Fatal(err)
	}
	type component struct {
		paths, ignore, images string
	}
	have := map[string]component{}
	var names []string
	for _, c := range m.Components {
		names = append(names, c.Name)
		var cc component
		for _, r := range c.Repositories {
			cc.paths, cc.ignore = strings.Join(r.Paths, ","), strings.Join(r.Ignore, ",")
		}
		for _, img := range c.Images {
			cc.images += img.Image
		}
		have[c.Name] = cc
	}
	want := map[string]component{
		// tools/ is built by nothing, so it stays here with what deploys the rest; the Go code
		// outside both build contexts is the deployables'.
		"shop":   {paths: "compose.yaml,deploy,tools"},
		"web":    {paths: "cmd/web,go.mod,internal", images: "example/web:1.2"},
		"worker": {paths: "cmd/job,go.mod,internal", images: "example/worker:2.0"},
		"cache":  {images: "redis:7"},
	}
	if !slices.Equal(names, []string{"shop", "web", "worker", "cache"}) {
		t.Errorf("components = %q, want shop, web, worker, cache\n%s", names, got)
	}
	for name, w := range want {
		if have[name] != w {
			t.Errorf("%s = %+v, want %+v\n%s", name, have[name], w, got)
		}
	}

	var out bytes.Buffer
	path := writeSagaAt(t, t.TempDir(), "draugr.saga.yaml", got)
	if err := runValidate([]string{path}, &out); err != nil {
		t.Fatalf("draugr validate refuses what init --per-deployable wrote: %v\n%s", err, got)
	}
	if !strings.Contains(out.String(), "is valid") {
		t.Errorf("validate = %q", out.String())
	}
	if strings.Contains(console, "--per-deployable") {
		t.Errorf("init printed a note for a tree it read whole:\n%s", console)
	}
	// FOUND says an image entry is live where the tree named the image.
	if !strings.Contains(console, "iac · images, written where the tree names them") {
		t.Errorf("FOUND does not say images are named:\n%s", console)
	}
	_, plain := runInitIn(t, deployables, initOptions{})
	if !strings.Contains(plain, "iac · images, commented") {
		t.Errorf("plain init's FOUND changed:\n%s", plain)
	}
}

// A scan of what --per-deployable wrote checks out each component's own source: the root's entries
// no deployable builds from, and each context with the go.mod and the shared Go code it builds
// from.
func TestInitPerDeployableScopesEachScan(t *testing.T) {
	_, root, _ := initFrom(t, deployables, "--per-deployable")
	descriptor := filepath.Join(root, "draugr.saga.yaml")
	if err := loadAndCheck(descriptor); err != nil {
		t.Fatalf("validate refuses what init wrote: %v", err)
	}
	t.Chdir(root)
	got := scanTargets(t, "draugr.saga.yaml")
	if want := []string{"cmd/job,go.mod,internal", "cmd/web,go.mod,internal", "compose.yaml,deploy,tools"}; len(got) != 1 || !slices.Equal(got[root], want) {
		t.Errorf("targets = %v, want %s scoped to %v", got, root, want)
	}
}

// classify asks once per component, naming what deploys it, so the website and the job get answers
// of their own.
func TestClassifyNamesWhatDeploysEachComponent(t *testing.T) {
	got, _ := runInitIn(t, deployables, initOptions{perDeployable: true})
	path := writeSagaAt(t, t.TempDir(), "draugr.saga.yaml", got)
	var out bytes.Buffer
	answers := strings.Repeat("3\n2\n", 4)
	if err := runClassify(path, classifyOptions{}, strings.NewReader(answers), &out); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"\nComponent: shop\n  Not deployed on its own · the source no Dockerfile, Compose service or workload builds from\n  Exposure, who can reach it?\n",
		"\nComponent: web\n  Deployed by Dockerfile cmd/web/Dockerfile · Kubernetes Deployment web\n  Exposure, who can reach it?\n",
		"\nComponent: worker\n  Deployed by Compose service worker\n  Exposure, who can reach it?\n",
		"\nComponent: cache\n  Deployed by Kubernetes StatefulSet cache\n  Exposure, who can reach it?\n",
	} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("classify did not ask %q:\n%s", want, out.String())
		}
	}
	// The line comment init wrote survives the answers being written beside it.
	again := &bytes.Buffer{}
	if err := runClassify(path, classifyOptions{components: []string{"web"}}, strings.NewReader("1\n1\n"), again); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(again.String(), "Deployed by Dockerfile cmd/web/Dockerfile") {
		t.Errorf("a second classify lost what deploys web:\n%s", again.String())
	}
}

// A descriptor plain init wrote carries no such line, and classify asks as it always has.
func TestClassifyOfAPlainDescriptorNamesNothingMore(t *testing.T) {
	got, _ := runInitIn(t, deployables, initOptions{})
	path := writeSagaAt(t, t.TempDir(), "draugr.saga.yaml", got)
	var out bytes.Buffer
	if err := runClassify(path, classifyOptions{}, strings.NewReader("3\n2\n"), &out); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "\nComponent: shop\n  Exposure, who can reach it?\n") {
		t.Errorf("classify of a plain descriptor changed:\n%s", out.String())
	}
}

// Plain init and --per-directory are untouched by the flag's existence: the same tree gives the
// same descriptor it gave before, with one component and no line naming a deployable.
func TestInitWithoutTheFlagWritesNoDeployables(t *testing.T) {
	got, _ := runInitIn(t, deployables, initOptions{})
	if strings.Contains(got, "deployed by") || strings.Count(got, "\n  - name: ") != 1 {
		t.Errorf("plain init wrote per-deployable components:\n%s", got)
	}
}

// A tree with nothing to deploy writes the one component plain init writes, and says why.
func TestInitPerDeployableWithNoneSaysSo(t *testing.T) {
	got, console := runInitIn(t, map[string]string{"go.mod": "module x\n"}, initOptions{perDeployable: true})
	plain, _ := runInitIn(t, map[string]string{"go.mod": "module x\n"}, initOptions{})
	if got != plain {
		t.Errorf("with nothing deployed, --per-deployable wrote\n%s\nwant plain init's\n%s", got, plain)
	}
	if !strings.Contains(console, "  --per-deployable: no Dockerfile, Compose service with build: or Kubernetes workload found · wrote one component\n") {
		t.Errorf("init did not say why it wrote one component:\n%s", console)
	}
}

// What init could not read is said, not skipped.
func TestInitPerDeployableSaysWhatItLeftOut(t *testing.T) {
	files := map[string]string{
		"Dockerfile":   "FROM scratch\n",
		"compose.yaml": "services:\n  remote:\n    build: https://github.com/example/remote.git\n",
	}
	_, console := runInitIn(t, files, initOptions{perDeployable: true})
	if !strings.Contains(console, "  --per-deployable: compose.yaml service remote builds from https://github.com/example/remote.git, not this tree · no component written; scan that repository on its own\n") {
		t.Errorf("init did not say what it left out:\n%s", console)
	}
}

// --per-deployable and --per-directory split a tree two different ways, and a fragment is one
// component, so the flags refuse to be combined rather than one silently winning.
func TestInitPerDeployableRefusesTheOtherShapes(t *testing.T) {
	for _, other := range []string{"--per-directory", "--fragment"} {
		cmd := newInitCommand()
		cmd.SetOut(&bytes.Buffer{})
		cmd.SetErr(&bytes.Buffer{})
		cmd.SetArgs([]string{t.TempDir(), "--per-deployable", other})
		err := cmd.Execute()
		if err == nil || !strings.Contains(err.Error(), "per-deployable") {
			t.Errorf("--per-deployable %s = %v, want a refusal naming both", other, err)
		}
	}
}
