package engine

import (
	"slices"
	"testing"

	"github.com/draugr-dev/draugr/pkg/plugin"
	"github.com/draugr-dev/draugr/pkg/saga"
	"github.com/draugr-dev/draugr/pkg/sarif"
)

// goFinding is a Go dependency finding in a go.mod, as trivy-fs reports it.
func goFinding(repo, path, module, version string) sarif.Result {
	return sarif.Result{
		Tool: "trivy-fs", RuleID: "GHSA-xxxx-" + module, Level: sarif.LevelError, Priority: "P1",
		Control: "sca", Component: "api", Repository: repo,
		Location: sarif.Location{URI: path},
		Package:  &sarif.Package{Name: module, Version: version, PURL: "pkg:golang/" + module + "@" + version},
	}
}

// rootOf is the inventory entry trivy-fs writes for a go.mod's own module.
func rootOf(repo, path, module string) sarif.InventoryPackage {
	return sarif.InventoryPackage{PURL: "pkg:golang/" + module, Component: "api", Repository: repo, Path: path, Root: true}
}

// imageWith is what the image scan read of one image.
func imageWith(ref string, bins ...sarif.Binary) sarif.ImageContents {
	return sarif.ImageContents{Image: ref, Component: "api", Scanner: "trivy", Binaries: bins}
}

// binary is a Go binary built from root and linked with each of mods, given as name@version.
func binary(path, root string, mods ...string) sarif.Binary {
	b := sarif.Binary{Path: path}
	if root != "" {
		b.Root = "pkg:golang/" + root + "@v1.0.0"
	}
	for _, m := range mods {
		b.Packages = append(b.Packages, "pkg:golang/"+m)
	}
	return b
}

// apiModel declares the component api with the given images, and declares them everything it
// ships, so a finding no binary in them installs is lowered.
func apiModel(images ...string) saga.Model {
	comp := saga.Component{Name: "api", Ships: saga.ShipsImages}
	for _, img := range images {
		comp.Images = append(comp.Images, saga.Image{Image: img})
	}
	return saga.Model{Components: []saga.Component{comp}}
}

// shippedEngine ranks a finding one band lower where its shipped verdict says not installed, which is
// what scanpolicy does, so these tests read what applyShipped decided and that it ranked again.
func shippedEngine() *Engine {
	return &Engine{prioritize: func(_ string, _ saga.Exposure, _ saga.Criticality, res sarif.Result) Priority {
		if res.Shipped.RankAt(sarif.SeverityHigh) != sarif.SeverityHigh {
			return Priority{Band: "P2", ShippedAs: sarif.SeverityMedium}
		}
		return Priority{Band: "P1"}
	}}
}

// runShipped applies the pairing to the findings, with the inventory and images given, and returns
// the findings as they came out.
func runShipped(model saga.Model, findings []sarif.Result, inventory []sarif.InventoryPackage, images ...sarif.ImageContents) []sarif.Result {
	ctrls := map[string]plugin.ControlResult{
		"sca":    {Control: "sca", Report: sarif.Report{Results: findings, Inventory: inventory}},
		"images": {Control: "images", Report: sarif.Report{Images: images}},
	}
	shippedEngine().applyShipped(ctrls, model)
	return ctrls["sca"].Report.Results
}

func TestAFindingABinaryInstallsKeepsItsRankAndNamesTheBinary(t *testing.T) {
	// The issue's first case: two images, one installing the lockfile's version and one not. The
	// finding is about what ships, so it stays where it is and says where it ships.
	got := runShipped(apiModel("app:1", "worker:1"),
		[]sarif.Result{goFinding("repo-a", "go.mod", "golang.org/x/text", "v0.3.0")},
		[]sarif.InventoryPackage{rootOf("repo-a", "go.mod", "example.com/api")},
		imageWith("app:1", binary("usr/local/bin/app", "example.com/api", "golang.org/x/text@v0.3.0")),
		imageWith("worker:1", binary("usr/local/bin/worker", "example.com/api", "golang.org/x/text@v0.9.0")),
	)[0]
	if got.Shipped == nil || got.Shipped.State != sarif.ShippedInstalled {
		t.Fatalf("shipped = %+v, want installed", got.Shipped)
	}
	if got.Priority != "P1" || got.Shipped.RankedAs != "" {
		t.Errorf("priority %q rankedAs %q: a finding a binary installs must keep its rank", got.Priority, got.Shipped.RankedAs)
	}
	want := []sarif.ShippedBinary{
		{Image: "app:1", Path: "usr/local/bin/app", Version: "v0.3.0"},
		{Image: "worker:1", Path: "usr/local/bin/worker", Version: "v0.9.0"},
	}
	if !slices.Equal(got.Shipped.Binaries, want) {
		t.Errorf("binaries = %+v, want %+v", got.Shipped.Binaries, want)
	}
}

func TestAFindingNoBinaryInstallsDropsOneBandAndNamesEveryBinary(t *testing.T) {
	// The second case: neither image installs the version, one installing another and one none.
	got := runShipped(apiModel("app:1", "worker:1"),
		[]sarif.Result{goFinding("repo-a", "go.mod", "golang.org/x/text", "v0.3.0")},
		[]sarif.InventoryPackage{rootOf("repo-a", "go.mod", "example.com/api")},
		imageWith("app:1", binary("usr/local/bin/app", "example.com/api", "golang.org/x/text@v0.9.0")),
		imageWith("worker:1", binary("usr/local/bin/worker", "example.com/api", "golang.org/x/net@v0.1.0")),
	)[0]
	if got.Shipped == nil || got.Shipped.State != sarif.ShippedAbsent {
		t.Fatalf("shipped = %+v, want not-installed", got.Shipped)
	}
	if got.Priority != "P2" || got.Shipped.RankedAs != sarif.SeverityMedium {
		t.Errorf("priority %q rankedAs %q, want P2 ranked as medium", got.Priority, got.Shipped.RankedAs)
	}
	if len(got.Shipped.Binaries) != 2 || got.Shipped.Binaries[1].Version != "" {
		t.Errorf("binaries = %+v, want both, the worker installing none", got.Shipped.Binaries)
	}
}

func TestAnUnreadImageMovesNothingAndIsNamed(t *testing.T) {
	// The third case: the image that could hold a binary installing the version was not read.
	got := runShipped(apiModel("app:1", "worker:1"),
		[]sarif.Result{goFinding("repo-a", "go.mod", "golang.org/x/text", "v0.3.0")},
		[]sarif.InventoryPackage{rootOf("repo-a", "go.mod", "example.com/api")},
		imageWith("app:1", binary("usr/local/bin/app", "example.com/api", "golang.org/x/text@v0.9.0")),
	)[0]
	if got.Shipped == nil || got.Shipped.State != sarif.ShippedUnknown {
		t.Fatalf("shipped = %+v, want unknown", got.Shipped)
	}
	if got.Priority != "P1" {
		t.Errorf("priority = %q, an unread image must leave the rank alone", got.Priority)
	}
	if !slices.Equal(got.Shipped.Unread, []string{"worker:1"}) {
		t.Errorf("unread = %v, want worker:1", got.Shipped.Unread)
	}
}

func TestEachRepositoryIsPairedWithItsOwnModule(t *testing.T) {
	// Two repositories in one component, each with a go.mod at the same path. Keyed on the component
	// alone the two would share one module, and the second repository's finding would be compared
	// with binaries built from the first.
	findings := []sarif.Result{
		goFinding("repo-a", "go.mod", "golang.org/x/text", "v0.3.0"),
		goFinding("repo-b", "go.mod", "golang.org/x/text", "v0.3.0"),
	}
	got := runShipped(apiModel("app:1"), findings,
		[]sarif.InventoryPackage{rootOf("repo-a", "go.mod", "example.com/api"), rootOf("repo-b", "go.mod", "example.com/cli")},
		imageWith("app:1", binary("usr/local/bin/app", "example.com/api", "golang.org/x/text@v0.9.0")),
	)
	if got[0].Shipped == nil || got[0].Shipped.State != sarif.ShippedAbsent {
		t.Errorf("repo-a: shipped = %+v, want not-installed", got[0].Shipped)
	}
	if got[1].Shipped != nil || got[1].Priority != "P1" {
		t.Errorf("repo-b: shipped = %+v, priority %q; no binary was built from its module", got[1].Shipped, got[1].Priority)
	}
}

func TestALibraryGoModPairsWithNoBinary(t *testing.T) {
	// moby's client/go.mod declares github.com/moby/moby/client, which dockerd installs as a
	// dependency at a newer version. It is the root of no binary, so its finding is about code other
	// programs build, and stays where it is.
	got := runShipped(apiModel("docker:dind"),
		[]sarif.Result{goFinding("moby", "client/go.mod", "go.opentelemetry.io/otel", "v1.35.0")},
		[]sarif.InventoryPackage{
			rootOf("moby", "go.mod", "github.com/moby/moby/v2"),
			rootOf("moby", "client/go.mod", "github.com/moby/moby/client"),
		},
		imageWith("docker:dind", binary("usr/local/bin/dockerd", "github.com/moby/moby/v2",
			"go.opentelemetry.io/otel@v1.46.0", "github.com/moby/moby/client@v0.6.3")),
	)[0]
	if got.Shipped != nil || got.Priority != "P1" {
		t.Errorf("shipped = %+v, priority %q; a library's go.mod must pair with nothing", got.Shipped, got.Priority)
	}
}

func TestABinaryWithNoRootPairsWithNothing(t *testing.T) {
	// A binary whose build information names no module is compared with no go.mod, rather than
	// paired on the packages it shares with one.
	got := runShipped(apiModel("app:1"),
		[]sarif.Result{goFinding("repo-a", "go.mod", "golang.org/x/text", "v0.3.0")},
		[]sarif.InventoryPackage{rootOf("repo-a", "go.mod", "example.com/api")},
		imageWith("app:1", binary("usr/local/bin/app", "", "golang.org/x/text@v0.9.0")),
	)[0]
	if got.Shipped != nil {
		t.Errorf("shipped = %+v, want none from a binary with no root", got.Shipped)
	}
}

func TestPairingIgnoresCaseAndTheVersionPrefix(t *testing.T) {
	// Trivy lowercases a Go module's path in a package URL and Grype keeps its case, and a scanner may
	// drop the v. Neither makes a version that ships read as one that does not.
	f := goFinding("repo-a", "go.mod", "github.com/Azure/go-ntlmssp", "0.3.0")
	got := runShipped(apiModel("app:1"), []sarif.Result{f},
		[]sarif.InventoryPackage{rootOf("repo-a", "go.mod", "example.com/API")},
		imageWith("app:1", binary("usr/local/bin/app", "example.com/api", "github.com/azure/go-ntlmssp@v0.3.0")),
	)[0]
	if got.Shipped == nil || got.Shipped.State != sarif.ShippedInstalled {
		t.Errorf("shipped = %+v, want installed", got.Shipped)
	}
}

func TestOnlyGoFindingsWithAVersionArePaired(t *testing.T) {
	// A Python lockfile's finding is left as it was, and so is a Go finding with no version, which
	// cannot be compared with one installed.
	py := sarif.Result{Control: "sca", Component: "api", Repository: "repo-a", Priority: "P1",
		Location: sarif.Location{URI: "requirements.txt"},
		Package:  &sarif.Package{Name: "flask", Version: "0.12", PURL: "pkg:pypi/flask@0.12"}}
	unversioned := goFinding("repo-a", "go.mod", "golang.org/x/text", "")
	unversioned.Package.PURL = "pkg:golang/golang.org/x/text"
	got := runShipped(apiModel("app:1"), []sarif.Result{py, unversioned},
		[]sarif.InventoryPackage{rootOf("repo-a", "go.mod", "example.com/api")},
		imageWith("app:1", binary("usr/local/bin/app", "example.com/api")),
	)
	for _, res := range got {
		if res.Shipped != nil {
			t.Errorf("%s: shipped = %+v, want none", res.Package.Name, res.Shipped)
		}
	}
}

func TestNothingIsPairedWithoutImagesOrModules(t *testing.T) {
	f := goFinding("repo-a", "go.mod", "golang.org/x/text", "v0.3.0")
	if got := runShipped(apiModel("app:1"), []sarif.Result{f}, nil,
		imageWith("app:1", binary("usr/local/bin/app", "example.com/api"))); got[0].Shipped != nil {
		t.Errorf("shipped = %+v with no module read", got[0].Shipped)
	}
	if got := runShipped(apiModel(), []sarif.Result{f},
		[]sarif.InventoryPackage{rootOf("repo-a", "go.mod", "example.com/api")}); got[0].Shipped != nil {
		t.Errorf("shipped = %+v with no image read", got[0].Shipped)
	}
	// A finding stamped with a component the descriptor does not declare.
	other := f
	other.Component = "gone"
	inv := rootOf("repo-a", "go.mod", "example.com/api")
	inv.Component = "gone"
	img := imageWith("app:1", binary("usr/local/bin/app", "example.com/api"))
	img.Component = "gone"
	if got := runShipped(apiModel("app:1"), []sarif.Result{other}, []sarif.InventoryPackage{inv}, img); got[0].Shipped != nil {
		t.Errorf("shipped = %+v for a component the descriptor does not declare", got[0].Shipped)
	}
}

func TestStampJobFieldsNamesTheImagesComponent(t *testing.T) {
	// A cached image report is shared by every component that declares the image, so each copy
	// carries its own component and the shared one is left alone.
	shared := sarif.Report{Images: []sarif.ImageContents{{Image: "app:1"}}}
	e := &Engine{}
	got := e.stampJobFields(shared, PlannedJob{Component: "api", Job: plugin.ScanJob{Target: plugin.ImageTarget{Ref: "app:1"}}})
	if got.Images[0].Component != "api" {
		t.Errorf("component = %q, want api", got.Images[0].Component)
	}
	if shared.Images[0].Component != "" {
		t.Error("the shared report was changed")
	}
}

// Two components with the same finding and the same images, one declaring `ships: images` and one
// not. Both record what the binaries install, and only the one that declared its images everything
// it ships is lowered: the other may ship a program in no image, which an image scan cannot see.
func TestOnlyAComponentThatDeclaresItsImagesCompleteIsLowered(t *testing.T) {
	finding := func(comp string) sarif.Result {
		f := goFinding("repo-"+comp, "go.mod", "golang.org/x/text", "v0.3.0")
		f.Component = comp
		return f
	}
	root := func(comp string) sarif.InventoryPackage {
		p := rootOf("repo-"+comp, "go.mod", "example.com/"+comp)
		p.Component = comp
		return p
	}
	image := func(comp string) sarif.ImageContents {
		c := imageWith(comp+":1", binary("usr/local/bin/"+comp, "example.com/"+comp, "golang.org/x/text@v0.9.0"))
		c.Component = comp
		return c
	}
	model := saga.Model{Components: []saga.Component{
		{Name: "api", Ships: saga.ShipsImages, Images: []saga.Image{{Image: "api:1"}}},
		{Name: "cli", Images: []saga.Image{{Image: "cli:1"}}},
	}}
	got := runShipped(model,
		[]sarif.Result{finding("api"), finding("cli")},
		[]sarif.InventoryPackage{root("api"), root("cli")},
		image("api"), image("cli"))
	api, cli := got[0], got[1]
	if api.Shipped == nil || api.Shipped.State != sarif.ShippedAbsent || !api.Shipped.Complete {
		t.Fatalf("api shipped = %+v, want not-installed and complete", api.Shipped)
	}
	if api.Priority != "P2" || api.Shipped.RankedAs != sarif.SeverityMedium {
		t.Errorf("api: priority %q rankedAs %q, want P2 ranked as medium", api.Priority, api.Shipped.RankedAs)
	}
	if cli.Shipped == nil || cli.Shipped.State != sarif.ShippedAbsent || cli.Shipped.Complete {
		t.Fatalf("cli shipped = %+v, want not-installed and not complete", cli.Shipped)
	}
	if cli.Priority != "P1" || cli.Shipped.RankedAs != "" {
		t.Errorf("cli: priority %q rankedAs %q, a component that did not declare its images complete must keep its rank", cli.Priority, cli.Shipped.RankedAs)
	}
	if len(cli.Shipped.Binaries) != 1 || cli.Shipped.Binaries[0].Version != "v0.9.0" {
		t.Errorf("cli binaries = %+v, the comparison is still recorded", cli.Shipped.Binaries)
	}
}

// A scanner that names only the programs its findings are about says nothing of the others.
func TestAListOfMatchedProgramsDecidesNothingAboutWhatShips(t *testing.T) {
	partial := imageWith("app:1", binary("usr/local/bin/app", "example.com/api", "golang.org/x/net@v0.1.0"))
	partial.Matched = true
	got := runShipped(apiModel("app:1"),
		[]sarif.Result{goFinding("repo-a", "go.mod", "golang.org/x/text", "v0.3.0")},
		[]sarif.InventoryPackage{rootOf("repo-a", "go.mod", "example.com/api")}, partial)[0]
	if got.Shipped != nil {
		t.Errorf("shipped = %+v, want no verdict", got.Shipped)
	}
}
