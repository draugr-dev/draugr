package cli

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/draugr-dev/draugr/internal/git"
	"github.com/draugr-dev/draugr/pkg/engine"
	"github.com/draugr-dev/draugr/pkg/plugin"
	"github.com/draugr-dev/draugr/pkg/saga"
	"github.com/draugr-dev/draugr/pkg/sarif"
)

// moduleFiles is the Go code of the deployables fixture a whole-module scanner reports a finding in.
var moduleFiles = []string{"cmd/web/main.go", "cmd/job/main.go", "internal/store/store.go"}

// wholeModule plans one job per repository of each component, as the sast control does, against a
// working tree, and stands in for gosec: a scanner of whole Go modules that reports a finding in
// each file of moduleFiles its checkout holds.
type wholeModule struct{}

func (wholeModule) Info() plugin.ControllerInfo {
	return plugin.ControllerInfo{Name: "sast", Scope: plugin.ScopeComponent}
}

func (wholeModule) Plan(_ saga.Model, comp *saga.Component) ([]plugin.ScanJob, error) {
	if comp == nil {
		return nil, nil
	}
	var jobs []plugin.ScanJob
	for _, r := range comp.Repositories {
		jobs = append(jobs, plugin.ScanJob{Scanner: "module", Target: plugin.RepositoryTarget{
			URL: r.URL, Paths: r.Paths, Ignore: r.Ignore, WorkingTree: true,
		}})
	}
	return jobs, nil
}

func (wholeModule) Aggregate(reports []sarif.Report) (plugin.ControlResult, error) {
	return plugin.ControlResult{Control: "sast", Report: sarif.Merge(reports...)}, nil
}

type wholeModuleScanner struct{}

func (wholeModuleScanner) Info() plugin.ScannerInfo {
	return plugin.ScannerInfo{Name: "module", ModuleManifest: "go.mod"}
}

func (wholeModuleScanner) Scan(_ context.Context, target plugin.Target, _ plugin.Config) (sarif.Report, error) {
	repo := target.(plugin.RepositoryTarget)
	scope := git.Scope{Paths: repo.Paths, Ignore: repo.Ignore}
	var results []sarif.Result
	for _, f := range moduleFiles {
		if scope.Contains(f) {
			results = append(results, sarif.Result{RuleID: "G304", Level: sarif.LevelWarning, Location: sarif.Location{URI: f}})
		}
	}
	return sarif.Report{Tool: "module", Results: results}, nil
}

// A finding in Go code two deployables build from and no deployable's build context holds, the
// shared internal/store, goes to both deployables, so each ranks it by its own answers. On the root
// component it would rank by the root's answer, which says nothing about the public website that
// runs the code.
func TestInitPerDeployableGivesSharedGoCodeToEveryDeployableBuildingIt(t *testing.T) {
	root := gitRepo(t)
	files := map[string]string{"internal/store/store.go": "package store\n"}
	for k, v := range deployables {
		files[k] = v
	}
	layout(t, root, files)
	out := filepath.Join(root, "draugr.saga.yaml")
	if err := runInit(root, initOptions{perDeployable: true, output: out}, &bytes.Buffer{}); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(out) // #nosec G304 -- the test's own file
	if err != nil {
		t.Fatal(err)
	}
	m, err := saga.Load(data)
	if err != nil {
		t.Fatal(err)
	}
	m.Config.Controls = map[string]saga.ControllerSettings{"sast": {"enabled": true}}
	t.Chdir(root)

	reg := engine.NewRegistry()
	reg.RegisterController(wholeModule{})
	reg.RegisterScanner(wholeModuleScanner{})
	res, err := engine.New(reg, engine.WithModuleResolver(git.ModuleRoots)).Run(context.Background(), *m)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string][]string{}
	for _, r := range res.Controls["sast"].Report.Results {
		if r.Location.URI == "internal/store/store.go" {
			got["internal/store/store.go"] = append(got["internal/store/store.go"], r.Component)
		}
	}
	owners := got["internal/store/store.go"]
	slices.Sort(owners)
	if want := []string{"web", "worker"}; !slices.Equal(owners, want) {
		t.Errorf("internal/store/store.go's finding went to %q, want %q\n%s", owners, want, data)
	}
}
