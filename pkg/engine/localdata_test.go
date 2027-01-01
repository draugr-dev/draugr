package engine

import (
	"context"
	"sync/atomic"
	"testing"

	"github.com/draugr-dev/draugr/pkg/plugin"
	"github.com/draugr-dev/draugr/pkg/saga"
	"github.com/draugr-dev/draugr/pkg/sarif"
)

// ownDataScanner fetches data before a run unless a job names a copy of its own.
type ownDataScanner struct{ fetched *atomic.Int32 }

func (ownDataScanner) Info() plugin.ScannerInfo { return plugin.ScannerInfo{Name: "own"} }
func (ownDataScanner) Scan(context.Context, plugin.Target, plugin.Config) (sarif.Report, error) {
	return sarif.Report{Tool: "own"}, nil
}
func (s ownDataScanner) Prewarm(context.Context) error { s.fetched.Add(1); return nil }
func (ownDataScanner) ReadsLocalData(cfg plugin.Config) bool {
	own, _ := cfg["own"].(bool)
	return own
}

// ownDataController plans one job per component, which reads its own data where the component is
// named "own".
type ownDataController struct{}

func (ownDataController) Info() plugin.ControllerInfo {
	return plugin.ControllerInfo{Name: "ctl", Scope: plugin.ScopeComponent}
}
func (ownDataController) Plan(_ saga.Model, comp *saga.Component) ([]plugin.ScanJob, error) {
	return []plugin.ScanJob{{Scanner: "own", Target: plugin.ImageTarget{Ref: comp.Name},
		Config: plugin.Config{"own": comp.Name == "own"}}}, nil
}
func (ownDataController) Aggregate(reports []sarif.Report) (plugin.ControlResult, error) {
	return plugin.ControlResult{Report: sarif.Merge(reports...)}, nil
}

// A job that names its own copy needs nothing fetched, which on a runner with no egress is a wait for
// a host it cannot reach. Another job of the same scanner without one still does.
func TestPrewarmIsForJobsWithoutTheirOwnData(t *testing.T) {
	for name, tc := range map[string]struct {
		components []string
		want       int32
	}{
		"every job has its own": {[]string{"own"}, 0},
		"one job does not":      {[]string{"own", "public"}, 1},
		"none does":             {[]string{"public", "other"}, 1},
	} {
		t.Run(name, func(t *testing.T) {
			var fetched atomic.Int32
			reg := NewRegistry()
			reg.RegisterController(ownDataController{})
			reg.RegisterScanner(ownDataScanner{&fetched})
			model := saga.Model{Config: saga.Config{Controls: map[string]saga.ControllerSettings{"ctl": {"enabled": true}}}}
			for _, c := range tc.components {
				model.Components = append(model.Components, saga.Component{Name: c})
			}
			if _, err := New(reg).Run(context.Background(), model); err != nil {
				t.Fatal(err)
			}
			if got := fetched.Load(); got != tc.want {
				t.Errorf("fetched %d times, want %d", got, tc.want)
			}
		})
	}
}
