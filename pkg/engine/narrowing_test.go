package engine

import (
	"context"
	"strings"
	"sync"
	"testing"

	"github.com/draugr-dev/draugr/pkg/plugin"
	"github.com/draugr-dev/draugr/pkg/saga"
	"github.com/draugr-dev/draugr/pkg/sarif"
)

// stubNarrowScanner declares a capability and never scans; dropUnnarrowable only reads Info.
type stubNarrowScanner struct{ info plugin.ScannerInfo }

func (s stubNarrowScanner) Info() plugin.ScannerInfo { return s.info }
func (stubNarrowScanner) Scan(context.Context, plugin.Target, plugin.Config) (sarif.Report, error) {
	return sarif.Report{}, nil
}

// narrowingRegistry holds one scanner that always describes a whole cluster and one that does not,
// which is the only arrangement where dropping the wrong one is visible.
func narrowingRegistry(t *testing.T) *Registry {
	t.Helper()
	reg := NewRegistry()
	reg.RegisterScanner(stubNarrowScanner{info: plugin.ScannerInfo{
		Name: "whole-cluster-only", Controls: []string{"kubernetes"},
		TargetKinds: []plugin.TargetKind{plugin.TargetKubernetes}, ClusterWide: true,
	}})
	reg.RegisterScanner(stubNarrowScanner{info: plugin.ScannerInfo{
		Name: "api-reader", Controls: []string{"kubernetes"},
		TargetKinds: []plugin.TargetKind{plugin.TargetKubernetes},
	}})
	return reg
}

func infraJob(scanner, component string, namespaces ...string) PlannedJob {
	return PlannedJob{
		Control:   "kubernetes",
		Component: component,
		Job: plugin.ScanJob{
			Scanner: scanner,
			Target:  plugin.KubernetesTarget{Cluster: "prod", Context: "prod", Namespaces: namespaces},
		},
	}
}

// A scanner that can only describe a whole cluster does not run against a component that claimed
// part of one. Refusing the descriptor instead makes a reader hand-write an exception stating
// something Draugr already knows, and running it anyway files the whole cluster's findings against
// a component that owns three of its namespaces.
//
// Two components, because one proves nothing: the same cluster declared twice, once narrowed, once
// whole. Is the shape this appears in, and a filter that answered per descriptor rather than per
// job would take the scanner away from the component entitled to it.
func TestDropUnnarrowableKeepsTheComponentThatClaimedTheWholeCluster(t *testing.T) {
	reg := narrowingRegistry(t)
	planned := []PlannedJob{
		infraJob("api-reader", "team-a", "team-a"),
		infraJob("whole-cluster-only", "team-a", "team-a"),
		infraJob("api-reader", "prod"),
		infraJob("whole-cluster-only", "prod"),
	}
	kept, skipped := dropUnnarrowable(reg, planned)

	var keptDesc []string
	for _, pj := range kept {
		keptDesc = append(keptDesc, pj.Component+"/"+pj.Job.Scanner)
	}
	want := "team-a/api-reader prod/api-reader prod/whole-cluster-only"
	if got := strings.Join(keptDesc, " "); got != want {
		t.Errorf("kept %q, want %q", got, want)
	}
	if len(skipped) != 1 {
		t.Fatalf("expected one skip, got %d: %+v", len(skipped), skipped)
	}
	if skipped[0].Component != "team-a" || skipped[0].Scanner != "whole-cluster-only" {
		t.Errorf("wrong job skipped: %+v", skipped[0])
	}
	// The note has to say what was asked for, or a reader cannot tell whether it mattered.
	if !strings.Contains(skipped[0].Reason, "namespace team-a") {
		t.Errorf("the reason should name the scope that was asked for: %q", skipped[0].Reason)
	}
}

// A target that narrowed nothing is served by every scanner, and a scanner that can narrow is
// never dropped. Both directions, because dropping too much is the failure that looks like a pass.
func TestDropUnnarrowableLeavesEverythingElseAlone(t *testing.T) {
	reg := narrowingRegistry(t)
	planned := []PlannedJob{
		infraJob("whole-cluster-only", "prod"),
		infraJob("api-reader", "team-a", "team-a"),
		{Control: "sca", Component: "app", Job: plugin.ScanJob{
			Scanner: "api-reader", Target: plugin.RepositoryTarget{URL: "."}}},
	}
	kept, skipped := dropUnnarrowable(reg, planned)
	if len(kept) != len(planned) || len(skipped) != 0 {
		t.Errorf("kept %d of %d and skipped %d; nothing here can be narrowed wrongly",
			len(kept), len(planned), len(skipped))
	}
}

// An unregistered scanner cannot be asked what it can do, and guessing would drop a job on no
// evidence. It is kept, and the scan reports the missing scanner in its own terms.
func TestDropUnnarrowableKeepsAJobItCannotAskAbout(t *testing.T) {
	kept, skipped := dropUnnarrowable(NewRegistry(), []PlannedJob{infraJob("gone", "team-a", "team-a")})
	if len(kept) != 1 || len(skipped) != 0 {
		t.Errorf("kept %d, skipped %d: an unknown scanner is not evidence of anything", len(kept), len(skipped))
	}
}

func TestNamespaceListReadsAsAScope(t *testing.T) {
	for _, tc := range []struct {
		in   []string
		want string
	}{
		{[]string{"a"}, "namespace a"},
		{[]string{"a", "b"}, "namespaces a and b"},
		{[]string{"a", "b", "c"}, "3 namespaces"},
	} {
		if got := namespaceList(tc.in); got != tc.want {
			t.Errorf("namespaceList(%v) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func excluded(pj PlannedJob) string {
	return strings.Join(pj.Job.Target.(plugin.KubernetesTarget).ExcludeNamespaces, ",")
}

// A whole-cluster audit leaves out what other components on the cluster claim, and nothing else: not
// a namespace its own component claims, not one claimed on another cluster, and nothing for an audit
// that is itself narrowed.
func TestAWholeClusterAuditLeavesOutWhatOtherComponentsClaim(t *testing.T) {
	staging := infraJob("api-reader", "staging-web", "web")
	staging.Job.Target = plugin.KubernetesTarget{Cluster: "staging", Context: "staging", Namespaces: []string{"web"}}
	planned := []PlannedJob{
		infraJob("api-reader", "payments", "payments", "ledger"),
		infraJob("api-reader", "web", "web", "payments"),
		infraJob("api-reader", "platform", "platform-tools"),
		infraJob("api-reader", "platform"),
		infraJob("whole-cluster-only", "platform"),
		staging,
	}
	out := excludeClaimedNamespaces(planned)

	if got, want := excluded(out[3]), "ledger,payments,web"; got != want {
		t.Errorf("the whole-cluster audit leaves out %q, want %q", got, want)
	}
	if got := excluded(out[4]); got != "" {
		t.Errorf("no other component runs whole-cluster-only on a namespace, so nothing is checked "+
			"elsewhere and nothing may be left out; got %q", got)
	}
	for _, i := range []int{0, 1, 2, 5} {
		if got := excluded(out[i]); got != "" {
			t.Errorf("job %d is narrowed and leaves out %q, want nothing", i, got)
		}
	}
	if got := excluded(planned[3]); got != "" {
		t.Errorf("the caller's plan was changed: %q", got)
	}
}

// With no component claiming part of a cluster, the plan comes back as it went in.
func TestNothingClaimedLeavesThePlanAlone(t *testing.T) {
	planned := []PlannedJob{infraJob("api-reader", "prod"),
		{Control: "sca", Component: "app", Job: plugin.ScanJob{Scanner: "x", Target: plugin.RepositoryTarget{URL: "."}}}}
	out := excludeClaimedNamespaces(planned)
	if excluded(out[0]) != "" {
		t.Errorf("leaves out %q with nothing claimed", excluded(out[0]))
	}
}

// clusterController plans one job per cluster entry of a component, as the kubernetes control does.
type clusterController struct{ scanner string }

func (clusterController) Info() plugin.ControllerInfo {
	return plugin.ControllerInfo{Name: "kubernetes", Scope: plugin.ScopeComponent}
}

func (c clusterController) Plan(_ saga.Model, comp *saga.Component) ([]plugin.ScanJob, error) {
	var jobs []plugin.ScanJob
	for _, ref := range comp.Kubernetes {
		jobs = append(jobs, plugin.ScanJob{Scanner: c.scanner, Target: plugin.KubernetesTarget{
			Cluster: ref.Cluster, Context: ref.Cluster, Namespaces: ref.Namespaces}})
	}
	return jobs, nil
}

func (clusterController) Aggregate(reports []sarif.Report) (plugin.ControlResult, error) {
	return plugin.ControlResult{Control: "kubernetes", Report: sarif.Merge(reports...)}, nil
}

// targetRecorder keeps every Kubernetes target it is asked to scan.
type targetRecorder struct {
	mu      sync.Mutex
	targets []plugin.KubernetesTarget
}

func (*targetRecorder) Info() plugin.ScannerInfo {
	return plugin.ScannerInfo{Name: "api-reader", TargetKinds: []plugin.TargetKind{plugin.TargetKubernetes}}
}

func (r *targetRecorder) Scan(_ context.Context, target plugin.Target, _ plugin.Config) (sarif.Report, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.targets = append(r.targets, target.(plugin.KubernetesTarget))
	return sarif.Report{Tool: "api-reader"}, nil
}

// A namespace claimed by a component that does not run the control is not checked anywhere else, so
// the whole-cluster audit keeps it. Through the whole run, because whether a claim is checked is
// decided by what gets planned.
func TestANamespaceWhoseOwnerDoesNotScanStaysInTheWholeClusterAudit(t *testing.T) {
	reg := NewRegistry()
	reg.RegisterController(clusterController{scanner: "api-reader"})
	rec := &targetRecorder{}
	reg.RegisterScanner(rec)
	m := saga.Model{
		Release: saga.Release{Version: "1"},
		Config:  saga.Config{Controls: map[string]saga.ControllerSettings{"kubernetes": {"enabled": true}}},
		Components: []saga.Component{
			{Name: "payments", Kubernetes: []saga.ClusterRef{{Cluster: "prod", Namespaces: []string{"payments"}}},
				Controls: map[string]saga.ControllerSettings{"kubernetes": {"enabled": false}}},
			{Name: "web", Kubernetes: []saga.ClusterRef{{Cluster: "prod", Namespaces: []string{"web"}}}},
			{Name: "platform", Kubernetes: []saga.ClusterRef{{Cluster: "prod"}}},
		},
	}
	if _, err := New(reg).Run(context.Background(), m); err != nil {
		t.Fatal(err)
	}
	var whole []string
	for _, tg := range rec.targets {
		if len(tg.Namespaces) == 0 {
			whole = append(whole, strings.Join(tg.ExcludeNamespaces, ","))
		}
	}
	if len(whole) != 1 || whole[0] != "web" {
		t.Errorf("the whole-cluster audit left out %q, want only web: payments' owner has the control off", whole)
	}
}
