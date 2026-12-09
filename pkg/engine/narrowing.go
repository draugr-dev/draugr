package engine

import (
	"fmt"
	"slices"
	"sort"

	"github.com/draugr-dev/draugr/pkg/plugin"
)

// SkippedJob is a job that was planned and then not run, because the scanner cannot answer the
// question the target asks.
//
// Recorded rather than dropped. A scanner that quietly does not run is the same thing as one that
// found nothing, and the report has no way to tell them apart. Which is the failure this whole
// codebase is built to avoid. The alternative that was tried first, refusing the descriptor, is
// worse: it makes a reader hand-write an exception to state something Draugr already knows.
type SkippedJob struct {
	Control   string
	Scanner   string
	Component string
	// Reason is a sentence a reader can act on, or decide not to.
	Reason string

	// target is what the job would have read, for the run's account of each target's outcome.
	target plugin.Target
}

// dropUnnarrowable removes jobs whose scanner always describes a whole cluster from targets that
// asked for part of one, and says which it removed.
//
// A component narrows its infrastructure surface with `namespaces` because it owns part of a
// shared cluster. Some scanners cannot honor that. Kube-bench's checks are kubectl pipelines with
// `--all-namespaces` written into them, and the Job-based ones read a node's own filesystem,
// which has no namespace. Running them anyway would file the whole cluster's findings against a
// component that claims three of its namespaces: a report that looks scoped, whose rule ids look
// scoped, and whose findings are somebody else's.
//
// So the job is not planned, exactly as a controller does not plan for an infrastructure kind it
// has no benchmark for. Declaring a cluster twice, once narrowed, once whole. Is a descriptor
// that means something, and the scanner that can only do one of those should do that one.
func dropUnnarrowable(reg *Registry, planned []PlannedJob) ([]PlannedJob, []SkippedJob) {
	var kept []PlannedJob
	var skipped []SkippedJob
	for _, pj := range planned {
		infra, ok := pj.Job.Target.(plugin.KubernetesTarget)
		if !ok || len(infra.Namespaces) == 0 {
			kept = append(kept, pj)
			continue
		}
		sc, ok := reg.Scanner(pj.Job.Scanner)
		if !ok || !sc.Info().ClusterWide {
			kept = append(kept, pj)
			continue
		}
		skipped = append(skipped, SkippedJob{
			Control:   pj.Control,
			Scanner:   pj.Job.Scanner,
			Component: pj.Component,
			target:    pj.Job.Target,
			Reason: fmt.Sprintf("audits the whole cluster and cannot be narrowed to %s",
				namespaceList(infra.Namespaces)),
		})
	}
	sort.Slice(skipped, func(i, j int) bool {
		if skipped[i].Component != skipped[j].Component {
			return skipped[i].Component < skipped[j].Component
		}
		return skipped[i].Scanner < skipped[j].Scanner
	})
	return kept, skipped
}

// excludeClaimedNamespaces gives each whole-cluster audit the namespaces other components claim on the
// same cluster, so its namespaced checks leave them out.
//
// A component that declares a cluster whole and one that claims a namespace of it both audit that
// namespace otherwise, and its pods and policies are counted twice: once for the team that owns the
// namespace and again for the one that owns the cluster, whose list then holds work that is not
// theirs. The cluster-scoped checks stay with the whole-cluster component, which is the only one that
// runs them.
//
// A claim counts only where it is checked: a job in this plan, for another component, running the
// same scanner over that namespace. A component with the control switched off, its scanner turned
// off, or left out of the run plans no such job, so its namespaces stay in the whole-cluster audit
// rather than going unchecked everywhere. Run after dropUnnarrowable, so a job dropped there claims
// nothing either. A component that declares a cluster whole and also a namespace of it has said
// twice what it audits, and that is its own call.
func excludeClaimedNamespaces(planned []PlannedJob) []PlannedJob {
	type key struct{ cluster, scanner string }
	claimed := map[key]map[string][]string{} // cluster and scanner -> component -> namespaces
	for _, pj := range planned {
		infra, ok := pj.Job.Target.(plugin.KubernetesTarget)
		if !ok || len(infra.Namespaces) == 0 {
			continue
		}
		k := key{infra.Cluster, pj.Job.Scanner}
		if claimed[k] == nil {
			claimed[k] = map[string][]string{}
		}
		claimed[k][pj.Component] = append(claimed[k][pj.Component], infra.Namespaces...)
	}
	if len(claimed) == 0 {
		return planned
	}
	out := make([]PlannedJob, len(planned))
	for i, pj := range planned {
		out[i] = pj
		infra, ok := pj.Job.Target.(plugin.KubernetesTarget)
		if !ok || len(infra.Namespaces) > 0 {
			continue
		}
		var without []string
		for component, namespaces := range claimed[key{infra.Cluster, pj.Job.Scanner}] {
			if component != pj.Component {
				without = append(without, namespaces...)
			}
		}
		if len(without) == 0 {
			continue
		}
		slices.Sort(without)
		infra.ExcludeNamespaces = slices.Compact(without)
		out[i].Job.Target = infra
	}
	return out
}

// namespaceList renders the namespaces a component claimed, so the note says what was asked for
// rather than that something was.
func namespaceList(namespaces []string) string {
	switch len(namespaces) {
	case 1:
		return "namespace " + namespaces[0]
	case 2:
		return "namespaces " + namespaces[0] + " and " + namespaces[1]
	default:
		return fmt.Sprintf("%d namespaces", len(namespaces))
	}
}
