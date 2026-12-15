package scanners

import (
	"context"
	"slices"
	"strings"

	corev1 "k8s.io/api/core/v1"

	"github.com/draugr-dev/draugr/pkg/sarif"
)

// claimedNamespacesKey carries, on an audit of the whole cluster, the namespaces other components on
// the cluster claim (plugin.KubernetesTarget.ExcludeNamespaces).
type claimedNamespacesKey struct{}

// withClaimedNamespaces records the namespaces a whole-cluster audit leaves out of its namespaced
// reads. None leaves ctx as it is.
func withClaimedNamespaces(ctx context.Context, namespaces []string) context.Context {
	if len(namespaces) == 0 {
		return ctx
	}
	set := make(map[string]bool, len(namespaces))
	for _, ns := range namespaces {
		set[ns] = true
	}
	return context.WithValue(ctx, claimedNamespacesKey{}, set)
}

// unclaimed is items without those in a namespace another component claims, a Namespace by its own
// name and any other object by the namespace it is in. Cluster-scoped objects are kept.
func unclaimed[T any](ctx context.Context, items []T) []T {
	claimed, _ := ctx.Value(claimedNamespacesKey{}).(map[string]bool)
	if len(claimed) == 0 {
		return items
	}
	kept := make([]T, 0, len(items))
	for i := range items {
		var ns string
		switch o := any(&items[i]).(type) {
		case *corev1.Namespace:
			ns = o.Name
		case interface{ GetNamespace() string }:
			ns = o.GetNamespace()
		}
		if !claimed[ns] {
			kept = append(kept, items[i])
		}
	}
	return kept
}

// scopeWithout describes an audit of the whole cluster that left out namespaces other components
// claim, so a reader of a finding located at the cluster knows those namespaces are counted elsewhere.
func scopeWithout(namespaces []string) string {
	ns := slices.Clone(namespaces)
	slices.Sort(ns)
	noun := "namespace"
	if len(ns) > 1 {
		noun = "namespaces"
	}
	return "whole cluster, except " + noun + " " + strings.Join(ns, ", ") + ", which other components claim"
}

// setScope replaces the scope a report's provenance records.
func setScope(report *sarif.Report, scope string) {
	for i := range report.Provenance {
		for j := range report.Provenance[i].Fields {
			if report.Provenance[i].Fields[j].Key == "scope" {
				report.Provenance[i].Fields[j].Value = scope
			}
		}
	}
}
