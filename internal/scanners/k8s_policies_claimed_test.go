package scanners

import (
	"context"
	"strings"
	"testing"

	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/kubernetes/fake"

	"github.com/draugr-dev/draugr/pkg/plugin"
	"github.com/draugr-dev/draugr/pkg/sarif"
)

// sharedCluster has two teams' namespaces and one nobody claims, a privileged pod and a default
// service account that mounts its token in each, and no NetworkPolicy anywhere.
func sharedCluster() kubernetes.Interface {
	privileged := func(p *corev1.Pod) {
		p.Spec.Containers[0].SecurityContext = &corev1.SecurityContext{Privileged: boolPtr(true)}
	}
	var objects []runtime.Object
	for _, ns := range []string{"payments", "web", "tools"} {
		p := pod(ns, ns+"-app", privileged)
		objects = append(objects,
			&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: ns}},
			&corev1.ServiceAccount{ObjectMeta: metav1.ObjectMeta{Name: "default", Namespace: ns}},
			&p)
	}
	objects = append(objects, &rbacv1.ClusterRoleBinding{
		ObjectMeta: metav1.ObjectMeta{Name: "ops-admin"}, RoleRef: rbacv1.RoleRef{Name: "cluster-admin"}})
	return fake.NewSimpleClientset(objects...)
}

func scanSharedCluster(t *testing.T, target plugin.KubernetesTarget) sarif.Report {
	t.Helper()
	client := sharedCluster()
	s := draugrK8sPoliciesScanner{
		info:   plugin.ScannerInfo{Name: draugrK8sPoliciesScannerName},
		client: func(string) (kubernetes.Interface, error) { return client, nil },
	}
	rep, err := s.Scan(context.Background(), target, nil)
	if err != nil {
		t.Fatal(err)
	}
	return rep
}

func resultFor(rep sarif.Report, rule string) string {
	for _, r := range rep.Results {
		if strings.HasSuffix(r.RuleID, rule) {
			return r.Message
		}
	}
	return ""
}

// An audit of the whole cluster leaves out the namespaces other components claim from its namespaced
// checks, keeps its cluster-scoped ones, and says what it left out; the namespace owner's own audit
// still finds what is in its namespace.
func TestAWholeClusterAuditLeavesOutClaimedNamespaces(t *testing.T) {
	whole := scanSharedCluster(t, plugin.KubernetesTarget{Cluster: "shared", Context: "shared",
		ExcludeNamespaces: []string{"web", "payments"}})
	for _, rule := range []string{"5.2.2", "5.1.5", "5.3.2"} {
		msg := resultFor(whole, rule)
		if !strings.Contains(msg, "tools") {
			t.Errorf("%s: %q, want the unclaimed namespace", rule, msg)
		}
		if strings.Contains(msg, "payments") || strings.Contains(msg, "web") {
			t.Errorf("%s: %q, want no claimed namespace", rule, msg)
		}
	}
	if msg := resultFor(whole, "5.1.1"); !strings.Contains(msg, "ops-admin") {
		t.Errorf("5.1.1: %q, want the cluster-scoped check still made", msg)
	}
	if got, want := provenanceField(whole, "scope"),
		"whole cluster, except namespaces payments, web, which other components claim"; got != want {
		t.Errorf("scope = %q, want %q", got, want)
	}

	owner := scanSharedCluster(t, plugin.KubernetesTarget{Cluster: "shared", Context: "shared",
		Namespaces: []string{"payments"}, ExcludeNamespaces: []string{"payments"}})
	if msg := resultFor(owner, "5.2.2"); !strings.Contains(msg, "payments") {
		t.Errorf("the owner's 5.2.2: %q, want its own pod", msg)
	}
	if got := provenanceField(owner, "scope"); got != "namespace payments" {
		t.Errorf("the owner's scope = %q", got)
	}

	alone := scanSharedCluster(t, plugin.KubernetesTarget{Cluster: "shared", Context: "shared"})
	if msg := resultFor(alone, "5.2.2"); !strings.Contains(msg, "payments") {
		t.Errorf("with nobody claiming payments, 5.2.2: %q, want it counted", msg)
	}
	if got := provenanceField(alone, "scope"); got != "whole cluster" {
		t.Errorf("scope = %q", got)
	}
}

// One namespace left out is said in the singular.
func TestScopeWithoutOneNamespace(t *testing.T) {
	if got, want := scopeWithout([]string{"payments"}),
		"whole cluster, except namespace payments, which other components claim"; got != want {
		t.Errorf("got %q, want %q", got, want)
	}
}
