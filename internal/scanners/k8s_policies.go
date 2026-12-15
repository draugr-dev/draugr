package scanners

import (
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"sort"
	"strings"

	authzv1 "k8s.io/api/authorization/v1"
	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	"k8s.io/apimachinery/pkg/api/equality"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"

	"github.com/draugr-dev/draugr/pkg/plugin"
	"github.com/draugr-dev/draugr/pkg/sarif"
)

// draugrK8sPoliciesScannerName identifies the native reader of the CIS policies section.
const draugrK8sPoliciesScannerName = "draugr-k8s-policies"

// draugrK8sPoliciesScanner evaluates the CIS Kubernetes Benchmark's policies section against the
// Kubernetes API directly, instead of shelling out to kube-bench.
//
// The section is the part of the benchmark that can be answered without standing on a node, and
// kube-bench answers it by running a shell pipeline per check, several of them once per pod.
// Against a shared cluster of 78 namespaces a single pass takes tens of minutes, because the cost
// is a subprocess and a fresh credential exchange per object rather than the query itself.
//
// The same questions are a handful of List calls. That is the immediate reason for this scanner,
// but not the interesting one: a check expressed in Go can decide things a `kubectl | jq` pipeline
// cannot, and it can be scoped to the namespaces a team actually owns. Which is impossible through
// kube-bench, whose queries carry --all-namespaces inside the config.
type draugrK8sPoliciesScanner struct {
	info plugin.ScannerInfo
	// client builds a Kubernetes client for a context; injectable for tests.
	client func(kubeCtx string) (kubernetes.Interface, error)
}

// NewK8sPolicies returns a Scanner that reads the CIS policies section through the Kubernetes API.
func NewK8sPolicies() plugin.Scanner {
	return draugrK8sPoliciesScanner{
		info: plugin.ScannerInfo{
			Name:   draugrK8sPoliciesScannerName,
			Origin: plugin.OriginDraugr,
			// No Binary: this scanner is the tool. Nothing to install, and nothing for
			// `draugr doctor` to report missing.
			Controls:     []string{"kubernetes"},
			TargetKinds:  []plugin.TargetKind{plugin.TargetKubernetes},
			ConfigSchema: json.RawMessage(noScannerOptions),
		},
		client: clientForContext,
	}
}

// Info describes the scanner.
func (s draugrK8sPoliciesScanner) Info() plugin.ScannerInfo { return s.info }

// CacheVersion ties cached results to this binary (implements plugin.CacheVersioner).
//
// The CIS checks are implemented natively against a catalog that ships with Draugr, so the
// catalog's version is Draugr's. A cluster that has not changed can still get a different
// answer after an upgrade that adds a control, and the cache must not hide that.
func (s draugrK8sPoliciesScanner) CacheVersion(context.Context) string {
	return draugrCacheVersion() + ";cis@" + cisCatalogVersion
}

// Scan evaluates the policies section against the cluster the target names.
//
// Every check in the section is answered. The ones implemented here get a verdict from the
// cluster's actual state; the rest are reported as requiring a human, which is what CIS says
// about them and what kube-bench reports too. A partially implemented scanner that omitted the
// rest would return a shorter, cleaner report that quietly means less.
func (s draugrK8sPoliciesScanner) Scan(ctx context.Context, target plugin.Target, _ plugin.Config) (sarif.Report, error) {
	if _, ok := target.(plugin.KubernetesTarget); !ok {
		return sarif.Report{}, fmt.Errorf("%s: unsupported target %T (want a Kubernetes cluster)", draugrK8sPoliciesScannerName, target)
	}
	kubeCtx := kubeContext(target)
	client, err := s.client(kubeCtx)
	if err != nil {
		return sarif.Report{}, fmt.Errorf("%s: %w", draugrK8sPoliciesScannerName, err)
	}

	infra, _ := target.(plugin.KubernetesTarget)
	ctx, refused := withRefusals(ctx)
	if len(infra.Namespaces) == 0 {
		ctx = withClaimedNamespaces(ctx, infra.ExcludeNamespaces)
	}
	decided, err := evaluatePoliciesSkipping(ctx, client, infra.Namespaces, func(pod *corev1.Pod) bool {
		return ownedByThisRun(kubeCtx, pod)
	})
	if err != nil {
		return sarif.Report{}, fmt.Errorf("%s: %w", draugrK8sPoliciesScannerName, err)
	}
	report := policiesReport(decided, clusterScopeLabel(target), infra.Namespaces, refused.byCheck)
	if len(infra.Namespaces) == 0 && len(infra.ExcludeNamespaces) > 0 {
		setScope(&report, scopeWithout(infra.ExcludeNamespaces))
	}

	// A managed cluster has a section of its benchmark that this scanner does not read. Say so,
	// rather than letting the report imply the benchmark is only what was assessed. Detection
	// failing is not fatal: the policies findings stand on their own.
	//
	// The managed section is the cluster's, so only the component declaring the whole cluster says it.
	if facts, err := detectCluster(kubeCtx); err == nil && len(infra.Namespaces) == 0 {
		if res, rule, ok := managedServicesFinding(facts.Platform, clusterScopeLabel(target)); ok {
			report.Results = append(report.Results, res)
			report.Rules[managedServicesRuleID] = rule
		}
	}
	return report, nil
}

// cisHighChecks are the checks whose violation the Pod Security Standards' Baseline profile forbids,
// and 5.1.1, a binding to cluster-admin. Baseline is the profile written to prevent known privilege
// escalations: a privileged container, a host namespace, a host path or a host port each give a pod
// a way onto its node. A failure of one of these is high. Every other decided check, which only the
// Restricted profile asks for or which hardens rather than closes a way out, is medium.
var cisHighChecks = map[string]bool{
	"5.1.1": true, "5.2.2": true, "5.2.3": true, "5.2.4": true, "5.2.5": true,
	"5.2.10": true, "5.2.11": true, "5.2.12": true,
}

// cisPolicyLevel is a decided check's level: error, which is high, for cisHighChecks, and warning,
// which is medium, for the rest.
func cisPolicyLevel(id string) sarif.Level {
	if cisHighChecks[id] {
		return sarif.LevelError
	}
	return sarif.LevelWarning
}

// splitByOwner is a failing check's finding: one per check, the operators' objects first and the
// distribution's after them.
//
// Its severity is the check's when one of the operators' objects fails it, and low when only the
// distribution's do. A new cluster runs kube-proxy privileged with host mounts, and its owner did not
// put it there and cannot change it, so a check it alone fails stays visible without failing the gate.
// One row per check, and nothing set aside: a privileged pod somebody installed in kube-system still
// shows, among the distribution's objects.
//
// The message is the objects, "3 running privileged: default/…". The check's title is the rule's
// description, which `draugr explain` shows; leading the message with it put the objects, the part a
// reader edits, past the end of every row.
func splitByOwner(ruleID string, level sarif.Level, v policyVerdict, location string) sarif.Result {
	var parts []string
	if len(v.Owned) > 0 {
		parts = append(parts, v.describe(v.Owned))
	} else {
		level = sarif.LevelNote
	}
	if len(v.Distribution) > 0 {
		parts = append(parts, "the distribution's: "+v.describe(v.Distribution))
	}
	return sarif.Result{
		Tool: draugrK8sPoliciesScannerName, RuleID: ruleID, Level: level,
		Message: strings.Join(parts, "; "), Location: sarif.Location{URI: location},
		// Every object, not the shortened list the message prints: the message changes whenever one
		// joins or leaves, and a comparison of two scans reads these to tell a check that still fails
		// from one that was fixed.
		Objects: append(slices.Clone(v.Owned), v.Distribution...),
	}
}

// policyVerdict is the outcome of a check this scanner implements.
type policyVerdict struct {
	// Compliant reports whether the cluster satisfies the check.
	Compliant bool
	// Detail names what failed, e.g. the bindings or roles at fault. Empty when compliant.
	Detail string
	// Owned and Distribution are the objects at fault, split by who put them there: the cluster's
	// own operators, or the distribution (see distributionObject). Both empty for a check that
	// names no object, such as one the authorizer answers.
	Owned, Distribution []string
	// describe renders a list of objects as the check's detail, "5 running privileged: …".
	describe func([]string) string
	// message, when set, is the whole finding, for a check whose detail reads as a sentence of its
	// own rather than as a clause after the check's title.
	message string
}

// failing is the verdict for a check whose offenders are objects, split by who put them there.
func failing(offenders []string, distribution func(string) bool, describe func([]string) string) policyVerdict {
	if len(offenders) == 0 {
		return policyVerdict{Compliant: true}
	}
	sort.Strings(offenders)
	v := policyVerdict{Detail: describe(offenders), describe: describe}
	for _, o := range offenders {
		if distribution(o) {
			v.Distribution = append(v.Distribution, o)
		} else {
			v.Owned = append(v.Owned, o)
		}
	}
	return v
}

// distributionNamespace is where a distribution installs its own workloads: kube-proxy, the CNI, the
// static control-plane pods. A reader of a new cluster did not put them there and cannot change them.
// It is a proxy, because an operator can install their own workloads there too.
const distributionNamespace = "kube-system"

// inDistributionNamespace says a pod offender, "<namespace>/<pod>…", is in kube-system.
func inDistributionNamespace(offender string) bool {
	return strings.HasPrefix(offender, distributionNamespace+"/")
}

// rbacDefaultsLabel marks the RBAC objects Kubernetes creates for itself.
const rbacDefaultsLabel = "kubernetes.io/bootstrapping"

// distributionRBAC says a cluster-scoped RBAC object is the distribution's: labeled as one of
// Kubernetes' defaults, or named with a prefix Kubernetes (system:) or kubeadm (kubeadm:) reserves.
// kubeadm's own bindings carry no label, so the name is the only mark they have.
func distributionRBAC(name string, labels map[string]string) bool {
	if labels[rbacDefaultsLabel] == "rbac-defaults" {
		return true
	}
	return strings.HasPrefix(name, "system:") || strings.HasPrefix(name, "kubeadm:")
}

// draugrCISRulePrefix namespaces this scanner's CIS rule ids. The shared benchmark numbering is
// what makes two tools' findings correlatable, and that correspondence belongs in SARIF taxa
// rather than in an id two emitters collide on.
const draugrCISRulePrefix = "draugr/cis/"

// cisKubernetesTaxonomy names the published scheme both CIS scanners classify against. Shared
// with kube-bench deliberately: it is the correspondence, and two spellings of it would be two
// taxonomies that never line up.
const cisKubernetesTaxonomy = "CIS-Kubernetes"

// evaluatePolicies runs the implemented checks and returns their verdicts by rule id.
//
// One List per resource kind, reused across checks. kube-bench re-queries per check and, for the
// pod-security ones, per pod; the cost of that is the whole reason this exists.
func evaluatePolicies(ctx context.Context, client kubernetes.Interface, namespaces []string) (map[string]policyVerdict, error) {
	return evaluatePoliciesSkipping(ctx, client, namespaces, nil)
}

// evaluatePoliciesSkipping is evaluatePolicies leaving out the pods skip names, which are the
// scan's own: kube-bench-job's privileged pod, running while the pods are read.
func evaluatePoliciesSkipping(
	ctx context.Context, client kubernetes.Interface, namespaces []string, skip func(*corev1.Pod) bool,
) (map[string]policyVerdict, error) {
	out := map[string]policyVerdict{}
	scoped := len(namespaces) > 0

	// Cluster-scoped reads, for a run over the whole cluster only. A component that owns namespaces
	// gets the namespaced checks; the cluster-scoped ones belong to the component declaring the whole
	// cluster. Asked here they would file a shared cluster's answer once per namespace owner, and need
	// a credential a namespace owner usually lacks.
	//
	// Unscoped, a refusal is a real failure. Nothing was asked to be narrowed, so an audit that
	// cannot read cluster-wide objects has not audited the cluster.
	var clusterRoles []rbacv1.ClusterRole
	if !scoped {
		crbs, err := client.RbacV1().ClusterRoleBindings().List(ctx, metav1.ListOptions{})
		if err != nil {
			return nil, fmt.Errorf("list clusterrolebindings: %w", err)
		}
		out["5.1.1"] = checkClusterAdminBindings(crbs.Items)
		crs, err := client.RbacV1().ClusterRoles().List(ctx, metav1.ListOptions{})
		if err != nil {
			return nil, fmt.Errorf("list clusterroles: %w", err)
		}
		clusterRoles = crs.Items
	}

	roles, err := listNamespaced(ctx, namespaces, func(ns string) (*rbacv1.RoleList, error) {
		return client.RbacV1().Roles(ns).List(ctx, metav1.ListOptions{})
	}, func(l *rbacv1.RoleList) []rbacv1.Role { return l.Items })
	if err != nil {
		return nil, fmt.Errorf("list roles: %w", err)
	}
	out["5.1.3"] = checkWildcardRules(roles, clusterRoles)

	accounts, err := listNamespaced(ctx, namespaces, func(ns string) (*corev1.ServiceAccountList, error) {
		return client.CoreV1().ServiceAccounts(ns).List(ctx, metav1.ListOptions{})
	}, func(l *corev1.ServiceAccountList) []corev1.ServiceAccount { return l.Items })
	if err != nil {
		return nil, fmt.Errorf("list serviceaccounts: %w", err)
	}
	out["5.1.5"] = checkDefaultServiceAccounts(accounts)

	pods, err := listNamespaced(ctx, namespaces, func(ns string) (*corev1.PodList, error) {
		return client.CoreV1().Pods(ns).List(ctx, metav1.ListOptions{})
	}, func(l *corev1.PodList) []corev1.Pod { return l.Items })
	if err != nil {
		return nil, fmt.Errorf("list pods: %w", err)
	}
	if skip != nil {
		kept := pods[:0]
		for i := range pods {
			if !skip(&pods[i]) {
				kept = append(kept, pods[i])
			}
		}
		pods = kept
	}
	maps.Copy(out, evaluatePodSecurity(pods, accounts))
	evaluateMarkedManual(ctx, client, namespaces, clusterRoles, roles, pods, out)

	// Last, and never fatal: these ask the authorizer, which a read-only credential may not be
	// allowed to do. Whatever it cannot answer stays undecided and is reported for review.
	maps.Copy(out, evaluateBroadAccess(ctx, client, namespaces))

	return out, nil
}

// checkClusterAdminBindings implements 5.1.1.
//
// cluster-admin is unbounded, so the benchmark asks that nothing be bound to it beyond the binding
// Kubernetes ships for its own bootstrap, `cluster-admin`, which grants it to system:masters. Any
// other binding to that role is what the check looks for.
func checkClusterAdminBindings(bindings []rbacv1.ClusterRoleBinding) policyVerdict {
	var offenders []string
	distribution := map[string]bool{}
	for _, b := range bindings {
		if b.RoleRef.Name != "cluster-admin" || b.Name == "cluster-admin" {
			continue
		}
		offenders = append(offenders, b.Name)
		distribution[b.Name] = distributionRBAC(b.Name, b.Labels)
	}
	return failing(offenders, func(o string) bool { return distribution[o] },
		func(l []string) string { return "bound to cluster-admin: " + strings.Join(l, ", ") })
}

// checkWildcardRules implements 5.1.3.
//
// A wildcard in any of apiGroups, resources or verbs grants whatever those fields come to mean
// later, so a role written today silently widens as the cluster gains APIs.
func checkWildcardRules(roles []rbacv1.Role, clusterRoles []rbacv1.ClusterRole) policyVerdict {
	var offenders []string
	distribution := map[string]bool{}
	for _, r := range roles {
		if rulesUseWildcard(r.Rules) {
			o := "role " + r.Namespace + "/" + r.Name
			offenders = append(offenders, o)
			distribution[o] = r.Namespace == distributionNamespace
		}
	}
	for _, r := range clusterRoles {
		if rulesUseWildcard(r.Rules) {
			o := "clusterrole " + r.Name
			offenders = append(offenders, o)
			distribution[o] = distributionRBAC(r.Name, r.Labels)
		}
	}
	return failing(offenders, func(o string) bool { return distribution[o] },
		func(l []string) string { return "wildcards in " + summarize(l) })
}

func rulesUseWildcard(rules []rbacv1.PolicyRule) bool {
	for _, rule := range rules {
		for _, set := range [][]string{rule.APIGroups, rule.Resources, rule.Verbs} {
			for _, v := range set {
				if v == "*" {
					return true
				}
			}
		}
	}
	return false
}

// checkDefaultServiceAccounts implements 5.1.5.
//
// Every namespace has a default service account, and a pod that names none is given it. The
// benchmark asks that it not be usable against the API, automountServiceAccountToken set to false,
// so that a workload which never asked for credentials is not handed any.
//
// An unset field is not compliant: the default is to mount.
func checkDefaultServiceAccounts(accounts []corev1.ServiceAccount) policyVerdict {
	var offenders []string
	for _, sa := range accounts {
		if sa.Name != "default" {
			continue
		}
		if sa.AutomountServiceAccountToken != nil && !*sa.AutomountServiceAccountToken {
			continue
		}
		offenders = append(offenders, sa.Namespace)
	}
	return failing(offenders, func(ns string) bool { return ns == distributionNamespace },
		func(l []string) string { return "default service account still mounts a token in " + summarize(l) })
}

// summarize lists offenders without letting one finding become a wall of text. A reader needs
// enough to recognize the problem; the full set is a query away once they know to look.
func summarize(items []string) string {
	const show = 5
	if len(items) <= show {
		return strings.Join(items, ", ")
	}
	return fmt.Sprintf("%s and %d more", strings.Join(items[:show], ", "), len(items)-show)
}

// applicableChecks is the catalog for a run over the whole cluster, or its namespaced checks for a
// run scoped to namespaces.
func applicableChecks(scoped bool) []cisPolicyCheck {
	if !scoped {
		return cisPolicies
	}
	out := make([]cisPolicyCheck, 0, len(cisPolicies))
	for _, c := range cisPolicies {
		if !c.ClusterScoped {
			out = append(out, c)
		}
	}
	return out
}

// policiesReport renders the whole section: a verdict where there is one, a manual prompt
// everywhere else.
//
// refused are the checks a read the credential was refused left undecided: each is listed as unread,
// with the read, rather than as left for a person, since a grant decides it.
func policiesReport(decided map[string]policyVerdict, location string, namespaces []string, refused ...map[string]refusedRead) sarif.Report {
	report := sarif.Report{Tool: draugrK8sPoliciesScannerName, Rules: map[string]sarif.Rule{}}
	denied := map[string]refusedRead{}
	for _, r := range refused {
		maps.Copy(denied, r)
	}

	// What was measured, against what, and how much of it could be settled. The coverage figure
	// is the one a reader cannot otherwise get: counting manual-review findings by hand is the
	// only alternative, and a clean report gives no hint that two thirds of the section was never
	// decided.
	// A namespaced run answers the namespaced checks only, so its coverage counts those.
	checks := applicableChecks(len(namespaces) > 0)
	answered := 0
	for _, check := range checks {
		if _, ok := decided[check.ID]; ok {
			answered++
		}
	}
	fields := []sarif.Field{
		{Key: "benchmark", Value: cisCatalogVersion},
		{Key: "coverage", Value: fmt.Sprintf("%d of %d checks decided", answered, len(checks))},
	}

	// The same coverage figure, structured. The sentence above is for a person; this is what lets a
	// consumer tell "checked and clean" from "never examined". Which is the difference between a
	// scanner dissenting and a scanner being silent, and the two mean opposite things.
	//
	// The catalog's order, not the map's, so a report does not differ from itself between runs.
	for _, check := range checks {
		if _, settled := decided[check.ID]; !settled {
			continue
		}
		report.Decided = append(report.Decided, sarif.Taxon{
			Taxonomy: cisKubernetesTaxonomy,
			ID:       check.ID,
			Name:     check.Title,
			Version:  cisCatalogVersion,
		})
	}
	// Always, including when it covers everything. Reported only for a narrowed scan, the whole
	// cluster was indistinguishable from a scan nobody recorded the scope of. And the reader's
	// question is whether a finding is theirs to fix, which absence cannot answer. A component owning
	// one namespace and a component owning the cluster produce findings that read alike.
	fields = append(fields, sarif.Field{Key: "scope", Value: scopeDescription(namespaces)})
	report.Provenance = []sarif.Provenance{{Tool: draugrK8sPoliciesScannerName, Fields: fields}}

	for _, check := range checks {
		// Namespaced by emitter. kube-bench audits the same benchmark and numbers its checks
		// identically, so a bare "cis/5.1.1" is a rule id two tools both claim, and the Scanner column
		// only disambiguates them inside Draugr's own console. In SARIF, in GitHub code scanning and in
		// an editor, the rule id *is* the identity.
		ruleID := draugrCISRulePrefix + check.ID
		verdict, implemented := decided[check.ID]
		if implemented && verdict.Compliant {
			// A passing check is not a finding, for the same reason a clean dependency is not
			// one: three hundred passes bury the dozen failures.
			continue
		}

		message := check.Title + ", requires manual review"
		level := sarif.LevelWarning
		if implemented {
			message = check.Title + ", " + verdict.Detail
			if verdict.message != "" {
				message = verdict.message
			}
			level = cisPolicyLevel(check.ID)
		}

		read, wasRefused := denied[check.ID]
		switch {
		case implemented && verdict.describe != nil:
			report.Results = append(report.Results, splitByOwner(ruleID, level, verdict, location))
		case !implemented && wasRefused:
			report.Unchecked = append(report.Unchecked, sarif.Unchecked{
				Scanner: draugrK8sPoliciesScannerName, Check: ruleID, Group: read.resource,
				Reason: read.Reason(), Kind: sarif.UncheckedDenied,
			})
		default:
			report.Results = append(report.Results, sarif.Result{
				Tool:     draugrK8sPoliciesScannerName,
				RuleID:   ruleID,
				Level:    level,
				Message:  message,
				Location: sarif.Location{URI: location},
				// A check this scanner does not implement is a prompt for a person, not a dissent.
				Undecided: !implemented,
			})
		}
		report.Rules[ruleID] = sarif.Rule{
			Name:             "CIS " + check.ID,
			ShortDescription: check.Title,
			FullDescription:  check.Remediation,
			HelpURI:          "https://www.cisecurity.org/benchmark/kubernetes",
			// The benchmark control this check implements. Rule ids are namespaced per scanner, so this is
			// what still says "kube-bench's 5.1.1 and ours are the same control", stated in a published
			// vocabulary rather than inferred from two ids colliding.
			Taxa: []sarif.Taxon{{
				Taxonomy: cisKubernetesTaxonomy,
				ID:       check.ID,
				Name:     check.Title,
				Version:  cisCatalogVersion,
			}},
		}
	}
	return report
}

// evaluatePodSecurity implements 5.1.6 and 5.2.2 through 5.2.6 from a single Pod listing.
//
// kube-bench answers each of these by listing pods and then running `kubectl get pod` once more
// per pod, per check, six passes over every workload in the cluster. They are all questions about
// a pod spec, so one List answers all of them.
//
// A running pod is evidence, not policy. CIS asks whether admission *prevents* these settings, and
// a cluster with none of them today may simply not have been asked yet. Reporting what is actually
// running is the same thing kube-bench reports, and is the answerable half: 5.2.1. Whether a
// policy mechanism is in place. Stays a manual check.
func evaluatePodSecurity(pods []corev1.Pod, accounts []corev1.ServiceAccount) map[string]policyVerdict {
	automountByAccount := map[string]bool{}
	for _, sa := range accounts {
		if sa.AutomountServiceAccountToken != nil {
			automountByAccount[sa.Namespace+"/"+sa.Name] = *sa.AutomountServiceAccountToken
		}
	}

	var (
		tokens, privileged, hostPID, hostIPC, hostNet, escalation []string
		rootUser, netRaw, capabilities, hostProcess               []string
		hostPath, hostPorts, seccomp, noSecurityContext           []string
		defaultNamespace                                          []string
	)
	for i := range pods {
		pod := &pods[i]
		where := pod.Namespace + "/" + pod.Name

		if podMountsToken(pod, automountByAccount) {
			tokens = append(tokens, where)
		}
		if pod.Spec.HostPID {
			hostPID = append(hostPID, where)
		}
		if pod.Spec.HostIPC {
			hostIPC = append(hostIPC, where)
		}
		if pod.Spec.HostNetwork {
			hostNet = append(hostNet, where)
		}
		// 5.6.4. The default namespace has no boundary of its own: anything landing there shares
		// a namespace with everything else that was never given one.
		if pod.Namespace == "default" {
			defaultNamespace = append(defaultNamespace, where)
		}
		if !podSetsSeccomp(pod) {
			seccomp = append(seccomp, where)
		}
		for _, c := range allContainers(pod) {
			at := where + "/" + c.Name
			sc := c.SecurityContext

			// 5.6.3. A container with no securityContext at all has accepted every default,
			// which is the state the rest of these checks exist to move you off.
			if setsNothing(sc) && setsNothing(pod.Spec.SecurityContext) {
				noSecurityContext = append(noSecurityContext, at)
			}
			// 5.2.12. A host port binds the node's network namespace whatever the pod says.
			for _, port := range c.Ports {
				if port.HostPort != 0 {
					hostPorts = append(hostPorts, at)
					break
				}
			}
			// 5.2.7 before the container's own context is required: a container that sets none runs
			// as root unless its pod says otherwise, and runsAsRoot reads both.
			if runsAsRoot(pod, &c) {
				rootUser = append(rootUser, at)
			}
			if sc == nil {
				continue
			}
			if sc.Privileged != nil && *sc.Privileged {
				privileged = append(privileged, at)
			}
			if sc.AllowPrivilegeEscalation != nil && *sc.AllowPrivilegeEscalation {
				escalation = append(escalation, at)
			}
			if sc.WindowsOptions != nil && sc.WindowsOptions.HostProcess != nil && *sc.WindowsOptions.HostProcess {
				hostProcess = append(hostProcess, at)
			}
			if sc.Capabilities != nil {
				for _, add := range sc.Capabilities.Add {
					if add == "NET_RAW" || add == "ALL" {
						netRaw = append(netRaw, at)
					}
					capabilities = append(capabilities, at)
					break
				}
			}
		}
		for _, v := range pod.Spec.Volumes {
			if v.HostPath != nil {
				hostPath = append(hostPath, where+" ("+v.Name+")")
			}
		}
	}

	return map[string]policyVerdict{
		"5.1.6": verdictFrom(tokens, "mounting a service account token without needing one"),
		"5.2.2": verdictFrom(privileged, "running privileged"),
		"5.2.3": verdictFrom(hostPID, "sharing the host PID namespace"),
		"5.2.4": verdictFrom(hostIPC, "sharing the host IPC namespace"),
		"5.2.5": verdictFrom(hostNet, "sharing the host network namespace"),
		"5.2.6": verdictFrom(escalation, "allowing privilege escalation"),

		"5.2.7":  verdictFrom(rootUser, "able to run as root"),
		"5.2.8":  verdictFrom(netRaw, "granted NET_RAW"),
		"5.2.9":  verdictFrom(capabilities, "adding capabilities"),
		"5.2.10": verdictFrom(hostProcess, "running as a Windows HostProcess container"),
		"5.2.11": verdictFrom(hostPath, "mounting a hostPath volume"),
		"5.2.12": verdictFrom(hostPorts, "binding a host port"),
		"5.6.2":  verdictFrom(seccomp, "without a seccomp profile"),
		"5.6.3":  verdictFrom(noSecurityContext, "with no securityContext at all"),
		"5.6.4":  verdictFrom(defaultNamespace, "in the default namespace"),
	}
}

// setsNothing reports whether a pod's or a container's securityContext is absent or sets none of its
// fields, for 5.6.3.
//
// Present is not the same as set. The API server defaults a pod's securityContext to an empty
// object, so every pod read from a cluster carries one, and a manifest may write `securityContext: {}`
// on a container. Either applies nothing. Compared semantically, so an empty list such as
// `supplementalGroups: []` counts as unset too.
func setsNothing[T corev1.PodSecurityContext | corev1.SecurityContext](sc *T) bool {
	var zero T
	return sc == nil || equality.Semantic.DeepEqual(*sc, zero)
}

// runsAsRoot implements 5.2.7.
//
// A container runs as root unless something says otherwise, and either the pod or the container
// can say it. The container wins where both do, which is how Kubernetes resolves it. runAsNonRoot
// is the explicit answer; a non-zero runAsUser is the implicit one. Silence means root.
func runsAsRoot(pod *corev1.Pod, c *corev1.Container) bool {
	nonRoot := func(sc *corev1.SecurityContext) (bool, bool) {
		if sc == nil {
			return false, false
		}
		if sc.RunAsNonRoot != nil {
			return *sc.RunAsNonRoot, true
		}
		if sc.RunAsUser != nil {
			return *sc.RunAsUser != 0, true
		}
		return false, false
	}
	if ok, set := nonRoot(c.SecurityContext); set {
		return !ok
	}
	if ps := pod.Spec.SecurityContext; ps != nil {
		if ps.RunAsNonRoot != nil {
			return !*ps.RunAsNonRoot
		}
		if ps.RunAsUser != nil {
			return *ps.RunAsUser == 0
		}
	}
	return true
}

// podSetsSeccomp implements 5.6.2.
//
// A profile on the pod covers every container; one on a container covers only itself. Anything
// other than Unconfined counts, the benchmark asks that a profile be chosen, and RuntimeDefault is
// the choice it recommends.
func podSetsSeccomp(pod *corev1.Pod) bool {
	confined := func(p *corev1.SeccompProfile) bool {
		return p != nil && p.Type != corev1.SeccompProfileTypeUnconfined
	}
	if pod.Spec.SecurityContext != nil && confined(pod.Spec.SecurityContext.SeccompProfile) {
		return true
	}
	for _, c := range allContainers(pod) {
		if c.SecurityContext == nil || !confined(c.SecurityContext.SeccompProfile) {
			return false
		}
	}
	return len(allContainers(pod)) > 0
}

// podMountsToken implements 5.1.6.
//
// A pod is handed API credentials unless something says otherwise, and either the pod or its
// service account can say so. The pod wins where both speak, which is how Kubernetes resolves it,
// reading only one of the two would mark a correctly hardened workload as a finding.
func podMountsToken(pod *corev1.Pod, automountByAccount map[string]bool) bool {
	if pod.Spec.AutomountServiceAccountToken != nil {
		return *pod.Spec.AutomountServiceAccountToken
	}
	name := pod.Spec.ServiceAccountName
	if name == "" {
		name = "default"
	}
	if mounts, set := automountByAccount[pod.Namespace+"/"+name]; set {
		return mounts
	}
	// Neither said anything, and the default is to mount.
	return true
}

// allContainers returns every container in a pod, init and ephemeral included.
//
// An init container runs with the same privileges and can do the same damage in the seconds it
// is alive; a check that only looked at spec.containers would pass a pod that mounts the host
// filesystem as root before the workload ever starts.
func allContainers(pod *corev1.Pod) []corev1.Container {
	out := make([]corev1.Container, 0, len(pod.Spec.Containers)+len(pod.Spec.InitContainers))
	out = append(out, pod.Spec.Containers...)
	out = append(out, pod.Spec.InitContainers...)
	for _, e := range pod.Spec.EphemeralContainers {
		out = append(out, corev1.Container(e.EphemeralContainerCommon))
	}
	return out
}

// verdictFrom turns a list of offenders into a verdict, or a pass when there are none.
func verdictFrom(offenders []string, doing string) policyVerdict {
	return failing(offenders, inDistributionNamespace, func(l []string) string {
		return fmt.Sprintf("%d %s: %s", len(l), doing, summarize(l))
	})
}

// evaluateBroadAccess implements 5.1.2 and 5.1.4 by asking the cluster's own authorizer.
//
// These two are not role scans. The benchmark asks whether *everyone* can read secrets or create
// pods, and the honest way to answer is to ask the authorizer rather than reassemble its decision
// from roles and bindings. RBAC is additive across bindings, aggregated ClusterRoles resolve at
// runtime, and a webhook authorizer can grant what no Role mentions. A reimplementation would
// disagree with the cluster in exactly the cases that matter.
//
// So Draugr asks the same question kube-bench does. `can-i ... --as=system:authenticated`, via a
// SubjectAccessReview. Every authenticated identity holds that group, so a yes means any account
// that can log in can do this.
//
// A SubjectAccessReview creates nothing: it is a query the API server answers and discards. But
// submitting one requires the `create` verb on `subjectaccessreviews`, which a deliberately
// read-only credential will not have. So being refused is expected, not exceptional. The check is
// then left undecided and reported for manual review, which is the same answer a reader gets for
// every check this scanner cannot settle. Failing the scan over a permission it was never promised
// would turn a partial answer into no answer.
func evaluateBroadAccess(ctx context.Context, client kubernetes.Interface, namespaces []string) map[string]policyVerdict {
	out := map[string]policyVerdict{}

	type query struct {
		id       string
		verbs    []string
		resource string
		phrase   string
	}
	for _, q := range []query{
		{"5.1.2", []string{"get", "list", "watch"}, "secrets", "read secrets"},
		{"5.1.4", []string{"create"}, "pods", "create pods"},
	} {
		var allowed []string
		undecided := false
		for _, verb := range q.verbs {
			// Scoped, the question becomes "can everyone do this *here*", which is the one a namespace
			// owner can act on, and the only one they are likely to be permitted to ask. Unscoped it stays
			// cluster-wide, as before.
			ok, err := allowedForAllAuthenticated(ctx, client, verb, q.resource, namespaces)
			if err != nil {
				readFailed(ctx, []string{q.id}, "create", "subjectaccessreviews", err)
				undecided = true
				break
			}
			if ok {
				allowed = append(allowed, verb)
			}
		}
		if undecided {
			continue
		}
		if len(allowed) == 0 {
			out[q.id] = policyVerdict{Compliant: true}
			continue
		}
		out[q.id] = policyVerdict{Detail: fmt.Sprintf(
			"every authenticated user can %s (%s)", q.phrase, strings.Join(allowed, ", "))}
	}
	return out
}

// allowedForAllAuthenticated asks whether the system:authenticated group holds a permission
// across all namespaces.
func allowedForAllAuthenticated(ctx context.Context, client kubernetes.Interface, verb, resource string, namespaces []string) (bool, error) {
	// Unscoped means every namespace, which an empty Namespace already expresses.
	scopes := namespaces
	if len(scopes) == 0 {
		scopes = []string{""}
	}
	for _, ns := range scopes {
		review := &authzv1.SubjectAccessReview{
			Spec: authzv1.SubjectAccessReviewSpec{
				Groups: []string{"system:authenticated"},
				ResourceAttributes: &authzv1.ResourceAttributes{
					Verb:      verb,
					Resource:  resource,
					Namespace: ns,
				},
			},
		}
		result, err := client.AuthorizationV1().SubjectAccessReviews().Create(ctx, review, metav1.CreateOptions{})
		if err != nil {
			return false, err
		}
		// Allowed anywhere in scope is a finding: the check asks whether the permission is held
		// too widely, and one namespace where it is holds the answer.
		if result.Status.Allowed {
			return true, nil
		}
	}
	return false, nil
}

// listNamespaced lists a namespaced resource across the audit's scope.
//
// An empty scope means the whole cluster, which is one call against all namespaces. A scope means
// one call per namespace rather than a cluster-wide list filtered afterwards, the difference
// matters, because a credential scoped to a few namespaces cannot perform the cluster-wide list at
// all. Filtering after the fact would work only for people who did not need the feature.
func listNamespaced[L any, T any](
	ctx context.Context,
	namespaces []string,
	list func(ns string) (L, error),
	items func(L) []T,
) ([]T, error) {
	if len(namespaces) == 0 {
		l, err := list(metav1.NamespaceAll)
		if err != nil {
			return nil, err
		}
		return unclaimed(ctx, items(l)), nil
	}
	var out []T
	for _, ns := range namespaces {
		l, err := list(ns)
		if err != nil {
			return nil, fmt.Errorf("namespace %q: %w", ns, err)
		}
		out = append(out, items(l)...)
	}
	return out, nil
}

// scopeDescription says what a scan covered, in the reader's terms rather than the descriptor's.
//
// "whole cluster" rather than an empty value or a bare "all": the finding it accompanies is about
// something shared, and whether it is shared is the fact that decides who acts on it.
func scopeDescription(namespaces []string) string {
	if len(namespaces) == 0 {
		return "whole cluster"
	}
	ns := slices.Clone(namespaces)
	slices.Sort(ns)
	if len(ns) == 1 {
		return "namespace " + ns[0]
	}
	return "namespaces " + strings.Join(ns, ", ")
}

// clusterScopeLabel names what was assessed, scope included.
//
// A finding located at the cluster when only part of it was examined overstates the evidence:
// the same rule id against `kubernetes/prod` means something different depending on whether
// seventy-seven other namespaces were looked at.
func clusterScopeLabel(target plugin.Target) string {
	label := clusterLabel(target)
	t, _ := target.(plugin.KubernetesTarget)
	namespaces := t.Namespaces
	if len(namespaces) == 0 {
		return label
	}
	ns := slices.Clone(namespaces)
	slices.Sort(ns)
	return label + "[" + strings.Join(ns, ",") + "]"
}

// managedServices describes the section of a provider's benchmark that covers what the provider
// controls rather than what the cluster does, image registry scanning, IAM, key management, node
// metadata, cluster networking, logging, storage.
//
// Every managed benchmark ships one, and Draugr evaluates none of it. That is a defensible gap;
// leaving it unmentioned is not. A reader of a report has no way to know the section exists, so
// the benchmark looks smaller than it is and a clean result looks more complete than it is.
//
// Reported as one finding rather than one per check, unlike the policies section. There the checks
// share a section Draugr partly evaluates, so listing them individually is what keeps coverage
// honest. Here nothing in the section is evaluated, and saying that once, with the benchmark named
// and the count given. Is unambiguous where fifty-eight identical "review this yourself" entries
// would bury the findings that came from an actual assessment.
type managedServices struct {
	// Benchmark is the kube-bench config the section belongs to.
	Benchmark string
	// Checks is how many it contains. Held to kube-bench's own definitions by
	// TestManagedServicesCountsMatchKubeBench.
	Checks int
}

var managedServicesByPlatform = map[string]managedServices{
	"gke": {Benchmark: "gke-1.9.0", Checks: 33},
	"eks": {Benchmark: "eks-1.8.0", Checks: 12},
	"aks": {Benchmark: "aks-1.8", Checks: 13},
}

// managedServicesRuleID is the rule the gap is reported under.
//
// Outside the cis/<number> space on purpose: it is not one of the benchmark's checks, it is a
// statement about a section of it, and giving it a check number would make it look like one.
const managedServicesRuleID = "cis/managed-services"

// managedServicesFinding reports the section a managed cluster has and Draugr does not read.
func managedServicesFinding(platform, location string) (sarif.Result, sarif.Rule, bool) {
	section, ok := managedServicesByPlatform[platform]
	if !ok {
		return sarif.Result{}, sarif.Rule{}, false
	}
	return sarif.Result{
		Tool:   draugrK8sPoliciesScannerName,
		RuleID: managedServicesRuleID,
		Level:  sarif.LevelWarning,
		Message: fmt.Sprintf(
			"The %s benchmark has a Managed Services section of %d checks, the parts of the "+
				"cluster your provider controls, not the cluster itself. Draugr does not "+
				"evaluate it; review those checks against the benchmark.",
			section.Benchmark, section.Checks),
		Location: sarif.Location{URI: location},
	}, sarif.Rule{
		Name:             "Managed Services (not evaluated)",
		ShortDescription: "The provider-controlled section of the benchmark is not assessed by Draugr.",
		FullDescription: "Covers image registry scanning, IAM, key management, node metadata, " +
			"cluster networking, logging and storage as the provider exposes them. Reading it " +
			"needs the cloud provider's own API rather than the Kubernetes one.",
		HelpURI: "https://www.cisecurity.org/benchmark/kubernetes",
	}, true
}
